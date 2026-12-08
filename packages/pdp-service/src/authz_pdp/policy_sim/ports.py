"""What the policy simulator may read, and nothing it could write with (Module 7, C3).

Each class exposes read methods only, and every Postgres read runs in ``SET TRANSACTION READ ONLY``, so
Postgres itself refuses a write even if one were attempted. No cache, Kv, audit writer, ``PolicyRuntime``
or PAP write function is reachable from here (an import test enforces it).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy import and_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.model import Device, Resource, ResourceType, Subject
from authz_core.policy.compiled import CompiledRelease
from authz_core.risk.engine import RiskAssessment
from authz_core.risk.facts import SessionFacts
from authz_core.simulation.replay import RecordedDecision
from authz_pdp.adapters.postgres import policy_store as store
from authz_pdp.adapters.postgres.policy_store import Kind, ReleaseRow, StateRow
from authz_pdp.adapters.postgres.repositories import device_from_row, resource_from_row, subject_from_row
from authz_pdp.adapters.postgres.tables import (
    decision_audit,
    decision_audit_detail,
    devices,
    resources,
    subjects,
)
from authz_pdp.application.policy_service import NotFoundError, compile_versions
from authz_pdp.dashboard.store import reading


class RiskReader(Protocol):
    """Live risk, read only: the session's facts and an assessment computed from them."""

    async def session(self, session_id: str) -> SessionFacts | None:
        """The session's facts, or None if Redis has never seen it."""
        ...

    async def assess(
        self, session: SessionFacts, subject: Subject | None, session_device: Device | None, now: datetime
    ) -> RiskAssessment:
        """Score the session now, as the decision path does."""
        ...


class _AssessSession(Protocol):
    async def __call__(
        self, session: SessionFacts, subject: Subject | None, session_device: Device | None, now: datetime
    ) -> RiskAssessment: ...


class _SessionFacts(Protocol):
    async def __call__(self, session_id: str) -> SessionFacts | None: ...


class LiveRisk:
    """``RiskReader`` over the production risk service: only its two read methods are kept. The decision
    path's ``SENSITIVE_ACTION`` record is not made, so R6 does not count the simulated request itself."""

    __slots__ = ("_assess", "_session")

    def __init__(self, session_facts: _SessionFacts, assess_session: _AssessSession) -> None:
        self._session = session_facts
        self._assess = assess_session

    async def session(self, session_id: str) -> SessionFacts | None:
        """Read the session hash and its sorted sets."""
        return await self._session(session_id)

    async def assess(
        self, session: SessionFacts, subject: Subject | None, session_device: Device | None, now: datetime
    ) -> RiskAssessment:
        """Read the user's facts and score."""
        return await self._assess(session, subject, session_device, now)


class Releases(Protocol):
    """Stored releases and the active pointer, read only."""

    async def state(self) -> StateRow | None:
        """The active pointer."""
        ...

    async def compiled(self, release_no: int) -> CompiledRelease:
        """A stored release, compiled; ``NotFoundError`` if it does not exist."""
        ...


class EntitySource(Protocol):
    """Today's PIP entities, read only."""

    async def one(
        self, subject_id: str, resource_type: ResourceType, resource_id: str, device_id: str | None
    ) -> tuple[Subject | None, Resource | None, Device | None]:
        """The three entities of one request."""
        ...

    async def device(self, device_id: str) -> Device | None:
        """One device."""
        ...

    async def many(
        self, subject_ids: Iterable[str], resource_keys: Iterable[tuple[str, str]], device_ids: Iterable[str]
    ) -> Entities:
        """Entities in bulk."""
        ...


class History(Protocol):
    """Audit records, read only."""

    async def batch(
        self, f: HistoryFilter, *, after: tuple[datetime, UUID] | None, limit: int
    ) -> list[RecordedDecision]:
        """A keyset page, newest first."""
        ...

    async def details(self, decision_ids: Iterable[UUID]) -> dict[UUID, dict[str, Any]]:
        """Details by decision id."""
        ...


class ReleaseReader:
    """Stored releases, compiled on first use and kept (releases are immutable, ADR-035)."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._compiled: dict[int, CompiledRelease] = {}

    async def state(self) -> StateRow | None:
        """The active pointer."""
        async with reading(self._engine) as conn:
            return await store.get_state(conn)

    async def row(self, release_no: int) -> ReleaseRow:
        """One release row; ``NotFoundError`` if it does not exist."""
        async with reading(self._engine) as conn:
            row = await store.get_release(conn, release_no)
        if row is None:
            raise NotFoundError(f"release {release_no} not found")
        return row

    async def compiled(self, release_no: int) -> CompiledRelease:
        """Any stored release compiled from its exact versions, as activation compiles it."""
        if release_no in self._compiled:
            return self._compiled[release_no]
        row = await self.row(release_no)
        async with reading(self._engine) as conn:
            policies = await store.versions_by_ref(conn, Kind.POLICY, row.policy_refs)
            conditions = await store.versions_by_ref(conn, Kind.CONDITION, row.condition_refs)
        compiled = compile_versions(policies, conditions)
        compiled = CompiledRelease(release_no, compiled.policies, compiled.index)
        self._compiled[release_no] = compiled
        return compiled


@dataclass(frozen=True, slots=True)
class Entities:
    """PIP entities by key, for a batch of replayed records."""

    subjects: dict[str, Subject]
    resources: dict[tuple[str, str], Resource]
    devices: dict[str, Device]


class PipReader:
    """Today's subjects, resources and devices, one at a time or in bulk, in read-only transactions."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def one(
        self, subject_id: str, resource_type: ResourceType, resource_id: str, device_id: str | None
    ) -> tuple[Subject | None, Resource | None, Device | None]:
        """The three entities of one request."""
        found = await self.many(
            [subject_id], [(resource_type.value, resource_id)], [device_id] if device_id else []
        )
        return (
            found.subjects.get(subject_id),
            found.resources.get((resource_type.value, resource_id)),
            found.devices.get(device_id) if device_id else None,
        )

    async def device(self, device_id: str) -> Device | None:
        """One device (the session's, when it differs from the request's)."""
        return (await self.many([], [], [device_id])).devices.get(device_id)

    async def many(
        self, subject_ids: Iterable[str], resource_keys: Iterable[tuple[str, str]], device_ids: Iterable[str]
    ) -> Entities:
        """Every listed entity that exists, in three queries."""
        sids, rkeys, dids = sorted(set(subject_ids)), sorted(set(resource_keys)), sorted(set(device_ids))
        out = Entities({}, {}, {})
        async with reading(self._engine) as conn:
            if sids:
                for row in (await conn.execute(select(subjects).where(subjects.c.id.in_(sids)))).mappings():
                    out.subjects[row["id"]] = subject_from_row(row)
            if rkeys:
                query = select(resources).where(tuple_(resources.c.type, resources.c.id).in_(rkeys))
                for row in (await conn.execute(query)).mappings():
                    out.resources[(row["type"], row["id"])] = resource_from_row(row)
            if dids:
                for row in (await conn.execute(select(devices).where(devices.c.id.in_(dids)))).mappings():
                    out.devices[row["id"]] = device_from_row(row)
        return out


@dataclass(frozen=True, slots=True)
class HistoryFilter:
    """Which audit records a replay reads: a window and optional equality filters."""

    start: datetime
    end: datetime
    subject_id: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    action: str | None = None


class AuditReader:
    """Audit records with their detail, newest first, by keyset pages (Module 6 store)."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def batch(
        self, f: HistoryFilter, *, after: tuple[datetime, UUID] | None, limit: int
    ) -> list[RecordedDecision]:
        """Up to ``limit`` records older than ``after``; cache hits come without their origin."""
        a, d = decision_audit.c, decision_audit_detail.c
        query = (
            select(
                a.decision_id,
                a.decided_at,
                a.decision,
                a.release_no,
                a.cache_hit,
                a.origin_decision_id,
                d.detail,
            )
            .join(decision_audit_detail, and_(d.decision_id == a.decision_id, d.decided_at == a.decided_at))
            .where(a.decided_at >= f.start, a.decided_at < f.end)
        )
        for column, value in (
            (a.subject_id, f.subject_id),
            (a.resource_type, f.resource_type),
            (a.resource_id, f.resource_id),
            (a.action, f.action),
        ):
            if value is not None:
                query = query.where(column == value)
        if after is not None:
            query = query.where(tuple_(a.decided_at, a.decision_id) < tuple_(*after))
        query = query.order_by(a.decided_at.desc(), a.decision_id.desc()).limit(limit)
        async with reading(self._engine) as conn:
            rows = (await conn.execute(query)).mappings().all()
        return [_recorded(r) for r in rows]

    async def details(self, decision_ids: Iterable[UUID]) -> dict[UUID, dict[str, Any]]:
        """Details of the given decisions (the origins of cache hits)."""
        ids = sorted(set(decision_ids))
        if not ids:
            return {}
        d = decision_audit_detail.c
        async with reading(self._engine) as conn:
            rows = (await conn.execute(select(d.decision_id, d.detail).where(d.decision_id.in_(ids)))).all()
        return {row[0]: row[1] for row in rows}


def _recorded(row: Any) -> RecordedDecision:
    return RecordedDecision(
        row["decision_id"],
        row["decided_at"],
        row["decision"],
        row["release_no"],
        row["cache_hit"],
        row["detail"],
        origin_decision_id=row["origin_decision_id"],
    )
