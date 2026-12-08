"""Postgres access for policy versions, named-condition versions, releases and the active pointer.

Every function takes an open connection: the PolicyService owns the transaction, so one PAP change
(insert version, insert release, move the pointer) commits or rolls back as a whole.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import Table, and_, func, or_, select, text
from sqlalchemy.dialects.postgresql import distinct_on, insert
from sqlalchemy.ext.asyncio import AsyncConnection

from authz_core.policy.lifecycle import ReleaseEvent, RunKind, RunStatus
from authz_pdp.adapters.postgres.tables import (
    named_conditions,
    policies,
    policy_releases,
    policy_state,
    release_events,
    simulation_runs,
)

# Arbitrary constant key of the transaction-level advisory lock that serializes PAP writers.
WRITER_LOCK_KEY = 0x5041_5000


class Kind(StrEnum):
    """What a versioned row describes."""

    POLICY = "policy"
    CONDITION = "condition"


_TABLES: dict[Kind, tuple[Table, str]] = {
    Kind.POLICY: (policies, "policy_id"),
    Kind.CONDITION: (named_conditions, "condition_id"),
}


@dataclass(frozen=True, slots=True)
class StoredVersion:
    """One row of ``policies`` or ``named_conditions``."""

    kind: Kind
    id: str
    version: int
    definition: dict[str, Any]
    content_hash: str
    deleted: bool
    created_at: datetime
    created_by: str

    @property
    def ref(self) -> str:
        """``id@version`` as stored in releases."""
        return f"{self.id}@{self.version}"


@dataclass(frozen=True, slots=True)
class ReleaseRow:
    """One row of ``policy_releases``."""

    release_no: int
    policy_refs: tuple[str, ...]
    condition_refs: tuple[str, ...]
    content_hash: str
    created_at: datetime
    created_by: str
    notes: str
    base_release_no: int | None = None


@dataclass(frozen=True, slots=True)
class EventRow:
    """One row of ``release_events``."""

    release_no: int
    event: ReleaseEvent
    actor: str
    at: datetime
    run_id: UUID | None
    note: str


@dataclass(frozen=True, slots=True)
class StateRow:
    """The single ``policy_state`` row."""

    active_release_no: int
    generation: int
    activated_at: datetime
    activated_by: str


def content_hash(definition: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON (sorted keys, no spaces): equal content, equal hash."""
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


async def lock_writers(conn: AsyncConnection) -> None:
    """Serialize PAP writers until the transaction ends. Works before the first release exists,
    unlike ``SELECT ... FOR UPDATE`` on a ``policy_state`` row that is not there yet."""
    await conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": WRITER_LOCK_KEY})


def _version(kind: Kind, row: Any) -> StoredVersion:
    _, id_column = _TABLES[kind]
    return StoredVersion(
        kind=kind,
        id=row[id_column],
        version=row["version"],
        definition=row["definition"],
        content_hash=row["content_hash"],
        deleted=row["deleted"],
        created_at=row["created_at"],
        created_by=row["created_by"],
    )


async def latest_versions(conn: AsyncConnection, kind: Kind) -> list[StoredVersion]:
    """The newest version of every id, tombstones included, ordered by id."""
    table, id_column = _TABLES[kind]
    key = table.c[id_column]
    query = select(table).ext(distinct_on(key)).order_by(key, table.c.version.desc())
    return [_version(kind, row) for row in (await conn.execute(query)).mappings()]


async def latest_version(conn: AsyncConnection, kind: Kind, item_id: str) -> StoredVersion | None:
    """The newest version of one id, or None if it never existed."""
    table, id_column = _TABLES[kind]
    query = select(table).where(table.c[id_column] == item_id).order_by(table.c.version.desc()).limit(1)
    row = (await conn.execute(query)).mappings().first()
    return None if row is None else _version(kind, row)


async def all_versions(conn: AsyncConnection, kind: Kind, item_id: str) -> list[StoredVersion]:
    """Every version of one id, oldest first."""
    table, id_column = _TABLES[kind]
    query = select(table).where(table.c[id_column] == item_id).order_by(table.c.version)
    return [_version(kind, row) for row in (await conn.execute(query)).mappings()]


async def get_version(conn: AsyncConnection, kind: Kind, item_id: str, version: int) -> StoredVersion | None:
    """One exact version."""
    table, id_column = _TABLES[kind]
    query = select(table).where(table.c[id_column] == item_id, table.c.version == version)
    row = (await conn.execute(query)).mappings().first()
    return None if row is None else _version(kind, row)


async def versions_by_ref(conn: AsyncConnection, kind: Kind, refs: tuple[str, ...]) -> list[StoredVersion]:
    """The exact versions named by ``id@version`` refs (a release's content)."""
    found = []
    for ref in refs:
        item_id, version = ref.rsplit("@", 1)
        stored = await get_version(conn, kind, item_id, int(version))
        if stored is None:
            raise LookupError(f"release references missing {kind.value} {ref}")
        found.append(stored)
    return found


async def insert_version(
    conn: AsyncConnection,
    kind: Kind,
    *,
    item_id: str,
    version: int,
    definition: dict[str, Any],
    deleted: bool,
    actor: str,
) -> StoredVersion:
    """Insert a new version. A concurrent insert of the same version fails on the primary key."""
    table, id_column = _TABLES[kind]
    statement = (
        insert(table)
        .values(
            {
                id_column: item_id,
                "version": version,
                "definition": definition,
                "content_hash": content_hash(definition),
                "deleted": deleted,
                "created_by": actor,
            }
        )
        .returning(table)
    )
    return _version(kind, (await conn.execute(statement)).mappings().one())


def _release(row: Any) -> ReleaseRow:
    return ReleaseRow(
        release_no=row["release_no"],
        policy_refs=tuple(row["policy_refs"]),
        condition_refs=tuple(row["condition_refs"]),
        content_hash=row["content_hash"],
        created_at=row["created_at"],
        created_by=row["created_by"],
        notes=row["notes"],
        base_release_no=row["base_release_no"],
    )


async def insert_release(
    conn: AsyncConnection,
    *,
    policy_refs: list[str],
    condition_refs: list[str],
    actor: str,
    notes: str,
    base_release_no: int | None = None,
) -> ReleaseRow:
    """Insert an immutable release; the number comes from the identity column."""
    digest = hashlib.sha256(
        "\n".join([*sorted(policy_refs), "--", *sorted(condition_refs)]).encode()
    ).hexdigest()
    statement = (
        insert(policy_releases)
        .values(
            policy_refs=sorted(policy_refs),
            condition_refs=sorted(condition_refs),
            content_hash=digest,
            created_by=actor,
            notes=notes,
            base_release_no=base_release_no,
        )
        .returning(policy_releases)
    )
    return _release((await conn.execute(statement)).mappings().one())


async def get_release(conn: AsyncConnection, release_no: int) -> ReleaseRow | None:
    """One release by number."""
    query = select(policy_releases).where(policy_releases.c.release_no == release_no)
    row = (await conn.execute(query)).mappings().first()
    return None if row is None else _release(row)


async def list_releases(conn: AsyncConnection, limit: int = 100) -> list[ReleaseRow]:
    """Newest releases first."""
    query = select(policy_releases).order_by(policy_releases.c.release_no.desc()).limit(limit)
    return [_release(row) for row in (await conn.execute(query)).mappings()]


async def get_state(conn: AsyncConnection) -> StateRow | None:
    """The active pointer, or None before the first activation."""
    row = (await conn.execute(select(policy_state).where(policy_state.c.id == 1))).mappings().first()
    if row is None:
        return None
    return StateRow(row["active_release_no"], row["generation"], row["activated_at"], row["activated_by"])


async def activate(conn: AsyncConnection, release_no: int, actor: str) -> StateRow:
    """Point at ``release_no`` and bump ``generation``: the only UPDATE in the policy store."""
    values = insert(policy_state).values(id=1, active_release_no=release_no, generation=1, activated_by=actor)
    statement = values.on_conflict_do_update(
        index_elements=[policy_state.c.id],
        set_={
            "active_release_no": release_no,
            "generation": policy_state.c.generation + 1,
            "activated_at": func.now(),
            "activated_by": actor,
        },
    ).returning(policy_state)
    row = (await conn.execute(statement)).mappings().one()
    return StateRow(row["active_release_no"], row["generation"], row["activated_at"], row["activated_by"])


async def add_event(
    conn: AsyncConnection,
    release_no: int,
    event: ReleaseEvent,
    actor: str,
    *,
    run_id: UUID | None = None,
    note: str = "",
) -> None:
    """Append one lifecycle event (the table refuses UPDATE and DELETE)."""
    await conn.execute(
        insert(release_events).values(
            release_no=release_no, event=event.value, actor=actor, run_id=run_id, note=note
        )
    )


async def events(conn: AsyncConnection, release_nos: list[int]) -> dict[int, list[EventRow]]:
    """Events of the given releases, oldest first, by release."""
    e = release_events.c
    query = select(release_events).where(e.release_no.in_(release_nos)).order_by(e.release_no, e.event_id)
    out: dict[int, list[EventRow]] = {n: [] for n in release_nos}
    for row in (await conn.execute(query)).mappings():
        out[row["release_no"]].append(
            EventRow(
                row["release_no"],
                ReleaseEvent(row["event"]),
                row["actor"],
                row["at"],
                row["run_id"],
                row["note"],
            )
        )
    return out


async def completed_run(conn: AsyncConnection, candidate: int, baseline: int | None) -> UUID | None:
    """The newest finished simulation of ``candidate``: a run against ``baseline``, or a replay whose
    baseline is each record's own release (``baseline_release_no`` NULL)."""
    r = simulation_runs.c
    against = r.baseline_release_no.is_(None) if baseline is None else r.baseline_release_no == baseline
    query = (
        select(r.run_id)
        .where(
            r.candidate_release_no == candidate,
            r.status == RunStatus.DONE.value,
            # A run that evaluated nothing (a replay of an empty window) is no evidence for approval.
            func.coalesce(r.summary["replayed"].as_integer(), r.summary["rows"].as_integer()) > 0,
            or_(against, and_(r.baseline_release_no.is_(None), r.kind == RunKind.REPLAY.value)),
        )
        .order_by(r.finished_at.desc())
        .limit(1)
    )
    run_id: UUID | None = (await conn.execute(query)).scalar_one_or_none()
    return run_id
