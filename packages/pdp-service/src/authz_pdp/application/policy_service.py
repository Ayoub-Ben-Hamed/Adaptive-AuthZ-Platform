"""PAP use cases: insert versions and store a draft release; approve, reject, activate, roll back.

A write produces a draft: the active release with exactly that write's changes, compiled before it is
stored (a change that breaks compilation rolls back). Activation needs approval, approval needs a finished
simulation run against the draft's base, and a draft whose base is no longer active is stale (Module 7,
C10). The seed loader is the one bootstrap path that activates directly.
"""

import dataclasses
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

import structlog
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.compiler import CompileError, CompileIssue, VersionedPolicy, compile_release
from authz_core.policy.lifecycle import ReleaseEvent, ReleaseStatus, status
from authz_core.policy.model import NamedCondition, Policy, references
from authz_pdp.adapters.postgres import policy_store as store
from authz_pdp.adapters.postgres.policy_store import EventRow, Kind, ReleaseRow, StateRow, StoredVersion

log = structlog.get_logger(__name__)


class PolicyServiceError(Exception):
    """Base of the PAP errors; the API maps each subclass to a status code."""


class NotFoundError(PolicyServiceError):
    """The policy, condition, version or release does not exist (or is deleted)."""


class AlreadyExistsError(PolicyServiceError):
    """Create of an id that has a live version."""


class VersionConflictError(PolicyServiceError):
    """``If-Match`` names a version that is not the latest."""

    def __init__(self, item_id: str, current: int) -> None:
        super().__init__(f"{item_id} is at version {current}")
        self.current = current


class StillReferencedError(PolicyServiceError):
    """A named condition cannot be deleted while live policies or conditions reference it."""

    def __init__(self, condition_id: str, by: list[str]) -> None:
        super().__init__(f"{condition_id} is referenced by {', '.join(by)}")
        self.by = by


class LifecycleError(PolicyServiceError):
    """A release transition the lifecycle does not allow; ``code`` names the rule (Problem Details code)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class InvalidReleaseError(PolicyServiceError):
    """The resulting set of policies does not compile; nothing was stored."""

    def __init__(self, issues: Sequence[CompileIssue]) -> None:
        super().__init__("; ".join(f"{i.path}: {i.message}" for i in issues))
        self.issues = tuple(issues)


Body = Policy | NamedCondition
Mode = Literal["create", "update", "delete", "upsert"]


@dataclass(frozen=True, slots=True)
class Change:
    """One requested change. ``base_version`` is the ``If-Match`` value (ignored for create and upsert)."""

    kind: Kind
    item_id: str
    mode: Mode
    body: Body | None = None
    base_version: int | None = None


@dataclass(frozen=True, slots=True)
class Published:
    """What a write produced: the versions written (or kept), the release stored (None if nothing changed),
    the active pointer after it, and whether the release was activated (seed and activation only)."""

    versions: dict[tuple[Kind, str], StoredVersion]
    release: CompiledRelease | None
    state: StateRow | None
    activated: bool = False


@dataclass(frozen=True, slots=True)
class ReleaseInfo:
    """A release with its derived status and lifecycle history."""

    row: ReleaseRow
    status: ReleaseStatus
    events: list[EventRow]


def dump(body: Body) -> dict[str, Any]:
    """The stored JSON: aliases (``not``), defaults, no nulls (the schema rejects explicit null values)."""
    return body.model_dump(mode="json", by_alias=True, exclude_none=True)


def parse(kind: Kind, definition: dict[str, Any]) -> Body:
    """Stored JSON back to a model, in strict JSON mode like any other input."""
    model: type[Body] = Policy if kind is Kind.POLICY else NamedCondition
    return model.model_validate_json(json.dumps(definition))


def _versions(refs: Sequence[str]) -> dict[str, int]:
    """``["p1@3", ...]`` to ``{"p1": 3, ...}``."""
    return {ref.rsplit("@", 1)[0]: int(ref.rsplit("@", 1)[1]) for ref in refs}


def _refs(versions: dict[str, int]) -> list[str]:
    return sorted(f"{item}@{version}" for item, version in versions.items())


def _check_references(items: Sequence[StoredVersion], deleted: set[str]) -> None:
    """A condition deleted by this write must not be referenced by anything left in the release."""
    users: dict[str, list[str]] = {}
    for stored in items:
        tree = parse(stored.kind, stored.definition).condition
        for name in references(tree) if tree is not None else ():
            if name in deleted:
                users.setdefault(name, []).append(stored.id)
    for name, by in sorted(users.items()):
        raise StillReferencedError(name, sorted(by))


def compile_versions(
    policies: Sequence[StoredVersion], conditions: Sequence[StoredVersion]
) -> CompiledRelease:
    """Compile stored versions; ``InvalidReleaseError`` lists every issue. Also used by the simulator's
    read-only release reader, so a simulated release is compiled exactly like an activated one."""
    try:
        return compile_release(
            [VersionedPolicy(parse(Kind.POLICY, p.definition), p.version) for p in policies],  # type: ignore[arg-type]
            [parse(Kind.CONDITION, c.definition) for c in conditions],  # type: ignore[misc]
        )
    except CompileError as exc:
        raise InvalidReleaseError(exc.issues) from None


type ActivateHook = Callable[[CompiledRelease, int], object]


class PolicyService:
    """PAP writes and reads. ``on_activate(release, generation)`` runs after each commit that activated."""

    def __init__(self, engine: AsyncEngine, on_activate: ActivateHook | None = None) -> None:
        self._engine = engine
        self._on_activate = on_activate

    async def apply(
        self, changes: Sequence[Change], actor: str, notes: str = "", *, activate: bool = False
    ) -> Published:
        """Write the changes and store a draft release: the active release's refs with these changes
        applied, compiled first. ``activate`` (seed loader only) also activates it, recorded as seeded."""
        async with self._engine.begin() as conn:
            await store.lock_writers(conn)
            state = await store.get_state(conn)
            base = await store.get_release(conn, state.active_release_no) if state else None
            refs = {
                Kind.POLICY: _versions(base.policy_refs if base else ()),
                Kind.CONDITION: _versions(base.condition_refs if base else ()),
            }
            written: dict[tuple[Kind, str], StoredVersion] = {}
            deleted: set[str] = set()
            inserted = False
            for change in changes:
                stored, new = await self._write(conn, change, actor, refs[change.kind].get(change.item_id))
                written[(change.kind, change.item_id)] = stored
                inserted |= new
                if stored.deleted:
                    refs[change.kind].pop(change.item_id, None)
                    if change.kind is Kind.CONDITION:
                        deleted.add(change.item_id)
                else:
                    refs[change.kind][change.item_id] = stored.version
            policy_refs, condition_refs = _refs(refs[Kind.POLICY]), _refs(refs[Kind.CONDITION])
            unchanged = (policy_refs, condition_refs) == (
                sorted(base.policy_refs) if base else [],
                sorted(base.condition_refs) if base else [],
            )
            if unchanged or not inserted:  # nothing new: the active release or an earlier draft has it
                return Published(written, None, state)
            policies = await store.versions_by_ref(conn, Kind.POLICY, tuple(policy_refs))
            conditions = await store.versions_by_ref(conn, Kind.CONDITION, tuple(condition_refs))
            _check_references([*policies, *conditions], deleted)
            compiled = self._compile(policies, conditions)
            release = await store.insert_release(
                conn,
                policy_refs=policy_refs,
                condition_refs=condition_refs,
                actor=actor,
                notes=notes,
                base_release_no=state.active_release_no if state else None,
            )
            if activate:
                state = await store.activate(conn, release.release_no, actor)
                await store.add_event(conn, release.release_no, ReleaseEvent.SEEDED, actor, note=notes)
            else:
                await store.add_event(conn, release.release_no, ReleaseEvent.CREATED, actor, note=notes)
        compiled = dataclasses.replace(compiled, release_no=release.release_no)
        if activate and state is not None:
            self._activated(compiled, state, actor)
        else:
            log.info(
                "policy_release_drafted", release=release.release_no, base=release.base_release_no, by=actor
            )
        return Published(written, compiled, state, activated=activate)

    def _activated(self, compiled: CompiledRelease, state: StateRow, actor: str) -> None:
        log.info(
            "policy_release_activated", release=compiled.release_no, generation=state.generation, by=actor
        )
        if self._on_activate is not None:
            self._on_activate(compiled, state.generation)

    async def _write(
        self, conn: AsyncConnection, change: Change, actor: str, in_base: int | None
    ) -> tuple[StoredVersion, bool]:
        """Insert a version unless the content already exists as the base's or the latest version; the
        flag says whether a row was inserted."""
        current = await store.latest_version(conn, change.kind, change.item_id)
        live = current is not None and not current.deleted
        if change.mode == "create" and live:
            raise AlreadyExistsError(f"{change.kind.value} {change.item_id} already exists")
        if change.mode in ("update", "delete"):
            if current is None or current.deleted:
                raise NotFoundError(f"{change.kind.value} {change.item_id} not found")
            if change.base_version != current.version:
                raise VersionConflictError(change.item_id, current.version)
        if change.mode == "delete" and current is not None:
            definition, deleted = current.definition, True
        else:
            if change.body is None or change.body.id != change.item_id:
                raise ValueError("body id must equal the item id")
            definition, deleted = dump(change.body), False
            digest = store.content_hash(definition)
            if in_base is not None:
                kept = await store.get_version(conn, change.kind, change.item_id, in_base)
                if kept is not None and kept.content_hash == digest:
                    return kept, False  # what the active release already has: no new version
            if live and current is not None and current.content_hash == digest:
                return current, False
        version = 1 if current is None else current.version + 1
        stored = await store.insert_version(
            conn,
            change.kind,
            item_id=change.item_id,
            version=version,
            definition=definition,
            deleted=deleted,
            actor=actor,
        )
        return stored, True

    @staticmethod
    def _compile(policies: list[StoredVersion], conditions: list[StoredVersion]) -> CompiledRelease:
        return compile_versions(policies, conditions)

    async def approve(self, release_no: int, actor: str, note: str = "") -> ReleaseInfo:
        """A draft becomes approved once a simulation of it against its base has finished."""
        async with self._engine.begin() as conn:
            await store.lock_writers(conn)
            info = await self._info(conn, release_no)
            if info.status is not ReleaseStatus.DRAFT:
                raise LifecycleError("RELEASE_NOT_DRAFT", f"release {release_no} is {info.status.value}")
            run = await store.completed_run(conn, release_no, info.row.base_release_no)
            if run is None:
                base = info.row.base_release_no
                raise LifecycleError(
                    "SIMULATION_REQUIRED",
                    f"release {release_no} has no finished simulation against its base release {base}: "
                    "run a compare or a replay first",
                )
            await store.add_event(conn, release_no, ReleaseEvent.APPROVED, actor, run_id=run, note=note)
            return await self._info(conn, release_no)

    async def reject(self, release_no: int, actor: str, note: str = "") -> ReleaseInfo:
        """A draft or approved release is rejected for good (a new draft is the way forward)."""
        async with self._engine.begin() as conn:
            await store.lock_writers(conn)
            info = await self._info(conn, release_no)
            if info.status not in (ReleaseStatus.DRAFT, ReleaseStatus.APPROVED):
                raise LifecycleError("RELEASE_NOT_DRAFT", f"release {release_no} is {info.status.value}")
            await store.add_event(conn, release_no, ReleaseEvent.REJECTED, actor, note=note)
            return await self._info(conn, release_no)

    async def activate_release(self, release_no: int, actor: str) -> Published:
        """Activate an approved release whose base is still active, or roll back to a superseded one (it
        was approved once). The release is recompiled from its refs first: rollback is exact."""
        async with self._engine.begin() as conn:
            await store.lock_writers(conn)
            info = await self._info(conn, release_no)
            state = await store.get_state(conn)
            compiled = await self._compile_release(conn, release_no)
            if info.status is ReleaseStatus.ACTIVE and state is not None:
                return Published({}, compiled, state)
            if info.status is ReleaseStatus.APPROVED:
                active = state.active_release_no if state else None
                if info.row.base_release_no != active:
                    raise LifecycleError(
                        "RELEASE_STALE",
                        f"release {release_no} was drafted on release {info.row.base_release_no}, "
                        f"the active release is {active}: draft the change again on the active release",
                    )
                event = ReleaseEvent.ACTIVATED
            elif info.status is ReleaseStatus.SUPERSEDED:
                event = ReleaseEvent.ROLLED_BACK
            else:
                raise LifecycleError(
                    "RELEASE_NOT_APPROVED", f"release {release_no} is {info.status.value}, not approved"
                )
            state = await store.activate(conn, release_no, actor)
            await store.add_event(conn, release_no, event, actor)
        self._activated(compiled, state, actor)
        return Published({}, compiled, state, activated=True)

    async def _info(self, conn: AsyncConnection, release_no: int) -> ReleaseInfo:
        row = await store.get_release(conn, release_no)
        if row is None:
            raise NotFoundError(f"release {release_no} not found")
        state = await store.get_state(conn)
        history = (await store.events(conn, [release_no]))[release_no]
        active = state is not None and state.active_release_no == release_no
        return ReleaseInfo(row, status([e.event for e in history], active=active), history)

    async def release_info(self, release_no: int) -> ReleaseInfo:
        """One release with status and history."""
        async with self._engine.connect() as conn:
            return await self._info(conn, release_no)

    async def _compile_release(self, conn: AsyncConnection, release_no: int) -> CompiledRelease:
        release = await store.get_release(conn, release_no)
        if release is None:
            raise NotFoundError(f"release {release_no} not found")
        policies = await store.versions_by_ref(conn, Kind.POLICY, release.policy_refs)
        conditions = await store.versions_by_ref(conn, Kind.CONDITION, release.condition_refs)
        return dataclasses.replace(self._compile(policies, conditions), release_no=release_no)

    async def compiled_release(self, release_no: int) -> CompiledRelease:
        """Any stored release, compiled (for evaluate with an explicit release)."""
        async with self._engine.connect() as conn:
            return await self._compile_release(conn, release_no)

    async def load_active(self) -> tuple[CompiledRelease, int] | None:
        """The active release compiled, with its generation; None before the first activation."""
        async with self._engine.connect() as conn:
            state = await store.get_state(conn)
            if state is None:
                return None
            return await self._compile_release(conn, state.active_release_no), state.generation

    async def generation(self) -> int | None:
        """Cheap poll for the reloader: the generation counter of the active pointer."""
        async with self._engine.connect() as conn:
            state = await store.get_state(conn)
        return None if state is None else state.generation

    async def latest(self, kind: Kind, *, include_deleted: bool = False) -> list[StoredVersion]:
        """Newest version of every id."""
        async with self._engine.connect() as conn:
            rows = await store.latest_versions(conn, kind)
        return rows if include_deleted else [r for r in rows if not r.deleted]

    async def get(self, kind: Kind, item_id: str) -> StoredVersion:
        """Newest live version of one id."""
        async with self._engine.connect() as conn:
            stored = await store.latest_version(conn, kind, item_id)
        if stored is None or stored.deleted:
            raise NotFoundError(f"{kind.value} {item_id} not found")
        return stored

    async def versions(self, kind: Kind, item_id: str) -> list[StoredVersion]:
        """Full history of one id, tombstones included."""
        async with self._engine.connect() as conn:
            rows = await store.all_versions(conn, kind, item_id)
        if not rows:
            raise NotFoundError(f"{kind.value} {item_id} not found")
        return rows

    async def version(self, kind: Kind, item_id: str, version: int) -> StoredVersion:
        """One exact version."""
        async with self._engine.connect() as conn:
            stored = await store.get_version(conn, kind, item_id, version)
        if stored is None:
            raise NotFoundError(f"{kind.value} {item_id}@{version} not found")
        return stored

    async def releases(self) -> tuple[list[ReleaseInfo], StateRow | None]:
        """Recent releases with status and history, and the active pointer."""
        async with self._engine.connect() as conn:
            rows, state = await store.list_releases(conn), await store.get_state(conn)
            history = await store.events(conn, [r.release_no for r in rows])
        active = state.active_release_no if state else None
        return [
            ReleaseInfo(
                r,
                status([e.event for e in history[r.release_no]], active=r.release_no == active),
                history[r.release_no],
            )
            for r in rows
        ], state
