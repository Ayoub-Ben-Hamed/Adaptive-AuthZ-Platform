"""PAP use cases: insert versions, compile the resulting set, store a release and activate it, atomically.

Nothing reaches the active release without compiling: a change that breaks compilation rolls back.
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
from authz_core.policy.model import NamedCondition, Policy, references
from authz_pdp.adapters.postgres import policy_store as store
from authz_pdp.adapters.postgres.policy_store import Kind, ReleaseRow, StateRow, StoredVersion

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
    """What a write produced: the versions written (or kept) and the release activated, if any."""

    versions: dict[tuple[Kind, str], StoredVersion]
    release: CompiledRelease | None
    state: StateRow | None


def dump(body: Body) -> dict[str, Any]:
    """The stored JSON: aliases (``not``), defaults, no nulls (the schema rejects explicit null values)."""
    return body.model_dump(mode="json", by_alias=True, exclude_none=True)


def parse(kind: Kind, definition: dict[str, Any]) -> Body:
    """Stored JSON back to a model, in strict JSON mode like any other input."""
    model: type[Body] = Policy if kind is Kind.POLICY else NamedCondition
    return model.model_validate_json(json.dumps(definition))


type ActivateHook = Callable[[CompiledRelease, int], object]


class PolicyService:
    """PAP writes and reads. ``on_activate(release, generation)`` runs after each commit that activated."""

    def __init__(self, engine: AsyncEngine, on_activate: ActivateHook | None = None) -> None:
        self._engine = engine
        self._on_activate = on_activate

    async def apply(self, changes: Sequence[Change], actor: str, notes: str = "") -> Published:
        """Write the changes, then compile, store and activate the new release in the same transaction."""
        async with self._engine.begin() as conn:
            await store.lock_writers(conn)
            written: dict[tuple[Kind, str], StoredVersion] = {}
            changed = False
            for change in changes:
                stored, inserted = await self._write(conn, change, actor)
                written[(change.kind, change.item_id)] = stored
                changed |= inserted
            if not changed:
                return Published(written, None, await store.get_state(conn))
            await self._check_references(conn)
            compiled, policy_refs, condition_refs = await self._compile_latest(conn)
            release = await store.insert_release(
                conn, policy_refs=policy_refs, condition_refs=condition_refs, actor=actor, notes=notes
            )
            state = await store.activate(conn, release.release_no, actor)
        compiled = dataclasses.replace(compiled, release_no=release.release_no)
        log.info(
            "policy_release_activated", release=release.release_no, generation=state.generation, by=actor
        )
        if self._on_activate is not None:
            self._on_activate(compiled, state.generation)
        return Published(written, compiled, state)

    async def _write(self, conn: AsyncConnection, change: Change, actor: str) -> tuple[StoredVersion, bool]:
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
            if live and current is not None and current.content_hash == store.content_hash(definition):
                return current, False  # no change: no new version, no new release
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

    async def _live(self, conn: AsyncConnection, kind: Kind) -> list[StoredVersion]:
        return [v for v in await store.latest_versions(conn, kind) if not v.deleted]

    async def _check_references(self, conn: AsyncConnection) -> None:
        conditions = {v.id: v for v in await store.latest_versions(conn, Kind.CONDITION)}
        users: dict[str, list[str]] = {}
        for kind in (Kind.POLICY, Kind.CONDITION):
            for stored in await self._live(conn, kind):
                body = parse(kind, stored.definition)
                tree = body.condition
                for name in references(tree) if tree is not None else ():
                    users.setdefault(name, []).append(stored.id)
        for name, by in sorted(users.items()):
            target = conditions.get(name)
            if target is not None and target.deleted:
                raise StillReferencedError(name, sorted(by))

    async def _compile_latest(self, conn: AsyncConnection) -> tuple[CompiledRelease, list[str], list[str]]:
        policies = await self._live(conn, Kind.POLICY)
        conditions = await self._live(conn, Kind.CONDITION)
        return self._compile(policies, conditions), [p.ref for p in policies], [c.ref for c in conditions]

    @staticmethod
    def _compile(policies: list[StoredVersion], conditions: list[StoredVersion]) -> CompiledRelease:
        try:
            return compile_release(
                [VersionedPolicy(parse(Kind.POLICY, p.definition), p.version) for p in policies],  # type: ignore[arg-type]
                [parse(Kind.CONDITION, c.definition) for c in conditions],  # type: ignore[misc]
            )
        except CompileError as exc:
            raise InvalidReleaseError(exc.issues) from None

    async def activate_release(self, release_no: int, actor: str) -> Published:
        """Rollback or roll forward to an existing release; it is recompiled first."""
        async with self._engine.begin() as conn:
            await store.lock_writers(conn)
            compiled = await self._compile_release(conn, release_no)
            state = await store.activate(conn, release_no, actor)
        log.info("policy_release_activated", release=release_no, generation=state.generation, by=actor)
        if self._on_activate is not None:
            self._on_activate(compiled, state.generation)
        return Published({}, compiled, state)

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

    async def releases(self) -> tuple[list[ReleaseRow], StateRow | None]:
        """Recent releases and the active pointer."""
        async with self._engine.connect() as conn:
            return await store.list_releases(conn), await store.get_state(conn)
