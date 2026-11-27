"""PolicyService on a real Postgres: insert-only versions, releases, activation, seed loading."""

import asyncio
import json
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.model.enums import PolicyResult
from authz_core.policy.combining import evaluate
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.model import NamedCondition, Policy
from authz_pdp.adapters.postgres.policy_store import Kind
from authz_pdp.adapters.postgres.tables import named_conditions, policies, policy_releases
from authz_pdp.application.policy_service import (
    AlreadyExistsError,
    Change,
    InvalidReleaseError,
    NotFoundError,
    PolicyService,
    StillReferencedError,
    VersionConflictError,
)
from authz_pdp.seed.loader import load_policy_seed, load_seed, read_policy_seed

from .conftest import PDP_DIR

SEED = PDP_DIR / "seed"


def policy(**changes: Any) -> Policy:
    body: dict[str, Any] = {
        "id": "p-test",
        "description": "test policy",
        "tier": "STANDARD",
        "target": {"resource_types": ["document"], "actions": ["read"]},
        "condition": {"attr": "subject.department", "op": "eq", "value": "finance"},
        "effect": "permit",
    } | changes
    return Policy.model_validate_json(json.dumps(body))


def condition(**changes: Any) -> NamedCondition:
    body = {
        "id": "is-office",
        "description": "office",
        "condition": {"attr": "env.ip", "op": "in_cidr", "value": ["198.51.100.0/26"]},
    } | changes
    return NamedCondition.model_validate_json(json.dumps(body))


async def count(engine: AsyncEngine, table: Any) -> int:
    async with engine.connect() as conn:
        return int((await conn.execute(select(func.count()).select_from(table))).scalar_one())


async def test_seed_loads_20_policies_once(fresh_engine: AsyncEngine) -> None:
    activated: list[tuple[int | None, int]] = []
    service = PolicyService(fresh_engine, lambda r, g: activated.append((r.release_no, g)))
    first = await load_policy_seed(service, read_policy_seed(SEED))
    assert first.release is not None
    assert len(first.release.policies) == 20
    assert first.state is not None
    assert first.state.generation == 1
    second = await load_policy_seed(service, read_policy_seed(SEED))
    assert second.release is None  # nothing changed: no version, no release
    assert await count(fresh_engine, policies) == 20
    assert await count(fresh_engine, named_conditions) == 6
    assert await count(fresh_engine, policy_releases) == 1
    assert activated == [(1, 1)]


async def test_full_seed_includes_policies(fresh_engine: AsyncEngine) -> None:
    await load_seed(fresh_engine, SEED)
    loaded = await PolicyService(fresh_engine).load_active()
    assert loaded is not None
    release, generation = loaded
    assert (release.release_no, generation, len(release.policies)) == (1, 1, 20)


async def test_update_inserts_a_version_and_a_release(fresh_engine: AsyncEngine) -> None:
    service = PolicyService(fresh_engine)
    created = await service.apply([Change(Kind.POLICY, "p-test", "create", policy())], actor="admin")
    assert created.versions[(Kind.POLICY, "p-test")].version == 1
    updated = await service.apply(
        [Change(Kind.POLICY, "p-test", "update", policy(priority=500), base_version=1)], actor="admin"
    )
    assert updated.versions[(Kind.POLICY, "p-test")].version == 2
    assert updated.release is not None
    assert updated.release.release_no == 2
    same = await service.apply(
        [Change(Kind.POLICY, "p-test", "update", policy(priority=500), base_version=2)], actor="admin"
    )
    assert same.release is None
    assert same.versions[(Kind.POLICY, "p-test")].version == 2
    history = await service.versions(Kind.POLICY, "p-test")
    assert [(v.version, v.definition["priority"]) for v in history] == [(1, 100), (2, 500)]


async def test_create_update_delete_errors(fresh_engine: AsyncEngine) -> None:
    service = PolicyService(fresh_engine)
    await service.apply([Change(Kind.POLICY, "p-test", "create", policy())], actor="admin")
    with pytest.raises(AlreadyExistsError):
        await service.apply([Change(Kind.POLICY, "p-test", "create", policy())], actor="admin")
    with pytest.raises(VersionConflictError) as conflict:
        await service.apply(
            [Change(Kind.POLICY, "p-test", "update", policy(), base_version=7)], actor="admin"
        )
    assert conflict.value.current == 1
    with pytest.raises(NotFoundError):
        await service.apply(
            [Change(Kind.POLICY, "nope", "update", policy(id="nope"), base_version=1)], actor="a"
        )


async def test_delete_is_a_tombstone_and_the_id_can_return(fresh_engine: AsyncEngine) -> None:
    service = PolicyService(fresh_engine)
    await service.apply([Change(Kind.POLICY, "p-test", "create", policy())], actor="admin")
    deleted = await service.apply([Change(Kind.POLICY, "p-test", "delete", base_version=1)], actor="admin")
    assert deleted.release is not None
    assert deleted.release.policies == ()
    with pytest.raises(NotFoundError):
        await service.get(Kind.POLICY, "p-test")
    again = await service.apply([Change(Kind.POLICY, "p-test", "create", policy())], actor="admin")
    assert again.versions[(Kind.POLICY, "p-test")].version == 3
    assert [v.deleted for v in await service.versions(Kind.POLICY, "p-test")] == [False, True, False]


async def test_a_change_that_does_not_compile_stores_nothing(fresh_engine: AsyncEngine) -> None:
    service = PolicyService(fresh_engine)
    broken = policy(condition={"ref": "is-office"})  # valid schema, unknown named condition
    with pytest.raises(InvalidReleaseError) as info:
        await service.apply([Change(Kind.POLICY, "p-test", "create", broken)], actor="admin")
    assert info.value.issues[0].path == "policies.p-test.condition.ref"
    assert await count(fresh_engine, policies) == 0
    assert await count(fresh_engine, policy_releases) == 0


async def test_a_referenced_condition_cannot_be_deleted(fresh_engine: AsyncEngine) -> None:
    service = PolicyService(fresh_engine)
    await service.apply(
        [
            Change(Kind.CONDITION, "is-office", "create", condition()),
            Change(Kind.POLICY, "p-test", "create", policy(condition={"ref": "is-office"})),
        ],
        actor="admin",
    )
    with pytest.raises(StillReferencedError) as info:
        await service.apply([Change(Kind.CONDITION, "is-office", "delete", base_version=1)], actor="admin")
    assert info.value.by == ["p-test"]
    assert (await service.get(Kind.CONDITION, "is-office")).version == 1


async def test_rollback_reactivates_an_old_release_with_a_new_generation(fresh_engine: AsyncEngine) -> None:
    seen: list[tuple[CompiledRelease, int]] = []
    service = PolicyService(fresh_engine, lambda r, g: seen.append((r, g)))
    await service.apply([Change(Kind.POLICY, "p-test", "create", policy())], actor="admin")
    await service.apply(
        [Change(Kind.POLICY, "p-test", "update", policy(effect="deny"), base_version=1)], actor="admin"
    )
    rolled = await service.activate_release(1, actor="admin")
    assert rolled.state is not None
    assert (rolled.state.active_release_no, rolled.state.generation) == (1, 3)
    release, generation = seen[-1]
    assert (release.release_no, generation) == (1, 3)
    bag = {"action": "read", "resource.type": "document", "subject.department": "finance"}
    assert evaluate(release, bag).result is PolicyResult.PERMIT  # version 1 is a permit
    with pytest.raises(NotFoundError):
        await service.activate_release(99, actor="admin")


async def test_concurrent_updates_one_wins_the_other_gets_a_conflict(fresh_engine: AsyncEngine) -> None:
    service = PolicyService(fresh_engine)
    await service.apply([Change(Kind.POLICY, "p-test", "create", policy())], actor="admin")
    results = await asyncio.gather(
        service.apply(
            [Change(Kind.POLICY, "p-test", "update", policy(priority=1), base_version=1)], actor="a"
        ),
        service.apply(
            [Change(Kind.POLICY, "p-test", "update", policy(priority=2), base_version=1)], actor="b"
        ),
        return_exceptions=True,
    )
    assert sum(isinstance(r, VersionConflictError) for r in results) == 1
    assert len(await service.versions(Kind.POLICY, "p-test")) == 2
