"""Migrations, seed loading, repositories and index plans against a real Postgres (S-1-15 to S-1-19)."""

import uuid
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.model import AuthEvent, AuthEventType, ResourceType, Sensitivity
from authz_pdp.adapters.postgres.repositories import (
    PostgresDeviceRegistry,
    PostgresEventHistory,
    PostgresResourceSource,
    PostgresSubjectSource,
)
from authz_pdp.adapters.postgres.tables import devices, resources, subjects
from authz_pdp.seed.loader import load_seed

from .conftest import PDP_DIR, alembic_config

SEED = PDP_DIR / "seed"


@pytest.fixture(scope="module")
async def seeded(engine: AsyncEngine) -> AsyncEngine:
    await load_seed(engine, SEED)
    return engine


def test_migration_matches_the_table_definitions(migrated: str) -> None:
    """``alembic check`` fails if tables.py and the migrations disagree."""
    command.check(alembic_config(migrated))


async def test_s_1_15_seed_is_idempotent(seeded: AsyncEngine) -> None:
    async def counts() -> tuple[int, int, int]:
        async with seeded.connect() as conn:
            return (
                (await conn.execute(select(func.count()).select_from(subjects))).scalar_one(),
                (await conn.execute(select(func.count()).select_from(resources))).scalar_one(),
                (await conn.execute(select(func.count()).select_from(devices))).scalar_one(),
            )

    before = await counts()
    await load_seed(seeded, SEED)
    assert await counts() == before == (8, 11, 9)


async def test_s_1_16_manager_is_denormalized_onto_resources(seeded: AsyncEngine) -> None:
    source = PostgresResourceSource(seeded)
    expense = await source.get(ResourceType.EXPENSE, "exp-1001")
    assert expense is not None
    assert expense.owner_manager_id == "bob"
    assert expense.amount is not None
    assert str(expense.amount) == "300.00"


async def test_subject_round_trip(seeded: AsyncEngine) -> None:
    alice = await PostgresSubjectSource(seeded).get("alice")
    assert alice is not None
    assert alice.groups == frozenset({"employees", "finance-analysts"})
    assert alice.clearance is Sensitivity.MEDIUM
    assert alice.working_hours is not None
    assert alice.working_hours.tz == "Europe/Paris"
    assert await PostgresSubjectSource(seeded).get("mallory") is None


async def test_resource_type_is_part_of_the_lookup(seeded: AsyncEngine) -> None:
    source = PostgresResourceSource(seeded)
    assert await source.get(ResourceType.DOCUMENT, "fin-042") is not None
    assert await source.get(ResourceType.EXPENSE, "fin-042") is None


async def test_s_1_19_device_belongs_to_its_user(seeded: AsyncEngine) -> None:
    laptop = await PostgresDeviceRegistry(seeded).get("dev-bob-laptop")
    assert laptop is not None
    assert (laptop.user_id, laptop.managed) == ("bob", True)


async def test_constraints_reject_bad_rows(seeded: AsyncEngine) -> None:
    async with seeded.connect() as conn:
        with pytest.raises(IntegrityError):
            await conn.execute(text("UPDATE resources SET amount = NULL WHERE id = 'exp-1001'"))
        await conn.rollback()
        with pytest.raises(IntegrityError):
            await conn.execute(text("UPDATE subjects SET clearance = 'TOP' WHERE id = 'alice'"))
        await conn.rollback()
        with pytest.raises(IntegrityError):
            await conn.execute(text("UPDATE subjects SET manager_id = 'alice' WHERE id = 'alice'"))
        await conn.rollback()


async def test_event_history_is_insert_once_and_ordered_by_event_time(seeded: AsyncEngine) -> None:
    history = PostgresEventHistory(seeded)
    base = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)
    events = [
        AuthEvent(
            event_id=uuid.uuid4(),
            type=AuthEventType.LOGIN_FAILURE,
            user_id="grace",
            session_id="s-1",
            ip=IPv4Address("203.0.113.10"),
            occurred_at=base + timedelta(minutes=i),
            source="test",
        )
        for i in range(3)
    ]
    for event in events:
        assert await history.insert(event, received_at=base + timedelta(hours=1), status="pending")
    assert not await history.insert(events[0], received_at=base, status="pending")
    latest = await history.latest_for_user("grace")
    assert [e.event_id for e in latest] == [e.event_id for e in reversed(events)]
    assert latest[0].ip == IPv4Address("203.0.113.10")


QUERIES = [
    ("SELECT * FROM subjects WHERE groups @> ARRAY['finance-directors']", "ix_subjects_groups"),
    ("SELECT * FROM subjects WHERE manager_id = 'bob'", "ix_subjects_manager_id"),
    (
        "SELECT * FROM resources WHERE type = 'document' AND department_id = 'finance'",
        "ix_resources_type_department_id",
    ),
    ("SELECT * FROM resources WHERE owner_id = 'alice'", "ix_resources_owner_id"),
    ("SELECT * FROM devices WHERE user_id = 'alice'", "ix_devices_user_id"),
    (
        "SELECT * FROM auth_events WHERE user_id = 'grace' ORDER BY occurred_at DESC LIMIT 20",
        "ix_auth_events_user_id_occurred_at",
    ),
    ("DELETE FROM auth_events WHERE received_at < now() - interval '30 days'", "ix_auth_events_received_at"),
]


@pytest.mark.parametrize(("query", "index"), QUERIES)
async def test_each_query_can_use_its_index(seeded: AsyncEngine, query: str, index: str) -> None:
    # With a few rows a sequential scan is cheaper, so the planner would ignore every index.
    # Disabling sequential scans asks "can this index serve this query?", which is what we design for.
    async with seeded.connect() as conn:
        await conn.execute(text("SET LOCAL enable_seqscan = off"))
        plan = "\n".join(row[0] for row in await conn.execute(text(f"EXPLAIN {query}")))
        await conn.rollback()
    assert index in plan, plan


def test_downgrade_and_upgrade_again(migrated: str, tmp_path: Path) -> None:
    config = alembic_config(migrated)
    command.downgrade(config, "base")
    command.upgrade(config, "head")
