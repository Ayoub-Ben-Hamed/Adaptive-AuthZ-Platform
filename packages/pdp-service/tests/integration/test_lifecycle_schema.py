"""Migration 0005: releases made before the lifecycle get a history, ``release_events`` is insert-only, and
the runtime role may update a run's progress but not what was asked (S-7-12 groundwork)."""

import asyncio
import uuid
from collections.abc import AsyncIterator

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from authz_core.policy.lifecycle import ReleaseEvent, ReleaseStatus, status

from .conftest import alembic_config, as_app


@pytest.fixture
async def at_0004(database_url: str) -> AsyncIterator[tuple[str, AsyncEngine]]:
    """A database of its own migrated to 0004 only."""
    name = f"t_{uuid.uuid4().hex[:12]}"
    admin = create_async_engine(database_url, isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = database_url.rsplit("/", 1)[0] + f"/{name}"
    await asyncio.to_thread(command.upgrade, alembic_config(url), "0004")
    db = create_async_engine(url)
    try:
        yield url, db
    finally:
        await db.dispose()
        async with admin.connect() as conn:
            await conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        await admin.dispose()


async def test_existing_releases_get_a_backfilled_history(at_0004: tuple[str, AsyncEngine]) -> None:
    url, db = at_0004
    async with db.begin() as conn:
        for by in ("seed", "admin", "admin"):
            await conn.execute(
                text(
                    "INSERT INTO policy_releases (policy_refs, condition_refs, content_hash, created_by) "
                    "VALUES ('{}', '{}', 'h', :by)"
                ),
                {"by": by},
            )
        await conn.execute(
            text(
                "INSERT INTO policy_state (id, active_release_no, generation, activated_by) "
                "VALUES (1, 2, 3, 'a')"
            )
        )
    await asyncio.to_thread(command.upgrade, alembic_config(url), "head")
    async with db.connect() as conn:
        rows = (
            await conn.execute(text("SELECT release_no, event FROM release_events ORDER BY event_id"))
        ).all()
    assert [tuple(r) for r in rows] == [(1, "seeded"), (2, "activated"), (3, "activated")]
    # Release 2 was rolled back to before 0005 existed: the pointer, not the history, says it is active.
    assert [status([ReleaseEvent(e)], active=n == 2) for n, e in rows] == [
        ReleaseStatus.SUPERSEDED,
        ReleaseStatus.ACTIVE,
        ReleaseStatus.SUPERSEDED,
    ]


async def test_release_events_are_insert_only_and_runs_keep_their_question(
    fresh_engine: AsyncEngine, app_role: str
) -> None:
    async with fresh_engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO policy_releases (policy_refs, condition_refs, content_hash, created_by) "
                "VALUES ('{}', '{}', 'h', 'admin')"
            )
        )
        await conn.execute(
            text("INSERT INTO release_events (release_no, event, actor) VALUES (1, 'created', 'a')")
        )
    for statement in (
        "UPDATE release_events SET actor = 'b'",
        "DELETE FROM release_events",
        "TRUNCATE release_events",
    ):
        with pytest.raises(DBAPIError, match="append-only"):
            async with fresh_engine.begin() as conn:
                await conn.execute(text(statement))
    owner_url = fresh_engine.url.render_as_string(hide_password=False)
    runtime = create_async_engine(as_app(owner_url))
    run = uuid.uuid4()
    try:
        async with runtime.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO simulation_runs "
                    "(run_id, kind, status, candidate_release_no, params, created_by) "
                    "VALUES (:id, 'replay', 'queued', 1, '{}', 'admin')"
                ),
                {"id": run},
            )
            await conn.execute(
                text("UPDATE simulation_runs SET status = 'running' WHERE run_id = :id"), {"id": run}
            )
            await conn.execute(
                text("INSERT INTO release_events (release_no, event, actor) VALUES (1, 'approved', 'a')")
            )
        with pytest.raises(DBAPIError, match="permission denied"):
            async with runtime.begin() as conn:
                await conn.execute(text("UPDATE simulation_runs SET params = '{\"x\": 1}'"))
        with pytest.raises(DBAPIError, match="violates check constraint"):
            async with runtime.begin() as conn:
                await conn.execute(
                    text("INSERT INTO release_events (release_no, event, actor) VALUES (1, 'merged', 'a')")
                )
    finally:
        await runtime.dispose()
