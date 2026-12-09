"""T-06 policy tampering, database layer: since migration 0006 the owner itself cannot UPDATE, DELETE or
TRUNCATE policy versions, named conditions or releases (the runtime role never could, S-6-03). The active
pointer keeps its single UPDATE. Only a superuser who switches triggers off can edit history (residual)."""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.seed.loader import load_seed

from .conftest import PDP_DIR


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE policies SET definition = '{}'",
        "DELETE FROM policies",
        "TRUNCATE policies CASCADE",
        "UPDATE named_conditions SET deleted = true",
        "DELETE FROM named_conditions",
        "UPDATE policy_releases SET notes = 'rewritten'",
        "DELETE FROM policy_releases WHERE release_no = 1",
    ],
)
async def test_t06_the_owner_cannot_rewrite_policy_history(fresh_engine: AsyncEngine, statement: str) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    with pytest.raises(DBAPIError, match="append-only"):
        async with fresh_engine.begin() as conn:
            await conn.execute(text(statement))


async def test_the_active_pointer_still_moves(fresh_engine: AsyncEngine) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with fresh_engine.begin() as conn:
        moved = await conn.execute(text("UPDATE policy_state SET generation = generation + 1"))
        assert moved.rowcount == 1


async def test_the_triggers_are_the_mitigation(database_url: str) -> None:
    """Sabotage check in the suite: at revision 0005 (no triggers) the owner's UPDATE succeeds; at 0006 it
    is refused. If migration 0006 stopped creating the triggers, the first test of this file would fail."""
    import asyncio  # noqa: PLC0415
    import uuid  # noqa: PLC0415

    from alembic import command  # noqa: PLC0415
    from sqlalchemy.ext.asyncio import create_async_engine  # noqa: PLC0415

    from .conftest import alembic_config  # noqa: PLC0415

    name = f"t_{uuid.uuid4().hex[:12]}"
    admin = create_async_engine(database_url, isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = database_url.rsplit("/", 1)[0] + f"/{name}"
    db = create_async_engine(url)
    try:
        await asyncio.to_thread(command.upgrade, alembic_config(url), "0005")
        await load_seed(db, PDP_DIR / "seed")
        async with db.begin() as conn:
            changed = await conn.execute(
                text("UPDATE policy_releases SET notes = 'rewritten' WHERE release_no = 1")
            )
            assert changed.rowcount == 1  # without the triggers, history can be rewritten
        await asyncio.to_thread(command.upgrade, alembic_config(url), "0006")
        with pytest.raises(DBAPIError, match="append-only"):
            async with db.begin() as conn:
                await conn.execute(text("UPDATE policy_releases SET notes = 'again' WHERE release_no = 1"))
    finally:
        await db.dispose()
        async with admin.connect() as conn:
            await conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        await admin.dispose()
