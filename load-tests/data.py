"""Load-test data (Module 9, plan E1): a scratch database ``authz_load`` with the seed policies and a
generated PIP of 10,000 subjects (one managed laptop each) and 50,000 resources (40,000 documents, 10,000
expenses). Never the development database: the name must be a scratch name, created here.

Run: ``uv run python load-tests/data.py`` (owner URL from ``.env``). Prints the counts.
"""

import asyncio
import random
import sys
from datetime import UTC, datetime
from decimal import Decimal

from alembic import command
from sqlalchemy import insert, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from authz_pdp.adapters.postgres.tables import devices, resources, subjects
from authz_pdp.cli import _scratch_url
from authz_pdp.seed.loader import load_seed
from authz_pdp.settings import load_settings

DATABASE = "authz_load"
SUBJECTS = 10_000
DOCUMENTS = 40_000
EXPENSES = 10_000
DEPARTMENTS = ["finance", "sales", "engineering", "hr"]
LEVELS = ["LOW", "MEDIUM", "HIGH"]
BATCH = 5_000


def user(i: int) -> str:
    return f"u{i:05d}"


async def main() -> None:
    settings = load_settings()
    url = _scratch_url(settings, DATABASE)
    admin = create_async_engine(settings.owner_url(), isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        if await conn.scalar(text("SELECT 1 FROM pg_database WHERE datname = :d"), {"d": DATABASE}):
            print(f"{DATABASE} exists: drop it first to regenerate", file=sys.stderr)
            await admin.dispose()
            return
        await conn.exec_driver_sql(f'CREATE DATABASE "{DATABASE}"')
    await admin.dispose()
    from alembic.config import Config  # noqa: PLC0415

    config = Config(str(settings.alembic_ini))
    config.set_main_option("sqlalchemy.url", url)
    config.attributes["configure_logging"] = False
    await asyncio.to_thread(command.upgrade, config, "head")
    engine = create_async_engine(url)
    rnd = random.Random(9)  # noqa: S311 (test data, reproducible)
    now = datetime(2026, 11, 1, tzinfo=UTC)
    try:
        await load_seed(engine, settings.seed_dir)
        people = [
            {
                "id": user(i),
                "display_name": f"User {i}",
                "department_id": DEPARTMENTS[i % 4],
                "employment_type": "CONTRACTOR" if i % 25 == 0 else "EMPLOYEE",
                "employment_status": "ACTIVE",
                "clearance": LEVELS[i % 3],
                "mfa_enrolled": i % 10 != 0,
                "break_glass_eligible": False,
                "manager_id": user(i - i % 20) if i % 20 else None,
                "groups": ["employees", "finance-analysts"] if i % 7 == 0 else ["employees"],
            }
            for i in range(SUBJECTS)
        ]
        laptops = [
            {
                "id": f"dev-{user(i)}",
                "user_id": user(i),
                "managed": True,
                "label": "laptop",
                "registered_at": now,
            }
            for i in range(SUBJECTS)
        ]
        docs = []
        for i in range(DOCUMENTS):
            owner = rnd.randrange(SUBJECTS)
            docs.append(
                {
                    "id": f"doc-{i:05d}",
                    "type": "document",
                    "department_id": DEPARTMENTS[owner % 4],
                    "sensitivity": rnd.choice(["LOW", "MEDIUM", "MEDIUM", "HIGH"]),
                    "owner_id": user(owner),
                    "owner_manager_id": people[owner]["manager_id"],
                    "tags": [],
                    "amount": None,
                }
            )
        expenses = []
        for i in range(EXPENSES):
            owner = rnd.randrange(SUBJECTS)
            expenses.append(
                {
                    "id": f"exp-{i:05d}",
                    "type": "expense",
                    "department_id": DEPARTMENTS[owner % 4],
                    "sensitivity": "MEDIUM",
                    "owner_id": user(owner),
                    "owner_manager_id": people[owner]["manager_id"],
                    "tags": [],
                    "amount": Decimal(rnd.randrange(1000, 900000)) / 100,
                }
            )
        async with engine.begin() as conn:
            for table, rows in ((subjects, people), (devices, laptops), (resources, docs + expenses)):
                for start in range(0, len(rows), BATCH):
                    await conn.execute(insert(table), rows[start : start + BATCH])
        async with engine.connect() as conn:
            counts = {
                t: await conn.scalar(text(f"SELECT count(*) FROM {t}"))  # noqa: S608 (fixed table names)
                for t in ("subjects", "resources", "devices", "policies")
            }
        print(f"{make_url(url).database}: {counts}")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
