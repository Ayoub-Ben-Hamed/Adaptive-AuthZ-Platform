"""Testcontainers fixtures: one Postgres and one Redis for the whole session, schema at Alembic head."""

import asyncio
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from testcontainers.community.postgres import PostgresContainer
from testcontainers.community.redis import RedisContainer

from authz_pdp.adapters.postgres.roles import ensure_runtime_login

PDP_DIR = Path(__file__).resolve().parents[2]
REDIS_PASSWORD = "test-redis-password"
APP_USER, APP_PASSWORD = "authz_app", "test-app-password"


def as_app(url: str) -> str:
    """The same database as the runtime login (member of ``authz_runtime``), as the PDP connects."""
    return make_url(url).set(username=APP_USER, password=APP_PASSWORD).render_as_string(hide_password=False)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Every test in this folder needs Docker."""
    for item in items:
        if "integration" in item.path.parts:
            item.add_marker(pytest.mark.integration)


@pytest.fixture(scope="session")
def postgres() -> Iterator[PostgresContainer]:
    with PostgresContainer("postgres:18.7", username="authz", password="test-password", dbname="authz") as pg:
        yield pg


@pytest.fixture(scope="session")
def database_url(postgres: PostgresContainer) -> str:
    host = postgres.get_container_host_ip()
    port = postgres.get_exposed_port(5432)
    return f"postgresql+asyncpg://authz:test-password@{host}:{port}/authz"


@pytest.fixture(scope="session")
def redis_url() -> Iterator[str]:
    with RedisContainer("redis:8.10.3", password=REDIS_PASSWORD) as redis:
        host = redis.get_container_host_ip()
        port = redis.get_exposed_port(6379)
        yield f"redis://:{REDIS_PASSWORD}@{host}:{port}/0"


def alembic_config(database_url: str) -> Config:
    """Alembic config pointing at the test database (env.py prefers this URL over settings)."""
    config = Config(str(PDP_DIR / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", database_url)
    config.attributes["configure_logging"] = False
    return config


@pytest.fixture(scope="session")
def migrated(database_url: str) -> str:
    """Apply every migration once (synchronous: env.py runs its own event loop)."""
    command.upgrade(alembic_config(database_url), "head")
    return database_url


@pytest.fixture(scope="session")
async def engine(migrated: str) -> AsyncIterator[AsyncEngine]:
    db = create_async_engine(migrated)
    yield db
    await db.dispose()


@asynccontextmanager
async def own_database(database_url: str) -> AsyncIterator[AsyncEngine]:
    """An empty database at the Alembic head (owner engine), dropped afterwards."""
    name = f"t_{uuid.uuid4().hex[:12]}"
    admin = create_async_engine(database_url, isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = database_url.rsplit("/", 1)[0] + f"/{name}"
    await asyncio.to_thread(command.upgrade, alembic_config(url), "head")
    db = create_async_engine(url)
    try:
        yield db
    finally:
        await db.dispose()
        async with admin.connect() as conn:
            await conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        await admin.dispose()


@pytest.fixture
async def fresh_engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    """An empty database of its own at the Alembic head, for tests that change shared state (policies)."""
    async with own_database(database_url) as db:
        yield db


@pytest.fixture(scope="session")
async def app_role(migrated: str) -> str:
    """Create the runtime login once (roles are cluster-wide); returns its URL to the shared database.
    Databases made by ``fresh_engine`` get the same grants from migration 0004."""
    await ensure_runtime_login(migrated, as_app(migrated))
    return as_app(migrated)
