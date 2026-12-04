"""Alembic environment: async engine on asyncpg, same driver as the PDP."""

import asyncio
import re
from logging.config import fileConfig

from alembic import context
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from authz_pdp.adapters.postgres.tables import metadata
from authz_pdp.settings import load_settings

config = context.config
if config.config_file_name is not None and config.attributes.get("configure_logging", True):
    fileConfig(config.config_file_name)


def _url() -> str:
    url = config.get_main_option("sqlalchemy.url")
    return url if url else load_settings().owner_url()


_NOT_IN_METADATA = re.compile(r"^decision_audit(_detail)?_(y\d{4}m\d{2}|default)$|^decision_audit_m4$")
"""Monthly partitions (created at runtime) and the read-only Module 4 audit table are not in tables.py."""


def _include_name(name: str | None, type_: str, _parent: object) -> bool:
    return not (type_ == "table" and name is not None and _NOT_IN_METADATA.match(name))


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection, target_metadata=metadata, compare_type=True, include_name=_include_name
    )
    with context.begin_transaction():
        context.run_migrations()


async def _run_async() -> None:
    engine = create_async_engine(_url())
    async with engine.connect() as connection:
        await connection.run_sync(_run)
    await engine.dispose()


if context.is_offline_mode():
    context.configure(url=_url(), target_metadata=metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    asyncio.run(_run_async())
