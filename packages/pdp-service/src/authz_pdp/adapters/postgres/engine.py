"""Async engine factory: asyncpg driver, bounded pool, server-side statement timeout."""

from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from authz_pdp.settings import Settings


def create_engine(settings: Settings, *, owner: bool = False) -> AsyncEngine:
    """Engine for the PDP. Timeouts keep a slow database from holding decisions (they then fail closed).
    ``owner`` connects as the schema owner (seed, retention), never used for serving requests."""
    timeout_ms = int(settings.store_timeout_seconds * 1000)
    return create_async_engine(
        settings.owner_url() if owner else settings.database_url.get_secret_value(),
        pool_size=settings.db_pool_size,
        max_overflow=0,
        pool_pre_ping=True,
        pool_timeout=settings.store_timeout_seconds,
        connect_args={
            "timeout": settings.store_timeout_seconds,
            "server_settings": {"statement_timeout": str(timeout_ms), "application_name": "authz-pdp"},
        },
    )
