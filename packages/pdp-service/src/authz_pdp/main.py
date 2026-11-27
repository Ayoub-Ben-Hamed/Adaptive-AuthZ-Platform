"""Application factory: wiring, lifespan of the store clients, error handlers, OpenAPI document."""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

import structlog
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.model import AuthorizationRequest
from authz_pdp.adapters.postgres.engine import create_engine
from authz_pdp.api import authorize, health
from authz_pdp.api.body_limit import BodyLimitMiddleware
from authz_pdp.api.errors import install_error_handlers
from authz_pdp.application.decision_service import DecisionService, PlaceholderDecisionService
from authz_pdp.logs import configure_logging
from authz_pdp.seed.loader import load_seed
from authz_pdp.settings import Env, Settings

log = structlog.get_logger(__name__)

ALEMBIC_INI = Path(__file__).resolve().parents[2] / "alembic.ini"


def alembic_head() -> str | None:
    """The newest migration revision shipped with the code."""
    return ScriptDirectory.from_config(Config(str(ALEMBIC_INI))).get_current_head()


def _probes(engine: AsyncEngine, redis: Redis) -> dict[str, Callable[[], Any]]:
    head = alembic_head()

    async def postgres() -> bool:
        async with engine.connect() as conn:
            value: int = (await conn.execute(text("SELECT 1"))).scalar_one()
        return value == 1

    async def schema() -> bool:
        async with engine.connect() as conn:
            current = (
                await conn.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one_or_none()
        return current == head

    async def redis_ping() -> bool:
        return bool(await redis.ping())

    return {"postgres": postgres, "schema": schema, "redis": redis_ping}


def create_app(
    settings: Settings,
    *,
    decision_service: DecisionService | None = None,
    clock: Callable[[], datetime] = authorize.utc_now,
    engine: AsyncEngine | None = None,
) -> FastAPI:
    """Build the PDP. Tests pass their own service, clock or engine; nothing reads ``.env`` here."""
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db = engine or create_engine(settings)
        redis = Redis.from_url(
            settings.redis_url.get_secret_value(),
            socket_timeout=settings.store_timeout_seconds,
            socket_connect_timeout=settings.store_timeout_seconds,
        )
        app.state.engine = db
        app.state.redis = redis
        app.state.probes = _probes(db, redis)
        if settings.seed_on_startup:
            await load_seed(db, settings.seed_dir)
        log.info("pdp_started", env=settings.env.value)
        try:
            yield
        finally:
            await redis.aclose()
            if engine is None:
                await db.dispose()
            log.info("pdp_stopped")

    local = settings.env is Env.LOCAL
    app = FastAPI(
        title="Adaptive Authorization Platform PDP",
        version="0.1.0-module1",
        lifespan=lifespan,
        docs_url="/docs" if local else None,
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.decision_service = decision_service or PlaceholderDecisionService()
    app.state.clock = clock
    app.state.probes = {}
    install_error_handlers(app)
    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)
    app.include_router(authorize.router)
    app.include_router(health.router)
    app.openapi = lambda: _openapi(app)  # type: ignore[method-assign]
    return app


def _openapi(app: FastAPI) -> dict[str, Any]:
    """FastAPI's document plus the request schema, which the route reads from the raw body."""
    if app.openapi_schema:
        return app.openapi_schema
    doc = get_openapi(title=app.title, version=app.version, routes=app.routes)
    schemas = doc.setdefault("components", {}).setdefault("schemas", {})
    request_schema = AuthorizationRequest.model_json_schema(ref_template="#/components/schemas/{model}")
    schemas.update(request_schema.pop("$defs", {}))
    schemas["AuthorizationRequest"] = request_schema
    app.openapi_schema = doc
    return doc
