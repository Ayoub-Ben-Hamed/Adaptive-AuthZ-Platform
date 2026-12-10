"""Application factory: wiring, lifespan of the store clients, error handlers, OpenAPI document."""

import asyncio
import contextlib
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any

import structlog
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from fastapi.staticfiles import StaticFiles
from redis.asyncio import Redis
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.model import AuthEvent, AuthorizationRequest
from authz_core.policy.model import NamedCondition, Policy
from authz_pdp.adapters.ipintel import load_ip_table
from authz_pdp.adapters.kv import RedisKv
from authz_pdp.adapters.postgres.audit import AuditWriter, PostgresAuditSink
from authz_pdp.adapters.postgres.engine import create_engine
from authz_pdp.adapters.postgres.repositories import (
    PostgresDeviceRegistry,
    PostgresEventHistory,
    PostgresResourceSource,
    PostgresSubjectSource,
)
from authz_pdp.adapters.redis.risk_store import RedisRiskStateStore
from authz_pdp.api import admin, authorize, events, health, risk
from authz_pdp.api import audit as audit_api
from authz_pdp.api import metrics as metrics_api
from authz_pdp.api import policy_sim as policy_sim_api
from authz_pdp.api.body_limit import BodyLimitMiddleware
from authz_pdp.api.errors import install_error_handlers
from authz_pdp.application.caches import Caches, RateLimiter
from authz_pdp.application.decision_service import DecisionService, PdpDecisionService
from authz_pdp.application.event_ingestion import EventIngestion
from authz_pdp.application.policy_runtime import PolicyRuntime
from authz_pdp.application.policy_service import PolicyService
from authz_pdp.application.risk_service import RiskService
from authz_pdp.audit.partitions import maintain
from authz_pdp.dashboard import routes as dashboard_routes
from authz_pdp.dashboard import simulator as simulator_pages
from authz_pdp.logs import configure_logging
from authz_pdp.metrics import Metrics, watch_loop_lag
from authz_pdp.policy_sim.ports import AuditReader, LiveRisk, PipReader, ReleaseReader
from authz_pdp.policy_sim.runs import SimulationRuns
from authz_pdp.policy_sim.service import PolicySimulator
from authz_pdp.resilience import CircuitBreaker, State, guarded
from authz_pdp.security.pep import parse_pep_keys
from authz_pdp.seed.loader import load_seed, read_seed
from authz_pdp.settings import Env, Settings
from authz_pdp.simulator.scenarios import Scenario, load_scenarios

log = structlog.get_logger(__name__)


AUDIT_DEGRADED_FILL = 0.8


def alembic_head(alembic_ini: Path) -> str | None:
    """The newest migration revision shipped with the code."""
    return ScriptDirectory.from_config(Config(str(alembic_ini))).get_current_head()


def _probes(
    engine: AsyncEngine, redis: Redis, runtime: PolicyRuntime, alembic_ini: Path, audit: AuditWriter
) -> dict[str, Callable[[], Any]]:
    head = alembic_head(alembic_ini)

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

    async def policies() -> bool:
        # DOWN only until a release was loaded once; a later reload failure keeps the old release (UP).
        return runtime.release is not None

    async def audit_queue() -> bool | str:
        # DEGRADED above 80 % of the queue: decisions still answer, but the next ones may have to wait for
        # their write or be denied (plan A4). The last batch failing is visible here before that.
        if audit.fill() > AUDIT_DEGRADED_FILL or audit.stats.last_error is not None:
            return "DEGRADED"
        return True

    return {
        "postgres": postgres,
        "schema": schema,
        "redis": redis_ping,
        "policies": policies,
        "audit": audit_queue,
    }


async def _stop(simulator: PolicySimulator, *tasks: asyncio.Task[Any]) -> None:
    """Cancel the background work that has no state to flush (a cancelled replay is failed at restart)."""
    await simulator.cancel()
    for task in tasks:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def _fail_interrupted_runs(app: FastAPI) -> None:
    """A replay that was running when the last process stopped can never finish (S-7-18). With Postgres
    down the PDP still starts (it denies, S-1-30); the runs are marked at the next start."""
    try:
        interrupted = await app.state.simulation_runs.fail_interrupted()
    except (SQLAlchemyError, OSError) as exc:
        log.warning("simulation_runs_not_checked", error=type(exc).__name__)
        return
    if interrupted:
        log.warning("simulation_runs_interrupted", runs=interrupted)


def _breakers(settings: Settings) -> tuple[CircuitBreaker, CircuitBreaker]:
    """One breaker per store; each raises the error type its store's fail-closed paths already catch."""
    failures, seconds = settings.breaker_failures, settings.breaker_open_seconds
    return (
        CircuitBreaker(
            "redis",
            failures=failures,
            open_seconds=seconds,
            counted=(RedisError, OSError, TimeoutError),
            raises=RedisConnectionError,
        ),
        CircuitBreaker(
            "postgres",
            failures=failures,
            open_seconds=seconds,
            counted=(SQLAlchemyError, OSError, TimeoutError),
            raises=ConnectionError,
        ),
    )


def _is_open(breaker: CircuitBreaker) -> float:
    """1.0 while a breaker is not closed (the breaker gauge)."""
    return float(breaker.state is not State.CLOSED)


def _breaker_probe(*breakers: CircuitBreaker) -> Callable[[], Any]:
    async def probe() -> bool | str:
        # An open breaker means decisions run degraded or denied for up to breaker_open_seconds.
        return "DEGRADED" if any(b.state is not State.CLOSED for b in breakers) else True

    return probe


def _wire(app: FastAPI, settings: Settings, db: AsyncEngine, redis: Redis) -> PolicyService:
    """Build the services that need the store clients and put them on ``app.state``."""
    runtime: PolicyRuntime = app.state.policy_runtime
    service = PolicyService(db, on_activate=runtime.swap)
    redis_breaker, pg_breaker = _breakers(settings)
    app.state.breakers = (redis_breaker, pg_breaker)
    subjects = guarded(PostgresSubjectSource(db), pg_breaker)
    devices = guarded(PostgresDeviceRegistry(db), pg_breaker)
    risk_service = RiskService(
        guarded(RedisRiskStateStore(redis), redis_breaker),
        subjects,
        devices,
        app.state.ip_table,
        thresholds=settings.risk_thresholds(),
    )
    app.state.engine = db
    app.state.redis = redis
    app.state.policy_service = service
    app.state.pip = (subjects, guarded(PostgresResourceSource(db), pg_breaker), devices)
    app.state.risk_service = risk_service
    app.state.event_history = PostgresEventHistory(db)
    app.state.event_ingestion = EventIngestion(app.state.event_history, risk_service)
    kv = guarded(RedisKv(redis), redis_breaker)
    caches = Caches(kv)
    app.state.caches = caches
    app.state.rate_limiter = RateLimiter(kv, settings.rate_limit_per_minute)
    app.state.event_rate_limiter = RateLimiter(kv, settings.event_rate_limit_per_minute)
    metrics: Metrics = app.state.metrics
    app.state.audit = AuditWriter(
        guarded(PostgresAuditSink(db), pg_breaker),
        clock=app.state.clock,
        queue_size=settings.audit_queue_size,
        observe=metrics.audit_batch,
    )
    audit: AuditWriter = app.state.audit
    metrics.watch(
        audit_pending=lambda: audit.pending,
        audit_lost=lambda: audit.stats.lost,
        breakers_open={b.name: partial(_is_open, b) for b in (redis_breaker, pg_breaker)},
    )
    app.state.probes = _probes(db, redis, runtime, settings.alembic_ini, app.state.audit) | {
        "breakers": _breaker_probe(redis_breaker, pg_breaker)
    }
    app.state.simulation_runs = SimulationRuns(db, app.state.clock)
    app.state.policy_simulator = PolicySimulator(
        releases=ReleaseReader(db),
        pip=PipReader(db),
        risk=LiveRisk(risk_service.store.session_facts, risk_service.assess_session),
        audit=AuditReader(db),
        runs=app.state.simulation_runs,
        ips=app.state.ip_table,
        thresholds=settings.risk_thresholds(),
        clock=app.state.clock,
        scenarios=settings.policy_scenarios,
    )
    if app.state.decision_service is None:
        app.state.decision_service = PdpDecisionService(
            subjects=subjects,
            resources=app.state.pip[1],
            devices=devices,
            risk=risk_service,
            runtime=runtime,
            caches=caches,
            audit=app.state.audit,
            ips=app.state.ip_table,
            clock=app.state.clock,
            deadline_ms=settings.decision_deadline_ms,
            observe=app.state.metrics.decision,
        )
    return service


def _init_state(
    app: FastAPI, settings: Settings, decision_service: DecisionService | None, clock: Callable[[], datetime]
) -> None:
    """What the app needs before the lifespan: settings, keys, clock, files read once."""
    app.state.settings = settings
    # None until the lifespan builds the real service; tests may inject their own.
    app.state.decision_service = decision_service
    app.state.pep_keys = parse_pep_keys(settings.pep_api_keys)
    app.state.clock = clock
    app.state.metrics = Metrics()
    app.state.probes = {}
    app.state.policy_runtime = PolicyRuntime()
    app.state.ip_table = load_ip_table(settings.seed_dir / "ip-intel.json")
    app.state.seed_data = read_seed(settings.seed_dir)
    app.state.scenarios = load_scenarios(settings.seed_dir / "scenarios")


def _warn_closed_apis(app: FastAPI, settings: Settings) -> None:
    """An API without its credentials refuses everyone; say so once at startup."""
    if not app.state.pep_keys:
        log.warning("decision_api_closed", reason="AUTHZ_PEP_API_KEYS not set: every PEP gets 401")
    if settings.event_producer_api_key is None:
        log.warning("event_api_disabled", reason="AUTHZ_EVENT_PRODUCER_API_KEY not set")
    if settings.admin_password is None:
        log.warning("admin_api_disabled", reason="AUTHZ_ADMIN_USER or AUTHZ_ADMIN_PASSWORD not set")


ROUTERS = (
    authorize.router,
    admin.router,
    policy_sim_api.router,
    events.router,
    risk.router,
    health.router,
    metrics_api.router,
    audit_api.router,
    dashboard_routes.router,
    simulator_pages.router,
)
"""Every router of the PDP, in registration order."""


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
        # Redis is on every decision: it must fail fast, well inside the decision deadline, so an outage
        # reaches the RISK_UNAVAILABLE degraded mode instead of DECISION_TIMEOUT. No client-side retries.
        redis = Redis.from_url(
            settings.redis_url.get_secret_value(),
            socket_timeout=settings.redis_timeout_seconds,
            socket_connect_timeout=settings.redis_timeout_seconds,
            retry=Retry(NoBackoff(), retries=0),
        )
        runtime: PolicyRuntime = app.state.policy_runtime
        service = _wire(app, settings, db, redis)
        if settings.seed_on_startup:
            # Seeding writes subjects, resources and policies: the owner's job, not the runtime role's.
            owner = engine if engine is not None else create_engine(settings, owner=True)
            try:
                await load_seed(owner, settings.seed_dir)
            finally:
                if owner is not engine:
                    await owner.dispose()
            await app.state.caches.bump_epoch()
        await runtime.refresh(service)
        await _fail_interrupted_runs(app)
        reloader = asyncio.create_task(runtime.run(service, settings.policy_reload_seconds))
        audit: AuditWriter = app.state.audit
        audit_task = asyncio.create_task(audit.run())
        lag = asyncio.create_task(watch_loop_lag(app.state.metrics))
        partitions = asyncio.create_task(maintain(db, months_ahead=settings.audit_partitions_ahead))
        _warn_closed_apis(app, settings)
        log.info("pdp_started", env=settings.env.value)
        try:
            yield
        finally:
            await _stop(app.state.policy_simulator, reloader, partitions, lag)
            await audit.stop(audit_task)
            await redis.aclose()
            if engine is None:
                await db.dispose()
            log.info("pdp_stopped")

    local = settings.env is Env.LOCAL
    app = FastAPI(
        title="Adaptive Authorization Platform PDP",
        version="0.4.0-module4",
        lifespan=lifespan,
        docs_url="/docs" if local else None,
        redoc_url=None,
    )
    _init_state(app, settings, decision_service, clock)
    install_error_handlers(app)
    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)
    for router in ROUTERS:
        app.include_router(router)
    # CSS, the chart script and the vendored Chart.js only: no data, so no login needed to fetch them.
    app.mount(
        "/dashboard/static", StaticFiles(directory=dashboard_routes.STATIC_DIR), name="dashboard-static"
    )
    app.openapi = lambda: _openapi(app)  # type: ignore[method-assign]
    return app


def _openapi(app: FastAPI) -> dict[str, Any]:
    """FastAPI's document plus the schemas of the bodies the routes read from the raw request."""
    if app.openapi_schema:
        return app.openapi_schema
    doc = get_openapi(title=app.title, version=app.version, routes=app.routes)
    schemas = doc.setdefault("components", {}).setdefault("schemas", {})
    # Bodies read from the raw request (ADR-030) are not known to FastAPI: add their schemas here.
    for model in (AuthorizationRequest, Policy, NamedCondition, admin.EvaluateIn, AuthEvent, Scenario):
        schema = model.model_json_schema(ref_template="#/components/schemas/{model}")
        schemas.update(schema.pop("$defs", {}))
        schemas[model.__name__] = schema
    doc["components"]["securitySchemes"] = {
        "adminBasic": {"type": "http", "scheme": "basic"},
        "readerBasic": {"type": "http", "scheme": "basic", "description": "Auditor or admin"},
        "producerKey": {"type": "apiKey", "in": "header", "name": "X-Api-Key"},
        "pepKey": {"type": "apiKey", "in": "header", "name": "X-Api-Key", "description": "One key per PEP"},
    }
    for path, operations in doc["paths"].items():
        if path.startswith("/api/v1/admin"):
            for operation in operations.values():
                operation["security"] = [{"adminBasic": []}]
        if path.startswith("/api/v1/audit"):
            for operation in operations.values():
                operation["security"] = [{"readerBasic": []}]
        if path == "/api/v1/events":
            for operation in operations.values():
                operation["security"] = [{"producerKey": []}]
        if path == "/api/v1/authorize":
            for operation in operations.values():
                operation["security"] = [{"pepKey": []}]
    app.openapi_schema = doc
    return doc


def app_from_environment() -> FastAPI:
    """App factory for ``authz-pdp serve --workers N``: settings from the environment and ``.env``."""
    from authz_pdp.settings import load_settings  # noqa: PLC0415

    return create_app(load_settings())
