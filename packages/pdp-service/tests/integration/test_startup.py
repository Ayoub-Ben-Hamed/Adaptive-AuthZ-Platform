"""The real lifespan against real stores: readiness, seed on startup, and fail closed with Postgres down."""

from datetime import UTC, datetime

import httpx

from authz_core.model import AUTHORIZE_EXAMPLE
from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings

from .conftest import PDP_DIR

PEP_KEY = "startup-pep-key-0123456789"


def settings(database_url: str, redis_url: str, **changes: object) -> Settings:
    values: dict[str, object] = {
        "env": Env.TEST,
        "database_url": database_url,
        "redis_url": redis_url,
        "store_timeout_seconds": 1.0,
        "seed_dir": PDP_DIR / "seed",
        "pep_api_keys": f"demo-app:{PEP_KEY}",
    }
    return Settings(**(values | changes))  # type: ignore[arg-type]


async def test_app_starts_seeds_and_is_ready(migrated: str, redis_url: str, app_role: str) -> None:
    # Served as the runtime role; the seed runs as the owner (the runtime role cannot write subjects).
    app = create_app(settings(app_role, redis_url, seed_on_startup=True, owner_database_url=migrated))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
            ready = await client.get("/health/ready")
            assert ready.status_code == 200, ready.text
            assert ready.json()["components"] == {
                "postgres": "UP",
                "schema": "UP",
                "redis": "UP",
                "policies": "UP",
                "audit": "UP",
                "breakers": "UP",
            }
            assert (await client.get("/health/live")).json() == {"status": "UP"}


async def test_s_1_30_postgres_down_is_not_ready_and_still_denies(redis_url: str) -> None:
    unreachable = "postgresql+asyncpg://authz:x@127.0.0.1:1/authz"
    # A refused connection on Windows takes about 2 s, longer than the 250 ms deadline (which would answer
    # DECISION_TIMEOUT); a 5 s deadline lets the 1 s store timeout surface as ATTRIBUTES_UNAVAILABLE.
    app = create_app(
        settings(unreachable, redis_url, decision_deadline_ms=5000),
        clock=lambda: datetime(2026, 11, 23, 9, tzinfo=UTC),
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
            ready = await client.get("/health/ready")
            assert ready.status_code == 503
            assert ready.json()["components"]["postgres"] == "DOWN"
            decision = await client.post(
                "/api/v1/authorize", json=AUTHORIZE_EXAMPLE, headers={"X-Api-Key": PEP_KEY}
            )
            assert decision.status_code == 200
            assert (decision.json()["decision"], decision.json()["reasons"]) == (
                "DENY",
                ["ATTRIBUTES_UNAVAILABLE"],
            )
