"""The event API end to end on Postgres and Redis: applied, duplicate, late, Redis down then resend
(S-3-36, S-3-37, S-3-39, S-3-43)."""

import json
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.adapters.postgres.tables import auth_events
from authz_pdp.main import create_app
from authz_pdp.seed.loader import load_seed
from authz_pdp.settings import Env, Settings

from .conftest import PDP_DIR

NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)
KEY = "test-producer-key"
HEADERS = {"Content-Type": "application/json", "X-Api-Key": KEY}


def event(type_: str = "LOGIN_SUCCESS", at: datetime = NOW, **changes: Any) -> dict[str, Any]:
    return {
        "event_id": str(uuid.uuid4()),
        "type": type_,
        "user_id": "alice",
        "session_id": "s-alice",
        "ip": "198.51.100.10",
        "device_id": "dev-alice-laptop",
        "occurred_at": at.isoformat(),
        "source": "test",
    } | changes


@asynccontextmanager
async def client(engine: AsyncEngine, redis_url: str) -> AsyncIterator[httpx.AsyncClient]:
    settings = Settings(
        env=Env.TEST,
        database_url=engine.url.render_as_string(hide_password=False),  # type: ignore[arg-type]
        redis_url=redis_url,  # type: ignore[arg-type]
        event_producer_api_key=KEY,  # type: ignore[arg-type]
        store_timeout_seconds=0.5,
    )
    app = create_app(settings, engine=engine, clock=lambda: NOW)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as c:
            yield c


async def post(c: httpx.AsyncClient, body: dict[str, Any]) -> httpx.Response:
    return await c.post("/api/v1/events", content=json.dumps(body), headers=HEADERS)


async def status_of(engine: AsyncEngine, event_id: str) -> tuple[str, Any]:
    async with engine.connect() as conn:
        row = (
            await conn.execute(
                select(auth_events.c.status, auth_events.c.risk_after).where(
                    auth_events.c.event_id == uuid.UUID(event_id)
                )
            )
        ).one()
    return row.status, row.risk_after


async def flushed(redis_url: str) -> None:
    redis = Redis.from_url(redis_url)
    await redis.flushdb()
    await redis.aclose()


async def test_applied_duplicate_and_late(fresh_engine: AsyncEngine, redis_url: str) -> None:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with client(fresh_engine, redis_url) as c:
        login = event()
        first = await post(c, login)
        assert first.status_code == 202, first.text
        assert first.json() == {
            "event_id": login["event_id"],
            "status": "applied",
            "risk": {"score": 0, "level": "LOW", "rules": {}},
        }
        assert await status_of(fresh_engine, login["event_id"]) == (
            "applied",
            {"score": 0, "level": "LOW", "rules": {}},
        )

        again = await post(c, login)
        assert (again.status_code, again.json()["status"], again.json()["risk"]) == (200, "duplicate", None)

        failures = [event("LOGIN_FAILURE", NOW - timedelta(seconds=s)) for s in (3, 2, 1)]
        responses = [await post(c, f) for f in failures]
        assert responses[-1].json()["risk"] == {"score": 25, "level": "LOW", "rules": {"R1": 25}}

        late = event("LOGIN_FAILURE", NOW - timedelta(minutes=11))
        response = await post(c, late)
        assert (response.status_code, response.json()["status"]) == (202, "late")
        assert (await status_of(fresh_engine, late["event_id"]))[0] == "late"
        risk = (await post(c, event("TOKEN_REFRESH"))).json()["risk"]
        assert risk["rules"] == {"R1": 25}  # the late failure was not counted


async def test_s_3_43_forged_step_up_without_a_key_changes_nothing(
    fresh_engine: AsyncEngine, redis_url: str
) -> None:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with client(fresh_engine, redis_url) as c:
        await post(c, event())
        forged = event("STEP_UP_SUCCESS")
        response = await c.post(
            "/api/v1/events", content=json.dumps(forged), headers={"Content-Type": "application/json"}
        )
        assert response.status_code == 401
    async with fresh_engine.connect() as conn:
        count = (await conn.execute(select(func.count()).select_from(auth_events))).scalar_one()
    assert count == 1


async def test_s_3_39_redis_down_keeps_the_event_pending_and_a_resend_applies_it(
    fresh_engine: AsyncEngine, redis_url: str
) -> None:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    login = event()
    async with client(fresh_engine, "redis://127.0.0.1:1/0") as down:
        response = await post(down, login)
        assert (response.status_code, response.json()["code"]) == (503, "RISK_UNAVAILABLE")
    assert await status_of(fresh_engine, login["event_id"]) == ("pending", None)
    async with client(fresh_engine, redis_url) as up:
        response = await post(up, login)
        assert (response.status_code, response.json()["status"]) == (202, "applied")
    assert (await status_of(fresh_engine, login["event_id"]))[0] == "applied"
