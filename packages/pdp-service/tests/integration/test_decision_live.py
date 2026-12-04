"""The decision path on real Postgres and Redis through the real lifespan: events in, decisions out,
audit rows, cache hits, and Redis down (Postgres down is covered without Docker)."""

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from authz_pdp.adapters.postgres.tables import decision_audit, decision_audit_detail
from authz_pdp.main import create_app
from authz_pdp.seed.loader import load_seed
from authz_pdp.settings import Env, Settings

from .conftest import PDP_DIR, as_app

NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)
PEP = "integration-pep-key-0123456789"
PRODUCER = "integration-producer-key"


@asynccontextmanager
async def pdp(
    engine: AsyncEngine, redis_url: str, deadline_ms: int = 2000
) -> AsyncIterator[httpx.AsyncClient]:
    owner_url = engine.url.render_as_string(hide_password=False)
    runtime = create_async_engine(as_app(owner_url))  # the PDP serves as the runtime role, like production
    settings = Settings(
        env=Env.TEST,
        database_url=as_app(owner_url),  # type: ignore[arg-type]
        owner_database_url=owner_url,  # type: ignore[arg-type]
        redis_url=redis_url,  # type: ignore[arg-type]
        pep_api_keys=f"demo-app:{PEP}",  # type: ignore[arg-type]
        event_producer_api_key=PRODUCER,  # type: ignore[arg-type]
        store_timeout_seconds=0.5,
        decision_deadline_ms=deadline_ms,
    )
    app = create_app(settings, engine=runtime, clock=lambda: NOW)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
                yield client
    finally:
        await runtime.dispose()


async def login(client: httpx.AsyncClient, user: str, device: str) -> None:
    event = {
        "event_id": str(uuid.uuid4()),
        "type": "LOGIN_SUCCESS",
        "user_id": user,
        "session_id": f"s-{user}",
        "ip": "198.51.100.10",
        "device_id": device,
        "occurred_at": (NOW - timedelta(minutes=10)).isoformat(),
        "source": "test",
    }
    response = await client.post(
        "/api/v1/events",
        content=json.dumps(event),
        headers={"Content-Type": "application/json", "X-Api-Key": PRODUCER},
    )
    assert response.status_code == 202, response.text


def body(user: str, rtype: str, rid: str, action: str, **context: Any) -> dict[str, Any]:
    ctx = {
        "ip": "198.51.100.10",
        "session_id": f"s-{user}",
        "device_id": f"dev-{user}-laptop",
        "acr": "pwd",
        "auth_time": (NOW - timedelta(minutes=5)).isoformat(),
        "channel": "web",
    } | context
    return {"subject": {"id": user}, "resource": {"type": rtype, "id": rid}, "action": action, "context": ctx}


async def ask(client: httpx.AsyncClient, payload: dict[str, Any]) -> dict[str, Any]:
    response = await client.post("/api/v1/authorize", json=payload, headers={"X-Api-Key": PEP})
    assert response.status_code == 200, response.text
    decision: dict[str, Any] = response.json()
    return decision


async def flushed(redis_url: str) -> None:
    redis = Redis.from_url(redis_url)
    await redis.flushdb()
    await redis.aclose()


async def audit_rows(engine: AsyncEngine) -> list[Any]:
    for _ in range(50):  # the queued path writes in the background
        async with engine.connect() as conn:
            rows = (
                (
                    await conn.execute(
                        select(decision_audit, decision_audit_detail.c.detail)
                        .join(
                            decision_audit_detail,
                            decision_audit_detail.c.decision_id == decision_audit.c.decision_id,
                        )
                        .order_by(decision_audit.c.decided_at, decision_audit.c.seq)
                    )
                )
                .mappings()
                .all()
            )
        if rows:
            return list(rows)
        await asyncio.sleep(0.05)
    return []


async def test_decisions_on_real_stores(fresh_engine: AsyncEngine, redis_url: str, app_role: str) -> None:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with pdp(fresh_engine, redis_url) as client:
        await login(client, "alice", "dev-alice-laptop")
        await login(client, "bob", "dev-bob-laptop")
        first = await ask(client, body("alice", "document", "fin-042", "read"))
        second = await ask(client, body("alice", "document", "fin-042", "read"))
        step_up = await ask(client, body("bob", "document", "fin-900", "read"))
        allowed = await ask(
            client,
            body(
                "bob",
                "document",
                "fin-900",
                "read",
                acr="mfa",
                auth_time=(NOW - timedelta(seconds=60)).isoformat(),
            ),
        )
        guard = await ask(client, body("bob", "expense", "exp-1003", "approve"))
    assert (first["decision"], second["decision"]) == ("ALLOW", "ALLOW")
    assert (step_up["decision"], step_up["obligations"]) == (
        "STEP_UP",
        [{"type": "STEP_UP", "acr": "mfa", "max_age": 900}],
    )
    assert (allowed["decision"], allowed["reasons"][-1]) == ("ALLOW", "STEP_UP_SATISFIED")
    assert (guard["decision"], guard["reasons"]) == ("DENY", ["GUARDRAIL_DENY"])
    rows = {r["decision_id"]: r for r in await audit_rows(fresh_engine)}
    assert (
        rows[uuid.UUID(step_up["decision_id"])]["decision"] == "STEP_UP"
    )  # HIGH: written before the response
    assert rows[uuid.UUID(allowed["decision_id"])]["detail"]["cache"] == "satisfied by an MFA that will age"


async def test_cache_hit_on_real_redis(fresh_engine: AsyncEngine, redis_url: str, app_role: str) -> None:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with pdp(fresh_engine, redis_url) as client:
        await login(client, "alice", "dev-alice-laptop")
        ids = [
            (await ask(client, body("alice", "document", "fin-042", "read")))["decision_id"] for _ in range(2)
        ]
    redis = Redis.from_url(redis_url)
    keys = [k.decode() async for k in redis.scan_iter("decision:*")]
    await redis.aclose()
    assert len(keys) == 1
    assert keys[0].startswith("decision:1:0:LOW:")  # generation 1, epoch 0, risk LOW
    rows = {str(r["decision_id"]): r["cache_hit"] for r in await audit_rows(fresh_engine)}
    for _ in range(50):
        if len(rows) == 2:
            break
        await asyncio.sleep(0.05)
        rows = {str(r["decision_id"]): r["cache_hit"] for r in await audit_rows(fresh_engine)}
    assert [rows[i] for i in ids] == [False, True]


async def test_redis_down_on_the_real_app(fresh_engine: AsyncEngine, app_role: str) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    # The production deadline (250 ms): Redis must fail fast enough for the degraded mode to answer.
    async with pdp(fresh_engine, "redis://127.0.0.1:1/0", deadline_ms=250) as client:
        medium = await ask(client, body("alice", "document", "fin-042", "read"))
        high = await ask(
            client,
            body(
                "bob",
                "document",
                "fin-900",
                "read",
                acr="mfa",
                auth_time=(NOW - timedelta(seconds=60)).isoformat(),
            ),
        )
    assert (medium["decision"], medium["reasons"]) == (
        "STEP_UP",
        ["POLICY_PERMIT", "RISK_UNAVAILABLE", "RISK_REQUIRES_STEP_UP"],
    )
    assert (high["decision"], high["reasons"][-1]) == ("DENY", "RISK_TOO_HIGH_FOR_SENSITIVITY")
