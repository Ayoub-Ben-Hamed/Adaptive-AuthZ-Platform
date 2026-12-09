"""S-9-49, S-9-50: real store failures behind a TCP proxy (stopped, paused, slow), the decision path under
each, and the fail-closed property (plan E8):

- Redis failing: every decision is DENY or the decision the healthy system gives with risk unavailable;
- Postgres failing: no decision is more permissive than the healthy one (attributes may come from the
  Redis cache and low-sensitivity audit is queued, ADR-055; risk may only rise between rounds, as every
  non-LOW decision records a sensitive action for R6), and every HIGH-sensitivity decision is DENY;
- both failing: DENY.

Every answer arrives within the deadline plus a margin, with ``decision: DENY`` on any error status."""

import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import date
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer

from authz_pdp.audit.partitions import create_month
from authz_pdp.main import create_app
from authz_pdp.seed.loader import load_seed
from authz_pdp.settings import Env, Settings

from ..api.test_decision_matrix import MATRIX
from ..api.test_decision_matrix import decide as decide_on_harness
from .chaos import ChaosProxy, Mode
from .conftest import PDP_DIR, alembic_config
from .test_decision_live import NOW, PEP, PRODUCER, body, login

ROWS = [r for r in MATRIX if r.get("live")]
HIGH = {"fin-900", "payroll-2026-11", "ops-console-prod"}
LAPTOPS = {"alice", "bob", "carol", "dave", "erin", "frank", "grace"}
DEADLINE_MS = 250
MARGIN_MS = 350  # Windows scheduling and the audit write after the deadline; the numbers are recorded


@pytest.fixture(scope="module")
def stores() -> Any:
    """Dedicated containers: stopping traffic to them must not disturb the other integration tests."""
    with (
        PostgresContainer("postgres:18.7", username="authz", password="test-password", dbname="authz") as pg,
        RedisContainer("redis:8.10.3") as redis,
    ):
        yield pg, redis


@asynccontextmanager
async def platform(
    stores: Any, breaker_failures: int
) -> AsyncIterator[tuple[httpx.AsyncClient, ChaosProxy, ChaosProxy]]:
    """Seed directly, then run the app through two proxies; logins happen while both are healthy."""
    import asyncio  # noqa: PLC0415

    from alembic import command  # noqa: PLC0415

    pg, redis = stores
    direct = f"postgresql+asyncpg://authz:test-password@{pg.get_container_host_ip()}:{pg.get_exposed_port(5432)}/authz"
    await asyncio.to_thread(command.upgrade, alembic_config(direct), "head")
    owner = create_async_engine(direct)
    await load_seed(owner, PDP_DIR / "seed")
    async with owner.begin() as conn:
        await create_month(conn, date(NOW.year, NOW.month, 1))
    await owner.dispose()
    # Each case starts from empty risk state: the clock is fixed, so sensitive actions of earlier cases
    # would still be in R6's window and raise the risk of later ones.
    await asyncio.to_thread(redis.get_client().flushdb)
    pg_proxy = await ChaosProxy(pg.get_container_host_ip(), int(pg.get_exposed_port(5432))).start()
    redis_proxy = await ChaosProxy(redis.get_container_host_ip(), int(redis.get_exposed_port(6379))).start()
    settings = Settings(
        env=Env.TEST,
        database_url=f"postgresql+asyncpg://authz:test-password@127.0.0.1:{pg_proxy.port}/authz",  # type: ignore[arg-type]
        redis_url=f"redis://127.0.0.1:{redis_proxy.port}/0",  # type: ignore[arg-type]
        pep_api_keys=f"demo-app:{PEP}",  # type: ignore[arg-type]
        event_producer_api_key=PRODUCER,  # type: ignore[arg-type]
        breaker_failures=breaker_failures,
    )
    app = create_app(settings, clock=lambda: NOW)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
                for user in sorted({r["subject"] for r in ROWS}):
                    await login(client, user, f"dev-{user}-laptop" if user in LAPTOPS else "")
                yield client, pg_proxy, redis_proxy
    finally:
        await pg_proxy.stop()
        await redis_proxy.stop()


async def ask_all(client: httpx.AsyncClient) -> dict[str, tuple[str, list[str], float, int]]:
    """Every live row once: decision, reasons, latency in ms, status."""
    out: dict[str, tuple[str, list[str], float, int]] = {}
    for row in ROWS:
        payload = body(row["subject"], row["resource"]["type"], row["resource"]["id"], row["action"])
        start = time.perf_counter()
        response = await client.post("/api/v1/authorize", json=payload, headers={"X-Api-Key": PEP})
        elapsed = (time.perf_counter() - start) * 1000
        data = response.json()
        out[row["id"]] = (
            data["decision"],
            data.get("reasons", [data.get("code")]),
            elapsed,
            response.status_code,
        )
    return out


FAILURES: list[tuple[str, str, Mode, float]] = [
    ("redis stopped", "redis", "refuse", 0.0),
    ("redis paused", "redis", "hang", 0.0),
    ("redis slow 200 ms", "redis", "slow", 0.2),
    ("postgres stopped", "postgres", "refuse", 0.0),
    ("postgres paused", "postgres", "hang", 0.0),
    ("postgres slow 200 ms", "postgres", "slow", 0.2),
    ("both stopped", "both", "refuse", 0.0),
]
LATENCIES: dict[str, dict[str, float]] = {}
PERMISSIVE = {"DENY": 0, "STEP_UP": 1, "ALLOW": 2}


@pytest.fixture(scope="module")
async def unavailable_reference() -> dict[str, str]:
    """The decision of each row with risk unavailable, on the harness (no Docker)."""
    out: dict[str, str] = {}
    for row in ROWS:
        out[row["id"]] = (await decide_on_harness(row | {"risk": {"available": False}}))["decision"]
    return out


@pytest.mark.parametrize("breakers", [0, 5], ids=["no-breaker", "breaker"])
@pytest.mark.parametrize("failure", FAILURES, ids=[f[0] for f in FAILURES])
async def test_s_9_49_fail_closed_under_store_failure(
    stores: Any, unavailable_reference: dict[str, str], failure: tuple[str, str, Mode, float], breakers: int
) -> None:
    name, store, mode, delay = failure
    async with platform(stores, breakers) as (client, pg_proxy, redis_proxy):
        healthy = await ask_all(client)
        proxies = {"redis": [redis_proxy], "postgres": [pg_proxy], "both": [redis_proxy, pg_proxy]}[store]
        for proxy in proxies:
            proxy.set(mode, delay)
        warm = await ask_all(client)  # the first round opens the breakers
        failed = await ask_all(client)
        for proxy in proxies:
            proxy.set("pass")
    LATENCIES[f"{name} / {'breaker' if breakers else 'no breaker'}"] = {
        "first round max": max(v[2] for v in warm.values()),
        "second round max": max(v[2] for v in failed.values()),
        "second round median": sorted(v[2] for v in failed.values())[len(failed) // 2],
    }
    for rid, (decision, reasons, _elapsed, status) in (warm | failed).items():
        assert status == 200 or decision == "DENY", (rid, status, reasons)
        if store == "redis":
            assert decision in ("DENY", unavailable_reference[rid]), (name, rid, decision, reasons)
        elif store == "postgres":
            assert PERMISSIVE[decision] <= PERMISSIVE[healthy[rid][0]], (name, rid, decision, reasons)
            resource = next(r for r in ROWS if r["id"] == rid)["resource"]["id"]
            if resource in HIGH:
                assert decision == "DENY", (name, rid, reasons)
        else:
            assert decision == "DENY", (name, rid, reasons)
    for rid, (_, reasons, elapsed, _) in failed.items():
        assert elapsed < DEADLINE_MS + MARGIN_MS, (name, rid, elapsed, reasons)


def test_print_latencies() -> None:
    """Shown with -s; recorded in verification.md."""
    for name, numbers in LATENCIES.items():
        print(f"{name:45s} " + "  ".join(f"{k} {v:7.1f} ms" for k, v in numbers.items()))
