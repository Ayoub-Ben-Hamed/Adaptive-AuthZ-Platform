"""S-7-10: dry run, what-if, compare and replay on real Postgres and Redis leave the live system as it was:
audit rows, policy versions, releases, the active pointer and generation, PIP tables, and every Redis key
with its value (risk facts, caches, epoch, rate limits). Only ``simulation_runs`` and the candidate's
``simulated`` events are written."""

import json
from datetime import date, timedelta
from typing import Any

import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.model import AuthorizationRequest
from authz_pdp.adapters.postgres.tables import (
    decision_audit,
    decision_audit_detail,
    devices,
    named_conditions,
    policies,
    policy_releases,
    policy_state,
    resources,
    simulation_runs,
    subjects,
)
from authz_pdp.audit.partitions import create_month
from authz_pdp.dashboard.store import reading
from authz_pdp.policy_sim.ports import HistoryFilter
from authz_pdp.seed.loader import load_seed

from .conftest import PDP_DIR
from .test_audit_api_live import app_client, decide
from .test_decision_live import NOW, body, flushed, login
from .test_policy_sim_replay import lower_p5

TABLES = (
    decision_audit,
    decision_audit_detail,
    policies,
    named_conditions,
    policy_releases,
    subjects,
    resources,
    devices,
)


async def snapshot(engine: AsyncEngine, redis_url: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    async with engine.connect() as conn:
        for table in TABLES:
            out[table.name] = (await conn.execute(select(func.count()).select_from(table))).scalar_one()
        out["policy_state"] = tuple((await conn.execute(select(policy_state))).one())
    redis = Redis.from_url(redis_url)
    try:
        keys = sorted([k async for k in redis.scan_iter(count=1000)])
        out["redis"] = {k: await redis.dump(k) for k in keys}
    finally:
        await redis.aclose()
    return out


async def test_s_7_10_the_simulator_changes_nothing_live(
    fresh_engine: AsyncEngine, redis_url: str, app_role: str
) -> None:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with fresh_engine.begin() as conn:
        await create_month(conn, date(NOW.year, NOW.month, 1))
    async with app_client(fresh_engine, redis_url) as (client, app):
        await login(client, "alice", "dev-alice-laptop")
        await login(client, "bob", "dev-bob-laptop")
        for i, args in enumerate(
            [
                ("bob", "expense", "exp-1001", "approve"),
                ("bob", "expense", "exp-1001", "approve"),
                ("alice", "document", "fin-042", "read"),
                ("bob", "document", "fin-900", "read"),
            ]
        ):
            await decide(client, body(*args), f"req-{i}")
        await app.state.audit.drained()
        candidate = await lower_p5(app.state.policy_service)
        before = await snapshot(fresh_engine, redis_url)
        assert before["redis"]  # risk facts and cached decisions exist

        sim = app.state.policy_simulator
        request = AuthorizationRequest.model_validate_json(
            json.dumps(body("alice", "document", "fin-042", "read"))
        )
        assert (await sim.dry_run(request)).risk_source == "live"
        await sim.dry_run(request, overrides={"resource.sensitivity": "HIGH"}, risk={"score": 70})
        await sim.compare(candidate, request_set="policy-scenarios", actor="admin")
        window = HistoryFilter(NOW - timedelta(hours=1), NOW + timedelta(seconds=1))
        await sim.start_replay(candidate, window, baseline_no=None, actor="admin")
        await sim.wait()

        after = await snapshot(fresh_engine, redis_url)
        assert after == before
        async with fresh_engine.connect() as conn:
            statuses = (await conn.execute(select(simulation_runs.c.kind, simulation_runs.c.status))).all()
        assert sorted(tuple(s) for s in statuses) == [("compare", "done"), ("replay", "done")]


async def test_the_read_transaction_of_every_port_refuses_a_write(fresh_engine: AsyncEngine) -> None:
    """Layer 2 of C3: even a write that slipped into a port would fail in Postgres itself."""
    with pytest.raises(DBAPIError, match="read-only transaction"):
        async with reading(fresh_engine) as conn:
            await conn.execute(text("INSERT INTO departments (id, name) VALUES ('x', 'x')"))
