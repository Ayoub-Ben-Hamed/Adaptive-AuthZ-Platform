"""The ``live`` rows of the decision matrix end to end: real Postgres, real Redis, risk computed by the six
rules from real login events (office network, registered device, 10 minutes earlier: LOW), audit written."""

from datetime import date
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.audit.partitions import create_month
from authz_pdp.seed.loader import load_seed

from ..api.test_decision_matrix import MATRIX, check
from .conftest import PDP_DIR
from .test_audit_api_live import app_client, decide
from .test_decision_live import NOW, body, flushed, login

LIVE = [r for r in MATRIX if r.get("live")]
LAPTOPS = {"alice", "bob", "carol", "dave", "erin", "frank", "grace"}


@pytest.fixture
async def answers(fresh_engine: AsyncEngine, redis_url: str, app_role: str) -> dict[str, dict[str, Any]]:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with fresh_engine.begin() as conn:
        await create_month(conn, date(NOW.year, NOW.month, 1))
    out: dict[str, dict[str, Any]] = {}
    async with app_client(fresh_engine, redis_url) as (client, app):
        for user in sorted({r["subject"] for r in LIVE}):
            await login(client, user, f"dev-{user}-laptop" if user in LAPTOPS else "")
        for row in LIVE:
            payload = body(row["subject"], row["resource"]["type"], row["resource"]["id"], row["action"])
            out[row["id"]] = await decide(client, payload, row["id"])
        await app.state.audit.drained()
    return out


def test_live_rows_decide_as_written(answers: dict[str, dict[str, Any]]) -> None:
    assert len(LIVE) == 12
    for row in LIVE:
        answer = answers[row["id"]]
        assert answer["risk"]["level"] == "LOW", (row["id"], answer["risk"])
        check(row, answer)
