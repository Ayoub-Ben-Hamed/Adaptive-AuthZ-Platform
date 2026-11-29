"""Explanation and simulator endpoints with the in-memory store (no Docker), and the simulate command."""

import base64
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from authz_core.model import AuthEvent, AuthEventType
from authz_core.risk.memory_store import InMemoryRiskStateStore
from authz_pdp.application.risk_service import RiskService
from authz_pdp.cli import simulate
from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings
from authz_pdp.simulator.runner import SeedDevices, SeedSubjects

NOW = datetime(2026, 11, 23, 9, 30, tzinfo=UTC)
AUTH = {"Authorization": "Basic " + base64.b64encode(b"admin:test-admin-password").decode()}
JSON = AUTH | {"Content-Type": "application/json"}
SEED_DIR = Path(__file__).resolve().parents[2] / "seed"


def app_with_memory_store() -> tuple[FastAPI, InMemoryRiskStateStore]:
    settings = Settings(
        env=Env.TEST,
        database_url="postgresql+asyncpg://unused/unused",  # type: ignore[arg-type]
        redis_url="redis://unused",  # type: ignore[arg-type]
        admin_user="admin",
        admin_password="test-admin-password",  # type: ignore[arg-type]
    )
    app = create_app(settings, clock=lambda: NOW)
    store = InMemoryRiskStateStore()
    seed = app.state.seed_data
    app.state.risk_service = RiskService(store, SeedSubjects(seed), SeedDevices(seed), app.state.ip_table)
    return app, store


@pytest.fixture
async def setup() -> AsyncIterator[tuple[httpx.AsyncClient, InMemoryRiskStateStore]]:
    app, store = app_with_memory_store()
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as c:
        yield c, store


def event(type_: AuthEventType, at: datetime, **changes: Any) -> AuthEvent:
    values: dict[str, Any] = {
        "event_id": uuid.uuid4(),
        "type": type_,
        "user_id": "alice",
        "session_id": "s-evil",
        "ip": ip_address("203.0.113.30"),
        "device_id": "dev-evil",
        "occurred_at": at,
        "source": "test",
    } | changes
    return AuthEvent(**values)


async def test_explanation_lists_every_rule_and_the_projection(
    setup: tuple[httpx.AsyncClient, InMemoryRiskStateStore],
) -> None:
    client, store = setup
    await store.apply(
        event(
            AuthEventType.LOGIN_SUCCESS,
            NOW - timedelta(minutes=90),
            session_id="s-alice",
            ip=ip_address("198.51.100.10"),
        )
    )
    await store.apply(event(AuthEventType.LOGIN_SUCCESS, NOW))
    body = (await client.get("/api/v1/admin/risk/sessions/s-evil", headers=AUTH)).json()
    assert (body["score"], body["level"], body["session_active"]) == (60, "HIGH", True)
    assert [c["rule"] for c in body["contributions"]] == ["R1", "R2", "R3", "R4", "R5", "R6"]
    r3 = body["contributions"][2]
    assert (r3["points"], r3["details"]["from"], r3["details"]["to"]) == (
        40,
        "Paris office",
        "Residential, Sao Paulo",
    )
    assert "km/h" in r3["reason"]
    assert body["projected"] == {"score": 20, "level": "LOW"}


async def test_unknown_session_needs_a_user(setup: tuple[httpx.AsyncClient, InMemoryRiskStateStore]) -> None:
    client, store = setup
    assert (await client.get("/api/v1/admin/risk/sessions/s-none", headers=AUTH)).status_code == 404
    for i in range(3):
        await store.apply(event(AuthEventType.LOGIN_FAILURE, NOW - timedelta(seconds=i)))
    body = (await client.get("/api/v1/admin/risk/sessions/s-none?user_id=alice", headers=AUTH)).json()
    assert (body["score"], body["session_active"], body["session_id"]) == (25, False, None)


async def test_simulator_endpoints(setup: tuple[httpx.AsyncClient, InMemoryRiskStateStore]) -> None:
    client, store = setup
    listing = (await client.get("/api/v1/admin/simulator/scenarios", headers=AUTH)).json()
    assert len(listing) == 7
    run = (
        await client.post("/api/v1/admin/simulator/scenarios/sim-6-insider-abuse/run", headers=AUTH)
    ).json()
    assert run["passed"] is True
    assert [s["results"][0]["actual"]["score"] for s in run["steps"]] == [0, 0, 20, 40, 60, 60, 40, 0]
    assert await store.user_facts("bob") == await InMemoryRiskStateStore().user_facts("bob")  # sandbox only
    missing = await client.post("/api/v1/admin/simulator/scenarios/sim-9-nope/run", headers=AUTH)
    assert missing.status_code == 404


async def test_custom_scenario_in_the_body(setup: tuple[httpx.AsyncClient, InMemoryRiskStateStore]) -> None:
    client, _ = setup
    scenario = json.loads((SEED_DIR / "scenarios" / "sim-7-bot.json").read_text(encoding="utf-8"))
    scenario["steps"][0]["expect"][0]["score"] = 0
    result = (
        await client.post("/api/v1/admin/simulator/run", content=json.dumps(scenario), headers=JSON)
    ).json()
    assert result["passed"] is False
    assert result["steps"][0]["results"][0]["ok"] is False
    scenario["steps"][0]["events"][0]["risk"] = 1
    bad = await client.post("/api/v1/admin/simulator/run", content=json.dumps(scenario), headers=JSON)
    assert (bad.status_code, bad.json()["code"]) == (400, "UNKNOWN_ATTRIBUTE")


async def test_risk_endpoints_need_the_admin(setup: tuple[httpx.AsyncClient, InMemoryRiskStateStore]) -> None:
    client, _ = setup
    for url in ("/api/v1/admin/risk/sessions/s-1", "/api/v1/admin/simulator/scenarios"):
        assert (await client.get(url, headers={"X-Api-Key": "anything"})).status_code == 401


def test_simulate_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert simulate([], SEED_DIR) is True
    out = capsys.readouterr().out
    assert out.count(": PASS") == 7
    assert simulate(["sim-9-nope"], SEED_DIR) is False
