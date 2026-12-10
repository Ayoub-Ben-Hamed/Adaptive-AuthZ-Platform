"""Event API errors decided before any store is touched (S-3-35, S-3-38, S-3-41 to S-3-43), and a store
outage answered 503 STORE_UNAVAILABLE, not 500 (Module 9 review: the producer resends; it is not a bug)."""

import base64
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy.exc import OperationalError

from authz_pdp.api.events import EVENT_EXAMPLE
from authz_pdp.application.event_ingestion import EventIngestion
from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings

NOW = datetime(2026, 11, 23, 8, 55, tzinfo=UTC)
KEY = "test-producer-key"
ADMIN = {"Authorization": "Basic " + base64.b64encode(b"admin:test-admin-password").decode()}
JSON = {"Content-Type": "application/json"}
URL = "/api/v1/events"


def app_settings(**changes: Any) -> Settings:
    values: dict[str, Any] = {
        "env": Env.TEST,
        "database_url": "postgresql+asyncpg://unused/unused",
        "redis_url": "redis://unused",
        "admin_user": "admin",
        "admin_password": "test-admin-password",
        "event_producer_api_key": KEY,
    }
    return Settings(**(values | changes))


class Unreachable:
    """Stands in for the stores: any use fails, so a request that passes the checks answers 500."""

    def __getattr__(self, name: str) -> Any:
        raise RuntimeError(f"store used: {name}")


async def client_for(settings: Settings) -> httpx.AsyncClient:
    app = create_app(settings, clock=lambda: NOW)
    app.state.event_ingestion = EventIngestion(Unreachable(), Unreachable())  # type: ignore[arg-type]
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://pdp"
    )


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with await client_for(app_settings()) as c:
        yield c


@pytest.mark.parametrize(
    "headers",
    [{}, {"X-Api-Key": "wrong"}, {"X-Api-Key": ""}, {"Authorization": "Basic Zm9vOmJhcg=="}],
    ids=["none", "wrong", "empty", "bad-basic"],
)
async def test_s_3_41_without_a_valid_key_401(client: httpx.AsyncClient, headers: dict[str, str]) -> None:
    response = await client.post(URL, content=json.dumps(EVENT_EXAMPLE), headers=JSON | headers)
    assert (response.status_code, response.json()["code"]) == (401, "UNAUTHENTICATED")
    assert "decision" not in response.json()


async def test_s_3_42_admin_credentials_are_forbidden(client: httpx.AsyncClient) -> None:
    response = await client.post(URL, content=json.dumps(EVENT_EXAMPLE), headers=JSON | ADMIN)
    assert (response.status_code, response.json()["code"]) == (403, "FORBIDDEN")


async def test_no_key_configured_means_nobody_gets_in() -> None:
    async with await client_for(app_settings(event_producer_api_key=None)) as c:
        response = await c.post(URL, content=json.dumps(EVENT_EXAMPLE), headers=JSON | {"X-Api-Key": KEY})
    assert response.status_code == 401


@pytest.mark.parametrize(
    ("changes", "code", "path"),
    [
        ({"risk_score": 0}, "UNKNOWN_ATTRIBUTE", "risk_score"),
        ({"type": "PASSWORD_RESET"}, "INVALID_REQUEST", "type"),
        ({"occurred_at": "2026-11-23T08:55:00"}, "INVALID_REQUEST", "occurred_at"),
        ({"event_id": "not-a-uuid"}, "INVALID_REQUEST", "event_id"),
        ({"occurred_at": "2026-11-23T08:56:01Z"}, "EVENT_IN_FUTURE", "occurred_at"),
    ],
    ids=["unknown-property", "unknown-type", "naive-time", "bad-id", "future"],
)
async def test_s_3_35_38_invalid_events(
    client: httpx.AsyncClient, changes: dict[str, Any], code: str, path: str
) -> None:
    body = EVENT_EXAMPLE | changes
    response = await client.post(URL, content=json.dumps(body), headers=JSON | {"X-Api-Key": KEY})
    assert response.status_code == 400, response.text
    assert response.json()["code"] == code
    assert response.json()["errors"][0]["path"] == path


async def test_event_at_the_future_bound_passes_the_check(client: httpx.AsyncClient) -> None:
    """60 s ahead is allowed: the request reaches the (unreachable) history store and fails there."""
    body = EVENT_EXAMPLE | {"occurred_at": "2026-11-23T08:56:00Z"}
    response = await client.post(URL, content=json.dumps(body), headers=JSON | {"X-Api-Key": KEY})
    assert response.status_code == 500


class DownHistory:
    """The event history with Postgres unreachable."""

    def __init__(self, error: Exception) -> None:
        self.error = error

    async def insert(self, *_: Any) -> bool:
        raise self.error


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError(),
        OperationalError("INSERT", {}, ConnectionRefusedError()),
        ConnectionError("breaker open"),
    ],
    ids=["connect-timeout", "operational", "breaker-open"],
)
async def test_a_store_outage_is_503_store_unavailable(error: Exception) -> None:
    app = create_app(app_settings(), clock=lambda: NOW)
    app.state.event_ingestion = EventIngestion(DownHistory(error), Unreachable())  # type: ignore[arg-type]
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as c:
        response = await c.post(URL, content=json.dumps(EVENT_EXAMPLE), headers=JSON | {"X-Api-Key": KEY})
    assert (response.status_code, response.json()["code"]) == (503, "STORE_UNAVAILABLE")
    assert "decision" not in response.json()
