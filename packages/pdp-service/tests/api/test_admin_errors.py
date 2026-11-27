"""PAP authentication and request errors that are decided before any database access (S-2-40 to S-2-51)."""

import base64
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from authz_core.model import AUTHORIZE_EXAMPLE
from authz_pdp.application.policy_service import PolicyService
from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings

NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)
ADMIN_PASSWORD = "test-admin-password"
POLICIES = "/api/v1/admin/policies"

POLICY: dict[str, Any] = {
    "id": "p-api",
    "description": "api test",
    "tier": "STANDARD",
    "target": {"resource_types": ["document"], "actions": ["read"]},
    "condition": {"attr": "subject.department", "op": "eq", "value": "finance"},
    "effect": "permit",
}


def basic(user: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


ADMIN = basic("admin", ADMIN_PASSWORD)
JSON = {"Content-Type": "application/json"}


def app_settings(**changes: Any) -> Settings:
    values: dict[str, Any] = {
        "env": Env.TEST,
        "database_url": "postgresql+asyncpg://unused/unused",
        "redis_url": "redis://unused",
        "admin_user": "admin",
        "admin_password": ADMIN_PASSWORD,
    }
    return Settings(**(values | changes))


async def client_for(settings: Settings) -> httpx.AsyncClient:
    app = create_app(settings, clock=lambda: NOW)
    # No lifespan: these requests must fail before the service touches the (unreachable) database.
    app.state.policy_service = PolicyService(create_async_engine("postgresql+asyncpg://u:p@127.0.0.1:1/none"))
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://pdp")


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with await client_for(app_settings()) as c:
        yield c


@pytest.mark.parametrize(
    "headers",
    [
        {},
        basic("admin", "wrong"),
        basic("root", ADMIN_PASSWORD),
        {"Authorization": "Basic not-base64!"},
        {"Authorization": "Bearer abc"},
        {"Authorization": "Basic " + base64.b64encode(b"no-colon").decode()},
    ],
    ids=["none", "wrong-password", "wrong-user", "bad-base64", "other-scheme", "no-colon"],
)
async def test_s_2_48_49_unauthenticated(client: httpx.AsyncClient, headers: dict[str, str]) -> None:
    response = await client.get(POLICIES, headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Basic ")
    body = response.json()
    assert body["code"] == "UNAUTHENTICATED"
    assert "decision" not in body  # admin API problems carry no decision member


async def test_admin_api_is_closed_without_configured_credentials() -> None:
    async with await client_for(app_settings(admin_user=None, admin_password=None)) as c:
        response = await c.get(POLICIES, headers=ADMIN)
    assert response.status_code == 401


async def test_s_2_47_non_json_and_wrong_media_type(client: httpx.AsyncClient) -> None:
    response = await client.post(POLICIES, content=b"{not json", headers=ADMIN | JSON)
    assert (response.status_code, response.json()["code"]) == (400, "MALFORMED_JSON")
    response = await client.post(
        POLICIES, content=json.dumps(POLICY), headers=ADMIN | {"Content-Type": "text/plain"}
    )
    assert response.status_code == 415


@pytest.mark.parametrize(
    ("changes", "path"),
    [
        ({"version": 2}, "version"),
        ({"tier": "GUARDRAIL"}, "body"),
        ({"condition": {"attr": "subject.department", "op": "eq"}}, "condition.compare"),
        (
            {"condition": {"attr": "env.ticket_id", "op": "matches", "value": "(a+)+"}},
            "condition.matches.value",
        ),
        ({"enabled": "true"}, "enabled"),
    ],
    ids=["version-in-body", "guardrail-permit", "no-value", "redos", "string-bool"],
)
async def test_s_2_40_47_invalid_policy_is_422_with_paths(
    client: httpx.AsyncClient, changes: dict[str, Any], path: str
) -> None:
    response = await client.post(POLICIES, content=json.dumps(POLICY | changes), headers=ADMIN | JSON)
    assert response.status_code == 422
    body = response.json()
    assert body["code"] == "INVALID_POLICY"
    assert [e["path"] for e in body["errors"]] == [path]


async def test_s_2_50_51_if_match_required_and_numeric(client: httpx.AsyncClient) -> None:
    url = f"{POLICIES}/p-api"
    response = await client.put(url, content=json.dumps(POLICY), headers=ADMIN | JSON)
    assert (response.status_code, response.json()["code"]) == (428, "PRECONDITION_REQUIRED")
    response = await client.put(url, content=json.dumps(POLICY), headers=ADMIN | JSON | {"If-Match": "W/x"})
    assert (response.status_code, response.json()["code"]) == (412, "VERSION_CONFLICT")
    response = await client.delete(url, headers=ADMIN)
    assert response.status_code == 428


async def test_body_id_must_match_the_path(client: httpx.AsyncClient) -> None:
    response = await client.put(
        f"{POLICIES}/other", content=json.dumps(POLICY), headers=ADMIN | JSON | {"If-Match": '"1"'}
    )
    assert response.status_code == 422
    assert response.json()["errors"] == [{"path": "id", "message": "expected 'other'"}]


async def test_evaluate_without_a_loaded_release_fails_closed(client: httpx.AsyncClient) -> None:
    body = {"request": AUTHORIZE_EXAMPLE}
    response = await client.post("/api/v1/admin/evaluate", content=json.dumps(body), headers=ADMIN | JSON)
    assert (response.status_code, response.json()["code"]) == (503, "NO_ACTIVE_RELEASE")


async def test_evaluate_rejects_forged_attributes(client: httpx.AsyncClient) -> None:
    forged = json.loads(json.dumps(AUTHORIZE_EXAMPLE))
    forged["subject"]["department"] = "hr"
    response = await client.post(
        "/api/v1/admin/evaluate", content=json.dumps({"request": forged}), headers=ADMIN | JSON
    )
    assert response.status_code == 400
    assert response.json()["errors"][0]["path"] == "request.subject.department"
