"""Decision API HTTP contract with the placeholder service: errors of Module 1 (S-1-01 to S-1-14) and the
Module 4 additions (PEP key, Cache-Control, Idempotency-Key format)."""

import copy
import json
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from authz_core.model import AUTHORIZE_EXAMPLE, AuthorizationRequest, Decision
from authz_pdp.application.decision_service import PlaceholderDecisionService
from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings

NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)
URL = "/api/v1/authorize"
PEP_KEY = "test-pep-key-0123456789"


def settings(**changes: Any) -> Settings:
    values: dict[str, Any] = {
        "env": Env.TEST,
        "database_url": "postgresql+asyncpg://unused/unused",
        "redis_url": "redis://unused",
        "max_body_bytes": 16_384,
        "pep_api_keys": f"demo-app:{PEP_KEY}",
    }
    return Settings(**(values | changes))


class ExplodingService:
    async def decide(
        self,
        request: AuthorizationRequest,
        *,
        pep_id: str,
        idempotency_key: str | None = None,
        correlation_id: str = "",
    ) -> Decision:
        raise RuntimeError("database password is hunter2")


@pytest.fixture
def make_client() -> Callable[..., httpx.AsyncClient]:
    def make(app: FastAPI | None = None) -> httpx.AsyncClient:
        app = app or create_app(settings(), decision_service=PlaceholderDecisionService(), clock=lambda: NOW)
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        return httpx.AsyncClient(transport=transport, base_url="http://pdp", headers={"X-Api-Key": PEP_KEY})

    return make


@pytest.fixture
async def client(make_client: Callable[..., httpx.AsyncClient]) -> AsyncIterator[httpx.AsyncClient]:
    async with make_client() as c:
        yield c


def body(**context: Any) -> dict[str, Any]:
    doc: dict[str, Any] = copy.deepcopy(AUTHORIZE_EXAMPLE)
    doc["context"] |= context
    return doc


def assert_problem(response: httpx.Response, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == "application/problem+json"
    problem: dict[str, Any] = response.json()
    assert problem["code"] == code
    assert problem["status"] == status
    assert problem["decision"] == "DENY"
    return problem


async def test_s_1_01_valid_request_gets_the_placeholder_deny(client: httpx.AsyncClient) -> None:
    response = await client.post(URL, json=body())
    assert response.status_code == 200
    decision = response.json()
    assert decision["decision"] == "DENY"
    assert decision["reasons"] == ["NOT_EVALUATED"]
    assert decision["policy"]["result"] == "NOT_EVALUATED"
    assert decision["ttl_seconds"] == 0


async def test_s_1_02_device_id_is_optional(client: httpx.AsyncClient) -> None:
    doc = body()
    del doc["context"]["device_id"]
    assert (await client.post(URL, json=doc)).status_code == 200


@pytest.mark.parametrize(
    ("mutate", "path"),
    [
        (lambda d: d.pop("subject"), "subject"),
        (lambda d: d["subject"].update(id="Alice!"), "subject.id"),
        (lambda d: d.update(action="browse"), "action"),
        (lambda d: d["context"].update(ip="localhost"), "context.ip"),
        (lambda d: d["context"].update(auth_time="2026-11-23T08:55:00"), "context.auth_time"),
        (lambda d: d["context"].update(break_glass=True), "context"),
    ],
)
async def test_s_1_03_to_08_invalid_fields_are_400_with_the_path(
    client: httpx.AsyncClient, mutate: Callable[[dict[str, Any]], object], path: str
) -> None:
    doc = body()
    mutate(doc)
    problem = assert_problem(await client.post(URL, json=doc), 400, "INVALID_REQUEST")
    assert path in [e["path"] for e in problem["errors"]]


async def test_s_1_09_forged_attribute_is_unknown_attribute(client: httpx.AsyncClient) -> None:
    doc = body()
    doc["subject"]["department"] = "hr"
    problem = assert_problem(await client.post(URL, json=doc), 400, "UNKNOWN_ATTRIBUTE")
    assert problem["errors"][0]["path"] == "subject.department"


async def test_s_1_10_string_boolean_is_not_coerced(client: httpx.AsyncClient) -> None:
    problem = assert_problem(await client.post(URL, json=body(break_glass="true")), 400, "INVALID_REQUEST")
    assert problem["errors"][0]["path"] == "context.break_glass"


async def test_s_1_11_declared_large_body_is_413(client: httpx.AsyncClient) -> None:
    doc = body(padding="x" * 20_000)
    response = await client.post(URL, content=json.dumps(doc), headers={"content-type": "application/json"})
    assert_problem(response, 413, "PAYLOAD_TOO_LARGE")


async def test_s_1_11b_streamed_large_body_is_413(client: httpx.AsyncClient) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(40):
            yield b" " * 1024

    response = await client.post(URL, content=chunks(), headers={"content-type": "application/json"})
    assert "content-length" not in response.request.headers
    assert_problem(response, 413, "PAYLOAD_TOO_LARGE")


async def test_s_1_12_not_json_and_wrong_media_type(client: httpx.AsyncClient) -> None:
    response = await client.post(URL, content=b"{bad", headers={"content-type": "application/json"})
    assert_problem(response, 400, "MALFORMED_JSON")
    response = await client.post(URL, content=json.dumps(body()), headers={"content-type": "text/plain"})
    assert_problem(response, 415, "UNSUPPORTED_MEDIA_TYPE")


async def test_s_1_13_unexpected_failure_is_500_without_detail(
    make_client: Callable[..., httpx.AsyncClient],
) -> None:
    app = create_app(settings(), decision_service=ExplodingService(), clock=lambda: NOW)
    async with make_client(app) as c:
        response = await c.post(URL, json=body())
    problem = assert_problem(response, 500, "ENGINE_FAILURE")
    assert problem["error_id"]
    assert "hunter2" not in response.text
    assert "Traceback" not in response.text


async def test_s_1_14_auth_time_in_the_future_is_400(client: httpx.AsyncClient) -> None:
    problem = assert_problem(
        await client.post(URL, json=body(auth_time="2026-11-23T09:05:00Z")), 400, "INVALID_REQUEST"
    )
    assert problem["errors"][0]["path"] == "context.auth_time"


async def test_wrong_method_and_unknown_path(client: httpx.AsyncClient) -> None:
    assert_problem(await client.get(URL), 405, "METHOD_NOT_ALLOWED")
    response = await client.get("/api/v2/nothing")
    assert response.status_code == 404
    assert response.json()["code"] == "NOT_FOUND"
    assert "decision" not in response.json()


async def test_docs_are_hidden_outside_local(client: httpx.AsyncClient) -> None:
    assert (await client.get("/docs")).status_code == 404


@pytest.mark.parametrize("key", [None, "wrong-key-0123456789", ""], ids=["missing", "wrong", "empty"])
async def test_s_4_83_a_pep_without_a_valid_key_is_refused(
    make_client: Callable[..., httpx.AsyncClient], key: str | None
) -> None:
    async with make_client() as c:
        headers = {"X-Api-Key": key} if key is not None else {}
        if key is None:
            del c.headers["X-Api-Key"]
        problem = assert_problem(await c.post(URL, json=body(), headers=headers), 401, "UNAUTHENTICATED")
    assert "decision" in problem


async def test_decisions_are_never_cached_by_clients(client: httpx.AsyncClient) -> None:
    response = await client.post(URL, json=body())
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("key", ["short", "has spaces in it", "x" * 65])
async def test_idempotency_key_format(client: httpx.AsyncClient, key: str) -> None:
    assert_problem(
        await client.post(URL, json=body(), headers={"Idempotency-Key": key}), 400, "INVALID_REQUEST"
    )
