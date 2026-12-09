"""The PAP end to end on Postgres and Redis: CRUD with versions, evaluate with trace, reload and rollback."""

import asyncio
import base64
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import httpx
from fastapi import FastAPI
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.adapters.postgres.tables import policies, policy_state
from authz_pdp.application.policy_runtime import PolicyRuntime
from authz_pdp.main import create_app
from authz_pdp.seed.loader import load_seed
from authz_pdp.settings import Env, Settings

from .conftest import PDP_DIR
from .lifecycle import simulated

NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)
PASSWORD = "test-admin-password"
AUTH = {"Authorization": "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode()}
JSON = AUTH | {"Content-Type": "application/json"}
BASE = "/api/v1/admin"


def request_body(subject: str, rtype: str, rid: str, action: str, **context: Any) -> dict[str, Any]:
    ctx = {
        "ip": "198.51.100.10",
        "session_id": f"s-{subject}",
        "device_id": f"dev-{subject}-laptop",
        "acr": "pwd",
        "auth_time": "2026-11-23T08:55:00Z",
        "channel": "web",
    } | context
    return {
        "request": {
            "subject": {"id": subject},
            "resource": {"type": rtype, "id": rid},
            "action": action,
            "context": ctx,
        }
    }


SALES_READS: dict[str, Any] = {
    "id": "p-sales-read-finance",
    "description": "Sales reads finance MEDIUM documents (test policy).",
    "tier": "STANDARD",
    "target": {"resource_types": ["document"], "actions": ["read"]},
    "condition": {
        "all": [
            {"attr": "subject.department", "op": "eq", "value": "sales"},
            {"attr": "resource.department", "op": "eq", "value": "finance"},
        ]
    },
    "effect": "permit",
}
GRACE_READS_FIN_042 = request_body("grace", "document", "fin-042", "read")


@asynccontextmanager
async def running(
    engine: AsyncEngine, database_url: str, redis_url: str
) -> AsyncIterator[tuple[FastAPI, httpx.AsyncClient]]:
    settings = Settings(
        env=Env.TEST,
        database_url=database_url,  # type: ignore[arg-type]
        redis_url=redis_url,  # type: ignore[arg-type]
        admin_user="admin",
        admin_password=PASSWORD,  # type: ignore[arg-type]
        policy_reload_seconds=0.1,
    )
    app = create_app(settings, engine=engine, clock=lambda: NOW)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
            yield app, client


async def evaluate(client: httpx.AsyncClient, body: dict[str, Any]) -> dict[str, Any]:
    response = await client.post(f"{BASE}/evaluate", content=json.dumps(body), headers=JSON)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def url_of(engine: AsyncEngine) -> str:
    return engine.url.render_as_string(hide_password=False)


async def test_evaluate_with_trace(fresh_engine: AsyncEngine, redis_url: str) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with running(fresh_engine, url_of(fresh_engine), redis_url) as (_, client):
        result = await evaluate(client, request_body("bob", "expense", "exp-1001", "approve"))
        assert (result["result"], result["matched"], result["release"]) == (
            "PERMIT",
            ["p5-expense-approve-manager@1"],
            1,
        )
        p5 = next(t for t in result["trace"] if t["policy"] == "p5-expense-approve-manager@1")
        assert p5["leaves"][1] == {
            "expr": "resource.amount lte 5000.00",
            "values": {"resource.amount": "300.00"},
            "truth": "TRUE",
        }
        assert result["attributes"]["resource.owner_manager_id"] == "bob"
        unknown = await evaluate(client, request_body("mallory", "document", "doc-handbook", "read"))
        assert (unknown["result"], unknown["matched"]) == ("INDETERMINATE", ["g1-inactive-subject@1"])


async def live(client: httpx.AsyncClient, engine: AsyncEngine, release: int) -> None:
    """Draft to active through the API: activation and approval are refused until a run exists."""
    refused = await client.post(f"{BASE}/releases/{release}/activate", headers=AUTH)
    assert (refused.status_code, refused.json()["code"]) == (409, "RELEASE_NOT_APPROVED")
    early = await client.post(f"{BASE}/releases/{release}/approve", content="{}", headers=JSON)
    assert (early.status_code, early.json()["code"]) == (409, "SIMULATION_REQUIRED")
    await simulated(engine, release)
    approved = await client.post(f"{BASE}/releases/{release}/approve", content='{"note": "ok"}', headers=JSON)
    assert (approved.status_code, approved.json()["status"]) == (200, "approved"), approved.text
    activated = await client.post(f"{BASE}/releases/{release}/activate", headers=AUTH)
    assert (activated.status_code, activated.json()["active_release"]) == (200, release), activated.text


async def test_policy_lifecycle_through_the_api(fresh_engine: AsyncEngine, redis_url: str) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with running(fresh_engine, url_of(fresh_engine), redis_url) as (app, client):
        runtime: PolicyRuntime = app.state.policy_runtime
        assert (await evaluate(client, GRACE_READS_FIN_042))["result"] == "NOT_APPLICABLE"

        created = await client.post(f"{BASE}/policies", content=json.dumps(SALES_READS), headers=JSON)
        assert created.status_code == 201, created.text
        assert created.headers["ETag"] == '"1"'
        assert created.headers["Location"].endswith("/policies/p-sales-read-finance")
        assert (created.json()["release"], created.json()["release_status"]) == (2, "draft")
        assert runtime.release is not None
        assert runtime.release.release_no == 1  # a draft is not active
        assert (await evaluate(client, GRACE_READS_FIN_042))["result"] == "NOT_APPLICABLE"
        await live(client, fresh_engine, 2)
        assert runtime.release.release_no == 2
        assert (await evaluate(client, GRACE_READS_FIN_042))["result"] == "PERMIT"

        duplicate = await client.post(f"{BASE}/policies", content=json.dumps(SALES_READS), headers=JSON)
        assert (duplicate.status_code, duplicate.json()["code"]) == (409, "ALREADY_EXISTS")

        url = f"{BASE}/policies/p-sales-read-finance"
        stale = await client.put(
            url, content=json.dumps(SALES_READS | {"priority": 5}), headers=JSON | {"If-Match": '"9"'}
        )
        assert (stale.status_code, stale.headers["ETag"]) == (412, '"1"')

        disabled = await client.post(f"{url}/disable", headers=AUTH | {"If-Match": '"1"'})
        assert (disabled.status_code, disabled.json()["version"]) == (200, 2)
        assert disabled.json()["definition"]["enabled"] is False
        await live(client, fresh_engine, disabled.json()["release"])
        assert (await evaluate(client, GRACE_READS_FIN_042))["result"] == "NOT_APPLICABLE"
        again = await client.post(f"{url}/disable", headers=AUTH | {"If-Match": '"2"'})
        assert (again.json()["version"], again.json()["release"]) == (2, None)  # no change, no release

        broken = SALES_READS | {"condition": {"attr": "subject.departement", "op": "eq", "value": "sales"}}
        invalid = await client.put(url, content=json.dumps(broken), headers=JSON | {"If-Match": '"2"'})
        assert invalid.status_code == 422
        assert invalid.json()["errors"] == [
            {
                "path": "policies.p-sales-read-finance.condition.attr",
                "message": "unknown attribute 'subject.departement'",
            }
        ]
        history = (await client.get(f"{url}/versions", headers=AUTH)).json()["items"]
        assert [v["version"] for v in history] == [1, 2]  # the invalid update stored nothing

        deleted = await client.delete(url, headers=AUTH | {"If-Match": '"2"'})
        assert deleted.status_code == 204
        assert (await client.get(url, headers=AUTH)).status_code == 404

        referenced = await client.delete(
            f"{BASE}/conditions/is-contractor", headers=AUTH | {"If-Match": '"1"'}
        )
        assert (referenced.status_code, referenced.json()["code"]) == (409, "STILL_REFERENCED")


async def test_s_2_53_rollback_and_a_second_instance_reloads(
    fresh_engine: AsyncEngine, redis_url: str
) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    url = url_of(fresh_engine)
    async with (
        running(fresh_engine, url, redis_url) as (_, writer),
        running(fresh_engine, url, redis_url) as (other_app, reader),
    ):
        await writer.post(f"{BASE}/policies", content=json.dumps(SALES_READS), headers=JSON)
        await live(writer, fresh_engine, 2)
        other: PolicyRuntime = other_app.state.policy_runtime
        for _ in range(50):  # the reader learns about release 2 through its reloader only
            if other.release is not None and other.release.release_no == 2:
                break
            await asyncio.sleep(0.05)
        assert (await evaluate(reader, GRACE_READS_FIN_042))["result"] == "PERMIT"

        rolled = await writer.post(f"{BASE}/releases/1/activate", headers=AUTH)
        assert rolled.status_code == 200
        assert (rolled.json()["active_release"], rolled.json()["generation"]) == (1, 3)
        for _ in range(50):
            if other.generation == 3:
                break
            await asyncio.sleep(0.05)
        assert other.release is not None
        assert other.release.release_no == 1
        assert (await evaluate(reader, GRACE_READS_FIN_042))["result"] == "NOT_APPLICABLE"
        missing = await writer.post(f"{BASE}/releases/99/activate", headers=AUTH)
        assert missing.status_code == 404


async def test_s_2_52_a_release_that_no_longer_compiles_keeps_the_previous_one(
    fresh_engine: AsyncEngine, redis_url: str
) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with running(fresh_engine, url_of(fresh_engine), redis_url) as (app, client):
        runtime: PolicyRuntime = app.state.policy_runtime
        before = runtime.release
        # Simulate a hand edit in the database, which the PAP would never store. Since migration 0006 only
        # a superuser who switches the triggers off can do it (threat T-06's residual risk).
        async with fresh_engine.begin() as conn:
            await conn.execute(text("SET LOCAL session_replication_role = replica"))
            await conn.execute(
                update(policies)
                .where(policies.c.policy_id == "p1-company-documents")
                .values(definition={"id": "p1-company-documents", "broken": True})
            )
        failed = await client.post(f"{BASE}/releases/1/activate", headers=AUTH)
        assert (failed.status_code, failed.json()["code"]) == (500, "ENGINE_FAILURE")  # corrupt data
        # Another instance moved the pointer: the reloader sees a new generation it cannot compile.
        async with fresh_engine.begin() as conn:
            await conn.execute(update(policy_state).values(generation=policy_state.c.generation + 1))
        await runtime.refresh(app.state.policy_service)
        assert runtime.release is before
        assert runtime.generation == 1
        ready = await client.get("/health/ready")
        assert ready.json()["components"]["policies"] == "UP"


async def test_a_draft_with_several_changes(fresh_engine: AsyncEngine, redis_url: str) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with running(fresh_engine, url_of(fresh_engine), redis_url) as (_, client):
        changes = {
            "notes": "sales may read finance, P5 limit unchanged",
            "changes": [
                {"kind": "policy", "id": "p-sales-read-finance", "mode": "create", "body": SALES_READS},
                {"kind": "policy", "id": "p9-service-reporting", "mode": "delete", "base_version": 1},
            ],
        }
        draft = await client.post(f"{BASE}/drafts", content=json.dumps(changes), headers=JSON)
        assert draft.status_code == 201, draft.text
        body = draft.json()
        assert (body["release_no"], body["base_release_no"], body["status"]) == (2, 1, "draft")
        assert "p-sales-read-finance@1" in body["policy_refs"]
        assert not any(r.startswith("p9-service-reporting@") for r in body["policy_refs"])
        assert [e["event"] for e in body["events"]] == ["created"]
        drafts = (await client.get(f"{BASE}/releases?status=draft", headers=AUTH)).json()
        assert [r["release_no"] for r in drafts["items"]] == [2]
        nothing = {
            "changes": [
                {"kind": "policy", "id": "p-sales-read-finance", "mode": "upsert", "body": SALES_READS}
            ]
        }
        same = await client.post(f"{BASE}/drafts", content=json.dumps(nothing), headers=JSON)
        assert (same.status_code, same.json()) == (200, None)
        bad = {"changes": [{"kind": "policy", "id": "p-x", "mode": "create"}]}
        missing = await client.post(f"{BASE}/drafts", content=json.dumps(bad), headers=JSON)
        assert (missing.status_code, missing.json()["code"]) == (422, "INVALID_POLICY")
