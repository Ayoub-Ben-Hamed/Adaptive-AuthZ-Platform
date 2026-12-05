"""The audit API on the real app: decisions made through ``/authorize`` are found by correlation id and
explained (S-6-01, S-6-02, S-6-13), and keyset pages cover every row exactly once while new rows arrive
(S-6-18)."""

import base64
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import date
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from authz_pdp.audit.partitions import create_month
from authz_pdp.main import create_app
from authz_pdp.seed.loader import load_seed
from authz_pdp.settings import Env, Settings

from .audit_data import at, load, records
from .conftest import PDP_DIR, as_app
from .test_decision_live import NOW, PEP, PRODUCER, body, flushed, login

AUDITOR = {"Authorization": "Basic " + base64.b64encode(b"auditor:auditor-password").decode()}


@asynccontextmanager
async def app_client(owner: AsyncEngine, redis_url: str) -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    owner_url = owner.url.render_as_string(hide_password=False)
    runtime = create_async_engine(as_app(owner_url))
    settings = Settings(
        env=Env.TEST,
        database_url=as_app(owner_url),  # type: ignore[arg-type]
        owner_database_url=owner_url,  # type: ignore[arg-type]
        redis_url=redis_url,  # type: ignore[arg-type]
        pep_api_keys=f"demo-app:{PEP}",  # type: ignore[arg-type]
        event_producer_api_key=PRODUCER,  # type: ignore[arg-type]
        auditor_user="auditor",
        auditor_password="auditor-password",  # type: ignore[arg-type]
        decision_deadline_ms=2000,
    )
    app = create_app(settings, engine=runtime, clock=lambda: NOW)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
                yield client, app
    finally:
        await runtime.dispose()


async def decide(client: httpx.AsyncClient, payload: dict[str, Any], request_id: str) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/authorize", json=payload, headers={"X-Api-Key": PEP, "X-Request-Id": request_id}
    )
    assert response.status_code == 200, response.text
    assert response.headers["X-Request-Id"] == request_id
    decision: dict[str, Any] = response.json()
    return decision


async def test_decisions_are_found_by_correlation_id_and_explained(
    fresh_engine: AsyncEngine, redis_url: str, app_role: str
) -> None:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with fresh_engine.begin() as conn:
        await create_month(conn, date(NOW.year, NOW.month, 1))
    async with app_client(fresh_engine, redis_url) as (client, app):
        await login(client, "alice", "dev-alice-laptop")
        await login(client, "bob", "dev-bob-laptop")
        first = await decide(client, body("alice", "document", "fin-042", "read"), "req-first")
        hit = await decide(client, body("alice", "document", "fin-042", "read"), "req-hit")
        step = await decide(client, body("bob", "expense", "exp-1002", "approve"), "req-step")
        await app.state.audit.drained()
        window = "from=2026-11-23T08:00:00Z&to=2026-11-23T10:00:00Z"  # the frozen clock is the exclusive end
        found = await client.get(f"/api/v1/audit/decisions?correlation_id=req-step&{window}", headers=AUDITOR)
        assert found.status_code == 200, found.text
        (item,) = found.json()["items"]
        assert (item["decision_id"], item["decision"], item["pep_id"]) == (
            step["decision_id"],
            "STEP_UP",
            "demo-app",
        )
        why = (
            await client.get(f"/api/v1/audit/decisions/{step['decision_id']}/explanation", headers=AUDITOR)
        ).json()
        assert why["summary"].startswith("STEP_UP for bob to approve expense exp-1002")
        cached = (
            await client.get(f"/api/v1/audit/decisions/{hit['decision_id']}/explanation", headers=AUDITOR)
        ).json()
        assert first["decision_id"] in cached["steps"][1]["lines"][0]
        full = (await client.get(f"/api/v1/audit/decisions/{first['decision_id']}", headers=AUDITOR)).json()
        assert full["detail"]["request"]["context"]["ip_network"] == "198.51.100.0/24"
        assert len(full["record_hash"]) == 64
        missing = await client.get(f"/api/v1/audit/decisions/{uuid.uuid4()}", headers=AUDITOR)
        assert missing.status_code == 404
        stats = await client.get(f"/api/v1/audit/stats/decisions_over_time?{window}", headers=AUDITOR)
        assert stats.status_code == 200, stats.text
        assert sum(r["allow"] + r["step_up"] + r["deny"] for r in stats.json()["result"]) == 3
        health = (await client.get("/api/v1/audit/health", headers=AUDITOR)).json()
        assert (health["written"], health["lost"], health["pending"]) == (3, 0, 0)


async def test_s_6_18_keyset_pages_cover_every_row_once_while_rows_arrive(
    fresh_engine: AsyncEngine, redis_url: str, app_role: str
) -> None:
    runtime = create_async_engine(as_app(fresh_engine.url.render_as_string(hide_password=False)))
    rows = [r for r in records() if at("2026-11-02T00:00:00Z") <= r.decided_at < at("2026-11-03T00:00:00Z")]
    await load(fresh_engine, runtime, rows)
    async with app_client(fresh_engine, redis_url) as (client, _):
        query = "from=2026-11-02T00:00:00Z&to=2026-11-03T00:00:00Z&limit=7"
        seen: list[str] = []
        cursor: str | None = None
        newer = [r for r in records() if r.decided_at == at("2026-11-02T23:33:00Z")]
        while True:
            url = f"/api/v1/audit/decisions?{query}" + (f"&cursor={cursor}" if cursor else "")
            page = (await client.get(url, headers=AUDITOR)).json()
            seen += [i["decision_id"] for i in page["items"]]
            if len(seen) == 7:  # after page 1, a new row newer than everything already listed arrives
                await load(fresh_engine, runtime, newer)
            cursor = page["next_cursor"]
            if cursor is None:
                break
        assert sorted(seen) == sorted(str(r.decision_id) for r in rows)
        window = "from=2026-11-02T00:00:00Z&to=2026-11-03T00:00:00Z"
        by_reason = await client.get(
            f"/api/v1/audit/decisions?{window}&reason=RISK_UNAVAILABLE", headers=AUDITOR
        )
        assert by_reason.status_code == 200, by_reason.text
        assert len(by_reason.json()["items"]) == 2  # G12
        by_policy = (await client.get(f"/api/v1/audit/decisions?{window}&policy=B1", headers=AUDITOR)).json()
        assert [i["subject_id"] for i in by_policy["items"]] == ["erin"]  # G10
    await runtime.dispose()
