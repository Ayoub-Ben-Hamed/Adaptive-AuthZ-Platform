"""The dashboard pages on the hand-built dataset: the gate, the CSP, what each page shows, and that text
stored in the audit is escaped (a correlation id is caller-chosen text in other systems)."""

import base64
import dataclasses
import json
import re
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from authz_pdp.adapters.postgres.audit import AuditWriter, PostgresAuditSink
from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings

from .audit_data import load, records
from .conftest import as_app, own_database

CLOCK = datetime(2026, 11, 2, 23, 40, tzinfo=UTC)  # the 24 h range ends at 2026-11-03 00:00
AUDITOR = {"Authorization": "Basic " + base64.b64encode(b"auditor:auditor-password").decode()}
HOSTILE = "<script>alert(1)</script>"
Client = tuple[httpx.AsyncClient, str]


@pytest.fixture(scope="module")
async def client(database_url: str, app_role: str) -> AsyncIterator[tuple[httpx.AsyncClient, str]]:
    async with own_database(database_url) as owner:
        runtime: AsyncEngine = create_async_engine(as_app(owner.url.render_as_string(hide_password=False)))
        rows = records()
        hostile = dataclasses.replace(rows[0], decision_id=uuid.uuid7(), correlation_id=HOSTILE)
        await load(owner, runtime, [*rows, hostile])
        settings = Settings(
            env=Env.TEST,
            database_url="postgresql+asyncpg://unused/unused",  # type: ignore[arg-type]
            redis_url="redis://unused",  # type: ignore[arg-type]
            auditor_user="auditor",
            auditor_password="auditor-password",  # type: ignore[arg-type]
        )
        app = create_app(settings, clock=lambda: CLOCK)
        app.state.engine = runtime  # no lifespan: the pages need the engine and the writer only
        app.state.audit = AuditWriter(PostgresAuditSink(runtime), clock=lambda: CLOCK)
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as c:
            yield c, str(hostile.decision_id)
        await runtime.dispose()


async def test_pages_need_credentials(client: tuple[httpx.AsyncClient, str]) -> None:
    c, _ = client
    for path in ("/dashboard", "/dashboard/users", "/dashboard/decisions", "/dashboard/health"):
        assert (await c.get(path)).status_code == 401
    assert (await c.get("/dashboard/static/dashboard.css")).status_code == 200  # no data in static files


async def test_overview_shows_the_windows_numbers_under_a_strict_csp(
    client: tuple[httpx.AsyncClient, str],
) -> None:
    c, _ = client
    page = await c.get("/dashboard?range=24h", headers=AUDITOR)
    assert page.status_code == 200, page.text
    assert "script-src 'self'" in page.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    html = page.text
    assert (
        re.search(r"<script(?![^>]*\bsrc=)(?![^>]*application/json)[^>]*>", html) is None
    )  # no inline script
    assert "style=" not in html
    for fragment in ("Decisions", "Deny rate", "mallory", "INC-4711", "ATTRIBUTES_UNAVAILABLE", "75.0 %"):
        assert fragment in html, fragment
    block = re.search(r'<script type="application/json" id="chart-data">(.*?)</script>', html, re.DOTALL)
    assert block is not None
    charts = json.loads(block.group(1))
    assert (
        sum(r["deny"] for r in charts["decisions"]) == 13 + 5
    )  # G8 9 + G9 4 + G11 3 + G12 2 (G14b is outside)


async def test_the_auditor_sees_no_policy_section(client: Client) -> None:
    c, _ = client
    html = (await c.get("/dashboard", headers=AUDITOR)).text
    assert "/admin/simulator" not in html  # admin-only pages are not offered to the auditor
    assert "auditor" in html


async def test_users_page_flags_the_spike(client: tuple[httpx.AsyncClient, str]) -> None:
    c, _ = client
    html = (await c.get("/dashboard/users", headers=AUDITOR)).text
    spikes = html.split("Most denied users")[0]
    assert "mallory" in spikes
    assert "erin" not in spikes


async def test_decision_list_filters_and_explanation_escapes_stored_text(
    client: tuple[httpx.AsyncClient, str],
) -> None:
    c, hostile = client
    listed = (
        await c.get("/dashboard/decisions?range=24h&subject_id=erin&decision=DENY", headers=AUDITOR)
    ).text
    assert listed.count("ops-console-prod") == 4
    page = (await c.get(f"/dashboard/decisions/{hostile}", headers=AUDITOR)).text
    assert HOSTILE not in page
    assert "&lt;script&gt;" in page


async def test_health_page_shows_the_chain(client: tuple[httpx.AsyncClient, str]) -> None:
    c, _ = client
    html = (await c.get("/dashboard/health", headers=AUDITOR)).text
    assert "intact" in html
    assert "records missing" not in html


async def test_policy_links_filter_the_decision_list(client: Client) -> None:
    c, _ = client
    overview = (await c.get("/dashboard?range=24h", headers=AUDITOR)).text
    assert "/dashboard/decisions?range=24h&policy=G6" in overview
    listed = (await c.get("/dashboard/decisions?range=24h&policy=B1", headers=AUDITOR)).text
    assert listed.count("ops-console-prod") == 1  # only erin's break-glass grant applied B1
    assert "2026-11-02 05:00:00" in listed  # readable time, not ISO with microseconds
