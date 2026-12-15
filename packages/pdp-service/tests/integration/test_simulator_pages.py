"""Simulator pages (admin, strict CSP) and the cross-site write guard of the admin APIs."""

import json

from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.seed.loader import load_seed

from .conftest import PDP_DIR
from .test_admin_api import AUTH, JSON, SALES_READS, running, url_of


async def test_pages_render_the_lifecycle_and_a_report(fresh_engine: AsyncEngine, redis_url: str) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with running(fresh_engine, url_of(fresh_engine), redis_url) as (_, client):
        page = await client.get("/admin/simulator", headers=AUTH)
        assert page.status_code == 200
        assert "script-src 'self'" in page.headers["Content-Security-Policy"]
        assert "<script>" not in page.text  # no inline script
        assert (await client.get("/admin/simulator")).status_code == 401
        console = await client.get("/dashboard", headers=AUTH)
        assert 'href="/admin/simulator/releases"' in console.text  # the admin sees the policy pages
        created = (
            await client.post("/api/v1/admin/policies", content=json.dumps(SALES_READS), headers=JSON)
        ).json()
        releases = await client.get("/admin/simulator/releases", headers=AUTH)
        assert 'data-action="approve" data-release="2"' in releases.text
        assert 'data-action="activate" data-release="1"' not in releases.text  # the active one has no action
        compared = await client.post(
            "/api/v1/admin/policy-sim/compare",
            content=json.dumps({"candidate": created["release"], "request_set": "policy-scenarios"}),
            headers=JSON,
        )
        report = await client.get(f"/admin/simulator/runs/{compared.json()['run_id']}", headers=AUTH)
        assert report.status_code == 200
        assert "Changed scenarios" in report.text
        runs = await client.get("/admin/simulator/runs", headers=AUTH)
        assert compared.json()["run_id"][:13] in runs.text
        missing = await client.get("/admin/simulator/runs/00000000-0000-0000-0000-000000000000", headers=AUTH)
        assert "No simulation run" in missing.text


async def test_admin_writes_from_another_origin_are_refused(
    fresh_engine: AsyncEngine, redis_url: str
) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with running(fresh_engine, url_of(fresh_engine), redis_url) as (_, client):
        url = "/api/v1/admin/releases/1/activate"
        for headers in ({"Origin": "https://attacker.example"}, {"Sec-Fetch-Site": "cross-site"}):
            refused = await client.post(url, headers=AUTH | headers)
            assert (refused.status_code, refused.json()["code"]) == (403, "FORBIDDEN")
        same = await client.post(
            url, headers=AUTH | {"Origin": "http://pdp", "Sec-Fetch-Site": "same-origin"}
        )
        assert same.status_code == 200  # release 1 is active: activating it again changes nothing
        reading = await client.get("/api/v1/admin/releases", headers=AUTH | {"Sec-Fetch-Site": "cross-site"})
        assert reading.status_code == 200  # reads are not writes
