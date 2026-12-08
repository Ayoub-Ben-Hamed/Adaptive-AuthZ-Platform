"""The policy simulator over HTTP: the trace of a dry run and a what-if, error cases (S-7-05), a compare
that unlocks approval, and a replay polled to completion."""

import asyncio
import json
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.seed.loader import load_seed

from .conftest import PDP_DIR
from .test_admin_api import AUTH, JSON, SALES_READS, request_body, running, url_of

SIM = "/api/v1/admin/policy-sim"
ADMIN = "/api/v1/admin"


async def post(client: Any, path: str, body: dict[str, Any], status: int = 200) -> dict[str, Any]:
    response = await client.post(path, content=json.dumps(body), headers=JSON)
    assert response.status_code == status, response.text
    data: dict[str, Any] = response.json()
    return data


async def test_dry_run_what_if_compare_approve_and_replay_over_http(
    fresh_engine: AsyncEngine, redis_url: str
) -> None:
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with running(fresh_engine, url_of(fresh_engine), redis_url) as (_, client):
        request = request_body("bob", "expense", "exp-1001", "approve")["request"]
        dry = await post(client, f"{SIM}/evaluate", {"request": request})
        assert (dry["decision"], dry["preempted"], dry["policy_result"]) == (
            "DENY",
            "SESSION_UNKNOWN",
            "PERMIT",
        )
        assert {p["policy"] for p in dry["policies"] if p["evaluated"]} >= {"p5-expense-approve-manager@1"}
        assert {t["tier"]: t["final"] for t in dry["tiers"]} == {
            "GUARDRAIL": False,
            "STANDARD": True,
            "BREAK_GLASS": False,
        }
        what_if = await post(
            client,
            f"{SIM}/evaluate",
            {"request": request, "overrides": {"resource.amount": "6000.00"}, "risk": {"level": "LOW"}},
        )
        # bob is also a finance director: above 5000.00 P5 stops and P6 permits with a step-up.
        assert (what_if["decision"], what_if["matched"]) == ("STEP_UP", ["p6-expense-approve-director@1"])
        assert next(a for a in what_if["attributes"] if a["path"] == "resource.amount") == {
            "path": "resource.amount",
            "value": "6000.00",
            "source": "override",
        }
        assert (what_if["step"], what_if["risk"]["source"]) == ("8: step-up required", "override")

        bad = await post(
            client, f"{SIM}/evaluate", {"request": request, "overrides": {"resource.colour": "red"}}, 400
        )
        assert (bad["code"], bad["errors"][0]["path"]) == ("INVALID_REQUEST", "resource.colour")
        typed = await post(
            client, f"{SIM}/evaluate", {"request": request, "overrides": {"resource.amount": 1.5}}, 400
        )
        assert typed["errors"][0]["path"] == "resource.amount"
        missing = await post(client, f"{SIM}/evaluate", {"request": request, "release": 99}, 404)
        assert missing["code"] == "NOT_FOUND"
        form = await client.post(
            f"{SIM}/evaluate", content="x", headers=AUTH | {"Content-Type": "text/plain"}
        )
        assert form.status_code == 415
        anonymous = await client.post(
            f"{SIM}/evaluate",
            content=json.dumps({"request": request}),
            headers={"Content-Type": "application/json"},
        )
        assert anonymous.status_code == 401

        created = await post(client, f"{ADMIN}/policies", SALES_READS, 201)
        draft = created["release"]
        compared = await post(
            client, f"{SIM}/compare", {"candidate": draft, "request_set": "policy-scenarios"}
        )
        assert (compared["baseline"], compared["summary"]["expectations_unmet"]) == (1, [])
        approved = await post(
            client, f"{ADMIN}/releases/{draft}/approve", {"note": "compared on the scenarios"}
        )
        assert (approved["status"], approved["events"][-1]["run_id"]) == ("approved", compared["run_id"])

        queued = await post(
            client,
            f"{SIM}/replays",
            {"candidate": draft, "from": "2026-11-23T00:00:00Z", "to": "2026-11-23T10:00:00Z"},
            202,
        )
        for _ in range(100):
            run = (await client.get(queued["status_url"], headers=AUTH)).json()
            if run["status"] in ("done", "failed"):
                break
            await asyncio.sleep(0.05)
        assert (run["status"], run["summary"]["rows"]) == ("done", 0), run
        listed = (await client.get(f"{SIM}/runs", headers=AUTH)).json()["items"]
        assert [r["kind"] for r in listed] == ["replay", "compare"]
        too_long = await post(
            client,
            f"{SIM}/replays",
            {"candidate": draft, "from": "2026-01-01T00:00:00Z", "to": "2026-11-23T00:00:00Z"},
            400,
        )
        assert too_long["code"] == "INVALID_REQUEST"
