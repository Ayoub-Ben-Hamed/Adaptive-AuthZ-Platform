"""Replay on real Postgres and Redis (S-7-07): decisions made through ``/authorize`` are replayed under a
draft, and the impact report equals the hand-written ``tests/fixtures/replay-dataset.json``. Then the
draft can be approved on that replay, and a run left running by a stopped PDP is failed at start (S-7-18).
"""

import json
import uuid
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.policy.lifecycle import RunKind, RunStatus
from authz_pdp.adapters.postgres.policy_store import Kind
from authz_pdp.adapters.postgres.tables import simulation_runs
from authz_pdp.application.policy_service import Change, PolicyService, parse
from authz_pdp.audit.partitions import create_month
from authz_pdp.policy_sim.ports import HistoryFilter
from authz_pdp.policy_sim.runs import INTERRUPTED
from authz_pdp.seed.loader import load_seed

from .conftest import PDP_DIR
from .test_audit_api_live import app_client, decide
from .test_decision_live import NOW, body, flushed, login

DATASET: dict[str, Any] = json.loads(
    (Path(__file__).resolve().parents[4] / "tests/fixtures/replay-dataset.json").read_text(encoding="utf-8")
)


async def lower_p5(service: PolicyService) -> int:
    """Draft the candidate of the fixture: P5's limit from 5000.00 to 250.00."""
    current = await service.get(Kind.POLICY, "p5-expense-approve-manager")
    doc = current.definition
    condition = {
        "all": [doc["condition"]["all"][0], {"attr": "resource.amount", "op": "lte", "value": "250.00"}]
    }
    body_ = parse(Kind.POLICY, doc | {"condition": condition})
    published = await service.apply(
        [Change(Kind.POLICY, "p5-expense-approve-manager", "update", body_, current.version)], "admin"
    )
    assert published.release is not None
    assert published.release.release_no is not None
    return published.release.release_no


async def test_s_7_07_replay_matches_the_hand_written_impact(
    fresh_engine: AsyncEngine, redis_url: str, app_role: str
) -> None:
    assert datetime.fromisoformat(DATASET["now"]) == NOW
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with fresh_engine.begin() as conn:
        await create_month(conn, date(NOW.year, NOW.month, 1))
    async with app_client(fresh_engine, redis_url) as (client, app):
        for item in DATASET["logins"]:
            await login(client, item["user"], item["device"])
        decided: dict[str, dict[str, Any]] = {}
        for r in DATASET["requests"]:
            decided[r["id"]] = await decide(
                client, body(r["subject"], r["type"], r["resource"], r["action"]), r["id"]
            )
            assert decided[r["id"]]["decision"] == r["recorded"], r["id"]
        await app.state.audit.drained()
        candidate = await lower_p5(app.state.policy_service)
        sim = app.state.policy_simulator
        window = HistoryFilter(NOW - timedelta(hours=1), NOW + timedelta(microseconds=1))
        run_id = await sim.start_replay(candidate, window, baseline_no=None, actor="admin")
        await sim.wait()
        run = await app.state.simulation_runs.get(run_id)
        assert run is not None
        assert run.status is RunStatus.DONE, run.error
        summary, expected = run.summary, DATASET["expected"]
        assert summary is not None
        for key in (
            "rows",
            "replayed",
            "changed",
            "reproduced",
            "not_replayable",
            "by_subject",
            "by_resource",
            "by_policy",
        ):
            assert summary[key] == expected[key], key
        cells = {f"{t['from']}->{t['to']}": t["count"] for t in summary["transitions"] if t["count"]}
        assert cells == expected["transitions"]
        flipped = {s["decision_id"] for s in (run.samples or {})["ALLOW->DENY"]}
        assert flipped == {decided["R1"]["decision_id"], decided["R2"]["decision_id"]}
        assert summary["reconstructed_rows"] == 0  # every path the policies read is in the records

        approved = await app.state.policy_service.approve(candidate, "admin", "replayed the last hour")
        assert (approved.status.value, approved.events[-1].run_id) == ("approved", run_id)
        assert [e.event.value for e in approved.events] == ["created", "simulated", "approved"]


async def test_s_7_18_a_run_left_running_is_failed_at_start(
    fresh_engine: AsyncEngine, redis_url: str, app_role: str
) -> None:
    await flushed(redis_url)
    await load_seed(fresh_engine, PDP_DIR / "seed")
    async with fresh_engine.begin() as conn:
        await conn.execute(
            insert(simulation_runs).values(
                run_id=uuid.uuid4(),
                kind=RunKind.REPLAY.value,
                status=RunStatus.RUNNING.value,
                candidate_release_no=1,
                params={},
                created_by="admin",
            )
        )
    async with app_client(fresh_engine, redis_url) as (_, app):
        (run,) = await app.state.simulation_runs.recent()
        assert (run.status, run.error) == (RunStatus.FAILED, INTERRUPTED)
