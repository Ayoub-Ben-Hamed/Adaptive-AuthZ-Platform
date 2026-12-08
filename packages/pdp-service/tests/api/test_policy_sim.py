"""The policy simulator against production on the harness: equal decisions on every hand-written scenario
(S-7-16), full traces (S-7-01, S-7-02), what-if (S-7-03, S-7-04), unknown sessions, compare (S-7-06)."""

import json
from datetime import datetime
from typing import Any

import pytest

from authz_core.model import AuthorizationRequest, Effect, ReasonCode
from authz_core.policy.trace import SkipReason

from .harness import NOW, Pdp
from .sim_harness import FIXTURE, MemoryRuns, edited_release, simulator

CASES: list[dict[str, Any]] = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def request_of(case: dict[str, Any]) -> AuthorizationRequest:
    return AuthorizationRequest.model_validate_json(json.dumps(case["request"]))


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
async def test_s_7_16_the_simulator_decides_what_authorize_decides(case: dict[str, Any]) -> None:
    pdp = Pdp(datetime.fromisoformat(case.get("now", NOW.isoformat())))
    request = request_of(case)
    ctx = request.context
    await pdp.login(request.subject.id, session=ctx.session_id, ip=str(ctx.ip), device=ctx.device_id)
    sim = simulator(pdp)
    simulated = await sim.dry_run(request)  # first: production records SENSITIVE_ACTION, the simulator not
    response = await pdp.post(case["request"])
    assert response.status_code == 200, response.text
    real = response.json()
    assert (simulated.decision.value, [r.value for r in simulated.reasons]) == (
        real["decision"],
        real["reasons"],
    )
    assert sorted(simulated.trace.evaluation.matched) == sorted(real["policy"]["matched"])


async def test_s_7_01_dry_run_traces_every_policy_and_names_each_input_source() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    run = await simulator(pdp).dry_run(request_of(next(c for c in CASES if c["id"] == "D-02")))
    evaluated = {t.policy for t in run.trace.evaluation.trace}
    skipped = {s.policy for s in run.trace.evaluation.skipped}
    release = pdp.runtime.release
    assert release is not None
    assert evaluated | skipped == {p.ref for p in release.policies}
    assert (run.decision, run.risk_source, run.release_no) == (Effect.ALLOW, "live", 1)
    assert run.assessment is not None
    assert {k: run.sources[k] for k in ("subject.department", "env.time", "env.ip", "env.network_type")} == {
        "subject.department": "pip",
        "env.time": "clock",
        "env.ip": "request",
        "env.network_type": "ip_table",
    }


async def test_s_7_02_a_guardrail_deny_lists_the_short_circuited_policies() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    run = await simulator(pdp).dry_run(request_of(next(c for c in CASES if c["id"] == "X-03")))
    assert run.reasons == (ReasonCode.GUARDRAIL_DENY,)
    assert {
        s.policy for s in run.trace.evaluation.skipped if s.reason is SkipReason.EARLIER_TIER_DECIDED
    } == {
        "p1-company-documents@1",
        "p2-department-documents@1",
        "p3-high-documents@1",
        "p9-service-reporting@1",
    }


async def test_s_7_03_what_if_amount_moves_bob_from_p6_to_p5() -> None:
    pdp = Pdp()
    await pdp.login("bob")
    sim = simulator(pdp)
    request = request_of(next(c for c in CASES if c["id"] == "D-21"))
    before = await sim.dry_run(request)
    after = await sim.dry_run(request, overrides={"resource.amount": "4000.00"})
    assert (before.decision, before.trace.evaluation.matched) == (
        Effect.STEP_UP,
        ("p6-expense-approve-director@1",),
    )
    assert (after.decision, after.trace.evaluation.matched) == (
        Effect.ALLOW,
        ("p5-expense-approve-manager@1",),
    )
    assert after.sources["resource.amount"] == "override"


async def test_s_7_04_what_if_risk_high_on_a_high_document() -> None:
    pdp = Pdp()  # no login: a risk override skips the session check, the question is the matrix
    run = await simulator(pdp).dry_run(
        request_of(next(c for c in CASES if c["id"] == "D-06")), risk={"level": "HIGH"}
    )
    assert (run.decision, run.reasons[-1], run.risk_source) == (
        Effect.DENY,
        ReasonCode.RISK_TOO_HIGH_FOR_SENSITIVITY,
        "override",
    )


async def test_an_unknown_session_is_denied_as_production_does_and_still_traced() -> None:
    run = await simulator(Pdp()).dry_run(request_of(next(c for c in CASES if c["id"] == "D-02")))
    assert (run.decision, run.reasons) == (Effect.DENY, (ReasonCode.SESSION_UNKNOWN,))
    assert run.trace.evaluation.matched == ("p2-department-documents@1",)  # what the policies would say


LOWER_P5 = edited_release(
    2,
    {
        "p5-expense-approve-manager": lambda d: (
            d
            | {
                "condition": {
                    "all": [
                        d["condition"]["all"][0],
                        {"attr": "resource.amount", "op": "lte", "value": "250.00"},
                    ]
                }
            }
        )
    },
)


async def test_s_7_06_compare_on_the_hand_written_scenarios() -> None:
    runs = MemoryRuns()
    sim = simulator(Pdp(), LOWER_P5, runs=runs)
    same = await sim.compare(1, baseline_no=1, request_set="policy-scenarios", actor="admin")
    assert same.summary()["changed"] == 0
    assert same.summary()["expectations_unmet"] == []  # the seed release meets every hand-written expectation
    report = await sim.compare(2, request_set="policy-scenarios", actor="admin")
    summary = report.summary()
    # Only D-20 uses P5 (300 EUR by bob as manager): above the lowered 250 EUR limit nothing permits.
    assert (summary["rows"], summary["changed_ids"], summary["expectations_unmet"]) == (
        len(CASES),
        ["D-20"],
        ["D-20"],
    )
    item = next(i for i in report.items if i.id == "D-20")
    assert (item.baseline.outcome.decision, item.candidate.outcome.decision) == (Effect.ALLOW, Effect.DENY)
    stored = runs.runs[report.run_id]
    assert (stored["status"], stored["candidate"], stored["baseline"]) == ("done", 2, 1)
    assert {"from": "ALLOW", "to": "DENY", "count": 1} in stored["summary"]["transitions"]
