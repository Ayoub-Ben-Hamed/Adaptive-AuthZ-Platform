"""A replay reads back what ``audit.build`` wrote: for every hand-written policy scenario, the detail the
PDP stores reproduces the decision with no PIP at all (Module 7, C6: the record comes first)."""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from authz_core.decision.combiner import RiskView
from authz_core.decision.pipeline import decide
from authz_core.model import AuthorizationRequest, Decision, PolicySummary, RiskLevel
from authz_core.pip.ipintel import IpInfo, Location, NetworkType, Reputation
from authz_core.policy.codec import decode_attributes
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import NamedCondition, Policy
from authz_core.simulation.replay import NotReplayable, RecordedDecision, read_record, reconstruct
from authz_pdp.audit.build import Trace, build

REPOSITORY = Path(__file__).resolve().parents[4]
SEED = REPOSITORY / "packages" / "pdp-service" / "seed"
RELEASE = compile_release(
    [
        VersionedPolicy(Policy.model_validate_json(p.read_bytes()), 1)
        for p in sorted(SEED.glob("policies/*.json"))
    ],
    [NamedCondition.model_validate_json(p.read_bytes()) for p in sorted(SEED.glob("conditions/*.json"))],
    release_no=7,
)
CASES: list[dict[str, Any]] = json.loads(
    (REPOSITORY / "tests/fixtures/policy-scenarios.json").read_text(encoding="utf-8")
)["cases"]
RISKS = [RiskView(RiskLevel.LOW, None), RiskView(RiskLevel.HIGH, RiskLevel.LOW), RiskView.unavailable()]


def stored(case: dict[str, Any], risk: RiskView) -> tuple[RecordedDecision, Decision]:
    """Decide a fixture case as the PDP does and build its audit record."""
    attrs = decode_attributes(case["attributes"])
    request = AuthorizationRequest.model_validate_json(json.dumps(case["request"]))
    step = decide(attrs, RELEASE, risk)
    network = None
    if "env.network_type" in attrs:
        country = attrs.get("env.country")
        location = Location(0.0, 0.0, str(country)) if country else None
        network = IpInfo(NetworkType(str(attrs["env.network_type"])), Reputation.OK, location, "test")
    trace = Trace(
        sensitivity=step.sensitivity,
        network=network,
        risk_view=risk,
        evaluation=step.evaluation,
        step_up=step.step_up,
        release_no=7,
        generation=1,
        cache=step.cache.reason,
    )
    decision = Decision(
        decision_id=uuid.uuid4(),
        decision=step.outcome.decision,
        reasons=step.outcome.reasons,
        obligations=step.outcome.obligations,
        policy=PolicySummary(result=step.evaluation.result, matched=step.evaluation.matched, release=7),
        ttl_seconds=0,
    )
    at = attrs["env.time"]
    assert isinstance(at, datetime)
    record = build(
        request=request,
        decision=decision,
        trace=trace,
        pep_id="demo-app",
        correlation="c",
        decided_at=at.astimezone(UTC),
        latency_ms=1.0,
    )
    rec = RecordedDecision(
        record.decision_id, record.decided_at, record.decision, record.release_no, False, record.detail
    )
    return rec, decision


@pytest.mark.parametrize("risk", RISKS, ids=["low", "high-projected-low", "unavailable"])
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_the_stored_record_alone_reproduces_the_decision(case: dict[str, Any], risk: RiskView) -> None:
    rec, decision = stored(case, risk)
    inputs = read_record(rec)
    assert not isinstance(inputs, NotReplayable)
    assert inputs.risk == risk
    replayed = decide(reconstruct(inputs, None, None, None), RELEASE, inputs.risk)
    assert (replayed.outcome.decision, replayed.outcome.reasons) == (decision.decision, decision.reasons)
    assert replayed.evaluation.matched == decision.policy.matched
