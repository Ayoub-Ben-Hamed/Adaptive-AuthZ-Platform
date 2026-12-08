"""The shared decision step: explained traces (S-7-01, S-7-02) and ``explain`` never changing a result
(S-7-15). The service's equality with the simulator is tested in pdp-service (S-7-16)."""

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from authz_core.decision.combiner import RiskView, Step
from authz_core.decision.pipeline import decide, sensitivity_of, step_up_state
from authz_core.model.enums import Acr, Effect, RiskLevel, Sensitivity
from authz_core.pip.attributes import Attributes
from authz_core.policy.codec import decode_attributes
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import NamedCondition, Policy, Tier
from authz_core.policy.trace import Outcome, SkipReason

REPOSITORY = Path(__file__).resolve().parents[4]
SEED = REPOSITORY / "packages" / "pdp-service" / "seed"
RELEASE = compile_release(
    [
        VersionedPolicy(Policy.model_validate_json(p.read_bytes()), 1)
        for p in sorted(SEED.glob("policies/*.json"))
    ],
    [NamedCondition.model_validate_json(p.read_bytes()) for p in sorted(SEED.glob("conditions/*.json"))],
    release_no=1,
)
CASES: dict[str, dict[str, Any]] = {
    c["id"]: c
    for c in json.loads((REPOSITORY / "tests/fixtures/policy-scenarios.json").read_text(encoding="utf-8"))[
        "cases"
    ]
}


def bag(case_id: str) -> Attributes:
    return decode_attributes(CASES[case_id]["attributes"])


LOW = RiskView(RiskLevel.LOW, None)


def test_s_7_02_a_guardrail_deny_shows_the_standard_policies_it_short_circuited() -> None:
    trace = decide(bag("X-03"), RELEASE, LOW, explain=True)  # alice reads an HR document
    assert trace.outcome.step is Step.POLICY_DENY
    assert trace.evaluation.matched == ("g6-hr-data@1",)
    decided_earlier = [
        s.policy for s in trace.evaluation.skipped if s.reason is SkipReason.EARLIER_TIER_DECIDED
    ]
    assert decided_earlier == [
        "p1-company-documents@1",
        "p2-department-documents@1",
        "p3-high-documents@1",
        "p9-service-reporting@1",
    ]
    tiers = [(t.tier, t.outcome, t.final) for t in trace.evaluation.tiers]
    assert tiers == [
        (Tier.GUARDRAIL, Outcome.DENY, True),
        (Tier.STANDARD, None, False),
        (Tier.BREAK_GLASS, None, False),
    ]


def test_s_7_01_every_policy_of_the_release_appears_once_evaluated_or_skipped() -> None:
    trace = decide(bag("D-02"), RELEASE, LOW, explain=True)  # alice reads fin-042
    evaluated = [t.policy for t in trace.evaluation.trace]
    skipped = [s.policy for s in trace.evaluation.skipped]
    assert sorted(evaluated + skipped) == sorted(p.ref for p in RELEASE.policies)
    assert "p2-department-documents@1" in trace.evaluation.matched
    assert {s.reason for s in trace.evaluation.skipped} == {SkipReason.TARGET}
    assert (trace.outcome.decision, trace.outcome.step) == (Effect.ALLOW, Step.MATRIX_ALLOW)
    assert trace.cache.cacheable


def test_inputs_derived_from_the_bag() -> None:
    attrs = dict(bag("D-02"))
    assert sensitivity_of(attrs) is Sensitivity.MEDIUM
    del attrs["resource.sensitivity"]
    assert sensitivity_of(attrs) is Sensitivity.HIGH  # unknown resource
    attrs |= {
        "env.acr": "mfa",
        "env.auth_age_seconds": 120,
        "subject.mfa_enrolled": True,
        "env.channel": "web",
    }
    assert step_up_state(attrs) == step_up_state(Attributes(attrs))
    state = step_up_state(attrs)
    assert (state.acr, state.auth_age_seconds, state.possible) == (Acr.MFA, 120, True)
    assert step_up_state(attrs | {"env.channel": "api"}).possible is False
    assert step_up_state({k: v for k, v in attrs.items() if k != "subject.mfa_enrolled"}).possible is False


RISKS = st.builds(
    RiskView,
    st.sampled_from(RiskLevel),
    st.none() | st.sampled_from(RiskLevel),
    st.booleans(),
)


@settings(max_examples=400)
@given(
    st.sampled_from(sorted(CASES)),
    RISKS,
    st.booleans(),
    st.sets(
        st.sampled_from(sorted({k for c in CASES for k in bag(c)} - {"action", "resource.type", "env.acr"}))
    ),
)
def test_s_7_15_explain_never_changes_the_decision(
    case_id: str, risk: RiskView, break_glass: bool, dropped: set[str]
) -> None:
    values = {k: v for k, v in bag(case_id).items() if k not in dropped}
    values["env.break_glass"] = break_glass
    attrs = Attributes(values)
    plain, explained = decide(attrs, RELEASE, risk), decide(attrs, RELEASE, risk, explain=True)
    assert explained.outcome == plain.outcome
    assert explained.cache == plain.cache
    assert replace(explained.evaluation, skipped=(), tiers=()) == plain.evaluation
    assert (plain.evaluation.skipped, plain.evaluation.tiers) == ((), ())
    refs = [t.policy for t in explained.evaluation.trace] + [s.policy for s in explained.evaluation.skipped]
    assert sorted(refs) == sorted(p.ref for p in RELEASE.policies)
