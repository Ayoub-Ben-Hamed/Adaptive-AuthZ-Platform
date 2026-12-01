"""Safety properties of the combiner over every input combination (Hypothesis)."""

import uuid

from hypothesis import given
from hypothesis import strategies as st

from authz_core.decision.combiner import RiskView, StepUpState, combine
from authz_core.model.decision import Decision, PolicySummary, StepUpObligation
from authz_core.model.enums import Acr, Effect, PolicyResult, RiskLevel, Sensitivity
from authz_core.policy.model import Tier
from authz_core.policy.trace import EvaluationResult

policies = st.builds(
    lambda result, tier, age: EvaluationResult(
        result,
        tier,
        (),
        (StepUpObligation(max_age=age),) if age and result is PolicyResult.PERMIT else (),
        (),
    ),
    st.sampled_from(list(PolicyResult)),
    st.sampled_from([*Tier, None]),
    st.sampled_from([None, 300, 900]),
)
risks = st.one_of(
    st.builds(RiskView, st.sampled_from(list(RiskLevel)), st.sampled_from([*RiskLevel, None])),
    st.just(RiskView.unavailable()),
)
states = st.builds(StepUpState, st.sampled_from(list(Acr)), st.integers(0, 5000), st.booleans())


@given(policies, risks, st.sampled_from(list(Sensitivity)), states)
def test_safety(
    policy: EvaluationResult, risk: RiskView, sensitivity: Sensitivity, state: StepUpState
) -> None:
    out = combine(policy, risk, sensitivity, state)
    if out.decision is Effect.ALLOW:
        assert policy.result is PolicyResult.PERMIT  # only an explicit permit grants
        assert risk.level is not RiskLevel.CRITICAL
        if policy.obligations or risk.level is RiskLevel.HIGH or not risk.available:
            assert state.acr is Acr.MFA  # anything needing step-up is allowed only with MFA
    if out.decision is Effect.STEP_UP:
        assert state.possible
    # Every outcome builds a valid response body (the Decision invariants of Module 1).
    Decision(
        decision_id=uuid.uuid4(),
        decision=out.decision,
        reasons=out.reasons,
        obligations=out.obligations,
        policy=PolicySummary(result=policy.result),
        ttl_seconds=0,
    )
