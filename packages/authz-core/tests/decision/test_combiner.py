"""The combiner against decision-model.md: every matrix cell, every algorithm step, every edge case
(S-4-45 to S-4-57)."""

import pytest

from authz_core.decision.combiner import MATRIX, Outcome, RiskView, Step, StepUpState, combine
from authz_core.model.decision import StepUpObligation, TerminateSessionObligation
from authz_core.model.enums import Acr, Effect, PolicyResult, ReasonCode, RiskLevel, Sensitivity
from authz_core.policy.model import Tier
from authz_core.policy.trace import EvaluationResult

R = ReasonCode
L = RiskLevel
S = Sensitivity
A, U, D = Effect.ALLOW, Effect.STEP_UP, Effect.DENY
PWD = StepUpState(Acr.PWD, 60, possible=True)


def policy(
    result: PolicyResult = PolicyResult.PERMIT,
    tier: Tier | None = Tier.STANDARD,
    step_up: int | None = None,
    advice: tuple[str, ...] = (),
) -> EvaluationResult:
    obligations = (StepUpObligation(max_age=step_up),) if step_up else ()
    return EvaluationResult(result, tier, ("p@1",), obligations, advice)


def risk(level: L, projected: L | None = None) -> RiskView:
    return RiskView(level, projected)


@pytest.mark.parametrize(
    ("level", "sensitivity", "expected"),
    [(level, sens, MATRIX[level][sens]) for level in L for sens in S],
    ids=[f"{level.value}-{sens.value}" for level in L for sens in S],
)
def test_every_matrix_cell(level: L, sensitivity: S, expected: Effect) -> None:
    out = combine(policy(), risk(level), sensitivity, PWD)
    assert out.decision is expected
    if expected is U:
        assert out.obligations == (StepUpObligation(max_age=900),)
        assert R.RISK_REQUIRES_STEP_UP in out.reasons


def test_matrix_is_the_documented_table() -> None:
    rows = {level: [MATRIX[level][s] for s in (S.LOW, S.MEDIUM, S.HIGH)] for level in L}
    assert rows == {L.LOW: [A, A, A], L.MEDIUM: [A, A, U], L.HIGH: [U, U, D], L.CRITICAL: [D, D, D]}


@pytest.mark.parametrize(
    ("result", "tier", "reason", "step"),
    [
        (PolicyResult.DENY, Tier.GUARDRAIL, R.GUARDRAIL_DENY, Step.POLICY_DENY),
        (PolicyResult.DENY, Tier.STANDARD, R.POLICY_DENY, Step.POLICY_DENY),
        (PolicyResult.INDETERMINATE, Tier.GUARDRAIL, R.POLICY_ERROR, Step.POLICY_ERROR),
        (PolicyResult.NOT_APPLICABLE, None, R.NO_APPLICABLE_POLICY, Step.NO_APPLICABLE_POLICY),
        (PolicyResult.NOT_EVALUATED, None, R.NO_APPLICABLE_POLICY, Step.NO_APPLICABLE_POLICY),
    ],
)
def test_steps_1_to_3_only_permit_continues(
    result: PolicyResult, tier: Tier | None, reason: R, step: Step
) -> None:
    for level in L:  # even LOW risk cannot help
        assert combine(policy(result, tier), risk(level), S.LOW, PWD) == Outcome(D, (reason,), step=step)


def test_step_4_critical_denies_and_terminates_even_with_fresh_mfa() -> None:
    out = combine(policy(), risk(L.CRITICAL, L.LOW), S.LOW, StepUpState(Acr.MFA, 10, True))
    assert out == Outcome(
        D, (R.POLICY_PERMIT, R.RISK_CRITICAL), (TerminateSessionObligation(),), step=Step.RISK_CRITICAL
    )


def test_step_6_step_up_only_if_the_projection_is_acceptable() -> None:
    reduces = combine(policy(), risk(L.HIGH, L.LOW), S.HIGH, PWD)
    assert (reduces.decision, reduces.reasons) == (U, (R.POLICY_PERMIT, R.STEP_UP_REDUCES_RISK))
    stays = combine(policy(), risk(L.HIGH, L.HIGH), S.HIGH, PWD)
    assert stays == Outcome(D, (R.POLICY_PERMIT, R.RISK_TOO_HIGH_FOR_SENSITIVITY), step=Step.MATRIX_DENY)
    none = combine(policy(), risk(L.HIGH, None), S.HIGH, PWD)
    assert none.decision is D


def test_step_7_policy_obligation_turns_allow_into_step_up() -> None:
    out = combine(policy(step_up=900), risk(L.LOW), S.HIGH, PWD)
    assert out == Outcome(
        U,
        (R.POLICY_PERMIT, R.POLICY_REQUIRES_STEP_UP),
        (StepUpObligation(max_age=900),),
        step=Step.STEP_UP_REQUIRED,
    )


@pytest.mark.parametrize(
    ("acr", "age", "possible", "decision", "last_reason"),
    [
        (Acr.MFA, 300, True, A, R.STEP_UP_SATISFIED),
        (Acr.MFA, 900, True, A, R.STEP_UP_SATISFIED),  # boundary: max_age included
        (Acr.MFA, 901, True, U, R.POLICY_REQUIRES_STEP_UP),
        (Acr.PWD, 10, True, U, R.POLICY_REQUIRES_STEP_UP),
        (Acr.PWD, 10, False, D, R.STEP_UP_UNAVAILABLE),
        (Acr.MFA, 1200, False, D, R.STEP_UP_UNAVAILABLE),
    ],
)
def test_step_8_freshness_and_availability(
    acr: Acr, age: int, possible: bool, decision: Effect, last_reason: R
) -> None:
    out = combine(policy(step_up=900), risk(L.LOW), S.HIGH, StepUpState(acr, age, possible))
    assert (out.decision, out.reasons[-1]) == (decision, last_reason)


def test_step_8_strictest_freshness_wins() -> None:
    """Break-glass (300 s) beats the risk-driven 900 s; MFA 400 s ago is not fresh enough."""
    out = combine(
        policy(tier=Tier.BREAK_GLASS, step_up=300),
        risk(L.HIGH, L.LOW),
        S.HIGH,
        StepUpState(Acr.MFA, 400, True),
    )
    assert out.obligations == (StepUpObligation(max_age=300),)
    assert out.reasons[0] is R.BREAK_GLASS_USED


def test_risk_unavailable_is_high_without_projection() -> None:
    medium = combine(policy(), RiskView.unavailable(), S.MEDIUM, PWD)
    assert (medium.decision, medium.reasons) == (
        U,
        (R.POLICY_PERMIT, R.RISK_UNAVAILABLE, R.RISK_REQUIRES_STEP_UP),
    )
    high = combine(policy(), RiskView.unavailable(), S.HIGH, StepUpState(Acr.MFA, 60, True))
    assert high == Outcome(
        D, (R.POLICY_PERMIT, R.RISK_UNAVAILABLE, R.RISK_TOO_HIGH_FOR_SENSITIVITY), step=Step.MATRIX_DENY
    )


def test_advice_is_kept() -> None:
    out = combine(
        policy(tier=Tier.BREAK_GLASS, step_up=300, advice=("AUDIT_ALERT",)), risk(L.LOW), S.HIGH, PWD
    )
    assert out.advice == ("AUDIT_ALERT",)


# The decision-model.md section 8 rows at the combiner level: (policy, risk, sensitivity, step-up state).
P3 = policy(step_up=900)
B1 = policy(tier=Tier.BREAK_GLASS, step_up=300, advice=("AUDIT_ALERT",))
WEB_PWD, API_PWD, NO_MFA = PWD, StepUpState(Acr.PWD, 60, False), StepUpState(Acr.PWD, 60, False)


def mfa(age: int) -> StepUpState:
    return StepUpState(Acr.MFA, age, True)


ROWS = [
    ("D-01", policy(), risk(L.LOW), S.LOW, WEB_PWD, A),
    ("D-02", policy(), risk(L.LOW), S.MEDIUM, WEB_PWD, A),
    ("D-04", policy(), risk(L.MEDIUM), S.MEDIUM, WEB_PWD, A),
    ("D-05", policy(PolicyResult.NOT_APPLICABLE, None), risk(L.LOW), S.HIGH, WEB_PWD, D),
    ("D-06", P3, risk(L.LOW), S.HIGH, WEB_PWD, U),
    ("D-07", P3, risk(L.LOW), S.HIGH, mfa(300), A),
    ("D-08", P3, risk(L.LOW), S.HIGH, mfa(1200), U),
    ("D-09", P3, risk(L.MEDIUM, L.MEDIUM), S.HIGH, mfa(200), A),
    ("D-11", P3, risk(L.HIGH, L.LOW), S.HIGH, WEB_PWD, U),
    ("D-12", P3, risk(L.LOW), S.HIGH, mfa(60), A),
    ("D-13", policy(), risk(L.HIGH, L.LOW), S.LOW, WEB_PWD, U),
    ("D-14", policy(), risk(L.CRITICAL, L.MEDIUM), S.LOW, WEB_PWD, D),
    ("D-15", policy(PolicyResult.DENY, Tier.GUARDRAIL), risk(L.LOW), S.HIGH, WEB_PWD, D),
    ("D-21", policy(step_up=900), risk(L.LOW), S.MEDIUM, WEB_PWD, U),
    ("D-25", P3, risk(L.LOW), S.HIGH, mfa(120), A),
    ("D-26", P3, risk(L.LOW), S.HIGH, API_PWD, D),
    ("D-27", policy(), risk(L.HIGH, L.LOW), S.MEDIUM, NO_MFA, D),
    ("D-31", B1, risk(L.LOW), S.HIGH, WEB_PWD, U),
    ("D-32", B1, risk(L.LOW), S.HIGH, mfa(60), A),
    ("D-35", B1, risk(L.HIGH, L.LOW), S.HIGH, WEB_PWD, U),
    ("D-36", B1, risk(L.CRITICAL, L.LOW), S.HIGH, mfa(60), D),
    ("D-39", policy(), RiskView.unavailable(), S.MEDIUM, WEB_PWD, U),
    ("D-40", P3, RiskView.unavailable(), S.HIGH, mfa(60), D),
    ("D-41", policy(PolicyResult.INDETERMINATE, Tier.GUARDRAIL), risk(L.LOW), S.LOW, WEB_PWD, D),
    ("D-42", policy(), risk(L.HIGH, L.HIGH), S.MEDIUM, WEB_PWD, U),
    ("D-43", P3, risk(L.HIGH, L.HIGH), S.HIGH, mfa(30), D),
]


@pytest.mark.parametrize(
    ("pol", "rv", "sens", "state", "expected"), [r[1:] for r in ROWS], ids=[r[0] for r in ROWS]
)
def test_decision_model_rows(
    pol: EvaluationResult, rv: RiskView, sens: S, state: StepUpState, expected: Effect
) -> None:
    assert combine(pol, rv, sens, state).decision is expected
