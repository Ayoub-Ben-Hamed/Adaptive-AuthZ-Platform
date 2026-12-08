"""The decision combiner: decision-model.md section 4, step by step. Pure, no I/O, no clock."""

from dataclasses import dataclass, field
from enum import StrEnum

from authz_core.model.decision import Obligation, StepUpObligation, TerminateSessionObligation
from authz_core.model.enums import Acr, Effect, PolicyResult, ReasonCode, RiskLevel, Sensitivity
from authz_core.policy.model import Tier
from authz_core.policy.trace import EvaluationResult

R = ReasonCode
E = Effect
L = RiskLevel
S = Sensitivity

MATRIX: dict[RiskLevel, dict[Sensitivity, Effect]] = {
    L.LOW: {S.LOW: E.ALLOW, S.MEDIUM: E.ALLOW, S.HIGH: E.ALLOW},
    L.MEDIUM: {S.LOW: E.ALLOW, S.MEDIUM: E.ALLOW, S.HIGH: E.STEP_UP},
    L.HIGH: {S.LOW: E.STEP_UP, S.MEDIUM: E.STEP_UP, S.HIGH: E.DENY},
    L.CRITICAL: {S.LOW: E.DENY, S.MEDIUM: E.DENY, S.HIGH: E.DENY},
}
"""decision-model.md section 3: rows are the risk level, columns the resource sensitivity."""

RISK_STEP_UP_MAX_AGE = 900
"""Freshness required by a risk-driven step-up (policies may require stricter)."""


@dataclass(frozen=True, slots=True)
class RiskView:
    """What the combiner needs from the risk engine. Unavailable risk is HIGH with no projection."""

    level: RiskLevel
    projected_level: RiskLevel | None
    available: bool = True

    @classmethod
    def unavailable(cls) -> RiskView:
        """Redis down: HIGH assumed, no projection (decision-model.md section 5)."""
        return cls(RiskLevel.HIGH, None, available=False)


@dataclass(frozen=True, slots=True)
class StepUpState:
    """How strongly and how recently the session authenticated, and whether it could step up now."""

    acr: Acr
    auth_age_seconds: int
    possible: bool


class Step(StrEnum):
    """The step of decision-model.md section 4 that produced the outcome (shown in simulator traces)."""

    POLICY_DENY = "1: policy DENY"
    POLICY_ERROR = "2: policy INDETERMINATE"
    NO_APPLICABLE_POLICY = "3: policy NOT_APPLICABLE"
    RISK_CRITICAL = "4: risk CRITICAL"
    MATRIX_DENY = "5-6: matrix DENY, step-up would not lower the risk enough"
    MATRIX_ALLOW = "5, 9: matrix ALLOW, no step-up required"
    STEP_UP_SATISFIED = "8: step-up required and satisfied by a fresh MFA"
    STEP_UP_UNAVAILABLE = "8: step-up required but not possible"
    STEP_UP_REQUIRED = "8: step-up required"


@dataclass(frozen=True, slots=True)
class Outcome:
    """The combiner's result; the service wraps it into a ``Decision``."""

    decision: Effect
    reasons: tuple[ReasonCode, ...]
    obligations: tuple[Obligation, ...] = ()
    advice: tuple[str, ...] = ()
    step: Step = field(kw_only=True)


def _policy_gate(policy: EvaluationResult) -> Outcome | None:
    """Steps 1 to 3: anything but PERMIT is DENY, whatever the risk."""
    if policy.result is PolicyResult.DENY:
        return Outcome(
            E.DENY,
            (R.GUARDRAIL_DENY if policy.tier is Tier.GUARDRAIL else R.POLICY_DENY,),
            step=Step.POLICY_DENY,
        )
    if policy.result is PolicyResult.INDETERMINATE:
        return Outcome(E.DENY, (R.POLICY_ERROR,), step=Step.POLICY_ERROR)
    if policy.result is not PolicyResult.PERMIT:  # NOT_APPLICABLE, or NOT_EVALUATED from a failure
        return Outcome(E.DENY, (R.NO_APPLICABLE_POLICY,), step=Step.NO_APPLICABLE_POLICY)
    return None


def combine(
    policy: EvaluationResult, risk: RiskView, sensitivity: Sensitivity, step_up: StepUpState
) -> Outcome:
    """Apply steps 1 to 9 of decision-model.md section 4. Only an explicit PERMIT can lead to ALLOW."""
    gate = _policy_gate(policy)
    if gate is not None:
        return gate

    reasons: list[ReasonCode] = [R.BREAK_GLASS_USED if policy.tier is Tier.BREAK_GLASS else R.POLICY_PERMIT]
    advice = policy.advice
    if not risk.available:
        reasons.append(R.RISK_UNAVAILABLE)

    # Step 4: CRITICAL means "believed compromised"; MFA is not offered.
    if risk.level is L.CRITICAL:
        return Outcome(
            E.DENY,
            (*reasons, R.RISK_CRITICAL),
            (TerminateSessionObligation(),),
            advice,
            step=Step.RISK_CRITICAL,
        )

    # Steps 5 and 6: the matrix, and step-up instead of DENY when it would lower the risk enough.
    base = MATRIX[risk.level][sensitivity]
    risk_step_up = False
    if base is E.DENY:
        projected = risk.projected_level
        if projected is not None and MATRIX[projected][sensitivity] is not E.DENY:
            base, risk_step_up = E.STEP_UP, True
            reasons.append(R.STEP_UP_REDUCES_RISK)
        else:
            return Outcome(
                E.DENY, (*reasons, R.RISK_TOO_HIGH_FOR_SENSITIVITY), (), advice, step=Step.MATRIX_DENY
            )
    elif base is E.STEP_UP:
        risk_step_up = True
        reasons.append(R.RISK_REQUIRES_STEP_UP)

    # Step 7: a permitting policy may demand step-up even at low risk.
    if policy.obligations:
        if base is E.ALLOW:
            base = E.STEP_UP
        reasons.append(R.POLICY_REQUIRES_STEP_UP)

    if base is E.ALLOW:
        return Outcome(E.ALLOW, tuple(reasons), (), advice, step=Step.MATRIX_ALLOW)

    return _step_up(policy, reasons, advice, step_up, risk_driven=risk_step_up)


def _step_up(
    policy: EvaluationResult,
    reasons: list[ReasonCode],
    advice: tuple[str, ...],
    step_up: StepUpState,
    *,
    risk_driven: bool,
) -> Outcome:
    """Step 8: the strictest freshness wins; a fresh MFA satisfies it; otherwise ask, if possible."""
    ages = [o.max_age for o in policy.obligations]
    if risk_driven:
        ages.append(RISK_STEP_UP_MAX_AGE)
    required = min(ages)
    if step_up.acr is Acr.MFA and step_up.auth_age_seconds <= required:
        return Outcome(E.ALLOW, (*reasons, R.STEP_UP_SATISFIED), (), advice, step=Step.STEP_UP_SATISFIED)
    if not step_up.possible:
        return Outcome(E.DENY, (*reasons, R.STEP_UP_UNAVAILABLE), (), advice, step=Step.STEP_UP_UNAVAILABLE)
    return Outcome(
        E.STEP_UP, tuple(reasons), (StepUpObligation(max_age=required),), advice, step=Step.STEP_UP_REQUIRED
    )
