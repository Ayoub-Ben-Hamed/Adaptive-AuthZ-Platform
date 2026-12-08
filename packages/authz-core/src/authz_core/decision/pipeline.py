"""The decision step shared by production and the policy simulator: attributes in, explained outcome out.

``PdpDecisionService`` does the I/O around it (PIP reads, session check, live risk, cache, audit); the
policy simulator feeds it attributes from the PIP, an audit record or overrides. Both call ``decide``, so a
simulated decision is computed by the code that makes real ones (Module 7, C1). Pure: no I/O, no clock.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from authz_core.decision.cacheability import Cacheability, cacheability
from authz_core.decision.combiner import Outcome, RiskView, StepUpState, combine
from authz_core.model.enums import Acr, Channel, Sensitivity
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.combining import evaluate
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.trace import EvaluationResult


@dataclass(frozen=True, slots=True)
class DecisionTrace:
    """Every step of one decision: the inputs it used and what each step produced."""

    attributes: Mapping[str, AttributeValue]
    sensitivity: Sensitivity
    risk: RiskView
    step_up: StepUpState
    evaluation: EvaluationResult
    outcome: Outcome
    cache: Cacheability


def sensitivity_of(attrs: Mapping[str, AttributeValue]) -> Sensitivity:
    """The resource sensitivity; an unknown resource counts as HIGH (never cached, audited synchronously)."""
    value = attrs.get("resource.sensitivity")
    return Sensitivity(value) if isinstance(value, str) else Sensitivity.HIGH


def step_up_state(attrs: Mapping[str, AttributeValue]) -> StepUpState:
    """Session strength and age from the bag; step-up is possible for an MFA-enrolled subject on the web."""
    age = attrs.get("env.auth_age_seconds")
    return StepUpState(
        Acr(str(attrs["env.acr"])),
        age if isinstance(age, int) and not isinstance(age, bool) else 0,
        possible=attrs.get("subject.mfa_enrolled") is True and attrs.get("env.channel") == Channel.WEB.value,
    )


def decide(
    attrs: Mapping[str, AttributeValue],
    release: CompiledRelease,
    risk: RiskView,
    *,
    explain: bool = False,
) -> DecisionTrace:
    """Evaluate the release, combine with risk (decision-model.md section 4), judge cacheability.

    ``explain`` only adds the policies that did not take part and the tier outcomes to the evaluation.
    """
    sensitivity = sensitivity_of(attrs)
    state = step_up_state(attrs)
    result = evaluate(release, attrs, explain=explain)
    outcome = combine(result, risk, sensitivity, state)
    verdict = cacheability(
        outcome,
        result,
        risk,
        sensitivity,
        break_glass_requested=attrs.get("env.break_glass") is True,
        release=release,
        attrs=attrs,
    )
    return DecisionTrace(attrs, sensitivity, risk, state, result, outcome, verdict)
