"""Combining algorithms and the tier combiner that turns a compiled release and a bag into a policy result."""

from collections.abc import Callable, Iterable, Mapping, Sequence
from enum import StrEnum

from authz_core.model.decision import StepUpObligation
from authz_core.model.enums import Action, PolicyResult, ResourceType
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.compiled import CompiledPolicy, CompiledRelease
from authz_core.policy.evaluator import evaluate_policy
from authz_core.policy.model import PolicyEffect, Tier
from authz_core.policy.trace import EvaluationResult, Outcome, PolicyTrace


class Algorithm(StrEnum):
    """The three classic combining algorithms."""

    DENY_OVERRIDES = "deny-overrides"
    PERMIT_OVERRIDES = "permit-overrides"
    FIRST_APPLICABLE = "first-applicable"


def deny_overrides(outcomes: Iterable[Outcome]) -> Outcome:
    """XACML 3.0 extended deny-overrides: DENY > INDETERMINATE_D > PERMIT > INDETERMINATE_P > NOT_APPLICABLE.

    A failing permit (INDETERMINATE_P) cannot hide a working permit; a failing deny beats every permit.
    """
    seen = set(outcomes)
    for outcome in (Outcome.DENY, Outcome.INDETERMINATE_D, Outcome.PERMIT, Outcome.INDETERMINATE_P):
        if outcome in seen:
            return outcome
    return Outcome.NOT_APPLICABLE


def permit_overrides(outcomes: Iterable[Outcome]) -> Outcome:
    """Mirror image: PERMIT > INDETERMINATE_P > DENY > INDETERMINATE_D > NOT_APPLICABLE."""
    seen = set(outcomes)
    for outcome in (Outcome.PERMIT, Outcome.INDETERMINATE_P, Outcome.DENY, Outcome.INDETERMINATE_D):
        if outcome in seen:
            return outcome
    return Outcome.NOT_APPLICABLE


def first_applicable(outcomes: Iterable[Outcome]) -> Outcome:
    """The first outcome that is not NOT_APPLICABLE, in the given order. Order becomes policy."""
    return next((o for o in outcomes if o is not Outcome.NOT_APPLICABLE), Outcome.NOT_APPLICABLE)


ALGORITHMS: Mapping[Algorithm, Callable[[Iterable[Outcome]], Outcome]] = {
    Algorithm.DENY_OVERRIDES: deny_overrides,
    Algorithm.PERMIT_OVERRIDES: permit_overrides,
    Algorithm.FIRST_APPLICABLE: first_applicable,
}

_RESULT = {
    Outcome.PERMIT: PolicyResult.PERMIT,
    Outcome.DENY: PolicyResult.DENY,
    Outcome.NOT_APPLICABLE: PolicyResult.NOT_APPLICABLE,
    Outcome.INDETERMINATE_P: PolicyResult.INDETERMINATE,
    Outcome.INDETERMINATE_D: PolicyResult.INDETERMINATE,
}

# Which policies "decided": for PERMIT the permitting ones, for DENY the denying ones, for INDETERMINATE
# the failing ones.
_DECIDERS = {
    Outcome.PERMIT: {Outcome.PERMIT},
    Outcome.DENY: {Outcome.DENY},
    Outcome.INDETERMINATE_D: {Outcome.INDETERMINATE_D},
    Outcome.INDETERMINATE_P: {Outcome.INDETERMINATE_P},
    Outcome.NOT_APPLICABLE: set(),
}


def evaluate_set(
    algorithm: Algorithm, policies: Sequence[CompiledPolicy], attrs: Mapping[str, AttributeValue]
) -> tuple[Outcome, tuple[PolicyTrace, ...]]:
    """One policy set under one algorithm, in the given order. Used to compare algorithms (concepts.md)."""
    traces = tuple(evaluate_policy(p, attrs) for p in policies)
    return ALGORITHMS[algorithm](t.outcome for t in traces), traces


def evaluate(release: CompiledRelease, attrs: Mapping[str, AttributeValue]) -> EvaluationResult:
    """The tier combiner of ADR-011 with the extended deny-overrides of ADR-033.

    1. GUARDRAIL: a DENY or an INDETERMINATE_D is final.
    2. STANDARD, deny-overrides: anything but NOT_APPLICABLE is final.
    3. BREAK_GLASS, permit-overrides: only when STANDARD was NOT_APPLICABLE and ``env.break_glass`` is true.
    4. Nothing applies: NOT_APPLICABLE (the combiner of Module 4 makes it DENY).
    """
    tiers = release.candidates(
        _target(attrs, "resource.type", ResourceType), _target(attrs, "action", Action)
    )
    trace: list[PolicyTrace] = []

    guardrails = tiers.get(Tier.GUARDRAIL, ())
    guard_traces = [evaluate_policy(p, attrs) for p in guardrails]
    trace += guard_traces
    guard = deny_overrides(t.outcome for t in guard_traces)
    if guard in (Outcome.DENY, Outcome.INDETERMINATE_D):
        return _result(
            release, tier=Tier.GUARDRAIL, outcome=guard, policies=guardrails, traces=guard_traces, trace=trace
        )

    standard = tiers.get(Tier.STANDARD, ())
    standard_traces = [evaluate_policy(p, attrs) for p in standard]
    trace += standard_traces
    outcome = deny_overrides(t.outcome for t in standard_traces)
    if outcome is not Outcome.NOT_APPLICABLE:
        return _result(
            release,
            tier=Tier.STANDARD,
            outcome=outcome,
            policies=standard,
            traces=standard_traces,
            trace=trace,
        )

    if attrs.get("env.break_glass") is True:
        glass = tiers.get(Tier.BREAK_GLASS, ())
        glass_traces = [evaluate_policy(p, attrs) for p in glass]
        trace += glass_traces
        outcome = permit_overrides(t.outcome for t in glass_traces)
        if outcome is not Outcome.NOT_APPLICABLE:
            return _result(
                release,
                tier=Tier.BREAK_GLASS,
                outcome=outcome,
                policies=glass,
                traces=glass_traces,
                trace=trace,
            )

    return EvaluationResult(PolicyResult.NOT_APPLICABLE, None, (), (), (), tuple(trace), release.release_no)


def _target[E: StrEnum](attrs: Mapping[str, AttributeValue], path: str, enum: type[E]) -> E:
    # build_attributes always sets both from the validated request; anything else is a programming error.
    return enum(str(attrs[path]))


def _result(
    release: CompiledRelease,
    *,
    tier: Tier,
    outcome: Outcome,
    policies: Sequence[CompiledPolicy],
    traces: Sequence[PolicyTrace],
    trace: list[PolicyTrace],
) -> EvaluationResult:
    deciders = [p for p, t in zip(policies, traces, strict=True) if t.outcome in _DECIDERS[outcome]]
    obligations: tuple[StepUpObligation, ...] = ()
    advice: tuple[str, ...] = ()
    if outcome is Outcome.PERMIT:
        ages = [p.step_up_max_age for p in deciders if p.effect is PolicyEffect.STEP_UP and p.step_up_max_age]
        if ages:
            obligations = (StepUpObligation(max_age=min(ages)),)  # the strictest freshness wins
        advice = tuple(sorted({a for p in deciders for a in p.advice}))
    return EvaluationResult(
        result=_RESULT[outcome],
        tier=tier,
        matched=tuple(sorted(p.ref for p in deciders)),
        obligations=obligations,
        advice=advice,
        trace=tuple(trace),
        release=release.release_no,
    )
