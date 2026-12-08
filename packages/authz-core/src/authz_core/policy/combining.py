"""Combining algorithms and the tier combiner that turns a compiled release and a bag into a policy result."""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from enum import StrEnum

from authz_core.model.decision import StepUpObligation
from authz_core.model.enums import Action, PolicyResult, ResourceType
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.compiled import CompiledPolicy, CompiledRelease
from authz_core.policy.evaluator import evaluate_policy
from authz_core.policy.model import PolicyEffect, Tier
from authz_core.policy.trace import (
    EvaluationResult,
    Outcome,
    PolicyTrace,
    SkippedPolicy,
    SkipReason,
    TierTrace,
)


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


_TIER_ALGORITHM = {
    Tier.GUARDRAIL: Algorithm.DENY_OVERRIDES,
    Tier.STANDARD: Algorithm.DENY_OVERRIDES,
    Tier.BREAK_GLASS: Algorithm.PERMIT_OVERRIDES,
}


def _final(tier: Tier, outcome: Outcome) -> bool:
    """Does this tier's outcome end the evaluation (ADR-011)?"""
    if tier is Tier.GUARDRAIL:
        return outcome in (Outcome.DENY, Outcome.INDETERMINATE_D)
    return outcome is not Outcome.NOT_APPLICABLE


def evaluate(
    release: CompiledRelease, attrs: Mapping[str, AttributeValue], *, explain: bool = False
) -> EvaluationResult:
    """The tier combiner of ADR-011 with the extended deny-overrides of ADR-033.

    1. GUARDRAIL: a DENY or an INDETERMINATE_D is final.
    2. STANDARD, deny-overrides: anything but NOT_APPLICABLE is final.
    3. BREAK_GLASS, permit-overrides: only when STANDARD was NOT_APPLICABLE and ``env.break_glass`` is true.
    4. Nothing applies: NOT_APPLICABLE (the combiner of Module 4 makes it DENY).

    ``explain`` adds the policies that did not take part and the tier outcomes; it never changes the result
    (a property test checks it). Production passes False: the hot path pays nothing for it.
    """
    tiers = release.candidates(
        _target(attrs, "resource.type", ResourceType), _target(attrs, "action", Action)
    )
    trace: list[PolicyTrace] = []
    tier_traces: list[TierTrace] = []
    decided: EvaluationResult | None = None
    for tier in (Tier.GUARDRAIL, Tier.STANDARD, Tier.BREAK_GLASS):
        if tier is Tier.BREAK_GLASS and attrs.get("env.break_glass") is not True:
            continue
        policies = tiers.get(tier, ())
        traces = [evaluate_policy(p, attrs) for p in policies]
        trace += traces
        outcome = ALGORITHMS[_TIER_ALGORITHM[tier]](t.outcome for t in traces)
        final = _final(tier, outcome)
        tier_traces.append(TierTrace(tier, _TIER_ALGORITHM[tier].value, outcome, final))
        if final:
            decided = _result(
                release, tier=tier, outcome=outcome, policies=policies, traces=traces, trace=trace
            )
            break
    if decided is None:
        decided = EvaluationResult(
            PolicyResult.NOT_APPLICABLE, None, (), (), (), tuple(trace), release.release_no
        )
    if not explain:
        return decided
    return replace(
        decided,
        skipped=_skipped(release, tiers, trace, attrs),
        tiers=_tier_rows(tier_traces),
    )


def _skipped(
    release: CompiledRelease,
    tiers: Mapping[Tier, Sequence[CompiledPolicy]],
    trace: Sequence[PolicyTrace],
    attrs: Mapping[str, AttributeValue],
) -> tuple[SkippedPolicy, ...]:
    evaluated = {t.policy for t in trace}
    candidates = {p.ref for ps in tiers.values() for p in ps}
    out: list[SkippedPolicy] = []
    for policy in release.policies:
        if policy.ref in evaluated:
            continue
        if not policy.enabled:
            reason = SkipReason.DISABLED
        elif policy.ref not in candidates:
            reason = SkipReason.TARGET
        elif policy.tier is Tier.BREAK_GLASS and attrs.get("env.break_glass") is not True:
            reason = SkipReason.BREAK_GLASS_NOT_REQUESTED
        else:
            reason = SkipReason.EARLIER_TIER_DECIDED
        out.append(SkippedPolicy(policy.ref, policy.tier, reason))
    return tuple(out)


def _tier_rows(reached: Sequence[TierTrace]) -> tuple[TierTrace, ...]:
    """All three tiers; the ones not reached have no outcome."""
    seen = {t.tier: t for t in reached}
    return tuple(
        seen.get(tier, TierTrace(tier, _TIER_ALGORITHM[tier].value, None, False))
        for tier in (Tier.GUARDRAIL, Tier.STANDARD, Tier.BREAK_GLASS)
    )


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
