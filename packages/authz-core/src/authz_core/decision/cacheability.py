"""May a decision be served again from the cache for its TTL? Deny by default: every check must pass."""

from collections.abc import Mapping
from dataclasses import dataclass

from authz_core.decision.combiner import Outcome, RiskView
from authz_core.model.enums import Effect, PolicyResult, ReasonCode, RiskLevel, Sensitivity
from authz_core.pip.attributes import Attributes, AttributeValue
from authz_core.policy.combining import evaluate
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.model import Tier
from authz_core.policy.trace import EvaluationResult, Truth

TIME_ATTRIBUTES = ("env.time", "env.auth_age_seconds")
"""Attributes whose value changes while a cached decision is alive, without any write."""


@dataclass(frozen=True, slots=True)
class Cacheability:
    """The verdict and, if not cacheable, the first rule that refused (logged, shown in the walkthrough)."""

    cacheable: bool
    reason: str


def time_independent(
    release: CompiledRelease, attrs: Mapping[str, AttributeValue], result: EvaluationResult
) -> bool:
    """True if no clock-dependent attribute could change any policy's condition.

    Evaluate again without ``env.time`` and ``env.auth_age_seconds``. Strong Kleene logic is monotone:
    a condition that is TRUE or FALSE while those attributes are UNKNOWN has that value for every value
    they could take. So if every evaluated policy keeps the same definite truth, the evaluation, and the
    decision built from it, is the same at any time within the TTL.
    """
    blind = evaluate(release, Attributes({k: v for k, v in attrs.items() if k not in TIME_ATTRIBUTES}))
    if [t.policy for t in blind.trace] != [t.policy for t in result.trace]:
        return False
    return all(
        b.truth is not None and b.truth is not Truth.UNKNOWN and b.truth is t.truth
        for b, t in zip(blind.trace, result.trace, strict=True)
    )


def cacheability(
    outcome: Outcome,
    result: EvaluationResult,
    risk: RiskView,
    sensitivity: Sensitivity,
    *,
    break_glass_requested: bool,
    release: CompiledRelease,
    attrs: Mapping[str, AttributeValue],
) -> Cacheability:
    """Plan section 4.6. The cheap checks run first; the second evaluation only if they all pass."""
    checks = (
        (outcome.decision is Effect.STEP_UP, "step-up decisions depend on the MFA age"),
        (ReasonCode.STEP_UP_SATISFIED in outcome.reasons, "satisfied by an MFA that will age"),
        (sensitivity is Sensitivity.HIGH, "HIGH sensitivity is never cached (ADR-015)"),
        (not risk.available, "risk unavailable"),
        (
            risk.level in (RiskLevel.HIGH, RiskLevel.CRITICAL),
            "risk HIGH or CRITICAL: projection and termination",
        ),
        (result.result is PolicyResult.INDETERMINATE, "INDETERMINATE (ADR-015)"),
        (result.result is PolicyResult.NOT_EVALUATED, "not evaluated"),
        (break_glass_requested or result.tier is Tier.BREAK_GLASS, "break-glass"),
    )
    for refused, reason in checks:
        if refused:
            return Cacheability(False, reason)
    if not time_independent(release, attrs, result):
        return Cacheability(False, "depends on the clock")
    return Cacheability(True, "cacheable")
