"""Cacheability: every refusal rule, and the time-independence check proven against random times."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from authz_core.decision.cacheability import TIME_ATTRIBUTES, cacheability, time_independent
from authz_core.decision.combiner import Outcome, RiskView, Step
from authz_core.model.enums import Effect, PolicyResult, ReasonCode, RiskLevel, Sensitivity
from authz_core.pip.attributes import Attributes
from authz_core.policy.codec import decode_attributes
from authz_core.policy.combining import evaluate
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import NamedCondition, Policy, Tier
from authz_core.policy.trace import EvaluationResult

REPOSITORY = Path(__file__).resolve().parents[4]
SEED = REPOSITORY / "packages" / "pdp-service" / "seed"
RELEASE = compile_release(
    [
        VersionedPolicy(Policy.model_validate_json(p.read_bytes()), 1)
        for p in sorted((SEED / "policies").glob("*.json"))
    ],
    [
        NamedCondition.model_validate_json(p.read_bytes())
        for p in sorted((SEED / "conditions").glob("*.json"))
    ],
    release_no=1,
)
CASES: dict[str, dict[str, Any]] = {
    c["id"]: c
    for c in json.loads(
        (REPOSITORY / "tests" / "fixtures" / "policy-scenarios.json").read_text(encoding="utf-8")
    )["cases"]
}


def bag(case_id: str) -> Attributes:
    return decode_attributes(CASES[case_id]["attributes"])


@pytest.mark.parametrize(
    ("case_id", "independent"),
    [
        ("D-02", True),  # alice reads fin-042: G5 is FALSE for a non-contractor at any time
        ("D-20", True),  # bob approves an expense
        ("X-03", True),  # alice and HR data: a guardrail DENY that does not read the clock
        ("D-16", False),  # dave: G5 contractor hours read the clock and could flip
        ("D-24", False),  # carol: P7 needs business hours
        ("D-05", True),  # NOT_APPLICABLE for alice on fin-900, at any time
    ],
)
def test_time_independence_on_the_seed_release(case_id: str, independent: bool) -> None:
    attrs = bag(case_id)
    assert time_independent(RELEASE, attrs, evaluate(RELEASE, attrs)) is independent


def at(attrs: Attributes, moment: datetime, auth_age: int) -> Attributes:
    values = dict(attrs)
    values["env.time"] = moment
    values["env.auth_age_seconds"] = auth_age
    return Attributes(values)


INDEPENDENT = [c for c in sorted(CASES) if time_independent(RELEASE, bag(c), evaluate(RELEASE, bag(c)))]


@settings(max_examples=300)
@given(
    st.sampled_from(INDEPENDENT),
    # Hypothesis takes naive bounds and attaches the time zone itself.
    st.datetimes(min_value=datetime(2026, 1, 1), max_value=datetime(2027, 1, 1), timezones=st.just(UTC)),  # noqa: DTZ001
    st.integers(0, 86_400),
)
def test_a_time_independent_evaluation_is_the_same_at_any_time(
    case_id: str, moment: datetime, age: int
) -> None:
    original = evaluate(RELEASE, bag(case_id))
    other = evaluate(RELEASE, at(bag(case_id), moment, age))
    assert (other.result, other.matched, other.obligations) == (
        original.result,
        original.matched,
        original.obligations,
    )


def test_dependent_cases_really_change_with_the_clock() -> None:
    dave = bag("D-16")
    night = at(dave, datetime(2026, 11, 23, 21, 30, tzinfo=UTC), 300)
    assert evaluate(RELEASE, dave).result is PolicyResult.PERMIT
    assert evaluate(RELEASE, night).result is PolicyResult.DENY


def test_only_the_clock_attributes_are_removed() -> None:
    assert TIME_ATTRIBUTES == ("env.time", "env.auth_age_seconds")


ALLOW = Outcome(Effect.ALLOW, (ReasonCode.POLICY_PERMIT,), step=Step.MATRIX_ALLOW)


def verdict(
    outcome: Outcome = ALLOW,
    *,
    case_id: str = "D-02",
    level: RiskLevel = RiskLevel.LOW,
    sensitivity: Sensitivity = Sensitivity.MEDIUM,
    available: bool = True,
    break_glass: bool = False,
    result: EvaluationResult | None = None,
) -> tuple[bool, str]:
    attrs = bag(case_id)
    v = cacheability(
        outcome,
        result or evaluate(RELEASE, attrs),
        RiskView(level, None, available),
        sensitivity,
        break_glass_requested=break_glass,
        release=RELEASE,
        attrs=attrs,
    )
    return v.cacheable, v.reason


def test_a_plain_allow_is_cacheable() -> None:
    assert verdict() == (True, "cacheable")
    assert verdict(level=RiskLevel.MEDIUM)[0] is True


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        (
            {"outcome": Outcome(Effect.STEP_UP, (ReasonCode.POLICY_PERMIT,), step=Step.STEP_UP_REQUIRED)},
            "step-up decisions",
        ),
        (
            {"outcome": Outcome(Effect.ALLOW, (ReasonCode.STEP_UP_SATISFIED,), step=Step.STEP_UP_SATISFIED)},
            "satisfied by an MFA",
        ),
        ({"sensitivity": Sensitivity.HIGH}, "HIGH sensitivity"),
        ({"available": False}, "risk unavailable"),
        ({"level": RiskLevel.HIGH}, "risk HIGH or CRITICAL"),
        ({"level": RiskLevel.CRITICAL}, "risk HIGH or CRITICAL"),
        ({"case_id": "D-41"}, "INDETERMINATE"),
        ({"break_glass": True}, "break-glass"),
        ({"case_id": "D-16"}, "depends on the clock"),
    ],
)
def test_every_refusal(changes: dict[str, Any], reason: str) -> None:
    cacheable, why = verdict(**changes)
    assert cacheable is False
    assert reason in why


def test_break_glass_tier_without_the_request_flag_is_also_refused() -> None:
    glass = EvaluationResult(PolicyResult.PERMIT, Tier.BREAK_GLASS, ("b1@1",), (), ())
    assert verdict(result=glass) == (False, "break-glass")


def test_a_cached_deny_is_allowed_when_safe() -> None:
    attrs = bag("X-03")
    assert evaluate(RELEASE, attrs).result is PolicyResult.DENY
    assert (
        verdict(Outcome(Effect.DENY, (ReasonCode.GUARDRAIL_DENY,), step=Step.POLICY_DENY), case_id="X-03")[0]
        is True
    )
