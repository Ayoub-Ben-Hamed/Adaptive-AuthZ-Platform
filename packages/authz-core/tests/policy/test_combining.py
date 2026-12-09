"""Combining algorithms and the tier combiner (S-2-24, S-2-25, S-2-35 to S-2-38)."""

import json
from typing import Any

import pytest

from authz_core.model.enums import PolicyResult
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.combining import (
    Algorithm,
    deny_overrides,
    evaluate,
    evaluate_set,
    first_applicable,
    permit_overrides,
)
from authz_core.policy.compiled import CompiledPolicy
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import Policy, Tier
from authz_core.policy.trace import Outcome


def versioned(pid: str, condition: dict[str, Any] | None = None, **changes: Any) -> VersionedPolicy:
    body: dict[str, Any] = {
        "id": pid,
        "description": pid,
        "tier": "STANDARD",
        "target": {"resource_types": ["document"], "actions": ["delete"]},
        "effect": "permit",
    } | changes
    if condition is not None:
        body["condition"] = condition
    return VersionedPolicy(Policy.model_validate_json(json.dumps(body)), 1)


def compiled(*policies: VersionedPolicy) -> tuple[CompiledPolicy, ...]:
    return compile_release(policies, []).policies


BOB_DELETES_LEGAL_HOLD: dict[str, AttributeValue] = {
    "action": "delete",
    "resource.type": "document",
    "subject.id": "bob",
    "resource.owner_id": "bob",
    "resource.tags": frozenset({"legal-hold"}),
    "env.break_glass": False,
}
OWNER = {"attr": "resource.owner_id", "op": "eq", "attr_ref": "subject.id"}
LEGAL_HOLD = {"attr": "resource.tags", "op": "contains", "value": "legal-hold"}
FINANCE_READS = {"attr": "action", "op": "eq", "value": "read"}
BROKEN = {"attr": "resource.amount", "op": "lte", "value": "1.00"}  # amount is mistyped in BROKEN_BAG
# Only expenses have an amount (Module 8): the broken policies target both types to stay compilable.
BOTH = {"resource_types": ["document", "expense"], "actions": ["delete"]}


@pytest.mark.parametrize(
    ("outcomes", "deny", "permit", "first"),
    [
        ([], Outcome.NOT_APPLICABLE, Outcome.NOT_APPLICABLE, Outcome.NOT_APPLICABLE),
        ([Outcome.PERMIT, Outcome.DENY], Outcome.DENY, Outcome.PERMIT, Outcome.PERMIT),
        ([Outcome.DENY, Outcome.PERMIT], Outcome.DENY, Outcome.PERMIT, Outcome.DENY),
        ([Outcome.INDETERMINATE_P, Outcome.PERMIT], Outcome.PERMIT, Outcome.PERMIT, Outcome.INDETERMINATE_P),
        (
            [Outcome.INDETERMINATE_D, Outcome.PERMIT],
            Outcome.INDETERMINATE_D,
            Outcome.PERMIT,
            Outcome.INDETERMINATE_D,
        ),
        (
            [Outcome.INDETERMINATE_P, Outcome.NOT_APPLICABLE],
            Outcome.INDETERMINATE_P,
            Outcome.INDETERMINATE_P,
            Outcome.INDETERMINATE_P,
        ),
        (
            [Outcome.NOT_APPLICABLE, Outcome.DENY, Outcome.INDETERMINATE_P],
            Outcome.DENY,
            Outcome.INDETERMINATE_P,
            Outcome.DENY,
        ),
    ],
)
def test_algorithm_tables(outcomes: list[Outcome], deny: Outcome, permit: Outcome, first: Outcome) -> None:
    assert deny_overrides(outcomes) is deny
    assert permit_overrides(outcomes) is permit
    assert first_applicable(outcomes) is first


def test_concepts_set_one_three_algorithms_three_answers() -> None:
    """A owner may delete (PERMIT), B legal hold (DENY), C finance reads (NOT_APPLICABLE)."""
    a, b, c = compiled(
        versioned("a-owner-delete", OWNER),
        versioned("b-legal-hold", LEGAL_HOLD, effect="deny"),
        versioned("c-finance-read", FINANCE_READS),
    )
    bag = BOB_DELETES_LEGAL_HOLD
    assert evaluate_set(Algorithm.DENY_OVERRIDES, [a, b, c], bag)[0] is Outcome.DENY
    assert evaluate_set(Algorithm.PERMIT_OVERRIDES, [a, b, c], bag)[0] is Outcome.PERMIT
    assert evaluate_set(Algorithm.FIRST_APPLICABLE, [a, b, c], bag)[0] is Outcome.PERMIT
    assert evaluate_set(Algorithm.FIRST_APPLICABLE, [b, a, c], bag)[0] is Outcome.DENY


def test_concepts_set_two_a_broken_permit() -> None:
    """A owner may delete, D a permit that fails: only first-applicable lets the failure decide."""
    a, d = compiled(versioned("a-owner-delete", OWNER), versioned("d-broken", BROKEN, target=BOTH))
    bag = BOB_DELETES_LEGAL_HOLD | {"resource.amount": "oops"}
    assert evaluate_set(Algorithm.DENY_OVERRIDES, [d, a], bag)[0] is Outcome.PERMIT
    assert evaluate_set(Algorithm.PERMIT_OVERRIDES, [d, a], bag)[0] is Outcome.PERMIT
    assert evaluate_set(Algorithm.FIRST_APPLICABLE, [d, a], bag)[0] is Outcome.INDETERMINATE_P


def test_concepts_set_three_a_broken_deny() -> None:
    """A owner may delete, E a deny that fails: deny-overrides refuses, permit-overrides grants."""
    a, e = compiled(
        versioned("a-owner-delete", OWNER), versioned("e-broken-deny", BROKEN, effect="deny", target=BOTH)
    )
    bag = BOB_DELETES_LEGAL_HOLD | {"resource.amount": "oops"}
    assert evaluate_set(Algorithm.DENY_OVERRIDES, [a, e], bag)[0] is Outcome.INDETERMINATE_D
    assert evaluate_set(Algorithm.PERMIT_OVERRIDES, [a, e], bag)[0] is Outcome.PERMIT
    assert evaluate_set(Algorithm.FIRST_APPLICABLE, [a, e], bag)[0] is Outcome.PERMIT


def release(*policies: VersionedPolicy) -> Any:
    return compile_release(policies, [], release_no=7)


def test_conflict_deny_wins_and_trace_lists_both() -> None:
    result = evaluate(
        release(
            versioned("p8-owner", OWNER),
            versioned("g3-legal-hold", LEGAL_HOLD, effect="deny", tier="GUARDRAIL"),
        ),
        BOB_DELETES_LEGAL_HOLD,
    )
    assert result.result is PolicyResult.DENY
    assert result.tier is Tier.GUARDRAIL
    assert result.matched == ("g3-legal-hold@1",)
    assert result.release == 7
    # The guardrail is final, so STANDARD is not evaluated; a standard deny shows both:
    result = evaluate(
        release(versioned("p8-owner", OWNER), versioned("s-legal-hold", LEGAL_HOLD, effect="deny")),
        BOB_DELETES_LEGAL_HOLD,
    )
    assert result.result is PolicyResult.DENY
    assert [(t.policy, t.outcome) for t in result.trace] == [
        ("p8-owner@1", Outcome.PERMIT),
        ("s-legal-hold@1", Outcome.DENY),
    ]


def test_strictest_step_up_wins_and_advice_is_collected() -> None:
    result = evaluate(
        release(
            versioned("slow", OWNER, effect="step_up", step_up_max_age=900),
            versioned("fast", OWNER, effect="step_up", step_up_max_age=300, advice=["AUDIT_ALERT"]),
            versioned("plain", OWNER),
        ),
        BOB_DELETES_LEGAL_HOLD,
    )
    assert result.result is PolicyResult.PERMIT
    assert [o.max_age for o in result.obligations] == [300]
    assert result.advice == ("AUDIT_ALERT",)
    assert result.matched == ("fast@1", "plain@1", "slow@1")


def test_nothing_applies_is_not_applicable() -> None:
    result = evaluate(release(versioned("only-read", FINANCE_READS)), BOB_DELETES_LEGAL_HOLD)
    assert result.result is PolicyResult.NOT_APPLICABLE
    assert result.matched == ()
    assert result.tier is None


def test_guardrail_that_cannot_rule_out_a_deny_is_final() -> None:
    result = evaluate(
        release(
            versioned(
                "g1-active",
                {"attr": "subject.employment_status", "op": "neq", "value": "ACTIVE"},
                effect="deny",
                tier="GUARDRAIL",
            ),
            versioned("p8-owner", OWNER),
        ),
        BOB_DELETES_LEGAL_HOLD,  # no employment_status: an unknown subject
    )
    assert result.result is PolicyResult.INDETERMINATE
    assert result.matched == ("g1-active@1",)


GLASS = {"attr": "subject.break_glass_eligible", "op": "eq", "value": True}


@pytest.mark.parametrize(
    ("extra", "glass_requested", "expected", "tier"),
    [
        ([], True, PolicyResult.PERMIT, Tier.BREAK_GLASS),
        ([], False, PolicyResult.NOT_APPLICABLE, None),
        ([versioned("p8-owner", OWNER)], True, PolicyResult.PERMIT, Tier.STANDARD),
        (
            [versioned("g3-legal-hold", LEGAL_HOLD, effect="deny", tier="GUARDRAIL")],
            True,
            PolicyResult.DENY,
            Tier.GUARDRAIL,
        ),
    ],
)
def test_break_glass_only_when_requested_and_standard_does_not_apply(
    extra: list[VersionedPolicy], glass_requested: bool, expected: PolicyResult, tier: Tier | None
) -> None:
    b1 = versioned("b1-glass", GLASS, tier="BREAK_GLASS", effect="step_up", step_up_max_age=300)
    bag = BOB_DELETES_LEGAL_HOLD | {
        "env.break_glass": glass_requested,
        "subject.break_glass_eligible": True,
        "subject.id": "erin",
        "resource.owner_id": "erin",
    }
    result = evaluate(release(b1, *extra), bag)
    assert result.result is expected
    assert result.tier is tier
    evaluated = {t.policy for t in result.trace}
    assert ("b1-glass@1" in evaluated) is (tier is Tier.BREAK_GLASS)
