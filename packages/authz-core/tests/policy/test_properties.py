"""Hypothesis properties of the tier combiner over random policies and random, partly missing bags."""

import json
from decimal import Decimal
from ipaddress import ip_address
from typing import Any

from hypothesis import assume, example, given, settings
from hypothesis import strategies as st

from authz_core.model.enums import PolicyResult
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.combining import evaluate
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.compiler import CompileError, VersionedPolicy, compile_release
from authz_core.policy.model import Policy

PERMIT = PolicyResult.PERMIT

DEPARTMENTS = ["finance", "hr"]
LEVELS = ["LOW", "MEDIUM", "HIGH"]

leaves = st.one_of(
    st.builds(
        lambda op, v: {"attr": "subject.department", "op": op, "value": v},
        st.sampled_from(["eq", "neq"]),
        st.sampled_from(DEPARTMENTS),
    ),
    st.just({"attr": "resource.department", "op": "eq", "attr_ref": "subject.department"}),
    st.builds(
        lambda vs: {"attr": "resource.sensitivity", "op": "in", "value": vs},
        st.lists(st.sampled_from(LEVELS), min_size=1, max_size=3, unique=True),
    ),
    st.just({"attr": "subject.clearance", "op": "gte", "attr_ref": "resource.sensitivity"}),
    st.builds(
        lambda v: {"attr": "resource.amount", "op": "lte", "value": v},
        st.sampled_from(["0", "100", "5000.00"]),
    ),
    st.builds(
        lambda g: {"attr": "subject.groups", "op": "contains", "value": g}, st.sampled_from(["a", "b"])
    ),
    st.just({"attr": "env.ip", "op": "in_cidr", "value": ["198.51.100.0/26"]}),
    st.just({"attr": "resource.amount", "op": "exists"}),
)
conditions = st.recursive(
    leaves,
    lambda children: st.one_of(
        st.lists(children, min_size=1, max_size=3).map(lambda xs: {"all": xs}),
        st.lists(children, min_size=1, max_size=3).map(lambda xs: {"any": xs}),
        children.map(lambda x: {"not": x}),
    ),
    max_leaves=6,
)
KINDS = [
    ("GUARDRAIL", "deny"),
    ("STANDARD", "permit"),
    ("STANDARD", "deny"),
    ("STANDARD", "step_up"),
    ("BREAK_GLASS", "permit"),
]


@st.composite
def policies(draw: st.DrawFn, kinds: list[tuple[str, str]] = KINDS) -> dict[str, Any]:
    tier, effect = draw(st.sampled_from(kinds))
    body: dict[str, Any] = {
        "description": "generated",
        "tier": tier,
        # Expense too: generated conditions read resource.amount, which only expenses have (Module 8).
        "target": {"resource_types": ["document", "expense"], "actions": ["read"]},
        "effect": effect,
        "priority": draw(st.integers(0, 1000)),
    }
    if effect == "step_up":
        body["step_up_max_age"] = draw(st.sampled_from([300, 900]))
    if draw(st.booleans()):
        body["condition"] = draw(conditions)
    return body


DROPPABLE = [
    "subject.department",
    "resource.department",
    "resource.sensitivity",
    "subject.clearance",
    "resource.amount",
    "subject.groups",
    "env.ip",
    "env.break_glass",
]


@st.composite
def bags(draw: st.DrawFn) -> dict[str, AttributeValue]:
    bag: dict[str, AttributeValue] = {
        "action": "read",
        "resource.type": "document",
        "subject.department": draw(st.sampled_from(DEPARTMENTS)),
        "resource.department": draw(st.sampled_from(DEPARTMENTS)),
        "resource.sensitivity": draw(st.sampled_from(LEVELS)),
        "subject.clearance": draw(st.sampled_from(LEVELS)),
        "resource.amount": Decimal(draw(st.sampled_from(["0", "50", "5000"]))),
        "subject.groups": frozenset(draw(st.sets(st.sampled_from(["a", "b"])))),
        "env.ip": ip_address(draw(st.sampled_from(["198.51.100.10", "203.0.113.10"]))),
        "env.break_glass": draw(st.booleans()),
    }
    for key in draw(st.sets(st.sampled_from(DROPPABLE), max_size=3)):
        del bag[key]
    return bag


def build(bodies: list[dict[str, Any]]) -> CompiledRelease:
    versioned = [
        VersionedPolicy(Policy.model_validate_json(json.dumps(b | {"id": f"p{i}"})), 1)
        for i, b in enumerate(bodies)
    ]
    try:
        return compile_release(versioned, [])
    except CompileError:
        assume(False)  # e.g. exists with the wrong polarity: the compiler rejects it, nothing to test
        raise


def result(bodies: list[dict[str, Any]], bag: dict[str, AttributeValue]) -> PolicyResult:
    return evaluate(build(bodies), bag).result


@given(bags())
def test_empty_release_is_not_applicable(bag: dict[str, AttributeValue]) -> None:
    assert result([], bag) is PolicyResult.NOT_APPLICABLE


@given(st.lists(policies([("GUARDRAIL", "deny"), ("STANDARD", "deny")]), max_size=5), bags())
def test_deny_only_release_never_permits(
    bodies: list[dict[str, Any]], bag: dict[str, AttributeValue]
) -> None:
    assert result(bodies, bag) is not PERMIT


@given(st.lists(policies(), max_size=5), policies([("STANDARD", "permit"), ("STANDARD", "step_up")]), bags())
def test_adding_a_permit_never_turns_a_refusal_into_permit(
    bodies: list[dict[str, Any]], extra: dict[str, Any], bag: dict[str, AttributeValue]
) -> None:
    before = result(bodies, bag)
    assume(before in (PolicyResult.DENY, PolicyResult.INDETERMINATE))
    assert result([*bodies, extra], bag) is not PERMIT


@given(st.lists(policies(), max_size=5), policies([("GUARDRAIL", "deny"), ("STANDARD", "deny")]), bags())
def test_adding_a_deny_never_adds_a_permit(
    bodies: list[dict[str, Any]], extra: dict[str, Any], bag: dict[str, AttributeValue]
) -> None:
    if result([*bodies, extra], bag) is PERMIT:
        assert result(bodies, bag) is PERMIT


LIFTED_DENY = [
    {
        "description": "deny anything with an amount",
        "tier": "STANDARD",
        # Expense too: generated conditions read resource.amount, which only expenses have (Module 8).
        "target": {"resource_types": ["document", "expense"], "actions": ["read"]},
        "effect": "deny",
        "condition": {"attr": "resource.amount", "op": "exists"},
    },
    {
        "description": "permit all",
        "tier": "STANDARD",
        # Expense too: generated conditions read resource.amount, which only expenses have (Module 8).
        "target": {"resource_types": ["document", "expense"], "actions": ["read"]},
        "effect": "permit",
    },
]
FULL_BAG: dict[str, AttributeValue] = {
    "action": "read",
    "resource.type": "document",
    "resource.amount": Decimal(1),
}


@settings(max_examples=300)
@example(bodies=LIFTED_DENY, bag=FULL_BAG, drop={"resource.amount"})  # rejected by the exists polarity rule
@given(st.lists(policies(), max_size=5), bags(), st.sets(st.sampled_from(DROPPABLE), min_size=1, max_size=3))
def test_removing_attributes_never_adds_a_permit(
    bodies: list[dict[str, Any]], bag: dict[str, AttributeValue], drop: set[str]
) -> None:
    smaller = {k: v for k, v in bag.items() if k not in drop}
    if result(bodies, smaller) is PERMIT:
        assert result(bodies, bag) is PERMIT


@settings(max_examples=150)
@given(st.lists(policies(), max_size=6), bags(), st.randoms(use_true_random=False))
def test_tier_result_does_not_depend_on_order_or_priority(
    bodies: list[dict[str, Any]], bag: dict[str, AttributeValue], rnd: Any
) -> None:
    first = evaluate(build(bodies), bag)
    shuffled = [dict(b) for b in bodies]
    for b in shuffled:
        b["priority"] = rnd.randint(0, 1000)
    order = list(range(len(bodies)))
    rnd.shuffle(order)
    # Keep the ids attached to their bodies: build() numbers by position, so rename after shuffling.
    renamed = [shuffled[i] for i in order]
    ids = [f"p{i}" for i in order]
    versioned = [
        VersionedPolicy(Policy.model_validate_json(json.dumps(b | {"id": pid})), 1)
        for b, pid in zip(renamed, ids, strict=True)
    ]
    second = evaluate(compile_release(versioned, []), bag)
    assert (second.result, second.tier, second.matched, second.obligations, second.advice) == (
        first.result,
        first.tier,
        first.matched,
        first.obligations,
        first.advice,
    )
