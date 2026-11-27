"""The policy schema rejects malformed policies with a path to the error (S-2-40 to S-2-47, model part)."""

import json
from typing import Any

import pytest
from pydantic import ValidationError

from authz_core.policy.model import MAX_DEPTH, NamedCondition, Not, Policy, PolicyEffect, Tier

BASE: dict[str, Any] = {
    "id": "p5-expense-approve-manager",
    "description": "A manager approves expenses of their reports up to 5000 EUR.",
    "tier": "STANDARD",
    "target": {"resource_types": ["expense"], "actions": ["approve"]},
    "condition": {
        "all": [
            {"attr": "resource.owner_manager_id", "op": "eq", "attr_ref": "subject.id"},
            {"attr": "resource.amount", "op": "lte", "value": "5000.00"},
        ]
    },
    "effect": "permit",
    "priority": 100,
}


def parse(**changes: Any) -> Policy:
    return Policy.model_validate_json(json.dumps(BASE | changes))


def errors(**changes: Any) -> list[tuple[str, str]]:
    with pytest.raises(ValidationError) as info:
        parse(**changes)
    return [(".".join(map(str, e["loc"])), e["msg"]) for e in info.value.errors()]


def with_leaf(leaf: dict[str, Any]) -> dict[str, Any]:
    return {"all": [leaf]}


def test_valid_policy_parses_with_defaults() -> None:
    policy = parse()
    assert policy.tier is Tier.STANDARD
    assert policy.enabled is True
    assert policy.advice == []


def test_step_up_effect_needs_max_age() -> None:
    assert parse(effect="step_up", step_up_max_age=900).effect is PolicyEffect.STEP_UP
    assert "requires step_up_max_age" in errors(effect="step_up")[0][1]
    assert "only allowed with effect step_up" in errors(step_up_max_age=900)[0][1]
    assert errors(effect="step_up", step_up_max_age=30)[0][0] == "step_up_max_age"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"tier": "GUARDRAIL"}, "GUARDRAIL policies can only deny"),
        ({"tier": "BREAK_GLASS", "effect": "deny"}, "BREAK_GLASS policies can only permit"),
        ({"effect": "deny", "advice": ["AUDIT_ALERT"]}, "advice is only attached"),
    ],
)
def test_tier_and_effect_rules(changes: dict[str, Any], message: str) -> None:
    assert message in errors(**changes)[0][1]


def test_version_in_the_body_is_rejected() -> None:
    assert errors(version=3) == [("version", "Extra inputs are not permitted")]


def test_strict_types_no_coercion() -> None:
    assert errors(enabled="true")[0][0] == "enabled"
    assert errors(priority="100")[0][0] == "priority"


@pytest.mark.parametrize(
    ("leaf", "path", "message"),
    [
        ({"attr": "resource.amount", "op": "lte"}, "condition.all.all.0.compare", "exactly one of value"),
        (
            {"attr": "resource.amount", "op": "lte", "value": "1", "attr_ref": "subject.id"},
            "condition.all.all.0.compare",
            "exactly one of value",
        ),
        (
            {"attr": "subject.id", "op": "eq", "attr_ref": "subject.id"},
            "condition.all.all.0.compare",
            "different",
        ),
        ({"attr": "resource.amount", "op": "lte", "value": None}, "condition.all.all.0.compare", "null"),
        ({"attr": "resource.amount", "op": "between", "value": 1}, "condition.all.all.0", "known op"),
        ({"attr": "Subject.id", "op": "eq", "value": "x"}, "condition.all.all.0.compare.attr", "pattern"),
        ({"attr": "subject.groups", "op": "in", "value": []}, "condition.all.all.0.in.value", "at least 1"),
        (
            {"attr": "subject.groups", "op": "in", "value": ["a", "a"]},
            "condition.all.all.0.in.value",
            "unique",
        ),
        (
            {"attr": "env.ip", "op": "in_cidr", "value": ["10.0.0.1/8"]},
            "condition.all.all.0.in_cidr.value",
            "host bits",
        ),
        (
            {"attr": "env.ip", "op": "in_cidr", "value": ["office"]},
            "condition.all.all.0.in_cidr.value",
            "not a network",
        ),
        (
            {"attr": "env.ticket_id", "op": "matches", "value": "(a+)+$"},
            "condition.all.all.0.matches.value",
            "nested",
        ),
        (
            {"attr": "env.ticket_id", "op": "matches", "value": "[a-"},
            "condition.all.all.0.matches.value",
            "invalid",
        ),
    ],
)
def test_leaf_errors_name_the_variant(leaf: dict[str, Any], path: str, message: str) -> None:
    found = errors(condition=with_leaf(leaf))
    assert len(found) == 1
    assert found[0][0] == path
    assert message in found[0][1]


def test_node_with_two_composite_keys_is_rejected() -> None:
    found = errors(condition={"all": [{"attr": "action", "op": "exists"}], "any": []})
    assert found == [("condition", "expected one of all, any, not, ref, or a leaf with a known op")]


@pytest.mark.parametrize(
    ("window", "message"),
    [
        ({"days": ["MON"], "start": "07:00", "end": "20:00", "tz": "Mars/Base"}, "unknown time zone"),
        ({"days": ["MON"], "start": "07:00", "end": "20:00"}, "exactly one of tz or tz_attr"),
        ({"days": ["MON"], "start": "07:00", "end": "07:00", "tz": "UTC"}, "must differ"),
        ({"days": ["MON", "MON"], "start": "07:00", "end": "20:00", "tz": "UTC"}, "unique"),
        ({"days": ["MON"], "start": "7:00", "end": "20:00", "tz": "UTC"}, "pattern"),
    ],
)
def test_time_window_errors(window: dict[str, Any], message: str) -> None:
    found = errors(condition={"attr": "env.time", "op": "in_time_window", "window": window})
    assert message in found[0][1]


def nested_not(depth: int) -> dict[str, Any]:
    node: dict[str, Any] = {"attr": "action", "op": "exists"}
    for _ in range(depth - 1):
        node = {"not": node}
    return node


def test_depth_limit() -> None:
    policy = parse(condition=nested_not(MAX_DEPTH))
    assert isinstance(policy.condition, Not)
    assert "depth 9 exceeds 8" in errors(condition=nested_not(MAX_DEPTH + 1))[0][1]


def test_node_count_limit() -> None:
    leaves = [{"attr": "action", "op": "eq", "value": "read"}] * 31  # 1 + 2 + 62 = 65 nodes
    wide = {"all": [{"any": leaves}, {"any": leaves}]}
    assert "65 nodes" in errors(condition=wide)[0][1]


@pytest.mark.parametrize("field", ["resource_types", "actions"])
def test_target_wildcard_must_be_alone(field: str) -> None:
    target = {"resource_types": ["document"], "actions": ["read"]} | {
        field: ["*", "read" if field == "actions" else "document"]
    }
    assert '"*" must be the only entry' in errors(target=target)[0][1]


def test_named_condition_parses() -> None:
    named = NamedCondition.model_validate_json(
        json.dumps(
            {
                "id": "is-corporate-network",
                "description": "Office or VPN egress.",
                "condition": {"attr": "env.ip", "op": "in_cidr", "value": ["198.51.100.0/26"]},
            }
        )
    )
    assert named.id == "is-corporate-network"
