"""Each operator with TRUE, FALSE, UNKNOWN and wrong type; Kleene tables; outcomes (S-2-20 to 34)."""

import json
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from decimal import Decimal
from ipaddress import ip_address
from itertools import product
from typing import Any

import pytest

from authz_core.pip.attributes import AttributeValue
from authz_core.policy.compiled import CNode, CompiledPolicy
from authz_core.policy.compiler import VersionedPolicy, compile_policy
from authz_core.policy.evaluator import (
    AttributeTypeError,
    evaluate_condition,
    evaluate_policy,
    kleene_and,
    kleene_not,
    kleene_or,
)
from authz_core.policy.model import Policy
from authz_core.policy.trace import LeafTrace, Outcome, Truth

T, F, U = Truth.TRUE, Truth.FALSE, Truth.UNKNOWN
MON_10_PARIS = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)


def compiled(condition: dict[str, Any] | None, effect: str = "permit") -> CompiledPolicy:
    body: dict[str, Any] = {
        "id": "p-op",
        "description": "operator test",
        "tier": "STANDARD",
        "target": {"resource_types": ["*"], "actions": ["*"]},
        "effect": effect,
    }
    if condition is not None:
        body["condition"] = condition
    return compile_policy(VersionedPolicy(Policy.model_validate_json(json.dumps(body)), 1), {})


def node(leaf: dict[str, Any]) -> CNode:
    condition = compiled(leaf).condition
    assert condition is not None
    return condition


def run(leaf: dict[str, Any], attrs: Mapping[str, AttributeValue]) -> Truth:
    return evaluate_condition(node(leaf), attrs, [])


WINDOW = {"days": ["MON", "TUE", "WED", "THU", "FRI"], "start": "07:00", "end": "20:00", "tz": "Europe/Paris"}
NIGHT = {"days": ["FRI"], "start": "22:00", "end": "06:00", "tz": "Europe/Paris"}
CORP = ["198.51.100.0/26"]

CASES: list[tuple[str, dict[str, Any], dict[str, AttributeValue], Truth]] = [
    # equality, case-sensitive, missing
    (
        "eq true",
        {"attr": "subject.department", "op": "eq", "value": "finance"},
        {"subject.department": "finance"},
        T,
    ),
    (
        "eq is case-sensitive",
        {"attr": "subject.department", "op": "eq", "value": "finance"},
        {"subject.department": "Finance"},
        F,
    ),
    ("eq missing", {"attr": "subject.department", "op": "eq", "value": "finance"}, {}, U),
    (
        "neq missing is UNKNOWN, not TRUE",
        {"attr": "subject.employment_status", "op": "neq", "value": "ACTIVE"},
        {},
        U,
    ),
    (
        "neq",
        {"attr": "subject.employment_status", "op": "neq", "value": "ACTIVE"},
        {"subject.employment_status": "TERMINATED"},
        T,
    ),
    (
        "attr_ref eq",
        {"attr": "resource.owner_id", "op": "eq", "attr_ref": "subject.id"},
        {"resource.owner_id": "bob", "subject.id": "bob"},
        T,
    ),
    (
        "attr_ref other side missing",
        {"attr": "resource.owner_id", "op": "eq", "attr_ref": "subject.id"},
        {"subject.id": "bob"},
        U,
    ),
    ("bool eq", {"attr": "env.break_glass", "op": "eq", "value": True}, {"env.break_glass": False}, F),
    # order: ranks, decimals, ints, datetimes
    (
        "clearance HIGH gte LOW by rank",
        {"attr": "subject.clearance", "op": "gte", "attr_ref": "resource.sensitivity"},
        {"subject.clearance": "HIGH", "resource.sensitivity": "LOW"},
        T,
    ),
    (
        "clearance MEDIUM gte HIGH",
        {"attr": "subject.clearance", "op": "gte", "attr_ref": "resource.sensitivity"},
        {"subject.clearance": "MEDIUM", "resource.sensitivity": "HIGH"},
        F,
    ),
    (
        "decimal equal across scale",
        {"attr": "resource.amount", "op": "lte", "value": "5000.00"},
        {"resource.amount": Decimal("5000")},
        T,
    ),
    (
        "decimal one cent above",
        {"attr": "resource.amount", "op": "lte", "value": "5000.00"},
        {"resource.amount": Decimal("5000.01")},
        F,
    ),
    ("decimal missing on a document", {"attr": "resource.amount", "op": "lte", "value": "5000.00"}, {}, U),
    (
        "int lte",
        {"attr": "env.auth_age_seconds", "op": "lte", "value": 900},
        {"env.auth_age_seconds": 900},
        T,
    ),
    (
        "datetime gte",
        {"attr": "env.time", "op": "gte", "value": "2026-11-23T09:00:00+00:00"},
        {"env.time": MON_10_PARIS},
        T,
    ),
    # membership
    (
        "in",
        {"attr": "resource.sensitivity", "op": "in", "value": ["LOW", "MEDIUM"]},
        {"resource.sensitivity": "HIGH"},
        F,
    ),
    (
        "not_in",
        {"attr": "resource.sensitivity", "op": "not_in", "value": ["HIGH"]},
        {"resource.sensitivity": "LOW"},
        T,
    ),
    ("not_in missing", {"attr": "resource.sensitivity", "op": "not_in", "value": ["HIGH"]}, {}, U),
    (
        "contains",
        {"attr": "subject.groups", "op": "contains", "value": "payroll-admins"},
        {"subject.groups": frozenset({"employees", "payroll-admins"})},
        T,
    ),
    (
        "contains on an empty set is FALSE",
        {"attr": "resource.tags", "op": "contains", "value": "legal-hold"},
        {"resource.tags": frozenset()},
        F,
    ),
    (
        "contains attr_ref",
        {"attr": "subject.groups", "op": "contains", "attr_ref": "resource.department"},
        {"subject.groups": frozenset({"hr"}), "resource.department": "hr"},
        T,
    ),
    (
        "contains attr_ref missing",
        {"attr": "subject.groups", "op": "contains", "attr_ref": "resource.department"},
        {"subject.groups": frozenset({"hr"})},
        U,
    ),
    (
        "contains_any",
        {"attr": "subject.groups", "op": "contains_any", "value": ["a", "b"]},
        {"subject.groups": frozenset({"b"})},
        T,
    ),
    (
        "contains_all",
        {"attr": "subject.groups", "op": "contains_all", "value": ["a", "b"]},
        {"subject.groups": frozenset({"b"})},
        F,
    ),
    # regex
    (
        "matches",
        {"attr": "env.ticket_id", "op": "matches", "value": "^INC-[0-9]{1,10}$"},
        {"env.ticket_id": "INC-4711"},
        T,
    ),
    (
        "matches is a full match",
        {"attr": "env.ticket_id", "op": "matches", "value": "INC-[0-9]+"},
        {"env.ticket_id": "INC-1 urgent"},
        F,
    ),
    ("matches missing", {"attr": "env.ticket_id", "op": "matches", "value": "INC-[0-9]+"}, {}, U),
    # CIDR
    (
        "cidr inside",
        {"attr": "env.ip", "op": "in_cidr", "value": CORP},
        {"env.ip": ip_address("198.51.100.63")},
        T,
    ),
    (
        "cidr first address outside",
        {"attr": "env.ip", "op": "in_cidr", "value": CORP},
        {"env.ip": ip_address("198.51.100.64")},
        F,
    ),
    (
        "cidr IPv6 address, IPv4 network",
        {"attr": "env.ip", "op": "in_cidr", "value": CORP},
        {"env.ip": ip_address("2001:db8::1")},
        F,
    ),
    (
        "cidr IPv4-mapped IPv6 is not IPv4",
        {"attr": "env.ip", "op": "in_cidr", "value": CORP},
        {"env.ip": ip_address("::ffff:198.51.100.10")},
        F,
    ),
    # exists
    ("exists", {"attr": "resource.amount", "op": "exists"}, {"resource.amount": Decimal(1)}, T),
    ("exists never UNKNOWN", {"attr": "resource.amount", "op": "exists"}, {}, F),
    # time windows
    (
        "window Monday 10:00 Paris",
        {"attr": "env.time", "op": "in_time_window", "window": WINDOW},
        {"env.time": MON_10_PARIS},
        T,
    ),
    (
        "window end is exclusive (20:00 Paris)",
        {"attr": "env.time", "op": "in_time_window", "window": WINDOW},
        {"env.time": datetime(2026, 11, 23, 19, 0, tzinfo=UTC)},
        F,
    ),
    (
        "window Saturday",
        {"attr": "env.time", "op": "in_time_window", "window": WINDOW},
        {"env.time": datetime(2026, 11, 28, 9, 0, tzinfo=UTC)},
        F,
    ),
    (
        "window Monday 07:30 local after DST start (05:30Z)",
        {"attr": "env.time", "op": "in_time_window", "window": WINDOW},
        {"env.time": datetime(2026, 3, 30, 5, 30, tzinfo=UTC)},
        T,
    ),
    (
        "window Monday 06:30 local after DST end (05:30Z)",
        {"attr": "env.time", "op": "in_time_window", "window": WINDOW},
        {"env.time": datetime(2026, 10, 26, 5, 30, tzinfo=UTC)},
        F,
    ),
    (
        "night window Saturday 05:00 Paris belongs to Friday",
        {"attr": "env.time", "op": "in_time_window", "window": NIGHT},
        {"env.time": datetime(2026, 11, 28, 4, 0, tzinfo=UTC)},
        T,
    ),
    (
        "night window Friday 05:00 Paris belongs to Thursday",
        {"attr": "env.time", "op": "in_time_window", "window": NIGHT},
        {"env.time": datetime(2026, 11, 27, 4, 0, tzinfo=UTC)},
        F,
    ),
    (
        "window tz_attr missing",
        {
            "attr": "env.time",
            "op": "in_time_window",
            "window": WINDOW | {"tz": None, "tz_attr": "subject.time_zone"},
        },
        {"env.time": MON_10_PARIS},
        U,
    ),
    (
        "window tz_attr",
        {
            "attr": "env.time",
            "op": "in_time_window",
            "window": WINDOW | {"tz": None, "tz_attr": "subject.time_zone"},
        },
        {"env.time": MON_10_PARIS, "subject.time_zone": "America/New_York"},
        F,
    ),
]


@pytest.mark.parametrize(("leaf", "attrs", "expected"), [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_operator(leaf: dict[str, Any], attrs: dict[str, AttributeValue], expected: Truth) -> None:
    assert run(leaf, attrs) is expected


WRONG_TYPES: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
    (
        "decimal given as text",
        {"attr": "resource.amount", "op": "lte", "value": "5000.00"},
        {"resource.amount": "300.00"},
    ),
    ("bool given as int", {"attr": "env.break_glass", "op": "eq", "value": True}, {"env.break_glass": 1}),
    (
        "int given as bool",
        {"attr": "env.auth_age_seconds", "op": "lte", "value": 900},
        {"env.auth_age_seconds": True},
    ),
    (
        "enum value outside the enum",
        {"attr": "resource.sensitivity", "op": "in", "value": ["LOW"]},
        {"resource.sensitivity": "low"},
    ),
    (
        "set given as list",
        {"attr": "subject.groups", "op": "contains", "value": "x"},
        {"subject.groups": ["x"]},
    ),
    ("ip given as text", {"attr": "env.ip", "op": "in_cidr", "value": CORP}, {"env.ip": "198.51.100.10"}),
    (
        "naive datetime",
        {"attr": "env.time", "op": "gte", "value": "2026-01-01T00:00:00+00:00"},
        {"env.time": datetime(2026, 1, 2)},  # noqa: DTZ001
    ),
    (
        "regex input over 256 characters",
        {"attr": "env.ticket_id", "op": "matches", "value": "x+"},
        {"env.ticket_id": "x" * 257},
    ),
]


@pytest.mark.parametrize(("leaf", "attrs"), [c[1:] for c in WRONG_TYPES], ids=[c[0] for c in WRONG_TYPES])
def test_wrong_type_is_an_error_not_unknown(leaf: dict[str, Any], attrs: dict[str, AttributeValue]) -> None:
    with pytest.raises(AttributeTypeError):
        run(leaf, attrs)


def test_kleene_tables() -> None:
    order = {F: 0, U: 1, T: 2}
    for a, b in product([T, F, U], repeat=2):
        assert kleene_and([a, b]) is min(a, b, key=order.__getitem__)
        assert kleene_or([a, b]) is max(a, b, key=order.__getitem__)
    assert [kleene_not(v) for v in (T, F, U)] == [F, T, U]


def test_all_children_are_evaluated_and_traced() -> None:
    leaves: list[LeafTrace] = []
    condition = node(
        {
            "all": [
                {"attr": "subject.department", "op": "eq", "value": "hr"},
                {"attr": "resource.amount", "op": "lte", "value": "5000.00"},
            ]
        }
    )
    result = evaluate_condition(condition, {"subject.department": "finance"}, leaves)
    assert result is F
    assert [(leaf.expr, leaf.values, leaf.truth) for leaf in leaves] == [
        ("subject.department eq hr", {"subject.department": "finance"}, F),
        ("resource.amount lte 5000.00", {"resource.amount": "<missing>"}, U),
    ]


LEAF = {"attr": "subject.department", "op": "eq", "value": "hr"}


@pytest.mark.parametrize(
    ("effect", "attrs", "outcome"),
    [
        ("permit", {"subject.department": "hr"}, Outcome.PERMIT),
        ("permit", {"subject.department": "sales"}, Outcome.NOT_APPLICABLE),
        ("permit", {}, Outcome.NOT_APPLICABLE),
        ("deny", {"subject.department": "hr"}, Outcome.DENY),
        ("deny", {"subject.department": "sales"}, Outcome.NOT_APPLICABLE),
        ("deny", {}, Outcome.INDETERMINATE_D),
        ("permit", {"subject.department": 7}, Outcome.INDETERMINATE_P),
        ("deny", {"subject.department": 7}, Outcome.INDETERMINATE_D),
    ],
)
def test_policy_outcome(effect: str, attrs: dict[str, AttributeValue], outcome: Outcome) -> None:
    trace = evaluate_policy(compiled(LEAF, effect), attrs)
    assert trace.outcome is outcome
    assert trace.policy == "p-op@1"


def test_policy_without_condition_applies_to_its_whole_target() -> None:
    assert evaluate_policy(compiled(None), {}).outcome is Outcome.PERMIT


class ExplodingBag(Mapping[str, AttributeValue]):
    """A bag whose lookups fail, standing in for any bug inside evaluation."""

    def __getitem__(self, key: str) -> AttributeValue:
        raise RuntimeError("boom")

    def __contains__(self, key: object) -> bool:
        return True

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


def test_any_exception_is_isolated_and_reported_by_type_only() -> None:
    trace = evaluate_policy(compiled(LEAF), ExplodingBag())
    assert trace.outcome is Outcome.INDETERMINATE_P
    assert trace.error == "RuntimeError"
    assert trace.truth is None
