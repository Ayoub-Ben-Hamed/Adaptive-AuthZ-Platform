"""Compiler: catalog checks, typed literals, references, cycles, polarity, limits after inlining, index."""

import json
from datetime import UTC, datetime, time
from decimal import Decimal
from typing import Any

import pytest

from authz_core.model import (
    AuthorizationRequest,
    Device,
    EmploymentStatus,
    EmploymentType,
    Resource,
    ResourceType,
    Sensitivity,
    Subject,
    WorkingHours,
)
from authz_core.model.enums import Action
from authz_core.pip import build_attributes
from authz_core.pip.ipintel import IpInfo, Location, NetworkType, Reputation
from authz_core.policy.catalog import CATALOG
from authz_core.policy.compiled import CCompare, CNot
from authz_core.policy.compiler import CompileError, VersionedPolicy, compile_policy, compile_release
from authz_core.policy.model import NamedCondition, Policy, Tier


def policy(condition: dict[str, Any] | None, **changes: Any) -> VersionedPolicy:
    body: dict[str, Any] = {
        "id": "p-test",
        "description": "test",
        "tier": "STANDARD",
        # Expense is in the default target so literal tests may read resource.amount (expense only).
        "target": {"resource_types": ["document", "expense"], "actions": ["read"]},
        "effect": "permit",
    } | changes
    if condition is not None:
        body["condition"] = condition
    return VersionedPolicy(Policy.model_validate_json(json.dumps(body)), 1)


def named(name: str, condition: dict[str, Any]) -> NamedCondition:
    return NamedCondition.model_validate_json(
        json.dumps({"id": name, "description": name, "condition": condition})
    )


def issues(*policies: VersionedPolicy, conditions: tuple[NamedCondition, ...] = ()) -> list[tuple[str, str]]:
    with pytest.raises(CompileError) as info:
        compile_release(policies, conditions)
    return [(i.path, i.message) for i in info.value.issues]


def leaf(attr: str, op: str, **rest: Any) -> dict[str, Any]:
    return {"attr": attr, "op": op} | rest


def test_catalog_lists_exactly_the_paths_build_attributes_produces() -> None:
    now = datetime(2026, 11, 23, 9, tzinfo=UTC)
    subject = Subject(
        id="alice",
        display_name="Alice",
        department="finance",
        employment_type=EmploymentType.EMPLOYEE,
        employment_status=EmploymentStatus.ACTIVE,
        clearance=Sensitivity.MEDIUM,
        mfa_enrolled=True,
        manager_id="bob",
        groups=frozenset({"employees"}),
        working_hours=WorkingHours(tz="Europe/Paris", start=time(7), end=time(20)),
    )
    resource = Resource(
        id="exp-1001",
        type=ResourceType.EXPENSE,
        department="finance",
        sensitivity=Sensitivity.MEDIUM,
        owner_id="alice",
        owner_manager_id="bob",
        amount=Decimal("300.00"),
    )
    device = Device(id="dev-1", user_id="alice", managed=True, label="Laptop", registered_at=now)
    request = AuthorizationRequest.model_validate_json(
        json.dumps(
            {
                "subject": {"id": "alice"},
                "resource": {"type": "expense", "id": "exp-1001"},
                "action": "read",
                "context": {
                    "ip": "198.51.100.10",
                    "session_id": "s-1",
                    "device_id": "dev-1",
                    "acr": "mfa",
                    "auth_time": "2026-11-23T08:55:00Z",
                    "channel": "web",
                    "break_glass": True,
                    "ticket_id": "INC-1",
                },
            }
        )
    )
    network = IpInfo(NetworkType.CORPORATE, Reputation.OK, Location(48.8566, 2.3522, "FR"), "Paris office")
    bag = build_attributes(request, subject, resource, device, now, network=network)
    assert set(bag) == set(CATALOG)


def test_valid_release_compiles_and_types_literals() -> None:
    release = compile_release(
        [policy(leaf("resource.sensitivity", "lte", value="MEDIUM"))],
        [],
        release_no=4,
    )
    assert release.release_no == 4
    node = release.policies[0].condition
    assert isinstance(node, CCompare)
    assert node.attr_type.ordered


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        (leaf("subject.departement", "eq", value="finance"), "unknown attribute 'subject.departement'"),
        (leaf("subject.employment_status", "eq", value="active"), "'active' is not a EmploymentStatus"),
        (leaf("resource.amount", "lte", value=5000), "literal 5000 is not a valid decimal"),
        (leaf("resource.amount", "lte", value="lots"), "literal 'lots' is not a valid decimal"),
        (leaf("resource.amount", "lte", value="NaN"), "literal 'NaN' is not a valid decimal"),
        (leaf("env.auth_age_seconds", "lte", value=True), "literal True is not a valid int"),
        (leaf("env.break_glass", "eq", value=1), "literal 1 is not a valid bool"),
        (leaf("env.time", "gte", value="2026-11-23T09:00:00"), "not a valid datetime"),
        (leaf("env.ip", "eq", value="localhost"), "not a valid ip"),
        (leaf("subject.department", "gt", value="a"), "needs an ordered attribute, not string"),
        (leaf("subject.groups", "eq", value="employees"), "does not apply to a set"),
        (leaf("subject.department", "in_cidr", value=["10.0.0.0/8"]), "needs a ip attribute"),
        (leaf("subject.department", "contains", value="x"), "needs a string_set attribute"),
        (leaf("env.ip", "matches", value="^10"), "needs a string attribute"),
        (leaf("resource.sensitivity", "in", value=["LOW", "SECRET"]), "'SECRET' is not a Sensitivity"),
        (
            leaf("subject.clearance", "gte", attr_ref="resource.amount"),
            "type decimal differs from Sensitivity",
        ),
        (leaf("subject.groups", "contains", attr_ref="env.break_glass"), "must be a string attribute"),
        (
            leaf(
                "env.time",
                "in_time_window",
                window={"days": ["MON"], "start": "07:00", "end": "20:00", "tz_attr": "env.acr"},
            ),
            "must be a string attribute",
        ),
    ],
)
def test_type_errors_have_paths(condition: dict[str, Any], message: str) -> None:
    found = issues(policy(condition))
    assert len(found) == 1
    assert found[0][0].startswith("policies.p-test.condition")
    assert message in found[0][1]


def test_all_errors_of_a_release_are_reported_at_once() -> None:
    first = policy({"all": [leaf("subject.x", "exists"), leaf("env.y", "exists")]})
    found = issues(first)
    assert [p for p, _ in found] == [
        "policies.p-test.condition.all.0.attr",
        "policies.p-test.condition.all.1.attr",
    ]


def test_named_conditions_are_inlined() -> None:
    corp = named("is-corp", leaf("env.ip", "in_cidr", value=["198.51.100.0/26"]))
    release = compile_release([policy({"not": {"ref": "is-corp"}})], [corp])
    node = release.policies[0].condition
    assert isinstance(node, CNot)


def test_unknown_reference() -> None:
    assert issues(policy({"ref": "nope"})) == [
        ("policies.p-test.condition.ref", "unknown named condition 'nope'")
    ]


def test_reference_cycle_is_reported_with_its_path() -> None:
    a = named("a", {"ref": "b"})
    b = named("b", {"ref": "a"})
    found = issues(conditions=(a, b))
    assert ("conditions.b.condition.ref", "reference cycle a -> b -> a") in found


def test_exists_polarity_rule() -> None:
    has_amount = leaf("resource.amount", "exists")
    not_exists = {"not": has_amount}
    assert "under negation in a permitting" in issues(policy(not_exists))[0][1]
    assert "outside negation in a deny" in issues(policy(has_amount, effect="deny"))[0][1]
    compile_policy(policy(has_amount), {})
    compile_policy(policy(not_exists, effect="deny"), {})


def test_double_negation_is_positive_again() -> None:
    compile_policy(policy({"not": {"not": leaf("resource.amount", "exists")}}), {})


def test_polarity_is_checked_through_named_conditions() -> None:
    has_amount = named("has-amount", leaf("resource.amount", "exists"))
    found = issues(policy({"not": {"ref": "has-amount"}}), conditions=(has_amount,))
    assert found[0][0] == "conditions.has-amount.condition"


def test_depth_is_checked_after_inlining() -> None:
    deep: dict[str, Any] = leaf("action", "eq", value="read")
    for _ in range(6):
        deep = {"not": deep}
    found = issues(policy({"not": {"not": {"ref": "deep"}}}), conditions=(named("deep", deep),))
    assert "depth 9 after inlining" in found[0][1]


def test_duplicate_ids() -> None:
    found = issues(policy(None), policy(None))
    assert found == [("policies.p-test", "duplicate policy id")]


def test_index_by_target_tier_and_priority() -> None:
    low = policy(None, id="low", priority=10)
    high = policy(None, id="high", priority=900)
    guard = policy(
        None, id="guard", tier="GUARDRAIL", effect="deny", target={"resource_types": ["*"], "actions": ["*"]}
    )
    off = policy(None, id="off", enabled=False)
    release = compile_release([low, high, guard, off], [])
    doc_read = release.candidates(ResourceType.DOCUMENT, Action.READ)
    assert [p.id for p in doc_read[Tier.STANDARD]] == ["high", "low"]
    assert [p.id for p in doc_read[Tier.GUARDRAIL]] == ["guard"]
    assert set(release.candidates(ResourceType.EXPENSE, Action.APPROVE)) == {Tier.GUARDRAIL}
    assert len(release.index) == len(ResourceType) * len(Action)
    assert "off" in {p.id for p in release.policies}


AMOUNT = leaf("resource.amount", "lte", value="100.00")


def test_s_8_09_an_attribute_no_targeted_type_has_does_not_compile() -> None:
    """Module 8 gap, from Cedar's per-type schema: documents have no amount, so a document policy reading it
    would be UNKNOWN forever. Also through a named condition."""
    documents = {"resource_types": ["document"], "actions": ["read"]}
    message = "'resource.amount' exists only on expense; this policy targets document"
    assert issues(policy(AMOUNT, target=documents)) == [("policies.p-test.condition.attr", message)]
    via_ref = issues(policy({"ref": "cheap"}, target=documents), conditions=(named("cheap", AMOUNT),))
    assert via_ref == [("conditions.cheap.condition.attr", message)]


@pytest.mark.parametrize(
    "types",
    [["expense"], ["document", "expense"], ["*"]],
    ids=["expense", "mixed", "wildcard"],
)
def test_a_target_with_one_owning_type_may_read_it(types: list[str]) -> None:
    compiled = compile_release([policy(AMOUNT, target={"resource_types": types, "actions": ["approve"]})], [])
    assert len(compiled.policies) == 1
