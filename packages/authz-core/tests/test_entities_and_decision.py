"""Entity validation and the fail-closed invariants of Decision."""

import json
from datetime import UTC, datetime, time
from decimal import Decimal
from typing import Any
from uuid import uuid4

import pytest
from pydantic import TypeAdapter, ValidationError

from authz_core.model import (
    Decision,
    Device,
    Effect,
    EmploymentStatus,
    EmploymentType,
    Obligation,
    PolicyResult,
    PolicySummary,
    ReasonCode,
    Resource,
    ResourceType,
    Sensitivity,
    StepUpObligation,
    Subject,
    TerminateSessionObligation,
    WorkingHours,
)


def subject(**changes: Any) -> Subject:
    values: dict[str, Any] = {
        "id": "alice",
        "display_name": "Alice",
        "department": "finance",
        "employment_type": EmploymentType.EMPLOYEE,
        "employment_status": EmploymentStatus.ACTIVE,
        "clearance": Sensitivity.MEDIUM,
        "mfa_enrolled": True,
        "manager_id": "bob",
        "groups": frozenset({"employees"}),
    }
    return Subject(**(values | changes))


def resource(**changes: Any) -> Resource:
    values: dict[str, Any] = {
        "id": "exp-1002",
        "type": ResourceType.EXPENSE,
        "department": "finance",
        "sensitivity": Sensitivity.MEDIUM,
        "owner_id": "alice",
        "amount": Decimal("7200.00"),
    }
    return Resource(**(values | changes))


def test_subject_cannot_manage_itself() -> None:
    with pytest.raises(ValidationError, match="own manager"):
        subject(manager_id="alice")


def test_service_accounts_have_no_mfa() -> None:
    with pytest.raises(ValidationError, match="service accounts"):
        subject(id="svc-x", employment_type=EmploymentType.SERVICE, mfa_enrolled=True, manager_id=None)


def test_working_hours_need_a_real_zone_and_order() -> None:
    assert WorkingHours(tz="Europe/Paris", start=time(7), end=time(20)).tz == "Europe/Paris"
    with pytest.raises(ValidationError, match="unknown time zone"):
        WorkingHours(tz="Mars/Olympus", start=time(7), end=time(20))
    with pytest.raises(ValidationError, match="before end"):
        WorkingHours(tz="UTC", start=time(20), end=time(7))


def test_amount_rules() -> None:
    assert resource().amount == Decimal("7200.00")
    with pytest.raises(ValidationError):
        resource(amount=Decimal("1.005"))
    with pytest.raises(ValidationError):
        resource(amount=Decimal("-1"))
    with pytest.raises(ValidationError, match="amount is required"):
        resource(amount=None)
    with pytest.raises(ValidationError, match="amount is required"):
        resource(id="fin-042", type=ResourceType.DOCUMENT)


def test_amount_is_serialized_as_a_string() -> None:
    assert json.loads(resource().model_dump_json())["amount"] == "7200.00"


def test_strict_python_mode_rejects_plain_strings_for_enums() -> None:
    with pytest.raises(ValidationError):
        resource(sensitivity="HIGH")


def test_device_needs_an_aware_timestamp() -> None:
    with pytest.raises(ValidationError):
        Device(id="dev-x", user_id="alice", managed=True, label="x", registered_at=datetime(2026, 1, 1))  # noqa: DTZ001
    assert Device(
        id="dev-x", user_id="alice", managed=True, label="x", registered_at=datetime(2026, 1, 1, tzinfo=UTC)
    )


def test_sensitivity_order() -> None:
    assert Sensitivity.LOW.rank < Sensitivity.MEDIUM.rank < Sensitivity.HIGH.rank


def decision(effect: Effect, result: PolicyResult, *obligations: Any) -> Decision:
    return Decision(
        decision_id=uuid4(),
        decision=effect,
        reasons=(ReasonCode.NOT_EVALUATED,),
        obligations=obligations,
        policy=PolicySummary(result=result),
        ttl_seconds=0,
    )


def test_unevaluated_can_only_deny() -> None:
    assert decision(Effect.DENY, PolicyResult.NOT_EVALUATED).decision is Effect.DENY
    with pytest.raises(ValidationError, match="only be DENY"):
        decision(Effect.ALLOW, PolicyResult.NOT_EVALUATED)


def test_allow_requires_permit_and_step_up_requires_obligation() -> None:
    with pytest.raises(ValidationError, match="PERMIT"):
        decision(Effect.ALLOW, PolicyResult.DENY)
    with pytest.raises(ValidationError, match="STEP_UP obligation"):
        decision(Effect.STEP_UP, PolicyResult.PERMIT)
    assert decision(Effect.STEP_UP, PolicyResult.PERMIT, StepUpObligation(max_age=900)).obligations


def test_obligation_union_is_discriminated_by_type() -> None:
    adapter: TypeAdapter[Obligation] = TypeAdapter(Obligation)
    assert isinstance(adapter.validate_json('{"type": "TERMINATE_SESSION"}'), TerminateSessionObligation)
    step_up = adapter.validate_json('{"type": "STEP_UP", "acr": "mfa", "max_age": 300}')
    assert isinstance(step_up, StepUpObligation)
    with pytest.raises(ValidationError) as info:
        adapter.validate_json('{"type": "STEP_UP", "max_age": 0}')
    assert info.value.errors()[0]["loc"] == ("STEP_UP", "max_age")
    with pytest.raises(ValidationError) as info:
        adapter.validate_json('{"type": "SEND_EMAIL"}')
    assert info.value.errors()[0]["type"] == "union_tag_invalid"


def test_json_schema_export_shows_the_discriminator() -> None:
    schema = Decision.model_json_schema()
    obligations = schema["properties"]["obligations"]["items"]
    assert obligations["discriminator"]["propertyName"] == "type"
