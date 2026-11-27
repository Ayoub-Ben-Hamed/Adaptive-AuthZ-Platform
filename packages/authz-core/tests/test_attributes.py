"""Attribute sourcing: one test per row of plan.md section 4.2 (scenarios S-1-20 to S-1-29)."""

import copy
import json
from datetime import UTC, datetime, time
from decimal import Decimal
from ipaddress import IPv4Address
from typing import Any

import pytest

from authz_core.model import (
    AUTHORIZE_EXAMPLE,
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
from authz_core.pip import Attributes, build_attributes

NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)

ALICE = Subject(
    id="alice",
    display_name="Alice",
    department="finance",
    employment_type=EmploymentType.EMPLOYEE,
    employment_status=EmploymentStatus.ACTIVE,
    clearance=Sensitivity.MEDIUM,
    mfa_enrolled=True,
    manager_id="bob",
    groups=frozenset({"employees", "finance-analysts"}),
    working_hours=WorkingHours(tz="Europe/Paris", start=time(7), end=time(20)),
)
FIN_042 = Resource(
    id="fin-042",
    type=ResourceType.DOCUMENT,
    department="finance",
    sensitivity=Sensitivity.MEDIUM,
    owner_id="bob",
)
LAPTOP = Device(id="dev-alice-laptop", user_id="alice", managed=True, label="Laptop", registered_at=NOW)


def request(**context: Any) -> AuthorizationRequest:
    doc: dict[str, Any] = copy.deepcopy(AUTHORIZE_EXAMPLE)
    doc["context"] |= context
    return AuthorizationRequest.model_validate_json(json.dumps(doc))


def build(
    req: AuthorizationRequest | None = None,
    subject: Subject | None = ALICE,
    resource: Resource | None = FIN_042,
    device: Device | None = LAPTOP,
) -> Attributes:
    return build_attributes(req or request(), subject, resource, device, NOW)


def test_s_1_20_subject_id_comes_from_the_pep_and_the_rest_from_the_pip() -> None:
    attrs = build()
    assert attrs["subject.id"] == "alice"
    assert attrs["subject.department"] == "finance"
    assert attrs["subject.groups"] == frozenset({"employees", "finance-analysts"})
    assert attrs["subject.clearance"] == "MEDIUM"


def test_s_1_21_unknown_subject_has_no_subject_attributes() -> None:
    attrs = build(subject=None)
    assert "subject.department" not in attrs
    assert "subject.employment_status" not in attrs
    assert attrs["env.device_known"] is False


def test_s_1_22_resource_attributes_come_from_the_pip() -> None:
    attrs = build()
    assert attrs["resource.sensitivity"] == "MEDIUM"
    assert attrs["resource.owner_id"] == "bob"
    assert "resource.amount" not in attrs


def test_s_1_23_resource_type_mismatch_means_unknown_resource() -> None:
    expense = FIN_042.model_copy(update={"type": ResourceType.EXPENSE, "amount": Decimal("10.00")})
    attrs = build(resource=expense)
    assert attrs["resource.type"] == "document"
    assert "resource.sensitivity" not in attrs


def test_s_1_24_ip_comes_from_the_pep() -> None:
    assert build()["env.ip"] == IPv4Address("198.51.100.10")


def test_s_1_25_unknown_device_id_is_neither_known_nor_managed() -> None:
    attrs = build(req=request(device_id="dev-unknown"), device=None)
    assert attrs["env.device_id"] == "dev-unknown"
    assert attrs["env.device_known"] is False
    assert attrs["env.device_managed"] is False


def test_s_1_26_another_users_managed_device_is_not_managed_for_this_subject() -> None:
    bobs = LAPTOP.model_copy(update={"user_id": "bob"})
    attrs = build(device=bobs)
    assert attrs["env.device_known"] is False
    assert attrs["env.device_managed"] is False


def test_s_1_26b_own_registered_managed_device() -> None:
    attrs = build()
    assert attrs["env.device_known"] is True
    assert attrs["env.device_managed"] is True


def test_s_1_27_time_comes_from_the_pdp_clock_and_auth_age_is_computed() -> None:
    attrs = build()
    assert attrs["env.time"] == NOW
    assert attrs["env.auth_age_seconds"] == 300  # auth_time 08:55, now 09:00


@pytest.mark.parametrize(("acr", "channel"), [("pwd", "web"), ("mfa", "api")])
def test_s_1_28_acr_and_channel_are_taken_from_the_pep(acr: str, channel: str) -> None:
    attrs = build(req=request(acr=acr, channel=channel))
    assert (attrs["env.acr"], attrs["env.channel"]) == (acr, channel)


def test_s_1_29_break_glass_flag_alone_grants_no_attribute_of_eligibility() -> None:
    attrs = build(req=request(break_glass=True, ticket_id="INC-4711"))
    assert attrs["env.break_glass"] is True
    assert attrs["env.ticket_id"] == "INC-4711"
    assert attrs["subject.break_glass_eligible"] is False


def test_unknown_prefix_is_rejected() -> None:
    with pytest.raises(ValueError, match="no known prefix"):
        Attributes({"risk.score": 10})
