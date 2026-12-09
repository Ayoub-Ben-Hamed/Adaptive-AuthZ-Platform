"""Our attribute bag to a Cedar request and its entities (plan D3 rules 1 and 7).

Both engines get the same bag. What Cedar cannot compute itself is computed here and named: the local
weekday and minute in Europe/Paris (no named time zones), and enum ranks (no ordered enumerations). Ids
that point at people become entity references, so ``resource.owner == principal`` is Cedar's idiom for
our ``resource.owner_id eq subject.id``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from ipaddress import IPv4Address, IPv6Address
from typing import Any
from zoneinfo import ZoneInfo

from authz_core.model.enums import Sensitivity
from authz_core.pip.attributes import AttributeValue

PARIS = ZoneInfo("Europe/Paris")
"""The zone of the seed's business-hours condition."""

ENTITY_TYPES = {
    "document": "Document",
    "expense": "Expense",
    "payroll_export": "PayrollExport",
    "ops_console": "OpsConsole",
}
RANKS = {s.value: i for i, s in enumerate(Sensitivity)}
"""LOW 0, MEDIUM 1, HIGH 2: the catalog order of ``Sensitivity``."""

SUBJECT = {
    "subject.department": "department",
    "subject.employment_type": "employment_type",
    "subject.employment_status": "employment_status",
    "subject.clearance": "clearance",
    "subject.mfa_enrolled": "mfa_enrolled",
    "subject.break_glass_eligible": "break_glass_eligible",
    "subject.groups": "groups",
    "subject.manager_id": "manager",
    "subject.time_zone": "time_zone",
}
RESOURCE = {
    "resource.department": "department",
    "resource.sensitivity": "sensitivity",
    "resource.owner_id": "owner",
    "resource.owner_manager_id": "owner_manager",
    "resource.tags": "tags",
    "resource.amount": "amount",
}
PEOPLE = frozenset({"manager", "owner", "owner_manager"})
"""Attributes holding a user id: entity references in Cedar."""


@dataclass(frozen=True, slots=True)
class CedarInput:
    """One request in Cedar's form."""

    request: dict[str, Any]
    entities: list[dict[str, Any]]


def user(user_id: str) -> dict[str, str]:
    """An entity reference to a user."""
    return {"type": "User", "id": user_id}


def value(attr: str, raw: AttributeValue) -> Any:
    """One bag value in Cedar's JSON form (extension types as ``__extn``, people as ``__entity``)."""
    match raw:
        case bool() | int():
            return raw
        case str() if attr in PEOPLE:
            return {"__entity": user(raw)}
        case str():
            return raw
        case frozenset():
            return sorted(raw)
        case Decimal():
            return {"__extn": {"fn": "decimal", "arg": str(raw)}}
        case IPv4Address() | IPv6Address():
            return {"__extn": {"fn": "ip", "arg": str(raw)}}
        case datetime():
            return {"__extn": {"fn": "datetime", "arg": raw.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}}
    raise TypeError(f"{attr}: no Cedar form for {type(raw).__name__}")


def to_cedar(bag: Mapping[str, AttributeValue]) -> CedarInput:
    """The request, principal and resource entities, and context for one bag."""
    principal = user(str(bag["subject.id"]))
    resource = {"type": ENTITY_TYPES[str(bag["resource.type"])], "id": str(bag["resource.id"])}
    subject_attrs = {name: value(name, bag[path]) for path, name in SUBJECT.items() if path in bag}
    resource_attrs = {name: value(name, bag[path]) for path, name in RESOURCE.items() if path in bag}
    if isinstance(bag.get("subject.clearance"), str):
        subject_attrs["clearance_rank"] = RANKS[str(bag["subject.clearance"])]
    if isinstance(bag.get("resource.sensitivity"), str):
        resource_attrs["sensitivity_rank"] = RANKS[str(bag["resource.sensitivity"])]
    context = {
        path.removeprefix("env."): value(path, raw) for path, raw in bag.items() if path.startswith("env.")
    }
    moment = bag.get("env.time")
    if isinstance(moment, datetime):
        local = moment.astimezone(PARIS)
        context["paris_weekday"] = local.weekday()
        context["paris_minute"] = local.hour * 60 + local.minute
    return CedarInput(
        request={
            "principal": principal,
            "action": {"type": "Action", "id": str(bag["action"])},
            "resource": resource,
            "context": context,
        },
        entities=[
            {"uid": principal, "attrs": subject_attrs, "parents": []},
            {"uid": resource, "attrs": resource_attrs, "parents": []},
        ],
    )
