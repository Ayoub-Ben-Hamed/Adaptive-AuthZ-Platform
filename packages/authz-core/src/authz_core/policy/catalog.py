"""The attribute catalog: every path a policy may name, with its type. The compiler rejects anything else."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from authz_core.model.enums import (
    Acr,
    Action,
    Channel,
    EmploymentStatus,
    EmploymentType,
    ResourceType,
    Sensitivity,
)
from authz_core.pip.ipintel import NetworkType


class Kind(StrEnum):
    """Value kind of an attribute; decides which operators and literals are allowed."""

    STRING = "string"
    INT = "int"
    BOOL = "bool"
    DECIMAL = "decimal"
    DATETIME = "datetime"
    IP = "ip"
    STRING_SET = "string_set"
    ENUM = "enum"


@dataclass(frozen=True, slots=True)
class AttrType:
    """Type of one attribute. For enums, ``values`` are the members in order; ``ordered`` allows lt and gt."""

    kind: Kind
    enum_name: str = ""
    values: tuple[str, ...] = ()
    ordered: bool = False

    def rank(self, value: str) -> int:
        """Position of an enum member; used for ordered comparisons such as clearance >= sensitivity."""
        return self.values.index(value)


def _enum(cls: type[StrEnum], *, ordered: bool = False) -> AttrType:
    return AttrType(Kind.ENUM, cls.__name__, tuple(m.value for m in cls), ordered)


STRING = AttrType(Kind.STRING)
BOOL = AttrType(Kind.BOOL)

CATALOG: Mapping[str, AttrType] = {
    "action": _enum(Action),
    "subject.id": STRING,
    "subject.department": STRING,
    "subject.employment_type": _enum(EmploymentType),
    "subject.employment_status": _enum(EmploymentStatus),
    "subject.clearance": _enum(Sensitivity, ordered=True),
    "subject.mfa_enrolled": BOOL,
    "subject.break_glass_eligible": BOOL,
    "subject.groups": AttrType(Kind.STRING_SET),
    "subject.manager_id": STRING,
    "subject.time_zone": STRING,
    "resource.type": _enum(ResourceType),
    "resource.id": STRING,
    "resource.department": STRING,
    "resource.sensitivity": _enum(Sensitivity, ordered=True),
    "resource.owner_id": STRING,
    "resource.owner_manager_id": STRING,
    "resource.tags": AttrType(Kind.STRING_SET),
    "resource.amount": AttrType(Kind.DECIMAL),
    "env.time": AttrType(Kind.DATETIME),
    "env.ip": AttrType(Kind.IP),
    "env.acr": _enum(Acr),
    "env.auth_age_seconds": AttrType(Kind.INT),
    "env.channel": _enum(Channel),
    "env.break_glass": BOOL,
    "env.ticket_id": STRING,
    "env.device_id": STRING,
    "env.device_known": BOOL,
    "env.device_managed": BOOL,
    "env.network_type": _enum(NetworkType),
    "env.country": STRING,
}
"""Exactly the paths ``build_attributes`` can produce (a test compares the two)."""

RESOURCE_ONLY: Mapping[str, frozenset[ResourceType]] = {
    "resource.amount": frozenset({ResourceType.EXPENSE}),
}
"""Attributes that exist only on some resource types (Module 8, from Cedar's per-type schema). A policy
whose target names none of them cannot read the attribute: the compiler refuses it instead of compiling a
condition that is UNKNOWN forever. Matches the ``Resource`` model, which refuses an amount elsewhere."""
