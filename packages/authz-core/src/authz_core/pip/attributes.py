"""The resolved attribute bag and the rules for who may supply each attribute (attribute sourcing)."""

from collections.abc import Iterator, Mapping
from datetime import datetime
from decimal import Decimal
from ipaddress import IPv4Address, IPv6Address

from authz_core.model import AuthorizationRequest, Device, Resource, Subject
from authz_core.pip.ipintel import IpInfo

type AttributeValue = str | int | bool | Decimal | datetime | IPv4Address | IPv6Address | frozenset[str]
"""The closed set of value types a policy can compare."""

_PREFIXES = ("subject.", "resource.", "env.")


class Attributes(Mapping[str, AttributeValue]):
    """Immutable bag of attribute path to value. A missing path means UNKNOWN for the evaluator."""

    __slots__ = ("_values",)

    def __init__(self, values: Mapping[str, AttributeValue]) -> None:
        for path in values:
            if path != "action" and not path.startswith(_PREFIXES):
                raise ValueError(f"attribute path {path!r} has no known prefix")
        self._values = dict(values)

    def __getitem__(self, path: str) -> AttributeValue:
        return self._values[path]

    def __iter__(self) -> Iterator[str]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)

    def __repr__(self) -> str:
        return f"Attributes({self._values!r})"


def build_attributes(
    request: AuthorizationRequest,
    subject: Subject | None,
    resource: Resource | None,
    device: Device | None,
    now: datetime,
    *,
    network: IpInfo | None = None,
) -> Attributes:
    """Merge the PEP's request with PIP lookups. Trust rules (plan.md section 4.2):

    - From the PEP: ids, ``env.ip``, ``env.device_id``, ``env.acr``, ``env.channel``, break-glass fields.
    - From the PIP: every other subject and resource attribute, and whether the device is managed.
    - From the PDP clock: ``env.time`` and ``env.auth_age_seconds``.
    - From the IP table, looked up on ``env.ip``: ``env.network_type`` and ``env.country`` (if known).
    """
    ctx = request.context
    values: dict[str, AttributeValue] = {
        "action": request.action.value,
        "subject.id": request.subject.id,
        "resource.type": request.resource.type.value,
        "resource.id": request.resource.id,
        "env.time": now,
        "env.ip": ctx.ip,
        "env.acr": ctx.acr.value,
        "env.auth_age_seconds": max(0, int((now - ctx.auth_time).total_seconds())),
        "env.channel": ctx.channel.value,
        "env.break_glass": ctx.break_glass,
    }
    if ctx.ticket_id is not None:
        values["env.ticket_id"] = ctx.ticket_id
    if ctx.device_id is not None:
        values["env.device_id"] = ctx.device_id
    if network is not None:
        values["env.network_type"] = network.network_type.value
        if network.country is not None:
            values["env.country"] = network.country

    if subject is not None and subject.id == request.subject.id:
        values |= _subject_values(subject)

    if resource is not None and resource.id == request.resource.id and resource.type is request.resource.type:
        values |= _resource_values(resource)

    # A device counts only if it is the one the PEP reported and it is registered to this subject:
    # another user's managed laptop is not "managed" for the attacker holding its cookie.
    known = (
        device is not None
        and subject is not None
        and device.id == ctx.device_id
        and device.user_id == subject.id
    )
    values["env.device_known"] = known
    values["env.device_managed"] = known and device is not None and device.managed
    return Attributes(values)


def _subject_values(subject: Subject) -> dict[str, AttributeValue]:
    values: dict[str, AttributeValue] = {
        "subject.department": subject.department,
        "subject.employment_type": subject.employment_type.value,
        "subject.employment_status": subject.employment_status.value,
        "subject.clearance": subject.clearance.value,
        "subject.mfa_enrolled": subject.mfa_enrolled,
        "subject.break_glass_eligible": subject.break_glass_eligible,
        "subject.groups": frozenset(subject.groups),
    }
    if subject.manager_id is not None:
        values["subject.manager_id"] = subject.manager_id
    if subject.working_hours is not None:
        values["subject.time_zone"] = subject.working_hours.tz
    return values


def _resource_values(resource: Resource) -> dict[str, AttributeValue]:
    values: dict[str, AttributeValue] = {
        "resource.department": resource.department,
        "resource.sensitivity": resource.sensitivity.value,
        "resource.owner_id": resource.owner_id,
        "resource.tags": frozenset(resource.tags),
    }
    if resource.owner_manager_id is not None:
        values["resource.owner_manager_id"] = resource.owner_manager_id
    if resource.amount is not None:
        values["resource.amount"] = resource.amount
    return values
