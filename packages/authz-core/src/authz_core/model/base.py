"""Shared model configuration and constrained identifier types."""

from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Annotated

from pydantic import BaseModel, ConfigDict, PlainSerializer, PlainValidator, StringConstraints, WithJsonSchema

Id = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
"""Subject, resource, device and department identifier: lowercase, 1 to 64 characters."""

SessionId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
"""Opaque session identifier issued by the PEP."""

Label = Annotated[str, StringConstraints(min_length=1, max_length=128, strip_whitespace=False)]
"""Human-readable name; never used in decisions."""


def _parse_ip(value: object) -> IPv4Address | IPv6Address:
    # Pydantic's IPvAnyAddress also accepts integers (3325256714 is 198.51.100.10) even in strict
    # mode, and an IPv4 | IPv6 union reports errors under internal validator names. Accept only
    # text or an address object.
    if isinstance(value, IPv4Address | IPv6Address):
        return value
    if not isinstance(value, str):
        raise ValueError("must be an IP address string")
    try:
        return ip_address(value)
    except ValueError:
        raise ValueError("is not a valid IPv4 or IPv6 address") from None


IpAddress = Annotated[
    IPv4Address | IPv6Address,
    PlainValidator(_parse_ip),
    PlainSerializer(str, return_type=str),
    WithJsonSchema({"type": "string", "format": "ip", "examples": ["198.51.100.10"]}),
]
"""IPv4 or IPv6 address given as a string; integers and host names are rejected."""


class DomainModel(BaseModel):
    """Immutable, strict model: no type coercion ("1" never becomes 1)."""

    model_config = ConfigDict(strict=True, frozen=True)


class RequestModel(DomainModel):
    """Model received from a caller: strict, immutable, and unknown properties are rejected."""

    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
