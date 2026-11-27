"""Language-neutral JSON form of an attribute bag: sets as sorted arrays, decimals and IPs as strings,
times in ISO 8601. Used by the scenario fixture and the evaluate API."""

from collections.abc import Mapping
from datetime import datetime
from decimal import Decimal
from ipaddress import ip_address
from typing import Any

from authz_core.pip.attributes import Attributes, AttributeValue
from authz_core.policy.catalog import CATALOG, AttrType, Kind

type JsonValue = str | int | bool | list[str]


def encode_value(value: AttributeValue) -> JsonValue:
    """One value to JSON. ``bool`` is checked before ``int`` because it is a subclass of it."""
    match value:
        case bool() | int() | str():
            return value
        case frozenset():
            return sorted(value)
        case datetime():
            return value.isoformat()
        case _:
            return str(value)  # Decimal, IPv4Address, IPv6Address


def encode_attributes(attrs: Mapping[str, AttributeValue]) -> dict[str, JsonValue]:
    """The whole bag, keys sorted, so the JSON is stable."""
    return {path: encode_value(attrs[path]) for path in sorted(attrs)}


def _decode(attr_type: AttrType, value: Any) -> AttributeValue:
    match attr_type.kind:
        case Kind.STRING_SET:
            return frozenset(value)
        case Kind.DECIMAL:
            return Decimal(value)
        case Kind.DATETIME:
            return datetime.fromisoformat(value)
        case Kind.IP:
            return ip_address(value)
        case _:
            return value  # type: ignore[no-any-return]


def decode_attributes(data: Mapping[str, Any], catalog: Mapping[str, AttrType] = CATALOG) -> Attributes:
    """JSON back to a bag; unknown paths raise ``KeyError`` (the fixture must use catalog paths)."""
    return Attributes({path: _decode(catalog[path], value) for path, value in data.items()})
