"""IP intelligence: network type, reputation and location of an address, from a static CIDR table.

The table is fictional (RFC 5737 documentation ranges and private ranges); no real IP data is used.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_network
from typing import Annotated, Protocol, Self

from pydantic import Field, StringConstraints, field_validator, model_validator

from authz_core.model.base import DomainModel


class NetworkType(StrEnum):
    """Kind of network an address belongs to."""

    CORPORATE = "CORPORATE"
    CORPORATE_VPN = "CORPORATE_VPN"
    RESIDENTIAL = "RESIDENTIAL"
    MOBILE = "MOBILE"
    HOSTING = "HOSTING"
    TOR = "TOR"
    UNKNOWN = "UNKNOWN"

    @property
    def geo_reliable(self) -> bool:
        """True if the location of the address is where the user is (VPN and cloud egress are not)."""
        return self in (NetworkType.CORPORATE, NetworkType.RESIDENTIAL, NetworkType.MOBILE)


class Reputation(StrEnum):
    """Threat reputation of an address."""

    OK = "OK"
    BAD = "BAD"


@dataclass(frozen=True, slots=True)
class Location:
    """A point on Earth in degrees, with an ISO 3166 country code."""

    lat: float
    lon: float
    country: str


@dataclass(frozen=True, slots=True)
class IpInfo:
    """What the PDP knows about one address."""

    network_type: NetworkType
    reputation: Reputation
    location: Location | None
    label: str

    @property
    def country(self) -> str | None:
        """Country code, or None when the location is unknown (Tor, unknown ranges)."""
        return self.location.country if self.location else None


UNKNOWN_IP = IpInfo(NetworkType.UNKNOWN, Reputation.OK, None, "unknown")


class IpRange(DomainModel):
    """One row of ``seed/ip-intel.json``."""

    cidr: str
    network_type: NetworkType
    reputation: Reputation = Reputation.OK
    country: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")] | None = None
    lat: float | None = Field(default=None, ge=-90, le=90)
    lon: float | None = Field(default=None, ge=-180, le=180)
    label: Annotated[str, StringConstraints(min_length=1, max_length=128)]

    @field_validator("cidr")
    @classmethod
    def _network(cls, value: str) -> str:
        ip_network(value, strict=True)  # host bits set is an error, as in policies
        return value

    @model_validator(mode="after")
    def _location_complete(self) -> Self:
        given = [v is not None for v in (self.country, self.lat, self.lon)]
        if any(given) and not all(given):
            raise ValueError("country, lat and lon are given together or not at all")
        return self

    def info(self) -> IpInfo:
        """The ``IpInfo`` this row describes."""
        location = None
        if self.country is not None and self.lat is not None and self.lon is not None:
            location = Location(self.lat, self.lon, self.country)
        return IpInfo(self.network_type, self.reputation, location, self.label)


class IpIntelligence(Protocol):
    """Port: look up an address. Never raises; unknown addresses are ``UNKNOWN``."""

    def lookup(self, ip: IPv4Address | IPv6Address) -> IpInfo: ...


class CidrTable:
    """Longest-prefix match over a list of ranges: the most specific CIDR wins (a /32 Tor exit inside
    the office /26 is Tor)."""

    def __init__(self, ranges: Iterable[IpRange]) -> None:
        entries: list[tuple[IPv4Network | IPv6Network, IpInfo]] = [
            (ip_network(r.cidr), r.info()) for r in ranges
        ]
        self._entries = sorted(entries, key=lambda e: e[0].prefixlen, reverse=True)

    def lookup(self, ip: IPv4Address | IPv6Address) -> IpInfo:
        """The most specific matching range, else ``UNKNOWN_IP``."""
        for network, info in self._entries:
            if network.version == ip.version and ip in network:
                return info
        return UNKNOWN_IP
