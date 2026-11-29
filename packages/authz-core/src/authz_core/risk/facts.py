"""What the risk state store remembers. Facts only: the score is computed from them on every read."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address

type Ip = IPv4Address | IPv6Address


@dataclass(frozen=True, slots=True)
class LoginFact:
    """One successful login of a user (input of impossible travel)."""

    event_id: str
    session_id: str
    ip: Ip
    at: datetime


@dataclass(frozen=True, slots=True)
class UserFacts:
    """Facts shared by all sessions of a user."""

    user_id: str
    failures: tuple[datetime, ...] = ()
    proven_devices: Mapping[str, datetime] = field(default_factory=dict)
    logins: tuple[LoginFact, ...] = ()


@dataclass(frozen=True, slots=True)
class SessionFacts:
    """Facts of one session. ``ip`` is the latest by event time (login or token refresh)."""

    session_id: str
    user_id: str
    active: bool
    login_event: str | None = None
    login_at: datetime | None = None
    device_id: str | None = None
    ip: Ip | None = None
    ip_at: datetime | None = None
    recoveries: tuple[datetime, ...] = ()
    sensitive: tuple[datetime, ...] = ()
