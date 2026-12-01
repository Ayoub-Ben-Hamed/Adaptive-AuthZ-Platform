"""What the demo app can observe about the client, and how far it trusts it.

The IP is the socket peer unless that peer is a configured trusted proxy. The device id comes from a
cookie the app signed itself. Neither ``X-Forwarded-For`` from an untrusted peer nor any device header is
ever believed.
"""

import base64
import hashlib
import hmac
from collections.abc import Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address

from starlette.requests import HTTPConnection

DEVICE_COOKIE = "demo_device"
USER_AGENT_LIMIT = 512  # the event schema's limit

Network = IPv4Network | IPv6Network


def _parse(value: str) -> IPv4Address | IPv6Address | None:
    try:
        return ip_address(value.strip())
    except ValueError:
        return None


def client_ip(peer: str | None, forwarded_for: str | None, trusted: Sequence[Network]) -> str | None:
    """The client address. With a trusted peer, the rightmost ``X-Forwarded-For`` entry that is not itself
    a trusted proxy (the leftmost entries are whatever the client wrote). None if nothing parses."""
    address = _parse(peer) if peer else None
    if address is None:
        return None
    if not trusted or not any(address in net for net in trusted) or not forwarded_for:
        return str(address)
    for hop in reversed(forwarded_for.split(",")):
        candidate = _parse(hop)
        if candidate is None:
            # A trusted proxy wrote garbage: use the proxy's own address rather than a client-chosen one.
            return str(address)
        if not any(candidate in net for net in trusted):
            return str(candidate)
    return str(address)


def connection_ip(conn: HTTPConnection, trusted: Sequence[Network]) -> str | None:
    """``client_ip`` for an ASGI connection (uvicorn runs with ``proxy_headers=False``)."""
    peer = conn.client.host if conn.client else None
    return client_ip(peer, conn.headers.get("x-forwarded-for"), trusted)


def user_agent(conn: HTTPConnection) -> str | None:
    """The browser's own claim, used for event history only (never for a decision)."""
    value = conn.headers.get("user-agent")
    return value[:USER_AGENT_LIMIT] if value else None


def _mac(key: bytes, device_id: str) -> str:
    raw = hmac.new(key, b"device:" + device_id.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def sign_device(key: bytes, device_id: str) -> str:
    """Cookie value binding a device id to this app's key (the lab's stand-in for MDM enrollment)."""
    return f"{device_id}.{_mac(key, device_id)}"


def verify_device(key: bytes, value: str | None) -> str | None:
    """The device id if the cookie was signed by this app, else None (treated as an unknown device)."""
    if not value or "." not in value:
        return None
    device_id, _, mac = value.rpartition(".")
    if not device_id or not hmac.compare_digest(mac, _mac(key, device_id)):
        return None
    return device_id
