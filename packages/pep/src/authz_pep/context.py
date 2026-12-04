"""What the PEP sends: who (an id), what (type, id, action), and what it observed itself."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class PepContext:
    """Observable facts for one request. Never subject attributes: the PDP reads those from its PIP."""

    subject_id: str
    session_id: str
    ip: str
    acr: str
    auth_time: datetime
    channel: str = "web"
    device_id: str | None = None
    break_glass: bool = False
    ticket_id: str | None = None
    request_id: str | None = None
    """Correlation id sent as ``X-Request-Id`` (not in the body); the PDP stores it in the audit record."""

    def __post_init__(self) -> None:
        if self.auth_time.tzinfo is None:
            raise ValueError("auth_time must be timezone-aware")


def authorization_body(ctx: PepContext, action: str, resource_type: str, resource_id: str) -> dict[str, Any]:
    """The JSON body of ``POST /api/v1/authorize``; optional fields are left out rather than null."""
    context: dict[str, Any] = {
        "ip": ctx.ip,
        "session_id": ctx.session_id,
        "acr": ctx.acr,
        "auth_time": ctx.auth_time.isoformat(),
        "channel": ctx.channel,
        "break_glass": ctx.break_glass,
    }
    if ctx.device_id is not None:
        context["device_id"] = ctx.device_id
    if ctx.ticket_id is not None:
        context["ticket_id"] = ctx.ticket_id
    return {
        "subject": {"id": ctx.subject_id},
        "resource": {"type": resource_type, "id": resource_id},
        "action": action,
        "context": context,
    }
