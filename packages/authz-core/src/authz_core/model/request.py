"""The authorization request a PEP sends: ids and observable context only."""

from datetime import datetime, timedelta
from typing import Annotated, Self

from pydantic import AwareDatetime, StringConstraints, model_validator

from authz_core.model.base import Id, IpAddress, RequestModel, SessionId
from authz_core.model.enums import Acr, Action, Channel, ResourceType
from authz_core.model.errors import DomainValidationError

TicketId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9 _.-]{1,32}$")]
"""Free-form incident reference; its format is checked by policy B1, not here (see D-33)."""

MAX_AUTH_TIME_SKEW = timedelta(seconds=60)


class SubjectRef(RequestModel):
    """Who is asking. Only the id: every other subject attribute comes from the PIP."""

    id: Id


class ResourceRef(RequestModel):
    """What is accessed. Type and id only: owner, department and sensitivity come from the PIP."""

    type: ResourceType
    id: Id


class RequestContext(RequestModel):
    """Facts the PEP observed itself: socket IP, session, device cookie, authentication strength."""

    ip: IpAddress
    session_id: SessionId
    device_id: Id | None = None
    acr: Acr
    auth_time: AwareDatetime
    channel: Channel
    break_glass: bool = False
    ticket_id: TicketId | None = None

    @model_validator(mode="after")
    def _break_glass_needs_ticket(self) -> Self:
        if self.break_glass and self.ticket_id is None:
            raise ValueError("ticket_id is required when break_glass is true")
        return self


class AuthorizationRequest(RequestModel):
    """``POST /api/v1/authorize`` body. Unknown properties anywhere are rejected (forged attributes)."""

    subject: SubjectRef
    resource: ResourceRef
    action: Action
    context: RequestContext

    def check_clock(self, now: datetime) -> None:
        """Reject an ``auth_time`` in the future beyond the allowed skew. ``now`` is the PDP clock."""
        if self.context.auth_time - now > MAX_AUTH_TIME_SKEW:
            raise DomainValidationError(
                "context.auth_time", f"is more than {int(MAX_AUTH_TIME_SKEW.total_seconds())} s in the future"
            )


AUTHORIZE_EXAMPLE: dict[str, object] = {
    "subject": {"id": "alice"},
    "resource": {"type": "document", "id": "fin-042"},
    "action": "read",
    "context": {
        "ip": "198.51.100.10",
        "session_id": "s-7f3a",
        "device_id": "dev-alice-laptop",
        "acr": "pwd",
        "auth_time": "2026-11-23T08:55:00Z",
        "channel": "web",
        "break_glass": False,
        "ticket_id": None,
    },
}
"""Valid request used in the OpenAPI document, the .http file and tests."""
