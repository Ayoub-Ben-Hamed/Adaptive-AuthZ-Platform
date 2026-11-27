"""Authentication events sent by producers (consumed by the risk engine in Module 3)."""

from typing import Annotated
from uuid import UUID

from pydantic import AwareDatetime, StringConstraints

from authz_core.model.base import Id, IpAddress, RequestModel, SessionId
from authz_core.model.enums import AuthEventType


class AuthEvent(RequestModel):
    """One event. ``event_id`` makes redelivery idempotent; ``occurred_at`` is the producer's clock."""

    event_id: UUID
    type: AuthEventType
    user_id: Id
    session_id: SessionId
    ip: IpAddress
    device_id: Id | None = None
    occurred_at: AwareDatetime
    source: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,31}$")]
    user_agent: Annotated[str, StringConstraints(max_length=512)] | None = None
