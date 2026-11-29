"""Port of the risk state: where facts are written per event and read per assessment."""

from datetime import timedelta
from typing import Protocol

from authz_core.model.events import AuthEvent
from authz_core.risk.facts import SessionFacts, UserFacts

FAILURE_RETENTION = timedelta(hours=1)
SENSITIVE_RETENTION = timedelta(minutes=15)
LOGINS_KEPT = 20
DEVICE_RETENTION = timedelta(days=90)
"""How long facts are kept, measured on event time. Longer than every rule window, so trimming never
changes a score; Redis TTLs are a second, wall-clock garbage collection."""


class RiskStateStore(Protocol):
    """Implemented by the Redis adapter (Lua, one script per event type) and the in-memory store of the
    simulator. Both must produce the same facts for the same events (parity test)."""

    async def apply(self, event: AuthEvent) -> bool:
        """Record the event's facts once. False if the event id was applied before (nothing changes)."""
        ...

    async def user_facts(self, user_id: str) -> UserFacts:
        """Facts of the user (empty if none)."""
        ...

    async def session_facts(self, session_id: str) -> SessionFacts | None:
        """Facts of the session, or None if it was never seen."""
        ...
