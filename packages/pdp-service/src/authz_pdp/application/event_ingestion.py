"""Event intake: time bounds, history in Postgres, application to the risk state, status (ADR-021)."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol
from uuid import UUID

import structlog
from redis.exceptions import RedisError

from authz_core.model import AuthEvent
from authz_core.risk.engine import RiskAssessment
from authz_pdp.application.risk_service import RiskService

log = structlog.get_logger(__name__)

MAX_FUTURE = timedelta(seconds=60)
MAX_LATENESS = timedelta(minutes=10)

Status = Literal["applied", "duplicate", "late"]


class EventHistory(Protocol):
    """What ingestion needs from ``PostgresEventHistory``."""

    async def insert(self, event: AuthEvent, received_at: datetime, status: str) -> bool: ...

    async def status(self, event_id: UUID) -> str | None: ...

    async def mark_applied(self, event_id: UUID, risk_after: dict[str, Any]) -> None: ...


class EventInFutureError(ValueError):
    """``occurred_at`` is more than ``MAX_FUTURE`` after the PDP clock."""


class RiskUnavailableError(RuntimeError):
    """Redis could not be reached; the event stays ``pending`` in the history and can be resent."""


@dataclass(frozen=True, slots=True)
class IngestResult:
    """What happened to one event, and the session's risk right after it when it was applied."""

    status: Status
    assessment: RiskAssessment | None = None


def summary(assessment: RiskAssessment) -> dict[str, Any]:
    """The ``risk_after`` stored with the event (display only; never used for a decision)."""
    return {"score": assessment.score, "level": assessment.level.value, "rules": assessment.points()}


class EventIngestion:
    """One event: bounds, then history (the API's idempotency gate), then the Lua script (the store's)."""

    def __init__(self, history: EventHistory, risk: RiskService) -> None:
        self._history = history
        self._risk = risk

    async def ingest(self, event: AuthEvent, now: datetime) -> IngestResult:
        """Bounds are checked against ``now`` (the PDP clock); rules later use ``occurred_at``."""
        if event.occurred_at - now > MAX_FUTURE:
            raise EventInFutureError(
                f"occurred_at is more than {int(MAX_FUTURE.total_seconds())} s in the future"
            )
        late = now - event.occurred_at > MAX_LATENESS
        inserted = await self._history.insert(event, now, "late" if late else "pending")
        if not inserted:
            # A resend of an event that never reached Redis (status pending) is applied now; anything
            # else already counted, or never will (late).
            if await self._history.status(event.event_id) != "pending":
                return IngestResult("duplicate")
        elif late:
            log.info("event_late", event_id=str(event.event_id), occurred_at=event.occurred_at.isoformat())
            return IngestResult("late")
        try:
            await self._risk.store.apply(event)  # False if a crash left it applied but not marked: fine
            assessment = await self._risk.assess(event.user_id, event.session_id, now)
        except RedisError as exc:
            log.error("risk_store_unavailable", event_id=str(event.event_id), error=type(exc).__name__)
            raise RiskUnavailableError("the risk state store is unavailable; resend the event later") from exc
        await self._history.mark_applied(event.event_id, summary(assessment))
        return IngestResult("applied", assessment)
