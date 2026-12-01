"""Authentication events to the PDP's event API: awaited when the next decision depends on them, otherwise
tried once and kept in a bounded outbox that resends with the same ``event_id`` (the PDP applies each id
once, ADR-041)."""

import asyncio
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

import httpx
import structlog

log = structlog.get_logger("authz_demo.events")

SOURCE = "demo-app"
EVENTS_PATH = "/api/v1/events"


class EventType(StrEnum):
    """The event types this app produces (a subset of the PDP's ``AuthEventType``)."""

    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    MFA_SUCCESS = "MFA_SUCCESS"
    MFA_FAILURE = "MFA_FAILURE"
    STEP_UP_SUCCESS = "STEP_UP_SUCCESS"
    TOKEN_REFRESH = "TOKEN_REFRESH"  # noqa: S105 (event type, not a secret)
    SENSITIVE_ACTION = "SENSITIVE_ACTION"
    LOGOUT = "LOGOUT"


class Delivery(StrEnum):
    """What happened to one send."""

    DELIVERED = "delivered"  # 202 applied, or 200 duplicate
    RETRY = "retry"  # transport error, timeout, 5xx, 429: worth resending
    REJECTED = "rejected"  # 4xx: resending the same body cannot succeed


@dataclass
class OutboxStats:
    """Counters for logs and tests."""

    queued: int = 0
    delivered_later: int = 0
    dropped: int = 0
    rejected: int = 0


class EventEmitter:
    """Sends events with the producer key. Never raises for a delivery problem."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        clock: Callable[[], datetime],
        *,
        timeout: float = 2.0,
        capacity: int = 1000,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._clock = clock
        self._http = httpx.AsyncClient(
            base_url=base_url,
            headers={"X-Api-Key": api_key},
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )
        self._outbox: deque[dict[str, Any]] = deque()
        self._capacity = capacity
        self.stats = OutboxStats()

    def __repr__(self) -> str:
        return f"EventEmitter(base_url={str(self._http.base_url)!r})"  # never the key

    def build(
        self,
        event_type: EventType,
        *,
        user_id: str,
        session_id: str,
        ip: str,
        device_id: str | None = None,
        user_agent: str | None = None,
        event_id: uuid.UUID | None = None,
    ) -> dict[str, Any]:
        """One event body. ``occurred_at`` is this app's clock; the PDP bounds it against its own."""
        event: dict[str, Any] = {
            "event_id": str(event_id or uuid.uuid4()),
            "type": event_type.value,
            "user_id": user_id,
            "session_id": session_id,
            "ip": ip,
            "occurred_at": self._clock().isoformat(),
            "source": SOURCE,
        }
        if device_id is not None:
            event["device_id"] = device_id
        if user_agent is not None:
            event["user_agent"] = user_agent
        return event

    async def send_now(self, event: dict[str, Any]) -> Delivery:
        """One attempt, awaited. Use for events the next decision depends on."""
        try:
            response = await self._http.post(EVENTS_PATH, json=event)
        except httpx.HTTPError as exc:
            log.warning("event_not_sent", type=event["type"], error=type(exc).__name__)
            return Delivery.RETRY
        status = response.status_code
        if status in {200, 202}:
            return Delivery.DELIVERED
        if status == 429 or status >= 500:
            log.warning("event_not_sent", type=event["type"], status=status)
            return Delivery.RETRY
        log.error("event_rejected", type=event["type"], status=status, code=_code(response))
        return Delivery.REJECTED

    async def send(self, event: dict[str, Any]) -> Delivery:
        """Try now; on a retryable failure keep the event for ``flush``."""
        delivery = await self.send_now(event)
        if delivery is Delivery.RETRY:
            self._enqueue(event)
        elif delivery is Delivery.REJECTED:
            self.stats.rejected += 1
        return delivery

    async def flush(self) -> None:
        """Resend everything queued once, oldest first; what still fails goes back in order."""
        for _ in range(len(self._outbox)):
            event = self._outbox.popleft()
            delivery = await self.send_now(event)
            if delivery is Delivery.DELIVERED:
                self.stats.delivered_later += 1
            elif delivery is Delivery.RETRY:
                self._outbox.append(event)
            else:
                self.stats.rejected += 1

    async def run(self, interval: float = 2.0) -> None:
        """Background resend loop (cancelled at shutdown; the outbox is lost with the process)."""
        while True:
            await asyncio.sleep(interval)
            if self._outbox:
                await self.flush()

    @property
    def pending(self) -> int:
        """Events waiting for a resend."""
        return len(self._outbox)

    async def aclose(self) -> None:
        """Close the HTTP client; anything still queued is logged as lost."""
        if self._outbox:
            log.warning("outbox_lost", events=len(self._outbox))
        await self._http.aclose()

    def _enqueue(self, event: dict[str, Any]) -> None:
        if len(self._outbox) >= self._capacity:
            self.stats.dropped += 1
            log.error("outbox_full_event_dropped", type=event["type"])
            return
        self._outbox.append(event)
        self.stats.queued += 1


def _code(response: httpx.Response) -> str | None:
    try:
        body = response.json()
    except ValueError:
        return None
    return body.get("code") if isinstance(body, dict) else None
