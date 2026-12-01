"""Event delivery: awaited sends, the outbox, resends with the same event id."""

import json

import httpx
import pytest
from demo_harness import Clock

from authz_demo.events import Delivery, EventEmitter, EventType

KEY = "producer-key-for-tests-0123"


class Api:
    """A scripted event API: statuses in order, the last one repeats."""

    def __init__(self, *statuses: int | type[httpx.TransportError]) -> None:
        self.statuses = list(statuses)
        self.received: list[dict[str, object]] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        if not isinstance(status, int):
            raise status("down", request=request)
        self.received.append(json.loads(request.content))
        assert request.headers["X-Api-Key"] == KEY
        return httpx.Response(status, json={"code": "X"})


def emitter(api: Api, capacity: int = 1000) -> EventEmitter:
    return EventEmitter(
        "http://pdp.test", KEY, Clock(), capacity=capacity, transport=httpx.MockTransport(api)
    )


def event(e: EventEmitter) -> dict[str, object]:
    return e.build(
        EventType.LOGIN_FAILURE, user_id="alice", session_id="pre-1", ip="198.51.100.10", user_agent="Firefox"
    )


async def test_build_and_deliver() -> None:
    api = Api(202)
    e = emitter(api)
    body = event(e)
    assert await e.send_now(body) is Delivery.DELIVERED
    (sent,) = api.received
    assert sent["type"] == "LOGIN_FAILURE"
    assert sent["source"] == "demo-app"
    assert sent["occurred_at"] == "2026-11-23T09:00:00+00:00"
    assert sent["user_agent"] == "Firefox"
    assert "device_id" not in sent
    assert KEY not in repr(e)


async def test_a_failed_send_is_resent_with_the_same_event_id() -> None:
    api = Api(503, httpx.ConnectError, 202)
    e = emitter(api)
    body = event(e)
    assert await e.send(body) is Delivery.RETRY
    await e.flush()  # connect error: stays queued
    assert e.pending == 1
    await e.flush()
    assert e.pending == 0
    assert e.stats.delivered_later == 1
    assert [r["event_id"] for r in api.received] == [body["event_id"], body["event_id"]]


@pytest.mark.parametrize("status", [400, 401, 403, 415])
async def test_a_rejected_event_is_not_queued(status: int) -> None:
    e = emitter(Api(status))
    assert await e.send(event(e)) is Delivery.REJECTED
    assert e.pending == 0
    assert e.stats.rejected == 1


async def test_a_full_outbox_drops_and_counts() -> None:
    e = emitter(Api(503), capacity=2)
    for _ in range(3):
        await e.send(event(e))
    assert e.pending == 2
    assert e.stats.dropped == 1
