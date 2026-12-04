"""PdpClient against httpx.MockTransport: request shape, deadline, retry matrix, status mapping.

httpx's own timeouts do not apply to MockTransport, so slow handlers exercise the client's asyncio
deadline, which is the one that bounds the whole call.
"""

import asyncio
import json
import re
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import httpx
import pytest

from authz_pep import Allow, Cause, ClientSettings, Deny, PdpClient, PepContext, StepUp, Unavailable

DECISION_ID = "9b0c1d2e-3f40-4a5b-8c6d-7e8f9a0b1c2d"
KEY = "pep-key-for-tests-0123456789"
CTX = PepContext(
    subject_id="alice",
    session_id="s-0123456789abcdef",
    ip="198.51.100.10",
    acr="pwd",
    auth_time=datetime(2026, 11, 23, 8, 55, tzinfo=UTC),
    device_id="dev-alice-laptop",
)

Handler = Callable[[httpx.Request], Awaitable[httpx.Response]]


def decision(value: str = "ALLOW", obligations: list[dict[str, object]] | None = None) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "decision_id": DECISION_ID,
            "decision": value,
            "reasons": ["POLICY_PERMIT"],
            "obligations": obligations or [],
            "advice": [],
            "policy": {"result": "PERMIT", "matched": [], "release": 1},
            "ttl_seconds": 0,
        },
    )


class Recorder:
    """A fake PDP that replays a script of handlers and records every request."""

    def __init__(self, *script: Handler) -> None:
        self.script = list(script)
        self.requests: list[httpx.Request] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        handler = self.script[min(len(self.requests), len(self.script)) - 1]
        return await handler(request)


def respond(response: httpx.Response) -> Handler:
    async def handler(_: httpx.Request) -> httpx.Response:
        return response

    return handler


def fail(exc: type[httpx.TransportError], delay: float = 0.0) -> Handler:
    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(delay)
        raise exc("simulated", request=request)

    return handler


def slow(seconds: float) -> Handler:
    async def handler(_: httpx.Request) -> httpx.Response:
        await asyncio.sleep(seconds)
        return decision()

    return handler


def client(recorder: Recorder) -> PdpClient:
    return PdpClient("http://pdp.test", KEY, ClientSettings(), transport=httpx.MockTransport(recorder))


async def test_request_sends_ids_and_observed_context_only() -> None:
    recorder = Recorder(respond(decision()))
    assert isinstance(await client(recorder).decide(CTX, "read", "document", "fin-042"), Allow)
    (request,) = recorder.requests
    assert request.url.path == "/api/v1/authorize"
    assert request.headers["X-Api-Key"] == KEY
    assert re.fullmatch(r"[A-Za-z0-9_-]{8,64}", request.headers["Idempotency-Key"])  # the PDP's format
    assert json.loads(request.content) == {
        "subject": {"id": "alice"},
        "resource": {"type": "document", "id": "fin-042"},
        "action": "read",
        "context": {
            "ip": "198.51.100.10",
            "session_id": "s-0123456789abcdef",
            "device_id": "dev-alice-laptop",
            "acr": "pwd",
            "auth_time": "2026-11-23T08:55:00+00:00",
            "channel": "web",
            "break_glass": False,
        },
    }


def test_the_key_is_not_in_the_repr() -> None:
    assert KEY not in repr(client(Recorder()))


async def test_step_up_and_deny_are_mapped() -> None:
    step = Recorder(respond(decision("STEP_UP", [{"type": "STEP_UP", "acr": "mfa", "max_age": 900}])))
    assert isinstance(await client(step).decide(CTX, "read", "document", "fin-900"), StepUp)
    deny = Recorder(respond(decision("DENY", [{"type": "TERMINATE_SESSION"}])))
    result = await client(deny).decide(CTX, "read", "document", "fin-900")
    assert isinstance(result, Deny)
    assert result.terminate_session


async def test_a_slow_pdp_is_unavailable_at_the_deadline() -> None:
    recorder = Recorder(slow(2.0))
    started = time.perf_counter()
    result = await client(recorder).decide(CTX, "read", "document", "fin-042")
    elapsed = time.perf_counter() - started
    assert result == Unavailable(Cause.TIMEOUT)
    assert elapsed < 0.6  # 300 ms deadline plus scheduling slack, far below the 2 s handler


async def test_a_connect_error_is_retried_once_with_the_same_idempotency_key() -> None:
    recorder = Recorder(fail(httpx.ConnectError), respond(decision()))
    assert isinstance(await client(recorder).decide(CTX, "read", "document", "fin-042"), Allow)
    first, second = recorder.requests
    assert first.headers["Idempotency-Key"] == second.headers["Idempotency-Key"]
    assert first.content == second.content


async def test_a_dropped_keep_alive_connection_is_retried() -> None:
    recorder = Recorder(fail(httpx.RemoteProtocolError), respond(decision()))
    assert isinstance(await client(recorder).decide(CTX, "read", "document", "fin-042"), Allow)
    assert len(recorder.requests) == 2


async def test_two_connect_errors_are_unavailable_after_two_attempts() -> None:
    recorder = Recorder(fail(httpx.ConnectError))
    assert await client(recorder).decide(CTX, "read", "document", "fin-042") == Unavailable(Cause.CONNECT)
    assert len(recorder.requests) == 2


@pytest.mark.parametrize("exc", [httpx.ReadTimeout, httpx.PoolTimeout, httpx.WriteTimeout])
async def test_timeouts_are_not_retried(exc: type[httpx.TransportError]) -> None:
    recorder = Recorder(fail(exc), respond(decision()))
    assert await client(recorder).decide(CTX, "read", "document", "fin-042") == Unavailable(Cause.TIMEOUT)
    assert len(recorder.requests) == 1


async def test_no_retry_when_less_than_100_ms_of_budget_is_left() -> None:
    recorder = Recorder(fail(httpx.ConnectError, delay=0.25), respond(decision()))
    assert await client(recorder).decide(CTX, "read", "document", "fin-042") == Unavailable(Cause.CONNECT)
    assert len(recorder.requests) == 1


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(429, headers={"Retry-After": "12"}), Unavailable(Cause.RATE_LIMITED, 429, 12)),
        (httpx.Response(401, json={"code": "UNAUTHENTICATED"}), Unavailable(Cause.REJECTED, 401)),
        (httpx.Response(400, json={"code": "INVALID_REQUEST"}), Unavailable(Cause.HTTP_STATUS, 400)),
        (httpx.Response(500, json={"code": "ENGINE_FAILURE"}), Unavailable(Cause.HTTP_STATUS, 500)),
        (httpx.Response(503, text="maintenance"), Unavailable(Cause.HTTP_STATUS, 503)),
        (httpx.Response(200, text="<html>proxy login</html>"), Unavailable(Cause.MALFORMED, 200)),
        (httpx.Response(200, json={"decision": "ALLOW"}), Unavailable(Cause.MALFORMED, 200)),
        (httpx.Response(302, headers={"Location": "http://evil.test/"}), Unavailable(Cause.HTTP_STATUS, 302)),
    ],
    ids=["429", "401", "400", "500", "503", "html", "partial-json", "redirect"],
)
async def test_every_non_decision_answer_is_unavailable_and_not_retried(
    response: httpx.Response, expected: Unavailable
) -> None:
    recorder = Recorder(respond(response))
    assert await client(recorder).decide(CTX, "read", "document", "fin-042") == expected
    assert len(recorder.requests) == 1


def test_auth_time_must_be_aware() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        PepContext("alice", "s-1", "198.51.100.10", "pwd", datetime(2026, 11, 23, 8, 55))  # noqa: DTZ001


async def test_s_6_13_request_id_goes_in_a_header_not_the_body() -> None:
    import dataclasses  # noqa: PLC0415

    recorder = Recorder(respond(decision()))
    await client(recorder).decide(
        dataclasses.replace(CTX, request_id="req-42"), "read", "document", "fin-042"
    )
    await client(recorder).decide(CTX, "read", "document", "fin-042")
    with_id, without = recorder.requests
    assert with_id.headers["X-Request-Id"] == "req-42"
    assert "request_id" not in json.loads(with_id.content)["context"]
    assert "X-Request-Id" not in without.headers
