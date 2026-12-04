"""PdpClient: one pooled HTTP client to the PDP, a hard deadline, one safe retry, fail-closed mapping."""

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass

import httpx
from pydantic import ValidationError

from authz_pep.context import PepContext, authorization_body
from authz_pep.outcome import Cause, Outcome, Unavailable
from authz_pep.wire import parse_decision, to_outcome

log = logging.getLogger("authz_pep")

AUTHORIZE_PATH = "/api/v1/authorize"

_RETRYABLE = (httpx.ConnectError, httpx.ConnectTimeout, httpx.RemoteProtocolError)
"""Errors where the request did not reach the PDP, or reached it with our Idempotency-Key, so a resend
replays instead of recording twice. ``RemoteProtocolError`` is typical of a pooled keep-alive connection
the PDP closed while idle."""


@dataclass(frozen=True, slots=True)
class ClientSettings:
    """Timeouts in seconds. ``deadline`` bounds the whole call including a retry; the per-phase httpx
    timeouts alone would allow connect + write + read + pool waits to add up beyond it."""

    deadline: float = 0.3
    connect: float = 0.1
    read: float = 0.3
    write: float = 0.1
    pool: float = 0.05
    min_retry_budget: float = 0.1
    max_connections: int = 50
    max_keepalive: int = 20
    keepalive_expiry: float = 30.0


class PdpClient:
    """Asks the PDP for decisions. Never raises for a PDP problem: every failure is ``Unavailable``."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        settings: ClientSettings | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = s = settings or ClientSettings()
        self._http = httpx.AsyncClient(
            base_url=base_url,
            headers={"X-Api-Key": api_key, "Accept": "application/json"},
            timeout=httpx.Timeout(connect=s.connect, read=s.read, write=s.write, pool=s.pool),
            limits=httpx.Limits(
                max_connections=s.max_connections,
                max_keepalive_connections=s.max_keepalive,
                keepalive_expiry=s.keepalive_expiry,
            ),
            transport=transport,
            follow_redirects=False,
        )

    def __repr__(self) -> str:
        return f"PdpClient(base_url={str(self._http.base_url)!r})"  # never the key

    async def aclose(self) -> None:
        """Close pooled connections (app shutdown)."""
        await self._http.aclose()

    async def decide(self, ctx: PepContext, action: str, resource_type: str, resource_id: str) -> Outcome:
        """One decision under the deadline. Every attempt of this call sends the same Idempotency-Key."""
        body = json.dumps(authorization_body(ctx, action, resource_type, resource_id)).encode()
        headers = {"Content-Type": "application/json", "Idempotency-Key": uuid.uuid4().hex}
        if ctx.request_id:
            headers["X-Request-Id"] = ctx.request_id
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._settings.deadline
        try:
            async with asyncio.timeout_at(deadline):
                return await self._attempts(body, headers, deadline, loop)
        except TimeoutError:
            log.warning("pdp_timeout", extra={"deadline_s": self._settings.deadline})
            return Unavailable(Cause.TIMEOUT)

    async def _attempts(
        self, body: bytes, headers: dict[str, str], deadline: float, loop: asyncio.AbstractEventLoop
    ) -> Outcome:
        for attempt in (1, 2):
            try:
                response = await self._http.post(AUTHORIZE_PATH, content=body, headers=headers)
            except _RETRYABLE as exc:
                remaining = deadline - loop.time()
                if attempt == 1 and remaining >= self._settings.min_retry_budget:
                    log.info("pdp_retry", extra={"error": type(exc).__name__})
                    continue
                log.warning("pdp_unreachable", extra={"error": type(exc).__name__})
                return Unavailable(Cause.CONNECT)
            except httpx.TimeoutException:
                # ReadTimeout, WriteTimeout, PoolTimeout: the PDP may already be working on it, or the
                # pool is exhausted. Retrying would only spend the budget the deadline protects.
                log.warning("pdp_timeout_phase")
                return Unavailable(Cause.TIMEOUT)
            except httpx.HTTPError as exc:
                log.warning("pdp_transport_error", extra={"error": type(exc).__name__})
                return Unavailable(Cause.TRANSPORT)
            return interpret(response)
        raise AssertionError("unreachable: the second attempt always returns")  # pragma: no cover


def interpret(response: httpx.Response) -> Outcome:
    """Map one PDP response to an outcome. Only a 200 JSON decision can produce Allow or StepUp."""
    status = response.status_code
    if status == httpx.codes.OK:
        if response.headers.get("content-type", "").split(";")[0].strip() != "application/json":
            log.error("pdp_malformed", extra={"reason": "content type"})
            return Unavailable(Cause.MALFORMED, status)
        try:
            return to_outcome(parse_decision(response.content))
        except ValidationError:
            log.error("pdp_malformed", extra={"reason": "body"})
            return Unavailable(Cause.MALFORMED, status)
    if status == httpx.codes.TOO_MANY_REQUESTS:
        retry_after = response.headers.get("retry-after", "")
        return Unavailable(Cause.RATE_LIMITED, status, int(retry_after) if retry_after.isdigit() else None)
    if status in {httpx.codes.UNAUTHORIZED, httpx.codes.FORBIDDEN}:
        log.error("pdp_rejected_pep_key", extra={"status": status})
        return Unavailable(Cause.REJECTED, status)
    # 400, 413, 415, 422: this PEP built a bad request (a bug); 5xx: the PDP failed. Both deny.
    log.error("pdp_error_status", extra={"status": status})
    return Unavailable(Cause.HTTP_STATUS, status)
