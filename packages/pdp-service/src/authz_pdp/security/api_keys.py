"""API key of event producers (ADR-028): ``X-Api-Key``, compared in constant time; admins are refused."""

import hashlib
import hmac

import structlog
from fastapi import Request
from pydantic import SecretStr
from redis.exceptions import RedisError

from authz_pdp.api.errors import ApiError, ErrorCode
from authz_pdp.security.admin import check_credentials
from authz_pdp.settings import Settings

API_KEY_HEADER = "x-api-key"

log = structlog.get_logger(__name__)


def key_matches(configured: SecretStr | None, presented: str | None) -> bool:
    """True only if a key is configured and the presented one equals it (constant time on digests)."""
    if configured is None or presented is None:
        return False
    expected = hashlib.sha256(configured.get_secret_value().encode()).digest()
    return hmac.compare_digest(hashlib.sha256(presented.encode()).digest(), expected)


async def _count(request: Request) -> None:
    """The producer's per-minute limit (``rl:producer:<minute>`` in Redis). Redis down: not counted; event
    intake then fails on its own path, a second failure would add nothing."""
    limiter = getattr(request.app.state, "event_rate_limiter", None)
    if limiter is None:
        return
    try:
        result = await limiter.hit("producer", request.app.state.clock())
    except RedisError:
        return
    if not result.allowed:
        log.warning("rate_limited", who="event-producer")
        if (metrics := getattr(request.app.state, "metrics", None)) is not None:
            metrics.rate_limited.labels("producer").inc()
        raise ApiError(
            ErrorCode.RATE_LIMITED,
            "too many events from the producer",
            headers={"Retry-After": str(result.retry_after)},
        )


async def require_event_producer(request: Request) -> str:
    """FastAPI dependency for ``/api/v1/events``.

    - A valid producer key: allowed.
    - Valid admin credentials without the key: 403. Administrators manage policies; they must not be able
      to inject a ``STEP_UP_SUCCESS`` that lowers someone's risk.
    - Anything else, or no key configured: 401.
    """
    settings: Settings = request.app.state.settings
    if key_matches(settings.event_producer_api_key, request.headers.get(API_KEY_HEADER)):
        await _count(request)
        return "event-producer"
    if check_credentials(settings, request.headers.get("authorization")) is not None:
        raise ApiError(ErrorCode.FORBIDDEN, "administrators cannot send events; use the producer API key")
    raise ApiError(ErrorCode.UNAUTHENTICATED, "a valid X-Api-Key is required")
