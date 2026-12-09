"""``POST /api/v1/authorize``: PEP key, rate limit, strict parsing of the raw body, the decision service."""

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, Header, Request, Response
from pydantic import ValidationError
from redis.exceptions import RedisError

from authz_core.model import AUTHORIZE_EXAMPLE, AuthorizationRequest, Decision
from authz_pdp.api.errors import ApiError, ErrorCode, Problem, from_validation_error, problem_schema_examples
from authz_pdp.application.caches import RateLimiter
from authz_pdp.application.decision_service import DecisionService, IdempotencyConflictError
from authz_pdp.audit.build import correlation_id
from authz_pdp.security.pep import authenticate_pep

log = structlog.get_logger(__name__)

Clock = Callable[[], datetime]

router = APIRouter(prefix="/api/v1", tags=["decision"])

_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def get_decision_service(request: Request) -> DecisionService:
    """The service built by the app factory (overridable in tests)."""
    service: DecisionService = request.app.state.decision_service
    return service


def get_clock(request: Request) -> Clock:
    """The PDP clock (overridable in tests)."""
    clock: Clock = request.app.state.clock
    return clock


async def require_pep(request: Request) -> str:
    """Authenticate the PEP by its ``X-Api-Key`` (ADR-042), then count it against its rate limit."""
    pep_id = authenticate_pep(request.app.state.pep_keys, request.headers.get("x-api-key"))
    if pep_id is None:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "a valid PEP X-Api-Key is required")
    limiter: RateLimiter | None = getattr(request.app.state, "rate_limiter", None)
    if limiter is not None:
        try:
            result = await limiter.hit(pep_id, get_clock(request)())
        except RedisError:
            result = None  # the decision itself degrades to RISK_UNAVAILABLE; do not add a second failure
        if result is not None and not result.allowed:
            log.warning("rate_limited", pep_id=pep_id)
            if (metrics := getattr(request.app.state, "metrics", None)) is not None:
                metrics.rate_limited.labels("pep").inc()
            raise ApiError(
                ErrorCode.RATE_LIMITED,
                "too many requests for this PEP",
                headers={"Retry-After": str(result.retry_after)},
            )
    return pep_id


async def parse_authorization_request(request: Request) -> AuthorizationRequest:
    """Read the raw body and validate it in Pydantic's JSON mode.

    FastAPI's own body parameter runs ``json.loads`` and then validates Python objects, where strict
    mode rejects ``"read"`` for an enum or an ISO string for a datetime. JSON mode keeps strictness
    (no ``"1"`` to ``1``) while accepting the JSON forms of those types.
    """
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type != "application/json":
        raise ApiError(ErrorCode.UNSUPPORTED_MEDIA_TYPE, "send application/json")
    raw = await request.body()
    try:
        return AuthorizationRequest.model_validate_json(raw)
    except ValidationError as exc:
        raise from_validation_error(exc) from exc


_EXAMPLES = problem_schema_examples()
_OPENAPI_BODY: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/AuthorizationRequest"},
                "examples": {"alice_reads_fin_042": {"summary": "Valid request", "value": AUTHORIZE_EXAMPLE}},
            }
        },
    }
}


@router.post(
    "/authorize",
    response_model=Decision,
    response_model_exclude_none=False,
    summary="Decide ALLOW, STEP_UP or DENY for one request",
    openapi_extra=_OPENAPI_BODY,
    responses={
        200: {"description": "A decision. Every dependency failure is a DENY with its own reason code."},
        400: {"model": Problem, "content": {"application/problem+json": {"examples": _EXAMPLES["400"]}}},
        401: {"model": Problem, "description": "Missing or unknown PEP key"},
        413: {"model": Problem, "description": "Body larger than the limit"},
        415: {"model": Problem, "description": "Content type is not application/json"},
        422: {"model": Problem, "description": "Idempotency-Key reused with another request body"},
        429: {"model": Problem, "description": "Rate limit of this PEP exceeded; see Retry-After"},
        500: {"model": Problem, "content": {"application/problem+json": {"examples": _EXAMPLES["500"]}}},
    },
)
async def authorize(
    *,
    response: Response,
    pep_id: Annotated[str, Depends(require_pep)],
    body: Annotated[AuthorizationRequest, Depends(parse_authorization_request)],
    service: Annotated[DecisionService, Depends(get_decision_service)],
    clock: Annotated[Clock, Depends(get_clock)],
    idempotency_key: Annotated[
        str | None,
        Header(description="Optional; a retry with the same key and body within 60 s replays the decision"),
    ] = None,
    x_request_id: Annotated[
        str | None,
        Header(
            description="Optional correlation id, [A-Za-z0-9._-]{1,64}; generated (UUIDv7) when absent or "
            "malformed, stored in the audit record and echoed in the response"
        ),
    ] = None,
) -> Decision:
    """Authenticate the PEP, validate, check the context against the PDP clock, then decide."""
    if idempotency_key is not None and not _IDEMPOTENCY_KEY.match(idempotency_key):
        raise ApiError(ErrorCode.INVALID_REQUEST, "Idempotency-Key must be 8 to 64 characters [A-Za-z0-9_-]")
    body.check_clock(clock())
    response.headers["Cache-Control"] = "no-store"  # a decision is for this request only (ttl_seconds 0)
    correlation = correlation_id(x_request_id)
    response.headers["X-Request-Id"] = correlation
    try:
        return await service.decide(
            body, pep_id=pep_id, idempotency_key=idempotency_key, correlation_id=correlation
        )
    except IdempotencyConflictError as exc:
        raise ApiError(ErrorCode.IDEMPOTENCY_CONFLICT, str(exc)) from exc


def utc_now() -> datetime:
    """Default PDP clock."""
    return datetime.now(UTC)
