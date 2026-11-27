"""``POST /api/v1/authorize``: strict parsing of the raw body, then the decision service."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from pydantic import ValidationError

from authz_core.model import AUTHORIZE_EXAMPLE, AuthorizationRequest, Decision
from authz_pdp.api.errors import ApiError, ErrorCode, Problem, from_validation_error, problem_schema_examples
from authz_pdp.application.decision_service import DecisionService

Clock = Callable[[], datetime]

router = APIRouter(prefix="/api/v1", tags=["decision"])


def get_decision_service(request: Request) -> DecisionService:
    """The service built by the app factory (overridable in tests)."""
    service: DecisionService = request.app.state.decision_service
    return service


def get_clock(request: Request) -> Clock:
    """The PDP clock (overridable in tests)."""
    clock: Clock = request.app.state.clock
    return clock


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
        200: {"description": "A decision. Module 1 placeholder: always DENY NOT_EVALUATED."},
        400: {"model": Problem, "content": {"application/problem+json": {"examples": _EXAMPLES["400"]}}},
        413: {"model": Problem, "description": "Body larger than the limit"},
        415: {"model": Problem, "description": "Content type is not application/json"},
        500: {"model": Problem, "content": {"application/problem+json": {"examples": _EXAMPLES["500"]}}},
    },
)
async def authorize(
    body: Annotated[AuthorizationRequest, Depends(parse_authorization_request)],
    service: Annotated[DecisionService, Depends(get_decision_service)],
    clock: Annotated[Clock, Depends(get_clock)],
) -> Decision:
    """Validate, check the context against the PDP clock, then decide."""
    body.check_clock(clock())
    return await service.decide(body)


def utc_now() -> datetime:
    """Default PDP clock."""
    return datetime.now(UTC)
