"""RFC 9457 Problem Details for every error. On the decision API each problem also says ``decision: DENY``."""

import uuid
from enum import StrEnum
from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from authz_core.model import DomainValidationError

log = structlog.get_logger(__name__)

DECISION_PATH_PREFIX = "/api/v1/authorize"
PROBLEM_JSON = "application/problem+json"


class ErrorCode(StrEnum):
    """Stable machine-readable error codes (``code`` member of a problem)."""

    INVALID_REQUEST = "INVALID_REQUEST"
    UNKNOWN_ATTRIBUTE = "UNKNOWN_ATTRIBUTE"
    MALFORMED_JSON = "MALFORMED_JSON"
    UNSUPPORTED_MEDIA_TYPE = "UNSUPPORTED_MEDIA_TYPE"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    NOT_FOUND = "NOT_FOUND"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    ENGINE_FAILURE = "ENGINE_FAILURE"
    UNAUTHENTICATED = "UNAUTHENTICATED"
    INVALID_POLICY = "INVALID_POLICY"
    ALREADY_EXISTS = "ALREADY_EXISTS"
    STILL_REFERENCED = "STILL_REFERENCED"
    VERSION_CONFLICT = "VERSION_CONFLICT"
    PRECONDITION_REQUIRED = "PRECONDITION_REQUIRED"
    NO_ACTIVE_RELEASE = "NO_ACTIVE_RELEASE"
    FORBIDDEN = "FORBIDDEN"
    EVENT_IN_FUTURE = "EVENT_IN_FUTURE"
    RISK_UNAVAILABLE = "RISK_UNAVAILABLE"
    STORE_UNAVAILABLE = "STORE_UNAVAILABLE"
    RATE_LIMITED = "RATE_LIMITED"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    RELEASE_NOT_DRAFT = "RELEASE_NOT_DRAFT"
    RELEASE_NOT_APPROVED = "RELEASE_NOT_APPROVED"
    RELEASE_STALE = "RELEASE_STALE"
    SIMULATION_REQUIRED = "SIMULATION_REQUIRED"
    REPLAY_RUNNING = "REPLAY_RUNNING"


class FieldError(BaseModel):
    """One invalid field: dotted path and message."""

    path: str
    message: str


class Problem(BaseModel):
    """Problem Details body. ``decision`` is present only on the decision API."""

    type: str
    title: str
    status: int
    code: ErrorCode
    detail: str | None = None
    instance: str | None = None
    decision: str | None = None
    errors: list[FieldError] | None = None
    error_id: str | None = None


_STATUS = {
    ErrorCode.INVALID_REQUEST: (400, "Invalid request"),
    ErrorCode.UNKNOWN_ATTRIBUTE: (400, "Unknown attribute"),
    ErrorCode.MALFORMED_JSON: (400, "Malformed JSON"),
    ErrorCode.UNSUPPORTED_MEDIA_TYPE: (415, "Unsupported media type"),
    ErrorCode.PAYLOAD_TOO_LARGE: (413, "Payload too large"),
    ErrorCode.NOT_FOUND: (404, "Not found"),
    ErrorCode.METHOD_NOT_ALLOWED: (405, "Method not allowed"),
    ErrorCode.ENGINE_FAILURE: (500, "Engine failure"),
    ErrorCode.UNAUTHENTICATED: (401, "Unauthenticated"),
    ErrorCode.INVALID_POLICY: (422, "Invalid policy"),
    ErrorCode.ALREADY_EXISTS: (409, "Already exists"),
    ErrorCode.STILL_REFERENCED: (409, "Still referenced"),
    ErrorCode.VERSION_CONFLICT: (412, "Version conflict"),
    ErrorCode.PRECONDITION_REQUIRED: (428, "Precondition required"),
    ErrorCode.NO_ACTIVE_RELEASE: (503, "No active release"),
    ErrorCode.FORBIDDEN: (403, "Forbidden"),
    ErrorCode.EVENT_IN_FUTURE: (400, "Event in the future"),
    ErrorCode.RISK_UNAVAILABLE: (503, "Risk state unavailable"),
    ErrorCode.STORE_UNAVAILABLE: (503, "Store unavailable"),
    ErrorCode.RATE_LIMITED: (429, "Too many requests"),
    ErrorCode.IDEMPOTENCY_CONFLICT: (422, "Idempotency key reused with another request"),
    ErrorCode.RELEASE_NOT_DRAFT: (409, "Release is not a draft"),
    ErrorCode.RELEASE_NOT_APPROVED: (409, "Release is not approved"),
    ErrorCode.RELEASE_STALE: (409, "Release drafted on a release that is no longer active"),
    ErrorCode.SIMULATION_REQUIRED: (409, "Simulation required before approval"),
    ErrorCode.REPLAY_RUNNING: (409, "A replay is already running"),
}


class ApiError(Exception):
    """Raised by routes to return a problem with a given code."""

    def __init__(
        self,
        code: ErrorCode,
        detail: str | None = None,
        errors: list[FieldError] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail or code.value)
        self.code = code
        self.detail = detail
        self.errors = errors
        self.headers = headers


def problem(
    path: str,
    code: ErrorCode,
    detail: str | None = None,
    errors: list[FieldError] | None = None,
    error_id: str | None = None,
) -> Problem:
    """Build the problem body; the decision API always adds ``decision: DENY`` (fail closed)."""
    status, title = _STATUS[code]
    return Problem(
        type=f"urn:authz:problem:{code.value.lower().replace('_', '-')}",
        title=title,
        status=status,
        code=code,
        detail=detail,
        instance=path,
        decision="DENY" if path.startswith(DECISION_PATH_PREFIX) else None,
        errors=errors,
        error_id=error_id,
    )


def problem_response(p: Problem, headers: dict[str, str] | None = None) -> JSONResponse:
    """Serialize a problem with the RFC 9457 media type, omitting empty members."""
    return JSONResponse(
        p.model_dump(mode="json", exclude_none=True),
        status_code=p.status,
        media_type=PROBLEM_JSON,
        headers=headers,
    )


def from_validation_error(exc: ValidationError, prefix: str = "") -> ApiError:
    """Map Pydantic errors: any extra field means UNKNOWN_ATTRIBUTE, invalid JSON means MALFORMED_JSON."""
    raw = exc.errors(include_url=False, include_input=False)
    if any(e["type"] == "json_invalid" for e in raw):
        return ApiError(ErrorCode.MALFORMED_JSON, "the body is not valid JSON")
    fields = [
        FieldError(
            path=".".join(str(p) for p in (*([prefix] if prefix else []), *e["loc"])) or "body",
            message=e["msg"],
        )
        for e in raw
    ]
    code = (
        ErrorCode.UNKNOWN_ATTRIBUTE
        if any(e["type"] == "extra_forbidden" for e in raw)
        else ErrorCode.INVALID_REQUEST
    )
    if prefix == "query":
        detail = (
            "unknown query parameter" if code is ErrorCode.UNKNOWN_ATTRIBUTE else "invalid query parameter"
        )
    elif code is ErrorCode.UNKNOWN_ATTRIBUTE:
        detail = "properties not allowed in the request (attributes come from the PIP)"
    else:
        detail = "the request does not match the schema"
    return ApiError(code, detail, fields)


def install_error_handlers(app: FastAPI) -> None:
    """Register handlers so every error path produces a Problem; unexpected exceptions never leak detail."""

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        return problem_response(problem(request.url.path, exc.code, exc.detail, exc.errors), exc.headers)

    @app.exception_handler(DomainValidationError)
    async def _domain_error(request: Request, exc: DomainValidationError) -> JSONResponse:
        errors = [FieldError(path=exc.path, message=exc.message)]
        body = problem(
            request.url.path, ErrorCode.INVALID_REQUEST, "the request violates a domain rule", errors
        )
        return problem_response(body)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {
            404: ErrorCode.NOT_FOUND,
            405: ErrorCode.METHOD_NOT_ALLOWED,
            413: ErrorCode.PAYLOAD_TOO_LARGE,
        }.get(exc.status_code, ErrorCode.INVALID_REQUEST)
        return problem_response(problem(request.url.path, code), headers=dict(exc.headers or {}))

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception) -> JSONResponse:
        error_id = str(uuid.uuid4())
        log.error("request_failed", error_id=error_id, path=request.url.path, exc_info=exc)
        return problem_response(problem(request.url.path, ErrorCode.ENGINE_FAILURE, error_id=error_id))


def problem_schema_examples() -> dict[str, Any]:
    """Named OpenAPI examples of the decision API's error responses."""
    path = DECISION_PATH_PREFIX
    unknown = problem(
        path,
        ErrorCode.UNKNOWN_ATTRIBUTE,
        "properties not allowed in the request (attributes come from the PIP)",
        [FieldError(path="subject.department", message="Extra inputs are not permitted")],
    )
    invalid = problem(
        path,
        ErrorCode.INVALID_REQUEST,
        "the request does not match the schema",
        [FieldError(path="context.break_glass", message="Input should be a valid boolean")],
    )
    malformed = problem(path, ErrorCode.MALFORMED_JSON, "the body is not valid JSON")
    failure = problem(path, ErrorCode.ENGINE_FAILURE, error_id="5f0c2a4e-8d7b-4f7e-9a51-2c1e1d0b9a33")

    def dump(p: Problem) -> dict[str, Any]:
        return p.model_dump(mode="json", exclude_none=True)

    return {
        "400": {
            "unknown_attribute": {"summary": "Forged attribute", "value": dump(unknown)},
            "invalid_request": {"summary": "Wrong type, no coercion", "value": dump(invalid)},
            "malformed_json": {"summary": "Body is not JSON", "value": dump(malformed)},
        },
        "500": {"engine_failure": {"summary": "Unexpected error", "value": dump(failure)}},
    }
