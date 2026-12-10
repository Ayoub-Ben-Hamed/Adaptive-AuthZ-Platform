"""``POST /api/v1/events``: authentication events from producers (API key, ADR-028)."""

from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from authz_core.model import AuthEvent, RiskLevel
from authz_pdp.api.errors import ApiError, ErrorCode, FieldError, Problem, from_validation_error
from authz_pdp.application.decision_service import STORE_ERRORS
from authz_pdp.application.event_ingestion import EventInFutureError, EventIngestion, RiskUnavailableError
from authz_pdp.security.api_keys import require_event_producer

router = APIRouter(prefix="/api/v1", tags=["events"], dependencies=[Depends(require_event_producer)])

EVENT_EXAMPLE: dict[str, Any] = {
    "event_id": "6f1d0c2e-3b4a-4c5d-8e9f-0a1b2c3d4e5f",
    "type": "LOGIN_SUCCESS",
    "user_id": "alice",
    "session_id": "s-7f3a",
    "ip": "198.51.100.10",
    "device_id": "dev-alice-laptop",
    "occurred_at": "2026-11-23T08:55:00Z",
    "source": "demo-app",
}


class RiskOut(BaseModel):
    """The session's risk right after the event."""

    score: int
    level: RiskLevel
    rules: dict[str, int]


class EventAccepted(BaseModel):
    """Result of one event: ``applied`` (202), ``late`` (202, stored, not applied), ``duplicate`` (200)."""

    event_id: str
    status: Literal["applied", "late", "duplicate"]
    risk: RiskOut | None = None


async def _parse(request: Request) -> AuthEvent:
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type != "application/json":
        raise ApiError(ErrorCode.UNSUPPORTED_MEDIA_TYPE, "send application/json")
    try:
        return AuthEvent.model_validate_json(await request.body())
    except ValidationError as exc:
        raise from_validation_error(exc) from exc


@router.post(
    "/events",
    status_code=202,
    response_model=EventAccepted,
    responses={
        200: {"model": EventAccepted, "description": "Duplicate event id: nothing changed"},
        **{s: {"model": Problem} for s in (400, 401, 403, 415, 503)},
    },
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {"$ref": "#/components/schemas/AuthEvent"},
                    "examples": {"login": {"value": EVENT_EXAMPLE}},
                }
            },
        }
    },
)
async def post_event(request: Request) -> JSONResponse:
    """Record the event once, apply it to the risk state once, return the session's new score."""
    event = await _parse(request)
    ingestion: EventIngestion = request.app.state.event_ingestion
    clock: Callable[[], datetime] = request.app.state.clock
    try:
        result = await ingestion.ingest(event, clock())
    except EventInFutureError as exc:
        raise ApiError(
            ErrorCode.EVENT_IN_FUTURE, str(exc), [FieldError(path="occurred_at", message=str(exc))]
        ) from exc
    except RiskUnavailableError as exc:
        raise ApiError(ErrorCode.RISK_UNAVAILABLE, str(exc)) from exc
    except STORE_ERRORS as exc:
        # The event history (Postgres) or a PIP read failed: a store outage, not a bug. The producer resends;
        # the history row, if written, is still pending and is applied then (Module 3, idempotency gate).
        raise ApiError(
            ErrorCode.STORE_UNAVAILABLE, "the event store is unavailable; resend the event later"
        ) from exc
    metrics = getattr(request.app.state, "metrics", None)
    if metrics is not None:
        metrics.events.labels(event.type.value, result.status).inc()
    a = result.assessment
    body = EventAccepted(
        event_id=str(event.event_id),
        status=result.status,
        risk=RiskOut(score=a.score, level=a.level, rules=a.points()) if a else None,
    )
    return JSONResponse(
        body.model_dump(mode="json"), status_code=200 if result.status == "duplicate" else 202
    )
