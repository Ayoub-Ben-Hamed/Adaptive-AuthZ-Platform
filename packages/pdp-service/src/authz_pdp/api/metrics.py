"""``GET /metrics`` (Module 9, ADR-023): Prometheus text format, for the auditor or the admin only. Metrics
reveal traffic, outcomes and failure rates; Prometheus scrapes with ``basic_auth``."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from authz_pdp.metrics import Metrics
from authz_pdp.security.admin import require_reader

router = APIRouter(tags=["health"])


@router.get(
    "/metrics",
    response_class=Response,
    responses={401: {"description": "auditor or admin credentials required"}},
)
async def metrics(request: Request, _reader: Annotated[str, Depends(require_reader)]) -> Response:
    """Every metric of this process (each uvicorn worker has its own)."""
    registry: Metrics = request.app.state.metrics
    return Response(
        generate_latest(registry.registry),
        media_type=CONTENT_TYPE_LATEST,
        headers={"Cache-Control": "no-store"},
    )
