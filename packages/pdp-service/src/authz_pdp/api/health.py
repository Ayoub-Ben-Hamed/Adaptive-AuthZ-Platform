"""Liveness and readiness. Readiness checks Postgres, Redis and that the schema is at the Alembic head."""

import asyncio
from typing import Annotated, Literal, Protocol

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter(prefix="/health", tags=["health"])


class Probe(Protocol):
    """One dependency check; raises or returns False when not ready."""

    async def __call__(self) -> bool: ...


class Readiness(BaseModel):
    """Readiness report with one entry per component."""

    status: Literal["UP", "DOWN"]
    components: dict[str, Literal["UP", "DOWN"]]


def get_probes(request: Request) -> dict[str, Probe]:
    """Probes built by the app factory."""
    probes: dict[str, Probe] = request.app.state.probes
    return probes


@router.get("/live")
async def live() -> dict[str, str]:
    """The process is running."""
    return {"status": "UP"}


@router.get("/ready", response_model=Readiness, responses={503: {"model": Readiness}})
async def ready(request: Request, probes: Annotated[dict[str, Probe], Depends(get_probes)]) -> JSONResponse:
    """UP only if every component answers within the store timeout."""
    timeout: float = request.app.state.settings.store_timeout_seconds

    async def check(probe: Probe) -> Literal["UP", "DOWN"]:
        try:
            return "UP" if await asyncio.wait_for(probe(), timeout) else "DOWN"
        except Exception:
            return "DOWN"

    names = list(probes)
    results = await asyncio.gather(*(check(probes[n]) for n in names))
    components = dict(zip(names, results, strict=True))
    report = Readiness(status="UP" if all(r == "UP" for r in results) else "DOWN", components=components)
    return JSONResponse(report.model_dump(), status_code=200 if report.status == "UP" else 503)
