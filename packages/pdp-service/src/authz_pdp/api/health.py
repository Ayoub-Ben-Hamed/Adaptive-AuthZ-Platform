"""Liveness and readiness. Readiness checks Postgres, Redis, that the schema is at the Alembic head, the
policies, and the audit writer (DEGRADED: still serving, but its queue is filling up)."""

import asyncio
from typing import Annotated, Literal, Protocol

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter(prefix="/health", tags=["health"])


Status = Literal["UP", "DEGRADED", "DOWN"]


class Probe(Protocol):
    """One dependency check; raises or returns False when not ready, ``"DEGRADED"`` when serving with a
    reduced guarantee."""

    async def __call__(self) -> bool | Literal["DEGRADED"]: ...


class Readiness(BaseModel):
    """Readiness report with one entry per component. DEGRADED components keep the instance ready."""

    status: Literal["UP", "DOWN"]
    components: dict[str, Status]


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

    async def check(probe: Probe) -> Status:
        try:
            result = await asyncio.wait_for(probe(), timeout)
        except Exception:  # noqa: BLE001 (any probe failure, timeout included, reads as DOWN)
            return "DOWN"
        if result == "DEGRADED":
            return "DEGRADED"
        return "UP" if result else "DOWN"

    names = list(probes)
    results = await asyncio.gather(*(check(probes[n]) for n in names))
    components = dict(zip(names, results, strict=True))
    report = Readiness(status="DOWN" if "DOWN" in results else "UP", components=components)
    return JSONResponse(report.model_dump(), status_code=200 if report.status == "UP" else 503)
