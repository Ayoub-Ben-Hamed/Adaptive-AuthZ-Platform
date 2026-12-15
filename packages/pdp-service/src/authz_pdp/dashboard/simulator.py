"""Simulator pages under ``/admin/simulator`` (Module 7, C12): try a request, the release lifecycle, runs
and their impact reports. Admin only, the dashboard's strict CSP. Pages only read; every action is a
``fetch`` with ``application/json`` to the admin APIs, which refuse cross-site writes."""

import json
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from authz_core.model import AUTHORIZE_EXAMPLE
from authz_core.simulation.impact import EFFECTS
from authz_pdp.application.policy_service import PolicyService
from authz_pdp.dashboard.routes import _render
from authz_pdp.policy_sim.runs import SimulationRuns
from authz_pdp.security.admin import require_admin

router = APIRouter(prefix="/admin/simulator", include_in_schema=False)
Admin = Annotated[str, Depends(require_admin)]


def _service(request: Request) -> PolicyService:
    service: PolicyService = request.app.state.policy_service
    return service


def _runs(request: Request) -> SimulationRuns:
    runs: SimulationRuns = request.app.state.simulation_runs
    return runs


@router.get("", response_class=HTMLResponse)
async def try_request(user: Admin) -> HTMLResponse:
    """A request editor with overrides; the trace is drawn by simulator.js from the evaluate API."""
    example = json.dumps(AUTHORIZE_EXAMPLE, indent=2)
    return _render("sim_try.html", page="try", user=user, role="admin", example=example)


@router.get("/releases", response_class=HTMLResponse)
async def releases(request: Request, user: Admin) -> HTMLResponse:
    """Drafts and releases with their status and history, and the actions each status allows."""
    infos, state = await _service(request).releases()
    return _render(
        "sim_releases.html",
        page="releases",
        user=user,
        role="admin",
        releases=infos,
        active=state.active_release_no if state else None,
        generation=state.generation if state else None,
    )


@router.get("/runs", response_class=HTMLResponse)
async def runs(request: Request, user: Admin) -> HTMLResponse:
    """Compare and replay runs, newest first."""
    return _render("sim_runs.html", page="runs", user=user, role="admin", runs=await _runs(request).recent())


@router.get("/runs/{run_id}", response_class=HTMLResponse)
async def run(run_id: uuid.UUID, request: Request, user: Admin) -> HTMLResponse:
    """The impact report of one run: transition matrix, groupings, samples linked to the audit."""
    found = await _runs(request).get(run_id)
    if found is None:
        return _render("sim_missing.html", page="runs", user=user, role="admin", run_id=run_id)
    summary: dict[str, Any] = found.summary or {}
    cells = {(t["from"], t["to"]): t["count"] for t in summary.get("transitions", [])}
    matrix = [[cells.get((a.value, b.value), 0) for b in EFFECTS] for a in EFFECTS]
    return _render(
        "sim_run.html",
        page="runs",
        user=user,
        role="admin",
        run=found,
        summary=summary,
        effects=[e.value for e in EFFECTS],
        matrix=matrix,
        samples=found.samples or {},
    )
