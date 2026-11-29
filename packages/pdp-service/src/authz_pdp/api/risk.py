"""Risk explanation and the event simulator, under ``/api/v1/admin`` (HTTP Basic)."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ValidationError

from authz_core.model import RiskLevel
from authz_core.risk.engine import RiskAssessment
from authz_pdp.adapters.postgres.repositories import PostgresEventHistory
from authz_pdp.api.errors import ApiError, ErrorCode, Problem, from_validation_error
from authz_pdp.application.risk_service import RiskService
from authz_pdp.security.admin import require_admin
from authz_pdp.simulator.runner import Trajectory, run
from authz_pdp.simulator.scenarios import Scenario

router = APIRouter(prefix="/api/v1/admin", tags=["risk"], dependencies=[Depends(require_admin)])


class ContributionOut(BaseModel):
    """One rule: points (also 0), the reason with its numbers, the numbers."""

    rule: str
    points: int
    reason: str
    details: dict[str, int | float | str]


class ProjectionOut(BaseModel):
    """Score and level if the session completed a step-up now."""

    score: int
    level: RiskLevel


class AssessmentOut(BaseModel):
    """The explanation of a session's risk."""

    user_id: str
    session_id: str | None
    session_active: bool
    score: int
    level: RiskLevel
    contributions: list[ContributionOut]
    projected: ProjectionOut


def assessment_out(a: RiskAssessment) -> AssessmentOut:
    """Serialize an assessment."""
    return AssessmentOut(
        user_id=a.user_id,
        session_id=a.session_id,
        session_active=a.session_active,
        score=a.score,
        level=a.level,
        contributions=[
            ContributionOut(rule=c.rule, points=c.points, reason=c.reason, details=dict(c.details))
            for c in a.contributions
        ],
        projected=ProjectionOut(score=a.projected_score, level=a.projected_level),
    )


class ExpectedOut(BaseModel):
    """What the scenario file expects."""

    score: int
    level: RiskLevel
    rules: dict[str, int]


class ResultOut(BaseModel):
    """One expectation of a step."""

    user_id: str
    session_id: str | None
    ok: bool
    expected: ExpectedOut
    actual: AssessmentOut


class StepOut(BaseModel):
    """One step of the trajectory."""

    index: int
    at: datetime
    label: str
    events: int
    results: list[ResultOut]


class TrajectoryOut(BaseModel):
    """A simulator run; ``passed`` is true if every expectation matched."""

    scenario_id: str
    passed: bool
    steps: list[StepOut]


class ScenarioInfo(BaseModel):
    """A shipped scenario."""

    id: str
    description: str
    steps: int


def trajectory_out(t: Trajectory) -> TrajectoryOut:
    """Serialize a trajectory."""
    return TrajectoryOut(
        scenario_id=t.scenario_id,
        passed=t.passed,
        steps=[
            StepOut(
                index=s.index,
                at=s.at,
                label=s.label,
                events=s.events,
                results=[
                    ResultOut(
                        user_id=r.expected.user_id,
                        session_id=r.expected.session_id,
                        ok=r.ok,
                        expected=ExpectedOut(
                            score=r.expected.score, level=r.expected.level, rules=r.expected.rules
                        ),
                        actual=assessment_out(r.assessment),
                    )
                    for r in s.results
                ],
            )
            for s in t.steps
        ],
    )


_ERRORS: dict[int | str, dict[str, Any]] = {s: {"model": Problem} for s in (400, 401, 404, 415)}


@router.get("/risk/sessions/{session_id}", response_model=AssessmentOut, responses=_ERRORS)
async def explain_session(
    session_id: str,
    request: Request,
    user_id: Annotated[
        str | None, Query(description="Needed only for a session the store has never seen")
    ] = None,
) -> AssessmentOut:
    """Every rule with its points and reason, the score, the level and the projection, at the PDP clock."""
    risk: RiskService = request.app.state.risk_service
    clock: Callable[[], datetime] = request.app.state.clock
    if await risk.store.session_facts(session_id) is None and user_id is None:
        raise ApiError(
            ErrorCode.NOT_FOUND, f"session {session_id} is unknown; pass user_id to see user-level risk"
        )
    return assessment_out(await risk.assess(user_id or "", session_id, clock()))


@router.get("/risk/users/{user_id}/events", responses=_ERRORS)
async def user_events(
    user_id: str, request: Request, limit: Annotated[int, Query(ge=1, le=200)] = 20
) -> dict[str, list[dict[str, Any]]]:
    """Recent events of the user with their status (applied, late, pending) and the score after each."""
    history: PostgresEventHistory = request.app.state.event_history
    return {"items": await history.history(user_id, limit)}


@router.get("/simulator/scenarios", response_model=list[ScenarioInfo])
async def list_scenarios(request: Request) -> list[ScenarioInfo]:
    """The shipped scenarios."""
    scenarios: dict[str, Scenario] = request.app.state.scenarios
    return [ScenarioInfo(id=s.id, description=s.description, steps=len(s.steps)) for s in scenarios.values()]


async def _run(request: Request, scenario: Scenario) -> TrajectoryOut:
    # A fresh in-memory store per run: the simulator never writes to Redis or Postgres.
    trajectory = await run(
        scenario,
        request.app.state.seed_data,
        request.app.state.ip_table,
        thresholds=request.app.state.settings.risk_thresholds(),
    )
    return trajectory_out(trajectory)


@router.post("/simulator/scenarios/{scenario_id}/run", response_model=TrajectoryOut, responses=_ERRORS)
async def run_scenario(scenario_id: str, request: Request) -> TrajectoryOut:
    """Replay a shipped scenario on virtual time and compare each step with its expectations."""
    scenarios: dict[str, Scenario] = request.app.state.scenarios
    scenario = scenarios.get(scenario_id)
    if scenario is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"scenario {scenario_id} not found")
    return await _run(request, scenario)


@router.post(
    "/simulator/run",
    response_model=TrajectoryOut,
    responses=_ERRORS,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Scenario"}}},
        }
    },
)
async def run_custom(request: Request) -> TrajectoryOut:
    """Replay a scenario sent in the body (same format as ``seed/scenarios``)."""
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type != "application/json":
        raise ApiError(ErrorCode.UNSUPPORTED_MEDIA_TYPE, "send application/json")
    try:
        scenario = Scenario.model_validate_json(await request.body())
    except ValidationError as exc:
        raise from_validation_error(exc) from exc
    return await _run(request, scenario)
