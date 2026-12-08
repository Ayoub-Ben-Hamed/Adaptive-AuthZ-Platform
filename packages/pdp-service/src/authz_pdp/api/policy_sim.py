"""Policy simulator API under ``/api/v1/admin/policy-sim`` (Module 7): dry run and what-if, compare,
replays and their reports. Admin only. Nothing here changes the live system; compare and replay store a
run in ``simulation_runs`` (C3)."""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from authz_core.decision.pipeline import DecisionTrace
from authz_core.model import AUTHORIZE_EXAMPLE, AuthorizationRequest
from authz_core.model.base import RequestModel
from authz_core.policy.codec import encode_value
from authz_core.simulation.overrides import OverrideError
from authz_pdp.api.errors import ApiError, ErrorCode, FieldError, Problem, from_validation_error
from authz_pdp.application.policy_service import NotFoundError
from authz_pdp.policy_sim.ports import HistoryFilter
from authz_pdp.policy_sim.runs import Run, SimulationRuns
from authz_pdp.policy_sim.service import CompareReport, DryRun, PolicySimulator, SimulationError
from authz_pdp.security.admin import refuse_cross_site, require_admin

router = APIRouter(
    prefix="/api/v1/admin/policy-sim",
    tags=["policy simulator"],
    dependencies=[Depends(require_admin), Depends(refuse_cross_site)],
)

Actor = Annotated[str, Depends(require_admin)]
_ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"model": Problem},
    401: {"model": Problem},
    404: {"model": Problem},
    409: {"model": Problem},
    415: {"model": Problem},
    503: {"model": Problem},
}


class EvaluateIn(RequestModel):
    """A request, optionally against another stored release, with what-if overrides and a risk override."""

    request: AuthorizationRequest
    release: int | None = Field(default=None, ge=1)
    overrides: dict[str, Any] = Field(default_factory=dict, max_length=50)
    """Catalog path to JSON value; null makes the attribute missing."""
    risk: dict[str, Any] | None = None
    """``{"level": "HIGH"}``, ``{"score": 72, "projected_score": 20}`` or ``{"available": false}``."""


class CompareRequestIn(RequestModel):
    """One labelled request of a compare."""

    id: str = Field(min_length=1, max_length=64)
    request: AuthorizationRequest


class CompareIn(RequestModel):
    """A candidate against a baseline (default: the active release) on requests or a built-in set."""

    candidate: int = Field(ge=1)
    baseline: int | None = Field(default=None, ge=1)
    requests: list[CompareRequestIn] = Field(default_factory=list, max_length=500)
    request_set: Literal["policy-scenarios"] | None = None
    risk: dict[str, Any] | None = None


class ReplayIn(RequestModel):
    """Replay a window of audit history under a candidate (at most 92 days)."""

    candidate: int = Field(ge=1)
    baseline: int | None = Field(default=None, ge=1)
    """Default: each record's own release, so a flip is the candidate's doing."""
    start: AwareDatetime = Field(alias="from")
    end: AwareDatetime = Field(alias="to")
    subject_id: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    action: str | None = None


class AttributeOut(BaseModel):
    """One attribute the decision saw, and where it came from."""

    path: str
    value: Any
    source: str


class LeafOut(BaseModel):
    """A leaf of a condition."""

    expr: str
    truth: str
    values: dict[str, str]


class PolicyOut(BaseModel):
    """Every policy of the release: evaluated with its outcome, or skipped with the reason."""

    policy: str
    tier: str
    evaluated: bool
    outcome: str | None
    truth: str | None
    error: str | None
    skipped: str | None
    leaves: list[LeafOut]


class TierOut(BaseModel):
    """One tier of the combiner."""

    tier: str
    algorithm: str
    outcome: str | None
    final: bool


class TraceOut(BaseModel):
    """A decision step by step: attributes, policies, tiers, risk, the matrix step, cacheability."""

    decision: str
    reasons: list[str]
    obligations: list[dict[str, Any]]
    advice: list[str]
    preempted: str | None
    release: int
    policy_result: str
    matched: list[str]
    step: str
    sensitivity: str
    risk: dict[str, Any]
    step_up: dict[str, Any]
    cache: dict[str, Any]
    attributes: list[AttributeOut]
    tiers: list[TierOut]
    policies: list[PolicyOut]


class CompareItemOut(BaseModel):
    """One request under both releases."""

    id: str
    description: str
    changed: bool
    meets_expectation: bool | None
    baseline: dict[str, Any]
    candidate: dict[str, Any]


class CompareOut(BaseModel):
    """A stored compare run with every item."""

    run_id: uuid.UUID
    baseline: int
    candidate: int
    summary: dict[str, Any]
    items: list[CompareItemOut]


class RunOut(BaseModel):
    """One simulation run; ``summary`` holds the impact report when ``status`` is done."""

    run_id: uuid.UUID
    kind: str
    status: str
    candidate_release_no: int
    baseline_release_no: int | None
    params: dict[str, Any]
    progress: dict[str, Any]
    summary: dict[str, Any] | None
    samples: dict[str, Any] | None
    error: str | None
    created_by: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class RunList(BaseModel):
    """Recent runs, newest first (without samples)."""

    items: list[RunOut]


class Accepted(BaseModel):
    """A replay was queued."""

    run_id: uuid.UUID
    status_url: str


def get_simulator(request: Request) -> PolicySimulator:
    """The app's simulator."""
    sim: PolicySimulator = request.app.state.policy_simulator
    return sim


def get_runs(request: Request) -> SimulationRuns:
    """The app's run repository."""
    runs: SimulationRuns = request.app.state.simulation_runs
    return runs


Simulator = Annotated[PolicySimulator, Depends(get_simulator)]
Runs = Annotated[SimulationRuns, Depends(get_runs)]

_CODES = {
    "NO_ACTIVE_RELEASE": ErrorCode.NO_ACTIVE_RELEASE,
    "INVALID_REQUEST": ErrorCode.INVALID_REQUEST,
    "REPLAY_RUNNING": ErrorCode.REPLAY_RUNNING,
}


async def _body[T: BaseModel](request: Request, model: type[T]) -> T:
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise ApiError(ErrorCode.UNSUPPORTED_MEDIA_TYPE, "send application/json")
    try:
        return model.model_validate_json(await request.body())
    except ValidationError as exc:
        raise from_validation_error(exc) from exc


async def _call[T](action: Any) -> T:
    try:
        result: T = await action
    except OverrideError as exc:
        raise ApiError(
            ErrorCode.INVALID_REQUEST, str(exc), [FieldError(path=exc.path, message=str(exc))]
        ) from exc
    except SimulationError as exc:
        raise ApiError(_CODES[exc.code], str(exc)) from exc
    except NotFoundError as exc:
        raise ApiError(ErrorCode.NOT_FOUND, str(exc)) from exc
    return result


def _outcome(trace: DecisionTrace) -> dict[str, Any]:
    return {
        "decision": trace.outcome.decision.value,
        "reasons": [r.value for r in trace.outcome.reasons],
        "matched": list(trace.evaluation.matched),
        "policy_result": trace.evaluation.result.value,
        "step": trace.outcome.step.value,
    }


def trace_out(run: DryRun) -> TraceOut:
    """A dry run as JSON: every policy of the release in evaluation order, then the skipped ones."""
    t, ev = run.trace, run.trace.evaluation
    policies = [
        PolicyOut(
            policy=p.policy,
            tier=p.tier.value,
            evaluated=True,
            outcome=p.outcome.value,
            truth=p.truth.value if p.truth else None,
            error=p.error,
            skipped=None,
            leaves=[LeafOut(expr=leaf.expr, truth=leaf.truth.value, values=leaf.values) for leaf in p.leaves],
        )
        for p in ev.trace
    ] + [
        PolicyOut(
            policy=s.policy,
            tier=s.tier.value,
            evaluated=False,
            outcome=None,
            truth=None,
            error=None,
            skipped=s.reason.value,
            leaves=[],
        )
        for s in ev.skipped
    ]
    a = run.assessment
    risk: dict[str, Any] = {
        "source": run.risk_source,
        "level": t.risk.level.value,
        "projected_level": t.risk.projected_level.value if t.risk.projected_level else None,
        "available": t.risk.available,
    }
    if a is not None:
        risk |= {
            "score": a.score,
            "projected_score": a.projected_score,
            "rules": [{"rule": c.rule, "points": c.points, "reason": c.reason} for c in a.contributions],
        }
    return TraceOut(
        decision=run.decision.value,
        reasons=[r.value for r in run.reasons],
        obligations=[] if run.preempted else [o.model_dump(mode="json") for o in t.outcome.obligations],
        advice=list(t.outcome.advice),
        preempted=run.preempted.value if run.preempted else None,
        release=run.release_no,
        policy_result=ev.result.value,
        matched=list(ev.matched),
        step=t.outcome.step.value,
        sensitivity=t.sensitivity.value,
        risk=risk,
        step_up={
            "acr": t.step_up.acr.value,
            "auth_age_seconds": t.step_up.auth_age_seconds,
            "possible": t.step_up.possible,
        },
        cache={"cacheable": t.cache.cacheable, "reason": t.cache.reason},
        attributes=[
            AttributeOut(
                path=path, value=encode_value(t.attributes[path]), source=run.sources.get(path, "pip")
            )
            for path in sorted(t.attributes)
        ],
        tiers=[
            TierOut(
                tier=x.tier.value,
                algorithm=x.algorithm,
                outcome=x.outcome.value if x.outcome else None,
                final=x.final,
            )
            for x in ev.tiers
        ],
        policies=policies,
    )


def compare_out(report: CompareReport) -> CompareOut:
    """A compare run as JSON."""
    return CompareOut(
        run_id=report.run_id,
        baseline=report.baseline,
        candidate=report.candidate,
        summary=report.summary(),
        items=[
            CompareItemOut(
                id=i.id,
                description=i.description,
                changed=i.changed,
                meets_expectation=i.meets_expectation,
                baseline=_outcome(i.baseline),
                candidate=_outcome(i.candidate),
            )
            for i in report.items
        ],
    )


def run_out(run: Run, *, samples: bool = True) -> RunOut:
    """A stored run as JSON."""
    return RunOut(
        run_id=run.run_id,
        kind=run.kind.value,
        status=run.status.value,
        candidate_release_no=run.candidate_release_no,
        baseline_release_no=run.baseline_release_no,
        params=run.params,
        progress=run.progress,
        summary=run.summary,
        samples=run.samples if samples else None,
        error=run.error,
        created_by=run.created_by,
        created_at=run.created_at,
        started_at=run.started_at,
        finished_at=run.finished_at,
    )


_EVALUATE_DOC = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/EvaluateIn"},
                "examples": {
                    "dry_run": {"value": {"request": AUTHORIZE_EXAMPLE}},
                    "what_if": {
                        "value": {
                            "request": AUTHORIZE_EXAMPLE,
                            "overrides": {"resource.sensitivity": "HIGH"},
                            "risk": {"level": "HIGH"},
                        }
                    },
                },
            }
        },
    }
}


@router.post("/evaluate", response_model=TraceOut, responses=_ERRORS, openapi_extra=_EVALUATE_DOC)
async def evaluate(request: Request, sim: Simulator) -> TraceOut:
    """Dry run with the full trace; with ``overrides`` or ``risk`` it is a what-if. No side effects."""
    body = await _body(request, EvaluateIn)
    run: DryRun = await _call(
        sim.dry_run(body.request, release_no=body.release, overrides=body.overrides, risk=body.risk)
    )
    return trace_out(run)


@router.post("/compare", response_model=CompareOut, responses=_ERRORS)
async def compare(request: Request, sim: Simulator, actor: Actor) -> CompareOut:
    """A candidate against a baseline on the same inputs; stored as a compare run (counts for approval)."""
    body = await _body(request, CompareIn)
    report: CompareReport = await _call(
        sim.compare(
            body.candidate,
            baseline_no=body.baseline,
            requests=[(r.id, r.request) for r in body.requests],
            request_set=body.request_set,
            risk=body.risk,
            actor=actor,
        )
    )
    return compare_out(report)


@router.post("/replays", response_model=Accepted, status_code=202, responses=_ERRORS)
async def start_replay(request: Request, response: Response, sim: Simulator, actor: Actor) -> Accepted:
    """Queue a replay of audit history; poll the run for progress and the impact report."""
    body = await _body(request, ReplayIn)
    window = HistoryFilter(
        body.start, body.end, body.subject_id, body.resource_type, body.resource_id, body.action
    )
    run_id: uuid.UUID = await _call(
        sim.start_replay(body.candidate, window, baseline_no=body.baseline, actor=actor)
    )
    url = f"{router.prefix}/runs/{run_id}"
    response.headers["Location"] = url
    return Accepted(run_id=run_id, status_url=url)


@router.get("/runs", response_model=RunList)
async def list_runs(runs: Runs, limit: int = 50) -> RunList:
    """Recent runs, newest first."""
    return RunList(items=[run_out(r, samples=False) for r in await runs.recent(min(max(limit, 1), 200))])


@router.get("/runs/{run_id}", response_model=RunOut, responses=_ERRORS)
async def get_run(run_id: uuid.UUID, runs: Runs) -> RunOut:
    """One run with its report and samples."""
    run = await runs.get(run_id)
    if run is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"run {run_id} not found")
    return run_out(run)
