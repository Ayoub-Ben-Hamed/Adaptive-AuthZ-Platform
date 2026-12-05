"""``/api/v1/audit``: decisions (filters, keyset pagination), one decision, its explanation, the dashboard
aggregations, the writer's health. Auditor or admin (HTTP Basic); every read is logged as ``audit_viewed``
because reading personal data is itself an auditable act."""

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, Request
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, ValidationError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from authz_core.model import Effect, ReasonCode, ResourceType
from authz_core.model.base import Id, SessionId
from authz_pdp.adapters.postgres.audit import AuditWriter
from authz_pdp.api.errors import ApiError, ErrorCode, Problem, from_validation_error
from authz_pdp.audit.explain import explain
from authz_pdp.dashboard import queries as q
from authz_pdp.dashboard.store import Cursor, CursorError, DecisionFilters, one, page, reading
from authz_pdp.security.admin import require_reader

log = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])

Reader = Annotated[str, Depends(require_reader)]
PolicyId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
Token = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,64}$")]
DEFAULT_WINDOW = timedelta(hours=24)
ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"model": Problem, "description": "Unknown or invalid parameter, bad cursor, window over 93 days"},
    401: {"model": Problem, "description": "Auditor or admin credentials required"},
}


class WindowParams(BaseModel):
    """Common query parameters. Unknown parameters are refused, like unknown body properties."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    start: AwareDatetime | None = Field(
        default=None, alias="from", description="Inclusive; default to - 24 h"
    )
    to: AwareDatetime | None = Field(default=None, description="Exclusive; default now")
    pep_id: Token | None = None
    resource_type: ResourceType | None = None
    decision: Effect | None = None

    def filters(self, now: datetime) -> q.Filters:
        """The window, validated (bounds, at most 93 days)."""
        end = self.to or now
        try:
            return q.Filters(
                self.start or end - DEFAULT_WINDOW,
                end,
                self.pep_id,
                self.resource_type.value if self.resource_type else None,
                self.decision.value if self.decision else None,
            )
        except ValueError as exc:
            raise ApiError(ErrorCode.INVALID_REQUEST, str(exc)) from exc


class ListParams(WindowParams):
    """Filters of the decision list."""

    subject_id: Id | None = None
    resource_id: Id | None = None
    session_id: SessionId | None = None
    correlation_id: Token | None = None
    reason: ReasonCode | None = None
    policy: PolicyId | None = None
    limit: int = Field(default=50, ge=1, le=200)
    cursor: Annotated[str, StringConstraints(max_length=256)] | None = None


class StatsParams(WindowParams):
    """Parameters of the aggregations; each query uses the ones it needs."""

    bucket_seconds: int = Field(default=3600, ge=300, le=86_400)
    limit: int = Field(default=10, ge=1, le=100)
    window_seconds: int = Field(default=3600, ge=300, le=86_400)
    baseline_windows: int = Field(default=24, ge=2, le=168)
    min_count: int = Field(default=5, ge=1, le=1000)
    k: float = Field(default=3.0, gt=0, le=10)


def _parse[M: BaseModel](model: type[M], request: Request) -> M:
    keys = [k for k, _ in request.query_params.multi_items()]
    if len(keys) != len(set(keys)):
        raise ApiError(ErrorCode.INVALID_REQUEST, "a query parameter is repeated")
    try:
        return model.model_validate(dict(request.query_params))
    except ValidationError as exc:
        raise from_validation_error(exc, "query") from exc


def list_params(request: Request) -> ListParams:
    """Query parameters of the decision list, validated."""
    return _parse(ListParams, request)


def stats_params(request: Request) -> StatsParams:
    """Query parameters of an aggregation, validated."""
    return _parse(StatsParams, request)


def _engine(request: Request) -> AsyncEngine:
    engine: AsyncEngine = request.app.state.engine
    return engine


def _now(request: Request) -> datetime:
    now: datetime = request.app.state.clock()
    return now


class DecisionPage(BaseModel):
    """A page of decisions, newest first; pass ``next_cursor`` as ``cursor`` for the next page."""

    items: list[dict[str, Any]]
    next_cursor: str | None


@router.get("/decisions", response_model=DecisionPage, responses=ERRORS, summary="Find decisions")
async def decisions(
    request: Request, user: Reader, params: Annotated[ListParams, Depends(list_params)]
) -> DecisionPage:
    """Filtered decisions in a window (default the last 24 h), keyset-paginated."""
    try:
        after = Cursor.decode(params.cursor) if params.cursor else None
    except CursorError as exc:
        raise ApiError(ErrorCode.INVALID_REQUEST, "invalid cursor") from exc
    f = DecisionFilters(
        params.filters(_now(request)),
        params.subject_id,
        params.resource_id,
        params.session_id,
        params.correlation_id,
        params.reason.value if params.reason else None,
        params.policy,
    )
    log.info(
        "audit_viewed", user=user, view="decisions", filters=params.model_dump(mode="json", exclude_none=True)
    )
    async with reading(_engine(request)) as conn:
        items, cursor = await page(conn, f, limit=params.limit, after=after)
    return DecisionPage(items=items, next_cursor=cursor.encode() if cursor else None)


async def _one(request: Request, decision_id: UUID) -> tuple[dict[str, Any], dict[str, Any]]:
    async with reading(_engine(request)) as conn:
        found = await one(conn, decision_id)
    if found is None:
        raise ApiError(ErrorCode.NOT_FOUND, "no audit record with this decision id")
    return found


@router.get("/decisions/{decision_id}", responses=ERRORS | {404: {"model": Problem}}, summary="One decision")
async def decision(request: Request, user: Reader, decision_id: UUID) -> dict[str, Any]:
    """The fact row and the detail of one decision."""
    log.info("audit_viewed", user=user, view="decision", decision_id=str(decision_id))
    fact, detail = await _one(request, decision_id)
    return fact | {"detail": detail}


@router.get(
    "/decisions/{decision_id}/explanation",
    responses=ERRORS | {404: {"model": Problem}},
    summary="Why this decision happened",
)
async def explanation(request: Request, user: Reader, decision_id: UUID) -> dict[str, Any]:
    """A readable account from request to answer; a cache hit is explained with its origin's inputs."""
    log.info("audit_viewed", user=user, view="explanation", decision_id=str(decision_id))
    fact, detail = await _one(request, decision_id)
    origin = None
    if fact.get("cache_hit") and fact.get("origin_decision_id"):
        async with reading(_engine(request)) as conn:
            origin = await one(conn, UUID(fact["origin_decision_id"]))
    return explain(fact, detail, origin)


Stat = Callable[[AsyncConnection, q.Filters, StatsParams], Awaitable[Any]]
STATS: dict[str, Stat] = {
    "decisions_over_time": lambda c, f, p: q.decisions_over_time(c, f, timedelta(seconds=p.bucket_seconds)),
    "deny_rate_per_policy": lambda c, f, p: q.deny_rate_per_policy(c, f),
    "top_denied_users": lambda c, f, p: q.top_denied(c, f, by="subject", limit=p.limit),
    "step_up_success": lambda c, f, p: q.step_up_success(c, f),
    "risk_per_resource": lambda c, f, p: q.risk_per_resource(c, f, limit=p.limit),
    "risk_rules": lambda c, f, p: q.risk_rules(c, f),
    "latency_percentiles": lambda c, f, p: q.latency_percentiles(c, f, timedelta(seconds=p.bucket_seconds)),
    "deny_spikes": lambda c, f, p: q.deny_spikes(
        c,
        f,
        window=timedelta(seconds=p.window_seconds),
        baseline_windows=p.baseline_windows,
        min_count=p.min_count,
        k=p.k,
    ),
    "top_denied_resources": lambda c, f, p: q.top_denied(c, f, by="resource", limit=p.limit),
    "risk_levels_over_time": lambda c, f, p: q.risk_levels_over_time(
        c, f, timedelta(seconds=p.bucket_seconds)
    ),
    "break_glass": lambda c, f, p: q.break_glass(c, f, limit=p.limit),
    "failure_reasons": lambda c, f, p: q.failure_reasons(c, f, timedelta(seconds=p.bucket_seconds)),
    "cache_hit_ratio": lambda c, f, p: q.cache_hit_ratio(c, f, timedelta(seconds=p.bucket_seconds)),
    "audit_health": lambda c, f, p: q.audit_health(c),
}


class StatsOut(BaseModel):
    """One aggregation: its name, the window it ran on, and its rows."""

    name: str
    start: datetime
    end: datetime
    result: Any


@router.get(
    "/stats/{name}",
    response_model=StatsOut,
    responses=ERRORS | {404: {"model": Problem}},
    summary="One aggregation",
)
async def stats(
    request: Request, user: Reader, name: str, params: Annotated[StatsParams, Depends(stats_params)]
) -> StatsOut:
    """Q1 to Q14 by name (``decisions_over_time``, ``deny_spikes``, ``audit_health``...)."""
    query = STATS.get(name)
    if query is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown aggregation; known: {', '.join(STATS)}")
    f = params.filters(_now(request))
    log.info(
        "audit_viewed",
        user=user,
        view=f"stats/{name}",
        filters=params.model_dump(mode="json", exclude_none=True),
    )
    try:
        async with reading(_engine(request)) as conn:
            result = await query(conn, f, params)
    except ValueError as exc:
        raise ApiError(ErrorCode.INVALID_REQUEST, str(exc)) from exc
    return StatsOut(name=name, start=f.start, end=f.end, result=result)


class WriterHealth(BaseModel):
    """This process's audit writer."""

    writer_id: UUID
    last_seq: int
    pending: int
    queue_fill: float
    written: int
    failed_batches: int
    waited: int
    sync_fallbacks: int
    failed_waits: int
    lost: int
    last_error: str | None


@router.get("/health", response_model=WriterHealth, responses=ERRORS, summary="This PDP's audit writer")
async def writer_health(request: Request, user: Reader) -> WriterHealth:
    """Counters of the in-process writer; chain gaps across writers are ``stats/audit_health``."""
    writer: AuditWriter = request.app.state.audit
    s = writer.stats
    return WriterHealth(
        writer_id=writer.writer_id,
        last_seq=writer.head.seq,
        pending=writer.pending,
        queue_fill=round(writer.fill(), 4),
        written=s.written,
        failed_batches=s.failed_batches,
        waited=s.waited,
        sync_fallbacks=s.sync_fallbacks,
        failed_waits=s.failed_waits,
        lost=s.lost,
        last_error=s.last_error,
    )
