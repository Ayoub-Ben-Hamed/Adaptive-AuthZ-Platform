"""Server-rendered dashboard pages under ``/dashboard`` (ADR-019): Jinja2 renders every number and table on
the server; charts are drawn by one local script from JSON data blocks in the page. Auditor or admin
(HTTP Basic, the same gate as the audit API), strict CSP, read-only transactions.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse
from jinja2 import Environment, PackageLoader, select_autoescape
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from authz_core.model import Effect, ResourceType
from authz_core.model.base import Id
from authz_pdp.audit.explain import explain
from authz_pdp.dashboard import queries as q
from authz_pdp.dashboard.store import Cursor, CursorError, DecisionFilters, one, page, reading
from authz_pdp.security.admin import check_credentials, require_reader

log = structlog.get_logger(__name__)

STATIC_DIR = Path(__file__).parent / "static"
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
"""No inline script or style: injected text can never run, even if escaping failed somewhere."""

router = APIRouter(prefix="/dashboard", include_in_schema=False)
Reader = Annotated[str, Depends(require_reader)]
env = Environment(
    loader=PackageLoader("authz_pdp.dashboard", "templates"),
    autoescape=select_autoescape(default=True),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f} %"


def _ms(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1f} ms"


def _seconds(value: float | None) -> str:
    return "n/a" if value is None else f"{value / 60:.1f} min" if value >= 120 else f"{value:.0f} s"


def _when(value: str | datetime | None) -> str:
    """ISO time from the store, or a datetime, as ``2026-12-05 12:05:01`` (UTC, seconds)."""
    return "" if not value else str(value).replace("T", " ")[:19]


def _bucket(value: timedelta) -> str:
    hours = value.total_seconds() / 3600
    return "day" if hours == 24 else "hour" if hours == 1 else f"{hours:.0f} hours"


env.filters |= {
    "pct": _pct,
    "ms": _ms,
    "seconds": _seconds,
    "bucket": _bucket,
    "outcome": {"ALLOW": "good", "STEP_UP": "warning", "DENY": "critical"}.get,
    "when": _when,
}


@dataclass(frozen=True, slots=True)
class Range:
    """A preset window and the bucket width its charts use."""

    key: str
    label: str
    length: timedelta
    bucket: timedelta


RANGES = {
    r.key: r
    for r in (
        Range("24h", "Last 24 hours", timedelta(days=1), timedelta(hours=1)),
        Range("7d", "Last 7 days", timedelta(days=7), timedelta(hours=6)),
        Range("30d", "Last 30 days", timedelta(days=30), timedelta(days=1)),
    )
}


def _render(name: str, **context: Any) -> HTMLResponse:
    html = env.get_template(name).render(ranges=RANGES.values(), **context)
    return HTMLResponse(
        html,
        headers={
            "Content-Security-Policy": CSP,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        },
    )


def _role(request: Request) -> str:
    """``admin`` or ``auditor``: the console shows the policy pages to the admin only."""
    admin = check_credentials(request.app.state.settings, request.headers.get("authorization"))
    return "auditor" if admin is None else "admin"


def _engine(request: Request) -> AsyncEngine:
    engine: AsyncEngine = request.app.state.engine
    return engine


def _window(request: Request, range_key: str, pep_id: str | None) -> tuple[Range, q.Filters]:
    chosen = RANGES.get(range_key, RANGES["24h"])
    now: datetime = request.app.state.clock()
    end = now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    return chosen, q.Filters(end - chosen.length, end, pep_id=pep_id)


def _kpis(
    over_time: list[dict[str, Any]],
    step_up: list[dict[str, Any]],
    latency: list[dict[str, Any]],
    cache: list[dict[str, Any]],
) -> dict[str, Any]:
    allow = sum(r["allow"] for r in over_time)
    step = sum(r["step_up"] for r in over_time)
    deny = sum(r["deny"] for r in over_time)
    total = allow + step + deny
    overall = next((r for r in step_up if r["resource_type"] is None), None)
    misses = [r for r in latency if not r["cache_hit"]]
    worst_p95 = max((r["p95"] for r in misses), default=None)
    hits = sum(r["hits"] for r in cache)
    return {
        "total": total,
        "deny_rate": deny / total if total else None,
        "step_up_rate": overall["success_rate"] if overall else None,
        "step_up_episodes": overall["episodes"] if overall else 0,
        "worst_p95": worst_p95,
        "cache_ratio": hits / total if total else None,
    }


MIN_RISK_SAMPLE = 20


def _chain_state(health: dict[str, Any], running: str) -> tuple[str, str]:
    """(status class, label) of the overview tile, the same judgement as the health page: a gap or rows
    in the default partition are broken; a stopped writer without a clean-stop mark is a warning."""
    if health["default_partition_rows"] or any(w["gaps"] for w in health["writers"]):
        return "critical", "Broken"
    if any(w["stopped_at"] is None and w["writer_id"] != running for w in health["writers"]):
        return "warning", "Check"
    return "good", "Intact"


async def _overview_data(conn: AsyncConnection, chosen: Range, f: q.Filters, running: str) -> dict[str, Any]:
    over_time = await q.decisions_over_time(conn, f, chosen.bucket)
    step_up = await q.step_up_success(conn, f)
    latency = await q.latency_percentiles(conn, f, chosen.bucket)
    cache = await q.cache_hit_ratio(conn, f, chosen.bucket)
    health = await q.audit_health(conn)
    return {
        "kpis": _kpis(over_time, step_up, latency, cache),
        "chain": _chain_state(health, running),
        "min_risk_sample": MIN_RISK_SAMPLE,
        "charts": {
            "decisions": over_time,
            "risk_levels": await q.risk_levels_over_time(conn, f, chosen.bucket),
            "latency": [r for r in latency if not r["cache_hit"]],
            "rules": await q.risk_rules(conn, f),
        },
        "step_up": step_up,
        "policies": await q.deny_rate_per_policy(conn, f),
        "users": await q.top_denied(conn, f, by="subject"),
        "resources": await q.top_denied(conn, f, by="resource"),
        "risk": await q.risk_per_resource(conn, f, min_decisions=MIN_RISK_SAMPLE),
        "failures": await q.failure_reasons(conn, f, chosen.bucket),
        "break_glass": await q.break_glass(conn, f, limit=10),
    }


@router.get("", response_class=HTMLResponse)
async def overview(
    request: Request,
    user: Reader,
    range_key: Annotated[str, Query(alias="range", pattern="^(24h|7d|30d)$")] = "24h",
    pep_id: Annotated[str | None, Query(pattern=r"^[A-Za-z0-9._-]{1,64}$")] = None,
) -> HTMLResponse:
    """KPIs, decisions and risk over time, latency, and the top lists for one window."""
    chosen, f = _window(request, range_key, pep_id)
    log.info("audit_viewed", user=user, view="dashboard", range=chosen.key, pep_id=pep_id)
    async with reading(_engine(request)) as conn:
        data = await _overview_data(conn, chosen, f, str(request.app.state.audit.writer_id))
    return _render(
        "overview.html",
        page="overview",
        chosen=chosen,
        window=f,
        pep_id=pep_id,
        user=user,
        role=_role(request),
        **data,
    )


@router.get("/users", response_class=HTMLResponse)
async def users(
    request: Request,
    user: Reader,
    range_key: Annotated[str, Query(alias="range", pattern="^(24h|7d|30d)$")] = "24h",
) -> HTMLResponse:
    """Users with sudden deny spikes (last hour against the 24 before) and the most denied users."""
    chosen, f = _window(request, range_key, None)
    log.info("audit_viewed", user=user, view="dashboard/users", range=chosen.key)
    async with reading(_engine(request)) as conn:
        spikes = await q.deny_spikes(conn, f)
        top = await q.top_denied(conn, f, by="subject", limit=25)
    return _render(
        "users.html",
        page="users",
        chosen=chosen,
        window=f,
        spikes=spikes,
        top=top,
        user=user,
        role=_role(request),
    )


@router.get("/decisions", response_class=HTMLResponse)
async def decisions(  # noqa: PLR0917 (one query parameter per filter, as FastAPI declares them)
    request: Request,
    user: Reader,
    range_key: Annotated[str, Query(alias="range", pattern="^(24h|7d|30d)$")] = "24h",
    decision: Effect | None = None,
    subject_id: Id | None = None,
    resource_type: ResourceType | None = None,
    policy: Annotated[str | None, Query(pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")] = None,
    cursor: Annotated[str | None, Query(max_length=256)] = None,
) -> HTMLResponse:
    """The decision list: filters in a GET form, 50 per page, newest first, keyset pagination."""
    chosen, f = _window(request, range_key, None)
    window = q.Filters(
        f.start,
        f.end,
        resource_type=resource_type.value if resource_type else None,
        decision=decision.value if decision else None,
    )
    try:
        after = Cursor.decode(cursor) if cursor else None
    except CursorError:
        after = None
    log.info("audit_viewed", user=user, view="dashboard/decisions", subject_id=subject_id)
    async with reading(_engine(request)) as conn:
        filters = DecisionFilters(window, subject_id=subject_id, policy=policy)
        items, nxt = await page(conn, filters, limit=50, after=after)
    return _render(
        "decisions.html",
        page="decisions",
        chosen=chosen,
        window=f,
        items=items,
        next_cursor=nxt.encode() if nxt else None,
        filters={
            "decision": decision.value if decision else "",
            "subject_id": subject_id or "",
            "resource_type": resource_type.value if resource_type else "",
            "policy": policy or "",
        },
        effects=[e.value for e in Effect],
        types=[t.value for t in ResourceType],
        user=user,
        role=_role(request),
    )


@router.get("/decisions/{decision_id}", response_class=HTMLResponse)
async def decision_page(request: Request, user: Reader, decision_id: UUID) -> HTMLResponse:
    """Explain one decision; the raw record below it."""
    log.info("audit_viewed", user=user, view="dashboard/decision", decision_id=str(decision_id))
    async with reading(_engine(request)) as conn:
        found = await one(conn, decision_id)
        origin = None
        if found and found[0].get("cache_hit") and found[0].get("origin_decision_id"):
            origin = await one(conn, UUID(found[0]["origin_decision_id"]))
    if found is None:
        return _render(
            "missing.html", page="decisions", decision_id=decision_id, user=user, role=_role(request)
        )
    fact, detail = found
    return _render(
        "decision.html",
        page="decisions",
        fact=fact,
        detail=detail,
        story=explain(fact, detail, origin),
        user=user,
        role=_role(request),
    )


@router.get("/health", response_class=HTMLResponse)
async def health(request: Request, user: Reader) -> HTMLResponse:
    """Every writer's chain, the default partition, and this process's writer counters."""
    log.info("audit_viewed", user=user, view="dashboard/health")
    async with reading(_engine(request)) as conn:
        report = await q.audit_health(conn)
    writer = request.app.state.audit
    return _render("health.html", page="health", report=report, writer=writer, user=user, role=_role(request))
