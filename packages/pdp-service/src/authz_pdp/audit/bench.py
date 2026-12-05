"""Performance measurement of the dashboard queries (plan A12): variants of the physical design on the same
synthetic data, warm medians, and the ``EXPLAIN (ANALYZE, BUFFERS)`` of every query saved for the docs.

Run only against a scratch database (``authz_bench``): variants drop and create indexes as the owner.
"""

import asyncio
import contextlib
import json
import statistics
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, cast

from sqlalchemy import TextClause, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from authz_pdp.dashboard import queries as q
from authz_pdp.dashboard.store import reading

SECONDARY_INDEXES = {
    "ix_decision_audit_subject_id_decided_at": "(subject_id, decided_at)",
    "ix_decision_audit_session_id_decided_at": "(session_id, decided_at)",
    "ix_decision_audit_correlation_id": "(correlation_id)",
    "ix_decision_audit_writer_id_seq": "(writer_id, seq)",
    "ix_decision_audit_deny_decided_at": "(decided_at) WHERE decision = 'DENY'",
    "ix_decision_audit_decided_at_brin": "USING brin (decided_at)",
}
"""Migration 0004's indexes besides the primary key; V1 drops them, V2 has them."""

EXTRA_INDEXES: dict[str, str] = {}
"""Indexes added after measuring V2 (none until the measurement says so)."""

Query = Callable[[AsyncConnection, q.Filters], Awaitable[Any]]
HOUR = timedelta(hours=1)
QUERIES: dict[str, Query] = {
    "Q1 decisions_over_time": lambda c, f: q.decisions_over_time(c, f, HOUR),
    "Q2 deny_rate_per_policy": q.deny_rate_per_policy,
    "Q3 top_denied_users": lambda c, f: q.top_denied(c, f, by="subject"),
    "Q4 step_up_success": q.step_up_success,
    "Q5 risk_per_resource": q.risk_per_resource,
    "Q6 risk_rules": q.risk_rules,
    "Q7 latency_percentiles": lambda c, f: q.latency_percentiles(c, f, HOUR),
    "Q8 deny_spikes": q.deny_spikes,
    "Q9 top_denied_resources": lambda c, f: q.top_denied(c, f, by="resource"),
    "Q10 risk_levels_over_time": lambda c, f: q.risk_levels_over_time(c, f, HOUR),
    "Q11 break_glass": q.break_glass,
    "Q12 failure_reasons": lambda c, f: q.failure_reasons(c, f, HOUR),
    "Q13 cache_hit_ratio": lambda c, f: q.cache_hit_ratio(c, f, HOUR),
    "Q14 audit_health": lambda c, f: q.audit_health(c),
}


class PlanOnly(Exception):  # noqa: N818 (a control-flow signal, not an error)
    """Raised after an estimated plan was captured for a query that is not run."""


class Explaining:
    """Stands in for a connection: runs ``EXPLAIN (ANALYZE, BUFFERS)`` of each text query, then the query
    itself, so the plan is captured from the exact SQL and parameters the dashboard sends."""

    def __init__(self, conn: AsyncConnection, *, analyze: bool = True) -> None:
        self._conn = conn
        self._analyze = analyze
        self.plans: list[str] = []

    async def execute(self, statement: Any, params: Mapping[str, Any] | None = None) -> Any:
        """Capture the plan of a text query, then run it. Without ``analyze`` (the query is too slow to
        run), capture the estimated plan and stop the query function with ``PlanOnly``."""
        if isinstance(statement, TextClause):
            prefix = "EXPLAIN (ANALYZE, BUFFERS) " if self._analyze else "EXPLAIN "
            plan = await self._conn.execute(text(prefix + statement.text), dict(params or {}))
            self.plans.append("\n".join(str(row[0]) for row in plan))
            if not self._analyze:
                raise PlanOnly
        return await self._conn.execute(statement, dict(params or {}))

    async def scalar(self, statement: Any, params: Mapping[str, Any] | None = None) -> Any:
        """Pass-through (only the default-partition count uses it)."""
        return await self._conn.scalar(statement, dict(params or {}))


@dataclass(frozen=True, slots=True)
class Timing:
    """One query on one window in one variant."""

    variant: str
    query: str
    window: str
    median_ms: float | None
    """None: the query did not finish within the timeout."""
    min_ms: float | None
    runs: int


async def set_indexes(engine: AsyncEngine, *, present: bool) -> None:
    """V1 (``present=False``): primary keys only. V2: the migration's indexes (and any extra)."""
    async with engine.begin() as conn:
        for name, definition in (SECONDARY_INDEXES | EXTRA_INDEXES).items():
            await conn.exec_driver_sql(f"DROP INDEX IF EXISTS {name}")
            if present:
                await conn.exec_driver_sql(f"CREATE INDEX {name} ON decision_audit {definition}")
        await conn.exec_driver_sql("ANALYZE decision_audit")


ESTIMATED = "-- did not finish within the timeout: estimated plan (EXPLAIN without ANALYZE)\n"


async def _plans(engine: AsyncEngine, query: Query, f: q.Filters, timeout_ms: int) -> str:
    """The executed plans of the query's statements, or the estimated ones if it times out."""
    try:
        async with reading(engine, timeout_ms=timeout_ms) as conn:
            explaining = Explaining(conn)
            await query(cast(AsyncConnection, explaining), f)
        return "\n\n".join(explaining.plans)
    except DBAPIError as exc:
        if "statement timeout" not in str(exc):
            raise
    async with reading(engine, timeout_ms=timeout_ms) as conn:
        estimated = Explaining(conn, analyze=False)
        with contextlib.suppress(PlanOnly):
            await query(cast(AsyncConnection, estimated), f)
    return ESTIMATED + "\n\n".join(estimated.plans)


async def measure(
    engine: AsyncEngine,
    *,
    variant: str,
    end: datetime,
    out: Path,
    runs: int = 5,
    timeout_ms: int = 60_000,
) -> list[Timing]:
    """Time every query on the last 24 h and the last 30 days (one warm-up, then ``runs``), save plans."""
    await asyncio.to_thread(out.mkdir, parents=True, exist_ok=True)
    timings = []
    for window_name, length in (("24h", timedelta(days=1)), ("30d", timedelta(days=30))):
        f = q.Filters(end - length, end)
        for name, query in QUERIES.items():
            if name.startswith("Q14") and window_name == "30d":
                continue  # not windowed
            slug = name.split()[0].lower()
            plans = await _plans(engine, query, f, timeout_ms)
            await asyncio.to_thread(
                (out / f"{variant}-{window_name}-{slug}.txt").write_text, plans, encoding="utf-8"
            )
            if plans.startswith(ESTIMATED):
                timings.append(Timing(variant, name, window_name, None, None, 0))
                continue
            samples = []
            for _ in range(runs + 1):
                async with reading(engine, timeout_ms=timeout_ms) as conn:
                    started = time.perf_counter()
                    await query(conn, f)
                    samples.append((time.perf_counter() - started) * 1000)
            warm = samples[1:]
            median, fastest = round(statistics.median(warm), 1), round(min(warm), 1)
            timings.append(Timing(variant, name, window_name, median, fastest, runs))
    await asyncio.to_thread(
        (out / f"{variant}-timings.json").write_text,
        json.dumps([asdict(t) for t in timings], indent=2),
        encoding="utf-8",
    )
    return timings


async def sizes(engine: AsyncEngine) -> dict[str, str]:
    """Total size of the fact table, its indexes and the detail table (all partitions)."""
    sql = """
        SELECT
            pg_size_pretty(sum(pg_table_size(c.oid)) FILTER (WHERE p.relname = :fact)) AS fact,
            pg_size_pretty(sum(pg_indexes_size(c.oid)) FILTER (WHERE p.relname = :fact)) AS indexes,
            pg_size_pretty(sum(pg_total_relation_size(c.oid)) FILTER (WHERE p.relname = :detail)) AS detail
        FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
        WHERE p.relname IN (:fact, :detail)
    """
    async with engine.connect() as conn:
        params = {"fact": "decision_audit", "detail": "decision_audit_detail"}
        row = (await conn.execute(text(sql), params)).mappings().one()
    return {k: str(v) for k, v in row.items()}


async def insert_rate(engine: AsyncEngine, *, rows: int = 10_000, batch: int = 100) -> float:
    """Rows per second through the writer's own sink (batches of ``batch``, two tables, one transaction)."""
    import uuid  # noqa: PLC0415

    from authz_pdp.adapters.postgres.audit import PostgresAuditSink, Row  # noqa: PLC0415
    from authz_pdp.audit.chain import GENESIS, link  # noqa: PLC0415
    from authz_pdp.audit.synthetic import Generator  # noqa: PLC0415

    end = datetime.now().astimezone()
    gen = Generator(rows=rows, end=end, days=1, seed=7)
    writer_id, prev, sealed = uuid.uuid7(), GENESIS, []
    for seq, (at, spike) in enumerate(gen.times(), start=1):
        row = gen.record(at, spike)
        fact = row["fact"] | {"writer_id": writer_id, "seq": seq, "prev_hash": prev}
        fact["record_hash"] = prev = link(prev, fact, row["detail"])
        sealed.append(Row(fact, row["detail"]))
    sink = PostgresAuditSink(engine)
    started = time.perf_counter()
    for i in range(0, len(sealed), batch):
        await sink.write(sealed[i : i + batch], None)
    return round(len(sealed) / (time.perf_counter() - started))
