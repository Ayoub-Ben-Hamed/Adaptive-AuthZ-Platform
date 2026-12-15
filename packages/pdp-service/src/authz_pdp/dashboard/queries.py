"""The dashboard's aggregations (plan 4.3, Q1 to Q14), one function per question.

Every query reads the narrow fact table, filters a half-open window ``[start, end)`` first (partition
pruning and the time indexes need the bare column on the left), and binds every value: the only text
assembled here are fixed fragments chosen by code, never by input. Results are plain JSON values.
code-walkthrough.md explains each query stage by stage with its intermediate output and pitfalls.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

ORIGIN = datetime(2000, 1, 1, tzinfo=UTC)
"""``date_bin`` origin: buckets start at multiples of the bucket width from midnight UTC of 2000-01-01."""

FAILURE_REASONS = (
    "ATTRIBUTES_UNAVAILABLE",
    "RISK_UNAVAILABLE",
    "AUDIT_UNAVAILABLE",
    "DECISION_TIMEOUT",
    "NO_ACTIVE_RELEASE",
)
STEP_UP_WINDOW = timedelta(minutes=10)
MAX_WINDOW = timedelta(days=93)


@dataclass(frozen=True, slots=True)
class Filters:
    """The window and the optional equality filters every query accepts."""

    start: datetime
    end: datetime
    pep_id: str | None = None
    resource_type: str | None = None
    decision: str | None = None

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("window bounds must be timezone-aware")
        if not self.start < self.end:
            raise ValueError("start must be before end")
        if self.end - self.start > MAX_WINDOW:
            raise ValueError(f"window longer than {MAX_WINDOW.days} days")

    def where(self, alias: str = "", *, with_decision: bool = True) -> tuple[str, dict[str, Any]]:
        """``WHERE`` body and its parameters. Column names are fixed; values are bound."""
        p = f"{alias}." if alias else ""
        parts = [f"{p}decided_at >= :start", f"{p}decided_at < :end"]
        params: dict[str, Any] = {"start": self.start, "end": self.end}
        for column, value in (
            ("pep_id", self.pep_id),
            ("resource_type", self.resource_type),
            ("decision", self.decision if with_decision else None),
        ):
            if value is not None:
                parts.append(f"{p}{column} = :{column}")
                params[column] = value
        return " AND ".join(parts), params


def plain(value: Any) -> Any:
    """JSON-friendly values: decimals to float, times to ISO strings, UUIDs to strings."""
    match value:
        case Decimal():
            return float(value)
        case datetime():
            return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
        case UUID():
            return str(value)
        case Mapping():
            return {k: plain(v) for k, v in value.items()}
        case list() | tuple():
            return [plain(v) for v in value]
        case _:
            return value


async def _rows(conn: AsyncConnection, sql: str, params: Mapping[str, Any]) -> list[dict[str, Any]]:
    result = await conn.execute(text(sql), dict(params))
    return [plain(dict(row)) for row in result.mappings()]


def _buckets_cte(bucket: timedelta) -> str:
    """Every bucket of the window, also the empty ones (``generate_series``), so charts and means do not
    silently skip hours without rows."""
    if bucket < timedelta(minutes=5) or bucket > timedelta(days=1):
        raise ValueError("bucket must be between 5 minutes and 1 day")
    return (
        "buckets AS (SELECT generate_series("
        "date_bin(CAST(:bucket AS interval), CAST(:start AS timestamptz), CAST(:origin AS timestamptz)), "
        "CAST(:end AS timestamptz) - interval '1 microsecond', CAST(:bucket AS interval)) AS bucket)"
    )


async def decisions_over_time(conn: AsyncConnection, f: Filters, bucket: timedelta) -> list[dict[str, Any]]:
    """Q1: decisions per bucket, one column per outcome, empty buckets as zeros."""
    where, params = f.where()
    sql = f"""
        WITH {_buckets_cte(bucket)},
        counts AS (
            SELECT date_bin(CAST(:bucket AS interval), decided_at, CAST(:origin AS timestamptz)) AS bucket,
                   count(*) FILTER (WHERE decision = 'ALLOW') AS allow,
                   count(*) FILTER (WHERE decision = 'STEP_UP') AS step_up,
                   count(*) FILTER (WHERE decision = 'DENY') AS deny
            FROM decision_audit WHERE {where}
            GROUP BY 1
        )
        SELECT b.bucket, coalesce(c.allow, 0) AS allow, coalesce(c.step_up, 0) AS step_up,
               coalesce(c.deny, 0) AS deny
        FROM buckets b LEFT JOIN counts c USING (bucket)
        ORDER BY b.bucket
    """  # noqa: S608 (fixed fragments only)
    return await _rows(conn, sql, params | {"bucket": bucket, "origin": ORIGIN})


async def deny_rate_per_policy(conn: AsyncConnection, f: Filters) -> list[dict[str, Any]]:
    """Q2: for each policy, decisions where it applied (outcome other than NOT_APPLICABLE) and the share
    that ended DENY; ``denied_by_it``: DENY decided by the policy result with this policy matched."""
    where, params = f.where("a", with_decision=False)
    sql = f"""
        SELECT p.policy,
               count(*) AS applied,
               count(*) FILTER (WHERE a.decision = 'DENY') AS denied,
               count(*) FILTER (WHERE a.decision = 'DENY' AND a.policy_result = 'DENY'
                                AND p.policy = ANY (a.matched_policies)) AS denied_by_it,
               round(count(*) FILTER (WHERE a.decision = 'DENY')::numeric / count(*), 4) AS deny_rate
        FROM decision_audit a CROSS JOIN LATERAL unnest(a.applicable_policies) AS p(policy)
        WHERE {where}
        GROUP BY p.policy
        ORDER BY deny_rate DESC, applied DESC, p.policy
    """  # noqa: S608
    return await _rows(conn, sql, params)


async def top_denied(
    conn: AsyncConnection, f: Filters, *, by: str = "subject", limit: int = 10
) -> list[dict[str, Any]]:
    """Q3 (``by="subject"``) and Q9 (``by="resource"``): most denials, with their share of the decisions
    of that user or resource in the window."""
    keys = {"subject": "subject_id", "resource": "resource_type, resource_id"}[by]
    where, params = f.where(with_decision=False)
    sql = f"""
        SELECT {keys},
               count(*) FILTER (WHERE decision = 'DENY') AS denies,
               count(*) AS decisions,
               round(count(*) FILTER (WHERE decision = 'DENY')::numeric / count(*), 4) AS deny_share
        FROM decision_audit WHERE {where}
        GROUP BY {keys}
        HAVING count(*) FILTER (WHERE decision = 'DENY') > 0
        ORDER BY denies DESC, {keys}
        LIMIT :limit
    """  # noqa: S608
    return await _rows(conn, sql, params | {"limit": limit})


async def step_up_success(conn: AsyncConnection, f: Filters) -> list[dict[str, Any]]:
    """Q4: step-up episodes and how many ended in an ALLOW.

    An episode is a run of STEP_UP answers for one (session, resource, action) with less than 10 min
    between consecutive ones (gaps and islands: ``lag`` marks starts, a running ``sum`` numbers them). It
    succeeded if an ALLOW for the same triple follows its first STEP_UP and comes at most 10 min after its
    last. One row for all (``resource_type`` null) and one per resource type (``GROUPING SETS``)."""
    where, params = f.where(with_decision=False)
    sql = f"""
        WITH s AS (
            SELECT session_id, resource_type, resource_id, action, decided_at,
                   CASE WHEN decided_at - lag(decided_at) OVER w <= CAST(:gap AS interval)
                        THEN 0 ELSE 1 END AS starts
            FROM decision_audit
            WHERE {where} AND decision = 'STEP_UP'
            WINDOW w AS (PARTITION BY session_id, resource_type, resource_id, action ORDER BY decided_at)
        ),
        numbered AS (
            SELECT *, sum(starts) OVER (PARTITION BY session_id, resource_type, resource_id, action
                                        ORDER BY decided_at) AS episode
            FROM s
        ),
        episodes AS (
            SELECT session_id, resource_type, resource_id, action, episode,
                   min(decided_at) AS first_at, max(decided_at) AS last_at
            FROM numbered GROUP BY session_id, resource_type, resource_id, action, episode
        ),
        outcome AS (
            SELECT e.resource_type, e.first_at, ok.allowed_at
            FROM episodes e
            LEFT JOIN LATERAL (
                SELECT min(a.decided_at) AS allowed_at FROM decision_audit a
                WHERE a.session_id = e.session_id AND a.resource_type = e.resource_type
                  AND a.resource_id = e.resource_id AND a.action = e.action AND a.decision = 'ALLOW'
                  AND a.decided_at > e.first_at AND a.decided_at <= e.last_at + CAST(:gap AS interval)
            ) ok ON true
        )
        SELECT resource_type,
               count(*) AS episodes,
               count(allowed_at) AS succeeded,
               round(count(allowed_at)::numeric / count(*), 4) AS success_rate,
               percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM allowed_at - first_at))
                   FILTER (WHERE allowed_at IS NOT NULL) AS median_seconds
        FROM outcome
        GROUP BY GROUPING SETS ((), (resource_type))
        HAVING count(*) > 0
        ORDER BY resource_type NULLS FIRST
    """  # noqa: S608
    return await _rows(conn, sql, params | {"gap": STEP_UP_WINDOW})


async def risk_per_resource(
    conn: AsyncConnection, f: Filters, *, limit: int = 10, min_decisions: int = 1
) -> list[dict[str, Any]]:
    """Q5: mean and max risk score per resource. ``avg`` skips NULL, so decisions without a score (risk
    unavailable, attributes unavailable) are counted apart instead of pulling the mean to 0.
    ``min_decisions`` drops resources seen too rarely: on real traffic the top of an unfiltered list is
    resources decided once at a high score, a mean of one sample."""
    where, params = f.where()
    sql = f"""
        SELECT resource_type, resource_id,
               round(avg(risk_score), 2) AS avg_score,
               max(risk_score) AS max_score,
               count(risk_score) AS scored,
               count(*) - count(risk_score) AS unscored
        FROM decision_audit WHERE {where}
        GROUP BY resource_type, resource_id
        HAVING count(*) >= :min_decisions
        ORDER BY avg_score DESC NULLS LAST, count(*) DESC, resource_type, resource_id
        LIMIT :limit
    """  # noqa: S608
    return await _rows(conn, sql, params | {"limit": limit, "min_decisions": min_decisions})


async def risk_rules(conn: AsyncConnection, f: Filters) -> list[dict[str, Any]]:
    """Q6: how often each rule added points, as a share of the decisions that had a risk score."""
    where, params = f.where()
    sql = f"""
        WITH base AS (SELECT risk_rules FROM decision_audit WHERE {where} AND risk_score IS NOT NULL)
        SELECT r.rule, count(*) AS triggered,
               round(count(*)::numeric / (SELECT count(*) FROM base), 4) AS share
        FROM base CROSS JOIN LATERAL unnest(base.risk_rules) AS r(rule)
        GROUP BY r.rule
        ORDER BY triggered DESC, r.rule
    """  # noqa: S608
    return await _rows(conn, sql, params)


async def latency_percentiles(conn: AsyncConnection, f: Filters, bucket: timedelta) -> list[dict[str, Any]]:
    """Q7: p50, p95, p99 per bucket, cache hits apart (they skip the PIP and the evaluation). Exact
    ``percentile_cont`` (linear interpolation); empty buckets have no percentile and no row."""
    where, params = f.where()
    sql = f"""
        SELECT date_bin(CAST(:bucket AS interval), decided_at, CAST(:origin AS timestamptz)) AS bucket,
               cache_hit,
               count(*) AS decisions,
               percentile_cont(ARRAY[0.5, 0.95, 0.99]) WITHIN GROUP (ORDER BY latency_ms) AS p
        FROM decision_audit WHERE {where}
        GROUP BY 1, 2
        ORDER BY 1, 2
    """  # noqa: S608
    rows = await _rows(conn, sql, params | {"bucket": bucket, "origin": ORIGIN})
    for row in rows:
        p50, p95, p99 = row.pop("p")
        row |= {"p50": round(p50, 2), "p95": round(p95, 2), "p99": round(p99, 2)}
    return rows


async def deny_spikes(
    conn: AsyncConnection,
    f: Filters,
    *,
    window: timedelta = timedelta(hours=1),
    baseline_windows: int = 24,
    min_count: int = 5,
    k: float = 3.0,
) -> list[dict[str, Any]]:
    """Q8: users whose denials in the last ``window`` before ``f.end`` are at least ``min_count`` and
    above mean + k x max(stddev, 1) of their previous ``baseline_windows`` windows. Windows without
    denials count as 0 (cross join with ``generate_series``); without that, a user denied once a day looks
    like a user denied every hour. Window index ``i = ceil((end - t) / window) - 1`` puts ``t = end -
    window`` in window 0 like the half-open window does (``floor`` would put it in window 1)."""
    filters = Filters(f.end - window * (baseline_windows + 1), f.end, f.pep_id, f.resource_type)
    where, params = filters.where()
    sql = f"""
        WITH denies AS (
            SELECT subject_id,
                   CAST(ceil(extract(epoch FROM CAST(:end AS timestamptz) - decided_at)
                             / extract(epoch FROM CAST(:window AS interval))) AS integer) - 1 AS i
            FROM decision_audit WHERE {where} AND decision = 'DENY'
        ),
        counts AS (SELECT subject_id, i, count(*) AS denies FROM denies GROUP BY subject_id, i),
        current AS (SELECT subject_id, denies FROM counts WHERE i = 0),
        baseline AS (
            SELECT c.subject_id,
                   avg(coalesce(b.denies, 0)) AS mean,
                   stddev_pop(coalesce(b.denies, 0)) AS sd
            FROM current c
            CROSS JOIN generate_series(1, :n) AS s(i)
            LEFT JOIN counts b ON b.subject_id = c.subject_id AND b.i = s.i
            GROUP BY c.subject_id
        )
        SELECT c.subject_id, c.denies AS current,
               round(b.mean, 2) AS baseline_mean, round(b.sd, 2) AS baseline_stddev,
               round(b.mean + :k * greatest(b.sd, 1), 2) AS threshold
        FROM current c JOIN baseline b USING (subject_id)
        WHERE c.denies >= :min_count AND c.denies > b.mean + :k * greatest(b.sd, 1)
        ORDER BY c.denies DESC, c.subject_id
    """  # noqa: S608
    return await _rows(
        conn,
        sql,
        params | {"window": window, "n": baseline_windows, "min_count": min_count, "k": Decimal(str(k))},
    )


async def risk_levels_over_time(conn: AsyncConnection, f: Filters, bucket: timedelta) -> list[dict[str, Any]]:
    """Q10: decisions per risk level per bucket; ``none`` counts decisions without a risk level."""
    where, params = f.where()
    sql = f"""
        WITH {_buckets_cte(bucket)},
        counts AS (
            SELECT date_bin(CAST(:bucket AS interval), decided_at, CAST(:origin AS timestamptz)) AS bucket,
                   count(*) FILTER (WHERE risk_level = 'LOW') AS low,
                   count(*) FILTER (WHERE risk_level = 'MEDIUM') AS medium,
                   count(*) FILTER (WHERE risk_level = 'HIGH') AS high,
                   count(*) FILTER (WHERE risk_level = 'CRITICAL') AS critical,
                   count(*) FILTER (WHERE risk_level IS NULL) AS none
            FROM decision_audit WHERE {where}
            GROUP BY 1
        )
        SELECT b.bucket, coalesce(low, 0) AS low, coalesce(medium, 0) AS medium, coalesce(high, 0) AS high,
               coalesce(critical, 0) AS critical, coalesce(none, 0) AS none
        FROM buckets b LEFT JOIN counts c USING (bucket)
        ORDER BY b.bucket
    """  # noqa: S608
    return await _rows(conn, sql, params | {"bucket": bucket, "origin": ORIGIN})


async def break_glass(conn: AsyncConnection, f: Filters, *, limit: int = 50) -> list[dict[str, Any]]:
    """Q11: every break-glass grant, newest first, with its incident ticket from the detail."""
    where, params = f.where("a")
    sql = f"""
        SELECT a.decided_at, a.decision_id, a.subject_id, a.resource_type, a.resource_id, a.action,
               a.decision, d.detail -> 'request' -> 'context' ->> 'ticket_id' AS ticket_id
        FROM decision_audit a
        JOIN decision_audit_detail d ON d.decision_id = a.decision_id AND d.decided_at = a.decided_at
        WHERE {where} AND a.reasons @> ARRAY['BREAK_GLASS_USED']
        ORDER BY a.decided_at DESC
        LIMIT :limit
    """  # noqa: S608
    return await _rows(conn, sql, params | {"limit": limit})


async def failure_reasons(conn: AsyncConnection, f: Filters, bucket: timedelta) -> list[dict[str, Any]]:
    """Q12: denials caused by a failing dependency, per bucket and reason (non-zero rows only). An outage
    looks like a wave of DENY in Q1; this tells it apart from policy denials."""
    where, params = f.where()
    sql = f"""
        SELECT date_bin(CAST(:bucket AS interval), decided_at, CAST(:origin AS timestamptz)) AS bucket,
               r.reason, count(*) AS decisions
        FROM decision_audit CROSS JOIN LATERAL unnest(reasons) AS r(reason)
        WHERE {where} AND r.reason = ANY (CAST(:failures AS text[]))
        GROUP BY 1, 2
        ORDER BY 1, 2
    """  # noqa: S608
    return await _rows(
        conn, sql, params | {"bucket": bucket, "origin": ORIGIN, "failures": list(FAILURE_REASONS)}
    )


async def cache_hit_ratio(conn: AsyncConnection, f: Filters, bucket: timedelta) -> list[dict[str, Any]]:
    """Q13: share of decisions served from the decision cache per bucket (null when there were none)."""
    where, params = f.where()
    sql = f"""
        WITH {_buckets_cte(bucket)},
        counts AS (
            SELECT date_bin(CAST(:bucket AS interval), decided_at, CAST(:origin AS timestamptz)) AS bucket,
                   count(*) AS decisions, count(*) FILTER (WHERE cache_hit) AS hits
            FROM decision_audit WHERE {where}
            GROUP BY 1
        )
        SELECT b.bucket, coalesce(decisions, 0) AS decisions, coalesce(hits, 0) AS hits,
               round(hits::numeric / NULLIF(decisions, 0), 4) AS hit_ratio
        FROM buckets b LEFT JOIN counts c USING (bucket)
        ORDER BY b.bucket
    """  # noqa: S608
    return await _rows(conn, sql, params | {"bucket": bucket, "origin": ORIGIN})


async def audit_health(conn: AsyncConnection) -> dict[str, Any]:
    """Q14: per writer, rows, sequence range and gaps (``lead`` over the ``(writer_id, seq)`` index), its
    clean-stop mark, the newest retention anchor; plus the default partition's row count. Not windowed:
    a gap anywhere matters."""
    writers = await _rows(
        conn,
        """
        WITH stats AS (
            SELECT writer_id, count(*) AS rows, min(seq) AS first_seq, max(seq) AS last_seq
            FROM decision_audit GROUP BY writer_id
        ),
        gaps AS (
            SELECT writer_id, seq + 1 AS gap_start, next_seq - 1 AS gap_end
            FROM (SELECT writer_id, seq, lead(seq) OVER (PARTITION BY writer_id ORDER BY seq) AS next_seq
                  FROM decision_audit) t
            WHERE next_seq > seq + 1
        ),
        anchors AS (
            SELECT writer_id, max(last_seq) AS anchored_seq FROM audit_chain_anchors GROUP BY writer_id
        )
        SELECT s.writer_id, s.rows, s.first_seq, s.last_seq, w.started_at, w.stopped_at,
               w.last_seq AS last_seq_at_stop, an.anchored_seq,
               coalesce((SELECT json_agg(json_build_array(g.gap_start, g.gap_end) ORDER BY g.gap_start)
                         FROM gaps g WHERE g.writer_id = s.writer_id), '[]') AS gaps
        FROM stats s
        LEFT JOIN audit_writers w USING (writer_id)
        LEFT JOIN anchors an USING (writer_id)
        ORDER BY w.started_at NULLS FIRST, s.writer_id
        """,
        {},
    )
    for w in writers:
        expected_first = (w["anchored_seq"] or 0) + 1
        if w["first_seq"] > expected_first:  # records lost before the first stored one
            w["gaps"].insert(0, [expected_first, w["first_seq"] - 1])
    default = await conn.scalar(text("SELECT count(*) FROM decision_audit_default"))
    return {"writers": writers, "default_partition_rows": int(default or 0)}


QUERIES: Sequence[str] = (
    "decisions_over_time",
    "deny_rate_per_policy",
    "top_denied_users",
    "step_up_success",
    "risk_per_resource",
    "risk_rules",
    "latency_percentiles",
    "deny_spikes",
    "top_denied_resources",
    "risk_levels_over_time",
    "break_glass",
    "failure_reasons",
    "cache_hit_ratio",
    "audit_health",
)
"""Q1 to Q14 in plan order: the names the API exposes under ``/api/v1/audit/stats/{name}``."""
