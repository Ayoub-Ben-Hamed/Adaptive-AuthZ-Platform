"""S-6-17: each aggregation against a plain-Python reference on random datasets.

The reference uses another algorithm (loops and dictionaries instead of window functions and grouping
sets), so a misunderstanding shared by both is less likely. Each dataset gets its own PEP id and
session names and every query filters on that PEP, which keeps the audit append-only between examples.
"""

import math
import random
import uuid
from collections import Counter, defaultdict
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal, getcontext
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine

from authz_pdp.audit.record import AuditRecord
from authz_pdp.dashboard import queries as q

from .audit_data import load
from .conftest import as_app, own_database

START = datetime(2026, 11, 10, tzinfo=UTC)
END = START + timedelta(days=1)
BUCKET = timedelta(hours=3)
SEEDS = range(12)
SUBJECTS = ("alice", "bob", "carol", "dave")
RESOURCES = (("document", "fin-042"), ("document", "fin-900"), ("expense", "exp-1002"))
POLICIES = ("P1", "P2", "G6", "B1")
RULES = ("R1", "R2", "R3", "R4", "R5", "R6")
getcontext().prec = 40


def dataset(seed: int) -> list[AuditRecord]:
    """About 200 rows: random decisions, bursts of denials for spikes, step-up episodes."""
    rnd = random.Random(seed)
    pep = f"diff-{seed}"
    rows = []

    def add(at: datetime, **over: Any) -> None:
        subject = over.pop("subject", rnd.choice(SUBJECTS))
        rtype, rid = over.pop("resource", rnd.choice(RESOURCES))
        decision = over.pop("decision", rnd.choice(("ALLOW", "ALLOW", "STEP_UP", "DENY")))
        score = rnd.choice((None, 0, 10, 25, 40, 70, 90))
        level = None if score is None else ("LOW" if score < 30 else "MEDIUM" if score < 60 else "HIGH")
        applicable = tuple(rnd.sample(POLICIES, rnd.randint(0, 3)))
        policy_result = rnd.choice(("PERMIT", "DENY")) if decision == "DENY" else "PERMIT"
        reasons = ["POLICY_PERMIT"]
        if decision == "DENY":
            reasons = [
                rnd.choice(("POLICY_DENY", "RISK_UNAVAILABLE", "ATTRIBUTES_UNAVAILABLE", "GUARDRAIL_DENY"))
            ]
        rows.append(
            AuditRecord(
                decision_id=uuid.uuid7(),
                decided_at=at,
                correlation_id="diff",
                pep_id=pep,
                subject_id=subject,
                session_id=over.pop("session", f"{pep}-{subject}"),
                resource_type=rtype,
                resource_id=rid,
                action="read",
                decision=decision,
                reasons=tuple(reasons),
                policy_result=policy_result,
                latency_ms=Decimal(rnd.randint(50, 3000)) / 100,
                cache_hit=rnd.random() < 0.2,
                sensitivity="HIGH",
                applicable_policies=applicable,
                matched_policies=tuple(p for p in applicable if rnd.random() < 0.5),
                risk_score=score,
                risk_level=level,
                risk_rules=tuple(r for r in RULES if score and rnd.random() < 0.3),
            )
        )

    for _ in range(150):  # spread over the window and an hour on each side
        add(START - timedelta(hours=1) + timedelta(seconds=rnd.randint(0, 26 * 3600 - 1)))
    for _ in range(rnd.randint(0, 3)):  # step-up episodes, some answered within 10 min
        subject, resource = rnd.choice(SUBJECTS), rnd.choice(RESOURCES)
        t = START + timedelta(seconds=rnd.randint(0, 20 * 3600))
        session = f"{pep}-ep-{rnd.randint(0, 9)}"
        for _ in range(rnd.randint(1, 3)):
            add(t, subject=subject, resource=resource, decision="STEP_UP", session=session)
            t += timedelta(minutes=rnd.choice((1, 4, 12)))
        if rnd.random() < 0.7:
            add(
                t + timedelta(minutes=rnd.choice((2, 9, 15))),
                subject=subject,
                resource=resource,
                decision="ALLOW",
                session=session,
            )
    burst = rnd.choice(SUBJECTS)  # a deny burst in the last hour, sometimes big enough to be a spike
    for _ in range(rnd.randint(3, 12)):
        add(END - timedelta(seconds=rnd.randint(1, 3600)), subject=burst, decision="DENY")
    return sorted(rows, key=lambda r: r.decided_at)


@pytest.fixture(scope="module")
async def loaded(
    database_url: str, app_role: str
) -> AsyncIterator[tuple[AsyncConnection, dict[int, list[AuditRecord]]]]:
    async with own_database(database_url) as owner:
        runtime: AsyncEngine = create_async_engine(as_app(owner.url.render_as_string(hide_password=False)))
        data = {seed: dataset(seed) for seed in SEEDS}
        await load(owner, runtime, [r for rows in data.values() for r in rows])
        async with runtime.connect() as conn:
            yield conn, data
        await runtime.dispose()


def r4(numerator: int, denominator: int) -> float:
    """Postgres ``round(a::numeric / b, 4)``: exact division, half away from zero."""
    return float((Decimal(numerator) / Decimal(denominator)).quantize(Decimal("0.0001"), ROUND_HALF_UP))


def r2(value: Decimal) -> float:
    return float(value.quantize(Decimal("0.01"), ROUND_HALF_UP))


def bucket_of(t: datetime) -> datetime:
    return q.ORIGIN + BUCKET * ((t - q.ORIGIN) // BUCKET)


def iso(t: datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def in_window(rows: list[AuditRecord]) -> list[AuditRecord]:
    return [r for r in rows if START <= r.decided_at < END]


def ref_over_time(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    counts: dict[datetime, Counter[str]] = defaultdict(Counter)
    for r in in_window(rows):
        counts[bucket_of(r.decided_at)][r.decision] += 1
    out, b = [], bucket_of(START)
    while b < END:
        c = counts[b]
        out.append({"bucket": iso(b), "allow": c["ALLOW"], "step_up": c["STEP_UP"], "deny": c["DENY"]})
        b += BUCKET
    return out


def ref_policies(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    stats: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for r in in_window(rows):
        for p in r.applicable_policies:
            s = stats[p]
            s[0] += 1
            s[1] += r.decision == "DENY"
            s[2] += r.decision == "DENY" and r.policy_result == "DENY" and p in r.matched_policies
    out: list[dict[str, Any]] = [
        {"policy": p, "applied": a, "denied": d, "denied_by_it": by, "deny_rate": r4(d, a)}
        for p, (a, d, by) in stats.items()
    ]
    return sorted(out, key=lambda x: (-x["deny_rate"], -x["applied"], x["policy"]))


def ref_top_users(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    total, denies = Counter[str](), Counter[str]()
    for r in in_window(rows):
        total[r.subject_id] += 1
        denies[r.subject_id] += r.decision == "DENY"
    out: list[dict[str, Any]] = [
        {"subject_id": s, "denies": d, "decisions": total[s], "deny_share": r4(d, total[s])}
        for s, d in denies.items()
        if d
    ]
    return sorted(out, key=lambda x: (-x["denies"], x["subject_id"]))[:10]


def ref_step_up(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    gap = q.STEP_UP_WINDOW
    steps: dict[tuple[str, str, str, str], list[datetime]] = defaultdict(list)
    for r in in_window(rows):
        if r.decision == "STEP_UP":
            steps[(r.session_id, r.resource_type, r.resource_id, r.action)].append(r.decided_at)
    results: list[tuple[str, float | None]] = []
    for key, times in steps.items():
        times.sort()
        episodes, current = [], [times[0]]
        for t in times[1:]:
            if t - current[-1] <= gap:
                current.append(t)
            else:
                episodes.append(current)
                current = [t]
        episodes.append(current)
        allows = sorted(
            r.decided_at
            for r in rows
            if r.decision == "ALLOW" and (r.session_id, r.resource_type, r.resource_id, r.action) == key
        )
        for ep in episodes:
            hit = next((a for a in allows if ep[0] < a <= ep[-1] + gap), None)
            results.append((key[1], (hit - ep[0]).total_seconds() if hit else None))

    def row(rtype: str | None, items: list[tuple[str, float | None]]) -> dict[str, Any]:
        ok = sorted(s for _, s in items if s is not None)
        median = None
        if ok:
            mid = (len(ok) - 1) / 2
            median = ok[math.floor(mid)] + (ok[math.ceil(mid)] - ok[math.floor(mid)]) * (
                mid - math.floor(mid)
            )
        return {
            "resource_type": rtype,
            "episodes": len(items),
            "succeeded": len(ok),
            "success_rate": r4(len(ok), len(items)),
            "median_seconds": median,
        }

    if not results:
        return []
    out = [row(None, results)]
    for rtype in sorted({t for t, _ in results}):
        out.append(row(rtype, [x for x in results if x[0] == rtype]))
    return out


def ref_risk_rules(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    scored = [r for r in in_window(rows) if r.risk_score is not None]
    counts = Counter(rule for r in scored for rule in r.risk_rules)
    out = [{"rule": k, "triggered": v, "share": r4(v, len(scored))} for k, v in counts.items()]
    return sorted(out, key=lambda x: (-x["triggered"], x["rule"]))


def ref_risk_per_resource(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[int | None]] = defaultdict(list)
    for r in in_window(rows):
        groups[(r.resource_type, r.resource_id)].append(r.risk_score)
    out: list[dict[str, Any]] = []
    for (rtype, rid), scores in groups.items():
        known = [s for s in scores if s is not None]
        out.append(
            {
                "resource_type": rtype,
                "resource_id": rid,
                "avg_score": r2(Decimal(sum(known)) / len(known)) if known else None,
                "max_score": max(known) if known else None,
                "scored": len(known),
                "unscored": len(scores) - len(known),
                "_n": len(scores),
            }
        )
    out.sort(
        key=lambda x: (
            x["avg_score"] is None,
            -(x["avg_score"] or 0),
            -x["_n"],
            x["resource_type"],
            x["resource_id"],
        )
    )
    for x in out:
        del x["_n"]
    return out[:10]


def ref_latency(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    groups: dict[tuple[datetime, bool], list[float]] = defaultdict(list)
    for r in in_window(rows):
        groups[(bucket_of(r.decided_at), r.cache_hit)].append(float(r.latency_ms))

    def pct(values: list[float], p: float) -> float:
        pos = p * (len(values) - 1)
        lo, hi = math.floor(pos), math.ceil(pos)
        return values[lo] + (values[hi] - values[lo]) * (pos - lo)

    out = []
    for (b, hit), values in sorted(groups.items()):
        values.sort()
        out.append(
            {
                "bucket": iso(b),
                "cache_hit": hit,
                "decisions": len(values),
                "p50": round(pct(values, 0.5), 2),
                "p95": round(pct(values, 0.95), 2),
                "p99": round(pct(values, 0.99), 2),
            }
        )
    return out


def ref_spikes(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    window, n, minimum, k = timedelta(hours=1), 24, 5, Decimal(3)
    counts: dict[str, Counter[int]] = defaultdict(Counter)
    for r in rows:
        if r.decision == "DENY" and END - window * (n + 1) <= r.decided_at < END:
            i = math.ceil((END - r.decided_at) / window) - 1
            counts[r.subject_id][i] += 1
    out = []
    for subject, c in counts.items():
        current = c[0]
        if not current:
            continue
        base = [Decimal(c[i]) for i in range(1, n + 1)]
        mean: Decimal = sum(base, Decimal(0)) / n
        sd: Decimal = (sum(((x - mean) ** 2 for x in base), Decimal(0)) / n).sqrt()
        threshold = mean + k * max(sd, Decimal(1))
        if current >= minimum and current > threshold:
            out.append(
                {
                    "subject_id": subject,
                    "current": current,
                    "baseline_mean": r2(mean),
                    "baseline_stddev": r2(sd),
                    "threshold": r2(threshold),
                }
            )
    return sorted(out, key=lambda x: (-x["current"], x["subject_id"]))


def ref_cache(rows: list[AuditRecord]) -> list[dict[str, Any]]:
    stats: dict[datetime, list[int]] = defaultdict(lambda: [0, 0])
    for r in in_window(rows):
        s = stats[bucket_of(r.decided_at)]
        s[0] += 1
        s[1] += r.cache_hit
    out, b = [], bucket_of(START)
    while b < END:
        d, h = stats[b]
        out.append({"bucket": iso(b), "decisions": d, "hits": h, "hit_ratio": r4(h, d) if d else None})
        b += BUCKET
    return out


@pytest.mark.parametrize("seed", SEEDS)
async def test_s_6_17_sql_equals_the_python_reference(
    loaded: tuple[AsyncConnection, dict[int, list[AuditRecord]]], seed: int
) -> None:
    conn, data = loaded
    rows = data[seed]
    f = q.Filters(START, END, pep_id=f"diff-{seed}")
    assert await q.decisions_over_time(conn, f, BUCKET) == ref_over_time(rows)
    assert await q.deny_rate_per_policy(conn, f) == ref_policies(rows)
    assert await q.top_denied(conn, f, by="subject") == ref_top_users(rows)
    assert await q.step_up_success(conn, f) == ref_step_up(rows)
    assert await q.risk_rules(conn, f) == ref_risk_rules(rows)
    assert await q.risk_per_resource(conn, f) == ref_risk_per_resource(rows)
    assert await q.latency_percentiles(conn, f, BUCKET) == ref_latency(rows)
    assert await q.deny_spikes(conn, f) == ref_spikes(rows)
    assert await q.cache_hit_ratio(conn, f, BUCKET) == ref_cache(rows)


def test_the_random_datasets_exercise_the_interesting_cases() -> None:
    """Without this, a generator change could make every comparison trivially empty."""
    all_rows = {seed: dataset(seed) for seed in SEEDS}
    assert sum(bool(ref_spikes(rows)) for rows in all_rows.values()) >= 2
    assert sum(bool(ref_step_up(rows)) for rows in all_rows.values()) >= 4
