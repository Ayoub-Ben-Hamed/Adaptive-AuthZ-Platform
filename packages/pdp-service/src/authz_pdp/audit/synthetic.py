"""Synthetic audit history for the performance measurement (plan A12): deterministic, chained like real
records, loaded with COPY. Never for a production database (the CLI refuses ``env=prod``).

Shape: about 2,000 users and 5,000 resources with skewed popularity (a few are very busy), more traffic in
office hours, 80 % ALLOW, 8 % STEP_UP, 12 % DENY, 30 % cache hits. Planted, so a smoke test can find
them: user ``u-spike`` is denied 40 times in the last hour, ``doc-planted`` is the most denied resource.
"""

import json
import random
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.adapters.postgres.tables import audit_writers, decision_audit
from authz_pdp.audit.chain import GENESIS, link
from authz_pdp.audit.partitions import create_month
from authz_pdp.audit.record import LATENCY_STEP

FACT_COLUMNS = [c.name for c in decision_audit.columns]
SPIKE_USER, PLANTED_RESOURCE = "u-spike", "doc-planted"
TYPES = (("document", "read", "MEDIUM"), ("expense", "approve", "HIGH"), ("payroll_export", "export", "HIGH"))
RULES = ("R1", "R2", "R3", "R4", "R5", "R6")


@dataclass(frozen=True, slots=True)
class Loaded:
    """What the seeder wrote."""

    rows: int
    writer_id: uuid.UUID
    start: datetime
    end: datetime


def _hour_weights() -> list[float]:
    return [0.2 if h < 6 or h > 21 else 1.0 if 8 <= h <= 18 else 0.5 for h in range(24)]


class Generator:
    """Rows in time order, so sequence numbers and the hash chain follow time like a real writer's."""

    def __init__(self, *, rows: int, end: datetime, days: int, seed: int) -> None:
        self.rnd = random.Random(seed)  # noqa: S311 (test data, reproducible by design)
        self.rows, self.end, self.start = rows, end, end - timedelta(days=days)
        self.users = [f"u{i:04d}" for i in range(2000)]
        self.resources = [(TYPES[i % 3], f"{TYPES[i % 3][0][:3]}-{i:05d}") for i in range(5000)]
        # Skewed popularity: weight 1/rank (Zipf-like), so top lists have clear winners.
        self.user_w = [1 / (i + 1) for i in range(len(self.users))]
        self.res_w = [1 / (i + 1) for i in range(len(self.resources))]
        # The last evaluated decision per request key: a cache hit names one as its origin (Module 7 replays
        # follow it), so a hit is generated only after an evaluated decision of the same request.
        self.evaluated: dict[tuple[str, str, str], uuid.UUID] = {}

    def times(self) -> list[tuple[datetime, bool]]:
        """``rows`` timestamps, office hours weighted, sorted; the last 40 are the planted spike (flag)."""
        hours = int((self.end - self.start).total_seconds() // 3600)
        weights = [_hour_weights()[(self.start + timedelta(hours=h)).hour] for h in range(hours)]
        picks = self.rnd.choices(range(hours), weights, k=self.rows - 40)
        out = [
            (self.start + timedelta(hours=h, microseconds=self.rnd.randrange(3_600_000_000)), False)
            for h in picks
        ]
        out += [
            (self.end - timedelta(microseconds=self.rnd.randrange(1, 3_600_000_000)), True) for _ in range(40)
        ]
        return sorted(out)

    def record(self, at: datetime, spike: bool) -> dict[str, Any]:
        """One fact row (without chain fields) and its detail."""
        r = self.rnd
        (rtype, action, sensitivity), rid = (
            (TYPES[0], PLANTED_RESOURCE) if r.random() < 0.02 else r.choices(self.resources, self.res_w)[0]
        )
        subject = SPIKE_USER if spike else r.choices(self.users, self.user_w)[0]
        roll = r.random()
        decision = (
            "DENY"
            if spike or rid == PLANTED_RESOURCE or roll < 0.12
            else "STEP_UP"
            if roll < 0.20
            else "ALLOW"
        )
        key = (subject, rid, action)
        cache_hit = decision == "ALLOW" and r.random() < 0.375 and key in self.evaluated
        decision_id = uuid.uuid7()
        origin = self.evaluated.get(key) if cache_hit else None
        if not cache_hit:
            self.evaluated[key] = decision_id
        score = r.choice((0, 0, 0, 0, 10, 10, 20, 25, 30, 40, 60, 85)) if r.random() > 0.01 else None
        level = (
            None
            if score is None
            else "LOW"
            if score < 30
            else "MEDIUM"
            if score < 60
            else "HIGH"
            if score < 85
            else "CRITICAL"
        )
        policies = ("P1", "G6") if rtype == "document" else ("P6", "G4") if rtype == "expense" else ("P7",)
        reasons = {
            "ALLOW": ("POLICY_PERMIT",),
            "STEP_UP": ("POLICY_PERMIT", "POLICY_REQUIRES_STEP_UP"),
            "DENY": (r.choice(("POLICY_DENY", "GUARDRAIL_DENY", "RISK_TOO_HIGH_FOR_SENSITIVITY")),),
        }[decision]
        policy_result = "DENY" if reasons[0] in ("POLICY_DENY", "GUARDRAIL_DENY") else "PERMIT"
        rules = tuple(x for x in RULES if score and r.random() < 0.2)
        latency = (Decimal(r.randint(40, 300) if cache_hit else r.randint(300, 4000)) / 100).quantize(
            LATENCY_STEP
        )
        session = f"s-{subject}-{at:%Y%m%d}"
        fact_matched = (
            [policies[0]] if decision != "DENY" else [policies[-1]] if policy_result == "DENY" else []
        )
        fact = {
            "decision_id": decision_id,
            "decided_at": at,
            "correlation_id": f"syn-{r.getrandbits(48):012x}",
            "origin_decision_id": origin,
            "pep_id": "demo-app" if r.random() < 0.8 else "ops-app",
            "subject_id": subject,
            "session_id": session,
            "resource_type": rtype,
            "resource_id": rid,
            "action": action,
            "sensitivity": sensitivity,
            "decision": decision,
            "reasons": list(reasons),
            "policy_result": policy_result,
            "release_no": 1,
            "applicable_policies": [] if cache_hit else list(policies),
            "matched_policies": fact_matched,
            "risk_score": score,
            "risk_level": level,
            "risk_rules": list(rules),
            "latency_ms": latency,
            "cache_hit": cache_hit,
        }
        detail = {
            "request": {
                "subject": subject,
                "resource": {"type": rtype, "id": rid},
                "action": action,
                "context": {
                    "ip_network": "198.51.100.0/24" if r.random() < 0.7 else "203.0.113.0/24",
                    "session_id": session,
                    "acr": (acr := "mfa" if decision != "STEP_UP" and r.random() < 0.3 else "pwd"),
                    "auth_time": (at - timedelta(minutes=5)).isoformat(),
                    "channel": "web",
                },
            },
            "combining": None
            if cache_hit
            else {
                "result": policy_result,
                "tier": "GUARDRAIL" if reasons[0] == "GUARDRAIL_DENY" else "STANDARD",
                "matched": fact_matched,
            },
            "matrix": {
                "policy_result": policy_result,
                "risk_level": level,
                "projected_level": None,
                "risk_available": score is not None,
                "sensitivity": sensitivity,
                "acr": acr,
                "auth_age_seconds": 300,
                "step_up_possible": True,
            },
            "attributes_used": {"subject.id": subject, "resource.sensitivity": sensitivity},
            "policies": [
                {
                    "policy": f"{p.lower()}-synthetic@1",
                    "tier": "GUARDRAIL" if p.startswith("G") else "STANDARD",
                    "outcome": "PERMIT" if i == 0 and policy_result == "PERMIT" else "NOT_APPLICABLE",
                    "truth": "TRUE" if i == 0 else "FALSE",
                    "error": None,
                    "leaves": [
                        {
                            "expr": "resource.sensitivity eq " + sensitivity,
                            "truth": "TRUE",
                            "values": {"resource.sensitivity": sensitivity},
                        }
                    ],
                }
                for i, p in enumerate(policies)
            ],
            "risk": {
                "available": score is not None,
                "score": score,
                "level": level,
                "rules": [{"rule": x, "points": 10, "reason": f"{x} fired (synthetic)"} for x in rules],
            },
            "cache": "hit" if cache_hit else "not cacheable",
        }
        return {"fact": fact, "detail": detail}

    def chunks(
        self, writer_id: uuid.UUID, size: int = 20_000
    ) -> Iterator[tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]]:
        """Fact and detail tuples in COPY column order, chained, ``size`` rows at a time."""
        prev = GENESIS
        facts: list[tuple[Any, ...]] = []
        details: list[tuple[Any, ...]] = []
        for seq, (at, spike) in enumerate(self.times(), start=1):
            row = self.record(at, spike)
            fact = row["fact"] | {"writer_id": writer_id, "seq": seq, "prev_hash": prev}
            fact["record_hash"] = prev = link(prev, fact, row["detail"])
            facts.append(tuple(fact[c] for c in FACT_COLUMNS))
            details.append((fact["decision_id"], at, json.dumps(row["detail"])))
            if len(facts) == size:
                yield facts, details
                facts, details = [], []
        if facts:
            yield facts, details


async def seed(engine: AsyncEngine, *, rows: int, end: datetime, days: int, seed_value: int) -> Loaded:
    """Create the months, COPY the rows as one writer, mark it stopped. Runs as the owner."""
    gen = Generator(rows=rows, end=end, days=days, seed=seed_value)
    writer_id = uuid.uuid7()
    month = date(gen.start.year, gen.start.month, 1)
    async with engine.begin() as conn:
        while month <= end.date():
            await create_month(conn, month)
            month = date(month.year + month.month // 12, month.month % 12 + 1, 1)
        await conn.execute(
            audit_writers.insert().values(writer_id=writer_id, started_at=gen.start, host="synthetic")
        )
    written = 0
    async with engine.connect() as conn:
        raw = (await conn.get_raw_connection()).driver_connection
        if raw is None:
            raise RuntimeError("no asyncpg connection behind the engine")
        for facts, details in gen.chunks(writer_id):
            await raw.copy_records_to_table("decision_audit", records=facts, columns=FACT_COLUMNS)
            await raw.copy_records_to_table(
                "decision_audit_detail", records=details, columns=["decision_id", "decided_at", "detail"]
            )
            written += len(facts)
    async with engine.begin() as conn:
        await conn.execute(
            audit_writers.update()
            .where(audit_writers.c.writer_id == writer_id)
            .values(stopped_at=end, last_seq=written)
        )
        await conn.exec_driver_sql("ANALYZE decision_audit")
        await conn.exec_driver_sql("ANALYZE decision_audit_detail")
    return Loaded(written, writer_id, gen.start, end)
