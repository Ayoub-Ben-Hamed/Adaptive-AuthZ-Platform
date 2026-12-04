"""Load ``tests/fixtures/audit-dataset.json`` through the real writer (so every row is chained)."""

import asyncio
import json
import uuid
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.adapters.postgres.audit import AuditWriter, PostgresAuditSink
from authz_pdp.audit.partitions import create_month
from authz_pdp.audit.record import AuditRecord

FIXTURES = Path(__file__).resolve().parents[4] / "tests" / "fixtures"
DATASET = json.loads((FIXTURES / "audit-dataset.json").read_text(encoding="utf-8"))
EXPECTED: dict[str, Any] = json.loads((FIXTURES / "audit-expected.json").read_text(encoding="utf-8"))


def at(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(UTC)


def records(dataset: dict[str, Any] = DATASET, *, pep_suffix: str = "") -> list[AuditRecord]:
    """Expand the groups into records, in time order (the order a real PDP would write them)."""
    out = []
    for group in dataset["groups"]:
        g = dataset["defaults"] | group
        for n in range(g["count"]):
            decided_at = at(g["start"]) + timedelta(seconds=n * g.get("every_seconds", 60))
            context: dict[str, Any] = {"ticket_id": g.get("ticket_id")}
            out.append(
                AuditRecord(
                    decision_id=uuid.uuid7(),
                    decided_at=decided_at,
                    correlation_id=f"{g['id']}-{n}",
                    pep_id=g["pep_id"] + pep_suffix,
                    subject_id=g["subject_id"],
                    session_id=g["session_id"],
                    resource_type=g["resource_type"],
                    resource_id=g["resource_id"],
                    action=g["action"],
                    decision=g["decision"],
                    reasons=tuple(g["reasons"]),
                    policy_result=g["policy_result"],
                    latency_ms=Decimal(g["latency_ms"]),
                    cache_hit=g["cache_hit"],
                    sensitivity=g.get("sensitivity"),
                    release_no=1,
                    applicable_policies=tuple(g["applicable_policies"]),
                    matched_policies=tuple(g["matched_policies"]),
                    risk_score=g["risk_score"],
                    risk_level=g["risk_level"],
                    risk_rules=tuple(g["risk_rules"]),
                    detail={"group": g["id"], "request": {"context": context}},
                )
            )
    return sorted(out, key=lambda r: r.decided_at)


async def load(owner: AsyncEngine, runtime: AsyncEngine, rows: list[AuditRecord]) -> AuditWriter:
    """Create the months the rows need (owner), then write them as the PDP does (runtime role)."""
    months = {date(r.decided_at.year, r.decided_at.month, 1) for r in rows}
    async with owner.begin() as conn:
        for month in months:
            await create_month(conn, month)
    writer = AuditWriter(PostgresAuditSink(runtime), clock=lambda: datetime.now(UTC))
    task = asyncio.create_task(writer.run())
    for r in rows:
        writer.submit(r, wait=False)
    await writer.stop(task)
    assert writer.pending == 0
    return writer
