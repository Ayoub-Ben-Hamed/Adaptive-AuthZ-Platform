"""Audit rows on a real Postgres: the synchronous path, the queued path with the background task."""

import asyncio
import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.adapters.postgres.audit import AuditRecord, AuditWriter
from authz_pdp.adapters.postgres.tables import decision_audit


def record(decision: str = "ALLOW") -> AuditRecord:
    return AuditRecord(
        decision_id=uuid.uuid4(),
        decided_at=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
        pep_id="demo-app",
        subject_id="alice",
        session_id="s-1",
        resource_type="document",
        resource_id="fin-042",
        action="read",
        decision=decision,
        reasons=["POLICY_PERMIT"],
        risk_score=0,
        risk_level="LOW",
        release_no=1,
        cache_hit=False,
        latency_ms=1.25,
        detail={"policy": {"matched": ["p2-department-documents@1"]}},
    )


async def count(engine: AsyncEngine) -> int:
    async with engine.connect() as conn:
        return int((await conn.execute(select(func.count()).select_from(decision_audit))).scalar_one())


async def test_sync_write_stores_the_row(fresh_engine: AsyncEngine) -> None:
    writer = AuditWriter(fresh_engine)
    row = record("STEP_UP")
    await writer.write_now(row)
    async with fresh_engine.connect() as conn:
        stored = (await conn.execute(select(decision_audit))).mappings().one()
    assert (stored["decision_id"], stored["decision"], stored["reasons"]) == (
        row.decision_id,
        "STEP_UP",
        ["POLICY_PERMIT"],
    )
    assert stored["detail"] == {"policy": {"matched": ["p2-department-documents@1"]}}


async def test_the_background_task_writes_queued_rows_in_batches(fresh_engine: AsyncEngine) -> None:
    writer = AuditWriter(fresh_engine, batch_size=10)
    task = asyncio.create_task(writer.run())
    for _ in range(25):
        writer.enqueue(record())
    for _ in range(100):
        if await count(fresh_engine) == 25:
            break
        await asyncio.sleep(0.02)
    await writer.stop(task)
    assert await count(fresh_engine) == 25
    assert writer.stats.written == 25


async def test_stop_flushes_what_is_left(fresh_engine: AsyncEngine) -> None:
    writer = AuditWriter(fresh_engine)
    task = asyncio.create_task(asyncio.sleep(3600))  # stands in for a task that never got to run
    for _ in range(3):
        writer.enqueue(record())
    await writer.stop(task)
    assert await count(fresh_engine) == 3
