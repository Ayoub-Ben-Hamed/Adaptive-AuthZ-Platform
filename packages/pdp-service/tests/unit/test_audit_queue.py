"""The queued audit path never blocks: a full queue drops and counts (no database needed)."""

import uuid
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import create_async_engine

from authz_pdp.adapters.postgres.audit import AuditRecord, AuditWriter


def record() -> AuditRecord:
    return AuditRecord(
        decision_id=uuid.uuid4(),
        decided_at=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
        pep_id="demo-app",
        subject_id="alice",
        session_id="s-1",
        resource_type="document",
        resource_id="fin-042",
        action="read",
        decision="ALLOW",
        reasons=["POLICY_PERMIT"],
        risk_score=0,
        risk_level="LOW",
        release_no=1,
        cache_hit=False,
        latency_ms=1.5,
    )


async def test_a_full_queue_drops_and_counts() -> None:
    writer = AuditWriter(create_async_engine("postgresql+asyncpg://u:p@127.0.0.1:1/none"), queue_size=2)
    assert [writer.enqueue(record()) for _ in range(3)] == [True, True, False]
    assert writer.stats.dropped == 1


async def test_a_failed_batch_is_counted_not_raised() -> None:
    writer = AuditWriter(create_async_engine("postgresql+asyncpg://u:p@127.0.0.1:1/none"))
    writer.enqueue(record())
    await writer.flush()  # the database is unreachable
    assert (writer.stats.failed, writer.stats.written) == (1, 0)
