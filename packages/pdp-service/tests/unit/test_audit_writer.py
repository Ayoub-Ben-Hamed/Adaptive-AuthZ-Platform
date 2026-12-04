"""The audit writer without a database: batching, the hash chain, retries that keep their seals, waited
writes, the full-queue fallback, replacement before a batch, shutdown (plan A4, A5)."""

import asyncio
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from decimal import Decimal

import pytest

from authz_pdp.adapters.postgres.audit import AuditWriter, Row, WriterInfo
from authz_pdp.adapters.postgres.tables import decision_audit
from authz_pdp.audit.chain import GENESIS, HASHED_FACT_COLUMNS, canonical, link
from authz_pdp.audit.record import AuditRecord

NOW = datetime(2026, 12, 4, 9, 0, tzinfo=UTC)


def record(decision: str = "ALLOW", resource: str = "fin-042", **changes: object) -> AuditRecord:
    values: dict[str, object] = {
        "decision_id": uuid.uuid7(),
        "decided_at": NOW,
        "correlation_id": "req-1",
        "pep_id": "demo-app",
        "subject_id": "alice",
        "session_id": "s-1",
        "resource_type": "document",
        "resource_id": resource,
        "action": "read",
        "decision": decision,
        "reasons": ("POLICY_PERMIT",) if decision == "ALLOW" else ("POLICY_DENY",),
        "policy_result": "PERMIT" if decision == "ALLOW" else "DENY",
        "latency_ms": Decimal("1.50"),
        "detail": {"note": "x"},
    }
    return AuditRecord(**(values | changes))  # type: ignore[arg-type]


class Sink:
    """Stores rows; ``fail`` makes the next writes raise like a database outage."""

    def __init__(self) -> None:
        self.rows: list[Row] = []
        self.fail = 0
        self.attempts: list[list[int]] = []
        self.writers: list[WriterInfo] = []
        self.closed: list[tuple[uuid.UUID, int]] = []
        self.down = False

    async def write(self, rows: Sequence[Row], writer: WriterInfo | None) -> None:
        self.attempts.append([r.fact["seq"] for r in rows])
        if self.down or self.fail:
            self.fail = max(self.fail - 1, 0)
            raise ConnectionError("audit database unreachable")
        if writer is not None:
            self.writers.append(writer)
        known = {r.fact["decision_id"] for r in self.rows}
        self.rows.extend(r for r in rows if r.fact["decision_id"] not in known)  # ON CONFLICT DO NOTHING

    async def close(self, writer_id: uuid.UUID, stopped_at: datetime, last_seq: int) -> None:
        self.closed.append((writer_id, last_seq))


def assert_chain(rows: list[Row]) -> None:
    """Sequence 1..n without gaps, each hash linking to the previous one."""
    prev = GENESIS
    for i, row in enumerate(sorted(rows, key=lambda r: r.fact["seq"]), start=1):
        assert row.fact["seq"] == i
        assert row.fact["prev_hash"] == prev
        assert row.fact["record_hash"] == link(prev, row.fact, row.detail)
        prev = row.fact["record_hash"]


async def started(sink: Sink, **kwargs: object) -> tuple[AuditWriter, asyncio.Task[None]]:
    writer = AuditWriter(sink, clock=lambda: NOW, backoff=(0.01, 0.02), **kwargs)  # type: ignore[arg-type]
    return writer, asyncio.create_task(writer.run())


async def settle(writer: AuditWriter) -> None:
    for _ in range(200):
        if not writer.pending:
            return
        await asyncio.sleep(0.005)
    raise AssertionError(f"{writer.pending} records still pending")


async def test_queued_records_are_chained_without_gaps() -> None:
    sink = Sink()
    writer, task = await started(sink)
    for _ in range(5):
        assert writer.submit(record(), wait=False).future is None
    await settle(writer)
    await writer.stop(task)
    assert_chain(sink.rows)
    assert writer.head.seq == 5
    assert len(sink.writers) == 1  # the writer row goes with the first batch only
    assert sink.closed == [(writer.writer_id, 5)]


async def test_s_6_06_a_failed_batch_is_retried_with_the_same_sequence_numbers() -> None:
    sink = Sink()
    sink.fail = 2
    writer, task = await started(sink)
    for _ in range(3):
        writer.submit(record(), wait=False)
    await settle(writer)
    await writer.stop(task)
    assert sink.attempts == [[1, 2, 3], [1, 2, 3], [1, 2, 3]]
    assert writer.stats.failed_batches == 2
    assert_chain(sink.rows)


async def test_a_waited_record_learns_the_outcome_and_failures_do_not_break_the_chain() -> None:
    sink = Sink()
    writer, task = await started(sink)
    await writer.submit(record(resource="fin-900"), wait=True).future  # type: ignore[misc]
    sink.fail = 1
    queued = writer.submit(record(), wait=False)
    waited = writer.submit(record(resource="fin-900"), wait=True)
    assert queued.future is None
    assert waited.future is not None
    with pytest.raises(ConnectionError):
        await waited.future
    await settle(writer)
    await writer.stop(task)
    # The waited record failed and is gone (its caller denies); the queued one was retried as seq 2.
    assert [r.fact["resource_id"] for r in sink.rows] == ["fin-900", "fin-042"]
    assert_chain(sink.rows)
    assert writer.stats.failed_waits == 1


async def test_s_6_08_a_full_queue_hands_back_a_waited_write() -> None:
    sink = Sink()
    sink.down = True
    writer = AuditWriter(sink, clock=lambda: NOW, queue_size=2)
    assert [writer.submit(record(), wait=False).future is None for _ in range(2)] == [True, True]
    fallback = writer.submit(record(), wait=False)
    assert fallback.future is not None
    assert writer.stats.sync_fallbacks == 1
    fallback.future.cancel()


async def test_denials_get_extra_room_then_are_counted_as_lost() -> None:
    writer = AuditWriter(Sink(), clock=lambda: NOW, queue_size=1)
    results = [writer.submit(record("DENY"), wait=False) for _ in range(3)]
    assert [r.future for r in results] == [None, None, None]
    assert (writer.pending, writer.stats.lost) == (2, 1)


async def test_a_record_not_yet_in_a_batch_can_be_replaced() -> None:
    sink = Sink()
    writer = AuditWriter(sink, clock=lambda: NOW)
    sub = writer.submit(record(), wait=False)
    assert writer.replace(sub, record("DENY", resource="replaced"))
    task = asyncio.create_task(writer.run())
    await settle(writer)
    assert not writer.replace(sub, record())  # done: too late
    await writer.stop(task)
    assert [r.fact["resource_id"] for r in sink.rows] == ["replaced"]


async def test_shutdown_with_the_store_down_counts_the_loss_and_leaves_the_writer_open() -> None:
    sink = Sink()
    sink.down = True
    writer, task = await started(sink)
    writer.submit(record(), wait=False)
    await writer.stop(task, drain_seconds=0.05)
    assert writer.stats.lost == 1
    assert sink.closed == []  # no clean-shutdown mark: verify reports this writer as possibly truncated


async def test_an_unhashable_record_is_lost_loudly_and_the_writer_goes_on() -> None:
    sink = Sink()
    writer, task = await started(sink)
    writer.submit(record(detail={"bad": 0.1}), wait=False)
    writer.submit(record(), wait=False)
    await settle(writer)
    await writer.stop(task)
    assert writer.stats.lost == 1
    assert_chain(sink.rows)


def test_every_stored_fact_column_is_hashed() -> None:
    stored = {c.name for c in decision_audit.columns} - {"prev_hash", "record_hash"}
    assert set(HASHED_FACT_COLUMNS) == stored


def test_canonical_form_is_stable_across_time_zones_and_refuses_floats() -> None:
    fact = record().fact() | {"writer_id": uuid.uuid7(), "seq": 1}
    paris = fact | {"decided_at": NOW.astimezone(datetime.now().astimezone().tzinfo)}
    assert canonical(fact, {"b": 1, "a": "2"}) == canonical(paris, {"a": "2", "b": 1})
    with pytest.raises(TypeError):
        canonical(fact, {"x": 1.5})
