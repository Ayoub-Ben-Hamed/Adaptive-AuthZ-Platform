"""Decision audit writer (plan A4, A5): one task writes every record, so one task owns the hash chain.

Callers ``submit`` a record and either wait for it (HIGH sensitivity, or the queue is full) or not.
Waited records are written in the next batch (group commit) and their callers learn the outcome; queued
records are retried until stored. Sealed rows (sequence number and hash assigned) are never re-sealed: a
failed batch keeps its seals and is retried first, so an insert whose outcome was unknown and is retried
lands on ``ON CONFLICT DO NOTHING`` with the same sequence number instead of forking the chain.
"""

import asyncio
import contextlib
import socket
import time
import uuid
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol

import structlog
from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.adapters.postgres.tables import audit_writers, decision_audit, decision_audit_detail
from authz_pdp.audit.chain import Head, link
from authz_pdp.audit.record import AuditRecord

log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class Row:
    """A sealed record: fact columns including the chain fields, and the detail."""

    fact: dict[str, Any]
    detail: dict[str, Any]


@dataclass(frozen=True, slots=True)
class WriterInfo:
    """The ``audit_writers`` row of this process, inserted with its first batch."""

    writer_id: uuid.UUID
    started_at: datetime
    host: str


class AuditSink(Protocol):
    """Where sealed rows go. ``write`` stores all rows of a batch or raises."""

    async def write(self, rows: Sequence[Row], writer: WriterInfo | None) -> None: ...

    async def close(self, writer_id: uuid.UUID, stopped_at: datetime, last_seq: int) -> None: ...


class PostgresAuditSink:
    """Fact and detail rows in one transaction; a repeated key is skipped (retry after an unknown outcome)."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def write(self, rows: Sequence[Row], writer: WriterInfo | None) -> None:
        """Insert the writer row (first batch only), then the facts and details."""
        async with self._engine.begin() as conn:
            if writer is not None:
                await conn.execute(
                    insert(audit_writers)
                    .values(writer_id=writer.writer_id, started_at=writer.started_at, host=writer.host)
                    .on_conflict_do_nothing()
                )
            await conn.execute(insert(decision_audit).on_conflict_do_nothing(), [r.fact for r in rows])
            await conn.execute(
                insert(decision_audit_detail).on_conflict_do_nothing(),
                [
                    {
                        "decision_id": r.fact["decision_id"],
                        "decided_at": r.fact["decided_at"],
                        "detail": r.detail,
                    }
                    for r in rows
                ],
            )

    async def close(self, writer_id: uuid.UUID, stopped_at: datetime, last_seq: int) -> None:
        """Mark a clean shutdown: no record of this writer is left in memory."""
        async with self._engine.begin() as conn:
            await conn.execute(
                update(audit_writers)
                .where(audit_writers.c.writer_id == writer_id)
                .values(stopped_at=stopped_at, last_seq=last_seq)
            )


class State(StrEnum):
    """Where a submission is: still replaceable, being written, or finished."""

    QUEUED = "queued"
    IN_FLIGHT = "in_flight"
    DONE = "done"


@dataclass(eq=False)
class Submission:
    """One record handed to the writer. ``future`` is set when the caller waits for the write."""

    record: AuditRecord
    future: asyncio.Future[None] | None = None
    state: State = State.QUEUED


@dataclass
class AuditStats:
    """Counters for readiness and the audit health view. ``lost`` should stay 0."""

    written: int = 0
    failed_batches: int = 0
    waited: int = 0
    sync_fallbacks: int = 0
    failed_waits: int = 0
    lost: int = 0
    last_error: str | None = None


class AuditWriter:
    """The single writer of this process. Run ``run()`` as a task; ``stop`` drains it."""

    def __init__(
        self,
        sink: AuditSink,
        *,
        clock: Callable[[], datetime],
        queue_size: int = 1000,
        batch_size: int = 100,
        backoff: tuple[float, float] = (0.1, 2.0),
        writer_id: uuid.UUID | None = None,
        observe: Callable[[int, float], None] | None = None,
    ) -> None:
        self._sink = sink
        self._observe = observe
        self._clock = clock
        self.queue_size = queue_size
        self._batch_size = batch_size
        self._backoff = backoff
        self.writer_id = writer_id or uuid.uuid7()
        self._info: WriterInfo | None = WriterInfo(self.writer_id, clock(), socket.gethostname())
        self._normal: deque[Submission] = deque()
        self._urgent: deque[Submission] = deque()
        self._stuck: list[tuple[Submission, Row]] = []
        self._head = Head()
        self._in_flight = 0
        self._wake = asyncio.Event()
        self._idle = asyncio.Event()
        self._idle.set()
        self._urgent_arrived = asyncio.Event()
        self.stats = AuditStats()

    @property
    def head(self) -> Head:
        """The last stored sequence number and hash of this writer."""
        return self._head

    @property
    def pending(self) -> int:
        """Records in memory: queued, waiting, or in a batch not yet confirmed."""
        return len(self._normal) + len(self._urgent) + len(self._stuck) + self._in_flight

    def fill(self) -> float:
        """Share of the queue in use (readiness reports DEGRADED above 0.8)."""
        return (len(self._normal) + len(self._stuck)) / self.queue_size

    def submit(self, record: AuditRecord, *, wait: bool) -> Submission:
        """Hand over a record. When the returned submission has a future, the caller must await it: either
        it asked to wait, or the queue was full and the record falls back to a waited write (plan A4).
        DENY records are accepted up to twice the queue size without waiting: denying is already the safe
        outcome, so only their storage is at stake; beyond that they are counted as lost."""
        sub = Submission(record)
        queued = len(self._normal) + len(self._stuck)
        limit = 2 * self.queue_size if record.decision == "DENY" else self.queue_size
        if not wait and queued < limit:
            self._normal.append(sub)
        elif not wait and record.decision == "DENY":
            self.stats.lost += 1
            sub.state = State.DONE
            log.error("audit_lost", decision_id=str(record.decision_id), reason="queue full twice over")
            return sub
        else:
            if not wait:
                self.stats.sync_fallbacks += 1
            self.stats.waited += 1
            sub.future = asyncio.get_running_loop().create_future()
            self._urgent.append(sub)
            self._urgent_arrived.set()
        self._idle.clear()
        self._wake.set()
        return sub

    def replace(self, sub: Submission, record: AuditRecord) -> bool:
        """Swap the record of a submission not yet taken into a batch (the decision changed before it was
        stored, e.g. the deadline fired). False if it is already being written or done."""
        if sub.state is not State.QUEUED:
            return False
        sub.record = record
        return True

    def _seal(self, sub: Submission, prev: Head) -> tuple[Row, Head] | None:
        fact = sub.record.fact() | {"writer_id": self.writer_id, "seq": prev.seq + 1, "prev_hash": prev.hash}
        try:
            digest = link(prev.hash, fact, sub.record.detail)
        except TypeError as exc:  # a bug in the record builder; never stop the writer for it
            self.stats.lost += 1
            log.error("audit_record_invalid", decision_id=str(sub.record.decision_id), error=str(exc))
            self._finish(sub, exc)
            return None
        return Row(fact | {"record_hash": digest}, sub.record.detail), Head(prev.seq + 1, digest)

    @staticmethod
    def _finish(sub: Submission, error: BaseException | None = None) -> None:
        sub.state = State.DONE
        if sub.future is not None and not sub.future.done():
            if error is None:
                sub.future.set_result(None)
            else:
                sub.future.set_exception(error)

    def _next_batch(self) -> tuple[list[tuple[Submission, Row]], int, Head]:
        """Stuck rows first (already sealed), then queued records, then waited ones last: if the batch
        fails, the waited ones are dropped from the end without breaking the chain of the rows kept."""
        batch = list(self._stuck)
        tail = batch[-1][1].fact if batch else None
        head = Head(tail["seq"], tail["record_hash"]) if tail else self._head
        room = max(self._batch_size - len(batch), 0)
        fresh = [self._normal.popleft() for _ in range(min(room, len(self._normal)))]
        for sub in fresh:
            sealed = self._seal(sub, head)
            if sealed is not None:
                sub.state = State.IN_FLIGHT
                batch.append((sub, sealed[0]))
                head = sealed[1]
        kept = len(batch)
        while self._urgent:
            sub = self._urgent.popleft()
            sealed = self._seal(sub, head)
            if sealed is not None:
                sub.state = State.IN_FLIGHT
                batch.append((sub, sealed[0]))
                head = sealed[1]
        self._urgent_arrived.clear()
        return batch, kept, head

    async def run(self) -> None:
        """Background task: write batches; on failure keep queued rows sealed and retry with backoff."""
        delay = self._backoff[0]
        while True:
            if not (self._normal or self._urgent or self._stuck):
                self._wake.clear()
                self._idle.set()
                await self._wake.wait()
                continue
            batch, kept, head = self._next_batch()
            if not batch:
                continue
            self._in_flight = len(batch)
            started = time.perf_counter()
            try:
                await self._sink.write([row for _, row in batch], self._info)
            except Exception as exc:  # noqa: BLE001 (store errors and bugs alike: rows stay, waiters learn it)
                self._in_flight = 0
                self.stats.failed_batches += 1
                self.stats.last_error = type(exc).__name__
                self._stuck = batch[:kept]
                for sub, _ in batch[kept:]:
                    self.stats.failed_waits += 1
                    self._finish(sub, exc)
                log.error("audit_batch_failed", records=len(batch), kept=kept, error=type(exc).__name__)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._urgent_arrived.wait(), delay)
                delay = min(delay * 2, self._backoff[1])
                continue
            self._in_flight = 0
            if self._observe is not None:
                self._observe(len(batch), time.perf_counter() - started)
            delay = self._backoff[0]
            self._info = None
            self._stuck = []
            self._head = head
            self.stats.written += len(batch)
            self.stats.last_error = None
            for sub, _ in batch:
                self._finish(sub)

    async def drained(self) -> None:
        """Wait until nothing is queued or being written (tests, shutdown)."""
        await self._idle.wait()

    async def stop(self, task: asyncio.Task[None], drain_seconds: float = 5.0) -> None:
        """Shutdown: let the task write what is in memory, then cancel it. Anything left is counted and
        logged as lost, and the writer row is marked stopped only if nothing was left."""
        if not task.done():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._idle.wait(), drain_seconds)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        left = self.pending
        if left:
            self.stats.lost += left
            log.error("audit_lost_at_shutdown", records=left, writer_id=str(self.writer_id))
            return
        if self._info is None:  # the writer row exists only after a first successful batch
            try:
                await self._sink.close(self.writer_id, self._clock(), self._head.seq)
            except Exception as exc:  # noqa: BLE001 (shutdown must finish; the open writer row reports it)
                log.warning("audit_writer_close_failed", error=type(exc).__name__)
