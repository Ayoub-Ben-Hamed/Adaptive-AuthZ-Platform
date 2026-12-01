"""Decision audit writer (ADR-016): synchronous for HIGH sensitivity, a bounded queue for the rest."""

import asyncio
import contextlib
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.adapters.postgres.tables import decision_audit

log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """One decision, as stored in ``decision_audit``."""

    decision_id: UUID
    decided_at: datetime
    pep_id: str
    subject_id: str
    session_id: str
    resource_type: str
    resource_id: str
    action: str
    decision: str
    reasons: list[str]
    risk_score: int | None
    risk_level: str | None
    release_no: int | None
    cache_hit: bool
    latency_ms: float
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditStats:
    """Counters for the queued path; a drop or a failed batch is a lost record."""

    written: int = 0
    dropped: int = 0
    failed: int = 0


class AuditWriter:
    """``write_now`` raises if the row was not stored (the caller then denies); ``enqueue`` never blocks."""

    def __init__(self, engine: AsyncEngine, *, queue_size: int = 1000, batch_size: int = 100) -> None:
        self._engine = engine
        self._queue: asyncio.Queue[AuditRecord] = asyncio.Queue(maxsize=queue_size)
        self._batch_size = batch_size
        self.stats = AuditStats()

    async def write_now(self, record: AuditRecord) -> None:
        """Store before the response (HIGH sensitivity). Any error propagates."""
        async with self._engine.begin() as conn:
            await conn.execute(insert(decision_audit).values(asdict(record)))
        self.stats.written += 1

    def enqueue(self, record: AuditRecord) -> bool:
        """Queue for the background writer; False (and counted) if the queue is full."""
        try:
            self._queue.put_nowait(record)
        except asyncio.QueueFull:
            self.stats.dropped += 1
            log.warning("audit_dropped", decision_id=str(record.decision_id), dropped=self.stats.dropped)
            return False
        return True

    async def _write_batch(self, batch: list[AuditRecord]) -> None:
        try:
            async with self._engine.begin() as conn:
                await conn.execute(insert(decision_audit), [asdict(r) for r in batch])
            self.stats.written += len(batch)
        except Exception as exc:  # a failed batch is counted and logged; the loop keeps running
            self.stats.failed += len(batch)
            log.error("audit_batch_failed", records=len(batch), error=type(exc).__name__)

    async def flush(self) -> None:
        """Write everything queued now (shutdown and tests)."""
        while not self._queue.empty():
            batch = [self._queue.get_nowait() for _ in range(min(self._batch_size, self._queue.qsize()))]
            await self._write_batch(batch)

    async def run(self) -> None:
        """Background task: wait for one record, take whatever else is queued, write as one batch."""
        while True:
            batch = [await self._queue.get()]
            while len(batch) < self._batch_size and not self._queue.empty():
                batch.append(self._queue.get_nowait())
            await self._write_batch(batch)

    async def stop(self, task: asyncio.Task[None]) -> None:
        """Cancel the background task, then flush what is left."""
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        await self.flush()
