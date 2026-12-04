"""Walk every writer's chain (plan A5): sequence gaps are lost records, broken links are edited, inserted or
deleted rows, and a writer that never marked a clean stop may have lost records still in its memory.

Rows are streamed in sequence order per writer, so memory stays flat on a million rows. The hash is
rebuilt from the values Postgres returns, through the same canonical form the writer used.
"""

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.adapters.postgres.tables import (
    audit_chain_anchors,
    audit_writers,
    decision_audit,
    decision_audit_detail,
)
from authz_pdp.audit.chain import GENESIS, link


@dataclass
class WriterReport:
    """One writer's chain."""

    writer_id: uuid.UUID
    rows: int = 0
    first_seq: int | None = None
    last_seq: int | None = None
    gaps: list[tuple[int, int]] = field(default_factory=list)
    """Missing sequence ranges, inclusive."""
    broken: list[tuple[int, str]] = field(default_factory=list)
    """(seq, what): ``prev_hash`` not the previous record's hash, or ``record_hash`` not reproducible."""
    stopped_cleanly: bool | None = None
    """None for the writer that is running now (its tail is still in memory)."""
    tail_lost: int = 0
    """Records the writer counted at its clean stop that are not stored."""

    @property
    def ok(self) -> bool:
        """No gap, no broken link, no unexplained tail."""
        return not self.gaps and not self.broken and self.tail_lost == 0 and self.stopped_cleanly is not False


@dataclass
class VerifyReport:
    """All writers; ``ok`` only if every chain is intact."""

    writers: list[WriterReport]

    @property
    def ok(self) -> bool:
        """Every writer's chain is intact."""
        return all(w.ok for w in self.writers)


class ChainWalker:
    """Feed one writer's rows in sequence order; collects gaps and broken links."""

    def __init__(self, writer_id: uuid.UUID, anchor: tuple[int, bytes] | None) -> None:
        self.report = WriterReport(writer_id)
        self._expected_seq, self._prev = (anchor[0] + 1, anchor[1]) if anchor else (1, GENESIS)

    def feed(self, fact: dict[str, Any], detail: dict[str, Any]) -> None:
        """Check one row against the previous one."""
        r, seq = self.report, int(fact["seq"])
        r.rows += 1
        r.first_seq = seq if r.first_seq is None else r.first_seq
        r.last_seq = seq
        if seq > self._expected_seq:
            r.gaps.append((self._expected_seq, seq - 1))
        elif seq < self._expected_seq:
            r.broken.append((seq, "duplicate sequence number"))
        if seq == self._expected_seq and fact["prev_hash"] != self._prev:
            r.broken.append((seq, "prev_hash does not match the previous record"))
        if link(fact["prev_hash"], fact, detail) != fact["record_hash"]:
            r.broken.append((seq, "record_hash does not match the content"))
        self._expected_seq, self._prev = seq + 1, fact["record_hash"]


def walk(
    writer_id: uuid.UUID,
    anchor: tuple[int, bytes] | None,
    rows: Iterable[tuple[dict[str, Any], dict[str, Any]]],
) -> WriterReport:
    """Pure form of the walk, for tests."""
    walker = ChainWalker(writer_id, anchor)
    for fact, detail in rows:
        walker.feed(fact, detail)
    return walker.report


async def verify(engine: AsyncEngine, *, running: uuid.UUID | None = None) -> VerifyReport:
    """Verify every writer found in the audit. ``running`` is this process's writer, whose tail is
    legitimately still queued."""
    async with engine.connect() as conn:
        writer_ids = list(
            (await conn.execute(text("SELECT DISTINCT writer_id FROM decision_audit ORDER BY 1"))).scalars()
        )
        anchors = {
            row.writer_id: (row.last_seq, row.last_hash)
            for row in (
                await conn.execute(
                    select(
                        audit_chain_anchors.c.writer_id,
                        audit_chain_anchors.c.last_seq,
                        audit_chain_anchors.c.last_hash,
                    )
                    .ext(distinct_on(audit_chain_anchors.c.writer_id))
                    .order_by(audit_chain_anchors.c.writer_id, audit_chain_anchors.c.last_seq.desc())
                )
            )
        }
        writers = {row.writer_id: row for row in await conn.execute(select(audit_writers))}
        reports = []
        for writer_id in writer_ids:
            walker = ChainWalker(writer_id, anchors.get(writer_id))
            query = (
                select(decision_audit, decision_audit_detail.c.detail)
                .join(
                    decision_audit_detail,
                    (decision_audit_detail.c.decision_id == decision_audit.c.decision_id)
                    & (decision_audit_detail.c.decided_at == decision_audit.c.decided_at),
                )
                .where(decision_audit.c.writer_id == writer_id)
                .order_by(decision_audit.c.seq)
            )
            async for row in await conn.stream(query.execution_options(yield_per=2000)):
                mapping = dict(row._mapping)
                walker.feed(mapping, mapping.pop("detail"))
            report = walker.report
            info = writers.get(writer_id)
            if writer_id != running:
                report.stopped_cleanly = info is not None and info.stopped_at is not None
                if info is not None and info.last_seq is not None and report.last_seq is not None:
                    report.tail_lost = max(info.last_seq - report.last_seq, 0)
            reports.append(report)
    return VerifyReport(reports)
