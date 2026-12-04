"""Chain walking and retention arithmetic without a database (plan A5, A7)."""

import uuid
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

import pytest

from authz_pdp.audit.chain import GENESIS, link
from authz_pdp.audit.partitions import Partition, expired
from authz_pdp.audit.record import AuditRecord
from authz_pdp.audit.verify import walk

WRITER = uuid.uuid7()


def chain(n: int, start: int = 1, prev: bytes = GENESIS) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    rows = []
    for seq in range(start, start + n):
        rec = AuditRecord(
            decision_id=uuid.uuid7(),
            decided_at=datetime(2026, 12, 4, 9, tzinfo=UTC),
            correlation_id="r",
            pep_id="demo-app",
            subject_id="alice",
            session_id="s-1",
            resource_type="document",
            resource_id=f"doc-{seq}",
            action="read",
            decision="ALLOW",
            reasons=("POLICY_PERMIT",),
            policy_result="PERMIT",
            latency_ms=Decimal("1.00"),
        )
        fact = rec.fact() | {"writer_id": WRITER, "seq": seq, "prev_hash": prev}
        fact["record_hash"] = link(prev, fact, rec.detail)
        prev = fact["record_hash"]
        rows.append((fact, rec.detail))
    return rows


def test_an_intact_chain_is_ok() -> None:
    report = walk(WRITER, None, chain(4))
    assert (report.ok, report.rows, report.first_seq, report.last_seq) == (True, 4, 1, 4)


def test_s_6_09_a_missing_record_is_a_gap() -> None:
    rows = chain(5)
    del rows[2]
    report = walk(WRITER, None, rows)
    assert report.gaps == [(3, 3)]
    assert report.broken == []  # seq 4 links to seq 3's hash, which is simply not there to compare


def test_s_6_10_an_edited_record_breaks_its_own_hash() -> None:
    rows = chain(3)
    rows[1][0]["decision"] = "DENY"
    report = walk(WRITER, None, rows)
    assert report.broken == [(2, "record_hash does not match the content")]


def test_a_reinserted_record_with_a_recomputed_hash_breaks_the_next_link() -> None:
    rows = chain(3)
    fact, detail = rows[1]
    fact["resource_id"] = "forged"
    fact["record_hash"] = link(fact["prev_hash"], fact, detail)  # the forger recomputes this one hash
    assert walk(WRITER, None, rows).broken == [(3, "prev_hash does not match the previous record")]


def test_the_chain_continues_from_a_retention_anchor() -> None:
    first = chain(3)
    rest = chain(2, start=4, prev=first[-1][0]["record_hash"])
    assert walk(WRITER, (3, first[-1][0]["record_hash"]), rest).ok
    assert not walk(WRITER, None, rest).ok  # without the anchor the start looks like a gap


@pytest.mark.parametrize(
    ("today", "keep", "dropped"),
    [
        (date(2026, 12, 4), 13, ["2025-10", "2025-11"]),  # keeps 2025-12 .. 2026-12
        (date(2026, 12, 4), 14, ["2025-10"]),
        (date(2026, 1, 31), 1, ["2025-10", "2025-11", "2025-12"]),
    ],
)
def test_retention_keeps_the_most_recent_months(today: date, keep: int, dropped: list[str]) -> None:
    months = [date(2025, 10, 1), date(2025, 11, 1), date(2025, 12, 1), date(2026, 1, 1)]
    parts = [Partition(f"decision_audit_y{m:%Y}m{m:%m}", m) for m in months]
    assert [f"{p.month:%Y-%m}" for p in expired(parts, today, keep)] == dropped
    assert parts[0].detail == "decision_audit_detail_y2025m10"


async def test_readiness_reports_a_filling_audit_queue_as_degraded() -> None:
    from typing import cast  # noqa: PLC0415

    from authz_pdp.adapters.postgres.audit import AuditWriter  # noqa: PLC0415
    from authz_pdp.main import _probes  # noqa: PLC0415
    from authz_pdp.settings import Settings  # noqa: PLC0415

    class Down:
        async def write(self, *_: object) -> None:
            raise ConnectionError

        async def close(self, *_: object) -> None:
            return None

    writer = AuditWriter(Down(), clock=lambda: datetime.now(UTC), queue_size=10)
    probe = _probes(
        cast(Any, None),
        cast(Any, None),
        cast(Any, None),
        Settings.model_fields["alembic_ini"].default,
        writer,
    )["audit"]
    assert await probe() is True
    for fact, _ in chain(9):
        writer.submit(
            AuditRecord(**{k: v for k, v in fact.items() if k in AuditRecord.__dataclass_fields__}),
            wait=False,
        )
    assert await probe() == "DEGRADED"
