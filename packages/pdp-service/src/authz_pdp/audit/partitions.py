"""Monthly partitions (plan A7): created ahead by the PDP, dropped by retention as the owner.

Retention is the only way audit rows leave the database. It drops whole months (no row DELETE, no
trigger fires, no vacuum debt) and first records, per writer, the last sequence number and hash of the
dropped range in ``audit_chain_anchors``, so ``audit verify`` can continue the chain from there.
"""

import asyncio
import re
from dataclasses import dataclass
from datetime import date, datetime

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

log = structlog.get_logger(__name__)

PARENTS = ("decision_audit", "decision_audit_detail")
_MONTHLY = re.compile(r"^decision_audit_y(\d{4})m(\d{2})$")


def month_index(day: date) -> int:
    """Months since year 0, so month arithmetic is integer arithmetic."""
    return day.year * 12 + day.month - 1


@dataclass(frozen=True, slots=True)
class Partition:
    """One monthly fact partition and its detail twin."""

    name: str
    month: date

    @property
    def detail(self) -> str:
        """The detail table's partition for the same month."""
        return self.name.replace("decision_audit_", "decision_audit_detail_", 1)


async def ensure_partitions(engine: AsyncEngine, months_ahead: int = 3) -> int:
    """Create missing partitions for this month and ``months_ahead`` more; returns how many were made.
    Runs as the runtime role through the SECURITY DEFINER function, the only DDL it may cause."""
    async with engine.begin() as conn:
        created = await conn.scalar(text("SELECT authz_create_audit_partitions(:n)"), {"n": months_ahead})
    return int(created or 0)


async def create_month(conn: AsyncConnection, month: date) -> None:
    """Owner only: the partitions of a past month (seeders and tests that write history). The runtime
    function creates the current month and the next ones only."""
    first = month.replace(day=1)
    following = date(first.year + first.month // 12, first.month % 12 + 1, 1)
    for parent in PARENTS:
        name = f"{parent}_y{first:%Y}m{first:%m}"
        exists = await conn.scalar(text("SELECT to_regclass(:n) IS NOT NULL"), {"n": name})
        if not exists:
            await conn.execute(
                text(
                    f"CREATE TABLE {name} PARTITION OF {parent} "
                    f"FOR VALUES FROM ('{first} 00:00:00+00') TO ('{following} 00:00:00+00')"
                )
            )


async def default_rows(engine: AsyncEngine) -> int:
    """Rows in the default partition: should be 0 (a row there means a month had no partition)."""
    async with engine.connect() as conn:
        return int(await conn.scalar(text("SELECT count(*) FROM decision_audit_default")) or 0)


async def maintain(engine: AsyncEngine, *, every_seconds: float = 86_400, months_ahead: int = 3) -> None:
    """Background task: create partitions ahead now and then daily; failures are logged, never raised
    (a missing partition sends rows to the default one, it does not deny decisions)."""
    while True:
        try:
            created = await ensure_partitions(engine, months_ahead)
            if created:
                log.info("audit_partitions_created", created=created)
            if rows := await default_rows(engine):
                log.error("audit_default_partition_used", rows=rows)
        except Exception as exc:  # noqa: BLE001 (the background task must survive; the next run retries)
            log.error("audit_partition_maintenance_failed", error=type(exc).__name__)
        await asyncio.sleep(every_seconds)


async def monthly_partitions(conn: AsyncConnection) -> list[Partition]:
    """Attached monthly fact partitions, oldest first."""
    names = (
        await conn.execute(
            text(
                "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
                "WHERE i.inhparent = 'decision_audit'::regclass"
            )
        )
    ).scalars()
    found = [
        Partition(name, date(int(m.group(1)), int(m.group(2)), 1))
        for name in names
        if (m := _MONTHLY.match(name))
    ]
    return sorted(found, key=lambda p: p.month)


def expired(partitions: list[Partition], today: date, keep_months: int) -> list[Partition]:
    """Partitions entirely older than the ``keep_months`` most recent months (the current one counts)."""
    if keep_months < 1:
        raise ValueError("keep_months must be at least 1")
    oldest_kept = month_index(today) - (keep_months - 1)
    return [p for p in partitions if month_index(p.month) < oldest_kept]


@dataclass(frozen=True, slots=True)
class Dropped:
    """What retention removed from one month."""

    partition: str
    rows: int
    anchors: int


async def drop(conn: AsyncConnection, partition: Partition) -> Dropped:
    """Record the anchors of one month, then detach and drop it and its detail twin (owner only).
    Identifiers come from the catalog and are matched against the monthly pattern, never from input."""
    if not _MONTHLY.match(partition.name):
        raise ValueError(f"not a monthly audit partition: {partition.name}")
    anchors = await conn.execute(
        text(
            f"INSERT INTO audit_chain_anchors (writer_id, partition_name, last_seq, last_hash, rows) "  # noqa: S608
            f"SELECT DISTINCT ON (writer_id) writer_id, :name, seq, record_hash, "
            f"count(*) OVER (PARTITION BY writer_id) FROM {partition.name} ORDER BY writer_id, seq DESC"
        ),
        {"name": partition.name},
    )
    rows = int(await conn.scalar(text(f"SELECT count(*) FROM {partition.name}")) or 0)  # noqa: S608
    for parent, child in (("decision_audit", partition.name), ("decision_audit_detail", partition.detail)):
        await conn.execute(text(f"ALTER TABLE {parent} DETACH PARTITION {child}"))
        await conn.execute(text(f"DROP TABLE {child}"))
    return Dropped(partition.name, rows, anchors.rowcount)


async def retention(engine: AsyncEngine, *, today: datetime, keep_months: int, apply: bool) -> list[Dropped]:
    """List (``apply=False``) or drop the expired months, one transaction per month."""
    async with engine.connect() as conn:
        targets = expired(await monthly_partitions(conn), today.date(), keep_months)
    if not apply:
        return [Dropped(p.name, -1, 0) for p in targets]
    done = []
    for partition in targets:
        async with engine.begin() as conn:
            done.append(await drop(conn, partition))
        log.info("audit_partition_dropped", partition=partition.name, rows=done[-1].rows)
    return done
