"""The audit store on real Postgres: append-only for the runtime role and for the owner, monthly partitions
with a default, the writer end to end, and the hash chain surviving the round trip through JSONB."""

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from authz_pdp.adapters.postgres.audit import AuditWriter, PostgresAuditSink
from authz_pdp.adapters.postgres.roles import RoleError, ensure_runtime_login
from authz_pdp.adapters.postgres.tables import audit_writers, decision_audit, decision_audit_detail
from authz_pdp.audit.chain import GENESIS, link
from authz_pdp.audit.record import AuditRecord

from .conftest import as_app


def record(decided_at: datetime, **changes: object) -> AuditRecord:
    values: dict[str, object] = {
        "decision_id": uuid.uuid7(),
        "decided_at": decided_at,
        "correlation_id": "req-1",
        "pep_id": "demo-app",
        "subject_id": "alice",
        "session_id": "s-1",
        "resource_type": "expense",
        "resource_id": "exp-1002",
        "action": "approve",
        "decision": "STEP_UP",
        "reasons": ("POLICY_PERMIT", "POLICY_REQUIRES_STEP_UP"),
        "policy_result": "PERMIT",
        "latency_ms": Decimal("7.40"),
        "sensitivity": "HIGH",
        "release_no": 1,
        "applicable_policies": ("P6", "G4"),
        "matched_policies": ("P6",),
        "risk_score": 0,
        "risk_level": "LOW",
        "detail": {
            "attributes_used": {"resource.amount": "7200.00", "subject.id": "bob"},
            "risk": {"rules": [{"rule": "R1", "points": 0, "reason": "0 failures, été"}]},
            "nested": {"z": [1, {"b": None, "a": True}], "big": 12345678901234},
        },
    }
    return AuditRecord(**(values | changes))  # type: ignore[arg-type]


@pytest.fixture
async def runtime(fresh_engine: AsyncEngine, app_role: str) -> AsyncIterator[AsyncEngine]:
    """The runtime role on this test's own database."""
    db = create_async_engine(as_app(fresh_engine.url.render_as_string(hide_password=False)))
    yield db
    await db.dispose()


async def write(engine: AsyncEngine, *records: AuditRecord) -> AuditWriter:
    writer = AuditWriter(PostgresAuditSink(engine), clock=lambda: datetime.now(UTC))
    task = asyncio.create_task(writer.run())
    for r in records:
        writer.submit(r, wait=False)
    await writer.stop(task)
    assert writer.pending == 0
    return writer


async def test_writer_stores_a_chain_that_verifies_after_the_jsonb_round_trip(runtime: AsyncEngine) -> None:
    now = datetime.now(UTC)
    writer = await write(runtime, *(record(now) for _ in range(3)))
    async with runtime.connect() as conn:
        rows = (
            await conn.execute(
                select(decision_audit, decision_audit_detail.c.detail)
                .join(
                    decision_audit_detail, decision_audit_detail.c.decision_id == decision_audit.c.decision_id
                )
                .order_by(decision_audit.c.seq)
            )
        ).mappings()
        prev = GENESIS
        for row in rows:
            fact = dict(row)
            assert row["prev_hash"] == prev
            assert link(prev, fact, row["detail"]) == row["record_hash"]  # rebuilt from what Postgres returns
            prev = row["record_hash"]
        stopped = (
            await conn.execute(select(audit_writers).where(audit_writers.c.writer_id == writer.writer_id))
        ).one()
    assert (stopped.last_seq, stopped.stopped_at is not None) == (3, True)


async def test_a_retried_record_is_stored_once(runtime: AsyncEngine) -> None:
    r = record(datetime.now(UTC))
    await write(runtime, r)
    await write(runtime, r)  # a second writer, same key: ON CONFLICT DO NOTHING
    async with runtime.connect() as conn:
        count = await conn.scalar(
            text("SELECT count(*) FROM decision_audit WHERE decision_id = :d"), {"d": r.decision_id}
        )
    assert count == 1


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE decision_audit SET decision = 'ALLOW'",
        "DELETE FROM decision_audit",
        "TRUNCATE decision_audit",
        "UPDATE decision_audit_detail SET detail = '{}'",
        "DELETE FROM decision_audit_detail",
        "INSERT INTO decision_audit_default SELECT * FROM decision_audit",
        "UPDATE policies SET definition = '{}'",
        "DELETE FROM policies",
        "UPDATE subjects SET clearance = 'HIGH'",
        "DELETE FROM audit_chain_anchors",
        "UPDATE audit_writers SET host = 'x'",
        "CREATE TABLE decision_audit_y2000m01 PARTITION OF decision_audit "
        "FOR VALUES FROM ('2000-01-01') TO ('2000-02-01')",
    ],
)
async def test_s_6_03_the_runtime_role_cannot_change_history(runtime: AsyncEngine, statement: str) -> None:
    await write(runtime, record(datetime.now(UTC)))
    async with runtime.connect() as conn:
        with pytest.raises(DBAPIError, match=r"permission denied|must be owner"):
            await conn.execute(text(statement))


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE decision_audit SET decision = 'ALLOW'",
        "DELETE FROM decision_audit",
        "TRUNCATE decision_audit",
        "UPDATE decision_audit_detail SET detail = '{}'",
        "TRUNCATE decision_audit_m4",  # empty table: only the statement trigger can fire
    ],
)
async def test_s_6_04_triggers_refuse_the_owner_too(fresh_engine: AsyncEngine, statement: str) -> None:
    await write(fresh_engine, record(datetime.now(UTC)))
    async with fresh_engine.connect() as conn:
        with pytest.raises(DBAPIError, match="append-only"):
            await conn.execute(text(statement))


async def test_monthly_partitions_ahead_and_a_default(runtime: AsyncEngine) -> None:
    async with runtime.begin() as conn:
        created = await conn.scalar(text("SELECT authz_create_audit_partitions(3)"))
        names = set(
            (
                await conn.execute(
                    text(
                        "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
                        "WHERE i.inhparent = 'decision_audit'::regclass"
                    )
                )
            ).scalars()
        )
    assert created == 0  # the migration already made them; the function is idempotent
    month = datetime.now(UTC)
    assert f"decision_audit_y{month:%Y}m{month:%m}" in names
    assert "decision_audit_default" in names
    assert len(names) == 5  # this month, three ahead, default


async def test_s_6_14_a_month_without_partition_lands_in_default(runtime: AsyncEngine) -> None:
    old = record(datetime(2020, 1, 15, tzinfo=UTC))
    await write(runtime, old)
    async with runtime.connect() as conn:
        where = await conn.scalar(
            text("SELECT tableoid::regclass::text FROM decision_audit WHERE decision_id = :d"),
            {"d": old.decision_id},
        )
    assert where == "decision_audit_default"


async def test_db_user_refuses_the_owner_as_runtime_user(migrated: str) -> None:
    with pytest.raises(RoleError, match="names the owner"):
        await ensure_runtime_login(migrated, migrated)


async def test_s_6_15_retention_drops_old_months_and_verify_continues_from_the_anchor(
    fresh_engine: AsyncEngine, runtime: AsyncEngine
) -> None:
    from authz_pdp.audit.partitions import retention  # noqa: PLC0415
    from authz_pdp.audit.verify import verify  # noqa: PLC0415

    async with fresh_engine.begin() as conn:  # the owner makes two old months (as if written long ago)
        for parent in ("decision_audit", "decision_audit_detail"):
            for month, nxt in (("2025-01", "2025-02"), ("2025-02", "2025-03")):
                name = f"{parent}_y{month[:4]}m{month[5:]}"
                await conn.execute(
                    text(
                        f"CREATE TABLE {name} PARTITION OF {parent} "
                        f"FOR VALUES FROM ('{month}-01 00:00:00+00') TO ('{nxt}-01 00:00:00+00')"
                    )
                )
    old = [record(datetime(2025, 1, 10, tzinfo=UTC)), record(datetime(2025, 2, 10, tzinfo=UTC))]
    await write(runtime, *old, record(datetime.now(UTC)), record(datetime.now(UTC)))
    listed = await retention(fresh_engine, today=datetime.now(UTC), keep_months=13, apply=False)
    assert [d.partition for d in listed] == ["decision_audit_y2025m01", "decision_audit_y2025m02"]
    dropped = await retention(fresh_engine, today=datetime.now(UTC), keep_months=13, apply=True)
    assert [(d.rows, d.anchors) for d in dropped] == [(1, 1), (1, 1)]
    report = await verify(runtime)
    (writer,) = report.writers
    assert (report.ok, writer.first_seq, writer.last_seq) == (True, 3, 4)


async def test_s_6_09_a_writer_that_never_stopped_is_reported(runtime: AsyncEngine) -> None:
    from authz_pdp.audit.verify import verify  # noqa: PLC0415

    writer = AuditWriter(PostgresAuditSink(runtime), clock=lambda: datetime.now(UTC))
    task = asyncio.create_task(writer.run())
    writer.submit(record(datetime.now(UTC)), wait=False)
    await asyncio.sleep(0)
    await writer.drained()
    task.cancel()  # the process dies: no clean stop, whatever was queued after this is gone
    report = await verify(runtime)
    (w,) = report.writers
    assert (w.stopped_cleanly, report.ok) == (False, False)


async def test_s_6_10_an_edit_with_triggers_disabled_is_detected(
    fresh_engine: AsyncEngine, runtime: AsyncEngine
) -> None:
    from authz_pdp.audit.verify import verify  # noqa: PLC0415

    await write(runtime, record(datetime.now(UTC)), record(datetime.now(UTC)))
    async with fresh_engine.begin() as conn:  # a superuser bypasses the triggers
        await conn.execute(text("SET LOCAL session_replication_role = replica"))
        await conn.execute(text("UPDATE decision_audit SET decision = 'ALLOW' WHERE seq = 1"))
    report = await verify(runtime)
    assert report.writers[0].broken == [(1, "record_hash does not match the content")]
