"""The synthetic history is chained like real records and contains its planted patterns (smoke test on a
small run of the generator used for the 1M-row measurement)."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp.audit.synthetic import PLANTED_RESOURCE, SPIKE_USER, seed
from authz_pdp.audit.verify import verify
from authz_pdp.dashboard import queries as q

END = datetime(2026, 11, 30, 12, tzinfo=UTC)


async def test_synthetic_rows_verify_and_hold_the_planted_patterns(fresh_engine: AsyncEngine) -> None:
    loaded = await seed(fresh_engine, rows=20_000, end=END, days=7, seed_value=42)
    assert loaded.rows == 20_000
    report = await verify(fresh_engine)
    assert report.ok
    assert report.writers[0].rows == 20_000
    week = q.Filters(END - timedelta(days=7), END)
    async with fresh_engine.connect() as conn:
        spikes = await q.deny_spikes(conn, week)
        resources = await q.top_denied(conn, week, by="resource", limit=1)
        health = await q.audit_health(conn)
    assert SPIKE_USER in [s["subject_id"] for s in spikes]
    assert resources[0]["resource_id"] == PLANTED_RESOURCE
    assert health["writers"][0]["gaps"] == []
    assert health["default_partition_rows"] == 0
