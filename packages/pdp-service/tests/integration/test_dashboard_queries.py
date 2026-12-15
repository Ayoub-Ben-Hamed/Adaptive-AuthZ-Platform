"""S-6-16: every dashboard query on the hand-built dataset equals the answer written by hand in
``tests/fixtures/audit-expected.json``. The queries run as the runtime role, like the API."""

from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine

from authz_pdp.dashboard import queries as q

from .audit_data import EXPECTED, at, load, records
from .conftest import as_app, own_database

WINDOW = q.Filters(at(EXPECTED["window"]["start"]), at(EXPECTED["window"]["end"]))


@pytest.fixture(scope="module")
async def conn(database_url: str, app_role: str) -> AsyncIterator[AsyncConnection]:
    async with own_database(database_url) as owner:
        runtime: AsyncEngine = create_async_engine(as_app(owner.url.render_as_string(hide_password=False)))
        await load(owner, runtime, records())
        async with runtime.connect() as connection:
            yield connection
        await runtime.dispose()


def expected(name: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = EXPECTED[name]["rows"]
    return rows


def seconds(name: str, key: str = "bucket_seconds") -> timedelta:
    return timedelta(seconds=EXPECTED[name]["params"][key])


Query = Callable[[AsyncConnection], Awaitable[list[dict[str, Any]]]]

CASES: dict[str, Query] = {
    "decisions_over_time": lambda c: q.decisions_over_time(c, WINDOW, seconds("decisions_over_time")),
    "decisions_over_time_ops_app": lambda c: q.decisions_over_time(
        c, q.Filters(WINDOW.start, WINDOW.end, pep_id="ops-app"), seconds("decisions_over_time_ops_app")
    ),
    "deny_rate_per_policy": lambda c: q.deny_rate_per_policy(c, WINDOW),
    "top_denied_users": lambda c: q.top_denied(c, WINDOW, by="subject"),
    "top_denied_users_documents": lambda c: q.top_denied(
        c, q.Filters(WINDOW.start, WINDOW.end, resource_type="document"), by="subject"
    ),
    "step_up_success": lambda c: q.step_up_success(c, WINDOW),
    "risk_per_resource": lambda c: q.risk_per_resource(c, WINDOW),
    "risk_rules": lambda c: q.risk_rules(c, WINDOW),
    "latency_percentiles": lambda c: q.latency_percentiles(c, WINDOW, seconds("latency_percentiles")),
    "deny_spikes": lambda c: q.deny_spikes(
        c,
        WINDOW,
        window=seconds("deny_spikes", "window_seconds"),
        baseline_windows=EXPECTED["deny_spikes"]["params"]["baseline_windows"],
        min_count=EXPECTED["deny_spikes"]["params"]["min_count"],
        k=EXPECTED["deny_spikes"]["params"]["k"],
    ),
    "top_denied_resources": lambda c: q.top_denied(c, WINDOW, by="resource"),
    "risk_levels_over_time": lambda c: q.risk_levels_over_time(c, WINDOW, seconds("risk_levels_over_time")),
    "failure_reasons": lambda c: q.failure_reasons(c, WINDOW, seconds("failure_reasons")),
    "cache_hit_ratio": lambda c: q.cache_hit_ratio(c, WINDOW, seconds("cache_hit_ratio")),
}


@pytest.mark.parametrize("name", list(CASES))
async def test_s_6_16_query_matches_the_hand_computed_answer(conn: AsyncConnection, name: str) -> None:
    assert await CASES[name](conn) == expected(name)


async def test_step_up_success_is_empty_when_the_window_has_no_step_up(conn: AsyncConnection) -> None:
    # The grand-total grouping set produced one row over no input and divided by its count of 0;
    # the overview answered 500 whenever the last 24 hours held no STEP_UP decision.
    quiet = q.Filters(WINDOW.start - timedelta(days=30), WINDOW.end - timedelta(days=30))
    assert await q.step_up_success(conn, quiet) == []


async def test_break_glass_lists_the_grant_with_its_ticket(conn: AsyncConnection) -> None:
    rows = await q.break_glass(conn, WINDOW)
    for row in rows:
        assert row.pop("decision_id")
    assert rows == expected("break_glass")


async def test_audit_health_shows_one_clean_writer(conn: AsyncConnection) -> None:
    health = await q.audit_health(conn)
    for writer in health["writers"]:
        for key in ("writer_id", "started_at", "stopped_at"):
            assert writer.pop(key)
    assert health == {k: v for k, v in EXPECTED["audit_health"].items() if k != "why"}


def test_filters_refuse_open_or_huge_windows() -> None:
    with pytest.raises(ValueError, match="before"):
        q.Filters(WINDOW.end, WINDOW.start)
    with pytest.raises(ValueError, match="93 days"):
        q.Filters(WINDOW.start, WINDOW.start + timedelta(days=94))


async def test_risk_per_resource_can_require_a_minimum_sample(conn: AsyncConnection) -> None:
    rows = await q.risk_per_resource(conn, WINDOW, min_decisions=10)
    # fin-900 has 13 decisions in the window, fin-042 15; the other resources 3 to 5.
    assert [r["resource_id"] for r in rows] == ["fin-900", "fin-042"]
