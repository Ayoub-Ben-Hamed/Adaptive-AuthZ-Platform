"""The Lua scripts on a real Redis: once per event, concurrency, NOSCRIPT, and parity with the in-memory
store on every scenario (S-3-28 to S-3-34 on Redis, S-3-44 to S-3-46)."""

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

import pytest
from redis.asyncio import Redis

from authz_core.model import AuthEvent, AuthEventType
from authz_core.risk.memory_store import InMemoryRiskStateStore
from authz_pdp.adapters.ipintel import load_ip_table
from authz_pdp.adapters.redis.risk_store import Keys, RedisRiskStateStore, from_ms, to_ms
from authz_pdp.seed.loader import read_seed
from authz_pdp.simulator.runner import run
from authz_pdp.simulator.scenarios import load_scenarios

from .conftest import PDP_DIR

T = AuthEventType
T0 = datetime(2026, 11, 23, 8, 0, tzinfo=UTC)
SEED = read_seed(PDP_DIR / "seed")
IPS = load_ip_table(PDP_DIR / "seed" / "ip-intel.json")
SCENARIOS = load_scenarios(PDP_DIR / "seed" / "scenarios")


@pytest.fixture
async def redis(redis_url: str) -> AsyncIterator[Redis]:
    client = Redis.from_url(redis_url)
    await client.flushdb()
    yield client
    await client.aclose()


def event(type_: AuthEventType, at: datetime = T0, **changes: Any) -> AuthEvent:
    values: dict[str, Any] = {
        "event_id": uuid.uuid4(),
        "type": type_,
        "user_id": "alice",
        "session_id": "s-1",
        "ip": ip_address("198.51.100.10"),
        "device_id": "dev-1",
        "occurred_at": at,
        "source": "test",
    } | changes
    return AuthEvent(**values)


def test_millisecond_round_trip() -> None:
    assert from_ms(to_ms(T0)) == T0
    assert to_ms(T0 + timedelta(microseconds=999)) == to_ms(T0)  # sub-millisecond is dropped


@pytest.mark.parametrize("type_", list(AuthEventType))
async def test_every_script_applies_once(redis: Redis, type_: AuthEventType) -> None:
    store = RedisRiskStateStore(redis)
    await store.apply(event(T.LOGIN_SUCCESS, T0 - timedelta(minutes=1)))
    once = event(type_)
    assert await store.apply(once) is True
    user, session = await store.user_facts("alice"), await store.session_facts("s-1")
    assert await store.apply(once) is False
    assert (await store.user_facts("alice"), await store.session_facts("s-1")) == (user, session)
    assert await redis.ttl(Keys.marker(str(once.event_id))) > 23 * 3600


async def test_facts_equal_the_in_memory_store(redis: Redis) -> None:
    events = [
        event(T.LOGIN_FAILURE, T0 - timedelta(minutes=70)),  # trimmed (older than 1 h before the next)
        event(T.LOGIN_FAILURE, T0 - timedelta(minutes=2)),
        event(T.LOGIN_SUCCESS, T0, device_id=None),
        event(T.MFA_SUCCESS, T0 + timedelta(seconds=10), device_id="dev-2"),
        event(T.DEVICE_REGISTRATION, T0 + timedelta(seconds=20), device_id="dev-3"),
        event(T.TOKEN_REFRESH, T0 + timedelta(minutes=5), ip=ip_address("203.0.113.10")),
        event(T.TOKEN_REFRESH, T0 + timedelta(minutes=4), ip=ip_address("203.0.113.66")),
        event(T.SENSITIVE_ACTION, T0 + timedelta(minutes=6)),
        event(T.SENSITIVE_ACTION, T0 + timedelta(minutes=30)),
        event(T.LOGOUT, T0 + timedelta(minutes=40)),
        event(T.SENSITIVE_ACTION, T0, session_id="s-new", user_id="bob"),  # unknown session is created
    ]
    memory, live = InMemoryRiskStateStore(), RedisRiskStateStore(redis)
    for e in events:
        assert await memory.apply(e) == await live.apply(e)
    for user in ("alice", "bob"):
        assert await live.user_facts(user) == await memory.user_facts(user)
    for session in ("s-1", "s-new", "s-none"):
        assert await live.session_facts(session) == await memory.session_facts(session)


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
async def test_scenario_parity_on_redis(redis: Redis, scenario_id: str) -> None:
    memory = await run(SCENARIOS[scenario_id], SEED, IPS)
    live = await run(SCENARIOS[scenario_id], SEED, IPS, store=RedisRiskStateStore(redis))
    assert live.passed
    assert [[r.assessment for r in s.results] for s in live.steps] == [
        [r.assessment for r in s.results] for s in memory.steps
    ]


async def test_s_3_44_concurrent_failures_are_all_counted(redis: Redis) -> None:
    store = RedisRiskStateStore(redis)
    events = [event(T.LOGIN_FAILURE, T0 + timedelta(milliseconds=i)) for i in range(100)]
    results = await asyncio.gather(*(store.apply(e) for e in events))
    assert all(results)
    assert len((await store.user_facts("alice")).failures) == 100


async def test_s_3_45_concurrent_sensitive_actions_are_all_counted(redis: Redis) -> None:
    store = RedisRiskStateStore(redis)
    await store.apply(event(T.LOGIN_SUCCESS))
    events = [event(T.SENSITIVE_ACTION, T0 + timedelta(seconds=1, milliseconds=i)) for i in range(50)]
    await asyncio.gather(*(store.apply(e) for e in events))
    session = await store.session_facts("s-1")
    assert session is not None
    assert len(session.sensitive) == 50


async def test_s_3_46_refreshes_in_any_order_keep_the_latest_ip(redis: Redis) -> None:
    store = RedisRiskStateStore(redis)
    await store.apply(event(T.LOGIN_SUCCESS))
    refreshes = [
        event(T.TOKEN_REFRESH, T0 + timedelta(minutes=i), ip=ip_address(f"203.0.113.{i}"))
        for i in range(1, 21)
    ]
    await asyncio.gather(*(store.apply(e) for e in reversed(refreshes)))
    session = await store.session_facts("s-1")
    assert session is not None
    assert (str(session.ip), session.ip_at) == ("203.0.113.20", T0 + timedelta(minutes=20))


async def test_the_same_event_delivered_concurrently_is_applied_once(redis: Redis) -> None:
    store = RedisRiskStateStore(redis)
    once = event(T.LOGIN_FAILURE)
    results = await asyncio.gather(*(store.apply(once) for _ in range(20)))
    assert sorted(results) == [False] * 19 + [True]
    assert len((await store.user_facts("alice")).failures) == 1


async def test_scripts_are_reloaded_after_a_script_cache_flush(redis: Redis) -> None:
    store = RedisRiskStateStore(redis)
    assert await store.apply(event(T.LOGIN_FAILURE))
    await redis.script_flush()  # what a Redis restart or failover does
    assert await store.apply(event(T.LOGIN_FAILURE, T0 + timedelta(seconds=1)))
    assert len((await store.user_facts("alice")).failures) == 2
