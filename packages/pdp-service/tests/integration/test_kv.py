"""RedisKv and the caches on a real Redis: expiry set once, atomic counters, epoch, decision TTL."""

import asyncio
from collections.abc import AsyncIterator

import pytest
from redis.asyncio import Redis

from authz_pdp.adapters.kv import RedisKv
from authz_pdp.application.caches import EPOCH_KEY, Caches


@pytest.fixture
async def redis(redis_url: str) -> AsyncIterator[Redis]:
    client = Redis.from_url(redis_url)
    await client.flushdb()
    yield client
    await client.aclose()


async def test_window_expiry_is_set_once_and_never_extended(redis: Redis) -> None:
    kv = RedisKv(redis)
    assert await kv.incr_window("rl:test", 60) == 1
    await redis.expire("rl:test", 5)  # simulate time passing: 5 s left
    assert await kv.incr_window("rl:test", 60) == 2
    assert await redis.ttl("rl:test") <= 5  # a later hit does not restart the window


async def test_concurrent_window_hits_are_all_counted(redis: Redis) -> None:
    kv = RedisKv(redis)
    results = await asyncio.gather(*(kv.incr_window("rl:burst", 60) for _ in range(100)))
    assert sorted(results) == list(range(1, 101))


async def test_epoch_has_no_expiry_and_set_values_expire(redis: Redis) -> None:
    kv, caches = RedisKv(redis), Caches(RedisKv(redis))
    assert await caches.bump_epoch() == 1
    assert await redis.ttl(EPOCH_KEY) == -1
    await kv.set("decision:x", "v", 30)
    assert 0 < await redis.ttl("decision:x") <= 30
    assert await kv.get("missing") is None
