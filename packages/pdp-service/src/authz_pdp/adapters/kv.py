"""A minimal key-value port for the caches and the rate limiter, with Redis and in-memory adapters."""

import time
from collections.abc import Callable
from typing import Protocol

from redis.asyncio import Redis

# INCR and set the expiry only when the key is new, in one step: a crash between two commands would
# otherwise leave a counter that never expires and blocks the caller forever.
_INCR_WINDOW = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
"""


class Kv(Protocol):
    """The four operations the decision path needs."""

    async def get(self, key: str) -> str | None: ...

    async def set(self, key: str, value: str, ttl_seconds: int) -> None: ...

    async def incr(self, key: str) -> int: ...

    async def incr_window(self, key: str, ttl_seconds: int) -> int: ...


class RedisKv:
    """``Kv`` on Redis."""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis
        self._incr_window = redis.register_script(_INCR_WINDOW)

    async def get(self, key: str) -> str | None:
        """The value, or None."""
        value = await self._redis.get(key)
        return value.decode() if isinstance(value, bytes) else value

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        """Set with an expiry."""
        await self._redis.set(key, value, ex=ttl_seconds)

    async def incr(self, key: str) -> int:
        """Atomic increment (no expiry: the epoch counter)."""
        return int(await self._redis.incr(key))

    async def incr_window(self, key: str, ttl_seconds: int) -> int:
        """Atomic increment that starts the expiry on the first hit (rate-limit windows)."""
        return int(await self._incr_window(keys=[key], args=[ttl_seconds]))


class MemoryKv:
    """``Kv`` in a dictionary, for tests and for running without Redis. Expiry uses ``clock``."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._data: dict[str, tuple[str, float | None]] = {}

    def _live(self, key: str) -> str | None:
        item = self._data.get(key)
        if item is None:
            return None
        value, expires = item
        if expires is not None and self._clock() >= expires:
            del self._data[key]
            return None
        return value

    async def get(self, key: str) -> str | None:
        """The value, or None if missing or expired."""
        return self._live(key)

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        """Set with an expiry."""
        self._data[key] = (value, self._clock() + ttl_seconds)

    async def incr(self, key: str) -> int:
        """Increment without expiry."""
        n = int(self._live(key) or 0) + 1
        expires = self._data[key][1] if key in self._data else None
        self._data[key] = (str(n), expires)
        return n

    async def incr_window(self, key: str, ttl_seconds: int) -> int:
        """Increment; the first hit starts the expiry."""
        current = self._live(key)
        if current is None:
            self._data[key] = ("1", self._clock() + ttl_seconds)
            return 1
        n = int(current) + 1
        self._data[key] = (str(n), self._data[key][1])
        return n
