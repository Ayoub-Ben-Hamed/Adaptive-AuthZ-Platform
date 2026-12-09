"""Circuit breakers for the stores (Module 9, plan E6).

A breaker makes a failing store fail *fast*, never succeed: after ``failures`` consecutive store errors it
opens for ``open_seconds`` and every call raises the store's own error type at once, so the existing
fail-closed paths (RISK_UNAVAILABLE, ATTRIBUTES_UNAVAILABLE, AUDIT_UNAVAILABLE) handle it unchanged. Then
one call is let through (half-open): success closes it, failure opens it again. A cancelled call counts as
a failure: a hanging store is ended by the decision deadline, not by an error. Other exceptions are bugs
and do not count.

Per process: each uvicorn worker has its own breakers.
"""

import asyncio
import inspect
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from enum import StrEnum
from typing import Any, cast

import structlog

log = structlog.get_logger(__name__)


class State(StrEnum):
    """Breaker states, also shown on the readiness endpoint and in metrics."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Consecutive-failure breaker for one store."""

    def __init__(
        self,
        name: str,
        *,
        failures: int,
        open_seconds: float,
        counted: tuple[type[BaseException], ...],
        raises: Callable[[str], Exception],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.name = name
        self._threshold = failures
        self._open_seconds = open_seconds
        self._counted = counted
        self._raises = raises
        self._clock = clock
        self._failures = 0
        self._opened_at: float | None = None
        self._trial = False

    @property
    def enabled(self) -> bool:
        """``failures=0`` disables the breaker (calls pass through, nothing is counted)."""
        return self._threshold > 0

    @property
    def state(self) -> State:
        """Closed, open, or half-open (the open period is over, one trial is allowed)."""
        if self._opened_at is None:
            return State.CLOSED
        if self._clock() - self._opened_at < self._open_seconds:
            return State.OPEN
        return State.HALF_OPEN

    @asynccontextmanager
    async def guard(self) -> AsyncIterator[None]:
        """Run one store call under the breaker."""
        if not self.enabled:
            yield
            return
        state = self.state
        if state is State.OPEN or (state is State.HALF_OPEN and self._trial):
            raise self._raises(f"{self.name} circuit open")
        trial = state is State.HALF_OPEN
        if trial:
            self._trial = True
        counted = (*self._counted, asyncio.CancelledError)
        try:
            yield
        except BaseException as exc:
            if isinstance(exc, counted):
                self._failure()
            raise
        else:
            self._success()
        finally:
            if trial:
                self._trial = False

    def _failure(self) -> None:
        self._failures += 1
        if self._opened_at is not None or self._failures >= self._threshold:
            if self._opened_at is None:
                log.warning("circuit_opened", store=self.name, failures=self._failures)
            self._opened_at = self._clock()

    def _success(self) -> None:
        if self._opened_at is not None:
            log.info("circuit_closed", store=self.name)
        self._failures, self._opened_at = 0, None


class _Guarded:
    """Wraps every coroutine method of an adapter in a breaker; other attributes pass through."""

    def __init__(self, inner: object, breaker: CircuitBreaker) -> None:
        self._inner = inner
        self._breaker = breaker

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._inner, name)
        if not inspect.iscoroutinefunction(attribute):
            return attribute

        async def call(*args: Any, **kwargs: Any) -> Any:
            async with self._breaker.guard():
                return await attribute(*args, **kwargs)

        return call


def guarded[T](inner: T, breaker: CircuitBreaker) -> T:
    """``inner`` with its async methods behind ``breaker``, typed as ``inner``."""
    return cast(T, _Guarded(inner, breaker))
