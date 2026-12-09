"""The circuit breaker (S-9-50): opens after N consecutive store errors, fails at once with the store's own
error type while open, lets one trial through after the open period, closes on success; cancellation counts,
bugs do not; ``failures=0`` disables it; ``guarded`` wraps only coroutine methods."""

import asyncio

import pytest

from authz_pdp.resilience import CircuitBreaker, State, guarded


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class StoreDownError(OSError):
    pass


def breaker(clock: Clock, failures: int = 3) -> CircuitBreaker:
    return CircuitBreaker(
        "store",
        failures=failures,
        open_seconds=5.0,
        counted=(OSError,),
        raises=ConnectionRefusedError,
        clock=clock,
    )


def state(b: CircuitBreaker) -> State:
    """Read the property afresh (mypy would narrow ``b.state`` after the first assertion)."""
    return b.state


async def fail(b: CircuitBreaker, exc: BaseException) -> None:
    with pytest.raises(type(exc)):
        async with b.guard():
            raise exc


async def test_opens_after_consecutive_failures_and_fails_fast() -> None:
    clock = Clock()
    b = breaker(clock)
    for _ in range(2):
        await fail(b, StoreDownError())
    assert state(b) is State.CLOSED
    await fail(b, StoreDownError())
    assert state(b) is State.OPEN
    calls = 0
    with pytest.raises(ConnectionRefusedError, match="store circuit open"):
        async with b.guard():
            calls += 1
    assert calls == 0  # the store was not touched


async def test_one_trial_after_the_open_period_then_closed_on_success() -> None:
    clock = Clock()
    b = breaker(clock)
    for _ in range(3):
        await fail(b, StoreDownError())
    clock.now = 5.0
    assert state(b) is State.HALF_OPEN
    entered = asyncio.Event()
    release = asyncio.Event()

    async def trial() -> None:
        async with b.guard():
            entered.set()
            await release.wait()

    task = asyncio.create_task(trial())
    await entered.wait()
    with pytest.raises(ConnectionRefusedError):  # a second call during the trial fails at once
        async with b.guard():
            pass
    release.set()
    await task
    assert state(b) is State.CLOSED


async def test_a_failed_trial_opens_again_for_a_full_period() -> None:
    clock = Clock()
    b = breaker(clock)
    for _ in range(3):
        await fail(b, StoreDownError())
    clock.now = 5.0
    await fail(b, StoreDownError())
    assert state(b) is State.OPEN
    clock.now = 9.9
    assert state(b) is State.OPEN
    clock.now = 10.0
    assert state(b) is State.HALF_OPEN


async def test_cancellation_counts_and_a_bug_does_not() -> None:
    clock = Clock()
    b = breaker(clock, failures=2)
    await fail(b, ValueError("a bug, not the store"))
    await fail(b, ValueError("a bug, not the store"))
    assert state(b) is State.CLOSED
    await fail(b, asyncio.CancelledError())  # a hanging store ended by the deadline
    await fail(b, asyncio.CancelledError())
    assert state(b) is State.OPEN


async def test_a_success_resets_the_count() -> None:
    clock = Clock()
    b = breaker(clock)
    await fail(b, StoreDownError())
    await fail(b, StoreDownError())
    async with b.guard():
        pass
    await fail(b, StoreDownError())
    await fail(b, StoreDownError())
    assert state(b) is State.CLOSED


async def test_zero_failures_disables_the_breaker() -> None:
    clock = Clock()
    b = breaker(clock, failures=0)
    for _ in range(10):
        await fail(b, StoreDownError())
    assert state(b) is State.CLOSED


class Adapter:
    name = "adapter"

    def __init__(self) -> None:
        self.calls = 0

    async def read(self, key: str) -> str:
        self.calls += 1
        raise StoreDownError(key)


async def test_guarded_wraps_coroutine_methods_only() -> None:
    clock = Clock()
    inner = Adapter()
    proxy = guarded(inner, breaker(clock))
    assert proxy.name == "adapter"
    for _ in range(3):
        with pytest.raises(StoreDownError):
            await proxy.read("k")
    with pytest.raises(ConnectionRefusedError):
        await proxy.read("k")
    assert inner.calls == 3
