"""The in-memory store: once per event id, latest-wins IP, trimming by event time, logout."""

import uuid
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

from authz_core.model import AuthEvent, AuthEventType
from authz_core.risk.memory_store import InMemoryRiskStateStore
from authz_core.risk.ports import LOGINS_KEPT

T = AuthEventType
T0 = datetime(2026, 11, 23, 8, 0, tzinfo=UTC)


def event(type_: AuthEventType, at: datetime, **changes: Any) -> AuthEvent:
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


async def test_an_event_is_applied_once() -> None:
    store = InMemoryRiskStateStore()
    failure = event(T.LOGIN_FAILURE, T0)
    assert await store.apply(failure) is True
    assert await store.apply(failure) is False
    assert len((await store.user_facts("alice")).failures) == 1


async def test_refresh_is_latest_wins_by_event_time() -> None:
    store = InMemoryRiskStateStore()
    await store.apply(event(T.LOGIN_SUCCESS, T0))
    await store.apply(event(T.TOKEN_REFRESH, T0 + timedelta(minutes=10), ip=ip_address("203.0.113.10")))
    await store.apply(
        event(T.TOKEN_REFRESH, T0 + timedelta(minutes=5), ip=ip_address("203.0.113.66"))
    )  # late
    session = await store.session_facts("s-1")
    assert session is not None
    assert (str(session.ip), session.ip_at) == ("203.0.113.10", T0 + timedelta(minutes=10))


async def test_old_facts_are_trimmed_by_event_time() -> None:
    store = InMemoryRiskStateStore()
    await store.apply(event(T.LOGIN_FAILURE, T0))
    await store.apply(event(T.LOGIN_FAILURE, T0 + timedelta(hours=2)))
    assert (await store.user_facts("alice")).failures == (T0 + timedelta(hours=2),)
    for i in range(LOGINS_KEPT + 3):
        await store.apply(event(T.LOGIN_SUCCESS, T0 + timedelta(minutes=i), session_id=f"s-{i}"))
    logins = (await store.user_facts("alice")).logins
    assert len(logins) == LOGINS_KEPT
    assert logins[0].at == T0 + timedelta(minutes=3)


async def test_recovery_proves_the_device_and_logout_ends_the_session() -> None:
    store = InMemoryRiskStateStore()
    await store.apply(event(T.LOGIN_SUCCESS, T0))
    await store.apply(event(T.STEP_UP_SUCCESS, T0 + timedelta(minutes=1)))
    await store.apply(event(T.LOGOUT, T0 + timedelta(minutes=2)))
    user, session = await store.user_facts("alice"), await store.session_facts("s-1")
    assert user.proven_devices == {"dev-1": T0 + timedelta(minutes=1)}
    assert session is not None
    assert (session.active, session.recoveries) == (False, (T0 + timedelta(minutes=1),))
    assert await store.session_facts("s-unknown") is None
