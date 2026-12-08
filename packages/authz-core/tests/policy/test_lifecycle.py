"""Release status derived from insert-only events and the active pointer (Module 7, C10)."""

import pytest

from authz_core.policy.lifecycle import ReleaseEvent, ReleaseStatus, status

E = ReleaseEvent
S = ReleaseStatus


@pytest.mark.parametrize(
    ("events", "active", "expected"),
    [
        ([E.CREATED], False, S.DRAFT),
        ([E.CREATED, E.SIMULATED], False, S.DRAFT),
        ([E.CREATED, E.SIMULATED, E.APPROVED], False, S.APPROVED),
        ([E.CREATED, E.SIMULATED, E.APPROVED, E.SIMULATED], False, S.APPROVED),
        ([E.CREATED, E.REJECTED], False, S.REJECTED),
        ([E.CREATED, E.SIMULATED, E.APPROVED, E.REJECTED], False, S.REJECTED),
        ([E.CREATED, E.SIMULATED, E.APPROVED, E.ACTIVATED], True, S.ACTIVE),
        ([E.CREATED, E.SIMULATED, E.APPROVED, E.ACTIVATED], False, S.SUPERSEDED),
        ([E.SEEDED], False, S.SUPERSEDED),
        ([E.SEEDED, E.ROLLED_BACK], True, S.ACTIVE),
    ],
)
def test_status(events: list[ReleaseEvent], active: bool, expected: ReleaseStatus) -> None:
    assert status(events, active=active) is expected
