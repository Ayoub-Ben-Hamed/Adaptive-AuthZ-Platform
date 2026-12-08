"""Release lifecycle (Module 7, C10): draft, approved, active, superseded, rejected.

Releases are immutable; their state is the history of insert-only events. ``status`` derives the state
from that history and the active pointer, so no row is ever updated to change a release's state.
"""

from collections.abc import Sequence
from enum import StrEnum


class ReleaseEvent(StrEnum):
    """What happened to a release, in ``release_events``."""

    CREATED = "created"
    SEEDED = "seeded"
    SIMULATED = "simulated"
    APPROVED = "approved"
    REJECTED = "rejected"
    ACTIVATED = "activated"
    ROLLED_BACK = "rolled_back"


class ReleaseStatus(StrEnum):
    """Where a release stands."""

    DRAFT = "draft"
    APPROVED = "approved"
    REJECTED = "rejected"
    ACTIVE = "active"
    SUPERSEDED = "superseded"


class RunKind(StrEnum):
    """A stored simulation run: a comparison on given requests, or a replay of audit history."""

    COMPARE = "compare"
    REPLAY = "replay"


class RunStatus(StrEnum):
    """A run's progress; ``failed`` includes runs interrupted by a restart."""

    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


WAS_ACTIVE = frozenset({ReleaseEvent.SEEDED, ReleaseEvent.ACTIVATED, ReleaseEvent.ROLLED_BACK})


def status(events: Sequence[ReleaseEvent], *, active: bool) -> ReleaseStatus:
    """The state of a release from its events in order and whether it is the active one now."""
    if active:
        return ReleaseStatus.ACTIVE
    if WAS_ACTIVE.intersection(events):
        return ReleaseStatus.SUPERSEDED
    for event in reversed(events):
        if event is ReleaseEvent.REJECTED:
            return ReleaseStatus.REJECTED
        if event is ReleaseEvent.APPROVED:
            return ReleaseStatus.APPROVED
    return ReleaseStatus.DRAFT
