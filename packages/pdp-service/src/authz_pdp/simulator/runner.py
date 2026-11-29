"""Run a scenario on virtual time: each step's events are applied with their own times, then every
expectation is assessed with ``now = step.at``. No real clock is read anywhere."""

import uuid
from dataclasses import dataclass
from datetime import datetime

from authz_core.model import AuthEvent, Device, Subject
from authz_core.pip.ipintel import IpIntelligence
from authz_core.risk.engine import RiskAssessment
from authz_core.risk.memory_store import InMemoryRiskStateStore
from authz_core.risk.ports import RiskStateStore
from authz_core.risk.settings import LevelThresholds, RiskSettings
from authz_pdp.application.risk_service import RiskService
from authz_pdp.seed.loader import SeedData
from authz_pdp.simulator.scenarios import Expectation, Scenario

_NAMESPACE = uuid.UUID("5d7f2c1e-0b5a-4f0e-9a0b-3c2d1e4f5a6b")


@dataclass(frozen=True, slots=True)
class ExpectationResult:
    """One expectation and what the engine said."""

    expected: Expectation
    assessment: RiskAssessment

    @property
    def ok(self) -> bool:
        """Score, level and the non-zero rules all match."""
        a = self.assessment
        return (a.score, a.level, a.points()) == (
            self.expected.score,
            self.expected.level,
            self.expected.rules,
        )


@dataclass(frozen=True, slots=True)
class StepResult:
    """A step of the trajectory."""

    index: int
    at: datetime
    label: str
    events: int
    results: tuple[ExpectationResult, ...]


@dataclass(frozen=True, slots=True)
class Trajectory:
    """The whole run."""

    scenario_id: str
    steps: tuple[StepResult, ...]

    @property
    def passed(self) -> bool:
        """Every expectation of every step matched."""
        return all(r.ok for s in self.steps for r in s.results)


class SeedSubjects:
    """``SubjectSource`` over the seed files (read-only, no database)."""

    def __init__(self, seed: SeedData) -> None:
        self._by_id = {s.id: s for s in seed.subjects}

    async def get(self, subject_id: str) -> Subject | None:
        """The seed subject, or None."""
        return self._by_id.get(subject_id)


class SeedDevices:
    """``DeviceRegistry`` over the seed files."""

    def __init__(self, seed: SeedData) -> None:
        self._by_id = {d.id: d for d in seed.devices}

    async def get(self, device_id: str) -> Device | None:
        """The seed device, or None."""
        return self._by_id.get(device_id)


def event_id(scenario_id: str, step: int, event: int, copy: int) -> uuid.UUID:
    """Deterministic id, so two runs (and the memory and Redis stores) see the same events."""
    return uuid.uuid5(_NAMESPACE, f"{scenario_id}/{step}/{event}/{copy}")


async def run(
    scenario: Scenario,
    seed: SeedData,
    ips: IpIntelligence,
    *,
    store: RiskStateStore | None = None,
    settings: RiskSettings | None = None,
    thresholds: LevelThresholds | None = None,
) -> Trajectory:
    """Replay the scenario. Default store: a fresh in-memory sandbox, so nothing real is touched."""
    risk = RiskService(
        store or InMemoryRiskStateStore(),
        SeedSubjects(seed),
        SeedDevices(seed),
        ips,
        settings=settings,
        thresholds=thresholds,
    )
    steps: list[StepResult] = []
    for index, step in enumerate(scenario.steps):
        events = [
            AuthEvent(
                event_id=event_id(scenario.id, index, e_index, copy),
                type=spec.type,
                user_id=spec.user_id,
                session_id=spec.session_id,
                ip=spec.ip,
                device_id=spec.device_id,
                occurred_at=at,
                source="simulator",
            )
            for e_index, spec in enumerate(step.events)
            for copy, at in enumerate(spec.times(step.at))
        ]
        for event in sorted(events, key=lambda e: e.occurred_at):  # stable: file order for equal times
            await risk.store.apply(event)
        results = [
            ExpectationResult(expected, await risk.assess(expected.user_id, expected.session_id, step.at))
            for expected in step.expect
        ]
        steps.append(StepResult(index, step.at, step.label, len(events), tuple(results)))
    return Trajectory(scenario.id, tuple(steps))
