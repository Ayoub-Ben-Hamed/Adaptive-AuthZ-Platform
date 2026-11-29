"""Scenario files (``seed/scenarios/*.json``): steps of events on virtual time with expected results."""

from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Self

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from authz_core.model.base import Id, IpAddress, RequestModel, SessionId
from authz_core.model.enums import AuthEventType, RiskLevel

ScenarioId = Annotated[str, StringConstraints(pattern=r"^sim-[0-9]+-[a-z0-9-]{1,48}$")]


class Repeat(RequestModel):
    """Generate ``count`` copies of the event, ``every_seconds`` apart, starting at the event's time."""

    count: int = Field(ge=1, le=200)
    every_seconds: float = Field(ge=0, le=3600)


class ScenarioEvent(RequestModel):
    """An event without the fields the runner fills in (``event_id``, ``source``, ``occurred_at``)."""

    type: AuthEventType
    user_id: Id
    session_id: SessionId
    ip: IpAddress
    device_id: Id | None = None
    at: AwareDatetime | None = None
    repeat: Repeat | None = None

    def times(self, default: datetime) -> list[datetime]:
        """Occurrence times of this event (one, or one per repeat)."""
        start = self.at or default
        if self.repeat is None:
            return [start]
        return [start + timedelta(seconds=self.repeat.every_seconds * i) for i in range(self.repeat.count)]


class Expectation(RequestModel):
    """Expected assessment of one session after a step. ``rules`` lists the non-zero rules only."""

    user_id: Id
    session_id: SessionId | None = None
    score: int = Field(ge=0, le=100)
    level: RiskLevel
    rules: dict[Annotated[str, StringConstraints(pattern=r"^R[1-6]$")], int] = Field(default_factory=dict)


class Step(RequestModel):
    """Events at (or before) ``at``, then the expectations assessed at ``at``."""

    at: AwareDatetime
    label: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    events: list[ScenarioEvent] = Field(default_factory=list, max_length=50)
    expect: list[Expectation] = Field(min_length=1, max_length=10)

    @model_validator(mode="after")
    def _events_not_after_step(self) -> Self:
        for event in self.events:
            if max(event.times(self.at)) > self.at:
                raise ValueError("an event happens after its step's time; the assessment would miss it")
        return self


class Scenario(RequestModel):
    """One scripted scenario."""

    id: ScenarioId
    description: Annotated[str, StringConstraints(min_length=1, max_length=500)]
    steps: list[Step] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def _steps_in_order(self) -> Self:
        times = [s.at for s in self.steps]
        if times != sorted(times):
            raise ValueError("steps must be in time order")
        return self


def load_scenarios(directory: Path) -> dict[str, Scenario]:
    """Every ``sim-*.json`` of the directory by id; the file name must equal the id."""
    scenarios: dict[str, Scenario] = {}
    for path in sorted(directory.glob("sim-*.json")):
        scenario = Scenario.model_validate_json(path.read_bytes())
        if scenario.id != path.stem:
            raise ValueError(f"{path}: id {scenario.id!r} does not match the file name")
        scenarios[scenario.id] = scenario
    return scenarios
