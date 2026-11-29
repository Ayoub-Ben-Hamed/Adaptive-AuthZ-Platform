"""Every scenario reproduces its documented trajectory on the in-memory store (S-3-28 to S-3-34)."""

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from authz_pdp.adapters.ipintel import load_ip_table
from authz_pdp.seed.loader import read_seed
from authz_pdp.simulator.runner import Trajectory, event_id, run
from authz_pdp.simulator.scenarios import Scenario, load_scenarios

SEED_DIR = Path(__file__).resolve().parents[2] / "seed"
SEED = read_seed(SEED_DIR)
IPS = load_ip_table(SEED_DIR / "ip-intel.json")
SCENARIOS = load_scenarios(SEED_DIR / "scenarios")


def table(trajectory: Trajectory) -> str:
    """The trajectory as text, so a failure shows every step at once."""
    lines = []
    for step in trajectory.steps:
        for r in step.results:
            mark = "ok" if r.ok else "MISMATCH"
            got = f"{r.assessment.score} {r.assessment.level.value} {r.assessment.points()}"
            want = f"{r.expected.score} {r.expected.level.value} {r.expected.rules}"
            lines.append(f"{step.index} {step.label} [{r.expected.session_id}] got {got} want {want} {mark}")
    return "\n".join(lines)


def test_all_seven_scenarios_are_present() -> None:
    assert sorted(SCENARIOS) == [
        "sim-1-normal-day",
        "sim-2-credential-stuffing",
        "sim-3-account-takeover",
        "sim-4-traveling-employee",
        "sim-5-vpn-user",
        "sim-6-insider-abuse",
        "sim-7-bot",
    ]


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
async def test_trajectory(scenario_id: str) -> None:
    trajectory = await run(SCENARIOS[scenario_id], SEED, IPS)
    assert trajectory.passed, "\n" + table(trajectory)


async def test_runs_are_deterministic() -> None:
    scenario = SCENARIOS["sim-3-account-takeover"]
    first, second = await run(scenario, SEED, IPS), await run(scenario, SEED, IPS)
    assert table(first) == table(second)
    assert event_id("sim-3", 1, 0, 0) == event_id("sim-3", 1, 0, 0) != event_id("sim-3", 1, 0, 1)


def scenario(**changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": "sim-9-test",
        "description": "test",
        "steps": [
            {
                "at": "2026-11-23T08:00:00Z",
                "label": "login",
                "events": [
                    {"type": "LOGIN_SUCCESS", "user_id": "alice", "session_id": "s-1", "ip": "198.51.100.10"}
                ],
                "expect": [
                    {
                        "user_id": "alice",
                        "session_id": "s-1",
                        "score": 20,
                        "level": "LOW",
                        "rules": {"R2": 20},
                    }
                ],
            }
        ],
    }
    return body | changes


async def test_a_failing_expectation_is_reported_not_hidden() -> None:
    body = scenario()
    body["steps"][0]["expect"][0]["score"] = 0
    trajectory = await run(Scenario.model_validate_json(json.dumps(body)), SEED, IPS)
    assert not trajectory.passed
    assert "MISMATCH" in table(trajectory)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda b: b["steps"][0]["events"][0].update(at="2026-11-23T08:00:01Z"), "after its step"),
        (lambda b: b["steps"].insert(0, {**b["steps"][0], "at": "2026-11-23T09:00:00Z"}), "time order"),
        (lambda b: b["steps"][0]["expect"][0]["rules"].update(R7=5), "pattern"),
        (lambda b: b["steps"][0]["events"][0].update(event_id="x"), "Extra inputs"),
    ],
    ids=["event-after-step", "steps-out-of-order", "unknown-rule", "event-id-is-generated"],
)
def test_invalid_scenarios(mutate: Any, message: str) -> None:
    body = scenario()
    mutate(body)
    with pytest.raises(ValidationError, match=message):
        Scenario.model_validate_json(json.dumps(body))
