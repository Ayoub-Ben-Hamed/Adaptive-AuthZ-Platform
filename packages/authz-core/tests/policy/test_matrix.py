"""Scenario matrix: every case of tests/fixtures/policy-scenarios.json on the seed policies (S-2-01 to 19),
plus determinism."""

import json
import random
from pathlib import Path
from typing import Any

import pytest

from authz_core.policy.codec import decode_attributes
from authz_core.policy.combining import evaluate
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import NamedCondition, Policy, Tier
from authz_core.policy.trace import EvaluationResult

REPOSITORY = Path(__file__).resolve().parents[4]
SEED = REPOSITORY / "packages" / "pdp-service" / "seed"
FIXTURE = json.loads(
    (REPOSITORY / "tests" / "fixtures" / "policy-scenarios.json").read_text(encoding="utf-8")
)
CASES: list[dict[str, Any]] = FIXTURE["cases"]


def seed_policies() -> list[VersionedPolicy]:
    return [
        VersionedPolicy(Policy.model_validate_json(path.read_bytes()), 1)
        for path in sorted((SEED / "policies").glob("*.json"))
    ]


def seed_conditions() -> list[NamedCondition]:
    return [
        NamedCondition.model_validate_json(p.read_bytes())
        for p in sorted((SEED / "conditions").glob("*.json"))
    ]


RELEASE = compile_release(seed_policies(), seed_conditions(), release_no=1)


def observed(result: EvaluationResult) -> dict[str, Any]:
    """The engine's answer in the fixture's language-neutral shape (policy ids without versions)."""
    return {
        "result": result.result.value,
        "matched": sorted(ref.split("@")[0] for ref in result.matched),
        "obligations": [o.model_dump(mode="json") for o in result.obligations],
        "advice": list(result.advice),
    }


def test_all_seed_policies_load_and_cover_every_tier() -> None:
    assert len(RELEASE.policies) == 20
    assert {p.tier for p in RELEASE.policies} == set(Tier)
    assert len(seed_conditions()) == 6
    for path in (SEED / "policies").glob("*.json"):
        assert path.stem == json.loads(path.read_text(encoding="utf-8"))["id"]


def test_fixture_ids_are_unique_and_cases_well_formed() -> None:
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))
    assert len(CASES) >= 50
    for case in CASES:
        assert set(case) <= {"id", "description", "now", "request", "attributes", "expected"}
        assert case["attributes"], f"{case['id']}: run uv run authz-pdp fixtures --write"


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_scenario(case: dict[str, Any]) -> None:
    result = evaluate(RELEASE, decode_attributes(case["attributes"]))
    expected = case["expected"] | {"matched": sorted(case["expected"]["matched"])}
    assert observed(result) == expected, case["description"]


def shuffled_release(seed: int) -> CompiledRelease:
    policies = seed_policies()
    conditions = seed_conditions()
    rnd = random.Random(seed)
    rnd.shuffle(policies)
    rnd.shuffle(conditions)
    return compile_release(policies, conditions, release_no=1)


def test_determinism_repeated_and_shuffled() -> None:
    releases = [RELEASE, RELEASE, shuffled_release(1), shuffled_release(2)]
    for case in CASES:
        attrs = decode_attributes(case["attributes"])
        results = [evaluate(r, attrs) for r in releases]
        assert all(r == results[0] for r in results), case["id"]
