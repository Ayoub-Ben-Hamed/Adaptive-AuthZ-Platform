"""The inputs both engines share: the scenario fixture, unchanged, and our compiled seed release."""

import json
from pathlib import Path
from typing import Any

from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import NamedCondition, Policy

REPOSITORY = Path(__file__).resolve().parents[4]
SEED = REPOSITORY / "packages" / "pdp-service" / "seed"
SCENARIOS = REPOSITORY / "tests" / "fixtures" / "policy-scenarios.json"


def cases() -> list[dict[str, Any]]:
    """All cases of the language-neutral scenario fixture."""
    cases_: list[dict[str, Any]] = json.loads(SCENARIOS.read_text(encoding="utf-8"))["cases"]
    return cases_


def seed_release() -> CompiledRelease:
    """Our compiled seed release, exactly as the PDP compiles it."""
    return compile_release(
        [
            VersionedPolicy(Policy.model_validate_json(p.read_bytes()), 1)
            for p in sorted(SEED.glob("policies/*.json"))
        ],
        [NamedCondition.model_validate_json(p.read_bytes()) for p in sorted(SEED.glob("conditions/*.json"))],
        release_no=1,
    )
