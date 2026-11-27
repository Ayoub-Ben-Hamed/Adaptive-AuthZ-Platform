"""The committed JSON Schema of the policy language matches the models (drift test)."""

import json
from pathlib import Path

from authz_core.policy.model import policy_json_schema

COMMITTED = Path(__file__).resolve().parents[4] / "docs" / "api" / "policy.schema.json"


def test_committed_policy_schema_has_not_drifted() -> None:
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))
    assert committed == policy_json_schema(), "run: uv run authz-pdp policy-schema"


def test_schema_forbids_unknown_properties() -> None:
    defs = policy_json_schema()["$defs"]
    assert defs["Policy"]["additionalProperties"] is False
    assert defs["Compare"]["additionalProperties"] is False
