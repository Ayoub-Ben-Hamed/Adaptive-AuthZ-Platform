"""What the store writes can be read back: dump then parse returns the same model (no Docker needed)."""

from pathlib import Path

import pytest

from authz_core.policy.model import NamedCondition, Policy
from authz_pdp.adapters.postgres.policy_store import Kind, content_hash
from authz_pdp.application.policy_service import dump, parse

SEED = Path(__file__).resolve().parents[2] / "seed"
FILES = sorted((SEED / "policies").glob("*.json")) + sorted((SEED / "conditions").glob("*.json"))


@pytest.mark.parametrize("path", FILES, ids=[p.stem for p in FILES])
def test_round_trip(path: Path) -> None:
    kind = Kind.POLICY if path.parent.name == "policies" else Kind.CONDITION
    model: type[Policy | NamedCondition] = Policy if kind is Kind.POLICY else NamedCondition
    body = model.model_validate_json(path.read_bytes())
    stored = dump(body)
    assert parse(kind, stored) == body
    assert content_hash(stored) == content_hash(dump(parse(kind, stored)))
