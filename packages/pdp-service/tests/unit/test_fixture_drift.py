"""The fixture attributes are exactly what the PIP and build_attributes produce from the seed files."""

import json

from authz_pdp.fixtures import FIXTURE, regenerate


def test_fixture_attributes_have_not_drifted() -> None:
    committed = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert committed == regenerate(committed), "run: uv run authz-pdp fixtures --write"
