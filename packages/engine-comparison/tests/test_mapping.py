"""The bag-to-Cedar mapping: extension values, entity references, the precomputed Paris time and ranks,
and requests accepted by Cedar against the schema."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from authz_compare.engine import AVAILABLE, UNAVAILABLE_REASON, CedarEngine
from authz_compare.mapping import to_cedar
from authz_core.policy.codec import decode_attributes

REPOSITORY = Path(__file__).resolve().parents[3]
SCHEMA = (REPOSITORY / "packages/engine-comparison/cedar/schema.cedarschema").read_text(encoding="utf-8")
CASES: list[dict[str, Any]] = json.loads(
    (REPOSITORY / "tests/fixtures/policy-scenarios.json").read_text(encoding="utf-8")
)["cases"]


def bag(case_id: str) -> Any:
    return decode_attributes(next(c for c in CASES if c["id"] == case_id)["attributes"])


def test_bob_approving_an_expense_in_cedar_form() -> None:
    cedar = to_cedar(bag("D-21"))
    principal, resource = cedar.entities
    assert cedar.request["principal"] == {"type": "User", "id": "bob"}
    assert (cedar.request["action"], cedar.request["resource"]) == (
        {"type": "Action", "id": "approve"},
        {"type": "Expense", "id": "exp-1002"},
    )
    assert resource["attrs"]["amount"] == {"__extn": {"fn": "decimal", "arg": "7200.00"}}
    assert resource["attrs"]["owner_manager"] == {"__entity": {"type": "User", "id": "bob"}}
    assert resource["attrs"]["sensitivity_rank"] == 1
    assert principal["attrs"]["clearance_rank"] == 2
    assert "finance-directors" in principal["attrs"]["groups"]
    assert cedar.request["context"]["ip"] == {"__extn": {"fn": "ip", "arg": "198.51.100.10"}}
    assert cedar.request["context"]["time"] == {"__extn": {"fn": "datetime", "arg": "2026-11-23T09:00:00Z"}}
    assert (cedar.request["context"]["paris_weekday"], cedar.request["context"]["paris_minute"]) == (0, 600)


@pytest.mark.parametrize(
    ("utc", "minute"),
    [
        (datetime(2026, 1, 15, 5, 30, tzinfo=UTC), 6 * 60 + 30),  # CET, UTC+1
        (datetime(2026, 7, 15, 5, 30, tzinfo=UTC), 7 * 60 + 30),  # CEST, UTC+2: a fixed offset would be wrong
    ],
)
def test_paris_minute_follows_daylight_saving(utc: datetime, minute: int) -> None:
    cedar = to_cedar(dict(bag("D-21")) | {"env.time": utc})
    assert cedar.request["context"]["paris_minute"] == minute


def test_a_missing_attribute_is_absent_not_null() -> None:
    values = {k: v for k, v in bag("D-21").items() if k not in ("subject.department", "env.time")}
    cedar = to_cedar(values)
    assert "department" not in cedar.entities[0]["attrs"]
    assert "paris_minute" not in cedar.request["context"]


@pytest.mark.skipif(not AVAILABLE, reason=UNAVAILABLE_REASON)
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_every_fixture_case_is_a_valid_cedar_request(case: dict[str, Any]) -> None:
    engine = CedarEngine('@id("all")\npermit(principal, action, resource);', SCHEMA)
    cedar = to_cedar(decode_attributes(case["attributes"]))
    answer = engine.decide(cedar.request, cedar.entities)
    assert (answer.allowed, answer.errors) == (True, ())
