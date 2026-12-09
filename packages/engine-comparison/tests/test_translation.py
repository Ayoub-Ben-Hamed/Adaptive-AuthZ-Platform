"""The translation: complete, valid against the schema (S-8-02), typos caught (S-8-03), the naive forbid
refused by the validator, B1's copy of P11 in sync (S-8-07), metadata equal to the seed."""

import json
import re
from pathlib import Path
from typing import Any

import pytest

from authz_compare.engine import AVAILABLE, UNAVAILABLE_REASON, cedarpy
from authz_compare.runner import CEDAR_DIR, UNKNOWN, load, schema_text
from authz_core.policy.compiler import CompileError, VersionedPolicy, compile_release
from authz_core.policy.model import Policy

SEED = Path(__file__).resolve().parents[2] / "pdp-service" / "seed" / "policies"
POLICIES = load()
SEED_DOCS: dict[str, dict[str, Any]] = {
    json.loads(p.read_text())["id"]: json.loads(p.read_text()) for p in sorted(SEED.glob("*.json"))
}


def validate(text: str) -> Any:
    assert cedarpy is not None
    return cedarpy.validate_policies(text, schema_text())


def test_every_seed_policy_has_a_translation_with_its_metadata() -> None:
    plain = {p.id: p for p in POLICIES if not p.id.endswith(UNKNOWN)}
    assert set(plain) == set(SEED_DOCS)
    for pid, doc in SEED_DOCS.items():
        cedar = plain[pid]
        assert cedar.tier.value == doc["tier"], pid
        assert cedar.effect == ("forbid" if doc["effect"] == "deny" else "permit"), pid
        assert cedar.step_up == doc.get("step_up_max_age"), pid
        assert cedar.advice == tuple(doc.get("advice", ())), pid
    guardrails = {p for p, d in SEED_DOCS.items() if d["tier"] == "GUARDRAIL"}
    assert {p.base_id for p in POLICIES if p.id.endswith(UNKNOWN)} == guardrails  # one UNKNOWN twin each


@pytest.mark.skipif(not AVAILABLE, reason=UNAVAILABLE_REASON)
def test_s_8_02_the_translation_validates_against_the_schema() -> None:
    result = validate("\n".join(p.text for p in POLICIES))
    assert (result.validation_passed, list(result.errors)) == (True, [])


TYPO_READ = 'permit (principal, action, resource) when { principal.departement == "x" };'
TYPO_GUARDED = (
    'permit (principal, action, resource) when { principal has departement && principal.departement == "x" };'
)
AMOUNT_READ = 'permit (principal, action, resource is Document) when { resource.amount == decimal("1.0") };'
AMOUNT_GUARDED = "permit (principal, action, resource is Document) when { resource has amount };"
UNGUARDED = 'permit (principal, action, resource) when { principal.department == "finance" };'


@pytest.mark.skipif(not AVAILABLE, reason=UNAVAILABLE_REASON)
@pytest.mark.parametrize(
    ("policy", "passes"),
    [
        (TYPO_READ, False),
        (AMOUNT_READ, False),  # amount exists on Expense only
        (UNGUARDED, False),  # optional attribute read without has
        # Finding: behind `has`, an attribute the schema does not declare is simply false, so the typo and the
        # wrong-type read both validate and silently never apply. Our compiler rejects the unknown path.
        (TYPO_GUARDED, True),
        (AMOUNT_GUARDED, True),
    ],
    ids=["typo-read", "attribute-of-another-type", "unguarded-optional", "typo-guarded", "amount-guarded"],
)
def test_s_8_03_what_the_validator_catches_and_what_a_has_guard_hides(policy: str, passes: bool) -> None:
    assert validate(policy).validation_passed is passes


@pytest.mark.skipif(not AVAILABLE, reason=UNAVAILABLE_REASON)
def test_the_naive_g1_is_refused_by_the_validator() -> None:
    naive = (CEDAR_DIR / "naive" / "g1-inactive-subject.cedar").read_text(encoding="utf-8")
    assert validate(naive).validation_passed is False


def _block(text: str, keyword: str) -> str:
    match = re.search(keyword + r"\s*\{(.*?)\}\s*(?:unless|;|$)", text, re.DOTALL)
    assert match is not None, keyword
    return " ".join(match.group(1).split())


def test_s_8_07_b1_repeats_p11s_condition_exactly() -> None:
    by_id = {p.id: p for p in POLICIES}
    assert _block(by_id["b1-ops-break-glass"].text, "unless") == _block(
        by_id["p11-ops-console-admin"].text, "when"
    )


def test_our_compiler_rejects_the_typo_cedar_lets_through_behind_has() -> None:
    doc = SEED_DOCS["p10-ops-console-read"] | {
        "condition": {"attr": "subject.departement", "op": "eq", "value": "x"}
    }
    with pytest.raises(CompileError, match="departement"):
        compile_release([VersionedPolicy(Policy.model_validate_json(json.dumps(doc)), 1)], [])
