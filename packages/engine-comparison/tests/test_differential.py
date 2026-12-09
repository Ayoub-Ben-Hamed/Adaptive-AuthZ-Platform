"""S-8-04: the 56 cases of the scenario fixture, unchanged, through our evaluator and Cedar. Every
discrepancy is listed and classified in ``tests/fixtures/engine-discrepancies.json``; an unlisted one fails,
and so does a listed one that disappeared (the file must not go stale)."""


import pytest

from authz_compare.diff import DISCREPANCIES, Discrepancy, Kind, differ, known, matches
from authz_compare.engine import AVAILABLE, UNAVAILABLE_REASON
from authz_compare.fixture import cases, seed_release
from authz_compare.runner import CedarEvaluator
from authz_core.policy.codec import decode_attributes
from authz_core.policy.combining import evaluate

pytestmark = pytest.mark.skipif(not AVAILABLE, reason=UNAVAILABLE_REASON)

CASES = cases()


@pytest.fixture(scope="module")
def found() -> dict[str, Discrepancy]:
    release, cedar = seed_release(), CedarEvaluator()
    out: dict[str, Discrepancy] = {}
    for case in CASES:
        bag = decode_attributes(case["attributes"])
        diff = differ(case["id"], evaluate(release, bag), cedar.evaluate(bag))
        if diff is not None:
            out[case["id"]] = diff
    return out


def test_s_8_04_every_discrepancy_is_listed_and_every_listed_one_occurs(
    found: dict[str, Discrepancy],
) -> None:
    listed = known()
    assert sorted(found) == sorted(listed), f"unlisted or stale; see {DISCREPANCIES}"
    for case, diff in found.items():
        assert matches(listed[case], diff), (case, diff.ours.as_json(), diff.cedar.as_json())


def test_each_entry_is_classified_with_a_reason() -> None:
    for case, entry in known().items():
        assert Kind(entry["class"]), case
        assert len(entry["reason"]) > 40, case


def test_no_open_bug_remains() -> None:
    bugs = [c for c, e in known().items() if e["class"] in (Kind.BUG_OURS.value, Kind.BUG_TRANSLATION.value)]
    assert bugs == [], "a bug is fixed, not listed"


def test_the_fixture_is_the_fixture() -> None:
    """Both engines read the same 56 cases; the count guards against a filtered copy."""
    assert len(CASES) == 56
    assert len({c["id"] for c in CASES}) == 56
