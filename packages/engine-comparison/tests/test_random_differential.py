"""S-8-06: Hypothesis bags through both engines. A bag starts from a fixture case; attributes are dropped
and values redrawn from the seed vocabulary (times across daylight saving, CIDR edges, tickets the regex and
``like`` judge differently, every action and resource type). A discrepancy is accepted only when a
counterfactual explains it: with the ticket made valid for both engines, they agree (the regex gap of X-21).
Any other discrepancy fails: it is a bug in one of the engines or in the translation.
S-8-05: the naive, unguarded G1 lets an unknown subject read a company document."""

from datetime import UTC, datetime
from decimal import Decimal
from ipaddress import ip_address
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from authz_compare.diff import differ
from authz_compare.engine import AVAILABLE, UNAVAILABLE_REASON
from authz_compare.fixture import cases, seed_release
from authz_compare.runner import CEDAR_DIR, CedarEvaluator, load, parse
from authz_core.model.enums import PolicyResult
from authz_core.pip.attributes import Attributes, AttributeValue
from authz_core.policy.codec import decode_attributes
from authz_core.policy.combining import evaluate

pytestmark = pytest.mark.skipif(not AVAILABLE, reason=UNAVAILABLE_REASON)

RELEASE = seed_release()
CASES = cases()
IDENTITY = ("action", "resource.type", "subject.id", "resource.id")
VOCABULARY: dict[str, st.SearchStrategy[Any]] = {
    "action": st.sampled_from(["read", "create", "update", "delete", "approve", "export", "admin"]),
    "resource.type": st.sampled_from(["document", "expense", "payroll_export", "ops_console"]),
    "subject.department": st.sampled_from(["finance", "hr", "engineering", "sales", "company"]),
    "resource.department": st.sampled_from(["finance", "hr", "engineering", "sales", "company"]),
    "subject.employment_type": st.sampled_from(["EMPLOYEE", "CONTRACTOR", "SERVICE"]),
    "subject.employment_status": st.sampled_from(["ACTIVE", "SUSPENDED", "TERMINATED"]),
    "subject.clearance": st.sampled_from(["LOW", "MEDIUM", "HIGH"]),
    "resource.sensitivity": st.sampled_from(["LOW", "MEDIUM", "HIGH"]),
    "subject.groups": st.frozensets(
        st.sampled_from(
            [
                "employees",
                "finance-directors",
                "finance-analysts",
                "payroll-admins",
                "sre-oncall",
                "finance-managers",
            ]
        ),
        max_size=4,
    ),
    "resource.tags": st.frozensets(st.sampled_from(["legal-hold", "quarterly", "draft"]), max_size=2),
    "resource.owner_id": st.sampled_from(["alice", "bob", "carol", "dave", "erin"]),
    "resource.owner_manager_id": st.sampled_from(["alice", "bob", "carol", "dave", "erin"]),
    "subject.id": st.sampled_from(["alice", "bob", "carol", "dave", "erin", "mallory"]),
    "resource.amount": st.decimals(
        min_value=0, max_value=20000, places=2, allow_nan=False, allow_infinity=False
    ),
    "subject.break_glass_eligible": st.booleans(),
    "env.time": st.datetimes(
        min_value=datetime(2026, 1, 1),  # noqa: DTZ001 (Hypothesis attaches the zone)
        max_value=datetime(2026, 12, 31),  # noqa: DTZ001
        timezones=st.just(UTC),
    ).map(lambda d: d.replace(second=0, microsecond=0)),
    "env.ip": st.sampled_from(
        [
            "198.51.100.10",
            "198.51.100.63",
            "198.51.100.64",
            "198.51.100.130",
            "203.0.113.10",
            "10.20.1.5",
            "10.21.0.1",
        ]
    ).map(ip_address),
    "env.channel": st.sampled_from(["web", "api"]),
    "env.device_managed": st.booleans(),
    "env.break_glass": st.booleans(),
    "env.ticket_id": st.sampled_from(["INC-1", "INC-4711", "INC-12345678901", "INC-abc", "urgent", "inc-1"]),
}


@st.composite
def bags(draw: st.DrawFn) -> Attributes:
    case = draw(st.sampled_from(CASES))
    values: dict[str, AttributeValue] = dict(decode_attributes(case["attributes"]))
    for path, strategy in VOCABULARY.items():
        if draw(st.integers(0, 3)) == 0:  # redraw about one attribute in four
            values[path] = draw(strategy)
    for path in sorted(values):
        if path not in IDENTITY and draw(st.integers(0, 9)) == 0:  # drop about one in ten
            del values[path]
    if values["resource.type"] != "expense":
        # The data model: only expenses have an amount (a CHECK in Postgres). Cedar enforces it per request
        # through the schema (test below); our catalog does not, so the generator respects it for both.
        values.pop("resource.amount", None)
    return Attributes(values)


def regex_gap_explains(bag: Attributes, cedar: CedarEvaluator) -> bool:
    """With a ticket both engines accept, do they agree? Then the regex gap alone made the difference."""
    valid = Attributes(dict(bag) | {"env.ticket_id": "INC-1"}) if "env.ticket_id" in bag else bag
    return valid is not bag and differ("cf", evaluate(RELEASE, valid), cedar.evaluate(valid)) is None


CEDAR = CedarEvaluator()


@settings(max_examples=500, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(bags())
def test_s_8_06_random_bags_differ_only_by_the_regex_gap(bag: Attributes) -> None:
    diff = differ("random", evaluate(RELEASE, bag), CEDAR.evaluate(bag))
    if diff is not None:
        assert regex_gap_explains(bag, CEDAR), (dict(bag), diff.ours.as_json(), diff.cedar.as_json())


def test_s_8_05_the_naive_forbid_fails_open() -> None:
    """Without the has-guard (and without the schema that would refuse it), Cedar skips G1 for a subject the
    PIP does not know, and P1 lets them read a company document. Our engine denies (G1 UNKNOWN)."""
    naive = [p for p in load() if not p.id.startswith("g1-")]
    naive += parse((CEDAR_DIR / "naive" / "g1-inactive-subject.cedar").read_text(encoding="utf-8"))
    unguarded = CedarEvaluator(naive, schema=False)
    stranger = Attributes(
        {
            "action": "read",
            "resource.type": "document",
            "resource.id": "doc-handbook",
            "subject.id": "mallory",
            "resource.department": "company",
            "resource.sensitivity": "LOW",
            "env.time": datetime(2026, 11, 23, 9, 0, tzinfo=UTC),
            "env.break_glass": False,
            "env.device_managed": False,
        }
    )
    ours = evaluate(RELEASE, stranger)
    assert (ours.result, ours.matched) == (PolicyResult.INDETERMINATE, ("g1-inactive-subject@1",))
    assert CEDAR.evaluate(stranger).result is PolicyResult.INDETERMINATE  # the faithful translation agrees
    naive_answer = unguarded.evaluate(stranger)
    assert (naive_answer.result, naive_answer.matched) == (PolicyResult.PERMIT, ("p1-company-documents",))


def test_cedar_refuses_entity_data_its_schema_does_not_allow() -> None:
    """Found by S-8-06: an amount on a document. Cedar validates the request's entities against the schema
    and every policy errors (INDETERMINATE); our engine accepts the bag and the amount is simply never read.
    The gap behind it, attributes typed per resource type, is ranked in gap-analysis.md."""
    bag = Attributes(
        {
            "action": "read",
            "resource.type": "document",
            "resource.id": "doc-legal-7",
            "subject.id": "bob",
            "resource.amount": Decimal("0.00"),
        }
    )
    assert CEDAR.evaluate(bag).result is PolicyResult.INDETERMINATE
    assert evaluate(RELEASE, bag).result is PolicyResult.INDETERMINATE  # G1: bob's status is unknown here
    known_subject = Attributes(
        dict(bag)
        | {
            "subject.employment_status": "ACTIVE",
            "subject.employment_type": "EMPLOYEE",
            "subject.department": "finance",
            "resource.department": "company",
            "resource.sensitivity": "LOW",
        }
    )
    assert evaluate(RELEASE, known_subject).result is PolicyResult.PERMIT  # P1; the amount is ignored
    assert CEDAR.evaluate(known_subject).result is PolicyResult.INDETERMINATE  # refused as a whole
