"""Pure simulator parts: ``parse_shown`` inverts ``show``, what-if overrides (S-7-03 to S-7-05), records
read back for replay, memoization, and the impact report on hand-made pairs."""

import json
import uuid
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from authz_core.decision.combiner import RiskView, Step
from authz_core.decision.pipeline import decide
from authz_core.model import Effect, ReasonCode, RiskLevel
from authz_core.pip.attributes import Attributes, AttributeValue
from authz_core.policy.catalog import CATALOG, Kind
from authz_core.policy.codec import decode_attributes
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import NamedCondition, Policy
from authz_core.policy.trace import MISSING, parse_shown, show
from authz_core.risk.settings import LevelThresholds
from authz_core.simulation.impact import SAMPLES_PER_TRANSITION, ImpactReport, culprits
from authz_core.simulation.overrides import OverrideError, apply_overrides, risk_override
from authz_core.simulation.replay import (
    Memo,
    NotReplayable,
    RecordedDecision,
    read_record,
    reconstruct,
    replay_one,
)

REPOSITORY = Path(__file__).resolve().parents[4]
SEED = REPOSITORY / "packages" / "pdp-service" / "seed"


def release(no: int, edit: dict[str, Any] | None = None) -> Any:
    """The seed release; ``edit`` replaces whole policy documents by id (version 2 of that policy)."""
    edit = edit or {}
    policies = []
    for path in sorted(SEED.glob("policies/*.json")):
        doc = json.loads(path.read_bytes())
        if doc["id"] in edit:
            policies.append(VersionedPolicy(Policy.model_validate_json(json.dumps(edit[doc["id"]](doc))), 2))
        else:
            policies.append(VersionedPolicy(Policy.model_validate_json(path.read_bytes()), 1))
    conditions = [
        NamedCondition.model_validate_json(p.read_bytes()) for p in sorted(SEED.glob("conditions/*.json"))
    ]
    return compile_release(policies, conditions, release_no=no)


RELEASE = release(1)
CASES: dict[str, dict[str, Any]] = {
    c["id"]: c
    for c in json.loads((REPOSITORY / "tests/fixtures/policy-scenarios.json").read_text(encoding="utf-8"))[
        "cases"
    ]
}
LOW = RiskView(RiskLevel.LOW, None)


def bag(case_id: str) -> Attributes:
    return decode_attributes(CASES[case_id]["attributes"])


# parse_shown -------------------------------------------------------------------------------------------

TOKEN = st.from_regex(r"[a-z0-9][a-z0-9_-]{0,15}", fullmatch=True)


def values_of(kind: Kind, enum_values: tuple[str, ...]) -> st.SearchStrategy[Any]:
    strategies: dict[Kind, st.SearchStrategy[Any]] = {
        Kind.STRING: TOKEN,
        Kind.INT: st.integers(0, 10**9),
        Kind.BOOL: st.booleans(),
        Kind.DECIMAL: st.decimals(min_value=0, max_value=10**6, places=2, allow_nan=False),
        Kind.DATETIME: st.datetimes(
            min_value=datetime(2020, 1, 1),  # noqa: DTZ001
            max_value=datetime(2030, 1, 1),  # noqa: DTZ001
            timezones=st.just(UTC),
        ),
        Kind.IP: st.ip_addresses(),
        Kind.STRING_SET: st.frozensets(TOKEN, max_size=5),
        Kind.ENUM: st.sampled_from(enum_values or ("x",)),
    }
    return strategies[kind]


@settings(deadline=None)  # the first example compiles regexes; timing is not what this checks
@given(
    st.sampled_from(sorted(CATALOG)).flatmap(
        lambda p: st.tuples(st.just(p), values_of(CATALOG[p].kind, CATALOG[p].values))
    )
)
def test_parse_shown_inverts_show_for_every_catalog_type(pair: tuple[str, AttributeValue]) -> None:
    path, value = pair
    assert parse_shown(show(value), CATALOG[path]) == value


def test_parse_shown_special_forms() -> None:
    assert parse_shown(MISSING, CATALOG["resource.amount"]) is None
    assert parse_shown("198.51.100.0/24", CATALOG["env.ip"]) == IPv4Address("198.51.100.0")
    assert parse_shown("2001:db8:1::/48", CATALOG["env.ip"]) == IPv6Address("2001:db8:1::")
    assert parse_shown("[]", CATALOG["resource.tags"]) == frozenset()
    for text, path in [
        ("yes", "env.break_glass"),
        ("SECRET", "resource.sensitivity"),
        ("a, b", "subject.groups"),
    ]:
        with pytest.raises(ValueError, match="cannot be a shown"):
            parse_shown(text, CATALOG[path])
    with pytest.raises(ValueError, match="without zone"):
        parse_shown("2026-11-23T09:00:00", CATALOG["env.time"])


# what-if -----------------------------------------------------------------------------------------------


def test_s_7_03_what_if_amount_4000_moves_bob_from_p6_to_p5() -> None:
    before = decide(bag("D-21"), RELEASE, LOW)
    assert before.evaluation.matched == ("p6-expense-approve-director@1",)
    assert before.outcome.decision is Effect.STEP_UP  # P6 demands MFA, bob has a password session
    attrs, overridden = apply_overrides(bag("D-21"), {"resource.amount": "4000.00"})
    after = decide(attrs, RELEASE, LOW)
    assert overridden == {"resource.amount"}
    assert after.evaluation.matched == ("p5-expense-approve-manager@1",)
    assert (after.outcome.decision, after.outcome.step) == (Effect.ALLOW, Step.MATRIX_ALLOW)


def test_s_7_04_what_if_risk_high_on_a_high_resource_denies() -> None:
    attrs = bag("D-06")  # bob reads a HIGH document
    risk = risk_override({"level": "HIGH"}, LevelThresholds())
    out = decide(attrs, RELEASE, risk).outcome
    assert (out.decision, out.reasons[-1]) == (Effect.DENY, ReasonCode.RISK_TOO_HIGH_FOR_SENSITIVITY)
    rescued = decide(
        attrs, RELEASE, risk_override({"level": "HIGH", "projected_level": "LOW"}, LevelThresholds())
    )
    assert rescued.outcome.decision is Effect.STEP_UP  # decision-model.md step 6


def test_null_override_makes_the_attribute_missing() -> None:
    attrs, _ = apply_overrides(bag("D-20"), {"resource.owner_manager_id": None})
    assert "resource.owner_manager_id" not in attrs
    assert decide(attrs, RELEASE, LOW).outcome.reasons == (ReasonCode.NO_APPLICABLE_POLICY,)


@pytest.mark.parametrize(
    ("overrides", "path"),
    [
        ({"resource.colour": "red"}, "resource.colour"),  # not in the catalog
        ({"resource.amount": 4000.5}, "resource.amount"),  # floats are refused: decimals are strings
        ({"resource.amount": "lots"}, "resource.amount"),
        ({"resource.amount": "NaN"}, "resource.amount"),
        ({"env.auth_age_seconds": True}, "env.auth_age_seconds"),
        ({"resource.sensitivity": "SECRET"}, "resource.sensitivity"),
        ({"env.time": "2026-11-23T09:00:00"}, "env.time"),
        ({"subject.groups": "admins"}, "subject.groups"),
        ({"env.ip": "not-an-ip"}, "env.ip"),
        ({"resource.id": "exp-1"}, "resource.id"),  # identifies the request
    ],
)
def test_s_7_05_bad_overrides_are_refused_with_their_path(overrides: dict[str, Any], path: str) -> None:
    with pytest.raises(OverrideError) as info:
        apply_overrides(bag("D-20"), overrides)
    assert info.value.path == path


def test_risk_override_forms() -> None:
    t = LevelThresholds()
    assert risk_override({"score": 72, "projected_score": 20}, t) == RiskView(RiskLevel.HIGH, RiskLevel.LOW)
    assert risk_override({"score": 29}, t) == RiskView(RiskLevel.LOW, None)
    assert risk_override({"available": False}, t) == RiskView.unavailable()
    bad_specs: list[dict[str, Any]] = [
        {},
        {"level": "HIGH", "score": 70},
        {"score": 101},
        {"score": "70"},
        {"level": "SEVERE"},
        {"level": "HIGH", "projected_score": 3},
        {"available": False, "level": "LOW"},
        {"colour": 1},
    ]
    for bad in bad_specs:
        with pytest.raises(OverrideError):
            risk_override(bad, t)


# replay ------------------------------------------------------------------------------------------------

AT = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)


def detail_for(case_id: str, *, risk: str = "LOW", used: dict[str, str] | None = None) -> dict[str, Any]:
    """The detail the PDP would have stored for a fixture case (shape of audit/build.py ``detail``)."""
    request = CASES[case_id]["request"]
    attrs = bag(case_id)
    trace = decide(attrs, RELEASE, LOW).evaluation
    read = {p for t in trace.trace for leaf in t.leaves for p in leaf.values}
    ctx = request["context"]
    return {
        "request": {
            "subject": request["subject"]["id"],
            "resource": request["resource"],
            "action": request["action"],
            "context": {
                "ip_network": "198.51.100.0/24",
                "network_type": attrs.get("env.network_type"),
                "country": attrs.get("env.country"),
                "session_id": ctx["session_id"],
                "device_id": ctx.get("device_id"),
                "acr": ctx["acr"],
                "auth_time": ctx["auth_time"],
                "channel": ctx["channel"],
                "break_glass": ctx.get("break_glass", False),
                "ticket_id": ctx.get("ticket_id"),
            },
        },
        "attributes_used": used if used is not None else {p: show(attrs.get(p)) for p in sorted(read)},
        "combining": {"result": trace.result.value},
        "matrix": {
            "risk_level": risk,
            "projected_level": None,
            "risk_available": True,
            "sensitivity": attrs.get("resource.sensitivity", "HIGH"),
            "step_up_possible": attrs.get("subject.mfa_enrolled") is True and ctx["channel"] == "web",
        },
    }


def recorded(case_id: str, decision: str = "ALLOW", **kw: Any) -> RecordedDecision:
    return RecordedDecision(uuid.uuid4(), AT, decision, 1, False, detail_for(case_id, **kw))


def test_a_record_reads_back_to_the_bag_its_policies_saw() -> None:
    inputs = read_record(recorded("D-20"))
    assert not isinstance(inputs, NotReplayable)
    attrs = reconstruct(inputs, None, None, None)  # no PIP at all: the record alone must suffice
    original = bag("D-20")
    for path in inputs.recorded:
        assert attrs.get(path) == original.get(path), path
    assert attrs["env.ip"] == IPv4Address("198.51.100.0")  # the truncated network stands in for the IP
    assert decide(attrs, RELEASE, inputs.risk).outcome.decision is Effect.ALLOW


def test_recorded_values_win_over_today_and_missing_stays_missing() -> None:
    used = {"resource.owner_manager_id": "bob", "resource.amount": MISSING, "subject.groups": "[employees]"}
    inputs = read_record(recorded("D-20", used=used))
    assert not isinstance(inputs, NotReplayable)
    attrs = reconstruct(inputs, None, None, None)
    assert "resource.amount" not in attrs
    assert attrs["subject.groups"] == frozenset({"employees"})


def test_s_7_08_replay_uses_the_recorded_risk() -> None:
    inputs = read_record(recorded("D-02", risk="CRITICAL"))
    assert not isinstance(inputs, NotReplayable)
    out = replay_one(inputs, subject=None, resource=None, device=None, baseline=RELEASE, candidate=RELEASE)
    assert out.baseline.outcome.reasons[-1] is ReasonCode.RISK_CRITICAL


def test_records_that_cannot_be_replayed() -> None:
    failure = detail_for("D-20") | {"combining": None}
    assert read_record(RecordedDecision(uuid.uuid4(), AT, "DENY", 1, False, failure)) is NotReplayable.FAILURE
    unreleased = RecordedDecision(uuid.uuid4(), AT, "DENY", None, False, detail_for("D-20"))
    assert read_record(unreleased) is NotReplayable.NO_RELEASE
    hit = RecordedDecision(uuid.uuid4(), AT, "ALLOW", 1, True, detail_for("D-20") | {"attributes_used": {}})
    assert read_record(hit) is NotReplayable.ORIGIN_MISSING
    broken = detail_for("D-20") | {"attributes_used": {"resource.amount": "lots"}}
    assert (
        read_record(RecordedDecision(uuid.uuid4(), AT, "ALLOW", 1, False, broken)) is NotReplayable.MALFORMED
    )


def test_a_cache_hit_replays_with_its_origin_attributes_and_a_replaced_decision_counts_as_decided() -> None:
    origin = detail_for("D-20")
    hit = RecordedDecision(uuid.uuid4(), AT, "ALLOW", 1, True, origin | {"attributes_used": {}}, origin)
    inputs = read_record(hit)
    assert not isinstance(inputs, NotReplayable)
    assert inputs.recorded["resource.owner_manager_id"] == "bob"
    audit_down = origin | {"replaced": {"decision": "ALLOW", "reasons": ["POLICY_PERMIT"]}}
    replaced = read_record(RecordedDecision(uuid.uuid4(), AT, "DENY", 1, False, audit_down))
    assert not isinstance(replaced, NotReplayable)
    assert replaced.recorded_decision is Effect.ALLOW


def test_paths_a_new_policy_reads_that_the_record_lacks_are_reconstructed() -> None:
    inputs = read_record(recorded("D-20", used={}))  # a record from before any policy read these paths
    assert not isinstance(inputs, NotReplayable)
    out = replay_one(inputs, subject=None, resource=None, device=None, baseline=RELEASE, candidate=RELEASE)
    # Without subject attributes G1 is INDETERMINATE and decides: its reads are the reconstructed ones.
    assert "subject.employment_status" in out.reconstructed
    assert not out.reconstructed & {"env.time", "resource.sensitivity"}  # request and matrix paths


def test_memo_reuses_time_independent_pairs_only() -> None:
    memo = Memo()
    later = RecordedDecision(uuid.uuid4(), AT + timedelta(hours=1), "ALLOW", 1, False, detail_for("D-20"))
    for record in (recorded("D-20"), later):
        inputs = read_record(record)
        assert not isinstance(inputs, NotReplayable)
        replay_one(
            inputs, subject=None, resource=None, device=None, baseline=RELEASE, candidate=RELEASE, memo=memo
        )
    # Same bag except env.time and env.auth_age_seconds differ by an hour: the age is in the signature.
    assert (memo.hits, memo.misses) == (0, 2)
    again = read_record(later)
    assert not isinstance(again, NotReplayable)
    replay_one(
        again, subject=None, resource=None, device=None, baseline=RELEASE, candidate=RELEASE, memo=memo
    )
    assert memo.hits == 1
    clock = Memo()
    dave = read_record(recorded("D-16"))  # G5 reads the clock for contractors
    assert not isinstance(dave, NotReplayable)
    for _ in range(2):
        replay_one(
            dave, subject=None, resource=None, device=None, baseline=RELEASE, candidate=RELEASE, memo=clock
        )
    assert (clock.hits, len(clock)) == (0, 0)


# impact ------------------------------------------------------------------------------------------------

RAISED = release(
    2,
    {
        "p5-expense-approve-manager": lambda d: (
            d
            | {
                "condition": {
                    "all": [
                        d["condition"]["all"][0],
                        {"attr": "resource.amount", "op": "lte", "value": "8000.00"},
                    ]
                }
            }
        )
    },
)


def test_impact_of_raising_p5s_limit_on_bobs_approvals() -> None:
    report = ImpactReport()
    for case_id in ("D-20", "D-21", "D-23"):
        inputs = read_record(recorded(case_id))
        assert not isinstance(inputs, NotReplayable)
        report.add(
            replay_one(inputs, subject=None, resource=None, device=None, baseline=RELEASE, candidate=RAISED)
        )
    report.skip(NotReplayable.FAILURE)
    summary = report.to_json()
    cells = {(t["from"], t["to"]): t["count"] for t in summary["transitions"]}
    # D-21: 7,200 EUR is now under P5's limit, P5 and P6 both permit; P6's step-up still applies.
    assert cells == {
        (a, b): 0 for a in ("ALLOW", "STEP_UP", "DENY") for b in ("ALLOW", "STEP_UP", "DENY")
    } | {("ALLOW", "ALLOW"): 1, ("STEP_UP", "STEP_UP"): 1, ("DENY", "DENY"): 1}
    assert (summary["rows"], summary["replayed"], summary["changed"]) == (4, 3, 0)
    assert summary["not_replayable"] == {NotReplayable.FAILURE.value: 1}


def test_culprits_name_the_policy_that_flipped() -> None:
    withdrawn = release(3, {"p5-expense-approve-manager": lambda d: d | {"enabled": False}})
    inputs = read_record(recorded("D-20"))
    assert not isinstance(inputs, NotReplayable)
    out = replay_one(inputs, subject=None, resource=None, device=None, baseline=RELEASE, candidate=withdrawn)
    assert (out.baseline.outcome.decision, out.candidate.outcome.decision) == (Effect.ALLOW, Effect.DENY)
    assert culprits(out.baseline.evaluation, out.candidate.evaluation) == ("p5-expense-approve-manager",)
    report = ImpactReport()
    for _ in range(SAMPLES_PER_TRANSITION + 5):
        report.add(out)
    summary = report.to_json()
    assert summary["changed"] == SAMPLES_PER_TRANSITION + 5
    assert summary["by_policy"] == [
        {"policy": "p5-expense-approve-manager", "changed": SAMPLES_PER_TRANSITION + 5}
    ]
    assert summary["by_subject"] == [{"subject": "bob", "changed": SAMPLES_PER_TRANSITION + 5}]
    assert len(report.samples["ALLOW->DENY"]) == SAMPLES_PER_TRANSITION
    assert report.reproduced == SAMPLES_PER_TRANSITION + 5


def test_an_override_cannot_give_a_resource_an_attribute_its_type_cannot_have() -> None:
    """Module 8 gap 5: Cedar's schema refuses an amount on a document; so does the what-if now."""
    with pytest.raises(OverrideError) as info:
        apply_overrides(bag("D-02"), {"resource.amount": "10.00"})  # D-02 is a document
    assert (info.value.path, str(info.value)) == (
        "resource.amount",
        "resource.amount: exists only on expense, not on document",
    )
    attrs, _ = apply_overrides(bag("D-20"), {"resource.amount": "10.00"})  # an expense
    assert str(attrs["resource.amount"]) == "10.00"
    removed, _ = apply_overrides(bag("D-20"), {"resource.amount": None})
    assert "resource.amount" not in removed
