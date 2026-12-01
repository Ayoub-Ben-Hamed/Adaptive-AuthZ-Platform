"""Reading decisions: lenient on additions, strict on anything that could grant by misunderstanding."""

import json
import uuid
from typing import Any

import pytest
from pydantic import ValidationError

from authz_core.model.decision import Decision, PolicySummary, StepUpObligation, TerminateSessionObligation
from authz_core.model.enums import Effect, PolicyResult, ReasonCode
from authz_pep.outcome import Allow, Deny, StepUp
from authz_pep.wire import parse_decision, to_outcome

DECISION_ID = "9b0c1d2e-3f40-4a5b-8c6d-7e8f9a0b1c2d"


def body(
    decision: str, reasons: list[str], obligations: list[dict[str, Any]] | None = None, **extra: Any
) -> bytes:
    return json.dumps(
        {
            "decision_id": DECISION_ID,
            "decision": decision,
            "reasons": reasons,
            "obligations": obligations or [],
            "advice": [],
            "policy": {"result": "PERMIT", "matched": [], "release": 1},
            "ttl_seconds": 0,
            **extra,
        }
    ).encode()


def outcome(raw: bytes) -> object:
    return to_outcome(parse_decision(raw))


def test_allow() -> None:
    assert outcome(body("ALLOW", ["POLICY_PERMIT"])) == Allow(uuid.UUID(DECISION_ID), ("POLICY_PERMIT",), ())


def test_step_up_carries_acr_and_max_age() -> None:
    raw = body("STEP_UP", ["POLICY_PERMIT"], [{"type": "STEP_UP", "acr": "mfa", "max_age": 300}])
    assert outcome(raw) == StepUp(uuid.UUID(DECISION_ID), ("POLICY_PERMIT",), acr="mfa", max_age=300)


def test_terminate_session_denies_and_terminates() -> None:
    raw = body("DENY", ["RISK_CRITICAL"], [{"type": "TERMINATE_SESSION"}])
    assert outcome(raw) == Deny(uuid.UUID(DECISION_ID), ("RISK_CRITICAL",), terminate_session=True)


def test_an_unknown_reason_code_and_an_unknown_member_are_accepted() -> None:
    """Additive API changes (new reason codes, new fields) must not turn every request into an outage."""
    raw = body("ALLOW", ["POLICY_PERMIT", "SOME_FUTURE_REASON"], future_field={"x": 1})
    assert isinstance(outcome(raw), Allow)


@pytest.mark.parametrize(
    ("decision", "obligations"),
    [
        pytest.param("ALLOW", [{"type": "WATERMARK_DOCUMENT"}], id="allow-with-unknown-obligation"),
        pytest.param("ALLOW", [{"type": "STEP_UP", "acr": "mfa", "max_age": 900}], id="allow-with-step-up"),
        pytest.param("STEP_UP", [], id="step-up-without-obligation"),
        pytest.param("STEP_UP", [{"type": "STEP_UP", "acr": "hwk", "max_age": 900}], id="unsupported-acr"),
        pytest.param("STEP_UP", [{"type": "STEP_UP", "acr": "mfa", "max_age": True}], id="boolean-max-age"),
        pytest.param("STEP_UP", [{"type": "STEP_UP", "acr": "mfa", "max_age": 0}], id="zero-max-age"),
        pytest.param("PERMIT", [], id="unknown-decision-value"),
        pytest.param("allow", [], id="wrong-case"),
    ],
)
def test_anything_not_understood_denies(decision: str, obligations: list[dict[str, Any]]) -> None:
    assert isinstance(outcome(body(decision, ["POLICY_PERMIT"], obligations)), Deny)


@pytest.mark.parametrize(
    "raw",
    [
        b"<html>gateway</html>",
        b'{"decision": "ALLOW"}',
        body("ALLOW", []),
        body("ALLOW", ["policy permit"]),
        json.dumps({"decision_id": 7, "decision": "ALLOW", "reasons": ["POLICY_PERMIT"]}).encode(),
    ],
    ids=["not-json", "no-id-no-reasons", "empty-reasons", "malformed-reason", "integer-id"],
)
def test_malformed_bodies_are_rejected(raw: bytes) -> None:
    with pytest.raises(ValidationError):
        parse_decision(raw)


@pytest.mark.parametrize(
    ("effect", "obligations", "expected"),
    [
        (Effect.ALLOW, (), Allow),
        (Effect.STEP_UP, (StepUpObligation(max_age=900),), StepUp),
        (Effect.DENY, (TerminateSessionObligation(),), Deny),
    ],
)
def test_contract_with_the_pdp_decision_model(
    effect: Effect, obligations: tuple[Any, ...], expected: type
) -> None:
    """Every body the PDP's own model can serialize is read as the matching outcome."""
    decision = Decision(
        decision_id=uuid.uuid4(),
        decision=effect,
        reasons=(ReasonCode.POLICY_PERMIT,),
        obligations=obligations,
        policy=PolicySummary(result=PolicyResult.PERMIT),
        ttl_seconds=0,
    )
    assert isinstance(outcome(decision.model_dump_json().encode()), expected)
