"""Lenient wire model of ``POST /api/v1/authorize`` responses and its strict reading into an outcome.

Lenient where the API may grow (new reason codes, new fields), strict where a misunderstanding could
grant access: an unknown decision value or an obligation this PEP cannot fulfill becomes a DENY.
"""

from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from authz_pep.outcome import Allow, Deny, Outcome, StepUp

SUPPORTED_ACR = frozenset({"mfa"})
"""Authentication strengths this PEP can obtain from the user (the simulated MFA)."""

Code = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]


class WireDecision(BaseModel):
    """The response body as sent. Extra members are ignored so additive API changes do not break PEPs."""

    model_config = ConfigDict(strict=True, frozen=True, extra="ignore")

    decision_id: UUID
    decision: str
    reasons: tuple[Code, ...] = Field(min_length=1)
    obligations: tuple[dict[str, Any], ...] = ()
    advice: tuple[str, ...] = ()


def parse_decision(body: bytes) -> WireDecision:
    """Parse in JSON mode (a UUID arrives as a string). Raises ``pydantic.ValidationError``."""
    return WireDecision.model_validate_json(body)


def to_outcome(wire: WireDecision) -> Outcome:
    """Read a decision the way an enforcement point must: anything not understood denies."""
    step_up: tuple[str, int] | None = None
    terminate = False
    understood = True
    for obligation in wire.obligations:
        match obligation:
            case {"type": "STEP_UP", "acr": str(acr), "max_age": int(max_age)} if (
                acr in SUPPORTED_ACR
                and not isinstance(max_age, bool)  # JSON true would match int(...)
                and 0 < max_age <= 86_400
                and step_up is None
            ):
                step_up = (acr, max_age)
            case {"type": "TERMINATE_SESSION"}:
                terminate = True
            case _:
                # XACML 3.0 section 7.18: a PEP that cannot fulfill an obligation must not permit.
                understood = False

    reasons = wire.reasons
    if terminate or not understood:
        return Deny(wire.decision_id, reasons, terminate_session=terminate)
    match wire.decision:
        case "ALLOW" if step_up is None:
            return Allow(wire.decision_id, reasons, wire.advice)
        case "STEP_UP" if step_up is not None:
            return StepUp(wire.decision_id, reasons, acr=step_up[0], max_age=step_up[1])
        case _:
            # DENY, an unknown value, ALLOW carrying a step-up, or STEP_UP without one.
            return Deny(wire.decision_id, reasons)
