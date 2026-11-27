"""The decision the PDP returns, with invariants that keep it fail-closed."""

from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from authz_core.model.base import DomainModel
from authz_core.model.enums import Acr, Effect, PolicyResult, ReasonCode, RiskLevel


class StepUpObligation(DomainModel):
    """The PEP must obtain an authentication of strength ``acr`` not older than ``max_age`` seconds."""

    type: Literal["STEP_UP"] = "STEP_UP"
    acr: Acr = Acr.MFA
    max_age: int = Field(gt=0, le=86_400)


class TerminateSessionObligation(DomainModel):
    """The PEP must end the user's session (CRITICAL risk)."""

    type: Literal["TERMINATE_SESSION"] = "TERMINATE_SESSION"


Obligation = Annotated[StepUpObligation | TerminateSessionObligation, Field(discriminator="type")]
"""Discriminated union: the ``type`` tag selects the model, so errors name the exact variant."""


class PolicySummary(DomainModel):
    """Which policies decided and from which release."""

    result: PolicyResult
    matched: tuple[str, ...] = ()
    release: int | None = None


class RiskSummary(DomainModel):
    """Session risk at decision time."""

    score: int = Field(ge=0, le=100)
    level: RiskLevel


class Decision(DomainModel):
    """``POST /api/v1/authorize`` response body."""

    decision_id: UUID
    decision: Effect
    reasons: tuple[ReasonCode, ...] = Field(min_length=1)
    obligations: tuple[Obligation, ...] = ()
    advice: tuple[Literal["AUDIT_ALERT"], ...] = ()
    policy: PolicySummary
    risk: RiskSummary | None = None
    ttl_seconds: int = Field(ge=0, le=300)

    @model_validator(mode="after")
    def _fail_closed_invariants(self) -> Self:
        if self.policy.result is PolicyResult.NOT_EVALUATED and self.decision is not Effect.DENY:
            raise ValueError("an unevaluated request can only be DENY")
        if self.decision is Effect.ALLOW and self.policy.result is not PolicyResult.PERMIT:
            raise ValueError("ALLOW requires policy result PERMIT")
        if self.decision is Effect.STEP_UP and not any(
            isinstance(o, StepUpObligation) for o in self.obligations
        ):
            raise ValueError("STEP_UP requires a STEP_UP obligation")
        return self
