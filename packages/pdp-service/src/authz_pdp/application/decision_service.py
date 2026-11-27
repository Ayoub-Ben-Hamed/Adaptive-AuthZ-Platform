"""Decision use case. Module 1 ships a placeholder that can only deny; Module 4 replaces it."""

import uuid
from typing import Protocol

from authz_core.model import (
    AuthorizationRequest,
    Decision,
    Effect,
    PolicyResult,
    PolicySummary,
    ReasonCode,
)


class DecisionService(Protocol):
    """Turns a validated request into a decision."""

    async def decide(self, request: AuthorizationRequest) -> Decision:
        """Decide; implementations must never return ALLOW on error."""
        ...


class PlaceholderDecisionService:
    """No engine yet: every valid request is DENY ``NOT_EVALUATED``, so an early PEP grants nothing."""

    async def decide(self, request: AuthorizationRequest) -> Decision:
        return Decision(
            decision_id=uuid.uuid4(),
            decision=Effect.DENY,
            reasons=(ReasonCode.NOT_EVALUATED,),
            policy=PolicySummary(result=PolicyResult.NOT_EVALUATED),
            ttl_seconds=0,
        )
