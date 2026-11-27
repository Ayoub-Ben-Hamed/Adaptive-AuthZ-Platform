"""Evaluation results and the trace that explains them."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from authz_core.model.decision import StepUpObligation
from authz_core.model.enums import PolicyResult
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.model import Tier


class Truth(StrEnum):
    """Kleene three-valued truth: UNKNOWN when a needed attribute is missing."""

    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


class Outcome(StrEnum):
    """Result of one policy. INDETERMINATE is split by which effect could not be ruled out (XACML 3.0)."""

    PERMIT = "PERMIT"
    DENY = "DENY"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INDETERMINATE_P = "INDETERMINATE_P"
    INDETERMINATE_D = "INDETERMINATE_D"


MISSING = "<missing>"


def show(value: AttributeValue | None) -> str:
    """Stable text form of a value for the trace: sets sorted, times in ISO 8601, missing marked."""
    match value:
        case None:
            return MISSING
        case bool():
            return "true" if value else "false"
        case frozenset():
            return "[" + ", ".join(sorted(value)) + "]"
        case datetime():
            return value.isoformat()
        case _:
            return str(value)


@dataclass(frozen=True, slots=True)
class LeafTrace:
    """One leaf: the expression, the attribute values it read, and its truth."""

    expr: str
    values: dict[str, str]
    truth: Truth


@dataclass(frozen=True, slots=True)
class PolicyTrace:
    """One candidate policy: its outcome, the condition's truth, the leaves, or the error type."""

    policy: str
    tier: Tier
    outcome: Outcome
    truth: Truth | None
    leaves: tuple[LeafTrace, ...] = ()
    error: str | None = None


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    """Policy result of one request: what the combiner (Module 4) needs, plus the explanation."""

    result: PolicyResult
    tier: Tier | None
    matched: tuple[str, ...]
    obligations: tuple[StepUpObligation, ...]
    advice: tuple[str, ...]
    trace: tuple[PolicyTrace, ...] = field(default=())
    release: int | None = None
