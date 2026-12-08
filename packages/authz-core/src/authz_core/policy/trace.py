"""Evaluation results and the trace that explains them."""

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from ipaddress import ip_address, ip_network

from authz_core.model.decision import StepUpObligation
from authz_core.model.enums import PolicyResult
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.catalog import AttrType, Kind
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


def parse_shown(text: str, attr_type: AttrType) -> AttributeValue | None:
    """Inverse of ``show`` for a catalog type: how a replay reads back the values an audit record stored.

    ``<missing>`` is None. An IP stored as its truncated network (audit A6) reads back as the network
    address, so a replayed CIDR leaf narrower than /24 or /48 sees that address, not the original one.
    Set elements must not contain ", " (true of every group and tag the PIP produces). Raises ``ValueError``
    on text that the type cannot have produced.
    """
    if text == MISSING:
        return None
    match attr_type.kind:
        case Kind.BOOL if text in ("true", "false"):
            return text == "true"
        case Kind.INT:
            return int(text)
        case Kind.DECIMAL:
            return _decimal(text)
        case Kind.DATETIME:
            return _aware(datetime.fromisoformat(text))
        case Kind.IP:
            return ip_network(text, strict=False).network_address if "/" in text else ip_address(text)
        case Kind.STRING_SET if text.startswith("[") and text.endswith("]"):
            return frozenset(text[1:-1].split(", ")) if text != "[]" else frozenset()
        case Kind.ENUM if text in attr_type.values:
            return text
        case Kind.STRING:
            return text
    raise ValueError(f"{text!r} cannot be a shown {attr_type.kind.value}")


def _decimal(text: str) -> Decimal:
    try:
        return Decimal(text)
    except InvalidOperation as exc:
        raise ValueError(f"{text!r} cannot be a shown decimal") from exc


def _aware(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        raise ValueError("time without zone")
    return moment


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


class SkipReason(StrEnum):
    """Why a policy of the release was not evaluated for a request (``evaluate(..., explain=True)``)."""

    DISABLED = "disabled"
    TARGET = "target does not match"
    EARLIER_TIER_DECIDED = "an earlier tier decided"
    BREAK_GLASS_NOT_REQUESTED = "break-glass not requested"


@dataclass(frozen=True, slots=True)
class SkippedPolicy:
    """A policy of the release that did not take part, and why: the short-circuit is shown, not hidden."""

    policy: str
    tier: Tier
    reason: SkipReason


@dataclass(frozen=True, slots=True)
class TierTrace:
    """One tier: its algorithm, its combined outcome (None if not reached) and whether it was final."""

    tier: Tier
    algorithm: str
    outcome: Outcome | None
    final: bool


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
    skipped: tuple[SkippedPolicy, ...] = ()
    """Only with ``explain=True``: every policy of the release outside ``trace``."""
    tiers: tuple[TierTrace, ...] = ()
    """Only with ``explain=True``: the three tiers in order."""
