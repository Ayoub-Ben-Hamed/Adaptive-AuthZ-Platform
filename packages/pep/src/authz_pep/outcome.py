"""What the PEP does with a PDP answer: four outcomes, each mapped to one HTTP behavior by the app."""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID


@dataclass(frozen=True, slots=True)
class Allow:
    """The PDP allowed the request: run the handler."""

    decision_id: UUID
    reasons: tuple[str, ...]
    advice: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class StepUp:
    """The user must authenticate with ``acr`` not longer ago than ``max_age`` seconds, then retry."""

    decision_id: UUID
    reasons: tuple[str, ...]
    acr: str
    max_age: int


@dataclass(frozen=True, slots=True)
class Deny:
    """The request is refused; ``terminate_session`` means the PEP must also end the session."""

    decision_id: UUID
    reasons: tuple[str, ...]
    terminate_session: bool = False


class Cause(StrEnum):
    """Why no usable decision came back. Every cause denies; the cause only reaches logs and metrics."""

    TIMEOUT = "timeout"
    CONNECT = "connect"
    TRANSPORT = "transport"
    RATE_LIMITED = "rate_limited"
    REJECTED = "rejected"  # 401 or 403: this PEP's key is wrong or revoked
    HTTP_STATUS = "http_status"
    MALFORMED = "malformed"
    NOT_ENFORCED = "not_enforced"  # middleware mode, but no decision reached the route: misconfiguration


@dataclass(frozen=True, slots=True)
class Unavailable:
    """No usable decision (PDP down, slow, overloaded, broken): fail closed with 503."""

    cause: Cause
    status: int | None = None
    retry_after: int | None = None


Outcome = Allow | StepUp | Deny | Unavailable
"""Closed set: callers ``match`` on it, and mypy checks every case is handled."""
