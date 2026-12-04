"""One audit record: the fact columns every dashboard query reads, plus the detail the explain view reads."""

from dataclasses import dataclass, field, fields
from datetime import datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

LATENCY_STEP = Decimal("0.01")


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """A decision as the PDP returned it. Chain fields are added by the writer at insert time."""

    decision_id: UUID
    decided_at: datetime
    correlation_id: str
    pep_id: str
    subject_id: str
    session_id: str
    resource_type: str
    resource_id: str
    action: str
    decision: str
    reasons: tuple[str, ...]
    policy_result: str
    latency_ms: Decimal
    cache_hit: bool = False
    sensitivity: str | None = None
    release_no: int | None = None
    applicable_policies: tuple[str, ...] = ()
    matched_policies: tuple[str, ...] = ()
    risk_score: int | None = None
    risk_level: str | None = None
    risk_rules: tuple[str, ...] = ()
    origin_decision_id: UUID | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def fact(self) -> dict[str, Any]:
        """Fact columns (everything but ``detail``), arrays as lists for the driver."""
        row: dict[str, Any] = {}
        for f in fields(self):
            if f.name == "detail":
                continue
            value = getattr(self, f.name)
            row[f.name] = list(value) if isinstance(value, tuple) else value
        return row


def latency(milliseconds: float) -> Decimal:
    """Latency rounded to the column's two decimals, so the hashed value equals the stored one."""
    return Decimal(str(milliseconds)).quantize(LATENCY_STEP)
