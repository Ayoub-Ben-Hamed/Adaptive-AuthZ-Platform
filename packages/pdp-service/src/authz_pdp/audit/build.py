"""Build an audit record from what the pipeline learned (plan A1, A6). Pure: no I/O, no clock reads.

Only what explains the decision is kept: the attributes the candidate policies read (not the whole bag),
the IP truncated to its /24 or /48 network, and never a key, cookie or ``Idempotency-Key``.
"""

import dataclasses
import ipaddress
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from authz_core.decision.combiner import RiskView, StepUpState
from authz_core.model import AuthorizationRequest, Decision, Sensitivity
from authz_core.pip.ipintel import IpInfo
from authz_core.policy.trace import EvaluationResult
from authz_core.risk.engine import RiskAssessment
from authz_pdp.audit.record import AuditRecord, latency

IPV4_PREFIX, IPV6_PREFIX = 24, 48
CORRELATION_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def truncate_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address | str) -> str:
    """The network an address belongs to, /24 for IPv4 and /48 for IPv6: enough to tell office from home
    or a hosting range in an investigation, not enough to single out a household."""
    address = ipaddress.ip_address(ip)
    prefix = IPV4_PREFIX if address.version == 4 else IPV6_PREFIX
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


_IP_TOKEN = re.compile(
    r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w.:])"
)


def scrub_ips(value: Any) -> Any:
    """Replace every IP address inside strings (risk reasons, rule details) by its truncated network."""

    def one(match: re.Match[str]) -> str:
        try:
            return truncate_ip(match.group(0))
        except ValueError:
            return match.group(0)

    match value:
        case str():
            return _IP_TOKEN.sub(one, value)
        case Mapping():
            return {k: scrub_ips(v) for k, v in value.items()}
        case list() | tuple():
            return [scrub_ips(v) for v in value]
        case _:
            return value


def correlation_id(header: str | None) -> str:
    """The caller's ``X-Request-Id`` if it is a safe token, otherwise a new UUIDv7. A caller-controlled
    value that fails the pattern is replaced, never stored, so it cannot inject text into logs or pages."""
    if header is not None and CORRELATION_ID.fullmatch(header):
        return header
    return str(uuid.uuid7())


def _text(value: Any) -> Any:
    """Detail values that are plain JSON and hash the same after JSONB: floats and decimals become strings,
    times UTC ISO strings (the JSONB serializer has no datetime, the canonical form has no float)."""
    match value:
        case float() | Decimal():
            return str(value)
        case datetime():
            return value.astimezone(UTC).isoformat()
        case Mapping():
            return {str(k): _text(v) for k, v in value.items()}
        case list() | tuple():
            return [_text(v) for v in value]
        case _:
            return value


@dataclass
class Trace:
    """What the pipeline learned so far; the record is built from it, also after a failure."""

    sensitivity: Sensitivity | None = None
    network: IpInfo | None = None
    assessment: RiskAssessment | None = None
    risk_view: RiskView | None = None
    evaluation: EvaluationResult | None = None
    step_up: StepUpState | None = None
    release_no: int | None = None
    generation: int | None = None
    cache_hit: bool = False
    cache: str = "not checked"
    origin_decision_id: uuid.UUID | None = None


def _request(request: AuthorizationRequest, network: IpInfo | None) -> dict[str, Any]:
    ctx = request.context
    return {
        "subject": request.subject.id,
        "resource": {"type": request.resource.type.value, "id": request.resource.id},
        "action": request.action.value,
        "context": {
            "ip_network": truncate_ip(ctx.ip),
            "network_type": network.network_type.value if network else None,
            "country": network.country if network else None,
            "session_id": ctx.session_id,
            "device_id": ctx.device_id,
            "acr": ctx.acr.value,
            "auth_time": ctx.auth_time,
            "channel": ctx.channel.value,
            "break_glass": ctx.break_glass,
            "ticket_id": ctx.ticket_id,
        },
    }


def _attributes_used(evaluation: EvaluationResult) -> dict[str, str]:
    """Every attribute a candidate policy's leaves read, with the value it saw (``<missing>`` if absent)."""
    used: dict[str, str] = {}
    for policy in evaluation.trace:
        for leaf in policy.leaves:
            used.update(leaf.values)
    if "env.ip" in used and used["env.ip"] != "<missing>":
        used["env.ip"] = truncate_ip(used["env.ip"])
    return dict(sorted(used.items()))


def _policies(evaluation: EvaluationResult) -> list[dict[str, Any]]:
    return [
        {
            "policy": p.policy,
            "tier": p.tier.value,
            "outcome": p.outcome.value,
            "truth": p.truth.value if p.truth else None,
            "error": p.error,
            "leaves": [
                {
                    "expr": leaf.expr,
                    "truth": leaf.truth.value,
                    "values": {
                        k: truncate_ip(v) if k == "env.ip" and v != "<missing>" else v
                        for k, v in leaf.values.items()
                    },
                }
                for leaf in p.leaves
            ],
        }
        for p in evaluation.trace
    ]


def _risk(trace: Trace) -> dict[str, Any]:
    a = trace.assessment
    if a is None:
        return {"available": trace.risk_view.available if trace.risk_view else None}
    return {
        "available": True,
        "score": a.score,
        "level": a.level.value,
        "projected_score": a.projected_score,
        "projected_level": a.projected_level.value,
        "rules": [
            {
                "rule": c.rule,
                "points": c.points,
                "reason": scrub_ips(c.reason),
                "details": scrub_ips(_text(dict(c.details))),
            }
            for c in a.contributions
        ],
    }


def detail(request: AuthorizationRequest, decision: Decision, trace: Trace) -> dict[str, Any]:
    """The explanation stored in ``decision_audit_detail``."""
    evaluation = trace.evaluation
    view, step = trace.risk_view, trace.step_up
    out: dict[str, Any] = {
        "request": _request(request, trace.network),
        "attributes_used": _attributes_used(evaluation) if evaluation else {},
        "policies": _policies(evaluation) if evaluation else [],
        "combining": (
            {
                "result": evaluation.result.value,
                "tier": evaluation.tier.value if evaluation.tier else None,
                "matched": list(evaluation.matched),
                "obligations": [o.model_dump(mode="json") for o in evaluation.obligations],
                "advice": list(evaluation.advice),
            }
            if evaluation
            else None
        ),
        "risk": _risk(trace),
        "matrix": {
            "policy_result": decision.policy.result.value,
            "risk_level": view.level.value if view else None,
            "projected_level": view.projected_level.value if view and view.projected_level else None,
            "risk_available": view.available if view else None,
            "sensitivity": trace.sensitivity.value if trace.sensitivity else None,
            "acr": step.acr.value if step else request.context.acr.value,
            "auth_age_seconds": step.auth_age_seconds if step else None,
            "step_up_possible": step.possible if step else None,
        },
        "obligations": [o.model_dump(mode="json") for o in decision.obligations],
        "advice": list(decision.advice),
        "cache": trace.cache,
        "release": {"release_no": trace.release_no, "generation": trace.generation},
    }
    return _text(out)  # type: ignore[no-any-return]


def build(
    *,
    request: AuthorizationRequest,
    decision: Decision,
    trace: Trace,
    pep_id: str,
    correlation: str,
    decided_at: datetime,
    latency_ms: float,
) -> AuditRecord:
    """The full record of one decision. A cache hit keeps no trace of its own: ``origin_decision_id``
    names the decision whose inputs it shares by construction of the cache key (ADR-043)."""
    evaluation = None if trace.cache_hit else trace.evaluation
    applicable: Sequence[str] = (
        [p.policy for p in evaluation.trace if p.outcome.value != "NOT_APPLICABLE"] if evaluation else []
    )
    assessment = trace.assessment
    return AuditRecord(
        decision_id=decision.decision_id,
        decided_at=decided_at,
        correlation_id=correlation,
        pep_id=pep_id,
        subject_id=request.subject.id,
        session_id=request.context.session_id,
        resource_type=request.resource.type.value,
        resource_id=request.resource.id,
        action=request.action.value,
        decision=decision.decision.value,
        reasons=tuple(r.value for r in decision.reasons),
        policy_result=decision.policy.result.value,
        latency_ms=latency(latency_ms),
        cache_hit=trace.cache_hit,
        sensitivity=trace.sensitivity.value if trace.sensitivity else None,
        release_no=decision.policy.release,
        applicable_policies=tuple(applicable),
        matched_policies=tuple(decision.policy.matched),
        risk_score=assessment.score if assessment else None,
        risk_level=assessment.level.value if assessment else None,
        risk_rules=tuple(c.rule for c in assessment.contributions if c.points) if assessment else (),
        origin_decision_id=trace.origin_decision_id if trace.cache_hit else None,
        detail=detail(request, decision, dataclasses.replace(trace, evaluation=evaluation)),
    )


def superseded(record: AuditRecord, final: Decision) -> AuditRecord:
    """The record of a decision that changed after it was built (audit store down, deadline): the final
    answer, with what the pipeline had decided kept in the detail so the explanation can tell both."""
    return dataclasses.replace(
        record,
        decision=final.decision.value,
        reasons=tuple(r.value for r in final.reasons),
        detail=record.detail
        | {"replaced": {"decision": record.decision, "reasons": list(record.reasons)}, "obligations": []},
    )
