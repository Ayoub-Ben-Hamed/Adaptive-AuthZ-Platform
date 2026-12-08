"""Replay one audited decision under two releases (Module 7, C6 and C7). Pure: records and PIP entities in.

What happened comes from the record: the request, time, context, network, the attributes the candidate
policies read (``attributes_used``) and the risk level the decision used. Recorded risk, never live risk:
replaying last week with today's risk would mix two questions. A path a policy reads that the record does
not hold comes from today's PIP and is reported as reconstructed. Both releases see the same bag, so a
changed decision is caused by the policies, not by the reconstruction.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from ipaddress import ip_network
from operator import itemgetter
from typing import Any
from uuid import UUID

from pydantic import ValidationError

from authz_core.decision.cacheability import time_independent
from authz_core.decision.combiner import RiskView
from authz_core.decision.pipeline import DecisionTrace, decide
from authz_core.model import (
    AuthorizationRequest,
    Channel,
    Device,
    Effect,
    Resource,
    RiskLevel,
    Sensitivity,
    Subject,
)
from authz_core.pip.attributes import Attributes, AttributeValue, build_attributes
from authz_core.policy.catalog import CATALOG
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.trace import EvaluationResult, parse_shown

REQUEST_PATHS = frozenset(
    {
        "action",
        "subject.id",
        "resource.type",
        "resource.id",
        "env.time",
        "env.ip",
        "env.acr",
        "env.auth_age_seconds",
        "env.channel",
        "env.break_glass",
        "env.ticket_id",
        "env.device_id",
        "env.network_type",
        "env.country",
    }
)
"""Paths a replay takes from the record's request and context, whatever the policies read."""


class NotReplayable(StrEnum):
    """Why a record cannot be replayed; counted apart in the impact report."""

    FAILURE = "decided by a failure, nothing was evaluated"
    NO_RELEASE = "no release recorded"
    ORIGIN_MISSING = "cache hit whose origin record is not available"
    MALFORMED = "record cannot be read back"


@dataclass(frozen=True, slots=True)
class RecordedDecision:
    """The fact columns and detail of one audit record, as the replay needs them."""

    decision_id: UUID
    decided_at: datetime
    decision: str
    release_no: int | None
    cache_hit: bool
    detail: Mapping[str, Any]
    origin_detail: Mapping[str, Any] | None = None
    """For a cache hit: the detail of the decision it was served from (same inputs, ADR-043)."""
    origin_decision_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class ReplayInputs:
    """A record read back: the request, the values it holds, the recorded risk and outcome."""

    decision_id: UUID
    decided_at: datetime
    request: AuthorizationRequest
    recorded: Mapping[str, AttributeValue | None]
    """``attributes_used`` parsed back; None means the attribute was missing at the time."""
    network: Mapping[str, AttributeValue]
    risk: RiskView
    recorded_decision: Effect
    """What the pipeline decided (before an audit or deadline failure replaced it)."""
    release_no: int


def read_record(record: RecordedDecision) -> ReplayInputs | NotReplayable:
    """Parse a record into replay inputs, or say why it cannot be replayed."""
    detail = record.detail
    if not record.cache_hit and detail.get("combining") is None:
        return NotReplayable.FAILURE  # session, attribute, deadline or release failures evaluate nothing
    if record.release_no is None:
        return NotReplayable.NO_RELEASE
    if record.cache_hit:
        if record.origin_detail is None:
            return NotReplayable.ORIGIN_MISSING
        used = record.origin_detail.get("attributes_used")
    else:
        used = detail.get("attributes_used")
    try:
        request = _request(detail["request"])
        recorded = {path: parse_shown(text, CATALOG[path]) for path, text in (used or {}).items()}
        matrix = detail["matrix"]
        risk = _risk(matrix)
        recorded |= _from_matrix(recorded, matrix, record.origin_detail, request)
        replaced = detail.get("replaced")
        recorded_decision = Effect(replaced["decision"] if replaced else record.decision)
    except KeyError, TypeError, ValueError, ValidationError:
        return NotReplayable.MALFORMED
    context = detail["request"]["context"]
    network: dict[str, AttributeValue] = {}
    if context.get("network_type") is not None:
        network["env.network_type"] = context["network_type"]
    if context.get("country") is not None:
        network["env.country"] = context["country"]
    return ReplayInputs(
        record.decision_id,
        record.decided_at,
        request,
        recorded,
        network,
        risk,
        recorded_decision,
        record.release_no,
    )


def _request(data: Mapping[str, Any]) -> AuthorizationRequest:
    ctx = data["context"]
    body = {
        "subject": {"id": data["subject"]},
        "resource": data["resource"],
        "action": data["action"],
        "context": {
            # The record keeps the /24 or /48 network (audit A6): its first address stands in for the IP.
            "ip": str(ip_network(ctx["ip_network"], strict=False).network_address),
            "session_id": ctx["session_id"],
            "device_id": ctx.get("device_id"),
            "acr": ctx["acr"],
            "auth_time": ctx["auth_time"],
            "channel": ctx["channel"],
            "break_glass": ctx.get("break_glass", False),
            "ticket_id": ctx.get("ticket_id"),
        },
    }
    return AuthorizationRequest.model_validate_json(json.dumps(body))


def _from_matrix(
    recorded: Mapping[str, AttributeValue | None],
    matrix: Mapping[str, Any],
    origin: Mapping[str, Any] | None,
    request: AuthorizationRequest,
) -> dict[str, AttributeValue]:
    """Two inputs of the combiner that no policy may have read, taken from the record's matrix step:
    the sensitivity it used, and whether step-up was possible (on the web that is ``mfa_enrolled``)."""
    out: dict[str, AttributeValue] = {}
    if "resource.sensitivity" not in recorded and matrix.get("sensitivity") is not None:
        out["resource.sensitivity"] = Sensitivity(matrix["sensitivity"]).value
    # A cache hit never reached the step-up step: its origin did, with the same subject.
    possible = (origin or {}).get("matrix", {}).get("step_up_possible", matrix.get("step_up_possible"))
    if (
        "subject.mfa_enrolled" not in recorded
        and possible is not None
        and request.context.channel is Channel.WEB
    ):
        out["subject.mfa_enrolled"] = bool(possible)
    return out


def _risk(matrix: Mapping[str, Any]) -> RiskView:
    if matrix.get("risk_available") is False:
        return RiskView.unavailable()
    projected = matrix.get("projected_level")
    return RiskView(RiskLevel(matrix["risk_level"]), RiskLevel(projected) if projected else None)


def reconstruct(
    inputs: ReplayInputs, subject: Subject | None, resource: Resource | None, device: Device | None
) -> Attributes:
    """The bag as the pipeline built it then, with today's PIP filling only what the record lacks."""
    values = dict(build_attributes(inputs.request, subject, resource, device, inputs.decided_at))
    values |= inputs.network
    for path, value in inputs.recorded.items():
        if value is None:
            values.pop(path, None)
        else:
            values[path] = value
    return Attributes(values)


def paths_read(evaluation: EvaluationResult) -> frozenset[str]:
    """Every attribute path a leaf of an evaluated policy read."""
    return frozenset(path for policy in evaluation.trace for leaf in policy.leaves for path in leaf.values)


type MemoKey = tuple[int | None, int | None, RiskView, tuple[tuple[str, AttributeValue], ...]]


class Memo:
    """Decisions by input signature: the bag without ``env.time``, the risk and both releases.

    Only pairs whose evaluations are time independent are kept (the cacheability check of ADR-043): for
    those, the decision at another time with the same signature is the same. ``env.auth_age_seconds``
    stays in the signature because step-up freshness reads it. Bounded: when full, nothing new is kept.
    """

    def __init__(self, capacity: int = 200_000) -> None:
        self._entries: dict[MemoKey, tuple[DecisionTrace, DecisionTrace]] = {}
        self._capacity = capacity
        self.hits = 0
        self.misses = 0

    def __len__(self) -> int:
        return len(self._entries)

    @staticmethod
    def key(
        attrs: Mapping[str, AttributeValue], risk: RiskView, base: int | None, cand: int | None
    ) -> MemoKey:
        """The signature of one replayed input."""
        items = tuple(sorted(((k, v) for k, v in attrs.items() if k != "env.time"), key=itemgetter(0)))
        return (base, cand, risk, items)

    def get(self, key: MemoKey) -> tuple[DecisionTrace, DecisionTrace] | None:
        """A stored pair, counting hits and misses."""
        found = self._entries.get(key)
        if found is None:
            self.misses += 1
        else:
            self.hits += 1
        return found

    def put(self, key: MemoKey, pair: tuple[DecisionTrace, DecisionTrace]) -> None:
        """Keep a time-independent pair while there is room."""
        if len(self._entries) < self._capacity:
            self._entries[key] = pair


@dataclass(frozen=True, slots=True)
class ReplayOutcome:
    """One record replayed: the baseline (the record's release) and the candidate on the same bag."""

    inputs: ReplayInputs
    baseline: DecisionTrace
    candidate: DecisionTrace
    reconstructed: frozenset[str]
    """Paths a policy read that came from today's PIP, not from the record."""


def replay_one(
    inputs: ReplayInputs,
    *,
    subject: Subject | None,
    resource: Resource | None,
    device: Device | None,
    baseline: CompiledRelease,
    candidate: CompiledRelease,
    memo: Memo | None = None,
) -> ReplayOutcome:
    """Decide the reconstructed input under both releases with the production ``decide``."""
    attrs = reconstruct(inputs, subject, resource, device)
    key = (
        Memo.key(attrs, inputs.risk, baseline.release_no, candidate.release_no) if memo is not None else None
    )
    pair = memo.get(key) if memo is not None and key is not None else None
    if pair is None:
        pair = (decide(attrs, baseline, inputs.risk), decide(attrs, candidate, inputs.risk))
        if (
            memo is not None
            and key is not None
            and time_independent(baseline, attrs, pair[0].evaluation)
            and time_independent(candidate, attrs, pair[1].evaluation)
        ):
            memo.put(key, pair)
    base, cand = pair
    from_record = REQUEST_PATHS | inputs.recorded.keys()
    read = paths_read(base.evaluation) | paths_read(cand.evaluation)
    return ReplayOutcome(inputs, base, cand, frozenset(read - from_record))
