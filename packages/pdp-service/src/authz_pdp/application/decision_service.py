"""The decision pipeline (plan section 4.1): PIP, session, risk, cache, evaluation, combiner, audit.

Every failure ends in a DENY with its own reason; no path returns ALLOW on error.
"""

import asyncio
import dataclasses
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

import structlog
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from authz_core.decision.cacheability import cacheability
from authz_core.decision.combiner import Outcome, RiskView, StepUpState, combine
from authz_core.model import (
    AuthEvent,
    AuthEventType,
    AuthorizationRequest,
    Channel,
    Decision,
    Device,
    Effect,
    PolicyResult,
    PolicySummary,
    ReasonCode,
    Resource,
    RiskSummary,
    Sensitivity,
    Subject,
    TerminateSessionObligation,
)
from authz_core.pip import build_attributes
from authz_core.pip.ipintel import IpIntelligence
from authz_core.pip.ports import DeviceRegistry, ResourceSource, SubjectSource
from authz_core.policy.combining import evaluate
from authz_pdp.adapters.postgres.audit import AuditRecord
from authz_pdp.application.caches import Caches, request_hash
from authz_pdp.application.policy_runtime import PolicyRuntime
from authz_pdp.application.risk_service import RiskService

log = structlog.get_logger(__name__)

STORE_ERRORS: tuple[type[Exception], ...] = (RedisError, SQLAlchemyError, OSError, ConnectionError)
"""Failures of Redis or Postgres. Anything else is a bug and surfaces as 500 ENGINE_FAILURE."""

_IDEMPOTENCY_NAMESPACE = uuid.UUID("9a3f0e5c-2d1b-4c6e-8f7a-1b2c3d4e5f60")


class DecisionService(Protocol):
    """Turns a validated request from an authenticated PEP into a decision."""

    async def decide(
        self, request: AuthorizationRequest, *, pep_id: str, idempotency_key: str | None = None
    ) -> Decision:
        """Decide; implementations must never return ALLOW on error."""
        ...


class PlaceholderDecisionService:
    """Module 1's service, kept for tests of the HTTP layer: every valid request is DENY."""

    async def decide(
        self, request: AuthorizationRequest, *, pep_id: str, idempotency_key: str | None = None
    ) -> Decision:
        """Always DENY ``NOT_EVALUATED``."""
        return Decision(
            decision_id=uuid.uuid4(),
            decision=Effect.DENY,
            reasons=(ReasonCode.NOT_EVALUATED,),
            policy=PolicySummary(result=PolicyResult.NOT_EVALUATED),
            ttl_seconds=0,
        )


class IdempotencyConflictError(ValueError):
    """The Idempotency-Key was used for another request body within its lifetime."""


class AuditPort(Protocol):
    """What the service needs from ``AuditWriter``."""

    async def write_now(self, record: AuditRecord) -> None: ...

    def enqueue(self, record: AuditRecord) -> bool: ...


@dataclass
class _Trace:
    """What the pipeline learned so far; the audit record is built from it, also after a failure."""

    sensitivity: Sensitivity | None = None
    risk: RiskSummary | None = None
    contributions: dict[str, int] = field(default_factory=dict)
    cache_hit: bool = False
    cache: str = "not checked"


def _deny(decision_id: uuid.UUID, reason: ReasonCode, *, terminate: bool = False) -> Decision:
    return Decision(
        decision_id=decision_id,
        decision=Effect.DENY,
        reasons=(reason,),
        obligations=(TerminateSessionObligation(),) if terminate else (),
        policy=PolicySummary(result=PolicyResult.NOT_EVALUATED),
        ttl_seconds=0,
    )


class PdpDecisionService:
    """The production pipeline. Collaborators are injected so tests can replace each store."""

    def __init__(
        self,
        *,
        subjects: SubjectSource,
        resources: ResourceSource,
        devices: DeviceRegistry,
        risk: RiskService,
        runtime: PolicyRuntime,
        caches: Caches,
        audit: AuditPort,
        ips: IpIntelligence,
        clock: Callable[[], datetime],
        deadline_ms: int = 250,
    ) -> None:
        self._subjects, self._resources, self._devices = subjects, resources, devices
        self._risk, self._runtime, self._caches, self._audit = risk, runtime, caches, audit
        self._ips, self._clock = ips, clock
        self._deadline = deadline_ms / 1000

    async def decide(
        self, request: AuthorizationRequest, *, pep_id: str, idempotency_key: str | None = None
    ) -> Decision:
        """Run the pipeline and the synchronous audit under the deadline. Raises only
        ``IdempotencyConflictError`` and genuine bugs (500 ENGINE_FAILURE with decision DENY)."""
        if idempotency_key is not None:
            replay = await self._replay(pep_id, idempotency_key, request)
            if replay is not None:
                return replay
        started = time.perf_counter()
        now = self._clock()
        # With an Idempotency-Key the id is derived from it: a retry that missed the replay store
        # records the same SENSITIVE_ACTION event id, which the Lua marker applies once.
        decision_id = (
            uuid.uuid5(_IDEMPOTENCY_NAMESPACE, f"{pep_id}/{idempotency_key}")
            if idempotency_key
            else uuid.uuid4()
        )
        trace = _Trace()
        try:
            async with asyncio.timeout(self._deadline):
                decision = await self._pipeline(request, decision_id, now, trace)
                decision = await self._audit_write(
                    request=request,
                    decision=decision,
                    pep_id=pep_id,
                    now=now,
                    started=started,
                    trace=trace,
                    sync=True,
                )
        except TimeoutError:
            log.warning("decision_timeout", decision_id=str(decision_id), deadline_s=self._deadline)
            decision = _deny(decision_id, ReasonCode.DECISION_TIMEOUT)
            await self._audit_write(
                request=request,
                decision=decision,
                pep_id=pep_id,
                now=now,
                started=started,
                trace=trace,
                sync=False,
            )
        if idempotency_key is not None:
            await self._quietly(self._caches.put_idempotent(pep_id, idempotency_key, request, decision))
        return decision

    async def _replay(self, pep_id: str, key: str, request: AuthorizationRequest) -> Decision | None:
        try:
            stored = await self._caches.idempotent(pep_id, key)
        except STORE_ERRORS:
            return None  # no replay store: decide again (the derived event id still dedups R6)
        if stored is None:
            return None
        stored_hash, decision = stored
        if stored_hash != request_hash(request):
            raise IdempotencyConflictError("Idempotency-Key reused with another request body")
        return decision

    async def _pipeline(
        self, request: AuthorizationRequest, decision_id: uuid.UUID, now: datetime, trace: _Trace
    ) -> Decision:
        epoch = await self._epoch()
        try:
            subject = await self._subject(epoch, request.subject.id)
            resource = await self._resource(epoch, request)
            device = await self._device(epoch, request.context.device_id)
        except STORE_ERRORS as exc:
            log.error("attributes_unavailable", decision_id=str(decision_id), error=type(exc).__name__)
            return _deny(decision_id, ReasonCode.ATTRIBUTES_UNAVAILABLE)
        # An unknown resource is treated as HIGH: audited synchronously, never cached.
        sensitivity = resource.sensitivity if resource is not None else Sensitivity.HIGH
        trace.sensitivity = sensitivity

        risk = await self._assess(
            request=request,
            decision_id=decision_id,
            now=now,
            subject=subject,
            device=device,
            sensitivity=sensitivity,
            epoch=epoch,
            trace=trace,
        )
        if isinstance(risk, Decision):
            return risk

        release, generation = self._runtime.release, self._runtime.generation
        if release is None or generation is None:
            return _deny(decision_id, ReasonCode.NO_ACTIVE_RELEASE)

        key: str | None = None
        if epoch is not None and risk.available and sensitivity is not Sensitivity.HIGH:
            key = self._caches.decision_key(generation, epoch, risk.level, request)
            cached = await self._cached(key)
            if cached is not None:
                trace.cache_hit, trace.cache = True, "hit"
                return cached.model_copy(update={"decision_id": decision_id, "risk": trace.risk})

        network = self._ips.lookup(request.context.ip)
        attrs = build_attributes(request, subject, resource, device, now, network=network)
        result = evaluate(release, attrs)
        auth_age = attrs.get("env.auth_age_seconds")
        state = StepUpState(
            request.context.acr,
            auth_age if isinstance(auth_age, int) and not isinstance(auth_age, bool) else 0,
            possible=subject is not None and subject.mfa_enrolled and request.context.channel is Channel.WEB,
        )
        outcome = combine(result, risk, sensitivity, state)
        decision = self._decision(
            decision_id=decision_id,
            outcome=outcome,
            result=result.result,
            matched=result.matched,
            release=release.release_no,
            trace=trace,
        )
        verdict = cacheability(
            outcome,
            result,
            risk,
            sensitivity,
            break_glass_requested=request.context.break_glass,
            release=release,
            attrs=attrs,
        )
        trace.cache = verdict.reason
        if verdict.cacheable and key is not None:
            await self._quietly(self._caches.put_decision(key, decision))
        return decision

    async def _epoch(self) -> int | None:
        try:
            return await self._caches.epoch()
        except STORE_ERRORS:
            return None  # caches unusable: every lookup goes to Postgres, nothing is cached

    async def _through_cache[T](
        self,
        epoch: int | None,
        read: Callable[[int], Awaitable[T | None]],
        load: Callable[[], Awaitable[T | None]],
        write: Callable[[int, T], Awaitable[None]],
    ) -> T | None:
        """Read-through attribute cache. Redis errors fall back to Postgres; misses are not cached."""
        if epoch is not None:
            try:
                if (hit := await read(epoch)) is not None:
                    return hit
            except STORE_ERRORS:
                epoch = None
        value = await load()
        if value is not None and epoch is not None:
            await self._quietly(write(epoch, value))
        return value

    async def _subject(self, epoch: int | None, subject_id: str) -> Subject | None:
        return await self._through_cache(
            epoch,
            lambda e: self._caches.subject(e, subject_id),
            lambda: self._subjects.get(subject_id),
            self._caches.put_subject,
        )

    async def _resource(self, epoch: int | None, request: AuthorizationRequest) -> Resource | None:
        rtype, rid = request.resource.type, request.resource.id
        return await self._through_cache(
            epoch,
            lambda e: self._caches.resource(e, rtype, rid),
            lambda: self._resources.get(rtype, rid),
            self._caches.put_resource,
        )

    async def _device(self, epoch: int | None, device_id: str | None) -> Device | None:
        if device_id is None:
            return None
        return await self._through_cache(
            epoch,
            lambda e: self._caches.device(e, device_id),
            lambda: self._devices.get(device_id),
            self._caches.put_device,
        )

    async def _quietly(self, write: Awaitable[object]) -> None:
        try:
            await write
        except STORE_ERRORS as exc:
            log.warning("cache_write_failed", error=type(exc).__name__)

    async def _assess(
        self,
        *,
        request: AuthorizationRequest,
        decision_id: uuid.UUID,
        now: datetime,
        subject: Subject | None,
        device: Device | None,
        sensitivity: Sensitivity,
        epoch: int | None,
        trace: _Trace,
    ) -> RiskView | Decision:
        """Session check, sensitive-action record, live risk. A ``Decision`` return means DENY now."""
        store = self._risk.store
        try:
            session = await store.session_facts(request.context.session_id)
            if session is None or session.user_id != request.subject.id:
                # Another subject's session is as unknown to this subject as a session never seen.
                return _deny(decision_id, ReasonCode.SESSION_UNKNOWN)
            if not session.active:
                return _deny(decision_id, ReasonCode.SESSION_ENDED, terminate=True)
            if sensitivity is not Sensitivity.LOW:
                await store.apply(
                    AuthEvent(
                        event_id=decision_id,
                        type=AuthEventType.SENSITIVE_ACTION,
                        user_id=request.subject.id,
                        session_id=request.context.session_id,
                        ip=request.context.ip,
                        device_id=request.context.device_id,
                        occurred_at=now,
                        source="pdp",
                    )
                )
            if session.device_id == request.context.device_id:
                session_device = device
            else:
                session_device = await self._device(epoch, session.device_id)
            assessment = await self._risk.assess_session(session, subject, session_device, now)
        except RedisError as exc:
            log.error("risk_unavailable", decision_id=str(decision_id), error=type(exc).__name__)
            return RiskView.unavailable()
        trace.risk = RiskSummary(score=assessment.score, level=assessment.level)
        trace.contributions = assessment.points()
        return RiskView(assessment.level, assessment.projected_level)

    async def _cached(self, key: str) -> Decision | None:
        try:
            return await self._caches.decision(key)
        except STORE_ERRORS:
            return None

    @staticmethod
    def _decision(
        *,
        decision_id: uuid.UUID,
        outcome: Outcome,
        result: PolicyResult,
        matched: tuple[str, ...],
        release: int | None,
        trace: _Trace,
    ) -> Decision:
        return Decision(
            decision_id=decision_id,
            decision=outcome.decision,
            reasons=outcome.reasons,
            obligations=outcome.obligations,
            advice=("AUDIT_ALERT",) if "AUDIT_ALERT" in outcome.advice else (),
            policy=PolicySummary(result=result, matched=matched, release=release),
            risk=trace.risk,
            ttl_seconds=0,
        )

    async def _audit_write(
        self,
        *,
        request: AuthorizationRequest,
        decision: Decision,
        pep_id: str,
        now: datetime,
        started: float,
        trace: _Trace,
        sync: bool,
    ) -> Decision:
        """HIGH sensitivity (and unknown resources) are written before the response; if that write
        fails the decision becomes DENY ``AUDIT_UNAVAILABLE``. Everything else is queued."""
        record = AuditRecord(
            decision_id=decision.decision_id,
            decided_at=now,
            pep_id=pep_id,
            subject_id=request.subject.id,
            session_id=request.context.session_id,
            resource_type=request.resource.type.value,
            resource_id=request.resource.id,
            action=request.action.value,
            decision=decision.decision.value,
            reasons=[r.value for r in decision.reasons],
            risk_score=trace.risk.score if trace.risk else None,
            risk_level=trace.risk.level.value if trace.risk else None,
            release_no=decision.policy.release,
            cache_hit=trace.cache_hit,
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
            detail={
                "request": request.model_dump(mode="json"),
                "matched": list(decision.policy.matched),
                "risk_rules": trace.contributions,
                "obligations": [o.model_dump(mode="json") for o in decision.obligations],
                "cache": trace.cache,
            },
        )
        if not (sync and trace.sensitivity is Sensitivity.HIGH):
            self._audit.enqueue(record)
            return decision
        try:
            await self._audit.write_now(record)
        except STORE_ERRORS as exc:
            log.error("audit_unavailable", decision_id=str(decision.decision_id), error=type(exc).__name__)
            self._audit.enqueue(dataclasses.replace(record, decision="DENY", reasons=["AUDIT_UNAVAILABLE"]))
            return _deny(decision.decision_id, ReasonCode.AUDIT_UNAVAILABLE)
        return decision
