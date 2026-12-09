"""The decision pipeline (plan section 4.1): PIP, session, risk, cache, evaluation, combiner, audit.

Every failure ends in a DENY with its own reason; no path returns ALLOW on error.
"""

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Protocol

import structlog
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from authz_core.decision.combiner import Outcome, RiskView
from authz_core.decision.pipeline import decide
from authz_core.model import (
    AuthEvent,
    AuthEventType,
    AuthorizationRequest,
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
from authz_pdp.adapters.postgres.audit import Submission
from authz_pdp.application.caches import Caches, request_hash
from authz_pdp.application.policy_runtime import PolicyRuntime
from authz_pdp.application.risk_service import RiskService
from authz_pdp.audit.build import Trace, build, superseded
from authz_pdp.audit.record import AuditRecord

log = structlog.get_logger(__name__)

STORE_ERRORS: tuple[type[Exception], ...] = (RedisError, SQLAlchemyError, OSError, ConnectionError)
"""Failures of Redis or Postgres. Anything else is a bug and surfaces as 500 ENGINE_FAILURE."""

_IDEMPOTENCY_NAMESPACE = uuid.UUID("9a3f0e5c-2d1b-4c6e-8f7a-1b2c3d4e5f60")


class DecisionService(Protocol):
    """Turns a validated request from an authenticated PEP into a decision."""

    async def decide(
        self,
        request: AuthorizationRequest,
        *,
        pep_id: str,
        idempotency_key: str | None = None,
        correlation_id: str = "",
    ) -> Decision:
        """Decide; implementations must never return ALLOW on error."""
        ...


class PlaceholderDecisionService:
    """Module 1's service, kept for tests of the HTTP layer: every valid request is DENY."""

    async def decide(
        self,
        request: AuthorizationRequest,
        *,
        pep_id: str,
        idempotency_key: str | None = None,
        correlation_id: str = "",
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

    def submit(self, record: AuditRecord, *, wait: bool) -> Submission: ...

    def replace(self, sub: Submission, record: AuditRecord) -> bool: ...


def _summary(trace: Trace) -> RiskSummary | None:
    a = trace.assessment
    return RiskSummary(score=a.score, level=a.level) if a else None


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
        observe: Callable[[Decision, bool, float], None] | None = None,
    ) -> None:
        self._subjects, self._resources, self._devices = subjects, resources, devices
        self._risk, self._runtime, self._caches, self._audit = risk, runtime, caches, audit
        self._ips, self._clock = ips, clock
        self._deadline = deadline_ms / 1000
        self._observe = observe

    async def decide(
        self,
        request: AuthorizationRequest,
        *,
        pep_id: str,
        idempotency_key: str | None = None,
        correlation_id: str = "",
    ) -> Decision:
        """Run the pipeline and the audit write under the deadline. Raises only ``IdempotencyConflictError``
        and genuine bugs (500 ENGINE_FAILURE with decision DENY)."""
        if idempotency_key is not None:
            replay = await self._replay(pep_id, idempotency_key, request)
            if replay is not None:
                return replay
        loop = asyncio.get_running_loop()
        started, deadline = time.perf_counter(), loop.time() + self._deadline
        now = self._clock()
        # With an Idempotency-Key the id is derived from it: a retry that missed the replay store
        # records the same SENSITIVE_ACTION event id, which the Lua marker applies once. Otherwise UUIDv7:
        # time-ordered ids insert at the right edge of the audit indexes.
        decision_id = (
            uuid.uuid5(_IDEMPOTENCY_NAMESPACE, f"{pep_id}/{idempotency_key}")
            if idempotency_key
            else uuid.uuid7()
        )
        trace = Trace()

        def record(decision: Decision) -> AuditRecord:
            return build(
                request=request,
                decision=decision,
                trace=trace,
                pep_id=pep_id,
                correlation=correlation_id,
                decided_at=now,
                latency_ms=(time.perf_counter() - started) * 1000,
            )

        try:
            async with asyncio.timeout_at(deadline):
                decision = await self._pipeline(request, decision_id, now, trace)
        except TimeoutError:
            log.warning("decision_timeout", decision_id=str(decision_id), deadline_s=self._deadline)
            decision = _deny(decision_id, ReasonCode.DECISION_TIMEOUT)
        decision = await self._audit_write(record(decision), decision, trace, deadline)
        if idempotency_key is not None:
            await self._quietly(self._caches.put_idempotent(pep_id, idempotency_key, request, decision))
        elapsed = time.perf_counter() - started
        # One line per decision: ids and outcome only, never the key, the IP or attribute values.
        log.info(
            "decision",
            decision_id=str(decision.decision_id),
            correlation_id=correlation_id,
            pep_id=pep_id,
            decision=decision.decision.value,
            reasons=[r.value for r in decision.reasons],
            cache="hit" if trace.cache_hit else "miss",
            latency_ms=round(elapsed * 1000, 2),
        )
        if self._observe is not None:
            self._observe(decision, trace.cache_hit, elapsed)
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
        self, request: AuthorizationRequest, decision_id: uuid.UUID, now: datetime, trace: Trace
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
        trace.network = self._ips.lookup(request.context.ip)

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

        trace.risk_view = risk
        release, generation = self._runtime.release, self._runtime.generation
        if release is None or generation is None:
            return _deny(decision_id, ReasonCode.NO_ACTIVE_RELEASE)
        trace.release_no, trace.generation = release.release_no, generation

        key: str | None = None
        if epoch is not None and risk.available and sensitivity is not Sensitivity.HIGH:
            key = self._caches.decision_key(generation, epoch, risk.level, request)
            cached = await self._cached(key)
            if cached is not None:
                trace.cache_hit, trace.cache = True, "hit"
                trace.origin_decision_id = cached.decision_id
                return cached.model_copy(update={"decision_id": decision_id, "risk": _summary(trace)})

        attrs = build_attributes(request, subject, resource, device, now, network=trace.network)
        step = decide(attrs, release, risk)
        trace.evaluation, trace.step_up, trace.cache = step.evaluation, step.step_up, step.cache.reason
        decision = self._decision(
            decision_id=decision_id,
            outcome=step.outcome,
            result=step.evaluation.result,
            matched=step.evaluation.matched,
            release=release.release_no,
            trace=trace,
        )
        if step.cache.cacheable and key is not None:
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
        trace: Trace,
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
        trace.assessment = assessment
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
        trace: Trace,
    ) -> Decision:
        return Decision(
            decision_id=decision_id,
            decision=outcome.decision,
            reasons=outcome.reasons,
            obligations=outcome.obligations,
            advice=("AUDIT_ALERT",) if "AUDIT_ALERT" in outcome.advice else (),
            policy=PolicySummary(result=result, matched=matched, release=release),
            risk=_summary(trace),
            ttl_seconds=0,
        )

    async def _audit_write(
        self, record: AuditRecord, decision: Decision, trace: Trace, deadline: float
    ) -> Decision:
        """HIGH sensitivity and unknown resources wait for the write; so does any record when the queue is
        full (plan A4). A waited write that fails turns the decision into DENY ``AUDIT_UNAVAILABLE``. If the
        deadline fires first, a record not yet taken into a batch is swapped for the DECISION_TIMEOUT one;
        a record already being written decides the answer by its outcome, so the stored record always
        equals the answer the PEP gets."""
        # A DENY for an expired deadline gains nothing from waiting: the budget is gone and denying is safe.
        wait = trace.sensitivity is Sensitivity.HIGH and ReasonCode.DECISION_TIMEOUT not in decision.reasons
        sub = self._audit.submit(record, wait=wait)
        if sub.future is None:
            return decision
        try:
            async with asyncio.timeout_at(deadline):
                await asyncio.shield(sub.future)
        except TimeoutError:
            timeout = _deny(decision.decision_id, ReasonCode.DECISION_TIMEOUT)
            if self._audit.replace(sub, superseded(record, timeout)):
                log.warning("decision_timeout", decision_id=str(decision.decision_id), during="audit")
                return timeout
            try:
                await sub.future
            except STORE_ERRORS as exc:
                return self._audit_unavailable(record, decision, exc)
        except STORE_ERRORS as exc:
            return self._audit_unavailable(record, decision, exc)
        return decision

    def _audit_unavailable(self, record: AuditRecord, decision: Decision, exc: Exception) -> Decision:
        log.error("audit_unavailable", decision_id=str(decision.decision_id), error=type(exc).__name__)
        denied = _deny(decision.decision_id, ReasonCode.AUDIT_UNAVAILABLE)
        # Not waited: the store just failed, and the answer is already the safe one.
        self._audit.submit(superseded(record, denied), wait=False)
        return denied
