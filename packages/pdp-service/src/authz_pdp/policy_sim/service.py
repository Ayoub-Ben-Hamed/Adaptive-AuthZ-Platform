"""The policy simulator's entry points: dry run, what-if, compare, replay (Module 7).

Every decision here is made by ``authz_core.decision.pipeline.decide``, the function production calls. The
inputs differ: today's PIP, overrides, a fixture, or an audit record. The collaborators are read-only
ports; the only write is ``SimulationRuns`` (C3).
"""

import asyncio
import json
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import structlog
from redis.exceptions import RedisError

from authz_core.decision.combiner import RiskView
from authz_core.decision.pipeline import DecisionTrace, decide
from authz_core.model import AuthorizationRequest, Effect, ReasonCode, RiskLevel
from authz_core.pip import build_attributes
from authz_core.pip.attributes import Attributes
from authz_core.pip.ipintel import IpIntelligence
from authz_core.policy.codec import decode_attributes
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.lifecycle import RunKind
from authz_core.risk.engine import RiskAssessment
from authz_core.risk.settings import LevelThresholds
from authz_core.simulation.impact import EFFECTS, ImpactReport
from authz_core.simulation.overrides import apply_overrides, risk_override
from authz_core.simulation.replay import Memo, NotReplayable, RecordedDecision, read_record, replay_one
from authz_pdp.policy_sim.ports import EntitySource, History, HistoryFilter, Releases, RiskReader
from authz_pdp.policy_sim.runs import RunStore

log = structlog.get_logger(__name__)

BATCH = 5_000
MAX_COMPARE = 500
MAX_WINDOW = timedelta(days=92)
LOW = RiskView(RiskLevel.LOW, None)

SOURCES = {
    "action": "request",
    "subject.id": "request",
    "resource.type": "request",
    "resource.id": "request",
    "env.ip": "request",
    "env.acr": "request",
    "env.channel": "request",
    "env.break_glass": "request",
    "env.ticket_id": "request",
    "env.device_id": "request",
    "env.time": "clock",
    "env.auth_age_seconds": "clock",
    "env.network_type": "ip_table",
    "env.country": "ip_table",
}
"""Where each attribute of a dry run came from; everything else is the PIP (or an override)."""


class SimulationError(ValueError):
    """A simulation request that cannot run (unknown release, bad window, a replay already running)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class DryRun:
    """One simulated decision with its full trace and where every input came from."""

    trace: DecisionTrace
    release_no: int
    sources: dict[str, str]
    risk_source: str
    assessment: RiskAssessment | None
    preempted: ReasonCode | None
    """Set when production would deny before the policies (unknown or ended session): the trace still
    shows what the policies would say."""

    @property
    def decision(self) -> Effect:
        """What production would answer."""
        return Effect.DENY if self.preempted else self.trace.outcome.decision

    @property
    def reasons(self) -> tuple[ReasonCode, ...]:
        """The reasons production would give."""
        return (self.preempted,) if self.preempted else self.trace.outcome.reasons


@dataclass(frozen=True, slots=True)
class CompareItem:
    """One request under both releases."""

    id: str
    description: str
    baseline: DecisionTrace
    candidate: DecisionTrace
    expected: dict[str, Any] | None = None

    @property
    def changed(self) -> bool:
        """The decision or its reasons differ."""
        b, c = self.baseline.outcome, self.candidate.outcome
        return (b.decision, b.reasons) != (c.decision, c.reasons)

    @property
    def meets_expectation(self) -> bool | None:
        """For fixture cases: the candidate's policy result and matched ids equal the hand-written ones."""
        if self.expected is None:
            return None
        ev = self.candidate.evaluation
        matched = sorted(ref.split("@", 1)[0] for ref in ev.matched)
        return ev.result.value == self.expected["result"] and matched == sorted(self.expected["matched"])


@dataclass(frozen=True, slots=True)
class CompareReport:
    """A stored compare run."""

    run_id: uuid.UUID
    baseline: int
    candidate: int
    items: list[CompareItem]

    def summary(self) -> dict[str, Any]:
        """Counts for ``simulation_runs.summary``."""
        cells = {(a, b): 0 for a in EFFECTS for b in EFFECTS}
        for item in self.items:
            cells[(item.baseline.outcome.decision, item.candidate.outcome.decision)] += 1
        unmet = [i.id for i in self.items if i.meets_expectation is False]
        return {
            "rows": len(self.items),
            "changed": sum(i.changed for i in self.items),
            "transitions": [{"from": a.value, "to": b.value, "count": n} for (a, b), n in cells.items()],
            "changed_ids": [i.id for i in self.items if i.changed],
            "expectations_unmet": unmet,
        }


@dataclass
class _Job:
    run_id: uuid.UUID
    task: asyncio.Task[ImpactReport] | None = None
    started: float = field(default_factory=time.perf_counter)


class PolicySimulator:
    """The four capabilities. Built only from read-only ports and the runs repository."""

    def __init__(
        self,
        *,
        releases: Releases,
        pip: EntitySource,
        risk: RiskReader,
        audit: History,
        runs: RunStore,
        ips: IpIntelligence,
        thresholds: LevelThresholds,
        clock: Callable[[], datetime],
        scenarios: Path | None = None,
    ) -> None:
        self._releases, self._pip, self._risk, self._audit = releases, pip, risk, audit
        self._runs, self._ips, self._thresholds, self._clock = runs, ips, thresholds, clock
        self._scenarios = scenarios
        self._job: _Job | None = None

    async def _release(self, release_no: int | None) -> CompiledRelease:
        if release_no is None:
            state = await self._releases.state()
            if state is None:
                raise SimulationError("NO_ACTIVE_RELEASE", "no release is active yet; run authz-pdp seed")
            release_no = state.active_release_no
        return await self._releases.compiled(release_no)

    async def dry_run(
        self,
        request: AuthorizationRequest,
        *,
        release_no: int | None = None,
        overrides: Mapping[str, Any] | None = None,
        risk: Mapping[str, Any] | None = None,
    ) -> DryRun:
        """S-7-01 to S-7-04: one request, traced; overrides and a risk override make it a what-if."""
        release = await self._release(release_no)
        now = self._clock()
        ctx = request.context
        subject, resource, device = await self._pip.one(
            request.subject.id, request.resource.type, request.resource.id, ctx.device_id
        )
        attrs: Attributes = build_attributes(
            request, subject, resource, device, now, network=self._ips.lookup(ctx.ip)
        )
        sources = {path: SOURCES.get(path, "pip") for path in attrs}
        if overrides:
            attrs, changed = apply_overrides(attrs, overrides)
            sources = {path: SOURCES.get(path, "pip") for path in attrs} | dict.fromkeys(changed, "override")
        preempted: ReasonCode | None = None
        assessment: RiskAssessment | None = None
        if risk is not None:
            view, source = risk_override(risk, self._thresholds), "override"
        else:
            view, source, preempted, assessment = await self._live_risk(request, subject, device, now)
        trace = decide(attrs, release, view, explain=True)
        return DryRun(trace, release.release_no or 0, sources, source, assessment, preempted)

    async def _live_risk(
        self, request: AuthorizationRequest, subject: Any, device: Any, now: datetime
    ) -> tuple[RiskView, str, ReasonCode | None, RiskAssessment | None]:
        """The production risk step, read only: session check, then the score."""
        try:
            session = await self._risk.session(request.context.session_id)
            if session is None or session.user_id != request.subject.id:
                return RiskView.unavailable(), "not assessed", ReasonCode.SESSION_UNKNOWN, None
            if not session.active:
                return RiskView.unavailable(), "not assessed", ReasonCode.SESSION_ENDED, None
            same = session.device_id == request.context.device_id
            session_device = (
                device if same else await self._pip.device(session.device_id) if session.device_id else None
            )
            assessment = await self._risk.assess(session, subject, session_device, now)
        except RedisError:
            return RiskView.unavailable(), "unavailable", None, None
        return RiskView(assessment.level, assessment.projected_level), "live", None, assessment

    async def compare(
        self,
        candidate_no: int,
        *,
        baseline_no: int | None = None,
        requests: Sequence[tuple[str, AuthorizationRequest]] = (),
        request_set: str | None = None,
        risk: Mapping[str, Any] | None = None,
        actor: str,
    ) -> CompareReport:
        """S-7-06: a candidate against a baseline (default the active release) on the same inputs. Risk is
        LOW unless overridden, so the comparison isolates the policies. Stored as a compare run."""
        if baseline_no is None:
            state = await self._releases.state()
            baseline_no = state.active_release_no if state else None
        if baseline_no is None:
            raise SimulationError("NO_ACTIVE_RELEASE", "no baseline: no release is active yet")
        baseline, candidate = (
            await self._releases.compiled(baseline_no),
            await self._releases.compiled(candidate_no),
        )
        view = risk_override(risk, self._thresholds) if risk is not None else LOW
        inputs = await self._compare_inputs(requests, request_set)
        if not inputs or len(inputs) > MAX_COMPARE:
            raise SimulationError("INVALID_REQUEST", f"give between 1 and {MAX_COMPARE} requests")
        items = [
            CompareItem(
                case_id, text, decide(attrs, baseline, view), decide(attrs, candidate, view), expected
            )
            for case_id, text, attrs, expected in inputs
        ]
        params = {
            "request_set": request_set,
            "requests": len(requests),
            "risk": dict(risk) if risk else "LOW",
        }
        run_id = await self._runs.create(
            RunKind.COMPARE, candidate=candidate_no, baseline=baseline_no, params=params, actor=actor
        )
        report = CompareReport(run_id, baseline_no, candidate_no, items)
        await self._runs.start(run_id)
        await self._runs.finish(run_id, report.summary(), {}, actor=actor)
        return report

    async def _compare_inputs(
        self, requests: Sequence[tuple[str, AuthorizationRequest]], request_set: str | None
    ) -> list[tuple[str, str, Attributes, dict[str, Any] | None]]:
        out: list[tuple[str, str, Attributes, dict[str, Any] | None]] = []
        if request_set is not None:
            if request_set != "policy-scenarios" or self._scenarios is None or not self._scenarios.exists():
                raise SimulationError("INVALID_REQUEST", f"request set {request_set!r} is not available here")
            document = json.loads(self._scenarios.read_text(encoding="utf-8"))
            for case in document["cases"]:
                attrs = decode_attributes(case["attributes"])
                out.append((case["id"], case["description"], attrs, case["expected"]))
        now = self._clock()
        for case_id, request in requests:
            ctx = request.context
            subject, resource, device = await self._pip.one(
                request.subject.id, request.resource.type, request.resource.id, ctx.device_id
            )
            attrs = build_attributes(
                request, subject, resource, device, now, network=self._ips.lookup(ctx.ip)
            )
            out.append((case_id, "", attrs, None))
        return out

    # Replay ----------------------------------------------------------------------------------------------

    async def start_replay(
        self, candidate_no: int, window: HistoryFilter, *, baseline_no: int | None, actor: str
    ) -> uuid.UUID:
        """Queue a replay and run it in the background (one at a time per PDP). Returns the run id."""
        if self._job is not None and self._job.task is not None and not self._job.task.done():
            raise SimulationError("REPLAY_RUNNING", f"replay {self._job.run_id} is still running")
        run_id = await self.create_replay(candidate_no, window, baseline_no=baseline_no, actor=actor)
        job = _Job(run_id)
        job.task = asyncio.create_task(
            self.run_replay(run_id, candidate_no, window, baseline_no=baseline_no, actor=actor)
        )
        self._job = job
        return run_id

    async def create_replay(
        self, candidate_no: int, window: HistoryFilter, *, baseline_no: int | None, actor: str
    ) -> uuid.UUID:
        """Check the parameters and store a queued run (the CLI then runs it in its own process)."""
        if not window.start < window.end or window.end - window.start > MAX_WINDOW:
            raise SimulationError(
                "INVALID_REQUEST", "the window must end after it starts and span at most 92 days"
            )
        await self._releases.compiled(candidate_no)
        if baseline_no is not None:
            await self._releases.compiled(baseline_no)
        params = {
            "from": window.start.isoformat(),
            "to": window.end.isoformat(),
            "subject_id": window.subject_id,
            "resource_type": window.resource_type,
            "resource_id": window.resource_id,
            "action": window.action,
            "baseline": baseline_no if baseline_no is not None else "the release recorded in each record",
        }
        return await self._runs.create(
            RunKind.REPLAY, candidate=candidate_no, baseline=baseline_no, params=params, actor=actor
        )

    async def cancel(self) -> None:
        """Shutdown: stop a running replay; its run stays ``running`` and the next start marks it failed."""
        if self._job is not None and self._job.task is not None and not self._job.task.done():
            self._job.task.cancel()
            await asyncio.gather(self._job.task, return_exceptions=True)

    async def wait(self) -> None:
        """Wait for the running replay (tests and shutdown)."""
        if self._job is not None and self._job.task is not None:
            await asyncio.gather(self._job.task, return_exceptions=True)

    async def run_replay(
        self,
        run_id: uuid.UUID,
        candidate_no: int,
        window: HistoryFilter,
        *,
        baseline_no: int | None,
        actor: str,
    ) -> ImpactReport:
        """S-7-07: replay every record of the window, newest first, in keyset batches. Evaluation runs in a
        worker thread so the event loop keeps answering decisions. Fails the run on any error."""
        started = time.perf_counter()
        try:
            await self._runs.start(run_id)
            candidate = await self._releases.compiled(candidate_no)
            fixed = await self._releases.compiled(baseline_no) if baseline_no is not None else None
            report, memo = ImpactReport(), Memo()
            after: tuple[datetime, uuid.UUID] | None = None
            while True:
                records = await self._audit.batch(window, after=after, limit=BATCH)
                if not records:
                    break
                after = (records[-1].decided_at, records[-1].decision_id)
                await self._replay_batch(records, candidate, fixed, report, memo)
                await self._runs.progress(run_id, _progress(report, memo, started))
            summary = report.to_json() | {"progress": _progress(report, memo, started)}
            await self._runs.finish(run_id, summary, report.samples, actor=actor)
            log.info("replay_done", run_id=str(run_id), rows=report.rows, changed=report.changed)
            return report
        except Exception as exc:
            log.error("replay_failed", run_id=str(run_id), error=type(exc).__name__)
            await self._runs.fail(run_id, f"{type(exc).__name__}: {exc}")
            raise

    async def _replay_batch(
        self,
        records: list[RecordedDecision],
        candidate: CompiledRelease,
        fixed: CompiledRelease | None,
        report: ImpactReport,
        memo: Memo,
    ) -> None:
        origins = await self._audit.details(
            r.origin_decision_id for r in records if r.cache_hit and r.origin_decision_id
        )
        parsed = []
        for stored in records:
            record, origin = stored, stored.origin_decision_id
            if stored.cache_hit and origin is not None and origin in origins:
                record = RecordedDecision(
                    record.decision_id,
                    record.decided_at,
                    record.decision,
                    record.release_no,
                    record.cache_hit,
                    record.detail,
                    origins[origin],
                    record.origin_decision_id,
                )
            parsed.append(read_record(record))
        ready = [p for p in parsed if not isinstance(p, NotReplayable)]
        entities = await self._pip.many(
            (p.request.subject.id for p in ready),
            ((p.request.resource.type.value, p.request.resource.id) for p in ready),
            (p.request.context.device_id for p in ready if p.request.context.device_id),
        )
        baselines = (
            {n: await self._releases.compiled(n) for n in {p.release_no for p in ready}}
            if fixed is None
            else {}
        )

        def work() -> None:
            for item in parsed:
                if isinstance(item, NotReplayable):
                    report.skip(item)
                    continue
                ctx = item.request.context
                report.add(
                    replay_one(
                        item,
                        subject=entities.subjects.get(item.request.subject.id),
                        resource=entities.resources.get(
                            (item.request.resource.type.value, item.request.resource.id)
                        ),
                        device=entities.devices.get(ctx.device_id) if ctx.device_id else None,
                        baseline=fixed or baselines[item.release_no],
                        candidate=candidate,
                        memo=memo,
                    )
                )

        await asyncio.to_thread(work)


def _progress(report: ImpactReport, memo: Memo, started: float) -> dict[str, Any]:
    return {
        "rows": report.rows,
        "replayed": report.replayed,
        "changed": report.changed,
        "memo_hits": memo.hits,
        "evaluated_pairs": memo.misses,
        "memo_entries": len(memo),
        "elapsed_ms": round((time.perf_counter() - started) * 1000),
    }
