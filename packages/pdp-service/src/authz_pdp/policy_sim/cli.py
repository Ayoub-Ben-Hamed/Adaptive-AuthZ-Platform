"""``authz-pdp policy-sim``: replay and compare outside the PDP process (Module 7, C8).

The same ``PolicySimulator`` as the API, built without Redis: a replay reads risk from the records and a
compare uses LOW or an override, so neither needs live risk.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from authz_core.model import Device, Subject
from authz_core.risk.engine import RiskAssessment
from authz_core.risk.facts import SessionFacts
from authz_pdp.adapters.ipintel import load_ip_table
from authz_pdp.policy_sim.ports import AuditReader, HistoryFilter, PipReader, ReleaseReader
from authz_pdp.policy_sim.runs import SimulationRuns
from authz_pdp.policy_sim.service import PolicySimulator
from authz_pdp.settings import Settings


class NoLiveRisk:
    """``RiskReader`` for the CLI: replay and compare never read live risk."""

    async def session(self, session_id: str) -> SessionFacts | None:
        raise RuntimeError("the policy-sim CLI has no live risk; use a risk override")

    async def assess(
        self, session: SessionFacts, subject: Subject | None, session_device: Device | None, now: datetime
    ) -> RiskAssessment:
        raise RuntimeError("the policy-sim CLI has no live risk; use a risk override")


def build(engine: AsyncEngine, settings: Settings, clock: Any) -> tuple[PolicySimulator, SimulationRuns]:
    """A simulator over ``engine`` without Redis."""
    runs = SimulationRuns(engine, clock)
    return (
        PolicySimulator(
            releases=ReleaseReader(engine),
            pip=PipReader(engine),
            risk=NoLiveRisk(),
            audit=AuditReader(engine),
            runs=runs,
            ips=load_ip_table(settings.seed_dir / "ip-intel.json"),
            thresholds=settings.risk_thresholds(),
            clock=clock,
            scenarios=settings.policy_scenarios,
        ),
        runs,
    )


async def replay(
    url: str,
    settings: Settings,
    *,
    candidate: int,
    baseline: int | None,
    start: datetime,
    end: datetime,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run one replay to completion in this process; return its summary and samples."""
    engine = create_async_engine(url)
    try:
        sim, runs = build(engine, settings, lambda: datetime.now(UTC))
        window = HistoryFilter(start, end)
        run_id = await sim.create_replay(candidate, window, baseline_no=baseline, actor="cli")
        report = await sim.run_replay(run_id, candidate, window, baseline_no=baseline, actor="cli")
        run = await runs.get(run_id)
    finally:
        await engine.dispose()
    summary = {"run_id": str(run_id)} | (run.summary if run and run.summary else report.to_json())
    return summary, dict(report.samples)


async def compare(url: str, settings: Settings, *, candidate: int, baseline: int | None) -> dict[str, Any]:
    """Compare on the hand-written scenarios and return the summary."""
    engine = create_async_engine(url)
    try:
        sim, _ = build(engine, settings, lambda: datetime.now(UTC))
        report = await sim.compare(
            candidate, baseline_no=baseline, request_set="policy-scenarios", actor="cli"
        )
    finally:
        await engine.dispose()
    return {
        "run_id": str(report.run_id),
        "baseline": report.baseline,
        "candidate": report.candidate,
    } | report.summary()
