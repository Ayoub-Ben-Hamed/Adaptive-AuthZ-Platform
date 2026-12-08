"""S-7-09: all four capabilities run while every write method of the production stores raises. The
simulator shares the harness PDP's risk store, PIP and clock; its history is that PDP's audit records."""

import json
import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from authz_core.model import AuthorizationRequest, Effect
from authz_core.risk.settings import LevelThresholds
from authz_core.simulation.replay import RecordedDecision
from authz_pdp.application.risk_service import RiskService
from authz_pdp.audit.record import AuditRecord
from authz_pdp.policy_sim.ports import HistoryFilter, LiveRisk
from authz_pdp.policy_sim.service import PolicySimulator
from authz_pdp.simulator.runner import SeedDevices

from .harness import NOW, SEED, Pdp
from .sim_harness import FIXTURE, FakeReleases, MemoryRuns, SeedEntities, edited_release

WRITES = {
    "store": ("apply",),
    "kv": ("set", "incr", "incr_window"),
    "audit": ("submit", "replace"),
    "runtime": ("swap",),
}


class MemoryHistory:
    """``History`` over the records the harness PDP's fake audit writer received."""

    def __init__(self, records: list[AuditRecord]) -> None:
        self.records = sorted(records, key=lambda r: (r.decided_at, r.decision_id), reverse=True)

    async def batch(
        self, f: HistoryFilter, *, after: tuple[datetime, uuid.UUID] | None, limit: int
    ) -> list[RecordedDecision]:
        rows = [
            r
            for r in self.records
            if f.start <= r.decided_at < f.end and (after is None or (r.decided_at, r.decision_id) < after)
        ]
        return [
            RecordedDecision(
                r.decision_id,
                r.decided_at,
                r.decision,
                r.release_no,
                r.cache_hit,
                r.detail,
                origin_decision_id=r.origin_decision_id,
            )
            for r in rows[:limit]
        ]

    async def details(self, decision_ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, dict[str, Any]]:
        wanted = set(decision_ids)
        return {r.decision_id: r.detail for r in self.records if r.decision_id in wanted}


def raise_on_writes(pdp: Pdp) -> list[str]:
    """Replace every write method of the production collaborators; return the calls that were tried."""
    tried: list[str] = []
    for owner_name, methods in WRITES.items():
        owner = {"store": pdp.store, "kv": pdp.kv, "audit": pdp.audit, "runtime": pdp.runtime}[owner_name]
        for method in methods:

            def refuse(*args: Any, _name: str = f"{owner_name}.{method}", **kwargs: Any) -> Any:
                tried.append(_name)
                raise AssertionError(f"the simulator called {_name}")

            setattr(owner, method, refuse)
    return tried


async def test_s_7_09_no_capability_reaches_a_write_method() -> None:
    pdp = Pdp()
    for user in ("alice", "bob"):
        await pdp.login(user)
    for args in [
        ("bob", "expense", "exp-1001", "approve"),
        ("bob", "expense", "exp-1001", "approve"),  # a cache hit
        ("alice", "document", "fin-042", "read"),
        ("carol", "document", "fin-042", "read"),  # no session
    ]:
        await pdp.ask(*args)
    records = list(pdp.audit.records)
    tried = raise_on_writes(pdp)
    ips = pdp.app.state.ip_table
    risk = RiskService(pdp.store, pdp.subjects, SeedDevices(SEED), ips)
    active = pdp.runtime.release
    assert active is not None
    candidate = edited_release(
        2,
        {
            "p5-expense-approve-manager": lambda d: (
                d
                | {
                    "condition": {
                        "all": [
                            d["condition"]["all"][0],
                            {"attr": "resource.amount", "op": "lte", "value": "250.00"},
                        ]
                    }
                }
            )
        },
    )
    runs = MemoryRuns()
    sim = PolicySimulator(
        releases=FakeReleases([active, candidate]),
        pip=SeedEntities(pdp),
        risk=LiveRisk(pdp.store.session_facts, risk.assess_session),
        audit=MemoryHistory(records),
        runs=runs,
        ips=ips,
        thresholds=LevelThresholds(),
        clock=pdp.clock,
        scenarios=FIXTURE,
    )
    request = AuthorizationRequest.model_validate_json(
        json.dumps(pdp.body("alice", "document", "fin-042", "read"))
    )
    assert (await sim.dry_run(request)).decision is Effect.ALLOW
    assert (
        await sim.dry_run(request, overrides={"subject.department": "sales"}, risk={"level": "LOW"})
    ).decision is Effect.DENY
    compared = await sim.compare(2, request_set="policy-scenarios", actor="admin")
    assert compared.summary()["changed_ids"] == ["D-20"]
    window = HistoryFilter(NOW - timedelta(hours=1), NOW + timedelta(seconds=1))
    run_id = await sim.create_replay(2, window, baseline_no=None, actor="admin")
    report = await sim.run_replay(run_id, 2, window, baseline_no=None, actor="admin")
    assert (report.rows, report.replayed, report.changed) == (4, 3, 2)
    assert tried == []
    assert len(pdp.audit.records) == len(records)
    assert [r["status"] for r in runs.runs.values()] == ["done", "done"]  # the module's own writes
