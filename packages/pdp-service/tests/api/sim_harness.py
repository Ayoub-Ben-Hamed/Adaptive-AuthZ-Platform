"""The policy simulator on the in-memory harness: the same PIP, risk store and clock as a ``Pdp``, so a
simulated decision can be compared with the one ``/authorize`` returns. No Docker."""

import json
import uuid
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from authz_core.model import Device, Resource, ResourceType, Subject
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.lifecycle import RunKind
from authz_core.policy.model import NamedCondition, Policy
from authz_core.risk.settings import LevelThresholds
from authz_core.simulation.replay import RecordedDecision
from authz_pdp.adapters.postgres.policy_store import StateRow
from authz_pdp.application.policy_service import NotFoundError
from authz_pdp.application.risk_service import RiskService
from authz_pdp.policy_sim.ports import Entities, HistoryFilter, LiveRisk
from authz_pdp.policy_sim.service import PolicySimulator
from authz_pdp.simulator.runner import SeedDevices

from .harness import NOW, SEED, SEED_DIR, Pdp, SeedResources

FIXTURE = SEED_DIR.parents[2] / "tests" / "fixtures" / "policy-scenarios.json"


def edited_release(release_no: int, edits: dict[str, Any]) -> CompiledRelease:
    """The seed release with whole policy documents replaced by ``edits[id](document)`` (version 2)."""
    policies = []
    for path in sorted((SEED_DIR / "policies").glob("*.json")):
        doc = json.loads(path.read_bytes())
        if doc["id"] in edits:
            policies.append(VersionedPolicy(Policy.model_validate_json(json.dumps(edits[doc["id"]](doc))), 2))
        else:
            policies.append(VersionedPolicy(Policy.model_validate_json(path.read_bytes()), 1))
    conditions = [
        NamedCondition.model_validate_json(p.read_bytes())
        for p in sorted((SEED_DIR / "conditions").glob("*.json"))
    ]
    return compile_release(policies, conditions, release_no=release_no)


class FakeReleases:
    """``Releases`` over compiled releases in memory."""

    def __init__(self, releases: Iterable[CompiledRelease], active: int = 1) -> None:
        self.by_no = {r.release_no: r for r in releases}
        self.active = active

    async def state(self) -> StateRow | None:
        return StateRow(self.active, 1, NOW, "seed")

    async def compiled(self, release_no: int) -> CompiledRelease:
        if release_no not in self.by_no:
            raise NotFoundError(f"release {release_no} not found")
        return self.by_no[release_no]


class SeedEntities:
    """``EntitySource`` over the harness PIP."""

    def __init__(self, pdp: Pdp) -> None:
        self.subjects, self.resources, self.devices = pdp.subjects, SeedResources(), SeedDevices(SEED)

    async def one(
        self, subject_id: str, resource_type: ResourceType, resource_id: str, device_id: str | None
    ) -> tuple[Subject | None, Resource | None, Device | None]:
        return (
            await self.subjects.get(subject_id),
            await self.resources.get(resource_type, resource_id),
            await self.devices.get(device_id) if device_id else None,
        )

    async def device(self, device_id: str) -> Device | None:
        return await self.devices.get(device_id)

    async def many(
        self, subject_ids: Iterable[str], resource_keys: Iterable[tuple[str, str]], device_ids: Iterable[str]
    ) -> Entities:
        out = Entities({}, {}, {})
        for sid in set(subject_ids):
            if (s := await self.subjects.get(sid)) is not None:
                out.subjects[sid] = s
        for rtype, rid in set(resource_keys):
            if (r := await self.resources.get(ResourceType(rtype), rid)) is not None:
                out.resources[(rtype, rid)] = r
        for did in set(device_ids):
            if (d := await self.devices.get(did)) is not None:
                out.devices[did] = d
        return out


class NoHistory:
    """``History`` for tests that never replay."""

    async def batch(
        self, f: HistoryFilter, *, after: tuple[datetime, uuid.UUID] | None, limit: int
    ) -> list[RecordedDecision]:
        raise AssertionError("no history in this test")

    async def details(self, decision_ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, dict[str, Any]]:
        raise AssertionError("no history in this test")


class MemoryRuns:
    """``RunStore`` in memory."""

    def __init__(self) -> None:
        self.runs: dict[uuid.UUID, dict[str, Any]] = {}

    async def create(
        self, kind: RunKind, *, candidate: int, baseline: int | None, params: dict[str, Any], actor: str
    ) -> uuid.UUID:
        run_id = uuid.uuid4()
        self.runs[run_id] = {"kind": kind, "candidate": candidate, "baseline": baseline, "status": "queued"}
        return run_id

    async def start(self, run_id: uuid.UUID) -> None:
        self.runs[run_id]["status"] = "running"

    async def progress(self, run_id: uuid.UUID, progress: dict[str, Any]) -> None:
        self.runs[run_id]["progress"] = progress

    async def finish(
        self, run_id: uuid.UUID, summary: dict[str, Any], samples: dict[str, Any], *, actor: str
    ) -> None:
        self.runs[run_id] |= {"status": "done", "summary": summary, "samples": samples}

    async def fail(self, run_id: uuid.UUID, error: str) -> None:
        self.runs[run_id] |= {"status": "failed", "error": error}


def simulator(pdp: Pdp, *releases: CompiledRelease, runs: MemoryRuns | None = None) -> PolicySimulator:
    """A simulator sharing ``pdp``'s risk store, subjects and clock; release 1 is the seed release."""
    ips = pdp.app.state.ip_table
    risk = RiskService(pdp.store, pdp.subjects, SeedDevices(SEED), ips)
    active = pdp.runtime.release
    assert active is not None
    return PolicySimulator(
        releases=FakeReleases([active, *releases]),
        pip=SeedEntities(pdp),
        risk=LiveRisk(pdp.store.session_facts, risk.assess_session),
        audit=NoHistory(),
        runs=runs or MemoryRuns(),
        ips=ips,
        thresholds=LevelThresholds(),
        clock=pdp.clock,
        scenarios=FIXTURE,
    )
