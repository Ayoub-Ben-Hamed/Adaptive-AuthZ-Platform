"""``simulation_runs``: the policy simulator's only write path (Module 7, C3).

A finished run also appends a ``simulated`` event to the candidate release's history, in the same
transaction, so the lifecycle shows which simulations a release went through.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.policy.lifecycle import ReleaseEvent, RunKind, RunStatus
from authz_pdp.adapters.postgres.tables import release_events, simulation_runs
from authz_pdp.dashboard.store import reading

INTERRUPTED = "interrupted: the PDP stopped while the run was in progress"


@dataclass(frozen=True, slots=True)
class Run:
    """One stored run."""

    run_id: uuid.UUID
    kind: RunKind
    status: RunStatus
    candidate_release_no: int
    baseline_release_no: int | None
    params: dict[str, Any]
    progress: dict[str, Any]
    summary: dict[str, Any] | None
    samples: dict[str, Any] | None
    error: str | None
    created_by: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


def _run(row: Any) -> Run:
    return Run(
        run_id=row["run_id"],
        kind=RunKind(row["kind"]),
        status=RunStatus(row["status"]),
        candidate_release_no=row["candidate_release_no"],
        baseline_release_no=row["baseline_release_no"],
        params=row["params"],
        progress=row["progress"],
        summary=row["summary"],
        samples=row["samples"],
        error=row["error"],
        created_by=row["created_by"],
        created_at=row["created_at"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
    )


class RunStore(Protocol):
    """What the simulator writes: its runs, nothing else."""

    async def create(
        self, kind: RunKind, *, candidate: int, baseline: int | None, params: dict[str, Any], actor: str
    ) -> uuid.UUID:
        """A queued run."""
        ...

    async def start(self, run_id: uuid.UUID) -> None:
        """Queued to running."""
        ...

    async def progress(self, run_id: uuid.UUID, progress: dict[str, Any]) -> None:
        """Counters so far."""
        ...

    async def finish(
        self, run_id: uuid.UUID, summary: dict[str, Any], samples: dict[str, Any], *, actor: str
    ) -> None:
        """Done, with the report."""
        ...

    async def fail(self, run_id: uuid.UUID, error: str) -> None:
        """Failed."""
        ...


class SimulationRuns:
    """Create, advance and read runs (``RunStore`` on Postgres)."""

    def __init__(self, engine: AsyncEngine, clock: Any) -> None:
        self._engine = engine
        self._clock = clock

    async def create(
        self,
        kind: RunKind,
        *,
        candidate: int,
        baseline: int | None,
        params: dict[str, Any],
        actor: str,
    ) -> uuid.UUID:
        """A queued run."""
        run_id = uuid.uuid7()
        async with self._engine.begin() as conn:
            await conn.execute(
                insert(simulation_runs).values(
                    run_id=run_id,
                    kind=kind.value,
                    status=RunStatus.QUEUED.value,
                    candidate_release_no=candidate,
                    baseline_release_no=baseline,
                    params=params,
                    created_by=actor,
                )
            )
        return run_id

    async def start(self, run_id: uuid.UUID) -> None:
        """Queued to running."""
        await self._set(run_id, status=RunStatus.RUNNING.value, started_at=self._clock())

    async def progress(self, run_id: uuid.UUID, progress: dict[str, Any]) -> None:
        """Counters so far (rows read, replayed, changed)."""
        await self._set(run_id, progress=progress)

    async def finish(
        self, run_id: uuid.UUID, summary: dict[str, Any], samples: dict[str, Any], *, actor: str
    ) -> None:
        """Done, with the report; the candidate's history gets a ``simulated`` event."""
        r = simulation_runs.c
        async with self._engine.begin() as conn:
            candidate = (
                await conn.execute(
                    update(simulation_runs)
                    .where(r.run_id == run_id)
                    .values(
                        status=RunStatus.DONE.value,
                        summary=summary,
                        samples=samples,
                        progress=summary.get("progress", {}),
                        finished_at=self._clock(),
                    )
                    .returning(r.candidate_release_no, r.kind)
                )
            ).one()
            await conn.execute(
                insert(release_events).values(
                    release_no=candidate[0],
                    event=ReleaseEvent.SIMULATED.value,
                    actor=actor,
                    run_id=run_id,
                    note=f"{candidate[1]} run",
                )
            )

    async def fail(self, run_id: uuid.UUID, error: str) -> None:
        """Failed, with a short reason (never a stack trace)."""
        await self._set(run_id, status=RunStatus.FAILED.value, error=error[:500], finished_at=self._clock())

    async def fail_interrupted(self) -> int:
        """At startup: runs left queued or running by a stopped process can never finish (S-7-18)."""
        r = simulation_runs.c
        async with self._engine.begin() as conn:
            result = await conn.execute(
                update(simulation_runs)
                .where(r.status.in_([RunStatus.QUEUED.value, RunStatus.RUNNING.value]))
                .values(status=RunStatus.FAILED.value, error=INTERRUPTED, finished_at=self._clock())
            )
        return int(result.rowcount)

    async def _set(self, run_id: uuid.UUID, **values: Any) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                update(simulation_runs).where(simulation_runs.c.run_id == run_id).values(**values)
            )

    async def get(self, run_id: uuid.UUID) -> Run | None:
        """One run."""
        async with reading(self._engine) as conn:
            row = (
                (await conn.execute(select(simulation_runs).where(simulation_runs.c.run_id == run_id)))
                .mappings()
                .first()
            )
        return _run(row) if row else None

    async def recent(self, limit: int = 50) -> list[Run]:
        """Newest runs first."""
        query = select(simulation_runs).order_by(simulation_runs.c.created_at.desc()).limit(limit)
        async with reading(self._engine) as conn:
            return [_run(row) for row in (await conn.execute(query)).mappings()]
