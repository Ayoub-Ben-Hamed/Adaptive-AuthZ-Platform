"""Test helper: take a draft release live the way the lifecycle requires (Module 7, C10)."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.policy.lifecycle import RunKind, RunStatus
from authz_pdp.adapters.postgres.tables import policy_releases, simulation_runs
from authz_pdp.application.policy_service import PolicyService, Published


async def simulated(engine: AsyncEngine, release_no: int, rows: int = 56) -> uuid.UUID:
    """Record a finished compare run of ``release_no`` against its base, as the simulator will."""
    run_id = uuid.uuid4()
    async with engine.begin() as conn:
        base = (
            await conn.execute(
                select(policy_releases.c.base_release_no).where(policy_releases.c.release_no == release_no)
            )
        ).scalar_one()
        await conn.execute(
            simulation_runs.insert().values(
                run_id=run_id,
                kind=RunKind.COMPARE.value,
                status=RunStatus.DONE.value,
                candidate_release_no=release_no,
                baseline_release_no=base,
                params={"request_set": "policy-scenarios"},
                summary={"rows": rows, "changed": 0},
                created_by="test",
                finished_at=func.now(),
            )
        )
    return run_id


async def go_live(service: PolicyService, engine: AsyncEngine, release_no: int) -> Published:
    """Simulate, approve and activate a draft."""
    await simulated(engine, release_no)
    await service.approve(release_no, "admin", "tested")
    return await service.activate_release(release_no, "admin")
