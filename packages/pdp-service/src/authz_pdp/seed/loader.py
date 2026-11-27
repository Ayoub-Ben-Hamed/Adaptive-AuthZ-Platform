"""Seed loader: validates every file with the domain models, then upserts all rows in one transaction."""

from dataclasses import dataclass
from pathlib import Path

import structlog
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import Table, func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from authz_core.model import Department, Device, Resource, Subject
from authz_pdp.adapters.postgres.tables import departments, devices, resources, subjects

log = structlog.get_logger(__name__)


class SeedError(Exception):
    """A seed file is invalid; the message names the file, the record index and the field."""


@dataclass(frozen=True)
class SeedData:
    """The validated content of the seed directory."""

    departments: list[Department]
    subjects: list[Subject]
    resources: list[Resource]
    devices: list[Device]


def _read[T](directory: Path, name: str, adapter: TypeAdapter[list[T]]) -> list[T]:
    path = directory / name
    try:
        return adapter.validate_json(path.read_bytes())
    except FileNotFoundError as exc:
        raise SeedError(f"{path}: file not found") from exc
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise SeedError(f"{path}: [{where}] {first['msg']} ({exc.error_count()} errors)") from exc


def read_seed(directory: Path) -> SeedData:
    """Parse and cross-check the seed files. Raises ``SeedError`` before anything is written."""
    data = SeedData(
        departments=_read(directory, "departments.json", TypeAdapter(list[Department])),
        subjects=_read(directory, "subjects.json", TypeAdapter(list[Subject])),
        resources=_read(directory, "resources.json", TypeAdapter(list[Resource])),
        devices=_read(directory, "devices.json", TypeAdapter(list[Device])),
    )
    department_ids = {d.id for d in data.departments}
    by_id = {s.id: s for s in data.subjects}
    for s in data.subjects:
        if s.department not in department_ids:
            raise SeedError(f"subjects.json: {s.id}: unknown department {s.department!r}")
        if s.manager_id is not None and s.manager_id not in by_id:
            raise SeedError(f"subjects.json: {s.id}: unknown manager {s.manager_id!r}")
    resolved: list[Resource] = []
    for r in data.resources:
        if r.department not in department_ids:
            raise SeedError(f"resources.json: {r.id}: unknown department {r.department!r}")
        if r.owner_id not in by_id:
            raise SeedError(f"resources.json: {r.id}: unknown owner {r.owner_id!r}")
        if r.owner_manager_id is not None:
            raise SeedError(f"resources.json: {r.id}: owner_manager_id is derived, do not set it")
        # Denormalized for policy P5: the owner's manager, copied at load time.
        resolved.append(r.model_copy(update={"owner_manager_id": by_id[r.owner_id].manager_id}))
    for d in data.devices:
        if d.user_id not in by_id:
            raise SeedError(f"devices.json: {d.id}: unknown user {d.user_id!r}")
    return SeedData(data.departments, data.subjects, resolved, data.devices)


async def _upsert(conn: AsyncConnection, table: Table, rows: list[dict[str, object]]) -> None:
    if not rows:
        return
    statement = insert(table).values(rows)
    key = [c.name for c in table.primary_key.columns]
    changes: dict[str, object] = {c: statement.excluded[c] for c in rows[0] if c not in key}
    if "updated_at" in table.c:
        changes["updated_at"] = func.now()
    await conn.execute(statement.on_conflict_do_update(index_elements=key, set_=changes))


async def load_seed(engine: AsyncEngine, directory: Path) -> SeedData:
    """Validate, then upsert departments, subjects, resources and devices. Idempotent; never deletes."""
    data = read_seed(directory)
    async with engine.begin() as conn:
        await _upsert(conn, departments, [{"id": d.id, "name": d.name} for d in data.departments])
        await _upsert(
            conn,
            subjects,
            [
                {
                    "id": s.id,
                    "display_name": s.display_name,
                    "department_id": s.department,
                    "employment_type": s.employment_type.value,
                    "employment_status": s.employment_status.value,
                    "clearance": s.clearance.value,
                    "mfa_enrolled": s.mfa_enrolled,
                    "break_glass_eligible": s.break_glass_eligible,
                    "manager_id": s.manager_id,
                    "groups": sorted(s.groups),
                    "working_hours": s.working_hours.model_dump(mode="json") if s.working_hours else None,
                }
                for s in data.subjects
            ],
        )
        await _upsert(
            conn,
            resources,
            [
                {
                    "id": r.id,
                    "type": r.type.value,
                    "department_id": r.department,
                    "sensitivity": r.sensitivity.value,
                    "owner_id": r.owner_id,
                    "owner_manager_id": r.owner_manager_id,
                    "tags": sorted(r.tags),
                    "amount": r.amount,
                }
                for r in data.resources
            ],
        )
        await _upsert(
            conn,
            devices,
            [
                {
                    "id": d.id,
                    "user_id": d.user_id,
                    "managed": d.managed,
                    "label": d.label,
                    "registered_at": d.registered_at,
                }
                for d in data.devices
            ],
        )
    log.info(
        "seed_loaded",
        departments=len(data.departments),
        subjects=len(data.subjects),
        resources=len(data.resources),
        devices=len(data.devices),
    )
    return data
