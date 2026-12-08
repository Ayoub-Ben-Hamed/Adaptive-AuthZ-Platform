"""Postgres implementations of the PIP ports and the event history. Rows never leave this module."""

import json
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import RowMapping, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_core.model import (
    AuthEvent,
    AuthEventType,
    Device,
    EmploymentStatus,
    EmploymentType,
    Resource,
    ResourceType,
    Sensitivity,
    Subject,
    WorkingHours,
)
from authz_pdp.adapters.postgres.tables import auth_events, devices, resources, subjects


def subject_from_row(row: RowMapping) -> Subject:
    """A ``subjects`` row to the domain model (enums converted explicitly)."""
    # Strict models accept only real enum instances in Python mode, so text columns are converted
    # explicitly here. A value outside the enum raises instead of silently passing through.
    hours: dict[str, Any] | None = row["working_hours"]
    return Subject(
        id=row["id"],
        display_name=row["display_name"],
        department=row["department_id"],
        employment_type=EmploymentType(row["employment_type"]),
        employment_status=EmploymentStatus(row["employment_status"]),
        clearance=Sensitivity(row["clearance"]),
        mfa_enrolled=row["mfa_enrolled"],
        break_glass_eligible=row["break_glass_eligible"],
        manager_id=row["manager_id"],
        groups=frozenset(row["groups"]),
        # JSONB holds JSON (times as strings): validate in JSON mode, where strict accepts ISO strings.
        working_hours=WorkingHours.model_validate_json(json.dumps(hours)) if hours else None,
    )


def resource_from_row(row: RowMapping) -> Resource:
    """A ``resources`` row to the domain model."""
    return Resource(
        id=row["id"],
        type=ResourceType(row["type"]),
        department=row["department_id"],
        sensitivity=Sensitivity(row["sensitivity"]),
        owner_id=row["owner_id"],
        owner_manager_id=row["owner_manager_id"],
        tags=frozenset(row["tags"]),
        amount=row["amount"],
    )


def device_from_row(row: RowMapping) -> Device:
    """A ``devices`` row to the domain model."""
    return Device(
        id=row["id"],
        user_id=row["user_id"],
        managed=row["managed"],
        label=row["label"],
        registered_at=row["registered_at"],
    )


class PostgresSubjectSource:
    """``SubjectSource`` over the ``subjects`` table (primary key lookup)."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def get(self, subject_id: str) -> Subject | None:
        async with self._engine.connect() as conn:
            row = (await conn.execute(select(subjects).where(subjects.c.id == subject_id))).mappings().first()
        return subject_from_row(row) if row else None


class PostgresResourceSource:
    """``ResourceSource`` over ``resources``; the type is part of the lookup, so a mismatch is unknown."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def get(self, resource_type: ResourceType, resource_id: str) -> Resource | None:
        query = select(resources).where(
            resources.c.id == resource_id, resources.c.type == resource_type.value
        )
        async with self._engine.connect() as conn:
            row = (await conn.execute(query)).mappings().first()
        return resource_from_row(row) if row else None


class PostgresDeviceRegistry:
    """``DeviceRegistry`` over ``devices``."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def get(self, device_id: str) -> Device | None:
        async with self._engine.connect() as conn:
            row = (await conn.execute(select(devices).where(devices.c.id == device_id))).mappings().first()
        return device_from_row(row) if row else None


class PostgresEventHistory:
    """Append-only history of authentication events (written by the event API in Module 3)."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def insert(self, event: AuthEvent, received_at: datetime, status: str) -> bool:
        """Insert once; returns False if the event id already exists (redelivery)."""
        statement = (
            insert(auth_events)
            .values(
                event_id=event.event_id,
                type=event.type.value,
                user_id=event.user_id,
                session_id=event.session_id,
                ip=str(event.ip),
                device_id=event.device_id,
                occurred_at=event.occurred_at,
                received_at=received_at,
                source=event.source,
                user_agent=event.user_agent,
                status=status,
            )
            .on_conflict_do_nothing(index_elements=[auth_events.c.event_id])
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(statement)
        return result.rowcount == 1

    async def status(self, event_id: UUID) -> str | None:
        """``pending``, ``applied`` or ``late``; None if the event was never received."""
        query = select(auth_events.c.status).where(auth_events.c.event_id == event_id)
        async with self._engine.connect() as conn:
            value: str | None = (await conn.execute(query)).scalar_one_or_none()
        return value

    async def mark_applied(self, event_id: UUID, risk_after: dict[str, Any]) -> None:
        """Record that the event reached the risk state, with the session's assessment right after it."""
        statement = (
            update(auth_events)
            .where(auth_events.c.event_id == event_id)
            .values(status="applied", risk_after=risk_after)
        )
        async with self._engine.begin() as conn:
            await conn.execute(statement)

    async def history(self, user_id: str, limit: int = 20) -> list[dict[str, Any]]:
        """Recent events of a user with status and score, newest event time first (for the admin API)."""
        query = (
            select(auth_events)
            .where(auth_events.c.user_id == user_id)
            .order_by(auth_events.c.occurred_at.desc())
            .limit(limit)
        )
        async with self._engine.connect() as conn:
            rows = (await conn.execute(query)).mappings().all()
        return [
            {
                "event_id": str(r["event_id"]),
                "type": r["type"],
                "session_id": r["session_id"],
                "ip": str(r["ip"]),
                "device_id": r["device_id"],
                "occurred_at": r["occurred_at"].isoformat(),
                "received_at": r["received_at"].isoformat(),
                "status": r["status"],
                "risk_after": r["risk_after"],
            }
            for r in rows
        ]

    async def latest_for_user(self, user_id: str, limit: int = 20) -> list[AuthEvent]:
        """Most recent events of a user by event time (index ``ix_auth_events_user_id_occurred_at``)."""
        query = (
            select(auth_events)
            .where(auth_events.c.user_id == user_id)
            .order_by(auth_events.c.occurred_at.desc())
            .limit(limit)
        )
        async with self._engine.connect() as conn:
            rows = (await conn.execute(query)).mappings().all()
        return [
            AuthEvent(
                event_id=row["event_id"],
                type=AuthEventType(row["type"]),
                user_id=row["user_id"],
                session_id=row["session_id"],
                ip=row["ip"],
                device_id=row["device_id"],
                occurred_at=row["occurred_at"],
                source=row["source"],
                user_agent=row["user_agent"],
            )
            for row in rows
        ]
