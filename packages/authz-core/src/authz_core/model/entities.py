"""Stored entities the PIP returns: departments, subjects, resources, devices."""

from datetime import time
from decimal import Decimal
from typing import Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AwareDatetime, Field, field_validator, model_validator

from authz_core.model.base import DomainModel, Id, Label
from authz_core.model.enums import EmploymentStatus, EmploymentType, ResourceType, Sensitivity


class Department(DomainModel):
    """Organizational unit; subjects and resources belong to one."""

    id: Id
    name: Label


class WorkingHours(DomainModel):
    """Declared working hours in the subject's time zone, used by rule R4 (Module 3)."""

    tz: str
    start: time
    end: time

    @field_validator("tz")
    @classmethod
    def _known_zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"unknown time zone {value!r}") from exc
        return value

    @model_validator(mode="after")
    def _start_before_end(self) -> Self:
        if self.start >= self.end:
            raise ValueError("start must be before end")
        return self


class Subject(DomainModel):
    """A user or service account with the attributes policies read."""

    id: Id
    display_name: Label
    department: Id
    employment_type: EmploymentType
    employment_status: EmploymentStatus
    clearance: Sensitivity
    mfa_enrolled: bool
    break_glass_eligible: bool = False
    manager_id: Id | None = None
    groups: frozenset[Id] = frozenset()
    working_hours: WorkingHours | None = None

    @model_validator(mode="after")
    def _rules(self) -> Self:
        if self.manager_id == self.id:
            raise ValueError("a subject cannot be its own manager")
        if self.employment_type is EmploymentType.SERVICE and self.mfa_enrolled:
            raise ValueError("service accounts cannot enroll MFA")
        return self


Money = Decimal
"""Amounts in EUR with at most 2 decimals; serialized as a JSON string to avoid float rounding."""


class Resource(DomainModel):
    """A protected object. ``owner_manager_id`` is denormalized from the owner for policy P5."""

    id: Id
    type: ResourceType
    department: Id
    sensitivity: Sensitivity
    owner_id: Id
    owner_manager_id: Id | None = None
    tags: frozenset[Id] = frozenset()
    amount: Money | None = Field(default=None, max_digits=12, decimal_places=2, ge=0)

    @model_validator(mode="after")
    def _amount_only_on_expenses(self) -> Self:
        if (self.type is ResourceType.EXPENSE) != (self.amount is not None):
            raise ValueError("amount is required for expenses and forbidden otherwise")
        return self


class Device(DomainModel):
    """A device registered to one user. ``managed`` means company-controlled (MDM)."""

    id: Id
    user_id: Id
    managed: bool
    label: Label
    registered_at: AwareDatetime
