"""Initial schema: departments, subjects, resources, devices, auth_events.

Revision ID: 0001
Revises: none
Create Date: 2026-11-27 10:51:46.352004
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "auth_events",
        sa.Column("event_id", sa.UUID(), nullable=False),
        sa.Column("type", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("session_id", sa.Text(), nullable=False),
        sa.Column("ip", postgresql.INET(), nullable=False),
        sa.Column("device_id", sa.Text(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column("network_type", sa.Text(), nullable=True),
        sa.Column("country", sa.Text(), nullable=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("risk_after", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.CheckConstraint("status IN ('pending', 'applied', 'late')", name=op.f("ck_auth_events_status")),
        sa.CheckConstraint(
            "type IN ('LOGIN_SUCCESS', 'LOGIN_FAILURE', 'MFA_SUCCESS', 'MFA_FAILURE', 'STEP_UP_SUCCESS', 'TOKEN_REFRESH', 'SENSITIVE_ACTION', 'DEVICE_REGISTRATION', 'LOGOUT')",
            name=op.f("ck_auth_events_type"),
        ),
        sa.PrimaryKeyConstraint("event_id", name=op.f("pk_auth_events")),
    )
    op.create_index("ix_auth_events_received_at", "auth_events", ["received_at"], unique=False)
    op.create_index(
        "ix_auth_events_user_id_occurred_at",
        "auth_events",
        ["user_id", sa.literal_column("occurred_at DESC")],
        unique=False,
    )
    op.create_table(
        "departments",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_departments")),
    )
    op.create_table(
        "subjects",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column("department_id", sa.Text(), nullable=False),
        sa.Column("employment_type", sa.Text(), nullable=False),
        sa.Column("employment_status", sa.Text(), nullable=False),
        sa.Column("clearance", sa.Text(), nullable=False),
        sa.Column("mfa_enrolled", sa.Boolean(), nullable=False),
        sa.Column("break_glass_eligible", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("manager_id", sa.Text(), nullable=True),
        sa.Column("groups", sa.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("working_hours", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("clearance IN ('LOW', 'MEDIUM', 'HIGH')", name=op.f("ck_subjects_clearance")),
        sa.CheckConstraint(
            "employment_status IN ('ACTIVE', 'SUSPENDED', 'TERMINATED')",
            name=op.f("ck_subjects_employment_status"),
        ),
        sa.CheckConstraint(
            "employment_type IN ('EMPLOYEE', 'CONTRACTOR', 'SERVICE')",
            name=op.f("ck_subjects_employment_type"),
        ),
        sa.CheckConstraint(
            "manager_id IS NULL OR manager_id <> id", name=op.f("ck_subjects_not_own_manager")
        ),
        sa.ForeignKeyConstraint(
            ["department_id"], ["departments.id"], name=op.f("fk_subjects_department_id")
        ),
        sa.ForeignKeyConstraint(
            ["manager_id"],
            ["subjects.id"],
            name=op.f("fk_subjects_manager_id"),
            initially="DEFERRED",
            deferrable=True,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_subjects")),
    )
    op.create_index("ix_subjects_groups", "subjects", ["groups"], unique=False, postgresql_using="gin")
    op.create_index("ix_subjects_manager_id", "subjects", ["manager_id"], unique=False)
    op.create_table(
        "devices",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("managed", sa.Boolean(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["subjects.id"], name=op.f("fk_devices_user_id")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_devices")),
    )
    op.create_index("ix_devices_user_id", "devices", ["user_id"], unique=False)
    op.create_table(
        "resources",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("type", sa.Text(), nullable=False),
        sa.Column("department_id", sa.Text(), nullable=False),
        sa.Column("sensitivity", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        sa.Column("owner_manager_id", sa.Text(), nullable=True),
        sa.Column("tags", sa.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("amount", sa.Numeric(precision=12, scale=2), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "(type = 'expense') = (amount IS NOT NULL)", name=op.f("ck_resources_amount_only_on_expenses")
        ),
        sa.CheckConstraint("sensitivity IN ('LOW', 'MEDIUM', 'HIGH')", name=op.f("ck_resources_sensitivity")),
        sa.CheckConstraint(
            "type IN ('document', 'expense', 'payroll_export', 'ops_console')", name=op.f("ck_resources_type")
        ),
        sa.CheckConstraint("amount IS NULL OR amount >= 0", name=op.f("ck_resources_amount_not_negative")),
        sa.ForeignKeyConstraint(
            ["department_id"], ["departments.id"], name=op.f("fk_resources_department_id")
        ),
        sa.ForeignKeyConstraint(["owner_id"], ["subjects.id"], name=op.f("fk_resources_owner_id")),
        sa.ForeignKeyConstraint(
            ["owner_manager_id"], ["subjects.id"], name=op.f("fk_resources_owner_manager_id")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_resources")),
    )
    op.create_index("ix_resources_owner_id", "resources", ["owner_id"], unique=False)
    op.create_index("ix_resources_type_department_id", "resources", ["type", "department_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_resources_type_department_id", table_name="resources")
    op.drop_index("ix_resources_owner_id", table_name="resources")
    op.drop_table("resources")
    op.drop_index("ix_devices_user_id", table_name="devices")
    op.drop_table("devices")
    op.drop_index("ix_subjects_manager_id", table_name="subjects")
    op.drop_index("ix_subjects_groups", table_name="subjects", postgresql_using="gin")
    op.drop_table("subjects")
    op.drop_table("departments")
    op.drop_index("ix_auth_events_user_id_occurred_at", table_name="auth_events")
    op.drop_index("ix_auth_events_received_at", table_name="auth_events")
    op.drop_table("auth_events")
