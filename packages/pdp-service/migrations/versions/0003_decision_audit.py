"""Minimal decision audit: one row per decision (Module 6 adds partitions and append-only grants).

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-01 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "decision_audit",
        sa.Column("decision_id", sa.UUID(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("pep_id", sa.Text(), nullable=False),
        sa.Column("subject_id", sa.Text(), nullable=False),
        sa.Column("session_id", sa.Text(), nullable=False),
        sa.Column("resource_type", sa.Text(), nullable=False),
        sa.Column("resource_id", sa.Text(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("reasons", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("risk_level", sa.Text(), nullable=True),
        sa.Column("release_no", sa.Integer(), nullable=True),
        sa.Column("cache_hit", sa.Boolean(), nullable=False),
        sa.Column("latency_ms", sa.Numeric(precision=8, scale=2), nullable=False),
        sa.Column("detail", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.CheckConstraint(
            "decision IN ('ALLOW', 'STEP_UP', 'DENY')", name=op.f("ck_decision_audit_decision")
        ),
        sa.PrimaryKeyConstraint("decision_id", name=op.f("pk_decision_audit")),
    )
    op.create_index("ix_decision_audit_decided_at", "decision_audit", ["decided_at"], unique=False)
    op.create_index(
        "ix_decision_audit_decision_decided_at", "decision_audit", ["decision", "decided_at"], unique=False
    )
    op.create_index(
        "ix_decision_audit_subject_id_decided_at",
        "decision_audit",
        ["subject_id", "decided_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_decision_audit_subject_id_decided_at", table_name="decision_audit")
    op.drop_index("ix_decision_audit_decision_decided_at", table_name="decision_audit")
    op.drop_index("ix_decision_audit_decided_at", table_name="decision_audit")
    op.drop_table("decision_audit")
