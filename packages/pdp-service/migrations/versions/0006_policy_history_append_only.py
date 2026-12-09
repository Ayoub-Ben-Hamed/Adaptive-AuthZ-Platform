"""Policy history append-only (Module 9, threat T-06): triggers refuse UPDATE, DELETE and TRUNCATE on
``policies``, ``named_conditions`` and ``policy_releases`` for every role, the owner included. Versions and
releases were insert-only by design (ADR-035); now the database enforces it, as for the audit (0004). The
active pointer ``policy_state`` keeps its single UPDATE.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-09 12:00:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("policies", "named_conditions", "policy_releases")


def upgrade() -> None:
    for table in TABLES:
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION authz_audit_refuse_change()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION authz_audit_refuse_change()"
        )


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP TRIGGER {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER {table}_append_only ON {table}")
