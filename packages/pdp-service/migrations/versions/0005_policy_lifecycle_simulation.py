"""Policy lifecycle and simulation runs (Module 7): ``base_release_no``, insert-only ``release_events``,
``simulation_runs``, runtime grants. Existing releases get a backfilled history.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-08 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

RUNTIME_ROLE = "authz_runtime"
# Frozen copies of authz_core.policy.lifecycle at this revision: a migration must not change when the enums do.
RELEASE_EVENTS = ("created", "seeded", "simulated", "approved", "rejected", "activated", "rolled_back")
RUN_KINDS = ("compare", "replay")
RUN_STATUSES = ("queued", "running", "done", "failed")


def _one_of(column: str, values: Sequence[str]) -> str:
    return f"{column} IN ({', '.join(f"'{v}'" for v in values)})"


BACKFILL = """
INSERT INTO release_events (release_no, event, actor, at, note)
SELECT release_no,
       CASE WHEN created_by = 'seed' THEN 'seeded' ELSE 'activated' END,
       created_by,
       created_at,
       'backfilled by migration 0005: before Module 7 every PAP write activated its release (ADR-035)'
FROM policy_releases
ORDER BY release_no
"""
"""History of releases made before the lifecycle: each was activated when created. Later rollbacks were
not recorded then; the active pointer still says which release is active now."""


def upgrade() -> None:
    op.add_column("policy_releases", sa.Column("base_release_no", sa.Integer(), nullable=True))
    op.create_foreign_key(
        op.f("fk_policy_releases_base_release_no"),
        "policy_releases",
        "policy_releases",
        ["base_release_no"],
        ["release_no"],
    )
    op.create_table(
        "simulation_runs",
        sa.Column("run_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("candidate_release_no", sa.Integer(), nullable=False),
        sa.Column("baseline_release_no", sa.Integer(), nullable=True),
        sa.Column("params", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "progress",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("samples", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(_one_of("kind", RUN_KINDS), name=op.f("ck_simulation_runs_kind")),
        sa.CheckConstraint(_one_of("status", RUN_STATUSES), name=op.f("ck_simulation_runs_status")),
        sa.ForeignKeyConstraint(
            ["candidate_release_no"],
            ["policy_releases.release_no"],
            name=op.f("fk_simulation_runs_candidate_release_no"),
        ),
        sa.ForeignKeyConstraint(
            ["baseline_release_no"],
            ["policy_releases.release_no"],
            name=op.f("fk_simulation_runs_baseline_release_no"),
        ),
        sa.PrimaryKeyConstraint("run_id", name=op.f("pk_simulation_runs")),
    )
    op.create_index("ix_simulation_runs_created_at", "simulation_runs", ["created_at"])
    op.create_table(
        "release_events",
        sa.Column("event_id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("release_no", sa.Integer(), nullable=False),
        sa.Column("event", sa.Text(), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("run_id", sa.UUID(), nullable=True),
        sa.Column("note", sa.Text(), server_default="", nullable=False),
        sa.CheckConstraint(_one_of("event", RELEASE_EVENTS), name=op.f("ck_release_events_event")),
        sa.ForeignKeyConstraint(
            ["release_no"], ["policy_releases.release_no"], name=op.f("fk_release_events_release_no")
        ),
        sa.ForeignKeyConstraint(
            ["run_id"], ["simulation_runs.run_id"], name=op.f("fk_release_events_run_id")
        ),
        sa.PrimaryKeyConstraint("event_id", name=op.f("pk_release_events")),
    )
    op.create_index("ix_release_events_release_no_event_id", "release_events", ["release_no", "event_id"])
    op.execute(BACKFILL)
    # Same refusal as the audit tables (migration 0004): lifecycle history is evidence too.
    op.execute(
        "CREATE TRIGGER release_events_append_only BEFORE UPDATE OR DELETE ON release_events "
        "FOR EACH ROW EXECUTE FUNCTION authz_audit_refuse_change()"
    )
    op.execute(
        "CREATE TRIGGER release_events_no_truncate BEFORE TRUNCATE ON release_events "
        "FOR EACH STATEMENT EXECUTE FUNCTION authz_audit_refuse_change()"
    )
    for grant in (
        "GRANT SELECT, INSERT ON release_events TO {r}",
        "GRANT SELECT, INSERT ON simulation_runs TO {r}",
        "GRANT UPDATE (status, progress, summary, samples, error, started_at, finished_at) "
        "ON simulation_runs TO {r}",
    ):
        op.execute(grant.format(r=RUNTIME_ROLE))


def downgrade() -> None:
    op.drop_table("release_events")
    op.drop_table("simulation_runs")
    op.drop_constraint(op.f("fk_policy_releases_base_release_no"), "policy_releases", type_="foreignkey")
    op.drop_column("policy_releases", "base_release_no")
