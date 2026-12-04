"""Append-only, partitioned audit (Module 6): fact and detail tables by month, writers, chain anchors,
the runtime role with least privilege on every table, and triggers that refuse UPDATE, DELETE, TRUNCATE.

The Module 4 table is kept as ``decision_audit_m4`` (read-only): audit rows are never destroyed by a
migration, and its rows have no hash chain to join.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-04 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

RUNTIME_ROLE = "authz_runtime"
PARTITION_BY = "RANGE (decided_at)"

CREATE_PARTITIONS = """
CREATE FUNCTION authz_create_audit_partitions(months_ahead integer DEFAULT 3) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    first_month date := date_trunc('month', now() AT TIME ZONE 'UTC')::date;
    month_start date;
    parent text;
    part text;
    created integer := 0;
BEGIN
    IF months_ahead < 0 OR months_ahead > 24 THEN
        RAISE EXCEPTION 'months_ahead must be between 0 and 24, got %', months_ahead;
    END IF;
    FOR i IN 0..months_ahead LOOP
        month_start := (first_month + make_interval(months => i))::date;
        FOREACH parent IN ARRAY ARRAY['decision_audit', 'decision_audit_detail'] LOOP
            part := format('%s_y%sm%s', parent, to_char(month_start, 'YYYY'), to_char(month_start, 'MM'));
            IF to_regclass(part) IS NULL THEN
                EXECUTE format(
                    'CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
                    part, parent,
                    month_start::text || ' 00:00:00+00',
                    (month_start + interval '1 month')::date::text || ' 00:00:00+00'
                );
                created := created + 1;
            END IF;
        END LOOP;
    END LOOP;
    RETURN created;
END
$$
"""
"""The only DDL the runtime role can cause: create missing monthly partitions (SECURITY DEFINER, fixed
search_path so a caller cannot shadow ``format`` or the tables with objects of its own)."""

REFUSE_CHANGE = """
CREATE FUNCTION authz_audit_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit tables are append-only: % on % refused', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$
"""

APPEND_ONLY_TABLES = ("decision_audit", "decision_audit_detail", "audit_chain_anchors", "decision_audit_m4")


def _audit_tables() -> None:
    op.create_table(
        "decision_audit",
        sa.Column("decision_id", sa.UUID(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("writer_id", sa.UUID(), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("prev_hash", sa.LargeBinary(), nullable=False),
        sa.Column("record_hash", sa.LargeBinary(), nullable=False),
        sa.Column("correlation_id", sa.Text(), nullable=False),
        sa.Column("origin_decision_id", sa.UUID(), nullable=True),
        sa.Column("pep_id", sa.Text(), nullable=False),
        sa.Column("subject_id", sa.Text(), nullable=False),
        sa.Column("session_id", sa.Text(), nullable=False),
        sa.Column("resource_type", sa.Text(), nullable=False),
        sa.Column("resource_id", sa.Text(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("sensitivity", sa.Text(), nullable=True),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("reasons", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("policy_result", sa.Text(), nullable=False),
        sa.Column("release_no", sa.Integer(), nullable=True),
        sa.Column("applicable_policies", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("matched_policies", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("risk_score", sa.SmallInteger(), nullable=True),
        sa.Column("risk_level", sa.Text(), nullable=True),
        sa.Column("risk_rules", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("latency_ms", sa.Numeric(precision=8, scale=2), nullable=False),
        sa.Column("cache_hit", sa.Boolean(), nullable=False),
        sa.CheckConstraint(
            "decision IN ('ALLOW', 'STEP_UP', 'DENY')", name=op.f("ck_decision_audit_decision")
        ),
        sa.CheckConstraint(
            "action IN ('read', 'create', 'update', 'delete', 'approve', 'export', 'admin')",
            name=op.f("ck_decision_audit_action"),
        ),
        sa.CheckConstraint(
            "resource_type IN ('document', 'expense', 'payroll_export', 'ops_console')",
            name=op.f("ck_decision_audit_resource_type"),
        ),
        sa.CheckConstraint(
            "sensitivity IN ('LOW', 'MEDIUM', 'HIGH')", name=op.f("ck_decision_audit_sensitivity")
        ),
        sa.CheckConstraint(
            "policy_result IN ('PERMIT', 'DENY', 'NOT_APPLICABLE', 'INDETERMINATE', 'NOT_EVALUATED')",
            name=op.f("ck_decision_audit_policy_result"),
        ),
        sa.CheckConstraint(
            "risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name=op.f("ck_decision_audit_risk_level")
        ),
        sa.CheckConstraint("seq >= 1", name=op.f("ck_decision_audit_seq_positive")),
        sa.PrimaryKeyConstraint("decision_id", "decided_at", name=op.f("pk_decision_audit")),
        postgresql_partition_by=PARTITION_BY,
    )
    for name, columns, kwargs in (
        ("ix_decision_audit_subject_id_decided_at", ["subject_id", "decided_at"], {}),
        ("ix_decision_audit_session_id_decided_at", ["session_id", "decided_at"], {}),
        ("ix_decision_audit_correlation_id", ["correlation_id"], {}),
        ("ix_decision_audit_writer_id_seq", ["writer_id", "seq"], {}),
        (
            "ix_decision_audit_deny_decided_at",
            ["decided_at"],
            {"postgresql_where": sa.text("decision = 'DENY'")},
        ),
        ("ix_decision_audit_decided_at_brin", ["decided_at"], {"postgresql_using": "brin"}),
    ):
        op.create_index(name, "decision_audit", columns, unique=False, **kwargs)
    op.create_table(
        "decision_audit_detail",
        sa.Column("decision_id", sa.UUID(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("detail", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.PrimaryKeyConstraint("decision_id", "decided_at", name=op.f("pk_decision_audit_detail")),
        postgresql_partition_by=PARTITION_BY,
    )
    for parent in ("decision_audit", "decision_audit_detail"):
        op.execute(f"CREATE TABLE {parent}_default PARTITION OF {parent} DEFAULT")
    op.create_table(
        "audit_writers",
        sa.Column("writer_id", sa.UUID(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("host", sa.Text(), nullable=False),
        sa.Column("stopped_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seq", sa.BigInteger(), nullable=True),
        sa.PrimaryKeyConstraint("writer_id", name=op.f("pk_audit_writers")),
    )
    op.create_table(
        "audit_chain_anchors",
        sa.Column("writer_id", sa.UUID(), nullable=False),
        sa.Column("partition_name", sa.Text(), nullable=False),
        sa.Column("last_seq", sa.BigInteger(), nullable=False),
        sa.Column("last_hash", sa.LargeBinary(), nullable=False),
        sa.Column("rows", sa.BigInteger(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("writer_id", "partition_name", name=op.f("pk_audit_chain_anchors")),
    )


def _keep_module4_table() -> None:
    op.rename_table("decision_audit", "decision_audit_m4")
    op.execute("ALTER TABLE decision_audit_m4 RENAME CONSTRAINT pk_decision_audit TO pk_decision_audit_m4")
    op.execute("ALTER TABLE decision_audit_m4 RENAME CONSTRAINT ck_decision_audit_decision TO ck_m4_decision")
    for suffix in ("decided_at", "decision_decided_at", "subject_id_decided_at"):
        op.execute(f"ALTER INDEX ix_decision_audit_{suffix} RENAME TO ix_decision_audit_m4_{suffix}")


def _runtime_role() -> None:
    op.execute(f"""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{RUNTIME_ROLE}') THEN
                CREATE ROLE {RUNTIME_ROLE} NOLOGIN;
            END IF;
        END $$
    """)
    grants = (
        "GRANT USAGE ON SCHEMA public TO {r}",
        "GRANT SELECT ON departments, subjects, resources, devices, alembic_version, audit_chain_anchors, "
        "decision_audit_m4 TO {r}",
        # Read the default partition directly: a count through the parent would scan every month.
        "GRANT SELECT ON decision_audit_default TO {r}",
        "GRANT SELECT, INSERT ON auth_events, policies, named_conditions, policy_releases, decision_audit, "
        "decision_audit_detail TO {r}",
        "GRANT UPDATE (status, risk_after) ON auth_events TO {r}",
        "GRANT SELECT, INSERT, UPDATE ON policy_state TO {r}",
        "GRANT SELECT, INSERT ON audit_writers TO {r}",
        "GRANT UPDATE (stopped_at, last_seq) ON audit_writers TO {r}",
        "REVOKE ALL ON FUNCTION authz_create_audit_partitions(integer) FROM PUBLIC",
        "GRANT EXECUTE ON FUNCTION authz_create_audit_partitions(integer) TO {r}",
    )
    for grant in grants:
        op.execute(grant.format(r=RUNTIME_ROLE))


def upgrade() -> None:
    _keep_module4_table()
    _audit_tables()
    op.execute(CREATE_PARTITIONS)
    op.execute("SELECT authz_create_audit_partitions(3)")
    op.execute(REFUSE_CHANGE)
    for table in APPEND_ONLY_TABLES:
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION authz_audit_refuse_change()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION authz_audit_refuse_change()"
        )
    _runtime_role()


def downgrade() -> None:
    # The role is cluster-wide and may hold grants in other databases: only this database's grants go.
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {RUNTIME_ROLE}")
    op.execute(f"REVOKE ALL ON SCHEMA public FROM {RUNTIME_ROLE}")
    op.drop_table("audit_chain_anchors")
    op.drop_table("audit_writers")
    op.drop_table("decision_audit_detail")
    op.drop_table("decision_audit")
    op.execute("DROP FUNCTION authz_create_audit_partitions(integer)")
    op.execute("DROP TRIGGER decision_audit_m4_append_only ON decision_audit_m4")
    op.execute("DROP TRIGGER decision_audit_m4_no_truncate ON decision_audit_m4")
    op.execute("DROP FUNCTION authz_audit_refuse_change()")
    for suffix in ("decided_at", "decision_decided_at", "subject_id_decided_at"):
        op.execute(f"ALTER INDEX ix_decision_audit_m4_{suffix} RENAME TO ix_decision_audit_{suffix}")
    op.execute("ALTER TABLE decision_audit_m4 RENAME CONSTRAINT ck_m4_decision TO ck_decision_audit_decision")
    op.execute("ALTER TABLE decision_audit_m4 RENAME CONSTRAINT pk_decision_audit_m4 TO pk_decision_audit")
    op.rename_table("decision_audit_m4", "decision_audit")
