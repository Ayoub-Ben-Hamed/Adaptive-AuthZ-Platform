"""SQLAlchemy Core tables. Alembic creates the schema; an integration test checks that both agree."""

from enum import StrEnum

from sqlalchemy import (
    ARRAY,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Numeric,
    SmallInteger,
    Table,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID

from authz_core.model import (
    Action,
    AuthEventType,
    Effect,
    EmploymentStatus,
    EmploymentType,
    PolicyResult,
    ResourceType,
    RiskLevel,
    Sensitivity,
)
from authz_core.policy.lifecycle import ReleaseEvent, RunKind, RunStatus

metadata = MetaData(
    naming_convention={
        "pk": "pk_%(table_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    }
)


def _one_of(column: str, values: type[StrEnum]) -> str:
    """CHECK constraint text listing the enum's values (text plus CHECK instead of a Postgres ENUM)."""
    allowed = ", ".join(f"'{v.value}'" for v in values)
    return f"{column} IN ({allowed})"


departments = Table(
    "departments",
    metadata,
    Column("id", Text, primary_key=True),
    Column("name", Text, nullable=False),
)

subjects = Table(
    "subjects",
    metadata,
    Column("id", Text, primary_key=True),
    Column("display_name", Text, nullable=False),
    Column("department_id", Text, ForeignKey("departments.id"), nullable=False),
    Column("employment_type", Text, nullable=False),
    Column("employment_status", Text, nullable=False),
    Column("clearance", Text, nullable=False),
    Column("mfa_enrolled", Boolean, nullable=False),
    Column("break_glass_eligible", Boolean, nullable=False, server_default="false"),
    Column("manager_id", Text, ForeignKey("subjects.id", deferrable=True, initially="DEFERRED")),
    Column("groups", ARRAY(Text), nullable=False, server_default="{}"),
    Column("working_hours", JSONB),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    CheckConstraint(_one_of("employment_type", EmploymentType), name="employment_type"),
    CheckConstraint(_one_of("employment_status", EmploymentStatus), name="employment_status"),
    CheckConstraint(_one_of("clearance", Sensitivity), name="clearance"),
    CheckConstraint("manager_id IS NULL OR manager_id <> id", name="not_own_manager"),
    Index("ix_subjects_groups", "groups", postgresql_using="gin"),
    Index("ix_subjects_manager_id", "manager_id"),
)

resources = Table(
    "resources",
    metadata,
    Column("id", Text, primary_key=True),
    Column("type", Text, nullable=False),
    Column("department_id", Text, ForeignKey("departments.id"), nullable=False),
    Column("sensitivity", Text, nullable=False),
    Column("owner_id", Text, ForeignKey("subjects.id"), nullable=False),
    Column("owner_manager_id", Text, ForeignKey("subjects.id")),
    Column("tags", ARRAY(Text), nullable=False, server_default="{}"),
    Column("amount", Numeric(12, 2)),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    CheckConstraint(_one_of("type", ResourceType), name="type"),
    CheckConstraint(_one_of("sensitivity", Sensitivity), name="sensitivity"),
    CheckConstraint("(type = 'expense') = (amount IS NOT NULL)", name="amount_only_on_expenses"),
    CheckConstraint("amount IS NULL OR amount >= 0", name="amount_not_negative"),
    Index("ix_resources_type_department_id", "type", "department_id"),
    Index("ix_resources_owner_id", "owner_id"),
)

devices = Table(
    "devices",
    metadata,
    Column("id", Text, primary_key=True),
    Column("user_id", Text, ForeignKey("subjects.id"), nullable=False),
    Column("managed", Boolean, nullable=False),
    Column("label", Text, nullable=False),
    Column("registered_at", DateTime(timezone=True), nullable=False),
    Index("ix_devices_user_id", "user_id"),
)

auth_events = Table(
    "auth_events",
    metadata,
    Column("event_id", UUID(as_uuid=True), primary_key=True),
    Column("type", Text, nullable=False),
    Column("user_id", Text, nullable=False),
    Column("session_id", Text, nullable=False),
    Column("ip", INET, nullable=False),
    Column("device_id", Text),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    Column("received_at", DateTime(timezone=True), nullable=False),
    Column("source", Text, nullable=False),
    Column("user_agent", Text),
    Column("network_type", Text),
    Column("country", Text),
    Column("status", Text, nullable=False),
    Column("risk_after", JSONB),
    CheckConstraint(_one_of("type", AuthEventType), name="type"),
    CheckConstraint("status IN ('pending', 'applied', 'late')", name="status"),
    Index("ix_auth_events_received_at", "received_at"),
)
Index("ix_auth_events_user_id_occurred_at", auth_events.c.user_id, auth_events.c.occurred_at.desc())


def _versioned(name: str, id_column: str) -> Table:
    """Insert-only versions: a change is a new row, a delete is a tombstone row (``deleted``)."""
    return Table(
        name,
        metadata,
        Column(id_column, Text, primary_key=True),
        Column("version", Integer, primary_key=True),
        Column("definition", JSONB, nullable=False),
        Column("content_hash", Text, nullable=False),
        Column("deleted", Boolean, nullable=False, server_default="false"),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("created_by", Text, nullable=False),
        CheckConstraint("version >= 1", name="version_positive"),
    )


policies = _versioned("policies", "policy_id")
named_conditions = _versioned("named_conditions", "condition_id")

policy_releases = Table(
    "policy_releases",
    metadata,
    Column("release_no", Integer, Identity(always=True), primary_key=True),
    Column("policy_refs", ARRAY(Text), nullable=False),
    Column("condition_refs", ARRAY(Text), nullable=False),
    Column("content_hash", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("created_by", Text, nullable=False),
    Column("notes", Text, nullable=False, server_default=""),
    Column("base_release_no", Integer, ForeignKey("policy_releases.release_no")),
)
"""``base_release_no``: the release that was active when this one was drafted (Module 7). Activation is
refused unless the base is still active, so a draft never silently undoes a change made meanwhile."""

policy_state = Table(
    "policy_state",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("active_release_no", Integer, ForeignKey("policy_releases.release_no"), nullable=False),
    Column("generation", BigInteger, nullable=False),
    Column("activated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("activated_by", Text, nullable=False),
    CheckConstraint("id = 1", name="single_row"),
)

AUDIT_PARTITION_BY = "RANGE (decided_at)"
"""Both audit tables are range-partitioned by month (migration 0004); partitions are created by
``authz_create_audit_partitions`` and dropped by retention, never by Alembic."""

decision_audit = Table(
    "decision_audit",
    metadata,
    Column("decision_id", UUID(as_uuid=True), primary_key=True),
    Column("decided_at", DateTime(timezone=True), primary_key=True),
    Column("writer_id", UUID(as_uuid=True), nullable=False),
    Column("seq", BigInteger, nullable=False),
    Column("prev_hash", LargeBinary, nullable=False),
    Column("record_hash", LargeBinary, nullable=False),
    Column("correlation_id", Text, nullable=False),
    Column("origin_decision_id", UUID(as_uuid=True)),
    Column("pep_id", Text, nullable=False),
    Column("subject_id", Text, nullable=False),
    Column("session_id", Text, nullable=False),
    Column("resource_type", Text, nullable=False),
    Column("resource_id", Text, nullable=False),
    Column("action", Text, nullable=False),
    Column("sensitivity", Text),
    Column("decision", Text, nullable=False),
    Column("reasons", ARRAY(Text), nullable=False),
    Column("policy_result", Text, nullable=False),
    Column("release_no", Integer),
    Column("applicable_policies", ARRAY(Text), nullable=False),
    Column("matched_policies", ARRAY(Text), nullable=False),
    Column("risk_score", SmallInteger),
    Column("risk_level", Text),
    Column("risk_rules", ARRAY(Text), nullable=False),
    Column("latency_ms", Numeric(8, 2), nullable=False),
    Column("cache_hit", Boolean, nullable=False),
    CheckConstraint(_one_of("decision", Effect), name="decision"),
    CheckConstraint(_one_of("action", Action), name="action"),
    CheckConstraint(_one_of("resource_type", ResourceType), name="resource_type"),
    CheckConstraint(_one_of("sensitivity", Sensitivity), name="sensitivity"),
    CheckConstraint(_one_of("policy_result", PolicyResult), name="policy_result"),
    CheckConstraint(_one_of("risk_level", RiskLevel), name="risk_level"),
    CheckConstraint("seq >= 1", name="seq_positive"),
    Index("ix_decision_audit_subject_id_decided_at", "subject_id", "decided_at"),
    Index("ix_decision_audit_session_id_decided_at", "session_id", "decided_at"),
    Index("ix_decision_audit_correlation_id", "correlation_id"),
    Index("ix_decision_audit_writer_id_seq", "writer_id", "seq"),
    Index("ix_decision_audit_deny_decided_at", "decided_at", postgresql_where=text("decision = 'DENY'")),
    Index("ix_decision_audit_decided_at_brin", "decided_at", postgresql_using="brin"),
    postgresql_partition_by=AUDIT_PARTITION_BY,
)
"""Fact table: the narrow columns every dashboard query reads (plan A2). Append-only: the runtime role has
SELECT and INSERT only, and triggers refuse UPDATE, DELETE and TRUNCATE for everyone else."""

decision_audit_detail = Table(
    "decision_audit_detail",
    metadata,
    Column("decision_id", UUID(as_uuid=True), primary_key=True),
    Column("decided_at", DateTime(timezone=True), primary_key=True),
    Column("detail", JSONB, nullable=False),
    postgresql_partition_by=AUDIT_PARTITION_BY,
)
"""The explanation of one decision (request, attributes used, policy trace, risk rules, matrix inputs).
Read by key only; written in the same transaction as the fact row."""

audit_writers = Table(
    "audit_writers",
    metadata,
    Column("writer_id", UUID(as_uuid=True), primary_key=True),
    Column("started_at", DateTime(timezone=True), nullable=False),
    Column("host", Text, nullable=False),
    Column("stopped_at", DateTime(timezone=True)),
    Column("last_seq", BigInteger),
)
"""One row per PDP process that wrote audit records. A writer without ``stopped_at`` that is not running
ended without a clean shutdown: records still queued in its memory may be lost (plan A5)."""

audit_chain_anchors = Table(
    "audit_chain_anchors",
    metadata,
    Column("writer_id", UUID(as_uuid=True), primary_key=True),
    Column("partition_name", Text, primary_key=True),
    Column("last_seq", BigInteger, nullable=False),
    Column("last_hash", LargeBinary, nullable=False),
    Column("rows", BigInteger, nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)
"""Where each writer's chain continues after retention dropped a partition: verify starts from here."""

simulation_runs = Table(
    "simulation_runs",
    metadata,
    Column("run_id", UUID(as_uuid=True), primary_key=True),
    Column("kind", Text, nullable=False),
    Column("status", Text, nullable=False),
    Column("candidate_release_no", Integer, ForeignKey("policy_releases.release_no"), nullable=False),
    Column("baseline_release_no", Integer, ForeignKey("policy_releases.release_no")),
    Column("params", JSONB, nullable=False),
    Column("progress", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("summary", JSONB),
    Column("samples", JSONB),
    Column("error", Text),
    Column("created_by", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("started_at", DateTime(timezone=True)),
    Column("finished_at", DateTime(timezone=True)),
    CheckConstraint(_one_of("kind", RunKind), name="kind"),
    CheckConstraint(_one_of("status", RunStatus), name="status"),
    Index("ix_simulation_runs_created_at", "created_at"),
)
"""A compare or replay of a candidate release against a baseline: parameters, progress, impact report.
The policy simulator's only write path (Module 7, C3)."""

release_events = Table(
    "release_events",
    metadata,
    Column("event_id", BigInteger, Identity(always=True), primary_key=True),
    Column("release_no", Integer, ForeignKey("policy_releases.release_no"), nullable=False),
    Column("event", Text, nullable=False),
    Column("actor", Text, nullable=False),
    Column("at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("run_id", UUID(as_uuid=True), ForeignKey("simulation_runs.run_id")),
    Column("note", Text, nullable=False, server_default=""),
    CheckConstraint(_one_of("event", ReleaseEvent), name="event"),
    Index("ix_release_events_release_no_event_id", "release_no", "event_id"),
)
"""Insert-only lifecycle history of releases (triggers refuse UPDATE, DELETE, TRUNCATE); a release's
status is derived from it by ``authz_core.policy.lifecycle.status``."""
