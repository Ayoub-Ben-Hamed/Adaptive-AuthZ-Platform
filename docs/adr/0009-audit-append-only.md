# ADR 0009: Append-only history: roles, triggers, verification

- Status: Accepted (Modules 6 and 9)

## Context

An audit log the service can edit proves nothing; the same holds for policy history used to explain past decisions.

## Decision

The PDP connects as `authz_app` (role `authz_runtime`): INSERT and SELECT on the audit, no UPDATE or DELETE. Triggers refuse UPDATE, DELETE and TRUNCATE on audit tables and, since migration 0006, on policy versions, named conditions and releases, for every role including the owner. Retention drops whole monthly partitions after recording a chain anchor, so verification continues across the gap.

## Alternatives rejected

Grants only (the owner and migrations could still edit); an external WORM store (out of scope for one laptop).

## Consequences

A superuser who disables triggers and rewrites a whole chain is detected only if chain heads are published outside the database, which is not built (residual risk). Tested: the owner cannot rewrite history; an edit with triggers disabled is found by `audit verify`.

## Where

`packages/pdp-service/migrations/versions/0004_audit_partitions_roles.py`, `0006_policy_history_append_only.py`; `tests/integration/test_audit.py`, `test_policy_history.py`.
