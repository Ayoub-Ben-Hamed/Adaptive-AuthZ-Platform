# ADR 0008: Audit write path: one writer task, waited writes, hash chain

- Status: Accepted (Modules 4 and 6)

## Context

Every decision needs a record; the most sensitive ones must not happen without one; writing synchronously on every request costs a database round trip and a commit each.

## Decision

Every record goes through one writer task per process, which batches records, gives each a sequence number and `record_hash = SHA-256(prev_hash || canonical JSON)`, and inserts fact and detail rows in one transaction. HIGH-sensitivity decisions (and any record meeting a full queue) wait for their batch to commit; a failed waited write turns the decision into DENY `AUDIT_UNAVAILABLE`. Others are queued (1,000) and the request does not wait. `authz-pdp audit verify` walks every chain and exits 1 on a gap or a broken hash.

## Alternatives rejected

Synchronous insert per decision (a commit on the hot path for every request); fire-and-forget logging (no guarantee for HIGH); a message broker (another system to run, same guarantees needed at the end).

## Consequences

A crash loses what is in memory (bounded by the queue), visible as a writer without a clean stop. Measured under load: batch writes of 4 ms uncontended, 18 to 46 ms at 100 requests per second; HIGH decisions pay that wait.

## Where

`authz_pdp/adapters/postgres/audit.py`, `authz_pdp/audit/chain.py`; `tests/integration/test_audit.py`.
