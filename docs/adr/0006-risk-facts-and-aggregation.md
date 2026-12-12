# ADR 0006: Risk: facts in Redis, score computed on read from six rules

- Status: Accepted (Module 3)

## Context

Risk must react to authentication events within a request, explain itself, and be reproducible in a simulator.

## Decision

Events (`LOGIN_SUCCESS`, `LOGIN_FAILURE`, `STEP_UP_SUCCESS`, ...) update facts in Redis through Lua scripts that start with a `SET NX` marker (each event applies once). The score is computed on every read by six rules: R1 failed-login burst (25/40/60), R2 new device (20), R3 impossible travel (40, decaying from 2 h to 8 h), R4 unusual hour (10), R5 high-risk network (30 Tor or bad reputation, 20 hosting), R6 sensitive-action velocity (20/40/60). `score = min(100, sum)`; levels LOW < 30 <= MEDIUM < 60 <= HIGH < 85 <= CRITICAL. Each rule returns its points with a reason that contains the numbers. Rules use the event's `occurred_at`, bounded by the PDP clock (60 s in the future at most; older than 10 min stored as late).

## Alternatives rejected

A stored score updated by events (cannot decay without a writer, cannot be explained after the fact); a weighted model or ML (unexplainable in an audit).

## Consequences

Recovery is computed too: a step-up halves R3 and clears R2 and R4, and the "projected" level after a step-up drives the decision when risk is HIGH on a HIGH resource. An in-memory store with the same semantics runs the seven simulator scenarios; a parity test runs them on real Redis.

## Where

`authz_core/risk/rules.py`, `engine.py`; `authz_pdp/adapters/redis/risk_store.py`; `docs/risk-engine-design.md`.
