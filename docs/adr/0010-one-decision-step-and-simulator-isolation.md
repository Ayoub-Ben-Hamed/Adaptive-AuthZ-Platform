# ADR 0010: One decision step; the simulator cannot write

- Status: Accepted (Module 7)

## Context

A simulator that reimplements the decision drifts from production; a simulator that shares production's code can accidentally write production state.

## Decision

`authz_core.decision.pipeline.decide()` (evaluate, combine, cacheability) is called by both the decision service and the simulator. The simulator is built only from read-only ports (releases, PIP, audit history, live risk without `apply`), reads in `READ ONLY` transactions, and writes only `simulation_runs`. An AST rule refuses writer imports under `policy_sim/`; tests compare Postgres and every Redis key before and after a run. Policy changes become drafts; approval needs a simulation; activation needs approval and an unchanged base.

## Alternatives rejected

A separate simulation engine; a copy of the database for simulation (expensive, stale).

## Consequences

Replay re-decides past audit records with the risk recorded in each record, never live risk. 30 days of a 1M-record bench (325,887 records) replayed in 129 s, 7 % over the 2-minute target.

## Where

`authz_core/decision/pipeline.py`, `authz_pdp/policy_sim/`; `tests/unit/test_policy_sim_imports.py`, `tests/integration/test_policy_sim_isolation_live.py`.
