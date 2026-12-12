# ADR 0003: Fail closed: every failure is a DENY with its own reason

- Status: Accepted (Modules 1 and 4)

## Context

A PDP that answers ALLOW when a dependency fails turns every outage into a bypass. A PDP that answers a bare 500 tells the PEP nothing it can act on.

## Decision

Dependency failures are decisions: 200 with DENY and a distinct reason (`ATTRIBUTES_UNAVAILABLE`, `RISK_UNAVAILABLE` with HIGH risk assumed, `NO_ACTIVE_RELEASE`, `AUDIT_UNAVAILABLE`, `DECISION_TIMEOUT`). Invalid requests are RFC 9457 Problem Details that also carry `decision: DENY`. Bugs are 500 `ENGINE_FAILURE` with `decision: DENY`. The whole decision runs under a 250 ms deadline, below the PEP's 300 ms timeout. The PEP denies anything it cannot understand (unknown decision value, obligation or `acr`).

## Alternatives rejected

Allow on timeout ("fail open") for availability; a cached last decision during outages (stale grants).

## Consequences

With Redis down, LOW resources can still be allowed, MEDIUM need a step-up and HIGH are denied: a usable degraded mode. Proven under real failures: 14 chaos cases (Redis and Postgres stopped, paused, slowed; both stopped), never more permissive than the healthy system.

## Where

`authz_pdp/application/decision_service.py`, `authz_core/decision/combiner.py`; `tests/api/test_decision_failures.py`, `tests/integration/test_chaos.py`.
