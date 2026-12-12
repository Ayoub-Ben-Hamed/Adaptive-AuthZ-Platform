# ADR 0013: Resilience: a deadline, no retries, circuit breakers

- Status: Accepted (Modules 4 and 9)

## Context

A slow store makes every decision slow, and retries make it slower.

## Decision

The decision runs under 250 ms; Redis calls time out at 50 ms with no client retries; Postgres statements at 2 s. One circuit breaker per store per process counts consecutive store errors and cancellations (the deadline cancels calls to a hanging store), opens after 5 for 5 s, raising the store's own error so the fail-closed paths of ADR 0003 run unchanged, then lets one trial through.

## Alternatives rejected

Retries (slower failure inside a 250 ms budget); timeouts only (each call still waits for its timeout).

## Consequences

Measured with real containers behind a fault-injecting proxy: with Redis paused, decisions take a 15 ms median with the breaker against 220 ms without. A hanging Postgres still delays HIGH decisions to the deadline (their audit write waits), with or without the breaker.

## Where

`authz_pdp/resilience.py`; `tests/integration/chaos.py`, `test_chaos.py`.
