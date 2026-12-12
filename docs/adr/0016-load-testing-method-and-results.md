# ADR 0016: Load testing: method and what was measured

- Status: Accepted (Module 9)

## Context

Latency targets (plan): cache hit p99 under 15 ms, miss p99 under 60 ms at 50 concurrent users; `decide()` p99 under 1 ms. A load test that saturates the server measures queueing, not latency.

## Decision

PDP and stores in Docker, a generated PIP (10,000 subjects, 50,000 resources), Locust on the host paced to a fixed total rate, 15 s ramp-up excluded, every answer's decision counted, PDP CPU and the server's own `/metrics` recorded next to the client percentiles. Tuning only on evidence, one variable at a time.

## Alternatives rejected

Closed loop with zero think time (saturation); the PDP on the host (every store round trip crosses Docker's port proxy).

## Consequences

On one 4-core laptop shared by Docker, the PDP and the generator: `decide()` p99 0.18 to 0.47 ms (met); a miss with one user p99 25 ms (met); at 100 requests per second with 50 users, miss p99 360 ms with 1 worker (10 % timeouts) and 160 ms with 4 workers (no failures), hit p99 140 ms (not met). A larger pool and `synchronous_commit=off` changed nothing; CPU per decision doubled from 1 to 4 workers. Not tried: concurrent PIP reads, fewer round trips per decision, a separate generator machine.

## Where

`load-tests/`; numbers and conditions in the Module 9 verification.
