# ADR 0012: PEP: one declaration per route, two enforcement modes

- Status: Accepted (Module 5)

## Context

The commonest authorization bug is a route nobody protected. FastAPI offers dependencies (per route) and middleware (global); each misses something.

## Decision

Every route declares exactly one of `pep.protect(...)`, `pep.public(reason)`, `pep.session_only(reason)`; mounts use `pep.public_mount`. A startup check refuses to start if any route, websocket or mount lacks a declaration. The same declarations are enforced either by a dependency (guard) or by a pure ASGI middleware that resolves the route itself and never reads bodies (`AUTHZ_DEMO_PEP_MODE`). The PEP never caches a decision; the demo's sessions hold `acr` and `auth_time` only.

## Alternatives rejected

Dependency only (a forgotten dependency is an open route); middleware only (cannot see path parameters cleanly, harder to test per route).

## Consequences

The demo app's tests run in both modes. The PDP client has a 300 ms deadline and one safe retry; any failure is a 503 to the user, never an ALLOW.

## Where

`packages/pep/src/authz_pep/`; `packages/demo-app/tests/`.
