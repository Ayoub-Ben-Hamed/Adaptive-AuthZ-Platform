# ADR 0005: Decision cache: what goes in the key, and what is never cached

- Status: Accepted (Module 4)

## Context

Caching decisions saves PIP reads and evaluation, but a cached ALLOW served after a policy change, an attribute change or a risk increase is a grant nobody decided.

## Decision

Key: `decision:{policy generation}:{attribute epoch}:{live risk level}:{sha256 of the whole request}`, 30 s. The generation moves on every activation; the epoch is a Redis counter bumped by every writer of subjects, resources and devices (attribute entries `pip:{epoch}:...`, 300 s). Risk is computed on every request, so the cache is consulted only for the current level. Cached only when `cacheability()` says so: not STEP_UP, not HIGH sensitivity, risk available and LOW or MEDIUM, not INDETERMINATE, no break-glass, and time-independent: the release is evaluated again without the time attributes and must give the same definite result (Kleene monotonicity).

## Alternatives rejected

TTL-only invalidation (stale for the whole TTL after a change); deleting keys on change (needs to know every affected key); caching everything except errors (time-of-day rules would be served at the wrong hour).

## Consequences

Invalidation is O(1): a counter increment. A direct database edit that skips the epoch can be stale for up to 300 s (documented). A test checks by reflection that every request field is part of the key.

## Where

`authz_core/decision/cacheability.py`, `authz_pdp/application/caches.py`; `tests/api/test_threats.py::test_t04_*`.
