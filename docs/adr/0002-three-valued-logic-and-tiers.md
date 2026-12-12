# ADR 0002: Three-valued logic, tiers and extended deny-overrides

- Status: Accepted (Module 2)

## Context

Attributes can be missing (an unknown subject, a resource without an owner). Two-valued logic turns "unknown" into false, and `not` then grants access. One flat combining algorithm cannot express "a guardrail always wins" and "break-glass only when nothing else applies".

## Decision

Conditions use Kleene logic (TRUE, FALSE, UNKNOWN). A permit whose condition is UNKNOWN does not apply; a deny whose condition is UNKNOWN becomes INDETERMINATE and still denies. Policies sit in three tiers evaluated in order: GUARDRAIL (deny-overrides; any DENY or INDETERMINATE is final), STANDARD (extended deny-overrides with XACML's Indeterminate{D} and Indeterminate{P}: DENY > Ind{D} > PERMIT > Ind{P} > NOT_APPLICABLE), BREAK_GLASS (only when requested and STANDARD did not apply). An exception in one policy makes that policy INDETERMINATE, not the whole decision.

## Alternatives rejected

Plain deny-overrides over a flat set (break-glass impossible to scope); first-applicable (order-dependent, hard to review); treating errors as NOT_APPLICABLE (a broken deny would grant).

## Consequences

Hypothesis properties hold: adding a deny never adds access, UNKNOWN never permits. Unknown subjects are denied with `POLICY_ERROR` by guardrail G1. Cedar has no third value, so the Cedar translation needs a twin forbid per guardrail (ADR 0011).

## Where

`authz_core/policy/combining.py`, `evaluator.py`; property tests in `packages/authz-core/tests/policy/test_properties.py`.
