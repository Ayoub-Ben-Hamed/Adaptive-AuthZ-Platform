# ADR 0011: Our own engine, compared with Cedar

- Status: Accepted (Modules 2 and 8)

## Context

Writing a policy engine is unusual; most teams should adopt Cedar, OPA or a vendor PDP. This project needs to show why and where the standard engines differ.

## Decision

Our evaluator stays (three-valued logic, tiers, obligations, step-up and break-glass are the decision model). Cedar 4.12 runs in process through `cedarpy` in a separate package that the PDP never imports. The 20 seed policies are translated by hand with written conventions (every read behind `has`, a twin forbid per guardrail for UNKNOWN, metadata in annotations) and a differential test runs both engines on the 56 hand-written scenarios and 20,000 generated attribute bags.

## Alternatives rejected

Cedar as the production engine (would need an adapter for tiers and step-up, and loses UNKNOWN); OPA and Rego (not compared, named in the critique).

## Consequences

55 of 56 scenarios and all but 34 of 20,000 generated bags agree; every difference is one gap: regex matching (ours) against Cedar's `like` (X-21). Cedar's schema found two real mistakes in ours (attributes on the wrong resource type), now refused by our compiler. Speed at policy level: ours 50 us median per policy evaluation, Cedar through Python 81 us per call before any policy work. What a team would gain by adopting Cedar: formal analysis, an ecosystem and an audited implementation.

## Where

`packages/engine-comparison/`; `tests/fixtures/engine-discrepancies.json`.
