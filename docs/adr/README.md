# Architecture decision records

Short records of the decisions an interviewer is most likely to probe. Each one: context, decision, rejected alternatives, consequences with measured numbers where they exist, and where to look in the code.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-policy-language-as-data.md) | Policy language as JSON data, compiled before use | Accepted (Module 2) |
| [0002](0002-three-valued-logic-and-tiers.md) | Three-valued logic, tiers and extended deny-overrides | Accepted (Module 2) |
| [0003](0003-fail-closed.md) | Fail closed: every failure is a DENY with its own reason | Accepted (Modules 1 and 4) |
| [0004](0004-pdp-pep-and-the-pip.md) | The PEP sends ids, the PDP looks up attributes | Accepted (Modules 1 and 5) |
| [0005](0005-decision-cache-and-invalidation.md) | Decision cache: what goes in the key, and what is never cached | Accepted (Module 4) |
| [0006](0006-risk-facts-and-aggregation.md) | Risk: facts in Redis, score computed on read from six rules | Accepted (Module 3) |
| [0007](0007-risk-times-sensitivity-and-step-up.md) | Combining policy and risk: the matrix and step-up | Accepted (Module 4) |
| [0008](0008-audit-write-path.md) | Audit write path: one writer task, waited writes, hash chain | Accepted (Modules 4 and 6) |
| [0009](0009-audit-append-only.md) | Append-only history: roles, triggers, verification | Accepted (Modules 6 and 9) |
| [0010](0010-one-decision-step-and-simulator-isolation.md) | One decision step; the simulator cannot write | Accepted (Module 7) |
| [0011](0011-own-engine-versus-cedar.md) | Our own engine, compared with Cedar | Accepted (Modules 2 and 8) |
| [0012](0012-pep-declarations-and-two-modes.md) | PEP: one declaration per route, two enforcement modes | Accepted (Module 5) |
| [0013](0013-resilience-deadline-and-breakers.md) | Resilience: a deadline, no retries, circuit breakers | Accepted (Modules 4 and 9) |
| [0014](0014-re2-for-matches.md) | RE2 for regular expressions in policies | Accepted (Module 9) |
| [0015](0015-credentials-shortcuts.md) | API keys and HTTP Basic: documented shortcuts | Accepted (Modules 1 to 6) |
| [0016](0016-load-testing-method-and-results.md) | Load testing: method and what was measured | Accepted (Module 9) |
