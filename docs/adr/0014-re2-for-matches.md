# ADR 0014: RE2 for regular expressions in policies

- Status: Accepted (Module 9)

## Context

Python's `re` backtracks: `^(a|aa)*$` took 1.1, 6.4 and 44.7 ms at 20, 24 and 28 characters, doubling every two characters, on the event loop that serves every decision.

## Decision

`matches` compiles and runs patterns with RE2 (linear time). A pattern RE2 cannot run (backreferences, look-around) is refused when the policy is written.

## Alternatives rejected

A heuristic check for nested quantifiers (missed overlapping alternations); `regex` with a timeout (bounds the damage per call, still burns it on every request).

## Consequences

0.03 ms at 256 characters, the input cap. The test that times it hangs when `re` is put back.

## Where

`authz_core/policy/patterns.py`; `tests/api/test_threats.py::test_t09_*`.
