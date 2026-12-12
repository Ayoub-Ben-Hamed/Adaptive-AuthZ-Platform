# ADR 0001: Policy language as JSON data, compiled before use

- Status: Accepted (Module 2)

## Context

Policies must be written through an API, versioned, simulated and compared with another engine. A general-purpose language (Python, Rego) makes the first three hard and opens code execution.

## Decision

Policies are JSON documents validated by Pydantic: a target (resource types, actions), a condition tree (`all`, `any`, `not`, named-condition `ref`, and comparison leaves such as `eq`, `in`, `gte`, `in_cidr`, `in_time_window`, `matches`), an effect (`permit`, `deny`, `step_up`) and a tier. A compiler checks every attribute against a typed catalog (`authz_core/policy/catalog.py`), detects cycles in named conditions, refuses attributes a resource type cannot have, and builds an in-memory release indexed by (resource type, action). Nothing is stored or activated without compiling. No `eval`, `exec` or dynamic import ever touches policy input.

## Alternatives rejected

Rego in OPA (a second runtime and language to learn and operate; see ADR 0011); Python callables (unreviewable, unsimulatable); Cedar as the engine (compared instead, ADR 0011).

## Consequences

Invalid policies fail at write time with a path to the error. The JSON Schema of the language is generated from the models (`docs/api/policy.schema.json`). The language is smaller than Rego or Cedar: no entity hierarchies, no general functions.

## Where

`packages/authz-core/src/authz_core/policy/` (`model.py`, `compiler.py`, `catalog.py`); seed policies in `packages/pdp-service/seed/policies/`; tests in `packages/authz-core/tests/policy/`.
