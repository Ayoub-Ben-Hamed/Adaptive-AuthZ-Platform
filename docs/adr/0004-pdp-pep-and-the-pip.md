# ADR 0004: The PEP sends ids, the PDP looks up attributes

- Status: Accepted (Modules 1 and 5)

## Context

If the PEP sends attributes (department, clearance), a compromised or buggy PEP decides its own access.

## Decision

The request carries ids and observable context only: subject id, resource type and id, action, IP, session, device, `acr`, `auth_time`, channel. Request models forbid unknown fields (400 `UNKNOWN_ATTRIBUTE`). The PDP builds the attribute bag from its PIP (Postgres, cached in Redis) and from its own network table. PEPs authenticate with one API key each.

## Alternatives rejected

Attributes in the request (XACML-style rich requests; trust moves to every PEP); tokens with claims as the only source (claims go stale for the token's lifetime).

## Consequences

One PIP lookup per uncached attribute; a forged attribute is a 400, not a decision. The PDP still believes the PEP about who the subject is, so PEPs must be few and authenticated (production: mTLS or OAuth client credentials, ADR 0015).

## Where

`authz_core/model/request.py`, `authz_core/pip/attributes.py`; `tests/api/test_authorize.py::test_s_1_09_forged_attribute_is_unknown_attribute`.
