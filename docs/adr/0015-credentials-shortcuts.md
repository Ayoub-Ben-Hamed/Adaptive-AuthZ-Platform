# ADR 0015: API keys and HTTP Basic: documented shortcuts

- Status: Accepted (Modules 1 to 6)

## Context

The project is about authorization, not authentication. It still needs to authenticate PEPs, event producers, an admin and an auditor.

## Decision

PEPs: one API key each (`X-Api-Key`), compared as SHA-256 digests with `hmac.compare_digest` against every configured key without early exit. Event producers: a separate key; admin credentials get 403 there. Admin and auditor: HTTP Basic, separate roles (the auditor cannot use the admin API). Admin writes from another origin are refused. Login and MFA in the demo are simulated; no real IdP.

## Alternatives rejected

mTLS or OAuth 2.0 client credentials for PEPs; OIDC with a real IdP (Okta, Entra ID) for people. These are what production would use; they add setup without changing the authorization design.

## Consequences

A stolen key works until rotated (residual risk). One admin approves its own drafts (no four-eyes). The critique ranks OIDC with Okta as the first extension.

## Where

`authz_pdp/security/`; `docs/threat-model.md` T-12, T-15.
