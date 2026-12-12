# ADR 0007: Combining policy and risk: the matrix and step-up

- Status: Accepted (Module 4)

## Context

Policy answers "may this person do this"; risk answers "is this really them right now". Mixing risk into policy conditions makes every policy author a risk expert.

## Decision

Risk is not a policy attribute. After the policy permits, the combiner applies the matrix: rows risk LOW, MEDIUM, HIGH, CRITICAL; columns sensitivity LOW, MEDIUM, HIGH; ALLOW, STEP_UP or DENY (CRITICAL always DENY; HIGH on HIGH DENY unless the projected level after a step-up is acceptable). Step-up is satisfied by `acr == mfa` and `auth_age_seconds <= max_age` (OIDC `acr` and `auth_time` semantics); a policy can also demand it (`effect: step_up` with `max_age`). STEP_UP becomes DENY `STEP_UP_UNAVAILABLE` when the subject has no MFA or the channel is the API.

## Alternatives rejected

Risk thresholds inside policies; always MFA on HIGH sensitivity (friction without signal).

## Consequences

Policy denies are never softened by low risk; a fresh MFA turns STEP_UP into ALLOW with `STEP_UP_SATISFIED`. 51 hand-written matrix rows cover every cell.

## Where

`authz_core/decision/combiner.py`; `docs/decision-model.md`; `tests/fixtures/decision-matrix.json`.
