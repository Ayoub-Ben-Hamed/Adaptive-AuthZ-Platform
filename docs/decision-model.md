# Decision model

How the PDP turns a policy result and a risk assessment into `ALLOW`, `STEP_UP` or `DENY`. Specification of `authz_core/decision` (Module 4) and the source of truth for decision tests. Concepts: modules/00-introduction/concepts.md sections 4 and 5. Risk: [risk-engine-design.md](risk-engine-design.md).

## 1. Inputs

| Input | Values | From |
|---|---|---|
| Policy result | `PERMIT`, `DENY`, `NOT_APPLICABLE`, `INDETERMINATE` | Policy engine (tiers, concepts.md section 4) |
| Obligations | For example `STEP_UP {acr: mfa, max_age: 900}` | Permitting policies |
| Permitting tier | `STANDARD` or `BREAK_GLASS` | Policy engine |
| Risk | Score 0 to 100; level `LOW` 0 to 29, `MEDIUM` 30 to 59, `HIGH` 60 to 84, `CRITICAL` 85 to 100 | Risk engine |
| Projected risk | Score and level after a successful step-up now | Risk engine (risk-engine-design.md section 4) |
| Sensitivity | `LOW`, `MEDIUM`, `HIGH` | `resources` |
| Step-up state | `acr` (`pwd` or `mfa`), `auth_age_seconds` | PEP context |
| Step-up possible | `subject.mfa_enrolled and env.channel == web` | Derived |

## 2. Output

```json
{
  "decision_id": "9b0c...",
  "decision": "STEP_UP",
  "reasons": ["POLICY_PERMIT", "STEP_UP_REDUCES_RISK"],
  "obligations": [{"type": "STEP_UP", "acr": "mfa", "max_age": 900}],
  "advice": [],
  "policy": {"result": "PERMIT", "matched": ["doc-read-high-clearance@1"], "release": 3},
  "risk": {"score": 60, "level": "HIGH"},
  "ttl_seconds": 30
}
```

## 3. The decision matrix

Applies only when the policy result is `PERMIT`; anything else is `DENY` first.

| Risk level \ Sensitivity | LOW | MEDIUM | HIGH |
|---|---|---|---|
| LOW | ALLOW | ALLOW | ALLOW |
| MEDIUM | ALLOW | ALLOW | STEP_UP |
| HIGH | STEP_UP | STEP_UP | DENY |
| CRITICAL | DENY | DENY | DENY |

Moving right, the cost of a wrong ALLOW grows; moving down, the chance that the session is not the real user grows. The diagonal is where we ask the user to prove themselves.

## 4. Algorithm

```text
combine(policy, risk, projected, sensitivity, step_up_state, step_up_possible):
 1. policy DENY            -> DENY [GUARDRAIL_DENY or POLICY_DENY]
 2. policy INDETERMINATE   -> DENY [POLICY_ERROR]
 3. policy NOT_APPLICABLE  -> DENY [NO_APPLICABLE_POLICY]
 4. risk CRITICAL          -> DENY [RISK_CRITICAL] + obligation TERMINATE_SESSION
 5. base = MATRIX[risk.level][sensitivity]
 6. base DENY, risk HIGH, projected available, MATRIX[projected.level][sensitivity] != DENY
                           -> base = STEP_UP [STEP_UP_REDUCES_RISK]
 7. base ALLOW and a STEP_UP obligation -> base = STEP_UP [POLICY_REQUIRES_STEP_UP]
 8. base STEP_UP:
      required = strictest of (policy obligations, 900 s default for risk-driven step-up)
      acr == mfa and auth_age_seconds <= required.max_age -> ALLOW [STEP_UP_SATISFIED]
      not step_up_possible                               -> DENY  [STEP_UP_UNAVAILABLE]
      else                                               -> STEP_UP with obligation required
 9. return base
```

- Steps 1 to 3 are fail-closed: only an explicit PERMIT leads anywhere.
- Step 4: CRITICAL means "believed compromised"; MFA is not offered because the attacker may pass it (real-time phishing proxy, MFA fatigue).
- Step 6 is the adaptive rule: step-up is offered only if it would actually lower risk enough. Velocity (R6) is not fixed by MFA, so the request stays denied.
- Step 8: freshness comes from the strictest obligation (break-glass and ops admin use 300 s).

## 5. Edge cases

| Case | Rule | Why |
|---|---|---|
| Recent step-up | Fresh if `acr == mfa` and `auth_age_seconds <= max_age`. The `STEP_UP_SUCCESS` event also triggers risk recovery | No MFA on every click, still fresh for high-value actions |
| Step-up impossible | No MFA enrolled, or `channel == api`: STEP_UP becomes DENY `STEP_UP_UNAVAILABLE` | A client that cannot do MFA gets a clear reason (enroll MFA) |
| Break-glass | Only with `env.break_glass` and when STANDARD did not apply; needs `break_glass_eligible`, ticket `^INC-[0-9]{1,10}$`, MFA within 300 s; adds `AUDIT_ALERT`. Guardrails and CRITICAL still deny | Emergency access must be possible, loud and short, never a bypass for a compromised account |
| Policy permits, risk forbids | Risk wins unless step 6 applies | Policy says "who may", risk says "is it really them" |
| Policy denies, risk LOW | DENY | Risk only restricts |
| Risk unavailable | Level HIGH with `RISK_UNAVAILABLE`, no projection | Fail closed with a usable degraded mode |
| Audit unavailable, HIGH sensitivity | DENY `AUDIT_UNAVAILABLE` | No unrecorded access to the most sensitive data |
| Unknown subject | G1 needs `employment_status`; missing makes it INDETERMINATE: DENY `POLICY_ERROR` | Unknown identities get nothing |
| Unknown or ended session (Module 4) | DENY `SESSION_UNKNOWN`, or `SESSION_ENDED` with `TERMINATE_SESSION`; a session of another subject is unknown | No facts must not mean no risk |
| Postgres down (Module 4) | DENY `ATTRIBUTES_UNAVAILABLE` (not `POLICY_ERROR`: an outage is not a broken policy) | Distinct reason per failure |
| Missing attribute in a permit | Condition UNKNOWN, policy NOT_APPLICABLE | Missing data never grants |
| Cache and risk change | Risk is computed on every request, its level is in the cache key; risk HIGH and CRITICAL, HIGH sensitivity, STEP_UP, `STEP_UP_SATISFIED`, break-glass and clock-dependent evaluations are never cached (Module 4, ADR-043) | No stale ALLOW after risk rises |

## 6. Reason codes

| Code | Meaning |
|---|---|
| `POLICY_PERMIT` / `BREAK_GLASS_USED` | A standard / break-glass policy permitted |
| `GUARDRAIL_DENY` / `POLICY_DENY` | A guardrail / standard policy denied |
| `NO_APPLICABLE_POLICY` | Nothing permitted |
| `POLICY_ERROR` | A deciding policy was INDETERMINATE |
| `RISK_CRITICAL` | Risk CRITICAL |
| `RISK_TOO_HIGH_FOR_SENSITIVITY` | Matrix DENY and step-up would not help |
| `RISK_REQUIRES_STEP_UP` | Matrix STEP_UP |
| `STEP_UP_REDUCES_RISK` | Matrix DENY, projection acceptable |
| `POLICY_REQUIRES_STEP_UP` | Obligation demands step-up |
| `STEP_UP_SATISFIED` | Fresh MFA turned STEP_UP into ALLOW |
| `STEP_UP_UNAVAILABLE` | Step-up needed but impossible |
| `RISK_UNAVAILABLE` | Redis unreachable; HIGH assumed |
| `AUDIT_UNAVAILABLE` | Required synchronous audit failed |
| `NOT_EVALUATED` | Module 1 placeholder; no longer produced, kept for compatibility |
| `SESSION_UNKNOWN` | No login recorded for the session, or the session belongs to another subject |
| `SESSION_ENDED` | The session was logged out; with `TERMINATE_SESSION` |
| `ATTRIBUTES_UNAVAILABLE` | Postgres unreachable and the attribute cache cold |
| `NO_ACTIVE_RELEASE` | No policy release loaded |
| `DECISION_TIMEOUT` | The 250 ms deadline passed |

API errors (`INVALID_REQUEST`, `UNKNOWN_ATTRIBUTE`, `MALFORMED_JSON`, `UNAUTHENTICATED`, `ENGINE_FAILURE`) are Problem Details (RFC 9457) with `code` and `decision: DENY`, not decision bodies.

## 7. Seed data

### Subjects

| Id | Department | Type / status | Groups | Clearance | MFA | Notes |
|---|---|---|---|---|---|---|
| alice | finance | EMPLOYEE / ACTIVE | employees, finance-analysts | MEDIUM | yes | Manager bob; hours 07 to 20 Europe/Paris |
| bob | finance | EMPLOYEE / ACTIVE | employees, finance-managers, finance-directors | HIGH | yes | |
| carol | hr | EMPLOYEE / ACTIVE | employees, payroll-admins | HIGH | yes | |
| dave | finance | CONTRACTOR / ACTIVE | contractors | LOW | yes | |
| erin | engineering | EMPLOYEE / ACTIVE | employees, sre-oncall | MEDIUM | yes | break-glass eligible |
| frank | finance | EMPLOYEE / TERMINATED | employees | MEDIUM | yes | |
| grace | sales | EMPLOYEE / ACTIVE | employees | LOW | no | |
| svc-reporting | finance | SERVICE / ACTIVE | service-accounts | MEDIUM | no | channel api |

### Resources

| Id | Type | Department | Sensitivity | Owner | Other |
|---|---|---|---|---|---|
| doc-handbook | document | company | LOW | carol | |
| fin-042 | document | finance | MEDIUM | bob | |
| fin-900 | document | finance | HIGH | bob | |
| doc-legal-7 | document | finance | MEDIUM | bob | tag legal-hold |
| sales-210 | document | sales | MEDIUM | grace | |
| exp-1001 | expense | finance | MEDIUM | alice | 300 EUR, manager bob |
| exp-1002 | expense | finance | MEDIUM | alice | 7,200 EUR, manager bob |
| exp-1003 | expense | finance | MEDIUM | bob | 450 EUR, no manager |
| payroll-2026-11 | payroll_export | hr | HIGH | carol | |
| ops-console-prod | ops_console | engineering | HIGH | erin | |

### Policies

Named conditions: `is-corporate-network` (`env.ip` in `198.51.100.0/26` office or `198.51.100.128/26` VPN egress), `is-datacenter-network` (`10.20.0.0/16`), `is-business-hours-paris` (Mon to Fri 07:00 to 20:00 Europe/Paris), `is-managed-device`, `same-department`, `is-contractor`.

| Id | Tier | Target | Condition | Effect |
|---|---|---|---|---|
| G1 | GUARDRAIL | any | `subject.employment_status != ACTIVE` | deny |
| G2 | GUARDRAIL | any | contractor and sensitivity HIGH | deny |
| G3 | GUARDRAIL | delete | `resource.tags` contains `legal-hold` | deny |
| G4 | GUARDRAIL | expense approve | owner is the subject | deny |
| G5 | GUARDRAIL | any | contractor outside business hours | deny |
| G6 | GUARDRAIL | document, payroll_export | resource department hr, subject not hr | deny |
| P1 | STANDARD | document read | department `company` | permit |
| P2 | STANDARD | document read | same department, sensitivity LOW or MEDIUM, not SERVICE | permit |
| P3 | STANDARD | document read | same department, sensitivity HIGH, clearance >= sensitivity | step_up 900 s |
| P4 | STANDARD | expense create, update | owner is the subject | permit |
| P5 | STANDARD | expense approve | subject is owner's manager, amount <= 5000 | permit |
| P6 | STANDARD | expense approve | group finance-directors, amount > 5000 | step_up 900 s |
| P7 | STANDARD | payroll_export export | group payroll-admins, managed device, business hours | step_up 900 s |
| P8 | STANDARD | document update, delete | owner is the subject | permit |
| P9 | STANDARD | document read | SERVICE, same department, LOW or MEDIUM, channel api, data center network | permit |
| P10 | STANDARD | ops_console read | subject department engineering | permit |
| P11 | STANDARD | ops_console admin | group sre-oncall, corporate network, managed device | step_up 300 s |
| P12 | STANDARD | expense read | subject is owner's manager | permit |
| P13 | STANDARD | expense read | group finance-analysts, same department | permit |
| B1 | BREAK_GLASS | ops_console admin | break-glass eligible, ticket matches `^INC-[0-9]{1,10}$` | step_up 300 s, advice AUDIT_ALERT |

`step_up N s` is shorthand for permit with obligation `STEP_UP {acr: mfa, max_age: N}`.

## 8. Example requests

Default context: Monday 2026-11-23 10:00 Paris, office IP `198.51.100.10` (CORPORATE), the subject's registered device, `acr = pwd`, `channel = web`. Home is `203.0.113.10`. Rules: R1 failed burst, R2 new device, R3 impossible travel, R4 unusual hour, R5 high-risk network, R6 sensitive velocity.

| # | Subject | Request | Context | Policy | Risk | Sens. | Outcome | Reason |
|---|---|---|---|---|---|---|---|---|
| D-01 | alice | read doc-handbook | default | PERMIT P1 | 0 LOW | LOW | ALLOW | Normal |
| D-02 | alice | read fin-042 | default | PERMIT P2 | 0 LOW | MEDIUM | ALLOW | Normal |
| D-03 | alice | read fin-042 | new device | PERMIT P2 | 20 LOW (R2) | MEDIUM | ALLOW | New device alone is not enough |
| D-04 | alice | read fin-042 | new device, 22:30 | PERMIT P2 | 30 MEDIUM (R2, R4) | MEDIUM | ALLOW | MEDIUM x MEDIUM |
| D-05 | alice | read fin-900 | default | NOT_APPLICABLE | 0 LOW | HIGH | DENY | Clearance MEDIUM |
| D-06 | bob | read fin-900 | default | PERMIT P3 | 0 LOW | HIGH | STEP_UP | POLICY_REQUIRES_STEP_UP |
| D-07 | bob | read fin-900 | MFA 300 s ago | PERMIT P3 | 0 LOW | HIGH | ALLOW | STEP_UP_SATISFIED |
| D-08 | bob | read fin-900 | MFA 1200 s ago | PERMIT P3 | 0 LOW | HIGH | STEP_UP | Older than 900 s |
| D-09 | bob | read fin-900 | Tor, MFA 200 s ago | PERMIT P3 | 30 MEDIUM (R5) | HIGH | ALLOW | STEP_UP satisfied |
| D-10 | bob | read fin-042 | Tor | PERMIT P2 | 30 MEDIUM (R5) | MEDIUM | ALLOW | MEDIUM x MEDIUM |
| D-11 | bob | read fin-900 | new device, impossible travel | PERMIT P3 | 60 HIGH (R2, R3) | HIGH | STEP_UP | STEP_UP_REDUCES_RISK: projected 20 |
| D-12 | bob | read fin-900 | as D-11, step-up 60 s ago | PERMIT P3 | 20 LOW | HIGH | ALLOW | STEP_UP_SATISFIED |
| D-13 | alice | read doc-handbook | new device, impossible travel | PERMIT P1 | 60 HIGH | LOW | STEP_UP | RISK_REQUIRES_STEP_UP |
| D-14 | alice | read doc-handbook | 10 failures, hosting IP, new device | PERMIT P1 | 100 CRITICAL | LOW | DENY | RISK_CRITICAL, terminate session |
| D-15 | dave | read fin-900 | default | DENY G2 | 0 LOW | HIGH | DENY | GUARDRAIL_DENY |
| D-16 | dave | read fin-042 | default | PERMIT P2 | 0 LOW | MEDIUM | ALLOW | Contractors read MEDIUM |
| D-17 | frank | read doc-handbook | default | DENY G1 | 0 LOW | LOW | DENY | Terminated |
| D-18 | alice | update exp-1001 | default | PERMIT P4 | 0 LOW | MEDIUM | ALLOW | Own expense |
| D-19 | alice | approve exp-1001 | default | DENY G4 | 0 LOW | MEDIUM | DENY | Self-approval |
| D-20 | bob | approve exp-1001 | default | PERMIT P5 | 0 LOW | MEDIUM | ALLOW | Manager, 300 EUR |
| D-21 | bob | approve exp-1002 | default | PERMIT P6 | 0 LOW | MEDIUM | STEP_UP | Above 5000 needs director with MFA |
| D-22 | alice | approve exp-1003 | default | NOT_APPLICABLE | 0 LOW | MEDIUM | DENY | Not manager, not director |
| D-23 | bob | approve exp-1003 | default | DENY G4 | 0 LOW | MEDIUM | DENY | Own expense, even as director |
| D-24 | carol | export payroll-2026-11 | default | PERMIT P7 | 0 LOW | HIGH | STEP_UP | POLICY_REQUIRES_STEP_UP |
| D-25 | carol | export payroll-2026-11 | MFA 120 s ago | PERMIT P7 | 0 LOW | HIGH | ALLOW | STEP_UP_SATISFIED |
| D-26 | carol | export payroll-2026-11 | channel api | PERMIT P7 | 0 LOW | HIGH | DENY | STEP_UP_UNAVAILABLE |
| D-27 | grace | read sales-210 | new device, impossible travel | PERMIT P2 | 60 HIGH | MEDIUM | DENY | STEP_UP_UNAVAILABLE: no MFA |
| D-28 | svc-reporting | read fin-042 | api, IP `10.20.1.5` | PERMIT P9 | 0 LOW | MEDIUM | ALLOW | Service read from data center |
| D-29 | svc-reporting | read fin-900 | api | NOT_APPLICABLE | 0 LOW | HIGH | DENY | No policy for HIGH |
| D-30 | erin | admin ops-console-prod | home | NOT_APPLICABLE | 0 LOW | HIGH | DENY | P11 needs corporate network |
| D-31 | erin | admin ops-console-prod | home, break-glass INC-4711 | PERMIT B1 | 0 LOW | HIGH | STEP_UP | MFA within 300 s, AUDIT_ALERT |
| D-32 | erin | admin ops-console-prod | as D-31, MFA 60 s ago | PERMIT B1 | 0 LOW | HIGH | ALLOW | BREAK_GLASS_USED, STEP_UP_SATISFIED |
| D-33 | erin | admin ops-console-prod | home, break-glass, ticket "urgent" | NOT_APPLICABLE | 0 LOW | HIGH | DENY | Ticket format |
| D-34 | alice | read fin-900 | break-glass INC-1 | NOT_APPLICABLE | 0 LOW | HIGH | DENY | Not eligible; B1 targets ops_console only |
| D-35 | erin | admin ops-console-prod | break-glass, new device, impossible travel | PERMIT B1 | 60 HIGH | HIGH | STEP_UP | STEP_UP_REDUCES_RISK |
| D-36 | erin | admin ops-console-prod | break-glass, CRITICAL | PERMIT B1 | 90 CRITICAL | HIGH | DENY | Break-glass does not bypass compromise |
| D-37 | bob | delete doc-legal-7 | default | DENY G3 | 0 LOW | MEDIUM | DENY | Legal hold beats ownership |
| D-38 | bob | update fin-042 | default | PERMIT P8 | 0 LOW | MEDIUM | ALLOW | Owner write |
| D-39 | alice | read fin-042 | Redis down | PERMIT P2 | HIGH assumed | MEDIUM | STEP_UP | RISK_UNAVAILABLE |
| D-40 | bob | read fin-900 | Redis down, MFA 60 s ago | PERMIT P3 | HIGH assumed | HIGH | DENY | RISK_UNAVAILABLE, no projection |
| D-41 | mallory (unknown) | read doc-handbook | default | INDETERMINATE (G1) | 0 LOW | LOW | DENY | POLICY_ERROR |
| D-42 | bob | read fin-042 | 35 sensitive reads in 5 min | PERMIT P2 | 60 HIGH (R6) | MEDIUM | STEP_UP | RISK_REQUIRES_STEP_UP |
| D-43 | bob | read fin-900 | as D-42, MFA 30 s ago | PERMIT P3 | 60 HIGH (R6) | HIGH | DENY | Projected still HIGH |
| D-44 | carol | export payroll-2026-11 | MFA 120 s ago, audit down | PERMIT P7 | 0 LOW | HIGH | DENY | AUDIT_UNAVAILABLE |
