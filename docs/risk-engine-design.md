# Risk engine design

Specification of `authz_core/risk` and the risk runtime in `authz_pdp` (Module 3). Six explainable rules, no machine learning. How the score is used: [decision-model.md](decision-model.md).

## 1. What a session risk score is

A number from 0 to 100: how likely the session is not the legitimate user, or is being used harmfully. It is per session (alice can be safe on her laptop and suspicious elsewhere; some signals, such as failures, are per user and feed all her sessions), live (changes with each event, decays with time) and explainable (a sum of named contributions, each with a reason containing its numbers).

Entra ID Protection's sign-in risk and user risk, and Okta's risk level, are the same idea from proprietary models, applied at sign-in. Ours is transparent and applied at every decision.

### Inputs

| Input | Source |
|---|---|
| Events `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `MFA_SUCCESS`, `MFA_FAILURE`, `STEP_UP_SUCCESS`, `TOKEN_REFRESH` (current IP), `DEVICE_REGISTRATION`, `LOGOUT` | `POST /api/v1/events` (producer API key) |
| `SENSITIVE_ACTION`: each request on a MEDIUM or HIGH resource | DecisionService (Module 4); events API before that |
| IP intelligence: country, lat, lon, network type (`CORPORATE`, `CORPORATE_VPN`, `RESIDENTIAL`, `MOBILE`, `HOSTING`, `TOR`, `UNKNOWN`), reputation (`OK`, `BAD`) | Static `seed/ip-intel.json`, RFC 5737 ranges (section 6) |
| `working_hours {tz, start, end}`, `employment_type` | `subjects` |

### State and time

- Redis stores facts (failure set, proven devices, the user's last 20 logins, session state, step-up times, sensitive set), never a running score. The score is computed on every read by a pure function `assess(inputs, now)`. A stored score updated by concurrent events loses updates (two events read 60, both write 85) and needs a job for decay; facts do not.
- Each update is one Lua script that first sets `risk:event:{event_id}` with `SET NX EX 86400` and stops if it exists, so redelivered events change nothing.
- Facts are placed in time by the producer's `occurred_at`: more than 60 s in the future is rejected, older than 10 minutes is stored as `late` and not applied. The only latest-wins field (the session's current IP) is compare-and-set on `occurred_at`. Logins and step-ups are appended, not overwritten, and interpreted on read (Module 3, decisions E2 and E3). Windows and decay are measured against the PDP clock at assessment time.

## 2. The six rules

| Id | Rule | Points | Scope | Decay | After step-up |
|---|---|---|---|---|---|
| R1 | Failed authentication burst | 25 / 40 / 60 | User | 15 min window | Earlier failures ignored for the session |
| R2 | New device | 20 | Session | Until the device is known | Cleared, device remembered |
| R3 | Impossible travel | 40 | Session | Full 2 h, linear to 0 at 8 h | Halved (each step-up again) |
| R4 | Unusual hour | 10 | Request | None | Cleared for the session |
| R5 | High-risk network | 30 Tor or bad reputation / 20 hosting | Request | Follows the current IP | Unchanged |
| R6 | Sensitive-action velocity | 20 / 40 / 60 | Session | 5 min window | Unchanged |

They cover four ways a session goes wrong: guessing credentials (R1); credentials without the user's environment (R2, R3, R5); an access pattern odd for the person (R4); scraping or data theft (R6).

Candidates challenged:

- Unusual hour is the weakest signal (shift work, travel, deadlines), so it weighs 10 and only matters in combination. A stronger alternative is session context drift (same session id suddenly from another country or network type, a sign of cookie theft). Open question Q3.
- MFA fatigue is covered by R1, which counts `MFA_FAILURE` with password failures.
- "High-risk IP or ASN" becomes network type, because there is no real ASN data.

### R1 Failed authentication burst

| Aspect | Specification |
|---|---|
| Signal | Many failed password or MFA attempts for one user: guessing, credential stuffing, MFA fatigue |
| Data | `risk:user:{u}:failed` (event ids scored by time); `risk:session:{s}:recoveries` |
| Computation | `n` = failures in the last 15 min after the session's latest recovery. 0 to 2: 0; 3 to 5: 25; 6 to 9: 40; 10+: 60 |
| Why these numbers | Two typos are normal; three is a common lockout warning; ten in 15 min is automated |
| False positives | Forgotten password after a change; the real user's session gets risk while the account is attacked elsewhere (intended) |
| False negatives | Low and slow (one try every 10 min); password spraying across users (needs a per-IP rule, out of scope) |

| Triggers | Does not trigger |
|---|---|
| 5 failures in 90 s, then success: 25 | 2 typos then success |
| 12 failures in 5 min from hosting IPs: 60 | 4 failures spread over 40 min |
| 4 `MFA_FAILURE` (push bombing): 25 | 5 failures, then `STEP_UP_SUCCESS` in this session (reset) |

### R2 New device

| Aspect | Specification |
|---|---|
| Signal | Device id never proven with MFA for this user in 90 days |
| Data | Registry `devices` for the user, or `risk:user:{u}:devices` (90 d) |
| Computation | Current session device unknown or absent: 20. Service accounts skipped |
| Recovery | `MFA_SUCCESS` or `STEP_UP_SUCCESS` with that device remembers it in Redis; `DEVICE_REGISTRATION` adds it to Redis and the registry as unmanaged |
| False positives | Cleared cookies, private browsing, new laptop |
| False negatives | Stolen device cookie with the session; attacker on the victim's machine |

| Triggers | Does not trigger |
|---|---|
| Password-only login from `dev-new`: 20 | Login from the registered laptop |
| No device id at all: 20 | `dev-new` plus MFA at login |
| Device last proven 120 days ago (expired): 20 | Step-up on the same device after the login |

### R3 Impossible travel

| Aspect | Specification |
|---|---|
| Signal | Two successful logins of a user too far apart for the time between them |
| Data | `risk:user:{u}:logins` (last 20, sorted by event time); geo from the IP table |
| Computation | The session's login against the latest earlier login of the user from a geo-reliable network (CORPORATE, RESIDENTIAL, MOBILE); the session's own login must be geo-reliable too. Haversine distance `d` (R = 6371.0088 km); speed `d / dt`. Triggers if `d > 500 km` and speed `> 1000 km/h` (same instant: infinite speed) |
| Decay | 40 for 2 h after the trigger, then linear to 0 at 8 h |
| Pitfalls | Degrees passed as radians; floating error pushing `a` above 1 (clamp); `acos` form imprecise for short distances; VPN egress location is not the user's |
| False positives | Corporate VPN or cloud egress (excluded by network type), geolocation error (500 km floor) |
| False negatives | Attacker in the same city; attacker on a VPN (R5 may catch it) |

| Triggers | Does not trigger |
|---|---|
| Paris office, Sao Paulo 90 min later (9,400 km): 40 | Paris to Tokyo in 14 h (690 km/h) |
| Paris home to New York in 1 h | Paris office to Berlin in 1 h (878 km/h) |
| Berlin to Sao Paulo in 2 h | Paris office then corporate VPN egress in New York |
| Paris office, VPN login, then Sao Paulo 30 min later (the VPN login is skipped) | 499 km at any speed |

### R4 Unusual hour

| Aspect | Specification |
|---|---|
| Signal | Activity outside the subject's declared working hours in their profile time zone |
| Computation | Local hour outside `start, end)`: 10. Service accounts skipped. Cleared for the session by step-up |
| False positives | Travelers (profile zone, not location), deadlines |
| False negatives | Attacker who works office hours |

| Triggers | Does not trigger |
|---|---|
| alice at 22:30 Paris | 07:00 and 19:59 (boundaries) |
| 05:45 Paris | svc-reporting at 03:00 |
| bob in New York at 15:00 (21:00 Paris) | Any hour after step-up in the same session |

### R5 High-risk network

| Aspect | Specification |
|---|---|
| Signal | Current IP is a Tor exit, has bad reputation, or belongs to a hosting provider |
| Computation | TOR or reputation BAD: 30; HOSTING: 20; else 0. Follows `TOKEN_REFRESH` |
| Why not cleared by MFA | MFA proves the person, not that the network path is safe |
| False positives | Privacy-minded users, developers testing from cloud VMs |
| False negatives | Residential proxies |

| Triggers | Does not trigger |
|---|---|
| `198.51.100.66` (Tor): 30 | Office `198.51.100.10` |
| `203.0.113.66` (bad reputation): 30 | Corporate VPN `198.51.100.130` |
| `203.0.113.200` (hosting): 20 | Home `203.0.113.10`; unknown IP |

### R6 Sensitive-action velocity

| Aspect | Specification |
|---|---|
| Signal | Many requests on MEDIUM or HIGH resources in a short time: scraping, bulk theft, a bot |
| Data | `risk:session:{s}:sensitive` (5 min window) |
| Computation | 10 to 19: 20; 20 to 29: 40; 30+: 60. Service accounts: thresholds x10 |
| Why not cleared by MFA | A malicious insider passes MFA |
| False positives | Auditors, month-end reporting |
| False negatives | Slow exfiltration below 10 per 5 min |

| Triggers | Does not trigger |
|---|---|
| 12 reads in 3 min: 20 | 9 reads in 5 min |
| 25 in 1 min: 40 | 15 reads over 20 min |
| 35 in 4 min: 60 | svc-reporting with 25 in 5 min |

## 3. Aggregation and levels

`score = min(100, R1 + R2 + R3 + R4 + R5 + R6)`.

| Strategy | Problem | Verdict |
|---|---|---|
| Capped sum | Correlated rules double count; cap hides extra signals | Chosen: easy to explain, combinations escalate |
| Maximum | Five medium signals look like one | Rejected |
| Weighted average | Quiet rules dilute a strong one | Rejected |
| Noisy-OR `1 - prod(1 - p_i)` | Needs calibrated probabilities | Rejected; the next step with real data |

Levels: LOW 0 to 29, MEDIUM 30 to 59, HIGH 60 to 84, CRITICAL 85 to 100. Thresholds are settings (`AUTHZ_RISK_MEDIUM`, `_HIGH`, `_CRITICAL`), validated ascending.

## 4. Recovery and projection

On `MFA_SUCCESS` or `STEP_UP_SUCCESS` for session S at time t (once per event id), the time is appended to `risk:session:{s}:recoveries` and the device is remembered. On read: R1 counts only failures after the latest recovery; R2 sees the device as proven; R3 is halved once per recovery at or after the travel login (40, 20, 10); R4 is cleared by any recovery; R5 and R6 are unchanged. MFA answers "is this the user?", not "is the network safe?" or "is the user behaving badly?".

Because recovery is a fixed transformation of the facts, the engine returns the projected score before asking for step-up. Example: R2 20 + R3 40 = 60 HIGH projects to R3 20 = 20 LOW, so a HIGH resource gets STEP_UP instead of DENY (decision-model.md step 6).

## 5. Simulator scenarios

JSON files in `packages/pdp-service/seed/scenarios/`, run with `uv run authz-pdp simulate`. Each step has a time, events (with `repeat` for bursts) and the expected score, level and non-zero rules per session. Exact steps and values: [modules/03-risk-engine-simulator/code-walkthrough.md section 4 and the files. The runner passes each event's time as `now` to the real processor on an in-memory store; a Testcontainers test repeats each scenario on Redis and requires the same trajectory. Requests on MEDIUM or HIGH resources appear as `SENSITIVE_ACTION` events; the decisions they would get are asserted in Module 4. Times below are Paris.

| Scenario | Steps, expected after each | What it shows |
|---|---|---|
| SIM-1 Normal day | alice: 2 typos (no session); office login, known laptop 0; MFA 0; 6 MEDIUM documents over the morning 0; token refresh 0; logout (session gone) | Normal work stays at 0 |
| SIM-2 Credential stuffing | 14 failures from hosting at 02:00: 60 HIGH (R1 only, no session yet); login, no device, hosting 100 CRITICAL (R1 60, R2 20, R4 10, R5 20); 20 min later 50 MEDIUM | Cap; window decay |
| SIM-3 Account takeover | alice office login and MFA 0; attacker from Sao Paulo residential, unknown device 60 HIGH (R3 40, R2 20); three MFA failures 85 CRITICAL; alice's own session 25 LOW (R1) | Travel; per-user failures reach every session |
| SIM-4 Traveling employee | bob office login and MFA 0; Tokyo hotel 14 h later 10 (R4 only, 690 km/h); working 09:30 Tokyo 10; step-up 0 | Plausible trip; R4 false positive cleared |
| SIM-5 VPN user | erin home Berlin, MFA 0; login through the corporate VPN (egress New York) 0; login from a commercial VPN (hosting) 20; back home, new login 0 | VPN and hosting are never compared by R3 |
| SIM-6 Insider abuse | bob office, MFA 0; 9 documents 0; 10th 20; 10 more 40; 15 more 60 HIGH; step-up still 60; window slides 40; quiet 0 | MFA does not reduce behavior risk |
| SIM-7 Bot | Login as alice from hosting, no device, 03:00: 50 MEDIUM; 10 documents in 20 s 70 HIGH; 20 more 100 CRITICAL | Signals add up within a minute |

## 6. IP table (fictional, RFC 5737 and private ranges)

| Range | Network type | Location | Reputation |
|---|---|---|---|
| `198.51.100.0/26` | CORPORATE | Paris office | OK |
| `198.51.100.128/26` | CORPORATE_VPN | New York egress | OK |
| `198.51.100.66/32` | TOR | none | BAD |
| `203.0.113.10/32` | RESIDENTIAL | Paris home | OK |
| `203.0.113.20/32` | RESIDENTIAL | Berlin home | OK |
| `203.0.113.30/32` | RESIDENTIAL | Sao Paulo | OK |
| `203.0.113.40/32` | RESIDENTIAL | Tokyo hotel | OK |
| `203.0.113.50/32` | RESIDENTIAL | New York (added in Module 3) | OK |
| `203.0.113.66/32` | RESIDENTIAL | Lagos | BAD |
| `203.0.113.200/29` | HOSTING | Frankfurt data center | OK |
| `192.0.2.0/24` | MOBILE | Paris carrier | OK |
| `10.20.0.0/16` | CORPORATE | Internal data center | OK |
| anything else | UNKNOWN | none | OK |

The most specific CIDR wins. The table is `packages/pdp-service/seed/ip-intel.json`.

## 7. What this engine does not do

- Per-IP or cross-user rules (spraying, distributed attacks).
- Learned baselines: working hours are declared.
- External threat intelligence or signed CAEP events.
- Reconciliation of late events; an older login arriving late is not travel-checked.
