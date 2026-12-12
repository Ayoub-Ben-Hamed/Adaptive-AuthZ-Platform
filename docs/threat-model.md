# Threat model

STRIDE per trust boundary for the Adaptive Authorization Platform, written in Module 9. Each threat has: the scenario, the impact, the mitigation (file or setting), the test, and a **sabotage check**: the mitigation was disabled once and the test was observed to fail. A mitigation without such a test does not count. Threats with no complete mitigation are in [Residual risks](#residual-risks).

## Data flow and trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted callers
        PEP[PEP: demo app]
        PROD[event producer]
        HUM[admin, auditor: browser]
    end
    subgraph PDP process
        API[FastAPI: body limit 16 KiB, key or Basic auth, rate limit, JSON parse]
        DS[decision service: 250 ms deadline]
        AW[audit writer: single task, hash chain]
        PAP[PAP, simulator, dashboard]
    end
    PEP -- "B1: X-Api-Key, ids and observable context" --> API
    PROD -- "B2: X-Api-Key, events" --> API
    HUM -- "B3: Basic, same origin" --> API
    API --> DS
    API --> PAP
    DS -- "B4: breaker, 50 ms" --> R[(Redis: risk facts, caches)]
    DS -- "B4: breaker, 2 s" --> PG[(Postgres: PIP, policies, audit)]
    AW --> PG
    PAP -- "read-only ports" --> PG
```

| Boundary | Who crosses it | What the PDP trusts |
|---|---|---|
| B1 PEP to PDP | services holding a PEP key | the key identifies the PEP; ids and observable context only, never attributes (the PIP supplies them) |
| B2 producer to event API | the authentication system's key | event fields, bounded in time (60 s future, lateness window) |
| B3 people to PAP, audit, dashboard, `/metrics` | admin, auditor (Basic) | role from the credentials; writes only from the same origin |
| B4 PDP to stores | the PDP's runtime role `authz_app`, Redis password | Postgres refuses writes to history (triggers); Redis holds facts, scores are computed on read |

## Threats

Ids T-01 to T-19. Tests are in `packages/pdp-service/tests` unless another package is named. "Sabotage: built in" means the test itself runs once without the mitigation (a migration level, a planted violation) and asserts the failure.

| Id | STRIDE | Threat and scenario | Impact | Mitigation | Test | Sabotage check |
|---|---|---|---|---|---|---|
| T-01 | Spoofing, Elevation | **Attribute spoofing**: a PEP sends `subject.department: finance` or `resource.sensitivity: LOW` to widen access | policy evaluated on forged facts | `RequestModel` with `extra="forbid"`; the PEP sends ids only, attributes come from `build_attributes` over the PIP | `api/test_authorize.py::test_s_1_09_forged_attribute_is_unknown_attribute` (400 `UNKNOWN_ATTRIBUTE`) | Module 1: test fails with `extra="ignore"`; not repeated in Module 9 |
| T-02 | Elevation | **Type confusion**: `"true"` or `1` where a boolean is expected, a string where a number is compared | a condition reads truthy garbage as permission | strict Pydantic models; compiled leaves raise on a wrong type (an errored leaf is never a permit); `decide()` reads flags with `is True` | `api/test_threats.py::test_t02_*` (2 tests) | done: `is True` replaced by truthiness, both failed |
| T-03 | Spoofing, Repudiation | **Request replay**: a captured ALLOW request sent again after logout | access after the session ended | the PDP never trusts a past answer: session state is read from Redis on each decision; the decision cache key includes the session and is dropped when it ends | `api/test_threats.py::test_t03_a_replayed_request_is_decided_on_the_state_of_now` (`SESSION_ENDED`) | not run in Module 9 (the test asserts `SESSION_ENDED`, which only the session check produces) |
| T-04 | Tampering, Elevation | **Cache poisoning**: an ALLOW cached for one context served to another (other network, device, channel) | a TOR request served the office's ALLOW | the cache key is a hash of every request field plus release and attribute epoch; `cacheability()` refuses what depends on time or risk | `api/test_threats.py::test_t04_*` (field completeness by reflection, P9 ALLOW not served to TOR) | done: `context.ip` removed from the key, both failed |
| T-05 | Spoofing, Tampering | **Risk manipulation through fake events**: a PEP key, or an attacker with a stolen producer key, posts LOGIN_SUCCESS events to lower a score or flood a victim's session | risk score no longer reflects reality | separate producer key (PEP keys get 401, admin 403); events only add facts (no event lowers a score below the rules' floor); per-producer rate limit `AUTHZ_EVENT_RATE_LIMIT_PER_MINUTE` (3000) | `api/test_threats.py::test_t05_a_pep_key_cannot_send_events`, `test_t05_t08_the_producer_is_rate_limited` | done: limiter bypassed, test failed |
| T-06 | Tampering | **Policy tampering**: someone with the owner's database login rewrites an old policy version to hide what was active | history and audit explanations no longer true | versions, conditions and releases insert-only; migration 0006 adds triggers refusing UPDATE, DELETE, TRUNCATE for every role, the owner included; activation needs approval after simulation | `integration/test_policy_history.py::test_t06_the_owner_cannot_rewrite_policy_history`, `test_the_triggers_are_the_mitigation` | built in: at revision 0005 the UPDATE succeeds, at 0006 it is refused |
| T-07 | Tampering, Repudiation | **Audit tampering**: edit or delete a decision record | denial of what was decided | runtime role can only INSERT and SELECT; triggers refuse UPDATE and DELETE for the owner; per-writer hash chain; `authz-pdp audit verify` exits 1 on a gap or a broken hash | `integration/test_audit.py::test_s_6_03_*`, `test_s_6_04_*`, `test_s_6_10_an_edit_with_triggers_disabled_is_detected`; `integration/test_cli_live.py` (verify exit 1 after a hand edit) | built in: S-6-10 disables the triggers, edits, and expects verify to fail |
| T-08 | Denial of service | **Flooding the PDP**: one PEP or producer sends far more than its share | decisions slow for everyone | per-PEP and per-producer sliding-window limits (429 with Retry-After), 16 KiB body limit, 250 ms decision deadline (DENY, never a hang), circuit breakers | `api/test_decision_failures.py::test_rate_limit_is_429_with_retry_after`, `api/test_threats.py::test_t05_t08_*`, `integration/test_chaos.py` | done for the event limiter (T-05); the PEP limiter by Module 4's own test |
| T-09 | Denial of service | **ReDoS**: an admin (or a stolen admin login) stores `matches` with `^(a\|aa)*$`; a 29-character value blocks the event loop 45 ms, growing exponentially | every decision on the process stalls | `matches` compiled and run by RE2 (`authz_core/policy/patterns.py`, linear time); patterns RE2 cannot run (backreferences, look-around) are refused at validation | `api/test_threats.py::test_t09_*` (256 characters under 50 ms; refused patterns) | done: `re` put back, the test hung and was killed (the measured 1.1, 6.4, 44.7 ms at 20, 24, 28 characters) |
| T-10 | Denial of service | **Oversized or deeply nested JSON** | parser recursion, memory | body limit 16 KiB (declared and streamed); strict models reject unknown structure; depth 100, 1000, 5000 answer 400 | `api/test_authorize.py::test_s_1_11*`, `api/test_threats.py::test_t10_deeply_nested_json_is_a_400_not_a_crash` | not run in Module 9; the 413 tests are Module 1's |
| T-11 | Tampering, Information disclosure | **Injection** through ids (`x' OR '1'='1`) | read or write outside the intended rows | SQLAlchemy Core with bound parameters; no SQL text is built from values outside an allowlist of validated identifiers | `unit/test_sql_injection_rule.py::test_t11_*` (static rule, planted f-string and concatenation caught) | built in: the planted injection is reported |
| T-12 | Information disclosure | **Timing attack on keys and passwords**: guessing a key byte by byte from response time | key recovery | `hmac.compare_digest` on equal-length SHA-256 digests; every configured PEP key compared, no early exit | `api/test_threats.py::test_t12_*` (spy on `compare_digest`) | done: early return added, test failed |
| T-13 | Information disclosure | **Secrets in settings, logs or git history** | key reuse by anyone with log or repo access | `SecretStr` settings; decision log line carries ids, never the key or full IP (audit stores /24); `.env` git-ignored; `tools/scan_history.py` scans every commit | `api/test_threats.py::test_t13_*` (3 tests) | built in for the scan (planted secret found); the log and settings checks not sabotaged |
| T-14 | Spoofing (CSRF) | **Cross-site admin write**: a page the admin visits posts to the PAP | policy change by a third party | `refuse_cross_site` on admin writes (Origin and Sec-Fetch-Site); demo forms carry CSRF tokens | `integration/test_simulator_pages.py::test_admin_writes_from_another_origin_are_refused`; demo-app `tests/api/test_routes.py::test_a_cross_origin_post_never_reaches_the_pdp` | Modules 5 and 7; not repeated |
| T-15 | Spoofing | **Stolen PEP key** | the thief can ask decisions as that PEP (not change policy or facts) | keys per PEP (`AUTHZ_PEP_API_KEYS`), rotation by configuration; decisions still need a live session from the producer | none beyond T-05's key separation | residual R-02 |
| T-16 | Information disclosure | **Metrics as a side channel**: anonymous scraping of decision counts by reason | traffic and denial patterns leak | `/metrics` behind auditor or admin Basic (ADR-023 accepted); labels carry decisions and reasons, never subjects or resources | `api/test_metrics.py::test_s_9_71_metrics_need_reader_credentials` | not run in Module 9 |
| T-17 | Tampering | **Simulator writes production** | a dry run changes live state | simulator code reads through read-only ports in read-only transactions; an import scan forbids writers | `unit/test_policy_sim_imports.py`, `api/test_policy_sim_isolation.py`, `integration/test_policy_sim_isolation_live.py` | built in: S-7-11 plants a writer import |
| T-18 | Elevation | **Store outage turns into access**: Redis or Postgres down, paused or slow | ALLOW without the facts that justify it | every failure is a DENY with its own reason (ADR-045); unavailable risk counts as HIGH; breakers fail fast with the same errors | `integration/test_chaos.py` (14 cases, never more permissive than healthy, HIGH always DENY) | built in: the no-breaker cases are the baseline; fail-closed paths are Module 4's |
| T-19 | Spoofing | **Forged client address or device** to the demo PEP (`X-Forwarded-For`, a device cookie) | network or device conditions bypassed | forwarded headers honoured only from `AUTHZ_DEMO_TRUSTED_PROXIES`; device id from a signed cookie; uvicorn `proxy_headers=False` | demo-app `tests/api/test_auth.py::test_forwarded_headers_from_an_untrusted_peer_are_ignored` | Module 5; not repeated |

Sabotage checks marked "done" were run in this module (T-02, T-04, T-05 and T-08, T-09, T-12), one at a time, with the file restored after each. Those marked "not run" have a test but no observed failure without the mitigation: they are listed in `context.md`, Known issues. The T-09 run hung and had to be killed: that is the failure mode RE2 removes.

## Faults found and fixed in Module 9

| Finding | Evidence | Fix |
|---|---|---|
| ReDoS in `matches` | 44.7 ms at 28 characters with `re`, doubling every 2 | RE2 (T-09) |
| Event API had no rate limit | a producer key could post without bound | `AUTHZ_EVENT_RATE_LIMIT_PER_MINUTE` (T-05) |
| The owner could rewrite policy history | UPDATE on `policies` succeeded at revision 0005 | migration 0006 (T-06) |
| Event API answered 500 when Postgres was down | seen in the load test | 503 `STORE_UNAVAILABLE` |
| `/metrics` answered 500 in the real app | seen in the load test; the harness bypassed the wiring | typed `Metrics.watch`, scraped in the startup integration test |
| PDP image had not built since Module 7 | `docker build` failed (Dockerfile line, `.dockerignore`) | fixed; CI builds both images |

## OWASP API Security Top 10 (2023)

| Item | Status here |
|---|---|
| API1 Broken object level authorization | the PDP is the authorization; every demo route declares its protection, checked at startup (Module 5) |
| API2 Broken authentication | keys and Basic compared in constant time (T-12); no default credentials (unset means the API is closed) |
| API3 Broken object property level authorization | `extra="forbid"` on every request model (T-01); responses are explicit models |
| API4 Unrestricted resource consumption | body limit, rate limits, deadline, RE2 (T-08 to T-10) |
| API5 Broken function level authorization | admin and auditor roles separated; auditor cannot write (Module 6 tests) |
| API6 Unrestricted access to sensitive business flows | activation needs approval after a simulation run (Module 7) |
| API7 Server side request forgery | the PDP makes no outbound HTTP calls from request input |
| API8 Security misconfiguration | docs endpoints only in `local`; Problem Details without stack traces; `proxy_headers=False` |
| API9 Improper inventory management | one OpenAPI document generated from code, drift-tested |
| API10 Unsafe consumption of APIs | stores are the only upstreams; their failures are DENY (T-18) |

## Residual risks

| Id | Risk | Why not mitigated | What would close it |
|---|---|---|---|
| R-01 | No TLS between PEP, PDP and stores | deployment concern, out of scope (plan section 3) | TLS or mTLS at the ingress and on store connections |
| R-02 | A stolen PEP or producer key works until rotated | shared-secret keys by design (ADR-047) | mTLS client certificates or signed requests with expiry |
| R-03 | Rate limits are per process and per PEP, in Redis; with Redis down they are skipped | the limiter fails open so that Redis loss does not stop decisions, which still fail closed | an ingress limiter independent of Redis |
| R-04 | A Postgres that hangs at shutdown blocks `engine.dispose()` (asyncpg `close()` waits for the server) | seen in the chaos proxy before it propagated closes | a shutdown timeout around dispose |
| R-05 | An admin login can still write a slow-but-linear policy (many conditions) | RE2 bounds each match, not policy size | a compile-time cost budget per policy |
| R-06 | `pip-audit` and the history scan are point-in-time | new advisories appear daily | CI on every push (written, not yet run on GitHub) |
