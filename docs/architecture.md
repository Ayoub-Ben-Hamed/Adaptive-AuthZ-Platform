# Architecture

The platform is a Policy Decision Point (PDP). A caller sends (subject, resource, action, context); the PDP answers `ALLOW`, `STEP_UP` or `DENY` from two inputs:

1. ABAC policies evaluated over attributes the PDP looks up itself.
2. A live session risk score from six rules over authentication events.

How they combine: [decision-model.md](decision-model.md). The rules: [risk-engine-design.md](risk-engine-design.md).

## 1. Components

| Component | Code | Responsibility | Boundary (does not) | Module |
|---|---|---|---|---|
| PEP demo app | `demo-app` (`authz_demo`) | "Veritas portal": server-side sessions, scrypt login, simulated MFA and step-up, documents, expense payout (the money transfer), payroll export, ops console with break-glass and a websocket feed, lab mode. Sends authentication events (awaited or from an outbox). `OriginGuard` refuses cross-origin writes first | Make authorization decisions, hold policies, cache a decision beyond one request | 5 |
| PEP | `pep` package (`authz_pep`) | One declaration per route (`protect`, `public`, `session_only`, `public_mount`), a startup coverage check, two enforcement modes (guard dependency or pure ASGI `PepMiddleware`, ADR-048), `PdpClient` (300 ms deadline, one safe retry, lenient wire model, ADR-050) | Interpret policies or risk; read request bodies; cache longer than one request | 5 |
| Decision API | `authz_pdp/api/authorize`, `application/decision_service.py` | `POST /api/v1/authorize`: PEP key per PEP (ADR-042), rate limit, `Idempotency-Key`, strict schema in JSON mode (ADR-030), the pipeline under a 250 ms deadline; `/health/live` and `/health/ready` | Trust attributes sent by the caller (only ids and observable context); answer ALLOW on any failure | 1, 4 |
| PIP adapters | `authz_pdp/adapters` | Subject, resource and device attributes from Postgres; network type and geo from the IP table | Decide anything | 1, 3 |
| Policy admin API (PAP) | `authz_pdp/api/admin`, `application/policy_service.py` | Versioned CRUD of policies and named conditions with `If-Match`; each write compiles the set and activates a new release in one transaction; rollback; `evaluate` with trace. HTTP Basic | Store or activate anything that does not compile | 2 |
| Policy store | Postgres `policies`, `named_conditions`, `policy_releases`, `policy_state`, `release_events` | Insert-only versions (deletes are tombstones) and releases; draft, approved, active, superseded, rejected derived from insert-only events (Module 7); one active pointer row with a generation counter | Edit a stored version; activate a draft without approval or on a stale base | 2, 7 |
| Policy runtime | `application/policy_runtime.py` | The compiled active release in memory; swapped after a local write, polled by generation every 5 s otherwise | Install an older generation or a release that does not compile | 2 |
| Policy evaluation engine | `authz_core/policy` | Compile policies (catalog type checks, named conditions, cycle detection), evaluate with three-valued logic, tiers and combining algorithms, produce a trace | I/O, clock reads, knowledge of risk | 2 |
| Risk engine | `authz_core/risk` plus `adapters/redis` | Keep per-user and per-session facts in Redis, compute score, level, per-rule reasons and the projection after step-up on every read | Decide allow or deny; machine learning | 3 |
| Event API | `authz_pdp/api/events`, `application/event_ingestion.py` | `POST /api/v1/events` from producers (`X-Api-Key`): validate, bound `occurred_at`, record history (`pending`, `late`, `applied`), apply to risk state once per event id, return the new score; `GET /api/v1/admin/risk/...` explains a session | Accept events from the admin role (403) or without a key (401) | 3 |
| Event simulator | `authz_pdp/simulator`, `authz_core/risk/memory_store.py` | Run the seven scripted scenarios (or one in a request body) through the real rules on virtual time in an in-memory store, compare each step with its expectations; `authz-pdp simulate` and `POST /api/v1/admin/simulator/...` | Write to Redis or Postgres | 3 |
| Decision combiner | `authz_core/decision` | `combiner.py`: the decision matrix and the nine steps; `cacheability.py`: what may be cached, with the time-independence check | Anything but a pure function | 4 |
| Decision cache | Redis (`application/caches.py`) | Attribute cache and decision cache keyed by policy generation, attribute epoch, live risk level and request hash (ADR-043) | Cache HIGH sensitivity, step-up, risk HIGH or CRITICAL, errors, clock-dependent decisions | 4 |
| Audit log | `authz_pdp/audit`, `adapters/postgres/audit.py`, Postgres `decision_audit`, `decision_audit_detail` | One append-only, hash-chained record per decision (request with truncated IP, attributes read, policy trace, risk rules, matrix inputs, correlation id); one writer task per process; monthly partitions, 13 months; `audit verify`, `audit retention` | Allow updates or deletes; act as a SIEM | 6 |
| Dashboard | `authz_pdp/dashboard`, `api/audit.py` | Q1 to Q14 in SQL, audit API (filters, keyset pagination, explanation) and Jinja2 pages for the auditor role, read-only transactions | Write anything | 6 |
| Policy simulator | `authz_core/simulation` (pure), `authz_pdp/policy_sim` (read-only ports, service, runs, CLI), `api/policy_sim.py`, `dashboard/simulator.py` | Dry run and what-if with a full trace, compare a release with another on requests or the scenario fixture, replay audit history with an impact report; all through the production `decide()`; stores runs in `simulation_runs` | Write audit records, risk state, caches or policies; read live risk during a replay | 7 |
| Comparison engine | `packages/engine-comparison` (`authz_compare`), Cedar through `cedarpy` | The 20 seed policies in Cedar, schema, mapping from our attribute bag, differential tests on the fixture and generated bags, benchmark | Serve production decisions; change the public PDP API | 8 |

## 2. Component diagram

```mermaid
flowchart LR
    user([Browser]) --> demo
    subgraph demoapp["demo-app (port 8081)"]
        demo[Routes] --> pep[PEP dependency / middleware]
    end
    subgraph pdp["pdp-service (port 8080)"]
        authz[Decision API]
        admin[PAP and evaluate]
        events[Event API]
        sims[Simulators]
        dash[Dashboard]
        svc[DecisionService]
        subgraph core["authz-core"]
            eng[Policy engine]
            rules[Risk rules]
            comb[Combiner]
        end
        audit[Audit writer]
    end
    pg[(Postgres)]
    redis[(Redis)]
    pep -- "POST /api/v1/authorize (PEP key)" --> authz
    demo -- "POST /api/v1/events (producer key)" --> events
    authz --> svc --> eng
    svc --> rules
    svc --> comb
    svc --> audit --> pg
    events --> rules
    events --> pg
    rules --> redis
    svc --> redis
    admin --> pg
    sims --> eng
    sims --> rules
    dash --> pg
```

## 3. One authorization request

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant P as PEP (demo-app)
    participant A as Decision API
    participant S as DecisionService
    participant C as Redis
    participant D as Postgres
    B->>P: GET /documents/fin-900
    P->>A: POST /api/v1/authorize {subject.id, resource, action, context} + X-Api-Key
    A->>A: authenticate PEP, validate (unknown fields rejected)
    A->>S: decide(request)
    S->>C: risk facts for the session
    S->>C: decision cache lookup (key has release and risk level)
    alt cache miss
        S->>C: subject attributes cache
        S->>D: subject, resource, device (on cache miss)
        S->>S: evaluate active release (in memory)
        S->>S: combine policy result, risk, sensitivity, step-up state
        S->>C: cache decision (never for HIGH sensitivity)
    end
    S->>D: audit record through the writer task (waited for HIGH or a full queue, queued otherwise)
    A-->>P: {decision, reasons, obligations, risk}
    P-->>B: page, redirect to step-up, or 403
```

Step by step:

1. The PEP maps the route to `(action, resource type, resource id)` and adds observable context: client IP, device id cookie, session id, `acr`, `auth_time`, channel.
2. It calls the PDP with a 300 ms timeout and its API key. Timeout, 5xx or malformed answer: deny.
3. The PDP authenticates the key and validates the body with Pydantic (`extra="forbid"`). Attributes such as `department` in the request are rejected: privilege-relevant attributes come only from the PIP.
4. Risk is computed from facts in Redis at the PDP clock. If the resource is MEDIUM or HIGH, the request is also recorded as a sensitive action (rule R6).
5. Cache lookup. The key contains the active release number and the risk level, so activation or a level change is a miss without explicit invalidation.
6. On a miss: attributes from the PIP, evaluation of the in-memory release, then the combiner.
7. Audit write. For HIGH sensitivity it happens before the response; if it fails, the decision becomes DENY.
8. The PEP enforces: continue, redirect to the step-up page with the required `acr` and `max_age` (RFC 9470 401 for scripts), or 403. CRITICAL risk adds a `TERMINATE_SESSION` obligation: the PEP ends the session and reports `LOGOUT`. No usable answer: 503 with `Retry-After`.

## 4. Authentication events

```mermaid
sequenceDiagram
    participant D as demo-app or test client
    participant E as Event API
    participant G as IP table
    participant R as Redis
    participant M as Postgres auth_events
    D->>E: POST /api/v1/events {event_id, type, user_id, session_id, ip, device_id, occurred_at} + X-Api-Key
    E->>E: reject occurred_at more than 60 s in the future
    E->>G: ip -> country, coordinates, network type
    E->>M: insert history (status pending, or late if older than 10 min: stop)
    E->>R: one Lua script: SET NX marker risk:event:{id}, then update facts
    E->>M: status applied, risk_after
```

Event types: `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `MFA_SUCCESS`, `MFA_FAILURE`, `STEP_UP_SUCCESS`, `TOKEN_REFRESH`, `SENSITIVE_ACTION`, `DEVICE_REGISTRATION`, `LOGOUT`. A repeated `event_id` changes nothing. Rules use the producer's `occurred_at`, bounded by the PDP clock (ADR-021).

## 5. Storage design

### 5.1 Postgres (system of record)

Chosen over MongoDB (decision log ADR-005). Fixed fields are columns; flexible parts (policy bodies, attribute bags, traces) are JSONB.

| Table | Key columns (sketch) | Indexes | Why here |
|---|---|---|---|
| `departments` | `id` PK, `name` | PK | FK target for subjects and resources |
| `subjects` | `id` PK, `display_name`, `department_id` FK, `employment_type`, `employment_status`, `clearance`, `mfa_enrolled`, `break_glass_eligible`, `manager_id` (deferrable self-FK), `groups text[]`, `working_hours jsonb` | PK, GIN on `groups`, `manager_id` | Joins to managers; typed filters |
| `resources` | `id` PK, `type`, `department_id` FK, `sensitivity`, `owner_id` FK, `owner_manager_id`, `tags text[]`, `amount numeric(12,2)` | PK, `(type, department)`, `owner_id` | Exact money type; FK to owners |
| `devices` | `id` PK, `user_id` FK, `managed`, `label`, `registered_at` | `user_id` | Known and managed devices |
| `policies`, `named_conditions` | PK `(id, version)`, `definition jsonb`, `content_hash`, `deleted`, `created_at`, `created_by` | PK (latest version: `DISTINCT ON (id) ORDER BY id, version DESC`) | Insert-only versions; delete is a tombstone |
| `policy_releases` | `release_no` PK, `policy_refs text[]`, `condition_refs text[]`, `content_hash`, `created_at`, `created_by`, `notes`, `base_release_no` (Module 7) | PK | Immutable sets; a draft names the release it was made on |
| `release_events` | `event_id` identity PK, `release_no` FK, `event` (CHECK), `actor`, `at`, `run_id` FK, `note` | `(release_no, event_id)` | Insert-only lifecycle history (triggers); status derived from it |
| `policy_state` | single row (`id = 1` CHECK), `active_release_no` FK, `generation`, `activated_at`, `activated_by` | PK | Activation is one upsert; writers serialized by `pg_advisory_xact_lock` |
| `auth_events` | `event_id uuid` PK, `type`, `user_id`, `session_id`, `ip inet`, `device_id`, `occurred_at`, `received_at`, `network_type`, `country`, `status`, `risk_after jsonb` | `(user_id, occurred_at desc)` | Redelivery is a PK conflict; history for the dashboard |
| `decision_audit` | PK `(decision_id, decided_at)`, `writer_id`, `seq`, `prev_hash`, `record_hash`, `correlation_id`, `origin_decision_id`, who and what, `sensitivity`, `decision`, `reasons`, `policy_result`, `release_no`, `applicable_policies`, `matched_policies`, `risk_score`, `risk_level`, `risk_rules`, `latency_ms`, `cache_hit` | BRIN `(decided_at)`, `(subject_id, decided_at)`, `(session_id, decided_at)`, `(correlation_id)`, `(writer_id, seq)`, `(decided_at) WHERE DENY`; monthly partitions plus default | Append-only (runtime role, triggers, hash chain) |
| `decision_audit_detail` | PK `(decision_id, decided_at)`, `detail jsonb` | PK; monthly partitions | Read by key for the explanation only |
| `audit_writers`, `audit_chain_anchors` | writer id, start, clean stop, last seq; anchors per writer and dropped month | PK | Loss and tamper detection |
| `simulation_runs` | `run_id` PK, `kind` (compare, replay), `status`, `candidate_release_no`, `baseline_release_no` (NULL: each record's release), `params jsonb`, `progress jsonb`, `summary jsonb`, `samples jsonb`, `error`, `created_by`, `created_at`, `started_at`, `finished_at` | `created_at` | Compare and replay reports; the runtime role may update progress columns only; dry runs are not stored |

Schema changes only through Alembic migrations (revision `0001` creates the first five tables in Module 1, `0002` the four policy tables in Module 2). Enumerated columns are text plus CHECK constraints generated from the Python enums (ADR-031). Index choices with the query each serves: modules/01-setup-domain-model/code-walkthrough.md section 4. Retention: drop old audit partitions instead of row deletes; `auth_events` older than 30 days deleted by a scheduled job.

### 5.2 Redis (hot state and caches)

Every key has a TTL, so losing Redis loses short-term state, never records.

| Key | Type | Content | TTL | Why Redis |
|---|---|---|---|---|
| `risk:event:{event_id}` | string | Idempotency marker, set first by every script | 24 h | Replays change nothing |
| `risk:user:{u}:failed` | sorted set | Failure event ids scored by `occurred_at` ms, trimmed to 1 h of event time | 1 h | Sliding window counts |
| `risk:user:{u}:devices` | hash | device id to last MFA or registration time (ms) | 90 d | Known-device check |
| `risk:user:{u}:logins` | sorted set | `event\|session\|ip` scored by `occurred_at` ms, last 20 | 30 d | Impossible travel, compared on read |
| `risk:session:{s}` | hash | user, active, login event and time, device, current IP and `ip_at` (compare-and-set on event time) | 12 h sliding | Read on every decision |
| `risk:session:{s}:recoveries` | sorted set | Step-up and MFA times | 12 h | Recovery interpreted on read (R1, R2, R3, R4) |
| `risk:session:{s}:sensitive` | sorted set | Sensitive action ids scored by time | 15 min | Velocity rule R6 |
| `pip:{epoch}:subject:{u}`, `pip:{epoch}:resource:{t}:{id}`, `pip:{epoch}:device:{id}` | string (JSON) | PIP attributes | 5 min | Skip Postgres reads per decision |
| `decision:{generation}:{epoch}:{risk_level}:{sha256(request)}` | string (JSON) | Final decision without its id | 30 s | Skip PIP and evaluation on repeats |
| `authz:epoch` | string (counter) | Attribute epoch, `INCR` by every writer of subjects, resources, devices | none | Invalidates every cached attribute and decision |
| `idem:{pep}:{key}` | string (JSON) | Request hash and decision for an `Idempotency-Key` | 60 s | Retries replay instead of recording twice |
| `rl:{pep}:{minute}` | string (counter) | Requests of a PEP in this minute | 60 s | Rate limit |

Risk updates are seven Lua scripts in `adapters/redis/lua/` (one per event type), each starting with the `SET NX` marker; concurrent events for one user are normal during credential stuffing, and a script runs without interleaving. The score is never stored: `risk_after` in `auth_events` is a display snapshot.

## 6. Deployment view

```mermaid
flowchart TB
    subgraph host["Developer machine (docker compose)"]
        demo[demo-app :8081]
        pdp[pdp-service :8080]
        pg[(postgres :5432)]
        redis[(redis :6379)]
    end
    demo --> pdp
    pdp --> pg
    pdp --> redis
```

Development runs the PDP and the demo app with `uv run` against compose Postgres and Redis. Module 5 added both images under the compose profile `apps` (`docker compose --profile apps up -d --wait`: PDP on `127.0.0.1:8090`, demo on `127.0.0.1:8081`, migrations at PDP start, non-root). Lab mode only works outside the container (the peer is Docker's gateway). Module 9 adds an optional observability profile. Only localhost ports are published. Secrets come from `.env`.

## 7. Trust boundaries

| Boundary | Crosses | Threats | Control |
|---|---|---|---|
| B1 browser to demo app | Credentials, cookies, URLs, device id, break-glass form | Session hijack, session fixation, CSRF, cross-site websockets, forged device id, spoofed `X-Forwarded-For`, open redirects | Opaque server-side session cookie (`HttpOnly`, `SameSite=Lax`) rotated at login and step-up, a separate public handle for the PDP; synchronizer and double-submit CSRF tokens; `OriginGuard`; HMAC-signed device cookie; client IP from the socket unless a trusted proxy is configured, uvicorn `proxy_headers=False`; return paths stored server-side |
| B2 PEP to PDP | Authorization request and decision | Rogue caller, forged attributes, replay | API key per PEP (constant-time compare); strict schema; the PDP looks up attributes itself. Production: mTLS or OAuth client credentials |
| B3 producer to event API | Authentication events | Forged `STEP_UP_SUCCESS` lowers a victim's risk; backdated events age signals out | Separate producer key and role; idempotency; `occurred_at` bounds |
| B4 admin to PAP | Policies, releases, activation | Unauthorized change, lock-out or open-everything policy | HTTP Basic admin from `.env`; compile before store and activate; evaluate and simulate before activation; rollback by reactivation |
| B5 PDP to stores | Queries | Credential leak, injection, rewriting the audit | Credentials from environment; SQLAlchemy bound parameters, never string-built SQL; policy input is data, never executed; the PDP connects as `authz_app` without UPDATE or DELETE on the audit |
| B6 auditor to audit API and dashboard | Personal data in decisions | Over-broad reading, XSS from stored text, clickjacking | Auditor or admin Basic credentials, `audit_viewed` log per read, read-only transactions, autoescaping, CSP without inline script or style, `frame-ancestors 'none'` |

The full STRIDE model, with a test per threat and the residual risks, is [threat-model.md](threat-model.md) (Module 9).

The PDP believes the PEP about who the subject is. A compromised PEP can lie, which is why PEPs are few, owned by the platform team, and authenticated.

## 8. Failure modes (fail closed)

No failure path returns `ALLOW` for a HIGH sensitivity resource, and no exception handler returns `ALLOW` at all.

| Failure | Behavior | Why |
|---|---|---|
| PDP unreachable or slower than 300 ms, 429, 5xx, PEP key rejected, body not a decision | PEP answers 503 with `Retry-After` (5 s, or the PDP's up to 60); one retry only if the request did not reach the PDP | Allow on timeout turns any outage into a bypass; 503 tells users and monitoring nothing was decided |
| Decision the PEP does not understand (unknown obligation, decision value or `acr`) | DENY | A PEP that cannot fulfill an obligation must not permit (XACML 3.0 section 7.18) |
| Event API down | Sign-in and step-up fail (503); other events wait in the outbox | A session or MFA the risk engine never heard of only produces wrong decisions |
| Invalid request (unknown field, missing id, bad enum, coercible type) | 400 Problem Details with `decision: DENY` (`INVALID_REQUEST`, `UNKNOWN_ATTRIBUTE`, `MALFORMED_JSON`); PEP denies | Garbage in, no decision out |
| Body over 16 KiB (declared or chunked), wrong content type | 413 `PAYLOAD_TOO_LARGE`, 415, both with `decision: DENY` | Bounded memory before parsing |
| Schema not at the Alembic head | `/health/ready` 503 (`schema DOWN`) | A PDP must not serve against an unmigrated database |
| Unhandled exception | 500 `ENGINE_FAILURE` with `decision: DENY` and an `error_id`; detail only in logs | No internals leak |
| Unknown subject | Guardrail on `employment_status` is INDETERMINATE: DENY `POLICY_ERROR` | Unknown identities get nothing |
| Postgres down | Active release stays in memory; cached attributes still work; otherwise DENY `ATTRIBUTES_UNAVAILABLE` (or `DECISION_TIMEOUT` if the connection hangs past the deadline); PAP 503 | Policies change rarely, attributes must be fresh |
| Decision slower than 250 ms | DENY `DECISION_TIMEOUT`, audited | The PDP answers before the PEP's 300 ms timeout |
| Unknown or ended session | DENY `SESSION_UNKNOWN` or `SESSION_ENDED` + `TERMINATE_SESSION` | No facts must not mean no risk |
| Store keeps failing | After 5 consecutive failures its breaker opens for 5 s: calls fail at once with the same error, so the rows below apply unchanged, faster (ADR-066); readiness `breakers` DEGRADED | Failing fast frees the deadline budget; a breaker never adds an outcome |
| Redis down | Fails within 50 ms (no retries, ADR-046); risk treated as HIGH with `RISK_UNAVAILABLE`, caches and limiter skipped: LOW and MEDIUM need a fresh step-up, HIGH denied; event API returns 503 and keeps history `pending` | No data, no claim of low risk |
| Audit write fails | HIGH sensitivity: DENY `AUDIT_UNAVAILABLE`. Others: queued and retried; a full queue makes the write waited, and a failed waited write denies. A crash loses what is in memory, reported by `audit verify` | No access without a record or a record in memory |
| Policy does not compile | Rejected at creation and activation | Static errors never reach the hot path |
| Runtime policy error | That policy is INDETERMINATE, the others still run. A failing deny beats every permit; a failing permit only fails to grant (ADR-033) | A broken policy must not allow, and one broken permit must not deny a whole department |
| Active release does not compile on reload (hand edit in the database) | The instance keeps its current release and logs `policy_reload_failed`; readiness `policies` is DOWN only if no release was ever loaded | An old, known-good policy set beats none |
| Event clock skew | Future more than 60 s: 400. Older than 10 min: stored `late`, not applied | Bounds how far a producer can move signals |

## 9. Out of scope

- A real IdP, SAML or OIDC login (the demo simulates login and MFA), and real users or real IP intelligence (RFC 5737 ranges only).
- Machine learning risk models, behavioral biometrics, cross-user rules such as password spraying detection.
- mTLS or OAuth between PEP and PDP (API keys only, production path documented).
- Multi-tenant policies, delegated administration, four-eyes approval of releases.
- High availability, Redis Cluster, horizontal scaling beyond a note in Module 9.
- A policy authoring UI (JSON through the API only).
