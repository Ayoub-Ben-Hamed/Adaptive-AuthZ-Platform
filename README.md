# Adaptive Authorization Platform

A Policy Decision Point (PDP) that answers **ALLOW**, **STEP_UP** or **DENY** for *(subject, resource, action, context)* by combining attribute-based policies with a live risk score of the user's session. Around it: a policy admin API with draft, simulate, approve and activate; a policy simulator that replays past decisions under a draft; an append-only, hash-chained decision audit with a dashboard; a FastAPI policy enforcement point protecting a demo app; and a differential comparison with Cedar.

Python 3.14, FastAPI, Pydantic, Postgres 18, Redis 8. A learning and portfolio project about authorization: login and MFA are simulated, no real identity provider is involved.

## The problem

Static role checks answer "may this role do this?" once. Zero-trust authorization asks on every request: may *this* person do *this* to *this* resource, *from here, now*, and does the session still look like them? The answer is not yes or no: often it is "yes, after a fresh MFA". This PDP makes that decision in one place, explains it, records it, and lets you see what a policy change would do before you make it.

```mermaid
flowchart LR
    U[user] --> APP[demo app]
    APP -- "ids + context (PEP)" --> PDP
    IDP[login and MFA events] -- events --> PDP
    subgraph PDP[PDP]
        direction TB
        PIP[attributes from the PIP] --> POL[policies: guardrail, standard, break-glass]
        POL --> MIX[risk x sensitivity matrix]
        RISK[session risk: six rules] --> MIX
    end
    PDP -- "ALLOW / STEP_UP / DENY + reasons" --> APP
    PDP --> AUD[(append-only audit)]
    AUD --> DASH[dashboard]
    AUD --> SIM[simulator: replay under a draft]
```

## One decision

The PEP sends ids and what it can observe; the PDP looks up every attribute itself (a forged attribute is a 400). Recorded from a run of this repository:

```http
POST /api/v1/authorize
X-Api-Key: <the demo app's PEP key>

{"subject": {"id": "alice"}, "resource": {"type": "document", "id": "fin-042"}, "action": "read",
 "context": {"ip": "198.51.100.10", "session_id": "s-readme", "device_id": "dev-alice-laptop",
             "acr": "pwd", "auth_time": "<login time, ISO 8601>", "channel": "web"}}
```

```json
{
  "decision_id": "01a26c2c-eced-70fc-8d54-93739a2c2c17",
  "decision": "ALLOW",
  "reasons": ["POLICY_PERMIT"],
  "obligations": [],
  "advice": [],
  "policy": {"result": "PERMIT", "matched": ["p2-department-documents@1"], "release": 1},
  "risk": {"score": 10, "level": "LOW"},
  "ttl_seconds": 0
}
```

The same read from a session that logged in from another country on a new device a second after the office login scores 70 (HIGH: new device 20, impossible travel 40, and 10 for an unusual hour when run in the evening; 60 in office hours, still HIGH) and gets `STEP_UP` with `RISK_REQUIRES_STEP_UP`; after a simulated MFA it is `ALLOW` again. Reading an HR document as a finance analyst is `DENY` with `GUARDRAIL_DENY`, whatever the risk.

## How a decision is made

```mermaid
flowchart TD
    A[request: ids + context] --> B{session known and active?}
    B -- no --> D1[DENY SESSION_UNKNOWN / SESSION_ENDED]
    B -- yes --> C[attributes from Postgres, cached in Redis]
    C --> E[policies: GUARDRAIL then STANDARD then BREAK_GLASS, three-valued logic]
    E -- deny or nothing applies --> D2[DENY with the reason]
    E -- permit --> F[risk computed now from the session's facts]
    F --> G{risk level x resource sensitivity}
    G -- allow --> H[ALLOW]
    G -- step-up --> I{fresh MFA within max_age?}
    I -- yes --> H
    I -- no, MFA possible --> J[STEP_UP acr=mfa]
    I -- not possible --> D3[DENY STEP_UP_UNAVAILABLE]
    G -- deny --> D4[DENY]
```

| Risk \ Sensitivity | LOW | MEDIUM | HIGH |
|---|---|---|---|
| LOW | ALLOW | ALLOW | ALLOW |
| MEDIUM | ALLOW | ALLOW | STEP_UP |
| HIGH | STEP_UP | STEP_UP | DENY (STEP_UP if a step-up would lower the risk enough) |
| CRITICAL | DENY | DENY | DENY |

Every failure is a decision too: Postgres, Redis, the audit or the 250 ms deadline failing gives `DENY` with its own reason, never an `ALLOW` ([ADR 0003](docs/adr/0003-fail-closed.md)).

## Run it

Prerequisites: [uv](https://docs.astral.sh/uv/), Docker with Compose, ports 5432, 6379, 8090 and 8081 free.

```bash
git clone https://github.com/Ayoub-Ben-Hamed/Adaptive-AuthZ-Platform.git authz && cd authz
uv run --no-project tools/init_env.py            # .env with generated secrets (never overwrites one)
docker compose --profile apps up -d --wait       # Postgres, Redis, the PDP (8090) and the demo app (8081)
curl -s http://127.0.0.1:8090/health/ready       # {"status":"UP","components":{...}}
```

Measured from a fresh clone of this repository on the author's laptop: `docker compose ... up` took 30 s with Docker's build cache warm; a first build without cache also downloads the Python image and every dependency (see [the demo script](docs/demo-script.md) for the measured cold build).

Then see it decide:

```bash
uv run tools/demo.py prepare    # dashboard traffic and a policy draft for the simulator
uv run tools/demo.py run        # the seven demo scenes, each decision checked
```

```text
ok  1 alice reads a MEDIUM finance document from the office: ALLOW ['POLICY_PERMIT']
    login from 203.0.113.30, unknown device: risk 70 HIGH (R2 20, R3 40, R4 10)
ok  2a the same read from that session: STEP_UP ['POLICY_PERMIT', 'RISK_REQUIRES_STEP_UP']
ok  2b after the simulated MFA: ALLOW ['POLICY_PERMIT']
ok  3 alice reads an HR document: DENY ['GUARDRAIL_DENY']
ok  4 audit explanation of 01a26c2c-...: DENY for alice to read document hr-policy-12: a guardrail policy denies it.
ok  5 dashboard: 200 at /dashboard
ok  6 simulator, draft 2 against the active release: 1 of 56 scenarios change (D-20)
```

- Demo app: http://127.0.0.1:8081 (users `alice`, `bob`, `carol`, ...; the password is `AUTHZ_DEMO_PASSWORD` in `.env`). In its container it cannot show the simulated phone that receives MFA codes; for the step-up scenes run it on the host as the [demo script](docs/demo-script.md) shows (`docker compose stop demo`, then `uv run authz-demo serve`).
- Dashboard: http://127.0.0.1:8090/dashboard (user `auditor`, password `AUTHZ_AUDITOR_PASSWORD`).
- Simulator: http://127.0.0.1:8090/admin/simulator (user `admin`, password `AUTHZ_ADMIN_PASSWORD`).
- Stop: `docker compose --profile apps down`. If you generate a new `.env` later, also remove the old database volume (`down -v`): Postgres keeps the passwords it was created with.

Development (tests, linters, running from source) uses `uv sync`; the commands are under [Development](#development).

## What it does

| Area | What is there |
|---|---|
| Policies | JSON policy language with a typed attribute catalog and a compiler; Kleene three-valued logic; tiers GUARDRAIL, STANDARD, BREAK_GLASS with XACML-style extended deny-overrides; obligations such as step-up with `max_age`; 20 seed policies ([ADR 0001](docs/adr/0001-policy-language-as-data.md), [0002](docs/adr/0002-three-valued-logic-and-tiers.md)) |
| Risk | Six explainable rules over authentication events (failed-login burst, new device, impossible travel, unusual hour, high-risk network, sensitive-action velocity), facts in Redis, score computed on every request, recovery after step-up ([ADR 0006](docs/adr/0006-risk-facts-and-aggregation.md)) |
| Decision API | Risk x sensitivity matrix, step-up on OIDC-style `acr` and `auth_time`, a decision cache invalidated by policy generation and attribute epoch, rate limits, idempotency keys ([ADR 0005](docs/adr/0005-decision-cache-and-invalidation.md), [0007](docs/adr/0007-risk-times-sensitivity-and-step-up.md)) |
| Policy lifecycle | Insert-only versions; every change is a draft; approval needs a simulation; activation needs an unchanged base; rollback by reactivation |
| Simulator | Dry runs with a full trace, what-if overrides, impact of a draft on 56 hand-written scenarios, replay of past audit records with the risk they had ([ADR 0010](docs/adr/0010-one-decision-step-and-simulator-isolation.md)) |
| Audit | Every decision recorded once by a single writer per process with a SHA-256 hash chain; `authz-pdp audit verify`; append-only enforced by database roles and triggers; monthly partitions and retention; an auditor-only API and dashboard ([ADR 0008](docs/adr/0008-audit-write-path.md), [0009](docs/adr/0009-audit-append-only.md)) |
| PEP | A FastAPI library: every route declares its protection once, checked at startup; enforced by a dependency or by pure ASGI middleware; a demo app with simulated login and MFA ([ADR 0012](docs/adr/0012-pep-declarations-and-two-modes.md)) |
| Operations | Circuit breakers per store, `/metrics` for Prometheus (auditor or admin only), one structured log line per decision, readiness per component ([ADR 0013](docs/adr/0013-resilience-deadline-and-breakers.md)) |

## Design decisions and trade-offs

- **The PEP sends ids, the PDP owns attributes.** A PEP cannot grant itself access by sending a department; it can still lie about who the user is, which is why PEPs authenticate ([ADR 0004](docs/adr/0004-pdp-pep-and-the-pip.md)).
- **Risk is not a policy attribute.** Policies say who may; risk says whether the session is really them. The matrix combines the two, so policy authors never write risk thresholds ([ADR 0007](docs/adr/0007-risk-times-sensitivity-and-step-up.md)).
- **Unknown is not false.** A missing attribute never grants and a deny that cannot be evaluated still denies ([ADR 0002](docs/adr/0002-three-valued-logic-and-tiers.md)).
- **Cache only what cannot go stale silently.** Generation and epoch counters in the key make invalidation one increment; step-ups, HIGH sensitivity, high risk and time-dependent results are never cached ([ADR 0005](docs/adr/0005-decision-cache-and-invalidation.md)).
- **The most sensitive decisions wait for their audit record**, others are batched; the cost is measured, not assumed ([ADR 0008](docs/adr/0008-audit-write-path.md)).
- **One decision function for production and simulation**, and a simulator that is structurally unable to write ([ADR 0010](docs/adr/0010-one-decision-step-and-simulator-isolation.md)).
- **Shortcuts on purpose**: API keys and HTTP Basic instead of mTLS, OAuth or OIDC; simulated login and MFA ([ADR 0015](docs/adr/0015-credentials-shortcuts.md)).

All 16 records: [docs/adr](docs/adr/README.md). Threats, their tests and the residual risks: [docs/threat-model.md](docs/threat-model.md).

## Own engine or a standard one?

Most teams should use Cedar, OPA or their IdP's policy engine. This project writes its own evaluator because its decision model (three-valued logic, tiers, step-up obligations, break-glass ordering) is the subject, and then checks it against Cedar 4.12: the 20 policies were translated by hand and both engines ran on the same inputs ([ADR 0011](docs/adr/0011-own-engine-versus-cedar.md)).

| Result | Value |
|---|---|
| Hand-written scenarios where both engines agree | 55 of 56 |
| Generated attribute bags where they agree | 19,966 of 20,000 |
| Cause of every difference | one gap: regular expressions (ours) against Cedar's `like` |
| Mistakes in our policies found by Cedar's schema | 2 (attributes used on the wrong resource type), now refused by our compiler |
| Cost per evaluation, policy level | ours 50 us median per policy; Cedar through Python 81 us per call before any policy work |

## Measured

All numbers are from recorded runs on one laptop (Intel i5-11320H, 4 cores, Windows 11, Docker Desktop), with the conditions they were measured under.

| What | Result |
|---|---|
| Tests | 1,576 (unit, API, integration on real Postgres and Redis, end to end), branch coverage 93.7 % |
| Decision matrix | 51 hand-written rows over every subject, resource type, network, device, channel, MFA age and risk level |
| Threat model | 19 threats (STRIDE), each with a mitigation and a test; 6 residual risks documented |
| Fail closed under real failures | 14 chaos cases (Redis or Postgres stopped, paused, slowed; both stopped): never more permissive than the healthy system |
| `decide()` alone | p99 0.18 to 0.47 ms over two runs (target 1 ms) |
| End to end, one user, uncached | p99 25 ms (target 60 ms) |
| End to end, 100 requests/s, 50 users, 4 workers | unique requests p99 160 ms, repeated requests p99 140 ms, no failures: **targets of 60 and 15 ms not met** on this machine |
| Breaker with Redis paused | median decision 15 ms instead of 220 ms |
| Replay of 30 days of audit (325,887 records) under a draft | 129 s |

## Limitations

- Login, MFA and the identity provider are simulated; PEPs use API keys and people use HTTP Basic.
- Latency under load misses its targets on the development laptop; the profile points at CPU shared with Docker and about 25 store round trips per uncached decision.
- One tenant, one admin who approves their own drafts (no four-eyes).
- Demo sessions, simulated phones and the event outbox live in memory (one demo instance).
- A database superuser who disables triggers and rewrites a whole audit chain is not detected: chain heads are not published outside the database.
- The IP intelligence is a static table of documentation ranges (RFC 5737).

## Roadmap

- OIDC with a real identity provider (Okta or Entra ID) as the source of `acr`, `auth_time` and the session; risk signals from its events.
- Shared Signals (CAEP, RISC) ingestion instead of the custom event API, and session revocation pushed back to the IdP.
- Policy as code: policies in Git, the simulator's compare and replay as a CI check on every pull request.
- Fewer round trips per decision (concurrent PIP reads) to reach the latency targets; OpenTelemetry traces.

## Development

```bash
uv sync                                           # Python 3.14 and every dependency
docker compose up -d --wait                       # Postgres and Redis only
uv run ruff check packages && uv run mypy packages
uv run pytest packages -m "not integration"       # no Docker needed
uv run pytest packages                            # everything, Testcontainers start their own stores
```

Repository layout: `packages/authz-core` (pure decision logic, no I/O), `packages/pdp-service` (FastAPI PDP, adapters, migrations), `packages/pep` (the enforcement library), `packages/demo-app`, `packages/engine-comparison` (Cedar), `load-tests/`, `tools/`. More: [architecture](docs/architecture.md), [decision model](docs/decision-model.md), [risk engine](docs/risk-engine-design.md), [glossary](docs/glossary.md), [demo script](docs/demo-script.md).
