# Glossary

"(here)" marks a meaning specific to this project.

| Term | Definition |
|---|---|
| ABAC | Attribute-Based Access Control: decisions from attributes of subject, resource, action and environment evaluated against policies (NIST SP 800-162). |
| acr | Authentication Context Class Reference: OIDC claim for the assurance level of the authentication. (here) `pwd` or `mfa`. |
| acr_values | OIDC request parameter asking the IdP for a given `acr`. |
| Action | The requested operation: `read`, `create`, `update`, `delete`, `approve`, `export`, `admin`. |
| Active pointer | (here) The single `policy_state` row naming the active release; the only policy row ever updated. |
| ADR | Architecture Decision Record: a short entry with decision, alternatives, reasons, consequences. |
| Advice | Optional hint attached to a decision; the PEP may ignore it. (here) `AUDIT_ALERT`. |
| Advisory lock | Postgres lock on an application-chosen number, not on a row. (here) `pg_advisory_xact_lock` serializes PAP writers until commit, even before any row exists. |
| Alembic | Migration tool for SQLAlchemy; each schema change is a versioned revision. |
| amr | Authentication Methods References: OIDC claim listing the methods used (pwd, otp, ...). |
| API key | (here) Static secret in `X-Api-Key`, compared in constant time; one for PEPs, one for event producers. |
| ASGI | Asynchronous Server Gateway Interface: the async callable interface between a Python server (uvicorn) and an app. |
| ASGI scope | The dict describing one connection (`type`, `method`, `path`, `headers`, `client`, later `path_params`), built by the server before the body is read. (here) Also carries per-request PEP state (`authz_pep`, `demo_session`). |
| At-least-once delivery | A sender retries until acknowledged, so a receiver can see the same message twice; idempotency makes that safe. |
| attr_ref | (here) Condition leaf field naming a second attribute to compare with, as in `resource.owner_id eq attr_ref subject.id`. |
| Attribute | A named, typed value about a subject, resource, action or environment. |
| Attribute catalog | (here) `AttributeCatalog`: every attribute path a policy may use, with its type; the compiler rejects others. |
| Attribute epoch | (here) Redis counter `authz:epoch` in every attribute and decision cache key; incremented by every writer of subjects, resources and devices. |
| Attribute sourcing | (here) Who may supply each attribute: privilege-relevant ones only from the PIP, never from the PEP. |
| Audit log | (here) The append-only `decision_audit` table: one record per decision. |
| Authentication | Proving who someone is, and how strongly. |
| Authorization | Deciding whether an identity may perform an action on a resource now. |
| AuthZEN | OpenID working group standardizing the JSON API between PEP and PDP. |
| BaseHTTPMiddleware | Starlette's convenience middleware (`dispatch(request, call_next)`): HTTP only, runs the app in another task, re-streams the response. Not used for enforcement here. |
| Break-glass | Emergency access path that bypasses normal policies under strict conditions and loud auditing. |
| Cacheability | (here) Whether a decision may be served again for 30 s; deny by default, every rule of ADR-043 must pass. |
| CAE | Continuous Access Evaluation: Entra ID feature that revokes tokens on critical events instead of waiting for expiry. |
| CAEP | Continuous Access Evaluation Profile: OpenID standard for security events between providers, on the Shared Signals Framework. |
| Cedar | AWS policy language and engine: permit and forbid over principal, action, resource, context, with a schema. (here) Comparison engine of Module 8. |
| Claims challenge | Entra ID mechanism where a resource answers 401 with a `claims` parameter (for example required authentication contexts) that the client sends back to the IdP. |
| Combining algorithm | Rule merging several policy results into one: deny-overrides, permit-overrides, first-applicable. |
| Compare-and-set | Write that succeeds only if the stored value still meets a condition. (here) Last login updates only if the new event is newer. |
| Compiled release | (here) A release after type checks and reference resolution, indexed by resource type and action, held in memory. |
| Condition | Boolean expression over attributes that must hold for a policy to apply. |
| Conditional Access | Entra ID engine that evaluates sign-in conditions and grants or blocks, typically once per sign-in. |
| Constant-time comparison | Comparing secrets in time independent of where they differ (`hmac.compare_digest`). |
| Content hash | (here) SHA-256 of a definition's canonical JSON (sorted keys); equal hash means no new version. |
| Continuous authorization | Re-evaluating authorization on every request with current signals, not only at sign-in. |
| Contribution | (here) The points one risk rule adds to the score, with a reason containing its numbers. |
| CRITICAL | (here) Risk level 85 to 100: always DENY, session terminated. |
| Deadline | (here) The 250 ms budget for a whole decision; exceeded means DENY `DECISION_TIMEOUT`. |
| Decay | (here) Reduction of a contribution over time: sliding windows or linear decrease. |
| Decision cache | (here) Redis cache of final decisions keyed by release, risk level and request hash. |
| Decision combiner | (here) Pure function applying the decision matrix to policy result, risk and step-up state. |
| Decision matrix | (here) Table mapping risk level and resource sensitivity to ALLOW, STEP_UP or DENY. |
| Deferrable constraint | Postgres constraint checked at commit instead of per statement. (here) `subjects.manager_id` so subjects can be inserted in any order. |
| Degraded mode | (here) Risk unavailable: HIGH assumed, so a fresh MFA still unlocks LOW and MEDIUM resources and HIGH is denied. |
| Deny-overrides | Combining algorithm where any DENY (or INDETERMINATE) wins. |
| Dependency (FastAPI) | A callable declared with `Depends`, resolved per request before the endpoint; can depend on other dependencies. |
| Differential testing | Running the same input through two implementations and requiring the same output. |
| Discriminated union | Pydantic union whose member is chosen by a tag field, giving exact validation errors. (here) Condition nodes. |
| Double-submit cookie | CSRF defense without a session: the same random value in a cookie and a form field, compared on submit. (here) The login and lab forms. |
| Effect | What a policy declares when it applies: permit or deny. |
| Environment attribute | Attribute of the circumstances: time, IP, network type, device, channel. |
| ETag | HTTP response header identifying a representation's version. (here) `"<policy version>"`, sent back in `If-Match`. |
| EVALSHA | Redis command running a cached Lua script by its SHA-1; answers `NOSCRIPT` after a restart, and redis-py then sends the script again. |
| Event producer | (here) A client allowed to send authentication events (producer API key). |
| Event simulator | (here) Runs scripted event scenarios on virtual time in an in-memory store and returns the score trajectory. |
| Event time | When an event happened, set by the producer (`occurred_at`); opposite of processing time (`received_at`). |
| Exception handler | FastAPI function turning an exception type into a response; (here) always Problem Details, never ALLOW. |
| Facts (risk) | (here) What Redis remembers about events; the score is computed from them on read. |
| Fail closed | Deny when a decision cannot be made confidently. |
| First-applicable | Combining algorithm where the first applicable policy in order wins. |
| Fixed window | Rate limiting that counts requests per clock minute; simple, allows a 2x burst across a window edge. |
| GCRA | Generic Cell Rate Algorithm: smooth rate limiting from one timestamp per key, without window-edge bursts. |
| Generation | (here) Counter in `policy_state` incremented on every activation, also on rollback; the reloader compares it. |
| Geo-reliable network | (here) CORPORATE, RESIDENTIAL or MOBILE: networks whose IP location is where the user is; only these are compared by R3. |
| GIN index | Postgres inverted index over the elements of an array or JSONB value; answers containment (`@>`). (here) `subjects.groups`. |
| Guard (PEP) | (here) The dependency behind each route declaration; decides in dependency mode, verifies the middleware's decision in middleware mode. |
| Guardrail | (here) Policy tier of denies that nothing overrides. |
| Haversine | Formula for great-circle distance on a sphere: `2R asin(sqrt(sin²(Δφ/2) + cos φ1 cos φ2 sin²(Δλ/2)))`; (here) R = 6371.0088 km, used by impossible travel. |
| HIGH | (here) Risk level 60 to 84; also the highest resource sensitivity. |
| Idempotency | Applying an operation twice has the same effect as once. (here) Per event id. |
| Idempotency marker | (here) `risk:event:{event_id}`, set with `SET NX` as the first command of every risk script; if it exists the script writes nothing. |
| Idempotency-Key | HTTP header naming a logical request, so a retry returns the first result instead of acting twice. |
| If-Match | HTTP request header making a write conditional on the current ETag (RFC 9110); stale gives 412, missing gives 428 here. |
| Impact analysis | (here) Running a candidate release over requests and reporting changed decisions. |
| Impossible travel | Two logins too far apart for the time between them. |
| INDETERMINATE | Policy result when evaluation fails or a deny cannot be ruled out; counts as DENY. |
| INDETERMINATE_D, INDETERMINATE_P | (here, from XACML 3.0) A failed or UNKNOWN deny, and a failed permit. Only the first beats a PERMIT (ADR-033). |
| IP intel table | (here) Static JSON mapping fictional IP ranges to country, coordinates, network type and reputation. |
| JSON mode (Pydantic) | Validation of raw JSON with `model_validate_json`; strict mode still accepts JSON forms of dates, enums and decimals. |
| JSONB | Postgres binary JSON type with indexing and operators. |
| Kleene logic | Three-valued logic with TRUE, FALSE, UNKNOWN. |
| Lab mode | (here) `AUTHZ_DEMO_LAB_MODE`: simulated networks, devices and phones for a browser on loopback, so risk scenarios can be shown from one machine. Off by default. |
| Late event | (here) Event more than 10 minutes old on arrival: stored, not applied. |
| Lifespan | FastAPI startup and shutdown context; (here) creates and disposes the database engine and Redis client. |
| Lost update | Two writers read the same version and the second silently overwrites the first; prevented by optimistic concurrency. |
| LOW | (here) Risk level 0 to 29; also the lowest sensitivity. |
| Lua script (Redis) | Script Redis runs atomically on the server. (here) One per risk update. |
| max_age | OIDC parameter limiting how old the authentication may be. |
| MEDIUM | (here) Risk level 30 to 59; also the middle sensitivity. |
| MFA | Multi-factor authentication. (here) Simulated in the demo app. |
| Middleware | Code wrapping every request and response in an ASGI app, outside routing. |
| Monotonicity | (here) Less information or more denies can never produce more access; checked by property tests. |
| Mutation check | Breaking the code on purpose to prove a test fails, then restoring it. |
| Named condition | (here) Reusable condition in a release, referenced with `ref`. |
| Network type | (here) CORPORATE, CORPORATE_VPN, RESIDENTIAL, MOBILE, HOSTING, TOR or UNKNOWN, from the IP table. |
| NIST SP 800-162 | NIST guide defining ABAC. |
| NIST SP 800-207 | NIST zero trust architecture. |
| NOT_APPLICABLE | Policy result when target or condition does not hold. |
| NOT_EVALUATED | (here) Module 1 placeholder reason: always DENY. |
| Obligation | Instruction the PEP must carry out for the decision to hold. (here) `STEP_UP`, `TERMINATE_SESSION`. |
| OPA | Open Policy Agent: general-purpose policy engine with the Rego language. |
| Optimistic concurrency | Writes succeed only if the data is unchanged since it was read (version check), instead of locking while a user edits. |
| Outbox | Events kept for resending until delivered. (here) In memory and bounded in the demo app; a transactional outbox (a table written with the business change) in production. |
| PAP | Policy Administration Point: where policies are authored and released. |
| Parity test | (here) Running the same scenarios on two implementations of a port (in-memory and Redis) and requiring identical results. |
| PBAC | Policy-Based Access Control: externalized, centrally managed policies. |
| PDP | Policy Decision Point: evaluates policies and returns a decision. |
| Pending event | (here) An event recorded in `auth_events` but not yet applied to Redis (for example during an outage); a resend applies it. |
| PEP | Policy Enforcement Point: intercepts requests, asks the PDP, enforces. |
| Permit-overrides | Combining algorithm where any PERMIT wins. |
| PIP | Policy Information Point: supplies attributes to the PDP. |
| Polarity | (here) Whether a leaf sits under an odd number of `not` nodes; decides where `exists` is allowed (ADR-036). |
| Policy | Target, condition, effect, obligations and advice. |
| Policy generation | (here) Counter of activations in `policy_state`; in the decision cache key, so a rollback is a miss. |
| Policy release | (here) Immutable, numbered set of policy versions plus named conditions. |
| Policy simulator | (here) Dry run and impact analysis without side effects. |
| Policy trace | (here) Per-policy outcome with the attribute values that decided it. |
| Policy version | (here) Immutable `policy_id@version` row. |
| Problem Details | RFC 9457 JSON error format. (here) With `code`, and `decision: DENY` on the decision API. |
| Producer API key | (here) `AUTHZ_EVENT_PRODUCER_API_KEY`, sent as `X-Api-Key` on `POST /api/v1/events`; admin credentials are refused there (403). |
| Projected risk | (here) Score after a successful step-up now; decides whether STEP_UP can help. |
| Property-based testing | Tests that state an invariant and let a library (Hypothesis) generate many inputs and shrink failures. |
| Protocol (typing) | Structural interface in Python; (here) the form of every port. |
| Public handle | (here) The session id the PDP, audit and events see (`s-` plus 16 hex characters), distinct from the secret cookie value. |
| Pure ASGI middleware | A middleware written as `__call__(scope, receive, send)`: sees every scope type and passes messages through untouched. |
| Pydantic | Python library validating data against typed models; (here) every API boundary and the policy schema. |
| Python mode (Pydantic) | Validation of Python objects with `model_validate` or constructors; strict mode then requires real instances (enum, datetime). |
| RBAC | Role-Based Access Control. |
| Readiness probe | Health check saying the service can serve; (here) `/health/ready`: Postgres, Redis, schema at the Alembic head, a policy release loaded. |
| Reason code | (here) Machine-readable explanation in a decision. |
| ReBAC | Relationship-Based Access Control (Zanzibar style). |
| Recovery | (here) Reduction of contributions after a successful MFA or step-up. |
| ReDoS | Regex denial of service through catastrophic backtracking. |
| Rego | OPA's policy language. |
| Reloader | (here) Task polling the active pointer every 5 s and swapping the in-memory release. |
| Resource | The object accessed; attributes prefixed `resource.`. |
| RFC 9470 | OAuth step-up authentication challenge. |
| Risk level | (here) LOW, MEDIUM, HIGH or CRITICAL from the score. |
| Risk score | (here) 0 to 100, capped sum of six contributions. |
| Risk snapshot | (here) Last computed score stored for display; never used for a decision. |
| Risk-based authentication | Adapting authentication requirements to risk. |
| Route coverage check | (here) `check_route_coverage`: the app refuses to start if any reachable route or mount is undeclared or declared twice. |
| Route declaration | (here) Exactly one of `protect`, `public`, `session_only` on every route, `public_mount` for mounts; checked at startup. |
| Rule card | (here) The documentation of one risk rule: signal, formula, worked numeric example, tests (Module 3 code walkthrough). |
| Scenario fixture | (here) `tests/fixtures/policy-scenarios.json`: requests, resolved attributes and expected policy results in plain JSON, reused by Module 8. |
| SecretStr | Pydantic type whose value prints as `**********`; (here) database and Redis URLs. |
| Sensitivity | (here) Resource attribute LOW, MEDIUM or HIGH. |
| Session | (here) An authenticated demo app session, identified by `session_id`. |
| Shared Signals Framework | OpenID framework for transmitting security events (CAEP, RISC). |
| Sliding window | Counting only events within a fixed period before now. |
| src layout | Package code under `src/` so tests import the installed package. |
| Starlette | ASGI toolkit under FastAPI: routing, middleware, requests and responses. |
| Step-up authentication | Asking a signed-in user for a stronger factor before a sensitive action. |
| STEP_UP | (here) Decision meaning "allowed after a fresh MFA". |
| Strict mode (Pydantic) | Validation without type coercion: `"1"` is not an `int`, `"true"` is not a `bool`. |
| Strict request schema | (here) Request models with `extra="forbid"`: unknown or forged attributes are rejected. |
| Subject | The entity requesting access: user or service account. |
| Synchronizer token | CSRF defense: a random token stored in the server-side session and required in every state-changing form. |
| Target | The cheap pre-filter of a policy: resource types and actions. |
| Testcontainers | Library starting real Docker containers for tests. |
| Three-valued logic | See Kleene logic. |
| Tier | (here) GUARDRAIL, STANDARD or BREAK_GLASS, each with its combining algorithm. |
| Time of check versus time of use | The gap between an authorization decision and the action it covers; the resource or the session can change in between. (here) Payout check-and-set, websocket re-checks. |
| Time-independence | (here) A decision whose evaluation has the same definite truths without the clock attributes; only those are cached (ADR-044). |
| Tombstone | (here) A version row with `deleted = true`; the policy leaves the release, its history stays. |
| Trajectory | (here) Score and level after each step of a scenario. |
| Trust boundary | Line where data or control passes between parties of different trust. |
| Trusted proxy | A reverse proxy whose `X-Forwarded-For` is believed. (here) `AUTHZ_DEMO_TRUSTED_PROXIES`; the client is the rightmost entry that is not a trusted proxy. |
| TTL | Time to live: automatic expiry of a Redis key. |
| UNKNOWN | (here) Condition value when a needed attribute is missing. |
| uv | Python package and project manager with workspaces and one lock file. |
| Virtual time | (here) The simulator passes each event's scenario time as "now". |
| Workspace (uv) | Several packages in one repository sharing one lock file. |
| XACML | OASIS XML policy language and the PEP, PDP, PIP, PAP model. |
| Zanzibar | Google's relationship-based authorization system. |
| Zero trust | No implicit trust from network location; every request is verified. |
| Anchor | (here) The last sequence number and hash of a writer in a dropped month (`audit_chain_anchors`); verification resumes from it. |
| Auditor | (here) Read-only role for the audit API and dashboard (`AUTHZ_AUDITOR_USER`), separate from the admin. |
| BRIN index | Block Range INdex: min and max per range of table pages; tiny and effective when values follow insertion order (time in an append-only table). |
| Correlation id | (here) `X-Request-Id`: one id per request across demo log, PDP log and audit record. |
| Fact table | (here) `decision_audit`: the narrow columns aggregations read; the explanation is in `decision_audit_detail`. |
| Gaps and islands | SQL pattern: `lag` marks where a run starts, a running `sum` numbers the runs (step-up episodes, Q4). |
| Group commit | Several waiting writes sent in one transaction; each caller learns the outcome. |
| Hash chain | Each record stores the hash of the previous one; an edit, deletion or insertion breaks the chain at that point. |
| Keyset pagination | Paging by `WHERE (sort key) < (last seen key)` instead of `OFFSET`: constant cost, stable under inserts. |
| Runtime role | (here) `authz_runtime`, the PDP's database privileges: no UPDATE or DELETE on the audit. |
| Step-up episode | (here) Consecutive STEP_UP answers for one session and resource less than 10 min apart; one attempt. |
| Tamper evidence | Detecting a change after the fact (hash chain); weaker than prevention, which no owner-run database provides. |
| Writer | (here) One PDP process's audit writer: its own id, sequence numbers and chain. |
| Base release | (here) The release that was active when a draft was made; activation requires it to still be active (Module 7). |
| Culprit policy | (here) A policy that explains a changed decision in a replay: matched in one release and not the other, or failing only in the candidate. |
| Draft release | (here) A stored, compiled release that is not active: the base release plus one write's changes, waiting for simulation and approval. |
| Dry run | Evaluating a request with production logic and no side effects, to see the decision and its trace. |
| Fidelity | (here) The share of replayed records for which the baseline release reproduces the recorded decision. |
| Impact report | The result of a replay: transition matrix, changed decisions grouped by subject, resource and culprit policy, samples. |
| Reconstructed attribute | (here) An attribute a policy read during a replay that the audit record did not hold, taken from today's PIP. |
| Replay | Re-deciding recorded requests under another release, with the inputs the record holds. |
| Report-only mode | Entra Conditional Access mode that evaluates a policy on real sign-ins and logs the result without enforcing it. |
| Stale draft | (here) An approved draft whose base release is no longer active; activation is refused with `RELEASE_STALE`. |
| Transition matrix | Counts of decisions by (baseline decision, candidate decision): the 3 by 3 summary of a policy change. |
| What-if | A dry run with some inputs overridden (attributes or risk). |
| Cedar | AWS's open-source policy language and engine: permit and forbid policies over principal, action, resource and context; forbid overrides permit; default deny. |
| Counterfactual check | (here) Classifying a discrepancy by changing one input (the ticket) and checking that the engines then agree. |
| Differential test | Running the same inputs through two implementations and comparing the outputs; every difference must be explained. |
| Entity (Cedar) | A typed object with a uid (`User::"alice"`), attributes and parents; requests name entities, policies read their attributes. |
| Feature gap | (here) A discrepancy caused by a feature one engine has and the other lacks (Cedar has no regex). |
| Partial evaluation | Evaluating with some inputs unknown to get a residual policy, for example to list the resources a user may read. |
| Schema (Cedar) | Declares entity types, attributes, context and which types each action applies to; used to validate policies and requests. |
| Scope (Cedar) | The head of a policy: `permit (principal, action == ..., resource is ...)`; our target. |
| Skip on error | Cedar's rule that a policy whose evaluation errors does not take part in the decision. |
| UNKNOWN twin | (here) The second forbid of a translated guardrail, `<id>#unknown`, that fires when the condition is neither true nor false. |
| Branch coverage | Share of code paths taken by the tests, counting both outcomes of each `if`; floor 93 % here (Module 9). |
| Circuit breaker | (here) Per-store switch that, after 5 consecutive failures, fails calls at once for 5 s, then lets one trial through (half-open). Makes failure faster, never adds a success. |
| Event-loop lag | How late a 100 ms asyncio ticker wakes: the time the loop was busy with other work. |
| ReDoS | Regular-expression denial of service: a pattern whose backtracking time grows exponentially with the input. Removed here by RE2. |
| Sabotage check | (here) Disabling a mitigation once and observing its test fail; a test that cannot fail proves nothing. |
| STRIDE | Threat classes per trust boundary: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege. |
| Chaos proxy | (here) Test TCP proxy in front of a store that can pass, refuse, hang or delay traffic. |
| ADR (short) | (here, Module 10) One-page record in `docs/adr/`: context, decision, rejected alternatives, consequences, where in the code. The full decision log stays in `tech-choices.md`. |
| Rehearsal | (here) `tools/demo.py run`: every demo scene through the APIs with its decision checked; doubles as the demo's fallback. |
| Published docs | (here) The reviewer-facing subset of `docs/` tracked by git through `.gitignore` exceptions; the rest are working notes. |
