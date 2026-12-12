# Demo script (6 minutes)

A storyline for a live demo or a screen recording: a normal allow, a risky session that has to step up, a deny, why it was denied, the dashboard, what a policy change would do, and how the engine compares with Cedar. Every scene below was run on 2026-12-12 from a fresh clone; the outputs are copied from that run. `tools/demo.py run` replays every scene through the APIs and checks each decision, so it is both the rehearsal and the fallback.

## Before the demo (5 minutes, once)

```bash
git clone https://github.com/Ayoub-Ben-Hamed/Adaptive-AuthZ-Platform.git authz && cd authz
uv run --no-project tools/init_env.py
docker compose --profile apps up -d --wait
docker compose stop demo          # the browser scenes use the demo app on the host (below)
uv run authz-demo serve           # in a second terminal: lab mode, simulated networks and phones
uv run tools/demo.py prepare      # dashboard traffic and the simulator's draft
uv run tools/demo.py run          # rehearsal: every line must start with "ok"
```

Why the host demo app: in its container the demo app sees Docker's gateway instead of the browser, so its lab page (simulated networks, devices and the phone that receives MFA codes) is switched off there by design. On the host it is available to a browser on the same machine.

Measured from the fresh clone on the author's laptop: `docker compose ... build --no-cache` 15 s and `up` 20 s with the base images and uv's download cache already present; `tools/demo.py prepare` 6 s including `uv`'s first sync. A machine that has never pulled the `python` and `astral/uv` images or downloaded the dependencies takes longer (not measured).

Open these tabs:

| Tab | URL | Credentials |
|---|---|---|
| Demo app | http://127.0.0.1:8081 | `alice`, password `AUTHZ_DEMO_PASSWORD` from `.env` |
| Lab | http://127.0.0.1:8081/lab and `/lab/phone` | none (loopback only) |
| Dashboard | http://127.0.0.1:8090/dashboard | `auditor`, `AUTHZ_AUDITOR_PASSWORD` |
| Simulator | http://127.0.0.1:8090/admin/simulator | `admin`, `AUTHZ_ADMIN_PASSWORD` |

## Scene 1: a normal allow (40 s)

Say: the demo app is a portal protected by a policy enforcement point; every link is a question to the PDP.

1. Lab: network *Paris office*, device *dev-alice-laptop*, Apply.
2. Sign in as `alice`, open *Q3 budget review*.

Expected: the document opens. Behind it: `ALLOW`, reason `POLICY_PERMIT`, policy `p2-department-documents`, risk LOW (alice is a finance analyst reading a MEDIUM finance document from the office).

Fallback: `uv run tools/demo.py run`, line `ok 1 alice reads a MEDIUM finance document from the office: ALLOW ['POLICY_PERMIT']`.

## Scene 2: a risky session steps up (90 s)

Say: same person, same document, but the session now looks like an account takeover.

1. Sign out. Lab: network *Sao Paulo*, device *No device cookie*, Apply.
2. Sign in as `alice`, open *Q3 budget review* again.
3. Expected: *Verify it is you: this page needs a recent multi-factor authentication (within 900 seconds)*.
4. Open `/lab/phone`, read alice's 6-digit code, enter it.
5. Expected: the document opens.

Explain: the login scored 70, HIGH (R2 new device 20, R3 impossible travel 40: Paris to Sao Paulo, about 9,400 km, minutes apart; R4 unusual hour 10 when run outside alice's hours 07:00 to 20:00 Paris time, so 60 during the day). HIGH risk on a MEDIUM document is `STEP_UP` in the matrix. The fresh MFA (`acr=mfa`, `auth_time` within 900 s) satisfies it, and `STEP_UP_SUCCESS` also lowers the risk (R3 halved, R2 and R4 cleared). This is Conditional Access's "require MFA when sign-in risk is high", decided per request instead of per sign-in.

Fallback (terminal):

```text
    login from 203.0.113.30, unknown device: risk 70 HIGH (R2 20, R3 40, R4 10)
ok  2a the same read from that session: STEP_UP ['POLICY_PERMIT', 'RISK_REQUIRES_STEP_UP']
ok  2b after the simulated MFA: ALLOW ['POLICY_PERMIT']
```

If the browser shows the document without a step-up, the device or network was remembered from a rehearsal with the same choices: use the terminal fallback, which uses a new device id each run.

## Scene 3: a deny (30 s)

1. As `alice`, open *Remote work policy* (an HR document).
2. Expected: *Access denied. Decision <id>. Quote it to the help desk.* (HTTP 403).

Say: guardrail G6 keeps HR documents inside HR, whatever the risk and whatever a standard policy would allow. Guardrails are evaluated first and a guardrail deny is final.

Fallback: `ok 3 alice reads an HR document: DENY ['GUARDRAIL_DENY']`.

## Scene 4: why was it denied? (45 s)

Dashboard tab: open `http://127.0.0.1:8090/dashboard/decisions/<id>` with the decision id from scene 3 (or pick it from *Decisions*). The page reads like this (from the rehearsal): *DENY for alice to ...: ...*, then *Request: alice asked to ... through demo-app (web). From 203.0.113.0/24 (RESIDENTIAL, BR), session ..., authenticated with mfa at ...*, then *Attributes the policies read*, the policy trace and every risk rule. The same as JSON:

```bash
curl -u auditor:<AUTHZ_AUDITOR_PASSWORD> http://127.0.0.1:8090/api/v1/audit/decisions/<id>/explanation
```

Expected summary: *DENY for alice to read document hr-policy-12: a guardrail policy denies it.* The record also holds the policies evaluated, the attributes they read, every risk rule with its points, and the matrix inputs. Say: every decision is written once, by a single writer per process, into a SHA-256 hash chain; `authz-pdp audit verify` walks the chain, and the database refuses UPDATE and DELETE even for the schema owner.

## Scene 5: the dashboard (45 s)

Dashboard tab, *Overview*. Observed after `prepare` and one rehearsal: 50 decisions in the last 24 hours, deny rate 44.0 %, step-up success 50.0 % (4 episodes), cache hit ratio 26.0 %, audit chain *Intact*. Say: every number is a SQL aggregation over the audit tables; the auditor role can read it but cannot touch the admin API.

## Scene 6: what would a policy change do? (75 s)

Say: `prepare` drafted a change: managers may approve expenses only up to 250 EUR instead of 5,000. It is a draft; it cannot be activated until it has been simulated and approved.

Simulator tab, *Releases*: release 2 is a *draft* on base 1, with *Compare*, *Approve* and *Reject* buttons (approve stays refused until a simulation has run). *Runs* lists each compare with rows and changed counts (rehearsal: 56 rows, 1 changed). The same in the terminal:

```text
ok  6 simulator, draft 2 against the active release: 1 of 56 scenarios change (D-20)
      D-20: ALLOW -> DENY
```

D-20 is bob approving alice's 300 EUR expense: allowed today, denied under the draft. The compare and replay use the same decision function as production; the simulator only has read-only ports and writes nothing but its run record. Replay does the same over past audit records, with the risk each record had.

## Scene 7: own engine or Cedar? (30 s)

```bash
uv run pytest packages/engine-comparison -q
```

Expected: `80 passed` (8 s in the rehearsal). Say: the 20 policies were translated to Cedar by hand; both engines agree on 55 of the 56 hand-written scenarios and on all but 34 of 20,000 generated inputs, and every difference is the same gap: regular expressions here against Cedar's `like`. Cedar's schema also caught two mistakes in our policies. Most teams should adopt Cedar or OPA; this project writes its own engine because three-valued logic, tiers and step-up obligations are the subject.

## After the demo

```bash
docker compose --profile apps down        # add -v to delete the data
```

## If something goes wrong

| Symptom | Cause | What to do |
|---|---|---|
| `compose up` fails, PDP log says *password authentication failed* | a database volume created with an older `.env` | `docker compose --profile apps down -v`, then up again |
| demo app: no lab page, no phone | the demo app runs in its container (lab mode off there) | `docker compose stop demo`, `uv run authz-demo serve` |
| `tools/demo.py` says `/health/live` is not the PDP | another service on port 8090 | stop it, or pass `--url` |
| scene 2 allows without a step-up in the browser | device or network remembered from a rehearsal | terminal fallback |
| Docker Desktop stops (seen on the author's machine) | Docker Desktop | restart it, `up -d --wait` again; data is in the volume |
