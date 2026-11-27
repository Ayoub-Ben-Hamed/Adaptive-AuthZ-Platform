# CLAUDE.md

## Project

Adaptive Authorization Platform: a Policy Decision Point (PDP) that answers ALLOW, STEP_UP or DENY for (subject, resource, action, context).
Decisions combine ABAC policies with a live session risk score from six rules over simulated authentication events.
Also: policy admin API, policy simulator (dry run, impact analysis), append-only audit log, SQL dashboard, a demo app protected by a FastAPI PEP (dependency and middleware), and a comparison with Cedar.
Stack: Python 3.14, FastAPI, Pydantic, Postgres 18 (JSONB), Redis 8, uv workspace. Versions in `docs/tech-choices.md`.
Portfolio and learning project for IAM Engineer roles: docs must teach, not only describe.

## Skills

The Module 0 prompt left the skills as placeholders, so none are configured (open question Q1 in `docs/context.md`).
If a listed skill is not available in a session, say so explicitly instead of ignoring it.

| Skill | When to use |
|---|---|
| (none configured) | |

## Start of every session

Read in order: `CLAUDE.md`, `docs/context.md`, `docs/architecture.md`, `docs/folder-structure.md`, `docs/DOC_STANDARDS.md`, then `docs/modules/*` of the current and previous module.
Design references: `docs/decision-model.md`, `docs/risk-engine-design.md`, `docs/tech-choices.md`, `docs/roadmap.md`, `docs/glossary.md`.

## Commands

Prerequisites: uv, Docker Desktop running, `.env` copied from `.env.example` with every `change-me` replaced (never commit it).

- Install: `uv sync` (downloads Python 3.14 if missing)
- Lint and format: `uv run ruff check packages`, `uv run ruff format --check packages`
- Type check: `uv run mypy packages`
- All tests (Docker needed for `integration`): `uv run pytest packages`; without Docker: `uv run pytest packages -m "not integration"`
- Stores: `docker compose up -d --wait`
- Migrate (from the repository root): `uv run alembic -c packages/pdp-service/alembic.ini upgrade head`
- Seed: `uv run authz-pdp seed`; run the PDP: `uv run authz-pdp serve` (port 8080)
- After an API change: `uv run authz-pdp openapi` (the drift test fails otherwise)
- Manual requests: `http/authorize.http`; expected outputs in each module's `verification.md`

## Code conventions

- Packages: `authz-core` (`authz_core`, pure: no FastAPI, no I/O, no clock reads), `pdp-service` (`authz_pdp`), `pep` (`authz_pep`), `demo-app` (`authz_demo`). src layout.
- Type hints everywhere; `mypy --strict` and `ruff` must pass.
- Pydantic models at every boundary; models inherit `DomainModel` (strict, frozen) or `RequestModel` (also `extra="forbid"`). Untrusted JSON is parsed with `model_validate_json` (JSON mode), never through FastAPI's body parameter; adapters convert database values to enums explicitly. The PEP sends ids and observable context only; privilege-relevant attributes come from the PIP.
- Ports are `typing.Protocol` in `authz_core`; adapters in `authz_pdp/adapters`.
- Never `eval`, `exec`, `pickle` or dynamic imports on policy or request input.
- Async: I/O is async; no blocking call inside `async def`; `authz_core` is synchronous and takes time as a parameter.
- Errors are RFC 9457 Problem Details with `code`; on the decision API also `decision: DENY`.
- Fail closed: no code path returns ALLOW on error.
- Schema changes only through Alembic (`alembic check` must pass); enumerations are text plus CHECK. SQL only with bound parameters.
- Public classes and functions get a short intent docstring; long explanations go in `code-walkthrough.md`.
- No placeholders. TODOs only if logged in `docs/context.md`.

## Module workflow (details in docs/DOC_STANDARDS.md)

1. Phase 1: write `docs/modules/NN-slug/plan.md`, then stop for approval.
2. Phase 2: small steps with tests; run ruff, mypy and tests after each step.
3. Commit each step yourself (`module-N: <what and why>`), with no Co-Authored-By or other assistant attribution line.
4. Phase 3: concepts, scenarios, code-walkthrough, verification, interview docs.
5. Phase 4: update context, folder-structure, architecture, glossary, ADRs, CLAUDE.md; propose the tag `module-N-done`.

## Approval gate

After writing `plan.md` of a module, stop and wait for the owner's explicit go before writing code. Never start the next module without being asked.

## Style rules

- English, no emojis, no em dashes or en dashes.
- No filler, no stock AI phrasing. Direct, concrete, specific (names, numbers, files).
- Detailed but never long: maximum learning per minute of reading (`docs/DOC_STANDARDS.md` section a).
- Mermaid for diagrams, tables for scenarios and comparisons. Terms from `docs/glossary.md`.

## Honesty rules

- Never claim something works or that tests pass unless it ran in this session and the output was seen.
- Anything not run goes to `docs/context.md`, Known issues.
- Verify versions from official sources (PyPI, python.org, vendor pages) and record source and date in `docs/tech-choices.md`.
- Label targets as targets and unverified statements as not verified.

## Never do

- No `git tag` or `git push` unless the owner asks; commits only as in the module workflow, without attribution lines.
- No real secrets in the repository: secrets from environment variables, `.env` git-ignored, `.env.example` with placeholders.
- No destructive commands outside the project directory.
- No installation of tools or dependencies outside the project without asking the owner.
- No real IdP, real user data or real IP intelligence; RFC 5737 documentation ranges only.
