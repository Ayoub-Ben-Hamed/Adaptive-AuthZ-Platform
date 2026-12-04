"""Command line: ``authz-pdp serve | seed | db-user | openapi | policy-schema | fixtures | simulate``."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

import uvicorn

from authz_pdp.adapters.postgres.engine import create_engine
from authz_pdp.logs import configure_logging
from authz_pdp.seed.loader import SeedError, load_seed
from authz_pdp.settings import Settings, load_settings


async def _seed(settings: Settings) -> None:
    engine = create_engine(settings, owner=True)
    try:
        await load_seed(engine, settings.seed_dir)
    finally:
        await engine.dispose()
    # Subjects, resources or devices may have changed: invalidate every cached attribute and decision.
    from redis.asyncio import Redis  # noqa: PLC0415

    from authz_pdp.adapters.kv import RedisKv  # noqa: PLC0415
    from authz_pdp.application.caches import Caches  # noqa: PLC0415

    redis = Redis.from_url(settings.redis_url.get_secret_value())
    try:
        await Caches(RedisKv(redis)).bump_epoch()
    except Exception as exc:
        raise SeedError(
            f"seed loaded, but the cache epoch could not be bumped ({type(exc).__name__}): cached attributes "
            "may be stale for up to 300 s; rerun when Redis is up"
        ) from exc
    finally:
        await redis.aclose()


def export_openapi(target: Path) -> None:
    """Write the OpenAPI document of the app; the drift test compares the committed file with it."""
    from authz_pdp.main import create_app  # noqa: PLC0415 - avoid importing FastAPI for other commands

    settings = Settings(database_url="postgresql+asyncpg://unused/unused", redis_url="redis://unused")  # type: ignore[arg-type]
    document = create_app(settings).openapi()
    target.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def export_policy_schema(target: Path) -> None:
    """Write the JSON Schema of the policy language; a drift test compares the committed file with it."""
    from authz_core.policy.model import policy_json_schema  # noqa: PLC0415

    document = json.dumps(policy_json_schema(), indent=2, sort_keys=True) + "\n"
    target.write_text(document, encoding="utf-8", newline="\n")


def simulate(ids: list[str], seed_dir: Path) -> bool:
    """Run scenarios on the in-memory store and print each step; True if every expectation matched."""
    from authz_pdp.adapters.ipintel import load_ip_table  # noqa: PLC0415
    from authz_pdp.seed.loader import read_seed  # noqa: PLC0415
    from authz_pdp.simulator.runner import run  # noqa: PLC0415
    from authz_pdp.simulator.scenarios import load_scenarios  # noqa: PLC0415

    scenarios = load_scenarios(seed_dir / "scenarios")
    unknown = [i for i in ids if i not in scenarios]
    if unknown:
        print(f"unknown scenario: {', '.join(unknown)}; known: {', '.join(scenarios)}", file=sys.stderr)
        return False
    seed, ips = read_seed(seed_dir), load_ip_table(seed_dir / "ip-intel.json")
    passed = True
    for scenario_id in ids or list(scenarios):
        trajectory = asyncio.run(run(scenarios[scenario_id], seed, ips))
        print(f"{scenario_id}: {'PASS' if trajectory.passed else 'FAIL'}")
        for step in trajectory.steps:
            for r in step.results:
                a = r.assessment
                rules = " ".join(f"{k}={v}" for k, v in a.points().items()) or "-"
                mark = (
                    ""
                    if r.ok
                    else f"  expected {r.expected.score} {r.expected.level.value} {r.expected.rules}"
                )
                print(
                    f"  {step.index:>2} {step.label:<62} {r.expected.session_id or '-':<14} "
                    f"{a.score:>3} {a.level.value:<8} {rules}{mark}"
                )
        passed &= trajectory.passed
    return passed


def main() -> None:
    """Entry point of the ``authz-pdp`` script."""
    parser = argparse.ArgumentParser(prog="authz-pdp")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run the PDP with uvicorn")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    commands.add_parser("seed", help="validate and upsert the seed files (as the owner)")
    commands.add_parser(
        "db-user", help="create the runtime login of AUTHZ_DATABASE_URL in role authz_runtime (as the owner)"
    )
    export = commands.add_parser("openapi", help="write the OpenAPI document")
    export.add_argument("--out", type=Path, default=Path("docs/api/openapi.json"))
    schema = commands.add_parser("policy-schema", help="write the JSON Schema of the policy language")
    schema.add_argument("--out", type=Path, default=Path("docs/api/policy.schema.json"))
    fixtures = commands.add_parser(
        "fixtures", help="fill the attributes of tests/fixtures/policy-scenarios.json"
    )
    fixtures.add_argument("--write", action="store_true", required=True, help="rewrite the file in place")
    sim = commands.add_parser("simulate", help="replay scenarios on virtual time and print the trajectories")
    sim.add_argument("scenario", nargs="*", help="scenario ids (default: all)")
    sim.add_argument("--seed-dir", type=Path, default=Settings.model_fields["seed_dir"].default)
    args = parser.parse_args()

    if args.command == "openapi":
        export_openapi(args.out)
        return
    if args.command == "policy-schema":
        export_policy_schema(args.out)
        return
    if args.command == "simulate":
        sys.exit(0 if simulate(args.scenario, args.seed_dir) else 1)
    if args.command == "fixtures":
        from authz_pdp.fixtures import write_fixture  # noqa: PLC0415

        write_fixture()
        return
    settings = load_settings()
    configure_logging(settings.log_level)
    if args.command == "seed":
        try:
            asyncio.run(_seed(settings))
        except SeedError as exc:
            print(f"seed failed: {exc}", file=sys.stderr)
            sys.exit(1)
        return
    if args.command == "db-user":
        from authz_pdp.adapters.postgres.roles import RoleError, ensure_runtime_login  # noqa: PLC0415

        try:
            user = asyncio.run(
                ensure_runtime_login(settings.owner_url(), settings.database_url.get_secret_value())
            )
        except RoleError as exc:
            print(f"db-user failed: {exc}", file=sys.stderr)
            sys.exit(1)
        print(f"runtime login {user} is a member of authz_runtime")
        return
    from authz_pdp.main import create_app  # noqa: PLC0415

    # proxy_headers=False: uvicorn otherwise rewrites the client address from X-Forwarded-For sent by
    # 127.0.0.1 and ::1. The PDP does not use the client address today; a default that lets any local
    # process choose it is still a trap (Module 5, deviation 7).
    uvicorn.run(create_app(settings), host=args.host, port=args.port, log_config=None, proxy_headers=False)
