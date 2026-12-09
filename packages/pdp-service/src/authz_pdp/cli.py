"""Command line: ``authz-pdp serve | seed | db-user | audit | policy-sim | openapi | policy-schema |
fixtures | simulate``."""

import argparse
import asyncio
import json
import sys
from datetime import datetime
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


async def _audit_verify(settings: Settings) -> bool:
    from authz_pdp.audit.verify import verify  # noqa: PLC0415

    engine = create_engine(settings)
    try:
        report = await verify(engine)
    finally:
        await engine.dispose()
    for w in report.writers:
        clean = {True: "stopped cleanly", False: "NO CLEAN STOP: queued records may be lost", None: "running"}
        print(
            f"writer {w.writer_id}: {w.rows} rows, seq {w.first_seq}..{w.last_seq}, "
            f"{clean[w.stopped_cleanly]}, {'OK' if w.ok else 'FAILED'}"
        )
        for start, end in w.gaps:
            print(f"  gap: seq {start}..{end} missing ({end - start + 1} records)")
        for seq, what in w.broken:
            print(f"  broken at seq {seq}: {what}")
        if w.tail_lost:
            print(f"  {w.tail_lost} records counted at the clean stop are missing")
    print("audit chain OK" if report.ok else "audit chain FAILED")
    return report.ok


async def _audit_retention(settings: Settings, keep_months: int, apply: bool) -> None:
    from datetime import UTC, datetime  # noqa: PLC0415

    from authz_pdp.audit.partitions import retention  # noqa: PLC0415

    engine = create_engine(settings, owner=True)
    try:
        dropped = await retention(engine, today=datetime.now(UTC), keep_months=keep_months, apply=apply)
    finally:
        await engine.dispose()
    if not dropped:
        print(f"nothing older than {keep_months} months")
    for d in dropped:
        print(
            f"dropped {d.partition}: {d.rows} rows, {d.anchors} anchors"
            if apply
            else f"would drop {d.partition}"
        )


def _scratch_url(settings: Settings, database: str) -> str:
    from sqlalchemy.engine import make_url  # noqa: PLC0415

    if not database.replace("_", "").isalnum():
        raise SystemExit("--database must be letters, digits and underscores")
    return make_url(settings.owner_url()).set(database=database).render_as_string(hide_password=False)


async def _seed_synthetic(settings: Settings, database: str, rows: int, days: int, seed: int) -> None:
    from datetime import UTC, datetime  # noqa: PLC0415

    from alembic import command  # noqa: PLC0415
    from alembic.config import Config  # noqa: PLC0415
    from sqlalchemy import text  # noqa: PLC0415
    from sqlalchemy.ext.asyncio import create_async_engine  # noqa: PLC0415

    from authz_pdp.audit.synthetic import seed as seed_history  # noqa: PLC0415
    from authz_pdp.settings import Env  # noqa: PLC0415

    if settings.env is Env.PROD:
        raise SystemExit("seed-synthetic refuses to run with AUTHZ_ENV=prod")
    url = _scratch_url(settings, database)
    admin = create_async_engine(settings.owner_url(), isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        if not await conn.scalar(text("SELECT 1 FROM pg_database WHERE datname = :d"), {"d": database}):
            await conn.exec_driver_sql(f'CREATE DATABASE "{database}"')
    await admin.dispose()
    config = Config(str(settings.alembic_ini))
    config.set_main_option("sqlalchemy.url", url)
    config.attributes["configure_logging"] = False
    await asyncio.to_thread(command.upgrade, config, "head")
    engine = create_async_engine(url)
    try:
        started = datetime.now(UTC)
        loaded = await seed_history(
            engine,
            rows=rows,
            end=started.replace(minute=0, second=0, microsecond=0),
            days=days,
            seed_value=seed,
        )
        took = (datetime.now(UTC) - started).total_seconds()
    finally:
        await engine.dispose()
    span = f"{loaded.start:%Y-%m-%d %H:%M} to {loaded.end:%Y-%m-%d %H:%M} UTC"
    print(f"{loaded.rows} rows from {span} in {took:.0f} s")


async def _bench(settings: Settings, database: str, variants: list[str], out: Path) -> None:
    from datetime import UTC, datetime  # noqa: PLC0415

    from sqlalchemy import text  # noqa: PLC0415
    from sqlalchemy.ext.asyncio import create_async_engine  # noqa: PLC0415

    from authz_pdp.audit import bench  # noqa: PLC0415

    engine = create_async_engine(_scratch_url(settings, database))
    try:
        async with engine.connect() as conn:
            newest = await conn.scalar(text("SELECT max(decided_at) FROM decision_audit"))
        end = (newest or datetime.now(UTC)).replace(minute=0, second=0, microsecond=0) + bench.HOUR
        for variant in variants:
            await bench.set_indexes(engine, present=variant != "v1")
            print(f"## {variant}: sizes {await bench.sizes(engine)}")
            timings = await bench.measure(engine, variant=variant, end=end, out=out)
            print("| query | window | median ms | min ms |")
            print("|---|---|---|---|")
            for t in timings:
                median = "timeout (60 s)" if t.median_ms is None else t.median_ms
                fastest = "" if t.min_ms is None else t.min_ms
                print(f"| {t.query} | {t.window} | {median} | {fastest} |")
            print(f"insert rate: {await bench.insert_rate(engine)} rows/s")
    finally:
        await engine.dispose()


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


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="authz-pdp")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run the PDP with uvicorn")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument(
        "--workers",
        type=int,
        default=1,
        help="uvicorn processes; each has its own runtime, audit writer, breakers",
    )
    commands.add_parser("seed", help="validate and upsert the seed files (as the owner)")
    commands.add_parser(
        "db-user", help="create the runtime login of AUTHZ_DATABASE_URL in role authz_runtime (as the owner)"
    )
    audit = commands.add_parser("audit", help="audit log maintenance")
    audit_commands = audit.add_subparsers(dest="audit_command", required=True)
    audit_commands.add_parser(
        "verify", help="walk every writer's hash chain; exit 1 on a gap or a broken link"
    )
    keep = audit_commands.add_parser("retention", help="drop months older than the retention (as the owner)")
    keep.add_argument(
        "--keep-months", type=int, default=None, help="default AUTHZ_AUDIT_RETENTION_MONTHS (13)"
    )
    keep.add_argument("--apply", action="store_true", help="drop; without it, only list")
    syn = audit_commands.add_parser(
        "seed-synthetic", help="synthetic history in a scratch database (as the owner)"
    )
    syn.add_argument("--database", default="authz_bench")
    syn.add_argument("--rows", type=int, default=1_000_000)
    syn.add_argument("--days", type=int, default=92)
    syn.add_argument("--seed", type=int, default=42)
    bench = audit_commands.add_parser("bench", help="time the dashboard queries per variant, save the plans")
    bench.add_argument("--database", default="authz_bench")
    bench.add_argument("--variants", default="v1,v2", help="v1 primary keys only, v2 migration indexes")
    bench.add_argument("--out", type=Path, default=Path("bench-out"))
    policy_sim = commands.add_parser("policy-sim", help="replay or compare a release outside the PDP")
    sim_commands = policy_sim.add_subparsers(dest="sim_command", required=True)
    rep = sim_commands.add_parser("replay", help="replay audit history under a candidate release")
    rep.add_argument("--candidate", type=int, required=True)
    rep.add_argument("--baseline", type=int, default=None, help="default: the release of each record")
    rep.add_argument(
        "--from", dest="start", type=datetime.fromisoformat, required=True, help="ISO 8601 with zone"
    )
    rep.add_argument("--to", dest="end", type=datetime.fromisoformat, required=True, help="exclusive")
    rep.add_argument("--database", default=None, help="a scratch database such as authz_bench (as the owner)")
    rep.add_argument("--out", type=Path, default=None, help="write the summary and samples as JSON")
    cmp_ = sim_commands.add_parser("compare", help="compare on the hand-written policy scenarios")
    cmp_.add_argument("--candidate", type=int, required=True)
    cmp_.add_argument("--baseline", type=int, default=None, help="default: the active release")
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
    return parser


def _db_user(settings: Settings) -> None:
    from authz_pdp.adapters.postgres.roles import RoleError, ensure_runtime_login  # noqa: PLC0415

    runtime_url = settings.database_url.get_secret_value()
    try:
        user = asyncio.run(ensure_runtime_login(settings.owner_url(), runtime_url))
    except RoleError as exc:
        print(f"db-user failed: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"runtime login {user} is a member of authz_runtime")


def _policy_sim(settings: Settings, args: argparse.Namespace) -> None:
    from authz_pdp.policy_sim import cli as sim_cli  # noqa: PLC0415
    from authz_pdp.policy_sim.service import SimulationError  # noqa: PLC0415

    try:
        if args.sim_command == "replay":
            if args.start.tzinfo is None or args.end.tzinfo is None:
                raise SystemExit("--from and --to need a zone, such as 2026-11-01T00:00:00Z")
            url = (
                _scratch_url(settings, args.database)
                if args.database
                else settings.database_url.get_secret_value()
            )
            summary, samples = asyncio.run(
                sim_cli.replay(
                    url,
                    settings,
                    candidate=args.candidate,
                    baseline=args.baseline,
                    start=args.start,
                    end=args.end,
                )
            )
            if args.out is not None:
                args.out.write_text(
                    json.dumps({"summary": summary, "samples": samples}, indent=2), encoding="utf-8"
                )
        else:
            url = settings.database_url.get_secret_value()
            summary = asyncio.run(
                sim_cli.compare(url, settings, candidate=args.candidate, baseline=args.baseline)
            )
    except SimulationError as exc:
        print(f"policy-sim failed: {exc.code}: {exc}", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(summary, indent=2))


def main() -> None:
    """Entry point of the ``authz-pdp`` script."""
    args = _parser().parse_args()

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
    if args.command == "audit":
        if args.audit_command == "verify":
            sys.exit(0 if asyncio.run(_audit_verify(settings)) else 1)
        if args.audit_command == "seed-synthetic":
            asyncio.run(_seed_synthetic(settings, args.database, args.rows, args.days, args.seed))
            return
        if args.audit_command == "bench":
            asyncio.run(_bench(settings, args.database, args.variants.split(","), args.out))
            return
        months = args.keep_months or settings.audit_retention_months
        asyncio.run(_audit_retention(settings, months, args.apply))
        return
    if args.command == "db-user":
        _db_user(settings)
        return
    if args.command == "policy-sim":
        _policy_sim(settings, args)
        return

    _serve(settings, args)


def _serve(settings: Settings, args: argparse.Namespace) -> None:
    """``authz-pdp serve``: one process in this one, or N uvicorn workers built by the app factory."""
    from authz_pdp.main import create_app  # noqa: PLC0415

    # proxy_headers=False: uvicorn otherwise rewrites the client address from X-Forwarded-For sent by
    # 127.0.0.1 and ::1. The PDP does not use the client address today; a default that lets any local
    # process choose it is still a trap (Module 5, deviation 7).
    if args.workers == 1:
        uvicorn.run(
            create_app(settings), host=args.host, port=args.port, log_config=None, proxy_headers=False
        )
        return
    # Several processes need an import string: each worker builds its own app from the environment.
    uvicorn.run(
        "authz_pdp.main:app_from_environment",
        factory=True,
        workers=args.workers,
        host=args.host,
        port=args.port,
        log_config=None,
        proxy_headers=False,
    )
