"""Command line: ``authz-pdp serve | seed | openapi | policy-schema | fixtures``."""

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
    engine = create_engine(settings)
    try:
        await load_seed(engine, settings.seed_dir)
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


def main() -> None:
    """Entry point of the ``authz-pdp`` script."""
    parser = argparse.ArgumentParser(prog="authz-pdp")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run the PDP with uvicorn")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    commands.add_parser("seed", help="validate and upsert the seed files")
    export = commands.add_parser("openapi", help="write the OpenAPI document")
    export.add_argument("--out", type=Path, default=Path("docs/api/openapi.json"))
    schema = commands.add_parser("policy-schema", help="write the JSON Schema of the policy language")
    schema.add_argument("--out", type=Path, default=Path("docs/api/policy.schema.json"))
    fixtures = commands.add_parser(
        "fixtures", help="fill the attributes of tests/fixtures/policy-scenarios.json"
    )
    fixtures.add_argument("--write", action="store_true", required=True, help="rewrite the file in place")
    args = parser.parse_args()

    if args.command == "openapi":
        export_openapi(args.out)
        return
    if args.command == "policy-schema":
        export_policy_schema(args.out)
        return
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
    from authz_pdp.main import create_app  # noqa: PLC0415

    uvicorn.run(create_app(settings), host=args.host, port=args.port, log_config=None)
