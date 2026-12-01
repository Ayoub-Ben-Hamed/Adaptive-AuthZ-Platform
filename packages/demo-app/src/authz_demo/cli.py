"""``authz-demo serve``: run the demo app with uvicorn."""

import argparse

import uvicorn

from authz_demo.main import create_app
from authz_demo.settings import load_settings


def main() -> None:
    """Parse arguments and serve."""
    parser = argparse.ArgumentParser(prog="authz-demo")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run the demo app")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()
    if args.command == "serve":
        # proxy_headers=False: uvicorn otherwise rewrites the client address from X-Forwarded-For sent by
        # 127.0.0.1 and ::1, so any local process could choose its IP. Proxies are configured in the app.
        uvicorn.run(
            create_app(load_settings()), host=args.host, port=args.port, log_config=None, proxy_headers=False
        )
