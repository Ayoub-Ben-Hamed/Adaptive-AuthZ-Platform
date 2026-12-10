#!/usr/bin/env bash
# Run the PDP for a load test (Module 9, plan E2): the scratch database authz_load, Redis database 3 (not the
# development state), rate limits out of the way. AUTHZ_LOG_LEVEL may be overridden (a tuning variable).
# Usage: load-tests/serve.sh WORKERS [PORT]   (secrets stay in .env; nothing is printed)
set -euo pipefail
workers="${1:-1}"
port="${2:-8095}"
cd "$(dirname "$0")/.."
db_url="$(grep -E '^AUTHZ_DATABASE_URL=' .env | cut -d= -f2-)"
redis_url="$(grep -E '^AUTHZ_REDIS_URL=' .env | cut -d= -f2-)"
export AUTHZ_DATABASE_URL="${db_url%/*}/authz_load"
export AUTHZ_REDIS_URL="${redis_url%/*}/3"
export AUTHZ_RATE_LIMIT_PER_MINUTE=10000000
export AUTHZ_EVENT_RATE_LIMIT_PER_MINUTE=10000000
export AUTHZ_LOG_LEVEL="${AUTHZ_LOG_LEVEL:-INFO}"
exec uv run authz-pdp serve --host 127.0.0.1 --port "$port" --workers "$workers"
