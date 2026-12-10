#!/usr/bin/env bash
# One load run from a clean state (Module 9, plan E1 and E2): the PDP in Docker (compose.load.yml), the
# generator on the host. Empties Redis database 3 (risk state, caches), recreates the PDP container, waits
# for /health/live to answer the PDP JSON before any key is sent, logs the users in, runs Locust headless
# (ramp-up of 15 s, statistics reset after it), samples the PDP CPU, prints outcomes and the table.
#
# Usage: load-tests/run.sh NAME WORKERS PROFILE [RATE=0] [USERS=50] [SECONDS=60]
#   RATE: requests per second for all users together (0: no pacing, saturation).
#   Tuning knobs through the environment: LOAD_DB_POOL_SIZE, LOAD_LOG_LEVEL.
# Secrets stay in .env; the runtime role's password, if .env has none, is generated for this run only.
set -uo pipefail
name="$1" workers="$2" profile="$3" rate="${4:-0}" users="${5:-50}" seconds="${6:-60}"
port=8090
cd "$(dirname "$0")/.."
mkdir -p load-out
compose=(docker compose -f docker-compose.yml -f load-tests/compose.load.yml --profile apps)
if ! grep -qE '^AUTHZ_APP_DB_PASSWORD=.+' .env; then
  AUTHZ_APP_DB_PASSWORD="$(uv run python -c 'import secrets; print(secrets.token_urlsafe(24))')"
  export AUTHZ_APP_DB_PASSWORD
fi
export LOAD_WORKERS="$workers"
"${compose[@]}" stop demo pdp >/dev/null 2>&1
docker compose exec -T redis sh -c 'redis-cli -a "$REDIS_PASSWORD" --no-auth-warning -n 3 flushdb' >/dev/null
if ! "${compose[@]}" up -d --wait --force-recreate --no-deps pdp >/dev/null 2>&1; then
  "${compose[@]}" logs --tail 20 pdp >&2
  exit 2
fi
live="$(curl -s -m 2 "http://127.0.0.1:$port/health/live" || true)"
if [ "$live" != '{"status":"UP"}' ]; then
  echo "PDP did not answer /health/live: $live" >&2
  exit 2
fi
LOAD_USERS="${LOAD_USERS:-2000}"
export LOAD_USERS
uv run python load-tests/login.py "http://127.0.0.1:$port" "$LOAD_USERS" || exit 2
: >"load-out/$name.cpu"
(
  sleep 20
  while true; do
    docker stats --no-stream --format '{{.CPUPerc}}' adaptive-authz-pdp-1 >>"load-out/$name.cpu" 2>/dev/null
    sleep 4
  done
) &
sampler=$!
spawn=$(((users + 14) / 15))
LOAD_PROFILE="$profile" LOAD_RATE="$rate" uv run locust -f load-tests/locustfile.py --headless -u "$users" \
  -r "$spawn" -t "$((seconds + 15))s" --reset-stats --host "http://127.0.0.1:$port" --csv "load-out/$name" \
  --only-summary 2>&1 | grep -E "^outcomes|^generator CPU|Traceback|RuntimeError"
kill "$sampler" 2>/dev/null
wait "$sampler" 2>/dev/null
uv run python -c "
import statistics, sys
values = [float(v.strip().rstrip('%')) for v in open(sys.argv[1]) if v.strip()]
if values:
    print(f'PDP container CPU (one core = 100 %): mean {statistics.mean(values):.0f} %, max {max(values):.0f} %')
" "load-out/$name.cpu"
# The server-side view (admin credentials from .env, never printed); one worker's registry per scrape.
admin_user="$(grep -E '^AUTHZ_ADMIN_USER=' .env | cut -d= -f2-)"
admin_password="$(grep -E '^AUTHZ_ADMIN_PASSWORD=' .env | cut -d= -f2-)"
curl -s -m 10 -u "$admin_user:$admin_password" "http://127.0.0.1:$port/metrics" >"load-out/$name.metrics"
uv run python load-tests/metrics_summary.py "load-out/$name.metrics"
uv run python load-tests/check.py "load-out/$name"
