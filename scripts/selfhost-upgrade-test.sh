#!/bin/sh
# Upgrade-path test for the self-host stack (design §L): install one release fresh, upgrade to the
# next with SELF_HOSTING.md's "stop agent -> up" procedure, then roll back to the first release's
# digests. Runs in a throwaway copy with its own compose project; removes it and its volumes at the end.
#
#   FROM_FRONTEND=ghcr.io/ratifyr/ratifyr-frontend:v0.1.0 FROM_AGENT=ghcr.io/ratifyr/ratifyr-agent:v0.1.0 \
#   TO_FRONTEND=ghcr.io/ratifyr/ratifyr-frontend:v0.2.0   TO_AGENT=ghcr.io/ratifyr/ratifyr-agent:v0.2.0 \
#   sh scripts/selfhost-upgrade-test.sh
#
# Local images (no registry) work too: set SKIP_PULL=1. Needs only Docker and curl on the host.
set -eu
: "${FROM_FRONTEND:?}" "${FROM_AGENT:?}" "${TO_FRONTEND:?}" "${TO_AGENT:?}"
port="${FRONTEND_PORT:-3910}"
src="$(cd "$(dirname "$0")/.." && pwd)"
dir="$(mktemp -d)"
project="ratifyr-upgrade-test-$$"
dc() { (cd "$dir" && docker compose -p "$project" "$@"); }
cleanup() { dc down -v --remove-orphans >/dev/null 2>&1 || true; rm -rf "$dir"; }
trap cleanup EXIT

mkdir -p "$dir/scripts"
cp "$src/docker-compose.yml" "$src/telemetry-optouts.env" "$src/.env.selfhost.example" "$dir/"
cp "$src/scripts/selfhost-init.sh" "$dir/scripts/"

set_env() { # KEY VALUE: replace the line in .env (values here never contain |)
  sed "s|^$1=.*|$1=$2|" "$dir/.env" > "$dir/.env.new" && mv "$dir/.env.new" "$dir/.env"
}
use_images() {
  set_env AIDW_FRONTEND_IMAGE "$1"
  set_env AIDW_AGENT_IMAGE "$2"
  [ "${SKIP_PULL:-}" = 1 ] || dc pull --quiet
}
wait_ready() { # the agent reached the database, and the frontend answers from the host
  i=0
  # The agent image has no curl (chiselled base): its own Python asks /healthz.
  until dc exec -T agent /app/.venv/bin/python -c "import sys, urllib.request; sys.stdout.write(urllib.request.urlopen('http://127.0.0.1:8123/healthz').read().decode())" 2>/dev/null |
          grep -q '"database":"ready"' &&
        curl -fsS "http://127.0.0.1:$port/api/auth/providers" >/dev/null; do # shell redirect: curl -o /dev/null fails under Git Bash's MSYS_NO_PATHCONV
    i=$((i + 1))
    [ "$i" -lt 90 ] || { dc ps; dc logs --tail 50; echo "FAIL: stack not ready ($1)" >&2; exit 1; }
    sleep 2
  done
  echo "ok: ready ($1)"
}
migrations() {
  dc exec -T mssql sh -c '/opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -C -b -h -1 -W \
    -Q "SET NOCOUNT ON; SELECT COUNT(*) FROM ratifyr.dbo.schema_migrations"' | tr -d '\r '
}
digest() { docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' "$1"; }

# 1. Fresh install at FROM.
sed -e "s|^AIDW_FRONTEND_IMAGE=.*|AIDW_FRONTEND_IMAGE=$FROM_FRONTEND|" -e "s|^AIDW_AGENT_IMAGE=.*|AIDW_AGENT_IMAGE=$FROM_AGENT|" \
  "$src/.env.selfhost.example" > "$dir/.env.selfhost.example"
[ "${SKIP_PULL:-}" = 1 ] || docker pull --quiet "$FROM_AGENT" >/dev/null
sh "$dir/scripts/selfhost-init.sh" >/dev/null
set_env AUTH_GITHUB_ID upgrade-test-client-id
set_env AUTH_GITHUB_SECRET upgrade-test-client-secret
set_env ACCEPT_EULA Y
set_env FRONTEND_PORT "$port"
use_images "$FROM_FRONTEND" "$FROM_AGENT"
dc up -d
wait_ready "fresh install at $FROM_AGENT"
before=$(migrations)
from_frontend=$(digest "$FROM_FRONTEND")
from_agent=$(digest "$FROM_AGENT")
echo "ok: $before migration(s) at $FROM_AGENT"

# 2. Upgrade to TO: check neither image is revoked (SELF_HOSTING.md's upgrade step), stop the agent so
#    migrate applies everything, then start the new release.
use_images "$TO_FRONTEND" "$TO_AGENT"
[ "${SKIP_PULL:-}" = 1 ] || sh "$src/scripts/check-revoked.sh" "$TO_FRONTEND" "$TO_AGENT"
dc stop agent
dc up -d
wait_ready "upgraded to $TO_AGENT"
after=$(migrations)
[ "$after" -ge "$before" ] || { echo "FAIL: migrations went from $before to $after" >&2; exit 1; }
dc logs migrate | grep -q "an agent is running" && { echo "FAIL: migrate ran beside a live agent" >&2; exit 1; }
echo "ok: $after migration(s) at $TO_AGENT"

# 3. Roll back to FROM's digests (pinned by digest, as SELF_HOSTING.md says).
SKIP_PULL=1 use_images "$from_frontend" "$from_agent"
dc up -d
wait_ready "rolled back to $from_agent"
echo "PASS: install -> upgrade -> rollback"
