#!/bin/sh
# Upgrade-path test for the self-host stack (design §L). Runs in a throwaway copy with its own compose
# project and removes it and its volumes at the end. Needs only Docker and curl on the host.
#
# Across the move from SQL Server (SELF_HOSTING.md, "From a SQL Server release"; spec E4, E10): FROM is the
# last SQL Server release's images AND its compose files, from a checkout or `git archive` export of that
# release (FROM_SRC: its docker-compose.yml, telemetry-optouts.env, .env.selfhost.example and
# scripts/selfhost-init.sh). It installs FROM and stores a session, the org credential, a sealed repo secret
# and a setting; stops it; starts this checkout's compose with the old .env (the agent must report
# "needs-move"); runs selfhost-init and starts the stack before the move (still "needs-move", nothing written);
# runs the move, which must leave every SQL Server table as it was; starts the new stack and reads everything back;
# then rolls back to FROM's compose file and digests and reads it there.
#
#   FROM_SRC=/path/to/last-sql-server-release \
#   FROM_FRONTEND=ghcr.io/ratifyr/ratifyr-frontend:<that tag> FROM_AGENT=ghcr.io/ratifyr/ratifyr-agent:<that tag> \
#   TO_FRONTEND=ghcr.io/ratifyr/ratifyr-frontend:<new tag>    TO_AGENT=ghcr.io/ratifyr/ratifyr-agent:<new tag> \
#   sh scripts/selfhost-upgrade-test.sh
#
# Without FROM_SRC, both releases use this checkout's compose (PostgreSQL to PostgreSQL): install FROM fresh,
# upgrade to TO with SELF_HOSTING.md's "stop agent -> up", roll back to FROM's digests.
# Local images (no registry) work too: set SKIP_PULL=1.
set -eu
: "${FROM_FRONTEND:?}" "${FROM_AGENT:?}" "${TO_FRONTEND:?}" "${TO_AGENT:?}"
port="${FRONTEND_PORT:-3910}"
src="$(cd "$(dirname "$0")/.." && pwd)"
from_src="${FROM_SRC:-$src}"
dir="$(mktemp -d)"
project="ratifyr-upgrade-test-$$"
dc() { (cd "$dir" && docker compose -p "$project" "$@"); }
cleanup() {
  dc --profile move down -v --remove-orphans >/dev/null 2>&1 || true
  # A volume only the other release's compose file names survives `down -v`: remove the project's by label.
  docker volume ls -q --filter "label=com.docker.compose.project=$project" | while read -r v; do docker volume rm "$v" >/dev/null; done
  rm -rf "$dir"
}
trap cleanup EXIT

use_compose() { # SRC: that release's compose files (and its selfhost-init) into the test directory
  mkdir -p "$dir/scripts"
  cp "$1/docker-compose.yml" "$1/telemetry-optouts.env" "$dir/"
  cp "$1/scripts/selfhost-init.sh" "$dir/scripts/"
  sed -e "s|^AIDW_FRONTEND_IMAGE=.*|AIDW_FRONTEND_IMAGE=$FROM_FRONTEND|" -e "s|^AIDW_AGENT_IMAGE=.*|AIDW_AGENT_IMAGE=$FROM_AGENT|" \
    "$1/.env.selfhost.example" > "$dir/.env.selfhost.example"
}
set_env() { # KEY VALUE: replace the line in .env (values here never contain |)
  sed "s|^$1=.*|$1=$2|" "$dir/.env" > "$dir/.env.new" && mv "$dir/.env.new" "$dir/.env"
}
use_images() {
  set_env AIDW_FRONTEND_IMAGE "$1"
  set_env AIDW_AGENT_IMAGE "$2"
  [ "${SKIP_PULL:-}" = 1 ] || dc pull --quiet
}
# The agent image has no curl (chiselled base): its own Python asks it. `py` runs stdin there, its stderr
# (the driver's exit noise included) shown only when it fails.
py() { dc exec -T agent /app/.venv/bin/python - 2>"$dir/py.err" || { cat "$dir/py.err" >&2; return 1; }; }
health() {
  dc exec -T agent /app/.venv/bin/python -c "import sys, urllib.request; sys.stdout.write(urllib.request.urlopen('http://127.0.0.1:8123/healthz').read().decode())" 2>/dev/null
}
wait_for() { # DATABASE-STATE LABEL: the agent's /healthz reports it, and the frontend answers from the host
  i=0
  until health | grep -q "\"database\":\"$1\"" &&
        curl -fsS "http://127.0.0.1:$port/api/auth/providers" >/dev/null; do # shell redirect: curl -o /dev/null fails under Git Bash's MSYS_NO_PATHCONV
    i=$((i + 1))
    [ "$i" -lt 90 ] || { dc ps; dc logs --tail 50; echo "FAIL: stack not $1 ($2)" >&2; exit 1; }
    sleep 2
  done
  echo "ok: $1 ($2)"
}
digest() { docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' "$1"; }
pg_migrations() {
  dc exec -T postgres psql -U postgres -d ratifyr -tAc "SELECT COUNT(*) FROM dbo.schema_migrations"
}
# Every SQL Server table's row count and content checksum: the move and the rollback leave them unchanged.
mssql_fingerprint() {
  dc exec -T mssql sh -c '/opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -C -b -h -1 -W -d ratifyr \
    -i /dev/stdin' <<'SQL' | tr -d '\r '
SET NOCOUNT ON;
DECLARE @q nvarchar(max);
SELECT @q = STRING_AGG(CAST(N'SELECT N''' + name + N'='' + CAST(COUNT_BIG(*) AS nvarchar(20)) + N'':'' + '
    + N'CAST(ISNULL(CHECKSUM_AGG(BINARY_CHECKSUM(*)), 0) AS nvarchar(20)) FROM dbo.' + QUOTENAME(name) AS nvarchar(max)),
    N' UNION ALL ') WITHIN GROUP (ORDER BY name) FROM sys.tables;
EXEC (@q);
SQL
}
# The data the FROM release stores and every later stack must read back (store APIs inside the agent).
SEED_PY='
import asyncio, uuid
from src import config_secrets, org_settings, repo_test_config, secret_store, session_store
SID, OWNER, REPO, BY = str(uuid.uuid5(uuid.NAMESPACE_URL, "ratifyr-upgrade-test")), "Upgrade-Test", "Cross-Engine", "upgrade-test"
'
seed() {
  printf '%s\n' "$SEED_PY" '
async def main():
    await session_store.create_session(SID, owner=OWNER, repo=REPO, user_login="OctoCat", source_branch="main",
                                       work_branch="ai-dev-workflow/" + SID, title="upgrade test", provider="claude",
                                       code_gen_mode="mission_critical")
    name = await secret_store.set_org_credential("upgrade-test-org-credential", set_by=BY)
    await org_settings.set_org_settings("claude", name, BY)
    await config_secrets.set_secret(OWNER, REPO, "API_TOKEN", "upgrade-test-sealed-value", set_by=BY)
    await repo_test_config.set_config(OWNER, REPO, [{"key": "FEATURE_FLAG", "value": "on"}], BY)
asyncio.run(main())
print("seeded")' | py
}
read_back() { # LABEL: the seeded rows, the org credential and the sealed secret as this stack's agent reads them
  printf '%s\n' "$SEED_PY" '
async def main():
    session = await session_store.get_session(SID)
    assert session and session["title"] == "upgrade test" and session["owner"] == OWNER, f"session: {session}"
    settings = await org_settings.get_org_settings()
    assert settings and settings.provider == "claude", f"org settings: {settings}"
    opened = await secret_store.get_org_credential(settings.credential_secret_name) == "upgrade-test-org-credential"
    assert opened, "the org credential does not open"
    secrets = await config_secrets.load_secrets(OWNER.lower(), REPO.lower(), thread_id=str(uuid.uuid4()))
    assert secrets.get("API_TOKEN") == "upgrade-test-sealed-value", f"repo secrets: {sorted(secrets)}"
    config = [(e["key"], e["value"]) for e in await repo_test_config.get_config(OWNER, REPO)]
    assert config == [("FEATURE_FLAG", "on")], f"config: {config}"
asyncio.run(main())
print("read back")' | py >/dev/null || { echo "FAIL: the seeded data does not read back ($1)" >&2; exit 1; }
  echo "ok: session, org credential, sealed secret and settings read back ($1)"
}

# 1. Fresh install at FROM, with its own compose files.
use_compose "$from_src"
[ "${SKIP_PULL:-}" = 1 ] || docker pull --quiet "$FROM_AGENT" >/dev/null
sh "$dir/scripts/selfhost-init.sh" >/dev/null
set_env AUTH_GITHUB_ID upgrade-test-client-id
set_env AUTH_GITHUB_SECRET upgrade-test-client-secret
grep -q '^ACCEPT_EULA=' "$dir/.env" && set_env ACCEPT_EULA Y
set_env FRONTEND_PORT "$port"
use_images "$FROM_FRONTEND" "$FROM_AGENT"
dc up -d
wait_for ready "fresh install at $FROM_AGENT"
from_frontend=$(digest "$FROM_FRONTEND")
from_agent=$(digest "$FROM_AGENT")

if [ -z "${FROM_SRC:-}" ]; then
  # 2. Upgrade to TO: check neither image is revoked (SELF_HOSTING.md's upgrade step), stop the agent so
  #    migrate applies everything, then start the new release.
  before=$(pg_migrations)
  use_images "$TO_FRONTEND" "$TO_AGENT"
  [ "${SKIP_PULL:-}" = 1 ] || sh "$src/scripts/check-revoked.sh" "$TO_FRONTEND" "$TO_AGENT"
  dc stop agent
  dc up -d
  wait_for ready "upgraded to $TO_AGENT"
  after=$(pg_migrations)
  [ "$after" -ge "$before" ] || { echo "FAIL: migrations went from $before to $after" >&2; exit 1; }
  dc logs migrate | grep -q "an agent is running" && { echo "FAIL: migrate ran beside a live agent" >&2; exit 1; }
  echo "ok: $after migration(s) at $TO_AGENT"
  # 3. Roll back to FROM's digests (pinned by digest, as SELF_HOSTING.md says).
  SKIP_PULL=1 use_images "$from_frontend" "$from_agent"
  dc up -d
  wait_for ready "rolled back to $from_agent"
  echo "PASS: install -> upgrade -> rollback"
  exit 0
fi

seed
read_back "$FROM_AGENT on SQL Server"
fingerprint=$(mssql_fingerprint)
echo "ok: SQL Server fingerprint taken ($(echo "$fingerprint" | wc -l | tr -d ' ') tables)"

# 2. Stop it (SELF_HOSTING.md: `docker compose down`, never -v). Keep FROM's compose files for the rollback.
dc down
mkdir -p "$dir/from" && cp -R "$dir/docker-compose.yml" "$dir/telemetry-optouts.env" "$dir/scripts" "$dir/from/"

# 3. This checkout's compose with the old .env: the agent stays up and says the data must move first.
use_compose "$src"
use_images "$TO_FRONTEND" "$TO_AGENT"
[ "${SKIP_PULL:-}" = 1 ] || sh "$src/scripts/check-revoked.sh" "$TO_FRONTEND" "$TO_AGENT"
dc up -d
wait_for needs-move "$TO_AGENT with the old .env"
printf '%s\n' 'import urllib.error, urllib.request' '
try:
    urllib.request.urlopen("http://127.0.0.1:8123/sessions")
    raise SystemExit("a route answered before the move")
except urllib.error.HTTPError as exc:
    assert exc.code == 503 and "--profile move" in exc.read().decode(), exc.code' | py ||
  { echo "FAIL: /sessions did not answer 503 with the move steps" >&2; exit 1; }
echo "ok: /sessions answers 503 with the move steps"

# 4. selfhost-init adds the PostgreSQL passwords. Starting the stack now, before the move (the likeliest mistake,
#    which selfhost-init warns about), changes nothing: the agent reaches PostgreSQL, finds no moved row, stays in
#    needs-move and writes nothing, so the move below still finds an empty database.
sh "$dir/scripts/selfhost-init.sh"
dc up -d
wait_for needs-move "$TO_AGENT with the PostgreSQL passwords, before the move"
# 5. The move copies the data across; the waiting agent starts once it is there (step 6).
dc --profile move run --rm move | tee "$dir/move.log"
grep -q '^moved ' "$dir/move.log" || { echo "FAIL: the move did not report its counts" >&2; exit 1; }
[ "$(mssql_fingerprint)" = "$fingerprint" ] || { echo "FAIL: the move changed the SQL Server data" >&2; exit 1; }
echo "ok: the move left the SQL Server data unchanged"
dc --profile move stop mssql

# 6. The new stack on PostgreSQL reads everything back, and takes new data. The agent started in step 4 is not
#    recreated (its settings did not change): it starts by itself once it reads the moved rows.
dc up -d
wait_for ready "$TO_AGENT on PostgreSQL"
read_back "$TO_AGENT on PostgreSQL"
printf '%s\n' 'import asyncio, uuid' 'from src import session_store' '
sid = str(uuid.uuid4())
asyncio.run(session_store.create_session(sid, owner="Upgrade-Test", repo="Cross-Engine", user_login="OctoCat",
            source_branch="main", work_branch="ai-dev-workflow/" + sid, title="after the move"))
assert asyncio.run(session_store.get_session(sid))["title"] == "after the move"' | py ||
  { echo "FAIL: no new session on PostgreSQL" >&2; exit 1; }
echo "ok: a new session on PostgreSQL"

# 7. Roll back: FROM's compose file and digests. The move never wrote SQL Server (E10).
dc --profile move down
cp -R "$dir/from/docker-compose.yml" "$dir/from/telemetry-optouts.env" "$dir/"
cp "$dir/from/scripts/selfhost-init.sh" "$dir/scripts/"
SKIP_PULL=1 use_images "$from_frontend" "$from_agent"
dc up -d
wait_for ready "rolled back to $from_agent"
read_back "rolled back to $from_agent"
echo "PASS: SQL Server install -> needs-move -> move -> PostgreSQL -> rollback"
