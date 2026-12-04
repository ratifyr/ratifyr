#!/bin/sh
# Writes .env for the self-host compose stack (SELF_HOSTING.md): a copy of .env.selfhost.example with
# the random secrets and the Docker socket's group filled in. Runs on the host, before
# `docker compose up`, because compose reads .env on the host. Refuses to overwrite an existing .env:
# its secrets seal data in the database and cannot be regenerated.
#
#   sh scripts/selfhost-init.sh
#   AIDW_AGENT_IMAGE=ratifyr-agent:local AIDW_FRONTEND_IMAGE=ratifyr-frontend:local sh scripts/selfhost-init.sh
# The second form (images you built yourself, SELF_HOSTING.md "Build the images yourself") writes those
# image names into .env and asks that agent image for the socket's group; AIDW_SANDBOX_IMAGE likewise.
set -eu
export MSYS_NO_PATHCONV=1 # Git Bash on Windows would rewrite /var/run/docker.sock; ignored elsewhere
cd "$(dirname "$0")/.."

if [ -e .env ]; then
  echo "selfhost-init: .env already exists; refusing to overwrite it (its secrets seal data already stored)." >&2
  exit 1
fi

rand() { head -c "$1" /dev/urandom | base64 | tr -d '\n'; }
# SQL Server wants three of upper, lower, digit, symbol: the suffix guarantees all four.
sql_password() { printf '%s-Aa1' "$(rand 24 | tr -d '+/=')"; }

# The socket's group as the daemon presents it inside a container (on Docker Desktop it differs from
# the host's view), asked of the agent image itself, which needs pulling for `up` anyway.
image=${AIDW_AGENT_IMAGE:-$(sed -n 's/^AIDW_AGENT_IMAGE=//p' .env.selfhost.example | tr -d '\r')}
# The agent image is chiselled (no coreutils `stat`): its own Python reads the group.
if ! gid=$(docker run --rm --entrypoint /app/.venv/bin/python -v /var/run/docker.sock:/var/run/docker.sock "$image" \
    -c 'import os; print(os.stat("/var/run/docker.sock").st_gid)'); then
  echo "selfhost-init: could not ask Docker for the socket's group (is Docker running, and can it pull $image?)." >&2
  exit 1
fi

umask 077
tmp=".env.init.$$"
trap 'rm -f "$tmp"' EXIT
sed -e "s|^AUTH_SECRET=\$|AUTH_SECRET=$(rand 32)|" \
    -e "s|^AIDW_AGENT_SHARED_SECRET=\$|AIDW_AGENT_SHARED_SECRET=$(rand 32)|" \
    -e "s|^AIDW_CONFIG_SECRET_KEY=\$|AIDW_CONFIG_SECRET_KEY=$(rand 32 | tr '+/' '-_')|" \
    -e "s|^MSSQL_SA_PASSWORD=\$|MSSQL_SA_PASSWORD=$(sql_password)|" \
    -e "s|^AIDW_SQL_PASSWORD=\$|AIDW_SQL_PASSWORD=$(sql_password)|" \
    -e "s|^DOCKER_GID=\$|DOCKER_GID=$gid|" \
    -e "s|^AIDW_AGENT_IMAGE=.*|AIDW_AGENT_IMAGE=$image|" \
    ${AIDW_FRONTEND_IMAGE:+-e "s|^AIDW_FRONTEND_IMAGE=.*|AIDW_FRONTEND_IMAGE=$AIDW_FRONTEND_IMAGE|"} \
    ${AIDW_SANDBOX_IMAGE:+-e "s|^AIDW_SANDBOX_IMAGE=.*|AIDW_SANDBOX_IMAGE=$AIDW_SANDBOX_IMAGE|"} \
    .env.selfhost.example | tr -d '\r' > "$tmp"
# noclobber: an .env created meanwhile is never overwritten.
(set -C; cat "$tmp" > .env)

cat <<'EOF'
selfhost-init: wrote .env (mode 600). Before `docker compose up -d`, edit .env and set:
  AUTH_GITHUB_ID, AUTH_GITHUB_SECRET   your GitHub App (SELF_HOSTING.md, "Register a GitHub App")
  AIDW_ADMIN_GITHUB_LOGINS             your own id:<number>
  ACCEPT_EULA=Y                        after reading the SQL Server EULA
  AIDW_ALLOWED_GITHUB_ORGS / _LOGINS   unless anyone with a GitHub account may sign in
Back up .env with the database: AIDW_CONFIG_SECRET_KEY opens every secret stored there.
EOF
