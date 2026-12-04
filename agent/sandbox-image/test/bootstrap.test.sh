#!/usr/bin/env bash
# Docker test for bootstrap.sh's toolchain selection on the two-majors toolchain base: a repo pinned to
# a baked version resolves offline (--network none), one pinned to something older installs on demand,
# and an unsupported pin is recorded as a failure while bootstrap still exits 0.
#
#   bash agent/sandbox-image/test/bootstrap.test.sh [image]   # default ratifyr-sandbox:latest
#
# Needs docker; the on-demand cases need network (nodejs.org, python-build-standalone on GitHub).
# Each fixture is its own container (aidw-bs-<random>-<name>), removed on exit. bootstrap runs as the
# agent through the real launcher, as entrypoint.sh runs it. Exit status: the number of failed checks.
set -uo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: leave container paths alone

IMAGE=${1:-ratifyr-sandbox:latest}
PY=${PYTHON:-python3} # the host's Python for the checks (PYTHON="uv run --no-project python" where python3 is absent)
P=aidw-bs-$RANDOM$RANDOM
FAILS=0
NAMES=()
cleanup() { [[ ${#NAMES[@]} -gt 0 ]] && docker rm -f "${NAMES[@]}" >/dev/null 2>&1; }
trap cleanup EXIT

# The baked versions, read from the image: N and N-1 of Node (mise system installs) and .NET.
baked() { docker run --rm --network none --entrypoint bash "$IMAGE" -c "$1"; }
NODE_OLD=$(baked 'ls /usr/local/share/mise/installs/node | grep -E "^[0-9]+\.[0-9]+\.[0-9]+$" | sort -V | head -1')
SDK_OLD=$(baked 'dotnet --list-sdks | sort -V | head -1 | cut -d" " -f1')
echo "baked: node ${NODE_OLD} (N-1), .NET SDK ${SDK_OLD} (N-1)"

# fixture <name> <network: none|bridge> <setup snippet run as root in /workspace/repo>
fixture() {
  local c="$P-$1"
  NAMES+=("$c")
  docker run -d --name "$c" --network "$2" --entrypoint sleep "$IMAGE" infinity >/dev/null
  docker exec -u 0 "$c" bash -c "set -e; install -d -o vscode -g aidw -m 2775 /workspace/repo; cd /workspace/repo; $3; chown -R vscode:aidw /workspace/repo; chmod -R g+w /workspace/repo"
  docker exec "$c" sudo -n /opt/aidw/bin/run-as-agent run -- 'bash /usr/local/bin/ai-dev-workflow-bootstrap.sh /workspace/repo' >"/tmp/$c.log" 2>&1 \
    || { echo "FAIL - $1: bootstrap exited non-zero"; sed 's/^/       /' "/tmp/$c.log"; FAILS=$((FAILS + 1)); }
}

# check <description> <fixture> <command as the agent> <python expression over `out` and `report`>
check() {
  local c="$P-$2" out report
  # stdout only: under --network none sudo warns on stderr that it cannot resolve the container's
  # hostname (no DNS), which says nothing about the toolchain.
  out=$(docker exec "$c" sudo -n /opt/aidw/bin/run-as-agent run -- "$3" 2>/dev/null)
  report=$(docker exec "$c" cat /workspace/repo/agent-work/toolchain-bootstrap.json 2>/dev/null)
  if OUT="$out" REPORT="$report" $PY -c "
import json, os, sys
out, report = os.environ['OUT'].strip(), json.loads(os.environ['REPORT'] or '{}')
tools = report.get('tools', {})
sys.exit(0 if ($4) else 1)" 2>/dev/null; then
    echo "ok   - $1"
  else
    echo "FAIL - $1"
    printf 'command output: %s\nreport tools: %s\n' "$out" "$(printf %s "$report" | $PY -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("tools")))' 2>/dev/null)" | sed 's/^/       /'
    sed 's/^/       bootstrap: /' "/tmp/$c.log"
    FAILS=$((FAILS + 1))
  fi
}

# Offline: every pin is a baked version.
fixture nvmrc none "echo ${NODE_OLD%%.*} > .nvmrc"
check ".nvmrc N-1 resolves offline to the baked Node ${NODE_OLD}" nvmrc "node --version" \
  "out == 'v$NODE_OLD' and tools['mise']['installed']"
fixture engines none "printf '{\"name\":\"x\",\"engines\":{\"node\":\"^${NODE_OLD%%.*}\"}}' > package.json"
check "package.json engines.node ^${NODE_OLD%%.*} selects the baked Node offline" engines "node --version" \
  "out == 'v$NODE_OLD' and tools['node'] == {'requested': '^${NODE_OLD%%.*}', 'source': 'package.json engines', 'in_image': True, 'installed': True, 'error': ''}"
fixture engines-newest none "printf '{\"name\":\"x\",\"engines\":{\"node\":\">=18\"}}' > package.json"
check "engines.node satisfied by the newest baked Node changes nothing" engines-newest "node --version" \
  "out.startswith('v') and out != 'v$NODE_OLD' and tools['node']['in_image'] and tools['node']['installed']"
fixture globaljson none "printf '{\"sdk\":{\"version\":\"${SDK_OLD}\"}}' > global.json"
check "global.json N-1 (${SDK_OLD}) resolves offline to the baked SDK" globaljson "dotnet --version" \
  "out == '$SDK_OLD' and tools['dotnet']['in_image'] and tools['dotnet']['installed']"
fixture pyversion none "echo 3.14 > .python-version"
check ".python-version 3.14 is baked: found offline" pyversion "python3.14 --version" \
  "out.startswith('Python 3.14') and tools['python'] == {'requested': '3.14', 'source': '.python-version', 'in_image': True, 'installed': True, 'error': ''}"
fixture requires none "printf '[project]\nname = \"x\"\nrequires-python = \">=3.12\"\n' > pyproject.toml"
check "pyproject requires-python >=3.12 is satisfied offline" requires "true" \
  "tools['python']['in_image'] and tools['python']['installed'] and tools['python']['source'] == 'pyproject.toml'"

# On demand (network): N-2 pins.
fixture node-demand bridge "echo 22 > .nvmrc"
check ".nvmrc 22 (N-2) installs on demand" node-demand "node --version" \
  "out.startswith('v22.') and tools['mise']['installed']"
fixture py-demand bridge "echo 3.13 > .python-version"
check ".python-version 3.13 installs on demand into the session's uv dir" py-demand "python3.13 --version" \
  "out.startswith('Python 3.13') and tools['python']['installed'] and not tools['python']['in_image']"

# Unsupported pins: recorded with a reason, bootstrap still exits 0 (checked in fixture()).
fixture unsupported bridge "echo 99 > .nvmrc; echo 2.7 > .python-version"
check "unsupported pins fail clearly and bootstrap stays non-fatal" unsupported "true" \
  "not tools['mise']['installed'] and tools['mise']['error'] and not tools['python']['installed'] and tools['python']['error']"

echo "bootstrap.test.sh: $FAILS failed"
exit "$FAILS"
