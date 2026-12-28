#!/usr/bin/env bash
# The Stop and PreToolUse hooks' node tests (agent/sandbox-image/hooks/*.test.mjs), run where the hooks run: as
# `agent`, beside the image's own /opt/aidw-hooks (the hooks, their python helpers, lib/ and schemas/ as the
# Dockerfile installs them), with the quick checks' bandit and lint tree mounted read-only from the scan image at
# /opt/ratifyr/codescan, as scan_box.quick_tools_args mounts them for a session. A skipped test fails here too:
# every tool a test needs is in this setup, so a skip means one went missing.
#
#   bash agent/sandbox-image/test/hooks.test.sh [image] [scan-image]
#     # defaults: ratifyr-sandbox:latest, ghcr.io/ratifyr/codescan@<.github/codescan.digest>
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: leave container paths alone

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
IMAGE=${1:-ratifyr-sandbox:latest}
SCAN_IMAGE=${2:-ghcr.io/ratifyr/codescan@$(tr -d '[:space:]' < "$ROOT/.github/codescan.digest")}
HOOKS="$ROOT/agent/sandbox-image/hooks"
if command -v cygpath >/dev/null; then HOOKS=$(cygpath -m "$HOOKS"); fi

volume="ratifyr-hook-tests-$$"
trap 'docker volume rm -f "$volume" >/dev/null' EXIT
# The same copy as scan_box._QUICK_FILL, into a throwaway volume.
docker run --rm --user 0 -v "$volume:/v" --entrypoint /bin/sh "$SCAN_IMAGE" -c \
  'set -eu; cp -a /opt/ratifyr/codescan/bandit /opt/ratifyr/codescan/lint /v/; chmod -R a+rX,go-w /v'

mounts=(-v "$volume:/opt/ratifyr/codescan:ro" -v "$HOOKS/fixtures:/opt/aidw-hooks/fixtures:ro")
for test in "$ROOT"/agent/sandbox-image/hooks/*.test.mjs; do
  name=$(basename "$test")
  mounts+=(-v "$HOOKS/$name:/opt/aidw-hooks/$name:ro")
done

out=$(docker run --rm --network none --user agent "${mounts[@]}" --workdir /tmp --entrypoint sh "$IMAGE" -c \
  'node --test --test-reporter=tap /opt/aidw-hooks/*.test.mjs' 2>&1) && status=0 || status=$?
printf '%s\n' "$out" | grep -E '^# (tests|pass|fail|skipped|cancelled|todo) ' || true
if [ "$status" -ne 0 ]; then
  printf '%s\n' "$out" | grep -E '^ *not ok|^ *(error|expected|actual):' | head -60
  echo "hook tests failed (node exit $status)"
  exit 1
fi
skipped=$(printf '%s\n' "$out" | sed -n 's/^# skipped \([0-9]*\)$/\1/p')
if [ "${skipped:-x}" != 0 ]; then
  printf '%s\n' "$out" | grep -E '# SKIP' | head -20
  echo "hook tests: ${skipped:-an unknown number of} skipped; every test's tools are mounted here, so none may skip"
  exit 1
fi
