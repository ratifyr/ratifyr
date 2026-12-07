#!/usr/bin/env bash
# The sandbox image's L0 + L1 selftests (design §U), against a built image: ZAP (no network), fake
# IdP, Playwright wrapper, the agent-user boundary in every run-as-agent mode, the turn watchdog's
# scope, and the bootstrap runtime-selection fixtures. release.yml runs it on every release candidate;
# ci.yml's images job runs the same steps on sandbox changes.
# Usage: scripts/sandbox-selftests.sh <image-ref>      (from the repository root)
set -euo pipefail
export MSYS_NO_PATHCONV=1
image="$1"
cd "$(dirname "$0")/.."
src="$PWD"
fail=0
run() { echo "== $1"; shift; "$@" || { echo "::error::sandbox selftest failed: $*"; fail=1; }; }

run "ZAP selftest (no network)" docker run --rm --user vscode --network none \
  -v "$src/agent/sandbox-image/zap/selftest:/selftest:ro" --entrypoint sh "$image" /selftest/run.sh
run "fake IdP selftest" docker run --rm \
  -v "$src/agent/sandbox-image/fakeidp/server.js:/opt/aidw/fakeidp/server.js:ro" \
  -v "$src/agent/sandbox-image/fakeidp/selftest:/selftest:ro" \
  -v "$src/agent/src/fake_idp.py:/selftest-src/fake_idp.py:ro" \
  -v "$src/agent/src/probe_schema.py:/selftest-src/probe_schema.py:ro" \
  --entrypoint sh "$image" /selftest/run.sh
run "Playwright wrapper selftest" docker run --rm \
  -v "$src/agent/sandbox-image/fakeidp/selftest:/selftest:ro" \
  -v "$src/agent/src/fake_idp.py:/selftest-src/fake_idp.py:ro" \
  -v "$src/agent/src/probe_schema.py:/selftest-src/probe_schema.py:ro" \
  -v "$src/agent/sandbox-image/playwright:/opt/aidw/playwright:ro" \
  --entrypoint sh "$image" /opt/aidw/playwright/selftest/run.sh
run "agent-user boundary (run-as-agent modes)" bash agent/sandbox-image/test/run-as-agent.test.sh "$image"
run "turn watchdog scope" bash agent/sandbox-image/test/watchdog-scope.test.sh "$image"
run "bootstrap runtime selection" bash agent/sandbox-image/test/bootstrap.test.sh "$image"
exit $fail
