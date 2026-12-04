#!/bin/sh
# Wrapper selftest: fake IdP v2 + a minimal OIDC app + a repo using the persona-free template.
# Proves the wrapper loads the repo config, re-resolves its paths against the repo, tag-filters
# persona projects, and signs personas in over HTTPS. Then two negative controls.
# Mount like the fake IdP selftest (fakeidp/selftest/run.sh), plus agent/sandbox-image/playwright.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
cd "$W"
mkdir -p agent-work tests/e2e
eval "$(python3 /selftest/check.py boot "${FAKE_IDP_PY:-/selftest-src/fake_idp.py}" 9443)"
cp "$HERE/fixture/playwright.config.ts" playwright.config.ts
cp "$HERE/fixture/roles.spec.ts" tests/e2e/
cp "$HERE/fixture/app.mjs" .
echo '{"name":"fx","private":true}' > package.json
PORT=3100 nohup node app.mjs > agent-work/app.log 2>&1 &
for i in $(seq 1 30); do curl -s -o /dev/null http://localhost:3100/public && break; sleep 1; done
PERSONAS='[{"name":"Ada Admin","email":"ada@example.test","roles":["Admin"],"slug":"ada-example-test"},{"name":"Nora NoRole","email":"","roles":[],"slug":"nora-norole"}]'
run() {  # $1 = E2E_LOGIN_PATH
  NODE_PATH=/usr/lib/node_modules PLAYWRIGHT_JSON_OUTPUT_FILE=agent-work/report.json BASE_URL=http://localhost:3100 \
    E2E_PERSONAS="$PERSONAS" E2E_IDP_URL="$E2E_IDP_URL" E2E_LOGIN_PATH="$1" \
    playwright test --config /opt/aidw/playwright/aidw.config.mts --reporter=json --workers=1 > /dev/null 2>&1 || true
}
run /
python3 "$HERE/assert_report.py" agent-work/report.json "$W"
ls test-results/.auth/ada-example-test.json test-results/.auth/nora-norole.json > /dev/null
echo "wrapper ok"
# Signed-in lighthouse: Ada's saved session opens the protected page, and lighthouse scores THAT page.
IDP_ORIGIN=$(python3 -c 'import os, urllib.parse as u; p = u.urlparse(os.environ["E2E_IDP_URL"]); print(f"{p.scheme}://{p.netloc}")')
LH_FLAGS="--output=json --only-categories=performance,accessibility --quiet"
NODE_PATH=/usr/lib/node_modules node /opt/aidw/playwright/aidw.lighthouse.mjs \
  test-results/.auth/ada-example-test.json "$IDP_ORIGIN" http://localhost:3100/ agent-work/lh.json $LH_FLAGS
python3 - <<'EOF'
import json
r = json.load(open("agent-work/lh.json"))
assert r["finalDisplayedUrl"].startswith("http://localhost:3100/"), r["finalDisplayedUrl"]
assert isinstance(r["categories"]["accessibility"]["score"], (int, float)), r["categories"]["accessibility"]
print("lighthouse signed-in ok")
EOF
# Negative: an empty session must be refused (exit 3) -- never a score for the sign-in page.
echo '{"cookies":[],"origins":[]}' > agent-work/empty-state.json
set +e
NODE_PATH=/usr/lib/node_modules node /opt/aidw/playwright/aidw.lighthouse.mjs \
  agent-work/empty-state.json "$IDP_ORIGIN" http://localhost:3100/ agent-work/lh2.json $LH_FLAGS > agent-work/lh2.log 2>&1
rc=$?
set -e
if [ "$rc" != 3 ] || ! grep -q "signed-out:" agent-work/lh2.log || [ -f agent-work/lh2.json ]; then
  echo "FAIL signed-out lighthouse was not refused (rc=$rc)"; cat agent-work/lh2.log; exit 1
fi
echo "lighthouse signed-out negative ok"
# Same suite as an ESM repo (Vite scaffolds are "type": "module"): the wrapper's import() branch.
# ESM resolution ignores NODE_PATH, so an ESM repo needs its own @playwright/test -- link the image's.
mkdir -p node_modules/@playwright && ln -sfn /usr/lib/node_modules/@playwright/test node_modules/@playwright/test
echo '{"name":"fx","private":true,"type":"module"}' > package.json
run /
python3 "$HERE/assert_report.py" agent-work/report.json "$W"
echo "wrapper esm ok"
echo '{"name":"fx","private":true}' > package.json
# Negative 0: an app whose own session does not survive -> the fresh-context recheck must catch the
# silent re-sign-in through the IdP's session cookie (a picker-based check would pass it).
kill "$(pgrep -f 'node app.mjs')"
SESSION_ONCE=1 PORT=3100 nohup node app.mjs > agent-work/app.log 2>&1 &
for i in $(seq 1 30); do curl -s -o /dev/null http://localhost:3100/public && break; sleep 1; done
run /
python3 -c 'import json; r = json.load(open("agent-work/report.json")); assert "did not carry over" in json.dumps(r.get("errors")), r.get("errors"); print("negative lost-session ok")'
# Negative 1: a public start path never reaches the IdP -> a clear setup error, no tests run.
run /public
python3 -c 'import json; r = json.load(open("agent-work/report.json")); assert "never reached the sign-in page" in json.dumps(r.get("errors")), r.get("errors"); print("negative public-start ok")'
# Negative 2: the IdP is down -> the same clear setup error.
kill "$(cat /home/vscode/aidw/idp.pid)"
run /
python3 -c 'import json; r = json.load(open("agent-work/report.json")); assert "never reached the sign-in page" in json.dumps(r.get("errors")), r.get("errors"); print("negative idp-down ok")'
echo "wrapper selftest: ok"
