#!/bin/sh
# In-image selftest for ZAP (Dockerfile "latest upstream" section; ZAP DAST plan, Task 2). As the
# platform user, with no network, it proves: the install is root-owned and not group/world-writable;
# zap.sh reports the version /opt/aidw/tools/zap.json records (>= 2.17.0); a passive scan of a stdlib
# server exits 0 and writes its report; java is on no PATH and JAVA_HOME is not in image.env; the run
# creates nothing under /tmp; the pruned add-ons are gone. ZAP runs the way the platform runs it:
# vscode's clean exec environment, JAVA_HOME on the command, JVM flags via JAVA_TOOL_OPTIONS (P13).
# From the repo root in Git Bash:
#   MSYS_NO_PATHCONV=1 docker run --rm --user vscode --network none \
#     -v "$(pwd -W)/agent/sandbox-image/zap/selftest:/selftest:ro" \
#     --entrypoint sh ratifyr-sandbox:latest /selftest/run.sh
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }
ZAP=/opt/aidw/zap
PORT=8765
ORIGIN=http://127.0.0.1:$PORT
SCRATCH_DIRS="/tmp /var/tmp /dev/shm"
before=$(find $SCRATCH_DIRS -mindepth 1 2>/dev/null | sort)

[ "$(id -un)" = vscode ] || fail "run as vscode, not $(id -un)"
# The no-network claim is checked here, not trusted to the caller's --network none.
! curl -s -m 3 -o /dev/null https://example.com || fail "the container has network: run it with --network none"
W=$(TMPDIR=/home/vscode/tmp mktemp -d)
trap 'rc=$?; [ $rc -eq 0 ] || { echo "--- zap.out ---"; tail -n 40 "$W/zap.out" 2>/dev/null; }; kill $SERVER 2>/dev/null; rm -rf "$W"; exit $rc' EXIT
SERVER=

# The platform exec's environment (provider._PLATFORM_ENV_SCRIPT): image.env minus PATH, then the
# root-only PATH, vscode's HOME and TMPDIR.
platform() {
  /usr/bin/env -i /bin/bash -c 'set -e; while IFS= read -r -d "" kv; do case $kv in PATH=*) ;; *) export "$kv" ;; esac; done </etc/aidw/image.env; export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/home/vscode LANG=C.UTF-8 TMPDIR=/home/vscode/tmp; umask 002; exec /bin/sh -c "$1"' aidw-platform "$1"
}
zap() {
  platform "JAVA_HOME=$ZAP/jre JAVA_TOOL_OPTIONS='-XX:-UsePerfData -Djava.io.tmpdir=/home/vscode/tmp' timeout 300 $ZAP/zap.sh -Xmx1024m -cmd -silent $*"
}

# 1. Root-owned, and nothing in it is group- or world-writable (symlinks' own modes don't count).
[ -z "$(find $ZAP ! -user root -o ! -group root)" ] || fail "$ZAP has entries not owned by root:root"
[ -z "$(find $ZAP ! -type l -perm /022)" ] || fail "$ZAP has group- or world-writable entries"
echo "ownership ok"

# 2. The pruned add-ons are absent (JWT was never installed; fuzz and zest bundle jbrofuzz-core,
# whose JSON-License code is not open source).
for addon in jwt selenium webdriverlinux spiderAjax client hud fuzz zest; do
  ! ls "$ZAP/plugin/$addon-"*.zap > /dev/null 2>&1 || fail "add-on $addon is installed"
done
echo "add-ons ok"

# 3. The JRE stays private: java on no PATH (the image's or the platform's), JAVA_HOME nowhere.
! command -v java > /dev/null || fail "java is on the image PATH"
! platform 'command -v java' > /dev/null || fail "java is on the platform PATH"
! tr '\0' '\n' < /etc/aidw/image.env | grep -q '^JAVA_HOME=' || fail "JAVA_HOME is in image.env"
[ -z "$(platform 'printenv JAVA_HOME' || true)" ] || fail "the platform exec inherits a JAVA_HOME"
echo "private JRE ok"

# 4. zap.sh reports the version zap.json records, and it is at least 2.17.0.
V=$(python3 -I -c 'import json; print(json.load(open("/opt/aidw/tools/zap.json"))["zap"]["version"])')
python3 -I -c 'import sys; sys.exit(tuple(map(int, sys.argv[1].split("."))) < (2, 17, 0))' "$V" \
  || fail "zap.json records $V, older than 2.17.0"
zap "-dir $W/home-version -version" > "$W/zap.out" 2>&1 || fail "zap.sh -version exited $?"
grep -qx "$V" "$W/zap.out" || fail "zap.sh -version does not print $V"
echo "version ok ($V)"

# 5. A passive scan of a stdlib server: exit 0 (2 would mean plan warnings, P15) and a report
#    with at least one alert, which proves the passive scanner saw the traffic.
mkdir "$W/site" "$W/report"
echo '<!doctype html><title>selftest</title><p>hello</p>' > "$W/site/index.html"
python3 -I -m http.server "$PORT" --bind 127.0.0.1 --directory "$W/site" > "$W/server.log" 2>&1 &
SERVER=$!
for i in $(seq 1 30); do curl -s -o /dev/null "$ORIGIN/" && break; sleep 1; done
cat > "$W/plan.yaml" <<EOF
{"env": {"contexts": [{"name": "selftest", "urls": ["$ORIGIN"]}],
         "parameters": {"failOnError": true, "failOnWarning": false, "progressToStdout": false}},
 "jobs": [{"type": "requestor", "requests": [{"url": "$ORIGIN/", "method": "GET"}]},
          {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
          {"type": "report", "parameters": {"template": "traditional-json", "reportDir": "$W/report", "reportFile": "report"}}]}
EOF
rc=0; zap "-dir $W/home -autorun $W/plan.yaml" > "$W/zap.out" 2>&1 || rc=$?
[ $rc -eq 0 ] || fail "the plan exited $rc"
python3 -I -c 'import json, sys; sites = json.load(open(sys.argv[1]))["site"]; assert [s["@name"] for s in sites] == [sys.argv[2]], sites; assert sites[0]["alerts"], "no alerts"; print("report ok:", ", ".join(sorted(a["pluginid"] for a in sites[0]["alerts"])))' \
  "$W/report/report.json" "$ORIGIN" || fail "bad report"

# 6. Nothing new under /tmp and its world-writable siblings.
after=$(find $SCRATCH_DIRS -mindepth 1 2>/dev/null | sort)
[ "$before" = "$after" ] || fail "the run created: $(printf '%s\n' "$after" | grep -vxF "$before")"
echo "no /tmp files ok"
echo "ZAP selftest: ok"
