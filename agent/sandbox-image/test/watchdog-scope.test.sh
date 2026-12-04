#!/usr/bin/env bash
# watchdog_scope -- the turn watchdog's scan (cli_agent_exec.watchdog_command; robustness batch,
# Task 1) against real processes in the sandbox image. Everything under test runs as `agent` through
# the image's own launcher, from vscode's shell, the way a turn, the app and the scan itself run.
#
#   bash agent/sandbox-image/test/watchdog-scope.test.sh [image]   # default ratifyr-sandbox:latest
#
# Needs docker and uv: the scan command comes from agent/src, the one place it is written. One
# throwaway container (--rm). Exit status: the number of failed checks (0 = all green).
set -uo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: leave container paths alone

IMAGE=${1:-ratifyr-sandbox:latest}
AGENT_DIR=$(cd "$(dirname "$0")/../.." && pwd)

# The turn under test: its root sh (whose -c argument is this command) -> a fake CLI sh -> started at
# once, an old `sleep 601` and an old bash (a shell: kept) running an old `sleep 606` (not a shell:
# killed), then `sleep 607`, so the bash outlives that kill; 8 s later, a young `sleep 602`. The cap
# is 5 s, so every age clears it by 3 s or more.
TURN='AIDW_STAGE=watchdog-scope AIDW_RUN_ID=scope /bin/sh -c "sleep 601 & bash -c \"sleep 606; sleep 607\" & sleep 8; sleep 602 & wait"'
TURN_B64=$(printf %s "$TURN" | base64 -w0)
# Base64 both ways, so no quote or newline crosses a Windows argv.
SCAN_B64=$(cd "$AGENT_DIR" && uv run --quiet python - "$TURN_B64" <<'EOF'
import base64, sys
from src.cli_agent_exec import watchdog_command
sys.stdout.write(base64.b64encode(watchdog_command(base64.b64decode(sys.argv[1]).decode(), 5).encode()).decode())
EOF
) && [[ -n $SCAN_B64 ]] || { echo "FAIL - watchdog_scope: could not build the scan command"; exit 1; }

# Run by vscode (the platform user) in the container.
INNER=$(cat <<'EOF'
set -u
FAILS=0
A() { sudo -n /opt/aidw/bin/run-as-agent "$@"; }
pid_of() { pgrep -u agent -xf "$1"; }
alive() { local s; s=$(cut -d' ' -f3 "/proc/$1/stat" 2>/dev/null) && [ -n "$s" ] && [ "$s" != Z ]; }
all_alive() { local p; for p in "$@"; do alive "$p" || return 1; done; }
check() { if "${@:2}"; then echo "ok   - $1"; else echo "FAIL - $1"; FAILS=$((FAILS + 1)); fi; }
mkdir -p /workspace/repo
TURN=$(printf %s "$TURN_B64" | base64 -d) SCAN=$(printf %s "$SCAN_B64" | base64 -d)

A cli -- "$TURN" >/dev/null 2>&1 &
# Over-age processes two levels below OTHER top-level agent processes, started alongside the turn:
A cli -- 'AIDW_STAGE=watchdog-scope AIDW_RUN_ID=scope /bin/sh -c "sleep 603"' >/dev/null 2>&1 &  # another turn, same AIDW_ prefix
A cli -- 'AIDW_STAGE=other AIDW_RUN_ID=scope /bin/sh -c "sleep 604"' >/dev/null 2>&1 &           # another turn
A app -- '/bin/sh -c "sleep 605"' >/dev/null 2>&1 &                                              # the app the platform booted
for _ in $(seq 200); do pid_of 'sleep 602' >/dev/null && break; sleep 0.1; done

cli=$(pid_of '/bin/sh -c sleep 601 & bash -c "sleep 606; sleep 607" & sleep 8; sleep 602 & wait')
root=$(cut -d' ' -f4 "/proc/$cli/stat" 2>/dev/null) shell=$(pid_of 'bash -c sleep 606; sleep 607')
old=$(pid_of 'sleep 601') under_shell=$(pid_of 'sleep 606') young=$(pid_of 'sleep 602')
others=$(for n in 603 604 605; do pid_of "sleep $n"; done)
scene_up() {
  [ -n "$cli" ] && [ -n "$shell" ] && [ -n "$old" ] && [ -n "$under_shell" ] && [ -n "$young" ] &&
    [ "$(echo $others | wc -w)" = 3 ] && [ "$(tr '\0' ' ' < "/proc/$root/cmdline")" = "/bin/sh -c $TURN " ]
}
check "the scene is up: the turn's root, its CLI, the bash, four CLI descendants, three outside sleeps" scene_up

out=$(A run -- "$SCAN"); rc=$?
reported() {
  [ "$rc" = 0 ] && printf %s "$out" | /usr/bin/python3 -I -c '
import json, sys
d = json.loads(sys.stdin.read().strip().splitlines()[-1])
k = d["killed"]
ok = sorted(d) == ["killed", "roots"] and d["roots"] == 1 and all(sorted(p) == ["age_s", "comm", "pid"] for p in k)
sys.exit(not (ok and sorted(p["pid"] for p in k) == sorted(map(int, sys.argv[1:]))
              and all(p["comm"] == "sleep" and p["age_s"] >= 5 for p in k)))' "$old" "$under_shell"
}
check "the scan exits 0 as the agent, matched 1 root, and killed exactly the two over-age sleeps" reported
no_args() { ! printf %s "$out" | grep -qE 'sleep 60|AIDW_|-c'; }
check "the report carries no cmdline argument" no_args
sleep 0.5
check "the over-age sleeps (the CLI's child, and the one under the bash) are dead" eval '! alive "$old" && ! alive "$under_shell"'
check "the young child (under the 5 s cap) is alive" alive "$young"
check "the over-age bash is alive: a shell is never killed" alive "$shell"
check "the CLI process and the turn's root are alive, both older than the cap" all_alive "$cli" "$root"
check "the other turns and the app, over-age two levels down, are all alive" all_alive $others
echo "# $FAILS failed"
exit "$FAILS"
EOF
)

echo "# watchdog_scope   image: $IMAGE"
docker run --rm --user vscode -e TURN_B64="$TURN_B64" -e SCAN_B64="$SCAN_B64" --entrypoint bash "$IMAGE" -c "$INNER"
