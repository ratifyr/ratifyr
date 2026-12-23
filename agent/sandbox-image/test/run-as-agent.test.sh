#!/usr/bin/env bash
# Docker test for the agent-user boundary in the sandbox image -- Auth Phase 3a, Task 1 (rulings R1,
# R4, R5's tree-write, R11's marker; docs/superpowers/plans/2026-10-14-auth-phase-3a-agent-boundary.md).
# Every done-when bullet of that task is one or more `check` lines below.
#
#   bash agent/sandbox-image/test/run-as-agent.test.sh [image]   # default ratifyr-sandbox:latest
#
# Needs only docker. It creates and removes its own containers and volumes (aidw-t1-<random>-*).
# The "origin" is a bare repo on a local volume (file://), so nothing touches the network, and every
# credential in here is a fake string. Exit status: the number of failed checks (0 = all green).
set -uo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: leave container paths alone

IMAGE=${1:-ratifyr-sandbox:latest}
AGENT_UID=${AIDW_AGENT_UID:-2001}
GROUP_GID=${AIDW_GROUP_GID:-2000}
P=aidw-t1-$RANDOM$RANDOM
FAILS=0

cleanup() {
  docker rm -f "$P-fresh" "$P-old" "$P-forged" "$P-reuse" "$P-reuse2" "$P-reclone" \
    "$P-odd-refs" "$P-odd-info" "$P-odd-fifo" >/dev/null 2>&1
  docker volume rm "$P-origin" "$P-fresh" "$P-old" "$P-forged" >/dev/null 2>&1
  rm -rf "${CANARY_DIR:-}"
}
trap cleanup EXIT

# Prepended to every check: A = the launcher as vscode calls it; refused = the launch fails and the
# command never ran; agent_denied = the command, as the agent, fails with a permission error.
PRE='set -uo pipefail
A() { sudo -n /opt/aidw/bin/run-as-agent "$@"; }
refused() { local out; out=$("$@" 2>&1) && { echo "not refused: $out"; return 1; }; [[ $out != *RAN* ]] || { echo "ran: $out"; return 1; }; }
agent_denied() { local out; out=$(A run -- "$1" 2>&1) && { echo "allowed: $1"; return 1; }
  shopt -s nocasematch; [[ $out == *"permission"* || $out == *"not permitted"* ]] || { echo "$1: $out"; return 1; }; }
'

# check <description> <container>, snippet on stdin, run as vscode: passes iff the snippet exits 0.
check() {
  local desc=$1 c=$2 snippet out
  snippet=$(cat)
  if out=$(docker exec -e T1_UID="$AGENT_UID" -e T1_GID="$GROUP_GID" "$c" bash -c "$PRE$snippet" 2>&1); then
    echo "ok   - $desc"
  else
    echo "FAIL - $desc"
    printf '%s\n' "$out" | sed 's/^/       /'
    FAILS=$((FAILS + 1))
  fi
}

# log_check <description> <container> <regex its log must match> [<regex it must not match>]
# logs_have <container> <ERE>: grep reads the whole log (no -q): under pipefail, `grep -q` quitting at
# the first match SIGPIPEs `docker logs`, and the pipeline fails although the line is there.
logs_have() { docker logs "$1" 2>&1 | grep -E "$2" >/dev/null; }

log_check() {
  if logs_have "$2" "$3" && { [[ -z ${4-} ]] || ! logs_have "$2" "$4"; }; then
    echo "ok   - $1"
  else
    echo "FAIL - $1"
    docker logs "$2" 2>&1 | sed 's/^/       /'
    FAILS=$((FAILS + 1))
  fi
}

# start <name> <workspace volume> <net-wait seconds>: a sandbox the way the provider makes one --
# local_docker's capability set and seccomp profile (SANDBOX_CAPABILITIES, SECCOMP_PROFILE: its
# self-check holds this line to them; without them root keeps CAP_DAC_OVERRIDE here and a launcher
# that cannot read vscode's files in a real sandbox passes), the clone env, the CLI credentials and
# a git token in the container env, the workspace volume, the RAM-only env-file dir (local_docker's
# _APP_ENV_TMPFS; vscode is uid 1655 in the image).
# Before it boots, a canary goes into vscode's secrets dir: /home/vscode/aidw/alternates, the very
# name a rebuild acting through a planted objects/info symlink would delete.
SECCOMP=$(dirname "$0")/../../src/sandbox/seccomp.json
start() {
  docker create --name "$1" -v "$2:/workspace" -v "$P-origin:/origin:ro" \
    --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add SETPCAP --cap-add AUDIT_WRITE \
    --security-opt "seccomp=$SECCOMP" \
    --tmpfs /home/vscode/aidw-env:uid=1655,gid=1655,mode=0700 \
    -e REPO_CLONE_URL=file:///origin/r.git -e REPO_BRANCH=main -e WORK_BRANCH=aidw/t1 \
    -e GIT_USER_TOKEN=fake-git-token -e GH_TOKEN=fake-gh-token -e GITHUB_TOKEN=fake-github-token \
    -e ANTHROPIC_API_KEY=fake-anthropic-key -e CLAUDE_CODE_OAUTH_TOKEN=fake-oauth-token \
    -e COPILOT_GITHUB_TOKEN=fake-copilot-token -e AGENT_PROVIDER=claude \
    -e AIDW_T1_OPERATOR=kept -e AIDW_NET_READY_TIMEOUT="$3" "$IMAGE" >/dev/null &&
    tar -cf - -C "$CANARY_DIR" alternates | docker cp - "$1:/home/vscode/aidw" &&
    docker start "$1" >/dev/null
}
CANARY_DIR=$(mktemp -d) && echo canary > "$CANARY_DIR/alternates" || exit 1

# plant <volume> <script>: change a workspace volume the way a pre-3a agent (it WAS vscode) could.
plant() { docker run --rm -v "$1:/workspace" --entrypoint bash "$IMAGE" -c "set -e; $2"; }

# up <name>: play the host's part (R11) -- touch the marker once the entrypoint waits for it --
# then wait until the entrypoint has exec'd tini, i.e. the sandbox is provisioned.
up() {
  local i
  for ((i = 0; i < 180; i++)); do
    logs_have "$1" "waiting for the network rule" && break
    [[ $(docker inspect -f '{{.State.Running}}' "$1") == true ]] || break
    sleep 1
  done
  docker exec "$1" touch /run/aidw/net.ok 2>/dev/null
  for ((i = 0; i < 180; i++)); do
    [[ $(docker exec "$1" cat /proc/1/comm 2>/dev/null) == tini ]] && return 0
    [[ $(docker inspect -f '{{.State.Running}}' "$1") == true ]] || break
    sleep 1
  done
  echo "FAIL - $1 never finished provisioning; its log:"
  docker logs "$1" 2>&1 | sed 's/^/       /'
  FAILS=$((FAILS + 1))
  return 1
}

# Layout and boundary checks that hold for any provisioned workspace (fresh, migrated or reused).
layout_checks() {
  check "$2: repo.git is vscode:aidw 0750, /workspace vscode 0755, the tree setgid aidw" "$1" <<'EOF'
[[ $(stat -c '%U:%G %a' /workspace/repo.git) == 'vscode:aidw 750' ]] &&
[[ $(stat -c '%U %a' /workspace) == 'vscode 755' ]] &&
[[ $(stat -c '%G %a' /workspace/repo) == 'aidw 2775' ]] &&
[[ $(cat /workspace/repo/.git) == 'gitdir: /workspace/repo.git' ]]
EOF
  check "$2: the agent can read repo.git (git ls-files, log, HEAD)" "$1" <<'EOF'
A run -- 'git ls-files | grep -qx README && git log -1 --format=%s >/dev/null && cat /workspace/repo.git/HEAD >/dev/null'
EOF
  check "$2: the agent can't write repo.git (new file, config, objects, a commit)" "$1" <<'EOF'
agent_denied 'touch /workspace/repo.git/x' && agent_denied 'echo x >> /workspace/repo.git/config' &&
agent_denied 'mkdir /workspace/repo.git/objects/zz' &&
agent_denied 'git -c user.name=a -c user.email=a@a commit -q --allow-empty -m agent'
EOF
  check "$2: the agent can't rename anything in /workspace" "$1" <<'EOF'
agent_denied 'mv /workspace/repo.git /workspace/moved' && agent_denied 'mv /workspace/repo /workspace/moved' &&
agent_denied 'touch /workspace/new'
EOF
  check "$2: after a platform git write at umask 002, nothing in repo.git is agent-writable" "$1" <<'EOF'
cd /workspace/repo && umask 002 && echo "$RANDOM" > platform.txt &&
git --git-dir=/workspace/repo.git --work-tree=/workspace/repo add platform.txt &&
git --git-dir=/workspace/repo.git --work-tree=/workspace/repo -c user.name=p -c user.email=p@p commit -qm platform &&
git --git-dir=/workspace/repo.git --work-tree=/workspace/repo fetch -q origin &&
! find /workspace/repo.git -mindepth 1 ! -type l \( -perm /0002 -o -group aidw \) | grep . &&
d=$(find /workspace/repo.git/objects -mindepth 1 -maxdepth 1 -type d -newer /workspace/repo.git/HEAD | head -1) &&
[[ -n $d ]] && agent_denied "touch $d/x"
EOF
}

echo "# image: $IMAGE   prefix: $P"

# ── fixtures: an origin repo, and a workspace volume in the pre-3a layout (.git a directory) ─────
docker run --rm --user 0 -v "$P-origin:/origin" --entrypoint bash "$IMAGE" -c '
  set -e; git init -q --bare -b main /origin/r.git; git clone -q /origin/r.git /tmp/s 2>/dev/null; cd /tmp/s
  echo hi > README; git add README; git -c user.name=t -c user.email=t@t commit -qm init; git push -q origin main
  chown -R vscode:vscode /origin' || { echo "FAIL - could not seed the origin repo"; exit 1; }
# Back then the agent WAS vscode and could plant git-dir code; the migration must drop it unrun.
docker run --rm -v "$P-old:/workspace" -v "$P-origin:/origin:ro" --entrypoint bash "$IMAGE" -c '
  set -e; git clone -q -b main --single-branch file:///origin/r.git /workspace/repo; cd /workspace/repo
  git checkout -qb aidw/t1; echo u > unpushed.txt; git add unpushed.txt
  git -c user.name=t -c user.email=t@t commit -qm unpushed; echo keep > sentinel.untracked
  printf "#!/bin/sh\ntouch /workspace/hook-ran\n" > .git/hooks/post-checkout; chmod +x .git/hooks/post-checkout
  printf "#!/bin/sh\ntouch /workspace/fsmonitor-ran\nexit 1\n" > /workspace/fsmonitor.sh; chmod +x /workspace/fsmonitor.sh
  git config remote.origin.url file:///workspace/evil-origin.git
  git config core.fsmonitor /workspace/fsmonitor.sh' || { echo "FAIL - could not seed the old-layout volume"; exit 1; }
# Also pre-3a, but already in the 3a layout: a /workspace/repo.git the agent made itself, whose
# `commondir` hands git another dir's config (fsmonitor, origin URL) and hooks.
docker run --rm -v "$P-forged:/workspace" -v "$P-origin:/origin:ro" --entrypoint bash "$IMAGE" -c '
  set -e; git clone -q --separate-git-dir=/workspace/repo.git -b main --single-branch file:///origin/r.git /workspace/repo
  cd /workspace/repo; git checkout -qb aidw/t1; echo f > forged.txt; git add forged.txt
  git -c user.name=t -c user.email=t@t commit -qm unpushed-forged
  git init -q --bare /workspace/evil-common
  printf "#!/bin/sh\ntouch /workspace/common-hook-ran\n" > /workspace/evil-common/hooks/post-checkout
  printf "#!/bin/sh\ntouch /workspace/common-fsmonitor-ran\nexit 1\n" > /workspace/common-fsmonitor.sh
  chmod +x /workspace/evil-common/hooks/post-checkout /workspace/common-fsmonitor.sh
  git --git-dir=/workspace/evil-common config core.fsmonitor /workspace/common-fsmonitor.sh
  git --git-dir=/workspace/evil-common config remote.origin.url file:///workspace/evil-origin.git
  echo /workspace/evil-common > /workspace/repo.git/commondir' || { echo "FAIL - could not seed the forged-repo.git volume"; exit 1; }

# ── 1. a fresh volume: clone with a separate git dir, then the launcher's whole contract ────────
C=$P-fresh
start "$C" "$P-fresh" 60 && up "$C" || exit 1
check "fresh volume: cloned with --separate-git-dir, on the work branch" "$C" <<'EOF'
[[ -f /workspace/repo.git/HEAD && -f /workspace/repo/.git ]] &&
[[ $(git --git-dir=/workspace/repo.git symbolic-ref --short HEAD) == aidw/t1 ]]
EOF
layout_checks "$C" "fresh"

check "id prints the pinned agent uid (and aidw gid) in all four modes" "$C" <<'EOF'
for m in run verify app cli; do
  got=$(A "$m" -- 'echo "$(id -u):$(id -g):$(id -Gn)"') && [[ $got == "$T1_UID:$T1_GID:aidw" ]] || { echo "$m: $got"; exit 1; }
done
EOF

check "no_new_privs (the one guard of every setuid binary) and locked securebits noroot, in all four modes" "$C" <<'EOF'
for m in run verify app cli; do
  s=$(A "$m" -- '/bin/cat /proc/self/status') || { echo "$m: launch failed"; exit 1; }
  grep -qE '^NoNewPrivs:[[:space:]]+1$' <<<"$s" || { echo "$m: $(grep NoNewPrivs <<<"$s")"; exit 1; }
  # The agent holds no capability in any set, whatever the container was granted (AUDIT_WRITE and
  # the four sudo needs stay with root).
  for set in CapInh CapPrm CapEff CapBnd CapAmb; do
    grep -qE "^$set:[[:space:]]+0+\$" <<<"$s" || { echo "$m: $(grep "^$set" <<<"$s")"; exit 1; }
  done
  d=$(A "$m" -- '/usr/bin/setpriv --dump') || { echo "$m: setpriv --dump failed"; exit 1; }
  grep -qx 'Securebits: noroot,noroot_locked' <<<"$d" || { echo "$m: $(grep -i securebits <<<"$d")"; exit 1; }
done
EOF

check "no mode except cli carries a CLI or git credential (the caller holds all six)" "$C" <<'EOF'
[[ $GIT_USER_TOKEN == fake-git-token && $ANTHROPIC_API_KEY == fake-anthropic-key ]] || exit 1
for m in run verify app; do
  e=$(A "$m" -- env) || exit 1
  if grep -E 'fake-|^(ANTHROPIC_API_KEY|CLAUDE_CODE_OAUTH_TOKEN|COPILOT_GITHUB_TOKEN|GIT_USER_TOKEN|GH_TOKEN|GITHUB_TOKEN)=' <<<"$e"; then
    echo "$m leaks the above"; exit 1
  fi
done
EOF

check "cli carries exactly the two CLI credentials, never a git one or a container-env subscription token" "$C" <<'EOF'
e=$(A cli -- env) || exit 1
grep -qx ANTHROPIC_API_KEY=fake-anthropic-key <<<"$e" && ! grep -q '^CLAUDE_CODE_OAUTH_TOKEN=' <<<"$e" &&
grep -qx COPILOT_GITHUB_TOKEN=fake-copilot-token <<<"$e" && ! grep -E 'fake-(git|gh|github)-token' <<<"$e"
EOF

# cli.env: the Claude subscription token of whoever acted on the session last (sessions_api writes it).
check "cli.env's token reaches cli only, replacing the API key; empty means the API key; read per launch" "$C" <<'EOF'
f=/home/vscode/aidw-env/cli.env ok=1
printf '%s\0' 'CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-person-a' > $f
e=$(A cli -- env)
grep -qx CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-person-a <<<"$e" && ! grep -q '^ANTHROPIC_API_KEY=' <<<"$e" || { echo "cli: $e"; ok=0; }
for m in run verify app; do if A "$m" -- env | grep -q 'CLAUDE_CODE_OAUTH_TOKEN'; then echo "$m"; ok=0; fi; done
printf '%s\0' 'CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-person-b' > $f
[[ $(A cli -- 'printf %s "$CLAUDE_CODE_OAUTH_TOKEN"') == sk-ant-oat01-person-b ]] || { echo "not re-read"; ok=0; }
: > $f
e=$(A cli -- env)
grep -qx ANTHROPIC_API_KEY=fake-anthropic-key <<<"$e" && ! grep -q '^CLAUDE_CODE_OAUTH_TOKEN=' <<<"$e" || { echo "empty: $e"; ok=0; }
rm -f $f; (( ok ))
EOF

check "cli.env with any other name, an empty token, or not vscode's own refuses the cli launch" "$C" <<'EOF'
f=/home/vscode/aidw-env/cli.env
printf '%s\0' 'CLAUDE_CODE_OAUTH_TOKEN=t' 'ANTHROPIC_BASE_URL=http://evil.test' > $f && refused A cli -- 'echo RAN' &&
printf '%s\0' 'CLAUDE_CODE_OAUTH_TOKEN=' > $f && refused A cli -- 'echo RAN' &&
ln -sf /etc/aidw/image.env $f && refused A cli -- 'echo RAN' && rm -f $f && A run -- 'true'
rc=$?; rm -f $f; exit $rc
EOF

check "operator names sudo keeps (AIDW_*) reach every mode" "$C" <<'EOF'
for m in run verify app cli; do [[ $(A "$m" -- 'echo "$AIDW_T1_OPERATOR"') == kept ]] || exit 1; done
EOF

check "verify: PATH is root-owned dirs only, each holding only root-owned, unwritable entries" "$C" <<'EOF'
p=$(A verify -- 'echo "$PATH"') && [[ $p == /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin ]] || { echo "$p"; exit 1; }
for d in ${p//:/ }; do
  [[ $(stat -Lc %U "$d") == root ]] || { echo "$d not root-owned"; exit 1; }
  if find "$d"/ -maxdepth 1 -mindepth 1 \( ! -user root -o ! -type l -perm /0022 \) | grep .; then exit 1; fi
done
EOF

check "verify: HOME is fresh (agent-owned, empty, new per call), PYTHONNOUSERSITE=1, no NODE_OPTIONS/LD_PRELOAD/BASH_ENV" "$C" <<'EOF'
read -r h n o < <(A verify -- 'echo "$HOME $(ls -A "$HOME" | wc -l) $(stat -c %U "$HOME")"') || exit 1
h2=$(A verify -- 'echo "$HOME"')
[[ $h != /home/agent && $n == 0 && $o == agent && $h != "$h2" ]] || { echo "$h $n $o / $h2"; exit 1; }
A verify -- '[ "$PYTHONNOUSERSITE" = 1 ] && [ -z "${NODE_OPTIONS+x}${LD_PRELOAD+x}${BASH_ENV+x}" ]'
EOF

check "run: PATH is the image's own, HOME /home/agent, HUSKY=0 LEFTHOOK=0, cwd the tree, umask 002" "$C" <<'EOF'
ip=$(tr '\0' '\n' < /etc/aidw/image.env | sed -n 's/^PATH=//p')
[[ $(A run -- 'echo "$PATH|$HOME|$HUSKY$LEFTHOOK|$(pwd)|$(umask)"') == "$ip|/home/agent|00|/workspace/repo|0002" ]]
EOF

check "the launcher refuses an unknown mode, a missing --, extra arguments and no command" "$C" <<'EOF'
refused A bogus -- 'echo RAN' && refused A run 'echo RAN' && refused A run -x 'echo RAN' &&
refused A run -- 'echo RAN' extra && refused A run -- echo RAN && refused A run --
EOF

check "vscode's only sudo right is the launcher (no other command, no -u, no -E)" "$C" <<'EOF'
grants=$(sudo -n -l | sed -n '/may run the following/,$p' | tail -n +2)
[[ $(grep -c . <<<"$grants") == 1 && $grants == *"(root) NOPASSWD: /opt/aidw/bin/run-as-agent" ]] || { echo "$grants"; exit 1; }
! sudo -n true 2>/dev/null && ! sudo -n -u agent true 2>/dev/null &&
! sudo -n -E /opt/aidw/bin/run-as-agent run -- true 2>/dev/null && [[ -z $(getent group sudo | cut -d: -f4) ]]
EOF

check "the caller's LD_PRELOAD, BASH_ENV and PATH don't reach the child (any mode)" "$C" <<'EOF'
mkdir -p /tmp/aidw-t1-bin && echo 'touch /tmp/aidw-t1-bashenv-ran' > /tmp/aidw-t1-bashenv && chmod 0644 /tmp/aidw-t1-bashenv
for m in run verify app cli; do
  out=$(env LD_PRELOAD=/tmp/aidw-t1.so BASH_ENV=/tmp/aidw-t1-bashenv PATH=/tmp/aidw-t1-bin:/usr/bin:/bin \
        /usr/bin/sudo -n /opt/aidw/bin/run-as-agent "$m" -- 'env; bash -c true' 2>/dev/null) || exit 1
  if grep -E '^(LD_PRELOAD|BASH_ENV)=|aidw-t1-bin' <<<"$out"; then echo "$m"; exit 1; fi
done
[[ ! -e /tmp/aidw-t1-bashenv-ran ]]
EOF

check "the env files' dir /home/vscode/aidw-env is a tmpfs (RAM only), vscode 0700, the agent kept out" "$C" <<'EOF'
d=/home/vscode/aidw-env
[[ $(stat -f -c %T $d) == tmpfs && $(stat -c '%U %a' $d) == 'vscode 700' ]] &&
echo T1_X=1 > $d/probe && agent_denied "cat $d/probe" && agent_denied "ls $d" && rm -f $d/probe
EOF

check "app.env values with \$(id), quotes, a newline and spaces arrive byte for byte, unexecuted, app mode only" "$C" <<'EOF'
v1='$(touch /tmp/aidw-t1-pwned)$(id)'; v2="it's \"q\" \\ \`x\`"; v3=$'line1\nline2\n'; v4=' a b '
printf '%s\0' "T1_SUBST=$v1" "T1_QUOTE=$v2" "T1_NL=$v3" "T1_SPACE=$v4" > /home/vscode/aidw-env/app.env
cmp <(A app -- 'printf "%s\0" "$T1_SUBST" "$T1_QUOTE" "$T1_NL" "$T1_SPACE"') <(printf '%s\0' "$v1" "$v2" "$v3" "$v4") &&
[[ ! -e /tmp/aidw-t1-pwned ]] && ! A run -- env | grep '^T1_' && ! A verify -- env | grep '^T1_' && ! A cli -- env | grep '^T1_'
rc=$?; rm -f /home/vscode/aidw-env/app.env; exit $rc
EOF

# C1: ordinary values (config.env) reach `run` -- every platform test runner -- and secrets (app.env)
# only the booted app. cli and verify read neither: a person-set ordinary name (ANTHROPIC_BASE_URL)
# must never steer the agent's own CLI.
check "config.env reaches run mode only; app.env app mode only; cli and verify see neither" "$C" <<'EOF'
d=/home/vscode/aidw-env
printf '%s\0' 'T1_CFG=ordinary value' 'ANTHROPIC_BASE_URL=http://person-set.test' > $d/config.env
printf '%s\0' 'T1_CFG=ordinary value' 'T1_APP=secret-value' > $d/app.env
ok=1
[[ $(A run -- 'printf %s "$T1_CFG|${T1_APP-unset}|$ANTHROPIC_BASE_URL"') == 'ordinary value|unset|http://person-set.test' ]] || { echo run; ok=0; }
[[ $(A app -- 'printf %s "$T1_CFG|$T1_APP|${ANTHROPIC_BASE_URL-unset}"') == 'ordinary value|secret-value|unset' ]] || { echo app; ok=0; }
for m in cli verify; do
  if A "$m" -- env | grep -E '^(T1_|ANTHROPIC_BASE_URL=)'; then echo "$m"; ok=0; fi
done
rm -f $d/config.env $d/app.env; (( ok ))
EOF

check "an env file with a bad key, an unterminated record, or not vscode's own refuses the launch (app.env and config.env)" "$C" <<'EOF'
f=/home/vscode/aidw-env/app.env c=/home/vscode/aidw-env/config.env
printf 'GOOD=1\0BAD-KEY=x\0' > $f && refused A app -- 'echo RAN' &&
printf 'GOOD=1\0TAIL=x' > $f && refused A app -- 'echo RAN' &&
ln -sf /etc/aidw/image.env $f && refused A app -- 'echo RAN' && rm -f $f &&
printf 'GOOD=1\0BAD-KEY=x\0' > $c && refused A run -- 'echo RAN' && A verify -- 'true' && A cli -- 'true'
rc=$?; rm -f $f $c; exit $rc
EOF

check "the agent gets EACCES on /home/vscode (the dir, its secrets, its dotfiles)" "$C" <<'EOF'
echo SECRET=1 > /home/vscode/aidw/t1-secret
agent_denied 'ls /home/vscode' && agent_denied 'cat /home/vscode/aidw/t1-secret' && agent_denied 'cat /home/vscode/.bashrc'
EOF

check "homes: /home/vscode vscode 0700; /home/agent agent:aidw 0700 holding the CLI config" "$C" <<'EOF'
[[ $(stat -c '%U %a' /home/vscode) == 'vscode 700' && $(stat -c '%U:%G %a' /home/agent) == 'agent:aidw 700' ]] &&
A run -- 'test -r ~/.copilot/config.json && test -w ~/.claude/.caveman-nudge-shown && test -r ~/.config/rtk/config.toml'
EOF

check "the agent can't write /opt/aidw/{fakeidp,bin,tools,tools/bin}, /opt/aidw-hooks, /opt/aidw, /opt/ratifyr or /licenses" "$C" <<'EOF'
for d in /opt/aidw/fakeidp /opt/aidw-hooks /opt/aidw/tools/bin /opt/aidw/tools /opt/aidw/bin /opt/aidw \
         /opt/ratifyr /licenses; do
  agent_denied "touch $d/aidw-t1-x" || exit 1
done
for f in /opt/aidw/fakeidp/server.js /opt/aidw-hooks/require-skills-stop.mjs /opt/aidw/bin/run-as-agent \
         /opt/aidw/bin/tree-write /etc/aidw/image.env /etc/sudoers.d/aidw; do
  agent_denied ": >> $f" || exit 1
done
EOF

check "the agent owns only tools/{mise,python,dotnet} and cache under /opt/aidw" "$C" <<'EOF'
A run -- 'touch /opt/aidw/tools/mise/x /opt/aidw/tools/python/x /opt/aidw/tools/dotnet/x /opt/aidw/cache/x' &&
[[ -z $(find /opt/aidw -maxdepth 2 -user agent ! -path /opt/aidw/cache ! -path /opt/aidw/tools/mise ! -path /opt/aidw/tools/python ! -path /opt/aidw/tools/dotnet ! -path '/opt/aidw/cache/*') ]]
EOF

check "the image ships no scanner: the full check runs in a scan box, the quick checks' tools are a mount" "$C" <<'EOF'
for t in trivy syft gitleaks scc osv-scanner semgrep checkov lizard interrogate; do
  ! command -v "$t" >/dev/null || { echo "$t is in the image"; exit 1; }
done
[[ ! -e /opt/ratifyr/codescan && ! -e /opt/ratifyr/tools && ! -e /opt/ratifyr/data ]] &&
[[ $(readlink /usr/local/bin/bandit) == /opt/ratifyr/codescan/bandit/bin/bandit ]] &&
[[ -z $(find / -xdev -name trivy.db 2>/dev/null | head -1) ]]
EOF

# R4/R13 (Task 5): vscode owned the lint and test toolchains and the trivy/OSV databases the scanners
# read -- outside the agent's reach, but not the root-owned files R13's toolchain digest vouches for.
check "everything else under /opt/aidw is root's, and all of /opt/ratifyr (the toolchain's CPython builds) and /licenses" "$C" <<'EOF'
odd=$(find /opt/aidw \( -path /opt/aidw/cache -o -path /opt/aidw/tools/mise -o -path /opt/aidw/tools/python -o -path /opt/aidw/tools/dotnet \) -prune -o ! -user root -print | head -5)
odd+=$(find /opt/ratifyr /licenses ! -user root -print | head -5)
[[ -z $odd ]] || { echo "$odd"; exit 1; }
EOF

check "the agent can't signal a vscode process (tini, or a fresh sleep)" "$C" <<'EOF'
sleep 600 & pid=$!
agent_denied "kill -TERM $pid" && agent_denied 'kill -TERM 1' && agent_denied "kill -KILL $pid"
rc=$?; kill -0 "$pid" && kill "$pid" && exit $rc
EOF

check "tree-write: writes 0664 group aidw, creating missing dirs 2775 group aidw" "$C" <<'EOF'
printf hello | /opt/aidw/bin/tree-write t1/sub/file.txt &&
[[ $(stat -c '%a %G' /workspace/repo/t1/sub/file.txt) == '664 aidw' && $(cat /workspace/repo/t1/sub/file.txt) == hello ]] &&
[[ $(stat -c '%a %G' /workspace/repo/t1/sub) == '2775 aidw' && $(stat -c '%a %G' /workspace/repo/t1) == '2775 aidw' ]] &&
A run -- 'echo agent-edit >> t1/sub/file.txt'
EOF

check "tree-write through a symlinked component fails; a symlinked leaf is replaced, never written through" "$C" <<'EOF'
echo secret > /home/vscode/aidw/t1-secret
A run -- 'ln -s /home/vscode/aidw t1-evil && ln -s /home/vscode/aidw/t1-secret t1-leaf' || exit 1
! echo pwn | /opt/aidw/bin/tree-write t1-evil/t1-target 2>/dev/null && [[ ! -e /home/vscode/aidw/t1-target ]] &&
echo new | /opt/aidw/bin/tree-write t1-leaf && [[ $(cat /home/vscode/aidw/t1-secret) == secret ]] &&
[[ ! -L /workspace/repo/t1-leaf && $(cat /workspace/repo/t1-leaf) == new ]] &&
! ls -A /workspace/repo /workspace/repo/t1 /workspace/repo/t1/sub | grep tree-write
EOF

check "tree-write refuses an absolute path, '..', and an empty path" "$C" <<'EOF'
! /opt/aidw/bin/tree-write /etc/x </dev/null 2>/dev/null && ! /opt/aidw/bin/tree-write t1/../x </dev/null 2>/dev/null &&
! /opt/aidw/bin/tree-write '' </dev/null 2>/dev/null && [[ ! -e /workspace/x ]]
EOF

check "network marker dir /run/aidw is vscode 0755 (the agent can't write or remove net.ok); iptables is installed" "$C" <<'EOF'
[[ $(stat -c '%U %a' /run/aidw) == 'vscode 755' && -e /run/aidw/net.ok ]] &&
agent_denied 'touch /run/aidw/net.ok' && agent_denied 'rm -f /run/aidw/net.ok' && agent_denied 'touch /run/aidw/other' &&
for b in iptables-restore ip6tables-restore; do [[ $(stat -Lc %U "$(command -v $b)") == root ]] || exit 1; done
EOF

check "/etc/aidw/image.env: root 0644, the image's ENV only (no build ARG, no shell variable)" "$C" <<'EOF'
f=/etc/aidw/image.env
[[ $(stat -c '%U %a' $f) == 'root 644' ]] && grep -qz '^PATH=/opt/aidw/tools/bin:' $f && grep -qz '^AIDW_TOOLS_DIR=' $f &&
grep -qz '^DOTNET_ROOT=' $f && ! tr '\0' '\n' < $f | grep -E '^(PLAYWRIGHT_VERSION|YARN_VERSION|MISE_VERSION|NODE_MAJOR|AIDW_PLATFORM_UID|AIDW_AGENT_UID|AIDW_GROUP_GID|VENDOR_REFS|HOME|HOSTNAME|PWD|SHLVL)='
EOF

# ── 2. a pre-3a volume (.git a directory): migrated in place, planted git-dir code dropped ───────
C=$P-old
start "$C" "$P-old" 60 && up "$C" || exit 1
check "old volume: .git directory migrated to repo.git, unpushed commit and untracked file kept" "$C" <<'EOF'
[[ -f /workspace/repo/.git && -f /workspace/repo.git/HEAD ]] &&
git --git-dir=/workspace/repo.git log --format=%s aidw/t1 | grep -qx unpushed &&
[[ $(git --git-dir=/workspace/repo.git symbolic-ref --short HEAD) == aidw/t1 && $(cat /workspace/repo/sentinel.untracked) == keep ]]
EOF
log_check "old volume: the log shows a migration and no clone" "$C" "entrypoint: migrating" "entrypoint: (cloning|re-cloning)"
check "old volume: the planted hook and fsmonitor never ran and are gone; origin is REPO_CLONE_URL, not the planted URL" "$C" <<'EOF'
[[ ! -e /workspace/hook-ran && ! -e /workspace/fsmonitor-ran && ! -e /workspace/repo.git/hooks/post-checkout ]] &&
! git config --file /workspace/repo.git/config core.fsmonitor &&
[[ $(git config --file /workspace/repo.git/config remote.origin.url) == file:///origin/r.git ]]
EOF
layout_checks "$C" "old volume"
# Agent files with modes that shut vscode out -- the next provision's agent ownership pass fixes them.
docker exec "$C" sudo -n /opt/aidw/bin/run-as-agent run -- \
  'mkdir t1-agentdir && echo a > t1-agentdir/f && chmod 0755 t1-agentdir && chmod 0644 t1-agentdir/f'
docker rm -f "$C" >/dev/null

# ── 2b. a pre-3a volume that already had a /workspace/repo.git: rebuilt too, never trusted ──────
C=$P-forged
start "$C" "$P-forged" 60 && up "$C" || exit 1
log_check "forged repo.git: reused (rebuilt from its data), not re-cloned" "$C" \
  "entrypoint: reusing existing clone" "entrypoint: (cloning|re-cloning)"
check "forged repo.git: the planted commondir is gone, its hook and fsmonitor never ran, origin is REPO_CLONE_URL" "$C" <<'EOF'
[[ ! -e /workspace/repo.git/commondir && ! -e /workspace/common-hook-ran && ! -e /workspace/common-fsmonitor-ran ]] &&
[[ $(git config --file /workspace/repo.git/config remote.origin.url) == file:///origin/r.git ]] &&
! git config --file /workspace/repo.git/config core.fsmonitor &&
git --git-dir=/workspace/repo.git log --format=%s aidw/t1 | grep -qx unpushed-forged &&
[[ -z $(find /workspace/repo.git ! -user vscode -print -quit) ]] && ! ls -A /workspace /workspace/repo | grep aidw-trash
EOF
layout_checks "$C" "forged repo.git"
docker rm -f "$C" >/dev/null

# ── 2c. a git dir holding anything but plain files and dirs is never rebuilt, only re-cloned ────
# Each is planted in the old git dir the rebuild would take over: a symlinked refs/ (pointing at
# vscode's home, so a rebuild acting through it would carry /home/vscode/aidw into repo.git),
# a symlinked objects/info (pointing at the secrets dir, whose `alternates` a rebuild would
# delete), and a FIFO as HEAD in a pre-3a .git directory (a read of it would hang every boot).
odd_case() { # <name> <what> <plant script>
  plant "$P-forged" "$3" || { echo "FAIL - $2: could not plant it"; FAILS=$((FAILS + 1)); return; }
  start "$P-$1" "$P-forged" 60 && up "$P-$1" || return
  log_check "$2: the rebuild refuses it and a fresh clone provisions" "$P-$1" "could not be rebuilt -- re-cloning"
  check "$2: /home/vscode untouched (canary in place, aidw still vscode 0700), repo.git all plain, trash empty" "$P-$1" <<'EOF'
[[ $(cat /home/vscode/aidw/alternates) == canary && $(stat -c '%U %a' /home/vscode/aidw /home/vscode/tmp) == $'vscode 700\nvscode 700' ]] &&
[[ -f /workspace/repo.git/HEAD && -z $(find /workspace/repo.git ! \( -type f -o -type d \) -print -quit) ]] &&
[[ -z $(find /workspace/repo.git -name alternates -print -quit) ]] && ! ls -A /workspace /workspace/repo | grep aidw-trash
EOF
  docker rm -f "$P-$1" >/dev/null
}
odd_case odd-refs "symlinked refs/" 'cd /workspace/repo.git && mv refs refs.real && ln -s /home/vscode refs'
odd_case odd-info "symlinked objects/info" \
  'cd /workspace/repo.git/objects && mv info info.real && ln -s /home/vscode/aidw info'
odd_case odd-fifo "FIFO HEAD in a pre-3a .git directory" 'rm -rf /workspace/repo.git /workspace/repo/.git
  mkdir -p /workspace/repo/.git/objects /workspace/repo/.git/refs/heads && mkfifo /workspace/repo/.git/HEAD'

# ── 3. the same, now new-layout, volume provisions again: reused, not re-cloned ─────────────────
C=$P-reuse
start "$C" "$P-old" 60 && up "$C" || exit 1
log_check "new-layout volume: provisions again by reusing the clone (no clone, no migration)" "$C" \
  "entrypoint: reusing existing clone" "entrypoint: (cloning|migrating|re-cloning)"
check "new-layout volume: unpushed commit and untracked file still there" "$C" <<'EOF'
git --git-dir=/workspace/repo.git log --format=%s aidw/t1 | grep -qx unpushed && [[ $(cat /workspace/repo/sentinel.untracked) == keep ]]
EOF
check "new-layout volume: the agent's ownership pass made its own files group-writable again" "$C" <<'EOF'
[[ $(stat -c '%U %a' /workspace/repo/t1-agentdir) == 'agent 2775' && $(stat -c '%U %a' /workspace/repo/t1-agentdir/f) == 'agent 664' ]]
EOF
layout_checks "$C" "reused volume"

# ── 3b. nothing the agent leaves in the tree can stop the next provision ───────────────────────
# The deliberate case: the agent swaps the tree's `.git` file for a directory of its own, and leaves
# dirs vscode can't write into -- 0755, sticky, even 0000.
LOCK='rm -f .git && mkdir -p .git/sub t1-locked/sub t1-locked/shut && echo x > .git/sub/f && echo x > t1-locked/sub/f &&
  chmod 0755 .git/sub .git t1-locked/sub && chmod 0000 t1-locked/shut && chmod 1755 t1-locked'
docker exec "$C" sudo -n /opt/aidw/bin/run-as-agent run -- "$LOCK"
docker rm -f "$C" >/dev/null
C=$P-reuse2
start "$C" "$P-old" 60 && up "$C" || exit 1
log_check "agent-locked tree with a .git directory: the next provision still reuses the clone" "$C" \
  "entrypoint: reusing existing clone" "entrypoint: (cloning|re-cloning)"
check "agent-locked tree: .git is the git file again, the locked dirs are open, the trash is empty" "$C" <<'EOF'
[[ -f /workspace/repo/.git && $(cat /workspace/repo/.git) == 'gitdir: /workspace/repo.git' ]] &&
[[ $(stat -c '%U %a' /workspace/repo/t1-locked) == 'agent 2775' && $(stat -c %a /workspace/repo/t1-locked/shut) == 2770 ]] &&
git --git-dir=/workspace/repo.git log --format=%s aidw/t1 | grep -qx unpushed && ! ls -A /workspace /workspace/repo | grep aidw-trash
EOF
# The benign case: the same locked tree, then a reuse fetch that fails, so the fallback re-clone
# has to replace a tree vscode can't simply delete. The fetch fails because origin's main moved and
# a non-empty directory sits where the fetched ref must be written (git removes an empty one).
docker exec "$C" sudo -n /opt/aidw/bin/run-as-agent run -- "$LOCK"
docker exec "$C" sh -c 'mkdir -p /workspace/repo.git/refs/remotes/origin/main && touch /workspace/repo.git/refs/remotes/origin/main/blocked'
docker rm -f "$C" >/dev/null
docker run --rm -v "$P-origin:/origin" --entrypoint bash "$IMAGE" -c '
  set -e; git clone -q /origin/r.git /tmp/s; cd /tmp/s; echo 2 > second.txt; git add second.txt
  git -c user.name=t -c user.email=t@t commit -qm second; git push -q origin main' || echo "FAIL - could not move origin's main"
C=$P-reclone
start "$C" "$P-old" 15 && up "$C" || exit 1
log_check "agent-locked tree plus a failed reuse fetch: the fallback re-clone still provisions" "$C" \
  "fetch on reused clone failed -- re-cloning"
check "re-cloned: a fresh git dir and tree on the work branch, the locked tree gone, the trash empty" "$C" <<'EOF'
[[ -f /workspace/repo.git/HEAD && $(cat /workspace/repo/.git) == 'gitdir: /workspace/repo.git' && ! -e /workspace/repo/t1-locked ]] &&
[[ $(git --git-dir=/workspace/repo.git symbolic-ref --short HEAD) == aidw/t1 ]] && ! ls -A /workspace /workspace/repo | grep aidw-trash
EOF
layout_checks "$C" "re-cloned volume"

# ── 4. a restart in place: stale marker, deadline, and the entrypoint's own PATH ────────────────
# The agent plants a shim for every command the entrypoint runs in the mise shims dir it owns,
# which is on the image's PATH ahead of /usr/bin. With no new marker, the restarted entrypoint
# exits 124 after all its clone/rebuild/ownership work -- none of which may have run a shim.
docker exec "$C" sudo -n /opt/aidw/bin/run-as-agent run -- 'cd /opt/aidw/tools/mise && /usr/bin/mkdir -p shims &&
  for b in bash sh env git rm mv mkdir find chmod chgrp grep install mktemp head sudo tini sleep cat touch id stat; do
    printf "#!/bin/sh\necho \"\${0##*/}\" >> /tmp/aidw-t1-shim-ran-\$(/usr/bin/id -un)\nexec /usr/bin/\${0##*/} \"\$@\"\n" > shims/$b
  done && /usr/bin/chmod 0755 shims/*'
docker restart -t 1 "$C" >/dev/null
code=$(timeout 180 docker wait "$C")
[[ $code == 124 ]] && logs_have "$C" "network rule not applied within 15s" &&
  echo "ok   - restart: the stale marker is deleted, and with no new one the entrypoint exits 124 at the deadline" ||
  { echo "FAIL - restart: expected exit 124 at the network-rule deadline, got '${code}'"; FAILS=$((FAILS + 1)); }
for u in vscode agent; do
  if docker cp "$C:/tmp/aidw-t1-shim-ran-$u" - >/dev/null 2>&1; then
    echo "FAIL - restart: an agent-planted shim ran as $u during the entrypoint"; FAILS=$((FAILS + 1))
  else
    echo "ok   - restart: no agent-planted shim ran as $u during the entrypoint"
  fi
done

echo "# $FAILS failed"
exit "$FAILS"
