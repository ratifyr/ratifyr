#!/bin/bash
# Sandbox container entrypoint (architecture plan Section C/C.4). Runs as `vscode`, the platform
# user; every piece of repo content runs as `agent` through /opt/aidw/bin/run-as-agent (Auth
# Phase 3a, rulings R1/R4/R11 -- docs/superpowers/plans/2026-10-14-auth-phase-3a-agent-boundary.md).
#
# Responsibilities, in order:
#   1. Clone (or reuse -- /workspace may be a persistent named volume) REPO_BRANCH of the repo at
#      REPO_CLONE_URL into /workspace/repo, with its git dir SEPARATE at /workspace/repo.git
#      (vscode-owned, readable but never writable by the agent; the tree itself is group-shared),
#      authenticating with the clone credential via a one-shot git credential helper. The
#      credential arrives either as a pre-start file (~/.aidw-git-token, local Docker provider --
#      never in Config.Env, so `docker inspect` shows nothing) or as the GIT_USER_TOKEN env var
#      (Azure ACI secure env; env wins when both are present). Either way it is only ever passed
#      per-invocation via `git -c credential.helper=...`, never written to a persistent .gitconfig,
#      and both copies are destroyed before anything repo-supplied can run. A reused git dir --
#      including one from before the separate git dir, a real /workspace/repo/.git directory -- is
#      rebuilt from its data alone (objects and refs), never trusted as it stands. Skipped
#      entirely when REPO_CLONE_URL is unset, so this image is also usable as a bare sandbox for
#      exercising either CLI directly, without a target repo.
#   2. Set the tree's ownership (group aidw, group-writable) for both users' files.
#   3. Wait for the host to apply the network rule (/run/aidw/net.ok), then run the toolchain
#      bootstrap -- repo content -- as the agent.
#   4. exec `tini -- sleep infinity` so `tini` (not this script) becomes pid 1, with `sleep
#      infinity` as its one child, simply holding the container open. Nothing long-lived runs in
#      here for either provider: both Claude and Copilot are driven by a per-turn CLI exec from
#      outside the container (agent/src/sandbox/provider.py's wait_for_cli_ready, plus
#      claude_chat_model.py/copilot_chat_model.py), never by a persistent in-container server.
#      `exec` (not a backgrounded call) still matters -- it keeps `tini` as pid 1's actual
#      replacement so `docker stop`/ACI's equivalent deliver SIGTERM directly to it, which tini
#      then forwards to `sleep infinity`, instead of a wrapper shell that would have to relay the
#      signal itself. `tini` over a plain `exec sleep infinity` (its own earlier shape) because
#      every per-turn `docker exec`/`az container exec` health-check/tool invocation is a
#      short-lived process that gets reparented to pid 1 on exit -- a bare `sleep infinity` never
#      calls wait() and never reaps them, so they pile up as <defunct> zombies for the life of the
#      container (observed live: one new zombie roughly every ~30s, matching the host's own
#      polling cadence). `tini`, built for exactly this job, reaps every one.
#
# Ordering note (plan Section C.4): once devcontainer.json onCreateCommand/postCreateCommand
# support lands, it must run strictly after step 1's credential material is already gone and
# strictly before the active provider's own credential (COPILOT_GITHUB_TOKEN, ANTHROPIC_API_KEY or
# CLAUDE_CODE_OAUTH_TOKEN, whichever AGENT_PROVIDER selects) is relied upon by anything -- and, like bootstrap.sh, through
# run-as-agent: an untrusted repo's own postCreateCommand is repo content.
set -euo pipefail
# Only root-owned directories. The image's PATH starts with /opt/aidw/tools/mise/shims, which the
# agent owns: on a restart in place a shim it planted there (git, rm, find, sudo...) would otherwise
# run as vscode here. The same reason the shebang is /bin/bash, not `env bash`. bootstrap.sh still
# gets the image's PATH -- it runs as the agent.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# The network-rule marker (R11). The host applies the rule from outside the sandbox at every
# provision and reattach, then touches this file; a container restart keeps its writable layer, so
# a marker from the previous boot -- whose rule died with the old network namespace -- is deleted
# FIRST, before the host can have written this boot's.
NET_MARKER=/run/aidw/net.ok
rm -f "$NET_MARKER"

WORKSPACE_DIR="/workspace/repo"
GIT_DIR_PATH="/workspace/repo.git"
LAUNCHER=/opt/aidw/bin/run-as-agent
# The work tree is shared: every file group aidw and group-writable, so both users can edit what
# the other wrote. umask 002 keeps what this script creates that way.
umask 002

# Every git call here names the git dir and work tree explicitly: the tree's `.git` FILE is
# agent-writable, so the platform never lets git discover the repo through it.
g() { git --git-dir="$GIT_DIR_PATH" --work-tree="$WORKSPACE_DIR" "$@"; }

# Ownership pass (R4), run once per owner because only a file's owner may chmod/chgrp it: as vscode
# here, as agent through the launcher (verify mode: root-owned PATH, so the pass itself can't be
# shadowed). Directories get owner and group rwx and setgid, so new entries inherit group aidw,
# and lose the sticky bit, under which only an entry's owner may remove it. The directory step
# goes first and runs per directory (`\;`) as find reaches it, so a directory the agent locked
# (0700, even 0000) is opened before find tries to descend. Only entries that need a change are
# touched -- node_modules makes this tree large. The paths are globbed by the shell that runs the
# pass, never spliced into it here, so an agent-chosen name can't inject into a vscode command.
# Never fatal.
# shellcheck disable=SC2016 # expanded by the shell that runs it, as each owner
OWN_PASS='own() { u=$(id -un)
find "$@" -user "$u" -type d \( ! -perm -2770 -o -perm -1000 \) -exec chmod u+rwx,g+rwxs,-t {} \;
find "$@" -user "$u" ! -group aidw -exec chgrp -h aidw {} +
find "$@" -user "$u" -type f ! -perm -060 -exec chmod g+rw {} +
}; own'
own_pass() { # $1 = vscode | agent
  if [[ $1 == vscode ]]; then
    sh -c "$OWN_PASS /workspace/repo"
  else
    sudo -n "$LAUNCHER" verify -- "$OWN_PASS /workspace/repo"
  fi || echo "entrypoint: ownership pass ($1) reported errors -- continuing" >&2
}

# Nothing here deletes a tree outright: agent-written content can make `rm -rf` fail (an agent dir
# vscode may not write into), and under `set -e` that used to stop every later provision of the
# volume. A path is renamed aside within its own parent -- which needs write on the parent only,
# always vscode's here -- and the trash is emptied afterwards, best effort: the agent first opens
# up its own dirs in it, then vscode removes it all. Anything left is retried next boot.
TRASH_GLOBS='/workspace/*.aidw-trash-* /workspace/repo/.git.aidw-trash-*'
discard() {
  if [[ -e $1 || -L $1 ]]; then mv -T -- "$1" "$1.aidw-trash-$RANDOM$RANDOM"; fi
}
empty_trash() {
  sudo -n "$LAUNCHER" verify -- "$OWN_PASS $TRASH_GLOBS" >/dev/null 2>&1 || true
  # shellcheck disable=SC2086 # the globs must expand here
  rm -rf -- $TRASH_GLOBS 2>/dev/null || echo "entrypoint: some discarded files could not be removed -- continuing" >&2
}

# Local Docker provider delivers the clone credential as a pre-start file (never in Config.Env,
# so `docker inspect` shows nothing); Azure ACI delivers it as a secure env var. Env wins when
# both are present. The file is deleted unconditionally, clone or no clone.
GIT_TOKEN_FILE="$HOME/.aidw-git-token"
if [[ -z "${GIT_USER_TOKEN:-}" && -f "$GIT_TOKEN_FILE" ]]; then
  GIT_USER_TOKEN="$(cat "$GIT_TOKEN_FILE")"
fi
rm -f "$GIT_TOKEN_FILE"

if [[ -n "${REPO_CLONE_URL:-}" ]]; then
  if [[ -z "${GIT_USER_TOKEN:-}" ]]; then
    echo "entrypoint: REPO_CLONE_URL set but no clone credential (env or token file) -- refusing to clone anonymously" >&2
    exit 1
  fi

  # Platform scratch lives in vscode's own 0700 home, never /tmp, where the agent could pre-create
  # or watch the name (R3).
  install -d -m 0700 "$HOME/tmp"
  CRED_HELPER_SCRIPT="$(mktemp -p "$HOME/tmp")"
  trap 'rm -f "$CRED_HELPER_SCRIPT"' EXIT

  cat > "$CRED_HELPER_SCRIPT" <<EOF
#!/bin/sh
echo "username=x-access-token"
echo "password=${GIT_USER_TOKEN}"
EOF
  chmod 700 "$CRED_HELPER_SCRIPT"

  : "${REPO_BRANCH:?REPO_BRANCH is required when REPO_CLONE_URL is set}"

  # The pipeline never commits on the user's selected branch: it works on this session's own
  # unique work branch (ai-dev-workflow/<session_id>, agent/src/branch_naming.py), computed once by
  # the agent and passed in via this env var -- never derived here. One branch per session means
  # this session is the branch's only writer, so git_ops.push_head is a plain --force.
  : "${WORK_BRANCH:?WORK_BRANCH is required when REPO_CLONE_URL is set}"

  fresh_clone() {
    cd /
    discard "$WORKSPACE_DIR"
    discard "$GIT_DIR_PATH"
    echo "entrypoint: cloning ${REPO_CLONE_URL} (branch ${REPO_BRANCH}) into ${WORKSPACE_DIR}"
    git -c credential.helper="$CRED_HELPER_SCRIPT" clone --separate-git-dir="$GIT_DIR_PATH" \
      --branch "$REPO_BRANCH" --single-branch "$REPO_CLONE_URL" "$WORKSPACE_DIR"
  }

  # A reused git dir is never trusted as it stands. Before Auth Phase 3a the agent ran as vscode,
  # so on an old volume it could have written anything in .git, or in a /workspace/repo.git of its
  # own making: a config that runs code (fsmonitor, filter drivers, a credential helper, an
  # include, an origin URL pointing anywhere), hooks, a `commondir` that git follows even under an
  # explicit --git-dir, alternates, replace refs. So on EVERY reuse the git dir is rebuilt from an
  # allowlist of what is pure data -- objects (minus alternates), the heads/remotes/tags refs and
  # the platform's own refs/aidw, packed-refs lines for those namespaces, a well-formed HEAD -- into
  # a fresh `git init`, with origin set to REPO_CLONE_URL. Unpushed commits survive; everything
  # else in the old dir goes to the trash. Since 3a the agent can't write the git dir at all, so a
  # rebuild of a 3a-made one loses nothing but reflogs and index stat data.
  #
  # Everything taken over is checked FIRST, before anything is moved, removed or read: it must be
  # plain files and directories of vscode's only, with no hardlink (one shared with a tree file
  # would turn group-writable in the ownership pass). A symlink anywhere in it -- refs itself,
  # objects/info, a single ref -- would make the mv/rm below act on its target instead (outside
  # /workspace, an mv across filesystems even copies the target in and deletes the original), and
  # a FIFO would hang a read on every boot. Anything odd, or any find error, fails the rebuild, and
  # a fresh clone follows.
  rebuild_git_dir() { # $1 = the previous git dir, already renamed aside
    local old=$1 ns head_ref odd
    local valid_head='^(ref: refs/heads/[^[:space:]]+|[0-9a-f]{40})$'
    local parts=("$old/HEAD" "$old/objects" "$old/refs")
    if [[ -e $old/packed-refs || -L $old/packed-refs ]]; then parts+=("$old/packed-refs"); fi
    [[ -d $old && ! -L $old ]] || return 1
    odd=$(find "${parts[@]}" \( ! \( -type f -o -type d \) -o ! -user vscode -o -type f -links +1 \) -print -quit) &&
      [[ -z $odd && -f $old/HEAD && -d $old/objects && -d $old/refs ]] || return 1
    git -c init.defaultBranch=main init --quiet --bare "$GIT_DIR_PATH" &&
      git --git-dir="$GIT_DIR_PATH" config core.bare false &&
      git --git-dir="$GIT_DIR_PATH" config core.logallrefupdates true &&
      rm -rf "$GIT_DIR_PATH/objects" && mv -T -- "$old/objects" "$GIT_DIR_PATH/objects" || return 1
    rm -f "$GIT_DIR_PATH/objects/info/alternates" "$GIT_DIR_PATH/objects/info/http-alternates"
    for ns in heads remotes tags aidw; do
      if [[ -d $old/refs/$ns ]]; then
        rm -rf "$GIT_DIR_PATH/refs/$ns" && mv -T -- "$old/refs/$ns" "$GIT_DIR_PATH/refs/$ns" || return 1
      fi
    done
    # Without the header and the ^peel lines, git reads packed-refs as unsorted and peels on demand.
    if [[ -f $old/packed-refs ]]; then
      grep -E '^[0-9a-f]{40} refs/(heads|remotes|tags|aidw)/[^[:space:]]+$' "$old/packed-refs" \
        > "$GIT_DIR_PATH/packed-refs" || true
    fi
    head_ref=$(head -c 200 "$old/HEAD" 2>/dev/null || true)
    [[ $head_ref =~ $valid_head ]] || head_ref="ref: refs/heads/$REPO_BRANCH"
    printf '%s\n' "$head_ref" > "$GIT_DIR_PATH/HEAD" &&
      git --git-dir="$GIT_DIR_PATH" remote add origin "$REPO_CLONE_URL" &&
      git --git-dir="$GIT_DIR_PATH" config remote.origin.fetch "+refs/heads/${REPO_BRANCH}:refs/remotes/origin/${REPO_BRANCH}"
  }

  # Points the tree at the rebuilt git dir: its `.git` file (agent-writable, so possibly a dir or a
  # symlink by now) is renamed aside rather than removed or written through, and the index -- not
  # carried over -- is rebuilt from HEAD without touching the files.
  reattach_tree() {
    mkdir -p "$WORKSPACE_DIR" &&
      discard "$WORKSPACE_DIR/.git" &&
      printf 'gitdir: %s\n' "$GIT_DIR_PATH" > "$WORKSPACE_DIR/.git" &&
      g read-tree HEAD
  }

  # /workspace may be a reused named volume: a prior session's clone (reuse it), a clone from
  # before the separate git dir (migrate it -- the same rebuild, from /workspace/repo/.git), a
  # corrupt or partial clone (re-clone), or empty (fresh clone). An existing clone is recognised by
  # its git dir's HEAD, never by `-d .git` -- that is the agent's to forge. Reuse is best-effort
  # end-to-end; re-clone is the correctness backstop -- a volume must never be able to crash-loop
  # the container. A reused clone may hold uncommitted droppings from a killed run; the pipeline's
  # own reset-hard paths handle dirty trees, so no `git clean`.
  #
  # Pre-3a the agent could write /workspace itself, so a symlink standing in for either path is
  # never followed: it goes to the trash, and what it stood for is cloned afresh.
  if [[ -L $WORKSPACE_DIR ]]; then discard "$WORKSPACE_DIR"; fi
  if [[ -L $GIT_DIR_PATH ]]; then discard "$GIT_DIR_PATH"; fi
  # Then the agent opens up its own directories in the tree: one without group write would make
  # vscode's checkout below fail, and the fallback re-clone then throw away unpushed commits.
  if [[ -d $WORKSPACE_DIR ]]; then own_pass agent; fi
  old_git_dir=""
  if [[ -f "$GIT_DIR_PATH/HEAD" ]]; then
    echo "entrypoint: reusing existing clone in ${WORKSPACE_DIR} (git dir rebuilt from its data)"
    old_git_dir=$GIT_DIR_PATH
  elif [[ -d "$WORKSPACE_DIR/.git" && ! -L "$WORKSPACE_DIR/.git" ]]; then
    echo "entrypoint: migrating ${WORKSPACE_DIR}/.git to ${GIT_DIR_PATH}"
    old_git_dir=$WORKSPACE_DIR/.git
  fi
  if [[ -n $old_git_dir ]]; then
    trashed_git_dir="$GIT_DIR_PATH.aidw-trash-$RANDOM$RANDOM"
    if mv -T -- "$old_git_dir" "$trashed_git_dir" && discard "$GIT_DIR_PATH" &&
        rebuild_git_dir "$trashed_git_dir" && reattach_tree; then
      # origin was just set to REPO_CLONE_URL by the rebuild -- never a URL the old config named.
      if ! g -c credential.helper="$CRED_HELPER_SCRIPT" \
          fetch origin "+refs/heads/${REPO_BRANCH}:refs/remotes/origin/${REPO_BRANCH}"; then
        echo "entrypoint: fetch on reused clone failed -- re-cloning"
        fresh_clone
      fi
    else
      echo "entrypoint: the reused git dir could not be rebuilt -- re-cloning"
      fresh_clone
    fi
  else
    fresh_clone
  fi
  cd "$WORKSPACE_DIR"

  # Work-branch setup. Must run BEFORE the credential material is destroyed below -- the
  # existence probe and fetch both need auth. `git ls-remote --exit-code` guards the fetch: a
  # plain fetch of a missing ref exits non-zero and would kill the container under `set -e`.
  #
  # This session's own unique work branch -- origin is still treated as the source of truth (not
  # "whichever local copy is newest") because a human can merge-and-delete this branch out from
  # under a still-resumable session between runs, or this container can be recreated against a
  # reused workspace volume that's behind. Any failure in the reuse-side checkout falls back to a
  # full re-clone rather than crash-looping the volume.
  if ! (
    if g -c credential.helper="$CRED_HELPER_SCRIPT" \
        ls-remote --exit-code origin "refs/heads/${WORK_BRANCH}" >/dev/null 2>&1; then
      echo "entrypoint: fetching origin's copy of work branch ${WORK_BRANCH}"
      g -c credential.helper="$CRED_HELPER_SCRIPT" \
        fetch origin "+refs/heads/${WORK_BRANCH}:refs/remotes/origin/${WORK_BRANCH}"

      if g merge-base --is-ancestor "origin/${WORK_BRANCH}" "origin/${REPO_BRANCH}"; then
        # Post-merge reset: the work branch's PR was merged (its tip is already contained in the
        # base branch), so keeping it around would re-surface already-merged commits in every
        # later PR. Operational assumption: GitHub auto-delete-branch-on-merge is enabled, so
        # origin normally won't even have this ref anymore by the time we get here -- this is the
        # defensive path for when it still does (or auto-delete is off).
        #
        # Guarded the same way the sibling (not-merged) branch below guards its reset: only safe
        # to discard the local branch when local has nothing beyond origin's (already-merged)
        # copy. A prior push can fail (log-and-continue) after this session committed locally but
        # before the PR merged upstream -- resetting unconditionally here would silently destroy
        # that unpushed work the next time this container is recreated.
        if g show-ref --verify --quiet "refs/heads/${WORK_BRANCH}" && \
            ! g merge-base --is-ancestor "refs/heads/${WORK_BRANCH}" "origin/${WORK_BRANCH}"; then
          echo "entrypoint: work branch ${WORK_BRANCH} is merged upstream but has unpushed local commits -- keeping local instead of resetting"
          g checkout "$WORK_BRANCH"
        else
          echo "entrypoint: work branch ${WORK_BRANCH} is already merged into ${REPO_BRANCH} -- recreating from ${REPO_BRANCH}"
          g checkout -B "$WORK_BRANCH" "origin/${REPO_BRANCH}"
        fi
      elif g show-ref --verify --quiet "refs/heads/${WORK_BRANCH}"; then
        echo "entrypoint: work branch ${WORK_BRANCH} exists locally -- reconciling with origin"
        g checkout "$WORK_BRANCH"
        if g merge-base --is-ancestor HEAD "origin/${WORK_BRANCH}"; then
          # Origin is at or ahead of local -- this session's own branch, but a human (or a stale
          # push from before this container was recreated) moved origin further than this volume's
          # own copy since we last saw it. Local has nothing origin lacks, so this is always a
          # fast-forward.
          g reset --hard "origin/${WORK_BRANCH}"
        fi
        # Else: local is ahead of origin (this session's own unpushed commits) -- keep local, the
        # next push carries them.
      else
        echo "entrypoint: work branch ${WORK_BRANCH} exists on origin -- checking it out"
        g checkout -b "$WORK_BRANCH" "origin/${WORK_BRANCH}"
      fi
    elif g show-ref --verify --quiet "refs/heads/${WORK_BRANCH}"; then
      g checkout "$WORK_BRANCH"
    else
      # Base on the freshly fetched REPO_BRANCH, never whatever HEAD a previous session left
      # checked out (which may be a stale work branch, or REPO_BRANCH from a since-changed
      # PR target).
      echo "entrypoint: creating work branch ${WORK_BRANCH} off ${REPO_BRANCH}"
      g checkout -b "$WORK_BRANCH" "origin/${REPO_BRANCH}"
    fi
  ); then
    echo "entrypoint: work-branch setup failed on reused clone -- re-cloning from scratch"
    fresh_clone
    cd "$WORKSPACE_DIR"
    g checkout -b "$WORK_BRANCH" "origin/${REPO_BRANCH}"
  fi

  rm -f "$CRED_HELPER_SCRIPT"
  trap - EXIT
  unset GIT_USER_TOKEN

  # Keep tool output out of the repo's git status: info/exclude is local to this clone, never
  # committed, and never edits a file the repo actually tracks. Written here, by the platform --
  # the agent can't write the git dir (it used to be bootstrap.sh's job).
  # Deliberately NOT excluding bin/ or obj/: `git add -- <path>` fails on an ignored path without
  # -f, so excluding them would break git_ops.commit_paths for a repo that genuinely keeps source
  # under bin/.
  mkdir -p "$GIT_DIR_PATH/info"
  touch "$GIT_DIR_PATH/info/exclude"
  # The last pattern: a replaced `.git` the trash couldn't empty must never be committed.
  for pattern in "node_modules/" ".venv/" ".mise/" "agent-work/" "/.git.aidw-trash-*"; do
    # grep-then-append: this runs on every boot, and an unconditional append would grow the file
    # without bound.
    grep -qxF "$pattern" "$GIT_DIR_PATH/info/exclude" || echo "$pattern" >> "$GIT_DIR_PATH/info/exclude"
  done

  # The git dir (R4): vscode:aidw 0750 at the top, so only the two users can enter it; inside,
  # files keep group vscode and the agent reads them through the OTHER bits, which a umask of 002
  # (this script's, and the platform's git) never makes writable. Group aidw inside would hand the
  # agent the group-write bit every platform git write creates.
  chgrp aidw "$GIT_DIR_PATH" && chmod 0750 "$GIT_DIR_PATH" || \
    echo "entrypoint: could not set ${GIT_DIR_PATH}'s ownership -- continuing" >&2
  find "$GIT_DIR_PATH" -mindepth 1 ! -type l \( -perm /0002 -o ! -perm -0004 -o -type d ! -perm -0001 \) \
    -exec chmod o+rX,o-w {} + || echo "entrypoint: git dir permission pass reported errors -- continuing" >&2
  chmod 0755 /workspace 2>/dev/null || true
  own_pass vscode
  own_pass agent
  empty_trash

  # No repo content runs before the host has applied the network rule (R11). Exit 124, like
  # timeout(1), at the deadline: a sandbox the rule never reached must not boot.
  NET_DEADLINE=$((SECONDS + ${AIDW_NET_READY_TIMEOUT:-300}))
  echo "entrypoint: waiting for the network rule (${NET_MARKER})"
  until [[ -e "$NET_MARKER" ]]; do
    if (( SECONDS >= NET_DEADLINE )); then
      echo "entrypoint: network rule not applied within ${AIDW_NET_READY_TIMEOUT:-300}s -- exiting" >&2
      exit 124
    fi
    sleep 1
  done

  # Toolchain bootstrap runs here specifically: after the credential material is gone and the
  # network rule is in (it acts on repo-supplied content, so it runs as the agent and must never
  # see the token) and before the first agent turn (so a repo's pinned Node/.NET version is already
  # installed for every later build and test). Non-fatal by design -- see bootstrap.sh's own header.
  sudo -n "$LAUNCHER" run -- "/usr/local/bin/ai-dev-workflow-bootstrap.sh $WORKSPACE_DIR" || \
    echo "entrypoint: bootstrap reported a failure -- continuing (a missing toolchain surfaces as a real build error later)" >&2
else
  echo "entrypoint: REPO_CLONE_URL not set -- skipping clone, starting a bare sandbox"
  mkdir -p "$WORKSPACE_DIR"
  own_pass vscode
  own_pass agent
  cd "$WORKSPACE_DIR"
fi

# One shape for every provider: clone, bootstrap, exec tini (holding sleep infinity). Neither CLI
# is started here -- both are driven by a per-turn `docker exec`/`az container exec` from outside
# (see this file's own header comment, responsibility #4) -- so the only provider-specific thing left is
# which credential gets warned about when empty. An unrecognized AGENT_PROVIDER value falls
# through to the copilot-shaped warning below rather than crashing the container here (an
# unrecognized value fails the [[ == "claude" ]] test, so it lands in the else arm);
# chat_model.py's own dispatch already raises ValueError the moment a session actually tries to
# use it, which is the right layer to fail loudly at, not this script.
AGENT_PROVIDER="${AGENT_PROVIDER:-claude}"
if [[ "$AGENT_PROVIDER" == "claude" ]]; then
  # Claude authenticates with ANTHROPIC_API_KEY (the org's key) or CLAUDE_CODE_OAUTH_TOKEN (the
  # session starter's own subscription token); the agent sets exactly one (runtime_auth_env).
  if [[ -z "${ANTHROPIC_API_KEY:-}" && -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]; then
    echo "entrypoint: WARNING -- neither ANTHROPIC_API_KEY nor CLAUDE_CODE_OAUTH_TOKEN is set;" \
         "the claude runtime will start but any session creation will fail auth" >&2
  fi
else
  # COPILOT_GITHUB_TOKEN, not COPILOT_SDK_AUTH_TOKEN (task-12-report.md BUG B) and not plain
  # GITHUB_TOKEN either (task-12b fix-round-1): this warning used to check the old SDK-server
  # process's env var, which the real `copilot` CLI (v1.0.79) never reads at all -- it reads
  # COPILOT_GITHUB_TOKEN/GH_TOKEN/GITHUB_TOKEN (see local_docker.py/azure_aci.py's own fix for the
  # same root cause). COPILOT_GITHUB_TOKEN specifically, not plain GITHUB_TOKEN: `gh` (installed in
  # this image) and git credential helpers auto-authenticate from a plain GITHUB_TOKEN/GH_TOKEN
  # with zero extra config, which would silently hand the shared fleet PAT to `gh`/git/any
  # repo-supplied script under a turn already running --no-ask-user -- exactly the ambient
  # long-lived credential exposure this image's own credential handling elsewhere (the one-shot git
  # token file above, destroyed before repo content runs) is designed to avoid. Left checking a
  # stale name, this warning would stay silent on a genuinely-empty COPILOT_GITHUB_TOKEN and could
  # fire falsely if some other name alone were ever set -- same symptom as the bug itself, not a
  # separate one.
  if [[ -z "${COPILOT_GITHUB_TOKEN:-}" ]]; then
    echo "entrypoint: WARNING -- COPILOT_GITHUB_TOKEN is empty; the copilot runtime will start" \
         "but any session creation will fail auth" >&2
  fi
fi

exec tini -- sleep infinity
