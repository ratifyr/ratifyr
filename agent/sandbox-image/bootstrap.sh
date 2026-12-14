#!/usr/bin/env bash
# Per-repo toolchain bootstrap (called by entrypoint.sh, after the clone, after the git credential
# material has been destroyed and after the network rule is in -- the ordering entrypoint.sh's own
# header prescribes for anything that acts on repo-supplied content). It runs as the `agent` user,
# through /opt/aidw/bin/run-as-agent (Auth Phase 3a): it executes what the repo declares.
#
# What this is for: the sandbox image is immutable and deliberately small, so it cannot ship every
# toolchain every repo needs. This installs the ones a repo *declares for itself* into /opt/aidw,
# outside the source tree, and records what it found so the image can be improved from evidence
# rather than guesswork.
#
# Three rules this script exists to keep:
#   1. Nothing is written into the repo. Toolchains go to /opt/aidw/tools/{mise,python,dotnet} (the
#      agent owns those three); the only file written under the clone is this script's own report in
#      agent-work/. The git dir's info/exclude is the entrypoint's to write -- the agent can't.
#   2. Only repo-declared versions are installed, and only from mise's own tool registry. A
#      mise.toml naming an arbitrary asdf plugin git URL is third-party shell that would run here,
#      automatically, before anything else in the container -- refused and recorded instead.
#   3. Failure is never fatal. A missing toolchain surfaces later as a real build error with a real
#      message, which is strictly more useful than a container that refuses to start.
set -uo pipefail

WORKSPACE_DIR="${1:-/workspace/repo}"
REPORT_PATH="${WORKSPACE_DIR}/agent-work/toolchain-bootstrap.json"
INSTALL_TIMEOUT_SECONDS="${AIDW_BOOTSTRAP_TIMEOUT:-600}"

cd "$WORKSPACE_DIR" 2>/dev/null || { echo "bootstrap: no workspace at ${WORKSPACE_DIR} -- skipping"; exit 0; }

mkdir -p "$(dirname "$REPORT_PATH")"

tools_json=""
record() { # key requested source in_image installed error
  local entry
  entry=$(printf '"%s":{"requested":"%s","source":"%s","in_image":%s,"installed":%s,"error":"%s"}' \
    "$1" "$2" "$3" "$4" "$5" "${6//\"/\'}")
  tools_json="${tools_json:+${tools_json},}${entry}"
}

# ── 2. Repo-declared toolchains ───────────────────────────────────────────────────────────────
MISE_FILE=""
for candidate in mise.toml .mise.toml .tool-versions .nvmrc .node-version; do
  [[ -f "$candidate" ]] && { MISE_FILE="$candidate"; break; }
done

if [[ -n "$MISE_FILE" ]]; then
  # Registry-only. A plugin/git URL in the config means the repo is asking us to execute code from
  # somewhere mise does not vouch for -- refuse rather than run it.
  if grep -qE '^\s*\[plugins\]|(git|https?)://.*\.git' "$MISE_FILE" 2>/dev/null; then
    echo "bootstrap: ${MISE_FILE} references a non-registry plugin source -- refusing (registry tools only)" >&2
    record "mise" "$(head -c 200 "$MISE_FILE" | tr '\n' ' ')" "$MISE_FILE" "false" "false" "non-registry plugin source refused"
  else
    echo "bootstrap: installing toolchains declared in ${MISE_FILE}"
    start=$SECONDS
    if timeout "$INSTALL_TIMEOUT_SECONDS" mise install --yes >/tmp/mise-install.log 2>&1; then
      echo "bootstrap: mise install completed in $((SECONDS - start))s"
      record "mise" "$(tr '\n' ' ' < "$MISE_FILE" | head -c 200)" "$MISE_FILE" "false" "true" ""
    else
      echo "bootstrap: mise install failed (non-fatal) -- see /tmp/mise-install.log" >&2
      record "mise" "$(tr '\n' ' ' < "$MISE_FILE" | head -c 200)" "$MISE_FILE" "false" "false" "$(tail -c 300 /tmp/mise-install.log | tr '\n' ' ')"
    fi
  fi
fi

# package.json `engines.node`, when no version file above named a Node. npm's own semver (inside the
# default Node's npm) picks the newest baked version the range allows -- the offline fast path -- else
# the lowest major it allows, installed on demand. The choice goes into the agent's own global mise
# config (~/.config/mise/config.toml, never the repo), so every later Node command in this session
# resolves it; the newest baked Node satisfying the range needs nothing at all.
if [[ -z "$MISE_FILE" && -f package.json ]]; then
  engines_node=$(/usr/local/bin/node -e 'try { const e = require(process.argv[1]).engines; process.stdout.write(e && typeof e.node === "string" ? e.node : ""); } catch {}' "$PWD/package.json" 2>/dev/null)
  if [[ -n "$engines_node" ]]; then
    pick=$(/usr/local/bin/node -e '
      const fs = require("fs"), path = require("path");
      const semver = require(path.join(path.dirname(fs.realpathSync("/usr/local/bin/npm")), "..", "node_modules", "semver"));
      const [range, dir] = process.argv.slice(1);
      if (!semver.validRange(range)) { process.stdout.write("invalid"); process.exit(0); }
      const hit = semver.maxSatisfying(fs.readdirSync(dir).filter((v) => semver.valid(v)), range);
      const min = semver.minVersion(range);
      process.stdout.write(hit ? `baked ${hit}` : min ? `demand ${min.major}` : "invalid");' \
      "$engines_node" "${MISE_SYSTEM_DATA_DIR:-/usr/local/share/mise}/installs/node" 2>/dev/null)
    default_node=$(/usr/local/bin/node --version 2>/dev/null | sed 's/^v//')
    case "$pick" in
      "baked ${default_node}")
        record "node" "$engines_node" "package.json engines" "true" "true" "" ;;
      baked\ *|demand\ *)
        version="${pick#* }"
        echo "bootstrap: package.json engines.node ${engines_node} -> node@${version}"
        if timeout "$INSTALL_TIMEOUT_SECONDS" mise use --global --yes "node@${version}" >/tmp/mise-engines.log 2>&1; then
          record "node" "$engines_node" "package.json engines" "$([[ $pick == baked* ]] && echo true || echo false)" "true" ""
        else
          echo "bootstrap: node@${version} for engines.node failed (non-fatal) -- see /tmp/mise-engines.log" >&2
          record "node" "$engines_node" "package.json engines" "false" "false" "$(tail -c 300 /tmp/mise-engines.log | tr '\n' ' ')"
        fi ;;
      *)
        record "node" "$engines_node" "package.json engines" "false" "false" "not a semver range npm understands" ;;
    esac
  fi
fi

# Python: .python-version, else pyproject.toml's requires-python. A baked CPython (/usr/local/bin/
# python3.<minor>) or Ubuntu's python3 that satisfies it is found offline; anything else is installed
# on demand by uv into the session's UV_PYTHON_INSTALL_DIR (python3.<minor> on PATH via UV_PYTHON_BIN_DIR).
# uv-managed projects read .python-version themselves; this makes the interpreter exist.
py_request="" py_source=""
if [[ -f .python-version ]]; then
  py_request=$(grep -vE '^\s*(#|$)' .python-version | head -1 | tr -d '[:space:]') py_source=".python-version"
elif [[ -f pyproject.toml ]]; then
  py_request=$(python3 -I -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb")).get("project", {}).get("requires-python", ""))' 2>/dev/null) py_source="pyproject.toml"
fi
if [[ -n "$py_request" ]]; then
  if uv python find --no-python-downloads "$py_request" >/tmp/uv-python.log 2>&1; then
    record "python" "$py_request" "$py_source" "true" "true" ""
  else
    echo "bootstrap: ${py_source} asks for Python ${py_request} -- installing"
    start=$SECONDS
    if timeout "$INSTALL_TIMEOUT_SECONDS" uv python install "$py_request" >/tmp/uv-python.log 2>&1; then
      echo "bootstrap: Python ${py_request} installed in $((SECONDS - start))s"
      record "python" "$py_request" "$py_source" "false" "true" ""
    else
      echo "bootstrap: Python ${py_request} install failed (non-fatal) -- see /tmp/uv-python.log" >&2
      record "python" "$py_request" "$py_source" "false" "false" "$(tail -c 300 /tmp/uv-python.log | tr '\n' ' ')"
    fi
  fi
fi

# global.json pins a .NET SDK version, and mise does not read it (nor is .NET one of mise's core
# tools) -- so it gets its own branch via Microsoft's own installer, into the same prefix. Both baked
# majors' SDKs sit side by side in /opt/dotnet, so a pin to either one resolves there, offline; an SDK
# installed here lands in tools/dotnet, first on the image PATH, whose muxer then answers.
if [[ -f global.json ]]; then
  sdk_version=$(grep -oE '"version"\s*:\s*"[^"]+"' global.json | head -1 | grep -oE '[0-9][^"]*')
  installed_version=$(dotnet --version 2>/dev/null || echo "")
  if [[ -n "$sdk_version" && "$installed_version" != "$sdk_version"* ]]; then
    echo "bootstrap: global.json pins .NET SDK ${sdk_version} (image has ${installed_version:-none}) -- installing"
    start=$SECONDS
    if curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh \
       && timeout "$INSTALL_TIMEOUT_SECONDS" bash /tmp/dotnet-install.sh \
            --version "$sdk_version" --install-dir "${AIDW_TOOLS_DIR:-/opt/aidw/tools}/dotnet" \
            >/tmp/dotnet-install.log 2>&1; then
      export PATH="${AIDW_TOOLS_DIR:-/opt/aidw/tools}/dotnet:$PATH"
      echo "bootstrap: .NET SDK ${sdk_version} installed in $((SECONDS - start))s"
      record "dotnet" "$sdk_version" "global.json" "false" "true" ""
    else
      echo "bootstrap: .NET SDK ${sdk_version} install failed (non-fatal)" >&2
      record "dotnet" "$sdk_version" "global.json" "false" "false" "$(tail -c 300 /tmp/dotnet-install.log 2>/dev/null | tr '\n' ' ')"
    fi
  elif [[ -n "$sdk_version" ]]; then
    record "dotnet" "$sdk_version" "global.json" "true" "true" ""
  fi
fi

# ── 2c. Baseline sandbox tool availability ────────────────────────────────────────────────────
# Deterministic ground truth for "is X even on PATH in this container" -- independent of what this
# repo declares (section 2 above only records tools THIS repo asked mise/dotnet to install).
# Exists because a drafting/audit session otherwise has to guess or grep for a tool's presence, and
# guessing gets it wrong: observed live (session f0fef8ba, income-investor) a Playwright webServer
# config was written with `uv run uvicorn ...` for a FastAPI backend that only ever had a plain
# requirements.txt, and `uv` genuinely is not installed in this image (only its cache dir is
# reserved) -- silently breaking e2e end-to-end. Extend this list when the image gains a new
# package manager / runtime; a probe costs nothing and a missing entry just reads "unknown" rather
# than lying either way.
available_json=""
for bin in python3 pip3 pip uv poetry pipenv node npm npx pnpm yarn dotnet git; do
  if command -v "$bin" >/dev/null 2>&1; then
    present="true"
  else
    present="false"
  fi
  available_json="${available_json:+${available_json},}\"${bin}\":${present}"
done

# ── 2d. Baked-in Playwright build ─────────────────────────────────────────────────────────────
# The sandbox image bakes exactly ONE Playwright browser build at image-build time (see the
# Dockerfile's PLAYWRIGHT_VERSION arg); a target repo's own `@playwright/test` in package.json
# must match it exactly or e2e fails at RUN time with "browserType.launch: Executable doesn't
# exist" / a version-mismatch error. That build-time ARG is not itself visible at runtime, so
# this queries the REAL installed version directly (ground truth over a possibly-stale literal)
# rather than trusting a value baked into prompt text. Exists because this exact version string
# was previously hand-duplicated across four files (the Dockerfile, one SKILL.md, two prompts)
# with no mechanism keeping them in sync -- observed live (session f0fef8ba, income-investor) a
# draft session hit a live browser-revision mismatch and had to debug and retry its e2e run.
playwright_version=$(playwright --version 2>/dev/null | sed -E 's/^Version //' | tr -d '\n')
playwright_browsers_path="${PLAYWRIGHT_BROWSERS_PATH:-}"

# ── 2e. Security/quality tool manifest -- build-time path+version, runtime liveness check ───────
# The Dockerfile bakes /opt/aidw/tools/manifest.json at image-build time: each analyzer this image runs
# itself (repomix, and the quick checks' bandit and eslint), with its path, its argv and, for repomix,
# its `--version` line. bandit and eslint live on the scan image's read-only mount
# (/opt/ratifyr/codescan, scan_box.quick_tools_args), so their versions are read here, at each start.
# A build-time snapshot alone can't catch a tool that broke LATER in this specific container's life --
# observed live (run f0fef8ba): semgrep/interrogate both read "ok" at this same run's own baseline scan
# and "missing" minutes later in the SAME container -- so this re-checks each path is present+executable
# RIGHT NOW and folds the facts into one per-tool record, read back by preflight_nodes.record_toolchain
# into manifest.json's `toolchain.security_tools` -- visible minutes into a run. Best-effort: a
# missing/unreadable baked manifest (an older image, or this script running outside the sandbox image)
# reads as "unknown", and a tool that does not answer keeps a null version; never fatal.
security_tools_json=$(python3 - <<'PY' 2>/dev/null || echo '{}'
import json
import os
import subprocess

try:
    with open("/opt/aidw/tools/manifest.json") as f:
        baked = json.load(f)
except OSError:
    baked = {}

out = {}
for name, info in baked.items():
    path, version = info.get("path"), info.get("version")
    present = bool(path) and os.access(path, os.X_OK)
    if version is None and present and info.get("argv"):
        try:
            probe = subprocess.run([*info["argv"], "--version"], capture_output=True, text=True, timeout=30)
            version = ((probe.stdout or probe.stderr or "").strip().splitlines() or [""])[0].strip() or None
        except (OSError, subprocess.SubprocessError):
            version = None
    out[name] = {"path": path, "version": version, "present_now": present}
print(json.dumps(out))
PY
)

# ── 3. Report ─────────────────────────────────────────────────────────────────────────────────
# Read back by preflight_nodes.record_toolchain, which folds it into the ledger, manifest.json and
# the host-side log. Written even when empty: "we looked and the image already had everything" is
# a different fact from "bootstrap never ran", and only this file can tell them apart.
printf '{"image":"%s","tools":{%s},"available":{%s},"security_tools":%s,"playwright_version":"%s","playwright_browsers_path":"%s"}\n' \
  "${AIDW_IMAGE_REF:-unknown}" "$tools_json" "$available_json" "$security_tools_json" \
  "${playwright_version//\"/\'}" "${playwright_browsers_path//\"/\'}" > "$REPORT_PATH"
echo "bootstrap: wrote ${REPORT_PATH}"
exit 0
