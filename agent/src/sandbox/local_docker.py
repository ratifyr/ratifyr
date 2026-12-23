"""Docker Desktop/Engine-backed SandboxProvider for local development (plan Section E).

The only working SandboxProvider: SANDBOX_PROVIDER=azure (Azure Container Instances,
azure_aci.py) is disabled since 2026-10-17 and selects a stub (see get_sandbox_provider()).
azure_aci.py keeps the same SandboxSession shape and sandbox-image startup contract, so
re-enabling it is wiring, not a behavior change in copilot_chat_model.py.
"""

from __future__ import annotations

import asyncio
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import tarfile
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable

from . import registry
from .. import agent_sweep, run_activity
from .. import config as workflow_config
from ratifyr_report.redaction import forget_secrets, mask_known, register_secrets, secrets_for
from .provider import (
    PLATFORM_PATH,
    AppScanRun,
    ExecResult,
    SandboxSession,
    TrackedSandboxProvider,
    check_agent_uid,
    readiness_exec_timeout_seconds,
    runtime_auth_env,
    sandbox_command,
    wait_for_cli_ready,
)

logger = logging.getLogger(__name__)

# The published sandbox image, pinned by digest: release.yml (plan Phase 9) writes the real digest
# here. Until then the all-zero digest names no image, so provisioning fails with Docker's own "not
# found" unless the image is configured (AIDW_SANDBOX_IMAGE) -- dev.ps1 points it at the local build.
DEFAULT_IMAGE = "ghcr.io/ratifyr/ratifyr-sandbox@sha256:" + "0" * 64
_DIGEST_SUFFIX = re.compile(r"@sha256:[0-9a-f]{64}$")

# Design D12: a session container keeps only the capabilities the platform's own switch to the
# agent user needs -- `sudo` (setuid root) into run-as-agent, which chowns a fresh verify HOME and
# then `setpriv`s to agent. Measured 2026-11-21 by removing each in turn on a real session (four
# run-as-agent modes, platform git, a TypeScript build, a Playwright page, the NET_ADMIN helper):
# without SETUID sudo cannot setresuid; without SETGID it cannot change to root's gid; without
# SETPCAP setpriv cannot set securebits; without CHOWN verify mode cannot hand its fresh HOME to the
# agent. AUDIT_WRITE is not needed to work, but without it sudo prints "unable to send audit
# message: Operation not permitted" into the stderr of every agent command (which reaches gate
# feedback the model reads) and the host audit log never sees sudo's record; it lets root write an
# audit record, nothing more, and the agent never holds it. Everything else Docker grants by default
# is dropped, and the agent itself runs with none (setpriv --inh-caps=-all --bounding-set=-all
# --no-new-privs).
SANDBOX_CAPABILITIES = ("CHOWN", "SETUID", "SETGID", "SETPCAP", "AUDIT_WRITE")
# Docker's default seccomp profile for the engine this was measured on (moby docker-v29.8.2,
# vendor/github.com/moby/profiles/seccomp/default.json) minus ptrace, mount, keyctl, bpf and unshare
# (design D12). In effect that removes ptrace: the default already refuses keyctl, and allows mount,
# unshare and bpf only with CAP_SYS_ADMIN/CAP_BPF, which a session never has. It lives beside this
# module, not in sandbox-image/, because the docker CLI reads it on the agent's host (and the agent
# image's .dockerignore excludes sandbox-image/). Re-derive it when the engine's default changes.
SECCOMP_PROFILE = Path(__file__).with_name("seccomp.json")


def sandbox_image() -> str:
    """The image a session starts from: AIDW_SANDBOX_IMAGE if set, else the published default.
    Read at each provision, so a changed setting applies to the next session."""
    return (workflow_config.SANDBOX_IMAGE or "").strip() or DEFAULT_IMAGE


def image_pull_policy(ref: str) -> str:
    """`docker create/run --pull` for an image reference. A registry image must be pinned by digest
    ("missing": pulled once, and the digest is the pin); a tag there is mutable, so it is refused
    (ValueError). A name with no registry host ("never") is a local build: Docker would otherwise
    resolve it against Docker Hub, where anyone can register the name -- so it is never pulled, and
    a missing local image fails the provision instead."""
    first = ref.split("/", 1)[0] if "/" in ref else ""
    if "." in first or ":" in first or first == "localhost":
        if not _DIGEST_SUFFIX.search(ref):
            raise ValueError(f"sandbox image {ref!r} names a registry but no @sha256: digest; pin it by digest")
        return "missing"
    return "never"
_REAP_POLL_SECONDS = 60.0
_CONTAINER_NAME_PREFIX = "ai-dev-workflow-sandbox-"
# Matches entrypoint.sh's WORKSPACE_DIR -- the clone's own root, so persistence code can address
# ".ai-dev-workflow/..." paths without needing to know the sandbox's directory layout otherwise.
WORKSPACE_DIR_IN_CONTAINER = "/workspace/repo"
# A clone holding a host.json is an Azure Functions project (app_discovery's marker too), which gets
# Core Tools on demand. find by absolute path (the image PATH's first dirs are agent-owned), names only.
# Checked at a fresh provision, and -- for a project that appears later (greenfield) -- before every
# app boot until found (exec_in_sandbox, agent:app): the Core Tools volume is mounted in every
# container, so an install lands in place and the running container needs no new mount.
_AZURE_FUNCTIONS_PROBE = (
    f"/usr/bin/find {WORKSPACE_DIR_IN_CONTAINER} \\( -name node_modules -o -name .git \\) -prune -o -name host.json -print -quit"
)


# Package-cache volume, mounted at the image's own AIDW_CACHE_DIR. Scoped per repo *owner* rather
# than globally or per session: a global volume would let one customer's repo write package
# tarballs a different customer's session later reads, and a per-session volume caches nothing.
# Only the cache is shared -- /opt/aidw/tools (executables) deliberately stays in the container's
# writable layer, since an executable on PATH is what would actually carry an attack across
# sessions. See the Dockerfile's /opt/aidw section.
# ponytail: no eviction -- these grow without bound. Add a size check plus `npm cache verify` /
# `mise cache clear` on provision if a dev machine ever notices.
# Since Auth Phase 3a the cache belongs to the `agent` user (uid 2001); every `aidw-cache-<owner>`
# volume before it was written by vscode (another uid), so a new prefix -- one the old
# "aidw-cache-<slug>" names can never produce -- keeps the agent from ever inheriting one. Bump it
# again whenever the image's agent uid changes. The old volumes are inert; `docker volume rm` them.
_CACHE_DIR_IN_CONTAINER = "/opt/aidw/cache"
_CACHE_VOLUME_PREFIX = "aidw-agentcache-"

# Workspace volume, mounted at /workspace (the PARENT of the clone) so the entrypoint can
# `rm -rf /workspace/repo` on a corrupt clone without fighting a mount point. This is what lets
# the work tree -- and any commits the broken-push era would have lost -- survive container
# removal (reprovision's rm -f, the idle reaper, an agent crash). Docker creates it on first use
# and chowns the volume root to match the image's vscode-owned /workspace; NEVER pre-create it
# with `docker volume create` -- a pre-created volume root stays root-owned and every clone then
# fails EACCES.
# ponytail: per-session and unbounded in count, no eviction -- explicit DELETE /sessions removes
# its volume, idle reaps keep it (that durability is the point). `docker volume ls -f
# name=aidw-ws-` and prune by hand if a dev machine notices.
_WS_VOLUME_PREFIX = "aidw-ws-"

# One-shot clone-credential drop for the entrypoint (see _inject_git_token). Lives in the
# vscode-owned home dir, NOT the persistent /workspace volume.
_GIT_TOKEN_DIR_IN_CONTAINER = "/home/vscode"
_GIT_TOKEN_FILENAME = ".aidw-git-token"

# The network rule (Auth Phase 3a, R11). Agent code in the sandbox must never reach the agent API
# on the host (host.docker.internal:8123), the Docker bridge or a peer sandbox, cloud metadata
# (169.254.169.254) or anything else private: these v4 ranges are rejected, and all of IPv6 but
# loopback. A security boundary, not a tunable -- deliberately not in config.py.
# No HTTPS_PROXY exception (ruling P11): an allowed proxy would `CONNECT 192.168.65.254:8123` for
# the agent from outside the rule, so an env var would turn the control down. A sandbox behind a
# private-address egress proxy therefore fails loudly (npm/git can't reach out) instead of quietly
# reopening the private ranges. An allowlisting egress proxy is a future ops design -- a stated
# known limitation, not something to re-add here.
_BLOCKED_V4_CIDRS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")
# The entrypoint deletes it at boot and waits for it before any repo content runs (exit 124 at
# AIDW_NET_READY_TIMEOUT); only vscode can write /run/aidw.
_NET_MARKER = "/run/aidw/net.ok"
# /run/aidw is a fresh tmpfs per container start, so no marker can outlive the network namespace
# whose rule it vouched for. Owned by the image's vscode uid -- an image fact (the Dockerfile's
# useradd order), mirrored here; a mismatch fails the marker write, so provisioning fails loudly.
_VSCODE_UID = 1655
_NET_MARKER_TMPFS = f"/run/aidw:uid={_VSCODE_UID},gid={_VSCODE_UID},mode=0755"
# The app/config env files' dir (sandbox_env.APP_ENV_PATH, CONFIG_ENV_PATH): RAM-only, so a secret
# value never touches disk and is gone when the container stops; vscode 0700, so the files are out
# of the agent's reach (a running app's environment is not: sandbox_env's module docstring). Empty at
# every start -- app_config.prepare_app_env rewrites it after each provision.
_APP_ENV_TMPFS = f"/home/vscode/aidw-env:uid={_VSCODE_UID},gid={_VSCODE_UID},mode=0700"
# Run as root in a throwaway container that shares ONLY the sandbox's network namespace (never its
# filesystem): it holds NET_ADMIN, the sandbox never does. *-restore replaces each table whole, so
# re-applying at reattach is idempotent.
_APPLY_RULES = 'printf %s "$1" | /usr/sbin/iptables-restore && printf %s "$2" | /usr/sbin/ip6tables-restore'


def _network_rules(resolv_conf: str) -> tuple[str, str]:
    """The (IPv4, IPv6) iptables-restore inputs for one sandbox (R11), in order: loopback, then
    ESTABLISHED/RELATED, then DNS (port 53 only) to the nameservers in the sandbox's own
    resolv.conf -- Docker Desktop's resolver is itself private (192.168.65.7) -- then the rejects.
    No other exception, a proxy included (see _BLOCKED_V4_CIDRS). Raises ValueError on a nameserver
    that isn't an IP, so a malformed input fails provisioning rather than producing a looser rule.
    Pure."""
    head = ["*filter", ":INPUT ACCEPT [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
            "-A OUTPUT -o lo -j ACCEPT", "-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
    v4, v6 = list(head), list(head)
    for line in resolv_conf.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            ns = ipaddress.ip_address(fields[1])
            rules = v4 if ns.version == 4 else v6
            rules += [f"-A OUTPUT -d {ns} -p {proto} --dport 53 -j ACCEPT" for proto in ("udp", "tcp")]
    v4 += [f"-A OUTPUT -d {cidr} -j REJECT" for cidr in _BLOCKED_V4_CIDRS]
    v6.append("-A OUTPUT -j REJECT")
    return "\n".join([*v4, "COMMIT", ""]), "\n".join([*v6, "COMMIT", ""])


async def _apply_network_rule(container_id: str, image: str) -> None:
    """Installs the network rule in a running sandbox from outside it, then writes the marker its
    entrypoint waits for (R11). Raises RuntimeError with the real error on any failure: a sandbox
    the rule never reached must not run repo content. Called at provision and at every reattach --
    a restart gives the container a new network namespace with no rule in it."""
    # /bin/cat by absolute path: the image PATH's first dirs are agent-owned. resolv.conf is a
    # root-owned bind mount.
    returncode, resolv_conf, stderr = await _run_docker("exec", container_id, "/bin/cat", "/etc/resolv.conf")
    if returncode != 0:
        raise RuntimeError(f"network rule: could not read the sandbox's /etc/resolv.conf: {stderr}")
    try:
        v4, v6 = _network_rules(resolv_conf)
    except ValueError as exc:
        raise RuntimeError(f"network rule: {exc}") from exc
    returncode, _, stderr = await _run_docker(
        "run", "--rm", "--pull", image_pull_policy(image), "--network", f"container:{container_id}",
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--user", "0",
        "--entrypoint", "/bin/sh", image, "-c", _APPLY_RULES, "aidw-net", v4, v6,
        timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
    )
    if returncode != 0:
        raise RuntimeError(f"network rule: iptables-restore failed (exit {returncode}): {stderr or 'no stderr'}")
    # ponytail: the entrypoint's very first line deletes a stale marker; a marker written before that
    # line ran would be deleted too and the boot would exit 124 (then a fresh-container retry). The
    # helper container above takes ~1s, the entrypoint's first line ~ms, so it can't happen in
    # practice; an entrypoint "ready for the marker" signal would close it.
    returncode, _, stderr = await _run_docker("exec", container_id, "/usr/bin/touch", _NET_MARKER)
    if returncode != 0:
        raise RuntimeError(f"network rule applied, but writing {_NET_MARKER} failed: {stderr}")


def _cache_volume_name(repo_clone_url: str) -> str:
    """Docker volume name for this repo's owner, derived from the clone URL.

    Falls back to a single "shared" volume only when no owner can be parsed -- never to a
    per-customer guess.
    """
    trimmed = repo_clone_url.rstrip("/").removesuffix(".git")
    parts = [segment for segment in trimmed.split("/") if segment]
    owner = parts[-2] if len(parts) >= 2 else ""
    slug = "".join(char if char.isalnum() or char in "-_" else "-" for char in owner.lower())
    return f"{_CACHE_VOLUME_PREFIX}{slug or 'shared'}"


async def _run_docker(
    *args: str,
    input_bytes: bytes | None = None,
    timeout_seconds: float | None = None,
) -> tuple[int, str, str]:
    """Runs `docker <args>` and returns (returncode, stdout, stderr), decoded leniently; every exec gets
    the root-only PATH. Never raises on failure: past the timeout (the docker default setting when
    None) the client is killed and reaped and -1 comes back with an error naming only the subcommand. A
    cancellation kills and reaps it too, then re-raises."""
    resolved_timeout = (
        timeout_seconds if timeout_seconds is not None else workflow_config.SANDBOX_DOCKER_TIMEOUT_SECONDS
    )
    if args[:1] == ("exec",):
        # Every docker exec -- provision's, the readiness probe's, a reattach's, exec_in_sandbox's --
        # runs as vscode, and would otherwise inherit the image ENV PATH, whose first dirs (mise
        # shims) the agent owns: a planted `cat` answered the reattach probe as vscode (final review,
        # Critical 1). So each one gets the root-only PATH here, where they all route (ruling P26).
        args = ("exec", "-e", f"PATH={PLATFORM_PATH}", *args[1:])
    proc = await asyncio.create_subprocess_exec(
        "docker",
        *args,
        stdin=asyncio.subprocess.PIPE if input_bytes is not None else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(input=input_bytes), timeout=resolved_timeout)
    except TimeoutError:
        # OUR OWN deadline fired -- docker itself is wedged. Every call here is a plain
        # `docker <argv...>` (no shell=True, no pipeline), so proc.kill() alone reaps the right
        # thing. Return a failure tuple in the SAME shape every existing caller already inspects
        # via `if returncode != 0` -- never raise: a timeout is just one more kind of
        # docker-command failure to every caller in this file.
        if proc.returncode is None:
            proc.kill()
        await proc.wait()
        # The subcommand only, never the argv (R12): an exec's argv carries the whole command, a
        # create's the CLI credential.
        return (-1, "", f"docker {args[0] if args else ''} timed out after {resolved_timeout}s")
    except asyncio.CancelledError:
        # An OUTER asyncio.wait_for (wait_for_cli_ready, or run_turn's poll loop) hit its own
        # deadline first and is cancelling us. Kill + reap so the docker client process doesn't
        # leak, then re-raise -- swallowing CancelledError here would break asyncio's
        # cancellation contract. The returncode-is-None guard covers the narrow race where the
        # process already exited in the instant before this handler ran.
        if proc.returncode is None:
            proc.kill()
        await proc.wait()
        raise
    # errors="replace", not strict: a sandbox command's output is arbitrary bytes, and a strict
    # decode turns any of them into an unhandled UnicodeDecodeError that propagates out of the
    # calling node and kills the whole graph invocation. Observed live: ac_coverage_gate's test-file
    # listing matched Playwright's `test-failed-1.png` screenshots, read one back through
    # repo_files.read_repo_file, and the leading 0x89 of the PNG header ended a run that was 50
    # minutes and four approved stages in. No caller here wants a hard crash over undecodable
    # bytes -- they want the text, however mangled, so the gate above can judge it.
    return (
        proc.returncode or 0,
        stdout.decode(errors="replace").strip(),
        stderr.decode(errors="replace").strip(),
    )


async def _container_repo_branch(container_name: str) -> str | None:
    """REPO_BRANCH the named container was created with, straight from `docker inspect` -- the one
    source of truth for "what branch is this container actually running", since the agent's own
    in-memory bookkeeping can't tell a changed provision request from a stale one. None if the
    container doesn't exist or the env can't be read."""
    returncode, out, _ = await _run_docker("inspect", container_name)
    if returncode != 0:
        return None
    try:
        info = json.loads(out)[0]
        env = dict(e.split("=", 1) for e in info["Config"]["Env"] if "=" in e)
        return env.get("REPO_BRANCH")
    except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
        return None


def _create_args(
    container_name: str, session_id: str, pull: str, repo_clone_url: str, branch: str, work_branch: str,
    provider: str, runtime_auth_token: str, ref: str, quick_tools: list[str],
) -> list[str]:
    """The `docker create` argv for a session's sandbox container, image `ref` last: its name and
    session label, the capability set and seccomp profile, the tmpfs dirs, the cache/workspace/tools
    volumes, the quick checks' tools (`quick_tools`, scan_box.quick_tools_args), and the env the container boots with (repo, branches, provider credentials,
    image ref and the operator settings the sandboxed hooks read)."""
    from . import tools_installer

    return [
        "create",
        "--rm",
        "--name",
        container_name,
        "--label",
        f"aidw.session={session_id}",
        # Docker's default /dev/shm is 64MB; headless Chromium (playwright e2e) crashes
        # pages under it -- observed live (s04 run 21): `page.goto: Page crashed` on an
        # otherwise-healthy app, intermittently, exactly the documented shm-starvation
        # signature. 1g matches Playwright's own docker guidance.
        "--shm-size=1g",
        # A local build is never pulled; a registry image only by its digest.
        "--pull",
        pull,
        # Design D12: the measured capability set and the sandbox seccomp profile (see
        # SANDBOX_CAPABILITIES / SECCOMP_PROFILE). no-new-privileges stays off: sudo is
        # how the platform reaches the agent user; the agent's own exec sets it.
        "--cap-drop",
        "ALL",
        *(arg for cap in SANDBOX_CAPABILITIES for arg in ("--cap-add", cap)),
        "--security-opt",
        f"seccomp={SECCOMP_PROFILE}",
        # The network-rule marker's dir, fresh per start (see _NET_MARKER_TMPFS).
        "--tmpfs",
        _NET_MARKER_TMPFS,
        # The app/config env files' RAM-only dir (see _APP_ENV_TMPFS).
        "--tmpfs",
        _APP_ENV_TMPFS,
        # Created on demand by Docker; nothing pre-provisions it. The container works
        # identically without this mount (every cache path is an ENV in the image), so
        # this is purely a warm-start accelerator.
        "-v",
        f"{_cache_volume_name(repo_clone_url)}:{_CACHE_DIR_IN_CONTAINER}",
        # Workspace durability -- see _WS_VOLUME_PREFIX comment above.
        "-v",
        f"{_WS_VOLUME_PREFIX}{session_id}:/workspace",
        # The on-demand tools' root-owned volumes, read-only (tools_installer.mount_args).
        *tools_installer.mount_args(),
        # bandit and the eslint-security lint tree for the Stop hooks' quick checks, read-only, from the
        # scan image (scan_box.quick_tools_args).
        *quick_tools,
        "-e",
        f"REPO_CLONE_URL={repo_clone_url}",
        "-e",
        f"REPO_BRANCH={branch}",
        "-e",
        f"WORK_BRANCH={work_branch}",
        # Provider-credential env pairs (runtime_auth_env, sandbox/provider.py):
        # COPILOT_GITHUB_TOKEN always real-or-empty; ANTHROPIC_API_KEY
        # when provider == "claude" -- see
        # that helper's docstring for the full name-choice history (task-12 BUG B,
        # task-12b fix-round-1).
        *(
            arg
            for name, value in runtime_auth_env(provider, runtime_auth_token)
            for arg in ("-e", f"{name}={value}")
        ),
        "-e",
        f"AGENT_PROVIDER={provider}",
        # Stamped into bootstrap.sh's toolchain report, so a "this repo needed a toolchain
        # the image lacks" finding is attributable to a specific image rather than to the
        # fleet in general.
        "-e",
        f"AIDW_IMAGE_REF={ref}",
        # Final-review Fix Round 2, Item 5: these 7 are static, deploy-time operator
        # config (a coverage threshold, a diagram-error-summary truncation size, ...) --
        # unlike AIDW_STAGE/AIDW_RUN_ID/AIDW_BASELINE_COMMIT,
        # which genuinely change per turn/stage and are threaded by the chat models' own
        # per-turn env prefix, these never change within a run, so container-boot
        # passthrough (here) is the right layer. Without this, every sandboxed Stop
        # hook's own `os.environ.get("AIDW_...", <default>)` read silently fell back to
        # its hardcoded default even when an operator DID set the host-side env var --
        # config.py's identically-named `os.environ.get(...)` calls worked correctly on
        # the host, but the override never reached the container at all. Each default
        # below is a literal copy of config.py's OWN default for the SAME env var name,
        # so an operator who sets nothing gets exactly the same fallback the host uses --
        # same "kept in sync by identity of the env var name, not by import" duplication
        # config.py's own comments already disclose for these exact names (see Item 6).
        "-e",
        f"MIN_COVERAGE_PERCENT={os.environ.get('MIN_COVERAGE_PERCENT', '95.0')}",
        "-e",
        f"AIDW_COVERAGE_COMMANDS_PATH={os.environ.get('AIDW_COVERAGE_COMMANDS_PATH', '.ai-dev-workflow/coverage-commands.json')}",
        "-e",
        f"AIDW_DIAGRAM_ERROR_SUMMARY_HEAD_CHARS={os.environ.get('AIDW_DIAGRAM_ERROR_SUMMARY_HEAD_CHARS', '2000')}",
        "-e",
        f"AIDW_DIAGRAM_ERROR_SUMMARY_TAIL_CHARS={os.environ.get('AIDW_DIAGRAM_ERROR_SUMMARY_TAIL_CHARS', '2000')}",
        "-e",
        f"AIDW_DIAGRAM_ERROR_SUMMARY_LINES_MAX={os.environ.get('AIDW_DIAGRAM_ERROR_SUMMARY_LINES_MAX', '10')}",
        "-e",
        f"AIDW_DIAGRAM_ERROR_SUMMARY_JOINED_CHARS={os.environ.get('AIDW_DIAGRAM_ERROR_SUMMARY_JOINED_CHARS', '700')}",
        "-e",
        f"AIDW_DIAGRAM_MAX_WIREFRAME_BYTES={os.environ.get('AIDW_DIAGRAM_MAX_WIREFRAME_BYTES', str(30 * 1024))}",
        # Org Settings migration Task 3: gates/test_quality_checks.py is sandbox-mirrored
        # (byte-identical under sandbox-image/hooks/), same "container-boot passthrough,
        # not config.py/runtime_settings" reasoning as the block above -- these 4 were
        # missing from that passthrough until this fix, so an operator's env override
        # never reached the container even though config.py's own identically-named
        # os.environ.get() read it correctly on the host. Defaults are literal copies of
        # test_quality_checks.py's own defaults for these exact env var names.
        "-e",
        f"MAX_TEST_BODY_SIMILARITY={os.environ.get('MAX_TEST_BODY_SIMILARITY', '0.92')}",
        "-e",
        f"MIN_NON_E2E_TESTS_PER_AC={os.environ.get('MIN_NON_E2E_TESTS_PER_AC', '2')}",
        "-e",
        f"MIN_DISTINCT_ASSERTIONS_PER_AC={os.environ.get('MIN_DISTINCT_ASSERTIONS_PER_AC', '2')}",
        "-e",
        f"MIN_TESTS_BEFORE_ASSERTION_CHECK={os.environ.get('MIN_TESTS_BEFORE_ASSERTION_CHECK', '3')}",
        # Auth Phase 3a, same passthrough reasoning: entrypoint.sh's own wait for the
        # network-rule marker (exit 124 at the deadline). Default: a literal copy of the
        # script's own `${AIDW_NET_READY_TIMEOUT:-300}`.
        "-e",
        f"AIDW_NET_READY_TIMEOUT={os.environ.get('AIDW_NET_READY_TIMEOUT', '300')}",
        ref,
    ]


async def _inject_git_token(container_id: str, token: str) -> None:
    """docker cp a one-shot token file into the created-but-not-started container.

    The token never appears in the container's env (`docker inspect` shows nothing) and never
    touches host disk -- it travels as an in-memory tar over stdin. The entrypoint reads and
    deletes the file before anything repo-supplied can run.
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        data = token.encode("utf-8")
        info = tarfile.TarInfo(_GIT_TOKEN_FILENAME)
        info.size = len(data)
        # docker cp ignores tar uid/gid (file lands root-owned), so 0644 is what lets the vscode
        # entrypoint read it. World-readable only between create and start -- no process is
        # running yet, and the entrypoint (PID 1) deletes it before anything repo-supplied runs.
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(data))
    returncode, _, stderr = await _run_docker(
        "cp", "-", f"{container_id}:{_GIT_TOKEN_DIR_IN_CONTAINER}", input_bytes=buf.getvalue()
    )
    if returncode != 0:
        raise RuntimeError(f"docker cp of git token failed: {stderr}")


# appscan's own USER (its Dockerfile): an image fact, not a tunable.
_APP_SCAN_UID = "10001"
# How much of an app scan's own stderr (its error lines, progress lines left out) an error keeps: an error
# message's size, not a tunable -- appscan prints one line per error, so this only bounds a surprise.
_APP_SCAN_ERROR_CHARS = 2000


def _app_scan_args(name: str, session_id: str, container_id: str, pull: str, image: str) -> list[str]:
    """The `docker run` argv of one app scan (LocalDockerProvider.run_app_scan): container `name`, labelled
    with the session (terminate finds it by that), in the sandbox's network namespace and nothing else of it,
    no capabilities and no privilege gain, a read-only root with a fresh /tmp, the resource settings (read
    live) and appscan's own user; the input document comes on stdin (`-i`), never in argv."""
    from .scan_box import APP_SCAN_LABEL, PRIVATE_TMP  # scan_box imports this module

    return [
        "run", "--rm", "-i", "--name", name, "--label", f"{APP_SCAN_LABEL}={session_id}",
        "--network", f"container:{container_id}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", *PRIVATE_TMP, "--memory", f"{workflow_config.APP_SCAN_MEMORY_MB}m",
        "--cpus", str(workflow_config.APP_SCAN_CPUS), "--pids-limit", str(workflow_config.APP_SCAN_PIDS_LIMIT),
        "--shm-size", "1g", "--user", _APP_SCAN_UID, "--pull", pull, image, "scan", "--input", "-", "--progress",
    ]


def _json_object(text: str) -> dict[str, Any] | None:
    """`text` parsed as a JSON object, or None when it is not one. Pure."""
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _app_scan_outcome(returncode: int, stdout: str, stderr: str, image: str) -> AppScanRun:
    """The AppScanRun of one app-scan container's exit code, stdout and (already masked) stderr. appscan's
    result JSON whenever it exited 0, 1 (its own gate) or 2 (incomplete: a check failed or timed out) and
    printed one; otherwise no result, and an error naming the exit and appscan's own error lines -- Docker's
    failures (125: could not start, 137: killed, -1: our deadline) never carry one. Pure."""
    progress: list[dict[str, Any]] = []
    other: list[str] = []
    for line in stderr.splitlines():
        event = _json_object(line)
        if event is not None and "event" in event:
            progress.append(event)
        elif line.strip():
            other.append(line.strip())
    result = _json_object(stdout) if returncode in (0, 1, 2) else None
    if result is not None:
        return AppScanRun(result, tuple(progress), "")
    tail = "\n".join(other)[-_APP_SCAN_ERROR_CHARS:] or "no error output"
    if returncode == 125:
        return AppScanRun(None, tuple(progress), f"app scan: Docker could not start {image} (exit 125, twice): {tail}")
    return AppScanRun(None, tuple(progress), f"app scan: exit {returncode} and no result: {tail}")


async def _quietly_pull(image: str) -> None:
    """Pulls a registry image that is not here yet, so its first use does not wait on the download. Best
    effort: a failure is logged, never raised (the run that uses the image pulls it again)."""
    from . import scan_data  # scan_data imports this module

    try:
        if not await scan_data._image_id(image, image_pull_policy(image)):
            logger.warning("image %s is not here and could not be pulled; its first use pulls it again", image)
    except Exception as exc:  # noqa: BLE001 -- see docstring
        logger.warning("pre-pulling image %s failed; its first use pulls it again: %s", image, exc)


async def _remove_app_scans(session_id: str) -> None:
    """Removes every app-scan container labelled with the session, running or not: before its sandbox goes,
    so no scan outlives the network namespace it shares (a Stop mid-scan included)."""
    from .scan_box import APP_SCAN_LABEL  # scan_box imports this module

    returncode, out, _ = await _run_docker("ps", "-aq", "--filter", f"label={APP_SCAN_LABEL}={session_id}")
    if returncode == 0 and out.split():
        await _run_docker("rm", "-f", *out.split())


@dataclass
class _RunningSandbox:
    """One running local sandbox: its container, host port, connection token, when it was last active, how
    many execs are in flight (the reaper never stops it mid-exec) and whether Core Tools is installed
    for its Functions app."""
    container_id: str
    host_port: int
    connection_token: str
    last_active: float = field(default_factory=time.monotonic)
    # exec_in_sandbox calls still running: the idle reaper never stops a sandbox with one in flight
    # (a platform build or test can run 20+ minutes under the tree-build lock, past the idle window).
    execs_in_flight: int = 0
    # Core Tools is installed for this container's Azure Functions project (_ensure_functions_tools).
    functions_tools: bool = False


async def _stop_orphaned_turns(session_id: str, exec_fn: Callable[[str], Awaitable[tuple[int, str, str]]]) -> None:
    """A container that outlived the agent process can still be running that process's CLI turn
    -- nothing in this process started it, so nothing will ever read its result, and it keeps
    editing the workspace a resume is about to build on (session c2bbdca1). Stop it before this
    session's first new turn. Skipped while another process owns the session
    (run_activity.driven_elsewhere): its turns are live, not orphaned. Fail-soft -- a failed sweep
    must not block reattach. The turn runs as the agent user, so the agent sweep's kill step stops
    it (with whatever else the agent left running), through the launcher.
    exec_fn, not exec_in_sandbox: provision() holds self._lock, which exec_in_sandbox takes too --
    so this kill passes no agent_slot, and checks ownership itself."""
    if run_activity.driven_elsewhere(session_id):
        logger.info("reattach session_id=%s: another process is driving it -- leaving its CLI turns alone", session_id)
        return
    try:
        _, out, _ = await exec_fn(sandbox_command(agent_sweep.KILL_AGENT_PROCESSES, runs_as="agent"))
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("reattach session_id=%s: could not stop leftover CLI turns", session_id, exc_info=True)
        return
    rounds = agent_sweep.parse_swept(out)
    if rounds < 0:
        logger.warning("reattach session_id=%s: the agent sweep's kill step did not report: %s", session_id, out.strip()[-300:])
    else:
        logger.info("reattach session_id=%s: swept leftover agent processes (%d kill round(s))", session_id, rounds)


class LocalDockerProvider(TrackedSandboxProvider[_RunningSandbox]):
    """The local Docker sandbox provider: one container per session on a persistent workspace volume,
    reattached after an agent restart and reaped when idle."""
    def __init__(self, *, image: str | None = None) -> None:
        # None: sandbox_image() at each provision, so a changed setting needs no restart.
        """Keeps an explicit image (checked now, so a bad one fails at construction) or None to read
        sandbox_image() at each provision, and starts with no sandboxes and no reaper."""
        if image is not None:
            image_pull_policy(image)  # a bad explicit image fails here, not at the first session
        self._image = image
        # The idle window is config.SANDBOX_IDLE_TIMEOUT_SECONDS, read by the reaper each tick. A
        # sandbox with an exec in flight is never idle (_RunningSandbox.execs_in_flight), however
        # long that exec runs; the clock restarts when it ends.
        super().__init__()
        self._events_task: asyncio.Task[None] | None = None

    async def _reuse_or_retire(
        self, session_id: str, container_name: str, existing: _RunningSandbox, branch: str,
    ) -> SandboxSession | None:
        """Under self._lock, for a session that already has a container: the reused session when the
        container is still on the requested PR target `branch`; SandboxInUseElsewhere when another
        process's live run drives it; otherwise the container is stopped and forgotten (None), so
        provision builds a fresh one on the new branch, the workspace volume preserved."""
        # PR-target change mid-session (BLOCKER fix): the requested branch may have
        # changed since this session last provisioned (the branch picker is now a PR-target
        # selector, not part of session identity). Compare against the running
        # container's OWN env, not agent bookkeeping -- bookkeeping can't distinguish a
        # genuinely new request from a stale one.
        current_branch = await _container_repo_branch(container_name)
        if current_branch == branch:
            existing.last_active = time.monotonic()
            return SandboxSession(session_id, "localhost", existing.host_port, existing.connection_token)
        if run_activity.driven_elsewhere(session_id):
            # O4: the container is another process's live run -- never stopped from here.
            raise run_activity.SandboxInUseElsewhere(session_id)
        logger.info(
            "PR target changed for session_id=%s (%s -> %s) -- stopping old container "
            "and reprovisioning (workspace volume preserved)",
            session_id, current_branch, branch,
        )
        await _run_docker("stop", existing.container_id)
        del self._sandboxes[session_id]
        # A destruction path that does NOT route through registry.pop (the registry
        # entry is about to be overwritten by the reprovision below, so it was never
        # popped). AzureContainerInstanceProvider.provision has the same branch and needs
        # the same call. The reprovisioned container gets a fresh $HOME, so every cached
        # Claude/Copilot session id for this thread is unresumable against it -- forget
        # them here or the next stage's --resume/--session-id points at a session that
        # never existed in the new container.
        #
        # forget_thread_sessions_everywhere(), not forget_thread_sessions(session_id,
        # provider=provider): `provider` above is now the caller's already-resolved choice
        # (Phase E audit I-3 -- normally this session's own stored provider, which is
        # exactly the run's pinned state["provider"]), but it can still theoretically differ
        # from whatever the OLD container's sessions actually dispatched to -- e.g. a row
        # that predates the 0008 migration and so has no stored provider, whose caller then
        # fell back to a live read that has since drifted from the run's real pin. Evicting
        # BOTH dicts unconditionally is correct regardless of which case this is; same root
        # cause chat_model.forget_thread_sessions_everywhere's own docstring documents for
        # registry.pop() -- evicting both is what's actually correct here, not resolving
        # harder.
        from ..chat_model import forget_thread_sessions_everywhere

        forget_thread_sessions_everywhere(session_id)
        return None

    async def provision(
        self,
        *,
        session_id: str,
        repo_clone_url: str,
        branch: str,
        work_branch: str,
        git_user_token: str,
        runtime_auth_token: str,
        provider: str,
        image: str | None = None,
    ) -> SandboxSession:
        # `provider` is the caller's resolved choice, used as told: a container idle-reaped after an
        # admin flips the org setting must come back for the run's pinned provider, not the live one
        # (Phase E audit I-3; SandboxProvider.provision's docstring in provider.py says why).
        # Both credentials this sandbox gets are masked in every sink (R12) -- registered on every
        # provision, a reattach after an agent restart included.
        """Starts the session's container (or reattaches to a running one), with the on-demand tools'
        and the quick checks' tool volumes mounted read-only, the network rule applied, the repository cloned onto the
        work branch and the CLI answering; the Claude CLI is installed first for a claude session and
        Core Tools when the clone holds a Functions project. Registers both credentials for masking.
        Raises RuntimeError when the container cannot be made ready."""
        register_secrets(session_id, git_user_token, runtime_auth_token)
        ref = image or self._image or sandbox_image()
        pull = image_pull_policy(ref)  # an unpinned registry image is refused before Docker is touched
        # The Claude CLI is not in the image: a claude session waits for its install (a no-op once the
        # host has the locked version; a copilot session installs nothing). Outside self._lock, like
        # Core Tools below: a first install takes minutes, and every other session's exec waits on it.
        from . import scan_box, scan_data, tools_installer

        if provider == "claude":
            await tools_installer.ensure("claude", ref)
        # Fresh vulnerability data for the scan boxes (never raises; also outside the lock). The sandbox
        # itself mounts none: the full scan runs in a scan box (scan_box.py). It mounts only the quick
        # checks' tools, copied out of the same scan image (raises when that image is not here).
        await scan_data.prepare(scan_box.scan_image(), ref)
        quick_tools = await scan_box.quick_tools_args(scan_box.scan_image())
        # The app scan's image, so the e2e stage's first scan does not wait on the download (never raises).
        await _quietly_pull(scan_box.app_scan_image())
        functions_app = ""
        async with self._lock:
            container_name = f"{_CONTAINER_NAME_PREFIX}{session_id}"

            existing = self._sandboxes.get(session_id)
            if existing is not None:
                reused = await self._reuse_or_retire(session_id, container_name, existing, branch)
                if reused is not None:
                    return reused

            # A container that survived an agent restart is reattached, not destroyed -- the old
            # path unconditionally `rm -f`'d it, throwing away the clone and every unpushed
            # commit, and raced --rm's autoremove into a name-conflict 502.
            reattached = await self._try_reattach(session_id, container_name, ref, branch)
            if reattached is not None:
                self._sandboxes[session_id] = reattached
                self._ensure_reaper_running()
                logger.info(
                    "Reattached sandbox session_id=%s container=%s",
                    session_id, reattached.container_id[:12],
                )
                return SandboxSession(session_id, "localhost", reattached.host_port, reattached.connection_token)

            # Inert now -- nothing listens on a port for either provider (Copilot's TCP/JSON-RPC
            # session mechanism was retired by Task 3's CLI-exec rewrite). Kept only because
            # SandboxSession/_RunningSandbox's shape still has these fields; see provider.py.
            host_port = 0
            connection_token = ""

            # Retried as a whole (fresh container) up to SANDBOX_PROVISION_RETRY_ATTEMPTS times:
            # wait_for_cli_ready already polls its own exec continuously for its own 60s deadline,
            # so re-polling the SAME never-coming-up container after it raises would just wait out
            # an identical timeout again. A real retry has to start a new container -- distinguishes
            # "this container is just slow" (already handled inside wait_for_cli_ready's own loop)
            # from "this container never came up at all" (needs a fresh attempt, not a longer wait
            # on the same one).
            attempts = max(1, workflow_config.SANDBOX_PROVISION_RETRY_ATTEMPTS)
            last_exc: Exception | None = None
            # O4: past a declined reattach, attempt 0's rm -f would remove the container another
            # process's live run is using -- refuse instead. Later attempts remove only this loop's
            # own containers.
            if run_activity.driven_elsewhere(session_id):
                raise run_activity.SandboxInUseElsewhere(session_id)
            for attempt in range(attempts):
                # Best-effort cleanup of a stale (not-reattachable) container from a previous,
                # uncleanly-terminated run under the same session_id, OR a still-running container on
                # a now-stale branch that _try_reattach declined above -- `docker create --name` fails
                # outright if it's still around either way. Also cleans up THIS loop's own previous
                # failed attempt on a retry, since the container name is fixed per session_id.
                await _run_docker("rm", "-f", container_name)

                # create -> cp(token) -> start, not `docker run`: the clone credential rides in as a
                # one-shot file (see _inject_git_token) instead of an env var that would stay readable
                # forever via `docker inspect`.
                create_args = _create_args(
                    container_name, session_id, pull, repo_clone_url, branch, work_branch,
                    provider, runtime_auth_token, ref, quick_tools,
                )

                returncode, container_id, stderr = await _run_docker(
                    *create_args, timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS
                )
                if returncode != 0:
                    # The CLI credential rode its argv: never echoed back through its own error (R12).
                    raise RuntimeError(f"docker create failed for session {session_id!r}: {mask_known(stderr, secrets_for(session_id))}")

                try:
                    await _inject_git_token(container_id, git_user_token)
                    returncode, _, stderr = await _run_docker("start", container_id)
                    if returncode != 0:
                        raise RuntimeError(f"docker start failed for session {session_id!r}: {stderr}")
                    # Before the readiness wait: the entrypoint runs no repo content -- and so never
                    # reaches tini -- until the rule is in and the marker written.
                    await _apply_network_rule(container_id, ref)

                    async def _exec(cmd: str) -> tuple[int, str, str]:
                        """Runs a readiness command in the new container as vscode, in the workspace, with
                        the readiness timeout."""
                        return await _run_docker(
                            "exec", "-w", WORKSPACE_DIR_IN_CONTAINER, container_id, "/bin/sh", "-c", cmd,
                            timeout_seconds=readiness_exec_timeout_seconds(),
                        )

                    await wait_for_cli_ready(_exec, version_command=f"{provider} --version")
                    await check_agent_uid(_exec)
                    _, functions_app, _ = await _exec(_AZURE_FUNCTIONS_PROBE)
                    last_exc = None
                    break
                except Exception as exc:
                    # --rm never armed for a never-started container; rm -f covers both cases. The
                    # workspace volume survives (named volumes are never auto-removed).
                    await _run_docker("rm", "-f", container_name)
                    last_exc = exc
                    if attempt < attempts - 1:
                        logger.warning(
                            "sandbox provision attempt %d/%d failed for session_id=%s, retrying with a fresh container: %s",
                            attempt + 1, attempts, session_id, exc,
                        )
            if last_exc is not None:
                raise last_exc

            self._sandboxes[session_id] = _RunningSandbox(container_id, host_port, connection_token)
            self._ensure_reaper_running()
            logger.info("Provisioned sandbox session_id=%s container=%s", session_id, container_id[:12])
        # Core Tools once the clone is an Azure Functions project: installed into the volume the
        # container already mounts, so `func` appears in place. A failed install fails the provision
        # and stops the container, so the retry starts fresh rather than reattaching without `func`.
        if functions_app:
            await self._install_functions_tools(session_id, ref)
        return SandboxSession(session_id, "localhost", host_port, connection_token)

    async def _install_functions_tools(self, session_id: str, ref: str) -> None:
        """Core Tools for a session whose fresh clone is an Azure Functions project, installed for
        image `ref` and recorded on the sandbox; a failed install stops the container and raises."""
        from . import tools_installer

        try:
            await tools_installer.ensure("func", ref)
        except Exception:
            await self.terminate(session_id)
            raise
        self._sandboxes[session_id].functions_tools = True

    async def _ensure_functions_tools(self, sandbox: _RunningSandbox) -> None:
        """Core Tools for an Azure Functions project that appeared after provision (a greenfield app
        the agent wrote): probed before each app boot until found, then installed into the volume the
        container already mounts read-only, so `func` is there for this boot. Outside self._lock (a
        first install takes minutes). A failed install raises: the boot would fail without `func`."""
        if sandbox.functions_tools:
            return
        returncode, found, _ = await _run_docker("exec", sandbox.container_id, "/bin/sh", "-c", _AZURE_FUNCTIONS_PROBE)
        if returncode == 0 and found.strip():
            from . import tools_installer

            await tools_installer.ensure("func", self._image or sandbox_image())
            sandbox.functions_tools = True

    async def _try_reattach(
        self, session_id: str, container_name: str, image_ref: str, branch: str
    ) -> _RunningSandbox | None:
        """Rebuild bookkeeping for a container that survived an agent restart.

        None means the caller falls through to rm -f + fresh run. Declines when the container
        isn't running, is built from a different image than the current tag points at (a rebuild
        must not leave sessions on stale entrypoints -- AIDW_IMAGE_REF is just the tag string, so
        the image ID is what's compared), is checked out on a different branch than requested (a
        PR-target change across an agent restart must not silently reattach to the old target),
        or fails the liveness probe (a CLI version-check exec -- same wait_for_cli_ready as fresh
        provisioning, for either provider). host_port/connection_token are dummy placeholders, not
        recovered from the container's own state -- neither the port nor COPILOT_CONNECTION_TOKEN
        are wired into it anymore (see provision()'s docker create) -- purely to satisfy
        _RunningSandbox's shape; nothing downstream reads them back off the returned SandboxSession.
        """
        returncode, out, _ = await _run_docker("inspect", container_name)
        if returncode != 0:
            return None
        try:
            info = json.loads(out)[0]
            if not info["State"]["Running"]:
                return None
            rc_img, current_image_id, _ = await _run_docker(
                "image", "inspect", image_ref, "--format", "{{.Id}}"
            )
            if rc_img != 0 or info["Image"] != current_image_id:
                return None
            env = dict(e.split("=", 1) for e in info["Config"]["Env"] if "=" in e)
            if env.get("REPO_BRANCH") != branch:
                return None
            container_id = info["Id"]
        except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
            return None

        async def _exec(cmd: str) -> tuple[int, str, str]:
            """Runs a readiness command in the reattached container as vscode, in the workspace, with the
            readiness timeout."""
            return await _run_docker(
                "exec", "-w", WORKSPACE_DIR_IN_CONTAINER, container_id, "/bin/sh", "-c", cmd,
                timeout_seconds=readiness_exec_timeout_seconds(),
            )

        # The container's OWN baked-in AGENT_PROVIDER (already parsed into `env` above, from
        # provision()'s own `docker create -e AGENT_PROVIDER={provider}`) -- NOT a live
        # get_provider() read. This container has the CLI for whichever provider it was actually
        # built with; if the org setting changed since then, a live read here would run the wrong
        # CLI's --version inside a perfectly good container, failing this liveness probe for a
        # reason that has nothing to do with whether the container is actually alive (same root
        # cause as the reprovision-branch forget_thread_sessions_everywhere fix just above --
        # resolving live at a moment when the ACTUAL fact is already sitting right there). Declines
        # reattach on anything unrecognized, same as every other anomaly check in this function --
        # worst case this provisions a fresh container instead (workspace volume preserved), never
        # runs the wrong CLI.
        provider = env.get("AGENT_PROVIDER")
        if provider not in ("claude", "copilot"):
            return None

        # The rule lives in the container's network namespace, which a restart replaces: apply it
        # again (idempotent) before anything relies on it. A failure declines the reattach, and the
        # fresh container that follows fails provisioning with the same error if it persists.
        try:
            await _apply_network_rule(container_id, image_ref)
        except Exception as exc:  # noqa: BLE001 -- see comment
            logger.warning("reattach session_id=%s declined: %s", session_id, exc)
            return None
        try:
            await wait_for_cli_ready(_exec, version_command=f"{provider} --version")
        except Exception:  # noqa: BLE001 -- liveness probe; any failure means "don't reattach"
            return None
        await _stop_orphaned_turns(session_id, _exec)
        return _RunningSandbox(container_id, 0, "")

    async def terminate(self, session_id: str) -> None:
        """Forgets the session (here and in the shared registry), removes its app scans and stops its
        container, falling back to rm -f; logs an error when the container is still there or docker does not
        answer. The workspace volume is kept."""
        sandbox = await self._forget(session_id)
        if sandbox is None:
            return
        logger.info("Terminating sandbox session_id=%s container=%s", session_id, sandbox.container_id[:12])
        await _remove_app_scans(session_id)
        # Checked (R2): a failed stop -- _run_docker's own timeout included (-1) -- falls back to
        # rm -f. Then inspect: rc 0 means the container is still there, rc < 0 that docker did not
        # answer -- both an error. Any other rc means it's gone (--rm removed it).
        if (await _run_docker("stop", sandbox.container_id))[0] == 0:
            return
        if (await _run_docker("rm", "-f", sandbox.container_id))[0] == 0:
            return
        returncode = (await _run_docker("inspect", sandbox.container_id))[0]
        if returncode == 0 or returncode < 0:
            logger.error(
                "sandbox container %s%s (%s) is still there, or docker did not answer, after docker stop and docker rm -f",
                _CONTAINER_NAME_PREFIX, session_id, sandbox.container_id[:12],
            )

    async def discard_workspace(self, session_id: str) -> None:
        # Explicit close is the one signal that means "discard my state"; idle reaps keep it. The
        # session is over, so its registered secrets go too (R12) -- LAST, once the container is
        # gone: a cancelled run's final event, flushed while it stops, is still masked.
        """Removes the session's app scans, its container and its workspace volume (retrying while the volume
        is still in use), then forgets its registered secrets; the explicit end of a session."""
        try:
            await _remove_app_scans(session_id)
            # terminate()'s `docker stop` hands removal to --rm's async autoremove, so force-remove
            # the container first and retry briefly -- a volume rm racing the autoremove fails with
            # "volume is in use" and used to leave the volume behind.
            await _run_docker("rm", "-f", f"{_CONTAINER_NAME_PREFIX}{session_id}")
            volume = f"{_WS_VOLUME_PREFIX}{session_id}"
            for _ in range(10):
                returncode, _, _ = await _run_docker("volume", "rm", "-f", volume)
                if returncode == 0:
                    return
                await asyncio.sleep(1.0)
            logger.warning("workspace volume %s could not be removed (still in use?)", volume)
        finally:
            forget_secrets(session_id)

    async def _exec_wrapped(
        self, session_id: str, wrapped: str, *, runs_as: str, timeout_seconds: float | None, stdin: bytes | None,
    ) -> ExecResult:
        """Runs the wrapped command in the session's container (stdin through docker exec -i, never argv),
        holding an agent slot for agent execs and counting the exec in flight so the reaper waits; an
        app boot first gets Core Tools if the project became a Functions app. Raises RuntimeError for
        an unknown session."""
        async with self._in_flight(session_id) as sandbox:
            if runs_as == "agent:app":  # an app boot or build: Core Tools first if it became a Functions app
                await self._ensure_functions_tools(sandbox)
            # /bin/sh, never a bare `sh`: docker exec looks a bare name up on the image's ENV PATH,
            # whose first entries (/opt/aidw/tools/...) the agent can write -- a planted `sh` there
            # received every command this method sends (proved 2026-10-06). Same binary as before.
            # stdin rides `docker exec -i`, never argv (R10): an exec's argv is readable in /proc.
            # An agent exec holds a slot: no agent sweep kills it, and it waits while one runs (P12).
            async with agent_sweep.agent_slot(session_id, runs_as):
                returncode, stdout, stderr = await _run_docker(
                    "exec", *(("-i",) if stdin is not None else ()), "-w", WORKSPACE_DIR_IN_CONTAINER,
                    sandbox.container_id, "/bin/sh", "-c", wrapped,
                    input_bytes=stdin,
                    timeout_seconds=timeout_seconds,
                )
        return ExecResult(returncode=returncode, stdout=stdout, stderr=stderr)

    @asynccontextmanager
    async def _in_flight(self, session_id: str) -> AsyncIterator[_RunningSandbox]:
        """The session's sandbox, counted in flight while the block runs: every exec and app scan is
        activity for its whole run -- the reaper skips a sandbox with one in flight, and the clock restarts
        when it ends. Raises RuntimeError for an unknown session."""
        async with self._lock:
            sandbox = self._sandboxes.get(session_id)
            if sandbox is not None:
                sandbox.last_active = time.monotonic()
                sandbox.execs_in_flight += 1
        if sandbox is None:
            raise RuntimeError(f"no active sandbox for session_id={session_id!r}")
        try:
            yield sandbox
        finally:
            # No await between these two (and no lock needed): the reaper never sees the count
            # drop without the fresh clock. A cancelled exec counts down too.
            sandbox.execs_in_flight -= 1
            sandbox.last_active = time.monotonic()

    async def run_app_scan(self, session_id: str, doc: dict[str, Any], *, deadline_seconds: int) -> AppScanRun:
        """SandboxProvider.run_app_scan on local Docker: one `docker run` of the app-scan image
        (_app_scan_args) in the sandbox's network namespace, the input document on its stdin, stdout (the
        result) and stderr (progress) read together, bounded by deadline_seconds plus the long docker
        timeout. Exit 125 (Docker could not start it, a failed pull) is retried once. The container is
        removed (shielded) after every attempt, so a cancel or timeout -- which only kills the docker client
        -- leaves nothing running. stderr is masked before anything reads it; stdin is never logged."""
        from . import scan_box  # scan_box imports this module

        image = scan_box.app_scan_image()
        async with self._in_flight(session_id) as sandbox:
            try:
                pull = image_pull_policy(image)
            except ValueError as exc:
                return AppScanRun(None, (), f"app scan: {exc}")
            name = f"aidw-appscan-{secrets.token_hex(6)}"
            argv = _app_scan_args(name, session_id, sandbox.container_id, pull, image)
            payload = json.dumps(doc).encode()
            timeout = deadline_seconds + workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS
            for _attempt in range(2):
                try:
                    returncode, out, err = await _run_docker(*argv, input_bytes=payload, timeout_seconds=timeout)
                finally:
                    await asyncio.shield(_run_docker("rm", "-f", name))
                if returncode != 125:
                    break
        run = _app_scan_outcome(returncode, out, mask_known(err, secrets_for(session_id)), image)
        if run.error:
            logger.warning("app scan session_id=%s: %s", session_id, run.error)
        return run

    async def is_session_alive(self, session_id: str) -> bool:
        """Whether this session's container is ACTUALLY running right now -- `docker inspect`
        ground truth, not the in-memory map (found live 2026-08-31: `docker kill` left a phantom
        entry and the UI pill said Connected until the next exec failed). Duck-typed optional on
        SandboxProvider: sessions_api probes it with getattr and falls back to registry presence
        for providers that don't implement it.

        No registry entry is handled the SAME way as a phantom entry, not assumed dead: an agent
        restart wipes `self._sandboxes` (in-memory, this process only) even though the container
        itself is a separate Docker resource that outlives it -- found live 2026-09-11, the mirror
        image of the 2026-08-31 bug above, on the READ side only (`provision()`'s own `_try_reattach`
        already repopulates the registry correctly for the ACTUAL reattach path; this just makes the
        list/detail views' liveness probe tell the truth in the meantime, without provisioning
        anything or mutating any bookkeeping). Looked up by the container's well-known name, since
        there is by definition no `_RunningSandbox.container_id` to inspect yet.
        """
        async with self._lock:
            sandbox = self._sandboxes.get(session_id)
        target = sandbox.container_id if sandbox is not None else f"{_CONTAINER_NAME_PREFIX}{session_id}"
        returncode, out, _ = await _run_docker("inspect", "--format", "{{.State.Running}}", target)
        return returncode == 0 and out.strip() == "true"

    def _ensure_reaper_running(self) -> None:
        """Starts the idle reaper and the docker events watcher unless each is already running."""
        if self._reaper_task is None or self._reaper_task.done():
            self._reaper_task = asyncio.create_task(self._reap_idle_sandboxes())
        if self._events_task is None or self._events_task.done():
            self._events_task = asyncio.create_task(self._watch_docker_events())

    async def _watch_docker_events(self) -> None:
        """Real-time phantom eviction: subscribes to the docker daemon's own event stream and
        evicts a session the moment its container dies (external `docker kill`, OOM, daemon
        restart) -- the registry then answers `container_alive` truthfully within milliseconds
        instead of lying until the next exec fails. Restarts itself with a backoff if the docker
        CLI stream ends (e.g. Docker Desktop restart)."""
        while True:
            proc = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    "docker", "events",
                    "--filter", "type=container",
                    "--filter", "event=die",
                    "--format", "{{.Actor.Attributes.name}}",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                assert proc.stdout is not None
                while True:
                    line = await proc.stdout.readline()
                    if not line:
                        break
                    name = line.decode("utf-8", "replace").strip()
                    if not name.startswith(_CONTAINER_NAME_PREFIX):
                        continue
                    session_id = name[len(_CONTAINER_NAME_PREFIX):]
                    async with self._lock:
                        known = session_id in self._sandboxes
                    if known:
                        logger.warning("container died for session_id=%s -- evicting sandbox", session_id)
                        await self.terminate(session_id)  # container already dead; stop is a no-op
            except Exception:  # noqa: BLE001 -- watcher must never die silently mid-loop
                logger.warning("docker events watcher failed; retrying", exc_info=True)
            finally:
                if proc is not None and proc.returncode is None:
                    proc.kill()
            await asyncio.sleep(5.0)

    async def _reap_idle_sandboxes(self) -> None:
        """Docker Desktop has no idle-session GC of its own (plan Section E) -- this replicates
        the behavior Azure's sessions pool provides natively, so idle-cleanup logic gets
        exercised locally before it ever runs in production."""
        while True:
            await asyncio.sleep(_REAP_POLL_SECONDS)
            for session_id in await self._idle_session_ids(lambda sandbox: bool(sandbox.execs_in_flight)):
                if run_activity.driven_elsewhere(session_id):
                    # O4: another process's run is the activity this process can't see -- it owns
                    # the container, so it isn't idle.
                    await self.touch(session_id)
                    continue
                logger.info("Reaping idle sandbox session_id=%s", session_id)
                await self.terminate(session_id)


def _demo_provision_create(
    _fake_docker: Any, _provision: Any, agent_command: Any, module: Any, patch: Any, sent: Any,
) -> None:
    # Ruling P11: both proxy variables set (the provider reads no env for the rule, container or host).
    """Self-check of the container create arguments with proxy variables set on the host: the tmpfs dirs,
    env and cache volume, the capabilities, seccomp profile and pull policy, and the start, rule,
    marker, ready and uid steps in order."""
    with patch.object(module, "_run_docker", _fake_docker()), patch.dict(
        os.environ, {"HTTPS_PROXY": "http://192.168.65.1:3128", "https_proxy": "http://10.9.9.9:8080"}
    ):
        assert _provision().session_id == "s"
    create = next(a for a in sent if a[0] == "create")
    # The network marker's dir, and the RAM-only dir of the app/config env files (vscode 0700).
    tmpfs = [create[i + 1] for i, arg in enumerate(create) if arg == "--tmpfs"]
    assert tmpfs == ["/run/aidw:uid=1655,gid=1655,mode=0755", "/home/vscode/aidw-env:uid=1655,gid=1655,mode=0700"], create
    assert "AIDW_NET_READY_TIMEOUT=300" in create and "aidw-agentcache-acme:/opt/aidw/cache" in create, create
    _demo_provision_capabilities_d12(agent_command, sent, create)


def _demo_provision_capabilities_d12(agent_command: Any, sent: Any, create) -> None:
    """Self-check, continued from _demo_provision_create: D12: every default capability dropped, only the measured set back."""
    # D12: every default capability dropped, only the measured set back; the sandbox seccomp profile;
    # the default image is a registry image pinned by digest, so it may be pulled (once).
    caps = [create[i + 1] for i, arg in enumerate(create) if arg == "--cap-add"]
    assert create[create.index("--cap-drop") + 1] == "ALL" and caps == list(SANDBOX_CAPABILITIES), create
    assert f"seccomp={SECCOMP_PROFILE}" in create and SECCOMP_PROFILE.is_file(), create
    _demo_launcher_test_capabilities()
    assert create[create.index("--pull") + 1] == "missing" and create[-1] == DEFAULT_IMAGE, create
    steps = [
        "start" if a[0] == "start" else "rule" if a[0] == "run" else "marker" if a[-1] == _NET_MARKER
        else "uid" if a[-1] == agent_command("run", "id -u") else "ready" if "/proc/1/comm" in a[-1] else None
        for a in sent
    ]
    assert [s for s in steps if s] == ["start", "rule", "marker", "ready", "uid"], steps


def _demo_launcher_test_capabilities() -> None:
    """The launcher test (run-as-agent.test.sh) starts its sandboxes with the sandbox's capability set and seccomp
    profile: with Docker's defaults root kept CAP_DAC_OVERRIDE there, and a launcher that could not read vscode's
    env files in a real sandbox passed it (2026-12-22)."""
    launcher_test = (Path(__file__).parents[2] / "sandbox-image" / "test" / "run-as-agent.test.sh").read_text(encoding="utf-8")
    cap_line = next(line.split() for line in launcher_test.splitlines() if "--cap-drop" in line)
    assert cap_line == ["--cap-drop", "ALL", *(a for cap in SANDBOX_CAPABILITIES for a in ("--cap-add", cap)), "\\"], cap_line
    assert '--security-opt "seccomp=$SECCOMP"' in launcher_test and "/../../src/sandbox/seccomp.json" in launcher_test


def _demo_provision_network_rule(
    AGENT_UID: Any, _fake_docker: Any, _provision: Any, module: Any, patch: Any, sent: Any,
) -> None:
    """Self-check of the network-rule helper: one NET_ADMIN helper container sharing the session's network
    applies the rule without opening a proxy or any private range, and a failed rule or a wrong agent
    uid fails the provision and removes its container."""
    helper = next(a for a in sent if a[0] == "run")
    assert helper[:16] == ("run", "--rm", "--pull", "missing", "--network", "container:cid", "--cap-drop", "ALL",
                           "--cap-add", "NET_ADMIN", "--user", "0", "--entrypoint", "/bin/sh", DEFAULT_IMAGE, "-c"), helper
    assert helper[16:] == (_APPLY_RULES, "aidw-net", *_network_rules("nameserver 192.168.65.7\n")), helper
    # ...and it changed nothing: no proxy exception, the only ACCEPTs are loopback, replies and DNS
    # (port 53) to the resolver, and every private range is still rejected.
    accepts = [r for r in "".join(helper[18:]).splitlines() if r.endswith("-j ACCEPT")]
    assert all("-o lo " in r or "conntrack" in r or "--dport 53 " in r for r in accepts), accepts
    assert not any(x in "".join(helper[18:]) for x in ("3128", "8080", "10.9.9.9", "192.168.65.1 ")), helper[18:]
    assert all(f"-A OUTPUT -d {cidr} -j REJECT" in helper[18] for cidr in _BLOCKED_V4_CIDRS), helper[18]
    for fake, needle in (
        (_fake_docker(helper_rc=1), "iptables-restore failed (exit 1): iptables-restore: line 7 failed"),
        (_fake_docker(uid="1655\n"), f"printed '1655', expected {AGENT_UID}"),
    ):
        sent.clear()
        with patch.object(module, "_run_docker", fake):
            try:
                _provision()
                raise AssertionError(needle)
            except RuntimeError as exc:
                assert needle in str(exc), str(exc)
        assert sent[-1] == ("rm", "-f", f"{_CONTAINER_NAME_PREFIX}s"), "a failed provision removes its container"
        assert not any(a[-1] == _NET_MARKER for a in sent) or "1655" in needle, "no marker without the rule"


def _demo_provision_ownership(_fake_docker: Any, _provision: Any, module: Any, patch: Any, sent: Any) -> None:
    # O4: while another process owns the thread, provision never stops or removes its container:
    # the PR-target branch (this process's own entry, its container on another branch) and a
    # declined reattach (attempt 0's rm -f) raise before the docker call. Negative control: with
    # no owner elsewhere, each still runs.
    """Self-check that while another process owns the thread, provision never stops or removes its
    container; with no owner elsewhere each step still runs."""
    rm_f = ("rm", "-f", f"{_CONTAINER_NAME_PREFIX}s")
    for elsewhere in (True, False):
        for pr_target in (True, False):
            sent.clear()
            docker = LocalDockerProvider()
            if pr_target:
                docker._sandboxes["s"] = _RunningSandbox("old-cid", 0, "")  # inspect finds no REPO_BRANCH
            with patch.object(module, "_run_docker", _fake_docker()), \
                    patch.object(run_activity, "driven_elsewhere", lambda _sid, e=elsewhere: e):
                try:
                    _provision(docker)
                    assert not elsewhere, f"pr_target={pr_target}: a non-owner's provision must raise"
                except run_activity.SandboxInUseElsewhere:
                    assert elsewhere
            stopped, removed = ("stop", "old-cid") in sent, rm_f in sent
            if elsewhere:
                assert not stopped and not removed, sent
                assert ("s" in docker._sandboxes) == pr_target, "the owner's container stays this process's to read"
            else:
                assert stopped == pr_target and removed and docker._sandboxes["s"].container_id == "cid", sent


def _demo_image_rule(patch: Any) -> None:
    # The image rule: the default is a registry image pinned by digest; a registry tag is refused (it
    # is mutable); a name with no registry is a local build, never pulled from Docker Hub.
    """Self-check of the image rule: the default is digest-pinned, a mutable registry tag is refused, and
    a name with no registry is a local build that is never pulled."""
    assert "/" in DEFAULT_IMAGE and image_pull_policy(DEFAULT_IMAGE) == "missing"
    assert image_pull_policy("ratifyr-sandbox:latest") == "never"
    assert image_pull_policy("bancroftway/sandbox:1") == "never"  # Docker Hub user/repo, no host: local only
    assert image_pull_policy("localhost:5000/s@sha256:" + "a" * 64) == "missing"
    for bad in ("ghcr.io/ratifyr/ratifyr-sandbox:latest", "ghcr.io/x/y", "registry.example.com/s@sha256:abc"):
        try:
            image_pull_policy(bad)
            raise AssertionError(bad)
        except ValueError:
            pass
    try:
        LocalDockerProvider(image="ghcr.io/x/y:v1")
        raise AssertionError("an unpinned explicit image must fail at construction")
    except ValueError:
        pass
    with patch.object(workflow_config, "SANDBOX_IMAGE", ""):
        assert sandbox_image() == DEFAULT_IMAGE
    with patch.object(workflow_config, "SANDBOX_IMAGE", " ratifyr-sandbox:latest "):
        assert sandbox_image() == "ratifyr-sandbox:latest"


def _demo_exec_wrappers(module: Any, patch: Any, AsyncMock: Any, agent_command: Any, platform_command: Any) -> None:
    """Self-check of exec_in_sandbox: the exact docker exec each runs_as sends, with stdin passed on -i
    only and never in argv."""
    docker = LocalDockerProvider()
    docker._sandboxes["t"] = _RunningSandbox("cid", 0, "", functions_tools=True)  # no Core Tools probe here
    probe = "curl -q -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/x || true"
    with patch.object(module, "_run_docker", AsyncMock(return_value=(0, "200", ""))) as run_docker:
        assert asyncio.run(docker.exec_in_sandbox("t", probe, runs_as="platform")).stdout == "200"
        args = run_docker.call_args.args
        assert args[:4] == ("exec", "-w", WORKSPACE_DIR_IN_CONTAINER, "cid"), args
        assert args[-3:] == ("/bin/sh", "-c", platform_command(probe)), args
        for runs_as, wrapped in (
            ("platform", platform_command(probe)), ("agent", agent_command("run", probe)),
            ("agent:verify", agent_command("verify", probe)), ("agent:app", agent_command("app", probe)),
            ("agent:cli", agent_command("cli", probe)),
        ):
            asyncio.run(docker.exec_in_sandbox("t", probe, runs_as=runs_as))
            assert run_docker.call_args.args == ("exec", "-w", WORKSPACE_DIR_IN_CONTAINER, "cid", "/bin/sh", "-c", wrapped)
            assert run_docker.call_args.kwargs["input_bytes"] is None, runs_as
        # stdin: `docker exec -i`, the bytes on the pipe and never in argv.
        asyncio.run(docker.exec_in_sandbox("t", "cat > x", runs_as="agent", stdin=b"s3cret\n"))
        call = run_docker.call_args
        assert call.args[:2] == ("exec", "-i") and call.kwargs["input_bytes"] == b"s3cret\n", call
        assert not any("s3cret" in a for a in call.args), call.args
        # A bad classification or a refused platform command raises before docker is touched.
        calls = run_docker.call_count
        for kwargs in (dict(runs_as="root"), dict(runs_as=None)):  # Task 3 closed: None is no longer the bare command
            try:
                asyncio.run(docker.exec_in_sandbox("t", probe, **kwargs))  # type: ignore[arg-type]
                raise AssertionError(kwargs)
            except ValueError:
                pass
        try:
            asyncio.run(docker.exec_in_sandbox("t", "python3 x", runs_as="platform"))
            raise AssertionError("python3 without -I")
        except ValueError:
            pass
        assert run_docker.call_count == calls


def _demo_functions_tools_later(module: Any, patch: Any, AsyncMock: Any) -> None:
    # Greenfield: a Functions project that appears after provision gets Core Tools before the next app
    # boot (agent:app), once; other runs_as never probe, and no host.json means no install.
    """Self-check that a Functions project appearing after provision gets Core Tools once before the next
    app boot, and that other execs never probe for it."""
    from . import tools_installer

    docker = LocalDockerProvider()
    docker._sandboxes["t"] = _RunningSandbox("cid", 0, "")
    found = {"host.json": ""}

    async def _run(*args: str, **_kw: Any) -> tuple[int, str, str]:
        """_run_docker stand-in that answers the Functions probe from the found table and succeeds for
        anything else."""
        if args[0] == "exec" and args[-1] == _AZURE_FUNCTIONS_PROBE:
            return 0, found["host.json"], ""
        return 0, "", ""

    ensure = AsyncMock()
    with patch.object(module, "_run_docker", _run), patch.object(tools_installer, "ensure", ensure):
        for runs_as in ("platform", "agent", "agent:verify", "agent:cli", "agent:app"):
            asyncio.run(docker.exec_in_sandbox("t", "true", runs_as=runs_as))
        assert not ensure.await_count and not docker._sandboxes["t"].functions_tools  # no host.json yet
        found["host.json"] = f"{WORKSPACE_DIR_IN_CONTAINER}/api/host.json"
        asyncio.run(docker.exec_in_sandbox("t", "true", runs_as="agent"))
        assert not ensure.await_count, "only an app boot installs"
        asyncio.run(docker.exec_in_sandbox("t", "func start", runs_as="agent:app"))
        asyncio.run(docker.exec_in_sandbox("t", "func start", runs_as="agent:app"))
        assert [c.args for c in ensure.await_args_list] == [("func", DEFAULT_IMAGE)], ensure.await_args_list
        assert docker._sandboxes["t"].functions_tools


def _demo_network_rule_text() -> None:
    # R11's rule text, pinned. Docker Desktop's resolver is private (192.168.65.7), so DNS to it is
    # allowed before the rejects; an IPv6 nameserver gets port 53 on the v6 side.
    """Self-check of the network rule text: the private resolver is allowed before the private-range
    rejects, and an IPv6 nameserver gets port 53 on the v6 side."""
    v4, v6 = _network_rules("# generated\nnameserver 192.168.65.7\nnameserver fd00::53\noptions ndots:0\n")
    head = ("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -o lo -j ACCEPT\n"
            "-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
    assert v4 == head + (
        "-A OUTPUT -d 192.168.65.7 -p udp --dport 53 -j ACCEPT\n-A OUTPUT -d 192.168.65.7 -p tcp --dport 53 -j ACCEPT\n"
        "-A OUTPUT -d 10.0.0.0/8 -j REJECT\n-A OUTPUT -d 172.16.0.0/12 -j REJECT\n-A OUTPUT -d 192.168.0.0/16 -j REJECT\n"
        "-A OUTPUT -d 169.254.0.0/16 -j REJECT\n-A OUTPUT -d 100.64.0.0/10 -j REJECT\nCOMMIT\n"
    ), v4
    assert v6 == head + (
        "-A OUTPUT -d fd00::53 -p udp --dport 53 -j ACCEPT\n-A OUTPUT -d fd00::53 -p tcp --dport 53 -j ACCEPT\n"
        "-A OUTPUT -j REJECT\nCOMMIT\n"
    ), v6
    for resolv in ("nameserver evil;-j ACCEPT\n", "nameserver 10.0.0.0/8\n"):
        try:
            _network_rules(resolv)
            raise AssertionError(resolv)
        except ValueError:
            pass


def _demo_provision_tools(_fake_docker: Any, module: Any, patch: Any, ensure: Any, sent: Any) -> None:
    # A copilot session installs no CLI; a clone with a host.json gets Core Tools after readiness.
    """Self-check that a copilot session installs no CLI and a clone with a host.json gets Core Tools
    after readiness."""
    ensure.reset_mock()
    base = _fake_docker()

    async def _functions_repo(*args: str, **kw: Any) -> tuple[int, str, str]:
        """_run_docker stand-in for a repository whose clone holds a host.json; everything else goes to
        the base fake."""
        if args[0] == "exec" and args[-1] == _AZURE_FUNCTIONS_PROBE:
            return 0, f"{WORKSPACE_DIR_IN_CONTAINER}/api/host.json", ""
        return await base(*args, **kw)

    def _provision_copilot() -> SandboxSession:
        """Provisions the self-check session with the Copilot provider."""
        return asyncio.run(LocalDockerProvider().provision(
            session_id="s", repo_clone_url="https://github.com/acme/r.git", branch="main", work_branch="w",
            git_user_token="g", runtime_auth_token="c", provider="copilot",
        ))

    with patch.object(module, "_run_docker", _functions_repo):
        _provision_copilot()
    assert [c.args for c in ensure.await_args_list] == [("func", DEFAULT_IMAGE)], ensure.await_args_list
    # A failed Core Tools install fails the provision and stops the container it started.
    sent.clear()
    ensure.side_effect = RuntimeError("installing func 4.13.0 failed")
    with patch.object(module, "_run_docker", _functions_repo):
        try:
            _provision_copilot()
            raise AssertionError("a failed Core Tools install must fail the provision")
        except RuntimeError as exc:
            assert "installing func" in str(exc), exc
    assert sent[-1] == ("stop", "cid"), sent[-3:]


def _demo_reaper(module: Any, patch: Any, AsyncMock: Any) -> None:
    # O4: the idle reaper never stops a container another process owns -- it refreshes its clock
    # instead; an idle one nobody else owns is still reaped (negative control).
    """Self-check of the idle reaper: an owned container's clock is refreshed instead, an idle one is
    stopped, and one with an exec in flight is never stopped under it."""
    reaper = LocalDockerProvider()
    long_ago = time.monotonic() - 3600
    reaper._sandboxes.update(owned=_RunningSandbox("cid-owned", 0, "", long_ago), idle=_RunningSandbox("cid-idle", 0, "", long_ago))

    async def _reap_once() -> None:
        """Runs the reaper until the idle sandbox is gone (at most 100 loop turns), then cancels it."""
        task = asyncio.create_task(reaper._reap_idle_sandboxes())
        for _ in range(100):
            await asyncio.sleep(0)
            if "idle" not in reaper._sandboxes:
                break
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    with patch.object(module, "_REAP_POLL_SECONDS", 0), patch.object(workflow_config, "SANDBOX_IDLE_TIMEOUT_SECONDS", 60), \
            patch.object(run_activity, "driven_elsewhere", lambda sid: sid == "owned"), \
            patch.object(module, "_run_docker", AsyncMock(return_value=(0, "", ""))) as run_docker:
        asyncio.run(_reap_once())
    # The reaper goes through terminate: the session's app scans are looked up (none here) before the stop.
    assert "idle" not in reaper._sandboxes and [c.args for c in run_docker.call_args_list] == [
        ("ps", "-aq", "--filter", "label=org.ratifyr.app-scan=idle"), ("stop", "cid-idle")], run_docker.call_args_list
    assert time.monotonic() - reaper._sandboxes["owned"].last_active < 60, "an owned sandbox's clock is refreshed"

    # A slow exec in flight (a locked build waiting, then building, past the idle window) is never
    # reaped under it; once it ends, the clock restarts and the idle window reaps it as usual. The
    # idle window is -1, so without the in-flight guard every tick would reap it.
    busy = LocalDockerProvider()
    busy._sandboxes["busy"] = _RunningSandbox("cid-busy", 0, "", time.monotonic() - 3600)
    release = asyncio.Event()
    stopped: list[tuple[str, ...]] = []

    async def _slow_docker(*args: str, **_kw: object) -> tuple[int, str, str]:
        """_run_docker stand-in whose exec waits until released; no app scans are running; any other call is
        recorded as a stop."""
        if args[0] == "ps":
            return 0, "", ""
        if args[0] == "exec":
            await release.wait()
        else:
            stopped.append(args)
        return 0, "built", ""

    async def _exec_past_idle_window() -> None:
        """Runs the reaper while a slow exec is in flight, proves nothing is stopped meanwhile, then
        releases the exec and lets the reaper stop the sandbox."""
        reap = asyncio.create_task(busy._reap_idle_sandboxes())
        build = asyncio.create_task(busy.exec_in_sandbox("busy", "dotnet build", runs_as="agent"))
        for _ in range(50):
            await asyncio.sleep(0)
        assert "busy" in busy._sandboxes and not stopped and busy._sandboxes["busy"].execs_in_flight == 1, stopped
        release.set()
        assert (await build).stdout == "built"
        for _ in range(50):
            await asyncio.sleep(0)
            if "busy" not in busy._sandboxes:
                break
        reap.cancel()
        await asyncio.gather(reap, return_exceptions=True)

    with patch.object(module, "_REAP_POLL_SECONDS", 0), patch.object(workflow_config, "SANDBOX_IDLE_TIMEOUT_SECONDS", -1), \
            patch.object(run_activity, "driven_elsewhere", lambda _sid: False), patch.object(module, "_run_docker", _slow_docker):
        asyncio.run(_exec_past_idle_window())
    assert "busy" not in busy._sandboxes and stopped == [("stop", "cid-busy")], stopped


def _demo_terminate(module: Any, patch: Any) -> None:
    # R2: terminate checks its stop. The registry entry is gone before `docker stop` runs; a stop
    # that fails (or times out: -1) falls back to rm -f; a container inspect still finds after both,
    # or an inspect docker never answers, logs one ERROR naming it -- gone means --rm removed it.
    """Self-check of terminate: the registry entry is gone before docker stop, a failed stop falls back to
    rm -f, and a container still there (or no answer from docker) logs one error."""
    def _terminate(
        stop_rc: int, rm_rc: int = 1, inspect_rc: int = 1, scans: str = "",
    ) -> tuple[list[tuple[str, ...]], list[str]]:
        """Terminates a test session with the given docker stop, rm and inspect exit codes and app-scan
        containers (`docker ps` output, not recorded); returns the docker calls and the error logs."""
        seen: list[tuple[str, ...]] = []

        async def _run(*args: str, **_kw: object) -> tuple[int, str, str]:
            """_run_docker stand-in answering ps with `scans`, and stop, rm and inspect with the scripted exit
            codes, recording each of those calls."""
            if args[0] == "ps":
                return 0, scans, ""
            if args[0] == "stop":
                assert registry.get("t-stop") is None, "the registry entry is popped before docker stop"
            seen.append(args)
            rc = {"stop": stop_rc, "rm": rm_rc, "inspect": inspect_rc}[args[0]]
            return rc, "", "docker stop timed out after 30.0s" if rc == -1 else ""

        stopper = LocalDockerProvider()
        stopper._sandboxes["t-stop"] = _RunningSandbox("cid-stop", 0, "")
        registry.set("t-stop", SandboxSession("t-stop", "localhost", 0, ""))
        with patch.object(module, "_run_docker", _run), patch.object(logger, "error") as error:
            asyncio.run(stopper.terminate("t-stop"))
        return seen, [call.args[0] % call.args[1:] for call in error.call_args_list]

    assert _terminate(0) == ([("stop", "cid-stop")], [])
    # 4D: the session's app-scan containers go first, each one, before the sandbox they share a network with.
    assert _terminate(0, rm_rc=0, scans="a1\na2\n") == ([("rm", "-f", "a1", "a2"), ("stop", "cid-stop")], [])
    seen, errors = _terminate(-1, rm_rc=0)
    assert seen == [("stop", "cid-stop"), ("rm", "-f", "cid-stop")] and not errors, (seen, errors)
    seen, errors = _terminate(-1, inspect_rc=0)
    assert seen[-1] == ("inspect", "cid-stop") and len(errors) == 1, (seen, errors)
    assert f"{_CONTAINER_NAME_PREFIX}t-stop" in errors[0], errors
    assert _terminate(1, inspect_rc=1) == ([("stop", "cid-stop"), ("rm", "-f", "cid-stop"), ("inspect", "cid-stop")], [])
    # A wedged docker (every call times out: -1) is not "gone": one ERROR names the container.
    seen, errors = _terminate(-1, rm_rc=-1, inspect_rc=-1)
    assert len(seen) == 3 and len(errors) == 1 and f"{_CONTAINER_NAME_PREFIX}t-stop" in errors[0], (seen, errors)


_DEMO_BEARER = "bearer-planted-value"
_DEMO_PROGRESS = ('{"event": "check", "check": "routes", "status": "ok", "duration_ms": 5}',
                  '{"event": "done", "gating": true, "score": 90}')


def _demo_app_scan_harness(module: Any, patch: Any) -> tuple[Any, dict[str, Any], list[tuple[tuple[str, ...], Any]]]:
    """(scan(*answers), the input document, the docker calls): scan() runs one app scan of session "t"
    (container "cid", the doc's bearer registered for masking) against a fake Docker whose `docker run`s
    answer `answers` in turn -- each asserting the scan is counted in flight -- and returns its AppScanRun."""
    docker = LocalDockerProvider()
    docker._sandboxes["t"] = _RunningSandbox("cid", 0, "")
    register_secrets("t", _DEMO_BEARER)
    doc = {"schema_version": 1, "checks": ["routes"], "credentials": [{"tier": "api", "bearer": _DEMO_BEARER}]}
    calls: list[tuple[tuple[str, ...], Any]] = []

    def scan(*answers: tuple[int, str, str]) -> AppScanRun:
        """Runs the app scan against the scripted `docker run` answers."""
        calls.clear()
        queue = list(answers)

        async def _run(*args: str, **kw: Any) -> tuple[int, str, str]:
            """Records the docker call; a `docker run` answers the next scripted result."""
            calls.append((args, kw))
            if args[0] != "run":
                return 0, "", ""
            assert docker._sandboxes["t"].execs_in_flight == 1, "an app scan keeps the idle reaper off"
            return queue.pop(0)

        with patch.object(module, "_run_docker", _run):
            run = asyncio.run(docker.run_app_scan("t", doc, deadline_seconds=60))
        assert docker._sandboxes["t"].execs_in_flight == 0 and not queue, (docker._sandboxes["t"], queue)
        return run

    return scan, doc, calls


def _demo_app_scan(module: Any, patch: Any) -> None:
    """Self-check of run_app_scan (4D): the docker run argv (every isolation flag, the settings read live, no
    credential) and its stdin; appscan's exits with and without a result; the pull retry; the container
    removed after every attempt."""
    from .scan_box import APP_SCAN_LABEL, DEFAULT_APP_SCAN_IMAGE, PRIVATE_TMP

    scan, doc, calls = _demo_app_scan_harness(module, patch)
    result = {"schema_version": 1, "summary": {"gating": True, "degraded": []}}
    events = tuple(json.loads(line) for line in _DEMO_PROGRESS)
    with patch.object(workflow_config, "APP_SCAN_MEMORY_MB", 3072), patch.object(workflow_config, "APP_SCAN_CPUS", 3), \
            patch.object(workflow_config, "APP_SCAN_PIDS_LIMIT", 999):
        # (1)+(2) Exit 1 is appscan's own gate and carries the result: kept whole, its progress parsed.
        assert scan((1, json.dumps(result), "\n".join(_DEMO_PROGRESS))) == AppScanRun(result, events, "")
    (argv, kw), (removed, _) = calls
    name = argv[argv.index("--name") + 1]
    assert name.startswith("aidw-appscan-") and len(name) == len("aidw-appscan-") + 12, name
    assert argv == (
        "run", "--rm", "-i", "--name", name, "--label", f"{APP_SCAN_LABEL}=t", "--network", "container:cid",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", *PRIVATE_TMP,
        "--memory", "3072m", "--cpus", "3", "--pids-limit", "999", "--shm-size", "1g", "--user", "10001",
        "--pull", "missing", DEFAULT_APP_SCAN_IMAGE, "scan", "--input", "-", "--progress",
    ), argv
    assert kw["input_bytes"] == json.dumps(doc).encode() and not any(_DEMO_BEARER in a for a in argv), kw
    assert kw["timeout_seconds"] == 60 + workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS, kw
    assert removed == ("rm", "-f", name), "the container is removed after the run, whatever happened"
    # (2) Exit 2 with a result is an incomplete scan, still a result; without one, the exit and appscan's own
    # (masked) error line, never the progress lines. Docker's own failures carry no result.
    assert scan((2, json.dumps(result), "")) == AppScanRun(result, (), "")
    broken = scan((2, "", f"{_DEMO_PROGRESS[0]}\nappscan: internal error KeyError at scan.py:12 {_DEMO_BEARER}"))
    assert broken.result is None and broken.progress == events[:1], broken
    assert broken.error.startswith("app scan: exit 2 and no result: appscan: internal error KeyError at scan.py:12 "), broken
    assert _DEMO_BEARER not in broken.error and '"event"' not in broken.error, broken
    for code, err in ((137, ""), (-1, "docker run timed out after 660s"), (0, "")):
        run = scan((code, "not json", err))
        assert run.result is None and run.error.startswith(f"app scan: exit {code} and no result: "), (code, run)
    # (3) A failed pull (Docker's 125: no container started) is retried once; twice names the image.
    pull_failed = (125, "", "docker: Error response from daemon: pull access denied")
    assert scan(pull_failed, (0, json.dumps(result), "")).result == result
    assert [c[0][0] for c in calls] == ["run", "rm", "run", "rm"], calls
    twice = scan(pull_failed, pull_failed)
    assert twice.result is None and f"could not start {DEFAULT_APP_SCAN_IMAGE} (exit 125, twice)" in twice.error, twice
    assert "pull access denied" in twice.error, twice
    _demo_app_scan_cancel_and_refusals(module, patch, doc)


def _demo_app_scan_cancel_and_refusals(module: Any, patch: Any, doc: dict[str, Any]) -> None:
    """Self-check, continued from _demo_app_scan: (4) a cancelled scan removes its container and still raises
    CancelledError; (5) an unpinned registry image is an error before Docker is touched, an unknown session
    raises, and a provider without app scans (factory.DisabledSandboxProvider) says so."""
    from . import factory

    docker = LocalDockerProvider()
    docker._sandboxes["t"] = _RunningSandbox("cid", 0, "")
    sent: list[tuple[str, ...]] = []

    async def _cancel_mid_scan() -> None:
        """Starts a scan whose `docker run` never ends, cancels it, and expects the CancelledError."""
        started = asyncio.Event()

        async def _hang(*args: str, **_kw: Any) -> tuple[int, str, str]:
            """Records the docker call; a `docker run` hangs until cancelled."""
            sent.append(args)
            if args[0] == "run":
                started.set()
                await asyncio.Event().wait()
            return 0, "", ""

        with patch.object(module, "_run_docker", _hang):
            task = asyncio.create_task(docker.run_app_scan("t", doc, deadline_seconds=60))
            await started.wait()
            task.cancel()
            try:
                await task
                raise AssertionError("a cancelled app scan must raise CancelledError")
            except asyncio.CancelledError:
                pass

    asyncio.run(_cancel_mid_scan())
    name = sent[0][sent[0].index("--name") + 1]
    assert sent[1:] == [("rm", "-f", name)] and docker._sandboxes["t"].execs_in_flight == 0, sent
    sent.clear()
    with patch.object(workflow_config, "APP_SCAN_IMAGE", "ghcr.io/ratifyr/appscan:latest"), \
            patch.object(module, "_run_docker", lambda *a, **_k: sent.append(a)):
        run = asyncio.run(docker.run_app_scan("t", doc, deadline_seconds=60))
    assert run.result is None and "no @sha256: digest" in run.error and not sent, (run, sent)
    for provider, needle in ((docker, "no active sandbox for session_id='gone'"),
                             (factory.DisabledSandboxProvider(), "app scan: not supported by this sandbox provider")):
        try:
            asyncio.run(provider.run_app_scan("gone", doc, deadline_seconds=60))
            raise AssertionError(needle)
        except RuntimeError as exc:
            assert needle in str(exc), exc


def _demo() -> None:
    """Offline self-check (`cd agent && uv run python -m src.sandbox.local_docker`). _run_docker is a
    recorder, so no Docker is involved: who-runs-it wrappers and stdin reach `docker exec` as pinned
    (Auth Phase 3a R2/R10), the network rule's text (R11), and provision's order -- rule and marker
    before the readiness wait, the uid self-test after it, any failure failing the provision."""
    import sys
    from unittest.mock import AsyncMock, patch

    from .provider import AGENT_UID, agent_command, platform_command

    module = sys.modules[__name__]
    _demo_image_rule(patch)
    # Everything below provisions (and app-scans) with the default images, whatever the developer has configured.
    patch.object(workflow_config, "SANDBOX_IMAGE", "").start()
    patch.object(workflow_config, "APP_SCAN_IMAGE", "").start()
    _demo_exec_wrappers(module, patch, AsyncMock, agent_command, platform_command)
    _demo_functions_tools_later(module, patch, AsyncMock)
    _demo_network_rule_text()

    # Provision: create (tmpfs marker dir, the readiness-timeout passthrough, the new cache prefix) ->
    # token -> start -> rule -> marker -> readiness -> uid self-test. Then each step's failure fails it.
    assert _cache_volume_name("https://github.com/Acme/r.git") == "aidw-agentcache-acme"
    sent: list[tuple[str, ...]] = []

    def _fake_docker(uid: str = f"{AGENT_UID}\n", helper_rc: int = 0) -> Callable[..., Awaitable[tuple[int, str, str]]]:
        """A _run_docker stand-in for provisioning: nothing to reattach, a created container, a network
        helper exiting helper_rc, a resolv.conf and the given agent uid."""
        async def _run(*args: str, **_kw: object) -> tuple[int, str, str]:
            """Records the docker call and answers it from the provisioning script."""
            sent.append(args)
            if args[0] in ("inspect", "image"):
                return 1, "", "No such object"  # nothing to reattach
            if args[0] == "create":
                return 0, "cid", ""
            if args[0] == "run":
                return helper_rc, "", "iptables-restore: line 7 failed" if helper_rc else ""
            if args[:3] == ("exec", "cid", "/bin/cat"):
                return 0, "nameserver 192.168.65.7\n", ""
            if args[0] == "exec" and args[-1] == agent_command("run", "id -u"):
                return 0, uid, ""
            return 0, "", ""

        return _run

    def _provision(docker: LocalDockerProvider | None = None) -> SandboxSession:
        """Provisions the self-check session with the Claude provider on the given (or a fresh) provider."""
        return asyncio.run((docker or LocalDockerProvider()).provision(
            session_id="s", repo_clone_url="https://github.com/acme/r.git", branch="main", work_branch="w",
            git_user_token="git-tok-planted", runtime_auth_token="cli-cred-planted", provider="claude",
        ))

    from . import scan_box, scan_data, tools_installer

    ensure = AsyncMock()
    prepare = AsyncMock()
    quick = AsyncMock(return_value=["-v", f"{scan_box.QUICK_TOOLS_PREFIX}x:{scan_box.QUICK_TOOLS_DIR}:ro"])
    pre_pull = AsyncMock(return_value="")  # scan_data._image_id: the app-scan image is not here and cannot be pulled
    with patch.object(workflow_config, "SANDBOX_PROVISION_RETRY_ATTEMPTS", 1), \
            patch.object(LocalDockerProvider, "_ensure_reaper_running", lambda self: None), \
            patch.object(tools_installer, "ensure", ensure), patch.object(scan_data, "prepare", prepare), \
            patch.object(scan_box, "quick_tools_args", quick), patch.object(scan_data, "_image_id", pre_pull):
        _demo_provision_create(_fake_docker, _provision, agent_command, module, patch, sent)
        # 4D: the app scan's image is pulled ahead; that pull failed here, and the provision went on.
        assert pre_pull.await_args.args == (scan_box.DEFAULT_APP_SCAN_IMAGE, "missing"), pre_pull.await_args
        # The Claude CLI is installed before the container exists, and every on-demand tool's volume
        # is mounted read-only; the clone holds no host.json, so no Core Tools.
        assert [c.args for c in ensure.await_args_list] == [("claude", DEFAULT_IMAGE)], ensure.await_args_list
        create = next(a for a in sent if a[0] == "create")
        mounts = tools_installer.mount_args()
        assert all(m in create for m in mounts) and all(m.endswith(":ro") for m in mounts[1::2]), create
        # Scan data is refreshed for the scan image (the rule from this sandbox image); the sandbox mounts none.
        assert prepare.await_args.args == (scan_box.scan_image(), DEFAULT_IMAGE), prepare.await_args
        assert not any(scan_data.VOLUME_PREFIX in a for a in create), create
        # The quick checks' tools come from the same scan image, read-only.
        assert quick.await_args.args == (scan_box.scan_image(),), quick.await_args
        assert f"{scan_box.QUICK_TOOLS_PREFIX}x:{scan_box.QUICK_TOOLS_DIR}:ro" in create, create
        # A pre-pull that raises does not stop the provision either.
        pre_pull.side_effect = RuntimeError("docker daemon gone")
        with patch.object(module, "_run_docker", _fake_docker()):
            assert _provision().session_id == "s"
        pre_pull.side_effect = None
        _demo_provision_network_rule(AGENT_UID, _fake_docker, _provision, module, patch, sent)
        _demo_provision_ownership(_fake_docker, _provision, module, patch, sent)
        _demo_provision_tools(_fake_docker, module, patch, ensure, sent)

    _demo_reaper(module, patch, AsyncMock)
    _demo_terminate(module, patch)
    _demo_app_scan(module, patch)

    # R12: provision registers both credentials for masking (a reattach provisions too); the
    # explicit close (discard_workspace) forgets them.
    assert secrets_for("s") == {"git-tok-planted", "cli-cred-planted"}, secrets_for("s")
    # Final review, Minor 7: forgotten LAST -- still registered while the container and its volume
    # are removed (a cancelled run's final event, flushed meanwhile, is masked), gone after.
    known_at: list[tuple[str, frozenset[str]]] = []

    async def _discard_docker(*args: str, **_kw: object) -> tuple[int, str, str]:
        """_run_docker stand-in that records each discard step and which secrets were still registered at
        it."""
        known_at.append((args[0] if args[0] != "volume" else "volume rm", frozenset(secrets_for("s"))))
        return 0, "", ""

    with patch.object(module, "_run_docker", _discard_docker):
        asyncio.run(LocalDockerProvider().discard_workspace("s"))
    # The session's app scans are looked up and removed first (4D), before its container and volume.
    assert [(step, bool(known)) for step, known in known_at] == [("ps", True), ("rm", True), ("volume rm", True)], known_at
    assert secrets_for("s") == frozenset()

    # R12: a docker timeout names the subcommand only -- never the argv, which carries the command
    # (and, for create, the CLI credential). A real subprocess stands in for a wedged docker.
    import sys as _sys

    real_spawn = asyncio.create_subprocess_exec

    async def _wedged(_docker: str, *_args: str, **kwargs: object) -> asyncio.subprocess.Process:
        """Spawns a process that sleeps past the timeout, standing in for a wedged docker client."""
        return await real_spawn(_sys.executable, "-c", "import time; time.sleep(5)", **kwargs)

    with patch.object(asyncio, "create_subprocess_exec", _wedged):
        code, _out, err = asyncio.run(_run_docker(
            "exec", "-i", "cid", "/bin/sh", "-c", "echo ARGV-SECRET", input_bytes=b"STDIN-SECRET", timeout_seconds=0.3,
        ))
    assert code == -1 and err == "docker exec timed out after 0.3s", err

    # Critical 1 (ruling P26): every docker exec, whoever builds it -- provision's and a reattach's
    # readiness probe (bare cat/date/sleep/<cli>), the marker touch, the uid self-test,
    # exec_in_sandbox -- reaches docker with the root-only PATH, so no bare name resolves through the
    # agent's mise shims as vscode. Other subcommands are untouched.
    spawned: list[tuple[str, ...]] = []

    async def _spawn(*argv: str, **kwargs: object) -> asyncio.subprocess.Process:
        """Records the argv docker was spawned with and runs a no-op process instead."""
        spawned.append(argv)
        return await real_spawn(_sys.executable, "-c", "pass", **kwargs)

    with patch.object(asyncio, "create_subprocess_exec", _spawn):
        asyncio.run(_run_docker("exec", "-w", WORKSPACE_DIR_IN_CONTAINER, "cid", "/bin/sh", "-c", "cat /proc/1/comm"))
        asyncio.run(_run_docker("exec", "-i", "cid", "/bin/sh", "-c", "x", input_bytes=b"in"))
        asyncio.run(_run_docker("inspect", "cid"))
    root_path = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    assert spawned == [
        ("docker", "exec", "-e", root_path, "-w", "/workspace/repo", "cid", "/bin/sh", "-c", "cat /proc/1/comm"),
        ("docker", "exec", "-e", root_path, "-i", "cid", "/bin/sh", "-c", "x"),
        ("docker", "inspect", "cid"),
    ], spawned
    print("local_docker self-check: all assertions passed")


if __name__ == "__main__":  # pragma: no cover
    _demo()
