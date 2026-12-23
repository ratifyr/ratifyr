"""SandboxProvider interface: the seam between the agent and per-session sandboxes.

Both copilot_chat_model.py and claude_chat_model.py drive their sandbox purely through one-shot
`exec` calls (docker exec / az container exec -- see cli_agent_exec.py) -- there is no persistent
server and no long-lived connection between the agent process and the sandbox for either provider.
Copilot's own JSON-RPC/TCP session mechanism (RuntimeConnection.for_uri, a real `copilot --server`
process, and the connect handshake this module used to perform) was fully retired by Task 3's
CLI-exec rewrite; nothing on either sandbox backend publishes or listens on a port anymore.
wait_for_cli_ready() below is the one readiness check every SandboxProvider.provision() now polls
before returning: wait until the entrypoint has finished its setup (clone, work branch, toolchain
bootstrap -- it then execs tini as pid 1) and the CLI responds, rather than trusting the
container's "running" state (which flips true well before any of that has finished).
"""

from __future__ import annotations

import abc
import asyncio
import re
import shlex
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Generic, Protocol, TypeVar

from .. import config
from ratifyr_report.redaction import forget_secrets
from ..telemetry import traced_exec


def readiness_exec_timeout_seconds() -> float:
    """The timeout for the ONE provider exec that backs wait_for_cli_ready: comfortably above that
    function's own outer asyncio.wait_for (the setting + 10.0s), so the outer wait -- "a safety
    margin ... not the normal exit path" -- is what fires on a genuine hang, never a provider's
    fast-admin default. Read live (config.AIDW_SANDBOX_READY_TIMEOUT_SECONDS)."""
    return config.AIDW_SANDBOX_READY_TIMEOUT_SECONDS + 30.0


@dataclass(frozen=True)
class SandboxSession:
    """Bookkeeping a SandboxProvider hands back after provision().

    session_id/host are real and load-bearing (exec_in_sandbox's dispatch key, and diagnostic
    logging). port/connection_token are inert leftovers of the retired TCP/for_uri connection
    scheme described in this module's own docstring -- always a dummy/empty value now, kept only
    because removing them ripples into copilot_chat_model.py/claude_chat_model.py's own
    `sandbox: SandboxSession | None` field.
    """

    session_id: str
    host: str
    port: int
    connection_token: str


@dataclass(frozen=True)
class ExecResult:
    """The outcome of one command run in a sandbox: exit code, stdout and stderr."""
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        """Whether the command exited 0."""
        return self.returncode == 0


@dataclass(frozen=True)
class AppScanRun:
    """One app scan's outcome (SandboxProvider.run_app_scan): appscan's result JSON, or None when the scan could
    not start, finish or print one; its --progress events in order; and why there is no result ("" when there
    is one -- a result whose checks failed or timed out still says so inside it)."""
    result: dict[str, Any] | None
    progress: tuple[dict[str, Any], ...]
    error: str


# A plain `cat <path>` on a genuinely absent file is the single most common, fully-expected
# failure shape a caller sees from this exec layer -- e.g. checking whether a ticket's own
# scratch/sketchpad file exists yet on its first-ever lap, which happens on every ticket, every
# time, and is not an error. Root-caused 2026-09-17: a same-day fix that started logging a warning
# on every unreadable-file case (to close a real observability gap in gates/skill_gate.py's
# transcript reads) would have buried that rare, actually-consequential failure -- a permissions
# error, a docker-exec-layer fault -- under this routine noise on every ordinary run, making the
# NEXT investigation harder, not easier. `cat` reports a missing file as exit 1 with exactly this
# stderr line (confirmed against this exec layer's own real GNU coreutils `cat`); anything else --
# a different exit code, or a different stderr message on exit 1 -- is genuinely unexpected and
# should be logged, not silently swallowed.
def is_expected_missing_file(result: ExecResult) -> bool:
    """Whether a failed read only means the file does not exist (exit 1, 'no such file'), not a real error."""
    return result.returncode == 1 and "no such file or directory" in result.stderr.lower()


class SandboxProvider(abc.ABC):
    """Provisions, tracks, and tears down per-session sandboxes.

    One sandbox per session_id (which callers derive from (owner, repo, branch, user) per the
    architecture plan's Section A) -- calling provision() again for a session_id that already
    has a live sandbox returns the existing one rather than starting a second.
    """

    @abc.abstractmethod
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
        """Start (or reuse) the sandbox for session_id and return how to reach it.

        repo_clone_url/branch/git_user_token are used once, inside the sandbox, for the single
        git clone -- never written to a long-lived env var visible to arbitrary child processes
        (plan Section C.4's ordering guarantee). work_branch is this session's own unique git
        branch (agent/src/branch_naming.py, computed once at session creation and never
        recomputed here) -- passed straight through as the sandbox's WORK_BRANCH env var.

        provider ("copilot"/"claude", Phase E audit I-3): which CLI/credential shape to bake into
        this container -- the caller's own already-resolved choice, not something this method
        re-derives. sessions_api.provision_session resolves it as "this session's own stored
        provider (dbo.sessions), or the live org setting if there is no prior row" before ever
        calling here. `graph.py`'s `intake_node` resolves `GraphState.provider` the SAME way
        (state -> dbo.sessions.provider -> live, Important-1 follow-up review) -- so a container
        being reprovisioned after an idle reap OR after a full backend restart (which wipes
        LangGraph's in-memory checkpoint entirely, per GraphState.provider's own comment) is built
        for whichever provider `dbo.sessions.provider` durably records, and dispatch resolves to
        that exact same value independently -- the two sides agree because they consult the SAME
        durable row, not because either one is reading the other's live state. A genuinely
        brand-new session has no prior row to prefer, so each side's own live fallback is what
        supplies this value in that case -- exactly the "provisioning a new session is the moment a
        live change should take effect" behavior this method used to implement itself, before I-3
        found that doing it here (rather than once, at the caller) missed the reprovision case
        entirely.

        runtime_auth_token is the active provider's own secret -- the shared Copilot PAT, an
        Anthropic API key, or an admin's Settings-UI-saved credential -- resolved by
        chat_model.get_runtime_auth_token(provider=provider) for this SAME `provider` value
        (Phase E audit I-3: no longer a second, independent call to chat_model.get_provider() that
        could silently disagree with the `provider` argument above) -- written into the sandbox as
        COPILOT_GITHUB_TOKEN or ANTHROPIC_API_KEY (runtime_auth_env below). It may be empty for
        Claude: a person's own subscription token never rides in the container env -- sessions_api
        writes the acting person's into cli.env, which run-as-agent reads per turn. (Was documented here
        as COPILOT_SDK_AUTH_TOKEN, the correct name only for the old, fully-retired SDK-based
        `copilot --server` process -- task-12-report.md BUG B / task-12b traced this docstring as
        the design doc for what turned out to be a real defect in local_docker.py/azure_aci.py's
        own env-var name. Fixed once to plain GITHUB_TOKEN, per the real Copilot CLI's own
        documented env vars -- then corrected again, same task's fix-round-1, to
        COPILOT_GITHUB_TOKEN specifically: `gh`, git credential helpers, and any repo-supplied
        script all read a plain GITHUB_TOKEN ambiently with zero extra config, which would silently
        hand the shared fleet PAT to arbitrary repo-supplied tooling running under --no-ask-user.
        COPILOT_GITHUB_TOKEN authenticates the same CLI identically -- it is one of the same three
        documented names -- without that ambient exposure.)
        """

    @abc.abstractmethod
    async def terminate(self, session_id: str) -> None:
        """Tear down the sandbox for session_id. No-op if it isn't running."""

    async def discard_workspace(self, session_id: str) -> None:
        """Delete any persistent workspace state for session_id (explicit user close only --
        never called by idle reaping): the session is over, so its registered secrets go too
        (R12). Providers without a workspace keep this default."""
        forget_secrets(session_id)

    @abc.abstractmethod
    async def touch(self, session_id: str) -> None:
        """Reset the idle-timeout clock for session_id's sandbox. No-op if it isn't running."""

    @abc.abstractmethod
    async def list_active(self) -> list[str]:
        """Return the session_ids of currently-running sandboxes."""

    async def exec_in_sandbox(
        self,
        session_id: str,
        command: str,
        *,
        runs_as: str,
        timeout_seconds: float | None = None,
        stdin: bytes | None = None,
        detach: str | None = None,
    ) -> ExecResult:
        """Run a shell command inside session_id's sandbox and return its result.

        This is the persistence layer's (workflow_persistence.py, git_ops.py) only channel to the
        working tree -- per the architecture plan's Section B, file I/O and git operations must
        happen wherever the clone actually lives (inside the sandbox), not in the agent's own
        process. `command` is run via `sh -c`, so the caller is responsible for shell-safe
        quoting (workflow_persistence.py base64-encodes file content for exactly this reason).

        timeout_seconds bounds this ONE call -- None (the default) uses the provider's own
        fast-admin default, sized for routine commands against a healthy daemon. Overridable for
        a caller that already knows its command may legitimately run long (cli_agent_exec.py's
        run_turn poll loop, and its post-completion reads of a turn's full stdout/stderr).

        runs_as, required, says who runs `command` (Auth Phase 3a, R2) -- see sandbox_command()
        below for the exact wrapper each value gets: "agent" (installs, builds, tests), "agent:verify"
        (scanners and every platform read of an agent-written file), "agent:app" (boots),
        "agent:cli" (agent turns) or "platform". There is no unclassified exec: pipeline_layout's
        self-check fails on a call that doesn't say.

        stdin, when given, is fed to the command's standard input -- the channel for a secret that
        must not ride in argv (R10). Local Docker passes it to `docker exec -i`. ACI -- disabled
        since 2026-10-17 (sandbox/factory.py selects a stub) -- has no exec stdin, so its provider
        embedded it in the command instead (a stated known limitation, see azure_aci.py); when it
        carried a secret registered for the session (R12's registry) and no agent work was in
        flight, the agent was killed first and held off until the exec ended (agent_sweep.quiet_kill).

        detach, with an agent runs_as only, launches the command in the background and returns at
        once: vscode's shell owns the files under the PLATFORM_TMP prefix `detach` names, and the
        agent only gets their descriptors (R7) -- see detached_agent_command(). An agent CLI turn.

        Every agent exec holds an agent_sweep.agent_slot while it runs (ruling P12): a sweep of this
        process never kills it, and it waits while one runs. That gate is per process, so across
        processes only the thread's owner (run_activity.driven_elsewhere) runs agent work: anywhere
        else every agent exec but agent:verify raises run_activity.SandboxInUseElsewhere (O3).

        The command is wrapped for runs_as and handed to the provider's _exec_wrapped, under the exec's
        trace span (_traced_exec).
        """
        return await _traced_exec(
            self, session_id, command, runs_as=runs_as, timeout_seconds=timeout_seconds, stdin=stdin, detach=detach,
        )

    async def run_app_scan(self, session_id: str, doc: dict[str, Any], *, deadline_seconds: int) -> AppScanRun:
        """Runs appscan (`scan --input - --progress`) against the app running in session_id's sandbox, from a
        container of its own that shares only the sandbox's network. `doc` is the input document; it carries
        the credentials, so it travels on that container's stdin only, never in argv, env, a log or a file.
        The container is removed however the call ends (cancel and timeout included), and terminate removes
        any still running first. A scan that cannot start, finish or print a result comes back with
        `result` None and the reason in `error` -- not measured, never a failed check. Raises RuntimeError for
        an unknown session, and this default -- factory.DisabledSandboxProvider and azure_aci keep it -- for a
        provider that has no app scan."""
        raise RuntimeError("app scan: not supported by this sandbox provider")

    async def _exec_wrapped(
        self, session_id: str, wrapped: str, *, runs_as: str, timeout_seconds: float | None, stdin: bytes | None,
    ) -> ExecResult:
        """The provider's half of exec_in_sandbox: runs `wrapped` (sandbox_command's output) in the
        session's sandbox. Every provider that keeps the shared exec_in_sandbox implements it; one that
        overrides exec_in_sandbox itself (factory.DisabledSandboxProvider) never gets here."""
        raise NotImplementedError


@traced_exec
async def _traced_exec(
    provider: SandboxProvider,
    session_id: str,
    command: str,
    *,
    runs_as: str,
    timeout_seconds: float | None,
    stdin: bytes | None,
    detach: str | None,
) -> ExecResult:
    """SandboxProvider.exec_in_sandbox inside its sandbox/exec span: wraps command for runs_as (a bad
    value or a refused platform command raises before any I/O) and runs it through the provider's
    _exec_wrapped."""
    wrapped = sandbox_command(command, runs_as=runs_as, detach=detach)
    return await provider._exec_wrapped(session_id, wrapped, runs_as=runs_as, timeout_seconds=timeout_seconds, stdin=stdin)


class _TrackedSandbox(Protocol):
    """What a tracked provider records per sandbox: at least when it was last active."""

    last_active: float  # time.monotonic()


_Sandbox = TypeVar("_Sandbox", bound=_TrackedSandbox)


class TrackedSandboxProvider(SandboxProvider, Generic[_Sandbox]):
    """A provider that tracks its running sandboxes in memory -- `_sandboxes` (session id -> record)
    under `_lock` -- with the bookkeeping LocalDockerProvider and AzureContainerInstanceProvider share."""

    def __init__(self) -> None:
        """Starts with no sandboxes and no idle reaper (`_reaper_task`, which the subclass starts)."""
        self._sandboxes: dict[str, _Sandbox] = {}
        self._lock = asyncio.Lock()
        self._reaper_task: asyncio.Task[None] | None = None

    async def touch(self, session_id: str) -> None:
        """Marks the session's sandbox active now, so the idle reaper keeps it; a no-op for an unknown
        session."""
        async with self._lock:
            sandbox = self._sandboxes.get(session_id)
            if sandbox is not None:
                sandbox.last_active = time.monotonic()

    async def list_active(self) -> list[str]:
        """The session ids of every sandbox this provider is tracking."""
        async with self._lock:
            return list(self._sandboxes.keys())

    async def _forget(self, session_id: str) -> _Sandbox | None:
        """Stops tracking the session, here and in the shared registry -- where terminate() starts.
        Returns its record, or None when this provider had none."""
        from . import registry  # registry imports this module, so not at the top

        async with self._lock:
            sandbox = self._sandboxes.pop(session_id, None)
        # The reaper routes through terminate() too; without this pop the registry.get() guards
        # across the pipeline kept seeing a phantom session after an idle reap.
        registry.pop(session_id)
        return sandbox

    async def _idle_session_ids(self, busy: Callable[[_Sandbox], bool] = lambda _sandbox: False) -> list[str]:
        """The sessions idle longer than the live idle timeout (config.SANDBOX_IDLE_TIMEOUT_SECONDS),
        leaving out any whose record `busy` accepts -- what the idle reaper terminates each tick."""
        idle_timeout = config.SANDBOX_IDLE_TIMEOUT_SECONDS
        async with self._lock:
            now = time.monotonic()
            return [
                sid
                for sid, sandbox in self._sandboxes.items()
                if now - sandbox.last_active > idle_timeout and not busy(sandbox)
            ]


# The agent user's uid, pinned by the sandbox Dockerfile's AIDW_AGENT_UID build arg (Auth Phase 3a,
# ruling P1). An image fact mirrored here for the provision self-test, not a tunable: changing it
# means rebuilding the image (and bumping local_docker's cache-volume prefix).
AGENT_UID = 2001
# The root-owned launcher, the image's only sudoers grant (R1).
RUN_AS_AGENT = "/opt/aidw/bin/run-as-agent"
# The root-owned writer every platform write into the work tree goes through (R5, ruling P4):
# `tree-write <relpath>`, content on stdin, never following a symlinked path component.
TREE_WRITE = "/opt/aidw/bin/tree-write"
# Platform scratch (R3): vscode's own 0700 dir, which the agent can neither read nor pre-create
# into, unlike /tmp. Image facts (the Dockerfile creates it), not tunables.
PLATFORM_TMP = "/home/vscode/tmp"
# runs_as value -> the launcher's mode (R2).
_AGENT_MODES = {"agent": "run", "agent:verify": "verify", "agent:app": "app", "agent:cli": "cli"}

# The only PATH a platform exec sees: root-owned system dirs (the image's /usr/local/bin tools are
# root-owned too since Phase 3a). The image's own ENV PATH puts /opt/aidw/tools/bin,
# /opt/aidw/tools/mise/shims and /opt/dotnet-tools first, and the toolchain dirs are agent-owned
# by design (mise installs toolchains at runtime) -- so the agent can drop a `curl`, `grep`,
# `git` or `sh` there that would answer every host-run check. Every raw provider exec (the vscode
# shell around each wrapper below, and provision's readiness probe) gets it too (ruling P26).
# Not a tunable: a security boundary.
PLATFORM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Run by a fresh `/usr/bin/env -i /bin/bash`: load the image's own ENV (/etc/aidw/image.env, NUL
# records, root-owned, generated at build time) except PATH, then the platform's fixed values --
# later wins -- and exec the caller's command under /bin/sh, the same shell every exec uses. GIT_DIR
# and GIT_WORK_TREE pin platform git to the vscode-owned git dir, so it never follows the tree's
# agent-writable `.git` file (R3). umask 002 because platform git writes the group-shared tree.
# TMPDIR keeps a platform mktemp out of the world-writable /tmp (ruling P13).
# set -e only guards the loading (an unreadable image.env fails the exec rather than running
# without it); the command's own shell is a fresh /bin/sh.
_PLATFORM_ENV_SCRIPT = (
    "set -e; "
    'while IFS= read -r -d "" kv; do case $kv in PATH=*) ;; *) export "$kv" ;; esac; done </etc/aidw/image.env; '
    f"export PATH={PLATFORM_PATH} HOME=/home/vscode LANG=C.UTF-8 TMPDIR={PLATFORM_TMP} "
    "GIT_DIR=/workspace/repo.git GIT_WORK_TREE=/workspace/repo; "
    'umask 002; exec /bin/sh -c "$1"'
)

# R2: command shapes a platform exec refuses at runtime. Each would run agent-influenced code, or
# touch a path the agent can pre-create or symlink, as vscode. A tripwire on the platform's OWN
# command strings (agent text never reaches here unquoted), so it matches anywhere, quotes
# included; reword a false positive. /var/tmp and /dev/shm are /tmp's world-writable siblings.
_PLATFORM_REFUSALS = (
    # python3 (any path, any 3.x) whose first argument isn't -I: without it python puts the script's
    # dir / cwd first on sys.path and honours PYTHON* env and user site -- a planted json.py runs.
    (re.compile(r"(?<![\w.-])python3(?:\.\d+)?(?![\w.-])(?!\s+-I)"), "python3 without -I as its first argument"),
    # Download-or-resolve-and-run: the package comes from the agent's node_modules or registry pick.
    (re.compile(r"(?<![\w.-])npx(?![\w.-])|(?<![\w.-])npm\s+(?:exec|x)(?![\w.-])|(?<![\w.-])pnpm\s+dlx(?![\w.-])"),
     "npx, npm exec or pnpm dlx"),
    # A path that STARTS a word (after a quote, `=`, `:`...), so ~/tmp or $HOME/tmp is not one.
    (re.compile(r"(?:^|(?<=[\s'\"=:(<>|;&,`]))(?:/tmp|/var/tmp|/dev/shm)(?![\w.-])"),
     "a /tmp path (platform scratch lives in /home/vscode/tmp)"),
)


def agent_command(mode: str, command: str) -> str:
    """`command` run as the `agent` user through the launcher, in launcher mode `mode` (run, verify,
    app or cli). The outer shell -- vscode's; each provider's raw exec gives it the root-only
    PLATFORM_PATH (P26), and it calls only absolute paths anyway (ruling P9) -- sets nothing before
    sudo: an `env -i` would strip the CLI credentials sudoers' env_keep carries into cli mode, and
    sudo's env_reset drops everything else. The command crosses as ONE argument, which the launcher
    hands whole to /bin/sh -c. Pure."""
    if mode not in _AGENT_MODES.values():
        raise ValueError(f"unknown run-as-agent mode {mode!r}")
    return f"/usr/bin/sudo -n {RUN_AS_AGENT} {mode} -- {shlex.quote(command)}"


def detached_agent_command(mode: str, command: str, prefix: str) -> str:
    """agent_command(mode, command) launched in the background by vscode's shell (R7). vscode opens
    every file and the agent only gets the descriptors: stdin from `prefix`, stdout and stderr to
    `prefix`.out / .err, and -- written by vscode once the launcher returns, so the agent never
    writes it -- the exit status to `prefix`.exit. `prefix`.pid holds the pid of that vscode
    wrapper shell (setsid and nohup exec in place), which lives exactly as long as the turn; the
    agent's own processes are root's sudo's children, so nothing here signals them (the agent sweep
    does). `prefix` must name a file directly in PLATFORM_TMP. Absolute paths only (P9); the braces
    keep `$!` this launch's own even when a provider prepends `cd ... &&` (ACI). Pure."""
    name = prefix[len(PLATFORM_TMP) + 1:] if prefix.startswith(PLATFORM_TMP + "/") else ""
    if not name or "/" in name or name.startswith("."):
        raise ValueError(f"a detached launch's files live directly in {PLATFORM_TMP}, not {prefix!r}")
    q = {ext: shlex.quote(prefix + ext) for ext in ("", ".out", ".err", ".exit", ".pid")}
    inner = f"{agent_command(mode, command)} <{q['']} >{q['.out']} 2>{q['.err']}; echo $? >{q['.exit']}"
    return (
        f"{{ /usr/bin/setsid /usr/bin/nohup /bin/sh -c {shlex.quote(inner)} >/dev/null 2>&1 & "
        f"echo $! >{q['.pid']}; }}"
    )


def platform_command(command: str) -> str:
    """`command` run as the platform (vscode) under a clean environment (R3): /usr/bin/env -i drops
    every inherited variable (PATH, LD_PRELOAD, BASH_ENV, CURL_HOME, the CLI credentials...), then
    _PLATFORM_ENV_SCRIPT rebuilds it from the image's own ENV plus PLATFORM_PATH, HOME=/home/vscode
    (0700, not agent-writable), LANG and the pinned git dir. Raises ValueError for a refused shape
    (_PLATFORM_REFUSALS) -- naming the match, never echoing the command, which may carry a secret.

    Still the caller's job: curl also reads the passwd home's .curlrc whatever HOME says, so every
    platform curl keeps `-q` as its FIRST argument (as appscan.probe's probe_batch does). A command aimed at another
    repo prefixes `env -u GIT_DIR -u GIT_WORK_TREE`. Pure."""
    for pattern, why in _PLATFORM_REFUSALS:
        match = pattern.search(command)
        if match:
            raise ValueError(f"platform exec refuses {why} (matched {match.group(0)!r} at offset {match.start()})")
    return f"/usr/bin/env -i /bin/bash -c {shlex.quote(_PLATFORM_ENV_SCRIPT)} aidw-platform {shlex.quote(command)}"


def sandbox_command(command: str, *, runs_as: str, detach: str | None = None) -> str:
    """The string a provider hands its container's `/bin/sh -c` for exec_in_sandbox(command,
    runs_as=..., detach=...): the launcher for the four agent values (launched in the background
    through detached_agent_command when `detach` names its files) and platform_command for
    "platform". Raises ValueError for any other runs_as -- None included: no exec runs unclassified
    (R2) -- or `detach` with anything but an agent value. Pure."""
    if detach is not None and runs_as not in _AGENT_MODES:
        raise ValueError(f"detach launches an agent command; runs_as={runs_as!r} is not one")
    if runs_as == "platform":
        return platform_command(command)
    if runs_as not in _AGENT_MODES:
        raise ValueError(f"unknown runs_as {runs_as!r} (expected one of {[*_AGENT_MODES, 'platform']})")
    if detach is not None:
        return detached_agent_command(_AGENT_MODES[runs_as], command, detach)
    return agent_command(_AGENT_MODES[runs_as], command)


async def check_agent_uid(exec_fn: Callable[[str], Awaitable[tuple[int, str, str]]]) -> None:
    """The provision self-test (R2): the launcher must run a command as the pinned agent uid. A
    sandbox where it doesn't -- an image without the launcher, a broken sudoers grant, a rebuild
    with other ids -- would run every repo-content exec as the wrong user, so provisioning fails.
    exec_fn is the provider's raw provision exec (it runs a /bin/sh -c string), not exec_in_sandbox:
    provision() holds the provider lock exec_in_sandbox takes, and the session isn't registered yet."""
    returncode, stdout, stderr = await exec_fn(sandbox_command("id -u", runs_as="agent"))
    if returncode != 0 or stdout.strip() != str(AGENT_UID):
        raise RuntimeError(
            f"agent uid self-test failed: `run-as-agent run -- id -u` exited {returncode} and printed "
            f"{stdout.strip()!r}, expected {AGENT_UID}: {stderr.strip() or 'no stderr'}"
        )


def runtime_auth_env(provider: str, runtime_auth_token: str) -> list[tuple[str, str]]:
    """The provider-credential env pairs every provisioner bakes into a sandbox, in a fixed order
    -- each backend formats them into its own CLI syntax (docker `-e NAME=value`, az `NAME=value`)
    rather than duplicating the name choice itself.

    COPILOT_GITHUB_TOKEN is always present, real-or-empty, so no caller needs to branch on
    provider for THAT name -- the sandbox-image entrypoint is what picks whether it actually needs
    it; a harmless unused env when empty. (COPILOT_GITHUB_TOKEN specifically, not
    COPILOT_SDK_AUTH_TOKEN -- task-12-report.md BUG B -- and not plain GITHUB_TOKEN either --
    task-12b fix-round-1: `gh`, git credential helpers, and repo-supplied scripts all read a plain
    GITHUB_TOKEN ambiently under --no-ask-user, exactly the ambient-long-lived-credential pattern
    provision()'s docstring above says to avoid; the CLI reads COPILOT_GITHUB_TOKEN identically
    without that exposure.) When provider == "claude", ANTHROPIC_API_KEY carries the key.

    An empty runtime_auth_token yields NO pairs at all: a scan-only sandbox (the light Code Health
    report job, health_report.py) never drives an agent turn, so its container carries no model
    credential variable, not even an empty one (spec 2026-10-08 5.1). An agent-driving caller
    provisions with an empty one only when a person's own Claude subscription token goes into the
    sandbox's cli.env right after (sessions_api.provision_session, run_headless.py --my-claude-token);
    both refuse to provision with neither credential.
    """
    if not runtime_auth_token:
        return []
    pairs = [("COPILOT_GITHUB_TOKEN", runtime_auth_token if provider == "copilot" else "")]
    if provider == "claude":
        pairs.append(("ANTHROPIC_API_KEY", runtime_auth_token))
    return pairs


# The readiness wait's own deadline exit (timeout(1)'s convention), so a container that died under
# the wait (docker exec answers 1, or 137 when it is killed) is never reported as a timeout.
_SETUP_DEADLINE_EXIT = 124


async def wait_for_cli_ready(
    exec_fn: Callable[[str], Awaitable[tuple[int, str, str]]], version_command: str
) -> None:
    """Block until the CLI tool in the sandbox is ready to accept commands.

    exec_fn is a thin provider-specific wrapper (docker exec / az container exec) that executes
    a command in the sandbox and returns (returncode, stdout, stderr). It runs as vscode, and like
    every raw provider exec under PLATFORM_PATH (ruling P26), so the bare cat/date/sleep below and
    the CLI resolve to root-owned binaries (/usr/local/bin/copilot; /usr/local/bin/claude, a link
    into the read-only on-demand tools volume -- tools_installer.py), never an agent-planted mise
    shim. version_command is the
    caller-supplied version-check command for whichever CLI is actually active (e.g. "claude
    --version" or "copilot --version") -- no default here, deliberately: a fallback would silently
    check the wrong binary for any caller that forgot to pass one, exactly the bug this parameter
    replaces.

    The retry loop itself now runs INSIDE the sandbox as a single blocking exec (a `until ...;
    sleep 1; done` shell loop, self-bounded by the same deadline), not as repeated host-side
    exec_fn calls every 0.5s -- provisioning retries used to each start their own 0.5s poll loop
    with nothing cancelling a prior attempt's, and a stack of those hammering `docker exec` is
    what drove Docker Desktop's backend into a VM reset (2026-09-01). One exec call per
    provisioning attempt instead of up to 120 removes that failure mode outright. The outer
    asyncio.wait_for is a safety margin in case exec_fn itself hangs (e.g. an unresponsive
    daemon), not the normal exit path.

    Ready also means the entrypoint FINISHED: it clones the repo, sets up the work branch and runs
    the toolchain bootstrap, and only then execs `tini` as pid 1 (entrypoint.sh, its last line). The
    CLI answers `--version` from the first second, so a probe on the CLI alone returned mid-clone,
    and the caller's first git command met a half-cloned repository (a light Code Health job read
    an unborn HEAD). The setting bounds the whole setup, read live.
    """
    timeout = config.AIDW_SANDBOX_READY_TIMEOUT_SECONDS
    wait_command = (
        f"deadline=$(( $(date +%s) + {int(timeout)} )); "
        f"until [ \"$(cat /proc/1/comm 2>/dev/null)\" = tini ] && {version_command} >/dev/null 2>&1; do "
        f"[ \"$(date +%s)\" -ge \"$deadline\" ] && exit {_SETUP_DEADLINE_EXIT}; sleep 1; done"
    )
    try:
        returncode, _, stderr = await asyncio.wait_for(exec_fn(wait_command), timeout=timeout + 10.0)
    except Exception as exc:
        raise RuntimeError(
            f"sandbox did not finish setup within {timeout}s (last error: {exc})"
        ) from exc

    if returncode == _SETUP_DEADLINE_EXIT:
        raise RuntimeError(f"sandbox did not finish setup within {timeout}s")
    if returncode != 0:
        # The wait itself never fails any other way: the container stopped under it (its entrypoint
        # exited -- a clone of a branch that doesn't exist, say), or the exec couldn't reach it.
        raise RuntimeError(
            f"sandbox stopped during setup (exit {returncode}) -- its entrypoint exited before finishing, "
            f"for example a clone of a branch that doesn't exist: {stderr.strip() or 'no output'}"
        )


def _demo() -> None:
    """`cd agent && uv run python -m src.sandbox.provider`."""
    from unittest.mock import patch

    from .. import config

    sent: list[str] = []

    async def _fake_exec(command: str) -> tuple[int, str, str]:
        """Fake executor that records each command and succeeds."""
        sent.append(command)
        return 0, "", ""

    with patch.object(config, "AIDW_SANDBOX_READY_TIMEOUT_SECONDS", 7):
        asyncio.run(wait_for_cli_ready(_fake_exec, version_command="claude --version"))
        assert readiness_exec_timeout_seconds() == 7 + 30.0
    # Ready means the entrypoint finished: clone, work-branch checkout and toolchain bootstrap all
    # run before it execs tini as pid 1, so a probe that only asks the CLI passes mid-clone.
    (command,) = sent
    assert "+ 7 ))" in command, command
    assert command.index("/proc/1/comm") < command.index("claude --version"), command
    # Only the wait's own deadline reads as a timeout; a container that died under it says so.
    for code, needle in ((_SETUP_DEADLINE_EXIT, "did not finish setup within"), (137, "stopped during setup (exit 137)")):
        async def _fails(_command: str, code: int = code) -> tuple[int, str, str]:
            """Fake executor that fails every command with `code`."""
            return code, "", ""

        try:
            asyncio.run(wait_for_cli_ready(_fails, version_command="claude --version"))
            raise AssertionError(code)
        except RuntimeError as exc:
            assert needle in str(exc), (code, str(exc))

    # Auth Phase 3a R2/R3: every wrapper, pinned byte for byte.
    probe = "curl -q -s -o /dev/null -w '%{http_code} %{url_effective}' 'http://127.0.0.1:3000/a b' || true"
    assert platform_command(probe) == (
        "/usr/bin/env -i /bin/bash -c 'set -e; while IFS= read -r -d \"\" kv; do case $kv in PATH=*) ;; "
        "*) export \"$kv\" ;; esac; done </etc/aidw/image.env; export "
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/home/vscode LANG=C.UTF-8 "
        "TMPDIR=/home/vscode/tmp GIT_DIR=/workspace/repo.git GIT_WORK_TREE=/workspace/repo; umask 002; exec /bin/sh -c \"$1\"' "
        "aidw-platform 'curl -q -s -o /dev/null -w '\"'\"'%{http_code} %{url_effective}'\"'\"' "
        "'\"'\"'http://127.0.0.1:3000/a b'\"'\"' || true'"
    ), platform_command(probe)
    assert agent_command("run", "id -u") == "/usr/bin/sudo -n /opt/aidw/bin/run-as-agent run -- 'id -u'"
    for runs_as, mode in (("agent", "run"), ("agent:verify", "verify"), ("agent:app", "app"), ("agent:cli", "cli")):
        assert sandbox_command(probe, runs_as=runs_as) == agent_command(mode, probe), runs_as
        argv = shlex.split(sandbox_command(probe, runs_as=runs_as))
        assert argv == ["/usr/bin/sudo", "-n", RUN_AS_AGENT, mode, "--", probe], argv  # ONE command argument
    assert sandbox_command(probe, runs_as="platform") == platform_command(probe)
    # Task 3 closed: no unclassified exec. None is refused like any unknown value (never the bare
    # command as vscode), and the old trusted= spelling is gone from the signature.
    import inspect

    assert "trusted" not in inspect.signature(sandbox_command).parameters
    assert inspect.signature(SandboxProvider.exec_in_sandbox).parameters["runs_as"].default is inspect.Parameter.empty
    # Every absolute path the outer (vscode) shell runs, and nothing it would look up on the image PATH.
    platform_argv = shlex.split(platform_command(probe))
    assert platform_argv[:4] == ["/usr/bin/env", "-i", "/bin/bash", "-c"] and platform_argv[5:] == ["aidw-platform", probe]
    assert all(d.startswith(("/usr/", "/sbin", "/bin")) for d in PLATFORM_PATH.split(":")) and "/opt/aidw" not in platform_argv[4]
    # A command that is itself quoted or carries $, backticks or newlines crosses every wrapper intact.
    for nasty in ("echo \"$HOME\" `id`; printf '%s\\n' \"it's\"", "cat 'a\nb'"):
        assert shlex.split(platform_command(nasty))[-1] == nasty, nasty
        assert shlex.split(agent_command("cli", nasty))[-1] == nasty, nasty
    def _s_detached_launch_refusals_and_uid() -> None:
        """R7: a detached agent launch, R2's refusals each with its near miss, and the provision uid self-test."""
        nonlocal code, command, exc
        # R7: a detached agent launch. vscode's shell (absolute paths only) owns every file and writes
        # the exit status itself; the launcher gets the command as ONE argument, as everywhere else.
        turn = f"{PLATFORM_TMP}/turn-claude-x"
        launch = sandbox_command("claude -p", runs_as="agent:cli", detach=turn)
        assert launch == (
            "{ /usr/bin/setsid /usr/bin/nohup /bin/sh -c '/usr/bin/sudo -n /opt/aidw/bin/run-as-agent cli -- "
            "'\"'\"'claude -p'\"'\"' </home/vscode/tmp/turn-claude-x >/home/vscode/tmp/turn-claude-x.out "
            "2>/home/vscode/tmp/turn-claude-x.err; echo $? >/home/vscode/tmp/turn-claude-x.exit' >/dev/null 2>&1 & "
            "echo $! >/home/vscode/tmp/turn-claude-x.pid; }"
        ), launch
        inner = shlex.split(launch)[5]
        assert shlex.split(inner)[:6] == ["/usr/bin/sudo", "-n", RUN_AS_AGENT, "cli", "--", "claude -p"], inner
        for bad_detach in (dict(runs_as="platform", detach=turn), dict(runs_as=None, detach=turn), dict(runs_as="agent", detach="/tmp/t"),
                           dict(runs_as="agent", detach=f"{PLATFORM_TMP}/a/b"), dict(runs_as="agent", detach=f"{PLATFORM_TMP}/..")):
            try:
                sandbox_command("x", **bad_detach)  # type: ignore[arg-type]
                raise AssertionError(bad_detach)
            except ValueError:
                pass
        for bad in (dict(runs_as="agent:root"), dict(runs_as="vscode"), dict(runs_as=None), dict(runs_as="")):
            try:
                sandbox_command(probe, **bad)  # type: ignore[arg-type]
                raise AssertionError(bad)
            except ValueError:
                pass
        # R2's refusals, each with its near miss. The message names the match, never the command.
        refused = (
            "python3 x", "python3", "/usr/bin/python3 -c 'print(1)'", "python3.12 x", "env python3 -E -I x",
            "npx y", "/usr/local/bin/npx --yes y", "npm exec y", "npm  x y", "pnpm dlx y",
            "/tmp/z", "cat /tmp", "cd /tmp && ls", "x >/tmp/z", "--out=/tmp/z", "'/tmp/z'", "/var/tmp/z", "/dev/shm/z",
            "git push https://x:SECRET@h/r /tmp/c",
        )
        for command in refused:
            try:
                platform_command(command)
                raise AssertionError(f"platform_command accepted {command!r}")
            except ValueError as exc:
                assert "SECRET" not in str(exc), exc
        near_misses = (
            "python3 -I x", "/usr/bin/python3 -I -c 'print(1)'", "python3.12 -Ic x", "python3-config --libs", "mypython3 x",
            "npxs y", "npx-cli y", "npm install", "npm execute", "pnpm exec y", "mynpx y",
            "/tmpfoo", "/tmp.d/x", "/home/vscode/tmp/z", "$HOME/tmp/z", "~/tmp/z", "${HOME}/tmp/z", "/workspace/tmp/z",
        )
        for command in near_misses:
            assert shlex.split(platform_command(command))[-1] == command, command
        # The provision uid self-test: the launcher's `id -u` must print the pinned uid.
        seen: list[str] = []

        async def _uid(out: str, code: int = 0) -> None:
            """Runs check_agent_uid against an executor answering `out` with exit `code`."""
            async def _exec(cmd: str) -> tuple[int, str, str]:
                """Fake executor that records the command and answers the canned uid output."""
                seen.append(cmd)
                return code, out, "sudo: a password is required" if code else ""

            await check_agent_uid(_exec)

        asyncio.run(_uid(f"{AGENT_UID}\n"))
        assert seen == ["/usr/bin/sudo -n /opt/aidw/bin/run-as-agent run -- 'id -u'"], seen
        for out, code in (("1655\n", 0), ("", 1)):
            try:
                asyncio.run(_uid(out, code))
                raise AssertionError((out, code))
            except RuntimeError as exc:
                assert "agent uid self-test failed" in str(exc) and str(AGENT_UID) in str(exc), exc
        print("provider self-check: ok")
    return _s_detached_launch_refusals_and_uid()


if __name__ == "__main__":  # pragma: no cover
    _demo()
