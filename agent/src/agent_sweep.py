"""The agent-process sweep (Auth Phase 3a, R6 / ruling P12).

Every piece of repo content runs as the `agent` user, so one command stops all of it: a
`kill -KILL -1` loop run as agent through the launcher (R6's `pkill -u agent`). It replaces every
pid and process-group kill of agent work -- a pid recorded behind sudo is root's, which vscode can't
signal. Then a group-write pass over agent-owned files in the tree that lack it, so platform git
(vscode, group aidw) can still update and clean what the agent made with a narrower mode.

Two flavours (P12, P14):
- after_turn: the end of every CLI turn that finished. Non-blocking: it sweeps only when no other
  agent exec of the thread is in flight; otherwise the last one to finish runs it. A background
  scan runs agent execs -- even its own CLI turn -- during a turn by design, and a blind kill would
  take them down.
- sweep: before a measurement, a Code Health extraction or scan, or exit finalize, and at the end
  of every turn that timed out, crashed or errored (ruling P14: its CLI may still be editing the
  tree and the session a retry would resume). Blocking: awaits the thread's background scan (never
  cancelled), cancels its display refresh, holds new agent execs back, waits for the ones in
  flight -- all bounded by the turn timeout -- then sweeps, and raises if the kill failed.
- exclusive: the blocking sweep, its claim kept for a block -- Code Health's extraction and scan up
  to the platform reading the scanner outputs (ruling P23) -- whose own agent execs pass as the
  holder. It says whether the block was really alone, which decides whether that section may be
  shared with the light job.
- A cancelled turn (Stop, agent shutdown) kills at once instead, best-effort, past the gate
  (kill_agent_processes, ruling P16): a cancellation must end promptly and stay a cancellation.
- quiet_kill: before an ACI exec whose argv carries a secret (ACI only; dormant while ACI is
  disabled). Kills and holds the claim for that exec only when nothing is in flight; never waits
  (it runs under git_ops' index lock).

The in-flight count is agent_slot's: both providers' exec_in_sandbox hold one for every agent exec,
and run_turn holds one for a whole turn -- its CLI outlives the exec that launched it. While a
sweep runs (or a blocking one waits), a new agent exec waits for it; execs inside a held slot (a
turn's own, a sweep's own) pass straight through.

That gate is per process: it can't see another process's agent execs. So across processes there
is one owner per sandbox (run_activity: the process with the senior fresh heartbeat), and in
any other process this module is the choke point that leaves the sandbox read-only (O3):
agent_slot refuses every agent exec but agent:verify, sweep and exclusive refuse before any kill
(run_activity.SandboxInUseElsewhere), and kill_agent_processes sends nothing. An owner's own
behaviour is unchanged.

Self-check (offline): `cd agent && uv run python -m src.agent_sweep`.
"""

from __future__ import annotations

import asyncio
import contextvars
import logging
import shlex
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any, AsyncIterator, Awaitable, Callable

from . import config, run_activity

if TYPE_CHECKING:
    from .sandbox.provider import SandboxProvider

logger = logging.getLogger(__name__)

# R6's kill, in two parts. First the launcher's shell fires `kill -KILL -1` itself -- dash's
# builtin, so it is the shell's own syscall: kill(-1) signals every process the caller may signal
# except itself and init, all agent processes at once, before any of them can see the sweep coming
# (fix round 1: a /proc scan first left a visible, stoppable sweeper and missed a fork-and-exit
# hopper absent from the listing). Then the mop-up: R6's `while kill -KILL -1; do sleep .2; done`
# can't be the loop, because Linux's kill(-1) reports success whenever ANY other process exists,
# even when it may signal none of them (every EPERM is swallowed) -- in a container (tini, vscode's
# shells) that loop never stops (measured live: 50 rounds, every time). So each mop-up round first
# looks for a live agent process other than itself (a zombie is already dead) and only then kills
# again. `exec` makes the root-owned interpreter the exec's only agent process, so no kill takes its
# own shell with it; `-I` keeps the agent's PYTHON* env, user site and cwd out of it. The cap bounds
# a fork race the agent could keep winning. Not tunables: the loop's shape, a safety bound.
_KILL_ROUNDS_MAX = 50
_KILL_SCRIPT = f"""import os, signal, time
me, uid = os.getpid(), str(os.getuid())
def agent_alive():
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == me:
            continue
        try:
            with open(f"/proc/{{pid}}/status") as status:
                fields = dict(line.split(":", 1) for line in status if ":" in line)
        except OSError:
            continue
        if fields.get("Uid", "").split()[:1] == [uid] and fields.get("State", "").split()[:1] != ["Z"]:
            return True
    return False
n = 0
while n < {_KILL_ROUNDS_MAX} and agent_alive():
    try:
        os.kill(-1, signal.SIGKILL)
    except OSError:
        pass
    n += 1
    time.sleep(0.2)
print(f"aidw-swept={{n}}")
"""
KILL_AGENT_PROCESSES = f"kill -KILL -1 2>/dev/null; exec /usr/bin/python3 -I -c {shlex.quote(_KILL_SCRIPT)}"
# Agent-made dirs and files without group write (a tool that ignores umask 002, an agent chmod)
# that platform git couldn't then update or clean. find never follows a symlink, and -user agent
# keeps chmod to what the agent owns anyway. Matching the mode, not mtime against a marker, also
# catches a chmod that left the content alone, and leaves no marker for the agent to backdate.
# Its exit status and stderr are find's own: no match is 0, while a dir find couldn't read or a
# chmod that failed is non-zero, and _group_write_pass logs it (it used to end `2>/dev/null; true`).
GROUP_WRITE_PASS = (
    "/usr/bin/find /workspace/repo -user agent \\( -type d ! -perm -g=rwx -o -type f ! -perm -g=rw \\) "
    "-exec /usr/bin/chmod g+rwX {} +"
)

# True inside a held slot or a running sweep: that task's own agent execs pass the gate.
_HELD: contextvars.ContextVar[bool] = contextvars.ContextVar("aidw_agent_slot_held", default=False)
# The thread whose background scan this task tree runs: set in the scan task's own context by
# repo_scan.start_background_scan (background_scan_context). asyncio.gather's child tasks inherit a
# context; task identity doesn't survive them -- the scan runs its coverage turn inside one.
_BACKGROUND_SCAN_OF: contextvars.ContextVar[str | None] = contextvars.ContextVar("aidw_background_scan_of", default=None)


def background_scan_context(thread_id: str) -> contextvars.Context:
    """A copy of the current context marked as running thread_id's background scan, for that scan's
    create_task: a blocking sweep anywhere under it -- its own coverage turn timing out, inside a
    gather child -- never waits for the scan it is part of."""
    context = contextvars.copy_context()
    context.run(_BACKGROUND_SCAN_OF.set, thread_id)
    return context


class _Gate:
    """One thread's agent activity: execs in flight, whether a sweep has claimed the sandbox (it
    runs, or waits for the in-flight execs to drain), and the end-of-turn sweep deferred to the last
    exec out. Kept for the process's life: a few ints per thread, and no loop-bound state at rest."""

    def __init__(self) -> None:
        """No exec in flight, no sweep claimed, nothing deferred and nobody waiting."""
        self.inflight = 0
        self.sweeping = False
        self.deferred: Callable[[], Awaitable[bool]] | None = None
        self._waiters: list[asyncio.Future[None]] = []

    async def changed(self) -> None:
        """Waits until the next wake(); a cancelled wait removes itself from the waiters."""
        future = asyncio.get_running_loop().create_future()
        self._waiters.append(future)
        try:
            await future
        finally:
            if future in self._waiters:  # cancelled before it was woken
                self._waiters.remove(future)

    def wake(self) -> None:
        """Wakes every waiter once, so each re-checks the gate's state."""
        waiters, self._waiters = self._waiters, []
        for future in waiters:
            if not future.done():
                future.set_result(None)


_GATES: dict[str, _Gate] = {}
_DEFERRED: set[asyncio.Task[Any]] = set()  # strong refs: a bare create_task can be collected mid-run


def _gate(thread_id: str) -> _Gate:
    """The thread's gate, created on first use and kept for the process's life."""
    return _GATES.setdefault(thread_id, _Gate())


def _settle(thread_id: str, gate: _Gate) -> None:
    """After an exec or a sweep ends: once nothing is in flight, start the deferred sweep -- the
    claim is taken here, synchronously, so no exec can slip in before it runs -- and wake waiters."""
    if gate.inflight == 0 and not gate.sweeping and gate.deferred is not None:
        body, gate.deferred = gate.deferred, None
        gate.sweeping = True
        task = asyncio.get_running_loop().create_task(_exclusive(thread_id, gate, body))
        _DEFERRED.add(task)
        task.add_done_callback(_DEFERRED.discard)
    gate.wake()


@asynccontextmanager
async def agent_slot(thread_id: str, runs_as: str | None = "agent") -> AsyncIterator[None]:
    """Hold one in-flight agent slot on thread_id for the body (P12). A no-op for a non-agent exec
    and inside a slot this task already holds. Raises run_activity.SandboxInUseElsewhere for any
    agent exec but agent:verify while another process owns the thread (O3) -- also inside a held
    slot, so a sweep's own kill or a turn's own exec never reaches another owner's sandbox."""
    if not str(runs_as or "").startswith("agent"):
        yield
        return
    if runs_as != "agent:verify" and run_activity.driven_elsewhere(thread_id):
        raise run_activity.SandboxInUseElsewhere(thread_id)
    if _HELD.get():
        yield
        return
    gate = _gate(thread_id)
    while gate.sweeping:
        await gate.changed()
    gate.inflight += 1
    token = _HELD.set(True)
    try:
        yield
    finally:
        _HELD.reset(token)
        gate.inflight -= 1
        _settle(thread_id, gate)


async def _exclusive(thread_id: str, gate: _Gate, body: Callable[[], Awaitable[bool]]) -> bool:
    """Run a sweep whose claim (gate.sweeping) the caller already took; release it however it ends."""
    token = _HELD.set(True)
    try:
        return await body()
    finally:
        _HELD.reset(token)
        gate.sweeping = False
        _settle(thread_id, gate)


def parse_swept(stdout: str) -> int:
    """KILL_AGENT_PROCESSES's kill rounds -- the shell's first, unconditional kill(-1) plus the
    mop-up rounds the script printed, so 1 is the usual answer and more means something kept
    respawning -- or -1 when it printed none (the exec failed before the mop-up reported)."""
    for line in reversed((stdout or "").splitlines()):
        if line.startswith("aidw-swept="):
            return 1 + int(line.split("=", 1)[1] or 0)
    return -1


async def _kill(provider: SandboxProvider, thread_id: str, *, strict: bool) -> int:
    """The kill step: its round count (parse_swept). A kill that failed -- the exec raised, exited
    non-zero or never reported -- raises RuntimeError when `strict` (the blocking flavour: whatever
    it guards must not go on as if the agent were stopped), else is logged and reads -1. A kill
    refused because another process owns the thread (agent_slot) stays SandboxInUseElsewhere when
    `strict` -- a refusal, not a failed kill (C9)."""
    try:
        killed = await provider.exec_in_sandbox(thread_id, KILL_AGENT_PROCESSES, runs_as="agent")
    except Exception as exc:  # noqa: BLE001 -- see docstring
        if strict and isinstance(exc, run_activity.SandboxInUseElsewhere):
            raise
        if strict:
            raise RuntimeError(f"agent sweep: the kill step could not run for thread_id={thread_id}: {exc}") from exc
        logger.warning("agent sweep failed for thread_id=%s", thread_id, exc_info=True)
        return -1
    rounds = parse_swept(killed.stdout)
    if not killed.ok or rounds < 0:
        detail = f"exit {killed.returncode}: {(killed.stderr or killed.stdout or '').strip()[-300:]}"
        if strict:
            raise RuntimeError(f"agent sweep: the kill step failed for thread_id={thread_id} ({detail})")
        logger.warning("agent sweep: the kill step failed for thread_id=%s (%s)", thread_id, detail)
        return -1
    if rounds > 1:
        logger.info("agent sweep for thread_id=%s needed %d kill rounds (something kept respawning)", thread_id, rounds)
    return rounds


async def _sweep_body(provider: SandboxProvider, thread_id: str, *, strict: bool) -> bool:
    """Kill every agent process (_kill), then the group-write pass. A failed group-write pass is
    only logged. True when both ran."""
    return await _kill(provider, thread_id, strict=strict) >= 0 and await _group_write_pass(provider, thread_id)


async def _group_write_pass(provider: SandboxProvider, thread_id: str) -> bool:
    """Gives the platform group write access to what the agent created in the repository (the group-write
    pass, as agent:verify); False, logged, when it cannot run or fails. Never raises."""
    try:
        perms = await provider.exec_in_sandbox(
            thread_id, GROUP_WRITE_PASS, runs_as="agent:verify",
            timeout_seconds=config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
        )
    except Exception:  # noqa: BLE001 -- the agent is stopped; only platform git's access is at stake
        logger.warning("agent sweep: the group-write pass could not run for thread_id=%s", thread_id, exc_info=True)
        return False
    if not perms.ok:
        logger.warning(
            "agent sweep: the group-write pass exited %s for thread_id=%s: %s",
            perms.returncode, thread_id, (perms.stderr or perms.stdout or "").strip()[-300:],
        )
        return False
    return True


async def after_turn(provider: SandboxProvider, thread_id: str) -> None:
    """The end-of-turn sweep, non-blocking (P12): now when no other agent exec is in flight, else
    left to the last one out. A sweep already claimed started after this turn ended (no sweep can
    start while a turn holds its slot), so it covers it. Never raises."""
    gate = _gate(thread_id)
    if gate.sweeping:
        return
    if gate.inflight:
        gate.deferred = lambda: _sweep_body(provider, thread_id, strict=False)
        return
    gate.sweeping = True
    gate.deferred = None  # this sweep covers one left pending
    await _exclusive(thread_id, gate, lambda: _sweep_body(provider, thread_id, strict=False))


async def sweep(provider: SandboxProvider, thread_id: str) -> bool:
    """The blocking sweep: before a measurement, a Code Health extraction or scan, and exit
    finalize (P12), and at the end of every turn that timed out, crashed or errored (ruling P14,
    cli_agent_exec.run_turn; a cancelled turn kills at once instead, P16). It waits out the thread's
    background scan (never cancelled -- its result stays for its consumer; skipped anywhere inside
    that scan's own task tree, background_scan_context, which would wait on itself), cancels its
    display refresh, claims the sandbox so no new agent exec starts, waits for the in-flight ones to
    drain, then sweeps.

    The whole wait is bounded by config.CLI_AGENT_TURN_TIMEOUT_SECONDS (read live) -- the longest an
    agent exec in flight can legitimately last is a whole CLI turn -- after which it sweeps anyway.
    Raises RuntimeError when the kill step fails, and at once when called inside a held slot (it
    would wait for its own in-flight count forever -- release the slot first) or while another
    process owns the thread (run_activity.SandboxInUseElsewhere, O3); True when the group-write
    pass ran too."""
    async with _swept(provider, thread_id) as (swept, _alone):
        return swept


@asynccontextmanager
async def exclusive(provider: SandboxProvider, thread_id: str) -> AsyncIterator[bool]:
    """sweep(), keeping its claim on the sandbox for the body (ruling P23): no agent exec but this
    task's own (and its children's, which inherit the held slot) starts until the body ends, so the
    agent processes alive in the body are the ones it ran. Yields True only when that held from the
    kill on: the wait drained every agent exec in flight (no bound expiry) and the kill left no agent
    process alive (it stopped short of _KILL_ROUNDS_MAX). False: the body still runs, as after
    sweep(), but whatever it measures may have had company. Raises as sweep()."""
    async with _swept(provider, thread_id) as (_swept_ok, alone):
        yield alone


@asynccontextmanager
async def _swept(provider: SandboxProvider, thread_id: str) -> AsyncIterator[tuple[bool, bool]]:
    """sweep()'s wait and kill, the claim and this task's held slot kept for the caller's block.
    Yields (the group-write pass ran too, exclusive -- see exclusive())."""
    from . import repo_scan  # local: repo_scan imports much of the pipeline

    if _HELD.get():
        raise RuntimeError(f"agent sweep for thread_id={thread_id} called inside a held agent slot -- release it first")
    if run_activity.driven_elsewhere(thread_id):
        raise run_activity.SandboxInUseElsewhere(thread_id)
    gate = _gate(thread_id)
    claimed = drained = False

    async def _wait_for_quiet() -> None:
        """Waits for the thread's background scan (never one this task belongs to), cancels its refresh,
        claims the sweep, then waits for every in-flight agent exec to finish."""
        nonlocal claimed, drained
        scan = repo_scan._BACKGROUND_SCANS.get(thread_id)  # noqa: SLF001 -- P12: await, never cancel
        if scan is not None and _BACKGROUND_SCAN_OF.get() != thread_id:  # never wait on the scan we are in
            await asyncio.wait({scan})
        await repo_scan.cancel_background_refresh(thread_id)
        while gate.sweeping:
            await gate.changed()
        gate.sweeping, gate.deferred, claimed = True, None, True  # this sweep covers a deferred one
        while gate.inflight:
            await gate.changed()
        drained = True

    bound = config.CLI_AGENT_TURN_TIMEOUT_SECONDS
    try:
        async with asyncio.timeout(bound):
            await _wait_for_quiet()
    except TimeoutError:
        logger.warning(
            "agent sweep for thread_id=%s waited %ss for agent work to finish -- sweeping anyway "
            "(%d agent exec(s) still in flight)", thread_id, bound, gate.inflight,
        )
    except BaseException:
        if claimed:
            gate.sweeping = False
            _settle(thread_id, gate)
        raise
    # Claimed or not (the bound expired before this sweep held the claim: it sweeps past the gate),
    # this task's own execs pass from here until the caller's block ends.
    token = _HELD.set(True)
    try:
        if run_activity.driven_elsewhere(thread_id):  # C9: another process took the thread during the wait
            raise run_activity.SandboxInUseElsewhere(thread_id)
        rounds = await _kill(provider, thread_id, strict=True)
        yield await _group_write_pass(provider, thread_id), drained and rounds <= _KILL_ROUNDS_MAX
    finally:
        _HELD.reset(token)
        if claimed:
            gate.sweeping = False
            _settle(thread_id, gate)


@asynccontextmanager
async def quiet_kill(provider: SandboxProvider, thread_id: str) -> AsyncIterator[bool]:
    """Around an exec whose argv carries a secret (ACI's stdin staging, R10/R6's last sweep point):
    when the thread is quiet -- no agent exec in flight, no sweep holding the sandbox, no slot held
    by this task -- claim the sandbox, kill every agent process, and keep the claim for the body,
    then yield True. No new agent exec starts until the body ends (agent_slot waits on the claim),
    so no agent process is alive to read the secret's argv. Otherwise yield False at once, killing
    nothing: in-flight agent work is never killed for a secret, and argv exposure stays the stated
    ACI limitation.

    It never waits -- not for a background scan, an in-flight turn or a drain. A waiting sweep here
    ran under git_ops' module-global index lock (every push carries the token), behind a background
    scan whose own commit needed that lock: every session's commits stalled up to a turn timeout
    (Task 4 review, fix round 1). Raises RuntimeError when the kill fails (strict, as sweep()): the
    secret must not travel as if the agent were stopped."""
    gate = _gate(thread_id)
    if _HELD.get() or gate.sweeping or gate.inflight:
        yield False
        return
    gate.sweeping = True
    token = _HELD.set(True)
    try:
        try:
            killed = await provider.exec_in_sandbox(thread_id, KILL_AGENT_PROCESSES, runs_as="agent")
        except Exception as exc:  # noqa: BLE001 -- re-raised as the strict failure
            raise RuntimeError(f"agent sweep before a secret exec: the kill could not run for thread_id={thread_id}: {exc}") from exc
        if not killed.ok or parse_swept(killed.stdout) < 0:
            raise RuntimeError(
                f"agent sweep before a secret exec: the kill failed for thread_id={thread_id} "
                f"(exit {killed.returncode}: {(killed.stderr or killed.stdout or '').strip()[-300:]})"
            )
        yield True
    finally:
        _HELD.reset(token)
        gate.sweeping = False
        _settle(thread_id, gate)


async def kill_agent_processes(provider: SandboxProvider, thread_id: str) -> int:
    """KILL_AGENT_PROCESSES alone, past the gate: for callers sure no turn of theirs is live (agent
    shutdown, cli_agent_exec.stop_cli_turns). The round count, or -1 when it couldn't run -- or
    didn't: another process owns the thread, and its turns are live (O3)."""
    if run_activity.driven_elsewhere(thread_id):
        logger.info("not killing agent processes for thread_id=%s: another process owns it", thread_id)
        return -1
    token = _HELD.set(True)
    try:
        result = await provider.exec_in_sandbox(thread_id, KILL_AGENT_PROCESSES, runs_as="agent")
    except Exception:  # noqa: BLE001 -- best-effort: a sandbox already gone has nothing to stop
        logger.warning("could not kill agent processes for thread_id=%s", thread_id, exc_info=True)
        return -1
    finally:
        _HELD.reset(token)
    return parse_swept(result.stdout)


def _demo() -> None:
    """`cd agent && uv run python -m src.agent_sweep`. A recording provider whose exec holds a slot
    like the real ones; a `slow` command blocks until released."""
    from pathlib import Path
    from unittest.mock import patch

    from . import repo_scan
    from .sandbox.provider import ExecResult, sandbox_command

    # Fix round 1: the shell's own builtin kill(-1) fires FIRST -- before any interpreter start or
    # /proc scan a watching agent process could react to -- and the exec'd interpreter only mops up.
    first, mop_up = KILL_AGENT_PROCESSES.split("; ", 1)
    assert first == "kill -KILL -1 2>/dev/null" and mop_up.startswith("exec /usr/bin/python3 -I -c "), KILL_AGENT_PROCESSES
    assert "os.kill(-1, signal.SIGKILL)" in _KILL_SCRIPT and f"n < {_KILL_ROUNDS_MAX}" in _KILL_SCRIPT
    assert sandbox_command(KILL_AGENT_PROCESSES, runs_as="agent").startswith("/usr/bin/sudo -n /opt/aidw/bin/run-as-agent run -- ")
    compile(_KILL_SCRIPT, "<kill>", "exec")
    # The script's own logic, offline: it counts a live process of its uid other than itself, never a
    # zombie or another uid's, and stops sending kill(-1) once none is left.
    fake_proc = {"1": ("Z (zombie)", "2001"), "2": ("S (sleeping)", "1655"), "3": ("S (sleeping)", "2001")}
    killed: list[int] = []

    def _listdir(_path: str) -> list[str]:
        """Stub for os.listdir('/proc'): the fake process ids."""
        return ["self", *fake_proc]

    def _open(path: str, *_a: Any, **_k: Any) -> Any:
        """Stub for open() on /proc/<pid>/status: the fake process's state and uid."""
        import io

        state, uid = fake_proc[path.split("/")[2]]
        return io.StringIO(f"Name:\tx\nState:\t{state}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")

    def _os_kill(pid: int, _sig: int) -> None:
        """Stub for os.kill: records the pid and lets the live agent process die."""
        killed.append(pid)
        fake_proc.pop("3", None)  # the live agent process dies; the zombie and vscode's stay

    printed: list[str] = []
    with patch("os.listdir", _listdir), patch("builtins.open", _open), patch("os.kill", _os_kill), \
            patch("os.getpid", lambda: 99), patch("os.getuid", lambda: 2001, create=True), \
            patch("signal.SIGKILL", 9, create=True), patch("time.sleep", lambda _s: None), \
            patch("builtins.print", lambda *a, **_k: printed.append(" ".join(map(str, a)))):
        exec(compile(_KILL_SCRIPT, "<kill>", "exec"), {})  # noqa: S102 -- the module's own constant
    assert killed == [-1] and printed == ["aidw-swept=1"], (killed, printed)
    assert GROUP_WRITE_PASS.startswith("/usr/bin/find /workspace/repo -user agent ") and "/usr/bin/chmod g+rwX" in GROUP_WRITE_PASS
    # Final review, Minor 5: the pass reports a real failure (it used to end `2>/dev/null; true`), and
    # nothing to fix is still a success. Run for real by the host's sh -- find and chmod only, nothing
    # here signals a process -- on a scratch dir, as the current uid instead of `agent`.
    import shutil
    import subprocess
    import tempfile

    sh = shutil.which("sh")
    if sh:
        with tempfile.TemporaryDirectory() as tmp:
            def _pass(root: str) -> subprocess.CompletedProcess[str]:
                """Runs the real group-write pass command against a scratch tree as the current user."""
                cmd = GROUP_WRITE_PASS.replace("/workspace/repo", root).replace("-user agent", '-user "$(id -u)"')
                return subprocess.run([sh, "-c", cmd], capture_output=True, text=True)

            root = tmp.replace("\\", "/")
            assert _pass(root).returncode == 0, _pass(root)
            missing = _pass(f"{root}/missing")
            assert missing.returncode != 0 and "missing" in missing.stderr, missing
    # The shell's first kill is uncounted by the script: 1 is the usual answer.
    assert parse_swept("x\naidw-swept=3") == 4 and parse_swept("aidw-swept=0") == 1 and parse_swept("") == -1

    class _Provider:
        """Stand-in sandbox provider that logs each exec's start and end (inside the real agent_slot) and can
        be told to fail or hold."""
        def __init__(self) -> None:
            """An empty log, a release event execs can wait on, and success by default."""
            self.log: list[tuple[str, str | None]] = []
            self.release = asyncio.Event()
            self.fail = False
            self.kill_exit = 0
            self.kill_out = "aidw-swept=0"
            self.perms_err = ""

        async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str | None = None, **_kw: Any) -> ExecResult:
            """Runs through agent_slot like the real providers, logging the kill, the group-write pass or the
            command by name."""
            async with agent_slot(thread_id, runs_as):  # the provider exec path (local_docker, azure_aci)
                if self.fail:
                    raise RuntimeError("no active sandbox")
                name = "kill" if command == KILL_AGENT_PROCESSES else "perms" if command == GROUP_WRITE_PASS else command
                self.log.append((f"start {name}", runs_as))
                if command == "slow":
                    await self.release.wait()
                self.log.append((f"end {name}", runs_as))
                if name == "kill":
                    return ExecResult(self.kill_exit, "" if self.kill_exit else self.kill_out, "sudo: boom" if self.kill_exit else "")
                if name == "perms" and self.perms_err:
                    return ExecResult(1, "", self.perms_err)
                return ExecResult(0, "", "")

    async def _settled() -> None:
        """Lets every ready task run a few event-loop turns."""
        for _ in range(20):
            await asyncio.sleep(0)

    async def _scenarios_slots_and_blocking() -> None:
        # Idle: the end-of-turn sweep runs now -- the kill as agent, then the pass as agent:verify.
        """Self-check scenarios: the end-of-turn sweep runs now or is deferred to the last exec out, and
        blocking sweeps wait for scans and execs."""
        p = _Provider()
        await after_turn(p, "t1")
        assert p.log == [("start kill", "agent"), ("end kill", "agent"), ("start perms", "agent:verify"), ("end perms", "agent:verify")], p.log

        # A background scan's exec in flight: the sweep is left to it, runs when it ends, and an exec
        # that arrives while the sweep runs waits for it.
        p = _Provider()
        scan = asyncio.create_task(p.exec_in_sandbox("t2", "slow", runs_as="agent:verify"))
        await _settled()
        await after_turn(p, "t2")
        assert p.log == [("start slow", "agent:verify")], "never killed under a running exec"
        p.release.set()
        await scan
        late = asyncio.create_task(p.exec_in_sandbox("t2", "late", runs_as="agent"))
        await _settled()
        await asyncio.gather(*_DEFERRED, late)
        assert [e for e, _ in p.log] == ["start slow", "end slow", "start kill", "end kill", "start perms", "end perms", "start late", "end late"], p.log

        # A turn holds one slot for its whole life: its own execs pass, and nothing sweeps under it.
        p = _Provider()
        async with agent_slot("t3"):
            await p.exec_in_sandbox("t3", "launch", runs_as="agent:cli")  # held: passes, not counted
            await after_turn(p, "t3")  # someone else's turn ends meanwhile: deferred
            assert _gate("t3").inflight == 1 and p.log == [("start launch", "agent:cli"), ("end launch", "agent:cli")], p.log
        await asyncio.gather(*_DEFERRED)
        assert [e for e, _ in p.log][-4:] == ["start kill", "end kill", "start perms", "end perms"], p.log

        # Blocking: waits for the background scan (never cancelled), cancels the refresh, holds new
        # agent execs back until it has swept; platform execs are never held.
        p = _Provider()
        scan_done = asyncio.Event()

        async def _scan() -> str:
            """A background scan that finishes when the scenario says so."""
            await scan_done.wait()
            return "report"

        async def _refresh() -> None:
            """A background refresh that never finishes on its own (it must be cancelled)."""
            await asyncio.sleep(3600)

        bg = asyncio.create_task(_scan())
        refresh = asyncio.create_task(_refresh())
        with patch.dict(repo_scan._BACKGROUND_SCANS, {"t4": bg}), patch.dict(repo_scan._BACKGROUND_REFRESH, {"t4": refresh}):  # noqa: SLF001
            inflight = asyncio.create_task(p.exec_in_sandbox("t4", "slow", runs_as="agent"))
            await _settled()
            blocking = asyncio.create_task(sweep(p, "t4"))
            await _settled()
            assert not blocking.done() and refresh.done() is False, "the background scan first"
            scan_done.set()
            await _settled()
            assert refresh.cancelled() and not bg.cancelled() and bg.result() == "report"
            newcomer = asyncio.create_task(p.exec_in_sandbox("t4", "new", runs_as="agent"))
            plat = asyncio.create_task(p.exec_in_sandbox("t4", "plat", runs_as="platform"))
            await _settled()
            assert ("start plat", "platform") in p.log and ("start new", "agent") not in p.log, p.log
            p.release.set()
            assert await blocking is True
            await asyncio.gather(inflight, newcomer, plat)
        async def _scenarios_slots_and_blocking_rest() -> None:
            """Checks the sweep order, then that a failed kill is logged (non-blocking) or raised (blocking) and the gate opens."""
            nonlocal p
            order = [e for e, _ in p.log if e != "start plat" and e != "end plat"]
            assert order == ["start slow", "end slow", "start kill", "end kill", "start perms", "end perms", "start new", "end new"], order

            # A failed kill: the non-blocking flavour logs it; the blocking one raises (fix round 1) --
            # whatever it guards must not go on as if the agent were stopped. Either way the gate opens.
            for broken in ("gone", "exit"):
                p = _Provider()
                p.fail, p.kill_exit = broken == "gone", 1 if broken == "exit" else 0
                await after_turn(p, "t5")
                try:
                    await sweep(p, "t5")
                    raise AssertionError(f"a blocking sweep whose kill failed ({broken}) must raise")
                except RuntimeError as exc:
                    assert "kill step" in str(exc), exc
                assert not _gate("t5").sweeping
            assert await kill_agent_processes(p, "t5") == -1  # still the exit-1 provider: no report
            p = _Provider()
            assert await kill_agent_processes(p, "t5") == 1 and p.log == [("start kill", "agent"), ("end kill", "agent")]

            # The blocking wait is bounded by the turn timeout (read live): an agent exec that never ends
            # can't hold a sweep forever -- past the bound it sweeps anyway, under its still-held claim.
            p = _Provider()
            stuck = asyncio.create_task(p.exec_in_sandbox("t7", "slow", runs_as="agent"))
            await _settled()
            with patch.object(config, "CLI_AGENT_TURN_TIMEOUT_SECONDS", 0.05):
                assert await sweep(p, "t7") is True
            assert [e for e, _ in p.log] == ["start slow", "start kill", "end kill", "start perms", "end perms"], p.log
            assert not _gate("t7").sweeping
            p.release.set()
            await stuck

            # Fix round 2: a blocking sweep from inside the background scan's own task tree -- its
            # coverage turn timing out inside asyncio.gather's child task, where task identity is lost --
            # never waits for the scan it is part of: it returns at once and still kills. The scan is
            # started through the real repo_scan.start_background_scan, its body stood in for.
            p = _Provider()
            elapsed: list[float] = []

            async def _scan_body(*_a: Any, **_k: Any) -> tuple[bool]:
                """A scan body whose coverage turn sweeps and records how long the sweep took."""
                async def _coverage_turn_times_out() -> bool:
                    """Sweeps from inside the scan and records the elapsed time (it must not wait on its own
                scan)."""
                    started = asyncio.get_running_loop().time()
                    swept = await sweep(p, "t8")
                    elapsed.append(asyncio.get_running_loop().time() - started)
                    return swept

                return tuple(await asyncio.gather(_coverage_turn_times_out()))

            with patch.dict(repo_scan._BACKGROUND_SCANS, {}), patch.object(repo_scan, "_scan_with_coverage", _scan_body), \
                    patch.object(config, "CLI_AGENT_TURN_TIMEOUT_SECONDS", 5):  # noqa: SLF001
                repo_scan.start_background_scan("t8", p, chat_provider="claude")
                assert await repo_scan._BACKGROUND_SCANS["t8"] == (True,)  # noqa: SLF001
            assert elapsed[0] < 1.0 and [e for e, _ in p.log] == ["start kill", "end kill", "start perms", "end perms"], (elapsed, p.log)
            assert _BACKGROUND_SCAN_OF.get() is None, "the marker stays in the scan's own task tree"
        await _scenarios_slots_and_blocking_rest()

    async def _scenarios_held_slot_and_busy() -> None:
        # 3b: a blocking sweep inside a held slot would wait on its own count -- it refuses at once,
        # before claiming anything.
        """Self-check scenarios: a sweep inside a held slot refuses at once, and busy sandboxes are reported,
        not waited on forever."""
        p = _Provider()
        async with agent_slot("t9", "agent:app"):
            try:
                await sweep(p, "t9")
                raise AssertionError("a sweep inside a held slot must raise")
            except RuntimeError as exc:
                assert "inside a held agent slot" in str(exc), exc
        assert not p.log and not _gate("t9").sweeping and _gate("t9").inflight == 0, p.log

        # A cancelled blocking sweep releases its claim.
        p = _Provider()
        holder = asyncio.create_task(p.exec_in_sandbox("t6", "slow", runs_as="agent"))
        await _settled()
        waiting = asyncio.create_task(sweep(p, "t6"))
        await _settled()
        assert _gate("t6").sweeping
        waiting.cancel()
        await asyncio.gather(waiting, return_exceptions=True)
        assert not _gate("t6").sweeping
        p.release.set()
        await holder

        # quiet_kill (fix round 1), before a secret rides argv. Quiet: kill at once (no group-write
        # pass), hold the claim for the body -- an agent exec from another task waits until it ends.
        p = _Provider()
        async with quiet_kill(p, "t10") as swept:
            assert swept and _gate("t10").sweeping
            other = asyncio.create_task(p.exec_in_sandbox("t10", "late", runs_as="agent"), context=contextvars.Context())
            await _settled()
            assert p.log == [("start kill", "agent"), ("end kill", "agent")], "the arriving exec waits for the claim"
        await other
        assert p.log[2:] == [("start late", "agent"), ("end late", "agent")] and not _gate("t10").sweeping, p.log
        # Busy (an exec in flight, or a slot this task holds): no kill, no claim, and no waiting --
        # it yields at once although the in-flight exec never ends on its own.
        p = _Provider()
        holder = asyncio.create_task(p.exec_in_sandbox("t11", "slow", runs_as="agent:verify"))
        await _settled()
        async with asyncio.timeout(1), quiet_kill(p, "t11") as swept:
            assert not swept and not _gate("t11").sweeping
        async with agent_slot("t12", "agent:app"), asyncio.timeout(1), quiet_kill(p, "t12") as swept:
            assert not swept
        assert p.log == [("start slow", "agent:verify")], p.log
        p.release.set()
        await holder
        # A failed kill raises (the secret must not travel) and still releases the claim.
        p = _Provider()
        p.kill_exit = 1
        try:
            async with quiet_kill(p, "t13"):
                raise AssertionError("the body must not run after a failed kill")
        except RuntimeError as exc:
            assert "kill failed" in str(exc), exc
        async def _scenarios_held_slot_and_busy_rest() -> None:
            """Checks the exclusive sweep: its block's agent execs pass, other tasks' agent execs wait, platform execs never do."""
            nonlocal exc, p
            assert not _gate("t13").sweeping and _gate("t13").inflight == 0

            # exclusive (ruling P23): the blocking sweep, its claim held for the block. The block's own
            # agent execs -- and its gather children's, which inherit the held slot -- pass; an agent exec
            # from any other task waits until the block ends; platform execs are never held.
            p = _Provider()
            async with exclusive(p, "t14") as alone:
                assert alone and _gate("t14").sweeping
                foreign = asyncio.create_task(p.exec_in_sandbox("t14", "foreign", runs_as="agent"), context=contextvars.Context())
                await _settled()
                await asyncio.gather(p.exec_in_sandbox("t14", "scanner", runs_as="agent:verify"),
                                     p.exec_in_sandbox("t14", "probe", runs_as="platform"))
                assert ("start foreign", "agent") not in p.log, p.log
            await foreign
            assert [e for e, _ in p.log] == ["start kill", "end kill", "start perms", "end perms", "start scanner", "end scanner",
                                             "start probe", "end probe", "start foreign", "end foreign"], p.log
            assert not _gate("t14").sweeping and _gate("t14").inflight == 0
            # Not alone: an agent exec still in flight when the bound expired (it sweeps anyway, as sweep()
            # does), or a kill that hit its round cap (something may have outlived it). The block runs.
            p = _Provider()
            stuck = asyncio.create_task(p.exec_in_sandbox("t15", "slow", runs_as="agent"))
            await _settled()
            with patch.object(config, "CLI_AGENT_TURN_TIMEOUT_SECONDS", 0.05):
                async with exclusive(p, "t15") as alone:
                    assert not alone
            p.release.set()
            await stuck
            p = _Provider()
            p.kill_out = f"aidw-swept={_KILL_ROUNDS_MAX}"
            async with exclusive(p, "t16") as alone:
                assert not alone
            p.kill_out = f"aidw-swept={_KILL_ROUNDS_MAX - 1}"
            async with exclusive(p, "t16") as alone:
                assert alone, "the loop stopped on its own: nothing of the agent's was left"
            # Like sweep(): refused inside a held slot, and a failed kill raises -- the block never runs.
            p = _Provider()
            async with agent_slot("t17", "agent:app"):
                try:
                    async with exclusive(p, "t17"):
                        raise AssertionError("must not enter")
                except RuntimeError as exc:
                    assert "inside a held agent slot" in str(exc), exc
            p.kill_exit = 1
            try:
                async with exclusive(p, "t17"):
                    raise AssertionError("must not enter after a failed kill")
            except RuntimeError as exc:
                assert "kill step failed" in str(exc), exc
            assert not _gate("t17").sweeping and not _HELD.get()

            # Minor 5: a failed group-write pass is logged with find's own stderr, and the sweep reads False.
            p = _Provider()
            p.perms_err = "find: '/workspace/repo/locked': Permission denied"
            with patch.object(logger, "warning") as warned:
                assert await sweep(p, "t18") is False
            assert any("Permission denied" in str(c.args) for c in warned.call_args_list), warned.call_args_list
        await _scenarios_held_slot_and_busy_rest()

    async def _scenarios_ownership() -> None:
        # O3: while another process owns the thread, this one only reads its sandbox. agent_slot
        # refuses every agent exec but agent:verify -- inside a slot held since before that owner
        # appeared too; sweep and exclusive refuse before any exec; kill_agent_processes sends
        # nothing. agent:verify reads and platform execs pass.
        """Self-check scenarios: while another process owns the thread, only agent:verify and platform execs
        pass, and sweeps refuse before any exec."""
        p = _Provider()
        elsewhere = {"t19": False}
        with patch.object(run_activity, "driven_elsewhere", lambda thread: elsewhere.get(thread, False)):
            async with agent_slot("t19", "agent:cli"):
                elsewhere["t19"] = True
                for runs_as in ("agent", "agent:cli", "agent:app"):
                    try:
                        await p.exec_in_sandbox("t19", "write", runs_as=runs_as)
                        raise AssertionError(f"a held slot's {runs_as} exec must be refused")
                    except run_activity.SandboxInUseElsewhere as exc:
                        assert exc.session_id == "t19" and "another process" in str(exc), exc
            for runs_as in ("agent", "agent:cli", "agent:app"):
                try:
                    async with agent_slot("t19", runs_as):
                        raise AssertionError(f"{runs_as} must be refused")
                except run_activity.SandboxInUseElsewhere:
                    pass
            await p.exec_in_sandbox("t19", "read", runs_as="agent:verify")
            await p.exec_in_sandbox("t19", "probe", runs_as="platform")
            try:
                await sweep(p, "t19")
                raise AssertionError("a non-owner's sweep must be refused")
            except run_activity.SandboxInUseElsewhere:
                pass
            try:
                async with exclusive(p, "t19"):
                    raise AssertionError("a non-owner's exclusive must not enter")
            except run_activity.SandboxInUseElsewhere:
                pass
            assert await kill_agent_processes(p, "t19") == -1
        async def _scenarios_ownership_rest() -> None:
            """Checks a non-owner runs only verify reads and platform execs, and the owner still sweeps and runs agent work."""
            nonlocal p
            assert p.log == [("start read", "agent:verify"), ("end read", "agent:verify"),
                             ("start probe", "platform"), ("end probe", "platform")], p.log
            assert not _gate("t19").sweeping and _gate("t19").inflight == 0
            # The owner -- this process's own real heartbeat on the thread, senior to a newer foreign beat
            # (a refused newcomer's, C8) -- is unchanged: it sweeps, and runs agent work.
            p = _Provider()
            async with run_activity.heartbeat("t20"):
                start, pid = run_activity._beating["t20"][3]
                (run_activity._HEARTBEAT_DIR / f"t20.{start + 1}.{pid + 1}.beat").touch()
                assert await sweep(p, "t20") is True and await kill_agent_processes(p, "t20") == 1
                await p.exec_in_sandbox("t20", "build", runs_as="agent")
            assert [e for e, _ in p.log] == ["start kill", "end kill", "start perms", "end perms", "start kill", "end kill",
                                             "start build", "end build"], p.log

            # C9: ownership that changes during a blocking sweep's wait is a refusal -- SandboxInUseElsewhere
            # (a 409), never a RuntimeError -- with no kill sent and the claim released. _kill keeps a
            # strict refusal (its exec refused by agent_slot) unwrapped; the non-strict flavour logs it.
            p = _Provider()
            owner = {"t21": False}
            with patch.object(run_activity, "driven_elsewhere", lambda thread: owner.get(thread, False)):
                holder = asyncio.create_task(p.exec_in_sandbox("t21", "slow", runs_as="agent:verify"))
                await _settled()
                waiting = asyncio.create_task(sweep(p, "t21"))
                await _settled()
                assert _gate("t21").sweeping and not waiting.done(), "claimed, waiting for the in-flight read"
                owner["t21"] = True
                p.release.set()
                try:
                    await waiting
                    raise AssertionError("a sweep whose thread changed owner during its wait must be refused")
                except run_activity.SandboxInUseElsewhere:
                    pass
                await holder
                assert not _gate("t21").sweeping and not _HELD.get()
                try:
                    await _kill(p, "t21", strict=True)
                    raise AssertionError("a strict kill refused by agent_slot must stay SandboxInUseElsewhere")
                except run_activity.SandboxInUseElsewhere:
                    pass
                with patch.object(logger, "warning"):
                    assert await _kill(p, "t21", strict=False) == -1
            assert [e for e, _ in p.log] == ["start slow", "end slow"], p.log
        await _scenarios_ownership_rest()

    async def _scenarios() -> None:
        """Runs every self-check scenario in order."""
        await _scenarios_slots_and_blocking()
        await _scenarios_held_slot_and_busy()
        await _scenarios_ownership()

    # Every beat in here (the owner's, the background scan's) goes to a scratch dir, never the real one.
    with tempfile.TemporaryDirectory() as beats, patch.object(run_activity, "_HEARTBEAT_DIR", Path(beats)):
        asyncio.run(_scenarios())
    print("agent_sweep self-check: all assertions passed")


if __name__ == "__main__":  # pragma: no cover
    # Re-dispatch through the PACKAGE name, this codebase's convention (cli_agent_exec.py): the gate
    # and the ContextVars are module state, and repo_scan reaches them as src.agent_sweep -- a second
    # copy under "__main__" would never see what the scan's marker set.
    from src.agent_sweep import _demo as _packaged_demo

    _packaged_demo()
