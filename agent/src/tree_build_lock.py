"""One platform build or test at a time per sandbox.

Two platform commands that build the same tree must never overlap. Thread ecb28cdf's coverage
replay (`dotnet test`) failed with "Api.Tests.dll is invalid": repo_scan's dotnet-docs tool ran
`dotnet build --no-incremental` over the same bin/obj while the tests ran. Every platform command
that compiles, builds or tests the tree goes through with_tree_build_lock, which holds one
exclusive `flock` for the command's whole run. The agent model's own commands don't take it; of the
Stop hooks, check-coverage-stop's contract replay does, with a short wait it fails open on.

`cd agent && uv run python -m src.tree_build_lock`.
"""

from __future__ import annotations

import shlex

from . import config

# Image facts, not tunables (util-linux 2.39.3 in the sandbox image). Every caller runs as the agent
# (runs_as="agent"), so one uid creates and opens the lock file, and fs.protected_regular never
# applies. A platform exec could not take it anyway: R2 refuses /tmp paths there.
FLOCK = "/usr/bin/flock"
TREE_BUILD_LOCK_PATH = "/tmp/aidw-tree-build.lock"
# flock's exit (-E) when its wait runs out: EX_TEMPFAIL, which no test or build runner here uses.
LOCK_WAIT_EXCEEDED_EXIT = 75
# How long `timeout` waits after its SIGTERM before it sends SIGKILL (-k): a command slow to stop
# can never hold the lock long past its own limit. A bound on a bound, not a tunable.
TIMEOUT_KILL_GRACE_SECONDS = 30
# A locked command that exited with one of these never finished: `timeout`'s 124 (its own limit
# fired) or the lock wait's 75. Running it again would most likely wait just as long.
NEVER_FINISHED_EXITS = frozenset({124, LOCK_WAIT_EXCEEDED_EXIT})


def with_tree_build_lock(command: str, timeout_seconds: int) -> tuple[str, int]:
    """(shell line, exec timeout) for running `command` as a platform build or test.

    The line holds the sandbox's tree-build lock for the command's whole run. flock sits OUTSIDE
    `timeout`, so waiting for another build is never charged to the command's own
    `timeout_seconds`, and flock has its own bound (AIDW_TREE_BUILD_LOCK_WAIT_SECONDS). `sh -c`
    keeps the timeout on the WHOLE command even when it chains statements: a bare `timeout N a && b`
    would bound only `a`. Every locked command is bounded in the container: the host-side exec
    timeout only kills the docker client, and an orphan would hold the lock. -k SIGKILLs a command
    still running TIMEOUT_KILL_GRACE_SECONDS after the SIGTERM; it then exits 137, not 124.

    -o closes the lock's descriptor before the command runs. Otherwise a daemon the build leaves
    running (MSBuild node reuse, a compiler server) inherits the descriptor and holds the lock after
    the build ends. With -o, flock's own process holds the lock for exactly as long as the command
    runs. If the wait runs out, the line exits LOCK_WAIT_EXCEEDED_EXIT and prints a line on stderr
    that names the lock. flock alone exits 1 silently, which a caller would read as a failed build.

    The exec timeout is the host-side bound to pass to exec_in_sandbox: the command's limit and its
    kill grace, plus the lock wait, plus the docker-admin margin (e2e's suite run uses the same margin). An exec left
    on the 30s default would charge the wait, and the command itself, to those 30 seconds. Pure.
    The wait is read once, live, and used in both halves."""
    wait = config.AIDW_TREE_BUILD_LOCK_WAIT_SECONDS
    note = shlex.quote(
        f"aidw: another platform build or test held the sandbox tree lock ({TREE_BUILD_LOCK_PATH}) "
        f"for {wait}s (AIDW_TREE_BUILD_LOCK_WAIT_SECONDS), so this command never ran"
    )
    line = (
        f"{FLOCK} -o -w {wait} -E {LOCK_WAIT_EXCEEDED_EXIT} {TREE_BUILD_LOCK_PATH} "
        f"timeout -k {TIMEOUT_KILL_GRACE_SECONDS} {timeout_seconds} sh -c {shlex.quote(command)} "
        f"|| {{ aidw_rc=$?; [ $aidw_rc -ne {LOCK_WAIT_EXCEEDED_EXIT} ] || echo {note} >&2; (exit $aidw_rc); }}"
    )
    return line, timeout_seconds + TIMEOUT_KILL_GRACE_SECONDS + wait + config.SANDBOX_DOCKER_TIMEOUT_SECONDS


def _demo() -> None:
    """Self-check: the wrapped command line nests flock outside timeout outside one quoted sh -c argument, and
    the returned exec timeout covers the wait, the command and the grace."""
    from unittest.mock import patch

    command = "cd apps/api && dotnet test 'My Tests.csproj'"
    with patch.object(config, "AIDW_TREE_BUILD_LOCK_WAIT_SECONDS", 7), patch.object(config, "SANDBOX_DOCKER_TIMEOUT_SECONDS", 30):
        line, exec_timeout = with_tree_build_lock(command, 600)
    # flock outside timeout, timeout outside the whole command, which crosses as ONE sh -c argument.
    locked, recovery = line.split(" || ", 1)
    assert shlex.split(locked) == [
        FLOCK, "-o", "-w", "7", "-E", "75", TREE_BUILD_LOCK_PATH, "timeout", "-k", "30", "600", "sh", "-c", command,
    ], shlex.split(locked)
    # Only flock's own wait running out prints the note; every exit code comes back unchanged.
    assert recovery.startswith("{ aidw_rc=$?; [ $aidw_rc -ne 75 ] || echo ") and recovery.endswith("(exit $aidw_rc); }"), recovery
    assert "for 7s (AIDW_TREE_BUILD_LOCK_WAIT_SECONDS)" in recovery, recovery
    # The host-side bound covers the command's limit and kill grace, the wait and the docker margin.
    assert exec_timeout == 600 + 30 + 7 + 30, exec_timeout
    assert NEVER_FINISHED_EXITS == {124, 75}
    # Live, never snapshotted: a later override reaches the next call.
    with patch.object(config, "AIDW_TREE_BUILD_LOCK_WAIT_SECONDS", 1200):
        assert " -w 1200 " in with_tree_build_lock("true", 5)[0]
    # The coverage Stop hook takes the same lock in-turn (JS: it can't import this module).
    from pathlib import Path

    hook = (Path(__file__).resolve().parents[1] / "sandbox-image" / "hooks" / "check-coverage-stop.mjs").read_text(encoding="utf-8")
    for literal in (f'const FLOCK = "{FLOCK}";', f'const TREE_BUILD_LOCK = "{TREE_BUILD_LOCK_PATH}";',
                    f"const LOCK_WAIT_EXCEEDED_EXIT = {LOCK_WAIT_EXCEEDED_EXIT};"):
        assert literal in hook, f"check-coverage-stop.mjs drifted from tree_build_lock: {literal}"
    print("tree_build_lock self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
