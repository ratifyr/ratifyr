"""Generalized file I/O against a sandbox's own repo clone, plus the workflow action ledger.

Generalizes workflow_persistence.py's private _read_file/_write_file (which only ever operated
relative to .ai-dev-workflow/) to an arbitrary repo-root-relative path, so pipeline stages beyond
the original two (AGENTS.md, Directory.Build.props, the spec ledger, etc.) have one shared,
shell-safe read/write primitive instead of each stage reinventing the exec_in_sandbox pattern.

Also owns the workflow action ledger (.ai-dev-workflow/ledger.jsonl) -- a chronological log of
every node's activity, fresh per session (reset once at the true entry point of a from-scratch
run, per graph.py's own module docstring on what a "run" is -- never resumed across gate-approval
continuations, never preserved across a later fresh run on the same thread; an explicit, accepted
tradeoff, not an oversight). Distinct from .ai-dev-workflow/spec/ledger.json's stable US-####/AC-####.# ID registry
(agent/src/spec_ledger.py), which is cumulative across the repo's whole lifetime -- the naming
collision between the two is unfortunate but intentional, matching the plan's own terminology.
"""

from __future__ import annotations

import json
import logging
import re
import shlex
import time
from typing import Any

from .sandbox.provider import TREE_WRITE, SandboxProvider, is_expected_missing_file

logger = logging.getLogger(__name__)

LEDGER_PATH = ".ai-dev-workflow/ledger.jsonl"

# Append-only log every Stop hook's `reportFailOpen` (agent/sandbox-image/hooks/lib/
# report-fail-open.mjs) appends a `{ts, hook, stage, reason}` JSON line to whenever it fails open
# (missing tool, timeout, unparsable output). Read host-side by exit_nodes.py's
# `_parse_hook_fail_opens` into history/<run_id>-report.json's `hook_fail_opens`. Lives here (not
# exit_nodes.py) for the same reason LEDGER_PATH does: this module also owns the reset-per-run
# lifecycle (reset_hook_fail_opens below), same as reset_ledger/LEDGER_PATH's pairing.
HOOK_FAIL_OPENS_PATH = ".ai-dev-workflow/hook-fail-opens.jsonl"

# Repo-relative paths only: no leading "/", no ".." traversal, and a conservative character
# allowlist -- closes a real command-injection gap (found by automated security review) where a
# model-reported string (e.g. TechStack.dotnet_solution_root, a PlanDiagram's own `name`) could
# otherwise flow unquoted into a shell command built by f-string interpolation below.
# Square brackets are LEGITIMATE in these repos: Next.js names dynamic route segments
# `app/expenses/[id]/page.tsx`, and its build output uses them too
# (`.next/dev/server/chunks/ssr/[externals]__...js`). Rejecting them raised
# "unsafe or invalid repo-relative path" on a real generated app and killed the stage. Every use of a
# path still goes through shlex.quote before reaching a shell, so the traversal defences below (no
# leading /, no `..` segment) remain the actual safety property -- the character class is about
# catching nonsense, not about quoting. Commas and `=` are legitimate the same way: every .NET build
# writes `obj/Debug/net9.0/.NETCoreApp,Version=v9.0.AssemblyAttributes.cs`, and rejecting it crashed
# the write-scope gate on a real nextjs-dotnet run (f739e947), ending the stage as an infra failure.
# `$` is legitimate the same way (R141): Remix and TanStack Router name route params
# `app/routes/notes.$id.tsx`, and sign-in detection takes such a file as evidence. Every caller
# shlex-quotes the path or keeps it out of a shell string (checked at fa9bd80), so `$` stays literal.
_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9_.\-/\[\](),=@+ $]+$")


def validate_repo_relative_path(path: str) -> str:
    """Returns the path unchanged when it is a safe repo-relative path; raises ValueError for an empty or
    absolute path, a .. segment, or any character outside the allowlist."""
    if (
        not path
        or path.startswith("/")
        or any(segment == ".." for segment in path.split("/"))
        or not _SAFE_PATH_RE.fullmatch(path)
    ):
        raise ValueError(f"unsafe or invalid repo-relative path: {path!r}")
    return path


async def read_repo_file(provider: SandboxProvider, thread_id: str, path: str) -> str | None:
    """Returns the file's content, or None if it doesn't exist (or can't be read).

    Root-caused 2026-09-17: this exec used to redirect the inner `cat`'s stderr to /dev/null
    inside the container, discarding it before ExecResult's own stderr field could ever see it --
    a genuinely unexpected failure (permissions, a docker-exec-layer fault) was then
    indistinguishable from the ordinary, expected "file doesn't exist yet" case (checking whether a
    ticket's own sketchpad file exists on its first lap happens on every ticket). No `2>/dev/null`
    now -- stderr flows through to ExecResult.stderr, which is already captured correctly by the
    exec layer -- and a warning fires only on the genuinely unexpected shape
    (is_expected_missing_file), not on every ordinary miss.

    Runs as `agent:verify` (Auth Phase 3a, R5): every file in the tree is the agent's to replace,
    so a read by the platform could be a symlink to a platform secret; as the agent it fails with
    EACCES instead, and verify mode's root-owned PATH means no `cat` the agent planted answers.
    """
    validate_repo_relative_path(path)
    result = await provider.exec_in_sandbox(thread_id, f"cat {shlex.quote(path)}", runs_as="agent:verify")
    if not result.ok:
        if not is_expected_missing_file(result):
            logger.warning(
                "read_repo_file: unexpected failure reading %r (returncode=%d, stderr=%r)",
                path, result.returncode, result.stderr,
            )
        return None
    return result.stdout


def tree_write_command(path: str) -> str:
    """The platform's write of `path` (repo-root-relative, content on stdin) into the work tree,
    through the root-owned tree-write (R5, ruling P4): it walks the path one component at a time
    without following a symlink, makes missing directories 2775 and the file 0664 group aidw, and
    replaces the file by a rename -- so an agent-planted symlink can't redirect the platform's write
    onto a platform file. Pure."""
    return f"{TREE_WRITE} {shlex.quote(validate_repo_relative_path(path))}"


def host_shell_stand_in(command: str) -> str:
    """For self-checks that run sandbox commands in a host shell, which has no /opt/aidw: the
    command with the image's tree-write stood in for by a plain write of stdin to its relpath. Any
    other command comes back unchanged. Never used outside a self-check."""
    if not command.startswith(f"{TREE_WRITE} "):
        return command
    rel = shlex.quote(shlex.split(command)[1])
    return f'mkdir -p "$(dirname {rel})" && cat > {rel}'


async def write_repo_file(provider: SandboxProvider, thread_id: str, path: str, content: str | bytes) -> None:
    """Writes content to `path` (repo-root-relative), creating parent directories as needed, as
    the platform through tree-write (tree_write_command). The content goes on stdin: no argv-size
    cap (WinError 206 once broke large repo-scan JSON in argv), no quoting hazard, and nothing in
    the command string for a platform refusal to trip over. `path` is validated and quoted, since it
    can derive from model output (a TechStack.dotnet_solution_root, a PlanDiagram's own `name`).
    Text is written UTF-8; bytes (a brand asset) are written as given.
    """
    data = content if isinstance(content, bytes) else content.encode("utf-8")
    result = await provider.exec_in_sandbox(thread_id, tree_write_command(path), runs_as="platform", stdin=data)
    if not result.ok:
        raise RuntimeError(f"failed to write {path}: {result.stderr}")


async def reset_ledger(provider: SandboxProvider, thread_id: str) -> None:
    """Truncates (or creates) the workflow action ledger -- called once, by the true entry-point
    node of a from-scratch run (scaffold_node), never by a gate-approval resume."""
    await write_repo_file(provider, thread_id, LEDGER_PATH, "")


async def reset_hook_fail_opens(provider: SandboxProvider, thread_id: str) -> None:
    """Truncates (or creates) the Stop-hook fail-open log -- called once, by the true entry-point
    node of a from-scratch run (scaffold_node), never by a gate-approval resume. Same lifecycle
    contract as reset_ledger, same reason: without this, a resumed thread's sandbox filesystem
    would carry a PRIOR run's fail-opens into this run's exit report, misattributing them (the
    exit report's own "this session" framing would otherwise be false)."""
    await write_repo_file(provider, thread_id, HOOK_FAIL_OPENS_PATH, "")


def _append_command(path: str) -> str:
    """Appends stdin to `path` (repo-root-relative), its parent made as needed. Pure."""
    parent_dir = path.rsplit("/", 1)[0] if "/" in path else "."
    return f"mkdir -p {shlex.quote(parent_dir)} && cat >> {shlex.quote(path)}"


async def append_ledger_entry(provider: SandboxProvider, thread_id: str, entry: dict[str, Any]) -> None:
    """Appends one JSON-line entry to the workflow action ledger.

    Every node in the pipeline calls this at its natural completion point -- deterministic tool
    nodes log what they ran, LLM nodes log what they produced, gates log how they resolved. A
    missing ledger (e.g. this fires before scaffold_node's first reset, on an old thread predating
    the ledger's existence) is tolerated -- `mkdir -p` + append-create rather than requiring
    reset_ledger to have already run. The line goes on stdin, so the one row that matters most --
    `run_failure`, whose feedback names every failing criterion -- can't overflow argv (WinError 206
    once swallowed exactly that row).

    Appended AS THE AGENT (Auth Phase 3a, R5): tree-write replaces a file whole, and an append by
    the platform would follow a symlink the agent planted at the ledger path onto a platform file.
    As the agent it can only reach what the agent could write anyway. Concurrent appenders (a
    background scan beside a node) each land one O_APPEND write.
    """
    payload = {"timestamp": time.time(), **entry}
    line = json.dumps(payload, default=str) + "\n"
    result = await provider.exec_in_sandbox(
        thread_id, _append_command(LEDGER_PATH), runs_as="agent", stdin=line.encode("utf-8"),
    )
    if not result.ok:
        raise RuntimeError(f"failed to append to {LEDGER_PATH}: {result.stderr}")


def _demo() -> None:
    """`cd agent && uv run python -m src.repo_files`."""
    import asyncio

    from .sandbox.provider import ExecResult, sandbox_command

    # Legitimate in these repos: Next.js dynamic route segments and its build output both use
    # brackets. Rejecting them killed a stage on a real generated app.
    for ok in (
        "apps/web/src/app/expenses/[id]/page.tsx",
        "apps/web/.next/dev/server/chunks/ssr/[externals]__05yr04l._.js",
        "apps/api/Program.cs",
        "a/b@1.2.3/c.ts",
        "apps/api/obj/Debug/net9.0/.NETCoreApp,Version=v9.0.AssemblyAttributes.cs",
        "app/routes/notes.$id.tsx",  # Remix/TanStack route param (R141): shlex.quote keeps `$` literal
    ):
        assert validate_repo_relative_path(ok) == ok, ok
    # The actual safety property: no absolute paths, no traversal, no shell metacharacters.
    for bad in ("/etc/passwd", "../secrets", "a/../../b", "", "a/b;rm -rf c", "a/`id`/b", "a/b|c", "a.ts\n"):
        try:
            validate_repo_relative_path(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted unsafe path: {bad!r}")

    # Auth Phase 3a (R5): who runs each tree I/O, pinned. Reads run as agent:verify (a symlink the
    # agent planted can't reach a platform file); the platform writes only through tree-write, the
    # content on stdin; the ledger append runs as the agent itself. Every command passes the
    # provider's own classification (and R2's platform refusals).
    calls: list[tuple[str, str | None, bytes | None]] = []

    class _Recorder:
        """Stand-in provider that checks each command's classification and records the command, its user and its
        stdin."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, *, runs_as: str | None = None,
                                  stdin: bytes | None = None, **_kw: object) -> ExecResult:
            """Checks the command against the provider's classification, records it, and succeeds with stdout x."""
            sandbox_command(command, runs_as=runs_as)
            calls.append((command, runs_as, stdin))
            return ExecResult(0, "x", "")

    rec = _Recorder()

    async def _drive() -> None:
        """Runs one read, one write, both resets and one ledger append through the recorder."""
        assert await read_repo_file(rec, "t", "a b.md") == "x"  # type: ignore[arg-type]
        await write_repo_file(rec, "t", "apps/web/[id]/page.tsx", "it's $(x)\n")  # type: ignore[arg-type]
        await reset_ledger(rec, "t")  # type: ignore[arg-type]
        await reset_hook_fail_opens(rec, "t")  # type: ignore[arg-type]
        await append_ledger_entry(rec, "t", {"node": "n"})  # type: ignore[arg-type]

    asyncio.run(_drive())
    assert calls[:4] == [
        ("cat 'a b.md'", "agent:verify", None),
        ("/opt/aidw/bin/tree-write 'apps/web/[id]/page.tsx'", "platform", b"it's $(x)\n"),
        ("/opt/aidw/bin/tree-write .ai-dev-workflow/ledger.jsonl", "platform", b""),
        ("/opt/aidw/bin/tree-write .ai-dev-workflow/hook-fail-opens.jsonl", "platform", b""),
    ], calls
    command, runs_as, stdin = calls[4]
    assert (command, runs_as) == ("mkdir -p .ai-dev-workflow && cat >> .ai-dev-workflow/ledger.jsonl", "agent"), calls[4]
    assert stdin is not None and json.loads(stdin)["node"] == "n" and stdin.endswith(b"\n"), stdin
    try:
        tree_write_command("../x")
        raise AssertionError("tree-write must refuse traversal before any exec")
    except ValueError:
        pass
    assert host_shell_stand_in(tree_write_command("a b/c.md")) == "mkdir -p \"$(dirname 'a b/c.md')\" && cat > 'a b/c.md'"
    assert host_shell_stand_in("git status") == "git status"
    print("repo_files self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
