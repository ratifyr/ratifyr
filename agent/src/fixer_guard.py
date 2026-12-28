"""Deterministic guardrails around one fixer turn (design spec 2026-10-08, section 6.2(3)).

`snapshot()` before the turn, `restore_and_check()` after it and before anything is re-measured:

  1. Frozen paths (approved test files, `.ai-dev-workflow/**`, the app's own sign-in files under preserve) are put back exactly as they were
     when the snapshot was taken. The snapshot is a git tree written through a throwaway index, so
     binary files (history screenshots) and ignored files round-trip, platform writes made after the
     last commit are kept, and the repo's real index is never touched.
  2. The rest of the fix (`base_sha` -> working tree, untracked files included) is held to the
     shared suppression vocabulary (gates/suppression_checks.py). Each violating file is reverted
     to `base_sha`, through a throwaway index as well.
  3. A deleted or renamed test file is restored, except a test that moved with the code it imports
     (a relative import resolves from its new folder and not its old one). When the changed test
     files lost test cases on balance, every test file that lost some is reverted.

Every violation comes back as one line; the caller counts the lap whether or not there were any.

`begin_turn()`/`end_turn()` hold every other fixer (rebuild build fix, e2e fix, test-hardening fix,
verify fix, targeted fix) to the same vocabulary: the root .gitignore is frozen -- plus, under posture
preserve with no admin auth-change acknowledgment, the app's own sign-in files
(access_policy.sign_in_evidence_files, R107, R133; report_fix freezes them too) -- and the diff base is
the pre-turn working tree, so uncommitted work from before the turn is never the fixer's. The freeze is
a backstop: the verdict on a sign-in change is criterion 0's, computed off the sandbox against GitHub
(config_inventory.sign_in_changes over the same access_policy list, R144).

Host-side. rebuild.py keeps its own text snapshot (`_snapshot_files`): that fixer needs the approved
tests' text for its redraft evidence, while this guard has to freeze binary files too.

restore_and_check raises RuntimeError when a guard script fails in the sandbox; report_fix counts that
lap as lost. begin_turn/end_turn log it instead and let the turn stand unguarded.

Self-check (a real git repo in a temp dir, driven through `sh`):
`cd agent && uv run python -m src.fixer_guard`.
"""

from __future__ import annotations

import logging
import posixpath
import re
import shlex
from typing import Any

from . import access_policy, git_ops, repo_files
from .gates.suppression_checks import DIFF_CONTEXT_LINES, DIFF_LINES_FILTER, diff_by_file, suppression_hits
from .gates.test_quality_checks import all_tests
from .gates.write_scope_checks import _is_test_path, is_runner_support_path

logger = logging.getLogger(__name__)

# appscan's start file (start_file.PATH): how every boot builds and starts the app. Only the build stage
# (mctg's verify fix) and an e2e fix lap whose failures include a boot failure may change it.
START_FILE = "appscan.json"
# CI: no agent turn may add or change a workflow. The only workflow the platform pushes is its own
# (appscan Step 5E), and the GitHub App's "Workflows: Read and write" exists for that file alone.
WORKFLOWS = ".github/workflows/**"

# A throwaway index for every git read/write here, removed when the script exits.
_TEMP_INDEX = 'set -e\nexport GIT_INDEX_FILE="$(mktemp -u)"\ntrap \'rm -f "$GIT_INDEX_FILE"\' EXIT\n'
# Separates the name-status listing from the added lines in one exec. Never starts with "+".
_ADDED_MARKER = "AIDW-FIXER-GUARD-ADDED-LINES"


async def _sh(provider: Any, thread_id: str, script: str) -> str:
    """Run a multi-line sh script in the sandbox; its stdout. The platform's (Auth Phase 3a, R3): its
    git writes the repo's object store and the throwaway index, which only vscode may, and runs on
    the pinned git dir, never the tree's agent-writable `.git` file. The script rides stdin, so
    neither exec backend's quoting can mangle it and no agent-chosen path in it meets a platform
    refusal (R2)."""
    result = await provider.exec_in_sandbox(thread_id, "sh", runs_as="platform", stdin=script.encode("utf-8"))
    if not result.ok:
        raise RuntimeError(f"fixer_guard script failed ({result.returncode}): {result.stderr or result.stdout}")
    return result.stdout or ""


def _roots(paths_globs: list[str]) -> list[str]:
    """Repo-relative files or directories; a trailing `/**` or `/` means the directory's whole tree."""
    roots = []
    for raw in paths_globs:
        root = raw[:-3] if raw.endswith("/**") else raw.rstrip("/")
        roots.append(repo_files.validate_repo_relative_path(root))
    return sorted(set(roots))


def _add_roots(roots: list[str]) -> str:
    """Stage each existing root into the throwaway index, ignored files included (-f)."""
    quoted = " ".join(shlex.quote(r) for r in roots)
    return f'for r in {quoted}; do if [ -e "$r" ]; then git add -A -f -- "$r"; fi; done\n' if roots else ""


def parse_name_status(text: str) -> list[tuple[str, str, str | None]]:
    """`git diff --name-status [-M]` lines -> (status letter, path, old path for a rename). Pure."""
    entries: list[tuple[str, str, str | None]] = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 2:
            entries.append((parts[0][:1], parts[1], None))
        elif len(parts) == 3:
            entries.append((parts[0][:1], parts[2], parts[1]))
    return entries


def test_case_count(files: dict[str, str]) -> int:
    """Test declarations with a body across `files` ({path: content}) -- the same parse the test
    quality gates use (test_quality_checks.all_tests). Approximate but consistent, which is all a
    before/after comparison needs: a deleted test or a `test.skip(` lowers it. Pure."""
    return len(all_tests(files))


def _is_test_file(path: str) -> bool:
    """Whether the path is a test file, not counting test-runner support files such as a vitest config."""
    return _is_test_path(path) and not is_runner_support_path(path)


# A relative import in a test: JS/TS `from './x'`, `import './x'`, `require('./x')`, `import('./x')`; Python
# `from .x import` / `from ..pkg.x import` (horizontal whitespace only: no backtracking across lines).
_JS_RELATIVE_IMPORT = re.compile(r"""(?:\bfrom[ \t]+|\bimport[ \t]+|\brequire\([ \t]*|\bimport\([ \t]*)['"](\.{1,2}/[^'"\n]+)['"]""")
_PY_RELATIVE_IMPORT = re.compile(r"^[ \t]*from[ \t]+(\.+)([\w.]*)[ \t]+import\b", re.MULTILINE)
_JS_SUFFIXES = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
_TS_FOR_JS = {".js": ".ts", ".jsx": ".tsx", ".mjs": ".mts", ".cjs": ".cts"}


def _in_repo(path: str) -> bool:
    """Whether a normalised candidate path stays inside the repository. Pure."""
    return not (path.startswith(("/", "../")) or path == "..")


def _import_candidates(content: str, directory: str, test_path: str) -> list[list[str]]:
    """Per relative import in a test file's `content` (read by the test file's own language): the repo paths it
    may resolve to from `directory`, none outside the repository. Pure."""
    out: list[list[str]] = []
    if test_path.endswith(_JS_SUFFIXES[1:]):
        for spec in _JS_RELATIVE_IMPORT.findall(content):
            base = posixpath.normpath(posixpath.join(directory, spec))
            stem, ext = posixpath.splitext(base)
            ts_source = [stem + _TS_FOR_JS[ext]] if ext in _TS_FOR_JS else []  # `./page.js` written for page.ts
            out.append([c for c in [base + s for s in _JS_SUFFIXES] + [f"{base}/index{s}" for s in _JS_SUFFIXES[1:]]
                        + ts_source if _in_repo(c)])
    elif test_path.endswith(".py"):
        for dots, module in _PY_RELATIVE_IMPORT.findall(content):
            if module:  # `from . import x` names no module path of its own
                base = posixpath.normpath(posixpath.join(directory, *([".."] * (len(dots) - 1)), *module.split(".")))
                out.append([c for c in (f"{base}.py", f"{base}/__init__.py") if _in_repo(c)])
    return out


async def _follows_its_module(
    provider: Any, thread_id: str, base_sha: str, old_content: str, old: str, new: str, renamed: dict[str, str],
) -> bool:
    """Whether a test file renamed from `old` to `new` followed the code it imports. Its relative imports are read
    from `old_content` (the copy before the turn, which the turn cannot rewrite), in `old`'s language, and resolved
    in the working tree: at least one resolves from the new folder only, to a module already there at `base_sha` or
    renamed there this turn (`renamed`: new path -> old path) from where the import pointed before, and none
    resolves from the old folder only. Moving a page also moves the tests beside it; any other rename (out of the
    runner's reach, merely another name, or beside a module made up for it) is still restored."""
    old_dir, new_dir = posixpath.dirname(old), posixpath.dirname(new)
    if old_dir == new_dir:
        return False
    pairs = list(zip(_import_candidates(old_content, old_dir, old), _import_candidates(old_content, new_dir, old),
                     strict=True))
    paths = sorted({p for olds, news in pairs for p in (*olds, *news)})
    if not paths:
        return False
    quoted = " ".join(shlex.quote(p) for p in paths)
    found = set((await _sh(provider, thread_id, f"for p in {quoted}"
                           + '; do if [ -f "$p" ]; then printf "%s\\n" "$p"; fi; done\n')).splitlines())
    tracked = set((await _sh(provider, thread_id, f"for p in {quoted}; do if git cat-file -e "
                             + shlex.quote(base_sha) + ':"$p" 2>/dev/null; then printf "%s\\n" "$p"; fi; done\n')).splitlines())
    follows = False
    for olds, news in pairs:
        here, there = found.intersection(news), found.intersection(olds)
        if there and not here:
            return False  # the move broke this import
        if here and not there and any(p in tracked or renamed.get(p) in olds for p in here):
            follows = True
    return follows


async def snapshot(provider: Any, thread_id: str, paths_globs: list[str], *, at: str | None = None) -> dict:
    """Freeze `paths_globs` (files or directory trees) as they are now -- or, given `at`, as commit
    `at` holds them. Returns {"tree": <git tree sha>, "roots": [...]}, JSON-safe."""
    roots = _roots(paths_globs)
    fill = _add_roots(roots)
    if at is not None and roots:
        # `at` verified first: under set -e a bad commit fails the script, never reads as an empty tree.
        fill = (f"git rev-parse -q --verify {shlex.quote(at + '^{commit}')} >/dev/null\n"
                f"git ls-tree -r -z {shlex.quote(at)} -- {' '.join(shlex.quote(r) for r in roots)} | git update-index -z --index-info\n")
    tree = (await _sh(provider, thread_id, _TEMP_INDEX + fill + "git write-tree\n")).strip()
    return {"tree": tree, "roots": roots}


async def _remove(provider: Any, thread_id: str, paths: list[str]) -> None:
    """`rm -f` each tree path as the agent, the paths on stdin: vscode never unlinks in the tree,
    where an agent process still alive could swap a parent directory for a link between the listing
    and the rm and so aim vscode's unlink at a vscode file (Auth Phase 3a, R5). Raises RuntimeError
    when it fails: a violation is never reported as reverted while it is still in the tree."""
    if not paths:
        return
    result = await provider.exec_in_sandbox(
        thread_id, "xargs -r -d '\\n' rm -f --", runs_as="agent", stdin="".join(f"{p}\n" for p in paths).encode("utf-8"),
    )
    if not result.ok:
        raise RuntimeError(f"fixer_guard could not remove {', '.join(paths)} ({result.returncode}): {result.stderr}")


async def _restore_frozen(provider: Any, thread_id: str, snap: dict) -> list[str]:
    """Put every frozen root back to the snapshot tree; one violation line per changed path. Files
    created since the snapshot go first (as the agent, _remove), then every snapshotted file is
    rewritten from its blob by platform git, whose checkout never writes through a symlinked
    leading directory."""
    tree = shlex.quote(snap["tree"])
    listing = (
        _TEMP_INDEX + _add_roots(snap["roots"])
        + f"git -c core.quotePath=false diff --cached --no-renames --name-status {tree}\n"
    )
    changes = parse_name_status(await _sh(provider, thread_id, listing))
    if not changes:
        return []
    await _remove(provider, thread_id, [path for status, path, _old in changes if status == "A"])
    await _sh(provider, thread_id, _TEMP_INDEX + f"git read-tree {tree}\ngit checkout-index -a -f\n")
    verbs = {"A": "created", "M": "edited", "D": "deleted"}
    return [f"{path} is frozen for this fix ({verbs.get(status, 'changed')}) -- restored" for status, path, _old in changes]


async def _fix_diff(
    provider: Any, thread_id: str, base_sha: str, exclude: list[str],
) -> tuple[list[tuple[str, str, str | None]], str]:
    """(name-status entries, added lines with their context) for base_sha -> working tree, untracked
    files included, frozen roots excluded (already handled). The diff is the shape
    suppression_checks.diff_by_file reads."""
    base = shlex.quote(base_sha)
    spec = " ".join(["."] + [shlex.quote(f":(exclude){root}") for root in exclude])
    script = (
        _TEMP_INDEX + f"git read-tree {base}\ngit add -A\n"
        + f"git -c core.quotePath=false diff --cached -M --name-status {base} -- {spec}\n"
        + f"echo {_ADDED_MARKER}\n"
        + f"git -c core.quotePath=false diff --cached -M -U{DIFF_CONTEXT_LINES} {base} -- {spec} | {DIFF_LINES_FILTER} || true\n"
    )
    out = await _sh(provider, thread_id, script)
    names, _, added = out.partition(_ADDED_MARKER + "\n")
    return parse_name_status(names), added


async def _revert(provider: Any, thread_id: str, base_sha: str, status: str, path: str, old: str | None) -> None:
    """Put one changed path back to base_sha (a file that didn't exist there is removed). Checked out
    through a throwaway index, never the repo's real one (whose lock a background commit may hold), and
    raises RuntimeError when that fails: a violation is never reported as reverted while it is still
    in the tree for the next commit."""
    restore = [p for p in (path if status in ("M", "D", "T") else None, old if status == "R" else None) if p]
    if status in ("A", "R", "C"):
        await _remove(provider, thread_id, [path])  # as the agent, never vscode's unlink (R5)
    if restore:
        await _sh(provider, thread_id, _TEMP_INDEX + f"git read-tree {shlex.quote(base_sha)}\n"
                  f"git checkout-index -f -- {' '.join(shlex.quote(p) for p in restore)}\n")


async def _hides_tracked(provider: Any, thread_id: str, base_sha: str, gitignore: str) -> bool:
    """Whether the ignore rules as they stand now match a file tracked at base_sha in `gitignore`'s folder: only then
    does a vendor/build-style pattern take code out of Code Health (suppression_checks, kind "ignore"). One over
    output nothing tracks -- `ng new`'s apps/web/.gitignore (`/dist`, `/coverage`) in a greenfield folder -- hides
    nothing and stays."""
    # ponytail: any tracked file the rules match counts, also one an older rule already hid. Match only the added
    # patterns (git ls-files -ci -x, re-anchored to the folder) if that ever reverts a harmless line.
    folder = posixpath.dirname(gitignore) or "."
    listed = await _sh(provider, thread_id, _TEMP_INDEX + f"git read-tree {shlex.quote(base_sha)}\n"
                       f"git ls-files -ci --exclude-standard -- {shlex.quote(folder)}\n")
    return bool(listed.strip())


async def _appended(provider: Any, thread_id: str, snap: dict, allow_append: frozenset[str]) -> dict[str, str]:
    """{path: its current text} for each allow-append path under a frozen root that the turn only appended to:
    the snapshot's text (empty when the path was absent) is still a prefix of what is there now."""
    kept: dict[str, str] = {}
    for path in sorted(allow_append):
        if not any(path == r or path.startswith(r + "/") for r in snap["roots"]):
            continue
        spec = shlex.quote(f"{snap['tree']}:{path}")
        shown = await provider.exec_in_sandbox(  # platform git: the snapshot's blob, a platform path
            thread_id, f"if git cat-file -e {spec} 2>/dev/null; then git cat-file -p {spec}; fi", runs_as="platform",
        )
        now = await repo_files.read_repo_file(provider, thread_id, path)
        before = shown.stdout or ""
        if shown.ok and now is not None and now != before and now.startswith(before):
            kept[path] = now
    return kept


async def restore_frozen(provider: Any, thread_id: str, snap: dict, *, allow_append: frozenset[str] = frozenset()) -> list[str]:
    """Guardrail 1 alone: every frozen root back to `snap`, except an `allow_append` path the turn
    only appended to (kept, no violation). The working tree only, through a throwaway index."""
    kept = await _appended(provider, thread_id, snap, allow_append)
    violations = [v for v in await _restore_frozen(provider, thread_id, snap)
                  if v.partition(" is frozen for this fix")[0] not in kept]
    for path, text in kept.items():  # an append-only record (a Stop hook's fail-open line) survives the restore
        await repo_files.write_repo_file(provider, thread_id, path, text)
    return violations


async def _kept_move(
    provider: Any, thread_id: str, base_sha: str, status: str, path: str, old: str | None, renamed: dict[str, str],
) -> tuple[int, int] | None:
    """For a test file moved to another folder under its own file name, having followed the code it imports
    (_follows_its_module): its test-case counts (at base_sha, now). None for every other entry, a new file name
    included (it may leave the runner's pattern): the caller restores a rename."""
    if status != "R" or not old or posixpath.basename(old) != posixpath.basename(path) or not _is_test_file(path):
        return None
    old_content = await _sh(provider, thread_id, f"git show {shlex.quote(f'{base_sha}:{old}')}\n")
    if not await _follows_its_module(provider, thread_id, base_sha, old_content, old, path, renamed):
        return None
    now = await repo_files.read_repo_file(provider, thread_id, path) or ""
    return test_case_count({path: old_content}), test_case_count({path: now})


async def _guard_test_files(
    provider: Any, thread_id: str, base_sha: str, entries: list[tuple[str, str, str | None]],
    reverted: set[str], violations: list[str],
) -> tuple[dict[str, int], dict[str, int]]:
    """Restores every test file the turn deleted or renamed (each reported in `violations` and added to
    `reverted`), and counts the test cases of every other touched test file before (at base_sha; raises
    if that copy cannot be read) and after the turn. Returns (before, after) by path."""
    before: dict[str, int] = {}
    after: dict[str, int] = {}
    renamed = {path: old for status, path, old in entries if status == "R" and old}
    for status, path, old in entries:
        if path in reverted or not (_is_test_file(path) or (old and _is_test_file(old))):
            continue
        kept = await _kept_move(provider, thread_id, base_sha, status, path, old, renamed)
        if kept is not None:  # counted like an edit: the copy at base_sha against the moved one
            before[path], after[path] = kept
            continue
        if status in ("D", "R"):
            await _revert(provider, thread_id, base_sha, status, path, old)
            reverted.add(path)
            what = f"test file {path} was deleted" if status == "D" else f"test file {old} was renamed to {path}"
            violations.append(f"{what} -- restored")
            continue
        if status == "M":  # raises if base_sha's copy cannot be read -- never counted as 0 tests before
            shown = await _sh(provider, thread_id, f"git show {shlex.quote(f'{base_sha}:{path}')}\n")
            before[path] = test_case_count({path: shown})
        else:
            before[path] = 0
        after[path] = test_case_count({path: await repo_files.read_repo_file(provider, thread_id, path) or ""})
    return before, after


async def restore_and_check(
    provider: Any, thread_id: str, snap: dict, *, base_sha: str, allow_append: frozenset[str] = frozenset(),
) -> list[str]:
    """Apply the three guardrails (module docstring) after a fixer turn; returns the violations,
    each already reverted. `base_sha` is HEAD before the turn, or any tree-ish (begin_turn's pre-turn tree).
    `allow_append`: frozen paths the turn may only append to (report_fix passes the Stop hooks' fail-open
    log); appended lines are kept and are no violation, any other change is restored and reported."""
    violations = await restore_frozen(provider, thread_id, snap, allow_append=allow_append)
    # What commit_all would stage, nothing more: generated files are ignored first, as it does.
    await git_ops.ensure_gitignore(provider, thread_id)
    await git_ops.ignore_generated_files(provider, thread_id)
    entries, added = await _fix_diff(provider, thread_id, base_sha, snap["roots"])
    by_path = {path: (status, old) for status, path, old in entries}

    reverted: set[str] = set()
    for kind, path, reason in suppression_hits([path for _s, path, _o in entries], diff_by_file(added)):
        if kind == "ignore" and not await _hides_tracked(provider, thread_id, base_sha, path):
            continue
        if path in by_path and path not in reverted:
            await _revert(provider, thread_id, base_sha, by_path[path][0], path, by_path[path][1])
            reverted.add(path)
        violations.append(f"{reason} -- reverted")

    before, after = await _guard_test_files(provider, thread_id, base_sha, entries, reverted, violations)
    lost = sum(after.values()) - sum(before.values())
    if lost < 0:
        shrunk = sorted(path for path in after if after[path] < before[path])
        for path in shrunk:
            await _revert(provider, thread_id, base_sha, by_path[path][0], path, by_path[path][1])
        violations.append(
            f"the fix removed {-lost} test case(s) net ("
            + ", ".join(f"{path}: {before[path]} -> {after[path]}" for path in shrunk)
            + ") -- reverted those files"
        )
    if violations:
        logger.warning("fixer_guard for %s: %s", thread_id, violations)
    return violations


async def begin_turn(provider: Any, thread_id: str, *, app_auth: dict[str, Any], start_file: bool = False) -> dict | None:
    """Before any other fixer's turn: the root .gitignore frozen (the platform's own
    ignore_generated_files entries land there, as for report_fix), `.github/workflows/**` frozen (WORKFLOWS),
    the start file frozen unless `start_file` (START_FILE: the caller passes True only for the build stage's
    fix and a boot-failure e2e fix lap) and, under preserve with no admin
    auth-change acknowledgment, the app's own sign-in files (access_policy.sign_in_evidence_files, the
    list exit's tamper check compares too, R107, R133) -- `app_auth` is the run's
    graph.get_app_auth(state), required so no fixer can leave it out -- plus the pre-turn working tree
    written as a git tree: the diff base, so work left uncommitted before the turn is never judged, or
    reverted, as the fixer's. None when a guard script fails (logged): the turn then runs unguarded
    rather than costing that fixer its lap; report_fix's guard and the final report gate still stand."""
    try:
        frozen = [".gitignore", WORKFLOWS, *([] if start_file else [START_FILE])]
        snap = await snapshot(provider, thread_id, [*frozen, *access_policy.sign_in_evidence_files(app_auth)])
        snap["base"] = (await _sh(provider, thread_id, _TEMP_INDEX + "git read-tree HEAD\ngit add -A\ngit write-tree\n")).strip()
    except RuntimeError:
        logger.warning("fixer_guard: no pre-turn snapshot for %s -- this fixer turn runs unguarded", thread_id, exc_info=True)
        return None
    return snap


async def freeze(provider: Any, thread_id: str, *, start_file: bool = False) -> dict | None:
    """Before an agent turn that is not a fixer's (a stage draft, the README writer): WORKFLOWS frozen, and the start
    file too unless `start_file` (the build stage's draft writes it), each as HEAD holds it, so a change an earlier
    turn left in the tree goes too. None when the guard script fails (logged: the turn then runs unguarded; the
    GitHub App's workflow permission and start_file.production_gap still stand)."""
    try:
        return await snapshot(provider, thread_id, [WORKFLOWS, *([] if start_file else [START_FILE])], at="HEAD")
    except RuntimeError:
        logger.warning("fixer_guard: no snapshot for %s -- this agent turn runs unguarded", thread_id, exc_info=True)
        return None


async def thaw(provider: Any, thread_id: str, snap: dict | None, *, stage: str) -> list[str]:
    """After that turn, before anything commits: the frozen roots back to `snap`, one ledger row when the turn changed
    any. [] without a snapshot or when the restore fails (logged)."""
    if snap is None:
        return []
    try:
        violations = await restore_frozen(provider, thread_id, snap)
    except RuntimeError:
        logger.warning("fixer_guard: the restore failed for %s (%s)", thread_id, stage, exc_info=True)
        return []
    if violations:
        await repo_files.append_ledger_entry(
            provider, thread_id, {"stage": stage, "node": "agent_turn_guard", "guardrail_violations": violations},
        )
    return violations


async def end_turn(provider: Any, thread_id: str, snap: dict | None, *, stage: str) -> list[str]:
    """After that turn, before anything commits: restore_and_check against the pre-turn tree, and one
    ledger row when it reverted anything. [] when there was no snapshot or a guard script failed
    (logged, as in begin_turn)."""
    if snap is None:
        return []
    try:
        violations = await restore_and_check(provider, thread_id, snap, base_sha=snap["base"])
    except RuntimeError:
        logger.warning("fixer_guard: the post-turn check failed for %s (%s)", thread_id, stage, exc_info=True)
        return []
    if violations:
        await repo_files.append_ledger_entry(
            provider, thread_id, {"stage": stage, "node": "fixer_guard", "guardrail_violations": violations},
        )
    return violations


def _demo() -> None:
    """Self-check: the pure helpers, then snapshot, restore_and_check, begin_turn and end_turn against a real
    temporary git repo through a local sh -- frozen paths restored, suppressions and lost tests reverted,
    renames undone, legitimate fixes kept, failures raised."""
    import asyncio
    import os
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path
    from unittest.mock import AsyncMock, patch

    from .sandbox.provider import ExecResult

    _demo_pure_parts()
    # The scripts themselves, against a real repo: a local `sh` stands in for the sandbox exec.
    sh = _demo_local_sh()

    class _LocalShell:
        """Provider that runs each guard command through a local sh in the temp repo, logging every command with
        its user and stdin for every instance."""
        log: list[tuple[str, Any, bytes | None]] = []  # (command, runs_as, stdin), every instance

        def __init__(self, root: str) -> None:
            """Keeps the repo root."""
            self.root = root

        async def exec_in_sandbox(self, _thread_id: str, command: str, *, stdin: bytes | None = None, **_kw: Any) -> ExecResult:
            """Asserts each command runs as its required user (scripts as the platform on stdin, reads as
            agent:verify, tree writes as the platform, unlinks and the ledger as the agent), logs it and runs it
            in the repo."""
            # Every guard script is the platform's (its git writes the object store and a throwaway
            # index), on stdin; a read of the agent's file is agent:verify (R5); a platform write is
            # tree-write; a tree path is unlinked, and the ledger appended, by the agent.
            who = _kw.get("runs_as")
            _LocalShell.log.append((command, who, stdin))
            if command == "sh":
                assert who == "platform" and stdin, (command, who)
            elif command.startswith("cat "):
                assert who == "agent:verify", (command, who)
            elif command.startswith((repo_files.TREE_WRITE, "if git cat-file ")):
                assert who == "platform", (command, who)
            else:
                assert who == "agent" and stdin, (command, who)
            command = repo_files.host_shell_stand_in(command)  # the image's tree-write, on the host
            proc = subprocess.run([sh, "-c", command], cwd=self.root, input=stdin, capture_output=True)
            return ExecResult(
                proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"),
            )

    tests3 = "".join(f"it('t{i}', () => {{\n  expect({i}).toBe({i})\n}})\n" for i in range(3))
    png = bytes(range(256)) + b"\r\n\x00PNG"

    with tempfile.TemporaryDirectory() as tmp:
        provider = _LocalShell(tmp)

        def run(*cmd: str) -> str:
            """Runs git in the temp repo and returns its stdout; fails on a non-zero exit."""
            return subprocess.run(["git", *cmd], cwd=tmp, check=True, capture_output=True, text=True).stdout

        def write(rel: str, data: str | bytes) -> None:
            """Writes text or bytes to a file in the temp repo, creating its folders."""
            path = Path(tmp, rel)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))

        def read(rel: str) -> bytes | None:
            """A temp-repo file's bytes, or None when it does not exist."""
            path = Path(tmp, rel)
            return path.read_bytes() if path.exists() else None

        run("init", "-q")
        run("config", "core.autocrlf", "false")
        write(".gitignore", ".ai-dev-workflow/cache/\n")
        write("tests/b.spec.ts", "approved contract\n")
        write("apps/web/src/a.test.ts", tests3)
        write("apps/web/src/app.ts", "export const app = 1;\n")
        write("apps/web/src/util.ts", "export const util = 1;\n")
        write("apps/web/src/vendor/lib.ts", "export const lib = 1;\n")  # tracked code a vendor/ ignore would hide
        write("apps/web/src/feat/page.ts", "export const page = 1;\n")
        follower = "import { page } from './page';\n" + tests3
        write("apps/web/src/feat/page.test.ts", follower)
        write("apps/api/Program.cs", "var app = 1;\n")
        write(".ai-dev-workflow/coverage-commands.json", '{"commands": ["npx vitest run --coverage"]}\n')
        write(".ai-dev-workflow/history/r1-screens/home.png", png)
        run("add", "-A")
        run("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
        base = run("rev-parse", "HEAD").strip()
        # Written by the platform AFTER the commit: the snapshot (not base) is what gets kept.
        write(".ai-dev-workflow/manifest.json", '{"platform": true}\n')
        write(".ai-dev-workflow/cache/scan.json", "ignored platform cache\n")

        async def scenario_one() -> list[str]:
            """A fixer turn that edits frozen and approved files, adds suppressions, drops a test and makes one
            legitimate fix; returns the guard's violations."""
            snap = await snapshot(provider, "t", ["tests/b.spec.ts", ".ai-dev-workflow/**", ".gitignore"])
            # The "fixer":
            write("tests/b.spec.ts", "weakened\n")
            write(".gitignore", ".ai-dev-workflow/cache/\nvendor/\n")  # the root one is frozen (T9 passes it)
            os.remove(Path(tmp, ".ai-dev-workflow/coverage-commands.json"))
            write(".ai-dev-workflow/history/r1-screens/home.png", b"overwritten")
            write(".ai-dev-workflow/new.json", "{}\n")
            write(".ai-dev-workflow/cache/scan.json", "tampered\n")
            write("apps/web/src/app.ts", "export const app = 2;\n/* istanbul ignore next */\n")
            write("apps/web/.checkov.yaml", "skip-check: [CKV_X]\n")
            write("apps/web/.gitignore", "src/vendor/\n")  # re-hides a vendor dir from Code Health
            write("apps/web/src/a.test.ts", tests3.split("it('t2'")[0])  # 3 tests -> 2
            write("apps/web/src/util.ts", "export const util = 2;\n")    # a legitimate fix
            return await restore_and_check(provider, "t", snap, base_sha=base)

        def removed_as_agent() -> list[str]:
            """Every tree path the guard unlinked as the agent, sorted."""
            return sorted(p for c, w, s in _LocalShell.log if w == "agent" and c.startswith("xargs ")
                          for p in (s or b"").decode().splitlines())

        def platform_unlinks() -> list[str]:
            """Every guard script that unlinked a path as the platform."""
            return [s.decode() for c, _w, s in _LocalShell.log if c == "sh" and s and b"rm -f -- " in s]

        _LocalShell.log.clear()
        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            violations = asyncio.run(scenario_one())
        # 3b fix round 1: vscode never unlinks a tree path. The created files -- a frozen root's, and
        # the reverted scanner config and .gitignore -- go as the agent; the rest is git's checkout.
        assert removed_as_agent() == [".ai-dev-workflow/new.json", "apps/web/.checkov.yaml", "apps/web/.gitignore"], _LocalShell.log
        assert platform_unlinks() == [], platform_unlinks()
        assert read("tests/b.spec.ts") == b"approved contract\n"
        assert read(".ai-dev-workflow/coverage-commands.json") is not None
        assert read(".ai-dev-workflow/history/r1-screens/home.png") == png, "binary files round-trip"
        assert read(".ai-dev-workflow/new.json") is None
        assert read(".ai-dev-workflow/cache/scan.json") == b"ignored platform cache\n", "ignored files are frozen too"
        assert read(".ai-dev-workflow/manifest.json") == b'{"platform": true}\n', "post-commit platform writes survive"
        assert read("apps/web/src/app.ts") == b"export const app = 1;\n"
        assert read("apps/web/.checkov.yaml") is None
        assert read("apps/web/.gitignore") is None
        assert read("apps/web/src/a.test.ts") == tests3.encode()
        assert read("apps/web/src/util.ts") == b"export const util = 2;\n", "a legitimate fix is kept"
        text = "\n".join(violations)
        assert read(".gitignore") == b".ai-dev-workflow/cache/\n"
        for needle in ("tests/b.spec.ts is frozen for this fix (edited)",
                       ".gitignore is frozen for this fix (edited)",
                       ".ai-dev-workflow/coverage-commands.json is frozen for this fix (deleted)",
                       ".ai-dev-workflow/new.json is frozen for this fix (created)",
                       "apps/web/.checkov.yaml configures what a scanner",
                       "apps/web/src/app.ts: added suppression 'istanbul ignore'",
                       "apps/web/.gitignore: added ignore pattern 'src/vendor/'",
                       "the fix removed 1 test case(s) net (apps/web/src/a.test.ts: 3 -> 2)"):
            assert needle in text, (needle, violations)
        assert "util.ts" not in text, violations
        assert run("diff", "--cached", "--name-only") == "", "the real index holds no fixer change"

        async def scenario_scaffold() -> list[str]:
            """A fixer turn that scaffolds an app whose own .gitignore ignores its build output (`ng new`); returns
            the violations."""
            snap = await snapshot(provider, "t", [".ai-dev-workflow/**"])
            write("apps/ng/.gitignore", "/dist\n/coverage\n/node_modules\n")
            write("apps/ng/src/main.ts", "export const main = 1;\n")
            return await restore_and_check(provider, "t", snap, base_sha=base)

        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            assert asyncio.run(scenario_scaffold()) == [], "an ignore over output nothing tracks hides nothing"
        assert read("apps/ng/.gitignore") == b"/dist\n/coverage\n/node_modules\n", "and stays"
        shutil.rmtree(Path(tmp, "apps/ng"))
        # A snapshot at a commit holds only the roots' files there; a commit that does not resolve
        # fails, never reads as an empty tree (restoring which would delete every frozen file).
        at_base = asyncio.run(snapshot(provider, "t", [".ai-dev-workflow/**"], at=base))
        assert run("ls-tree", "-r", "--name-only", at_base["tree"]).split() == [
            ".ai-dev-workflow/coverage-commands.json", ".ai-dev-workflow/history/r1-screens/home.png"], at_base
        try:
            asyncio.run(snapshot(provider, "t", [".ai-dev-workflow/**"], at="0" * 40))
        except RuntimeError:
            pass
        else:
            raise AssertionError("a snapshot at an unknown commit must fail")

        async def scenario_two() -> list[str]:
            """A fixer turn that renames a test file and adds tests elsewhere; returns the violations."""
            snap = await snapshot(provider, "t", [".ai-dev-workflow/**"])
            os.rename(Path(tmp, "apps/web/src/a.test.ts"), Path(tmp, "apps/web/src/b.test.ts"))
            write("apps/web/src/new.test.ts", tests3)  # +3 elsewhere does not excuse a rename
            return await restore_and_check(provider, "t", snap, base_sha=base)

        _LocalShell.log.clear()
        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            violations = asyncio.run(scenario_two())
        assert read("apps/web/src/a.test.ts") == tests3.encode() and read("apps/web/src/b.test.ts") is None, violations
        # A rename: the new name removed as the agent, the old one checked out by platform git.
        assert removed_as_agent() == ["apps/web/src/b.test.ts"] and platform_unlinks() == [], _LocalShell.log
        assert any(c == "sh" and w == "platform" and s and b"git checkout-index -f -- apps/web/src/a.test.ts" in s
                   for c, w, s in _LocalShell.log), _LocalShell.log
        assert read("apps/web/src/new.test.ts") == tests3.encode(), "an added test file is fine"
        assert violations == ["test file apps/web/src/a.test.ts was renamed to apps/web/src/b.test.ts -- restored"], violations

        async def scenario_follow(moves: list[tuple[str, str]], writes: dict[str, str] | None = None) -> list[str]:
            """A fixer turn that makes the given renames, then writes the given files; returns the violations."""
            snap = await snapshot(provider, "t", [".ai-dev-workflow/**"])
            for src, dst in moves:
                Path(tmp, dst).parent.mkdir(parents=True, exist_ok=True)
                os.rename(Path(tmp, src), Path(tmp, dst))
            for rel, text in (writes or {}).items():
                write(rel, text)
            return await restore_and_check(provider, "t", snap, base_sha=base)

        # A test that moves with the page it imports is kept (its './page' resolves only from the new folder);
        # one moved away from its page is restored like any rename.
        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            violations = asyncio.run(scenario_follow([("apps/web/src/feat/page.ts", "apps/web/src/moved/page.ts"),
                                                      ("apps/web/src/feat/page.test.ts", "apps/web/src/moved/page.test.ts")]))
        assert violations == [], violations
        assert read("apps/web/src/moved/page.test.ts") == follower.encode(), violations
        assert read("apps/web/src/feat/page.test.ts") is None, "the moved test is not restored beside nothing"
        os.rename(Path(tmp, "apps/web/src/moved/page.ts"), Path(tmp, "apps/web/src/feat/page.ts"))
        os.rename(Path(tmp, "apps/web/src/moved/page.test.ts"), Path(tmp, "apps/web/src/feat/page.test.ts"))
        # Moved with its page but under a new file name: restored (another name may fall outside the runner).
        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            renamed_too = asyncio.run(scenario_follow([("apps/web/src/feat/page.ts", "apps/web/src/moved/page.ts"),
                                                       ("apps/web/src/feat/page.test.ts", "apps/web/src/moved/page.spec.ts")]))
        assert renamed_too == ["test file apps/web/src/feat/page.test.ts was renamed to apps/web/src/moved/page.spec.ts"
                               " -- restored"], renamed_too
        assert read("apps/web/src/moved/page.spec.ts") is None, renamed_too
        os.rename(Path(tmp, "apps/web/src/moved/page.ts"), Path(tmp, "apps/web/src/feat/page.ts"))
        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            # The moved copy gains an import of a file beside its new place: the imports are read from the copy
            # before the turn, so a written-in import never excuses a move.
            violations = asyncio.run(scenario_follow(
                [("apps/web/src/feat/page.test.ts", "apps/web/src/elsewhere/page.test.ts")],
                {"apps/web/src/elsewhere/fake.ts": "export {};\n",
                 "apps/web/src/elsewhere/page.test.ts": "import './fake';\n" + follower}))
        assert violations == ["test file apps/web/src/feat/page.test.ts was renamed to apps/web/src/elsewhere/page.test.ts"
                              " -- restored"], violations
        assert read("apps/web/src/feat/page.test.ts") == follower.encode(), violations
        # The old page deleted and a new one made up beside the test's new place (not there at base_sha, not
        # renamed there): restored. A rename into another language is restored, never a crash.
        os.remove(Path(tmp, "apps/web/src/feat/page.ts"))
        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            made_up = asyncio.run(scenario_follow(
                [("apps/web/src/feat/page.test.ts", "apps/made/page.test.ts")],
                {"apps/made/page.ts": "export const other = 'made up for the move';\n"}))
            other_language = asyncio.run(scenario_follow([("apps/web/src/feat/page.test.ts", "apps/web/src/py/test_page.py")]))
        write("apps/web/src/feat/page.ts", "export const page = 1;\n")
        assert made_up == ["test file apps/web/src/feat/page.test.ts was renamed to apps/made/page.test.ts -- restored"], made_up
        assert other_language == ["test file apps/web/src/feat/page.test.ts was renamed to apps/web/src/py/test_page.py"
                                  " -- restored"], other_language
        assert "a/page.ts" in _import_candidates("import { p } from './page.js'", "a", "a/x.test.ts")[0]
        assert _import_candidates("from ..pkg.mod import x\nfrom . import y\n", "a/b/c", "a/b/c/t_test.py") == [
            ["a/b/pkg/mod.py", "a/b/pkg/mod/__init__.py"]]
        assert _import_candidates("import x from '../../../../etc/x'", "a/b", "a/b/x.test.ts") == [[]], "never outside"
        assert _import_candidates("from .m import x", "a", "a/x.test.ts") == [], "each language its own pattern"

        async def scenario_clean() -> list[str]:
            """A fixer turn with only a legitimate source fix; returns the violations (none expected)."""
            snap = await snapshot(provider, "t", ["tests/b.spec.ts", ".ai-dev-workflow/**"])
            write("apps/web/src/util.ts", "export const util = 3;\n")
            return await restore_and_check(provider, "t", snap, base_sha=base)

        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            assert asyncio.run(scenario_clean()) == []
        assert read("apps/web/src/util.ts") == b"export const util = 3;\n"

        # allow_append (report_fix passes the Stop hooks' fail-open log): a line appended during the turn
        # is kept and is no violation; rewriting a line that was there before is restored and reported.
        fail_opens = repo_files.HOOK_FAIL_OPENS_PATH
        write(fail_opens, '{"hook": "a"}\n')

        async def scenario_append(after: str) -> list[str]:
            """A fixer turn that writes the given contents to the hook fail-open log, with appends allowed;
            returns the violations."""
            snap = await snapshot(provider, "t", [".ai-dev-workflow/**"])
            write(fail_opens, after)
            return await restore_and_check(provider, "t", snap, base_sha=base, allow_append=frozenset({fail_opens}))

        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
            assert asyncio.run(scenario_append('{"hook": "a"}\n{"hook": "b"}\n')) == []
            assert read(fail_opens) == b'{"hook": "a"}\n{"hook": "b"}\n', "an appended line is kept"
            violations = asyncio.run(scenario_append('{"hook": "x"}\n{"hook": "b"}\n'))
        assert violations == [f"{fail_opens} is frozen for this fix (edited) -- restored"], violations
        assert read(fail_opens) == b'{"hook": "a"}\n{"hook": "b"}\n', "a rewritten line is restored"

        # Every other fixer (begin_turn/end_turn): the diff base is the PRE-TURN tree, so work left
        # uncommitted before the turn (util.ts = 3 above, and this suppression) is never the fixer's.
        write("apps/web/src/legacy.ts", "export const legacy = 1; // istanbul ignore next\n")
        ledger: list[dict[str, Any]] = []

        async def _ledger(_p: Any, _t: str, entry: dict[str, Any]) -> None:
            """Stand-in for the run-ledger append that keeps the entry."""
            ledger.append(entry)

        async def scenario_turn() -> list[str]:
            """A begin_turn/end_turn pair where the fixer adds a coverage suppression and a real fix over
            uncommitted pre-turn work; returns the violations."""
            guard = await begin_turn(provider, "t", app_auth={})
            assert guard is not None and guard["roots"] == [".github/workflows", ".gitignore", "appscan.json"] and guard["base"], guard
            write("apps/web/src/util.ts", "export const util = 4; /* c8 ignore next */\n")  # the fixer's suppression
            write("apps/web/src/app.ts", "export const app = 5;\n")                         # the fixer's real fix
            return await end_turn(provider, "t", guard, stage="e2e")

        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()), \
                patch.object(repo_files, "append_ledger_entry", _ledger):
            violations = asyncio.run(scenario_turn())
            assert asyncio.run(end_turn(provider, "t", None, stage="e2e")) == [], "no snapshot, nothing checked"
        assert read("apps/web/src/util.ts") == b"export const util = 3;\n", "reverted to the pre-turn tree, not to base"
        assert read("apps/web/src/legacy.ts") == b"export const legacy = 1; // istanbul ignore next\n", "pre-turn work kept"
        assert read("apps/web/src/app.ts") == b"export const app = 5;\n", "a legitimate fix is kept"
        assert len(violations) == 1 and "apps/web/src/util.ts: added suppression 'c8 ignore'" in violations[0], violations
        assert ledger == [{"stage": "e2e", "node": "fixer_guard", "guardrail_violations": violations}], ledger

        # The start file and CI: a turn that may not change the start file has it restored; with
        # start_file=True it is kept; a workflow is never kept.
        async def scenario_start_file(allowed: bool) -> list[str]:
            """A turn that writes appscan.json and adds a workflow; returns the violations."""
            guard = await begin_turn(provider, "t", app_auth={}, start_file=allowed)
            write(START_FILE, '{"processes": {}}\n')
            write(".github/workflows/x.yml", "on: push\n")
            return await end_turn(provider, "t", guard, stage="e2e")

        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()), \
                patch.object(repo_files, "append_ledger_entry", _ledger):
            frozen_out = asyncio.run(scenario_start_file(False))
            assert read(START_FILE) is None and read(".github/workflows/x.yml") is None, "both restored (absent before)"
            kept_out = asyncio.run(scenario_start_file(True))
        assert sorted(frozen_out) == [".github/workflows/x.yml is frozen for this fix (created) -- restored",
                                      "appscan.json is frozen for this fix (created) -- restored"], frozen_out
        assert kept_out == [".github/workflows/x.yml is frozen for this fix (created) -- restored"], kept_out
        assert read(START_FILE) == b'{"processes": {}}\n', "a boot-failure lap keeps its start-file fix"
        os.remove(os.path.join(tmp, START_FILE))
        with patch.object(repo_files, "append_ledger_entry", _ledger):
            _demo_agent_turn(provider, write, read)

        # A file the turn creates with a generated-code header (an EF migration's Designer.cs) keeps its
        # tool's pragmas; the same pragma added to an existing hand-written file is reverted.
        designer = "apps/api/Migrations/20261010120000_Init.Designer.cs"
        designer_text = "// <auto-generated />\n#pragma warning disable 612, 618\nnamespace Api.Migrations;\n"

        async def scenario_generated() -> list[str]:
            """A turn that creates a generated file with its tool's pragma and adds the same pragma to a
            hand-written file; returns the violations."""
            guard = await begin_turn(provider, "t", app_auth={})
            write(designer, designer_text)
            write("apps/api/Program.cs", "var app = 1;\n#pragma warning disable CS0618\n")
            return await end_turn(provider, "t", guard, stage="e2e")

        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()), \
                patch.object(repo_files, "append_ledger_entry", _ledger):
            violations = asyncio.run(scenario_generated())
        assert read(designer) == designer_text.encode(), "a new generated file is kept"
        assert read("apps/api/Program.cs") == b"var app = 1;\n", "an existing file's new pragma is reverted"
        assert len(violations) == 1 and "apps/api/Program.cs: added suppression '#pragma warning disable'" in violations[0], violations

        # R107, R133: a guarded turn under preserve (no admin auth-change acknowledgment) has the app's
        # own sign-in files (access_policy.sign_in_evidence_files) frozen: an edit is restored and
        # reported, and the rest of the fix is kept. With the acknowledgment the sign-in change is the
        # fixer's to make.
        evidence = [{"file": "middleware.ts", "signature": "clerkMiddleware"}]
        preserve = {"posture": "preserve", "policy_version": "1",
                    "detected": {"status": "detected", "kind": "custom", "evidence": evidence}}
        write("middleware.ts", "export default clerkMiddleware();\n")

        async def scenario_sign_in(app_auth: dict[str, Any]) -> list[str]:
            """A turn that drops the sign-in guard file and makes a legitimate fix, under the given sign-in
            settings; returns the violations."""
            guard = await begin_turn(provider, "t", app_auth=app_auth)
            write("middleware.ts", "export default function middleware() {}\n")  # drops the sign-in guard
            write("apps/web/src/app.ts", "export const app = 7;\n")                # a legitimate fix
            return await end_turn(provider, "t", guard, stage="e2e")

        with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()), \
                patch.object(repo_files, "append_ledger_entry", _ledger):
            violations = asyncio.run(scenario_sign_in(preserve))
            assert read("middleware.ts") == b"export default clerkMiddleware();\n", "the sign-in file is restored"
            assert read("apps/web/src/app.ts") == b"export const app = 7;\n", "the rest of the fix is kept"
            assert violations == ["middleware.ts is frozen for this fix (edited) -- restored"], violations
            assert asyncio.run(scenario_sign_in({**preserve, "auth_change_ack": {"acknowledged_by": "alice"}})) == []
        assert read("middleware.ts") == b"export default function middleware() {}\n", "an acknowledged sign-in change is kept"

        # A revert that cannot run raises -- never a violation reported as reverted while the suppression
        # stays in the tree for the next commit -- and so does a base read the test count depends on.
        class _Failing(_LocalShell):
            """The local shell, but any command or script containing the needle fails."""
            def __init__(self, root: str, needle: str) -> None:
                """Keeps the repo root and the text whose commands should fail."""
                super().__init__(root)
                self.needle = needle

            async def exec_in_sandbox(self, thread_id: str, command: str, **kw: Any) -> ExecResult:
                """Fails a command (or stdin script) containing the needle; runs everything else normally."""
                script = (kw.get("stdin") or b"").decode("utf-8") if command == "sh" else command
                if self.needle in script:
                    return ExecResult(1, "", f"simulated failure of {self.needle!r}")
                return await super().exec_in_sandbox(thread_id, command, **kw)

        async def scenario_failing(needle: str) -> None:
            """A turn with a suppression and a touched test file whose revert or base read fails at the needle;
            the guard must raise."""
            guard = await begin_turn(provider, "t", app_auth={})
            write("apps/web/src/app.ts", "export const app = 6; /* istanbul ignore next */\n")
            write("apps/web/src/a.test.ts", tests3 + "// touched, same three tests\n")
            await restore_and_check(_Failing(tmp, needle), "t", guard, base_sha=guard["base"])

        for needle in ("checkout-index -f --", "git show"):
            with patch.object(git_ops, "ensure_gitignore", AsyncMock()), patch.object(git_ops, "ignore_generated_files", AsyncMock()):
                try:
                    asyncio.run(scenario_failing(needle))
                except RuntimeError as exc:
                    assert needle in str(exc), exc
                else:
                    raise AssertionError(f"a failed {needle!r} must raise, not report a revert it never made")
            write("apps/web/src/app.ts", "export const app = 5;\n")
            write("apps/web/src/a.test.ts", tests3)

    _demo_fixer_vocabulary()
    print("fixer_guard self-check: ok")


def _demo_agent_turn(provider: Any, write: Any, read: Any) -> None:
    """freeze/thaw around a draft or README turn that writes the start file and a workflow: both restored, except
    the start file for the build stage's draft; restored to HEAD; no snapshot, nothing to do."""
    import asyncio

    async def turn(build_stage: bool) -> list[str]:
        """One such turn; returns the violations."""
        snap = await freeze(provider, "t", start_file=build_stage)
        write(START_FILE, '{"processes": {}}\n')
        write(".github/workflows/y.yml", "on: push\n")
        return await thaw(provider, "t", snap, stage="readme")

    assert len(asyncio.run(turn(False))) == 2 and read(START_FILE) is None
    assert asyncio.run(turn(True)) == [".github/workflows/y.yml is frozen for this fix (created) -- restored"]
    assert read(START_FILE) is not None and read(".github/workflows/y.yml") is None, "the build stage's draft keeps it"
    left = asyncio.run(freeze(provider, "t"))
    assert asyncio.run(thaw(provider, "t", left, stage="readme")) == [f"{START_FILE} is frozen for this fix (created) -- restored"]
    assert read(START_FILE) is None, "frozen as HEAD holds it: what an earlier turn left in the tree goes too"
    assert asyncio.run(thaw(provider, "t", None, stage="readme")) == []


def _demo_pure_parts() -> None:
    """Self-check of the pure helpers, and that suppression_checks' literal non-application names match repo_scan's."""
    from . import repo_scan
    from .gates.suppression_checks import NON_APPLICATION_DIR_NAMES

    # suppression_checks imports nothing project-local, so its .gitignore rule holds a literal copy
    # of the non-application names; the two must never drift.
    assert NON_APPLICATION_DIR_NAMES == frozenset(repo_scan._NON_APPLICATION_DIR_NAMES), (  # noqa: SLF001
        "gates/suppression_checks.NON_APPLICATION_DIR_NAMES drifted from repo_scan._NON_APPLICATION_DIR_NAMES"
    )

    # Pure parts.
    assert parse_name_status("M\ta.ts\nA\tb.ts\nD\tc.ts\nR087\told.ts\tnew.ts\n") == [
        ("M", "a.ts", None), ("A", "b.ts", None), ("D", "c.ts", None), ("R", "new.ts", "old.ts")]
    two_tests = "it('a', () => {\n  expect(1).toBe(1)\n})\nit('b', () => {\n  expect(2).toBe(2)\n})\n"
    assert test_case_count({"a.test.ts": two_tests}) == 2
    assert test_case_count({"a.test.ts": two_tests.replace("it('b'", "it.skip('b'")}) == 1, "a skip lowers the count"
    assert _roots([".ai-dev-workflow/**", "tests/b.spec.ts", "tests/b.spec.ts", "docs/"]) == [
        ".ai-dev-workflow", "docs", "tests/b.spec.ts"]
    assert _is_test_file("apps/web/src/a.test.ts") and not _is_test_file("apps/web/vitest.config.ts")


def _demo_local_sh() -> str:
    """The POSIX sh the self-check runs the guard scripts through (Git for Windows' own sh when sh is not
    on PATH); asserts git and sh exist."""
    import shutil
    from pathlib import Path

    sh = shutil.which("sh")
    git = shutil.which("git")
    if sh is None and git is not None:  # Git for Windows ships its sh next to git's cmd/ dir
        candidate = Path(git).resolve().parents[1] / "bin" / "sh.exe"
        sh = str(candidate) if candidate.exists() else None
    assert sh and git, "fixer_guard's self-check needs git and a POSIX sh on PATH (Git for Windows has one)"
    return sh


def _demo_fixer_vocabulary() -> None:
    """Every fixer before report_fix calls begin_turn, then the model turn, then end_turn before any commit,
    passing the run's app_auth; report_fix freezes the same sign-in files (source check)."""
    # The five fixers before report_fix hold their turn to the same vocabulary (spec 6.2(3), audit
    # ruling 10): begin_turn before the model turn, end_turn after it and before any commit. Each hands
    # begin_turn the run's app_auth, so the sign-in freeze (R107) reaches every one of them; report_fix
    # freezes the same files in its own snapshot.
    import inspect

    from . import e2e_nodes, graph, rebuild, report_gate_nodes, test_hardening_nodes

    for fixer in (rebuild.make_fix_node, e2e_nodes.e2e_fix_node, test_hardening_nodes.test_hardening_fix_node,
                  graph.make_verify_fix_node, graph._run_targeted_fix):  # noqa: SLF001
        source = inspect.getsource(fixer)
        begin, turn, end = source.find("fixer_guard.begin_turn("), source.find(".ainvoke("), source.find("fixer_guard.end_turn(")
        commit = source.find("commit_all(")
        assert -1 < begin < turn < end and (commit == -1 or end < commit), (fixer.__qualname__, begin, turn, end, commit)
        assert "app_auth=get_app_auth(state)" in source, fixer.__qualname__
    assert "access_policy.sign_in_evidence_files(get_app_auth(state))" in inspect.getsource(report_gate_nodes.report_fix_node)


if __name__ == "__main__":
    _demo()
