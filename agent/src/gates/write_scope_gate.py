"""P4's write-scope gate: the AC-to-tests stage only ever touches test files.

Enforced with a plain `git diff --name-only` against the baseline commit captured before the
stage's first draft attempt (graph.py's make_draft_node, StageSpec.capture_baseline_commit),
classified against a per-stack allowlist. Never trusts the model's own claim about what it
touched -- this has always been the authoritative check.

There used to be a "Layer 1" in front of it too: a `pre_tool_use_hook` (the old SDK-based Copilot
session, wired via P4's StageSpec.session_options) that fast-failed an out-of-scope tool call
before it ran. Neither current provider's CLI-exec turn has anything to translate that hook into
-- ClaudeChatModel's and CopilotChatModel's own `_agenerate_inner` just log a warning and proceed
when one is set -- so the wiring was removed from P4's StageSpec instead of firing that warning,
for no enforcement benefit, on every single ac-to-tests turn. This module was always the
authoritative layer regardless (a subagent's own tool or an MCP-exposed filesystem tool could
bypass a pre-tool-use hook even when one existed); it is simply the only layer now.
"""

from __future__ import annotations

import json
import logging
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from .. import config as workflow_config
from .. import repo_files, workflow_persistence
from ..repo_files import validate_repo_relative_path
from ..sandbox.provider import SandboxProvider
from .ac_coverage_gate import AC_COVERAGE_CHECKS
from .ac_residue_checks import _TEST_PATH_FILTER, check_screenshot_capture_mode
from .checks import Check, CheckLog
from .write_scope_checks import (
    _is_pipeline_owned,
    _is_test_path,
    _classify_e2e_paths,
    _has_non_e2e_test,
    is_plan_pipeline_owned,
    is_plan_scratch_path,
)

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from ..graph import VerificationResult

# _is_test_path, _is_pipeline_owned, is_plan_scratch_path, is_plan_pipeline_owned, and
# _classify_e2e_paths are imported from write_scope_checks above (Task 13) -- moved there unchanged
# so the same-turn Stop hook (check-ac-residue-stop.mjs) can call the REAL classifiers instead of a
# hand-ported JS copy. See that module's own docstring.

# A Playwright end-to-end spec: either it sits in an e2e directory, or it's the playwright config
# itself. Matched by LOCATION rather than by reading imports -- `tests/e2e/` is the convention this
# stage's own prompt mandates, and the coverage gate relies on the same split to exclude browser
# specs from a unit run. Kept here (not moved) -- only `_classify_e2e_paths`/`_has_non_e2e_test`
# (which close over it) needed to move for the hook; this module's own remaining e2e-content logic
# below still needs the raw pattern.
_E2E_PATH_RE = re.compile(r"(^|/)e2e(/|$)|(^|/)playwright\.config\.[jt]sx?$|\.e2e\.[jt]sx?$", re.IGNORECASE)

# Just the config file itself, any changed path -- used to locate it for the content check
# (check_screenshot_capture_mode, imported from ac_residue_checks above), separate from
# _E2E_PATH_RE's broader "is this an e2e-shaped path at all" question.
_PLAYWRIGHT_CONFIG_RE = re.compile(r"(^|/)playwright\.config\.[cm]?[jt]sx?$", re.IGNORECASE)


async def _looks_greenfield_for_node(provider: SandboxProvider, thread_id: str) -> bool:
    """Cheap disk-only proxy for tech_stack_signals.is_greenfield_repo's in-memory `app_scan`
    signal, which this module has no access to -- `deterministic_verify`'s signature (thread_id,
    content_dict, run_id, baseline_commit, provider, chat_provider) carries no `state`. No
    package.json anywhere outside node_modules means there is no existing node app to misplace the
    Playwright suite relative to -- the same "nothing scaffolded yet" case the ac-to-tests prompt's
    web-root segment answers with "use the repo root". A package.json that DOES exist somewhere,
    with tech-stack still reporting no confident root, is the genuinely ambiguous case instead
    (several real candidates, none obvious) -- this proxy tells the two apart without re-deriving
    app_discovery's own richer candidate/framework classification."""
    result = await provider.exec_in_sandbox(
        thread_id,
        "find . -maxdepth 4 -name package.json -not -path '*/node_modules/*' -not -path './.git/*' | head -1",
        runs_as="agent:verify",
    )
    return not (result.stdout or "").strip()


async def _resolve_web_root(provider: SandboxProvider, thread_id: str) -> tuple[str | None, bool]:
    """(resolved_root, strict) -- the SAME tech-stack `convention_root` the ac-to-tests prompt's
    web-root segment resolves (graph.py's `_web_root_segment_message`), read here from the repo's
    own approved/draft tech-stack record on disk (same "no state access, read from disk instead"
    workaround `_stack_has_ui` above already uses, for the same reason).

    `strict` is True when there is a single confidently-known root to check membership against
    (tech-stack resolved one, or nothing is scaffolded yet so the repo root is the only correct
    answer) and False for the ambiguous-multi-root case, where this gate falls back to the old
    loose heuristic rather than guessing which of several real roots is the intended one."""
    from ..tech_stack_signals import convention_root

    tech_stack: dict[str, Any] = {}
    for path in (workflow_persistence.TECH_STACK_APPROVED_PATH, workflow_persistence.TECH_STACK_DRAFT_PATH):
        raw = await repo_files.read_repo_file(provider, thread_id, path)
        if raw is None:
            continue
        try:
            tech_stack = json.loads(raw)
        except json.JSONDecodeError:
            continue
        break

    root = convention_root(tech_stack, "node")
    if root is not None:
        return root, True
    if await _looks_greenfield_for_node(provider, thread_id):
        return "", True
    return None, False


async def _e2e_dir_is_gitignored(provider: SandboxProvider, thread_id: str, resolved_root: str) -> bool:
    """Best-effort "ignored" diagnosis (the note's fourth case, distinct from a genuine miss): does
    a `.gitignore` rule swallow anything written at the expected e2e directory, so a real write
    would never show up in `changed_paths` (git diff/ls-files both exclude ignored paths) at all.
    Probes a synthetic filename rather than the bare directory -- `git check-ignore` on a directory
    path alone does not reliably match a rule anchored to files within it."""
    expected_dir = f"{resolved_root}/tests/e2e" if resolved_root else "tests/e2e"
    probe_path = f"{expected_dir}/__aidw_e2e_ignore_probe__.spec.ts"
    # As the agent: the probe path is built from a tech-stack record the agent can write, and a
    # platform command refuses some agent-chosen names outright (R2).
    result = await provider.exec_in_sandbox(thread_id, f"git check-ignore -q {shlex.quote(probe_path)}", runs_as="agent:verify")
    return result.ok


async def _disk_e2e_state(
    provider: SandboxProvider, thread_id: str, resolved_root: str | None
) -> tuple[bool, str, str | None]:
    """Whether a correctly-placed Playwright spec EXISTS anywhere in the repo (tracked OR untracked),
    not merely in this stage's diff -- plus the on-disk playwright.config path. Returns the same
    (has_e2e, diagnosis) shape as `_classify_e2e_paths`.

    e2e presence is "the e2e stage has a browser spec to run", a fact about the repo, not about which
    lap or commit introduced the file. A spec the `r_ac_to_tests` scaffold step committed (or a prior
    lap left) is UNCHANGED since this re-entered stage's baseline, so `git diff <baseline>` never
    lists it and it is absent from `real_changes` though it sits at the expected path -- without this
    whole-tree read the gate reports a spec that is right where it looks as "missing" and the stage
    loops on a write it already has (observed live: run 695e0878, scaffold commit 491f2cc). The diff
    view still drives the e2e-ONLY (pyramid) check and `AC_WROTE_TESTS` still guards that this lap
    wrote something, so a lap that writes nothing is still caught."""
    result = await provider.exec_in_sandbox(
        thread_id, "git ls-files && git ls-files --others --exclude-standard", runs_as="agent:verify",
    )
    repo_paths = sorted({line.strip() for line in (result.stdout or "").splitlines() if line.strip()})
    has_e2e, diagnosis = _classify_e2e_paths(repo_paths, resolved_root)
    config_path = next((p for p in repo_paths if _PLAYWRIGHT_CONFIG_RE.search(p)), None)
    return has_e2e, diagnosis, config_path


async def _stack_has_ui(provider: SandboxProvider, thread_id: str) -> bool:
    """UI-framework signal read from the repo's own approved tech-stack record.

    Read from disk rather than from this stage's content_dict, which holds the ac-to-tests draft and
    has no tech_stack key. Uses the same `frameworks_have_ui` helper as e2e's gate and P3's wireframe
    requirement, so all three agree on what "has a UI" means. Fails OPEN (False) when the record is
    unreadable -- an unreadable artifact must not be reported as a missing browser test.
    """
    from ..tech_stack_signals import declared_frameworks, frameworks_have_ui

    return frameworks_have_ui(await declared_frameworks(provider, thread_id))


@dataclass(frozen=True)
class WriteScopeOutcome:
    """The write-scope check's result: whether it passed, the violating and changed paths, and what was
    reverted (with where copies were kept)."""
    passed: bool
    violating_paths: list[str]
    changed_paths: list[str]
    reverted_paths: list[str] = field(default_factory=list)
    # Non-empty exactly when reverted_paths is: where a COPY of each reverted/deleted path's
    # content survives, for a human (or the model, next lap) to confirm a true scope violation
    # versus this gate's 3-language-family test-path regex missing a legitimate test in an
    # unrecognized language (Go, Rust, Java, Ruby, ...). See check_write_scope's docstring.
    quarantine_dir: str = ""


async def _drop_retirement_deletes(
    provider: SandboxProvider, thread_id: str, baseline_commit: str, violating: list[str],
) -> list[str]:
    # Retirement carve-out: deleting a test file for a RETIRED criterion is exactly what the
    # residue check demands, but on a stack _ALL_PATTERNS doesn't recognize (Go, Rust, Java
    # outside tests/) the deletion classifies as a violation and the revert below would restore
    # the file -- an infinite fight between two deterministic checks. A deleted path whose
    # baseline content names a retired AC id is therefore in-scope by definition.
    """The violations left after removing deletions of test files for retired criteria, which the residue
    check requires and so are in scope by definition."""
    from .. import spec_ledger
    from ..test_results import ac_ids_in_name

    retired_ids = {
        e["id"]
        for e in await spec_ledger.load_ledger(provider, thread_id)
        if e.get("kind") == "acceptance_criterion" and e.get("status") == "retired"
    }
    if not retired_ids:
        return violating
    still_violating = []
    for p in violating:
        validate_repo_relative_path(p)
        # Platform git, so the baseline content is the platform's; the agent-chosen path
        # rides stdin, never the command, which a platform exec refuses for some names (R2).
        probe = await provider.exec_in_sandbox(
            thread_id,
            'IFS= read -r p; if [ -e "$p" ]; then echo __EXISTS__; '
            f'else git show {shlex.quote(baseline_commit)}:"$p" 2>/dev/null; fi',
            runs_as="platform", stdin=f"{p}\n".encode(),
        )
        out = probe.stdout or ""
        if "__EXISTS__" not in out.splitlines()[:1] and any(
            set(ac_ids_in_name(line)) & retired_ids for line in out.splitlines()
        ):
            logger.info("write-scope gate: allowing retirement delete of %s (thread %s)", p, thread_id)
            continue
        still_violating.append(p)
    return still_violating


async def _quarantine_and_revert(
    provider: SandboxProvider, thread_id: str, violating: list[str], quarantine_dir: str,
) -> bool:
    """Copy each violating path into `quarantine_dir`, then revert it: True once every step ran ok."""
    quoted = " ".join(shlex.quote(p) for p in violating)
    # Three steps, each as whoever may do it (Auth Phase 3a, R5/R2). The copy as the agent: cp
    # follows a link, and as vscode a link to a platform secret would copy it into the tree. No
    # revert without the quarantine dir; a path that won't copy (a deleted file) is no reason to stop.
    quarantined = await provider.exec_in_sandbox(
        thread_id,
        f"mkdir -p {shlex.quote(quarantine_dir)} || exit 1; "
        f"for p in {quoted}; do "
        f"mkdir -p \"{quarantine_dir}/$(dirname -- \"$p\")\" && cp -f -- \"$p\" \"{quarantine_dir}/$p\" 2>/dev/null; done; exit 0",
        runs_as="agent",
    )
    if not quarantined.ok:
        return False
    # A tracked path back to its committed state by platform git -- only it may write the index --
    # with the paths on stdin (a platform command refuses some agent-chosen names, R2), each a
    # literal path, never a glob; an untracked one is printed back for the agent to remove.
    restored = await provider.exec_in_sandbox(
        thread_id,
        "export GIT_LITERAL_PATHSPECS=1; rc=0; while IFS= read -r p; do "
        "if git ls-files --error-unmatch -- \"$p\" >/dev/null 2>&1; then git checkout -- \"$p\" || rc=1; "
        "else printf '%s\\n' \"$p\"; fi; done; exit $rc",
        runs_as="platform", stdin="".join(f"{p}\n" for p in violating).encode(),
    )
    untracked = [p for p in (restored.stdout or "").splitlines() if p in violating]
    if untracked and restored.ok:
        # rm -rf as the agent: never vscode's through a link the agent planted in a parent dir.
        restored = await provider.exec_in_sandbox(
            thread_id, "rm -rf -- " + " ".join(shlex.quote(p) for p in untracked), runs_as="agent",
        )
    return bool(restored.ok)


async def check_write_scope(
    provider: SandboxProvider,
    thread_id: str,
    baseline_commit: str | None,
    run_id: str = "unknown",
    is_in_scope: Callable[[str], bool] = _is_test_path,
    is_pipeline_owned: Callable[[str], bool] = _is_pipeline_owned,
) -> WriteScopeOutcome:
    """`is_in_scope`/`is_pipeline_owned` default to ac-to-tests' own predicates (zero behavior
    change for its existing callers). File-based-editing plan, Part 2 sect. 7: the plan stage
    passes `is_plan_scratch_path`/`is_plan_pipeline_owned` instead -- same mechanism, a different
    allowlist, since plan now legitimately writes real content under `.ai-dev-workflow/plan/`
    where ac-to-tests never writes under `.ai-dev-workflow/` at all."""
    if baseline_commit is None:
        # No baseline captured (e.g. this draft never actually ran against a sandbox) -- nothing
        # to diff against, so nothing to flag. StageSpec.capture_baseline_commit guarantees this
        # is set on every real run; a None here means the stage's own precondition wasn't met,
        # which is a bug in wiring, not a content problem -- fail open rather than false-positive.
        return WriteScopeOutcome(passed=True, violating_paths=[], changed_paths=[], reverted_paths=[])

    # Untracked files MUST be included: the draft's brand-new test files are exactly that until
    # a later stage commits them, and `git diff <commit>` alone never lists untracked paths --
    # observed live (headless run 3): changed_paths showed only the ledger while five new test
    # files sat invisible, which both misreports the stage and would let untracked non-test
    # writes slip past the scope rule entirely.
    result = await provider.exec_in_sandbox(
        thread_id,
        f"git diff --name-only {baseline_commit} -- . && git ls-files --others --exclude-standard",
        runs_as="platform",
    )
    changed_paths = sorted({line.strip() for line in (result.stdout or "").splitlines() if line.strip()})
    violating = [p for p in changed_paths if not is_in_scope(p) and not is_pipeline_owned(p)]
    if violating:
        violating = await _drop_retirement_deletes(provider, thread_id, baseline_commit, violating)
    if not violating:
        return WriteScopeOutcome(passed=True, violating_paths=[], changed_paths=changed_paths, reverted_paths=[])

    # Deterministic remediation instead of feedback the model cannot act on: the draft session
    # has create/edit tools but NO delete and NO bash, so "revert these files" deadlocked the
    # stage at the verify cap (observed live, headless run 5: two helper .sh scripts at the repo
    # root). The gate enforces its own contract -- untracked out-of-scope files are removed,
    # tracked ones restored to their committed state -- and the stage proceeds on what remains.
    #
    # A COPY is quarantined under .ai-dev-workflow/quarantine/ (already pipeline-owned, so it
    # never re-triggers this same check next lap) before the revert runs. This is a copy-then-
    # revert, never a plain move: a *tracked* file that was only moved (not reverted) would still
    # show up as a deletion against baseline_commit in every future git diff -- the model has no
    # way to "fix" a deletion of a file it correctly should not have touched, so that would
    # deadlock exactly like the original no-revert-at-all design did, just via a different path.
    # Reverting to baseline is still what makes the violation disappear; quarantining only stops
    # that revert from being silent, unrecoverable data loss when the "violation" is actually a
    # legitimate test file in a language this gate's regex doesn't recognize.
    for path in violating:
        validate_repo_relative_path(path)
    quarantine_dir = f".ai-dev-workflow/quarantine/{run_id}"
    failed = WriteScopeOutcome(passed=False, violating_paths=violating, changed_paths=changed_paths, reverted_paths=[])
    if not await _quarantine_and_revert(provider, thread_id, violating, quarantine_dir):
        return failed
    logger.info(
        "write-scope gate quarantined+reverted out-of-scope paths for thread_id=%s: %s -> %s",
        thread_id, violating, quarantine_dir,
    )
    return WriteScopeOutcome(
        passed=True, violating_paths=[], changed_paths=changed_paths, reverted_paths=violating, quarantine_dir=quarantine_dir
    )


async def prune_emptied_test_files(
    provider: SandboxProvider, thread_id: str, baseline_commit: str | None, content_dict: dict[str, Any] | None = None
) -> list[str]:
    """Deletes every test file this run emptied, and drops it from the suite's `test_files` list.
    Returns the deleted paths.

    The retired-criterion contract: remove the retired id's test cases, and when a file is left with
    none, empty it. This stage deliberately has no delete tool and no shell (graph.py's ac-to-tests
    session_options), and an emptied file cannot stay: a runner that discovers it errors on a file
    with zero tests (Vitest: "No test suite found"). The prompt used to ask for a placeholder test
    naming the retired id instead, which the retired-residue check then failed by construction.

    "Emptied" means whitespace-only now and NOT whitespace-only at the baseline -- never "declares
    no test our parser recognises", which would delete real tests written in a style the parser
    doesn't know (`test.each(...)`, an unsupported framework). Helper files are never emptied by a
    retirement, so they are never touched. Dropping the path from `test_files` keeps the red gate
    from holding the run to a planned file that no longer exists (rebuild._planned_test_files)."""
    if baseline_commit is None:
        return []
    base = shlex.quote(baseline_commit)
    listed = await provider.exec_in_sandbox(
        thread_id,
        f"git diff --name-only --diff-filter=M {base} -- . | {_TEST_PATH_FILTER} | while IFS= read -r f; do "
        "grep -q '[^[:space:]]' -- \"$f\" 2>/dev/null && continue; "
        f"git show {base}:\"$f\" 2>/dev/null | grep -q '[^[:space:]]' && printf '%s\\n' \"$f\"; "
        "done; true",
        runs_as="agent:verify",  # reads the agent's test files (R5); an emptied file is the agent's to make anyway
    )
    emptied = [p.strip() for p in (listed.stdout or "").splitlines() if p.strip() and _is_test_path(p.strip())]
    if not emptied:
        return []
    for path in emptied:
        validate_repo_relative_path(path)
    # Platform git (the index is the platform's), the paths on stdin as literal paths: a platform
    # command refuses some agent-chosen names (R2), and a `[id]` route dir is a name, not a glob.
    removed = await provider.exec_in_sandbox(
        thread_id, "GIT_LITERAL_PATHSPECS=1 xargs -r -d '\\n' git rm -q -f --",
        runs_as="platform", stdin="".join(f"{p}\n" for p in emptied).encode(),
    )
    if not removed.ok:
        logger.warning("prune_emptied_test_files: git rm failed for %s (thread %s)", emptied, thread_id)
        return []
    logger.info("pruned emptied test files for thread_id=%s: %s", thread_id, emptied)
    if content_dict is not None and isinstance(content_dict.get("test_files"), list):
        content_dict["test_files"] = [
            f for f in content_dict["test_files"] if not (isinstance(f, dict) and f.get("path") in emptied)
        ]
    return emptied


# Task 8: one line per real rejection branch inside verify_ac_to_tests below, in plain English a
# model can act on -- not a restatement of the Python. Nine distinct reasons, not five: the four
# `check_*` provenance calls folded into one `protection_problems` list (~lines 292-297) are each
# an independent rejection reason in their own right, not one "retired-AC" umbrella.
AC_TO_TESTS_HARD_RULES: tuple[str, ...] = (
    "Only create or edit test files, test configs, and test setup files here -- anything else you "
    "write is out of this stage's scope; it will be detected against the pre-stage baseline and "
    "reverted, and the stage fails outright on the rare case that revert itself cannot succeed.",
    "Never modify the spec ledger -- it is pipeline-owned truth, not yours to write; any change you "
    "make to it is treated as tampering, gets reverted, and fails this stage.",
    "Remove the test cases for any acceptance criterion id that has been retired from the "
    "Specification -- a retired criterion may not still be named by a test file. If that leaves a "
    "file with no other test, delete every line of it (leave it empty); the pipeline deletes an "
    "emptied test file. Never leave a placeholder test that names the retired id.",
    "Delete the test cases for any acceptance criterion id that is deferred and was never actually "
    "built -- parked, undelivered scope may not be dragged in by a failing test that names it.",
    "Never delete or rename the tests for an acceptance criterion that is already completed (has a "
    "coded_run_id and recorded test_ids in the ledger) -- its regression tests must keep being named "
    "by some test file on disk.",
    "You must actually create/edit the test files with your file tools before you answer -- a "
    "structured response that only describes tests, with no matching write call, fails this stage.",
    "Do not write only Playwright end-to-end specs -- a suite made of e2e alone proves nothing below "
    "the UI and is rejected; add unit and/or integration/subcutaneous tests for the same criteria too.",
    "If this stack has a UI framework, you must also write at least one real Playwright end-to-end "
    "spec under tests/e2e/ (with a working playwright.config.ts) -- a UI stack with zero browser "
    "tests is rejected.",
    "Your playwright.config.ts's `use` block must set `screenshot: 'on'` -- Playwright's default "
    "(only-on-failure) captures nothing for a passing suite, and the e2e stage's wireframe-coverage "
    "gate needs a screenshot from every test, pass or fail, to verify each wireframed screen.",
)


# Per-sub-check rows for verify_ac_to_tests (gates/checks.py), in execution order.
AC_WRITE_SCOPE = Check(
    "ac_tests.write_scope", "Only test files changed",
    "This stage may only create or edit tests and their config. Anything else is copied to a "
    "quarantine folder and reverted; the check fails only if that revert itself fails.",
    "blocking",
)
AC_LEDGER_INTEGRITY = Check(
    "ac_tests.ledger_integrity", "Spec ledger untouched",
    "The spec ledger is the pipeline's record of every requirement. Editing it here is tampering, so "
    "any change is reverted and the attempt fails.",
    "collected",
)
AC_RETIRED_RESIDUE = Check(
    "ac_tests.retired_residue", "No tests for retired criteria",
    "Criteria removed from the Specification must not still be named by a test, or the build would "
    "keep chasing requirements that no longer exist.",
    "collected",
)
AC_DEFERRED_RESIDUE = Check(
    "ac_tests.deferred_residue", "No tests for deferred criteria",
    "Criteria that were deferred and never built must not be named by a test -- a failing test would "
    "drag parked scope into this ticket.",
    "collected",
)
AC_COMPLETED_PROTECTION = Check(
    "ac_tests.completed_protection", "Delivered criteria keep their tests",
    "Criteria already delivered keep their regression tests. Deleting or renaming them would let a "
    "later change silently break shipped behaviour.",
    "collected",
)
AC_WROTE_TESTS = Check(
    "ac_tests.wrote_tests", "Test files written",
    "The model actually wrote test files to disk, rather than only describing them in its answer.",
    "collected", condition="only when some criteria still need tests",
)
AC_NOT_E2E_ONLY = Check(
    "ac_tests.not_e2e_only", "Tests below the UI",
    "The suite includes unit or integration tests, not only browser tests. Browser tests alone "
    "cannot prove the rules beneath the UI and are slow and brittle.",
    "collected", condition="only when some criteria still need tests",
)
AC_E2E_SPEC = Check(
    "ac_tests.e2e_spec_present", "Browser test present",
    "A project with a user interface has at least one Playwright end-to-end spec where Playwright "
    "will find it, so the running app is exercised through a real browser.",
    "collected", condition="only for apps with a user interface, when some criteria still need tests",
)
AC_SCREENSHOT_ON = Check(
    "ac_tests.screenshot_on", "Screenshots on every test",
    "The Playwright config sets screenshot: 'on', so passing tests still capture the screenshots "
    "the later visual review of each wireframed screen depends on.",
    "collected", condition="only when the browser-test configuration changed",
)
VERIFY_CHECKS: tuple[Check, ...] = (
    AC_WRITE_SCOPE, AC_LEDGER_INTEGRITY, AC_RETIRED_RESIDUE, AC_DEFERRED_RESIDUE, AC_COMPLETED_PROTECTION,
    AC_WROTE_TESTS, AC_NOT_E2E_ONLY, AC_E2E_SPEC, AC_SCREENSHOT_ON, *AC_COVERAGE_CHECKS,
)


async def _no_eligible_work(provider: SandboxProvider, thread_id: str, ledger_entries: list[dict[str, Any]]) -> bool:
    """True when the approved specification exists and none of its own criteria still need tests."""
    from .. import spec_ledger

    own_ac_ids: set[str] = set()
    raw_spec = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.SPECIFICATION_APPROVED_PATH)
    if raw_spec is not None:
        try:
            own_ac_ids = spec_ledger.own_ac_ids_from_specification(json.loads(raw_spec))
        except json.JSONDecodeError:
            pass
    return raw_spec is not None and not spec_ledger.eligible_ac_ids(ledger_entries, own_ac_ids)


def _check_test_pyramid(
    real_changes: list[str], no_eligible_work: bool, log: CheckLog,
    content_problems: list[str], content_report: dict[str, Any],
) -> None:
    # Test-pyramid check: a suite made only of Playwright e2e specs means the stage stopped at
    # the outermost layer. Observed live -- one `apps/web/tests/e2e/*.spec.ts` and nothing
    # else, for every AC, because a user-facing criterion always "needs a browser" under the
    # skill's own heuristic. That suite is slow, brittle, and proves no rule below the UI; it
    # also leaves the coverage gate with nothing instrumentable, since a unit runner cannot
    # execute Playwright specs. Enforced here rather than left to the prompt, which the model
    # can silently ignore.
    """Records the wrote-tests row, and fails the stage when every test written is a Playwright e2e spec (no
    layer below the UI was tested)."""
    if not no_eligible_work:
        log.passed(AC_WROTE_TESTS, f"{len(real_changes)} file(s) changed")
    if not _has_non_e2e_test(real_changes) and not no_eligible_work:
        log.failed(AC_NOT_E2E_ONLY, "every test written is a Playwright end-to-end spec")
        content_problems.append(
            "Every test you wrote is a Playwright end-to-end spec. A browser test cannot prove "
            "the rules beneath the UI, and a unit runner cannot execute it, so this suite is "
            "not acceptable on its own. Add tests BELOW the UI for the same criteria and keep "
            "e2e for genuine user journeys: unit tests for logic/validation/state rules, and "
            "integration or subcutaneous tests (API/service layer, no browser) for workflows. "
            "You may create these without touching any dependency manifest -- a .NET test "
            "project (e.g. apps/api.Tests/Api.Tests.csproj plus *Tests.cs) and/or JS/TS "
            "*.test.ts files with a vitest.config.ts run on the sandbox's baked runners."
        )
        content_report["e2e_only"] = True
    elif not no_eligible_work:
        log.passed(AC_NOT_E2E_ONLY)


def _missing_e2e_problem(diagnosis: str, where: str) -> str:
    """The feedback for a UI stack with no Playwright spec the gate can see."""
    diagnosis_line = {
        "missing": "Check the working tree before you answer again: no Playwright spec exists yet.",
        "misplaced": (
            f"A file that looks like an e2e spec exists, but not {where} -- Playwright's "
            "`testDir: './tests/e2e'` will never discover or run it from wherever it actually "
            "landed, so it does not count."
        ),
        "ignored": (
            f"A `.gitignore` rule swallows anything written {where}, so even a real write "
            "there would never be tracked -- fix the ignore rule (or write elsewhere it "
            "isn't ignored) rather than rewriting the same spec again."
        ),
    }[diagnosis]
    return (
        "You did NOT write a Playwright spec that this gate can see. Previous attempts "
        "reported \"Added required Playwright e2e skeleton files beside the web app "
        "(config + spec)\" four times in a row while making no write call for either "
        "file, so a claim like that is not evidence -- only a real file at the exact "
        "expected path is.\n\n"
        f"{diagnosis_line}\n\n"
        f"This stack has a UI framework but has no working Playwright end-to-end spec "
        f"{where}. The running app is never exercised through a browser, and the e2e "
        "stage has nothing to run -- so the merge is blocked for missing visual evidence "
        "no matter how good the unit tests are. Add a playwright.config.ts beside the "
        f"web app plus at least one spec {where} covering the primary user journeys. "
        "Import from '@playwright/test' in BOTH the config and the specs (mixing that "
        "with 'playwright/test' loads two runner copies and playwright refuses to run), "
        "set screenshot: 'on', take baseURL from process.env.BASE_URL, and locate "
        "elements with getByTestId. Keep the tests below the UI that you already wrote."
    )


async def _check_screenshot_on(
    provider: SandboxProvider, thread_id: str, real_changes: list[str], disk_config_path: str | None,
    log: CheckLog, content_problems: list[str], content_report: dict[str, Any],
) -> None:
    # A real e2e spec exists, but `screenshot: 'on'` (mandated by this stage's own
    # prompt -- ac_to_tests_draft.md, ac_to_tests_greenfield_segment.md) was, until
    # now, only ever REQUESTED, never verified: Playwright's default
    # (only-on-failure) silently captures nothing for a passing suite, which starves
    # the e2e stage's wireframe-coverage gate (e2e_nodes.py) of the visual evidence it
    # needs to match a passing test back to a wireframed screen. Checked here, on the
    # actual file content, not the model's claim of having written it.
    """Fails the stage when the Playwright config does not set `screenshot: 'on'`, read from the actual file,
    not the model's claim."""
    config_path = next(
        (p for p in real_changes if _PLAYWRIGHT_CONFIG_RE.search(p)), None,
    ) or disk_config_path  # a scaffold-committed config is unchanged since baseline too
    if config_path is None:
        log.skipped(AC_SCREENSHOT_ON, "Playwright config not changed")
        return
    config_source = await repo_files.read_repo_file(provider, thread_id, config_path)
    if config_source is None:
        log.skipped(AC_SCREENSHOT_ON, f"{config_path} unreadable")
    elif check_screenshot_capture_mode(config_source):
        log.passed(AC_SCREENSHOT_ON, config_path)
    else:
        log.failed(AC_SCREENSHOT_ON, f"{config_path} does not set screenshot: 'on'")
        content_problems.append(
            f"`{config_path}` does not set `screenshot: 'on'` in its `use` block -- "
            "Playwright's default (`only-on-failure`) captures nothing for a passing "
            "suite. Add `screenshot: 'on'` to `use` so passing tests still yield "
            "visual evidence; the e2e stage's wireframe-coverage gate depends on it."
        )
        content_report["missing_screenshot_on"] = True


async def _check_e2e_spec(
    provider: SandboxProvider, thread_id: str, real_changes: list[str], log: CheckLog,
    content_problems: list[str], content_report: dict[str, Any],
) -> None:
    """The UI-stack half of verify_ac_to_tests: a visible Playwright spec, then `screenshot: 'on'`."""
    resolved_root, strict = await _resolve_web_root(provider, thread_id)
    has_e2e, diagnosis = _classify_e2e_paths(real_changes, resolved_root if strict else None)
    disk_config_path: str | None = None
    if not has_e2e:
        # The spec may already exist on disk (committed by the r_ac_to_tests scaffold, or
        # left by a prior lap), which makes it unchanged since this re-entered stage's
        # baseline and so absent from real_changes though it is right at the expected path.
        # Presence is a whole-repo fact (see _disk_e2e_state), so consult the tree before
        # declaring it missing and looping on a write the stage already has.
        disk_has_e2e, disk_diagnosis, disk_config_path = await _disk_e2e_state(
            provider, thread_id, resolved_root if strict else None,
        )
        if disk_has_e2e:
            has_e2e, diagnosis = True, "present"
        else:
            diagnosis = disk_diagnosis  # the whole-repo view is more accurate than the diff-only one
    if not has_e2e:
        if strict and diagnosis == "missing" and await _e2e_dir_is_gitignored(provider, thread_id, resolved_root or ""):
            diagnosis = "ignored"
        where = (
            f"under `{resolved_root}/tests/e2e/`" if resolved_root else "under the repo root's `tests/e2e/`"
        )
        content_problems.append(_missing_e2e_problem(diagnosis, where))
        content_report["missing_e2e"] = True
        content_report["e2e_diagnosis"] = diagnosis
        log.failed(AC_E2E_SPEC, f"{diagnosis}: no Playwright spec {where}")
        log.skipped(AC_SCREENSHOT_ON, "no browser test present")
    else:
        log.passed(AC_E2E_SPEC)
        await _check_screenshot_on(
            provider, thread_id, real_changes, disk_config_path, log, content_problems, content_report,
        )


async def _check_protections(
    provider: SandboxProvider, thread_id: str, baseline_commit: str | None, ledger_entries: list[dict[str, Any]],
    log: CheckLog,
) -> list[str]:
    """The provenance protections' rows -- the ledger untampered, retired and deferred criteria's tests
    gone, completed criteria's tests untouched -- and all their problems, in that order."""
    from .ac_coverage_gate import (
        check_completed_ac_protection,
        check_deferred_ac_residue,
        check_ledger_integrity,
        check_retired_ac_residue,
    )

    protection_problems: list[str] = []
    for check, problems in (
        (AC_LEDGER_INTEGRITY, await check_ledger_integrity(provider, thread_id)),
        (AC_RETIRED_RESIDUE, await check_retired_ac_residue(provider, thread_id, ledger_entries)),
        (AC_DEFERRED_RESIDUE, await check_deferred_ac_residue(provider, thread_id, ledger_entries)),
        (AC_COMPLETED_PROTECTION, await check_completed_ac_protection(provider, thread_id, baseline_commit, ledger_entries)),
    ):
        if problems:
            log.failed(check, "; ".join(problems))
        else:
            log.passed(check)
        protection_problems += problems
    return protection_problems


async def _check_content(
    provider: SandboxProvider, thread_id: str, real_changes: list[str], no_eligible_work: bool, log: CheckLog,
) -> tuple[list[str], dict[str, Any]]:
    """The content checks on this lap's real changes: that test files were written at all, then the test
    pyramid and, on a UI stack, the e2e spec and `screenshot: 'on'` -- each skipped, with its reason,
    when it does not apply. Returns (content problems, content report)."""
    wrote_nothing_real = not real_changes and not no_eligible_work

    content_problems: list[str] = []
    content_report: dict[str, Any] = {}

    if no_eligible_work:
        for check in (AC_WROTE_TESTS, AC_NOT_E2E_ONLY, AC_E2E_SPEC, AC_SCREENSHOT_ON):
            log.skipped(check, "no criteria still need tests")
    if wrote_nothing_real:
        log.failed(AC_WROTE_TESTS, "no changes beyond pipeline artifacts")
        for check in (AC_NOT_E2E_ONLY, AC_E2E_SPEC, AC_SCREENSHOT_ON):
            log.skipped(check, "no test files written")
        # A precondition, not an independent content check (2026-09-07 audit): with no real test
        # file to look at, the pyramid-shape and missing-e2e checks below are meaningless -- both
        # would misfire against an empty change set (an empty list has no non-e2e test AND no e2e
        # spec), so they only run in the `else` branch, matching the original early-return order.
        content_problems.append(
            "You created NO test files -- the working tree has no changes beyond pipeline "
            "artifacts. Your structured response is metadata ABOUT files; the files "
            "themselves must be written to disk with your file tools (create/edit) BEFORE "
            "you respond. Write the actual test files now."
        )
    else:
        _check_test_pyramid(real_changes, no_eligible_work, log, content_problems, content_report)

        # The mirror of the check above: a UI stack that wrote NO browser test at all. Both
        # directions are enforced because each alone is satisfiable while dodging the other --
        # e2e-only stops at the outermost layer, and no-e2e leaves the running app unproven and
        # (just as concretely) leaves the e2e stage with nothing to run, which is how every
        # delivered branch ended up with zero screenshots and a blocked merge. Independent of the
        # pyramid check above (a different aspect of the same test set), so both are reported
        # together when they both fire instead of costing two laps.
        if not no_eligible_work and await _stack_has_ui(provider, thread_id):
            await _check_e2e_spec(provider, thread_id, real_changes, log, content_problems, content_report)
        elif not no_eligible_work:
            log.skipped(AC_E2E_SPEC, "stack has no UI framework")
            log.skipped(AC_SCREENSHOT_ON, "stack has no UI framework")
    return content_problems, content_report


async def verify_ac_to_tests(
    thread_id: str, content_dict: dict[str, Any], run_id: str, baseline_commit: str | None, provider: SandboxProvider,
    chat_provider: str, lap: int = 0, _audit_ran_this_lap: bool = True, *, log: CheckLog | None = None,
    state: Mapping[str, Any] | None = None,
) -> "VerificationResult":
    """Combines the write-scope check above with the AC-coverage check (ac_coverage_gate.py) into
    one VerificationResult, since both answer the same question -- "is P4's output acceptable" --
    not two independently useful checks. Imported lazily to avoid a module-load-time cycle with
    graph.py (which imports this module).

    `chat_provider` (this run's own pinned `state["provider"]`, Ruling 4) is threaded straight
    through to check_ac_coverage below, which needs it for its own stack_runner.run_and_report
    call -- named distinctly from `provider` (the pre-existing SandboxProvider connection object)
    to avoid colliding with it.

    `lap` (session-poisoning fix): this stage's own verify_cycle_count, threaded through to
    check_ac_coverage's own run_and_report call below so a re-run of ac-test-run on a later redraft
    lap gets a fresh session instead of --resuming every prior lap's growing one. Defaults to 0 so
    the many direct-call self-checks/fakes in this file's and ac_coverage_gate.py's own _demo()s
    that don't pass it keep working unchanged.

    `log` receives one row per sub-check evaluated (VERIFY_CHECKS), shared with check_ac_coverage;
    None = a fresh log. Every returned VerificationResult carries its rows in `checks`."""
    if log is None:
        log = CheckLog("ac-to-tests_verify", VERIFY_CHECKS)
    from .. import spec_ledger
    from ..graph import VerificationResult
    from .ac_coverage_gate import check_ac_coverage

    write_scope = await check_write_scope(provider, thread_id, baseline_commit, run_id)
    if not write_scope.passed:
        # Only reachable when the gate's own auto-revert failed -- in-scope violations are
        # remediated deterministically (removed/restored), never bounced back to the model,
        # which has no delete tool and no bash to act on such feedback.
        log.failed(AC_WRITE_SCOPE, "could not auto-revert: " + "; ".join(write_scope.violating_paths))
        return VerificationResult(
            passed=False,
            feedback=(
                "These files are outside the test-only write scope for this stage and could not "
                f"be auto-reverted: {write_scope.violating_paths}. Only test files may be created "
                "or modified here."
            ),
            report={"violating_paths": write_scope.violating_paths, "changed_paths": write_scope.changed_paths},
            checks=[r.to_dict() for r in log.results()],
        )
    log.passed(
        AC_WRITE_SCOPE,
        "reverted out-of-scope: " + "; ".join(write_scope.reverted_paths) if write_scope.reverted_paths else None,
    )
    # Before anything reads or runs the suite: an emptied file (retired criterion's last test
    # removed) would otherwise error the runner. See prune_emptied_test_files.
    await prune_emptied_test_files(provider, thread_id, baseline_commit, content_dict)

    # Provenance protections: the ledger must be untampered (it is the truth every check below
    # reads), retired criteria's tests must be gone, and completed criteria's tests must be
    # untouched. Independent of whether THIS lap wrote anything, so computed and reported
    # alongside the content checks below rather than gating them (2026-09-07 audit) -- but still
    # gates check_ac_coverage's real test-suite spawn at the bottom, same as before.
    ledger_entries = await spec_ledger.load_ledger(provider, thread_id)
    protection_problems = await _check_protections(provider, thread_id, baseline_commit, ledger_entries, log)

    # Work-queue scoping: when every one of this ticket's own criteria is already delivered (or the
    # ticket only retires criteria), writing no new tests is CORRECT -- the wrote-nothing and
    # test-pyramid checks below would otherwise demand work the pipeline forbids re-doing.
    no_eligible_work = await _no_eligible_work(provider, thread_id, ledger_entries)

    # A draft that changed nothing but pipeline artifacts DESCRIBED tests instead of creating
    # them (observed live, run 13: three laps of readiness=true structured replies, zero file
    # writes). Name that failure exactly -- "no test found covering US-xxxx" reads to the model
    # like a naming problem, not a you-never-wrote-files problem.
    real_changes = [p for p in write_scope.changed_paths if not p.startswith((".ai-dev-workflow/", "APPROVALS.md", "AGENTS.md"))]
    content_problems, content_report = await _check_content(provider, thread_id, real_changes, no_eligible_work, log)

    all_problems = protection_problems + content_problems
    if all_problems:
        report: dict[str, Any] = {"changed_paths": write_scope.changed_paths, **content_report}
        if protection_problems:
            report["protection_problems"] = protection_problems
        return VerificationResult(
            passed=False, feedback="\n\n".join(all_problems), report=report, checks=[r.to_dict() for r in log.results()]
        )

    coverage = await check_ac_coverage(
        provider, thread_id, content_dict, chat_provider=chat_provider, run_id=run_id, lap=lap, log=log,
        baseline_commit=baseline_commit,
    )
    report = {"changed_paths": write_scope.changed_paths, **coverage.report}
    feedback = coverage.feedback
    if write_scope.reverted_paths:
        report["reverted_out_of_scope_paths"] = write_scope.reverted_paths
        report["quarantine_dir"] = write_scope.quarantine_dir
        # Tell the MODEL, not just the report: a silent revert made the draft rewrite the same
        # out-of-scope files every lap (observed live 2026-08-30, test-setup.ts x2), because
        # nothing it could read ever said they were being deleted.
        feedback = (
            (feedback + " " if feedback else "")
            + "NOTE: these paths were out of this stage's write scope and were reverted/removed "
            f"({', '.join(write_scope.reverted_paths)}) -- do NOT write them again; only test "
            "files, test configs, and their setup files are in scope here."
        )
    return VerificationResult(
        passed=coverage.passed, feedback=feedback, report=report, checks=[r.to_dict() for r in log.results()]
    )


def _demo() -> None:
    """Self-check for the pure path classifiers. The gate's own I/O half needs a sandbox."""
    # Drift guard: this module's OWN `_E2E_PATH_RE` (used below by verify_ac_to_tests's own
    # content checks -- e2e-only/missing-e2e/screenshot-config location) and
    # write_scope_checks.py's independent copy (needed there because _classify_e2e_paths/
    # _has_non_e2e_test close over it, and those two moved to that module -- see this file's own
    # comment on why the raw pattern stayed here too) must define the IDENTICAL regex. Unlike the
    # sandbox's copies of the shared leaf modules (copied at build time through the `src` build
    # context), nothing else catches these two independently-typed copies drifting apart.
    from .write_scope_checks import _E2E_PATH_RE as _E2E_PATH_RE_SHARED

    assert _E2E_PATH_RE.pattern == _E2E_PATH_RE_SHARED.pattern and _E2E_PATH_RE.flags == _E2E_PATH_RE_SHARED.flags, (
        "write_scope_gate._E2E_PATH_RE has drifted from write_scope_checks._E2E_PATH_RE -- "
        "keep these two copies identical by hand (or fold to zero copies) whenever one changes"
    )

    # e2e-only suites are what this stage produced live, and must be rejected
    # A UI stack must ALSO write a browser spec -- the mirror of the e2e-only rejection. A config
    # with no spec does not count: it runs zero tests and yields no screenshots.
    # Ambiguous case (resolved_root=None): falls back to the old location-only regex, unchanged.
    assert _classify_e2e_paths(["apps/web/tests/e2e/a.spec.ts"], None) == (True, "present")
    assert _classify_e2e_paths(["apps/web/playwright.config.ts"], None) == (False, "missing")
    assert _classify_e2e_paths(["apps/api.Tests/TaskTests.cs", "apps/web/src/app/calc.test.ts"], None) == (False, "missing")
    assert _classify_e2e_paths([".ai-dev-workflow/ledger.jsonl"], None) == (False, "missing")
    # Both directions together: a full, healthy suite satisfies each check.
    _full = ["apps/web/tests/e2e/a.spec.ts", "apps/api.Tests/TaskTests.cs"]
    assert _classify_e2e_paths(_full, None)[0] and _has_non_e2e_test(_full)

    # Confidently-resolved root ("apps/web"): strict membership. Correctly placed passes...
    assert _classify_e2e_paths(["apps/web/tests/e2e/a.spec.ts"], "apps/web") == (True, "present")
    # ...but the flattening bug this whole gate exists for -- a bare `e2e/` directory at the repo
    # root instead of nested under the resolved root's `tests/e2e/` -- must now be caught as
    # "misplaced". The old bare boolean credited this: `_is_test_path` matches `.spec.ts$` and
    # `_E2E_PATH_RE`'s `(^|/)e2e(/|$)` branch matches the directory segment with no requirement
    # that it live under the actual web app root at all -- confirmed live false positive.
    assert _classify_e2e_paths(["e2e/login.spec.ts"], "apps/web") == (False, "misplaced")
    # Same file, but the resolved root IS the repo root (""): still not under tests/e2e/, so still
    # misplaced, not present, just because no subdirectory prefix applies.
    assert _classify_e2e_paths(["e2e/login.spec.ts"], "") == (False, "misplaced")
    assert _classify_e2e_paths(["tests/e2e/a.spec.ts"], "") == (True, "present")
    # Nothing e2e-ish at all is "missing", never "misplaced".
    assert _classify_e2e_paths(["apps/web/src/app/calc.test.ts"], "apps/web") == (False, "missing")

    assert not _has_non_e2e_test(["apps/web/tests/e2e/task-tracker.ac.spec.ts"])
    assert not _has_non_e2e_test(["apps/web/tests/e2e/a.spec.ts", "apps/web/playwright.config.ts"])
    # a real pyramid passes
    assert _has_non_e2e_test(["apps/web/tests/e2e/a.spec.ts", "apps/api.Tests/TaskTests.cs"])
    assert _has_non_e2e_test(["apps/web/src/app/calc.test.ts"])
    assert _has_non_e2e_test(["apps/api.Tests/Api.Tests.csproj", "apps/api.Tests/TaskTests.cs"])
    assert _has_non_e2e_test(["tests/test_tasks.py"])
    # vitest/Angular setup file is in scope (was quarantined every lap, live 2026-08-30)
    assert _is_test_path("apps/web/src/test-setup.ts")
    assert _is_test_path("apps/web/src/test-setup.mjs")
    # the coverage gate's own runner artifacts are pipeline-owned, never model violations
    assert _is_pipeline_owned("apps/web/ac-run-playwright.json")
    assert _is_pipeline_owned("apps/web/test-results/foo/error-context.md")
    assert _is_pipeline_owned("apps/api.Tests/TestResults/run.trx")
    assert _is_pipeline_owned("apps/api.Tests/results.trx")
    assert not _is_pipeline_owned("apps/web/src/app/app.ts")
    # non-test and pipeline-owned files never count as tests
    assert not _has_non_e2e_test(["apps/web/src/app/page.tsx"])
    assert not _has_non_e2e_test([".ai-dev-workflow/ledger.jsonl"])

    # Task 8: prove check_write_scope's classifier is operation-agnostic BY CONSTRUCTION, not just
    # by inspection. `git diff --name-only` (the only source check_write_scope's changed_paths is
    # built from) prints a bare path for an added, edited, OR deleted file alike -- no status
    # letter ever reaches this module. _is_test_path, the function that decides violating-vs-not,
    # takes only that path string, so a DELETED test path and an EDITED test path are, and always
    # were, indistinguishable to this gate: both are in-scope. A deleted non-test path is flagged
    # and reverted (git checkout -- restores it, undoing the delete) exactly like an edited one
    # already was. No gate change was needed to support test-retirement deletes; this assertion
    # just makes that fact a standing check instead of a one-time reading of the source.
    assert _is_test_path("apps/api.Tests/TaskTests.cs")  # true whether this path was added, edited, or deleted
    assert not _is_test_path("apps/api/Startup.cs")  # same regardless of operation -- always reverted if changed

    # File-based-editing plan, Part 2 sect. 7: plan's own scope/pipeline-owned predicates.
    assert is_plan_scratch_path(".ai-dev-workflow/plan/_draft/steps.json")
    assert is_plan_scratch_path(".ai-dev-workflow/plan/_draft/access-rules.json"), "Auth Phase 2: the plan's access rules"
    assert is_plan_scratch_path(".ai-dev-workflow/plan/_draft/diagrams/x.mmd")
    assert is_plan_scratch_path(".ai-dev-workflow/plan/diagrams/x.mmd")
    assert is_plan_scratch_path(".ai-dev-workflow/plan/wireframes/login.html")
    assert not is_plan_scratch_path(".ai-dev-workflow/spec/ledger.json"), "plan has no business writing the spec ledger"
    assert not is_plan_scratch_path(".ai-dev-workflow/04-plan.approved.json"), "not under plan's own scratch/output tier"
    assert not is_plan_scratch_path("apps/api/Startup.cs")

    # The narrower pipeline-owned predicate must NOT exempt .ai-dev-workflow/spec/** (the exact gap
    # this guard closes) while still exempting everything the default one does.
    assert not is_plan_pipeline_owned(".ai-dev-workflow/spec/ledger.json")
    assert not is_plan_pipeline_owned(".ai-dev-workflow/03-specification.approved.json")
    assert is_plan_pipeline_owned(".ai-dev-workflow/ledger.jsonl")
    assert is_plan_pipeline_owned("APPROVALS.md")
    assert _is_pipeline_owned(".ai-dev-workflow/spec/ledger.json"), (
        "the DEFAULT predicate (ac-to-tests' own) still blanket-exempts .ai-dev-workflow/ -- only "
        "plan's narrower predicate must reject it, confirming the two are genuinely different, not "
        "accidentally identical"
    )

    # AC_TO_TESTS_HARD_RULES: one line per real rejection branch in verify_ac_to_tests -- write-scope,
    # ledger-integrity, retired-residue, deferred-residue, completed-AC protection, no-files-written,
    # e2e-only, missing-e2e, and missing-screenshot-on. Nine, not five: the four check_* provenance
    # calls folded into one protection_problems list are each counted separately here, same as they
    # are for the model.
    assert len(AC_TO_TESTS_HARD_RULES) == 9
    assert all(isinstance(r, str) and r.strip() for r in AC_TO_TESTS_HARD_RULES)

    # check_screenshot_capture_mode: content check, not path check -- a config missing the setting
    # (or setting it to anything else) is caught; single or double quotes, extra whitespace, and
    # unrelated `use` block contents around it are all tolerated.
    assert check_screenshot_capture_mode("use: { screenshot: 'on', baseURL: process.env.BASE_URL }")
    assert check_screenshot_capture_mode('use: { screenshot: "on" }')
    assert check_screenshot_capture_mode("use: {\n  screenshot:   'on',\n}")
    assert not check_screenshot_capture_mode("use: { baseURL: process.env.BASE_URL }")
    assert not check_screenshot_capture_mode("use: { screenshot: 'only-on-failure' }")
    assert not check_screenshot_capture_mode("")

    # Task 14 item 4: don't just confirm the constant exists -- trace it through the SAME
    # build_schema_contract/ainvoke_structured machinery graph.py's make_draft_node/make_audit_node
    # actually call for ac-to-tests (draft_rules="\n".join(f"- {r}" for r in AC_TO_TESTS_HARD_RULES),
    # graph.py), and confirm every one of the 9 rule strings really lands in the message the model
    # is sent, byte-for-byte, not just "the joined string is non-empty."
    import asyncio

    from langchain_core.messages import AIMessage

    from ..schemas_codegen import AcceptanceCriteriaTestsDraftResponse
    from ..structured_output import ainvoke_structured, build_schema_contract

    joined_rules = "\n".join(f"- {r}" for r in AC_TO_TESTS_HARD_RULES)
    contract = build_schema_contract(AcceptanceCriteriaTestsDraftResponse.model_json_schema(), rules=joined_rules)
    for rule in AC_TO_TESTS_HARD_RULES:
        assert rule in contract, f"rule missing from build_schema_contract's output: {rule!r}"

    class _FakeRuleCheckModel:
        """Stand-in chat model for the rule-check turn: records each call and answers with an empty draft."""
        def __init__(self) -> None:
            """Starts with no recorded calls."""
            self.calls: list[list[Any]] = []

        async def ainvoke(self, messages: list[Any], config: dict | None = None) -> AIMessage:  # noqa: ARG002
            """Records the messages and returns a not-ready draft with no test suite."""
            self.calls.append(list(messages))
            return AIMessage(
                content=json.dumps(
                    {"readiness": False, "clarifying_questions": [], "test_suite": None, "skills_invoked": []}
                )
            )

    fake_model = _FakeRuleCheckModel()
    asyncio.run(
        ainvoke_structured(fake_model, [], AcceptanceCriteriaTestsDraftResponse, rules=joined_rules)  # type: ignore[arg-type]
    )
    assert len(fake_model.calls) == 1, "readiness=false is a valid first-attempt answer -- must not retry"
    sent_text = "\n".join(str(m.content) for m in fake_model.calls[0])
    for rule in AC_TO_TESTS_HARD_RULES:
        assert rule in sent_text, f"rule never reached the actual message sent to the model: {rule!r}"

    # 2026-09-04: task_complete offered on a structured-output turn let the model end with plain
    # "Task complete: ..." prose instead of the required JSON -- config.py excludes it from this
    # allowlist now (every call site here is structured output); guard against it coming back.
    assert "builtin:task_complete" not in workflow_config.READ_ONLY_AVAILABLE_TOOLS, (
        "READ_ONLY_AVAILABLE_TOOLS must not offer builtin:task_complete -- it lets a "
        "structured-output turn end with prose instead of the required JSON"
    )

    asyncio.run(_demo_check_rows())

    print("write_scope_gate self-check: all assertions passed")


async def _demo_check_rows() -> None:
    """verify_ac_to_tests's per-sub-check rows against a fake sandbox: a full pass, the blocking
    write-scope early return, and a collected multi-failure lap."""
    from .. import stack_runner
    from ..spec_ledger import LEDGER_PATH
    from . import ac_coverage_gate

    class _R:
        """Stand-in exec result: success with stdout, or the failure a missing file gives."""
        def __init__(self, ok: bool = True, stdout: str = "") -> None:
            """A successful result with `stdout`, or a failed one with cat's missing-file error."""
            self.ok, self.stdout = ok, stdout
            self.returncode, self.stderr = (0, "") if ok else (1, "cat: x: No such file or directory")

    class _Fake:
        """Stand-in sandbox provider over an in-memory file tree, a changed-path list and a ledger diff,
        recording every command."""
        def __init__(
            self, files: dict[str, str], changed: list[str], ledger_diff: str = "", revert_ok: bool = True,
            emptied: list[str] | None = None,
        ) -> None:
            """The fake's files, changed paths, ledger diff, whether reverts succeed and which files are
            emptied."""
            self.files, self.changed, self.ledger_diff, self.revert_ok = files, changed, ledger_diff, revert_ok
            self.emptied, self.commands = emptied or [], []
            self.calls: list[tuple[str, object, object]] = []

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object) -> _R:
            """Answers the gate's git and file commands from the fake tree, asserting each exec names who runs
            it."""
            from ..sandbox.provider import sandbox_command

            # Every exec says who runs it (R2), and a platform one passes R2's refusals.
            assert _kw.get("runs_as") is not None, command
            sandbox_command(command, runs_as=_kw.get("runs_as"))  # type: ignore[arg-type]
            self.commands.append(command)
            self.calls.append((command, _kw.get("runs_as"), _kw.get("stdin")))
            if command.startswith("export GIT_LITERAL_PATHSPECS=1;"):  # the revert's platform step
                return _R(True, (_kw.get("stdin") or b"").decode())  # every path untracked
            if "--diff-filter=M" in command:  # prune_emptied_test_files' listing loop
                return _R(True, "\n".join(self.emptied))
            if command.startswith("git diff --name-only -- "):
                return _R(True, self.ledger_diff)
            if command.startswith("git diff --name-only "):
                return _R(True, "\n".join(self.changed))
            if command.startswith("git ls-files"):  # _disk_e2e_state's whole-tree read
                return _R(True, "\n".join(sorted(self.files)))
            if command.startswith("mkdir -p .ai-dev-workflow/quarantine"):
                return _R(self.revert_ok)
            if command.startswith("cat "):
                path = shlex.split(command)[1]
                return _R(True, self.files[path]) if path in self.files else _R(False)
            return _R(True, "")

    def ids(result: Any) -> list[tuple[str, str]]:
        """The (check id, status) pairs a gate result recorded."""
        return [(r["id"], r["status"]) for r in result.checks]

    ledger = json.dumps({"entries": [
        {"id": "US-0002", "kind": "user_story", "status": "active"},
        {"id": "US-0002.1", "kind": "acceptance_criterion", "status": "active"},
    ]})
    spec = json.dumps({"title": "T", "summary": "...", "user_stories": [{
        "id": "US-0002", "title": "S", "narrative": "...",
        "acceptance_criteria": [{"id": "US-0002.1", "description": "rule"}],
    }]})
    absent = {"status": "absent", "reason": "demo"}
    ui_stack = json.dumps({
        "summary": "s", "languages": absent, "frameworks": {"status": "present", "values": ["react"]},
        "package_managers": absent, "testing_frameworks": absent, "conventions": absent,
        "dotnet": {"status": "not_detected", "reason": "demo"}, "convention_roots": [], "conventions_applied": [],
        "auth_kind": "none", "config_inventory": absent,
    })
    files = {
        LEDGER_PATH: ledger,
        workflow_persistence.SPECIFICATION_APPROVED_PATH: spec,
        workflow_persistence.TECH_STACK_APPROVED_PATH: ui_stack,
        "playwright.config.ts": "use: { screenshot: 'on' }",
        ac_coverage_gate.AC_TEST_OUTPUT_PATH: "suite red\n",
        "TestResults/ac-run.trx": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
            '<UnitTestResult testName="[US-0002.1] rule" outcome="Failed" /></Results></TestRun>'
        ),
    }
    healthy = ["playwright.config.ts", "tests/e2e/a.spec.ts", "tests/unit/a.test.ts"]

    async def _fake_run_and_report(*_a: Any, **_k: Any) -> Any:
        """Stub for ac_coverage_gate's test run: the suite failed and left one TRX file."""
        return ac_coverage_gate.AcTestRunReport(exit_ok=False, result_artifacts=["TestResults/ac-run.trx"])

    original = stack_runner.run_and_report
    stack_runner.run_and_report = _fake_run_and_report
    try:
        ok = await verify_ac_to_tests("t", {}, "r", "base", _Fake(files, healthy), "claude")  # type: ignore[arg-type]
        assert ok.passed, ok.feedback
        assert [i for i, _ in ids(ok)] == [c.id for c in VERIFY_CHECKS], ids(ok)
        not_applicable = {"ac_tests.depth", "ac_tests.modified_tests_rewritten", "ac_tests.scaffold_provided"}
        assert {i for i, s in ids(ok) if s == "skipped"} == not_applicable, ok.checks
        assert {s for i, s in ids(ok) if i not in not_applicable} == {"passed"}, ok.checks
    finally:
        stack_runner.run_and_report = original

    # Prune: a test file this run emptied (its retired criterion's last test removed) is git-rm'd
    # and dropped from the suite's test_files; a non-test path in the listing is never touched.
    prune_fake = _Fake(files, healthy, emptied=["tests/unit/retired.test.ts", "src/app.ts"])
    suite = {"test_files": [{"path": "tests/unit/retired.test.ts"}, {"path": "tests/unit/a.test.ts"}]}
    assert await prune_emptied_test_files(prune_fake, "t", "base", suite) == ["tests/unit/retired.test.ts"]  # type: ignore[arg-type]
    assert suite["test_files"] == [{"path": "tests/unit/a.test.ts"}], suite
    rm = [c for c in prune_fake.calls if "git rm " in c[0]]
    # The listing reads the agent's files as agent:verify; platform git removes, the paths on stdin.
    assert rm == [("GIT_LITERAL_PATHSPECS=1 xargs -r -d '\\n' git rm -q -f --", "platform", b"tests/unit/retired.test.ts\n")], rm
    assert [r for c, r, _s in prune_fake.calls if "--diff-filter=M" in c] == ["agent:verify"], prune_fake.calls
    assert await prune_emptied_test_files(prune_fake, "t", None, suite) == []  # type: ignore[arg-type]

    async def _s_revert_block_collect_and_disk_e2e() -> None:
        """Revert: the quarantine copy is the agent's and the restore platform git's; a failed revert blocks with only write_scope recorded; every problem of a lap is collected at once; and e2e presence is a disk fact."""
        # Revert: the quarantine copy is the agent's (cp follows links), the restore is platform git with
        # the paths on stdin, and an untracked path is removed by the agent.
        revert_fake = _Fake(files, ["src/a b$x.ts", "tests/unit/a.test.ts"])
        out = await check_write_scope(revert_fake, "t", "base", "r1")  # type: ignore[arg-type]
        assert out.passed and out.reverted_paths == ["src/a b$x.ts"], out
        steps = [(c.split()[0], r, s) for c, r, s in revert_fake.calls if c.split()[0] in ("mkdir", "export", "rm")]
        assert steps == [("mkdir", "agent", None), ("export", "platform", b"src/a b$x.ts\n"), ("rm", "agent", None)], steps
        assert revert_fake.commands[-1] == "rm -rf -- 'src/a b$x.ts'", revert_fake.commands

        # Blocking early return: the revert of an out-of-scope file fails -- only write_scope is recorded.
        blocked = await verify_ac_to_tests("t", {}, "r", "base", _Fake(files, ["src/app.ts"], revert_ok=False), "claude")  # type: ignore[arg-type]
        assert not blocked.passed and ids(blocked) == [("ac_tests.write_scope", "failed")], ids(blocked)

        # Collected: ledger tampering + e2e-only suite + no screenshot:'on' all reported in one lap,
        # and the coverage checks never run.
        bad = await verify_ac_to_tests(
            "t", {}, "r", "base",
            _Fake({**files, "playwright.config.ts": "use: {}"}, healthy[:2], ledger_diff=LEDGER_PATH),  # type: ignore[arg-type]
            "claude",
        )
        failed = [i for i, s in ids(bad) if s == "failed"]
        assert not bad.passed and failed == ["ac_tests.ledger_integrity", "ac_tests.not_e2e_only", "ac_tests.screenshot_on"], ids(bad)
        assert not any(i.startswith(("ac_tests.coverage", "ac_tests.test_run")) for i, _ in ids(bad)), ids(bad)

        # e2e presence is a disk fact, not a diff fact: a spec the r_ac_to_tests scaffold committed is
        # unchanged since the re-entered stage's baseline, so it is absent from changed_paths although it
        # sits at the expected path. The gate reads the whole tree before calling it "missing".
        stack_runner.run_and_report = _fake_run_and_report
        try:
            # This lap's diff carries only a unit test; the e2e spec + config exist on disk (at baseline).
            disk_present = _Fake({**files, "tests/e2e/a.spec.ts": "test('x', () => {});"}, ["tests/unit/b.test.ts"])  # type: ignore[arg-type]
            res = await verify_ac_to_tests("t", {}, "r", "base", disk_present, "claude")  # type: ignore[arg-type]
            rows = dict(ids(res))
            assert rows.get("ac_tests.e2e_spec_present") == "passed", (rows, res.feedback)
            assert rows.get("ac_tests.screenshot_on") == "passed", rows  # verified against the on-disk config
            assert any(c.startswith("git ls-files") for c in disk_present.commands), "disk fallback not consulted"
            # With no spec on disk either (base files have only the config), it is genuinely missing.
            no_disk = _Fake(files, ["tests/unit/b.test.ts"])  # type: ignore[arg-type]
            res2 = await verify_ac_to_tests("t", {}, "r", "base", no_disk, "claude")  # type: ignore[arg-type]
            assert dict(ids(res2)).get("ac_tests.e2e_spec_present") == "failed", ids(res2)
        finally:
            stack_runner.run_and_report = original

        _demo_recorded_checks()
    return await _s_revert_block_collect_and_disk_e2e()


def _demo_recorded_checks() -> None:
    """Self-check: every declared check id is recorded somewhere in the gate's own function bodies."""
    import inspect

    from . import ac_coverage_gate

    # Every declared check is recorded somewhere in the gate's own function bodies (check_ac_coverage
    # records through the row helpers it calls).
    body = inspect.getsource(verify_ac_to_tests) + "".join(inspect.getsource(fn) for fn in (
        _check_protections, _check_content, _check_test_pyramid, _check_e2e_spec, _check_screenshot_on,
        ac_coverage_gate.check_ac_coverage, ac_coverage_gate._nothing_to_cover, ac_coverage_gate._scope_active_ids,
        ac_coverage_gate._no_test_output, ac_coverage_gate._log_test_run, ac_coverage_gate._log_coverage_rows,
    ))
    names = {v: k for mod in (globals(), vars(ac_coverage_gate)) for k, v in mod.items() if isinstance(v, Check)}
    for check in VERIFY_CHECKS:
        assert re.search(rf"\b{names[check]}\b", body), f"{check.id} is declared but never recorded"


if __name__ == "__main__":
    _demo()
