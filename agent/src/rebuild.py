"""R -- the reusable "clean & rebuild" node (plan's Part B, section R).

No LLM at all in the happy path: `make_rebuild_node` runs a stack-appropriate clean+build command
and gates on its exit code. Only on failure does an LLM-backed fix node run, and even then with a
fix_scope-restricted prompt (see RebuildSpec.fix_scope's docstring) rather than unrestricted access
-- R's gate is "does it build," never "do tests pass," and two different placements in the
pipeline need two very different answers to "what is the fix node allowed to touch."

Kept as its own module (not folded into graph.py) since RebuildSpec/RebuildState are a genuinely
different node shape from StageSpec's draft->audit->gate template -- graph.py's build_graph()
wires make_rebuild_node/make_fix_node in at each of R's several placements (after P4, after P6,
after quality-remediation, after security-remediation, after audit-cluster), each with a different fix_scope and next_node.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import logging
import posixpath
import re
import shlex
from dataclasses import dataclass
from datetime import datetime, timezone
from contextlib import ExitStack
from typing import Any, Callable, Literal, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel, Field
from .prompt_loader import load_prompt, load_prompt_pair, render_prompt

from . import config, fixer_guard, git_ops, model_config, preflight_nodes, repo_files, run_event_store, run_event_stream, run_failure, stack_runner, tech_stack_signals, test_results, workflow_persistence
from .text_truncate import OMITTED_LINE_RE, truncate_middle
from .tree_build_lock import LOCK_WAIT_EXCEEDED_EXIT, with_tree_build_lock
from .gates.checks import Check, CheckLog
from .gates.write_scope_checks import is_runner_support_path
from .run_events import RunEvent, RunEventType, encode_io_text
from .chat_model import close_session, get_chat_model_for_thread, lap_role
from .infra_retry import call_with_infra_retry
from .sandbox import registry as sandbox_registry
from .sandbox.factory import get_sandbox_provider
from .schemas import StageReport, scaffold_provided_ids

FixScope = Literal["scaffold_only", "full"]


class BuildCommand(BaseModel):
    """One build command the discovery turn ran: the directory it ran in and the command."""
    cwd: str = Field(description="Repo-relative directory the command was run from (e.g. apps/api.Tests).")
    command: str = Field(description="The exact build command run there (e.g. `dotnet build`).")


class BuildVerifyReport(StageReport):
    """What the build-verification agent must report (prompts/rebuild_verify.md)."""

    ok: bool = False
    stdout_tail: str = ""
    stderr_tail: str = ""
    # The build contract: every (cwd, command) the discovery turn actually ran. Fix laps REPLAY
    # these in Python (rebuild_node) instead of asking the model again -- observed live (run
    # d16959d3): the verifier session ran `dotnet build` on lap 0 only, then answered laps 1-3 from
    # conversation memory with zero tool calls, re-reporting an error the fix agent had already
    # repaired. Same stale-artifact class as the coverage contract replay (coverage_run.md step 0).
    build_commands: list[BuildCommand] = Field(default_factory=list)


class RebuildState(TypedDict):
    """One rebuild placement's state: its status and fix laps, the latest build output and check rows, the
    build contract it replays, the pass it last proved, and any send-back route."""
    status: Literal["not_started", "clean", "failed", "fixing"]
    fix_cycle_count: int
    last_stdout_tail: str
    last_stderr_tail: str
    last_exit_ok: bool
    cannot_verify: bool  # sandbox missing at run time -- the build never ran, escalate not pass
    build_commands: list[dict[str, str]]  # discovery turn's contract, replayed on fix laps
    last_red_detail: str  # previous lap's TDD-red-gate finding, to detect a stuck fix session
    checks: list[dict[str, Any]]  # the latest lap's per-check rows (CheckResult.to_dict), for its gate screen
    passed_run_id: str  # the run this placement last passed in ("" = never) ...
    passed_commit: str  # ... and HEAD right after that pass's commit -- the tree proven to build
    attempt_started_at: str  # the run attempt that last ran this placement (graph.GraphState) ...
    checked_at: str  # ... and when (UTC ISO) -- the gate screen labels a result from an earlier attempt
    # A send-back's route (_send_back): "" (none -- build again / fix as usual), "redraft_tests",
    # "escalate". Set by the fix lap (tests don't compile) or the check (tests pass before any
    # implementation), and read by the route after that same node.
    fix_outcome: str
    tests_redraft_fingerprint: str  # "<run_id>:<hash>" of what was last sent back to the test stage
    last_red_passed: list[str]  # previous check's TDD-red passing tests, to see whether a fix lap shrank them ...
    last_red_lap: int  # ... and the fix_cycle_count it was recorded at: only a later count means a lap finished since


def default_rebuild_state() -> RebuildState:
    """A placement's state before its first check: not started, no laps, nothing passed."""
    return {
        "status": "not_started", "fix_cycle_count": 0, "last_stdout_tail": "", "last_stderr_tail": "",
        "last_exit_ok": False, "cannot_verify": False, "build_commands": [], "last_red_detail": "",
        "checks": [], "passed_run_id": "", "passed_commit": "",
        "attempt_started_at": "", "checked_at": "", "fix_outcome": "", "tests_redraft_fingerprint": "",
        "last_red_passed": [], "last_red_lap": 0,
    }


async def stage_started(provider: Any, thread_id: str, state: dict[str, Any], stage_key: str) -> bool:
    """Whether `stage_key` has touched this workspace: a status other than "not_started" (a draft
    marks "drafting" before its first model call; an interrupted draft whose work intake set aside
    -- graph._set_aside_interrupted_work -- stays "not_started", since its tree is back to the
    pre-draft state), or its completed draft artifact on the branch, which rides
    the workspace volume across container swaps and survives intake's status resets."""
    status = ((state.get("stages") or {}).get(stage_key) or {}).get("status", "not_started")
    if status != "not_started":
        return True
    return await repo_files.read_repo_file(provider, thread_id, workflow_persistence.stage_draft_path(stage_key)) is not None


def should_skip_rebuild(rb: dict[str, Any], run_id: str | None, next_stage_started: bool) -> bool:
    """A placement that already passed in THIS run, whose next stage has since started, is done:
    building again on a resume would judge the next stage's work (finished or interrupted) against
    this placement's contract -- session c2bbdca1's resume rebuilt ac-to-tests' check over an
    interrupted implementation draft and burned its fix laps gutting the tests. Pure."""
    return bool(
        rb.get("status") == "clean" and run_id and rb.get("passed_run_id") == run_id and next_stage_started
    )


def blame_downstream(payload: dict[str, Any], spec: "RebuildSpec", passed_commit: str, changed: list[str]) -> dict[str, Any]:
    """The escalation payload re-pointed at the stage after this placement: the check passed
    earlier this run at `passed_commit`, so a failure now comes from the files changed since --
    that stage's work, not the placement's own stage (session c2bbdca1 failed "at Tests" for code
    an interrupted implementation draft left behind). Pure."""
    shown = changed[: config.REBUILD_BLAME_FILES_PREVIEW_MAX]
    more = f" (+{len(changed) - len(shown)} more)" if len(changed) > len(shown) else ""
    note = (
        f"Not a {spec.key} regression: this check passed earlier this run at {passed_commit[:12]}, and now "
        f"fails on {len(changed)} file(s) changed since -- {spec.next_stage_key}'s work (an interrupted "
        f"{spec.next_stage_key} draft leaves exactly this): {', '.join(shown)}{more}"
    )
    return {
        **payload,
        "stage": spec.next_stage_key,
        "blamed_check": spec.key,
        "changed_since_pass": shown,
        "feedback": f"{note}\n\n{payload.get('feedback') or ''}".strip(),
    }


#: _replay_build's `error` when a build's tree-build lock wait ran out: that build never ran, so
#: there is nothing to fix -- the placement escalates as an infra failure instead of a fix lap.
BUILD_NEVER_RAN = (
    "a replayed build never ran: another platform build or test held the sandbox's build lock past "
    "AIDW_TREE_BUILD_LOCK_WAIT_SECONDS -- an infrastructure failure, not a build error"
)


async def _replay_build(provider: Any, thread_id: str, commands: list[dict[str, str]]) -> BuildVerifyReport:
    """Deterministic re-verify: run the discovery turn's exact build commands and judge on exit
    codes. No model in the loop, so the verdict can only ever describe the tree as it is NOW.
    Stops at a build whose lock wait ran out (error BUILD_NEVER_RAN): the later ones would wait too."""
    ok = True
    never_ran = False
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    for entry in commands:
        cwd, command = entry.get("cwd") or ".", entry.get("command") or ""
        if not command:
            continue
        # Its own limit (AIDW_REBUILD_BUILD_TIMEOUT_SECONDS), never the 30s docker-admin default: a real
        # production build runs longer, and a cut-off build reads as a failure no fix lap can repair.
        # Under the sandbox's tree-build lock (tree_build_lock), so a background scan's build never
        # rewrites the same output mid-build; the exec's limit covers the build's plus the lock wait.
        locked, exec_timeout = with_tree_build_lock(command, config.AIDW_REBUILD_BUILD_TIMEOUT_SECONDS)
        result = await provider.exec_in_sandbox(
            thread_id, f"cd {shlex.quote(cwd)} && {locked}", timeout_seconds=exec_timeout,
            runs_as="agent",  # the repo's own build
        )
        ok = ok and result.ok
        label = f"[{cwd}] $ {command} (exit {result.returncode})"
        # 2000/4000 (pre-2026-09-09) truncated a multi-error compiler log to its last ~6-12 lines --
        # observed live on a 126-error `dotnet build` (angular-dotnet, apps/api.Tests, CA1859/CA1861
        # analyzer-as-error violations repeated near-identically across 9 test files): the fix agent
        # only ever saw the last handful of errors each lap, so 3 fix cycles kept whack-a-moling the
        # same trailing subset while the rest -- invisible every single lap -- never got touched.
        # 8000/16000 is still bounded (not every log gets forwarded verbatim), just wide enough for a
        # realistic multi-dozen-error build to actually reach the model that has to fix it.
        #
        # truncate_middle, not a tail-only slice (fixed alongside the Org Settings migration, root-
        # caused via that migration's own removability research): the widen 2000/4000 -> 8000/16000
        # above fixed the SIZE but not the SHAPE -- a `[-N:]` slice still drops whatever comes before
        # the tail, the exact bug this same comment credits itself with fixing. Halving each single
        # config value between head_chars/tail_chars keeps today's total budget unchanged while
        # actually keeping both ends.
        _tail_half = config.REBUILD_OUTPUT_TAIL_CHARS // 2
        stdout_parts.append(f"{label}\n{truncate_middle(result.stdout or '', _tail_half, _tail_half)}")
        stderr_parts.append(f"{label}\n{truncate_middle(result.stderr or '', _tail_half, _tail_half)}")
        if result.returncode == LOCK_WAIT_EXCEEDED_EXIT:
            never_ran = True
            break
    _combined_half = config.REBUILD_OUTPUT_COMBINED_TAIL_CHARS // 2
    return BuildVerifyReport(
        success=ok, ok=ok,
        stdout_tail=truncate_middle("\n".join(stdout_parts), _combined_half, _combined_half),
        stderr_tail=truncate_middle("\n".join(stderr_parts), _combined_half, _combined_half),
        error=BUILD_NEVER_RAN if never_ran else None if ok else "replayed build command(s) failed -- see stderr_tail",
        build_commands=[BuildCommand(**c) for c in commands if c.get("command")],
    )


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RebuildSpec:
    """One rebuild placement: its key, fix-lap budget and scope, the node after it, and its optional next
    stage, provenance gate, test inventory and test-redraft wiring."""
    key: str
    max_fix_cycles: int
    fix_prompt_addendum: str
    fix_scope: FixScope
    next_node: str
    # The real stage that runs after this placement (pipeline_layout's rebuild_placements reads it
    # too). Once that stage has started, a re-run of this check on a resume would build against
    # the next stage's work -- see should_skip_rebuild and blame_downstream.
    next_stage_key: str = ""
    # Re-run the provenance protections (_provenance_reasons) after a green build. Set on the
    # placements that follow e2e: the last one before the final measurement and the report gate's
    # (r_report). Every stage after ac-to-tests can write test files, and the report gate reads no
    # ledger (spec 2026-10-08 §6.1 trust rule), so this is where a deleted completed-criterion test
    # is still caught and fixed.
    provenance_gate: bool = False
    # The test-writing stage this placement follows, when it has one: the node then deletes test
    # files that stage emptied (its verify does too, but verify is off in YOLO) and publishes the
    # whole-repo test inventory (GraphState.test_inventory) diffed against that stage's baseline.
    test_inventory_stage_key: str = ""
    # Set (scaffold_only placements) to send approved tests that provably don't compile back to
    # test_inventory_stage_key's draft instead of looping fix laps the snapshot reverts
    # (make_fix_node). Returns that stage's redraft budget, read live at the point of use.
    redraft_cap: Callable[[], int] | None = None


# The checks a rebuild placement runs, shown as rows on the gate after the stage it follows
# (gate_view) and recorded per lap into RebuildState.checks -- same Check/CheckLog vocabulary as a
# stage's own verify, so a failed rebuild check reads (and is recovered) exactly like one.
REBUILD_BUILD = Check(
    "rebuild.build", "Builds cleanly",
    "Every buildable project in the tree compiles after this stage's changes.", "blocking",
)
_RED_CONDITION = "only before any implementation exists"
RED_SUITES_START = Check(
    "rebuild.red_suites_start", "Every test suite starts",
    "Each test suite compiles, loads its config and runs its tests -- a suite that crashes before "
    "running any test proves nothing about them.", "blocking", _RED_CONDITION,
)
RED_PLANNED_FILES = Check(
    "rebuild.red_planned_files", "Every planned test file runs",
    "Each test file the approved test plan names is run by some suite, so a whole suite can't "
    "silently drop out.", "blocking", _RED_CONDITION,
)
RED_NONE_PASS = Check(
    "rebuild.red_none_pass", "No test passes before implementation",
    "Every test fails at runtime against the stub-only scaffold -- a test that already passes proves "
    "nothing about the code still to be written.", "blocking", _RED_CONDITION,
)
RED_SCAFFOLD_PROVIDED = Check(
    "rebuild.red_scaffold_provided", "Tests the scaffold already satisfies",
    "Tests of criteria the approved plan marks as delivered by the scaffold itself may already pass; "
    "they are listed here instead of failing the check above.", "advisory",
    "only when the plan marks criteria the scaffold provides",
)
_RED_CHECKS = (RED_SUITES_START, RED_PLANNED_FILES, RED_NONE_PASS, RED_SCAFFOLD_PROVIDED)
PROVENANCE = Check(
    "rebuild.provenance", "Test provenance intact",
    "Completed criteria keep their regression tests, no test names a retired or never-built deferred "
    "criterion, and the spec ledger is untouched.", "blocking",
    "on the rebuild after the compliance audit and after each report fix lap",
)


def rebuild_checks(spec: "RebuildSpec") -> tuple[Check, ...]:
    """The ordered checks `spec`'s placement can record."""
    return (
        REBUILD_BUILD,
        *(_RED_CHECKS if spec.fix_scope == "scaffold_only" else ()),
        *((PROVENANCE,) if spec.provenance_gate else ()),
    )


# Where the TDD-red gate's suite run tees its console output (same convention as the AC gate's
# AC_TEST_OUTPUT_PATH; separate file so the two runs never clobber each other's evidence).
_RED_GATE_OUTPUT_PATH = "agent-work/red-gate-output.txt"


def _owes_planned_tests(suite_root: str | None, planned: list[str]) -> bool:
    """Whether any planned test file lives under this suite's root (a repo-root suite owes them
    all). Pure."""
    root = test_results.repo_relative(suite_root or ".") or "."
    if root in (".", ""):
        return bool(planned)
    return any(
        (rel := test_results.repo_relative(f)) is not None and (rel == root or rel.startswith(root.rstrip("/") + "/"))
        for f in planned
    )


def _accounted_files(suites: list[Any]) -> set[str | None]:
    """Repo-relative paths of every file the run's suites account for. A file may be listed
    repo-relative or relative to its suite's own root -- both resolve to the same path (observed
    live: `NoteServiceTests.cs` under root `apps/api.Tests`, which an exact repo-relative match
    read as "never run" for every planned file). Pure."""
    out: set[str | None] = set()
    for s in suites:
        for f in s.files:
            out.add(test_results.repo_relative(f))
            out.add(test_results.repo_relative(posixpath.normpath(posixpath.join(s.root or ".", f))))
    return out


async def _prune_and_inventory(provider: Any, thread_id: str, state: dict[str, Any], stage_key: str) -> dict[str, Any] | None:
    """Deletes the test files `stage_key` emptied, takes them off the approved test plan the red
    gate reads (_planned_test_files), and returns the whole-repo test inventory (None if it could
    not be built). Lazy imports: the gates package imports this module."""
    from . import test_inventory
    from .gates.write_scope_gate import prune_emptied_test_files

    baseline = ((state.get("stages") or {}).get(stage_key) or {}).get("baseline_commit")
    pruned = await prune_emptied_test_files(provider, thread_id, baseline)
    if pruned:
        raw = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.AC_TO_TESTS_APPROVED_PATH)
        try:
            suite = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            suite = None
        if isinstance(suite, dict) and isinstance(suite.get("test_files"), list):
            suite["test_files"] = [f for f in suite["test_files"] if not (isinstance(f, dict) and f.get("path") in pruned)]
            await repo_files.write_repo_file(
                provider, thread_id, workflow_persistence.AC_TO_TESTS_APPROVED_PATH, json.dumps(suite, indent=2)
            )
    return await test_inventory.build_test_inventory(
        provider, thread_id, baseline, stage_key=stage_key, as_of_label="As written, before implementation"
    )


async def _planned_test_files(provider: Any, thread_id: str) -> list[str]:
    """The approved test plan's test file paths (05-ac-to-tests.approved.json test_files[].path);
    [] when there is no readable plan -- the red gate then just has no file list to hold the run to."""
    raw = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.AC_TO_TESTS_APPROVED_PATH)
    try:
        files = (json.loads(raw) if raw else {}).get("test_files") or []
    except (json.JSONDecodeError, AttributeError):
        return []
    return [f["path"] for f in files if isinstance(f, dict) and isinstance(f.get("path"), str) and f["path"]]


def red_gate_verdict(outcomes: dict[str, str]) -> tuple[bool, list[str], int]:
    """(all_red, passing test names, failed count) over runner-reported outcomes. Pure.

    Vacuous red is a FAIL: zero parsed outcomes means the suite never demonstrably ran, and "all
    zero tests are failing" must not open the gate."""
    passed = sorted(name for name, outcome in outcomes.items() if outcome == "pass")
    failed = sum(1 for outcome in outcomes.values() if outcome == "fail")
    return (not passed and failed > 0), passed, failed


def eligible_red_verdict(outcomes: dict[str, str], eligible_ac_ids: set[str]) -> tuple[bool, list[str], int]:
    """red_gate_verdict scoped to THIS ticket's undelivered criteria. Pure.

    On a second-or-later ticket the whole-suite all-red contract is wrong by construction --
    completed criteria's regression tests are legitimately GREEN -- but the NEW criteria still
    deserve their "watch it fail" moment. A test is in scope when its runner-reported name
    attributes (test_results.ac_ids_in_name) to an eligible AC; everything else may pass freely.
    Vacuous red (no test attributes to any eligible AC) is a FAIL, same rule as red_gate_verdict.
    """
    scoped = {
        name: outcome
        for name, outcome in outcomes.items()
        if set(test_results.ac_ids_in_name(name)) & eligible_ac_ids
    }
    passed = sorted(name for name, outcome in scoped.items() if outcome == "pass")
    failed = sum(1 for outcome in scoped.values() if outcome == "fail")
    return (not passed and failed > 0), passed, failed


def scaffold_provided_split(
    outcomes: dict[str, str], provided: set[str], eligible: set[str] | None = None,
) -> tuple[dict[str, str], list[str]]:
    """(outcomes without the tests the approved plan's scaffold_provided_criteria exempt, the
    exempt tests that passed). A test is exempt when every criterion it attributes to
    (test_results.ac_ids_in_name; within `eligible` in ticket mode, so exempt = listed AND
    eligible) is listed -- a test naming any unlisted criterion stays in the must-fail set. Pure."""
    exempt: set[str] = set()
    for name in outcomes:
        ids = set(test_results.ac_ids_in_name(name))
        if eligible is not None:
            ids &= eligible
        if ids and ids <= provided:
            exempt.add(name)
    kept = {name: outcome for name, outcome in outcomes.items() if name not in exempt}
    return kept, sorted(name for name in exempt if outcomes[name] == "pass")


def _should_skip_toolchain_capture(fix_scope: str, is_greenfield: bool) -> bool:
    """True when this rebuild placement must neither READ NOR WRITE manifest.json's shared
    `toolchain.build_commands` (Task 6, requirement 3's timing correction). Pure, so the
    greenfield/brownfield gating is directly testable without a sandbox.

    Only the ONE scaffold_only placement (r_ac_to_tests) on a GENUINELY greenfield first ticket is
    excluded: scaffold_finalize_node writes no application scaffold at all for a greenfield repo,
    so that placement's own build (against its own compile-enabling stubs, not the real app
    minimal-code-to-green will later write) is not yet a build worth locking in for every later
    placement to reuse. `is_greenfield` alone is not enough to gate this -- it is a fixed per-run
    classification computed once from app_scan, still True for the rest of a fresh greenfield run
    even after minimal-code-to-green has written the real app -- so `fix_scope` narrows it to just
    the one placement this timing concern actually applies to; r_minimal_code_to_green
    (fix_scope="full", the very next placement) is where "persist whichever placement discovers it
    first" naturally lands instead, exactly as intended. A brownfield repo (or ticket 2+ on an
    already-scaffolded one, where `is_greenfield` already reads False) is never excluded at all.
    """
    return fix_scope == "scaffold_only" and is_greenfield


async def _eligible_ac_ids_for_run(provider: Any, thread_id: str, run_id: str, *, new_or_modified_only: bool = False) -> set[str]:
    """This ticket's undelivered AC ids, from the persisted spec + ledger (this node has no
    stage content of its own). Empty set on any read/parse failure -- callers treat empty as
    "nothing to scope to" and skip their check, the fail-open posture every rebuild check keeps.

    `new_or_modified_only` narrows to ids this RUN itself introduced or reworded
    (spec_ledger.change_status in ("new","modified")) -- for the TDD-red gate specifically, never
    for ac-coverage's own (unfiltered) work-queue scoping. Carried-over debt (an AC an EARLIER run
    left undelivered, untouched by this run's own citations) has no business being held to "must
    currently fail": its wording may describe a property that is already true as an emergent
    consequence of other, already-shipped code (observed live: 'no separate mechanism needed to
    discard out-of-order responses' -- a criterion whose own text says nothing new is required).
    Demanding a red proof for that is unsatisfiable without breaking correct, delivered behavior.
    Carried-over debt still owes coverage (ac-coverage's own gate still requires it); it just does
    not owe a fresh watch-it-fail moment on someone else's incomplete work.
    """
    import json

    from . import spec_ledger

    raw_spec = await repo_files.read_repo_file(
        provider, thread_id, workflow_persistence.SPECIFICATION_APPROVED_PATH
    )
    if raw_spec is None:
        return set()
    try:
        own = spec_ledger.own_ac_ids_from_specification(json.loads(raw_spec))
    except json.JSONDecodeError:
        return set()
    entries = await spec_ledger.load_ledger(provider, thread_id)
    eligible = set(spec_ledger.eligible_ac_ids(entries, own))
    if not new_or_modified_only:
        return eligible
    by_id = {e.get("id"): e for e in entries}
    return {
        ac_id for ac_id in eligible
        if ac_id in by_id and spec_ledger.change_status(by_id[ac_id], run_id) in ("new", "modified")
    }


async def _provenance_reasons(provider: Any, thread_id: str, state: dict[str, Any]) -> list[str]:
    """Re-run of the provenance protections on the provenance-gated rebuilds (RebuildSpec.provenance_gate):
    r_adversarial_compliance, the last placement before the final measurement, and r_report, after
    every report fix lap. Every stage after ac-to-tests (codegen, rebuild fixes, remediation,
    test-hardening, e2e, adversarial, report_fix) can write test files, and none of their own checks
    read AC status or the ledger (the report gate reads no ledger) -- without this re-check a fix lap
    could delete a completed criterion's regression test or resurrect a retired one unnoticed.
    Fails OPEN on infra errors: an infra hiccup never blocks a green build."""
    from . import spec_ledger
    from .gates.ac_coverage_gate import (
        check_completed_ac_protection,
        check_deferred_ac_residue,
        check_ledger_integrity,
        check_retired_ac_residue,
    )

    try:
        entries = await spec_ledger.load_ledger(provider, thread_id)
        baseline = ((state.get("stages") or {}).get("ac-to-tests") or {}).get("baseline_commit")
        return (
            await check_ledger_integrity(provider, thread_id)
            + await check_retired_ac_residue(provider, thread_id, entries)
            + await check_deferred_ac_residue(provider, thread_id, entries)
            + await check_completed_ac_protection(provider, thread_id, baseline, entries)
        )
    except Exception:  # noqa: BLE001 -- fail-open: an infra error never blocks a green build
        logger.warning(
            "provenance re-check could not run for thread %s -- not blocking on it",
            thread_id[:8], exc_info=True,
        )
        return []


async def _provenance_gate_detail(provider: Any, thread_id: str, state: dict[str, Any], log: CheckLog) -> str:
    """PROVENANCE's verdict for one green build: "" when intact, else the fixer's feedback."""
    reasons = await _provenance_reasons(provider, thread_id, state)
    if not reasons:
        log.passed(PROVENANCE)
        return ""
    log.failed(PROVENANCE, "\n".join(reasons))
    return (
        "The build is green, but tests this run must keep were changed. Restore them now, while this "
        "loop can still act on it:\n" + "\n".join(f"- {reason}" for reason in reasons)
    )


def _passed_preview(passed: list[str]) -> list[str]:
    """The first REBUILD_PASSED_TESTS_PREVIEW_MAX passing test names, then "and N more". Pure."""
    shown = config.REBUILD_PASSED_TESTS_PREVIEW_MAX
    return passed[:shown] + ([f"and {len(passed) - shown} more"] if len(passed) > shown else [])


def _criterion_tests(outcomes: dict[str, str]) -> dict[str, str]:
    """The outcomes of tests naming a criterion. Only those owe a "watch it fail" moment, as in ticket mode: a
    framework's own starter test (`ng new`'s app.spec.ts, kept so its runner has a spec) claims none. Pure."""
    return {name: outcome for name, outcome in outcomes.items() if test_results.ac_ids_in_name(name)}


def _red_outcome_verdict(
    outcomes: dict[str, str], eligible_only: set[str] | None, report_error: str | None,
    scaffold_provided: set[str] | frozenset[str] = frozenset(),
) -> tuple[bool, str, list[str], list[str]]:
    """The TDD-red verdict on the parsed outcomes: nothing (in scope) passed, something failed --
    plus the in-scope passing test names, and the passing tests exempt because the approved plan
    marks their criteria as delivered by the scaffold (scaffold_provided_split). Pure."""
    if not outcomes:
        return False, (
            "TDD-red gate: could not verify a single test outcome -- the suite run produced no "
            f"parseable runner report ({report_error or 'no result_artifacts reported'}). Re-run "
            "the suite with a machine-readable reporter (.trx / vitest-json / playwright-json); "
            "the pipeline does not proceed until every test demonstrably FAILS."
        ), [], []
    scoped, provided_passed = scaffold_provided_split(outcomes, set(scaffold_provided), eligible_only)
    exempt_note = (
        f" ({len(outcomes) - len(scoped)} test(s) of criteria the plan marks as provided by the "
        "scaffold are exempt)" if len(scoped) < len(outcomes) else ""
    )
    if eligible_only is not None:
        # Ticket-mode red: only this ticket's undelivered criteria must fail RED; completed
        # criteria's regression tests are legitimately green and must NOT be stripped to stubs.
        red_ok, passed, failed = eligible_red_verdict(scoped, eligible_only)
        if red_ok:
            return True, f"TDD-red verified for this ticket's criteria: 0 passed / {failed} failed.", [], provided_passed
        if not passed and exempt_note and not any(set(test_results.ac_ids_in_name(n)) & eligible_only for n in scoped):
            return False, (
                "TDD-red gate (ticket scope): every test of this ticket's undelivered criteria "
                f"({', '.join(sorted(eligible_only))}) belongs to a criterion the plan marks as "
                f"provided by the scaffold ({len(outcomes) - len(scoped)} test(s) exempt) -- nothing is left that must fail before "
                "implementation; at least one criterion must need feature code, with a test that fails."
            ), [], provided_passed
        if not passed:
            return False, (
                "TDD-red gate (ticket scope): no test in the suite attributes to this ticket's "
                f"undelivered criteria ({', '.join(sorted(eligible_only))}){exempt_note} -- the RED "
                "tests for them either were not written or do not name their criterion ids."
            ), [], provided_passed
        return False, (
            f"TDD-red gate (ticket scope): {len(passed)} test(s) for this ticket's undelivered "
            f"criteria PASSED after scaffolding ({failed} failed): {', '.join(_passed_preview(passed))}. "
            "Strip only THOSE code paths back to stubs so they fail at runtime -- leave earlier "
            f"tickets' passing regression tests untouched. {_SCAFFOLD_PLACEHOLDER_RULE}"
        ), passed, provided_passed
    all_red, passed, failed = red_gate_verdict(_criterion_tests(scoped))
    if not all_red and not passed:
        # Vacuous red stays a failure: nothing in scope failed, so nothing proves the tests bite.
        return False, (
            f"TDD-red gate: no test naming a criterion failed after scaffolding{exempt_note} -- at least one "
            "must fail at runtime before implementation starts."
        ), [], provided_passed
    if not all_red:
        return False, (
            f"TDD-red gate: {len(passed)} test(s) PASSED after scaffolding ({failed} failed): "
            f"{', '.join(_passed_preview(passed))}. Scaffolding must not implement behavior -- strip "
            "those code paths back to NotImplementedException-style stubs so every test fails at "
            "runtime; a test that passes before the implementation stage proves nothing. "
            f"{_SCAFFOLD_PLACEHOLDER_RULE}"
        ), passed, provided_passed
    return True, f"TDD-red verified: 0 passed / {failed} failed.", [], provided_passed


async def _run_red_suite(
    provider: Any, thread_id: str, chat_provider: str, spec_key: str, run_id: str, lap: int, planned: list[str],
) -> tuple[Any, bool]:
    """The red gate's suite run: the resolved single command when there is no test plan, else (or
    when it produces nothing) the run agent. Returns (report, silent: the agent's tee stayed empty)."""
    from .gates.ac_coverage_gate import (  # local: avoids import at module load
        NO_PLANNED_TEST_FILES,
        AcTestRunReport,
        run_resolved_test_command,
    )

    tech_stack = await workflow_persistence.read_tech_stack_json(provider, thread_id)
    report = None if planned else await run_resolved_test_command(
        provider, thread_id, tech_stack, output_path_base="agent-work/red-gate-resolved"
    )
    agent_run = report is None
    # The tee was deleted before this run (clear_runner_artifacts): an agent run that leaves it
    # empty ran nothing, so its suites/artifacts can't describe the tree. That is the run agent's
    # failure, not the code's -- re-run it (each call is a fresh session, stack_runner) within the
    # verify infra budget instead of handing a fixer a verdict about nothing.
    silent = False
    for _attempt in range(1 + config.VERIFY_INFRA_RETRY_CAP if agent_run else 0):
        report = await stack_runner.run_and_report(
            thread_id,
            stage_key=f"red-gate-{spec_key}",
            prompt_name="ac_test_run",
            schema=AcTestRunReport,
            provider=chat_provider,
            run_id=run_id,
            lap=lap,
            output_path=_RED_GATE_OUTPUT_PATH,
            model_name=model_config.get_model_name("ac-test-run", "draft", chat_provider) or model_config.get_model_name("stack-run", "draft", chat_provider),
            planned_test_files="\n".join(f"   - {f}" for f in planned) or NO_PLANNED_TEST_FILES,
        )
        silent = not await repo_files.read_repo_file(provider, thread_id, _RED_GATE_OUTPUT_PATH)
        if not silent:
            break
    assert report is not None
    return report, silent


async def _red_run_outcomes(provider: Any, thread_id: str, result_artifacts: list[str] | None) -> dict[str, str]:
    """Every readable runner report the run named, parsed (test_results.report_outcomes) and merged."""
    outcomes: dict[str, str] = {}
    for artifact in result_artifacts or []:
        rel = test_results.repo_relative(artifact)
        contents = await repo_files.read_repo_file(provider, thread_id, rel) if rel else None
        if contents and rel:
            outcomes = test_results.merge_outcomes(outcomes, test_results.report_outcomes(rel, contents))
    return outcomes


async def _verify_all_red(
    thread_id: str, chat_provider: str, spec_key: str, run_id: str = "unknown",
    eligible_only: set[str] | None = None, lap: int = 0, log: CheckLog | None = None,
    scaffold_provided: frozenset[str] = frozenset(),
) -> tuple[bool, str, list[str]]:
    """Deterministic TDD-red gate: run the suite, parse the runners' own structured reports, and
    require zero passing tests that name a criterion (and at least one failing). The scaffold fix node is INSTRUCTED to
    keep tests failing at runtime; this is the check that stops an over-implemented scaffold --
    an accidental green here means a test that will never have its "watch it fail" moment.
    Returns (ok, detail, the in-scope passing test names -- empty unless that is why it failed).

    `eligible_only` switches to the ticket-mode contract (eligible_red_verdict): on a
    second-or-later ticket, only tests attributing to those undelivered criteria must be red --
    the earlier tickets' regression suite is legitimately green.

    `scaffold_provided`: the approved plan's scaffold_provided_criteria ids, which the caller
    reads from checkpointed state (stages.plan.approved_content) -- never from
    04-plan.approved.json, which the scaffold fixer can rewrite between laps. Tests attributed
    only to those criteria are exempt from "must fail"; any that pass are listed on the
    RED_SCAFFOLD_PROVIDED advisory row instead.

    `chat_provider` (this run's own pinned `state["provider"]`, Ruling 4) is threaded straight
    through to stack_runner.run_and_report below, which now requires it itself. `run_id` (Phase E
    known-bugs fix) is threaded the same way, defaulting to "unknown" -- this function has no
    `state` of its own, same reasoning as chat_provider.

    `spec_key` (Overview-tab rebuild-row fix, 2026-09-22): only caller today is
    make_rebuild_node, gated on `spec.fix_scope == "scaffold_only"` (only r_ac_to_tests uses this
    gate), but this turn's own events were still tagged with the bare, placement-blind
    `stage_key="red-gate"` literal -- indistinguishable from any other placement that might reuse
    this gate later. Placement-specific now (`f"red-gate-{spec_key}"`), matching the pattern
    already established at make_fix_node's `f"rebuild-{spec.key}"`. model_name is resolved
    explicitly from the "ac-test-run" model_config.Stage key (Task 6 naming fix) -- this turn runs
    the identical `ac_test_run` prompt ac_coverage_gate.py's own ac-test-run stage does, so reusing
    its already-registered Stage entry is the correct fit, not a new "red-gate" Stage literal for a
    key nothing else needs. Previously resolved from the bare string "red-gate", which was never a
    registered Stage (model_config.get_model_name silently returned None for it every time) and
    fell through to the "stack-run" fallback below unconditionally -- "ac-test-run" resolves to the
    exact same models.yaml tier (gpt-5.4/haiku) as that fallback already gave, so this is a pure
    naming fix with no behavior change. stack_runner.run_and_report's own internal fallback
    (`model_config.get_model_name(stage_key, ...)`) is still not what resolves this: passing
    model_name explicitly here means it never re-resolves against the new placement-specific
    `stage_key` (absent from models.yaml) instead."""
    # local: avoids import at module load
    from .gates.ac_coverage_gate import clear_runner_artifacts

    log = log if log is not None else CheckLog(f"red-gate-{spec_key}", _RED_CHECKS)
    provider = get_sandbox_provider()
    await clear_runner_artifacts(provider, thread_id, _RED_GATE_OUTPUT_PATH)
    # The red gate runs EVERY planned suite, Playwright specs included -- so the drifted
    # @playwright/test pin the e2e gate-check self-heals must be healed here too, before the run.
    # Observed live (angular-dotnet run 1c49ef6d): the scaffold declared "^1.64.0", npm resolved a
    # build wanting chromium revision 1248 the image doesn't bake, and the web suite "never ran a
    # single test" for three fix laps -- an infra gap no scaffold fix could close. Best-effort, never
    # raises (see _correct_playwright_pin).
    from .e2e_nodes import _correct_playwright_pin, _discover_playwright_layout  # lazy: e2e_nodes is heavy

    config_dir, _has_specs = await _discover_playwright_layout(provider, thread_id)
    await _correct_playwright_pin(provider, thread_id, config_dir)

    # resolve_test_command() first, deterministically, before any LLM turn (Task 6): only when it
    # produces nothing usable does a GHCP discovery session run at all. The correctness guard right
    # below (`if not outcomes:`) is unchanged and now fires for EITHER path -- a resolved command
    # that parses to zero outcomes falls straight through to the same discovery turn a stack with no
    # resolver answer always used, rather than being silently read as "0 failed" (Task 6 requirement).
    # Every test file the approved test plan names must run (and fail) here. The run agent
    # accounts for each one under the suite that ran it; the check below holds it to that list.
    # With a plan, the resolved single-command shortcut is skipped: one runner command can't say
    # which planned files it covered, so on a mixed stack a whole suite could silently not run.
    planned = await _planned_test_files(provider, thread_id)
    report, silent = await _run_red_suite(provider, thread_id, chat_provider, spec_key, run_id, lap, planned)
    # After scaffolding every suite must at least LOAD: red means each test fails at runtime. A
    # root whose runner stopped before running any test proves nothing about its tests, and its
    # absence from result_artifacts would otherwise let the other roots' results pass for the
    # whole suite. Stack-agnostic -- the run's own per-root report, no runner/error-text matching.
    if silent:
        log.infra(RED_SUITES_START, f"the test run captured no output ({_RED_GATE_OUTPUT_PATH}) -- nothing was run")
        return False, (
            f"TDD-red gate: the test run captured no output this lap ({_RED_GATE_OUTPUT_PATH} is empty or "
            "missing), even after re-running it, so no suite was actually run and its report can't be "
            "trusted. Nothing in the code needs to change for this -- the next check runs the suites again."
        ), []
    # With an approved plan, a suite root holding none of its test files owes this gate nothing:
    # observed live 2026-10-05 (react-express, UI-only ACs), the API workspace's runner reported
    # "No test files found" -- an empty suite, not one that failed to load -- and cost a fix lap.
    not_run = [s for s in report.suites if not s.ran and (not planned or _owes_planned_tests(s.root, planned))]
    if not_run:
        listed = "; ".join(f"{s.root}: {s.reason}" for s in not_run)
        log.failed(RED_SUITES_START, listed)
        return False, (
            f"TDD-red gate: {len(not_run)} test suite(s) never ran a single test after "
            f"scaffolding -- {listed}. Scaffolding must leave every suite compiling and loading so "
            "each test fails at RUNTIME; fix whatever stops the suite from starting (full runner "
            f"output: {_RED_GATE_OUTPUT_PATH})."
        ), []
    # ...and no planned file may go unaccounted for: a suite the run agent left out entirely
    # shows up here as its files, by path -- a set check, no runner or report-format knowledge.
    # ponytail: a file listed under a root that ran is taken at its word (.trx records no source
    # paths, so there is no format-agnostic way to confirm each file's own tests executed).
    log.passed(RED_SUITES_START)
    accounted = _accounted_files(report.suites)
    # A runner's own config/setup file (playwright.config.ts, vitest.setup.ts) belongs to the plan
    # but is never itself run -- holding the gate to it can never pass.
    missing = [
        f for f in planned
        if test_results.repo_relative(f) not in accounted and not is_runner_support_path(f)
    ]
    if missing:
        log.failed(RED_PLANNED_FILES, ", ".join(missing))
        return False, (
            f"TDD-red gate: {len(missing)} planned test file(s) were never run -- no test suite in "
            f"the run covered them: {', '.join(missing)}. Every test file in the approved test "
            "plan must run (and fail at runtime) before implementation starts; make sure each "
            "one's suite builds, loads and actually picks the file up (full runner output: "
            f"{_RED_GATE_OUTPUT_PATH})."
        ), []
    if planned:
        log.passed(RED_PLANNED_FILES)
    else:
        log.skipped(RED_PLANNED_FILES, "no approved test plan to check the run against")
    outcomes = await _red_run_outcomes(provider, thread_id, report.result_artifacts)
    return _log_red_verdict(log, outcomes, eligible_only, report.error, scaffold_provided)


def _log_red_verdict(
    log: CheckLog, outcomes: dict[str, str], eligible_only: set[str] | None, run_error: str | None,
    scaffold_provided: frozenset[str],
) -> tuple[bool, str, list[str]]:
    """The red gate's none-pass row from the parsed outcomes, and its scaffold-provided advisory row
    (or why it was skipped). Returns (ok, detail, the in-scope passing test names)."""
    provided = scaffold_provided
    ok, detail, passed, provided_passed = _red_outcome_verdict(outcomes, eligible_only, run_error, provided)
    (log.passed if ok else log.failed)(RED_NONE_PASS, detail)
    if provided_passed:
        log.advisory(
            RED_SCAFFOLD_PROVIDED,
            f"{len(provided_passed)} test(s) passed, provided by the scaffold (plan): "
            f"{', '.join(_passed_preview(provided_passed))}",
        )
    else:
        log.skipped(RED_SCAFFOLD_PROVIDED, "no test of a scaffold-provided criterion passed" if provided
                    else "the plan marks no criteria as provided by the scaffold")
    return ok, detail, passed


async def _skip_rebuild_if_passed(
    provider: Any, thread_id: str, state: dict[str, Any], spec: RebuildSpec, rb: dict[Any, Any] | RebuildState, run_id: str,
    run_config: Any,
) -> bool:
    """True (its NODE_FINISHED already emitted) when this placement passed this run and the next stage
    has started."""
    # Already passed this run and the next stage has started: done (should_skip_rebuild).
    # intake set aside any interrupted work first (graph._set_aside_interrupted_work), so the
    # tree is clean either way.
    next_started = bool(spec.next_stage_key) and rb.get("status") == "clean" and await stage_started(
        provider, thread_id, state, spec.next_stage_key
    )
    if should_skip_rebuild(rb, state.get("run_id"), next_started):
        summary = f"skipped: already passed this run; {spec.next_stage_key} has since started"
        logger.info("rebuild %s %s", spec.key, summary)
        skip_event = RunEvent(
            run_id=run_id, session_id=thread_id, type=RunEventType.NODE_FINISHED,
            stage=spec.key, node="rebuild", summary=summary,
            payload={"passed": True, "cycle": rb["fix_cycle_count"], "skipped": True},
        )
        skip_event = await run_event_store.append_event(skip_event)
        await run_event_stream.emit_live(skip_event, run_config)
        return True
    return False


async def _rebuild_build(
    provider: Any, thread_id: str, state: dict[str, Any], spec: RebuildSpec, rb: dict[Any, Any] | RebuildState,
) -> tuple[BuildVerifyReport, bool, bool, bool]:
    """The placement's build: a discovery turn, or a replay of the commands it established (fills
    rb["build_commands"]). Returns (report, replayed, used_persisted_build_command, skip_toolchain_capture)."""
    # GHCP finds every buildable project and builds it from the right directory, then reports
    # through a schema-validated terminal tool. Replaces "an audit model guesses a build
    # command + root, Python runs `cd {root} && {command}` blindly" -- that guess was wrong on
    # every headless run (a greenfield monorepo has nothing buildable at the repo root, so
    # `dotnet build` died with MSB1003 in ~2s and this node silently escalated every time).
    #
    # Toolchain reuse (Task 6, requirement 2/3): unlike the test command, the BUILD command has
    # no resolver table at all -- persist whichever placement discovers it first into
    # manifest.json's shared `toolchain` section (preflight_nodes.persist_toolchain_value, same
    # `update_manifest` read-modify-write record_toolchain already uses), so later placements
    # read it instead of independently re-asking the model. Timing correction (greenfield vs.
    # brownfield): see _should_skip_toolchain_capture's own docstring.
    skip_toolchain_capture = _should_skip_toolchain_capture(spec.fix_scope, tech_stack_signals.is_greenfield_repo(state))
    used_persisted_build_command = False
    if rb["fix_cycle_count"] == 0 and not rb.get("build_commands") and not skip_toolchain_capture:
        persisted_build_commands = await preflight_nodes.read_toolchain_value(provider, thread_id, "build_commands")
        if isinstance(persisted_build_commands, list) and persisted_build_commands:
            rb["build_commands"] = persisted_build_commands
            used_persisted_build_command = True

    replayed = bool(rb["fix_cycle_count"] > 0 and rb.get("build_commands")) or used_persisted_build_command
    if replayed:
        # Fix laps re-run the contract the discovery turn established; the model is never
        # asked "does it build?" twice in one placement (see BuildVerifyReport.build_commands).
        report = await _replay_build(provider, thread_id, rb["build_commands"])
    else:
        # Placement-specific stage_key (Overview-tab rebuild-row fix, 2026-09-22): was the
        # bare literal "rebuild", shared by every non-ac-to-tests placement's discovery turn
        # -- indistinguishable in run_events, and (worse) an identical stack_runner
        # ChatModel._session_key across every placement's first-ever discovery turn within one
        # run (stage+role were the only two components, and role defaults to lap 0 here).
        # model_name is resolved explicitly from the OLD literal "rebuild" key so
        # run_and_report's own internal model_config.get_model_name(stage_key, ...) fallback
        # doesn't silently re-resolve against the new key instead (absent from models.yaml,
        # which would fall through to the "stack-run" default model instead of "rebuild"'s).
        report = await stack_runner.run_and_report(
            thread_id,
            stage_key=f"rebuild-{spec.key}",
            prompt_name="rebuild_verify",
            schema=BuildVerifyReport,
            provider=state["provider"],
            run_id=state.get("run_id", "unknown"),
            addendum=spec.fix_prompt_addendum or "",
            model_name=model_config.get_model_name("rebuild", "draft", state["provider"]) or model_config.get_model_name("stack-run", "draft", state["provider"]),
        )
        rb["build_commands"] = [c.model_dump() for c in (report.build_commands or [])]
        if not rb["build_commands"]:
            logger.warning("rebuild %s: discovery reported no build_commands -- fix laps will fall back to the model", spec.key)
        else:
            # Deterministic re-verify (root-caused 2026-09-13, observed live thread 8242ea6d):
            # every LATER fix lap already re-runs these exact commands and judges on exit code
            # alone (_replay_build, this module's own docstring: "No LLM at all in the happy
            # path... gates on its exit code") -- the discovery turn alone skipped that and
            # trusted the model's own self-reported ok/success instead. A model can get spooked
            # by benign stderr noise unrelated to the actual result: observed live, `dotnet
            # build` printed "Build succeeded. 0 Warning(s) 0 Error(s)" (exit 0) plus an
            # unrelated SDK advisory ("An issue was encountered verifying workloads") on
            # stderr, and the model self-reported ok=false anyway -- permanently blocking a run
            # at its very first rebuild gate for a diagnostic that never affected the build.
            # Re-running here costs one extra build, the same cost every subsequent fix lap
            # already pays for the identical guarantee.
            report = await _replay_build(provider, thread_id, rb["build_commands"])
    return report, replayed, used_persisted_build_command, skip_toolchain_capture


def _log_build_row(log: CheckLog, report: BuildVerifyReport, build_ok: bool) -> bool:
    """The build's row. Returns never_ran."""
    # A build whose lock wait ran out never ran: an infra row, and the placement escalates as an
    # infra failure (below) -- never a fix lap on a build no one saw fail.
    never_ran = report.error == BUILD_NEVER_RAN
    if never_ran:
        log.infra(REBUILD_BUILD, BUILD_NEVER_RAN)
    else:
        (log.passed if build_ok else log.failed)(
            REBUILD_BUILD, None if build_ok else (report.error or "the build failed -- see its output")
        )
    return never_ran


async def _rebuild_red_gate(
    provider: Any, thread_id: str, state: dict[str, Any], spec: RebuildSpec, log: CheckLog, build_ok: bool,
) -> tuple[bool, bool, str, list[str]]:
    """The TDD-red gate after a green build (scaffold placement only), and its skipped rows when it
    is not needed. Returns (build_ok, red_failed, red_detail, red_passed)."""
    built = build_ok
    red_ran = False
    # TDD-red gate, scaffold placement only: a green build is necessary but NOT sufficient --
    # the suite must also RUN with zero passing tests before the implementation stage may
    # start. A red-gate violation re-enters the same bounded fix loop (the fix prompt gets the
    # passing test names via last_stderr_tail); at the cap the run ENDs with run_failure.
    red_detail = ""
    red_failed = False
    red_passed: list[str] = []
    # Only while the implementation stage has NOT yet run: on a resumed thread where
    # minimal-code-to-green has already produced code, the suite is legitimately GREEN here --
    # observed live (s04 run 7): the red gate on a resume stripped the finished implementation
    # back to stubs to satisfy all-red, mctg was hydrated-skipped, and test-hardening flagged
    # the wreckage as a stable regression.
    #
    # The guard tests "has mctg run at all", NOT "is mctg approved". On a fresh run this node
    # always precedes the implementation stage, so the status is "not_started" and the red gate
    # fires normally. Any other value means that stage has already written code into this
    # workspace, and demanding all-red again asks the fix node to DELETE it. `approved` alone
    # missed the case that actually bit (run 026dee4f): the codegen turn wrote a full
    # implementation, committed it green, then died on a provider quota outage leaving mctg at
    # `needs_clarification` -- so the resume walked straight into the red gate reporting
    # "56 test(s) PASSED after scaffolding" against code it should have been protecting.
    # Asked of the WORKSPACE, not of stage bookkeeping. `status` cannot answer this on a
    # resume: intake's hydration reset (graph.py) puts every unapproved stage back to
    # "not_started", which is indistinguishable from "codegen has never run", and a killed run
    # persists the same value. A tree scan ("is there app source?") cannot answer it either --
    # scaffolding creates Program.cs/App.razor long before this node. The draft ARTIFACT is
    # written only when the implementation stage actually produced a draft, is committed to the
    # branch, and rides the workspace volume across container swaps, so it is the one signal
    # that survives everything above.
    # Two proofs codegen touched this workspace: the completed draft artifact, or a stage
    # status other than "not_started" -- make_draft_node persists "drafting" to state.json
    # before its first model call and intake keeps it across resumes, so a draft killed
    # mid-turn (run d16959d3: three 40-minute timeouts, 200 tests already passing) no longer
    # reads as "codegen never ran" and gets its implementation stubbed back to red.
    mctg_never_ran = not await stage_started(provider, thread_id, state, "minimal-code-to-green")
    # The approved plan's scaffold-provided criteria, from checkpointed state: the sandbox's
    # 04-plan.approved.json is writable by the scaffold fixer this very gate drives.
    scaffold_provided = _approved_scaffold_provided(state)
    if build_ok and spec.fix_scope == "scaffold_only" and mctg_never_ran:
        red_ran = True
        red_ok, red_detail, red_passed = await _verify_all_red(
            thread_id, state["provider"], spec.key, run_id=state.get("run_id", "unknown"), log=log,
            scaffold_provided=scaffold_provided,
        )
        if not red_ok:
            build_ok = False
            red_failed = True
    elif build_ok and spec.fix_scope == "scaffold_only" and not mctg_never_ran:
        # Second-or-later ticket on a workspace that already carries delivered code: the
        # whole-suite red contract is wrong (regression tests are green), but this ticket's own
        # NEW criteria still get their "watch it fail" moment -- scoped to tests attributing to
        # the eligible set. Guarded on mctg not having run THIS run (fresh-run reset put it at
        # "not_started"); any other status means a resume where implementation already exists,
        # and demanding red then would strip finished work (observed live, s04 run 7).
        ticket_red = await _ticket_red_gate(provider, thread_id, state, spec, log, scaffold_provided)
        if ticket_red is not None:
            red_ran = True
            red_ok, red_detail, red_passed = ticket_red
            if not red_ok:
                build_ok = False
                red_failed = True

    if built and spec.fix_scope == "scaffold_only" and not red_ran:
        for check in _RED_CHECKS:
            log.skipped(check, "not needed this run: the implementation already exists, or there are no new criteria")
    return build_ok, red_failed, red_detail, red_passed


def _approved_scaffold_provided(state: dict[str, Any]) -> frozenset[str]:
    """The approved plan's scaffold-provided criterion ids, read from checkpointed state
    (stages.plan.approved_content)."""
    return scaffold_provided_ids(((state.get("stages") or {}).get("plan") or {}).get("approved_content"))


async def _ticket_red_gate(
    provider: Any, thread_id: str, state: dict[str, Any], spec: RebuildSpec, log: CheckLog,
    scaffold_provided: frozenset[str],
) -> tuple[bool, str, list[str]] | None:
    """The ticket-mode red gate, scoped to tests attributing to this run's new or modified criteria:
    its (ok, detail, passing test names), or None -- not run -- when the implementation stage has
    already run this run or there are no such criteria."""
    mctg_status = ((state.get("stages") or {}).get("minimal-code-to-green") or {}).get("status")
    run_id = state.get("run_id", "unknown")
    eligible = await _eligible_ac_ids_for_run(provider, thread_id, run_id, new_or_modified_only=True)
    if mctg_status == "not_started" and eligible:
        return await _verify_all_red(
            thread_id, state["provider"], spec.key, run_id=run_id, eligible_only=eligible, log=log,
            scaffold_provided=scaffold_provided,
        )
    return None


async def _red_repeat_and_provenance(
    provider: Any, thread_id: str, state: dict[str, Any], spec: RebuildSpec, rb: dict[Any, Any] | RebuildState, log: CheckLog,
    build_ok: bool, red_failed: bool, red_detail: str,
) -> tuple[bool, str]:
    """A repeated red finding resets the stuck fix session; then the provenance re-check. Returns
    (build_ok, provenance_detail)."""
    # Stuck-fixer detection: originally written when the fix session (f"rebuild-{spec.key}"/
    # "draft") was resumed across every fix cycle, so a fixer repeating the SAME red-gate
    # mistake byte-for-byte would never see fresh context. make_fix_node's session key is now
    # lap-numbered (session-poisoning fix, mirrors ac-test-run/e2e_fix's own fresh-per-lap
    # sessions), so every fix cycle already starts a genuinely fresh session. The
    # close_session calls below target that lap-numbered key via chat_model.lap_role
    # (fix_cycle_count - 1: the fix session that produced THIS build -- make_fix_node
    # increments the counter after its turn), so the reset really evicts the stuck session.
    # Until 2026-09-19 they passed the bare "draft" role, a key nothing populates -- a silent
    # no-op, the same key-mismatch class as graph.py's _lap_role_keys incident. Kept because the
    # repeated-identical-finding detection itself is still useful diagnostic signal regardless
    # of session mechanics -- a fixer repeating a finding even across fresh sessions means
    # something else is stuck (misread instructions, a fix that doesn't address the real cause).
    if red_failed and red_detail and red_detail == rb.get("last_red_detail"):
        logger.warning(
            "rebuild %s: TDD-red gate repeated the identical finding -- resetting the stuck fix session",
            spec.key,
        )
        await close_session(
            thread_id, f"rebuild-{spec.key}",
            lap_role("draft", state.get("run_id", "unknown"), rb["fix_cycle_count"] - 1),
            provider=state["provider"],
        )
    rb["last_red_detail"] = red_detail if red_failed else ""

    # Provenance re-check (RebuildSpec.provenance_gate): its own branch, kept when the re-scan went.
    provenance_detail = (
        await _provenance_gate_detail(provider, thread_id, state, log) if build_ok and spec.provenance_gate else ""
    )
    build_ok = build_ok and not provenance_detail
    return build_ok, provenance_detail


def _store_rebuild_outputs(
    rb: dict[Any, Any] | RebuildState, log: CheckLog, report: BuildVerifyReport, build_ok: bool, red_failed: bool, red_detail: str,
    provenance_detail: str,
) -> None:
    """The verdict, its rows and the output tails the fix prompt reads, onto rb."""
    rb["status"] = "clean" if build_ok else "failed"
    rb["last_exit_ok"] = build_ok
    rb["checks"] = [r.to_dict() for r in log.results()]
    # 16000 total, matching _replay_build's own cap above -- this used to re-truncate to 4000 on
    # top of that, which quietly threw away most of what the wider cap just preserved (the
    # fix prompt below reads exactly these two fields, so THIS slice, not _replay_build's, is
    # what actually reaches the model). truncate_middle, not a tail-only slice, for the same
    # keep-both-ends reason as _replay_build's own fix above.
    _combined_half = config.REBUILD_OUTPUT_COMBINED_TAIL_CHARS // 2
    rb["last_stdout_tail"] = truncate_middle(report.stdout_tail or "", _combined_half, _combined_half)
    # A red-gate violation replaces the (green) build's stderr as the fix node's feedback --
    # the passing test names are the actionable part, not a clean compiler log.
    rb["last_stderr_tail"] = truncate_middle(
        red_detail if red_failed
        else provenance_detail if provenance_detail
        else (report.stderr_tail or report.error or ""),
        _combined_half, _combined_half,
    )


async def _ledger_and_commit(
    provider: Any, thread_id: str, spec: RebuildSpec, state: dict[str, Any], rb: dict[Any, Any] | RebuildState, build_ok: bool,
    replayed: bool, red_detail: str,
) -> None:
    """The ledger entry; on a green build, the source commit and what later checks compare against."""
    ledger_entry: dict[str, Any] = {
        "stage": spec.key, "node": "rebuild", "ok": build_ok, "cycle": rb["fix_cycle_count"],
        "verify": "replay" if replayed else "discovery", **({"routed": rb["fix_outcome"]} if rb["fix_outcome"] else {}),
    }
    if red_detail:
        ledger_entry["red_gate"] = red_detail[:config.REBUILD_LEDGER_DETAIL_CHARS]
    await repo_files.append_ledger_entry(provider, thread_id, ledger_entry)
    if build_ok:
        # A green build is the checkpoint where the code-writing sessions' source changes
        # (codegen, fixes) become worth keeping -- the artifact-only commit sites never stage
        # source, so without this the pushed work branch would carry no code at all.
        await git_ops.commit_all(provider, thread_id, f"ai-dev-workflow: {spec.key} source changes (build green)")
        # What should_skip_rebuild / blame_downstream compare against later in this run.
        rb["passed_run_id"] = state.get("run_id") or ""
        rb["passed_commit"] = await git_ops.head_commit(provider, thread_id) or ""


async def _persist_fresh_build_commands(
    provider: Any, thread_id: str, rb: dict[str, Any], build_ok: bool, skip_toolchain_capture: bool,
    used_persisted_build_command: bool,
) -> None:
    """Persists a fresh discovery's build_commands into the manifest's shared toolchain once the
    build is proven green -- never a replay of already-persisted ones, never at the greenfield
    scaffold-only placement."""
    if build_ok and not skip_toolchain_capture and not used_persisted_build_command and rb["build_commands"]:
        await preflight_nodes.persist_toolchain_value(provider, thread_id, "build_commands", rb["build_commands"])


def _route_own_send_back(
    spec: RebuildSpec, state: dict[str, Any], rb: dict[str, Any], red_passed: list[str], red_detail: str,
    never_ran: bool,
) -> dict[str, Any] | None:
    """Records this check's red passing set and sets rb["fix_outcome"] when the check routes the next
    step itself: the approved tests back to their stage when a finished fix lap left them passing, or
    escalate when the build never ran. Returns the send-back's stages update, if any."""
    # The first red verdict goes to the fixer (the scaffold may really have over-implemented).
    # Once a fix lap has finished against it and the same tests (or more) still pass -- or the
    # laps are spent and some still do -- there is nothing left in the scaffold to strip: those
    # tests can't watch-fail, and only the stage that wrote them can fix that (run f739e947: an
    # absence test true in an empty scaffold, three laps to the cap). Compared against the lap
    # the earlier set was recorded at, not "any lap ever": a resume can re-enter this check
    # with no fix lap finished since.
    previous_passed, previous_lap = rb.get("last_red_passed") or [], rb.get("last_red_lap", 0)
    rb["last_red_passed"], rb["last_red_lap"] = red_passed, rb["fix_cycle_count"]
    stages_update = None
    stuck = tests_left_passing(red_passed, previous_passed, at_cap=rb["fix_cycle_count"] >= spec.max_fix_cycles)
    if spec.redraft_cap is not None and rb["fix_cycle_count"] > previous_lap and stuck:
        rb["fix_outcome"], stages_update = _tests_pass_before_implementation(spec, state, rb, stuck, red_detail)
    if never_ran:
        # This check has no infra budget and adds no retry: a human resubmits (make_escalate_node
        # records it as infra_transient, its row above says why).
        rb["fix_outcome"] = "escalate"
    return stages_update


def make_rebuild_node(spec: RebuildSpec):
    """The graph node for this placement's build check: builds the tree (and runs the TDD-red and
    provenance gates where the placement has them), records the check rows, and sets the route."""
    async def rebuild_node(state: dict[str, Any], run_config) -> dict[str, Any]:
        # Named run_config, not config -- config.py's module import above is used throughout this
        # function (config.REBUILD_OUTPUT_COMBINED_TAIL_CHARS etc.); a same-named parameter here
        # silently shadows it for the rest of the function body, resolving every config.CONSTANT
        # read to this RunnableConfig dict instead and crashing with AttributeError (root-caused
        # 2026-09-11, introduced by the output-truncation/config refactor before this fix).
        """Runs this placement's check: marks cannot_verify without a sandbox, skips a check that already
        passed this run once the next stage has started, else prunes emptied test files, builds, runs
        the gates, records the ledger and commit, and emits the node's start and finish events."""
        thread_id = run_config["configurable"]["thread_id"]
        rebuild = {key: dict(value) for key, value in (state.get("rebuild") or {}).items()}
        rb = rebuild.get(spec.key, default_rebuild_state())
        # Stamped on entry, so every path below (no sandbox, skip, pass, fail) records which attempt
        # this result belongs to; the fix/escalate nodes carry it forward unchanged.
        rb["attempt_started_at"] = state.get("attempt_started_at") or ""
        rb["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        # A send-back already routed (make_route_after_fix / make_route_after_rebuild); only this
        # check's own may route the next one.
        rb["fix_outcome"] = ""

        if sandbox_registry.get(thread_id) is None:
            # No sandbox means the build never ran. Escalate rather than declare it clean
            # (route reads cannot_verify).
            rb["status"] = "failed"
            rb["last_exit_ok"] = False
            rb["cannot_verify"] = True
            rebuild[spec.key] = rb
            return {"rebuild": rebuild}

        provider = get_sandbox_provider()
        # Clear the sticky no-sandbox flag: it survives END-terminated runs in the checkpoint,
        # and the router checks it FIRST -- without this a healthy resubmit insta-fails.
        rb["cannot_verify"] = False
        log = CheckLog(spec.key, rebuild_checks(spec))

        # Durable + live NODE_STARTED (root-caused 2026-09-11): a real build/red-gate check here
        # can run for minutes, but until now this node emitted no run_event at all, so
        # BuildView.tsx's RebuildConnector had NOTHING to show for a placement's first-ever
        # attempt (state.rebuild[spec.key] only exists after this function RETURNS) -- read live
        # as "two stages active at once" the first time it happened to overlap with the FOLLOWING
        # stage's own draft event arriving before this node's slower state-snapshot-based check
        # caught up. Same two-call pattern (append_event then emit_live) as every other RunEvent
        # site in this file; only fires on the path that can reach this node's own NODE_FINISHED
        # below (the no-sandbox early return above never touches either event).
        run_id = state.get("run_id", "unknown")
        start_event = RunEvent(
            run_id=run_id, session_id=thread_id, type=RunEventType.NODE_STARTED,
            stage=spec.key, node="rebuild", summary="rebuild check started",
        )
        start_event = await run_event_store.append_event(start_event)
        await run_event_stream.emit_live(start_event, run_config)

        if await _skip_rebuild_if_passed(provider, thread_id, state, spec, rb, run_id, run_config):
            rebuild[spec.key] = rb
            return {"rebuild": rebuild}

        # Before the build: an emptied test file would crash its suite's runner.
        inventory = (
            await _prune_and_inventory(provider, thread_id, state, spec.test_inventory_stage_key)
            if spec.test_inventory_stage_key else None
        )

        report, replayed, used_persisted_build_command, skip_toolchain_capture = await _rebuild_build(
            provider, thread_id, state, spec, rb,
        )
        build_ok = report.success and report.ok
        never_ran = _log_build_row(log, report, build_ok)

        # Persist a FRESH discovery's build_commands (never a replay of an already-persisted one,
        # and never at the greenfield scaffold-only placement -- see skip_toolchain_capture above)
        # once it is actually proven green, so the NEXT rebuild placement this run -- or a future
        # run's first placement, on a resumed/brownfield repo -- reads it instead of discovering it
        # again (Task 6, requirement 2/3).
        await _persist_fresh_build_commands(
            provider, thread_id, rb, build_ok, skip_toolchain_capture, used_persisted_build_command,
        )

        # Deliberate (Task 6 review, Important item): a persisted build_commands set that later
        # FAILS a replay here is never invalidated. This is intentional, not an oversight: a build
        # failure's own fix loop (make_fix_node, below) is written to FIX THE CODE so the SAME
        # command succeeds -- that is what this whole placement's replay-then-fix cycle already did
        # BEFORE Task 6 touched this file, persisted or not. (How the app STARTS is not cached at
        # all: e2e boots from the repository's start file.) The one real risk this accepts: a
        # persisted build_commands set that becomes stale for a reason no code fix can repair
        # (e.g. a later stage restructures the repo layout) will still burn a placement's fix
        # cycles before escalating, same as a bad FRESH discovery already could pre-Task-6 --
        # not a new failure mode, just not actively short-circuited either.

        build_ok, red_failed, red_detail, red_passed = await _rebuild_red_gate(
            provider, thread_id, state, spec, log, build_ok,
        )

        build_ok, provenance_detail = await _red_repeat_and_provenance(
            provider, thread_id, state, spec, rb, log, build_ok, red_failed, red_detail,
        )

        _store_rebuild_outputs(rb, log, report, build_ok, red_failed, red_detail, provenance_detail)
        stages_update = _route_own_send_back(spec, state, rb, red_passed, red_detail, never_ran)
        rebuild[spec.key] = rb

        await _ledger_and_commit(provider, thread_id, spec, state, rb, build_ok, replayed, red_detail)

        # Durable + live NODE_FINISHED, closing the NODE_STARTED span above.
        finish_event = RunEvent(
            run_id=run_id, session_id=thread_id, type=RunEventType.NODE_FINISHED,
            stage=spec.key, node="rebuild", summary=f"rebuild check {'passed' if build_ok else 'failed'}",
            payload={"passed": build_ok, "cycle": rb["fix_cycle_count"]},
        )
        finish_event = await run_event_store.append_event(finish_event)
        await run_event_stream.emit_live(finish_event, run_config)
        if rb["fix_outcome"] == "redraft_tests":
            logger.warning(
                "rebuild %s: approved tests still pass after a scaffold fix lap -- back to %s",
                spec.key, spec.test_inventory_stage_key,
            )
            await _restart_fix_laps(thread_id, spec, state, rb, rb["fix_cycle_count"])
            if stages_update:
                await _rebase_owner_scope(provider, thread_id, spec, stages_update)
        return {
            "rebuild": rebuild,
            **({"test_inventory": inventory} if inventory else {}),
            **({"stages": stages_update} if stages_update else {}),
        }

    return rebuild_node


def make_route_after_rebuild(spec: RebuildSpec) -> Callable[[dict[str, Any]], str]:
    """The router after this placement's build check."""
    def route(state: dict[str, Any]) -> str:
        """Escalate when the build never ran for want of a sandbox, this check's own send-back when it set
        one, next when the build passed, fix while laps remain, else escalate."""
        rb = (state.get("rebuild") or {}).get(spec.key, default_rebuild_state())
        if rb.get("cannot_verify"):
            return "escalate"  # no sandbox -- the build never ran; a human must see it
        if rb.get("fix_outcome"):
            return rb["fix_outcome"]  # this check's send-back ("redraft_tests" / "escalate"), even at the lap cap
        if rb["last_exit_ok"]:
            return "next"
        if rb["fix_cycle_count"] < spec.max_fix_cycles:
            return "fix"
        return "escalate"

    return route


def make_route_after_fix(spec: RebuildSpec) -> Callable[[dict[str, Any]], str]:
    """After a fix lap: build again, unless make_fix_node proved the approved tests don't compile
    ("redraft_tests" / "escalate", see tests_redraft_outcome)."""
    def route(state: dict[str, Any]) -> str:
        """This placement's send-back route when the fix lap set one, else rebuild."""
        return ((state.get("rebuild") or {}).get(spec.key) or {}).get("fix_outcome") or "rebuild"

    return route


def route_after_escalate(state: dict[str, Any]) -> str:
    """Post-escalate routing shared by all POST_STAGE_REBUILD placements: a sandbox-alive escalate
    ("exit") continues into metrics-exit_draft so the run still gets its exit report, manifest and
    session close; cannot_verify ("end") means the sandbox is GONE and metrics-exit's own
    draft/verify/finalize all execute in the sandbox -- routing there would only crash-escalate
    again. Reads run_failure["type"], NOT rebuild[key]["cannot_verify"]: make_escalate_node resets
    that flag in the same super-step it records the failure."""
    return "end" if (state.get("run_failure") or {}).get("type") == "cannot_verify" else "exit"


# Run 1ae476bf: the scaffold declared `MaxLength = 200` because the plan says so, a test of that
# value passed before any implementation, and the red gate failed with no fix lap left. Scoped to
# what the scaffold itself adds (zeroing a brownfield constant breaks the running app), and never at
# the cost of a type or a collision (two enum members or `case` labels set to 0 don't compile).
# Shared by the scaffold addendum and both red-gate "PASSED" messages; rebuild_build_fix.md says the same.
_SCAFFOLD_PLACEHOLDER_RULE = (
    "A constant, field or property THIS scaffold adds that the tests read takes a placeholder of its "
    "declared type instead of the planned value -- 0, an empty string, false, or an empty instance for "
    "a non-nullable reference (never null) -- so a test of that value fails until the implementation "
    "stage sets it. Never touch one already in the tree, never change a declared type to fit a "
    "placeholder, and leave a literal, union or `as const` type, an enum member and a value used as a "
    "`case` label as planned: two placeholders there would collide."
)

_SCAFFOLD_ONLY_ADDENDUM = (
    "You may ONLY add minimal compile-enabling scaffolding: signatures, classes, and interfaces "
    "that don't yet exist, each throwing NotImplementedException (or the stack's equivalent) in "
    "every method body. Do NOT implement real behavior. Tests must remain failing at RUNTIME after "
    "your change -- only what stops a suite from compiling or starting (missing symbols, project or "
    "test-runner wiring outside the frozen test files, dependencies) is your job here. If a test fails to compile "
    "because it references a symbol that doesn't exist yet, add the minimal stub; do not make the "
    "test pass. "
    + _SCAFFOLD_PLACEHOLDER_RULE + " "
    # R1b (run 5e879fdc): a fixer shown one project's error fixed only that one, and the red gate
    # then failed on another suite that could not start -- a second fix turn.
    "The TDD-red gate runs right after this build and fails if any listed test file's suite cannot "
    "start. Before ending, make every listed test file's project or package exist and its runner start "
    "(project files, package manifest, dependencies), not only the project named in this error."
)


async def _snapshot_files(provider: Any, thread_id: str, paths: list[str]) -> dict[str, str]:
    """Current content of each existing file in `paths`."""
    snap = {}
    for path in paths:
        content = await repo_files.read_repo_file(provider, thread_id, path)
        if content is not None:
            snap[path] = content
    return snap


async def _edited_files(provider: Any, thread_id: str, snapshot: dict[str, str]) -> dict[str, str | None]:
    """Each snapshotted file whose content changed since the snapshot -> its content now (None:
    deleted)."""
    edited: dict[str, str | None] = {}
    for path, content in snapshot.items():
        now = await repo_files.read_repo_file(provider, thread_id, path)
        if now != content:
            edited[path] = now
    return edited


async def _restore_changed(provider: Any, thread_id: str, snapshot: dict[str, str]) -> list[str]:
    """Rewrites every snapshotted file whose content changed (or that was deleted) since the
    snapshot; returns those paths."""
    restored = list(await _edited_files(provider, thread_id, snapshot))
    for path in restored:
        await repo_files.write_repo_file(provider, thread_id, path, snapshot[path])
    return restored


def _test_edit_diff(snapshot: dict[str, str], edited: dict[str, str | None]) -> str:
    """Unified diff from each approved test file to the fixer's version of it. Pure."""
    return "\n".join(
        "\n".join(difflib.unified_diff(
            snapshot[path].splitlines(), (edited[path] or "").splitlines(),
            f"a/{path}", f"b/{path}" if edited[path] is not None else "/dev/null", lineterm="",
        ))
        for path in sorted(edited)
    )


_DIGITS_RE = re.compile(r"\d+")


def _error_set_fingerprint(build_output: str, test_files: list[str]) -> str:
    """The restored-tree build's error set, for an equality check only: the output lines naming one
    of the approved `test_files` (every line if none do), repeats kept, digit runs collapsed so a
    build's timings and shifted line numbers don't make the same errors look new. The truncation
    marker and the two lines it cuts mid-line are dropped: where they cut moves with unrelated
    length changes. Pure."""
    names = {posixpath.basename(path) for path in test_files}
    raw = [line.strip() for line in build_output.splitlines()]
    cut = {i + d for i, line in enumerate(raw) if OMITTED_LINE_RE.fullmatch(line) for d in (-1, 0, 1)}
    lines = [line for i, line in enumerate(raw) if line and i not in cut]
    named = [line for line in lines if any(name in line for name in names)] or lines
    return hashlib.sha256("\n".join(sorted(_DIGITS_RE.sub("#", line) for line in named)).encode()).hexdigest()


def tests_redraft_outcome(fingerprint: str, previous: str, redrafts_used: int, redraft_cap: int) -> str:
    """Where proof that the approved tests are at fault goes: back to the stage that wrote them
    ("redraft_tests"), or "escalate" when this same proof already came back after one of its
    redrafts, or its redraft budget is spent. Pure."""
    return "escalate" if fingerprint == previous or redrafts_used >= redraft_cap else "redraft_tests"


def tests_left_passing(passed: list[str], previous: list[str], at_cap: bool) -> list[str]:
    """The tests a scaffold fix lap could not make fail, for the stage that wrote them: those the
    previous TDD-red check also saw passing, when the lap shrank nothing (`passed` is the same set
    or a superset -- another lap won't either) or no lap is left. A shrunk set with laps left is
    progress: []. Pure."""
    kept = sorted(set(passed) & set(previous))
    return kept if kept and (at_cap or set(passed) >= set(previous)) else []


# The report keys a Red Gate send-back marks its verdict with (_send_back's callers). Approving the
# owning stage's redraft clears only a verdict carrying one of these (graph.make_gate_node).
_SEND_BACK_MARKERS = ("tests_dont_compile", "tests_pass_before_implementation")


def is_send_back_verdict(verification: dict[str, Any] | None) -> bool:
    """Whether `verification` is a Red Gate send-back's verdict, not the stage's own verify. Pure."""
    report = (verification or {}).get("report") or {}
    return any(report.get(key) for key in _SEND_BACK_MARKERS)


def _send_back(
    spec: RebuildSpec, state: dict[str, Any], rb: dict[str, Any], *, fingerprint: str, check: Check,
    problem: str, evidence: str, repeated: str, details: str, marker: dict[str, Any], feedback: str,
) -> tuple[str, dict[str, Any] | None]:
    """The Red Gate's one channel for approved tests no scaffold fix lap can repair. Updates `rb`;
    returns (outcome, the `stages` update or None).

    "redraft_tests" hands the stage that owns the tests the same failed-verification record its own
    verify writes (last_verification + verify_cycle_count, the channel make_route_after_verify's
    "retry" and should_skip_draft already honour), so its next draft gets `feedback` through
    _verification_feedback_message; `marker` is the report key that lets its gate clear the verdict
    (is_send_back_verdict). The caller restarts the fix laps (_restart_fix_laps). No I/O."""
    owner, cap = spec.test_inventory_stage_key, spec.redraft_cap() if spec.redraft_cap else 0
    stage = dict(state["stages"][owner])
    used = stage.get("verify_cycle_count", 0)
    previous = rb.get("tests_redraft_fingerprint", "")
    # Run-scoped: a later run's redraft starts from a fresh budget, so an old match proves nothing.
    fingerprint = f"{state.get('run_id', 'unknown')}:{fingerprint}"
    outcome = tests_redraft_outcome(fingerprint, previous, used, cap)
    rb["tests_redraft_fingerprint"] = fingerprint
    rb["status"], rb["last_exit_ok"] = "failed", False
    if outcome == "escalate":
        why = f"{repeated} came back after it redrafted them" if fingerprint == previous else (
            f"its redraft budget ({cap}) is spent"
        )
        rb["last_stderr_tail"] = f"{problem} and can't go back to {owner} again: {why}. {evidence}\n\n{details}"
        return outcome, None
    log = CheckLog(spec.key, (check,))
    log.failed(check, evidence)
    stage["verify_cycle_count"] = used + 1
    stage["max_verify_cycles"] = cap
    stage["last_verification"] = {
        "passed": False, "feedback": feedback, "report": marker,
        "checks": [r.to_dict() for r in log.results()],
        "lap": used + 1, "attempt": used + 1 + stage.get("infra_retry_count", 0),
    }
    rb["last_stderr_tail"] = f"{problem}. {evidence} Sent back to {owner} (redraft {used + 1} of {cap}).\n\n{details}"
    return outcome, {**state["stages"], owner: stage}


async def _restart_fix_laps(thread_id: str, spec: RebuildSpec, state: dict[str, Any], rb: dict[str, Any], laps: int) -> None:
    """After a send-back the redrafted tests get a full set of fix laps to re-scaffold against (the
    owning stage's redraft budget bounds the round trips). Laps 0..laps-1 restart, so close each
    one's session: reusing a key resumes a conversation about tests that have changed."""
    for lap_no in range(laps):
        await close_session(
            thread_id, f"rebuild-{spec.key}", lap_role("draft", state.get("run_id", "unknown"), lap_no), provider=state["provider"],
        )
    rb["fix_cycle_count"] = 0


async def _rebase_owner_scope(provider: Any, thread_id: str, spec: RebuildSpec, stages_update: dict[str, Any]) -> None:
    """A send-back re-enters the stage that owns the tests, and that stage's write-scope gate diffs
    against the baseline it captured before its first draft. By now the tree also holds this
    placement's scaffold, uncommitted until a green build: not that stage's writes, yet its gate
    quarantined them as out of scope (run db899259: the apps/api and apps/web scaffold quarantined,
    a committed package.json flagged for deletion, the scaffold lost). Commit the tree as it stands
    and move the owner's baseline to that commit, so its re-entry judges only what its redraft
    writes. A stage that captures no baseline keeps None. Mutates `stages_update`."""
    owner = stages_update[spec.test_inventory_stage_key]
    if owner.get("baseline_commit") is None:
        return
    await git_ops.commit_all(
        provider, thread_id, f"ai-dev-workflow: {spec.key} scaffold before sending tests back to {spec.test_inventory_stage_key}",
    )
    head = await git_ops.head_commit(provider, thread_id)
    if head:
        owner["baseline_commit"] = head


def _tests_dont_compile(
    spec: RebuildSpec, state: dict[str, Any], rb: dict[str, Any],
    snapshot: dict[str, str], edited: dict[str, str | None], restored_build: BuildVerifyReport,
) -> tuple[str, dict[str, Any] | None]:
    """Acts on the proof (make_fix_node): the build passes only with the fixer's edits to approved
    test files. Its feedback carries the build errors and the fixer's diff (_send_back)."""
    head, tail = config.REBUILD_TESTS_REDRAFT_HEAD_CHARS, config.REBUILD_TESTS_REDRAFT_TAIL_CHARS
    output = "\n".join(part for part in (restored_build.stdout_tail, restored_build.stderr_tail) if part)
    errors = truncate_middle(output, head, tail)
    files = sorted(edited)
    return _send_back(
        spec, state, rb,
        # Over the replayed output (wider than the feedback's cut) and EVERY approved test file, not
        # just the ones this lap's fixer touched -- the same restored tree must always hash the same.
        fingerprint=_error_set_fingerprint(output, sorted(snapshot)),
        check=REBUILD_BUILD,
        problem="The approved tests don't compile",
        evidence=f"Part of the build passes only with edits to the approved test files ({', '.join(files)}).",
        repeated="the same build errors",
        details=errors,
        marker={"tests_dont_compile": files},
        feedback=render_prompt(
            load_prompt("ac_to_tests_compile_redraft_segment"),
            test_files="\n".join(f"- {path}" for path in files),
            build_errors=errors,
            suggested_diff=truncate_middle(_test_edit_diff(snapshot, edited), head, tail),
        ),
    )


def _tests_pass_before_implementation(
    spec: RebuildSpec, state: dict[str, Any], rb: dict[str, Any], stuck: list[str], red_detail: str,
) -> tuple[str, dict[str, Any] | None]:
    """Acts on the proof (make_rebuild_node): `stuck`, the tests a finished scaffold fix lap could
    not make fail (tests_left_passing). Its feedback names them (bounded); the marker carries all."""
    shown = config.REBUILD_PASSED_TESTS_PREVIEW_MAX
    listed = "\n".join(f"- {name}" for name in stuck[:shown]) + (
        f"\nand {len(stuck) - shown} more" if len(stuck) > shown else ""
    )
    return _send_back(
        spec, state, rb,
        fingerprint=hashlib.sha256("\n".join(stuck).encode()).hexdigest(),
        check=RED_NONE_PASS,
        problem="The approved tests pass before any implementation exists",
        evidence=f"A scaffold fix lap could not make them fail: {', '.join(_passed_preview(stuck))}.",
        repeated="the same passing tests",
        details=red_detail,
        marker={"tests_pass_before_implementation": stuck},
        feedback=render_prompt(load_prompt("ac_to_tests_vacuous_red_redraft_segment"), passing_tests=listed),
    )


async def _prove_and_restore_tests(
    provider: Any, thread_id: str, spec: RebuildSpec, state: dict[str, Any], rb: dict[Any, Any] | RebuildState,
    test_snapshot: dict[str, str],
) -> tuple[str, Any]:
    """After a scaffold fix turn: prove whether the approved tests build only with the fixer's edits,
    then put every edited test file back. Returns (outcome, stages_update)."""
    outcome, stages_update = "", None
    edited = await _edited_files(provider, thread_id, test_snapshot)
    # Exit codes only, no error-text reading: each build command WITH the fixer's test edits before
    # they are reverted, then the ones that passed again without. A command green only with them
    # proves the approved tests themselves fail it -- no fix lap can change that (each one is
    # reverted), so it goes back to the stage that owns them instead of spending laps to the cap.
    # Per command (run 1b639764): a lint error in an approved test file never went back while
    # another command (a type check) still failed, and every lap's restored edit hit the cap.
    prove = bool(edited) and spec.redraft_cap is not None and bool(rb.get("build_commands"))
    try:
        green = [c for c in rb["build_commands"] if (await _replay_build(provider, thread_id, [c])).ok] if prove else []
    finally:
        # Even on a Stop mid-build: the fixer's test edits must never stay in the tree.
        restored = await _restore_changed(provider, thread_id, test_snapshot)
    if green:
        without_edits = await _replay_build(provider, thread_id, green)
        # A build that never ran (its lock wait ran out) proves nothing about the tests.
        if not without_edits.ok and without_edits.error != BUILD_NEVER_RAN:
            outcome, stages_update = _tests_dont_compile(spec, state, rb, test_snapshot, edited, without_edits)
    if restored:
        logger.warning("rebuild %s: the fixer edited approved test files -- restored %s", spec.key, restored)
        await repo_files.append_ledger_entry(
            provider, thread_id,
            {"stage": spec.key, "node": "fix", "restored_test_files": restored, **({"routed": outcome} if outcome else {})},
        )
    return outcome, stages_update


def _fix_addendum(spec: RebuildSpec, test_snapshot: dict[str, str]) -> str:
    """The fix prompt's addendum: the scaffold-only rules (or the placement's own addendum), plus the
    frozen approved test files when the turn snapshotted any."""
    addendum = _SCAFFOLD_ONLY_ADDENDUM if spec.fix_scope == "scaffold_only" else spec.fix_prompt_addendum
    if test_snapshot:
        addendum += "\n\n" + render_prompt(
            load_prompt("rebuild_frozen_tests_segment"), test_files="\n".join(f"- {path}" for path in test_snapshot),
        )
    return addendum


async def _fixer_model(thread_id: str, spec: RebuildSpec, state: dict[str, Any], rb: dict[str, Any]) -> Any:
    """The autopilot fixer's chat model: a fresh session for this lap (lap 0's discovery-turn session
    closed first), on the dedicated "rebuild" model entry with an explicitly declared tool set."""
    if rb["fix_cycle_count"] == 0:
        # R1: lap 0's key is the discovery turn's too (stack_runner: this stage_key, lap 0), and
        # that session was told "Do not edit" -- resuming it handed the fixer that conversation
        # (run 5e879fdc). Laps >= 1 have their own keys; infra retries below still resume.
        await close_session(
            thread_id, f"rebuild-{spec.key}", lap_role("draft", state.get("run_id", "unknown"), 0),
            provider=state["provider"],
        )
    return get_chat_model_for_thread(
        thread_id,
        f"rebuild-{spec.key}",
        # Fresh session per retry lap (mirrors e2e_fix_node/graph.py's draft/audit/fix nodes): a
        # static "draft" role let --resume replay every prior retry's full transcript into each
        # new one. fix_cycle_count is this placement's own existing retry counter, already
        # incremented per attempt and capped by spec.max_fix_cycles -- no new state.
        lap_role("draft", state.get("run_id", "unknown"), rb["fix_cycle_count"]),
        provider=state["provider"],
        # Task 3b (Part 2 Ruling 10) fix-round-3 -- same mechanism/fix as every other
        # graph-node call site in this task.
        run_id=state.get("run_id", "unknown"),
        model_name=model_config.get_model_name("rebuild", "draft", state["provider"]) or model_config.get_model_name("plan", "draft", state["provider"]),
        sandbox=sandbox_registry.get(thread_id),
        available_tools=[
            "builtin:view", "builtin:grep", "builtin:glob", "builtin:bash",
            "builtin:edit", "builtin:create", "builtin:apply_patch", "builtin:skill",
        ],
        # Always autopilot -- a fix node's whole purpose requires write access.
        agent_mode="autopilot",
    )


async def _emit_fix_finished(
    thread_id: str, run_id: str, spec: RebuildSpec, rb: dict[str, Any], fix_messages: list[Any], fix_response: Any,
    model: Any, run_config: Any,
) -> None:
    """The fix lap's durable + live NODE_FINISHED event, carrying the turn's input/output text and its
    token usage."""
    input_text, output_text, input_size, output_size = encode_io_text(
        fix_messages,
        str(fix_response.content) if fix_response is not None else "(infra failure -- fix lap not attempted)",
    )
    finish_event = RunEvent(
        run_id=run_id, session_id=thread_id, type=RunEventType.NODE_FINISHED,
        stage=spec.key, node="fix", summary="rebuild fix applied",
        payload={"cycle": rb["fix_cycle_count"]},
        input_text=input_text, output_text=output_text,
        input_size=input_size, output_size=output_size,
        # Overview-tab rebuild-row cost fix (2026-09-22): every other direct-ainvoke()
        # node in this codebase (graph.py's draft/audit/fix nodes, e2e_nodes.py,
        # metrics_nodes.py, test_hardening_nodes.py) attaches model._last_usage to its own
        # finish event -- this was the one exception, so a rebuild placement's fix laps
        # never had a cost anywhere. # noqa: SLF001, same private-attribute access every
        # one of those other call sites already uses.
        token_usage=model._last_usage,
    )
    finish_event = await run_event_store.append_event(finish_event)
    await run_event_stream.emit_live(finish_event, run_config)


def make_fix_node(spec: RebuildSpec):
    """The graph node for this placement's fix lap: an autopilot fixer turn on the failing build or
    red-gate output."""
    async def fix_node(state: dict[str, Any], run_config) -> dict[str, Any]:
        # See rebuild_node's own comment: named run_config to avoid shadowing the config module.
        """Runs one fix lap: a fresh session per lap under the repository's fixer guard, with the approved
        tests restored after a scaffold-only lap; tests that build only with the fixer's edits go back
        to their stage (the laps restart), else the lap is counted."""
        thread_id = run_config["configurable"]["thread_id"]
        rebuild = {key: dict(value) for key, value in (state.get("rebuild") or {}).items()}
        rb = rebuild.get(spec.key, default_rebuild_state())

        # The scaffold-only fixer must never touch the approved tests -- they are the contract the
        # red gate holds the scaffold to. Enforced, not just asked: the plan's test files are
        # snapshotted before the turn and any it edited or deleted are put back after (observed
        # live, run c2bbdca1: a fixer chasing a false red-gate verdict rewrote a Playwright spec).
        # The prompt names them, so the fixer knows its edits there are reverted (run 2be07fc2:
        # three laps of the same test fixes, each silently undone).
        test_snapshot: dict[str, str] = {}
        if spec.fix_scope == "scaffold_only" and sandbox_registry.get(thread_id) is not None:
            provider = get_sandbox_provider()
            test_snapshot = await _snapshot_files(provider, thread_id, await _planned_test_files(provider, thread_id))

        system, template = load_prompt_pair("rebuild_build_fix")
        prompt = render_prompt(
            template,
            addendum=_fix_addendum(spec, test_snapshot),
            stdout_tail=rb["last_stdout_tail"],
            stderr_tail=rb["last_stderr_tail"],
        )

        # Own session key per placement (rebuild-<key>:draft), not plan:draft -- sharing plan's key
        # returned its cached read-only session so this autopilot fixer silently couldn't write, and
        # bled plan's conversation across every R placement. Dedicated "rebuild" model entry
        # (falling back to plan's) -- the fixer needs codegen-tier capability regardless of how
        # cheap the drafting roster is.
        #
        # No custom_agents: confirmed live (twice -- ac-to-tests, then minimal-code-to-green) that
        # a session created with custom_agents silently loses part of the agent's own declared
        # `tools:` list, leaving a "fixer" that cannot edit anything and answers in prose instead.
        # available_tools IS honored, so the tool set is declared here.
        model = await _fixer_model(thread_id, spec, state, rb)
        run_id = state.get("run_id", "unknown")
        # Durable + live NODE_STARTED/FINISHED (Overview-tab redraft history, Workstream 3): this
        # node previously emitted no run_event of its own (unlike rebuild_node's "rebuild" pair
        # just above), so a rebuild placement's own fix laps had no Overview-tab entry at all.
        # Same two-call, sandbox-guarded pattern as every other RunEvent site in this file.
        if sandbox_registry.get(thread_id) is not None:
            start_event = RunEvent(
                run_id=run_id, session_id=thread_id, type=RunEventType.NODE_STARTED,
                stage=spec.key, node="fix", summary="rebuild fix started",
            )
            start_event = await run_event_store.append_event(start_event)
            await run_event_stream.emit_live(start_event, run_config)

        # The repository's sign-in policy (contract C10, R45): this build fixer edits app code on
        # autopilot, so it gets the same fixer segments as every other fixer, and its guard freezes
        # the app's own sign-in files under preserve (R107).
        from .graph import get_app_auth, policy_segments  # lazy: graph imports this module

        # One suppression vocabulary for every fixer (fixer_guard.begin_turn / end_turn below).
        guard = await fixer_guard.begin_turn(get_sandbox_provider(), thread_id, app_auth=get_app_auth(state)) if sandbox_registry.get(thread_id) is not None else None
        fix_messages = [SystemMessage(content=system), *policy_segments(state, kind="fixer"), HumanMessage(content=prompt)]
        fix_response = None
        try:
            fix_response = await call_with_infra_retry(
                lambda: model.ainvoke(fix_messages),
                label=f"rebuild-{spec.key}:fix",
            )
        except (TimeoutError, RuntimeError) as exc:
            # A Copilot session failure that survived infra_retry's own backoff attempts. No new
            # separate counter here (unlike make_draft_node/make_verify_node): fix_node has no
            # routing decision of its own -- rebuild_node's NEXT build-check run is what decides
            # pass/fail, driven only by fix_cycle_count vs max_fix_cycles. Tagging last_stderr_tail
            # lets make_escalate_node's failure_type classification (run_failure.py) correctly
            # report infra_transient/quota_exhausted if this stage does eventually escalate,
            # instead of looking like a genuine build defect.
            logger.warning("rebuild fix infra-exhausted for %s -- counting the lap: %s", spec.key, exc)
            rb["last_stderr_tail"] = (
                f"[infra failure, fix lap not attempted] {exc}"
            )[-config.REBUILD_OUTPUT_COMBINED_TAIL_CHARS:]

        if sandbox_registry.get(thread_id) is not None:
            await _emit_fix_finished(thread_id, run_id, spec, rb, fix_messages, fix_response, model, run_config)

        outcome, stages_update = "", None
        if test_snapshot and sandbox_registry.get(thread_id) is not None:
            provider = get_sandbox_provider()
            outcome, stages_update = await _prove_and_restore_tests(provider, thread_id, spec, state, rb, test_snapshot)
        await fixer_guard.end_turn(get_sandbox_provider(), thread_id, guard, stage=spec.key)

        if outcome == "redraft_tests":
            logger.warning(
                "rebuild %s: the approved tests build only with the fixer's edits -- back to %s",
                spec.key, spec.test_inventory_stage_key,
            )
            # This lap isn't counted yet, so laps 0..now restart.
            await _restart_fix_laps(thread_id, spec, state, rb, rb["fix_cycle_count"] + 1)
            if stages_update:
                await _rebase_owner_scope(provider, thread_id, spec, stages_update)
        elif not outcome:
            rb["fix_cycle_count"] = rb["fix_cycle_count"] + 1
            rb["status"] = "fixing"
        rb["fix_outcome"] = outcome
        rebuild[spec.key] = rb
        return {"rebuild": rebuild, **({"stages": stages_update} if stages_update else {})}

    return fix_node


async def _blame_next_stage_if_passed(
    thread_id: str, spec: RebuildSpec, state: dict[str, Any], rb: dict[str, Any], payload: dict[str, Any],
    never_ran: bool,
) -> dict[str, Any]:
    """The escalation payload, blamed on the next stage (blame_downstream) when this check passed
    earlier THIS run and files changed since; otherwise unchanged."""
    # Passed earlier THIS run, failing now: the files changed since that pass broke it, and
    # those belong to the stage after it (blame_downstream). An earlier run's pass proves
    # nothing about this run's own redraft of the stage before it.
    passed_commit = rb.get("passed_commit") or ""
    if (
        not rb.get("cannot_verify") and not never_ran and spec.next_stage_key and passed_commit
        and rb.get("passed_run_id") and rb.get("passed_run_id") == state.get("run_id")
    ):
        changed = await git_ops.changed_since(get_sandbox_provider(), thread_id, passed_commit)
        if changed:
            payload = blame_downstream(payload, spec, passed_commit, changed)
    return payload


def make_escalate_node(spec: RebuildSpec):
    """The graph node that ends a placement that cannot pass: records the run failure and resets its
    counters."""
    async def escalate_node(state: dict[str, Any], run_config) -> dict[str, Any]:
        # See rebuild_node's own comment: named run_config to avoid shadowing the config module.
        """Records the run failure (cannot_verify, a tree-lock wait, or the lap cap, blamed on the next
        stage when the check passed earlier this run and files changed since), keeps the sandbox unless
        it is gone, and resets the fix count and cannot_verify flag."""
        thread_id = run_config["configurable"]["thread_id"]
        rb = (state.get("rebuild") or {}).get(spec.key, default_rebuild_state())
        # R never auto-approves past a failing build -- and never pauses for a human either: with
        # run_failure set, the run continues into metrics-exit (sandbox alive) so the exit report
        # still gets written, or ENDs (cannot_verify -- see route_after_escalate). Counters/flags
        # are reset in the same return so the checkpointed thread isn't poisoned for the next
        # resubmission.
        # The build check's own row says whether the latest build never ran (its lock wait ran out):
        # an infra failure, which nothing changed since an earlier pass caused.
        never_ran = any(c.get("id") == REBUILD_BUILD.id and c.get("status") == "infra" for c in rb.get("checks") or [])
        payload = {
            "stage": spec.key,
            "type": "cannot_verify" if rb.get("cannot_verify") else "tree_lock_wait" if never_ran else "rebuild_cap_exceeded",
            "stdout_tail": rb["last_stdout_tail"],
            "stderr_tail": rb["last_stderr_tail"],
            # session_store._build_failure reads only feedback/report for failure_message -- without
            # this the DB row's message is empty and the support/UI surfaces show a bare type.
            "feedback": (rb["last_stderr_tail"] or rb["last_stdout_tail"] or "")[-config.REBUILD_ESCALATE_FEEDBACK_CHARS:],
        }
        payload = await _blame_next_stage_if_passed(thread_id, spec, state, rb, payload, never_ran)
        payload = await run_failure.record_run_failure_and_reset(
            thread_id, state.get("run_id"),
            payload=payload,
            detail_for_classification=f"{rb['last_stdout_tail']} {rb['last_stderr_tail']}",
            default_failure_type="infra_transient" if never_ran else "gate_exhausted",
            # route_after_escalate sends every non-cannot_verify type on into metrics-exit_draft
            # in this SAME sandbox -- tearing the container down here raced that node and lost.
            keep_sandbox=not rb.get("cannot_verify"),
        )
        rebuild = {key: dict(value) for key, value in (state.get("rebuild") or {}).items()}
        rebuild.setdefault(spec.key, default_rebuild_state())
        rebuild[spec.key]["fix_cycle_count"] = 0
        rebuild[spec.key]["cannot_verify"] = False
        return {"rebuild": rebuild, "run_failure": payload}

    return escalate_node


def _demo() -> None:
    """`cd agent && uv run python -m src.rebuild`."""
    # A replayed build runs under its own limit, never the 30s docker-admin default (a real
    # `next build` outlasts it, and every fix lap then "fails" with nothing to fix).
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import patch as _patch

    limits: list[Any] = []

    class _Timed:
        """Sandbox stand-in that asserts the build runs as the agent and records each exec's timeout."""
        async def exec_in_sandbox(self, _thread_id: str, _command: str, **kw: Any) -> Any:
            """Records the timeout (asserting runs_as is agent) and succeeds."""
            assert kw.get("runs_as") == "agent", kw  # the repo's own build runs as the agent
            limits.append(kw.get("timeout_seconds"))
            return SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")

    with _patch.object(config, "AIDW_REBUILD_BUILD_TIMEOUT_SECONDS", 900):
        assert asyncio.run(_replay_build(_Timed(), "t", [{"cwd": ".", "command": "npm run build"}])).ok
        # 900 bounds the build itself, inside the tree-build lock; the exec adds the lock wait.
        assert limits == [with_tree_build_lock("npm run build", 900)[1]] and limits[0] > 900, limits

    def _s_red_gate_verdicts() -> None:
        # Vacuous red is a FAIL: no parsed outcomes must not open the gate.
        """Self-check of red_gate_verdict (no outcomes fails, a passing test fails) and the ticket-scoped
        eligible_red_verdict (completed criteria may pass, no eligible test fails)."""
        ok, passed, failed = red_gate_verdict({})
        assert not ok and passed == [] and failed == 0
        ok, _, failed = red_gate_verdict({"a": "fail", "b": "fail"})
        assert ok and failed == 2
        ok, passed, _ = red_gate_verdict({"a": "fail", "b": "pass"})
        assert not ok and passed == ["b"]

        # Ticket-scoped red (eligible_red_verdict): completed criteria's green regression tests are
        # exempt; only tests attributing to the eligible set must be red; vacuous scope is a FAIL.
        outcomes = {
            "[US-0001.1] old feature still works": "pass",   # completed -- may pass
            "[US-0003.1] new feature does X": "fail",        # eligible -- correctly red
        }
        ok, passed, failed = eligible_red_verdict(outcomes, {"US-0003.1"})
        assert ok and passed == [] and failed == 1
        ok, passed, _ = eligible_red_verdict(
            {**outcomes, "[US-0003.1] new feature already green": "pass"}, {"US-0003.1"}
        )
        assert not ok and passed == ["[US-0003.1] new feature already green"]
        ok, passed, failed = eligible_red_verdict(outcomes, {"US-0009.9"})
        assert not ok and passed == [] and failed == 0, "no test names the eligible AC -- vacuous is a FAIL"
    _s_red_gate_verdicts()

    def _s_scaffold_provided() -> None:
        # Scaffold-provided criteria (the approved plan's list): only a test attributing SOLELY to
        # listed criteria is exempt -- its pass is an advisory, never a failure; an unlisted test's
        # pass still fails, naming only it; a test naming a listed AND an unlisted id is not exempt;
        # vacuous red stays a failure; no list changes nothing.
        """Self-check of the scaffold-provided exemption: only a test attributing solely to listed
        criteria may pass (as an advisory); an unlisted or mixed one still fails, vacuous red still
        fails, and no list changes nothing."""
        listed, unlisted = "[US-0004.3] stats API answers 401 with no sign-in", "[US-0001.1] counter starts at zero"
        both = "[US-0004.3] [US-0001.2] sign-in and counter"
        provided_ids = {"US-0004.3"}
        ok, detail, passed, provided = _red_outcome_verdict({listed: "pass", unlisted: "fail"}, None, None, provided_ids)
        assert ok and passed == [] and provided == [listed], detail
        ok, detail, passed, provided = _red_outcome_verdict({listed: "pass", unlisted: "pass"}, None, None, provided_ids)
        assert not ok and passed == [unlisted] and provided == [listed] and listed not in detail, detail
        # Each "PASSED" message, and the scaffold addendum, carries the one scoped placeholder rule.
        assert detail.endswith(_SCAFFOLD_PLACEHOLDER_RULE) and _SCAFFOLD_PLACEHOLDER_RULE in _SCAFFOLD_ONLY_ADDENDUM, detail
        assert _red_outcome_verdict({"[US-0005.1] new feature": "pass"}, {"US-0005.1"}, None)[1].endswith(_SCAFFOLD_PLACEHOLDER_RULE)
        ok, _, passed, provided = _red_outcome_verdict({both: "pass", unlisted: "fail"}, None, None, provided_ids)
        assert not ok and passed == [both] and provided == []
        ok, detail, passed, provided = _red_outcome_verdict({listed: "pass"}, None, None, provided_ids)
        assert not ok and passed == [] and provided == [listed] and "no test naming a criterion failed" in detail and "exempt" in detail, detail
        # A test naming no criterion (a framework's starter spec) may pass; it never makes red vacuous-proof.
        starter = "App should create the app"
        assert _red_outcome_verdict({starter: "pass", unlisted: "fail"}, None, None)[0]
        assert "no test naming a criterion failed" in _red_outcome_verdict({starter: "fail"}, None, None)[1]
        ok, _, passed, provided = _red_outcome_verdict({listed: "pass", unlisted: "fail"}, None, None)
        def _s_scaffold_provided_ticket_mode() -> None:
            """Ticket mode composes (exempt = listed AND eligible): a criterion listed but delivered by an earlier ticket is never reported as scaffold-provided, a mixed test still fails, and an all-exempt pass still needs one criterion that needs feature code."""
            nonlocal _, detail, ok, passed, provided, provided_ids
            assert not ok and passed == [listed] and provided == []
            # Ticket mode composes (exempt = listed AND eligible): US-0002.1 is listed but delivered by an
            # earlier ticket, so it is out of scope already and never reported as scaffold-provided.
            eligible, provided_ids = {"US-0004.3", "US-0005.1"}, {"US-0004.3", "US-0002.1"}
            ticket = {
                listed: "pass",
                "[US-0005.1] new feature": "fail",
                "[US-0002.1] earlier ticket's regression test": "pass",
                "[US-0004.3] [US-0002.1] sign-in across both": "pass",
            }
            ok, detail, passed, provided = _red_outcome_verdict(ticket, eligible, None, provided_ids)
            assert ok and passed == [] and provided == sorted([listed, "[US-0004.3] [US-0002.1] sign-in across both"]), (detail, provided)
            ok, _, passed, _ = _red_outcome_verdict({**ticket, "[US-0004.3] [US-0005.1] mixed": "pass"}, eligible, None, provided_ids)
            assert not ok and passed == ["[US-0004.3] [US-0005.1] mixed"]
            ok, detail, passed, provided = _red_outcome_verdict({listed: "pass"}, eligible, None, provided_ids)
            assert not ok and passed == [] and provided == [listed] and "at least one criterion must need feature code" in detail, detail
        return _s_scaffold_provided_ticket_mode()
    _s_scaffold_provided()
    # Build-contract replay: the verdict is the real exit code of the discovery turn's commands,
    # run again NOW -- a stale model answer cannot happen by construction.
    import asyncio

    class _Result:
        """Stand-in for an exec result: its exit code, stdout and stderr."""
        def __init__(self, rc: int, out: str = "", err: str = "") -> None:
            """Keeps the exit code, stdout and stderr."""
            self.returncode, self.stdout, self.stderr = rc, out, err

        @property
        def ok(self) -> bool:
            """Whether the exit code is 0."""
            return self.returncode == 0

    class _StubProvider:
        """Sandbox stand-in whose every exec records the command and exits rc, with a C# compile error on
        stderr when rc is nonzero."""
        def __init__(self, rc: int) -> None:
            """Keeps the exit code to answer with and starts with no recorded commands."""
            self.rc, self.commands = rc, []

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> _Result:
            """Records the command and answers with the fixed exit code."""
            self.commands.append(command)
            return _Result(self.rc, "built", "" if self.rc == 0 else "error CS0001")

    contract = [{"cwd": "apps/api.Tests", "command": "dotnet build"}, {"cwd": "apps/web", "command": "npm run build"}]
    green = _StubProvider(0)
    rep = asyncio.run(_replay_build(green, "t", contract))
    assert rep.ok and rep.success and len(green.commands) == 2, green.commands
    # Each replayed build holds the sandbox's tree-build lock, from its own cwd.
    assert green.commands == [
        f"cd {c['cwd']} && {with_tree_build_lock(c['command'], config.AIDW_REBUILD_BUILD_TIMEOUT_SECONDS)[0]}" for c in contract
    ], green.commands
    assert "[apps/api.Tests] $ dotnet build (exit 0)" in rep.stdout_tail, rep.stdout_tail  # the model sees the build, not the lock
    red = _StubProvider(1)
    rep = asyncio.run(_replay_build(red, "t", contract))
    assert not rep.ok and "CS0001" in rep.stderr_tail and "exit 1" in rep.stderr_tail, rep.stderr_tail
    assert rep.error != BUILD_NEVER_RAN
    # A build whose tree-build lock wait ran out never ran: the replay stops there (the next build
    # would wait as long) and says so -- the one error a placement escalates on as infra.
    stuck = _StubProvider(LOCK_WAIT_EXCEEDED_EXIT)
    rep = asyncio.run(_replay_build(stuck, "t", contract))
    assert not rep.ok and rep.error == BUILD_NEVER_RAN and len(stuck.commands) == 1, (rep.error, stuck.commands)
    assert default_rebuild_state()["build_commands"] == []

    def _s_node_regressions() -> None:
        # Regression for the config/run_config shadowing bug (root-caused 2026-09-11): rebuild_node,
        # fix_node and escalate_node all take a LangGraph RunnableConfig as their second positional
        # arg -- naming it `config` used to silently shadow this module's own `from . import config`
        # for the rest of the function body, so every config.SOME_CONSTANT read inside resolved to the
        # RunnableConfig dict instead and crashed with AttributeError the first time any of these three
        # functions actually reached one (observed live: r_ac_to_tests_rebuild, mid-run, on a resumed
        # thread). Two levels of guard: an end-to-end call through rebuild_node's replay path (the
        # exact branch that crashed) proving config.REBUILD_OUTPUT_COMBINED_TAIL_CHARS resolves
        # correctly end to end, plus a cheap signature check on all three so the parameter can never be
        # renamed back to `config` without this self-check catching it immediately.
        """Self-check that the nodes' RunnableConfig parameter never shadows the config module (an
        end-to-end replay plus a signature check on all three), that a build whose lock wait ran out
        escalates at once as infra with the sandbox kept and nothing blamed, and that a discovery
        turn's self-reported failure is overridden by replaying its commands."""
        import inspect

        global get_sandbox_provider

        demo_spec = RebuildSpec(
            key="rebuild-selfcheck", max_fix_cycles=3, fix_prompt_addendum="", fix_scope="full",
            next_node="next",
        )
        for fn in (make_fix_node(demo_spec), make_escalate_node(demo_spec)):
            params = list(inspect.signature(fn).parameters)
            assert params[1] != "config", (
                f"{fn.__name__}'s second parameter must never be literally named `config` -- it "
                f"shadows this module's own config import for the whole function body, got {params}"
            )

        thread_id = "t-rebuild-selfcheck"
        sandbox_registry.set(thread_id, object())  # rebuild_node only checks presence, not shape
        original_get_sandbox_provider = get_sandbox_provider
        get_sandbox_provider = lambda: _StubProvider(0)  # noqa: E731
        try:
            rebuild_state = {
                **default_rebuild_state(),
                "fix_cycle_count": 1,  # >0 with build_commands -> _replay_build path, no LLM call
                "build_commands": [{"cwd": ".", "command": "true"}],
            }
            result = asyncio.run(make_rebuild_node(demo_spec)(
                {"provider": "claude", "run_id": "r1", "stages": {}, "rebuild": {demo_spec.key: rebuild_state}},
                {"configurable": {"thread_id": thread_id}},
            ))
            rb_after = result["rebuild"][demo_spec.key]
            assert rb_after["last_exit_ok"] is True, rb_after
            assert rb_after["last_stdout_tail"], "config.REBUILD_OUTPUT_COMBINED_TAIL_CHARS must have resolved to a real int, not crashed"
        finally:
            get_sandbox_provider = original_get_sandbox_provider
            sandbox_registry.pop(thread_id)

        # A replayed build that never ran (its lock wait ran out) is infra: an infra row, no fix lap --
        # the placement escalates at once, recorded as tree_lock_wait / infra_transient with the
        # sandbox kept, and never blamed on files changed since an earlier pass this run.
        lock_spec = RebuildSpec(
            key="rebuild-lockwait-selfcheck", max_fix_cycles=3, fix_prompt_addendum="", fix_scope="full",
            next_node="next", next_stage_key="minimal-code-to-green",
        )
        thread_id = "t-rebuild-lockwait-selfcheck"
        run_cfg = {"configurable": {"thread_id": thread_id}}
        sandbox_registry.set(thread_id, object())

        class _LockedOut(_StubProvider):  # only the build waits out the lock; every other exec answers
            """Provider whose dotnet build waits out the tree-build lock and never runs; every other exec
            succeeds."""
            async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> _Result:
                """Records the command; a dotnet build answers the lock-wait-exceeded exit, anything else
                succeeds."""
                self.commands.append(command)
                return _Result(LOCK_WAIT_EXCEEDED_EXIT, "", "aidw: ... so this command never ran") if "dotnet build" in command else _Result(0)

        original_get_sandbox_provider = get_sandbox_provider
        get_sandbox_provider = lambda: _LockedOut(0)  # noqa: E731
        recorded: dict[str, Any] = {}

        async def _record(_t: str, _r: Any, *, payload: dict[str, Any], default_failure_type: str = "gate_exhausted",
                          keep_sandbox: bool = False, **_k: Any) -> dict[str, Any]:
            """Stand-in for record_run_failure_and_reset recording the payload, failure type and
            keep_sandbox."""
            recorded.update(payload=payload, failure_type=default_failure_type, keep_sandbox=keep_sandbox)
            return {**payload, "failure_type": default_failure_type}

        async def _no_blame(*_a: Any, **_k: Any) -> list[str]:
            """Stand-in for changed_since that fails the self-check: a build that never ran is never
            blamed on later changes."""
            raise AssertionError("a build that never ran is never blamed on later changes")

        try:
            lock_state = {"provider": "claude", "run_id": "r1", "stages": {}, "rebuild": {lock_spec.key: {
                **default_rebuild_state(), "fix_cycle_count": 1, "build_commands": [{"cwd": ".", "command": "dotnet build"}],
                "passed_run_id": "r1", "passed_commit": "abc123",
            }}}
            result = asyncio.run(make_rebuild_node(lock_spec)(lock_state, run_cfg))
            rb_after = result["rebuild"][lock_spec.key]
            assert {c["id"]: c["status"] for c in rb_after["checks"]}[REBUILD_BUILD.id] == "infra", rb_after["checks"]
            assert make_route_after_rebuild(lock_spec)({"rebuild": result["rebuild"]}) == "escalate", rb_after
            with _patch.object(run_failure, "record_run_failure_and_reset", _record), _patch.object(git_ops, "changed_since", _no_blame):
                asyncio.run(make_escalate_node(lock_spec)({**lock_state, "rebuild": result["rebuild"]}, run_cfg))
            assert recorded["payload"]["type"] == "tree_lock_wait" and recorded["failure_type"] == "infra_transient", recorded
            assert recorded["keep_sandbox"] is True and "never ran" in recorded["payload"]["stderr_tail"], recorded
        finally:
            get_sandbox_provider = original_get_sandbox_provider
            sandbox_registry.pop(thread_id)

        # Regression for the discovery-turn self-report bug (root-caused 2026-09-13, observed live
        # thread 8242ea6d): the FIRST rebuild check (fix_cycle_count == 0) used to trust the model's
        # own self-reported ok/success verbatim instead of deterministically replaying its own
        # build_commands the way every later fix lap already does -- a model that gets spooked by
        # benign stderr noise on an otherwise exit-0 build could self-report ok=false and permanently
        # block a run at its very first rebuild gate. Stub stack_runner.run_and_report to return
        # exactly that shape (self-reported ok=False, but a real command that actually exits 0) and
        # confirm the deterministic replay overrides it.
        global stack_runner

        async def _fake_run_and_report(*_args: Any, **_kwargs: Any) -> BuildVerifyReport:
            """Stand-in discovery turn reporting ok=false over a build whose output says it succeeded,
            with benign stderr noise."""
            return BuildVerifyReport(
                success=True, ok=False, error=None,
                stdout_tail="Build succeeded. 0 Warning(s) 0 Error(s)",
                stderr_tail="An issue was encountered verifying workloads.",
                build_commands=[BuildCommand(cwd=".", command="true")],
            )

        class _FakeStackRunner:
            """stack_runner stand-in whose discovery turn is _fake_run_and_report."""
            run_and_report = staticmethod(_fake_run_and_report)

        thread_id = "t-rebuild-discovery-selfcheck"
        sandbox_registry.set(thread_id, object())
        original_get_sandbox_provider = get_sandbox_provider
        original_stack_runner = stack_runner
        get_sandbox_provider = lambda: _StubProvider(0)  # noqa: E731
        stack_runner = _FakeStackRunner()
        try:
            result = asyncio.run(make_rebuild_node(demo_spec)(
                {"provider": "claude", "run_id": "r1", "stages": {}, "rebuild": {demo_spec.key: default_rebuild_state()}},
                {"configurable": {"thread_id": thread_id}},
            ))
            rb_after = result["rebuild"][demo_spec.key]
            assert rb_after["last_exit_ok"] is True, (
                "the discovery turn's own self-reported ok=False must be overridden by a deterministic "
                f"replay of its build_commands (which actually exit 0): {rb_after}"
            )
        finally:
            get_sandbox_provider = original_get_sandbox_provider
            stack_runner = original_stack_runner
            sandbox_registry.pop(thread_id)
    _s_node_regressions()

    # Task 6, requirement 3: greenfield/brownfield toolchain-capture timing. Pure, directly
    # testable without a sandbox.
    assert _should_skip_toolchain_capture("scaffold_only", True) is True, (
        "the ONE scaffold_only placement, on a genuinely greenfield first ticket, must be excluded"
    )
    assert _should_skip_toolchain_capture("scaffold_only", False) is False, (
        "brownfield (or ticket 2+, already-scaffolded) -- capturing as early as the first "
        "placement that runs this session is fine"
    )
    assert _should_skip_toolchain_capture("full", True) is False, (
        "r_minimal_code_to_green (fix_scope='full') is where capture is meant to naturally land "
        "on a fresh greenfield run -- greenfield-ness alone must never exclude it"
    )
    assert _should_skip_toolchain_capture("full", False) is False

    # Task 6, requirement 1: resolve_test_command() wired in as the FIRST choice at the TDD-red
    # gate, before any LLM discovery turn -- and the existing zero-outcomes guard just above
    # ("could not verify a single test outcome") must fire identically regardless of which path
    # produced the parse.
    from .gates import ac_coverage_gate as _acg
    from .gates.ac_coverage_gate import AcTestRunReport as _AcTestRunReport

    trx_all_red = (
        '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">'
        '<Results><UnitTestResult testName="T1" outcome="Failed" /></Results></TestRun>'
    )

    red_gate_commands: list[str] = []

    class _RedGateProvider:
        """Sandbox stand-in for the red gate: records each command and succeeds."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> _Result:
            """Records the command and succeeds."""
            red_gate_commands.append(command)
            return _Result(0)

    original_get_sandbox_provider = get_sandbox_provider
    original_read_repo_file = repo_files.read_repo_file
    original_resolved_fn = _acg.run_resolved_test_command
    original_stack_runner = stack_runner
    discovery_calls: list[Any] = []

    tee_written = ["[apps/x] $ test run output"]  # an agent run's captured console output

    async def _fake_read_repo_file(_provider: Any, _thread_id: str, path: str) -> str | None:
        """Stand-in for read_repo_file: the red gate's captured output, the all-red results file, else
        missing."""
        if path == _RED_GATE_OUTPUT_PATH:
            return tee_written[0]
        return trx_all_red if path == "agent-work/red-gate-resolved.trx" else None

    async def _fake_run_resolved_ok(*_args: Any, **_kwargs: Any) -> _AcTestRunReport:
        """Stand-in for run_resolved_test_command: the resolved command ran and left its results file."""
        return _AcTestRunReport(
            success=True, ready_for_next_stage=True, exit_ok=True,
            result_artifacts=["agent-work/red-gate-resolved.trx"],
        )

    class _FakeStackRunnerTracks:
        """stack_runner stand-in whose discovery turn must not run once the resolved command succeeded."""
        @staticmethod
        async def run_and_report(*args: Any, **kwargs: Any) -> Any:
            """Records the call and fails the self-check."""
            discovery_calls.append((args, kwargs))
            raise AssertionError("resolve_test_command()'s own resolved path succeeded -- the LLM discovery turn must not run")

    def _s_resolved_first() -> None:
        """Self-check that the resolved test command runs first at the TDD-red gate (no LLM discovery
        turn), after the stale-evidence sweep, and that the scaffold-provided exemption comes from the
        checkpointed plan however the sandbox's plan file is tampered with."""
        global get_sandbox_provider, stack_runner
        get_sandbox_provider = lambda: _RedGateProvider()  # noqa: E731
        repo_files.read_repo_file = _fake_read_repo_file
        _acg.run_resolved_test_command = _fake_run_resolved_ok
        stack_runner = _FakeStackRunnerTracks()
        try:
            red_ok, detail, _ = asyncio.run(_verify_all_red("t-red-gate-resolved-selfcheck", "claude", "selfcheck"))
            assert red_ok is True, detail
            assert not discovery_calls, "resolve_test_command()'s own resolved path must skip the LLM turn entirely"
            # Stale-evidence sweep runs first: a previous lap's *.trx must never be re-read as this lap's.
            assert "'*.trx'" in red_gate_commands[0] and _RED_GATE_OUTPUT_PATH in red_gate_commands[0], red_gate_commands

            # End to end: the approved plan (checkpointed state, passed in) marks US-0004.3
            # scaffold-provided, so its passing test is an advisory row, not a red-gate failure. The
            # sandbox's 04-plan.approved.json is tampered with mid-run (a scaffold fix lap can rewrite
            # it) -- the exemption must not move: emptying the file keeps US-0004.3 exempt, and listing
            # US-0001.1 there exempts nothing.
            trx_provided = trx_all_red.replace(
                "</Results>",
                '<UnitTestResult testName="[US-0004.3] sign-in enforced" outcome="Passed" />'
                '<UnitTestResult testName="[US-0001.1] counter starts at zero" outcome="Passed" /></Results>',
            )
            tampered = [json.dumps({"scaffold_provided_criteria": []})]

            async def _read_provided(_provider: Any, _thread_id: str, path: str) -> str | None:
                """Stand-in for read_repo_file serving the tampered sandbox plan and this check's results
                file, else the shared fake's answer."""
                if path == workflow_persistence.PLAN_APPROVED_PATH:
                    return tampered[0]
                return trx_provided if path == "agent-work/red-gate-resolved.trx" else await _fake_read_repo_file(_provider, _thread_id, path)

            repo_files.read_repo_file = _read_provided
            for file_list in ([], [{"ac_id": "US-0001.1", "reason": "tampered"}]):
                tampered[0] = json.dumps({"scaffold_provided_criteria": file_list})
                provided_log = CheckLog("selfcheck", _RED_CHECKS, strict=True)
                red_ok, detail, passed = asyncio.run(_verify_all_red(
                    "t-red-gate-provided-selfcheck", "claude", "selfcheck", log=provided_log,
                    scaffold_provided=frozenset({"US-0004.3"}),
                ))
                rows = {r.id: r for r in provided_log.results()}
                assert not red_ok and passed == ["[US-0001.1] counter starts at zero"], (file_list, detail)
                assert rows[RED_SCAFFOLD_PROVIDED.id].status == "advisory", rows
                assert "[US-0004.3] sign-in enforced" in (rows[RED_SCAFFOLD_PROVIDED.id].detail or "")
            # No exemption passed in: both passes fail the gate whatever the file says.
            red_ok, detail, passed = asyncio.run(_verify_all_red("t-red-gate-provided-selfcheck", "claude", "selfcheck"))
            assert not red_ok and len(passed) == 2, detail
        finally:
            get_sandbox_provider = original_get_sandbox_provider
            repo_files.read_repo_file = original_read_repo_file
            _acg.run_resolved_test_command = original_resolved_fn
            stack_runner = original_stack_runner
    _s_resolved_first()

    def _s_resolved_fallthrough() -> None:
        """Self-check that the gate falls through to the LLM discovery turn when the resolved command
        finds nothing, that zero outcomes from either path fail, that a suite root that never ran or a
        planned file no suite ran fails, that a run with no output is never acted on, and of
        _owes_planned_tests, the approved-test restore, rebuild_checks and the provenance re-check."""
        global get_sandbox_provider, stack_runner
        # Same call, but the resolved path finds nothing usable -- must fall through to the LLM
        # discovery turn exactly as it always did, and the SAME zero-outcomes guard must still fire if
        # THAT also produces nothing (never silently read as "0 failed").
        async def _fake_run_resolved_none(*_args: Any, **_kwargs: Any) -> None:
            """Stand-in for run_resolved_test_command that finds nothing usable."""
            return None

        async def _fake_run_and_report_empty(*_args: Any, **_kwargs: Any) -> Any:
            """Stand-in discovery turn that reports no result artifacts."""
            return _AcTestRunReport(
                success=True, ready_for_next_stage=False, exit_ok=False,
                result_artifacts=[], error="no result_artifacts reported",
            )

        class _FakeStackRunnerEmpty:
            """stack_runner stand-in whose discovery turn reports no results."""
            run_and_report = staticmethod(_fake_run_and_report_empty)

        get_sandbox_provider = lambda: _RedGateProvider()  # noqa: E731
        _acg.run_resolved_test_command = _fake_run_resolved_none
        stack_runner = _FakeStackRunnerEmpty()
        repo_files.read_repo_file = _fake_read_repo_file  # the run captured output, but no parseable report
        try:
            red_ok2, detail2, _ = asyncio.run(_verify_all_red("t-red-gate-fallback-selfcheck", "claude", "selfcheck"))
            assert red_ok2 is False, "zero outcomes from EITHER path must never read as '0 failed'"
            assert "could not verify a single test outcome" in detail2, detail2

            # A root that never ran a test fails the gate even though another root's results are all
            # red -- quoting the run's own root and reason, whatever the stack.
            async def _fake_run_and_report_partial(*_args: Any, **_kwargs: Any) -> Any:
                """Stand-in discovery turn whose apps/web suite failed to load and never ran."""
                return _AcTestRunReport(
                    success=True, ready_for_next_stage=True, exit_ok=False,
                    result_artifacts=["agent-work/red-gate-resolved.trx"],
                    suites=[_acg.SuiteRun(root="apps/web", ran=False, reason="failed to load config")],
                )

            class _FakeStackRunnerPartial:
                """stack_runner stand-in whose discovery turn reports the apps/web suite never ran."""
                run_and_report = staticmethod(_fake_run_and_report_partial)

            stack_runner = _FakeStackRunnerPartial()
            repo_files.read_repo_file = _fake_read_repo_file  # the other root's report: all red
            red_ok3, detail3, _ = asyncio.run(_verify_all_red("t-red-gate-partial-selfcheck", "claude", "selfcheck"))
            assert red_ok3 is False and "apps/web: failed to load config" in detail3, detail3

            # A suite the run agent leaves out ENTIRELY: the approved plan names a file no suite
            # accounts for -- the gate names it even though every reported result is red. A plan also
            # skips the resolved single-command shortcut (it can't account for files).
            plan = json.dumps({"test_files": [
                {"path": "apps/api.Tests/A.cs"}, {"path": "apps/web/b.spec.ts"}, {"path": "playwright.config.ts"},
            ]})

            async def _read_with_plan(_provider: Any, _thread_id: str, path: str) -> str | None:
                """Stand-in for read_repo_file serving the approved test plan, else the shared fake's
                answer."""
                if path == workflow_persistence.AC_TO_TESTS_APPROVED_PATH:
                    return plan
                return await _fake_read_repo_file(_provider, _thread_id, path)

            agent_runs: list[int] = []

            async def _fake_run_and_report_omits(*_args: Any, **kwargs: Any) -> Any:
                """Stand-in discovery turn that asserts the planned files reach it, then reports only an
                apps/api.Tests suite, leaving the planned apps/web file out."""
                agent_runs.append(1)
                assert "apps/web/b.spec.ts" in kwargs["planned_test_files"], kwargs
                return _AcTestRunReport(
                    success=True, ready_for_next_stage=True, exit_ok=False,
                    result_artifacts=["agent-work/red-gate-resolved.trx"],
                    suites=[_acg.SuiteRun(root="apps/api.Tests", files=["/workspace/repo/apps/api.Tests/A.cs"])],
                )

            class _FakeStackRunnerOmits:
                """stack_runner stand-in whose discovery turn leaves a planned file out."""
                run_and_report = staticmethod(_fake_run_and_report_omits)

            async def _resolved_must_not_run(*_args: Any, **_kwargs: Any) -> Any:
                """Stand-in for run_resolved_test_command that fails the self-check: a test plan must skip
                the resolved shortcut."""
                raise AssertionError("with a test plan the resolved single-command path must be skipped")

            stack_runner = _FakeStackRunnerOmits()
            repo_files.read_repo_file = _read_with_plan
            _acg.run_resolved_test_command = _resolved_must_not_run
            red_log = CheckLog("selfcheck", _RED_CHECKS, strict=True)
            red_ok4, detail4, _ = asyncio.run(_verify_all_red("t-red-gate-omitted-selfcheck", "claude", "selfcheck", log=red_log))
            assert red_ok4 is False and "apps/web/b.spec.ts" in detail4 and "A.cs" not in detail4, detail4
            assert "playwright.config.ts" not in detail4, "a runner config is planned but never itself run"
            # ...and the gate screen's rows say exactly which check that was.
            assert [(r.id, r.status) for r in red_log.results()] == [
                (RED_SUITES_START.id, "passed"), (RED_PLANNED_FILES.id, "failed"),
            ], red_log.results()
            # An agent run that captured no output ran nothing this lap: its report is never acted on
            # (observed live: a resumed session re-reported a stale failure with zero tool calls).
            tee_written[0] = ""
            agent_runs.clear()
            silent_log = CheckLog("selfcheck", _RED_CHECKS, strict=True)
            red_ok5, detail5, _ = asyncio.run(_verify_all_red("t-red-gate-silent-selfcheck", "claude", "selfcheck", log=silent_log))
            assert red_ok5 is False and "captured no output" in detail5, detail5
            assert len(agent_runs) == 1 + config.VERIFY_INFRA_RETRY_CAP, "a silent run is re-run before the verdict"
            assert [(r.id, r.status) for r in silent_log.results()] == [(RED_SUITES_START.id, "infra")]
            tee_written[0] = "[apps/x] $ test run output"
            # Files may be listed repo-relative OR relative to their suite's root (incl. an absolute root).
            suites = [
                _acg.SuiteRun(root="apps/api.Tests", files=["NoteServiceTests.cs"]),
                _acg.SuiteRun(root="/workspace/repo/apps/web", files=["src/a.spec.ts", "./tests/e2e/b.spec.ts"]),
                _acg.SuiteRun(root="apps/web", files=["apps/web/src/c.spec.ts"]),
            ]
            assert {"apps/api.Tests/NoteServiceTests.cs", "apps/web/src/a.spec.ts", "apps/web/tests/e2e/b.spec.ts",
                    "apps/web/src/c.spec.ts"} <= _accounted_files(suites), _accounted_files(suites)
            assert "apps/web/src/other.spec.ts" not in _accounted_files(suites)
            # A suite root owes the red gate only the planned files under it (an empty API workspace
            # with UI-only ACs owes nothing); a repo-root suite owes them all.
            _plan = ["apps/web/src/App.test.tsx", "tests/e2e/greeting.spec.ts"]
            assert not _owes_planned_tests("apps/api", _plan)
            assert not _owes_planned_tests("/workspace/repo/apps/api", _plan)
            assert _owes_planned_tests("apps/web", _plan) and _owes_planned_tests("/workspace/repo/apps/web/", _plan)
            assert _owes_planned_tests(".", _plan) and _owes_planned_tests(None, _plan)
            assert not _owes_planned_tests(".", []) and not _owes_planned_tests("apps/w", _plan), "prefix is per path segment"
            def _s_restore_checks_and_provenance() -> None:
                """The approved-test restore after a scaffold-only fix lap, rebuild_checks and the provenance re-check."""
                # The approved tests are restored after a scaffold-only fix lap edits or deletes them.
                disk = {"a.spec.ts": "contract", "b.cs": "contract-b"}

                async def _disk_read(_p: Any, _t: str, path: str) -> str | None:
                    """Stand-in for read_repo_file reading the in-memory disk."""
                    return disk.get(path)

                async def _disk_write(_p: Any, _t: str, path: str, content: str) -> None:
                    """Stand-in for write_repo_file writing the in-memory disk."""
                    disk[path] = content

                real_write = repo_files.write_repo_file
                repo_files.read_repo_file, repo_files.write_repo_file = _disk_read, _disk_write
                try:
                    snap = asyncio.run(_snapshot_files(None, "t", ["a.spec.ts", "b.cs", "missing.ts"]))
                    disk["a.spec.ts"] = "edited by the fixer"
                    del disk["b.cs"]
                    assert asyncio.run(_restore_changed(None, "t", snap)) == ["a.spec.ts", "b.cs"]
                    assert disk == {"a.spec.ts": "contract", "b.cs": "contract-b"}, disk
                finally:
                    repo_files.write_repo_file = real_write
                    repo_files.read_repo_file = _read_with_plan
                assert [c.id for c in rebuild_checks(RebuildSpec("r", 1, "", "scaffold_only", "n"))] == [
                    REBUILD_BUILD.id, *(c.id for c in _RED_CHECKS)
                ]
                assert [c.id for c in rebuild_checks(RebuildSpec("r", 1, "", "full", "n"))] == [REBUILD_BUILD.id]
                assert [c.id for c in rebuild_checks(RebuildSpec("r", 1, "", "full", "n", provenance_gate=True))] == [
                    REBUILD_BUILD.id, PROVENANCE.id
                ]
                # The provenance re-check: its own row, its own feedback, never the re-scan's.
                from unittest.mock import patch as _prov_patch

                prov_spec = RebuildSpec("r", 1, "", "full", "n", provenance_gate=True)
                for found, expect_ok in ((["no test file names completed criterion US-0001.1 any more"], False), ([], True)):
                    async def _found(*_a: Any, _f: list[str] = found) -> list[str]:
                        """Stand-in for _provenance_reasons returning the scripted findings."""
                        return _f

                    prov_log = CheckLog("selfcheck", rebuild_checks(prov_spec), strict=True)
                    with _prov_patch(f"{__name__}._provenance_reasons", _found):
                        detail = asyncio.run(_provenance_gate_detail(None, "t", {}, prov_log))
                    assert (detail == "") is expect_ok, detail
                    assert [(r.id, r.status) for r in prov_log.results()] == [
                        (PROVENANCE.id, "passed" if expect_ok else "failed")
                    ], prov_log.results()
                    assert expect_ok or "US-0001.1" in detail
            _s_restore_checks_and_provenance()
        finally:
            repo_files.read_repo_file = original_read_repo_file
            get_sandbox_provider = original_get_sandbox_provider
            _acg.run_resolved_test_command = original_resolved_fn
            stack_runner = original_stack_runner
    _s_resolved_fallthrough()

    print("rebuild red-gate self-check: all assertions passed")
    _demo_resume()


def _demo_resume() -> None:
    """Resume after an interrupted draft (session c2bbdca1): a placement that already passed this
    run is skipped once the next stage has started, and a failure on files changed since its pass
    is blamed on that next stage -- the pure rules, then both nodes end to end with stubs."""
    import asyncio
    import sys
    from contextlib import ExitStack
    from unittest.mock import patch

    spec = RebuildSpec(
        "r_ac_to_tests", 3, "", "scaffold_only", "minimal-code-to-green_draft", next_stage_key="minimal-code-to-green",
    )
    sha = "3b9a9d7" + "0" * 33
    passed = {**default_rebuild_state(), "status": "clean", "last_exit_ok": True, "passed_run_id": "r1", "passed_commit": sha}
    assert should_skip_rebuild(passed, "r1", True)
    assert not should_skip_rebuild(passed, "r1", False), "the next stage never started: just run it"
    assert not should_skip_rebuild(passed, "r2", True), "an earlier run's pass proves nothing about this run"
    assert not should_skip_rebuild({**passed, "status": "failed"}, "r1", True), "a failed check always re-runs"
    assert not should_skip_rebuild(default_rebuild_state(), "", True)

    changed = [f"apps/web/src/f{i}.ts" for i in range(12)]
    with patch.object(config, "REBUILD_BLAME_FILES_PREVIEW_MAX", 10):
        blamed = blame_downstream(
            {"stage": "r_ac_to_tests", "type": "rebuild_cap_exceeded", "feedback": "TS2307"}, spec, sha, changed,
        )
    assert blamed["stage"] == "minimal-code-to-green" and blamed["blamed_check"] == "r_ac_to_tests", blamed
    assert blamed["type"] == "rebuild_cap_exceeded", "WHICH ceiling was hit is unchanged -- only who caused it"
    assert len(blamed["changed_since_pass"]) == 10 and "(+2 more)" in blamed["feedback"], blamed["feedback"]
    assert sha[:12] in blamed["feedback"] and blamed["feedback"].endswith("TS2307"), "keeps the build's own error"

    me = sys.modules[__name__]
    events: list[RunEvent] = []

    async def _append(event: RunEvent) -> RunEvent:
        """Stand-in for append_event recording the event."""
        events.append(event)
        return event

    async def _emit(*_args: Any, **_kwargs: Any) -> None:
        """Stand-in for emit_live that does nothing."""
        return None

    class _NoExecProvider:
        """Sandbox stand-in for a skipped check: any exec fails the self-check."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kwargs: Any) -> Any:
            """Fails the self-check: a skipped check must not touch the sandbox."""
            raise AssertionError(f"a skipped check must not touch the sandbox: {command}")

    thread_id = "t-rebuild-resume-selfcheck"
    run_config = {"configurable": {"thread_id": thread_id}}
    sandbox_registry.set(thread_id, object())
    try:
        with ExitStack() as stack:
            stack.enter_context(patch.object(me, "get_sandbox_provider", lambda: _NoExecProvider()))
            stack.enter_context(patch.object(run_event_store, "append_event", _append))
            stack.enter_context(patch.object(run_event_stream, "emit_live", _emit))
            state = {
                "provider": "claude", "run_id": "r1", "rebuild": {spec.key: passed},
                # intake re-marked the interrupted draft (graph._set_aside_interrupted_work)
                "stages": {"minimal-code-to-green": {"status": "drafting"}},
            }
            result = asyncio.run(make_rebuild_node(spec)(state, run_config))
            _stamps = ("attempt_started_at", "checked_at")
            assert {k: v for k, v in result["rebuild"][spec.key].items() if k not in _stamps} == {
                k: v for k, v in passed.items() if k not in _stamps
            }, "skipping keeps the pass as it was (only the attempt stamp moves on)"
            assert make_route_after_rebuild(spec)({"rebuild": result["rebuild"]}) == "next"
            assert events[-1].summary == "skipped: already passed this run; minimal-code-to-green has since started"
            assert events[-1].payload == {"passed": True, "cycle": 0, "skipped": True}, events[-1].payload

        # Escalation after the check passed this run and then failed: blamed on the next stage.
        changed_calls: list[str] = []

        async def _changed(_provider: Any, _thread_id: str, commit: str) -> list[str]:
            """Stand-in for changed_since recording the commit and naming two changed apps/web files."""
            changed_calls.append(commit)
            return ["apps/web/src/main.ts", "apps/web/angular.json"]

        async def _record(_thread_id: str, _run_id: Any, *, payload: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
            """Stand-in for record_run_failure_and_reset returning the payload unchanged."""
            return payload

        failed = {**passed, "status": "failed", "last_exit_ok": False, "fix_cycle_count": 3, "last_stderr_tail": "TS2307"}
        with ExitStack() as stack:
            stack.enter_context(patch.object(me, "get_sandbox_provider", lambda: _NoExecProvider()))
            stack.enter_context(patch.object(git_ops, "changed_since", _changed))
            stack.enter_context(patch.object(run_failure, "record_run_failure_and_reset", _record))
            out = asyncio.run(make_escalate_node(spec)({"run_id": "r1", "rebuild": {spec.key: failed}}, run_config))
            assert changed_calls == [sha] and out["run_failure"]["stage"] == "minimal-code-to-green", out["run_failure"]
            assert "apps/web/src/main.ts" in out["run_failure"]["feedback"]
            # Passed only in an EARLIER run: this run's own redraft may have caused it -- no blame.
            out = asyncio.run(make_escalate_node(spec)({"run_id": "r2", "rebuild": {spec.key: failed}}, run_config))
            assert out["run_failure"]["stage"] == "r_ac_to_tests" and changed_calls == [sha], out["run_failure"]
    finally:
        sandbox_registry.pop(thread_id)

    print("rebuild resume self-check: all assertions passed")
    _demo_tests_dont_compile()


class _DemoRecorder:
    """What a rebuild self-check demo records -- ledger entries and closed sessions -- and the stand-ins
    that record them."""

    def __init__(self) -> None:
        """Starts with nothing recorded."""
        self.ledger: list[dict[str, Any]] = []
        self.closed: list[str] = []

    async def append_ledger_entry(self, _p: Any, _t: str, entry: dict[str, Any]) -> None:
        """Stand-in for append_ledger_entry recording the entry."""
        self.ledger.append(entry)

    async def close_session(self, _thread_id: str, stage: str, role: str, *, provider: str) -> None:  # noqa: ARG002
        """Stand-in for close_session recording the closed stage and role."""
        self.closed.append(f"{stage}:{role}")


async def _demo_echo_event(event: Any, *_a: Any) -> Any:
    """Stand-in for append_event and emit_live returning the event unchanged."""
    return event


def _demo_patch(stack: ExitStack, *table: tuple[Any, dict[str, Any]]) -> None:
    """Enters into stack a patch for every (module, {name: stand-in}) pair of table, then the run-event
    writes (append_event, emit_live) as pass-throughs, which every rebuild self-check demo stubs."""
    from unittest.mock import patch

    events = ((run_event_store, {"append_event": _demo_echo_event}), (run_event_stream, {"emit_live": _demo_echo_event}))
    for target, fakes in (*table, *events):
        for name, fake in fakes.items():
            stack.enter_context(patch.object(target, name, fake))


def _demo_tests_dont_compile() -> None:
    """Approved tests that build only with the fixer's (reverted) edits go back to ac-to-tests
    instead of looping fix laps to the cap (run 2be07fc2) -- the pure rules, then make_fix_node end
    to end against a scripted fixer, a dict "disk" and a build that is green only when the test
    file holds the fixer's edit."""
    import asyncio
    import sys
    from types import SimpleNamespace
    from unittest.mock import patch

    # Pure rules. Same errors with other timings / line numbers are the same set; a new error is not;
    # lines naming no test file don't count.
    out_a = "[apps/api.Tests] $ dotnet build (exit 1)\nT.cs(3,5): error CS1061: no ClientAs\nTime Elapsed 00:00:04.10"
    out_b = "[apps/api.Tests] $ dotnet build (exit 1)\nT.cs(9,5): error CS1061: no ClientAs\nTime Elapsed 00:00:07.92"
    assert _error_set_fingerprint(out_a, ["apps/api.Tests/T.cs"]) == _error_set_fingerprint(out_b, ["apps/api.Tests/T.cs"])
    assert _error_set_fingerprint(out_a, ["apps/api.Tests/T.cs"]) != _error_set_fingerprint(
        out_a + "\nT.cs(4,1): error CS0108: hides member", ["apps/api.Tests/T.cs"]
    )
    assert _error_set_fingerprint(out_a, ["x/T.cs"]) == _error_set_fingerprint(out_a + "\nRestore complete", ["x/T.cs"])
    # Repeats count: three same-shape errors down to one is progress, not the same set.
    proj_tag = "[/r/apps/api.Tests/Api.Tests.csproj]"
    nx = [f"/r/apps/api.Tests/N.cs({n},5): error NX0001: null-forgiving operator {proj_tag}" for n in (42, 77, 120)]
    n_files = ["apps/api.Tests/N.cs"]
    assert _error_set_fingerprint("\n".join(nx), n_files) != _error_set_fingerprint(nx[0], n_files)
    # The truncation marker and the lines it cuts mid-line don't count: the same 80 errors behind a
    # restore line of another length (so the cut lands elsewhere) are the same set.
    ma = [f"/r/apps/api.Tests/N.cs({n},5): error MA0002: Use an overload with a comparer {proj_tag}" for n in range(10, 90)]

    def _cut(restore: str) -> str:
        """The build output of 80 errors behind a restore line of the given timing, truncated to its head
        and tail."""
        full = "\n".join(["[apps/api.Tests] $ dotnet build (exit 1)", f"  Restored /r/x.csproj ({restore}).", *ma, "Time Elapsed 00:00:05.12"])
        return truncate_middle(full, 6000, 2000)

    assert _error_set_fingerprint(_cut("in 312 ms"), n_files) == _error_set_fingerprint(_cut("in 1.05 sec"), n_files)
    assert tests_redraft_outcome("r1:a", "", 1, 8) == "redraft_tests"
    assert tests_redraft_outcome("r1:a", "r1:a", 1, 8) == "escalate", "the same error set came back after a redraft"
    assert tests_redraft_outcome("r1:a", "", 8, 8) == "escalate", "the owning stage's redraft budget is spent"
    assert tests_redraft_outcome("r2:a", "r1:a", 0, 8) == "redraft_tests", "an earlier run's match proves nothing"
    assert make_route_after_fix(RebuildSpec("r", 1, "", "full", "n"))({}) == "rebuild"

    spec = RebuildSpec(
        "r_ac_to_tests", 3, "", "scaffold_only", "minimal-code-to-green_draft",
        next_stage_key="minimal-code-to-green", test_inventory_stage_key="ac-to-tests", redraft_cap=lambda: 8,
    )
    test, other, proj = "apps/api.Tests/T.cs", "apps/api.Tests/U.cs", "apps/api.Tests/Api.Tests.csproj"
    disk: dict[str, str] = {}
    recorder = _DemoRecorder()
    ledger, closed = recorder.ledger, recorder.closed
    other_error = ["error CS0103: name A missing"]  # what the approved U.cs fails with (no fixer touches it)

    class _Build:
        """Green iff T.cs holds the fixer's fix; each run prints a different timing; `stop` raises
        the CancelledError a user's Stop delivers mid-build."""

        def __init__(self) -> None:
            """Starts with no recorded commands and no Stop pending."""
            self.commands: list[str] = []
            self.stop = False

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> Any:
            """Records the command; raises CancelledError when stop is set, else builds green only when
            T.cs holds the fixer's fix."""
            self.commands.append(command)
            if self.stop:
                raise asyncio.CancelledError
            ok = disk.get(test) == "fixed" and "typecheck" not in command  # a typecheck command never passes
            out = "Build succeeded." if ok else (
                f"/r/{test}(3,5): error CS1061: no ClientAs [/r/{proj}]\n/r/{other}(9,5): {other_error[0]} [/r/{proj}]"
            )
            return SimpleNamespace(ok=ok, returncode=0 if ok else 1, stdout=f"{out}\nTime Elapsed 00:00:0{len(self.commands)}", stderr="")

    class _Fixer:
        """Chat-model stand-in for the fixer: each turn records its prompt and applies the scripted edit."""
        _last_usage = None

        def __init__(self) -> None:
            """Starts with no edit and no recorded prompts."""
            self.edit: Callable[[], None] = lambda: None
            self.prompts: list[str] = []

        async def ainvoke(self, messages: list[Any]) -> Any:
            """Records the prompt, applies the edit and answers with a stub report."""
            self.prompts.append(str(messages[-1].content))
            self.edit()
            return SimpleNamespace(content="report")

    build, fixer = _Build(), _Fixer()

    async def _read(_p: Any, _t: str, path: str) -> str | None:
        """Stand-in for read_repo_file reading the in-memory disk."""
        return disk.get(path)

    async def _write(_p: Any, _t: str, path: str, content: str) -> None:
        """Stand-in for write_repo_file writing the in-memory disk."""
        disk[path] = content

    async def _unguarded(*_a: Any, **_k: Any) -> None:
        """Stand-in for the fixer guard's begin_turn and end_turn that does nothing."""
        return None  # no git repo behind this demo; fixer_guard's own self-check runs the guard

    def _fix(text: str, *also: str) -> Callable[[], None]:
        """A fixer edit writing text into T.cs (and a stub Program.cs and the also paths)."""
        def edit() -> None:
            """Applies the fixer's edit to the in-memory disk."""
            disk[test] = text
            disk["apps/api/Program.cs"] = "stub"
            for path in also:
                disk[path] = "edited too"
        return edit

    me = sys.modules[__name__]
    thread_id = "t-tests-dont-compile-selfcheck"
    run_config = {"configurable": {"thread_id": thread_id}}
    approved_stage = {"status": "approved", "approved_content": {"test_files": []}, "verify_cycle_count": 1, "infra_retry_count": 0}
    state: dict[str, Any] = {
        "provider": "claude", "run_id": "r1", "stages": {"ac-to-tests": approved_stage},
        "rebuild": {spec.key: {
            **default_rebuild_state(), "status": "failed", "last_stderr_tail": "T.cs(3,5): error CS1061", "fix_cycle_count": 2,
            "build_commands": [{"cwd": "apps/api.Tests", "command": "dotnet build"}],
        }},
    }

    def lap(edit: Callable[[], None], st: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        """Runs one fix lap from st against freshly approved files with the given fixer edit; returns the
        node's output and the placement's state."""
        disk.clear()
        disk.update({
            workflow_persistence.AC_TO_TESTS_APPROVED_PATH: json.dumps({"test_files": [{"path": p} for p in (test, other, proj)]}),
            test: "approved", other: "approved-u", proj: "approved-proj",
        })
        build.commands.clear()
        closed.clear()
        fixer.edit = edit
        out = asyncio.run(make_fix_node(spec)(st, run_config))
        return out, out["rebuild"][spec.key]

    def after(out: dict[str, Any]) -> dict[str, Any]:
        """The state after a lap: the given state with the lap's stages and rebuild."""
        return {**state, **{k: out[k] for k in ("stages", "rebuild")}}

    sandbox_registry.set(thread_id, object())
    try:
        with ExitStack() as stack:
            _demo_patch(
                stack,
                (me, {"get_sandbox_provider": lambda: build, "get_chat_model_for_thread": lambda *_a, **_k: fixer,
                      "close_session": recorder.close_session}),
                (fixer_guard, {"begin_turn": _unguarded, "end_turn": _unguarded}),
                (repo_files, {"read_repo_file": _read, "write_repo_file": _write, "append_ledger_entry": recorder.append_ledger_entry}),
            )

            # (a) Green with the fixer's test edit, red once it is reverted: back to ac-to-tests, as
            # a failed verification carrying the errors and the fixer's diff. Not a lap: the
            # redrafted tests get a full set of fix laps, so every earlier lap's session is closed.
            out, rb = lap(_fix("fixed"), state)
            assert rb["fix_outcome"] == "redraft_tests" and make_route_after_fix(spec)(out) == "redraft_tests", rb
            assert rb["fix_cycle_count"] == 0 and rb["status"] == "failed", rb
            assert disk[test] == "approved" and disk["apps/api/Program.cs"] == "stub", "tests restored, scaffold kept"
            assert len(build.commands) == 2, "one build with the edits, one without"
            stage = out["stages"]["ac-to-tests"]
            verdict = stage["last_verification"]
            assert verdict["passed"] is False and stage["verify_cycle_count"] == verdict["lap"] == 2 and stage["max_verify_cycles"] == 8, stage
            # (a') Per command: the build command green only with the test edit still sends the tests back
            # while another command fails either way; only the green one is replayed without the edits.
            two = {"cwd": ".", "command": "typecheck"}
            st2 = {**state, "rebuild": {spec.key: {**state["rebuild"][spec.key], "build_commands": [*state["rebuild"][spec.key]["build_commands"], two]}}}
            _out2, rb2 = lap(_fix("fixed"), st2)
            assert rb2["fix_outcome"] == "redraft_tests" and len(build.commands) == 3, (rb2["fix_outcome"], build.commands)
            def _s_send_back_and_later_laps() -> None:
                """The tests-don't-compile send-back's feedback, report and ledger, the owner's baseline move to a commit holding the kept scaffold, a repeated error set escalating while a changed one redrafts again, and the normal laps."""
                for needle in ("CS1061", test, "-approved", "+fixed"):
                    assert needle in verdict["feedback"], (needle, verdict["feedback"])
                assert verdict["report"] == {"tests_dont_compile": [test]} and verdict["checks"][0]["id"] == REBUILD_BUILD.id
                assert "Sent back to ac-to-tests (redraft 2 of 8)" in rb["last_stderr_tail"], rb["last_stderr_tail"]
                assert closed == [f"rebuild-{spec.key}:{lap_role('draft', 'r1', n)}" for n in range(3)], closed
                assert ledger[-1] == {"stage": spec.key, "node": "fix", "restored_test_files": [test], "routed": "redraft_tests"}
                assert "frozen" in fixer.prompts[-1] and f"- {test}" in fixer.prompts[-1], "the fixer is told which tests are frozen"
                # The owner's write-scope baseline moves to a commit holding the kept scaffold.
                moved: list[str] = []

                async def _commit(_p: Any, _t: str, message: str) -> None:
                    """Stand-in for commit_all recording the commit message."""
                    moved.append(message)

                async def _head(*_a: Any) -> str:
                    """Stand-in for head_commit answering c0ffee."""
                    return "c0ffee"

                with patch.object(git_ops, "commit_all", _commit), patch.object(git_ops, "head_commit", _head):
                    out_s, _rb_s = lap(_fix("fixed"), {**state, "stages": {"ac-to-tests": {**approved_stage, "baseline_commit": "old"}}})
                assert out_s["stages"]["ac-to-tests"]["baseline_commit"] == "c0ffee" and len(moved) == 1, (out_s["stages"], moved)

                # (d) The redraft came back with the identical error set -- other timings, and this time
                # the fixer also touched the .csproj: the same restored tree hashes the same whatever
                # the fixer edited. Escalate as today rather than loop.
                out_d, rb_d = lap(_fix("fixed", proj), after(out))
                assert rb_d["fix_outcome"] == "escalate" and make_route_after_fix(spec)(out_d) == "escalate", rb_d
                assert "stages" not in out_d and "same build errors came back" in rb_d["last_stderr_tail"], rb_d["last_stderr_tail"]
                assert disk[proj] == "approved-proj", "every edited approved file is restored"

                # (d') ...but a changed error in an approved file the fixer never touched is progress:
                # redraft again, not escalate.
                other_error[0] = "error CS0246: type B missing"
                out_e, rb_e = lap(_fix("fixed"), after(out))
                other_error[0] = "error CS0103: name A missing"
                assert rb_e["fix_outcome"] == "redraft_tests" and out_e["stages"]["ac-to-tests"]["verify_cycle_count"] == 3, rb_e

                def _s_normal_laps() -> None:
                    # (b) The test edit doesn't make it build: a normal lap, exactly as before.
                    """Self-check of the normal laps: a test edit that doesn't make it build, a fixer that
                leaves the tests alone (no extra build), and a Stop mid-build that still restores the
                approved tests."""
                    out_b, rb_b = lap(_fix("still broken"), state)
                    assert rb_b["fix_outcome"] == "" and make_route_after_fix(spec)(out_b) == "rebuild", rb_b
                    assert rb_b["fix_cycle_count"] == 3 and rb_b["status"] == "fixing" and "stages" not in out_b, rb_b
                    assert disk[test] == "approved" and len(build.commands) == 1, build.commands

                    # (c) The fixer left the tests alone: no extra build, a normal lap.
                    out_c, rb_c = lap(lambda: disk.update({"apps/api/Program.cs": "stub"}), state)
                    assert build.commands == [] and rb_c["fix_outcome"] == "" and rb_c["fix_cycle_count"] == 3 and "stages" not in out_c

                    # A Stop during the with-edits build still restores the approved tests.
                    build.stop = True
                    try:
                        lap(_fix("fixed"), state)
                        raise AssertionError("the Stop must propagate")
                    except asyncio.CancelledError:
                        pass
                    build.stop = False
                    assert disk[test] == "approved", "a Stop mid-build must not leave the fixer's test edits in the tree"
                _s_normal_laps()
            _s_send_back_and_later_laps()
    finally:
        sandbox_registry.pop(thread_id)
    print("rebuild tests-don't-compile self-check: all assertions passed")
    _demo_tests_pass_before_implementation()


def _demo_tests_pass_before_implementation() -> None:
    """Approved tests that still pass after a scaffold fix lap go back to ac-to-tests instead of
    looping fix laps to the cap (run f739e947) -- the pure rule, then make_rebuild_node end to end
    against a scripted TDD-red gate and a green build."""
    import asyncio
    import sys
    from types import SimpleNamespace
    from unittest.mock import patch

    # Pure rule: the same set or a superset means the fixer couldn't -- only the tests it saw
    # before go back; a shrunk set is progress until no lap is left; no earlier passing set (first
    # verdict, or the check before failed for another reason) proves nothing.
    assert tests_left_passing(["a"], ["a"], False) == ["a"] and tests_left_passing(["a", "b"], ["a"], False) == ["a"]
    assert tests_left_passing(["a"], ["a", "b"], False) == [] and tests_left_passing(["a"], ["a", "b"], True) == ["a"]
    assert tests_left_passing(["b"], ["a"], True) == [] and tests_left_passing(["a"], [], True) == []

    spec = RebuildSpec(
        "r_ac_to_tests", 3, "", "scaffold_only", "minimal-code-to-green_draft",
        next_stage_key="minimal-code-to-green", test_inventory_stage_key="ac-to-tests", redraft_cap=lambda: 8,
    )
    route = make_route_after_rebuild(spec)
    vacuous, other = "[US-0005.4] settings files hold no real AzureAd values", "[US-0001.1] counter starts at zero"
    red_calls: list[set[str] | None] = []
    passing: list[list[str]] = [[vacuous]]
    recorder = _DemoRecorder()
    closed, ledger = recorder.closed, recorder.ledger

    provided_calls: list[frozenset[str]] = []

    async def _red(*_a: Any, eligible_only: set[str] | None = None, log: CheckLog | None = None, **_k: Any) -> tuple[bool, str, list[str]]:
        """Stand-in for _verify_all_red recording its scope and scaffold-provided ids, then failing the
        gate with the scripted passing tests."""
        red_calls.append(eligible_only)
        provided_calls.append(_k.get("scaffold_provided", frozenset()))
        detail = f"TDD-red gate: {len(passing[0])} test(s) PASSED after scaffolding (88 failed): {', '.join(passing[0])}."
        if log is not None:
            log.failed(RED_NONE_PASS, detail)
        return False, detail, list(passing[0])

    async def _green(*_a: Any, **_k: Any) -> BuildVerifyReport:
        """Stand-in for the build that always succeeds."""
        return BuildVerifyReport(success=True, ok=True, stdout_tail="Build succeeded.", build_commands=[BuildCommand(cwd=".", command="true")])

    async def _no(*_a: Any, **_k: Any) -> Any:
        """Stand-in that returns None."""
        return None

    async def _false(*_a: Any, **_k: Any) -> bool:
        """Stand-in that returns False."""
        return False

    me = sys.modules[__name__]
    thread_id = "t-tests-pass-before-implementation-selfcheck"
    run_config = {"configurable": {"thread_id": thread_id}}
    approved_stage = {"status": "approved", "approved_content": {"test_files": []}, "verify_cycle_count": 1, "infra_retry_count": 0}
    base = {
        **default_rebuild_state(), "status": "failed",
        "build_commands": [{"cwd": ".", "command": "true"}],
    }

    def check(rb: dict[str, Any], passed: list[str], stages: dict[str, Any] | None = None) -> dict[str, Any]:
        """Runs the build check from rb with passed as the tests still passing, and returns the node's
        output."""
        passing[0] = passed
        closed.clear()
        state = {"provider": "claude", "run_id": "r1", "stages": stages or {"ac-to-tests": approved_stage}, "rebuild": {spec.key: rb}}
        return asyncio.run(make_rebuild_node(spec)(state, run_config))

    sandbox_registry.set(thread_id, object())
    try:
        with ExitStack() as stack:
            _demo_patch(
                stack,
                (me, {
                    "get_sandbox_provider": lambda: object(), "stage_started": _false, "_prune_and_inventory": _no,
                    "_replay_build": _green, "_verify_all_red": _red, "close_session": recorder.close_session,
                    "stack_runner": SimpleNamespace(run_and_report=_green),
                }),
                (repo_files, {"append_ledger_entry": recorder.append_ledger_entry}),
            )

            # The red gate's scaffold exemption comes from checkpointed state (the approved plan's
            # approved_content), never the sandbox file the fixer can rewrite.
            plan_stage = {"status": "approved", "approved_content": {
                "scaffold_provided_criteria": [{"ac_id": "US-0004.3", "reason": "r"}, {"bogus": 1}],
            }}
            check({**base, "status": "not_started"}, [vacuous], {"ac-to-tests": approved_stage, "plan": plan_stage})
            assert provided_calls[-1] == frozenset({"US-0004.3"}), provided_calls
            # (a) The first red verdict goes to the scaffold fixer, as today: no lap has run yet.
            out = check({**base, "status": "not_started"}, [vacuous])
            assert provided_calls[-1] == frozenset(), provided_calls
            rb = out["rebuild"][spec.key]
            assert route(out) == "fix" and rb["fix_outcome"] == "" and "stages" not in out, rb
            assert rb["last_red_passed"] == [vacuous] and rb["fix_cycle_count"] == rb["last_red_lap"] == 0, rb

            # (a') First red verdict after lap 1 (the check before it failed the build), then lap 2
            # is interrupted and the resume re-enters the check: no lap finished against that
            # verdict, so still the fixer. Only a finished lap 2 makes it a send-back.
            first = check({**base, "fix_cycle_count": 1}, [vacuous])["rebuild"][spec.key]
            assert first["last_red_lap"] == 1, first
            resumed = check(first, [vacuous])
            assert route(resumed) == "fix" and "stages" not in resumed, resumed["rebuild"][spec.key]
            assert route(check({**first, "fix_cycle_count": 2}, [vacuous])) == "redraft_tests"

            # (b) After a fix lap the same test still passes: back to ac-to-tests with the new
            # feedback, not another lap. The fix laps restart (their sessions closed).
            lap1 = {**rb, "fix_cycle_count": 1, "status": "fixing"}
            out_b = check(lap1, [vacuous])
            rb_b = out_b["rebuild"][spec.key]
            assert route(out_b) == "redraft_tests" and rb_b["fix_outcome"] == "redraft_tests", rb_b
            assert rb_b["fix_cycle_count"] == 0 and set(closed) == {f"rebuild-{spec.key}:{lap_role('draft', 'r1', 0)}"}, (rb_b, closed)
            stage = out_b["stages"]["ac-to-tests"]
            def _s_send_back_and_later_laps() -> None:
                """The vacuous-pass send-back verdict, the owner's baseline move to a commit of the tree as it stands, progress and last-lap send-backs, the feedback preview cap, a repeated proof escalating, and ticket-mode red."""
                verdict = stage["last_verification"]
                assert verdict["passed"] is False and stage["verify_cycle_count"] == verdict["lap"] == 2 and stage["max_verify_cycles"] == 8, stage
                assert verdict["report"] == {"tests_pass_before_implementation": [vacuous]} and is_send_back_verdict(verdict), verdict
                assert verdict["checks"][0]["id"] == RED_NONE_PASS.id and verdict["checks"][0]["status"] == "failed", verdict["checks"]
                assert f"- {vacuous}" in verdict["feedback"] and "is not an anchor" in verdict["feedback"], verdict["feedback"]
                assert "Sent back to ac-to-tests (redraft 2 of 8)" in rb_b["last_stderr_tail"], rb_b["last_stderr_tail"]
                assert ledger[-1]["routed"] == "redraft_tests", ledger[-1]
                # The owner re-enters with its write-scope baseline moved to a commit of the tree as it
                # stands, scaffold included (run db899259: the old baseline made its gate quarantine
                # the scaffold). Above, a stage with no baseline kept none and nothing was committed.
                assert "baseline_commit" not in stage, stage
                commits: list[str] = []

                async def _commit(_p: Any, _t: str, message: str) -> None:
                    """Stand-in for commit_all recording the commit message."""
                    commits.append(message)

                async def _head(*_a: Any) -> str:
                    """Stand-in for head_commit answering c0ffee."""
                    return "c0ffee"

                with patch.object(git_ops, "commit_all", _commit), patch.object(git_ops, "head_commit", _head):
                    out_s = check(lap1, [vacuous], {"ac-to-tests": {**approved_stage, "baseline_commit": "old"}})
                assert route(out_s) == "redraft_tests" and out_s["stages"]["ac-to-tests"]["baseline_commit"] == "c0ffee", out_s["stages"]
                assert commits[-1] == f"ai-dev-workflow: {spec.key} scaffold before sending tests back to ac-to-tests", commits
                # ...and even at the lap cap, the send-back beats escalating (nothing left to fix). Only
                # the tests the fixer saw go back: a newly passing one is the scaffold's to strip.
                out_cap = check({**lap1, "fix_cycle_count": 3}, [vacuous, other])
                assert route(out_cap) == "redraft_tests", "a superset of the earlier passing set, at the cap"
                assert out_cap["stages"]["ac-to-tests"]["last_verification"]["report"] == {"tests_pass_before_implementation": [vacuous]}
                assert closed == [f"rebuild-{spec.key}:{lap_role('draft', 'r1', n)}" for n in range(3)], closed

                def _s_progress() -> None:
                    # (c) The fixer made progress -- the passing set shrank: keep fixing.
                    """Self-check that a shrunk passing set keeps fixing, and at the last lap sends what still
                passes back to the test stage, while a set the fixer never saw escalates."""
                    out_c = check({**lap1, "last_red_passed": [vacuous, other]}, [vacuous])
                    rb_c = out_c["rebuild"][spec.key]
                    assert route(out_c) == "fix" and rb_c["fix_outcome"] == "" and "stages" not in out_c, rb_c
                    assert rb_c["last_red_passed"] == [vacuous] and rb_c["fix_cycle_count"] == 1, rb_c
                    # ...unless that was the last lap: what still passes goes back instead of escalating; a
                    # set the fixer never saw is still the scaffold's, and escalates as before.
                    out_c3 = check({**lap1, "fix_cycle_count": 3, "last_red_passed": [vacuous, other]}, [vacuous])
                    assert route(out_c3) == "redraft_tests", out_c3["rebuild"][spec.key]
                    assert out_c3["stages"]["ac-to-tests"]["last_verification"]["report"] == {"tests_pass_before_implementation": [vacuous]}
                    out_c4 = check({**lap1, "fix_cycle_count": 3, "last_red_passed": [other]}, [vacuous])
                    assert route(out_c4) == "escalate" and "stages" not in out_c4, out_c4["rebuild"][spec.key]
                _s_progress()

                # The feedback bullets at most REBUILD_PASSED_TESTS_PREVIEW_MAX names, then a plain
                # "and N more" line; the marker keeps them all.
                with patch.object(config, "REBUILD_PASSED_TESTS_PREVIEW_MAX", 1):
                    out_m = check({**lap1, "last_red_passed": [vacuous, other]}, [vacuous, other])
                many = out_m["stages"]["ac-to-tests"]["last_verification"]
                assert many["report"] == {"tests_pass_before_implementation": sorted([vacuous, other])}, many["report"]
                assert f"- {sorted([vacuous, other])[0]}\nand 1 more\n" in many["feedback"], many["feedback"]

                # The redraft came back, the fixer got its lap, and the same tests still pass: the same
                # proof after a redraft escalates rather than looping.
                after = {**rb_b, "fix_cycle_count": 1, "last_red_passed": [vacuous], "last_red_lap": 0}
                out_e = check(after, [vacuous], out_b["stages"])
                rb_e = out_e["rebuild"][spec.key]
                assert route(out_e) == "escalate" and "stages" not in out_e, rb_e
                assert "the same passing tests came back after it redrafted them" in rb_e["last_stderr_tail"], rb_e["last_stderr_tail"]

                # Ticket-mode red follows the same rule for this ticket's eligible criteria.
                async def _true(*_a: Any, **_k: Any) -> bool:
                    """Stand-in for stage_started: the stage has started."""
                    return True

                async def _eligible(*_a: Any, **_k: Any) -> set[str]:
                    """Stand-in for _eligible_ac_ids_for_run: only US-0005.4 is eligible."""
                    return {"US-0005.4"}

                stack.enter_context(patch.object(me, "stage_started", _true))
                stack.enter_context(patch.object(me, "_eligible_ac_ids_for_run", _eligible))
                red_calls.clear()
                ticket = {"ac-to-tests": approved_stage, "minimal-code-to-green": {"status": "not_started"}}
                out_t = check(lap1, [vacuous], ticket)
                assert red_calls == [{"US-0005.4"}] and route(out_t) == "redraft_tests", (red_calls, out_t["rebuild"][spec.key])
            _s_send_back_and_later_laps()
    finally:
        sandbox_registry.pop(thread_id)
    print("rebuild tests-pass-before-implementation self-check: all assertions passed")
    _demo_fix_lap0_fresh_session()


def _demo_fix_lap0_fresh_session() -> None:
    """R1/R1b (run 5e879fdc): fix lap 0 shares its session key with the build check's discovery
    turn, whose prompt says "Do not edit", so it must start fresh. Drives the real discovery turn
    (make_rebuild_node -> stack_runner -> ainvoke_structured) and then make_fix_node on the real
    Claude chat model, the real close_session and the real session cache. Faked: the CLI turn
    (claude_chat_model.run_turn), the sandbox's exec, and what the other self-checks here stub too
    (events, ledger, file reads, fixer guard, the red gate's own verdict). close_session is wrapped
    only to record when it runs; the real one does the closing."""
    import asyncio
    import sys
    from types import SimpleNamespace

    from . import chat_model, claude_chat_model
    from .cli_agent_exec import TurnResult
    from .sandbox import factory as sandbox_factory
    from .sandbox.provider import SandboxSession

    me = sys.modules[__name__]
    cache = claude_chat_model._session_cache  # noqa: SLF001 -- the real one, not a stand-in
    order: list[tuple[str, ...]] = []  # every close this module asks for, and every CLI turn
    turns: list[tuple[str, str]] = []  # (command, prompt) of every CLI turn
    replies: list[tuple[str, str]] = []  # (session id the CLI answers on, result text), in turn order
    build = SimpleNamespace(ok=False)

    async def _run_turn(_provider: Any, _thread_id: str, command: str, prompt: str, _scratch: str, **_kw: Any) -> TurnResult:
        """Stand-in for the CLI turn: answers the next scripted reply as a result line on its session,
        recording the command, prompt and turn order."""
        session, text = replies.pop(0)
        turns.append((command, prompt))
        order.append(("turn", session))
        line = {"type": "result", "is_error": False, "session_id": session, "result": text, "usage": {}}
        return TurnResult(stdout=json.dumps(line) + "\n", stderr="", exit_code=0)

    async def _close(thread_id: str, stage: str, role: str, *, provider: str) -> None:
        """Records the close, then closes the session for real."""
        order.append(("close", stage, role))
        await chat_model.close_session(thread_id, stage, role, provider=provider)  # the real one

    class _Sandbox:
        """Sandbox stand-in only the replayed build (under the tree-build lock) may reach; the build fails
        with TS2307 unless build.ok."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> Any:
            # Only the replayed build may reach it (under the sandbox's tree-build lock).
            """Asserts the command is the locked replayed build and answers build.ok."""
            assert command == f"cd apps/web && {with_tree_build_lock('npm run build', config.AIDW_REBUILD_BUILD_TIMEOUT_SECONDS)[0]}", command
            return SimpleNamespace(ok=build.ok, returncode=0 if build.ok else 1, stdout="", stderr="" if build.ok else "TS2307")

    files = {  # the tree as far as file reads go: the approved test plan and its two test files
        workflow_persistence.AC_TO_TESTS_APPROVED_PATH: json.dumps({"test_files": [{"path": "apps/web/src/a.test.ts"}, {"path": "apps/api.Tests/T.cs"}]}),
        "apps/web/src/a.test.ts": "approved", "apps/api.Tests/T.cs": "approved",
    }

    async def _read(_p: Any, _t: str, path: str) -> str | None:
        """Stand-in for read_repo_file reading the scripted files."""
        return files.get(path)

    async def _none(*_a: Any, **_k: Any) -> None:
        """Stand-in that does nothing."""
        return None

    async def _red(*_a: Any, **_k: Any) -> tuple[bool, str, list[str]]:
        """Stand-in for _verify_all_red reporting the same red finding every time."""
        return False, "the same red finding", ["[US-0001.1] t"]

    discovery = json.dumps({
        "success": True, "ok": False, "error": "apps/web: Cannot find module",
        "build_commands": [{"cwd": "apps/web", "command": "npm run build"}],
    })
    scaffold = RebuildSpec("r_ac_to_tests", 3, "", "scaffold_only", "minimal-code-to-green_draft", next_stage_key="minimal-code-to-green")
    full = RebuildSpec("r_minimal_code_to_green", 3, "", "full", "next")

    def lap0(spec: RebuildSpec, thread_id: str) -> tuple[dict[str, Any], dict[str, Any], str]:
        """Build check (discovery on S_build, replay fails), then fix lap 0 (answers on S_fix).
        Returns the state after the fix, its rebuild entry, and the cache key the fix turn used."""
        run_config = {"configurable": {"thread_id": thread_id}}
        order.clear()
        turns.clear()
        build.ok = False
        replies[:] = [("S_build", discovery), ("S_fix", "fixed")]
        state: dict[str, Any] = {"provider": "claude", "run_id": "r1", "stages": {}, "rebuild": {spec.key: default_rebuild_state()}}
        checked = asyncio.run(make_rebuild_node(spec)(state, run_config))
        assert make_route_after_rebuild(spec)(checked) == "fix", checked["rebuild"][spec.key]
        build_keys = [k for k, v in cache.session_ids.items() if v == "S_build"]
        assert len(build_keys) == 1 and build_keys[0].startswith(f"{thread_id}:"), build_keys
        state = {**state, "rebuild": checked["rebuild"]}
        fixed = asyncio.run(make_fix_node(spec)(state, run_config))
        fix_keys = [k for k, v in cache.session_ids.items() if v == "S_fix"]
        assert len(fix_keys) == 1, fix_keys
        # The premise: the fix turn's key IS the discovery turn's -- only the close keeps them apart.
        assert fix_keys == build_keys, (fix_keys, build_keys)
        # (1) No --resume, and the discovery session is gone from the key.
        fix_command = turns[1][0]
        assert "--resume" not in fix_command and "S_build" not in fix_command, fix_command
        assert "S_build" not in cache.session_ids.values()
        # (5) The close came before the fix turn, and only the discovery turn ran before it.
        _, stage, role = order[1]
        assert order == [("turn", "S_build"), ("close", stage, role), ("turn", "S_fix")], order
        assert fix_keys[0] == f"{thread_id}:{stage}:{role}", (fix_keys, stage, role)
        return {**state, "rebuild": fixed["rebuild"]}, fixed["rebuild"][spec.key], fix_keys[0]

    threads = ("t-fix-lap0-scaffold-selfcheck", "t-fix-lap0-full-selfcheck")
    for thread_id in threads:
        sandbox_registry.set(thread_id, SandboxSession(session_id=thread_id, host="selfcheck", port=0, connection_token=""))
    try:
        with ExitStack() as stack:
            _demo_patch(
                stack,
                (me, {"close_session": _close, "_verify_all_red": _red}),
                (claude_chat_model, {"run_turn": _run_turn}),
                (sandbox_factory, {"_provider": _Sandbox()}),
                (fixer_guard, {"begin_turn": _none, "end_turn": _none}),
                (repo_files, {"read_repo_file": _read, "append_ledger_entry": _none}),
            )

            thread_id = threads[0]
            run_config = {"configurable": {"thread_id": thread_id}}
            state, rb, fix_key = lap0(scaffold, thread_id)
            assert rb["fix_cycle_count"] == 1 and rb["status"] == "fixing", rb
            # (6) The scaffold-only fixer is told to make every listed suite startable (R1b).
            fix_prompt = turns[1][1]
            assert "Before ending, make every listed test file's project or package exist and its runner start" in fix_prompt
            assert "- apps/web/src/a.test.ts" in fix_prompt, "the listed test files reach the fixer"

            # (2) The key the fix turn used is the one both lap-0 resets close: _restart_fix_laps...
            asyncio.run(_restart_fix_laps(thread_id, scaffold, state, dict(rb), 1))
            assert fix_key not in cache.session_ids, "_restart_fix_laps must evict the fix turn's session"
            # ...and the stuck-fixer reset (the same red finding again after lap 0).
            cache.cache_session_id(fix_key, "S_fix", None)
            build.ok = True
            stuck = asyncio.run(make_rebuild_node(scaffold)({**state, "rebuild": {scaffold.key: {**rb, "last_red_detail": "the same red finding"}}}, run_config))
            assert stuck["rebuild"][scaffold.key]["last_red_detail"] == "the same red finding"
            assert fix_key not in cache.session_ids, "the stuck-fixer reset must evict the fix turn's session"

            # (3) Lap 1: no close before the turn -- its own key's session resumes as before.
            lap1_key = f"{thread_id}:rebuild-{scaffold.key}:{lap_role('draft', 'r1', 1)}"
            cache.cache_session_id(lap1_key, "S_lap1", None)
            order.clear()
            turns.clear()
            replies[:] = [("S_lap1", "fixed again")]
            asyncio.run(make_fix_node(scaffold)(state, run_config))
            assert order == [("turn", "S_lap1")], order
            assert "--resume S_lap1" in turns[0][0], turns[0][0]

            # (4) The same on a full-scope placement (its discovery runs: no saved build commands).
            _state, rb_full, _key = lap0(full, threads[1])
            assert rb_full["fix_cycle_count"] == 1, rb_full
            assert "make every listed test file's project" not in turns[1][1], "R1b is the scaffold-only fixer's"
    finally:
        for thread_id in threads:
            sandbox_registry.pop(thread_id)
    print("rebuild fix-lap-0 fresh-session self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
