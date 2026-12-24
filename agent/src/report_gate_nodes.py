"""report_gate -- the final report gate and its fixer (spec 2026-10-08-metrics-report-design.md §6).

metrics_compute measures the committed tree into state["report_measurement"]; report_gate judges
every exit criterion (exit_criteria) on that measurement plus checkpointed state, never on a file
the agent can write, and routes:

    all met ---------------------------------------------------------------> metrics-exit_draft
    fixable failures, not YOLO, laps and time left, progress, no blocker ---> report_fix
    anything else ------------------------------------------------------> metrics-exit_draft (No)
    report_fix -> r_report (build) -> e2e_gate_check -> [e2e] -> metrics_compute -> report_gate

Every measurement must describe the measured commit (spec §6.1): HEAD moved since -> metrics_compute,
e2e ran on an older tree -> e2e_gate_check; each at most once per lap.

The lap counter lives in top-level state, scoped to run_id: a resume (same run_id) never re-arms
laps and a new run starts at 0. A user pass (a targeted fix, a reset-e2e or a rewind, same run_id or
not) keeps only laps and fingerprints (graph._report_gate_update): no earlier pass's fields, and its
time budget restarts -- _gate_for_run stamps a fresh started_at. A lap whose turn never returned
is set aside and counted by intake (set_aside_interrupted_fix). An exception anywhere in judging
fails closed: verdict No, criterion 0 names why.
"""

from __future__ import annotations

import json
import logging
import shlex
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.runnables import RunnableConfig

from ratifyr_report import redaction

from . import access_policy, code_health, config, exit_criteria, fixer_guard, git_ops, metrics_report, model_config, repo_files
from . import report_inputs, run_event_store, run_event_stream, run_failure, session_store, tech_stack_signals
from .chat_model import get_chat_model_for_thread, lap_role
from .gates.remediation_evaluate_checks import is_bypass_rule
from .infra_retry import call_with_infra_retry
from .prompt_loader import load_prompt_pair, render_prompt
from ratifyr_report.report_text import clean_text, clip, clip_middle
from .run_events import RunEvent, RunEventType, encode_io_text
from .sandbox import registry as sandbox_registry
from .sandbox.factory import get_sandbox_provider
from .workflow_persistence import WORKFLOW_DIR

logger = logging.getLogger(__name__)

# Node names this module routes to (graph.py wires them).
EXIT_NODE = "metrics-exit_draft"
FIX_NODE = "report_fix"
MEASURE_NODE = "metrics_compute"
E2E_NODE = "e2e_gate_check"
# graph.REBUILD_FOR_REPORT's key: the build-only placement after each fix lap. Run events of the
# whole report loop are tagged with it, so the Overview groups gate, fix and rebuild on one row.
REPORT_REBUILD_KEY = "r_report"
# Criteria no edit can satisfy: a terminal failure (0) and broken security scanners (2, infra).
_UNFIXABLE_CRITERIA = frozenset({"0", "2"})
_FIX_TOOLS = [
    "builtin:view", "builtin:grep", "builtin:glob", "builtin:bash",
    "builtin:edit", "builtin:create", "builtin:apply_patch", "builtin:skill",
]
# What a report fix lap may not change besides the approved test files. The root .gitignore too:
# code_health derives its "not application code" prefixes from it, so a fixer adding `src/legacy/`
# there would hide code from Code Health (T8, ruling 16).
# The start file and CI too (fixer_guard.START_FILE, WORKFLOWS): no report fix changes how the app boots
# or what CI runs.
_FROZEN_ROOTS = (f"{WORKFLOW_DIR}/**", ".gitignore", fixer_guard.START_FILE, fixer_guard.WORKFLOWS)
# A Stop hook that fails open during the turn appends its record to the frozen .ai-dev-workflow/:
# kept, and no violation (T8's allow_append; report.json's hook_fail_opens).
_ALLOW_APPEND = frozenset({repo_files.HOOK_FAIL_OPENS_PATH})


def report_lap(state: dict[str, Any]) -> int:
    """Report fix laps started in THIS run (0 before the first). A gate left by another run is 0."""
    gate = state.get("report_gate") or {}
    return int(gate.get("laps") or 0) if gate.get("run_id") == state.get("run_id") else 0


def report_lap_active(state: dict[str, Any]) -> bool:
    """A report fix lap is in flight in this run: e2e's pass/skip edges go back to metrics_compute."""
    gate = state.get("report_gate") or {}
    return bool(gate.get("active")) and gate.get("run_id") == state.get("run_id")


def merge_ready_of(state: dict[str, Any]) -> bool:
    """This run's verdict: the report gate's merge_ready, only when the gate is THIS run's (a gate a
    previous run left is no verdict). Pure; finalize and the headless runner both read it here."""
    gate = state.get("report_gate") or {}
    return gate.get("run_id") == state.get("run_id") and gate.get("merge_ready") is True


# run_headless's exit codes (spec §6.2(9), R105): this module owns every one of them.
# A run that finished with a verdict that is No.
EXIT_CODE_NOT_MERGE_READY = 4
# A run held for a person: a gate or a run_failure only a repository admin (or someone with write
# access) can settle -- review_view.headless_stop, or graph's posture holds. Not a crash: the run
# did what it could, and someone must act before it can go further.
EXIT_CODE_NEEDS_PERSON = 3


def headless_exit_code(*, finished: bool, merge_ready: bool, held: bool = False) -> int:
    """0 / 4 / 3 / 1; pre-flight 2. 0 merge-ready; 4 finished with a verdict that is No; 3 held for
    a person (`held`: run_headless sets it for a headless_stop gate or a posture hold), checked
    first, since a held run never finished; 1 anything else (a crash, an escalation, an unfinished
    run). run_headless's own pre-flight refusals stay 2. Pure."""
    if held:
        return EXIT_CODE_NEEDS_PERSON
    if finished and merge_ready:
        return 0
    return EXIT_CODE_NOT_MERGE_READY if finished else 1


def results_from_gate(gate: dict[str, Any]) -> list[exit_criteria.CriterionResult]:
    """The gate's checkpointed results (plain dicts, exit_criteria.result_to_dict) back as objects. Pure."""
    return [exit_criteria.result_from_dict(r) for r in gate.get("results") or []]


def _fresh_gate(run_id: str, now: datetime) -> dict[str, Any]:
    """A new report gate for `run_id`: no laps, no results, not merge-ready, started now."""
    return {
        "run_id": run_id, "laps": 0, "fingerprints": [], "active": False,
        "started_at": now.isoformat(timespec="seconds"), "results": [], "merge_ready": False,
    }


def _gate_for_run(state: dict[str, Any], now: datetime) -> dict[str, Any]:
    """This run's gate, else a fresh one. A gate carried into a user-initiated pass (reset-e2e,
    targeted fix: graph._report_gate_update) has no started_at -- its time budget starts now."""
    gate = dict(state.get("report_gate") or {})
    run_id = state.get("run_id", "unknown")
    if gate.get("run_id") != run_id:
        return _fresh_gate(run_id, now)
    gate.setdefault("started_at", now.isoformat(timespec="seconds"))
    return gate


def decide(
    gate: dict[str, Any], results: list[exit_criteria.CriterionResult], *, yolo: bool, now: datetime
) -> tuple[str, str]:
    """Where the gate goes next, and why (spec §6.2 (6)-(7)). Pure; reads settings live."""
    if exit_criteria.merge_ready(results):
        return EXIT_NODE, "every criterion is met"
    if yolo:
        return EXIT_NODE, "YOLO runs no report fix laps"
    blocker = next(
        (r for r in results if r.status == "not_measured" or (r.id in _UNFIXABLE_CRITERIA and r.status == "not_met")),
        None,
    )
    if blocker is not None:
        return EXIT_NODE, f"criterion {blocker.id} is {blocker.status.replace('_', ' ')}, which no fix lap can change"
    if not exit_criteria.fixable_items(results):
        return EXIT_NODE, "no failing criterion has a fixable item"
    laps = int(gate.get("laps") or 0)
    if laps >= config.AIDW_REPORT_GATE_MAX_FIX_LAPS:
        return EXIT_NODE, f"the report fix-lap cap ({config.AIDW_REPORT_GATE_MAX_FIX_LAPS}) is reached"
    if now - datetime.fromisoformat(gate["started_at"]) >= timedelta(minutes=config.AIDW_REPORT_GATE_MAX_MINUTES):
        return EXIT_NODE, f"the report loop's time budget ({config.AIDW_REPORT_GATE_MAX_MINUTES} min) is spent"
    fingerprints = gate.get("fingerprints") or []
    if fingerprints and fingerprints[-1] == exit_criteria.fingerprint(results):
        return EXIT_NODE, "the last fix lap changed none of the failing items"
    return FIX_NODE, f"report fix lap {laps + 1}"


def route_after_report_gate(state: dict[str, Any]) -> str:
    """The node after the report gate: its chosen next node for this run, else exit (also when the gate belongs
    to another run)."""
    gate = state.get("report_gate") or {}
    if gate.get("run_id") != state.get("run_id"):
        return EXIT_NODE
    return gate.get("next") or EXIT_NODE


def _measurement_problem(measurement: dict[str, Any], run_id: str) -> str | None:
    """Why the final measurement cannot be judged (missing for this run, sandbox lost, no sha, voided), or None
    when it can."""
    if measurement.get("run_id") != run_id:
        return "no final measurement was recorded for this run"
    if measurement.get("sandbox_lost"):
        return "the sandbox was lost before the final measurement"
    if not measurement.get("sha"):
        return "the measured commit is unknown"
    if measurement.get("voided"):
        # Auth Phase 3a, R9: the tree moved under it and its retry is spent (metrics_compute's own
        # infrastructure retry ran first) -- no verdict on a measurement of a tree nobody can name.
        return f"the final measurement is void: {measurement['voided']}"
    return None


async def _code_moved_since(thread_id: str, sha: str) -> list[str]:
    """Work paths committed since the measured commit (bookkeeping excluded). Working-tree dirt is
    not compared: only commits reach the PR, and finalize commits bookkeeping only (and checks the
    tree itself, R9). Platform exec, replace objects ignored (R154): a planted `git` or a
    `git replace` must not hide a later commit."""
    result = await get_sandbox_provider().exec_in_sandbox(
        thread_id,
        f"GIT_NO_REPLACE_OBJECTS=1 git diff --name-only {shlex.quote(sha)} HEAD -- . {shlex.quote(':(exclude)' + WORKFLOW_DIR)}",
        runs_as="platform",
    )
    if not result.ok:
        raise RuntimeError(f"could not compare HEAD with the measured commit: {result.stderr or result.stdout}")
    return sorted({line.strip() for line in (result.stdout or "").splitlines() if line.strip()})


async def _emit(
    state: dict[str, Any], run_config: RunnableConfig, node: str, summary: str,
    payload: dict[str, Any] | None = None, *, event_type: RunEventType = RunEventType.NODE_FINISHED,
    token_usage: dict[str, Any] | None = None, io: tuple[bytes, bytes, int, int] | None = None,
) -> None:
    """Persists and streams one report-rebuild run event for the thread; a no-op when the thread has no sandbox."""
    thread_id = run_config["configurable"]["thread_id"]
    if sandbox_registry.get(thread_id) is None:
        return
    io_fields = dict(zip(("input_text", "output_text", "input_size", "output_size"), io)) if io else {}
    event = RunEvent(
        run_id=state.get("run_id", "unknown"), session_id=thread_id, type=event_type,
        stage=REPORT_REBUILD_KEY, node=node, summary=summary, payload=payload, token_usage=token_usage, **io_fields,
    )
    event = await run_event_store.append_event(event)
    await run_event_stream.emit_live(event, run_config)


async def _remeasure_moved(
    state: dict[str, Any], run_config: RunnableConfig, thread_id: str, gate: dict[str, Any], moved: list[str],
) -> dict[str, Any]:
    """The code moved after it was measured: measure again, once per lap (a second move raises, and the
    gate fails closed)."""
    # Spec §6.1 "measured commit": never judge a tree other than the one measured. Once per
    # lap: a second move means something keeps committing, and the gate fails closed.
    if gate.get("remeasured_lap") == gate["laps"]:
        raise RuntimeError(f"the measured commit moved again after a re-measure ({', '.join(moved[:5])})")
    reason = f"the code moved after it was measured ({', '.join(moved[:5])}); measuring again"
    gate.update(remeasured_lap=gate["laps"], next=MEASURE_NODE, reason=reason)
    logger.warning("report_gate %s: %s", thread_id, reason)
    await _emit(state, run_config, "gate", reason)
    return {"report_gate": gate}


def _e2e_stale(state: dict[str, Any], gate: dict[str, Any], measurement: dict[str, Any]) -> bool:
    """e2e ran on an older tree, the run has not failed, and e2e has not been re-run this lap."""
    return (
        measurement.get("e2e_current") is False
        and not state.get("run_failure")
        and gate.get("e2e_remeasured_lap") != gate["laps"]
    )


async def _rerun_stale_e2e(
    state: dict[str, Any], run_config: RunnableConfig, thread_id: str, gate: dict[str, Any],
) -> dict[str, Any]:
    """Runs e2e again on the measured commit, as a lap in flight, with its fix budget restarted."""
    # e2e (with its Lighthouse scores and auth probe) ran on an older tree: in lap 0 the
    # compliance audit's fix pass runs after it. Run it again on this commit, once per lap,
    # as a lap in flight so its pass/skip edges come back here; after that, criteria 6b/7/8
    # read not measured (metrics_compute marks the stale copy). e2e's fix budget restarts.
    reason = "e2e ran before later code changes; running it again on the measured commit"
    gate.update(e2e_remeasured_lap=gate["laps"], next=E2E_NODE, active=True, reason=reason)
    logger.warning("report_gate %s: %s", thread_id, reason)
    await _emit(state, run_config, "gate", reason)
    return {"report_gate": gate, "e2e": {**(state.get("e2e") or {}), "attempt": 0}}


def _judged_stamp(measurement: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """What this pass judged, stamped with the measurement: its sha and lap, App Health and settings."""
    return {
        "sha": measurement["sha"], "lap": measurement.get("lap"),
        "app_health": ((report.get("full") or {}).get("raw") or {}).get("app_health"),
        "settings": metrics_report.judged_settings(),
    }


async def report_gate_node(state: dict[str, Any], run_config: RunnableConfig) -> dict[str, Any]:
    """Judges the final measurement against the exit criteria and decides what happens next: re-measure when the
    code moved, re-run e2e when it is stale, a fix lap, or exit. Fails closed: a report that cannot be built is
    a No with its reason."""
    # run_config, not config: the config module is used throughout this file (rebuild.py's lesson).
    thread_id = run_config["configurable"]["thread_id"]
    run_id = state.get("run_id", "unknown")
    now = datetime.now(timezone.utc)
    gate = _gate_for_run(state, now)
    # Set again below only when this pass judges: an earlier pass's copy (same sha and lap after an
    # escalation's re-measure) must never feed this pass's report, nor outlive a fail-closed pass.
    gate.pop("judged", None)
    measurement = state.get("report_measurement") or {}
    results: list[exit_criteria.CriterionResult] = []
    try:
        problem = _measurement_problem(measurement, run_id)
        if problem is not None:
            raise RuntimeError(problem)
        moved = await _code_moved_since(thread_id, measurement["sha"])
        if moved:
            return await _remeasure_moved(state, run_config, thread_id, gate, moved)
        if _e2e_stale(state, gate, measurement):
            return await _rerun_stale_e2e(state, run_config, thread_id, gate)
        results = exit_criteria.evaluate(exit_criteria.criteria_inputs_from_state(state, measurement))
        gate["results"] = [exit_criteria.result_to_dict(r) for r in results]
        gate["merge_ready"] = exit_criteria.merge_ready(results)
        report = metrics_report.build_report(
            await report_inputs.gather_report_inputs({**state, "report_gate": gate}, slots=None, thread_id=thread_id),
            scope="full",
        )
        # The report's category score rows: MetricsBar's rings (T13) read them from here.
        gate["scores"] = report.get("scores") or []
        next_node, reason = decide(gate, results, yolo=state.get("code_gen_mode") == "yolo", now=now)
        if next_node == FIX_NODE:
            # The commit this lap starts at, checkpointed with its fingerprint: a turn killed mid-way
            # is set aside back to it (set_aside_interrupted_fix) -- not to the measured sha, which
            # metrics_compute's own bookkeeping commit follows.
            gate["lap_start_sha"] = await git_ops.head_commit(get_sandbox_provider(), thread_id)
        # What this pass judged, stamped with the measurement: finalize renders it, never a recompute
        # under newer Org Settings (spec 3.2; report_inputs.gather_report_inputs). Last in the try, so
        # a pass that fails closed has none.
        gate["judged"] = _judged_stamp(measurement, report)
    except Exception as exc:  # noqa: BLE001 -- fail closed (spec §6.1): never pass on a verdict nobody built
        logger.error("report_gate %s: the report could not be built -- failing closed", thread_id, exc_info=True)
        # report_failed_results adds the "report could not be built: " prefix itself (ruling #75).
        gate["results"] = [exit_criteria.result_to_dict(r) for r in exit_criteria.report_failed_results(str(exc))]
        gate["merge_ready"] = False
        gate["scores"] = []  # no report this lap: MetricsBar must not keep showing the last lap's rings
        next_node, reason = EXIT_NODE, f"report could not be built: {exc}"
    if next_node == FIX_NODE:
        gate["fingerprints"] = [*(gate.get("fingerprints") or []), exit_criteria.fingerprint(results)]
    gate["active"] = next_node == FIX_NODE
    gate["next"], gate["reason"] = next_node, reason
    met = sum(1 for r in gate["results"] if r["status"] in ("met", "not_applicable"))
    summary = f"{met} of {len(gate['results'])} criteria met; {reason}"
    logger.info("report_gate %s lap %s: %s", thread_id, gate["laps"], summary)
    await _emit(state, run_config, "gate", summary, {"merge_ready": gate["merge_ready"], "next": next_node, "lap": gate["laps"]})
    return {"report_gate": gate}


def fix_brief(results: list[exit_criteria.CriterionResult]) -> str:
    """The fixer's input (spec §6.2(3)): every fixable item of the failing criteria -- the
    uncapped long tail, never the report's display caps -- cut by the rebuild brief settings, as a
    JSON data block. Item text is repo/scanner content: cleaned of control characters, clipped. Its
    `detail` (a test's failure output, already masked by ac_eval; a ZAP alert's fix text, masked as
    appscan's zap_report read the report) the same, by its own setting. Pure."""
    owner = {id(item): r for r in results for item in r.items}
    items = exit_criteria.fixable_items(results)
    cap, chars = config.REBUILD_GATING_FINDINGS_MAX, config.REBUILD_FINDING_MESSAGE_CHARS
    detail_chars = config.REPORT_FIX_DETAIL_CHARS
    shown = []
    for item in items[:cap]:
        criterion = owner.get(id(item))
        shown.append({
            "criterion": criterion.id if criterion else None,
            "criterion_label": criterion.label if criterion else None,
            "item": clip(clean_text(item.text), chars),
            "detail": clip_middle(clean_text(item.detail), detail_chars),  # keeps the tail: often the actual value
            "ref": item.ref,
        })
    return json.dumps({"items": shown, "more": max(len(items) - cap, 0)}, indent=2, sort_keys=True, default=str)


def _approved_test_files(state: dict[str, Any]) -> list[str]:
    """The approved test plan's files, from checkpointed state (the repo copy is agent-writable)."""
    content = ((state.get("stages") or {}).get("ac-to-tests") or {}).get("approved_content") or {}
    return sorted({
        f["path"] for f in content.get("test_files") or []
        if isinstance(f, dict) and isinstance(f.get("path"), str) and f["path"]
    })


async def _edited_pre_run_tests(provider: Any, thread_id: str, base_sha: str, run_baseline: str | None) -> list[str]:
    """Test files this lap edited that were already committed when the run started
    (state["run_baseline_commit"]): earlier runs' completed-criterion tests and the repo's own,
    which the fixer may not touch (spec §6.2(3) "Scope under D2"; ruling 84). Checked after the
    turn rather than frozen in the snapshot: a brownfield repo's whole test list would overflow the
    exec command budget, while a lap's edits are few. Raises RuntimeError when git fails (the
    guard's own script runner, base64-sent like the guard's other scripts)."""
    if not (base_sha and run_baseline):
        return []
    out = await fixer_guard._sh(provider, thread_id, (  # noqa: SLF001 -- the guard's script runner
        "set -e\n"
        f'changed="$(git -c core.quotePath=false diff --name-only --diff-filter=M {shlex.quote(base_sha)} -- .)"\n'
        'printf "%s\\n" "$changed" | while IFS= read -r p; do\n'
        f'  if [ -n "$p" ] && git cat-file -e {shlex.quote(run_baseline)}:"$p" 2>/dev/null; then printf "%s\\n" "$p"; fi\n'
        "done\n"
    ))
    edited = {line.strip() for line in out.splitlines() if line.strip()}
    return sorted(p for p in edited if fixer_guard._is_test_file(p))  # noqa: SLF001 -- the guard's test-file rule


def _lap_resets(state: dict[str, Any]) -> dict[str, Any]:
    """A report lap starts its sub-loops fresh: r_report's build-fix cycles (spec §6.2(4)) and
    e2e's fix attempts (§6.2(5)); e2e's own budget inside a lap is AIDW_REPORT_GATE_E2E_FIX_LAPS.
    build_commands are emptied too: with none, rebuild_node replays the persisted toolchain commands
    as on lap 1; kept beside a cycle count of 0 they send it to a model discovery turn instead."""
    out: dict[str, Any] = {}
    rb = (state.get("rebuild") or {}).get(REPORT_REBUILD_KEY)
    if rb:
        rebuild = {key: dict(value) for key, value in (state.get("rebuild") or {}).items()}
        rebuild[REPORT_REBUILD_KEY] = {
            **rb, "fix_cycle_count": 0, "status": "not_started", "fix_outcome": "", "cannot_verify": False, "build_commands": [],
        }
        out["rebuild"] = rebuild
    if state.get("e2e"):
        out["e2e"] = {**state["e2e"], "attempt": 0}
    return out


async def _set_lap_aside(
    provider: Any, thread_id: str, base_sha: str, run_id: str, lap: int, why: str = "guardrail violation",
) -> str | None:
    """Reverts the whole lap: un-commits anything the fixer committed itself, then moves the work
    onto a side ref (git_ops.set_aside_since -- bookkeeping untouched, evidence kept)."""
    return await git_ops.set_aside_since(
        provider, thread_id, base_sha, f"refs/aidw/report-fix/{run_id}-{lap}", f"report fix lap {lap} set aside: {why}",
    )


def interrupted_fix_lap(state: dict[str, Any]) -> int | None:
    """The report fix lap this re-entry finds interrupted, else None. report_gate appends a lap's
    fingerprint as it routes to report_fix, and report_fix counts the lap only in its return, so a
    turn that never returned (Stop, an agent restart or redeploy) leaves the fingerprints one ahead
    of the laps. Lap 0 and the in-lap e2e re-run append none. Pure."""
    lap = len((state.get("report_gate") or {}).get("fingerprints") or [])
    return lap if report_lap_active(state) and lap > report_lap(state) else None


async def set_aside_interrupted_fix(provider: Any, thread_id: str, state: dict[str, Any]) -> dict[str, Any]:
    """The gate once an interrupted lap (interrupted_fix_lap) is set aside. No guardrail ran on its
    edits, so the whole lap goes like a violating one -- un-committed back to the commit the lap
    started at, moved onto the lap's side ref, report_fix's frozen set restored from that commit --
    before anything builds on, commits or measures that tree; the lap counts (spec §6.2(3): a lost
    turn spends its lap). Raises RuntimeError when the tree could not be cleaned: the run must stop
    rather than measure it."""
    lap = interrupted_fix_lap(state)
    if lap is None:
        raise ValueError("no report fix lap was interrupted")
    # report_gate records the lap's start commit; a gate from before that record falls back to the
    # measured sha (un-committing metrics_compute's bookkeeping commit, which the next measure redoes).
    base_sha = (state.get("report_gate") or {}).get("lap_start_sha") or (state.get("report_measurement") or {}).get("sha")
    if not base_sha:
        raise RuntimeError("the commit this report fix lap started at is unknown")
    commit = await _set_lap_aside(
        provider, thread_id, base_sha, state.get("run_id", "unknown"), lap, "interrupted before its guardrails ran",
    )
    # set_aside_uncommitted leaves .ai-dev-workflow/ alone, and there the fixer may have narrowed what
    # the next measurement replays and reads (coverage-commands.json, the manifest, the tech stack):
    # unstaged, then restored from the lap's start commit, as report_fix's guard would have.
    unstaged = await provider.exec_in_sandbox(thread_id, f"git reset -q -- {shlex.quote(WORKFLOW_DIR)}", runs_as="platform")
    if not unstaged.ok:
        raise RuntimeError(f"could not unstage the lap's {WORKFLOW_DIR} changes (exit {unstaged.returncode}): {unstaged.stderr or unstaged.stdout}")
    snap = await fixer_guard.snapshot(provider, thread_id, [*_approved_test_files(state), *_FROZEN_ROOTS], at=base_sha)
    restored = await fixer_guard.restore_frozen(provider, thread_id, snap, allow_append=_ALLOW_APPEND)
    logger.warning("report fix lap %d was interrupted before its guardrails ran; set aside (%s), restored: %s",
                   lap, commit or "nothing uncommitted", restored)
    return {**(state.get("report_gate") or {}), "laps": lap}


async def report_fix_node(state: dict[str, Any], run_config: RunnableConfig) -> dict[str, Any]:
    """One write-capable fix turn on the failing fixable items. No model self-verification: the
    re-measure is the verification. Deterministic guardrails run on the diff before anything is
    measured; a violation sets the whole lap aside, and the lap still counts."""
    thread_id = run_config["configurable"]["thread_id"]
    run_id = state.get("run_id", "unknown")
    gate = dict(state.get("report_gate") or {})
    lap = int(gate.get("laps") or 0) + 1
    gate["laps"] = lap  # counted up front: a lost turn, a timeout or a revert all spend the lap
    update: dict[str, Any] = {"report_gate": gate, **_lap_resets(state)}
    if sandbox_registry.get(thread_id) is None:
        return update  # r_report finds no sandbox and escalates (cannot_verify)
    provider = get_sandbox_provider()

    # The repository's sign-in policy (contract C10, R107): this fixer may edit any application code
    # on autopilot, so it gets the fixer segments like every other fixer -- and under preserve with no
    # admin auth-change acknowledgment the app's own sign-in files (access_policy.sign_in_evidence_files,
    # the list exit's tamper check compares, R133) are frozen with the tests and named in the prompt, so
    # a lap that edits one breaks a guardrail and is set aside. A backstop only: the verdict on a sign-in
    # change is criterion 0's, off the sandbox, against GitHub (config_inventory.sign_in_changes, R144).
    from .graph import design_segments, get_app_auth, policy_segments  # lazy: graph imports this module

    frozen = _approved_test_files(state)
    sign_in = access_policy.sign_in_evidence_files(get_app_auth(state))
    run_baseline = state.get("run_baseline_commit")
    base_sha = await git_ops.head_commit(provider, thread_id) or ""
    try:
        snap = await fixer_guard.snapshot(provider, thread_id, [*frozen, *_FROZEN_ROOTS, *sign_in])
    except RuntimeError as exc:
        # No snapshot means no guardrails: the turn does not run, and the lap still counts.
        logger.warning("report fix lap %d skipped: the fixer guard could not snapshot: %s", lap, exc)
        return update
    frozen_lines = _frozen_lines(frozen, run_baseline, sign_in)
    system, template = load_prompt_pair("report_fix")
    messages = [
        SystemMessage(content=system),
        *policy_segments(state, kind="fixer"),
        *design_segments(state),  # this lap edits app code too, and the design and responsive checks judge it
        # The brief stays last: the self-check's fake model reads messages[-1].
        # The whole brief is masked (defense in depth): a 6b item's e2e error is not masked at capture.
        HumanMessage(content=redaction.mask_known(render_prompt(
            template,
            items_json=fix_brief(results_from_gate(gate)),
            frozen_files="\n".join(frozen_lines) or "- (none)",
        ), redaction.secrets_for(thread_id))),
    ]
    # Fresh session per lap (lap_role): a resumed session answers "already addressed" (e2e_fix's lesson).
    model = get_chat_model_for_thread(
        thread_id, "report-fix", lap_role("fix", run_id, lap),
        provider=state["provider"], run_id=run_id,
        model_name=model_config.get_model_name("rebuild", "draft", state["provider"])
        or model_config.get_model_name("plan", "draft", state["provider"]),
        sandbox=sandbox_registry.get(thread_id), available_tools=_FIX_TOOLS, agent_mode="autopilot",
    )
    await _emit(state, run_config, "fix", f"report fix lap {lap} started", event_type=RunEventType.NODE_STARTED)
    response, lost = None, ""
    try:
        response = await call_with_infra_retry(lambda: model.ainvoke(messages), label="report-fix")
    except (TimeoutError, RuntimeError) as exc:
        lost = str(exc)
        logger.warning("report fix lap %d lost to a session failure, counting the lap: %s", lap, exc)

    violations = await _lap_violations(provider, thread_id, snap, base_sha, run_baseline)
    set_aside: str | None = None
    if violations:
        set_aside = await _set_violating_lap_aside(provider, thread_id, base_sha, run_id, lap, violations, update)
    await repo_files.append_ledger_entry(
        provider, thread_id, _fix_ledger_entry(lap, model._last_usage, lost, violations, set_aside),  # noqa: SLF001
    )
    output = str(response.content) if response is not None else f"(lost turn: {lost})"
    await _emit(
        state, run_config, "fix", f"report fix lap {lap} {'set aside' if violations else 'applied'}",
        {"lap": lap, "violations": violations}, token_usage=model._last_usage,  # noqa: SLF001
        io=encode_io_text(messages, output),
    )
    if "run_failure" not in update:
        try:
            await git_ops.commit_all(provider, thread_id, f"ai-dev-workflow: report fix lap {lap}")
        except RuntimeError:
            logger.warning("report fix lap %d: commit failed; metrics_compute commits before measuring", lap, exc_info=True)
    return update


def _fix_ledger_entry(lap: int, token_usage: Any, lost: str, violations: list[str], set_aside: str | None) -> dict[str, Any]:
    """The fix lap's ledger entry: its token usage, a lost turn, and any guardrail violations with what was
    set aside."""
    return {
        "stage": "report_fix", "node": "fix", "lap": lap, "token_usage": token_usage,
        **({"lost_turn": lost} if lost else {}),
        **({"guardrail_violations": violations, "set_aside": set_aside} if violations else {}),
    }


def _frozen_lines(frozen: list[str], run_baseline: str | None, sign_in: list[str]) -> list[str]:
    """The fix prompt's frozen-files list: the approved tests, every test committed before the run, and
    the sign-in files this repository keeps unchanged."""
    return [f"- {path}" for path in frozen] + (
        [f"- every test file already committed when this run started, at commit {run_baseline} "
         f"(`git ls-tree -r --name-only {run_baseline}` lists them); add new test files instead"]
        if run_baseline else []
    ) + ([f"- the sign-in files this repository keeps unchanged: {', '.join(sign_in)}"] if sign_in else [])


async def _lap_violations(provider: Any, thread_id: str, snap: Any, base_sha: str, run_baseline: str | None) -> list[str]:
    """The fix lap's guardrail violations: frozen files restored and checked, and pre-run tests it edited.
    A guard that itself failed is a violation too."""
    try:
        violations = await fixer_guard.restore_and_check(provider, thread_id, snap, base_sha=base_sha, allow_append=_ALLOW_APPEND)
        violations += [
            f"{path} was already committed when this run started: report_fix may not edit it"
            for path in await _edited_pre_run_tests(provider, thread_id, base_sha, run_baseline)
        ]
    except RuntimeError as exc:
        # The guard itself failed: nothing proves this lap's tree is clean, so the whole lap is set
        # aside like a violating one (fixer_guard: "count the lap as lost").
        violations = [f"the fixer guard could not check this lap: {exc}"]
    return violations


async def _set_violating_lap_aside(
    provider: Any, thread_id: str, base_sha: str, run_id: str, lap: int, violations: list[str], update: dict[str, Any],
) -> str | None:
    """Sets a lap that broke a guardrail aside and returns what was set aside; when that fails, records a
    terminal run failure in `update` and returns None."""
    logger.warning("report fix lap %d broke a guardrail -- setting the lap aside: %s", lap, violations)
    try:
        return await _set_lap_aside(provider, thread_id, base_sha, run_id, lap)
    except RuntimeError as exc:
        # The violating edits are still in the tree and the next commit would ship them: fail
        # closed with a terminal failure (criterion 0), never measure that tree as this run's.
        update["run_failure"] = await run_failure.record_run_failure_and_reset(
            thread_id, run_id,
            payload={"stage": "report_fix", "type": "guardrail_revert_failed",
                     "feedback": f"could not revert a report fix lap that broke a guardrail: {exc}"},
            detail_for_classification=str(exc), keep_sandbox=True,
        )
        return None


async def _same_code(provider: Any, thread_id: str, commit: str | None, sha: str) -> bool:
    """`commit` and `sha` hold the same code (bookkeeping excluded). Any git failure: False. Platform
    exec, replace objects ignored (R154), like _code_moved_since."""
    if not commit:
        return False
    if commit == sha:
        return True
    result = await provider.exec_in_sandbox(
        thread_id,
        f"GIT_NO_REPLACE_OBJECTS=1 git diff --quiet {shlex.quote(commit)} {shlex.quote(sha)} -- . {shlex.quote(':(exclude)' + WORKFLOW_DIR)}",
        runs_as="platform",
    )
    return result.ok


async def capture_baseline_snapshot(
    provider: Any, thread_id: str, state: dict[str, Any], *, coverage: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """state["baseline_snapshot"]: criterion 5's comparison point, measured by the platform once per
    run at repo_scan_baseline -- before any code-writing stage -- and never re-read from the
    agent-writable baseline file (spec §6.1 trust rule). Same Code Health computation the gate
    uses, so both sides of the comparison share one formula. Coverage only from a platform
    measurement stamped with the commit it ran on -- `coverage` (repo_scan_baseline's own, in memory)
    or else state["repo_scan"]["coverage"] -- and only when that commit holds the same code as the
    snapshot's; otherwise no coverage pair: never two points in time. None when already captured
    this run (intake carries the snapshot to the next run until one is merge-ready) -- unless its
    Code Health is still owed (_code_health_owed): then it is measured again at the snapshot's own
    commit, a clean extraction of it, so a later failing tree still never becomes the baseline."""
    run_id = state.get("run_id", "unknown")
    prior = state.get("baseline_snapshot") or {}
    if prior.get("run_id") == run_id:
        if not _code_health_owed(prior):
            return None
        health = await _baseline_code_health(provider, thread_id, prior["sha"])
        return None if health is None else {**prior, **health}
    snapshot: dict[str, Any] = {
        "run_id": run_id, "sha": None, "greenfield": tech_stack_signals.is_greenfield_repo(state),
        "code_health_score": None, "code_health_status": None, "code_health_rows": {}, "finding_keys": [],
        "coverage": {"line_rate": None, "branch_rate": None},
    }
    if snapshot["greenfield"]:
        return snapshot  # nothing to regress from (criterion 5 is not applicable)
    sha = await git_ops.head_commit(provider, thread_id)
    if not sha:
        return snapshot
    measured = coverage if coverage is not None else (state.get("repo_scan") or {}).get("coverage") or {}
    if await _same_code(provider, thread_id, measured.get("commit"), sha):
        snapshot["coverage"] = {"line_rate": measured.get("line_rate"), "branch_rate": measured.get("branch_rate")}
    return {**snapshot, "sha": sha, **(await _baseline_code_health(provider, thread_id, sha) or {})}


def _code_health_owed(snapshot: dict[str, Any]) -> bool:
    """A brownfield snapshot of a known commit with no Code Health score (the scan failed or was
    degraded): one bad scan must not leave criterion 5 "not measured" on every later run the
    snapshot carries to. A baseline with nothing to score (not applicable) is a result. Also one with
    no `bypass_counts` dict (its platform pass was degraded, or it predates Phase 2): without it every
    pre-existing no_auth_bypass finding would gate as new at exit (A12, R3-12). Pure."""
    if snapshot.get("greenfield") is not False or not snapshot.get("sha"):
        return False
    return not isinstance(snapshot.get("bypass_counts"), dict) or (
        not isinstance(snapshot.get("code_health_score"), (int, float))
        and snapshot.get("code_health_status") != exit_criteria.NOT_APPLICABLE
    )


async def _baseline_code_health(provider: Any, thread_id: str, sha: str) -> dict[str, Any] | None:
    """The snapshot's Code Health fields for `sha` -- the same computation the gate uses -- or None
    when the scan failed (the snapshot then reads "not measured", never "no regression").

    `bypass_counts` (A12): the no_auth_bypass gating findings per finding_key (one per line, test
    files already out) -- exit criterion 1 exempts a key seen no more often than this. Absent when
    the platform pass was degraded (R3-12): it reported nothing, and {} would read as "captured".
    The score and rows weigh every bypass finding at report-only weight (A49): at its own commit each
    is inherited, so both sides of criterion 5 weigh them alike. `finding_keys` is as measured."""
    row = await session_store.get_session(thread_id) or {}
    try:
        section = await code_health.compute_code_health(
            provider, thread_id, owner=row.get("owner") or "", repo=row.get("repo") or "", sha=sha,
        )
    except Exception:  # noqa: BLE001 -- an unmeasured baseline reads "not measured", never "no regression"
        logger.warning("baseline snapshot: Code Health failed for thread_id=%s", thread_id, exc_info=True)
        return None
    return _baseline_health_fields(section)


def _baseline_health_fields(section: dict[str, Any]) -> dict[str, Any]:
    """The snapshot's Code Health fields from a computed section: score, status and rows weighing every
    bypass finding at report-only weight, the finding keys, and the bypass counts unless degraded."""
    bypass_keys =[f["finding_key"] for f in section.get("gating_findings") or [] if is_bypass_rule(f.get("rule_id"))]
    category = code_health.report_only_bypass(section, frozenset(bypass_keys)).get("category") or {}
    return {
        "code_health_score": category.get("score"),
        "code_health_status": category.get("status"),
        "code_health_rows": {r.get("key"): r.get("score") for r in category.get("rows") or []},
        "finding_keys": sorted({f["finding_key"] for f in section.get("findings") or [] if f.get("finding_key")}),
        **({} if "semgrep-platform" in (section.get("degraded") or []) else {"bypass_counts": dict(Counter(bypass_keys))}),
    }


def _demo() -> None:
    """`cd agent && uv run python -m src.report_gate_nodes`."""
    CI: Any
    CR: Any
    ExecResult: Any
    ExitStack: Any
    Path: Any
    SimpleNamespace: Any
    _Provider: Any
    _append: Any
    _emit_live: Any
    _fix: Any
    _gate: Any
    _health: Any
    _health_fails: Any
    _snap: Any
    again: Any
    asyncio: Any
    base_state: Any
    brown: Any
    calls: Any
    carried: Any
    edited: Any
    failed: Any
    failing: Any
    fix_calls: Any
    fix_state: Any
    fresh: Any
    gate: Any
    green: Any
    kw: Any
    measured: Any
    met: Any
    moved: Any
    out: Any
    patch: Any
    preserve_auth: Any
    quiet: Any
    resumed: Any
    retried: Any
    scans: Any
    shutil: Any
    stuck: Any
    subprocess: Any
    sys: Any
    tempfile: Any
    warned: Any
    def _s01_decide_the_routing_table_spe() -> None:
        """Cases: decide's routing table (fix, exit, YOLO, lap caps, repeated fingerprints) and the gate node's
        verdict, events and judged copy."""
        nonlocal CI, CR, ExecResult, ExitStack, Path, SimpleNamespace, _Provider, _append, _emit_live, _gate, asyncio, base_state, calls, carried, failing, fresh, gate, measured, met, out, patch, shutil, stuck, subprocess, sys, tempfile
        import asyncio
        import shutil
        import subprocess
        import sys
        import tempfile
        from contextlib import ExitStack
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch

        from .sandbox.provider import ExecResult

        CR, CI = exit_criteria.CriterionResult, exit_criteria.CriterionItem
        now = datetime(2026, 10, 8, 12, 0, tzinfo=timezone.utc)

        def fresh(**over: Any) -> dict[str, Any]:
            """A fresh gate for run r1 with the given overrides."""
            return {**_fresh_gate("r1", now), **over}

        met = [CR("0", "x", "met", "", ()), CR("1", "x", "not_applicable", "", ())]
        finding = CI("semgrep finding in app.py", True, {"finding_key": "k1", "path": "app.py"})
        failing = [CR("0", "x", "met", "", ()), CR("1", "Findings", "not_met", "1 open", (finding,))]

        # --- decide: the routing table (spec §11 "Gate and graph") ---
        assert decide(fresh(), met, yolo=False, now=now)[0] == EXIT_NODE
        assert decide(fresh(), failing, yolo=False, now=now) == (FIX_NODE, "report fix lap 1")
        assert decide(fresh(), failing, yolo=True, now=now)[0] == EXIT_NODE, "YOLO: verdict only, no laps"
        terminal = [CR("0", "x", "not_met", "rebuild_cap_exceeded", ()), *failing[1:]]
        assert "criterion 0" in decide(fresh(), terminal, yolo=False, now=now)[1], "a terminal failure is no fix lap's job"
        unmeasured = [*failing, CR("3", "Coverage", "not_measured", "", ())]
        assert decide(fresh(), unmeasured, yolo=False, now=now)[0] == EXIT_NODE, "not measured blocks merge-ready already"
        scanners = [*failing, CR("2", "Scanners", "not_met", "gitleaks failed", ())]
        assert decide(fresh(), scanners, yolo=False, now=now)[0] == EXIT_NODE
        unfixable = [CR("1", "x", "not_met", "", (CI("no fixed version", False, {}),))]
        assert decide(fresh(), unfixable, yolo=False, now=now)[0] == EXIT_NODE
        with patch.object(config, "AIDW_REPORT_GATE_MAX_FIX_LAPS", 2):
            assert decide(fresh(laps=1), failing, yolo=False, now=now)[0] == FIX_NODE
            assert "cap" in decide(fresh(laps=2), failing, yolo=False, now=now)[1]
        with patch.object(config, "AIDW_REPORT_GATE_MAX_MINUTES", 60):
            late = now + timedelta(minutes=61)
            assert "time budget" in decide(fresh(laps=1), failing, yolo=False, now=late)[1]
        stuck = fresh(laps=1, fingerprints=[exit_criteria.fingerprint(failing)])
        assert "changed none" in decide(stuck, failing, yolo=False, now=now)[1], "no progress stops the laps"
        progressed = fresh(laps=1, fingerprints=["an-earlier-set"])
        assert decide(progressed, failing, yolo=False, now=now)[0] == FIX_NODE

        # --- lap state is scoped to run_id: a resume keeps it, a new run does not inherit it ---
        kept = {"run_id": "r1", "report_gate": fresh(laps=2, active=True)}
        assert report_lap(kept) == 2 and report_lap_active(kept)
        assert report_lap({**kept, "run_id": "r2"}) == 0 and not report_lap_active({**kept, "run_id": "r2"})
        assert _gate_for_run(kept, now)["laps"] == 2 and _gate_for_run({**kept, "run_id": "r2"}, now)["laps"] == 0
        assert route_after_report_gate({"run_id": "r1", "report_gate": fresh(next=FIX_NODE)}) == FIX_NODE
        assert route_after_report_gate({"run_id": "r2", "report_gate": fresh(next=FIX_NODE)}) == EXIT_NODE
        # A user-initiated pass (reset-e2e, targeted fix -- graph._report_gate_update) carries the lap
        # budget without started_at: the time budget bounds one continuous loop, so the pass stamps a
        # fresh one -- never read as spent, never a KeyError that fails the gate closed. A resume's
        # own stamp is kept.
        hours_later = now + timedelta(hours=5)
        carried = {"run_id": "r1", "report_gate": {"run_id": "r1", "laps": 1, "fingerprints": ["an-earlier-set"]}}
        restarted = _gate_for_run(carried, hours_later)
        assert restarted == {**carried["report_gate"], "started_at": hours_later.isoformat(timespec="seconds")}, restarted
        with patch.object(config, "AIDW_REPORT_GATE_MAX_MINUTES", 60):
            assert decide(restarted, failing, yolo=False, now=hours_later) == (FIX_NODE, "report fix lap 2")
        assert _gate_for_run(kept, hours_later)["started_at"] == fresh()["started_at"], "a resume keeps its stamp"

        # --- the verdict and the headless exit code (spec §6.2(9)) ---
        assert merge_ready_of({"run_id": "r1", "report_gate": fresh(merge_ready=True)})
        assert not merge_ready_of({"run_id": "r2", "report_gate": fresh(merge_ready=True)}), "another run's verdict"
        assert not merge_ready_of({"run_id": "r1"})
        assert headless_exit_code(finished=True, merge_ready=True) == 0
        assert headless_exit_code(finished=True, merge_ready=False) == EXIT_CODE_NOT_MERGE_READY == 4
        assert headless_exit_code(finished=False, merge_ready=False) == 1
        # R105: one owner for every headless exit code. A run held for a person -- a gate or a
        # run_failure only a repository admin (or someone with write access) can settle -- exits 3, and
        # 3 wins over whatever else the outcome says.
        assert headless_exit_code(finished=False, merge_ready=False, held=True) == EXIT_CODE_NEEDS_PERSON == 3
        assert headless_exit_code(finished=True, merge_ready=True, held=True) == EXIT_CODE_NEEDS_PERSON, "3 takes precedence"
        assert headless_exit_code(finished=True, merge_ready=False, held=False) == EXIT_CODE_NOT_MERGE_READY

        # --- checkpointed results round-trip ---
        as_dicts = {"results": [exit_criteria.result_to_dict(r) for r in failing]}
        assert results_from_gate(json.loads(json.dumps(as_dicts))) == failing

        # --- the fixer's brief: uncapped tail cut by the rebuild settings, never display caps ---
        rlo = chr(0x202E)  # a bidi override: written as chr() so the source stays ASCII (ruff PLE2502)
        many = [CR("1", "Findings", "not_met", "", tuple(CI(f"finding{rlo} {n} " + "x" * 300, True, {"n": n}) for n in range(3)))]
        with patch.object(config, "REBUILD_GATING_FINDINGS_MAX", 2), patch.object(config, "REBUILD_FINDING_MESSAGE_CHARS", 40):
            brief = json.loads(fix_brief(many))
        assert brief["more"] == 1 and [i["ref"]["n"] for i in brief["items"]] == [0, 1], brief
        assert all(len(i["item"]) <= 40 and rlo not in i["item"] and i["criterion"] == "1" for i in brief["items"]), brief
        def _s01_decide_the_routing_table_spe_rest() -> None:
            """Checks how a fix-brief item's failure output is emitted, cleaned and clipped by its own setting."""
            nonlocal _Provider, _append, _emit_live, _gate, base_state, calls, gate, measured, out
            assert all(i["detail"] == "" for i in brief["items"]), "an item without failure output carries an empty detail"
            # An item's failure output (exit_criteria.CriterionItem.detail) is emitted, cleaned and clipped by its
            # own setting; the item text keeps its own clip.
            output = [CR("6a", "Tests", "not_met", "", (CI("T.saves " + "t" * 300, True, {"test": "T.saves"},
                                                          f"Expected{rlo} 1 " + "y" * 3000 + " but was 0"),))]
            with patch.object(config, "REBUILD_FINDING_MESSAGE_CHARS", 40), patch.object(config, "REPORT_FIX_DETAIL_CHARS", 1600):
                shown = json.loads(fix_brief(output))["items"][0]
            assert shown["detail"].startswith("Expected 1 yyy") and len(shown["detail"]) == 1600 and rlo not in shown["detail"], shown
            assert len(shown["item"]) <= 40 and shown["ref"] == {"test": "T.saves"}, shown
            # Clipped in the middle: the tail (often the actual value) survives beside the head.
            with patch.object(config, "REPORT_FIX_DETAIL_CHARS", 50):
                tight = json.loads(fix_brief(output))["items"][0]["detail"]
            assert len(tight) == 50 and tight.startswith("Expected 1 ") and tight.endswith(" but was 0"), tight
            # Criterion 13: each blocking ZAP alert's page reaches the fixer with its rule, method and path, and
            # its masked fix text (risk, CWE, solution, the instance) as the detail.
            zap = {"status": "complete", "boot": "production", "alerts": [
                {"rule_id": "10038", "name": "CSP Header Not Set", "risk": "Medium", "confidence": "High", "cwe": "CWE-693",
                 "solution": "Set the header.", "instances": [
                     {"method": "GET", "url": "http://127.0.0.1:3100/notes", "path": "/notes", "param": "", "attack": "", "evidence": "<redacted>"}]}]}
            dast = json.loads(fix_brief([exit_criteria.dast_criterion({"status": "passed"}, zap)]))["items"]
            assert [(i["criterion"], i["item"], i["ref"]) for i in dast] == [
                ("13", "ZAP: CSP Header Not Set GET /notes", {"rule": "10038", "method": "GET", "path": "/notes"})], dast
            assert "Solution: Set the header." in dast[0]["detail"] and "evidence: <redacted>" in dast[0]["detail"], dast

            # --- report_gate_node with every collaborator faked ---
            calls = {"events": [], "diff": [], "runs_as": []}

            class _Provider:
                """Stand-in sandbox provider whose git diff reports the given moved paths, recording each command
            and who ran it."""
                def __init__(self, moved: str = "") -> None:
                    """Holds the paths the measured-commit diff reports."""
                    self.moved = moved

                async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> ExecResult:
                    """Records the command and its runs_as and answers the moved paths."""
                    calls["diff"].append(command)
                    calls["runs_as"].append(_kw.get("runs_as"))
                    return ExecResult(0, self.moved, "")

            async def _append(event: Any) -> Any:
                """Stub for run_event_store.append_event: records and returns the event."""
                calls["events"].append(event)
                return event

            async def _emit_live(_event: Any, _config: Any) -> None:
                """Stub for run_event_stream.emit_live: does nothing."""
                return None

            async def _gather(state: dict[str, Any], *, slots: Any, thread_id: str) -> dict[str, Any]:
                """Stub for gathering the report inputs: checks the gate judges afresh from this pass's results."""
                assert slots is None and thread_id == "t1" and state["report_gate"]["results"], "the report is built from this lap's results"
                assert "judged" not in state["report_gate"], "the gate judges afresh: an earlier pass's judged copy never feeds its report"
                return {}

            def _gate(state: dict[str, Any], results: Any, *, provider: Any = None, report_error: bool = False) -> dict[str, Any]:
                """Runs report_gate_node on `state` with the exit criteria answering `results`, the report build
            failing when asked; returns its update."""
                def _build(_inputs: Any, *, scope: str) -> dict[str, Any]:
                    """Stub for building the report: fails when asked, otherwise a minimal full report."""
                    if report_error:
                        raise ValueError("template exploded")
                    assert scope == "full"
                    return {"scores": [{"key": "code_health", "score": 91}, {"key": "app_health", "score": 84}, {"key": "framework", "score": 100}]}

                with ExitStack() as stack:
                    stack.enter_context(patch.object(sandbox_registry, "get", lambda _t: object()))
                    stack.enter_context(patch.object(sys.modules[__name__], "get_sandbox_provider", lambda: provider or _Provider()))
                    stack.enter_context(patch.object(run_event_store, "append_event", _append))
                    stack.enter_context(patch.object(run_event_stream, "emit_live", _emit_live))
                    stack.enter_context(patch.object(exit_criteria, "evaluate", lambda _inputs: results))
                    stack.enter_context(patch.object(exit_criteria, "criteria_inputs_from_state", lambda _s, _m: SimpleNamespace()))
                    stack.enter_context(patch.object(report_inputs, "gather_report_inputs", _gather))
                    stack.enter_context(patch.object(metrics_report, "build_report", _build))
                    stack.enter_context(patch.object(git_ops, "head_commit", _lap_head))
                    return asyncio.run(report_gate_node(state, {"configurable": {"thread_id": "t1"}}))

            async def _lap_head(_p: Any, _t: str) -> str:
                """Stub for the head commit at the start of a fix lap."""
                return "lapstart0"

            measured = {"run_id": "r1", "sha": "abc123", "lap": 0}
            base_state = {"run_id": "r1", "code_gen_mode": "draft_verify", "report_measurement": measured}
            out = _gate(base_state, met)
            gate = out["report_gate"]
            assert gate["merge_ready"] is True and gate["next"] == EXIT_NODE and gate["active"] is False, gate
        _s01_decide_the_routing_table_spe_rest()
    _s01_decide_the_routing_table_spe()
    def _s02_r154_the_measured_commit_che() -> None:
        """Cases: the judged copy records the measured sha and lap, and code that moved after the measurement
        sends the run back to measure once, then fails."""
        nonlocal gate, kw, moved, out, resumed
        assert [s["key"] for s in gate["scores"]] == ["code_health", "app_health", "framework"] and set(out) == {"report_gate"}
        assert (gate["judged"]["sha"], gate["judged"]["lap"]) == ("abc123", 0), gate
        assert "':(exclude).ai-dev-workflow'" in calls["diff"][-1] and "abc123" in calls["diff"][-1]
        # R154: the measured-commit check runs as the platform, replace objects ignored.
        assert calls["runs_as"][-1] == "platform" and calls["diff"][-1].startswith("GIT_NO_REPLACE_OBJECTS=1 git diff "), calls["diff"][-1]
        assert calls["events"][-1].stage == REPORT_REBUILD_KEY and calls["events"][-1].node == "gate"

        out = _gate(base_state, failing)
        gate = out["report_gate"]
        assert gate["next"] == FIX_NODE and gate["active"] is True and gate["fingerprints"] == [exit_criteria.fingerprint(failing)], gate
        assert gate["lap_start_sha"] == "lapstart0", "recorded with the lap: a turn killed mid-way is set aside back to it"
        assert route_after_report_gate({**base_state, "report_gate": gate}) == FIX_NODE

        # The lap counter survives a resume: same run_id, laps at the cap -> no further lap.
        with patch.object(config, "AIDW_REPORT_GATE_MAX_FIX_LAPS", 2):
            resumed = _gate({**base_state, "report_gate": {**gate, "laps": 2, "fingerprints": ["older"]}}, failing)
        assert resumed["report_gate"]["next"] == EXIT_NODE and resumed["report_gate"]["laps"] == 2, resumed

        def _s02_r154_the_measured_commit_che_rest() -> None:
            """Fail closed: the report cannot be built, the measurement is another run's, or the sandbox died."""
            nonlocal kw, moved
            # Fail closed: the report cannot be built, the measurement is another run's, or the sandbox died.
            scored = {**base_state, "report_gate": {**gate, "scores": [{"key": "code_health", "score": 91}]}}
            for broken_state, kw in (
                (scored, {"report_error": True}),
                ({**scored, "report_measurement": {**measured, "run_id": "r0"}}, {}),
                ({**scored, "report_measurement": {"run_id": "r1", "sandbox_lost": True}}, {}),
                # Auth Phase 3a, R9: a void measurement (its retry spent) is never judged.
                ({**scored, "report_measurement": {**measured, "voided": "the tree changed during the measurement of abc123: x.ts"}}, {}),
            ):
                closed = _gate(broken_state, met, **kw)["report_gate"]
                assert closed["merge_ready"] is False and closed["next"] == EXIT_NODE and not closed["active"], closed
                zero = next(r for r in closed["results"] if r["id"] == "0")
                assert zero["status"] == "not_met" and zero["detail"].startswith("report could not be built"), closed["results"]
                assert zero["detail"].count("report could not be built") == 1, zero
                assert closed.get("scores") == [] and "judged" not in closed, closed

            # Spec §11 "fix, then a re-measure that flips criterion 3": lap 0 fails coverage -> report_fix;
            # report_fix spends lap 1; the new measurement meets criterion 3 -> merge-ready, exit.
            gap = CI("apps/web/a.ts", True, {"path": "apps/web/a.ts"})
            with patch.object(config, "AIDW_REPORT_GATE_MAX_FIX_LAPS", 2):
                lap0 = _gate(base_state, [CR("0", "x", "met", "", ()), CR("3", "Coverage", "not_met", "", (gap,))])["report_gate"]
                assert lap0["next"] == FIX_NODE and lap0["laps"] == 0, lap0
                lap1_state = {**base_state, "report_measurement": {**measured, "sha": "def456", "lap": 1},
                              "report_gate": {**lap0, "laps": 1}}
                lap1 = _gate(lap1_state, [CR("0", "x", "met", "", ()), CR("3", "Coverage", "met", "", ())])["report_gate"]
            assert lap1["merge_ready"] is True and lap1["next"] == EXIT_NODE and lap1["laps"] == 1 and not lap1["active"], lap1

            # The measured commit moved: re-measure once per lap, then fail closed.
            moved = _gate(base_state, met, provider=_Provider("apps/web/page.tsx\n"))["report_gate"]
        _s02_r154_the_measured_commit_che_rest()
    _s02_r154_the_measured_commit_che()
    def _s03_e2e_measured_an_older_tree_l() -> None:
        """Cases: stale e2e is re-run on the measured commit, and the report-fix node's turn: its brief, the
        guard snapshot and check, the set-aside of a lap's work and its commit."""
        nonlocal _fix, again, edited, fix_calls, fix_state, preserve_auth, stuck
        assert moved["next"] == MEASURE_NODE and moved["remeasured_lap"] == 0 and "results" in moved, moved
        again = _gate({**base_state, "report_gate": moved}, met, provider=_Provider("apps/web/page.tsx\n"))["report_gate"]
        assert again["next"] == EXIT_NODE and again["merge_ready"] is False, again

        # e2e measured an older tree (lap 0: the compliance audit's fix pass ran after it): e2e runs
        # again once per lap, as a lap in flight with its fix budget restarted; then the gate judges.
        stale = {**base_state, "e2e": {"status": "passed", "attempt": 3}, "report_measurement": {**measured, "e2e_current": False}}
        rerun = _gate(stale, met)
        assert rerun["report_gate"]["next"] == E2E_NODE and rerun["report_gate"]["active"] and rerun["e2e"]["attempt"] == 0, rerun
        assert route_after_report_gate({**stale, "report_gate": rerun["report_gate"]}) == E2E_NODE
        judged = _gate({**stale, "report_gate": rerun["report_gate"]}, met)["report_gate"]
        assert judged["next"] == EXIT_NODE and not judged["active"], "once per lap, then judged (6b/7/8 not measured)"
        assert _gate({**stale, "run_failure": {"stage": "e2e"}}, met)["report_gate"]["next"] == EXIT_NODE, "no re-run after a failure"

        # --- report_fix_node: the lap counts whatever happens; guardrails set a violating lap aside ---
        fix_calls = {"ledger": [], "aside": [], "commit": [], "snap": [], "prompt": [], "segments": []}

        class _Model:
            """Stand-in chat model for the fix turn: records the prompt and the context segments, failing when
            asked."""
            _last_usage = {"input_tokens": 10, "output_tokens": 5}

            def __init__(self, fail: bool) -> None:
                """Sets whether the turn fails."""
                self.fail = fail

            async def ainvoke(self, messages: Any) -> Any:
                """Records the brief and the segments between the system prompt and the brief; raises or
                answers."""
                fix_calls["prompt"].append(messages[-1].content)
                fix_calls["segments"].append([str(m.content) for m in messages[1:-1]])  # between system prompt and brief
                if self.fail:
                    raise TimeoutError("session silent for 300s")
                return SimpleNamespace(content="fixed")

        def _fix(
            state: dict[str, Any], *, fail: bool, violations: list[str] | None, snap_error: bool = False, provider: Any = None,
            head_after: str = "base0",
        ) -> dict[str, Any]:
            """Runs report_fix_node on `state` with its git, guard and ledger collaborators stubbed; returns its
            update."""
            heads = iter(("base0",))  # HEAD before the turn; afterwards head_after (the fixer may commit)
            async def _snapshot(_p: Any, _t: str, globs: list[str]) -> dict[str, Any]:
                """Stub for the guard snapshot: records the globs, or fails when asked."""
                if snap_error:
                    raise RuntimeError("guard snapshot script failed")
                fix_calls["snap"].append(globs)
                return {"globs": globs}

            async def _check(_p: Any, _t: str, snap: Any, *, base_sha: str, allow_append: frozenset[str]) -> list[str]:
                """Stub for the guard check: the given violations, or a script failure when None."""
                assert base_sha == "base0" and snap["globs"] and allow_append == {repo_files.HOOK_FAIL_OPENS_PATH}
                if violations is None:
                    raise RuntimeError("guard check script failed")
                return violations

            async def _ledger(_p: Any, _t: str, entry: dict[str, Any]) -> None:
                """Stub for the fix-lap ledger append: records the entry."""
                fix_calls["ledger"].append(entry)

            async def _aside(_p: Any, _t: str, ref: str, _msg: str) -> str:
                """Stub for set_aside_uncommitted: records the ref and returns a side commit."""
                fix_calls["aside"].append(ref)
                return "side1"

            async def _commit(_p: Any, _t: str, msg: str) -> None:
                """Stub for commit_all: records the message."""
                fix_calls["commit"].append(msg)

            async def _head(_p: Any, _t: str) -> str:
                """Stub for head_commit: the commit before the turn, then `head_after`."""
                return next(heads, head_after)

            async def _record(_t: str, _r: Any, *, payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                """Stub for recording a run failure: returns the payload."""
                return payload

            async def _once(fn: Any, *, label: str) -> Any:
                """Stub for the infra retry: one call, no backoff."""
                return await fn()  # no infra-retry backoff in a self-check

            with ExitStack() as stack:
                stack.enter_context(patch.object(sandbox_registry, "get", lambda _t: object()))
                stack.enter_context(patch.object(sys.modules[__name__], "get_sandbox_provider", lambda: provider or _Provider()))
                stack.enter_context(patch.object(sys.modules[__name__], "get_chat_model_for_thread", lambda *_a, **_k: _Model(fail)))
                stack.enter_context(patch.object(sys.modules[__name__], "call_with_infra_retry", _once))
                stack.enter_context(patch.object(run_event_store, "append_event", _append))
                stack.enter_context(patch.object(run_event_stream, "emit_live", _emit_live))
                stack.enter_context(patch.object(fixer_guard, "snapshot", _snapshot))
                stack.enter_context(patch.object(fixer_guard, "restore_and_check", _check))
                stack.enter_context(patch.object(repo_files, "append_ledger_entry", _ledger))
                stack.enter_context(patch.object(git_ops, "set_aside_uncommitted", _aside))
                stack.enter_context(patch.object(git_ops, "commit_all", _commit))
                stack.enter_context(patch.object(git_ops, "head_commit", _head))
                stack.enter_context(patch.object(run_failure, "record_run_failure_and_reset", _record))
                return asyncio.run(report_fix_node(state, {"configurable": {"thread_id": "t1"}}))

        fix_state = {
            "run_id": "r1", "provider": "claude",
            "report_gate": {**gate, "laps": 0},
            "rebuild": {REPORT_REBUILD_KEY: {"fix_cycle_count": 2, "status": "clean", "build_commands": [{"cwd": ".", "command": "make"}]}},
            "e2e": {"attempt": 5, "status": "passed"},
            "stages": {"ac-to-tests": {"approved_content": {"test_files": [{"path": "tests/a.spec.ts"}]}}},
        }
        lost = _fix(fix_state, fail=True, violations=[])
        assert lost["report_gate"]["laps"] == 1, "a timed-out turn still spends the lap"
        assert fix_calls["ledger"][-1]["lap"] == 1 and "300s" in fix_calls["ledger"][-1]["lost_turn"], fix_calls["ledger"]
        # build_commands emptied: lap N replays the persisted toolchain like lap 1, no discovery turn.
        assert lost["rebuild"][REPORT_REBUILD_KEY]["fix_cycle_count"] == 0 and lost["rebuild"][REPORT_REBUILD_KEY]["build_commands"] == [], lost
        assert lost["e2e"]["attempt"] == 0 and fix_calls["commit"] == ["ai-dev-workflow: report fix lap 1"]
        assert fix_calls["snap"][-1] == ["tests/a.spec.ts", ".ai-dev-workflow/**", ".gitignore", "appscan.json", ".github/workflows/**"], fix_calls["snap"]
        assert "semgrep finding in app.py" in fix_calls["prompt"][-1] and "tests/a.spec.ts" in fix_calls["prompt"][-1]
        def _s03_e2e_measured_an_older_tree_l_rest() -> None:
            """Checks the report-fix prompt describes `detail`, and that a guardrail violation sets the lap aside."""
            nonlocal edited, preserve_auth, stuck
            assert ("`detail` holds the failure output from the platform's own runs, with secrets masked; use it to find the cause, "
                    "and never change a test only to make it pass.") in fix_calls["prompt"][-1], "the prompt says what detail is"
            bad = _fix({**fix_state, "report_gate": lost["report_gate"]}, fail=False, violations=["added `# pragma: no cover` in app.py"])
            assert bad["report_gate"]["laps"] == 2 and fix_calls["aside"] == ["refs/aidw/report-fix/r1-2"], fix_calls["aside"]
            assert fix_calls["ledger"][-1]["guardrail_violations"] and fix_calls["ledger"][-1]["set_aside"] == "side1"
            assert "run_failure" not in bad
            # The guard itself failing: an unchecked lap is set aside whole; with no snapshot the turn never runs.
            unchecked = _fix({**fix_state, "report_gate": bad["report_gate"]}, fail=False, violations=None)
            assert unchecked["report_gate"]["laps"] == 3 and fix_calls["aside"][-1] == "refs/aidw/report-fix/r1-3", fix_calls["aside"]
            prompts_before = len(fix_calls["prompt"])
            skipped = _fix({**fix_state, "report_gate": unchecked["report_gate"]}, fail=False, violations=[], snap_error=True)
            assert skipped["report_gate"]["laps"] == 4 and len(fix_calls["prompt"]) == prompts_before, "no snapshot, no turn"
            # A test committed before this run started (an earlier run's completed criterion) is not the
            # fixer's to edit (spec §6.2(3) "Scope under D2", ruling 84): the lap is set aside.
            pre_run = _fix(
                {**fix_state, "run_baseline_commit": "start0", "report_gate": skipped["report_gate"]},
                fail=False, violations=[], provider=_Provider("tests/old.spec.ts\napps/web/page.tsx\n"),
            )
            assert pre_run["report_gate"]["laps"] == 5 and fix_calls["aside"][-1] == "refs/aidw/report-fix/r1-5", fix_calls["aside"]
            assert fix_calls["ledger"][-1]["guardrail_violations"] == [
                "tests/old.spec.ts was already committed when this run started: report_fix may not edit it"
            ], fix_calls["ledger"][-1]
            assert "at commit start0" in fix_calls["prompt"][-1], "the prompt names the pre-run tests as frozen"
            # The prompt's "reverts the whole turn" list claims only what the guard above enforces: the
            # Playwright pin is a plain do-not-touch instruction (e2e_gate_check heals it), never a revert.
            reverts = fix_calls["prompt"][-1].split("it reverts the whole turn")
            assert len(reverts) == 2 and "@playwright/test" in reverts[0] and "@playwright/test" not in reverts[1], reverts
            # The fixer committed its violating edits itself and un-committing them fails: never measure
            # that tree as this run's -- a terminal failure (criterion 0), nothing set aside, no commit.

            class _ResetFails(_Provider):
                """Stand-in provider whose git reset fails."""
                async def exec_in_sandbox(self, thread_id: str, command: str, **kw: Any) -> ExecResult:
                    """Fails git reset; answers everything else as the base provider does."""
                    if command.startswith("git reset"):
                        return ExecResult(1, "", "fatal: could not reset")
                    return await super().exec_in_sandbox(thread_id, command, **kw)

            asides, commits = len(fix_calls["aside"]), len(fix_calls["commit"])
            stuck = _fix(
                {**fix_state, "report_gate": pre_run["report_gate"]}, fail=False, violations=["added `nosem` in app.py"],
                provider=_ResetFails(), head_after="fixer1",
            )
            assert stuck["run_failure"]["type"] == "guardrail_revert_failed" and stuck["report_gate"]["laps"] == 6, stuck
            assert len(fix_calls["aside"]) == asides and len(fix_calls["commit"]) == commits, (fix_calls["aside"], fix_calls["commit"])
            # R107: report_fix is a fixer like the others. The repository's sign-in policy (contract C10) sits
            # between its system prompt and its brief, which stays last; under preserve with no admin
            # auth-change acknowledgment the app's own sign-in files are frozen with the tests and named in the
            # prompt, and an edit to one (a guardrail violation) sets the lap aside.
            evidence = [{"file": "middleware.ts", "signature": "clerkMiddleware"}]
            enforce_auth = {"posture": "enforce", "auth_mode": "required", "anonymous_routes": [], "roles": []}
            preserve_auth = {"posture": "preserve", "auth_mode": "required", "anonymous_routes": [], "roles": [], "policy_version": "1",
                             "detected": {"status": "detected", "kind": "custom", "tenancy": None, "evidence": evidence}}
            enforced = _fix({**fix_state, "app_auth": enforce_auth, "report_gate": stuck["report_gate"]}, fail=False, violations=[])
            segments = fix_calls["segments"][-1]
            assert segments and segments[0].startswith("ENTERPRISE AUTHENTICATION REQUIREMENT"), segments
            assert segments[-2].startswith("AUTHORIZATION GUARDRAILS FOR FIXES"), segments
            assert segments[-1].startswith("APP CONFIGURATION"), "a fixer gets the repo's config names last (graph.policy_segments)"
            assert fix_calls["snap"][-1] == ["tests/a.spec.ts", ".ai-dev-workflow/**", ".gitignore", "appscan.json", ".github/workflows/**"], "enforce freezes no sign-in file"
            edited = _fix({**fix_state, "app_auth": preserve_auth, "report_gate": enforced["report_gate"]},
                          fail=False, violations=["middleware.ts is frozen for this fix (edited) -- restored"])
            assert fix_calls["segments"][-1][0].startswith("EXISTING SIGN-IN IS PRESERVED"), fix_calls["segments"][-1]
            assert fix_calls["snap"][-1] == ["tests/a.spec.ts", ".ai-dev-workflow/**", ".gitignore", "appscan.json", ".github/workflows/**", "middleware.ts"], fix_calls["snap"]
            assert "- the sign-in files this repository keeps unchanged: middleware.ts" in fix_calls["prompt"][-1], fix_calls["prompt"][-1]
        _s03_e2e_measured_an_older_tree_l_rest()
    _s03_e2e_measured_an_older_tree_l()
    def _s04_the_brief_is_masked_before_t() -> None:
        """Cases: fix laps stop at the cap, an acknowledged sign-in change is the fixer's to edit, and the brief
        and baseline-snapshot inputs are masked and measured on the right commit."""
        nonlocal _health, _health_fails, _snap, brown, carried, failed, green, quiet, resumed, retried, scans, warned
        assert edited["report_gate"]["laps"] == 8 and fix_calls["aside"][-1] == "refs/aidw/report-fix/r1-8", fix_calls["aside"]
        acked_auth = {**preserve_auth, "auth_change_ack": {"acknowledged_by": "alice", "acknowledged_at": "2026-10-06T00:00:00+00:00"}}
        _fix({**fix_state, "app_auth": acked_auth, "report_gate": edited["report_gate"]}, fail=False, violations=[])
        assert fix_calls["snap"][-1] == ["tests/a.spec.ts", ".ai-dev-workflow/**", ".gitignore", "appscan.json", ".github/workflows/**"], "an acknowledged sign-in change is the fixer's"
        assert "sign-in files this repository keeps unchanged" not in fix_calls["prompt"][-1]

        # The brief is masked before the model sees it: a 6b item's e2e error carrying a thread secret.
        e2e_gate = {**gate, "laps": 0, "results": [exit_criteria.result_to_dict(exit_criteria.e2e_criterion(
            True, {"status": "failed", "failed_tests": [{"title": "[US-9.1] pay", "error": "login failed with hunter2-secret-value at line 3"}]}))]}
        redaction.register_secrets("t1", "hunter2-secret-value")
        try:
            _fix({**fix_state, "report_gate": e2e_gate}, fail=False, violations=[])
        finally:
            redaction.forget_secrets("t1")
        masked_prompt = fix_calls["prompt"][-1]
        assert "hunter2-secret-value" not in masked_prompt and "[US-9.1] pay" in masked_prompt and "login failed with" in masked_prompt, masked_prompt

        # --- a lap whose turn never returned (Stop, restart or redeploy mid-turn), found on resume ---
        routed = {"run_id": "r1", "report_measurement": {"run_id": "r1", "sha": "meas1"},
                  "report_gate": fresh(laps=1, active=True, fingerprints=["fp0", "fp1"])}
        assert interrupted_fix_lap(routed) == 2
        assert interrupted_fix_lap({**routed, "report_gate": {**routed["report_gate"], "laps": 2}}) is None, "report_fix returned"
        assert interrupted_fix_lap({**routed, "report_gate": fresh(laps=1, active=True, fingerprints=["fp0"])}) is None, (
            "the in-lap e2e re-run appends no fingerprint")
        assert interrupted_fix_lap({**routed, "report_gate": {**routed["report_gate"], "active": False}}) is None
        assert interrupted_fix_lap({**routed, "run_id": "r2"}) is None, "another run's gate"
        # Set aside against a real repo (a local `sh` stands in for the sandbox exec): the killed fixer
        # committed a narrowed coverage contract and a code edit, then left more in the tree -- the
        # contract narrowed further and staged, a new bookkeeping file, a Stop hook's fail-open line, code.
        sh = shutil.which("sh") or str(Path(shutil.which("git") or "git").resolve().parents[1] / "bin" / "sh.exe")

        class _Sh:
            """Stand-in sandbox that runs each command with the host shell in a temporary git repo."""
            def __init__(self, root: str) -> None:
                """Runs commands in `root`."""
                self.root = root

            async def exec_in_sandbox(self, _thread_id: str, command: str, *, stdin: bytes | None = None, **_kw: Any) -> ExecResult:
                """Runs the command (tree-write mapped to its host stand-in) in the repo and returns its exit
                code and output."""
                command = repo_files.host_shell_stand_in(command)  # the image's tree-write, on the host
                proc = subprocess.run([sh, "-c", command], cwd=self.root, input=stdin, capture_output=True)
                return ExecResult(proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"))

        with tempfile.TemporaryDirectory() as tmp:
            def git(*args: str) -> str:
                """Runs git in the temporary repo and returns its stripped stdout."""
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                                      cwd=tmp, check=True, capture_output=True, text=True).stdout.strip()

            def write(rel: str, text: str) -> None:
                """Writes a file in the temporary repo, creating its folders."""
                Path(tmp, rel).parent.mkdir(parents=True, exist_ok=True)
                Path(tmp, rel).write_bytes(text.encode("utf-8"))

            def read(rel: str) -> str | None:
                """A file's text in the temporary repo, or None when it does not exist."""
                return Path(tmp, rel).read_bytes().decode("utf-8") if Path(tmp, rel).exists() else None

            contract, wide = f"{WORKFLOW_DIR}/coverage-commands.json", '{"commands": ["npx vitest run --coverage"]}\n'
            fail_open = '{"hook": "a"}\n'
            git("init", "-q")
            git("config", "core.autocrlf", "false")
            write(contract, wide)
            write(repo_files.HOOK_FAIL_OPENS_PATH, fail_open)
            write("apps/web/a.ts", "export const a = 1;\n")
            git("add", "-A")
            git("commit", "-qm", "ai-dev-workflow: tree under final measurement")
            measured_sha = git("rev-parse", "HEAD")
            write(f"{WORKFLOW_DIR}/metrics-latest.json", "{}\n")
            git("add", "-A")
            git("commit", "-qm", "ai-dev-workflow: metrics_report measurement")
            lap_start = git("rev-parse", "HEAD")
            write(contract, '{"commands": ["npx vitest run --coverage src/one.test.ts"]}\n')  # the fixer
            write("apps/web/a.ts", "export const a = 2;\n")
            git("add", "-A")
            git("commit", "-qm", "fix")
            write(contract, '{"commands": []}\n')
            git("add", contract)
            write(f"{WORKFLOW_DIR}/tech-stack.json", "{}\n")
            write(repo_files.HOOK_FAIL_OPENS_PATH, fail_open + '{"hook": "b"}\n')
            write("apps/web/a.ts", "export const a = 3;\n")
            killed = {**routed, "report_measurement": {"run_id": "r1", "sha": measured_sha},
                      "report_gate": {**routed["report_gate"], "lap_start_sha": lap_start}}
            counted = asyncio.run(set_aside_interrupted_fix(_Sh(tmp), "t1", killed))
            assert git("rev-parse", "HEAD") == lap_start, "the fixer's commit goes; the platform's bookkeeping commit stays"
            assert read(contract) == wide, "the coverage contract metrics_compute replays is the lap start's"
            assert read(f"{WORKFLOW_DIR}/tech-stack.json") is None and read("apps/web/a.ts") == "export const a = 1;\n"
            assert read(repo_files.HOOK_FAIL_OPENS_PATH) == fail_open + '{"hook": "b"}\n', "an appended fail-open line is kept"
            assert git("diff", "--cached", "--name-only") == "", "nothing of the lap stays staged for the next commit"
            assert git("status", "--porcelain") == f"M {repo_files.HOOK_FAIL_OPENS_PATH}", git("status", "--porcelain")
            assert git("show", "refs/aidw/report-fix/r1-2:apps/web/a.ts") == "export const a = 3;", "the lap is kept as evidence"
            assert "interrupted before its guardrails ran" in git("log", "-1", "--format=%s", "refs/aidw/report-fix/r1-2")
        assert counted["laps"] == 2 and counted["fingerprints"] == ["fp0", "fp1"] and counted["active"], counted
        resumed = {**routed, "report_gate": counted}
        assert interrupted_fix_lap(resumed) is None and report_lap(resumed) == 2 and report_lap_active(resumed), (
            "counted once; e2e's pass edge still goes back to metrics_compute")

        def _s04_the_brief_is_masked_before_t_rest() -> None:
            """The baseline snapshot: once per run, greenfield skips the scan, measured by the platform."""
            nonlocal _health, _health_fails, _snap, brown, carried, failed, green, quiet, retried, scans, warned
            # --- the baseline snapshot: once per run, greenfield skips the scan, measured by the platform ---
            scans = []

            async def _health(_p: Any, _t: str, *, owner: str, repo: str, sha: str) -> dict[str, Any]:
                """Stub for compute_code_health: a measured section scoring 77, recording the scanned sha."""
                assert (owner, repo) == ("acme", "widget")
                scans.append(sha)
                return {"category": {"score": 77, "status": "measured", "rows": [{"key": "security", "score": 60}]},
                        "findings": [{"finding_key": "f2"}, {"finding_key": "f1"}]}

            async def _base_head(_p: Any, _t: str) -> str:
                """Stub for head_commit: the base commit."""
                return "base1"

            async def _row(_t: str) -> dict[str, Any]:
                """Stub for session_store.get_session: the acme/widget row."""
                return {"owner": "acme", "repo": "widget"}

            diffs: list[str] = []
            diff_runs_as: list[Any] = []

            class _Diff:  # `git diff --quiet`: exit 0 = the two commits hold the same code, 1 = they differ
                """Stand-in for `git diff --quiet` between two commits: exit 0 when they hold the same code."""
                def __init__(self, returncode: int) -> None:
                    """Holds the exit code the diff answers."""
                    self.returncode = returncode

                async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> ExecResult:
                    """Records the diff command and who ran it and answers the exit code."""
                    diffs.append(command)
                    diff_runs_as.append(_kw.get("runs_as"))
                    return ExecResult(self.returncode, "", "")

            def _snap(
                state: dict[str, Any], *, coverage: dict[str, Any] | None = None, same_code: bool = False, health: Any = _health,
                only_bypass: Any = None,
            ) -> dict[str, Any] | None:
                """Runs capture_baseline_snapshot on `state` with Code Health and git stubbed; returns the snapshot,
            or None when none is captured."""
                with ExitStack() as stack:
                    if only_bypass is not None:
                        stack.enter_context(patch.object(code_health, "report_only_bypass", only_bypass))
                    stack.enter_context(patch.object(code_health, "compute_code_health", health))
                    stack.enter_context(patch.object(git_ops, "head_commit", _base_head))
                    stack.enter_context(patch.object(session_store, "get_session", _row))
                    stack.enter_context(patch.object(tech_stack_signals, "is_greenfield_repo", lambda s: bool(s.get("greenfield"))))
                    return asyncio.run(capture_baseline_snapshot(_Diff(0 if same_code else 1), "t1", state, coverage=coverage))

            at_base = {"coverage": {"line_rate": 90.0, "branch_rate": 80.0, "commit": "base1"}}
            brown = _snap({"run_id": "r1", "repo_scan": at_base})
            assert brown == {
                "run_id": "r1", "sha": "base1", "greenfield": False, "code_health_score": 77, "code_health_status": "measured",
                "code_health_rows": {"security": 60}, "finding_keys": ["f1", "f2"], "bypass_counts": {},
                "coverage": {"line_rate": 90.0, "branch_rate": 80.0},
            }, brown
            assert _snap({"run_id": "r1", "baseline_snapshot": brown}) is None and scans == ["base1"], "captured once per run"
            # Coverage of another commit (the first onboarding's, an older run's) never pairs with this
            # HEAD's Code Health: no coverage pair rather than one mixing two points in time.
            elsewhere = _snap({"run_id": "r3", "repo_scan": {"coverage": {**at_base["coverage"], "commit": "older"}}})
            assert elsewhere is not None and elsewhere["coverage"] == {"line_rate": None, "branch_rate": None}, elsewhere
            assert _snap({"run_id": "r4"})["coverage"] == {"line_rate": None, "branch_rate": None}
            # The platform's own in-memory measurement at the scanned commit (repo_scan_baseline's fresh
            # scan, before its bookkeeping commit) pairs when that commit holds the same code as HEAD.
            scanned = {"line_rate": 70.0, "branch_rate": 60.0, "commit": "scan0"}
            paired = _snap({"run_id": "r5"}, coverage=scanned, same_code=True)
            assert paired["coverage"] == {"line_rate": 70.0, "branch_rate": 60.0}, paired
            assert "git diff --quiet scan0 base1 -- . ':(exclude).ai-dev-workflow'" in diffs[-1], diffs
            assert diff_runs_as[-1] == "platform" and diffs[-1].startswith("GIT_NO_REPLACE_OBJECTS=1 git diff --quiet "), diffs  # R154
            assert _snap({"run_id": "r6"}, coverage=scanned)["coverage"] == {"line_rate": None, "branch_rate": None}, "code moved since"
            green = _snap({"run_id": "r2", "greenfield": True})
            assert green is not None and green["greenfield"] and green["code_health_score"] is None
            assert scans == ["base1"] * 5, scans
            # A baseline whose Code Health failed is measured again at its OWN commit by the next capture (a
            # carried or resumed snapshot), never skipped as already captured: one bad scan must not leave
            # criterion 5 "not measured" on every later run. A baseline with nothing to score is a result.
            async def _health_fails(*_a: Any, **_k: Any) -> dict[str, Any]:
                """Stub Code Health that raises."""
                raise RuntimeError("extract failed")

            warned = []
            quiet = patch.object(logger, "warning", lambda msg, *_a, **_k: warned.append(msg))  # the failure is expected here
            with quiet:
                failed = _snap({"run_id": "r7", "repo_scan": at_base}, health=_health_fails)
            assert failed["sha"] == "base1" and failed["code_health_score"] is None and failed["coverage"]["line_rate"] == 90.0, failed
            carried = {**failed, "run_id": "r8", "sha": "orig0"}  # carried to the next run; HEAD has moved on since
            retried = _snap({"run_id": "r8", "baseline_snapshot": carried})
            assert retried is not None and retried["code_health_score"] == 77 and retried["finding_keys"] == ["f1", "f2"], retried
        _s04_the_brief_is_masked_before_t_rest()
    _s04_the_brief_is_masked_before_t()
    def _s05_phase_2_a12_a49_r3_12_the_sn() -> None:
        """Cases: a failed baseline snapshot is retried on its original commit and warned once per failure, and
        bypass findings are re-scored report-only with their counts kept."""
        nonlocal again
        assert retried["sha"] == "orig0" and retried["coverage"] == failed["coverage"] and scans[-1] == "orig0", (retried, scans)
        assert _snap({"run_id": "r8", "baseline_snapshot": retried}) is None, "measured now: captured"
        with quiet:
            assert _snap({"run_id": "r8", "baseline_snapshot": carried}, health=_health_fails) is None, "still failing: unchanged"
        assert warned == ["baseline snapshot: Code Health failed for thread_id=%s"] * 2, warned
        nothing_to_score = {**carried, "code_health_status": "not_applicable", "bypass_counts": {}}
        assert _snap({"run_id": "r8", "baseline_snapshot": nothing_to_score}) is None and scans[-1] == "orig0"

        # Phase 2 (A12, A49, R3-12): the snapshot counts its no_auth_bypass findings per key, and scores
        # Code Health with every one of them at report-only weight (all inherited at their own commit).
        bypass_id = "opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet"
        b_gating = [{"finding_key": "b1", "rule_id": bypass_id}, {"finding_key": "b1", "rule_id": bypass_id},
                    {"finding_key": "f1", "rule_id": "r.x"}]

        def _b_health(degraded: list[str]) -> Any:
            """A Code Health stub that also reports the given gating findings and degraded tools."""
            async def health(_p: Any, _t: str, *, owner: str, repo: str, sha: str) -> dict[str, Any]:
                """Stub for compute_code_health: the base section plus gating findings and degraded tools."""
                scans.append(sha)
                return {**await _health(_p, _t, owner=owner, repo=repo, sha=sha), "gating_findings": b_gating, "degraded": degraded}
            return health

        only_keys: list[Any] = []

        def _only(section: dict[str, Any], keys: Any) -> dict[str, Any]:
            """Stub for the report-only re-score: records the bypass keys it was given and returns a section
            scoring 99."""
            only_keys.append(set(keys))
            return {**section, "category": {"score": 99, "status": "measured", "rows": [{"key": "security", "score": 100}]}}

        b_snap = _snap({"run_id": "r9"}, health=_b_health([]), only_bypass=_only)
        assert b_snap["bypass_counts"] == {"b1": 2} and only_keys == [{"b1"}], (b_snap, only_keys)
        assert (b_snap["code_health_score"], b_snap["code_health_rows"]) == (99, {"security": 100}), b_snap
        assert b_snap["finding_keys"] == ["f1", "f2"], "finding_keys as measured"
        # A pre-Task-8 snapshot (no bypass_counts) is re-measured at its own commit, once.
        pre = {**brown, "run_id": "r10", "sha": "orig0"}
        del pre["bypass_counts"]
        remeasured = _snap({"run_id": "r10", "baseline_snapshot": pre})
        assert remeasured is not None and remeasured["bypass_counts"] == {} and scans[-1] == "orig0", (remeasured, scans)
        assert _snap({"run_id": "r10", "baseline_snapshot": {**pre, "bypass_counts": {}}}) is None
        assert "bypass_counts" not in green and _snap({"run_id": "r2", "baseline_snapshot": green}) is None, "greenfield never inherits"
        assert not _code_health_owed({**green, "sha": "base1"})
        # R3-12: a degraded platform pass reports no bypass results -- no bypass_counts (re-measured
        # later), never a {} that would read as captured and make every pre-existing bypass new.
        degraded_snap = _snap({"run_id": "r11"}, health=_b_health(["semgrep-platform"]))
        assert "bypass_counts" not in degraded_snap and degraded_snap["sha"] == "base1", degraded_snap
        scans.append("marker")
        again = _snap({"run_id": "r11", "baseline_snapshot": degraded_snap}, health=_b_health(["semgrep-platform"]))
        assert again is not None and scans[-1] == "base1", scans
        assert _snap({"run_id": "r12"}, health=_b_health(["checkov"]))["bypass_counts"] == {"b1": 2}

        print("report_gate_nodes self-check: all assertions passed")
    _s05_phase_2_a12_a49_r3_12_the_sn()


if __name__ == "__main__":
    _demo()
