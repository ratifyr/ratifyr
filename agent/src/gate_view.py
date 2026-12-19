"""The stage tab strip's and gate screens' view models, built server-side so the frontend only
renders them.

Every rule for what the tab strip and a verification gate show -- whether a tab is open, its
status tone, the gate icon's look and each check row's status/text/tone -- lives here (it used to
live in AppShell.tsx, src/lib/gate-rows.ts and GateButton.tsx). The frontend iterates
tabs/columns/sections/groups/rows/cells and maps a `tone` to a CSS class; it knows nothing about
stages, checks or statuses.

Pure: callers (sessions_api's /sessions/{id}/tabs and /gates/{tab_id} endpoints) gather the graph
state, the session row's current_stage, pending interrupt payloads, running phases, attempt
history and repo insights and pass them in.

`cd agent && uv run python -m src.gate_view`.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Any

from . import config, graph
from .gates.checks import AUDIT_MODES, IN_TURN_CHECKS, Check
from .pipeline_layout import PIPELINE, Pipeline, TabSpec
from .rebuild import rebuild_checks

# All of the gate screens' display copy. `{name}`-style placeholders, filled here.
GATE_TEXT: dict[str, Any] = {
    # Status column of one check row, by row state (_derive_rows).
    "row_status": {
        "passed": "Passed",
        "failed": "Failed",
        "infra": "Couldn't run (platform issue)",
        "skipped": "Skipped",
        "advisory": "Heads-up (doesn't block)",
        "advisory_failed": "Heads-up (doesn't block)",  # a failed advisory-mode check
        "no_sandbox": "Not run: no sandbox",
        "no_detail_passed": "Passed, no per-check detail recorded",
        "no_detail_failed": "Failed, no per-check detail recorded",
        "audit_off": "Skipped: no audit",
        "not_reached": "Not reached: stopped by {check}",
        "not_recorded": "Not recorded",
        "policy_off": "Skipped: not enforced in {mode}",
        "policy_off_mode_fallback": "this mode",
        # A gate that is off in this mode, for a check a Stop hook still runs while the model drafts.
        "in_turn_full": "Checked while drafting (not re-verified in {mode})",
        "in_turn_partial": "Partly checked while drafting (not re-verified in {mode})",
        "approved_earlier": "Approved earlier, not re-verified this run",
        "will_run": "Will run",
        "lap_note": "lap {lap} (redraft in progress)",
    },
    # Effect column: Check.mode in plain words.
    "check_effect": {
        "blocking": "Stops the stage",
        "collected": "Stops the stage (reported together)",
        "advisory": "Informational only",
    },
    # The tab-strip gate icon's status, its badge glyph and its aria-label/title.
    "icon_status": {
        "off": "not enforced",
        "unknown": "mode not known yet",
        "not_run": "not run yet",
        "verifying": "verifying",
        "passed": "passed",
        "failed": "failed",
        "warn": "needs attention",
        "no_sandbox": "cannot verify (no sandbox)",
        "advisory_failure": "advisory failure",
        "approved_earlier": "approved earlier, not re-verified",
        "awaiting_approval": "checks passed, waiting for your approval",
    },
    "icon_badge": {"off": "", "unknown": "?", "not_run": "", "verifying": "…", "passed": "", "failed": "✕", "warn": "!"},
    "icon_aria": "{name} verification: {policy}, {status}",
    "policy_unknown": "mode unknown",
    # The gate screen.
    "title": "{name} verification",
    "subtitle": "Every deterministic check this gate runs, and what the latest (or a past) attempt recorded.",
    "legend": [
        {"text": "A check that ", "bold": False},
        {"text": "stops the stage", "bold": True},
        {"text": " sends the work back for another attempt when it fails. ", "bold": False},
        {"text": "Informational", "bold": True},
        {"text": " checks never block: a heads-up just flags something worth knowing, and needs nothing from you.", "bold": False},
    ],
    "mode": "Mode: {mode}",
    "mode_unknown": "not known yet",
    "policy": "Policy: {policy}",
    "policy_none": "—",
    "lap": "lap {lap} of {max}",
    # A rebuild check's result recorded by an EARLIER run attempt (gate_view._placement_views).
    "stale_attempt": "From a previous attempt{at} -- this check hasn't re-run yet in the current attempt",
    "stale_attempt_at": " at {time} UTC",
    "verdict": "Verdict: {verdict}",
    "verdict_values": {"none": "no verdict yet", "cannot_verify": "cannot verify", "passed": "passed", "failed": "failed"},
    "attempt": "Attempt",
    "attempt_latest": "Latest",
    "attempt_option": "{n} · {result}",  # the frontend appends the attempt's localized time
    "attempt_result": {"passed": "passed", "failed": "failed"},
    "fail_rate": "fails in {pct}% of runs in this repo",
    # `style` is presentation only (the frontend maps it to classes, like a tone).
    "columns": [
        {"key": "n", "label": "#", "style": "dim"},
        {"key": "check", "label": "Check", "style": "strong"},
        {"key": "what", "label": "What it verifies", "style": "muted"},
        {"key": "effect", "label": "Effect", "style": "muted"},
        {"key": "when", "label": "When it runs", "style": "muted"},
        {"key": "status", "label": "Status", "style": "nowrap"},
        {"key": "detail", "label": "Detail", "style": "wide"},
    ],
    "group_heading": {
        "wrapper": "Platform checks around every verification",
        "uncatalogued": "Reported but not in this gate's catalog",
    },
    "uncatalogued_badge": "uncatalogued",
    "when_always": "every time this gate runs",
    # Gate-screen section headings, numbered by the moment each runs: a stage's own checks on what
    # it wrote, then the build check that runs after it (rebuild placements, every mode).
    "section_numbered": "{n} · {heading}",
    "section_stage": "{stage}: checks on what it wrote",
    "section_red": "{name}: the tests run against a stub build, and every one must fail (every mode)",
    "section_rebuild": "{name}: the project still builds after {stage} (every mode)",
    "section_report": "{name}: the project still builds after each report fix lap (only when a lap ran)",
    # The run notice above every tab (run_notice): text + the one action that gets the run going.
    "notice_failed": "This run failed and stopped at {where}.",
    "notice_failed_unknown": "This run failed.",
    "notice_failed_overview": "See Overview for details and to continue.",
    "notice_stopped": "This run stopped while {stage} was in progress -- nothing is running it now (for example, after the agent restarted).",
    "notice_stopped_unknown": "This run stopped -- nothing is running it now (for example, after the agent restarted).",
    "action_open_overview": "Go to Overview",
    "action_resume": "Resume this run",
    # The workspace notice (workspace_notice): an open session whose container isn't running.
    "notice_workspace_paused": (
        "This session's workspace is paused -- containers stop after {minutes} minutes without "
        "activity to free up resources. Nothing is lost: your files and progress are saved, and the "
        "workspace starts again on its own when you continue."
    ),
    "action_reconnect": "Reconnect now",
    # The checkpoint read's notice (sessions_api.get_checkpoint_state): a session that ran before the database
    # upgrade, whose LangGraph checkpoints were not moved.
    "notice_predates_upgrade": (
        "This session predates the database upgrade; its run details weren't kept. Its results are in the "
        "repository and its pull request."
    ),
    # Recovery actions the server puts on the failed check's row (or its section, when no row
    # recorded the failure) of the gate the run failed at. Ids are what the frontend dispatches on.
    "action_retry": "Retry this check",
    "action_redo": "Redo {stage}",
    "action_redo_link": "or redo {stage} from scratch",
}

# Worst-first across a tab's gated stages (Quality has two).
_STATUS_RANK = ("off", "unknown", "not_run", "passed", "warn", "failed", "verifying")
_REPORTED_TONE = {"passed": "pass", "failed": "fail", "infra": "warn", "skipped": "muted", "advisory": "warn"}


def running_phases(events: list[Any], run_active: bool | None) -> dict[str, str]:
    """stage -> the node currently executing in it, from run events (RunEvent-like: run_id/stage/
    node/type), scoped to the latest run_id. Same rule as the frontend's old computeRunningPhases:
    an explicit run_active=False (nothing attached to this session) means nothing is running."""
    if run_active is False or not events:
        return {}
    latest = events[-1].run_id
    open_by_stage: dict[str, str] = {}
    for e in events:
        if not e.stage or not e.node or e.run_id != latest:
            continue
        kind = getattr(e.type, "value", e.type)
        if kind == "node_started":
            open_by_stage[e.stage] = e.node
        elif kind == "node_finished" and open_by_stage.get(e.stage) == e.node:
            del open_by_stage[e.stage]
    return open_by_stage


def _interrupt_verification(interrupts: list[Any], stage_key: str) -> dict[str, Any] | None:
    """An after-submit gate's (tech-stack's) verdict on the last submission, from the pending
    interrupt payload (graph._build_tech_stack_interrupt_extra) -- the same object review_view
    builds the Tech Stack tab's review from."""
    for payload in interrupts:
        if isinstance(payload, dict) and payload.get("stage") == stage_key and payload.get("verification"):
            return payload["verification"]
    return None


def _mode_facts(mode: str | None, pipeline: Pipeline) -> tuple[str | None, bool | None]:
    """(mode label, audit on) -- both None while the mode isn't known."""
    found = next((m for m in pipeline.modes if m["id"] == mode), None) if mode else None
    label = (found["label"] if found else mode) if mode else None
    return label, (mode in AUDIT_MODES) if found else None


def _stage_view(spec: Any, state: dict[str, Any], mode: str | None, running: dict[str, str], interrupts: list[Any]) -> dict[str, Any]:
    """One stage's gate state for the strip and the gate screen: its status, icon text, the verdict in force
    (a live interrupt's first), lap counts and policy under the mode."""
    gate = spec.gate
    policy = gate.policy.get(mode) if mode else None
    st = (state.get("stages") or {}).get(spec.key) or {}
    iv = _interrupt_verification(interrupts, spec.key)
    verdict = iv if iv is not None else st.get("last_verification")
    lap = iv["attempts"] if iv is not None else st.get("verify_cycle_count") or 0
    max_laps = iv["max_attempts"] if iv is not None else st.get("max_verify_cycles") or 0
    T = GATE_TEXT["icon_status"]
    status, text = _stage_status(spec, st, verdict, policy, running)
    return {
        "spec": spec, "policy": policy, "stage_status": st.get("status"), "verdict": verdict,
        "lap": lap, "max_laps": max_laps, "status": status, "status_text": text or T[status],
    }


def _stage_status(
    spec: Any, st: dict[str, Any], verdict: dict[str, Any] | None, policy: str | None, running: dict[str, str],
) -> tuple[str, str | None]:
    """_stage_view: the gate icon's (status, status text) for one stage -- the text None where the
    status's own icon text applies."""
    T = GATE_TEXT["icon_status"]
    text = None
    if running.get(spec.key) == "verify":
        status = "verifying"
    elif verdict is not None and verdict.get("cannot_verify"):
        status, text = "warn", T["no_sandbox"]
    elif verdict is not None and verdict.get("passed"):
        # The icon shows work going THROUGH the gate: a human-gated stage whose checks passed but
        # that the reviewer hasn't approved yet hasn't gone through -- amber, the reviewer's turn.
        if spec.requires_human_gate and st.get("status") != "approved":
            status, text = "warn", T["awaiting_approval"]
        else:
            status = "passed"
    elif verdict is not None:
        status, text = ("warn", T["advisory_failure"]) if policy == "advisory" else ("failed", None)
    elif policy == "off":
        status = "off"
    elif policy is None:
        status = "unknown"
    elif st.get("status") == "approved":
        status, text = "passed", T["approved_earlier"]
    else:
        status = "not_run"
    return status, text


def _untouched(st: dict[str, Any] | None) -> bool:
    """Whether a stage has never started and never been verified."""
    return not st or (st.get("status") == "not_started" and st.get("last_verification") is None)


def _gate_views(tab: TabSpec, state: dict[str, Any], mode: str | None, running: dict[str, str], interrupts: list[Any], pipeline: Pipeline) -> tuple[list[dict[str, Any]], str] | None:
    """(per-stage views, display name) for a tab's gated stages; None when the tab gates nothing."""
    specs = [s for k in tab.stage_keys if (s := pipeline.stage(k)) is not None and s.gate is not None]
    if not specs:
        return None
    stages = state.get("stages") or {}

    # A tab can gate an optional stage (brownfield-spec on Specification) that most sessions never
    # run; intake still creates its StageState as not_started. Once a sibling has progressed, an
    # untouched stage is not part of this session -- listing it would show "Will run" forever and
    # drag the tab's icon to "not run yet".
    shown = [s for s in specs if not _untouched(stages.get(s.key))] or specs
    views = [_stage_view(s, state, mode, running, interrupts) for s in shown]
    return views, (shown[0].label if len(shown) == 1 else tab.label)


def _append_placement_view(
    rebuild_state: dict[str, Any], spec: Any, state: dict[str, Any], running: dict[str, str], labels: dict[str, Any],
    views: list[dict[str, Any]], key: str, T: dict[str, Any], pipeline: Pipeline,
) -> None:
    """_placement_views: the gate view of one rebuild placement after stage `key`."""
    rb = rebuild_state.get(spec.key) or {}
    rb_status = rb.get("status", "not_started")
    verdict = None if rb_status == "not_started" else {
        "passed": rb_status == "clean", "cannot_verify": bool(rb.get("cannot_verify")), "checks": rb.get("checks"),
    }
    stale = _from_earlier_attempt(rb, state) and verdict is not None and not running.get(spec.key)
    status = _placement_status(running.get(spec.key), rb_status, verdict, stale)
    name = labels.get(spec.key, spec.key)
    kind = (
        "section_red" if spec.fix_scope == "scaffold_only"
        else "section_report" if spec is graph.REBUILD_FOR_REPORT else "section_rebuild"
    )
    views.append({
        "key": spec.key, "after": key, "checks": rebuild_checks(spec),
        "label": GATE_TEXT[kind].format(name=name, stage=pipeline.label(key)),
        "verdict": verdict, "policy": "blocking", "status": status, "status_text": T[status],
        "lap": rb.get("fix_cycle_count", 0), "max_laps": spec.max_fix_cycles,
        "feedback": (rb.get("last_stderr_tail") or None) if verdict and not verdict["passed"] else None,
        "stale_at": (rb.get("checked_at") or "") if stale else None,
    })


def _placement_status(running_phase: str | None, rb_status: str, verdict: dict[str, Any] | None, stale: bool) -> str:
    """_append_placement_view: one rebuild placement's icon status."""
    if running_phase or rb_status == "fixing":
        return "verifying"
    if verdict is None or stale:
        # A result an earlier attempt recorded says nothing about this attempt yet: the section
        # still shows it (labelled), but it must not colour the gate icon.
        return "not_run"
    return "passed" if verdict["passed"] else "failed"


def _placement_views(tab: TabSpec, state: dict[str, Any], running: dict[str, str], pipeline: Pipeline) -> list[dict[str, Any]]:
    """The rebuild checks that run right after this tab's stages (the pipeline's rebuild placements:
    graph.POST_STAGE_REBUILD plus the report gate's r_report), as gate views: they guard the same
    hand-off the icon after the tab stands for, so a failed red gate shows -- and is recovered -- on
    the gate after Tests, not nowhere. r_report runs only after a report fix lap: shown once one ran."""
    rebuild_state = state.get("rebuild") or {}
    labels = {p["rebuild_key"]: p["label"] for p in pipeline.rebuild_placements}
    by_key = {s.key: s for s in (*graph.POST_STAGE_REBUILD.values(), graph.REBUILD_FOR_REPORT)}
    specs = {p["after_stage_key"]: by_key.get(p["rebuild_key"]) for p in pipeline.rebuild_placements}
    T = GATE_TEXT["icon_status"]
    stages = state.get("stages") or {}
    # Same "part of this run" rule as _gate_views: a check after an untouched sibling stage is not.
    keys = [k for k in tab.stage_keys if not _untouched(stages.get(k))] or list(tab.stage_keys)
    views = []
    for key in keys:
        spec = specs.get(key)
        if spec is None or (spec is graph.REBUILD_FOR_REPORT and spec.key not in rebuild_state):
            continue
        _append_placement_view(rebuild_state, spec, state, running, labels, views, key, T, pipeline)
    return views


def _from_earlier_attempt(rb: dict[str, Any], state: dict[str, Any]) -> bool:
    """Whether a rebuild placement's recorded result predates the current run attempt. A resume
    reuses run_id, so the attempt stamp intake sets on every entry is the signal (GraphState.
    attempt_started_at). A record with no stamp predates stamping, so it can only be earlier -- but
    only once the thread itself is stamped; an unstamped (pre-stamping) session reads as before."""
    current = state.get("attempt_started_at")
    return bool(current) and rb.get("attempt_started_at") != current


def _gate_icon(tab: TabSpec, state: dict[str, Any], mode: str | None, running: dict[str, str], interrupts: list[Any], pipeline: Pipeline) -> dict[str, Any] | None:
    """The tab-strip icon of the gate after `tab`; None when the tab gates nothing."""
    built = _gate_views(tab, state, mode, running, interrupts, pipeline)
    if built is None:
        return None
    views, name = built
    policies = list(dict.fromkeys(v["policy"] or GATE_TEXT["policy_unknown"] for v in views))
    # A rebuild check colours the icon once it has run (or is running) -- before that the stage's
    # own status (incl. "mode unknown") says everything; its policy is always blocking, not a mode's.
    ran = [v for v in _placement_views(tab, state, running, pipeline) if v["status"] != "not_run"]
    worst = max(views + ran, key=lambda v: _STATUS_RANK.index(v["status"]))  # first max wins
    label = GATE_TEXT["icon_aria"].format(name=name, policy="/".join(policies), status=worst["status_text"])
    return {"icon": {"tone": worst["status"], "badge": GATE_TEXT["icon_badge"][worst["status"]], "label": label}}


def _order_index(key: str | None, pipeline: Pipeline) -> int:
    """Position in run order; legacy keys sort after every real stage (an old session's "exit"
    still reads as past metrics-exit); -1 for anything unknown. Purely ordinal."""
    if not key:
        return -1
    if key in pipeline.order:
        return pipeline.order.index(key)
    legacy = list(pipeline.legacy_labels)
    return len(pipeline.order) + legacy.index(key) if key in legacy else -1


def _tab_session_stages(tab: TabSpec, state: dict[str, Any], pipeline: Pipeline) -> list[tuple[str, dict[str, Any]]]:
    """_tab_tone: the tab's (stage key, stage state) pairs that are part of this session."""
    stages = state.get("stages") or {}
    present = [(k, stages[k]) for k in tab.stage_keys if stages.get(k) is not None]
    # An untouched stage the run already went PAST is not part of this session (brownfield-spec/-plan
    # on a new codebase: intake still creates them not_started, so "all approved" never held and the
    # approved Specification/Plan tabs stayed uncoloured). One still AHEAD of a touched sibling is
    # just pending (adversarial-compliance after remediation) and keeps the tab from reading done.
    touched_at = [_order_index(k, pipeline) for k, s in present if not _untouched(s)]
    return [(k, s) for k, s in present if not (_untouched(s) and any(i > _order_index(k, pipeline) for i in touched_at))]


def _tab_tone(tab: TabSpec, state: dict[str, Any], mode: str | None, running: dict[str, str], pipeline: Pipeline) -> str:
    """The tab label's status colour. Green clears on resubmission: intake resets later stages to
    not_started on each fresh run.

    Running (the event stream) is checked first, before any stage state need exist: a mid-run
    reattach can leave `stages` empty while the run is genuinely active, and a non-gated stage
    cycles through ready_for_review between verify attempts, so `status` alone would read
    "awaiting" while it retries. A failed verdict under an advisory policy doesn't block the run,
    so it doesn't paint the tab red."""
    if any(k in running for k in tab.stage_keys):
        return "running"
    present = _tab_session_stages(tab, state, pipeline)
    if not present:
        return "none"
    statuses = [s.get("status") for _, s in present]
    if "drafting" in statuses:
        return "running"
    if any(st in ("ready_for_review", "needs_clarification") for st in statuses):
        return "awaiting"

    def blocking_failure(key: str, s: dict[str, Any]) -> bool:
        """Whether a stage's latest verdict is a failure that blocks under its gate policy (an approved stage
        or a passing verdict never is)."""
        verdict = s.get("last_verification")
        if verdict is None or verdict.get("passed") or s.get("status") == "approved":
            return False
        spec = pipeline.stage(key)
        return not (mode and spec is not None and spec.gate is not None and spec.gate.policy.get(mode) == "advisory")

    if any(blocking_failure(k, s) for k, s in present):
        return "error"
    return "done" if all(st == "approved" for st in statuses) else "none"


def _tab_enabled(tab: TabSpec, index: int, state: dict[str, Any], running: dict[str, str], current_stage: str | None, pipeline: Pipeline) -> bool:
    """Whether the tab can be opened. Once a stage has ever executed its tab never closes again,
    whatever the run is doing now: the durable current_stage (monotonic, survives failed/completed)
    and the running phases (the event stream) each open a tab on their own, since a stage's own
    state is empty for the whole mid-run reattach gap.
     - the first (landing) tab and stage-less tabs (Overview) are always open;
     - enable_on_review tabs wait for a draft actually ready for review (or clarifying questions),
       or a current_stage PAST the tab's last stage (current_stage == X can mean "X drafting");
     - every other tab opens on that same readiness, on any of its stages past not_started (intake
       pre-creates every stage at not_started), running, or reached by current_stage; once all of
       enable_after are approved (Requirements: tech stack first); or once one of its
       enable_state_keys is present (Quality: test_hardening/metrics_report)."""
    if index == 0 or not tab.stage_keys:
        return True
    keys = tab.stage_keys
    stages = state.get("stages") or {}
    reached = _order_index(current_stage, pipeline)

    def stage(k: str) -> dict[str, Any]:
        """A stage's state, or an empty dict."""
        return stages.get(k) or {}

    def durable_at_least(target: str | None) -> bool:
        """Whether the run has durably reached `target` in pipeline order."""
        return target is not None and reached >= _order_index(target, pipeline)

    ready = any(stage(k).get("ever_ready_for_review") or stage(k).get("clarifying_questions") for k in keys)
    if tab.enable_on_review:
        return bool(ready) or durable_at_least(_stage_after(keys[-1], pipeline))

    return bool(
        ready
        or _tab_stage_live(keys, stages, running)
        or durable_at_least(keys[0])
        or _tab_unlocked(tab, state, stages)
    )


def _stage_after(key: str, pipeline: Pipeline) -> str | None:
    """_tab_enabled: the stage right after `key` in run order; None when `key` is the last or not in
    the order."""
    last = pipeline.order.index(key) if key in pipeline.order else -1
    return pipeline.order[last + 1] if 0 <= last < len(pipeline.order) - 1 else None


def _tab_stage_live(keys: Any, stages: dict[str, Any], running: dict[str, str]) -> bool:
    """_tab_enabled: whether any of the tab's stages is past not_started or running now."""

    def started(k: str) -> bool:
        """Whether a stage has a status other than not_started."""
        status = (stages.get(k) or {}).get("status")
        return (status if status is not None else "not_started") != "not_started"

    return any(started(k) for k in keys) or any(k in running for k in keys)


def _tab_unlocked(tab: TabSpec, state: dict[str, Any], stages: dict[str, Any]) -> bool:
    """_tab_enabled: whether all of the tab's enable_after stages are approved, or one of its
    enable_state_keys is present."""
    return bool(
        (tab.enable_after and all((stages.get(k) or {}).get("status") == "approved" for k in tab.enable_after))
        or any(state.get(k) is not None for k in tab.enable_state_keys)
    )


def run_notice(
    *, status: str, interrupted: bool, failure_stage: str | None, current_stage: str | None,
    pipeline: Pipeline = PIPELINE,
) -> dict[str, Any] | None:
    """The notice above every tab for a run that is stopped and needs the user: what happened and
    the ONE action that gets it going -- {tone, text, action: {id, label, tab_id?}}; None while it's
    running, waiting at a review, or done. Action ids the frontend dispatches on: "open_gate" (the
    gate whose failed row carries Retry/Redo), "open_overview" (its recovery panel), "resume"
    (continue from the frontier, Overview's same confirm-and-resume). `interrupted` is the session
    row's server-computed "in progress, but nothing is executing it" -- never "still active": a
    live container is not a live run (that copy misled after an agent restart, 2026-10-01)."""
    T = GATE_TEXT
    if status == "failed":
        where = pipeline.stopped_at(failure_stage, current_stage)
        text = T["notice_failed"].format(where=where) if where else T["notice_failed_unknown"]
        gate = pipeline.failure_gate(failure_stage)
        if gate:
            return {"tone": "error", "text": text, "action": {"id": "open_gate", "label": gate["button"], "tab_id": gate["tab_id"]}}
        return {"tone": "warn", "text": f"{text} {T['notice_failed_overview']}", "action": {"id": "open_overview", "label": T["action_open_overview"]}}
    if status == "in_progress" and interrupted:
        text = T["notice_stopped"].format(stage=pipeline.label(current_stage)) if current_stage else T["notice_stopped_unknown"]
        return {"tone": "warn", "text": text, "action": {"id": "resume", "label": T["action_resume"]}}
    return None


def workspace_notice(*, status: str, container_alive: bool, run_active: bool, interrupted: bool) -> dict[str, Any] | None:
    """The notice for an open session whose container isn't running while nothing needs it -- in
    practice the idle reaper (config.SANDBOX_IDLE_TIMEOUT_SECONDS) stopping it while the session
    waited at a review. A normal pause, not a failure: the workspace volume and branch keep
    everything. {tone: "info", text, action: {id: "reconnect", label}}; None while the container
    runs, a run is using it, the run itself stopped (run_notice's Resume reconnects too), or the
    session is finished."""
    if status != "in_progress" or container_alive or run_active or interrupted:
        return None
    T = GATE_TEXT
    minutes = max(1, round(config.SANDBOX_IDLE_TIMEOUT_SECONDS / 60))
    return {
        "tone": "info",
        "text": T["notice_workspace_paused"].format(minutes=minutes),
        "action": {"id": "reconnect", "label": T["action_reconnect"]},
    }


def build_tab_strip(
    state: dict[str, Any], *, code_gen_mode: str | None, running: dict[str, str], interrupts: list[Any],
    current_stage: str | None, pipeline: Pipeline = PIPELINE,
) -> dict[str, Any]:
    """The stage tab strip in descriptor order: each tab's label, whether it can be opened, its
    status tone (done/error/awaiting/running/none) and the icon of the gate after it (None when it
    gates nothing). `current_stage` is the durable session row's. A gate opens exactly when its
    tab does: its screen is that stage's checks, and "off in this mode" is something to read
    about, not a reason to lock it -- only a stage the run hasn't reached locks both."""
    tabs = []
    for i, tab in enumerate(pipeline.tabs):
        enabled = _tab_enabled(tab, i, state, running, current_stage, pipeline)
        gate = _gate_icon(tab, state, code_gen_mode, running, interrupts, pipeline)
        tabs.append({
            "tab_id": tab.id,
            "label": tab.label,
            "enabled": enabled,
            "tone": _tab_tone(tab, state, code_gen_mode, running, pipeline),
            "gate": None if gate is None else {**gate, "enabled": enabled},
        })
    return {"tabs": tabs}


def _derive_rows(
    *, checks: tuple[Check, ...] | list[Check], wrapper_checks: tuple[Check, ...] | list[Check],
    verdict: dict[str, Any] | None, policy: str | None, mode_label: str | None, audit_on: bool | None,
    stage_status: str | None, lap: int, provider: str | None = None,
) -> list[dict[str, Any]]:
    """One row per catalog check (stage then wrapper), then one per reported id the catalog
    doesn't know. Each row: id/label/description/mode/condition/group/state/text/tone/detail/
    uncatalogued/lap_note. `stage_status` None = drawing a history attempt."""
    T = GATE_TEXT["row_status"]
    reported_checks = (verdict or {}).get("checks") or []
    reported = {r["id"]: r for r in reported_checks}
    catalog = {c.id: c for c in [*wrapper_checks, *checks]}
    redraft = verdict is not None and not verdict.get("passed") and stage_status == "drafting"
    lap_note = T["lap_note"].format(lap=lap) if redraft else None

    wrapper_stopped, first_stage_stop, stopped_by = _chain_stop(checks, wrapper_checks, catalog, reported_checks)

    def recorded_unreported(verdict: dict[str, Any], c: Check, index: int, group: str) -> tuple[str, str, str]:
        """unreported, for a recorded verdict: no sandbox, recorded before per-check rows, audit off,
        not reached (and what stopped it) or not recorded."""
        if verdict.get("cannot_verify"):
            return "no_sandbox", T["no_sandbox"], "warn"
        if verdict.get("checks") is None:  # a verdict recorded before per-check rows existed
            return "no_detail", T["no_detail_passed" if verdict.get("passed") else "no_detail_failed"], "muted"
        if c.needs_audit and audit_on is False:
            return "audit_off", T["audit_off"], "muted"
        reached = not wrapper_stopped and not index > first_stage_stop if group == "stage" else True
        if not reached:
            return "not_reached", T["not_reached"].format(check=stopped_by), "muted"
        return "not_recorded", T["not_recorded"], "muted"

    def unreported(c: Check, index: int, group: str) -> tuple[str, str, str]:
        """The state, text and tone for a check the verdict did not report: no sandbox, recorded before per-
        check rows, not reached (and what stopped it) or pending."""
        if verdict is not None:
            return recorded_unreported(verdict, c, index, group)
        if policy == "off":
            mode = mode_label or T["policy_off_mode_fallback"]
            in_turn = IN_TURN_CHECKS.get(c.id) if provider == "claude" else None
            if in_turn:
                return "in_turn", T[f"in_turn_{in_turn[0]}"].format(mode=mode), "muted"
            return "policy_off", T["policy_off"].format(mode=mode), "muted"
        if stage_status == "approved":
            return "approved_earlier", T["approved_earlier"], "muted"
        if c.needs_audit and audit_on is False:
            return "audit_off", T["audit_off"], "muted"
        return "will_run", T["will_run"], "muted"

    def row(c: Check, index: int, group: str) -> dict[str, Any]:
        """One check's row: its catalogue fields plus the reported status, or the unreported state."""
        base = {"id": c.id, "label": c.label, "description": c.description, "mode": c.mode,
                "condition": c.condition, "group": group, "lap_note": lap_note}
        r = reported.get(c.id)
        if r is None:
            state, text, tone = unreported(c, index, group)
            return {**base, "state": state, "text": text, "tone": tone, "detail": None, "uncatalogued": False}
        # An advisory-mode check's failure doesn't block: amber, not red.
        if r["status"] == "failed" and c.mode == "advisory":
            text, tone = T["advisory_failed"], "warn"
        else:
            text, tone = T[r["status"]], _REPORTED_TONE[r["status"]]
        return {**base, "state": r["status"], "text": text, "tone": tone, "detail": r.get("detail"),
                "uncatalogued": bool(r.get("uncatalogued"))}

    rows = [row(c, i, "stage") for i, c in enumerate(checks)] + [row(c, i, "wrapper") for i, c in enumerate(wrapper_checks)]
    for r in reported_checks:  # reported ids the catalog doesn't know
        if r["id"] in catalog:
            continue
        rows.append({
            "id": r["id"], "label": r["id"], "description": "", "mode": "", "condition": "", "group": "uncatalogued",
            "lap_note": lap_note, "state": r["status"], "text": T[r["status"]], "tone": _REPORTED_TONE[r["status"]],
            "detail": r.get("detail"), "uncatalogued": True,
        })
    return rows


def _chain_stop(
    checks: tuple[Check, ...] | list[Check], wrapper_checks: tuple[Check, ...] | list[Check],
    catalog: dict[str, Check], reported_checks: list[dict[str, Any]],
) -> tuple[bool, float, str | None]:
    """_derive_rows: where the reported failures stop the chain -- (a wrapper check stopped it, the
    catalog index of the first stopping stage check or inf, the label naming what stopped it)."""
    # A reported failure stops the chain: a wrapper failure stops every stage row; a stage failure
    # stops the stage rows after it (catalog order). Collected checks count too -- a failed group
    # (e.g. plan's pre-checks) still ends the verify before the rows that need it. Only an
    # advisory-mode failure stops nothing.
    stoppers = [r for r in reported_checks if r["status"] in ("failed", "infra") and r["id"] in catalog and catalog[r["id"]].mode != "advisory"]
    wrapper_ids = {c.id for c in wrapper_checks}
    wrapper_stopped = any(r["id"] in wrapper_ids for r in stoppers)
    stage_index = {c.id: i for i, c in enumerate(checks)}
    first_stage_stop = min((stage_index[r["id"]] for r in stoppers if r["id"] in stage_index), default=math.inf)
    # Named in the not-reached text, so the "When it runs" column never has to describe the chain.
    # Stage rows are numbered per section (_render_row), so a stage stopper carries its "#n".
    wrapper_stopper = next((catalog[r["id"]].label for r in stoppers if r["id"] in wrapper_ids), None)
    stopped_by = wrapper_stopper or (
        f"#{first_stage_stop + 1} {checks[first_stage_stop].label}" if first_stage_stop != math.inf else None
    )
    return wrapper_stopped, first_stage_stop, stopped_by


def _cell(text: str, *, sub: str | None = None, badge: str | None = None, collapsible: bool = False, tone: str | None = None) -> dict[str, Any]:
    """A table cell for the gate screen: text with an optional sub-line, badge, tone and collapsible flag."""
    return {"text": text, "sub": sub, "badge": badge, "collapsible": collapsible, "tone": tone}


def _render_row(r: dict[str, Any], n: int, stats: dict[str, Any] | None) -> dict[str, Any]:
    """A derived row as the gate table renders it: numbered, with status, effect, when-it-runs and detail
    cells and the check's fail rate."""
    detail = r["detail"]
    fail_rate = None
    if stats and stats.get("fails", 0) > 0:
        fail_rate = GATE_TEXT["fail_rate"].format(pct=math.floor(stats["fail_rate"] * 100 + 0.5))
    return {
        "key": r["id"],
        "actions": [],
        "cells": {
            "n": _cell(str(n)),
            "check": _cell(r["label"], sub=fail_rate, badge=GATE_TEXT["uncatalogued_badge"] if r["uncatalogued"] else None),
            "what": _cell(r["description"]),
            "effect": _cell(GATE_TEXT["check_effect"].get(r["mode"], r["mode"])),
            # A Check's unconditional "always" means every run OF THIS GATE -- not every mode (a gate
            # that's off in YOLO never runs at all); say so instead of the bare word.
            "when": _cell(GATE_TEXT["when_always"] if r["condition"] == "always" else r["condition"]),
            "status": _cell(r["text"], sub=r["lap_note"], tone=r["tone"]),
            "detail": _cell(
                detail or "",
                collapsible=bool(detail) and (len(detail) > config.AIDW_GATE_DETAIL_INLINE_CHARS or "\n" in detail),
            ),
        },
    }


def _iso(when: Any) -> str | None:
    """created_at is naive-UTC DATETIME2; say so, or the browser reads it as local time."""
    if isinstance(when, datetime):
        return (when if when.tzinfo else when.replace(tzinfo=UTC)).isoformat()
    return str(when) if when is not None else None


def attempt_id(a: dict[str, Any]) -> str:
    """A stable id for one verification attempt: stage, run and attempt number."""
    return f"{a['stage']}:{a['run_id']}:{a['attempt']}"


def _section_facts(
    verdict: dict[str, Any] | None, gt: dict[str, Any], mode_label: Any, policy: Any, attempt: dict[str, Any] | None,
    view: dict[str, Any],
) -> list[str]:
    """_section: the mode, policy, lap and verdict fact lines."""
    verdict_key = "none" if verdict is None else "cannot_verify" if verdict.get("cannot_verify") else "passed" if verdict.get("passed") else "failed"
    facts = [gt["mode"].format(mode=mode_label or gt["mode_unknown"]), gt["policy"].format(policy=policy or gt["policy_none"])]
    if not attempt and view["max_laps"] > 0:
        facts.append(gt["lap"].format(lap=view["lap"], max=view["max_laps"]))
    facts.append(gt["verdict"].format(verdict=gt["verdict_values"][verdict_key]))
    return facts


def _attempt_options(
    has_live: bool, mine: list[dict[str, Any]], gt: dict[str, Any], idx: int | None, ids: list[str],
) -> list[dict[str, Any]]:
    """_section: the attempt picker options (latest first when there is a live verdict)."""
    options = []
    if has_live or not mine:
        options.append({"id": "", "label": gt["attempt_latest"], "time": None, "selected": idx is None})
    for i, a in enumerate(mine):
        options.append({
            "id": ids[i], "selected": idx == i, "time": _iso(a.get("created_at")),
            "label": gt["attempt_option"].format(n=i + 1, result=gt["attempt_result"]["passed" if a["stage_passed"] else "failed"]),
        })
    return options


def _row_groups(spec: Any, insights: dict[str, Any] | None, rows: list[dict[str, Any]], gt: dict[str, Any]) -> list[dict[str, Any]]:
    """_section: the check rows grouped stage / wrapper / uncatalogued, with their insight stats."""
    stats = {c["check_id"]: c for c in (insights or {}).get("checks", []) if c["stage"] == spec.key}
    groups = []
    for group in ("stage", "wrapper", "uncatalogued"):
        group_rows = [r for r in rows if r["group"] == group]
        if group_rows:
            groups.append({
                "heading": None if group == "stage" else gt["group_heading"][group],
                "rows": [_render_row(r, i + 1, stats.get(r["id"])) for i, r in enumerate(group_rows)],
            })
    return groups


def _live_feedback(live: dict[str, Any] | None, attempt: dict[str, Any] | None) -> Any:
    """_section: the live verdict's feedback -- only when no history attempt is shown and the live
    verdict failed."""
    return (live.get("feedback") or None) if not attempt and live is not None and not live.get("passed") else None


def _section(view: dict[str, Any], *, mode: str | None, attempts: list[dict[str, Any]], insights: dict[str, Any] | None, selected: str | None, pipeline: Pipeline, provider: str | None = None) -> dict[str, Any]:
    """The gate screen's section for one stage: facts, feedback, grouped check rows, the attempt picker and
    actions, for the selected attempt or the live one."""
    gt = GATE_TEXT
    spec = view["spec"]
    mine = [a for a in attempts if a["stage"] == spec.key]
    has_live = view["verdict"] is not None
    ids = [attempt_id(a) for a in mine]
    # No live verdict (stage approved earlier, or reset by a rewind/new run): default to the newest
    # recorded attempt rather than a table of "not re-verified" rows the user must click away from.
    idx = ids.index(selected) if selected in ids else (len(mine) - 1 if not has_live and mine else None)
    attempt = mine[idx] if idx is not None else None

    shown_mode = attempt["code_gen_mode"] if attempt else mode
    mode_label, audit_on = _mode_facts(shown_mode, pipeline)
    policy = attempt["policy"] if attempt else view["policy"]
    verdict = {"passed": attempt["stage_passed"], "checks": attempt["checks"]} if attempt else view["verdict"]
    rows = _derive_rows(
        checks=spec.gate.checks,
        # The wrapper rows come from the verify node; an after-submit gate (tech-stack) runs its
        # checks inside the review gate instead, so they would only ever read "Not recorded" there.
        wrapper_checks=() if spec.gate.timing == "after_submit" else pipeline.wrapper_checks,
        verdict=verdict, policy=policy, mode_label=mode_label, audit_on=audit_on,
        stage_status=None if attempt else view["stage_status"], lap=view["lap"], provider=provider,
    )
    facts = _section_facts(verdict, gt, mode_label, policy, attempt, view)

    options = _attempt_options(has_live, mine, gt, idx, ids)

    groups = _row_groups(spec, insights, rows, gt)
    return {
        "key": spec.key,
        "heading": GATE_TEXT["section_stage"].format(stage=spec.label),
        "facts": facts,
        "feedback": _live_feedback(view["verdict"], attempt),
        "attempts": {"label": gt["attempt"], "disabled": not mine, "options": options},
        "groups": groups,
        "actions": [],
    }


def _placement_section(view: dict[str, Any], *, mode: str | None, pipeline: Pipeline) -> dict[str, Any]:
    """A rebuild placement's section: its latest lap's recorded rows (no attempt history)."""
    gt = GATE_TEXT
    mode_label, audit_on = _mode_facts(mode, pipeline)
    verdict = view["verdict"]
    rows = _derive_rows(
        checks=view["checks"], wrapper_checks=(), verdict=verdict, policy=view["policy"], mode_label=mode_label,
        audit_on=audit_on, stage_status=None, lap=view["lap"],
    )
    verdict_key = "none" if verdict is None else "cannot_verify" if verdict.get("cannot_verify") else "passed" if verdict.get("passed") else "failed"
    facts = [gt["verdict"].format(verdict=gt["verdict_values"][verdict_key])]
    # Fix laps only once one has run: an escalation resets the counter, so "lap 0" means nothing.
    if view["max_laps"] > 0 and view["lap"] > 0:
        facts.insert(0, gt["lap"].format(lap=view["lap"], max=view["max_laps"]))
    if view.get("stale_at") is not None:
        at = gt["stale_attempt_at"].format(time=view["stale_at"][11:16]) if len(view["stale_at"]) >= 16 else ""
        facts.insert(0, gt["stale_attempt"].format(at=at))
    return {
        "key": view["key"],
        "heading": view["label"],
        "facts": facts,
        "feedback": view["feedback"],
        "attempts": {"label": gt["attempt"], "disabled": True, "options": [
            {"id": "", "label": gt["attempt_latest"], "time": None, "selected": True},
        ]},
        "groups": [{"heading": None, "rows": [_render_row(r, i + 1, None) for i, r in enumerate(rows)]}],
        "actions": [],
    }


def _attach_recovery(sections: list[dict[str, Any]], failure: dict[str, Any], pipeline: Pipeline) -> None:
    """Puts the run failure's recovery actions on the failed check's row -- or, when no row
    recorded it (a lap recorded before per-check rows existed), on its section. A rebuild check
    (or a check that never ran for lack of a sandbox) can be retried in place: its stage stays
    approved. The full redo of the stage is offered beside it, as the secondary choice."""
    failed_at = failure.get("stage")
    section = next((s for s in sections if s["key"] == failed_at), None)
    if section is None:
        return
    stage = pipeline.label(pipeline.failure_stage_map.get(failed_at, failed_at))
    retry = failed_at in {p["rebuild_key"] for p in pipeline.rebuild_placements} or failure.get("type") == "cannot_verify"
    actions = (
        [{"id": "retry", "label": GATE_TEXT["action_retry"], "style": "primary"},
         {"id": "redo", "label": GATE_TEXT["action_redo_link"].format(stage=stage), "style": "link"}]
        if retry else [{"id": "redo", "label": GATE_TEXT["action_redo"].format(stage=stage), "style": "primary"}]
    )
    rows = [r for g in section["groups"] for r in g["rows"]]
    failed_row = next((r for r in rows if r["cells"]["status"]["tone"] == "fail"), None)
    (failed_row if failed_row is not None else section)["actions"] = actions


def build_gate_screen(
    state: dict[str, Any], tab_id: str, *, code_gen_mode: str | None, running: dict[str, str], interrupts: list[Any],
    attempts: list[dict[str, Any]], insights: dict[str, Any] | None, attempt: str | None = None,
    pipeline: Pipeline = PIPELINE,
) -> dict[str, Any] | None:
    """A tab's gate screen; None for an unknown tab or one that gates nothing. `attempt` is an
    option id from a previous response (`<stage>:<run_id>:<attempt>`); it only applies to the
    section of that stage."""
    tab = next((t for t in pipeline.tabs if t.id == tab_id), None)
    built = _gate_views(tab, state, code_gen_mode, running, interrupts, pipeline) if tab else None
    if built is None:
        return None
    views, name = built
    placements = _placement_views(tab, state, running, pipeline)
    sections = []
    for v in views:
        sections.append(_section(
            v, mode=code_gen_mode, attempts=attempts, insights=insights, selected=attempt, pipeline=pipeline,
            provider=state.get("provider"),
        ))
        sections += [_placement_section(pv, mode=code_gen_mode, pipeline=pipeline) for pv in placements if pv["after"] == v["spec"].key]
    if len(sections) > 1:
        for n, s in enumerate(sections, start=1):
            s["heading"] = GATE_TEXT["section_numbered"].format(n=n, heading=s["heading"])
    if state.get("run_failure"):
        _attach_recovery(sections, state["run_failure"], pipeline)
    return {
        "title": GATE_TEXT["title"].format(name=name),
        "subtitle": GATE_TEXT["subtitle"],
        "legend": GATE_TEXT["legend"],
        "columns": [{"key": c["key"], "label": c["label"], "style": c["style"]} for c in GATE_TEXT["columns"]],
        "sections": sections,
    }


def _demo_row_states_ported_retired():

    """Self-check part 1: row states, the not-reached chain and stage icons; returns the helpers later parts
    use."""
    T = GATE_TEXT["row_status"]

    # -- row states (ported from the retired scripts/check-gate-rows.mjs) --
    def chk(id_: str, mode: str = "blocking", needs_audit: bool = False) -> Check:
        """A minimal check with the given id, mode and audit flag."""
        return Check(id_, id_, "", mode, "always", needs_audit)  # type: ignore[arg-type]

    checks = [chk("a"), chk("b"), chk("c", "collected"), chk("aud", "collected", True)]
    wrapper = [chk("wrapper.sandbox")]
    base: dict[str, Any] = dict(checks=checks, wrapper_checks=wrapper, verdict=None, policy="blocking",
                                mode_label="Yolo", audit_on=True, stage_status="not_started", lap=1)
    seen_rows: list[dict[str, Any]] = []

    def derive(**over: Any) -> list[dict[str, Any]]:
        """Rows derived with the fixture defaults overridden, also kept for later assertions."""
        rows = _derive_rows(**{**base, **over})
        seen_rows.extend(rows)
        return rows

    def states(**over: Any) -> dict[str, str]:
        """Each derived row's state by check id."""
        return {r["id"]: r["state"] for r in derive(**over)}

    def rep(id_: str, status: str) -> dict[str, Any]:
        """A reported check result with the given status."""
        return {"id": id_, "status": status, "detail": None, "source": "x"}

    assert states() == {"a": "will_run", "b": "will_run", "c": "will_run", "aud": "will_run", "wrapper.sandbox": "will_run"}
    assert states(policy="off")["a"] == "policy_off"
    assert derive(policy="off")[0]["text"] == T["policy_off"].format(mode="Yolo")
    assert derive(policy="off", mode_label=None)[0]["text"] == T["policy_off"].format(mode=T["policy_off_mode_fallback"])
    assert states(audit_on=False)["aud"] == "audit_off"
    # approved with no verdict -> "approved earlier"
    assert states(stage_status="approved")["a"] == "approved_earlier"
    # Reported rows win (even over policy off); a blocking failure -> later rows not reached.
    failed_b = {"passed": False, "checks": [rep("wrapper.sandbox", "passed"), rep("a", "passed"), rep("b", "failed")]}
    assert states(verdict=failed_b, policy="off") == {"a": "passed", "b": "failed", "c": "not_reached", "aud": "not_reached", "wrapper.sandbox": "passed"}
    assert states(verdict={"passed": True, "checks": [rep("b", "passed")]}) == {
        "a": "not_recorded", "b": "passed", "c": "not_recorded", "aud": "not_recorded", "wrapper.sandbox": "not_recorded"}
    # A wrapper failure stops every stage row; a collected failure stops the rows after it, never
    # the ones before; an advisory-mode failure stops nothing.
    assert states(verdict={"passed": False, "checks": [rep("wrapper.sandbox", "failed")]})["a"] == "not_reached"
    collected_c = states(verdict={"passed": False, "checks": [rep("c", "failed")]})
    assert (collected_c["a"], collected_c["aud"]) == ("not_recorded", "not_reached"), collected_c
    # The not-reached text names the stopper: a stage row by its "#n", a wrapper row by label.
    texts = {r["id"]: r["text"] for r in derive(verdict={"passed": False, "checks": [rep("c", "failed")]})}
    assert texts["aud"] == T["not_reached"].format(check="#3 c"), texts
    texts = {r["id"]: r["text"] for r in derive(verdict={"passed": False, "checks": [rep("wrapper.sandbox", "infra")]})}
    assert texts["a"] == T["not_reached"].format(check="wrapper.sandbox"), texts
    assert states(checks=[chk("adv", "advisory"), chk("z")], verdict={"passed": True, "checks": [rep("adv", "failed")]})["z"] == "not_recorded"
    # Pre-feature verdict (no checks key), cannot_verify.
    assert states(verdict={"passed": False})["a"] == "no_detail"
    assert derive(verdict={"passed": True})[0]["text"] == T["no_detail_passed"]
    assert derive(verdict={"passed": False})[0]["text"] == T["no_detail_failed"]
    assert states(verdict={"passed": False, "cannot_verify": True, "checks": []})["a"] == "no_sandbox"
    assert states(verdict={"passed": True, "checks": []}, audit_on=False)["aud"] == "audit_off"
    # Redraft in progress labels every row with the lap.
    assert all(r["lap_note"] == T["lap_note"].format(lap=2) for r in derive(verdict=failed_b, stage_status="drafting", lap=2))
    assert all(r["lap_note"] is None for r in derive(verdict=failed_b, stage_status="ready_for_review", lap=2))
    # Unknown reported id -> its own uncatalogued row; advisory-mode failure is amber.
    extra = derive(checks=[chk("adv", "advisory"), chk("i"), chk("s"), chk("h")], verdict={"passed": True, "checks": [
        rep("adv", "failed"), rep("new.one", "failed"), rep("i", "infra"), rep("s", "skipped"), rep("h", "advisory")]})
    by_id = {r["id"]: r for r in extra}
    assert by_id["new.one"]["group"] == "uncatalogued" and by_id["new.one"]["uncatalogued"] is True
    assert (by_id["adv"]["tone"], by_id["adv"]["text"]) == ("warn", T["advisory_failed"])
    for id_, s in (("i", "infra"), ("s", "skipped"), ("h", "advisory")):
        assert by_id[id_]["text"] == T[s]
    for r in seen_rows:
        assert r["text"] and "{" not in r["text"], r
    # A gate that's off in this mode, for a check a Stop hook still runs while drafting (Claude only).
    hooked = next(iter(IN_TURN_CHECKS))
    hook_rows = {r["id"]: r for r in derive(checks=[chk(hooked), chk("unhooked")], policy="off", provider="claude")}
    def _demo_row_states_ported_retired_part2() -> None:
        """_demo_row_states_ported_retired, continued: icon states (the old stageView)."""
        nonlocal s
        assert hook_rows[hooked]["state"] == "in_turn" and "while drafting" in hook_rows[hooked]["text"], hook_rows[hooked]
        assert hook_rows["unhooked"]["state"] == "policy_off"
        assert {r["id"]: r["state"] for r in derive(checks=[chk(hooked)], policy="off", provider="copilot")}[hooked] == "policy_off"
        exercised = {r["state"] for r in seen_rows}
        for s in ("will_run", "policy_off", "in_turn", "audit_off", "approved_earlier", "passed", "failed", "infra", "skipped",
                  "advisory", "not_reached", "not_recorded", "no_detail", "no_sandbox"):
            assert s in exercised, f"state {s} never exercised"

        # -- icon states (the old stageView) --
        p = PIPELINE
        code = p.stage("minimal-code-to-green")
        plan = p.stage("plan")
        assert code is not None and plan is not None and code.gate and plan.gate

        def icon(spec: Any, st: dict[str, Any] | None, mode: str | None = "draft_verify", running: dict[str, str] | None = None, interrupts: list[Any] | None = None) -> tuple[str, str]:
            """A stage's (status, status text) for the given state, mode, running stages and interrupts."""
            v = _stage_view(spec, {"stages": {spec.key: st} if st else {}}, mode, running or {}, interrupts or [])
            return v["status"], v["status_text"]

        I = GATE_TEXT["icon_status"]
        assert icon(plan, {"status": "drafting"}, running={"plan": "verify"})[0] == "verifying"
        assert icon(plan, {"status": "drafting"}, running={"plan": "draft"})[0] == "not_run"
        assert icon(plan, {"last_verification": {"passed": False, "cannot_verify": True}}) == ("warn", I["no_sandbox"])
        assert icon(plan, {"status": "approved", "last_verification": {"passed": True}}) == ("passed", I["passed"])
        assert icon(plan, {"status": "ready_for_review", "last_verification": {"passed": True}}) == ("warn", I["awaiting_approval"])
        assert not code.gate is None and not code.requires_human_gate
        assert icon(code, {"status": "ready_for_review", "last_verification": {"passed": True}})[0] == "passed"
        assert icon(plan, {"last_verification": {"passed": False}}) == ("failed", I["failed"])
        return T, p, code, plan, I, icon
    return _demo_row_states_ported_retired_part2()


def _demo_tech_stack_s_reopened(p, icon, I, code, plan):
    """Self-check part 2: advisory failures, reopened stages and the tab strip's shape and order."""
    import json
    from types import SimpleNamespace
    adv_spec, adv_mode = next((s, m) for s in p.stages if s.gate for m, pol in s.gate.policy.items() if pol == "advisory")
    assert icon(adv_spec, {"last_verification": {"passed": False}}, mode=adv_mode) == ("warn", I["advisory_failure"])
    assert code.gate.policy["yolo"] == "off" and icon(code, {"status": "not_started"}, mode="yolo")[0] == "off"
    assert icon(plan, {"status": "not_started"}, mode=None)[0] == "unknown"
    assert icon(plan, {"status": "approved"}) == ("passed", I["approved_earlier"])
    assert icon(plan, {"status": "not_started"})[0] == "not_run"
    # Tech-stack's reopened gate: the interrupt payload's verdict + its own attempt counter win.
    ts = p.stage("tech-stack")
    iv = {"passed": False, "feedback": "langs", "checks": [{"id": "x", "status": "failed"}], "attempts": 2, "max_attempts": 3}
    v = _stage_view(ts, {"stages": {"tech-stack": {"status": "ready_for_review", "verify_cycle_count": 0}}}, "draft_verify", {}, [{"stage": "tech-stack", "verification": iv}])
    assert (v["status"], v["lap"], v["max_laps"], v["verdict"]) == ("failed", 2, 3, iv), v
    assert _stage_view(ts, {"stages": {}}, "draft_verify", {}, [{"stage": "plan", "verification": iv}])["verdict"] is None

    # -- running phases --
    ev = lambda run, stage, node, kind: SimpleNamespace(run_id=run, stage=stage, node=node, type=kind)  # noqa: E731
    events = [ev("r1", "plan", "verify", "node_started"), ev("r2", "spec", "draft", "node_started"),
              ev("r2", "plan", "verify", "node_started"), ev("r2", "plan", "draft", "node_finished")]
    assert running_phases(events, True) == {"spec": "draft", "plan": "verify"}
    assert running_phases(events + [ev("r2", "plan", "verify", "node_finished")], None) == {"spec": "draft"}
    assert running_phases(events, False) == {}

    # -- tab strip: gate icons --
    stages = {k: {"status": "not_started", "last_verification": None} for k in p.order}
    stages["plan"] = {"status": "approved", "last_verification": {"passed": True, "checks": []}}
    stages["specification"] = {"status": "drafting", "last_verification": {"passed": False, "checks": [], "feedback": "fix it"}, "verify_cycle_count": 2, "max_verify_cycles": 3}
    state = {"stages": stages}

    def strip(st: dict[str, Any], *, mode: str | None = "draft_verify", running: dict[str, str] | None = None,
              current_stage: str | None = None) -> dict[str, dict[str, Any]]:
        """The built tab strip by tab id, after checking it serialises and follows the descriptor's order and
        fields."""
        built = build_tab_strip(st, code_gen_mode=mode, running=running or {}, interrupts=[], current_stage=current_stage)
        json.dumps(built)
        assert [t["tab_id"] for t in built["tabs"]] == [t.id for t in p.tabs], "descriptor order"
        assert all(set(t) == {"tab_id", "label", "enabled", "tone", "gate"} for t in built["tabs"])
        return {t["tab_id"]: t for t in built["tabs"]}

    summ = strip(state)
    by_tab = {k: t["gate"]["icon"] for k, t in summ.items() if t["gate"] is not None}
    gated_tabs = {t.id for t in p.tabs if any(p.stage(k) and p.stage(k).gate for k in t.stage_keys)}  # type: ignore[union-attr]
    def _demo_tech_stack_s_reopened_part2() -> None:
        """_demo_tech_stack_s_reopened, continued: the requirements-prd round's verify (2026-10-02) gives the Requirements tab a gate button; Untouched optional brownfield-spec is dropped: the label names...."""
        assert set(by_tab) == gated_tabs and {"tech-stack", "specification", "plan", "tests", "code", "quality", "report"} <= gated_tabs, by_tab
        assert summ["overview"]["gate"] is None
        # The requirements-prd round's verify (2026-10-02) gives the Requirements tab a gate button.
        assert "requirements" in by_tab and by_tab["requirements"]["label"].startswith("Requirements PRD verification"), by_tab
        assert summ["plan"]["label"] == "Plan"
        assert by_tab["plan"]["tone"] == "passed" and by_tab["plan"]["badge"] == ""
        assert by_tab["specification"]["tone"] == "failed" and by_tab["specification"]["badge"] == "✕"
        # Untouched optional brownfield-spec is dropped: the label names the one shown stage.
        assert by_tab["specification"]["label"].startswith(p.stage("specification").label + " verification"), by_tab  # type: ignore[union-attr]
        assert by_tab["tests"]["tone"] == "not_run"
        assert strip(state, running={"plan": "verify"})["plan"]["gate"]["icon"]["tone"] == "verifying"
        # All stages untouched -> every gated stage listed (Quality's two stages -> the tab's label).
        quality = strip({"stages": {}}, mode=None)["quality"]["gate"]["icon"]
        assert quality["tone"] == "unknown" and quality["label"].startswith("Quality verification: mode unknown,"), quality

        # -- tab strip: enabled + tone (the frontend's old tabEnabled/stageGroupDot) --
        def enabled(**kw: Any) -> set[str]:
            """The ids of the enabled tabs."""
            return {k for k, t in strip(**kw).items() if t["enabled"]}

        def tones(**kw: Any) -> dict[str, str]:
            """Each tab's tone by id."""
            return {k: t["tone"] for k, t in strip(**kw).items()}

        first, *_ = p.tabs
        stageless = {t.id for t in p.tabs if not t.stage_keys}
        # Fresh session: only the landing tab and stage-less tabs (Overview) open; no colours.
        assert enabled(st={}) == {first.id} | stageless == {"tech-stack", "overview"}
        assert set(tones(st={}).values()) == {"none"}
        pristine = {"stages": {k: {"status": "not_started"} for k in p.order}}
        return iv, state, strip, first, stageless, enabled, tones, pristine
    return _demo_tech_stack_s_reopened_part2()


def _demo_first_tab_open_even(enabled, stageless, pristine, first, tones, p, state):
    """Self-check part 3: which tabs are enabled and how they are toned as a run progresses."""
    import json
    assert enabled(st=pristine) == {first.id} | stageless and set(tones(st=pristine).values()) == {"none"}
    # The first tab is open even when nothing about it says so.
    assert "tech-stack" in enabled(st={"stages": {"tech-stack": {"status": "not_started"}}})
    # Tech stack first: Requirements opens once tech-stack is approved (enable_after), not before.
    ts_review = {"stages": {**pristine["stages"], "tech-stack": {"status": "ready_for_review"}}}
    assert "requirements" not in enabled(st=ts_review) and tones(st=ts_review)["tech-stack"] == "awaiting"
    ts_done = {"stages": {**pristine["stages"], "tech-stack": {"status": "approved", "last_verification": {"passed": True}}}}
    assert "requirements" in enabled(st=ts_done)
    assert tones(st=ts_done)["tech-stack"] == "done" and tones(st=ts_done)["requirements"] == "none"
    # Spec/Plan (enable_on_review) wait for a draft ready for review: drafting alone keeps them
    # shut (though running-toned), unlike an ordinary tab (Tests) which opens while drafting.
    spec_drafting = {"stages": {**ts_done["stages"], "specification": {"status": "drafting"}}}
    assert "specification" not in enabled(st=spec_drafting) and tones(st=spec_drafting)["specification"] == "running"
    assert "specification" not in enabled(st=spec_drafting, running={"specification": "draft"})
    assert "tests" in enabled(st={"stages": {"ac-to-tests": {"status": "drafting"}}})
    spec_ready = {"stages": {**ts_done["stages"], "specification": {"status": "ready_for_review", "ever_ready_for_review": True}}}
    assert "specification" in enabled(st=spec_ready) and tones(st=spec_ready)["specification"] == "awaiting"
    # ...ever_ready_for_review survives a redraft; clarifying questions open it too (amber).
    assert "specification" in enabled(st={"stages": {"specification": {"status": "drafting", "ever_ready_for_review": True}}})
    clarify = {"stages": {"plan": {"status": "needs_clarification", "clarifying_questions": ["q?"]}}}
    assert "plan" in enabled(st=clarify) and tones(st=clarify)["plan"] == "awaiting"
    assert "plan" not in enabled(st={"stages": {"plan": {"status": "needs_clarification", "clarifying_questions": []}}})
    # ...or current_stage PAST the tab's last stage (current_stage == plan can mean "plan drafting").
    assert "specification" not in enabled(st={}, current_stage="specification")
    assert {"specification"} <= enabled(st={}, current_stage="plan") and "plan" not in enabled(st={}, current_stage="plan")
    # Quality/Report open on their enable_state_keys alone.
    assert "quality" in enabled(st={"test_hardening": {}}) and "report" not in enabled(st={"test_hardening": {}})
    assert {"quality", "report"} <= enabled(st={"metrics_report": {"x": 1}})
    assert "quality" not in enabled(st={"test_hardening": None})
    # Report: done only once approved; a failed verdict is red under a blocking policy, not under
    # an advisory one, and never once approved.
    report_key = next(t for t in p.tabs if t.id == "report").stage_keys[0]
    def _demo_first_tab_open_even_part2() -> None:
        """_demo_first_tab_open_even, continued: quality is done only when every present stage is approved; ...but an optional stage the run skipped (untouched, BEFORE its approved sibling) doesn't hold."""
        adv_mode = next(m for m, pol in p.stage(report_key).gate.policy.items() if pol == "advisory")  # type: ignore[union-attr]
        blk_mode = next(m for m, pol in p.stage(report_key).gate.policy.items() if pol == "blocking")  # type: ignore[union-attr]
        failed_exit = {"stages": {report_key: {"status": "not_started", "last_verification": {"passed": False}}}}
        assert tones(st=failed_exit, mode=blk_mode)["report"] == "error"
        assert tones(st=failed_exit, mode=adv_mode)["report"] == "none"
        assert tones(st=failed_exit, mode=None)["report"] == "error", "mode unknown -> not advisory"
        assert tones(st={"stages": {report_key: {"status": "approved", "last_verification": {"passed": False}}}}, mode=blk_mode)["report"] == "done"
        assert tones(st={"stages": {report_key: {"status": "approved"}}})["report"] == "done"
        # Quality is done only when every present stage is approved.
        q_half = {"stages": {"remediation": {"status": "approved"}, "adversarial-compliance": {"status": "not_started"}}}
        assert tones(st=q_half)["quality"] == "none"
        # ...but an optional stage the run skipped (untouched, BEFORE its approved sibling) doesn't hold
        # the tab back: a new codebase's approved Specification/Plan read done despite brownfield-*.
        skipped = {"stages": {**pristine["stages"], "specification": {"status": "approved"}, "plan": {"status": "approved"}}}
        assert tones(st=skipped)["specification"] == tones(st=skipped)["plan"] == "done", tones(st=skipped)
        assert tones(st={"stages": {"remediation": {"status": "approved"}}})["quality"] == "done", "absent stages don't count"
        # Running wins: over an approved stage, and with no stage state at all (mid-run reattach),
        # where it also opens an ordinary tab.
        assert tones(st=ts_done, running={"tech-stack": "verify"})["tech-stack"] == "running"
        assert tones(st={}, running={"minimal-code-to-green": "draft"})["code"] == "running"
        assert "code" in enabled(st={}, running={"minimal-code-to-green": "draft"})
        assert tones(st={"stages": {"remediation": {"status": "approved"}, "adversarial-compliance": {"status": "drafting"}}})["quality"] == "running"
        # Durable current_stage (reattach gap: no stage state yet) opens every tab it has reached,
        # and a legacy "exit" sorts past every real stage.
        reattached = enabled(st={}, current_stage="minimal-code-to-green")
        assert {"requirements", "specification", "plan", "tests", "code"} <= reattached and not {"quality", "report"} & reattached, reattached
        assert enabled(st={}, current_stage="exit") == {t.id for t in p.tabs}
        assert enabled(st={}, current_stage="unknown-stage") == {first.id} | stageless

        # -- screens --
        assert build_gate_screen(state, "nope", code_gen_mode="draft_verify", running={}, interrupts=[], attempts=[], insights=None) is None
        assert build_gate_screen(state, "overview", code_gen_mode="draft_verify", running={}, interrupts=[], attempts=[], insights=None) is None
        spec_checks = p.stage("specification").gate.checks  # type: ignore[union-attr]
        t0 = datetime(2026, 9, 30, 12, 0)
        attempts = [
            {"run_id": "r1", "stage": "specification", "attempt": 1, "code_gen_mode": "yolo", "policy": "off", "stage_passed": False,
             "created_at": t0, "checks": [{"id": spec_checks[0].id, "status": "failed", "detail": "x" * 500, "source": "s"}]},
            {"run_id": "r1", "stage": "specification", "attempt": 2, "code_gen_mode": "draft_verify", "policy": "blocking", "stage_passed": True,
             "created_at": t0, "checks": [{"id": spec_checks[0].id, "status": "passed", "detail": "ok", "source": "s"}]},
            {"run_id": "r1", "stage": "plan", "attempt": 1, "code_gen_mode": "draft_verify", "policy": "blocking", "stage_passed": True, "created_at": t0, "checks": []},
        ]
        insights = {"checks": [{"check_id": spec_checks[0].id, "stage": "specification", "runs": 4, "fails": 1, "fail_rate": 0.25},
                               {"check_id": spec_checks[-1].id, "stage": "specification", "runs": 4, "fails": 0, "fail_rate": 0.0}]}
        kw: dict[str, Any] = dict(code_gen_mode="draft_verify", running={}, interrupts=[], attempts=attempts, insights=insights)
        screen = build_gate_screen(state, "specification", **kw)
        assert screen is not None
        json.dumps(screen)
        assert [c["key"] for c in screen["columns"]] == ["n", "check", "what", "effect", "when", "status", "detail"]
        assert [s["key"] for s in screen["sections"]] == ["specification"], "untouched brownfield-spec must be filtered"
        sec = screen["sections"][0]
        # Live verdict -> "Latest" offered and selected by default; lap fact + feedback shown; redraft lap note.
        opts = sec["attempts"]["options"]
        assert opts[0] == {"id": "", "label": GATE_TEXT["attempt_latest"], "time": None, "selected": True}, opts
        assert [o["id"] for o in opts[1:]] == ["specification:r1:1", "specification:r1:2"] and opts[1]["time"] == "2026-09-30T12:00:00+00:00"
        return kw, sec
    return _demo_first_tab_open_even_part2()


def _demo_selecting_attempt_own_mode(sec, T, state, kw, p, iv, strip):
    """Self-check part 4: a section's facts, feedback, groups and rows, and selecting an earlier attempt under
    its own mode."""
    assert GATE_TEXT["lap"].format(lap=2, max=3) in sec["facts"] and sec["feedback"] == "fix it"
    stage_rows = sec["groups"][0]["rows"]
    assert sec["groups"][0]["heading"] is None and sec["groups"][1]["heading"] == GATE_TEXT["group_heading"]["wrapper"]
    assert stage_rows[0]["cells"]["status"]["sub"] == T["lap_note"].format(lap=2)
    assert stage_rows[0]["cells"]["check"]["sub"] == GATE_TEXT["fail_rate"].format(pct=25)
    assert stage_rows[-1]["cells"]["check"]["sub"] is None, "fail-rate hint only when fails > 0"
    # Selecting attempt 1: its own mode/policy, no lap fact/feedback, collapsible long detail.
    sec1 = build_gate_screen(state, "specification", attempt="specification:r1:1", **kw)["sections"][0]  # type: ignore[index]
    assert [o["selected"] for o in sec1["attempts"]["options"]] == [False, True, False]
    assert sec1["facts"][:2] == [GATE_TEXT["mode"].format(mode=_mode_facts("yolo", p)[0]), GATE_TEXT["policy"].format(policy="off")]
    assert sec1["feedback"] is None and not any(f.startswith("lap ") for f in sec1["facts"])
    first = sec1["groups"][0]["rows"][0]["cells"]
    assert first["status"]["tone"] == "fail" and first["detail"]["collapsible"] is True and first["status"]["sub"] is None
    # No live verdict -> default to the newest attempt, no "Latest" option.
    plan_state = {"stages": {"plan": {"status": "approved", "last_verification": None}}}
    plan_sec = build_gate_screen(plan_state, "plan", **kw)["sections"][0]  # type: ignore[index]
    assert [(o["id"], o["selected"]) for o in plan_sec["attempts"]["options"]] == [("plan:r1:1", True)], plan_sec["attempts"]
    # ...and with no history either: "Latest" (disabled select), approved-earlier rows.
    plan_sec = build_gate_screen(plan_state, "plan", **{**kw, "attempts": []})["sections"][0]  # type: ignore[index]
    assert plan_sec["attempts"]["disabled"] and [o["id"] for o in plan_sec["attempts"]["options"]] == [""]
    def _demo_selecting_attempt_own_mode_part2() -> None:
        """_demo_selecting_attempt_own_mode, continued: after_submit gate (tech-stack): no wrapper group; reopened-gate verdict from the interrupt; Quality: once one of its two stages has progressed, only the...."""
        assert plan_sec["groups"][0]["rows"][0]["cells"]["status"]["text"] == T["approved_earlier"]
        # after_submit gate (tech-stack): no wrapper group; reopened-gate verdict from the interrupt.
        ts_screen = build_gate_screen({"stages": {"tech-stack": {"status": "ready_for_review"}}}, "tech-stack",
                                      **{**kw, "interrupts": [{"stage": "tech-stack", "verification": iv}]})
        assert ts_screen is not None and len(ts_screen["sections"][0]["groups"]) == 2, ts_screen["sections"][0]["groups"]
        assert ts_screen["sections"][0]["groups"][1]["heading"] == GATE_TEXT["group_heading"]["uncatalogued"]
        assert GATE_TEXT["lap"].format(lap=2, max=3) in ts_screen["sections"][0]["facts"]
        # Quality: once one of its two stages has progressed, only the touched one is listed.
        q_state = {"stages": {"remediation": {"status": "approved", "last_verification": {"passed": True, "checks": []}}}}
        q = build_gate_screen(q_state, "quality", **kw)
        assert q is not None and [s["key"] for s in q["sections"]] == ["remediation", "r_remediation"], [s["key"] for s in q["sections"]]

        # A failed rebuild check (the red gate after Tests): its own section on the Tests gate, the
        # icon goes red, and the failed ROW carries the recovery actions -- retry first, redo as a link.
        red_rows = [
            {"id": "rebuild.build", "status": "passed", "detail": None, "source": "s"},
            {"id": "rebuild.red_suites_start", "status": "passed", "detail": None, "source": "s"},
            {"id": "rebuild.red_planned_files", "status": "failed", "detail": "apps/web/b.spec.ts", "source": "s"},
        ]
        red_state = {
            "stages": {"ac-to-tests": {"status": "approved", "last_verification": {"passed": True, "checks": []}}},
            "rebuild": {"r_ac_to_tests": {"status": "failed", "fix_cycle_count": 0, "checks": red_rows, "last_stderr_tail": "x"}},
            "run_failure": {"stage": "r_ac_to_tests", "type": "rebuild_cap_exceeded"},
        }
        assert strip(red_state)["tests"]["gate"]["icon"]["tone"] == "failed"
        # A gate opens exactly when its tab does (Tests reached: open; Quality not reached: locked).
        assert strip(red_state)["tests"]["gate"]["enabled"] is True
        assert strip(red_state)["quality"]["gate"]["enabled"] is False
        red_screen = build_gate_screen(red_state, "tests", **kw)
        assert red_screen is not None and [s["key"] for s in red_screen["sections"]] == ["ac-to-tests", "r_ac_to_tests"]
        red_sec = red_screen["sections"][1]
        # Numbered by moment: what the stage wrote first, then the build check after it.
        assert red_screen["sections"][0]["heading"].startswith("1 · ") and "what it wrote" in red_screen["sections"][0]["heading"]
        assert red_sec["heading"].startswith("2 · Red Gate") and "every one must fail" in red_sec["heading"], red_sec["heading"]
        by_key = {r["key"]: r for r in red_sec["groups"][0]["rows"]}
        assert [a["id"] for a in by_key["rebuild.red_planned_files"]["actions"]] == ["retry", "redo"], by_key
        return red_rows, red_state, red_sec, by_key
    return _demo_selecting_attempt_own_mode_part2()


def _demo_always_shown_what_means(red_sec, by_key, red_rows, red_state, strip, kw, p):
    """Self-check part 5: rebuild rows, actions, and how each check's when-it-runs text is worded."""
    assert not by_key["rebuild.build"]["actions"] and not red_sec["actions"]
    assert by_key["rebuild.red_none_pass"]["cells"]["status"]["text"].startswith("Not reached")
    # "always" is shown as what it means -- every run of this gate, never "regardless of mode".
    assert by_key["rebuild.build"]["cells"]["when"]["text"] == GATE_TEXT["when_always"]
    # A lap recorded before per-check rows existed: the actions sit on the section instead.
    # A result from an EARLIER attempt (a resume reuses run_id; intake stamps each attempt): still
    # shown, labelled with when it ran, but it no longer colours the gate icon.
    earlier = {"status": "failed", "fix_cycle_count": 0, "checks": red_rows, "last_stderr_tail": "x",
               "attempt_started_at": "2026-10-02T02:40:00+00:00", "checked_at": "2026-10-02T03:22:19+00:00"}
    resumed = {**red_state, "run_failure": None, "attempt_started_at": "2026-10-02T16:45:00+00:00",
               "rebuild": {"r_ac_to_tests": earlier}}
    assert strip(resumed)["tests"]["gate"]["icon"]["tone"] != "failed", strip(resumed)["tests"]["gate"]
    stale_facts = build_gate_screen(resumed, "tests", **kw)["sections"][1]["facts"]  # type: ignore[index]
    assert stale_facts[0] == GATE_TEXT["stale_attempt"].format(at=GATE_TEXT["stale_attempt_at"].format(time="03:22")), stale_facts
    # Recorded in THIS attempt: no label, and it colours the icon as before.
    current = {**resumed, "rebuild": {"r_ac_to_tests": {**earlier, "attempt_started_at": "2026-10-02T16:45:00+00:00"}}}
    assert strip(current)["tests"]["gate"]["icon"]["tone"] == "failed"
    assert not any("previous attempt" in f for f in build_gate_screen(current, "tests", **kw)["sections"][1]["facts"])  # type: ignore[index]
    # A record with no stamp on a stamped thread predates stamping, so it can only be earlier...
    unstamped = {**resumed, "rebuild": {"r_ac_to_tests": {k: v for k, v in earlier.items() if k not in ("attempt_started_at", "checked_at")}}}
    assert build_gate_screen(unstamped, "tests", **kw)["sections"][1]["facts"][0] == GATE_TEXT["stale_attempt"].format(at="")  # type: ignore[index]
    # ...but a thread that was never stamped (pre-stamping session) reads exactly as before.
    assert strip(red_state)["tests"]["gate"]["icon"]["tone"] == "failed"
    legacy = {**red_state, "rebuild": {"r_ac_to_tests": {"status": "failed", "fix_cycle_count": 0}}}
    legacy_sec = build_gate_screen(legacy, "tests", **kw)["sections"][1]  # type: ignore[index]
    assert [a["id"] for a in legacy_sec["actions"]] == ["retry", "redo"], legacy_sec["actions"]
    # r_report (the report gate's build after each fix lap) failed: the Report gate's run notice
    # sends the user there, so its section carries the failed row and Retry/Redo like any placement.
    # Before any fix lap ran there is nothing to show.
    report_state = {
        "stages": {"metrics-exit": {"status": "approved", "last_verification": {"passed": True, "checks": []}}},
        "rebuild": {"r_report": {"status": "failed", "fix_cycle_count": 2, "last_stderr_tail": "tsc: 3 errors",
                                 "checks": [{"id": "rebuild.build", "status": "failed", "detail": "tsc", "source": "s"}]}},
        "run_failure": {"stage": "r_report", "type": "rebuild_cap_exceeded"},
    }
    assert p.failure_gate("r_report") == {"tab_id": "report", "button": "Open Report gate"}
    report_screen = build_gate_screen(report_state, "report", **kw)
    assert report_screen is not None and [s["key"] for s in report_screen["sections"]] == ["metrics-exit", "r_report"], report_screen
    report_sec = report_screen["sections"][1]
    assert report_sec["heading"].startswith("2 · Report fix") and "fix lap" in report_sec["heading"], report_sec["heading"]
    report_rows = {r["key"]: r for r in report_sec["groups"][0]["rows"]}
    assert [a["id"] for a in report_rows["rebuild.build"]["actions"]] == ["retry", "redo"], report_rows
    def _demo_always_shown_what_means_part2() -> None:
        """_demo_always_shown_what_means, continued: A stage's own verify failure: only the redo, on its failed row; The run notice: failed at a gate -> open it; failed elsewhere -> Overview; stopped -> resume."""
        assert strip(report_state)["report"]["gate"]["icon"]["tone"] == "failed"
        no_lap = {**report_state, "rebuild": {}, "run_failure": None}
        assert [s["key"] for s in build_gate_screen(no_lap, "report", **kw)["sections"]] == ["metrics-exit"]  # type: ignore[index]
        # A stage's own verify failure: only the redo, on its failed row.
        stage_fail = {"stages": {"plan": {"status": "ready_for_review", "last_verification": {"passed": False, "checks": [
            {"id": p.stage("plan").gate.checks[0].id, "status": "failed", "detail": "x", "source": "s"}]}}},  # type: ignore[union-attr]
            "run_failure": {"stage": "plan", "type": "verification_cap_exceeded"}}
        plan_rows = build_gate_screen(stage_fail, "plan", **{**kw, "attempts": []})["sections"][0]["groups"][0]["rows"]  # type: ignore[index]
        assert [a["id"] for a in plan_rows[0]["actions"]] == ["redo"], plan_rows[0]

        # The run notice: failed at a gate -> open it; failed elsewhere -> Overview; stopped -> resume.
        n = run_notice(status="failed", interrupted=False, failure_stage="r_ac_to_tests", current_stage="metrics-exit")
        assert n is not None and n["tone"] == "error" and n["action"] == {"id": "open_gate", "label": "Open Tests gate", "tab_id": "tests"}, n
        assert "Red Gate" in n["text"], n
        n = run_notice(status="failed", interrupted=False, failure_stage="e2e", current_stage="metrics-exit")
        assert n is not None and n["action"]["id"] == "open_overview", n
        n = run_notice(status="in_progress", interrupted=True, failure_stage=None, current_stage="minimal-code-to-green")
        assert n is not None and n["action"]["id"] == "resume" and p.label("minimal-code-to-green") in n["text"], n
        assert "still active" not in n["text"]
        assert run_notice(status="in_progress", interrupted=False, failure_stage=None, current_stage="plan") is None
        assert run_notice(status="completed", interrupted=False, failure_stage=None, current_stage="metrics-exit") is None

        # The workspace notice: only an open session idling with no container -- never a stopped run
        # (run_notice owns that), a live container, an attached run, or a finished session.
        w = workspace_notice(status="in_progress", container_alive=False, run_active=False, interrupted=False)
        assert w is not None and w["tone"] == "info" and w["action"]["id"] == "reconnect", w
        assert f"{round(config.SANDBOX_IDLE_TIMEOUT_SECONDS / 60)} minutes" in w["text"], w
        for kw_w in ({"container_alive": True}, {"run_active": True}, {"interrupted": True}, {"status": "failed"}):
            args = {"status": "in_progress", "container_alive": False, "run_active": False, "interrupted": False, **kw_w}
            assert workspace_notice(**args) is None, kw_w  # type: ignore[arg-type]
    _demo_always_shown_what_means_part2()


def _demo_check_mode_reported_status(p):
    # Every check mode / reported status has copy.
    """Self-check end: every check mode and reported status has copy."""
    all_checks = [*p.wrapper_checks, *(c for s in p.stages if s.gate for c in s.gate.checks)]
    assert {c.mode for c in all_checks} <= set(GATE_TEXT["check_effect"]), "a check mode has no Effect text"
    assert set(_STATUS_RANK) == set(GATE_TEXT["icon_badge"]) <= set(GATE_TEXT["icon_status"])
    print("gate_view self-check: all assertions passed")


def _demo() -> None:
    """`cd agent && uv run python -m src.gate_view`. No DB, no network."""
    T, p, code, plan, I, icon = _demo_row_states_ported_retired()
    iv, state, strip, first, stageless, enabled, tones, pristine = _demo_tech_stack_s_reopened(p, icon, I, code, plan)
    kw, sec = _demo_first_tab_open_even(enabled, stageless, pristine, first, tones, p, state)
    red_rows, red_state, red_sec, by_key = _demo_selecting_attempt_own_mode(sec, T, state, kw, p, iv, strip)
    _demo_always_shown_what_means(red_sec, by_key, red_rows, red_state, strip, kw, p)

    _demo_check_mode_reported_status(p)


if __name__ == "__main__":
    _demo()
