"""Assembles metrics_report.ReportInputs for the full (run) scope -- the impure half of the report.

Trust rule (spec 6.1): every input comes from checkpointed graph state, this lap's in-memory
measurement (state["report_measurement"], written by metrics_compute), the gate's own results
(state["report_gate"]), the host-side run_event_store, the session row, or the repo's config list
(the DB, for the configuration notice). Never a repo file: the sandbox may be gone by the time
finalize runs, and the agent can write every file in it.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from appscan import zap_report

from . import (
    config_secrets, exit_criteria, sandbox_env, repo_design_settings, report_scores, repo_test_config, run_event_store,
    run_event_summary, session_store,
)
from .gates.checks import resolve_code_gen_mode
from .metrics_report import ModelSlots, ReportInputs
from .run_events import RunEvent, RunEventType
from .schemas import presence_values

logger = logging.getLogger(__name__)


def _pipeline_stages(state: dict) -> list[tuple[str, str | None]]:
    """The stages first-pass counts, each with its rebuild placement key (the `stages` argument of
    T5's run_event_summary.framework_context_from_events): verify on in this mode, and not
    metrics-exit -- the report's own stage, which drafts after the gate."""
    from . import graph  # local: graph -> exit_nodes -> this module

    return [
        (s.key, graph.POST_STAGE_REBUILD[s.key].key if s.key in graph.POST_STAGE_REBUILD else None)
        for s in graph.STAGES
        if s.key != "metrics-exit" and graph._stage_verify_enabled(state, s)  # noqa: SLF001
    ]


def code_risks(state: dict, measurement: dict, *, auth_check: dict | None, preserved: str | None = None,
               zap: dict | None = None) -> list[str]:
    """Code-found risks in spec 3.1 #10 order: quarantined flaky tests and accepted (dev-only, no-fix)
    vulnerabilities; then preserved sign-in (`preserved`: exit_criteria.sign_in_preserved_note -- the
    platform never probes an app's own sign-in, INT-11), unprobed routes, open divergences, stage
    limitations and the run's DESIGN.md notices. The model's own risk notes are appended by
    build_report, after these. `auth_check`
    is T6's probe (CriteriaInputs.auth_check: None when stamped with another lap or run), never the raw
    measurement's, so a stale probe never shows as a risk while criterion 7 reads not measured. `zap`
    is criterion 13's scan (CriteriaInputs.zap, stamped alike): the Low alerts its final, complete
    scan still reports were sent to the fixer and never block (plan 2026-11-02 rev 4 D3), so they are
    a named risk, after the route ones."""
    from .exit_nodes import _limitation_risk_notes  # local: exit_nodes imports this module

    flaky = sorted(f"Quarantined flaky test: {name}" for name in ((state.get("test_hardening") or {}).get("flake_quarantine") or {}))
    accepted = sorted(str(r) for r in measurement.get("risk_accepted") or [])
    routes = _route_risks(auth_check or {}) + _zap_low_risks(zap, measurement)
    divergences = _divergence_risks(state)
    return [
        *flaky, *accepted, *([preserved] if preserved else []), *routes,
        # The run's DESIGN.md notices: snapshot lint errors (design checks skipped), unusable assets.
        # Ahead of the divergences: the list is capped at RISKS_MAX, and a person must act on these.
        *repo_design_settings.design_notices(state.get("design")),
        *divergences, *sorted(_limitation_risk_notes(state.get("stages"))),
    ]


def _route_risks(auth: dict) -> list[str]:
    """The route probe's risks (T6's auth_check): the routes it could not decide, and the probes
    dropped over the cap."""
    inconclusive = sorted(str(v.get("route")) for v in auth.get("verdicts") or [] if v.get("verdict") == "inconclusive")
    routes = [f"Route security inconclusive on {len(inconclusive)} route(s): {', '.join(inconclusive)}"] if inconclusive else []
    if auth.get("dropped_over_cap"):
        routes.append(f"{auth['dropped_over_cap']} route probe(s) dropped over the probe cap")
    return routes


def _zap_low_risks(zap: dict | None, measurement: dict) -> list[str]:
    """Criterion 13's open ZAP Low alerts from a complete scan, as one risk naming the fix laps spent
    on them; [] when there are none or the scan was not complete."""
    lows = len(zap_report.fixable(zap, zap_report.LOW_RISKS)) if zap and zap.get("status") == "complete" else 0  # type: ignore[arg-type]
    if not lows:
        return []
    laps = int(((measurement.get("e2e") or {}).get("zap_low_fix_laps")) or 0)
    return [f"{lows} ZAP Low alert(s) still open after {laps} fix lap(s)"]


def _divergence_risks(state: dict) -> list[str]:
    """The adversarial-compliance stage's open divergence findings, one sorted line each."""
    compliance = ((state.get("stages") or {}).get("adversarial-compliance") or {}).get("approved_content") or {}
    return sorted(
        f"Open divergence {f.get('plan_reference') or '?'}: {f.get('description') or ''}"
        for f in presence_values(compliance.get("divergence_findings")) if isinstance(f, dict)
    )


def config_notice(
    waiting: Mapping[str, Sequence[str]], entries: list[dict[str, Any]] | None, *, run_id: str, branch: str = "",
    secrets_set: set[str] | None = None, not_applicable: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any] | None:
    """ReportInputs.config_notice (spec 2026-10-21 Goals 8-9), None when there is nothing to say. Each
    setting a waiting test waits on (every dep of one is blank for its run by construction,
    app_config.waiting_tests) is counted -- how many tests wait on it -- into one of two lists (I2):
    - fill_in: a blank value, an unset secret, an AI-proposed value no person confirmed -- a person
      fills it in or confirms it;
    - set_secrets: a secret that IS set (`secrets_set`, config_secrets.secret_names_set; None =
      unknown, so none) -- a unit or integration test never receives a secret (C1), so its tests
      wait whatever the value;
    - waiting_tests: every waiting test, by name;
    - not_applicable: every test not applicable while its setting is set (live fix 9), {test, names}:
      the `[config-unset:]` names only, never a value;
    - new_settings: every entry the AI added on this work branch (source ai, added_on `branch`) --
      this change's, from any run on it (I6); an entry stamped before added_on existed counts when
      this run added it (added_by run:<run_id>). Names and kinds only, uncapped;
    - proposed: every ordinary entry whose AI-proposed value no person has confirmed yet, with it.
    `entries` (the repo's list) None: unread, so the last two are empty. A secret's value is never
    read here (the list holds none anyway). Pure."""
    counts: dict[str, int] = {}
    for deps in waiting.values():
        for dep in dict.fromkeys(deps):
            counts[dep] = counts.get(dep, 0) + 1
    rows = entries or []
    is_set = secrets_set or set()
    notice = {
        "fill_in": [{"name": name, "tests": counts[name]} for name in sorted(counts) if name not in is_set],
        "set_secrets": [{"name": name, "tests": counts[name]} for name in sorted(counts) if name in is_set],
        "waiting_tests": sorted(waiting),
        "not_applicable": [{"test": test, "names": list(names)} for test, names in sorted((not_applicable or {}).items())],
        "new_settings": _new_settings(rows, run_id=run_id, branch=branch),
        "proposed": sorted(
            ({"name": sandbox_env.config_key_to_env(e["key"]), "value": e["value"]}
             for e in rows if e["proposed"] and not e["secret"]),
            key=lambda x: x["name"],
        ),
    }
    return notice if any(notice.values()) else None


def _new_settings(rows: list[dict[str, Any]], *, run_id: str, branch: str) -> list[dict[str, str]]:
    """config_notice's new_settings: every entry the AI added on work branch `branch` (I6) -- or, for
    an entry stamped before added_on existed, by run `run_id` -- name and kind only, sorted."""
    env = sandbox_env.config_key_to_env
    return sorted(
        ({"name": env(e["key"]), "kind": "secret" if e["secret"] else "value"}
         for e in rows if e["source"] == "ai"
         and (e["added_on"] == branch if e["added_on"] else e["added_by"] == f"run:{run_id}")),
        key=lambda x: x["name"],
    )


def _delivered_stories(spec: dict, own_ac_ids: tuple[str, ...], per_ac: dict) -> list[str]:
    """This run's stories whose every own live criterion passes in this lap's measurement."""
    own = set(own_ac_ids)
    out = []
    for story in spec.get("user_stories") or []:
        ids = [ac.get("id") for ac in story.get("acceptance_criteria") or [] if ac.get("id") in own]
        if ids and all((per_ac.get(i) or {}).get("status") == "pass" for i in ids):
            out.append(f"{story.get('id') or ''} {story.get('title') or ''}".strip())
    return sorted(out)


def _judged(gate: dict, gate_current: bool, measurement: dict) -> dict:
    """What the gate judged (category and settings) when it is current and stamped with this measurement's
    sha and lap, else {} so the report recomputes."""
    # What the gate judged (T9 stores it with its results, stamped with the measurement it judged): the
    # App Health category criterion 11 compared and the settings it compared with. A report built after
    # a pause renders these, never a recompute under newer Org Settings (spec 3.2: one integer).
    judged = (gate.get("judged") or {}) if gate_current else {}
    if (judged.get("sha"), judged.get("lap")) != (measurement.get("sha"), measurement.get("lap")):
        judged = {}
    return judged


async def _framework(state: dict, measurement: dict, counts: Any, *, run_id: str, thread_id: str) -> Any:
    """The Framework Effectiveness category from this run's events: first pass, cost and wall time, plus delivery counts."""
    # T5's one rule for first pass, cost and wall time. Listed by session, then filtered to this
    # run_id (an 8-character run_id is not unique across sessions; a resume keeps it, so attempts span).
    events = await run_event_store.list_events_by_session(thread_id) if run_id else []
    ctx = run_event_summary.framework_context_from_events(events, stages=_pipeline_stages(state), run_id=run_id)
    return report_scores.framework_category({
        "delivered": counts[0] if counts else None,
        "total": counts[1] if counts else None,
        "first_pass": ctx["first_pass"],
        "stages": ctx["stages"],
        "cost_usd": ctx["cost_usd"],
        "wall_seconds": ctx["wall_seconds"],
        "hours_saved": (measurement.get("productivity") or {}).get("estimated_hours_saved"),
    })


async def _config_and_secrets(owner: str, repo: str, thread_id: str) -> tuple[Any, set[str] | None]:
    """The repo's config entries and the set of stored secret names, each None when unreadable (the notice
    still renders from the gate's own map). Never raises."""
    # The repo's config list (the DB, like the session row) for the configuration notice; best-effort --
    # unread, the notice still says what to fill in, from the gate's own waiting map.
    try:
        entries = await repo_test_config.get_config(owner, repo)
    except Exception:  # noqa: BLE001 -- a notice line is never worth the report
        logger.warning("report inputs: the config list could not be read for thread_id=%s", thread_id, exc_info=True)
        entries = None
    # Which secrets are set (names only, never a value): such a secret's waiting tests are listed apart.
    try:
        secrets_set: set[str] | None = await config_secrets.secret_names_set(owner, repo)
    except Exception:  # noqa: BLE001 -- likewise
        logger.warning("report inputs: the set secrets could not be read for thread_id=%s", thread_id, exc_info=True)
        secrets_set = None
    return entries, secrets_set


def _change(change: dict, measurement: dict, counts: Any, spec: dict, ci: Any) -> dict:
    """The report's change block: diff size and commits, delivered criteria ((0, 0) when none were requested,
    None when not measured), the delivered stories, new dependencies and carried-over criteria."""
    return {
        "files": change.get("files"),
        "additions": change.get("additions"),
        "deletions": change.get("deletions"),
        "commits": change.get("commits"),
        # (0, 0) renders "n/a (no requested criteria)"; None renders "not measured" (nothing
        # measured, or the suites were not evaluated: delivery_counts' (None, total)).
        "delivered": None if not measurement or (counts and counts[0] is None) else (counts or (0, 0)),
        "delivered_stories": _delivered_stories(spec, tuple(ci.own_ac_ids), ci.per_ac),
        "new_dependencies": measurement.get("new_dependencies"),
        # None (key absent, nothing measured) renders "not measured", never "0 not delivered".
        "carried_over_ac_ids": (
            list(measurement["carried_over_ac_ids"]) if measurement.get("carried_over_ac_ids") is not None else None
        ),
        # appscan 5C: {stack, differs, changed} (metrics_nodes._start_file_measure); None without a start file.
        "start_file": measurement.get("start_file"),
    }


def _approved_spec(state: dict) -> dict:
    """The specification stage's approved content, {} when there is none."""
    return ((state.get("stages") or {}).get("specification") or {}).get("approved_content") or {}


def _session_ids(session: dict) -> tuple[str, str, str]:
    """(owner, repo, work branch) from a session row, "" for each one missing."""
    return str(session.get("owner") or ""), str(session.get("repo") or ""), str(session.get("work_branch") or "")


def _current_measurement_and_gate(state: dict, run_id: str) -> tuple[dict, dict, bool]:
    """(measurement, gate, gate_current) for run `run_id`: a measurement stamped with another run is
    dropped (fail closed), and the gate counts only when it is this run's and the measurement exists."""
    measurement = state.get("report_measurement") or {}
    if measurement.get("run_id") != run_id:
        measurement = {}
    gate = state.get("report_gate") or {}
    gate_current = bool(measurement) and gate.get("run_id") == run_id and gate.get("results") is not None
    return measurement, gate, gate_current


async def gather_report_inputs(state: dict, *, slots: ModelSlots | None, thread_id: str) -> ReportInputs:
    """The full-scope ReportInputs for this run, from state, the gate, run_event_store and the session
    row. A measurement or gate result stamped with another run_id is ignored: the report then says
    the criteria were not evaluated, and its verdict is No (fail closed)."""
    run_id = str(state.get("run_id") or "")
    measurement, gate, gate_current = _current_measurement_and_gate(state, run_id)
    criteria = [exit_criteria.result_from_dict(d) for d in gate["results"]] if gate_current else None
    judged = _judged(gate, gate_current, measurement)

    # T6's one assembler: App Health and Delivery come from the very inputs the gate judged
    # (criteria 9 and 11), so the report can never show a different number (merge rulings 12, 35).
    ci = exit_criteria.criteria_inputs_from_state(state, measurement)
    counts = exit_criteria.delivery_counts(ci) if measurement else None  # None: no criteria, or nothing measured

    framework = await _framework(state, measurement, counts, run_id=run_id, thread_id=thread_id)

    session = await session_store.get_session(thread_id) or {}
    spec = _approved_spec(state)
    change = measurement.get("change") or {}
    owner, repo, branch = _session_ids(session)
    entries, secrets_set = await _config_and_secrets(owner, repo, thread_id)
    app_health = (judged.get("app_health") or exit_criteria.app_health(ci)) if measurement else None
    return ReportInputs(
        owner=owner,
        repo=repo,
        branch=branch,
        sha=str(measurement.get("sha") or ""),
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        scope="full",
        yolo=resolve_code_gen_mode(state.get("code_gen_mode")) == "yolo",
        code_health=measurement.get("code_health") or {},
        app_health=app_health,
        framework=framework,
        criteria=criteria,
        merge_ready=gate.get("merge_ready") if gate_current else None,
        slots=slots,
        change=_change(change, measurement, counts, spec, ci),
        risks=code_risks(state, measurement, auth_check=ci.auth_check, preserved=exit_criteria.sign_in_preserved_note(ci),
                         zap=ci.zap),
        extra_blockers=[],
        run_id=run_id,
        judged_settings=judged.get("settings"),
        config_notice=config_notice(ci.config_waiting, entries, run_id=run_id, branch=branch,
                                    secrets_set=secrets_set, not_applicable=ci.config_not_applicable),
    )


def _demo() -> None:
    """`cd agent && uv run python -m src.report_inputs` -- no DB, no sandbox: the event store, the
    session row, T6's input assembly and App Health category and T5's Framework scorer are replaced
    by recording fakes; T5's first-pass/cost/wall-time rule and T6's delivery_counts run for real."""
    copy: Any
    gather: Any
    inputs: Any
    mock: Any
    out: Any
    repo_test_config: Any
    state: Any
    def _s01_an_earlier_run_of_the_same_s() -> None:
        """Self-check part 1: report inputs from a canned state and events -- an earlier run of the same session
        never counted, first pass, cost and wall time, Low-risk lines, judged vs recomputed App Health, and an
        end-to-end render."""
        nonlocal copy, gather, inputs, mock, out, repo_test_config, state
        import asyncio
        import copy
        import sys
        from datetime import timedelta
        from types import SimpleNamespace
        from unittest import mock

        from .metrics_report import build_report, render_html

        me = sys.modules[__name__]
        t0 = datetime(2026, 10, 8, 12, 0, 0)

        def ev(stage: str, node: str, *, seq: int, payload: dict | None = None, cost: float | None = None) -> RunEvent:
            """A NODE_FINISHED run event for `stage`/`node` at sequence `seq`, 30 s apart, with optional payload and cost."""
            return RunEvent(
                run_id="r1", session_id="s1", type=RunEventType.NODE_FINISHED, stage=stage, node=node, seq=seq,
                ts=t0 + timedelta(seconds=30 * seq), payload=payload, token_usage={"cost": cost} if cost is not None else None,
            )

        events = [
            # An earlier run of the same session: listed by session, never counted for this run.
            RunEvent(run_id="r0", session_id="s1", type=RunEventType.NODE_FINISHED, stage="plan", node="draft", seq=0,
                     ts=t0 - timedelta(days=1), token_usage={"cost": 9.0}),
            ev("specification", "draft", seq=1, cost=0.5),
            ev("specification", "verify", seq=2, payload={"passed": True}),
            ev("plan", "draft", seq=3, cost=0.25),
            ev("plan", "verify", seq=4, payload={"passed": False}),
            ev("plan", "draft", seq=5),  # redraft after a failed verify: not first pass
            ev("ac-to-tests", "draft", seq=6),
            ev("ac-to-tests", "verify", seq=7, payload={"passed": True}),
            ev("r_ac_to_tests", "fix", seq=8),  # its placement needed a fix lap: not first pass
            ev("remediation", "draft", seq=9),
            ev("remediation", "verify", seq=10, payload={"passed": False}),  # first verify failed
            ev("remediation", "verify", seq=11, payload={"passed": True}),
            RunEvent(run_id="r1", session_id="s1", type=RunEventType.NODE_STARTED, stage="minimal-code-to-green", node="draft", seq=12, ts=t0),
        ]
        stages = [("specification", None), ("plan", None), ("ac-to-tests", "r_ac_to_tests"), ("remediation", None),
                  ("minimal-code-to-green", None)]

        gate_results = [
            {"id": "3", "label": "Coverage", "status": "not_met", "detail": "line 90% < 95%",
             "items": [{"text": "apps/web/x.ts", "fixable": True, "ref": {"path": "apps/web/x.ts"}}]},
            {"id": "0", "label": "No terminal failure", "status": "met", "detail": "", "items": []},
        ]
        state = {
            "run_id": "r1",
            "code_gen_mode": "yolo",
            "report_measurement": {
                "run_id": "r1", "lap": 0, "sha": "c0ffee", "code_health": {"sha": "c0ffee", "category": None},
                "change": {"files": 7, "additions": 120, "deletions": 9, "commits": 3},
                "new_dependencies": ["zod@3.0.0", "@auth/core@0.1.0"],
                "carried_over_ac_ids": ["US-0009.1"],
                "risk_accepted": ["no fix available; dev-only: CVE-1 in braces@3.0.3"],
                "auth_check": {"dropped_over_cap": 2, "verdicts": [
                    {"route": "/b", "verdict": "inconclusive"}, {"route": "/a", "verdict": "inconclusive"},
                    {"route": "/c", "verdict": "protected"},
                ]},
                "productivity": {"estimated_hours_saved": 12.5},
            },
            "report_gate": {"run_id": "r1", "results": gate_results, "merge_ready": False},
            "test_hardening": {"flake_quarantine": {"t2 flakes": {}, "t1 flakes": {}}},
            "stages": {
                "specification": {"approved_content": {"user_stories": [
                    {"id": "US-0002", "title": "Delete a note", "acceptance_criteria": [{"id": "US-0002.1"}]},
                    {"id": "US-0001", "title": "Add a note", "acceptance_criteria": [{"id": "US-0001.1"}, {"id": "US-0001.2"}]},
                ]}},
                "adversarial-compliance": {"approved_content": {"divergence_findings": {"status": "present", "reason": "", "values": [
                    {"plan_reference": "PS-4", "description": "nav shown on every page"},
                ]}}},
                "minimal-code-to-green": {"approved_content": {"limitations": {"status": "present", "reason": "", "values": ["no token refresh"]}}},
            },
        }
        ci = SimpleNamespace(
            own_ac_ids=("US-0001.1", "US-0001.2", "US-0002.1"),
            per_ac={"US-0001.1": {"status": "pass"}, "US-0001.2": {"status": "pass"}, "US-0002.1": {"status": "fail"}},
            auth_check=state["report_measurement"]["auth_check"],
            posture="preserve", posture_decided_by="ada",  # INT-11: the preserve note's slot in the risk list
            ac_execution={"status": "evaluated"}, config_waiting={}, config_not_applicable={}, zap=None,
        )
        real_assembler = exit_criteria.criteria_inputs_from_state
        seen: dict[str, Any] = {}

        def fake_app(inputs: Any) -> dict:
            """Stand-in for exit_criteria.app_health: records its inputs and returns a fixed App Health category."""
            seen["app"] = inputs
            return {"key": "app_health", "label": "App Health", "score": 90, "status": "measured", "basis": "b", "rows": [], "issues": {"items": [], "more": 0}, "context": []}

        def fake_framework(inputs: dict) -> dict:
            """Stand-in for report_scores.framework_category: records its inputs and returns a not-measured category."""
            seen["framework"] = inputs
            return {"key": "framework", "label": "Framework Effectiveness", "score": None, "status": "not_measured", "basis": "b", "rows": [], "issues": {"items": [], "more": 0}, "context": []}

        async def fake_events(session_id: str) -> list[RunEvent]:
            """Stand-in for run_event_store.list_events_by_session: records the session asked for, returns the canned events."""
            seen["events_for"] = session_id
            return events

        async def fake_session(thread_id: str) -> dict:
            """Stand-in for session_store.get_session: a fixed acme/notes session row."""
            return {"owner": "acme", "repo": "notes", "work_branch": "aidw/notes-1"}

        from . import repo_test_config

        def gather(s: dict, *, real_ci: bool = False, config_list: Any = None, secrets_set: Any = None) -> ReportInputs:
            """Runs gather_report_inputs on `s` with every store patched; `real_ci` uses the real criteria assembler."""
            with (
                mock.patch.object(repo_test_config, "get_config", config_list or mock.AsyncMock(return_value=[])),
                mock.patch.object(config_secrets, "secret_names_set", secrets_set or mock.AsyncMock(return_value=set())),
                mock.patch.object(run_event_store, "list_events_by_session", fake_events),
                mock.patch.object(session_store, "get_session", fake_session),
                mock.patch.object(exit_criteria, "criteria_inputs_from_state", real_assembler if real_ci else (lambda _s, _m: ci)),
                mock.patch.object(exit_criteria, "app_health", fake_app),
                mock.patch.object(report_scores, "framework_category", fake_framework),
                mock.patch.object(me, "_pipeline_stages", lambda _s: stages),
            ):
                return asyncio.run(gather_report_inputs(s, slots=None, thread_id="t1"))

        inputs = gather(state)
        assert (inputs.owner, inputs.repo, inputs.branch, inputs.sha, inputs.run_id) == ("acme", "notes", "aidw/notes-1", "c0ffee", "r1")
        assert inputs.yolo is True and inputs.scope == "full" and inputs.merge_ready is False and inputs.extra_blockers == []
        assert [c.id for c in inputs.criteria] == ["3", "0"] and inputs.criteria[0].items[0] == exit_criteria.CriterionItem("apps/web/x.ts", True, {"path": "apps/web/x.ts"})
        assert seen["events_for"] == "t1" and seen["app"] is ci, "App Health is exit_criteria.app_health of the gate's own inputs"
        assert inputs.judged_settings is None, "no judged copy: build_report reads the settings live"
        # First pass: four stages drafted (a NODE_STARTED alone is not a draft), one passed first time. Cost and
        # wall time over this run's events only (the r0 event's $9 is not counted; the out-of-order event adds 0s).
        assert seen["framework"] == {"delivered": 2, "total": 3, "first_pass": 1, "stages": 4, "cost_usd": 0.75, "wall_seconds": 300, "hours_saved": 12.5}, seen["framework"]
        assert inputs.change == {
            "files": 7, "additions": 120, "deletions": 9, "commits": 3, "delivered": (2, 3),
            "delivered_stories": ["US-0001 Add a note"], "new_dependencies": ["zod@3.0.0", "@auth/core@0.1.0"],
            "carried_over_ac_ids": ["US-0009.1"], "start_file": None,
        }
        assert inputs.risks == [
            "Quarantined flaky test: t1 flakes", "Quarantined flaky test: t2 flakes",
            "no fix available; dev-only: CVE-1 in braces@3.0.3",
            "Sign-in preserved (decided by ada): not probed by the platform",
            "Route security inconclusive on 2 route(s): /a, /b", "2 route probe(s) dropped over the probe cap",
            "Open divergence PS-4: nav shown on every page",
            "minimal-code-to-green limitation (recorded, not blocking): no token refresh",
        ], inputs.risks
        # Plan 2026-11-02 rev 4 D3: Lows the fixer was sent and the final, complete scan still reports are
        # a named risk (they never block); none from a partial scan, and none when no Low is open.
        def low(name: str) -> dict:
            """A canned ZAP Low-risk alert named `name` with one instance."""
            return {"rule_id": "10021", "name": name, "risk": "Low", "confidence": "Medium", "cwe": None, "solution": "",
                    "instances": [{"method": "GET", "url": "http://x/", "path": "/", "param": "", "attack": "", "evidence": ""}]}

        scan = {"status": "complete", "boot": "production", "alerts": [low("X-Content-Type-Options Header Missing"), low("Server leaks version")]}
        measured = {**state["report_measurement"], "e2e": {"zap_low_fix_laps": 1}}
        risks = code_risks(state, measured, auth_check=None, zap=scan)
        assert risks.index("2 ZAP Low alert(s) still open after 1 fix lap(s)") < risks.index("Open divergence PS-4: nav shown on every page"), risks
        assert not any("ZAP Low" in r for r in code_risks(state, measured, auth_check=None, zap={**scan, "status": "incomplete"}))
        assert not any("ZAP Low" in r for r in code_risks(state, measured, auth_check=None, zap={**scan, "alerts": []}))
        def _s01_an_earlier_run_of_the_same_s_part2() -> None:
            """_s01_an_earlier_run_of_the_same_s, continued: the run's DESIGN.md notices; a run with no snapshot (or none to say) adds nothing; What the gate judged wins over a recompute (spec 3.2): an Org Settings...."""
            nonlocal out
            # The run's DESIGN.md notices; a run with no snapshot (or none to say) adds nothing.
            linted = {**state, "design": {"content": "x", "errors": ["frontmatter is not valid YAML: x"]}}
            assert ("DESIGN.md lint error, so its design checks were skipped: frontmatter is not valid YAML: x"
                    in code_risks(linted, measured, auth_check=None))
            assert code_risks({**state, "design": None}, measured, auth_check=None) == code_risks(state, measured, auth_check=None)

            # What the gate judged wins over a recompute (spec 3.2): an Org Settings change while the run waits at
            # metrics-exit must not move the App Health integer criterion 11 compared, nor the settings shown --
            # but only when stamped with this very measurement (sha and lap): another lap's copy is recomputed.
            judged_cat = {"key": "app_health", "label": "App Health", "score": 64, "status": "measured", "basis": "b",
                          "rows": [], "issues": {"items": [], "more": 0}, "context": []}
            judged = {"sha": "c0ffee", "lap": 0, "app_health": judged_cat, "settings": {"AIDW_APP_HEALTH_FLOOR": 70}}
            seen.pop("app")
            kept = gather({**state, "report_gate": {**state["report_gate"], "judged": judged}})
            assert kept.app_health is judged_cat and kept.judged_settings == {"AIDW_APP_HEALTH_FLOOR": 70} and "app" not in seen
            other_lap = gather({**state, "report_gate": {**state["report_gate"], "judged": {**judged, "lap": 1}}})
            assert other_lap.app_health["score"] == 90 and other_lap.judged_settings is None and seen["app"] is ci

            # A gate or measurement stamped with another run never feeds this run's report: fail closed.
            stale_gate = gather({**state, "report_gate": {**state["report_gate"], "run_id": "r0", "merge_ready": True}})
            assert stale_gate.criteria is None and stale_gate.merge_ready is None
            stale = gather({**state, "report_measurement": {**state["report_measurement"], "run_id": "r0"}})
            assert stale.criteria is None and stale.code_health == {} and stale.app_health is None and stale.sha == ""
            assert stale.change["delivered"] is None, "nothing measured: Delivered reads not measured, never 0 of N"
            assert stale.change["carried_over_ac_ids"] is None, "nothing measured: Carried over reads not measured, never 0"
            assert build_report(stale, scope="full")["verdict"]["merge_ready"] is False
            assert "<li>Carried over: not measured</li>" in render_html(build_report(stale, scope="full"))

            # Requested criteria whose suites were not evaluated (this measurement has no evaluated
            # ac_execution): Delivered reads "not measured" and the Delivery row gets no number -- never "0 of 3",
            # which would contradict criterion 9 on the same input.
            unevaluated = gather(state, real_ci=True)
            assert unevaluated.change["delivered"] is None, unevaluated.change["delivered"]
            assert (seen["framework"]["delivered"], seen["framework"]["total"]) == (None, 3), seen["framework"]
            assert "<li>Delivered: not measured</li>" in render_html(build_report(unevaluated, scope="full"))

            # Route risks come from T6's lap-filtered probe (criterion 7's), never the raw measurement's: a probe
            # stamped with another lap than the measurement's is no probe, in the risk list as in the gate.
            probe = {**state["report_measurement"]["auth_check"], "lap": 0}
            for lap, listed in ((0, True), (1, False)):
                m = {**state["report_measurement"], "lap": lap, "auth_check": probe}
                got = gather({**state, "report_measurement": m}, real_ci=True)
                assert any(r.startswith("Route security inconclusive") for r in got.risks) is listed, (lap, got.risks)
                assert any("dropped over the probe cap" in r for r in got.risks) is listed, (lap, got.risks)

            # End to end through the one builder and renderer.
            out = render_html(build_report(inputs, scope="full"))
        _s01_an_earlier_run_of_the_same_s_part2()
    _s01_an_earlier_run_of_the_same_s()
    def _s02_the_configuration_notice_spe() -> None:
        """Self-check part 2: the configuration notice -- what to fill in, the waiting tests, the settings this run's
        AI added, and no secret value ever shown."""
        assert "<b>No</b>" in out and "Coverage: line 90% &lt; 95%" in out and "Quarantined flaky test: t1 flakes" in out

        # The configuration notice (spec Goals 8-9): what to fill in (each waiting test's blank deps, counted),
        # the waiting tests by name, the settings this run's AI added (secret or ordinary, names only), and
        # every ordinary value still proposed by the AI. A secret never carries a value here.
        entries = repo_test_config.normalize_entries([
            {"key": "EMAIL_API_KEY", "secret": True, "source": "ai", "added_by": "run:r1"},
            {"key": "PAGE_SIZE", "value": "20", "source": "ai", "added_by": "run:r1", "proposed": True},
            {"key": "OLD_FLAG", "value": "on", "source": "ai", "added_by": "run:r0", "proposed": True},
            {"key": "LEGACY_URL", "source": "detected"},
            {"key": "SMTP_HOST", "value": "mail.test", "source": "user", "added_by": "ada"},
        ])
        sends, cc = "[US-0001.1][config:EMAIL_API_KEY] sends", "[US-0001.2][config:EMAIL_API_KEY][config:MAIL_FROM] copies"
        notice = config_notice({sends: ["EMAIL_API_KEY"], cc: ["EMAIL_API_KEY", "MAIL_FROM"]}, entries, run_id="r1")
        assert notice == {
            "fill_in": [{"name": "EMAIL_API_KEY", "tests": 2}, {"name": "MAIL_FROM", "tests": 1}],
            "set_secrets": [],
            "waiting_tests": [sends, cc],
            "not_applicable": [],
            "new_settings": [{"name": "EMAIL_API_KEY", "kind": "secret"}, {"name": "PAGE_SIZE", "kind": "value"}],
            "proposed": [{"name": "OLD_FLAG", "value": "on"}, {"name": "PAGE_SIZE", "value": "20"}],
        }, notice
        # Live fix 9: the tests not applicable while their setting is set, each with its names -- their own
        # list, never counted into "fill in"; alone they still make a notice.
        share = "[US-0006.2][config-unset:LINK_SIGNING_SECRET] shows the not-configured notice"
        na_only = config_notice({}, [], run_id="r1", not_applicable={share: ["LINK_SIGNING_SECRET"]})
        assert na_only is not None and na_only["not_applicable"] == [{"test": share, "names": ["LINK_SIGNING_SECRET"]}], na_only
        assert na_only["fill_in"] == [] and na_only["waiting_tests"] == [], na_only
        # I2: a secret that IS set still waits for a unit or integration test (run mode never gets a secret,
        # C1) -- it lands under "set, but unit/integration tests never receive secrets", never "fill in".
        split = config_notice({sends: ["EMAIL_API_KEY"], cc: ["EMAIL_API_KEY", "MAIL_FROM"]}, entries, run_id="r1",
                              secrets_set={"EMAIL_API_KEY", "UNRELATED_TOKEN"})
        assert (split["fill_in"], split["set_secrets"]) == (
            [{"name": "MAIL_FROM", "tests": 1}], [{"name": "EMAIL_API_KEY", "tests": 2}]), split
        assert config_notice({}, [], run_id="r1") is None and config_notice({}, None, run_id="r1") is None
        assert config_notice({sends: ["EMAIL_API_KEY"]}, None, run_id="r1")["new_settings"] == [], "an unread list adds nothing"
        # I6: "new settings this change needs" is per change -- every AI-added entry stamped with this work
        # branch, from this run or an earlier one on it; never another branch's. An entry added before the
        # branch stamp existed falls back to this run's own.
        by_branch = repo_test_config.normalize_entries([
            {"key": "SEARCH_URL", "source": "ai", "added_by": "run:r0", "added_on": "aidw/notes-1"},
            {"key": "QUEUE_TOKEN", "secret": True, "source": "ai", "added_by": "run:r1", "added_on": "aidw/notes-1"},
            {"key": "OTHER_FLAG", "source": "ai", "added_by": "run:r1", "added_on": "aidw/other"},
            {"key": "OLD_UNSTAMPED", "source": "ai", "added_by": "run:r1"},
            {"key": "OLDER_UNSTAMPED", "source": "ai", "added_by": "run:r0"},
            {"key": "FOUND", "source": "detected", "added_on": "aidw/notes-1"},
        ])
        assert config_notice({}, by_branch, run_id="r1", branch="aidw/notes-1")["new_settings"] == [
            {"name": "OLD_UNSTAMPED", "kind": "value"}, {"name": "QUEUE_TOKEN", "kind": "secret"},
            {"name": "SEARCH_URL", "kind": "value"}], by_branch
        # gather_report_inputs: the waiting map is the gate's own (criteria_inputs_from_state), the list the DB's.
        w_state = copy.deepcopy(state)
        w_state["report_measurement"]["ac_execution"] = {"status": "evaluated", "waiting_tests": {sends: ["EMAIL_API_KEY"]}}
        gathered = gather(w_state, real_ci=True, config_list=mock.AsyncMock(return_value=entries))
        assert gathered.config_notice["waiting_tests"] == [sends] and gathered.config_notice["proposed"][1] == {"name": "PAGE_SIZE", "value": "20"}
        assert gathered.config_notice["fill_in"] == [{"name": "EMAIL_API_KEY", "tests": 1}], "unset: fill in"
        # Which secrets are set comes from the secret store at report time (names only, config_secrets).
        is_set = gather(w_state, real_ci=True, config_list=mock.AsyncMock(return_value=entries),
                        secrets_set=mock.AsyncMock(return_value={"EMAIL_API_KEY"}))
        assert (is_set.config_notice["fill_in"], is_set.config_notice["set_secrets"]) == ([], [{"name": "EMAIL_API_KEY", "tests": 1}])
        unread = gather(w_state, real_ci=True, config_list=mock.AsyncMock(side_effect=RuntimeError("db down")),
                        secrets_set=mock.AsyncMock(side_effect=RuntimeError("db down")))
        assert unread.config_notice["fill_in"] == [{"name": "EMAIL_API_KEY", "tests": 1}], "best-effort list"
        # ...and the not-applicable map is the gate's own too (criteria_inputs_from_state).
        w_state["report_measurement"]["ac_execution"]["not_applicable_tests"] = {share: ["LINK_SIGNING_SECRET"]}
        na_gathered = gather(w_state, real_ci=True, config_list=mock.AsyncMock(return_value=entries))
        assert na_gathered.config_notice["not_applicable"] == [{"test": share, "names": ["LINK_SIGNING_SECRET"]}], na_gathered.config_notice
        assert inputs.config_notice is None, "nothing waiting, an empty list: no notice"

        print("report_inputs self-check: ok")
    _s02_the_configuration_notice_spe()


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.report_inputs
    _demo()
