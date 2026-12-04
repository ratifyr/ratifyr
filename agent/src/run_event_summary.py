"""Per-stage / per-rebuild-placement summary computed server-side from a session's ordered
run_events rows (Overview-tab fix, 2026-09-22) -- replaces SessionOverview.tsx re-deriving
duration/cost from the raw event stream on every render. Pure computation, no DB access of its
own: run_event_store.list_events_by_session already fetches the rows this consumes.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .run_events import RunEvent, RunEventType

# Rebuild-placement inner-turn stage tags carry one of these two prefixes (rebuild.py's
# discovery/fix turns use "rebuild-<placement key>", its red-gate turn uses
# "red-gate-<placement key>") ahead of the placement's own span-event tag, which is the bare
# placement key itself (e.g. "r_ac_to_tests"). Stripping the prefix reconciles all of a
# placement's several event families onto one grouping key. No real STAGES key starts with
# either prefix, so this is a no-op strip for every real stage.
_REBUILD_STAGE_PREFIXES = ("rebuild-", "red-gate-")


def _normalize_stage(stage: str) -> str:
    """The stage key with any rebuild-placement prefix ("rebuild-", "red-gate-") removed, so a placement's
    event families group under one key. Pure."""
    for prefix in _REBUILD_STAGE_PREFIXES:
        if stage.startswith(prefix):
            return stage[len(prefix):]
    return stage


@dataclass(frozen=True)
class StageSummary:
    """One stage's span in a session's latest run: first and last event times and its summed model cost,
    with cost_known False when any event lacked a cost."""
    key: str
    first_ts: datetime
    last_ts: datetime
    cost: float
    cost_known: bool


def session_stage_summary(events: list[RunEvent]) -> list[StageSummary]:
    """One entry per normalized stage/placement key, scoped to that key's own latest run_id.

    `events` must be seq-ascending (run_event_store.list_events_by_session's own contract).
    "Latest run_id" is POSITIONAL, not a comparison of run_id values -- run_id is an opaque
    8-char token (VARCHAR(8)) with no inherent ordering. This mirrors the exact rule
    SessionOverview.tsx's own latestRunIdByStage already uses: walk events in order and
    remember the last-seen run_id per key, so whichever run_id appears in that key's LAST event
    wins -- a resumed placement's earlier, disconnected pass is excluded from the aggregate
    instead of corrupting its duration/cost.

    Deliberately omits a redraft/lap count: RedraftHistoryCell needs its own client-side
    per-stage event list for per-lap detail regardless, and can keep deriving its count from
    that same list -- duplicating it here would be dead weight.
    """
    latest_run_id: dict[str, str] = {}
    for e in events:
        if not e.stage:
            continue
        latest_run_id[_normalize_stage(e.stage)] = e.run_id

    by_key: dict[str, dict] = {}
    for e in events:
        if not e.stage or e.ts is None:
            continue
        key = _normalize_stage(e.stage)
        if e.run_id != latest_run_id.get(key):
            continue
        entry = by_key.setdefault(key, {"first": e.ts, "last": e.ts, "cost": 0.0, "cost_known": False})
        if e.ts < entry["first"]:
            entry["first"] = e.ts
        if e.ts > entry["last"]:
            entry["last"] = e.ts
        cost = (e.token_usage or {}).get("cost")
        if cost is not None:
            entry["cost"] += float(cost)
            entry["cost_known"] = True

    return [
        StageSummary(key=key, first_ts=v["first"], last_ts=v["last"], cost=v["cost"], cost_known=v["cost_known"])
        for key, v in by_key.items()
    ]


# graph.intake_node's attempt-start marker: the one event that separates the attempts of one run_id.
ATTEMPT_STAGE = "intake"
ATTEMPT_NODE = "attempt"


def _is_attempt_start(event: RunEvent) -> bool:
    """Whether event is the node-started event that opens a new run attempt."""
    return event.type == RunEventType.NODE_STARTED and event.stage == ATTEMPT_STAGE and event.node == ATTEMPT_NODE


def _first_pass_per_stage(
    finished: list[RunEvent], stages: Sequence[tuple[str, str | None]],
) -> dict[str, bool]:
    """Stage key -> passed first time, for every stage that drafted (framework_context_from_events' rule)."""
    per_stage: dict[str, bool] = {}
    for stage_key, rebuild_key in stages:
        passed = _passed_first_time(finished, stage_key, rebuild_key)
        if passed is not None:
            per_stage[stage_key] = passed
    return per_stage


def _passed_first_time(finished: list[RunEvent], stage_key: str, rebuild_key: str | None) -> bool | None:
    """None when the stage never drafted; else whether it drafted once, its first verify passed and
    its rebuild placement ran no fix lap."""
    drafts = [e for e in finished if e.stage == stage_key and e.node == "draft"]
    if not drafts:
        return None
    fix_laps = [e for e in finished if rebuild_key and e.stage == rebuild_key and e.node == "fix"]
    return len(drafts) == 1 and _first_verify_passed(finished, stage_key) and not fix_laps


def _first_verify_passed(finished: list[RunEvent], stage_key: str) -> bool:
    """Whether the stage's first finished `verify` node reported passed (False when it never verified)."""
    verifies = [e for e in finished if e.stage == stage_key and e.node == "verify"]
    return bool(verifies) and bool((verifies[0].payload or {}).get("passed"))


def framework_context_from_events(
    events: list[RunEvent], *, stages: Sequence[tuple[str, str | None]], run_id: str,
) -> dict[str, Any]:
    """Framework Effectiveness' first-pass rate, cost and wall time (spec §5.3), from the host-side
    run_events rows of ONE run_id -- every resumed attempt of the run shares it, and nothing here
    reads the agent-writable ledger.jsonl.

    `stages`: (stage key, its rebuild placement key or None) for the pipeline stages whose verify is
    not "off" in this run's mode -- verify-off stages are excluded by the caller.

    A stage counts when it drafted this run (>= 1 `draft` NODE_FINISHED). It passed first time iff
    it drafted exactly once (a verify-fail redraft and a rebuild send-back each add a draft), its
    first `verify` NODE_FINISHED reported passed, and its rebuild placement ran no `fix` lap.

    cost_usd: the sum of every event's token_usage.cost, None when no event carried one (a provider
    that reports no cost). wall_seconds: the sum of gaps between consecutive events, minus the time
    a gate waited on a person (a gap starting at GATE_PAUSED) and the time between attempts (a gap
    ending at intake's attempt-start marker); a run with no marker reads as one attempt."""
    mine = sorted((e for e in events if e.run_id == run_id), key=lambda e: e.seq if e.seq is not None else -1)
    finished = [e for e in mine if e.type == RunEventType.NODE_FINISHED]
    per_stage = _first_pass_per_stage(finished, stages)
    costs = [float(cost) for e in mine if (cost := (e.token_usage or {}).get("cost")) is not None]
    return {
        "first_pass": sum(per_stage.values()) if per_stage else None,
        "stages": len(per_stage) or None,
        "per_stage": per_stage,
        "cost_usd": round(sum(costs), 4) if costs else None,
        "wall_seconds": _wall_seconds(mine),
    }


def _wall_seconds(mine: list[RunEvent]) -> int | None:
    """The summed gaps between consecutive timed events, minus gate waits (a gap starting at
    GATE_PAUSED) and the time between attempts (a gap ending at an attempt start); None untimed."""
    timed = [e for e in mine if e.ts is not None]
    if not timed:
        return None
    wall = sum(
        max((after.ts - before.ts).total_seconds(), 0.0)
        for before, after in zip(timed, timed[1:])
        if before.type != RunEventType.GATE_PAUSED and not _is_attempt_start(after)
    )
    return int(wall)


def _demo() -> None:
    """Self-check: reproduces the exact bug this module fixes -- a resumed rebuild placement
    whose span tag spans two disjoint time windows (would go negative under the old
    after.last -> next.first windowing) -- plus the cost-attribution gap (a stage_run event
    correctly summed into its own placement, never a neighbor's, at Phase 1's new placement-
    specific tags)."""
    from datetime import timedelta

    t0 = datetime(2026, 9, 19, 22, 0, 0)

    # Original pass: r_ac_to_tests runs and finishes under run_id "aaaaaaaa".
    original_pass = [
        RunEvent(run_id="aaaaaaaa", session_id="s", type=RunEventType.NODE_STARTED, stage="r_ac_to_tests", node="rebuild", ts=t0, seq=1),
        RunEvent(run_id="aaaaaaaa", session_id="s", type=RunEventType.NODE_FINISHED, stage="r_ac_to_tests", node="rebuild", ts=t0 + timedelta(minutes=5), seq=2),
    ]
    # A later, unrelated real stage's own events land after, same run.
    later_real_stage = [
        RunEvent(run_id="aaaaaaaa", session_id="s", type=RunEventType.NODE_STARTED, stage="minimal-code-to-green", node="draft", ts=t0 + timedelta(hours=1), seq=3),
    ]
    # Resume (reset-e2e/targeted-fix): a NEW run_id re-enters r_ac_to_tests a day later, with its
    # own discovery-turn cost event (Phase 1's new stage_run tag).
    t1 = t0 + timedelta(days=1)
    resumed_pass = [
        RunEvent(run_id="bbbbbbbb", session_id="s", type=RunEventType.NODE_STARTED, stage="r_ac_to_tests", node="rebuild", ts=t1, seq=4),
        RunEvent(run_id="bbbbbbbb", session_id="s", type=RunEventType.NODE_FINISHED, stage="rebuild-r_ac_to_tests", node="stage_run",
                 ts=t1 + timedelta(minutes=1), seq=5, token_usage={"cost": 1.23}),
        RunEvent(run_id="bbbbbbbb", session_id="s", type=RunEventType.NODE_FINISHED, stage="r_ac_to_tests", node="rebuild", ts=t1 + timedelta(minutes=2), seq=6),
    ]
    # A different placement's own cost event in the same window -- must NOT bleed into
    # r_ac_to_tests's total.
    other_placement = [
        RunEvent(run_id="bbbbbbbb", session_id="s", type=RunEventType.NODE_FINISHED, stage="rebuild-r_remediation", node="stage_run",
                 ts=t1 + timedelta(minutes=1, seconds=30), seq=7, token_usage={"cost": 9.99}),
    ]

    events = original_pass + later_real_stage + resumed_pass + other_placement
    summary = {s.key: s for s in session_stage_summary(events)}

    ac = summary["r_ac_to_tests"]
    assert ac.last_ts > ac.first_ts, f"duration went non-positive: {ac.first_ts} .. {ac.last_ts}"
    assert ac.first_ts == t1, f"expected the resumed pass's own first ts, got {ac.first_ts}"
    assert ac.last_ts == t1 + timedelta(minutes=2), f"expected the resumed pass's own last ts, got {ac.last_ts}"
    assert ac.cost_known and abs(ac.cost - 1.23) < 1e-9, f"expected only r_ac_to_tests's own cost, got {ac.cost}"

    remediation = summary["r_remediation"]
    assert remediation.cost_known and abs(remediation.cost - 9.99) < 1e-9, f"expected r_remediation's own cost, got {remediation.cost}"

    _demo_framework_context()
    print("OK", {k: (v.first_ts, v.last_ts, v.cost, v.cost_known) for k, v in summary.items()})


def _demo_framework_context() -> None:
    """framework_context_from_events: first pass across a resumed attempt, cost, wall time."""
    from datetime import timedelta

    t0 = datetime(2026, 10, 8, 9, 0, 0)
    seq = iter(range(1, 1000))

    def ev(minute: float, kind: RunEventType, stage: str | None, node: str | None, run_id: str = "r1", **kw: Any) -> RunEvent:
        """Builds a RunEvent for the self-check at t0 plus the given minutes, with the next sequence
        number."""
        return RunEvent(run_id=run_id, session_id="s", type=kind, stage=stage, node=node,
                        ts=t0 + timedelta(minutes=minute), seq=next(seq), **kw)

    fin, start = RunEventType.NODE_FINISHED, RunEventType.NODE_STARTED
    events = [
        ev(0, start, ATTEMPT_STAGE, ATTEMPT_NODE),
        # specification: one draft, verify passed -> first pass. Its human gate waits 60 minutes.
        ev(1, fin, "specification", "draft", token_usage={"cost": 0.25}),
        ev(2, fin, "specification", "verify", payload={"passed": True, "cycle": 0}),
        ev(3, RunEventType.GATE_PAUSED, "specification", "gate"),
        ev(63, RunEventType.GATE_RESOLVED, "specification", "gate"),
        # plan: verify failed, redrafted -> not first pass.
        ev(64, fin, "plan", "draft", token_usage={"cost": 0.50}),
        ev(65, fin, "plan", "verify", payload={"passed": False, "cycle": 0}),
        ev(66, fin, "plan", "draft", token_usage={"cost": 0.50}),
        ev(67, fin, "plan", "verify", payload={"passed": True, "cycle": 1}),
        # ac-to-tests: clean draft and verify, but its rebuild placement needed a fix lap.
        ev(68, fin, "ac-to-tests", "draft"),
        ev(69, fin, "ac-to-tests", "verify", payload={"passed": True, "cycle": 0}),
        ev(70, fin, "r_ac_to_tests", "fix", payload={"cycle": 0}, token_usage={"cost": 0.10}),
        # Quota stop; resumed 5 hours later as attempt 2 of the SAME run_id.
        ev(370, start, ATTEMPT_STAGE, ATTEMPT_NODE),
        ev(371, fin, "minimal-code-to-green", "draft"),
        ev(372, fin, "minimal-code-to-green", "verify", payload={"passed": True, "cycle": 0}),
        # Another run's events never count.
        ev(373, fin, "remediation", "draft", run_id="r2", token_usage={"cost": 9.0}),
    ]
    stages = [("specification", None), ("plan", None), ("ac-to-tests", "r_ac_to_tests"),
              ("minimal-code-to-green", "r_minimal_code_to_green"), ("remediation", "r_remediation")]
    ctx = framework_context_from_events(events, stages=stages, run_id="r1")
    assert ctx["per_stage"] == {"specification": True, "plan": False, "ac-to-tests": False, "minimal-code-to-green": True}, ctx
    assert (ctx["first_pass"], ctx["stages"]) == (2, 4), ctx
    assert ctx["cost_usd"] == 1.35, ctx
    # Attempt 1: 0 -> 70 minus the 60-minute gate wait = 10 minutes; attempt 2: 370 -> 372 = 2 minutes.
    assert ctx["wall_seconds"] == 12 * 60, ctx
    # A verify-off stage is the caller's to exclude: passing only specification counts only it.
    assert framework_context_from_events(events, stages=stages[:1], run_id="r1")["stages"] == 1
    # No drafts -> n/a (None), not "0 of 0"; no cost reported anywhere -> None, not $0.
    empty = framework_context_from_events([ev(0, start, ATTEMPT_STAGE, ATTEMPT_NODE)], stages=stages, run_id="r1")
    assert (empty["first_pass"], empty["stages"], empty["cost_usd"], empty["wall_seconds"]) == (None, None, None, 0), empty
    assert framework_context_from_events([], stages=stages, run_id="r1")["wall_seconds"] is None


if __name__ == "__main__":
    _demo()
