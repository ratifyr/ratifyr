"""adversarial-compliance's deterministic verify: act on the audit's own verdict.

The stage this belongs to spent the whole consolidation as a stub -- a one-sentence inline prompt,
no findings passed in, a free-form `report: dict | None`, and no tools -- so it approved every run
without reading anything. Restoring the prompt and schema is only half the fix: an audit whose
findings nothing consumes is advisory, and advisory is how it came to be ignored.

Honest about its own strength: unlike the coverage or write-scope gates, this one reads a verdict the
MODEL assigned. The divergence findings carry evidence (file/line, test name, the Plan reference they
contradict), but the SEVERITY is judgement, not measurement. It is a real gate -- it blocks the run
and feeds specifics back -- but it is not machine-verified the way a parsed cobertura number is, and
should not be read as such.
"""

from __future__ import annotations

import logging
import shlex
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from ..schemas import presence_values as _findings_from
from . import adversarial_audit_checks as _ac
from .adversarial_audit_checks import BLOCKING_SEVERITIES, BLOCKING_VERDICTS, evaluate_audit
from .checks import Check, CheckLog

if TYPE_CHECKING:
    from ..graph import VerificationResult

logger = logging.getLogger(__name__)

# One bounded minor-sweep lap per run: the FIRST otherwise-passing verify that still carries minor
# findings fails once, so the stage's write-capable fix pass gets one shot at closing what is
# mechanically closeable, and the re-audit referees. Exactly once -- minors are where subjectivity
# lives, and a fix-until-zero-minors loop never converges (an adversarial auditor can always find
# one more). Keyed process-local per (thread_id, run_id): a process restart at worst repeats one
# bounded lap, same tolerance as every other in-memory per-run cache in this codebase.
_MINOR_SWEEP_DONE: set[tuple[str, str]] = set()
MINOR_SWEEP_MARKER = "[minor sweep]"


def sweep_regressions(before: Mapping[str, str], after: Mapping[str, str] | None) -> list[str]:
    """Tests that passed before the minor sweep and do not pass after it, sorted. `after` None (no
    suite produced results once the sweep ran -- say it broke the build) counts every passing test
    as broken. Pure."""
    passing = sorted(name for name, outcome in before.items() if outcome == "pass")
    if after is None:
        return passing
    return [name for name in passing if after.get(name) != "pass"]


async def guard_minor_sweep(
    provider: Any, thread_id: str, *, before: Mapping[str, str] | None, base_sha: str, run_id: str,
) -> list[str]:
    """After the minor sweep's fix turn, before it is committed: re-runs the unit suites and, when a
    test that passed before the sweep no longer passes -- on two runs, so one flaky test never costs
    the sweep -- sets the whole sweep aside (git_ops.set_aside_since onto refs/aidw/minor-sweep/<run>,
    evidence kept), records a ledger row and returns those tests. The sweep is optional polish: a
    minor it can't close without breaking a test stays an advisory finding. Observed live (Phase 2
    acceptance): a sweep added a wireframe badge, a unit test asserting the screen's exact element
    sequence went red, and the report gate spent a fix lap plus an e2e re-run on it. `before` None
    (no evidence before the sweep) skips the guard. Raises RuntimeError when the tree can't be
    cleaned: the caller must not commit a sweep it couldn't take back."""
    from .. import ac_eval, git_ops, repo_files  # lazy: ac_eval imports the gates package

    if not before:
        return []
    broken = sweep_regressions(before, await ac_eval.unit_outcomes(provider, thread_id))
    if broken:
        again = set(sweep_regressions(before, await ac_eval.unit_outcomes(provider, thread_id)))
        broken = [name for name in broken if name in again]
    if not broken:
        return []
    ref = f"refs/aidw/minor-sweep/{run_id}"
    aside = await git_ops.set_aside_since(
        provider, thread_id, base_sha, ref, f"minor sweep set aside: it turned {len(broken)} passing test(s) red",
    )
    await repo_files.append_ledger_entry(provider, thread_id, {
        "stage": "adversarial-compliance", "node": "minor_sweep_guard", "set_aside": aside, "ref": ref, "broken": broken,
    })
    logger.warning("adversarial gate: minor sweep set aside -- it turned passing tests red: %s", ", ".join(broken[:10]))
    return broken


# Task 13b: one line per DISTINCT rejection reason inside evaluate_audit/verify_adversarial_
# compliance below. Five: the empty-report guard, the missing-verdict and blocking-verdict
# branches of evaluate_audit's own if/elif (two independently-triggered reasons on the same
# field), the per-finding critical/major check, and the one-time minor-sweep bounce that
# verify_adversarial_compliance itself adds on top of evaluate_audit's verdict.
ADVERSARIAL_COMPLIANCE_HARD_RULES: tuple[str, ...] = (
    "You must produce a real report naming a plan_conformance_summary and an overall_verdict "
    "-- an empty or missing report cannot be told apart from an audit that never ran and is "
    "rejected outright.",
    "You must state an overall_verdict -- leaving it blank is itself a failure; this stage "
    "exists to render a judgement, not describe one.",
    "An overall_verdict of major_gaps or fails_to_conform blocks the run -- fix the code, or "
    "argue with evidence that the audit is wrong, rather than downgrading the verdict to pass.",
    "Any single divergence finding whose severity is critical or major blocks the run "
    "regardless of the overall_verdict you assign -- a per-finding critical/major cannot be "
    "waved off by an optimistic summary verdict.",
    "Even once the audit is otherwise clean (no critical/major finding, overall_verdict not "
    "blocking), any remaining minor divergence finding gets exactly one required fix pass -- "
    "close what is mechanically fixable then, not indefinitely later.",
)


ADV_REPORT = Check(
    _ac.CHECK_REPORT, "Audit report present",
    "The audit must hand back a report comparing the code to the approved Plan. An empty report can't "
    "be told apart from an audit that never happened.", "blocking",
)
ADV_VERDICT = Check(
    _ac.CHECK_VERDICT, "Verdict given and not blocking",
    "The audit must commit to an overall verdict, and major_gaps or fails_to_conform stops the run. "
    "A stage whose job is to judge has to actually judge.", "blocking",
)
ADV_BLOCKING_FINDINGS = Check(
    _ac.CHECK_BLOCKING_FINDINGS, "No critical or major divergences",
    "Any single finding rated critical or major blocks, whatever the overall verdict says. An upbeat "
    "summary can't cancel out a serious gap found underneath it.", "blocking",
)
ADV_MINOR_SWEEP = Check(
    "adversarial.minor_sweep", "Minor divergences get one fix pass",
    "When the audit is otherwise clean but minor divergences remain, the stage gets exactly one extra "
    "lap to fix the easy ones. One lap only, because a hunt for zero minors never converges.",
    "blocking", condition="once per run, when only minor divergences remain",
)
VERIFY_CHECKS: tuple[Check, ...] = (ADV_REPORT, ADV_VERDICT, ADV_BLOCKING_FINDINGS, ADV_MINOR_SWEEP)
_CHECK_MAP = {c.id: c for c in VERIFY_CHECKS}
_SWEEP_SCOPE_NOTE = "sweep flag is per-process: a restart can repeat the one sweep lap"


async def verify_adversarial_compliance(
    thread_id: str, content_dict: dict[str, Any], run_id: str, _baseline_commit: str | None, provider: Any,
    _chat_provider: str, _lap: int = 0, _audit_ran_this_lap: bool = True, *, log: CheckLog | None = None,
    state: Mapping[str, Any] | None = None,
) -> "VerificationResult":
    """The adversarial-compliance stage's deterministic verify: snapshots the audit's findings, fails on any
    blocking verdict or critical/major divergence, and grants one minor-sweep fix lap per run when only minor
    divergences remain. Records every sub-check in `log`."""
    # _chat_provider (StageSpec.deterministic_verify's Ruling-4 addition) is unused: this check has
    # no chat-model dispatch call of its own.
    from ..graph import VerificationResult

    log = log or CheckLog("adversarial-compliance_verify", VERIFY_CHECKS)
    await _snapshot_findings(provider, thread_id, run_id, content_dict)

    passed, tagged, ran = _ac.evaluate_audit_checks(content_dict)
    reasons = [reason for _check_id, reason in tagged]
    _record_checks(log, tagged, ran)
    if passed:
        return _passed_result(thread_id, run_id, content_dict, log)

    logger.info("adversarial gate: blocking (%d reason(s))", len(reasons))
    return VerificationResult(
        passed=False,
        feedback=(
            "The adversarial audit found the implementation does NOT conform to the approved Plan "
            "and Specification. Fix the code (or, where the audit is demonstrably wrong about the "
            "Plan, say so with evidence rather than lowering the finding's severity):\n"
            + "\n".join(f"- {reason}" for reason in reasons)
        ),
        report={
            "overall_verdict": content_dict.get("overall_verdict") if content_dict else None,
            "blocking_reasons": reasons,
        },
        checks=[r.to_dict() for r in log.results()],
    )


def _record_checks(log: CheckLog, tagged: list[tuple[str, str]], ran: Any) -> None:
    """Records each declared verify check in `log`: failed with its joined reasons when the audit
    evaluation tagged any, passed when it ran without a reason, unrecorded otherwise."""
    for check in VERIFY_CHECKS:
        check_reasons = [reason for check_id, reason in tagged if check_id == check.id]
        if check_reasons:
            log.record_tagged(_CHECK_MAP, [(check.id, "\n".join(check_reasons))])
        elif check.id in ran:
            log.passed(check)


def _passed_result(thread_id: str, run_id: str, content_dict: dict[str, Any], log: CheckLog) -> "VerificationResult":
    """The verdict for an audit with no blocking finding: passes, unless minor divergences remain and
    this run has not had its one minor-sweep fix lap yet (_minor_sweep)."""
    from ..graph import VerificationResult

    findings = _findings_from(content_dict.get("divergence_findings"))
    minors = [f for f in findings if str(f.get("severity") or "").lower() == "minor"]
    if not minors:
        log.passed(ADV_MINOR_SWEEP, "no minor findings")
    elif (thread_id, run_id) in _MINOR_SWEEP_DONE:
        log.passed(ADV_MINOR_SWEEP, f"{len(minors)} minor finding(s) left after this run's sweep lap ({_SWEEP_SCOPE_NOTE})")
    else:
        return _minor_sweep(thread_id, run_id, content_dict, minors, log)
    return VerificationResult(
        passed=True,
        feedback=(
            f"adversarial audit verdict {content_dict.get('overall_verdict')!r} with "
            f"{len(findings)} divergence finding(s), none critical/major"
        ),
        report={"overall_verdict": content_dict.get("overall_verdict"), "divergence_count": len(findings)},
        checks=[r.to_dict() for r in log.results()],
    )


def _minor_sweep(
    thread_id: str, run_id: str, content_dict: dict[str, Any], minors: list[dict[str, Any]], log: CheckLog,
) -> "VerificationResult":
    """The one minor-sweep fix lap per run: marks the run swept, fails ADV_MINOR_SWEEP and hands the
    fix pass every minor divergence as a blocking reason."""
    from ..graph import VerificationResult

    _MINOR_SWEEP_DONE.add((thread_id, run_id))
    log.failed(ADV_MINOR_SWEEP, f"{len(minors)} minor finding(s): one fix lap ({_SWEEP_SCOPE_NOTE})")
    logger.info("adversarial gate: minor sweep -- one fix lap for %d minor finding(s)", len(minors))
    lines = [
        f"- {MINOR_SWEEP_MARKER} [{f.get('severity')}] "
        f"{f.get('plan_reference') or 'unknown plan reference'}: {f.get('description')} -- "
        f"proposed: {f.get('proposed_resolution') or '(none)'}"
        for f in minors
    ]
    return VerificationResult(
        passed=False,
        feedback=(
            "MINOR SWEEP (one lap, will not repeat): the audit passed -- nothing critical or "
            "major -- but the minor divergences below are still open. Fix every one that is "
            "mechanically closeable without risk; SKIP any that requires a judgement call or "
            "endangers a passing test, and state per finding why you skipped it. The suite "
            "you leave behind must be at least as green as the one you found:\n"
            + "\n".join(lines)
        ),
        # blocking_reasons is what graph.make_verify_fix_node hands the write-capable fix
        # pass; without it the sweep lap ran a no-op fix (observed live, run d16959d3 lap 2:
        # verify_fix finished in 0.2 s and the three minors stayed open).
        report={
            "overall_verdict": content_dict.get("overall_verdict"),
            "minor_sweep": len(minors),
            "blocking_reasons": [line[2:] for line in lines],
        },
        checks=[r.to_dict() for r in log.results()],
    )


async def _snapshot_findings(provider: Any, thread_id: str, run_id: str, content_dict: dict[str, Any] | None) -> None:
    """One ledger row per verify lap with this lap's full findings list -- the exit report's
    divergence ledger diffs the first snapshot against the last to say deterministically which
    findings the fix laps closed and which stayed open (matched by plan_reference; no model
    self-report involved). Best-effort: a failed ledger write must never fail the gate."""
    from .. import repo_files

    try:
        await repo_files.append_ledger_entry(provider, thread_id, {
            "stage": "adversarial-compliance",
            "node": "divergence_snapshot",
            "run_id": run_id,
            "overall_verdict": (content_dict or {}).get("overall_verdict"),
            "findings": [
                {
                    "severity": f.get("severity"),
                    "plan_reference": f.get("plan_reference"),
                    "description": f.get("description"),
                    "proposed_resolution": f.get("proposed_resolution"),
                }
                for f in _findings_from((content_dict or {}).get("divergence_findings"))
            ],
        })
    except Exception:  # noqa: BLE001 -- advisory trail only
        logger.warning("divergence snapshot ledger write failed for thread_id=%s", thread_id, exc_info=True)


def _demo() -> None:
    """`cd agent && uv run python -m src.gates.adversarial_gate`."""
    # evaluate_audit is the sandbox leaf's (adversarial_audit_checks): its own self-check holds the verdict and
    # blocking-finding rules -- run here, never restated. Its fixtures are reused below.
    _ac._demo()
    absent_findings, contradictory = _ac._DEMO_ABSENT_FINDINGS, _ac._DEMO_CONTRADICTORY

    # This module's own _findings_from is schemas.presence_values: a legacy bare list too, never a crash.
    assert _findings_from([{"severity": "minor"}]) == [{"severity": "minor"}]
    assert _findings_from(None) == []
    assert _findings_from({"status": "absent", "values": [], "reason": "x"}) == []

    # Minor sweep: the first otherwise-passing verify with minors fails ONCE with sweep feedback;
    # the second identical call passes. Stubbed provider -- the snapshot write is best-effort.
    import asyncio

    class _StubProvider:
        """Sandbox stand-in whose every command succeeds with no output."""
        async def exec_in_sandbox(self, _thread_id, _cmd, **_kw):
            """Succeeds with empty output."""
            class _R:
                """A successful, empty ExecResult."""
                ok = True
                stdout = ""
                stderr = ""
            return _R()

    _MINOR_SWEEP_DONE.clear()
    minor_report = {
        "overall_verdict": "minor_gaps",
        "divergence_findings": {
            "status": "present",
            "values": [{
                "severity": "minor", "plan_reference": "Plan Step 4",
                "description": "empty-state copy differs from wireframe", "proposed_resolution": "align the copy",
            }],
        },
    }
    first = asyncio.run(verify_adversarial_compliance("t1", minor_report, "r1", None, _StubProvider(), "claude"))
    assert not first.passed and MINOR_SWEEP_MARKER in first.feedback and "Plan Step 4" in first.feedback, first
    # The fix pass reads report["blocking_reasons"] -- the sweep must hand it the minors verbatim.
    assert first.report["blocking_reasons"] and MINOR_SWEEP_MARKER in first.report["blocking_reasons"][0], first.report
    second = asyncio.run(verify_adversarial_compliance("t1", minor_report, "r1", None, _StubProvider(), "claude"))
    assert second.passed, second
    # A different run on the same thread gets its own sweep.
    third = asyncio.run(verify_adversarial_compliance("t1", minor_report, "r2", None, _StubProvider(), "claude"))
    assert not third.passed, third
    # Blocking findings still block regardless of sweep state, and no sweep fires with zero minors.
    _MINOR_SWEEP_DONE.clear()
    clean = asyncio.run(verify_adversarial_compliance(
        "t2",
        {"overall_verdict": "conforms", "divergence_findings": absent_findings},
        "r1", None, _StubProvider(), "claude",
    ))
    assert clean.passed, clean
    _MINOR_SWEEP_DONE.clear()

    # Per-sub-check rows.
    def _statuses(result: Any) -> list[tuple[str, str]]:
        """(check id, status) for every check row in a verification result."""
        return [(r["id"], r["status"]) for r in result.checks]

    ok = [(ADV_REPORT.id, "passed"), (ADV_VERDICT.id, "passed"), (ADV_BLOCKING_FINDINGS.id, "passed")]
    assert _statuses(clean) == ok + [(ADV_MINOR_SWEEP.id, "passed")], clean.checks
    assert _statuses(first) == ok + [(ADV_MINOR_SWEEP.id, "failed")], first.checks
    assert "per-process" in first.checks[-1]["detail"], first.checks
    assert _statuses(second) == ok + [(ADV_MINOR_SWEEP.id, "passed")] and "per-process" in second.checks[-1]["detail"]
    empty = asyncio.run(verify_adversarial_compliance("t3", None, "r1", None, _StubProvider(), "claude"))
    assert _statuses(empty) == [(ADV_REPORT.id, "failed")], empty.checks  # later checks never reached
    shared = CheckLog("adversarial-compliance_verify", VERIFY_CHECKS, strict=True)
    blocked = asyncio.run(verify_adversarial_compliance(
        "t3", {**contradictory, "overall_verdict": "major_gaps"}, "r1", None, _StubProvider(), "claude", log=shared,
    ))
    assert _statuses(blocked) == [(ADV_REPORT.id, "passed"), (ADV_VERDICT.id, "failed"), (ADV_BLOCKING_FINDINGS.id, "failed")]
    assert "US-0003.2" in blocked.checks[2]["detail"] and len(shared.results()) == 3
    def _demo_part2() -> None:
        """_demo, continued: every declared Check is referenced: tagged by the helper or logged here (text scan); Task 13b: ADVERSARIAL_COMPLIANCE_HARD_RULES -- one line per real...."""
        nonlocal asyncio
        _MINOR_SWEEP_DONE.clear()

        # Every declared Check is referenced: tagged by the helper or logged here (text scan).
        import inspect
        import sys

        helper_src = inspect.getsource(_ac.evaluate_audit_checks)
        me = sys.modules[__name__]
        # The gate records its checks itself and through its verdict helpers -- read all of them.
        gate_src = "".join(inspect.getsource(fn) for fn in (
            me.verify_adversarial_compliance, me._record_checks, me._passed_result, me._minor_sweep,
        ))
        for check in VERIFY_CHECKS:
            name = next((k for k, v in vars(_ac).items() if k.startswith("CHECK_") and v == check.id), None)
            var = next(k for k, v in globals().items() if v is check)
            referenced = helper_src.count(name) >= 2 if name else f"({var}" in gate_src
            assert referenced, f"{check.id} is declared but never recorded"

        # Task 13b: ADVERSARIAL_COMPLIANCE_HARD_RULES -- one line per real rejection branch in
        # evaluate_audit/verify_adversarial_compliance (see the constant's own comment for the count
        # breakdown).
        assert len(ADVERSARIAL_COMPLIANCE_HARD_RULES) == 5, len(ADVERSARIAL_COMPLIANCE_HARD_RULES)
        assert all(isinstance(r, str) and r.strip() for r in ADVERSARIAL_COMPLIANCE_HARD_RULES)

        # Minor-sweep guard: a sweep that turns a passing test red is set aside, whole; one that doesn't
        # is kept; no evidence before the sweep skips the guard.
        import asyncio
        from types import SimpleNamespace
        from unittest.mock import patch

        from .. import ac_eval, git_ops, repo_files

        assert sweep_regressions({"a": "pass", "b": "pass", "c": "fail"}, {"a": "pass", "b": "fail", "c": "fail"}) == ["b"]
        assert sweep_regressions({"a": "pass"}, {}) == ["a"], "a passing test that vanished is broken too"
        assert sweep_regressions({"a": "pass", "b": "fail"}, None) == ["a"], "no results after the sweep: every passing test"

        calls: list[str] = []

        class _Box:
            """Sandbox stand-in that records each command and succeeds."""
            async def exec_in_sandbox(self, _t: str, command: str, **_kw: Any) -> Any:
                """Records the command and returns success."""
                calls.append(command)
                return SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")

        runs: list[dict[str, str]] = []

        async def _after(_p: Any, _t: str) -> dict[str, str]:
            """Stand-in for ac_eval.unit_outcomes: the next canned test outcomes."""
            return runs.pop(0)

        async def _head(_p: Any, _t: str) -> str:
            """Stand-in for git_ops.head_commit: the fixer's commit."""
            return "fixer-commit"

        async def _aside(_p: Any, _t: str, ref: str, message: str) -> str:
            """Stand-in for git_ops.set_aside_uncommitted: records the ref and message."""
            calls.append(f"aside {ref} {message}")
            return "aside-sha"

        ledger: list[dict[str, Any]] = []

        async def _ledger(_p: Any, _t: str, entry: dict[str, Any]) -> None:
            """Stand-in for repo_files.append_ledger_entry: records the entry."""
            ledger.append(entry)

        red, green = {"a": "pass", "b": "fail"}, {"a": "pass", "b": "pass"}
        before = {"a": "pass", "b": "pass"}
        with patch.object(git_ops, "head_commit", _head), patch.object(git_ops, "set_aside_uncommitted", _aside),             patch.object(ac_eval, "unit_outcomes", _after), patch.object(repo_files, "append_ledger_entry", _ledger):
            runs[:] = [red, red]
            broken = asyncio.run(guard_minor_sweep(_Box(), "t", before=before, base_sha="base0", run_id="r1"))
            assert broken == ["b"], broken
            assert calls == ["git reset -q --soft base0", "aside refs/aidw/minor-sweep/r1 minor sweep set aside: it turned 1 passing test(s) red"], calls
            assert ledger == [{"stage": "adversarial-compliance", "node": "minor_sweep_guard", "set_aside": "aside-sha",
                               "ref": "refs/aidw/minor-sweep/r1", "broken": ["b"]}], ledger
            calls.clear()
            ledger.clear()
            runs[:] = [green]
            assert asyncio.run(guard_minor_sweep(_Box(), "t", before=before, base_sha="base0", run_id="r1")) == []
            runs[:] = [red, green]  # red once, green on the confirming run: a flake never costs the sweep
            assert asyncio.run(guard_minor_sweep(_Box(), "t", before=before, base_sha="base0", run_id="r1")) == []
            assert asyncio.run(guard_minor_sweep(_Box(), "t", before=None, base_sha="base0", run_id="r1")) == []
            assert calls == [] and ledger == [] and runs == [], "a kept sweep, or no evidence before it, touches nothing"
        print("adversarial_gate self-check: all assertions passed")
    _demo_part2()


if __name__ == "__main__":
    _demo()
