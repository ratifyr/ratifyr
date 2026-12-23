"""The exit criteria (spec §6.1): one structured, pure function per criterion, each returning a
CriterionResult(id, label, status, detail, items). report_gate, the metrics-exit verify and finalize
all consume these results.

Statuses: met | not_met | not_measured | not_applicable. Merge-ready means every criterion is met or
not_applicable -- a not_measured criterion blocks exactly like a failed one.

Trust rule (spec §6.1, T1 applied to the gate): every input comes from checkpointed graph state or
from the measurement metrics_compute ran in this lap, assembled ONLY by criteria_inputs_from_state.
Nothing here reads a file: not metrics-latest.json, ledger.jsonl, the spec ledger,
repo-scan-baseline.json or 07-remediation.approved.json. The self-check proves a planted or edited
agent-writable file changes no criterion.

`cd agent && uv run python -m src.exit_criteria`
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from appscan import zap_report

from . import config, repo_scan, report_scores
from .gates import coverage_parsing, exit_readiness_checks
from .gates.remediation_evaluate_checks import accounted_for
from .schemas import presence_values
from .text_truncate import truncate_middle

MET = "met"
NOT_MET = "not_met"
NOT_MEASURED = "not_measured"
NOT_APPLICABLE = "not_applicable"

# Criterion id -> the label every surface shows. Insertion order IS the numeric order.
LABELS: dict[str, str] = {
    "0": "No terminal failure or other blocker",
    "1": "No open gating finding",
    "2": "Security-critical scanners healthy",
    "3": "Test coverage at the threshold",
    "4": "Duplication under the threshold",
    "5": "No regression against the baseline",
    "6a": "Every criterion's tests pass",
    "6b": "End-to-end tests pass",
    # R121: an honest label -- the signed-out probe. No check proves dynamically that one role can't
    # reach another role's routes (ZAP design 2026-10-24, "Known gap").
    "7": "Route security (anonymous probe)",
    "8": "Accessibility at the threshold",
    "9": "Every requested criterion delivered",
    "10": "Code Health at the floor",
    "11": "App Health at the floor",
    "12": "Run bookkeeping complete",
    "13": "Dynamic security scan (ZAP)",
    "14": "Responsive and brand UI (runtime probe)",
}


@dataclass(frozen=True)
class CriterionItem:
    """One thing behind a criterion's verdict: its text, whether the fixer can act on it, what it refers to
    (finding, path, test, route or criterion id), and the failure detail for the fix brief."""
    text: str
    fixable: bool
    ref: dict[str, Any]  # finding_key / path / test / route / ac_id -- what the fixer acts on
    # The failure output from the platform's own test runs (ac_execution["failure_details"], masked and
    # trimmed by ac_eval), for the report fix brief. Never part of `ref`, so never of the fingerprint:
    # the same failures with a different message are no progress.
    detail: str = ""


@dataclass(frozen=True)
class CriterionResult:
    """One exit criterion's verdict: id, label, status (met, not met, not measured, not applicable), a
    one-line detail and the items behind it."""
    id: str
    label: str
    status: str
    detail: str
    items: tuple[CriterionItem, ...] = ()


@dataclass(frozen=True)
class CriteriaInputs:
    """Every field from checkpointed state or this lap's measurement -- see criteria_inputs_from_state."""

    run_id: str
    measured_sha: str | None
    run_failure: dict[str, Any] | None
    targeted_fix_refused: dict[str, Any] | None
    code_health: dict[str, Any] | None
    known_gaps: tuple[str, ...]
    duplication_percent: float | None
    duplication_clones: tuple[dict[str, Any], ...]
    coverage: dict[str, Any] | None
    baseline: dict[str, Any] | None
    own_ac_ids: tuple[str, ...]  # this run's requested criteria (report_scores.requested_criteria)
    ac_execution: dict[str, Any] | None
    per_ac: dict[str, dict[str, Any]]  # ac_execution["per_ac"], {} when absent
    quarantined_tests: frozenset[str]
    # Tests waiting on config (spec Goal 8): {test: the settings it waits on}, from this lap's suites
    # (ac_execution["waiting_tests"]) and its e2e (e2e["config_waiting"], when e2e reached a verdict).
    # Excluded like a quarantined flaky test, and named apart from those.
    config_waiting: dict[str, tuple[str, ...]]
    # Live fix 9, the mirror image: {test: its [config-unset:] settings} for the tests not applicable
    # while those settings are set (ac_execution["not_applicable_tests"], e2e["config_not_applicable"]).
    # Excluded exactly like config_waiting, and named apart from it.
    config_not_applicable: dict[str, tuple[str, ...]]
    ui_app: bool
    e2e: dict[str, Any] | None
    lighthouse: dict[str, Any] | None
    auth_enforced: bool
    auth_check: dict[str, Any] | None
    # This lap's ZAP scan (e2e["zap"]: zap_report.ZapResult plus passes/elapsed/lap/run_id), None when
    # absent or stamped with another run or lap -- criterion 13.
    zap: dict[str, Any] | None
    # This lap's runtime UI probe (e2e["ui_probe"]), stamped alike -- criterion 14.
    ui_probe: dict[str, Any] | None
    # The run's sign-in posture (graph.get_app_auth: checkpointed state, never a repo file -- R33):
    # criterion 0's sign-in items and criterion 7's wording (R103).
    posture: str | None
    posture_reason: str | None
    posture_decided_by: str | None  # the repo admin whose decision set it; None when the table did
    # R53/R106/R144/R151, under preserve or off: the files whose sign-in changed between the measured
    # commit (the PR branch's head on GitHub, R150) and its merge-base with <source_branch>, or the
    # session's sign-in baseline (R135) -- a preserve run's own sign-in files, and any file whose diff
    # strips a sign-in signature line (metrics_compute, config_inventory.sign_in_changes); [] once an
    # admin acknowledged a sign-in change; None when not computed (enforce, blocked) or when the
    # baseline could not be established (criterion 0 fails closed on that under preserve or off).
    sign_in_changed: list[str] | None
    repo: str | None  # "owner/repo" from the session row: criterion 0's Repository Settings link
    startable: bool
    manifest_problems: tuple[str, ...] | None
    readme_problems: tuple[str, ...]
    screenshots: int
    # The ONE dict report_scores.app_health_category scores: criterion 11 judges it and the report
    # (T7) renders it. Its "route_security" is criterion 7's verdict too.
    app_health_inputs: dict[str, Any]


def _result(cid: str, status: str, detail: str, items: Iterable[CriterionItem] = ()) -> CriterionResult:
    """A CriterionResult for criterion `cid`, labelled from LABELS."""
    return CriterionResult(cid, LABELS[cid], status, detail, tuple(items))


def _num(value: Any) -> bool:
    """Whether `value` is a real number (bools excluded)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# --- item builders -----------------------------------------------------------------------------


def _finding_items(findings: Iterable[dict[str, Any]]) -> list[CriterionItem]:
    """One fixable-or-not item per finding: '[severity] rule @ path:line -- title', keyed by finding_key."""
    items = []
    for f in findings:
        where = f"{f.get('path') or '?'}" + (f":{f['line']}" if f.get("line") is not None else "")
        text = f"[{f.get('severity')}] {f.get('rule_id')} @ {where} -- {f.get('title') or ''}".rstrip(" -")
        items.append(CriterionItem(text, bool(f.get("fixable")), {"finding_key": f.get("finding_key")}))
    return items


def _coverage_items(coverage: dict[str, Any] | None) -> list[CriterionItem]:
    """The uncovered files. The rates are in the ref (rounded as displayed), so a fix lap that raises
    a file's coverage without clearing it still moves the progress fingerprint."""
    gaps = sorted((coverage or {}).get("gaps") or [], key=lambda g: str(g.get("file") or ""))
    items = []
    for g in gaps:
        if not g.get("file"):
            continue
        line, branch = round(float(g.get("line_rate") or 0), 1), round(float(g.get("branch_rate") or 0), 1)
        items.append(CriterionItem(f"{g.get('file')}: line {line:.1f}%, branch {branch:.1f}%", True,
                                   {"path": g.get("file"), "line_rate": line, "branch_rate": branch}))
    return items


def _failing_test_items(ac_execution: dict[str, Any] | None, quarantined: Iterable[str]) -> list[CriterionItem]:
    """One fixable item per failing test that is not quarantined, carrying its failure detail."""
    failing = sorted(set((ac_execution or {}).get("failing_tests") or []) - set(quarantined))
    details = (ac_execution or {}).get("failure_details") or {}
    return [CriterionItem(name, True, {"test": name}, str(details.get(name) or "")) for name in failing]


def _ac_detail(row: dict[str, Any], details: dict[str, str]) -> str:
    """A per-criterion item's detail: its runs and passes, then each of its tests' failure output."""
    lines = [f"{row['runs']} run(s), {row.get('passed', 0)} passed"] if "runs" in row else []
    lines += [f"{name}: {details[name]}" for name in row.get("test_names") or () if details.get(name)]
    return "\n".join(lines)


def _open_route_items(auth_check: dict[str, Any] | None) -> list[CriterionItem]:
    """Criterion 7's fixable items: each route that answered signed out (a violation) and each that
    errored signed out (plan 2026-11-02 rev 4 D1: a 5xx, no answer or a redirect loop)."""
    items = []
    for v in (auth_check or {}).get("verdicts") or []:
        if v.get("verdict") == "violation":
            text = (
                f"{v.get('route')} is on the anonymous allowlist but redirected to sign-in"
                if v.get("allowlisted") else f"{v.get('route')} answered {v.get('status')} unauthenticated"
            )
        elif v.get("verdict") == "error":
            status = int(v.get("status") or 0)
            how = "answered nothing" if status == 0 else ("ended in a redirect loop" if 300 <= status < 400 else f"answered {status}")
            text = f"{v.get('route')} {how} signed out: it must be rejected by auth before its handler runs"
        else:
            continue
        items.append(CriterionItem(text, True, {"route": v.get("route"), "url": v.get("url")}))
    return items


def _a11y_items(lighthouse: dict[str, Any] | None, below: float) -> list[CriterionItem]:
    """One fixable item per route whose Lighthouse accessibility score is below `below`."""
    items = []
    for route, scores in sorted(((lighthouse or {}).get("per_route") or {}).items()):
        score = (scores or {}).get("accessibility")
        if _num(score) and score < below:
            items.append(CriterionItem(f"{route}: accessibility {score}", True, {"route": route, "audit": "accessibility"}))
    return items


# --- one function per criterion ----------------------------------------------------------------


# Criterion 0's sign-in blockers (R103). Never fixable: only a repository admin settles one -- by
# deciding the posture in Settings, or by acknowledging a sign-in change at the Specification review.
SIGN_IN_UNDECIDED = "the sign-in posture is undecided"
SIGN_IN_CHANGED = "the app's own sign-in code changed under preserve"
SIGN_IN_REMOVED = "the app's own sign-in code was removed or changed"  # posture off (R151)
SIGN_IN_BASELINE_UNKNOWN = "the sign-in baseline could not be established"


def sign_in_blockers(inputs: CriteriaInputs) -> list[str]:
    """Criterion 0's sign-in items (R103, R106, R151). An undecided ("blocked") posture never runs as
    merge-ready. Under preserve and off the platform never probes the app's sign-in, so it checks
    that sign-in for tampering instead. Under preserve, any of the app's own sign-in files changed;
    under both, any file whose diff strips a sign-in signature line (R151: under off, the app's
    sign-in was removed). Either blocks, measured since the measured commit's merge-base with the
    source branch, as GitHub holds them (R144), on the branch the PR merges (R150), or since the
    session's acknowledged sign-in baseline (R135), unless a repo admin acknowledged the change
    (sign_in_changed is then []). A baseline that could not be established blocks too (fail
    closed). Pure."""
    if inputs.posture == "blocked":
        where = f" (/settings/{inputs.repo})" if inputs.repo else ""
        return [f"{SIGN_IN_UNDECIDED} -- a repository admin decides it in Repository Settings{where}"]
    if inputs.posture not in ("preserve", "off"):
        return []
    if inputs.sign_in_changed is None:
        return [f"{SIGN_IN_BASELINE_UNKNOWN}, so the app's own sign-in was not compared with the source branch"]
    if inputs.sign_in_changed:
        what = SIGN_IN_CHANGED if inputs.posture == "preserve" else SIGN_IN_REMOVED
        return [f"{what}: {', '.join(inputs.sign_in_changed)}"]
    return []


def sign_in_preserved_note(inputs: CriteriaInputs) -> str | None:
    """A preserve run's one-line truth (criterion 7's not-applicable detail, and the Metrics Report's
    risk, INT-11): the app keeps its own sign-in, and the platform never probes it. Pure."""
    if inputs.posture != "preserve":
        return None
    who = f"decided by {inputs.posture_decided_by}" if inputs.posture_decided_by else "detected"
    return f"Sign-in preserved ({who}): not probed by the platform"


def terminal_criterion(
    run_failure: dict[str, Any] | None, refusal: dict[str, Any] | None, sign_in: Sequence[str] = (),
) -> CriterionResult:
    """0: a terminal pipeline failure, a refused targeted fix, or a sign-in blocker (sign_in_blockers,
    R103). Never fixable, so report_gate_nodes.decide exits on it without a lap."""
    from . import exit_nodes  # local: exit_nodes imports metrics_nodes, which imports this module

    reasons = [
        *([exit_nodes._terminal_failure_reason(run_failure)] if run_failure else []),  # noqa: SLF001 -- one wording
        *([exit_nodes._targeted_fix_refused_reason(refusal)] if refusal else []),  # noqa: SLF001
        *sign_in,
    ]
    if not reasons:
        return _result("0", MET, "no terminal failure or other blocker")
    return _result("0", NOT_MET, "; ".join(reasons), (CriterionItem(r, False, {"blocker": r}) for r in reasons))


def gating_criterion(findings: Sequence[dict[str, Any]], *, severity_floor: str) -> CriterionResult:
    """1: open gating findings (a sign-in bypass finding gates below the floor too, U2)."""
    n = len(findings)
    floor = f"(severity floor {severity_floor!r}; sign-in bypass findings gate at any severity)"
    if n == 0:
        return _result("1", MET, f"no gating finding open {floor}")
    return _result("1", NOT_MET, f"{n} gating finding(s) open {floor}", _finding_items(findings))


# Security-critical scanners no setting can demote (R120: nothing configurable turns a backdoor or
# secret check off). AIDW_SECURITY_CRITICAL_TOOL_NAMES adds to this floor, never removes from it.
# semgrep-platform fails when the platform rule pack did not load (repo_scan.parse_semgrep_platform).
SECURITY_CRITICAL_TOOL_FLOOR = frozenset({"semgrep", "semgrep-platform", "gitleaks"})


def scanners_criterion(degraded: Iterable[str] | None) -> CriterionResult:
    """2: a security-critical tool (SECURITY_CRITICAL_TOOL_FLOOR plus config.AIDW_SECURITY_CRITICAL_TOOL_NAMES)
    failed or is missing. Infra: never fixable."""
    if degraded is None:
        return _result("2", NOT_MEASURED, "no code health scan ran this lap")
    bad = sorted(set(degraded) & (SECURITY_CRITICAL_TOOL_FLOOR | set(config.AIDW_SECURITY_CRITICAL_TOOL_NAMES)))
    if not bad:
        return _result("2", MET, "every security-critical scanner completed")
    detail = (
        "security-critical tool(s) failed or are missing, so their findings cannot be trusted "
        f"as \"clean\": {', '.join(bad)}"
    )
    return _result("2", NOT_MET, detail, (CriterionItem(f"{tool} did not complete", False, {"tool": tool}) for tool in bad))


def coverage_criterion(
    coverage: dict[str, Any] | None, *, commit: str | None = None,
) -> CriterionResult:
    """3: line AND branch >= MIN_COVERAGE_PERCENT. Missing rates are not_measured, never met. With
    `commit`, rates stamped with a different commit are not_measured (the measured-commit rule)."""
    minimum = coverage_parsing.MIN_COVERAGE_PERCENT
    cov = coverage or {}
    line, branch = cov.get("line_rate"), cov.get("branch_rate")
    if not _num(line) or not _num(branch):
        return _result("3", NOT_MEASURED, "coverage unmeasured -- line/branch rate unavailable, which must never pass as '--%'")
    if commit is not None and cov.get("commit") != commit:
        return _result("3", NOT_MEASURED, f"coverage unmeasured at {commit[:12] or 'this commit'} -- the recorded rates belong to another commit")
    if line < minimum or branch < minimum:
        return _result(
            "3", NOT_MET, f"coverage below threshold: line {line:.1f}%, branch {branch:.1f}% (minimum {minimum:.0f}%)",
            _coverage_items(cov),
        )
    return _result("3", MET, f"line {line:.1f}%, branch {branch:.1f}% (minimum {minimum:.0f}%)")


def duplication_criterion(percent: float | None, clones: Iterable[dict[str, Any]] = ()) -> CriterionResult:
    """4: duplication <= MAX_DUPLICATION_PERCENT. An unmeasured percentage is not_measured."""
    maximum = config.MAX_DUPLICATION_PERCENT
    if not _num(percent):
        return _result("4", NOT_MEASURED, "duplication unmeasured -- jscpd produced no percentage")
    if percent > maximum:
        items = [
            CriterionItem(f"{c.get('path')}:{c.get('start_line')} duplicates {c.get('duplicate_of')} ({c.get('lines')} lines)",
                          True, {"path": c.get("path"), "line": c.get("start_line"), "duplicate_of": c.get("duplicate_of")})
            for c in clones if c.get("path")
        ]
        return _result("4", NOT_MET, f"duplication {percent:.1f}% exceeds the {maximum:.0f}% threshold", items)
    return _result("4", MET, f"duplication {percent:.1f}% (maximum {maximum:.0f}%)")


def regression_criterion(
    *, applies: bool, pairs: Sequence[tuple[str, float | None, float | None, float, Sequence[CriterionItem]]],
) -> CriterionResult:
    """5: each (name, baseline, now, tolerance, items) pair regressed iff now < baseline - tolerance.
    Pairs with a missing side are skipped; none comparable at all is not_measured."""
    if not applies:
        return _result("5", NOT_APPLICABLE, "no brownfield baseline code to compare against")
    comparable = [p for p in pairs if _num(p[1]) and _num(p[2])]
    regressed = [p for p in comparable if p[2] < p[1] - p[3]]
    if regressed:
        detail = "; ".join(f"{name} regressed {before} -> {after} (beyond {tol}pt tolerance)" for name, before, after, tol, _ in regressed)
        seen: set[str] = set()
        items = []
        for _, _, _, _, pair_items in regressed:
            for item in pair_items:
                key = json.dumps(item.ref, sort_keys=True, default=str)
                if key not in seen:
                    seen.add(key)
                    items.append(item)
        return _result("5", NOT_MET, detail, items)
    if not comparable:
        return _result("5", NOT_MEASURED, "regression unmeasured -- no baseline value is comparable with this lap's")
    return _result("5", MET, "coverage and Code Health within tolerance of the baseline")


def _waiting_note(names: Iterable[str], label: str) -> str:
    """The detail suffix naming the tests (or criteria) waiting on config (spec Goal 8: every one is
    listed, so a reviewer sees exactly what was excused), apart from quarantined ones; "" for none."""
    names = sorted(names)
    return f"; {len(names)} {label}: {', '.join(names)}" if names else ""


def tests_criterion(
    applies: bool, ac_execution: dict[str, Any] | None, quarantined: Iterable[str], waiting: Iterable[str] = (),
    not_applicable: Iterable[str] = (),
) -> CriterionResult:
    """6a: every test of the last eval attempt passes, quarantined flaky tests, tests waiting on
    config (spec Goal 8) and tests not applicable while set (live fix 9) excluded -- each named apart."""
    if not applies:
        return _result("6a", NOT_APPLICABLE, "the run has no criteria")
    execution = ac_execution or {}
    if execution.get("status") != "evaluated":
        return _result("6a", NOT_MEASURED, f"tests did not run ({execution.get('reason') or 'no suite execution recorded'})")
    rate = execution.get("overall_pass_rate") or {}
    named = set(waiting) & set(execution.get("waiting_tests") or {})  # the ones this lap's eval recorded
    if not rate.get("total") or "failing_tests" not in execution:
        # Every test waiting leaves a total of 0: say so (the verdict is the same -- nothing was measured).
        if named and not rate.get("total"):
            return _result("6a", NOT_MEASURED, f"every test waits on config: {', '.join(sorted(named))}")
        return _result("6a", NOT_MEASURED, "no per-test results were recorded")
    items = _failing_test_items(execution, {*quarantined, *waiting, *not_applicable})
    if items:
        return _result("6a", NOT_MET, f"{len(items)} test(s) failing", items)
    excused = len(report_scores.excused_failures(execution, quarantined))
    named_na = set(not_applicable) & set(execution.get("not_applicable_tests") or {})
    return _result("6a", MET, f"{rate.get('passed')} of {rate.get('total')} tests pass"
                   + (f"; {excused} quarantined flaky test(s) excluded" if excused else "")
                   + _waiting_note(named, "test(s) waiting on config excluded")
                   + _waiting_note(named_na, "test(s) not applicable while set excluded"))


def _e2e_failure_items(run: dict[str, Any], excused: set[str]) -> list[CriterionItem]:
    """One fixable item per failed e2e test, leaving out the `excused` ones (waiting on config or not
    applicable while set)."""
    head, tail = config.REPORT_FIX_FAILURE_HEAD_CHARS, config.REPORT_FIX_FAILURE_TAIL_CHARS
    return [CriterionItem(str(t.get("title") or "e2e failure"), True, {"spec": t.get("title")},
                          truncate_middle(str(t.get("error") or ""), head, tail))
            for t in run.get("failed_tests") or [] if isinstance(t, dict) and t.get("title") not in excused]


def e2e_criterion(
    ui_app: bool, e2e: dict[str, Any] | None, waiting: Iterable[str] = (), not_applicable: Iterable[str] = (),
) -> CriterionResult:
    """6b: e2e passed, on UI apps. A test waiting on config (spec Goal 8) or not applicable while set
    (live fix 9) -- e2e_run moved both out of failed_tests -- is named in the detail, never an item."""
    if not ui_app:
        return _result("6b", NOT_APPLICABLE, "not a UI app")
    run = e2e or {}
    status = run.get("status")
    if run.get("cannot_verify") or status not in ("passed", "failed"):
        why = run.get("skipped_reason") or status or "never started"
        return _result("6b", NOT_MEASURED, f"e2e did not reach a verdict ({why})")
    waiting, not_applicable = set(waiting), set(not_applicable)
    if status == "failed":
        items = _e2e_failure_items(run, waiting | not_applicable)
        return _result("6b", NOT_MET, f"e2e failed ({len(items)} failure(s))", items)
    mine = waiting & set(run.get("config_waiting") or {})
    mine_na = not_applicable & set(run.get("config_not_applicable") or {})
    return _result("6b", MET, f"{run.get('passed')} of {run.get('total')} e2e tests passed" + _waiting_note(mine, "waiting on config")
                   + _waiting_note(mine_na, "not applicable while set"))


def route_security_criterion(status: str, inputs: CriteriaInputs) -> CriterionResult:
    """7: report_scores.route_security's verdict (the same rule the App Health row scores), worded for
    the run's posture (R103). Not applicable names why: preserved, off or undecided. An enforce run is
    never not applicable for lack of an HTTP surface (R153): a library, CLI or mobile repo gets there
    through a repo admin's mode `none` (posture off). A pass states how strong its evidence is (R121:
    the routes are agent-reported, the sign-in plumbing is never probed, and no check proves one role
    can't reach another role's routes). A violation or an unproven probe reads as spec T4's
    access-control line, which the PR body carries in every mode (R104, R60). With e2e skipped, it
    says the probe did not run and why (R62)."""
    auth_check = inputs.auth_check or {}
    verdicts = [v for v in auth_check.get("verdicts") or [] if isinstance(v, dict)]
    if status == report_scores.NOT_APPLICABLE:
        return _route_security_not_applicable(inputs)
    if status == "protected":
        def count(verdict: str) -> int:
            """How many probed routes received `verdict`."""
            return sum(1 for v in verdicts if v.get("verdict") == verdict)

        return _result("7", MET, (
            f"signed-out probe: {count('protected')} protected route(s), 0 violations; agent-reported routes: "
            f"{len(verdicts)} probed, {int(auth_check.get('dropped_over_cap') or 0)} over the cap, "
            f"{count('inconclusive')} inconclusive; sign-in plumbing paths not probed; "
            "role-to-role access not checked dynamically"
        ))
    if status in ("violation", "error"):
        items = _open_route_items(inputs.auth_check)
        if status == "violation":
            opened = sum(1 for v in verdicts if v.get("verdict") == "violation")
            return _result("7", NOT_MET, f"access control violations found: {opened} route(s) answered signed out", items)
        return _result("7", NOT_MET, f"access control errors found: {len(items)} route(s) errored signed out", items)
    return _route_security_unverified(inputs, auth_check)


def _route_security_not_applicable(inputs: CriteriaInputs) -> CriterionResult:
    """7, not applicable: names why -- sign-in preserved, off, undecided, or not enforced."""
    if inputs.posture == "preserve":
        return _result("7", NOT_APPLICABLE, sign_in_preserved_note(inputs) or "")
    if inputs.posture == "off":
        return _result("7", NOT_APPLICABLE, "sign-in is off by repository setting")
    if inputs.posture == "blocked":
        return _result("7", NOT_APPLICABLE, f"not probed: {SIGN_IN_UNDECIDED} (criterion 0)")
    return _result("7", NOT_APPLICABLE, "the run does not enforce sign-in")


def _route_security_unverified(inputs: CriteriaInputs, auth_check: dict[str, Any]) -> CriterionResult:
    """7, not measured: e2e was skipped (and why), the probe hit a platform fault, or it proved nothing."""
    e2e = inputs.e2e or {}
    if e2e.get("status") == "skipped":
        return _result("7", NOT_MEASURED, (
            "access control not verified: e2e was skipped, so the signed-out probe did not run "
            f"({e2e.get('skipped_reason') or 'no reason recorded'})"
        ))
    if auth_check.get("probe_error"):  # final review I1: a platform fault, recorded by e2e
        return _result("7", NOT_MEASURED, f"access control not verified: {auth_check.get('feedback')}")
    return _result("7", NOT_MEASURED, "access control not verified: the auth probe did not prove protection in this run")


def accessibility_criterion(ui_app: bool, lighthouse: dict[str, Any] | None) -> CriterionResult:
    """8: Lighthouse accessibility (worst route) >= LIGHTHOUSE_A11Y_MIN, on UI apps. A blocking audit
    that failed on a route this run did not touch (e2e's advisory_audits) is named, and blocks nothing."""
    if not ui_app:
        return _result("8", NOT_APPLICABLE, "not a UI app")
    minimum = config.LIGHTHOUSE_A11Y_MIN
    a11y = (lighthouse or {}).get("accessibility")
    if not _num(a11y):
        return _result("8", NOT_MEASURED, "accessibility unmeasured -- Lighthouse produced no score")
    advisory = (lighthouse or {}).get("advisory_audits") or []
    note = f"; on routes this run did not touch: {', '.join(advisory)}" if advisory else ""
    if a11y < minimum:
        return _result("8", NOT_MET, f"accessibility {a11y} below {minimum}{note}", _a11y_items(lighthouse, minimum))
    return _result("8", MET, f"accessibility {a11y} (minimum {minimum}){note}")


def _ui_probe_items(blocking: Iterable[dict[str, Any]]) -> list[CriterionItem]:
    """One fixable item per blocking finding, so a fix lap that clears one moves the fingerprint."""
    return [
        CriterionItem(f"{f.get('route')} at {f.get('viewport')}: {f.get('check')}", True,
                      {key: f.get(key) for key in ("route", "viewport", "check", "selector")},
                      f"{f.get('message')} Fix: {f.get('fix')}")
        for f in blocking
    ]


def responsive_criterion(ui_app: bool, ui_probe: dict[str, Any] | None, e2e: dict[str, Any] | None) -> CriterionResult:
    """14: this lap's runtime UI probe (appscan's ui check, e2e_nodes._store_ui_probe), on UI apps.
    Skipped only by a run from before the probe. A probe that scanned no route, or none recorded, is not
    measured, never a pass; routes it could not scan alongside ones it did are named in the detail."""
    if not ui_app:
        return _result("14", NOT_APPLICABLE, "not a UI app")
    probe = ui_probe or {}
    status, reason = probe.get("status"), probe.get("reason")
    if status == "skipped":
        return _result("14", NOT_APPLICABLE, str(reason or "the probe was skipped"))
    if status not in ("passed", "failed"):
        failed_boot = ((e2e or {}).get("prod_boot") or {}).get("status") == "failed"
        why = reason or ("the production boot failed" if failed_boot else "no probe of this lap's app was recorded")
        return _result("14", NOT_MEASURED, f"runtime UI probe not measured: {why}")
    blocking, errors = probe.get("blocking") or [], probe.get("errors") or []
    detail = (f"{len(blocking)} blocking, {len(probe.get('advisory') or [])} advisory on "
              f"{probe.get('routes_checked')} route(s)" + (f"; {len(errors)} not scanned, first: {errors[0]}" if errors else ""))
    return _result("14", NOT_MET, detail, _ui_probe_items(blocking)) if status == "failed" else _result("14", MET, detail)


def delivery_criterion(requested: Sequence[str], ac_execution: dict[str, Any] | None) -> CriterionResult:
    """9: every requested criterion's tests pass in this lap's measurement (spec §5.3 Delivery). A
    criterion whose only non-passing tests wait on config (per_ac "waiting", spec Goal 8) or are not
    applicable while set (per_ac "not_applicable", live fix 9) is not delivered -- not counted, nor
    stamped by finalize -- but excused, and named."""
    if not requested:
        return _result("9", NOT_APPLICABLE, "the run has no requested criteria")
    execution = ac_execution or {}
    if execution.get("status") != "evaluated":
        return _result("9", NOT_MEASURED, "criteria were not evaluated this lap")
    per_ac = execution.get("per_ac") or {}
    delivered, total = report_scores.delivery(list(requested), per_ac)
    waiting = _acs_with_status(requested, per_ac, "waiting")
    not_applicable = _acs_with_status(requested, per_ac, "not_applicable")
    detail = (f"{delivered} of {total} requested criteria delivered" + _waiting_note(waiting, "waiting on config")
              + _waiting_note(not_applicable, "not applicable while set"))
    if delivered + len(waiting) + len(not_applicable) == total:
        return _result("9", MET, detail)
    return _result("9", NOT_MET, detail, _undelivered_items(requested, per_ac, execution.get("failure_details") or {}))


def _acs_with_status(requested: Sequence[str], per_ac: dict[str, Any], status: str) -> list[str]:
    """The requested criteria whose per_ac status is `status`."""
    return [ac_id for ac_id in requested if (per_ac.get(ac_id) or {}).get("status") == status]


def _undelivered_items(requested: Sequence[str], per_ac: dict[str, Any], details: dict[str, Any]) -> list[CriterionItem]:
    """One fixable item per requested criterion that neither passed nor is excused for configuration."""
    return [
        CriterionItem(f"{ac_id}: {(per_ac.get(ac_id) or {}).get('status') or 'not run'}", True, {"ac_id": ac_id},
                      _ac_detail(per_ac.get(ac_id) or {}, details))
        for ac_id in requested if (per_ac.get(ac_id) or {}).get("status") not in ("pass", "waiting", "not_applicable")
    ]


def code_health_floor_criterion(code_health: dict[str, Any] | None) -> CriterionResult:
    """10: Code Health >= AIDW_CODE_HEALTH_FLOOR, absolute (D2). Items: the findings of the rows
    dragging the score -- never a bare score target. A deficit with no findings behind it (the
    security-tool multiplier, CCN without an over-threshold function) has no fixable item."""
    if code_health is None:
        return _result("10", NOT_MEASURED, "no code health scan ran this lap")
    category = code_health.get("category") or {}
    floor = config.AIDW_CODE_HEALTH_FLOOR
    score = category.get("score")
    if category.get("status") == report_scores.NOT_APPLICABLE:
        return _result("10", NOT_APPLICABLE, "nothing to score")
    if score is None:
        return _result("10", NOT_MEASURED, category.get("basis") or "Code Health not measured")
    if score >= floor:
        return _result("10", MET, f"Code Health {score} (floor {floor})")
    dragging = {r.get("key") for r in category.get("rows") or [] if r.get("status") == report_scores.MEASURED and (r.get("score") or 0) < 100}
    items = _finding_items(f for f in code_health.get("findings") or [] if report_scores.code_health_row(f) in dragging)
    return _result("10", NOT_MET, f"Code Health {score} below the floor of {floor}", items)


def app_health_floor_criterion(
    startable: bool, category: dict[str, Any], items_by_row: dict[str, Sequence[CriterionItem]],
) -> CriterionResult:
    """11: App Health >= AIDW_APP_HEALTH_FLOOR, when the app is startable. Items: the items of the
    scored rows below 100 (coverage gaps, failing tests, open routes, routes below full a11y);
    Performance is context (D4) and never contributes one."""
    if not startable or category.get("status") == report_scores.NOT_APPLICABLE:
        return _result("11", NOT_APPLICABLE, "tech-stack marked the app not startable" if not startable else "nothing to score")
    floor = config.AIDW_APP_HEALTH_FLOOR
    score = category.get("score")
    if score is None:
        return _result("11", NOT_MEASURED, category.get("basis") or "App Health not measured")
    if score >= floor:
        return _result("11", MET, f"App Health {score} (floor {floor})")
    items = [
        item
        for row in category.get("rows") or []
        if row.get("scored") and row.get("status") == report_scores.MEASURED and (row.get("score") or 0) < 100
        for item in items_by_row.get(row.get("key"), ())
    ]
    return _result("11", NOT_MET, f"App Health {score} below the floor of {floor}", items)


def bookkeeping_criterion(
    manifest_problems: Sequence[str] | None, readme_problems: Sequence[str], ui_app: bool, screenshots: int,
) -> CriterionResult:
    """12: the completed manifest, the README (when the leg owns it) and, on UI apps, screenshots."""
    if manifest_problems is None:
        return _result("12", NOT_MEASURED, "the manifest was not checked this lap")
    items = [
        *(CriterionItem(p, True, {"manifest": p}) for p in manifest_problems),
        *(CriterionItem(p, True, {"readme": p}) for p in readme_problems),
        *(CriterionItem(p, False, {"screenshots": screenshots}) for p in exit_readiness_checks.screenshot_problems(ui_app, screenshots)),
    ]
    if items:
        return _result("12", NOT_MET, f"{len(items)} bookkeeping problem(s)", items)
    return _result("12", MET, "manifest and README complete" + (f", {screenshots} screenshot(s)" if ui_app else ""))


def _scan_applies(e2e: dict[str, Any] | None) -> bool:
    """A server tier exists to scan, unless e2e's gate check skipped the stage with a reason (nothing
    in the repo starts). An e2e that never ran has no reason: that fails closed."""
    run = e2e or {}
    return not (run.get("status") == "skipped" and run.get("skipped_reason"))


def _dast_items(alerts: Iterable[dict[str, Any]]) -> list[CriterionItem]:
    """One fixable item per blocking alert per page (method + decoded path, zap_report's grouping), so
    a fix lap that clears one page of a site-wide alert still moves the fingerprint. Its detail is
    zap_report.fix_entries' text for that page: masked as the report was read, cut with truncate_middle."""
    items = []
    for alert in alerts:
        for (method, path), instances in zap_report.by_path(alert):
            entry = zap_report.fix_entries([{**alert, "instances": instances}])[0]
            items.append(CriterionItem(entry["title"], True, {"rule": alert["rule_id"], "method": method, "path": path},
                                       entry["error"]))
    return items


def dast_criterion(e2e: dict[str, Any] | None, zap: dict[str, Any] | None) -> CriterionResult:
    """13 (ZAP design 2026-10-24 §5): this lap's ZAP scan of the booted app. A Medium or High alert
    from a production boot, not filtered by a repo admin, is a fixable item (zap_report.blocking); a
    development boot's alerts are counted, never blocking (§11). A scan that is missing, cut off by its
    budget or failed is not measured, never clean. Not applicable only when nothing starts."""
    if not zap:
        # No scan recorded this lap: not applicable only when nothing was booted to scan, else not
        # measured. A scan that WAS recorded (below) is always judged on its own merits, even if the
        # stage reported skipped-with-reason -- the latent Task 8 seam (an API-only scan while e2e
        # stays skipped must not read clean-by-omission).
        if not _scan_applies(e2e):
            return _result("13", NOT_APPLICABLE, f"no app was booted to scan ({(e2e or {}).get('skipped_reason')})")
        failed_boot = ((e2e or {}).get("prod_boot") or {}).get("status") == "failed"
        why = "the production boot failed" if failed_boot else "no scan of this lap's app was recorded"
        return _result("13", NOT_MEASURED, f"dynamic security scan not run: {why}")
    status = zap.get("status")
    if status != "complete":
        why = {"incomplete": "it reached its time budget or its report was cut off",
               "failed": "ZAP failed or wrote no readable report"}.get(str(status), "no verdict recorded")
        return _result("13", NOT_MEASURED, f"dynamic security scan {status or 'unknown'}: {why}")
    summary = report_scores.dast_summary(zap)
    blocking = zap_report.blocking({"status": status, "boot": zap.get("boot"), "alerts": zap.get("alerts") or []})  # type: ignore[typeddict-item]
    if not blocking:
        return _result("13", MET, summary)
    return _result("13", NOT_MET, f"{len(blocking)} Medium or High alert(s) open: {summary}", _dast_items(blocking))


# --- the gate's view ---------------------------------------------------------------------------


def _coverage_at(coverage: dict[str, Any] | None, sha: str | None) -> dict[str, Any] | None:
    """Coverage only when it was measured at the measured commit (else it reaches no score)."""
    return coverage if sha and (coverage or {}).get("commit") == sha else None


def _measured_coverage(inputs: CriteriaInputs) -> dict[str, Any] | None:
    """This lap's coverage, only when it was measured at the measured commit."""
    return _coverage_at(inputs.coverage, inputs.measured_sha)


def _route_status(inputs: CriteriaInputs) -> str:
    """Criterion 7's verdict: the same value the App Health route-security row scores."""
    return str(inputs.app_health_inputs.get("route_security") or report_scores.NOT_MEASURED)


def app_health(inputs: CriteriaInputs) -> dict[str, Any]:
    """The App Health category criterion 11 judges -- exactly app_health_category of the one input
    dict the builder assembled, which metrics_report renders too, so the report and the gate can
    never disagree."""
    return report_scores.app_health_category(dict(inputs.app_health_inputs))


def delivery_counts(inputs: CriteriaInputs) -> tuple[int | None, int] | None:
    """(delivered, total) for Framework Effectiveness' Delivery row and the Change line; None when
    the run has no criteria; (None, total) when the suites were not evaluated -- criterion 9's own
    not_measured rule, so the report never shows a measured 0 the gate calls unmeasured."""
    if not inputs.own_ac_ids:
        return None
    if (inputs.ac_execution or {}).get("status") != "evaluated":
        return None, len(inputs.own_ac_ids)
    return report_scores.delivery(list(inputs.own_ac_ids), inputs.per_ac)


def _code_health_gating(code_health: dict[str, Any] | None, baseline: dict[str, Any], inputs: CriteriaInputs) -> CriterionResult:
    """evaluate: criterion 1 over the gating findings Remediation did not account for."""
    if code_health is None:
        c1 = _result("1", NOT_MEASURED, "no code health scan ran this lap")
    else:
        # Remediation's approved known_gaps, from checkpointed state: a finding first seen after
        # Remediation can never be exempted, and accounted_for never exempts a platform artifact.
        # Brownfield (today's is_gating rule): pre-existing QUALITY debt -- a quality finding already
        # in the baseline snapshot (state) -- does not gate; security gates absolutely, except a
        # no_auth_bypass finding the snapshot's bypass_counts already had at least as often (A12):
        # a later stage adding one more line with that key raises its count and blocks.
        inherited = frozenset(baseline.get("finding_keys") or ()) if baseline.get("greenfield") is False else frozenset()
        gating_findings = code_health.get("gating_findings") or []
        inherited_bypass = repo_scan.inherited_bypass_keys(
            baseline, [f["finding_key"] for f in gating_findings if repo_scan.is_bypass_rule(f.get("rule_id"))]
        )
        open_findings = [
            f for f in gating_findings
            if not accounted_for(str(f.get("finding_key") or ""), list(inputs.known_gaps), rule_id=f.get("rule_id"))
            and not (f.get("category") in repo_scan.QUALITY_CATEGORIES and f.get("finding_key") in inherited)
            and not (repo_scan.is_bypass_rule(f.get("rule_id")) and f.get("finding_key") in inherited_bypass)
        ]
        c1 = gating_criterion(open_findings, severity_floor=config.SECURITY_SEVERITY_FLOOR)
    return c1


def _dropped_rows(rows_now: dict[Any, Any], rows_then: dict[Any, Any]) -> set[Any]:
    """The Code Health rows that scored lower than at the baseline -- with no baseline rows, every row
    below 100."""
    return (
        {k for k, then in rows_then.items() if _num(then) and _num(rows_now.get(k)) and rows_now[k] < then}
        if rows_then else {k for k, now in rows_now.items() if _num(now) and now < 100}
    )


def _dropped_health_items(code_health: dict[str, Any] | None, baseline: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    """evaluate: the Code Health category and the findings in rows that dropped since the baseline."""
    category = (code_health or {}).get("category") or {}
    rows_now = {r.get("key"): r.get("score") for r in category.get("rows") or []}
    dropped = _dropped_rows(rows_now, baseline.get("code_health_rows") or {})
    health_items = _finding_items(f for f in (code_health or {}).get("findings") or [] if report_scores.code_health_row(f) in dropped)
    return category, health_items


def evaluate(inputs: CriteriaInputs) -> list[CriterionResult]:
    """Every criterion, in numeric-id order."""
    code_health = inputs.code_health
    baseline = inputs.baseline or {}
    c1 = _code_health_gating(code_health, baseline, inputs)
    c2 = scanners_criterion(code_health.get("degraded") or [] if code_health is not None else None)
    c3 = coverage_criterion(inputs.coverage, commit=inputs.measured_sha or "")
    c4 = duplication_criterion(inputs.duplication_percent, inputs.duplication_clones)

    category, health_items = _dropped_health_items(code_health, baseline)
    coverage_now = _measured_coverage(inputs) or {}
    baseline_coverage = baseline.get("coverage") or {}
    tolerance, health_tolerance = config.METRIC_REGRESSION_TOLERANCE, config.HEALTH_REGRESSION_TOLERANCE
    c5 = regression_criterion(
        # A baseline with nothing to score (no application code then) is nothing to regress from.
        applies=bool(baseline) and baseline.get("greenfield") is False and baseline.get("code_health_status") != NOT_APPLICABLE,
        pairs=[
            ("coverage line", baseline_coverage.get("line_rate"), coverage_now.get("line_rate"), tolerance, _coverage_items(coverage_now)),
            ("coverage branch", baseline_coverage.get("branch_rate"), coverage_now.get("branch_rate"), tolerance, _coverage_items(coverage_now)),
            ("Code Health", baseline.get("code_health_score"), category.get("score"), health_tolerance, health_items),
        ],
    )
    has_criteria = bool(inputs.own_ac_ids)
    route = _route_status(inputs)
    c7 = route_security_criterion(route, inputs)
    # Spec Goal 8 / live fix 9: one exclusion mechanism.
    excluded = inputs.quarantined_tests | set(inputs.config_waiting) | set(inputs.config_not_applicable)
    return [
        terminal_criterion(inputs.run_failure, inputs.targeted_fix_refused, sign_in_blockers(inputs)),
        c1, c2, c3, c4, c5,
        tests_criterion(has_criteria, inputs.ac_execution, inputs.quarantined_tests, inputs.config_waiting, inputs.config_not_applicable),
        e2e_criterion(inputs.ui_app, inputs.e2e, inputs.config_waiting, inputs.config_not_applicable),
        c7,
        accessibility_criterion(inputs.ui_app, inputs.lighthouse),
        delivery_criterion(inputs.own_ac_ids, inputs.ac_execution),
        code_health_floor_criterion(code_health),
        app_health_floor_criterion(inputs.startable, app_health(inputs), {
            "coverage": _coverage_items(_measured_coverage(inputs)),
            "pass_rate": _failing_test_items(inputs.ac_execution, excluded),
            "route_security": c7.items,
            "accessibility": _a11y_items(inputs.lighthouse, 100),
        }),
        bookkeeping_criterion(inputs.manifest_problems, inputs.readme_problems, inputs.ui_app, inputs.screenshots),
        dast_criterion(inputs.e2e, inputs.zap),
        responsive_criterion(inputs.ui_app, inputs.ui_probe, inputs.e2e),
    ]


def merge_ready(results: list[CriterionResult]) -> bool:
    """Every criterion met or not_applicable (and there are criteria at all)."""
    return bool(results) and all(r.status in (MET, NOT_APPLICABLE) for r in results)


def fixable_items(results: Iterable[CriterionResult]) -> list[CriterionItem]:
    """The fixable items of every not_met criterion, first occurrence wins (criterion 11 repeats
    the items of 3/6a/7/8 for the rows it drags)."""
    seen: set[str] = set()
    out: list[CriterionItem] = []
    for result in results:
        if result.status != NOT_MET:
            continue
        for item in result.items:
            key = json.dumps(item.ref, sort_keys=True, default=str)
            if item.fixable and key not in seen:
                seen.add(key)
                out.append(item)
    return out


def fingerprint(results: Iterable[CriterionResult]) -> str:
    """sha256 of the sorted fixable item refs: unchanged between laps = no progress."""
    refs = sorted(json.dumps(item.ref, sort_keys=True, default=str) for item in fixable_items(results))
    return hashlib.sha256("\n".join(refs).encode("utf-8")).hexdigest()


def report_failed_results(detail: str) -> list[CriterionResult]:
    """Fail closed (spec §6.1 "Verdict"): building the report raised. Criterion 0 says so, every other
    criterion is not_measured, so merge_ready is False and no fix lap runs."""
    reason = f"report could not be built: {detail}"
    return [
        _result("0", NOT_MET, reason, [CriterionItem(reason, False, {"blocker": "report_failed"})]),
        *(_result(cid, NOT_MEASURED, "report could not be built") for cid in LABELS if cid != "0"),
    ]


def result_to_dict(result: CriterionResult) -> dict[str, Any]:
    """A CriterionResult as plain JSON-ready data, items included."""
    return {
        "id": result.id, "label": result.label, "status": result.status, "detail": result.detail,
        "items": [{"text": i.text, "fixable": i.fixable, "ref": dict(i.ref), "detail": i.detail} for i in result.items],
    }


def result_from_dict(data: dict[str, Any]) -> CriterionResult:
    """result_to_dict's inverse. A result stored before items carried `detail` loads with "" there."""
    return CriterionResult(
        str(data["id"]), str(data["label"]), str(data["status"]), str(data["detail"]),
        tuple(CriterionItem(str(i["text"]), bool(i["fixable"]), dict(i.get("ref") or {}), str(i.get("detail") or ""))
              for i in data.get("items") or []),
    )


def _this_lap_measurements(m: dict[str, Any], run_id: str, state: dict[str, Any]) -> tuple[Any, Any, Any, Any]:
    """criteria_inputs_from_state: the auth probe, ZAP scan, production route check and UI probe,
    each only when stamped with this run and lap (R50)."""
    auth_check = m.get("auth_check")
    if isinstance(auth_check, dict) and "lap" in m and auth_check.get("lap") != m.get("lap"):
        auth_check = None
    # Criterion 13: only a scan stamped with this run AND this lap counts (like the probe, R50).
    zap = m.get("zap")
    if not isinstance(zap, dict) or zap.get("run_id") != run_id or zap.get("lap") != m.get("lap"):
        zap = None
    # Plan rev 4 A: this lap's production route check, stamped like the scan (display; its blocking
    # routes reached criterion 6b as a failed_tests entry).
    prod_routes = m.get("prod_routes")
    if not isinstance(prod_routes, dict) or prod_routes.get("run_id") != run_id or prod_routes.get("lap") != m.get("lap"):
        prod_routes = None
    # Criterion 14: this lap's UI probe, stamped alike. A run from before the probe (no `design` key)
    # may have finished e2e with none, and nothing can measure it now.
    ui_probe = m.get("ui_probe")
    if not isinstance(ui_probe, dict) or ui_probe.get("run_id") != run_id or ui_probe.get("lap") != m.get("lap"):
        ui_probe = None if "design" in state else {"status": "skipped", "reason": "this run started before the runtime UI probe existed"}
    return auth_check, zap, prod_routes, ui_probe


def _sign_in_changed(posture: Any, m: dict[str, Any], app_auth: dict[str, Any]) -> Any:
    """criteria_inputs_from_state: the sign-in comparison (R53/R106/R151), settled by an admin ack."""
    # R53/R106/R151: measured by metrics_compute under preserve or off. A repo admin's auth-change
    # acknowledgment (checkpointed by the Specification gate, Task 11) settles it for the run, and
    # later runs of the session diff from the baseline it leaves (R135); under enforce or blocked
    # there is nothing to compare.
    sign_in_changed = m.get("sign_in_changed") if posture in ("preserve", "off") else None
    if posture in ("preserve", "off") and app_auth.get("auth_change_ack"):
        sign_in_changed = []
    return sign_in_changed


def _app_health_inputs(
    *, scored_coverage: Any, ac_execution: Any, quarantined: frozenset, config_waiting: Any,
    config_not_applicable: Any, auth_check: Any, enforced: bool, run_id: str, lighthouse: Any, zap: Any,
    m: dict[str, Any], e2e_m: dict[str, Any], prod_routes: Any, ui_probe: Any, ui_app: bool, startable: bool,
) -> dict[str, Any]:
    """criteria_inputs_from_state: the App Health inputs -- the scored legs and the evidence blocks."""
    return {
        "coverage": (
            {"line": scored_coverage.get("line_rate"), "branch": scored_coverage.get("branch_rate")}
            if scored_coverage else None
        ),
        "pass_rate_pct": report_scores.pass_rate_pct(ac_execution, quarantined | set(config_waiting) | set(config_not_applicable)),
        "route_security": report_scores.route_security(auth_check, enforced=enforced, run_id=run_id),
        "a11y": (lighthouse or {}).get("accessibility"),
        "perf": (lighthouse or {}).get("performance"),
        "perf_boot": (lighthouse or {}).get("boot"),
        "dast": zap,
        "dast_applies": _scan_applies(m.get("e2e")),
        # Found-but-fixed DAST record, accumulated across this run's scans (e2e_nodes); the detail
        # builder subtracts the final scan's still-blocking alerts from it.
        "dast_ever_blocking": e2e_m.get("dast_ever_blocking"),
        # The security-check evidence blocks (plan rev 4 C), shaped for the report.
        "route_probe": report_scores.route_probe_detail(auth_check, enforced=enforced, run_id=run_id),
        "prod_routes": report_scores.prod_routes_detail(prod_routes),
        "ui_probe": report_scores.ui_probe_detail(ui_probe),
        "ui_app": ui_app,
        "startable": startable,
        "quarantined_flaky": len(quarantined),
    }


def _lap_measurement(state: dict[str, Any], measurement: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
    """The run's id and this lap's measurement -- {} when it is empty, None or stamped with another run."""
    run_id = str(state.get("run_id") or "")
    m = measurement if run_id and (measurement or {}).get("run_id") == run_id else {}
    return run_id, m or {}


def _quarantined_tests(state: dict[str, Any]) -> frozenset[str]:
    """The tests test-hardening quarantined as flaky."""
    return frozenset(((state.get("test_hardening") or {}).get("flake_quarantine") or {}))


def _excused_tests(
    e2e_m: dict[str, Any], ac_execution: dict[str, Any] | None, e2e_key: str, eval_key: str,
) -> dict[str, tuple[str, ...]]:
    """Tests excused for configuration (waiting or not applicable) with their settings, unioned from this lap's
    suites and from e2e when e2e reached a verdict on this tree."""
    e2e_verdict = e2e_m.get("status") in ("passed", "failed") and not e2e_m.get("cannot_verify")
    from_e2e = (e2e_m.get(e2e_key) or {}) if e2e_verdict else {}
    return {str(test): tuple(str(d) for d in deps or ())
            for test, deps in {**from_e2e, **((ac_execution or {}).get(eval_key) or {})}.items()}


def _decided_by(decision: dict[str, Any] | None, posture: Any) -> Any:
    """Who decided the sign-in posture, when the recorded decision is for the posture in force."""
    decision = decision or {}
    return decision.get("decided_by") if decision.get("posture") == posture else None


def criteria_inputs_from_state(state: dict[str, Any], measurement: dict[str, Any] | None) -> CriteriaInputs:
    """The ONLY place criteria inputs are assembled -- from checkpointed state and this lap's
    in-memory measurement, nothing else. An empty or None measurement, or one stamped with another
    run_id, is no measurement (every measured criterion then reads not_measured); an auth probe
    stamped with another lap than the measurement's is ignored (R50), and so is a ZAP scan stamped
    with another run or lap. The sign-in posture is state's (graph.get_app_auth, R33); the sign-in comparison is this lap's measurement (R103, R106, R151)."""
    from .graph import (  # local: graph imports exit_nodes -> metrics_nodes -> this module
        auth_enforced,
        get_app_auth,
    )
    from .tech_stack_signals import tech_stack_has_ui_framework

    run_id, m = _lap_measurement(state, measurement)
    stages = state.get("stages") or {}

    def approved(key: str) -> dict[str, Any]:
        """The approved content of stage `key`, or {} when it has none."""
        content = (stages.get(key) or {}).get("approved_content")
        return content if isinstance(content, dict) else {}

    auth_check, zap, prod_routes, ui_probe = _this_lap_measurements(m, run_id, state)
    manifest_problems = m.get("manifest_problems")
    ac_execution = m.get("ac_execution")
    quarantined = _quarantined_tests(state)
    # Spec Goal 8: the tests waiting on config, unioned from this lap's suites (ac_eval split them out
    # of failing_tests) and its e2e (e2e_run moved them out of failed_tests) -- the e2e ones only when
    # e2e reached a verdict on this tree (a stale e2e excuses nothing). Excluded like `quarantined`.
    e2e_m = m.get("e2e") or {}
    config_waiting = _excused_tests(e2e_m, ac_execution, "config_waiting", "waiting_tests")
    # Live fix 9: the tests not applicable while their setting is set, the same way.
    config_not_applicable = _excused_tests(e2e_m, ac_execution, "config_not_applicable", "not_applicable_tests")
    lighthouse = m.get("lighthouse")
    app_auth = get_app_auth(state)
    posture = app_auth.get("posture")
    decision = app_auth.get("decision")
    sign_in_changed = _sign_in_changed(posture, m, app_auth)
    enforced = auth_enforced(state)
    ui_app = tech_stack_has_ui_framework(state)
    startable = bool(approved("tech-stack").get("startable", True))
    coverage = m.get("coverage")
    scored_coverage = _coverage_at(coverage, m.get("sha"))
    return CriteriaInputs(
        run_id=run_id,
        measured_sha=m.get("sha"),
        run_failure=state.get("run_failure"),
        targeted_fix_refused=state.get("targeted_fix_refused"),
        code_health=m.get("code_health") or None,  # an empty section (a crashed scan) is no section
        known_gaps=tuple(str(g) for g in presence_values(approved("remediation").get("known_gaps"))),
        duplication_percent=m.get("duplication_percent"),
        duplication_clones=tuple(m.get("duplication_clones") or ()),
        coverage=coverage,
        baseline=state.get("baseline_snapshot"),
        own_ac_ids=tuple(report_scores.requested_criteria(approved("specification"))),
        ac_execution=ac_execution,
        per_ac=dict((ac_execution or {}).get("per_ac") or {}),
        quarantined_tests=quarantined,
        config_waiting=config_waiting,
        config_not_applicable=config_not_applicable,
        ui_app=ui_app,
        e2e=m.get("e2e"),
        lighthouse=lighthouse,
        auth_enforced=enforced,
        auth_check=auth_check,
        zap=zap,
        ui_probe=ui_probe,
        posture=posture,
        posture_reason=app_auth.get("posture_reason"),
        posture_decided_by=_decided_by(decision, posture),
        sign_in_changed=None if sign_in_changed is None else [str(p) for p in sign_in_changed],
        repo=m.get("repo"),
        startable=startable,
        manifest_problems=None if manifest_problems is None else tuple(manifest_problems),
        readme_problems=tuple(m.get("readme_problems") or ()),
        screenshots=int(m.get("screenshots") or 0),
        app_health_inputs=_app_health_inputs(
            scored_coverage=scored_coverage, ac_execution=ac_execution, quarantined=quarantined, config_waiting=config_waiting, config_not_applicable=config_not_applicable, auth_check=auth_check,
            enforced=enforced, run_id=run_id, lighthouse=lighthouse, zap=zap, m=m, e2e_m=e2e_m,
            prod_routes=prod_routes, ui_probe=ui_probe, ui_app=ui_app, startable=startable,
        ),
    )


# --- self-check --------------------------------------------------------------------------------


def _blz_fixture() -> tuple[dict[str, Any], dict[str, Any]]:
    """A merge-ready blazor-shaped (state, measurement) pair, numbers from run e3a7dd24
    (scratchpad blz-metrics.json): 26/26 criteria passing, 102/102 tests, coverage 100/100, a11y 100,
    auth probe protected, Code Health 100 on a clean extraction scan."""
    from .schemas import TECH_STACK_DRAFT_EXAMPLE
    from .access_policy import POLICY_VERSION

    def tech_stack(frameworks: list[str]) -> dict[str, Any]:
        """The example approved tech stack with these frameworks, startable."""
        return {**TECH_STACK_DRAFT_EXAMPLE.tech_stack.model_dump(mode="json"), "frameworks": frameworks, "startable": True}

    ac_ids = [f"US-000{s}.{n}" for s, count in ((1, 4), (2, 5), (3, 7), (4, 5), (5, 5)) for n in range(1, count + 1)]
    stories: dict[str, list[dict[str, Any]]] = {}
    for ac_id in ac_ids:
        stories.setdefault(ac_id.split(".")[0], []).append({"id": ac_id, "description": "d"})
    state: dict[str, Any] = {
        "run_id": "e3a7dd24",
        "code_gen_mode": "mission_critical",
        # An explicit, current posture (G3-04): enforcement is the posture alone, never Key Vault or test users.
        "app_auth": {"auth_mode": "required", "anonymous_routes": [], "roles": [], "posture": "enforce",
                     "policy_version": POLICY_VERSION},
        "test_users": [{"name": "Ada Admin", "roles": ["Admin"]}],
        "run_failure": None,
        "targeted_fix_refused": None,
        "test_hardening": {"flake_quarantine": {}},
        "baseline_snapshot": {"greenfield": True, "code_health_score": 100, "coverage": {"line_rate": None, "branch_rate": None}, "finding_keys": []},
        "stages": {
            "specification": {"approved_content": {"user_stories": [
                {"id": us, "acceptance_criteria": acs} for us, acs in stories.items()
            ]}},
            "remediation": {"approved_content": {"known_gaps": {"status": "absent", "values": [], "reason": "none"}}},
            "tech-stack": {"approved_content": tech_stack(["Blazor"])},
        },
    }
    rows = [{"key": k, "label": k, "value": "", "score": 100, "status": "measured", "scored": True}
            for k in ("security", "complexity", "duplication", "maintainability")]
    measurement: dict[str, Any] = {
        "run_id": "e3a7dd24", "sha": "457967960393fa0c829f973d17aebddbf00a9a92", "lap": 0, "repo": "acme/notes",
        "coverage": {"line_rate": 100.0, "branch_rate": 100.0, "commit": "457967960393fa0c829f973d17aebddbf00a9a92", "gaps": []},
        "ac_execution": {
            "status": "evaluated", "per_ac": {ac_id: {"status": "pass"} for ac_id in ac_ids},
            "overall_pass_rate": {"passed": 102, "total": 102, "pct": 100.0}, "failing_tests": [],
        },
        "code_health": {
            "category": {"key": "code_health", "score": 100, "status": "measured", "rows": rows, "basis": ""},
            "findings": [], "gating_findings": [], "degraded": [],
            "tools": [{"name": "lizard", "status": "ok"}, {"name": "jscpd", "status": "ok"}],
        },
        "e2e": {"status": "passed", "passed": 17, "total": 17, "failed_tests": []},
        "auth_check": {"run_id": "e3a7dd24", "lap": 0, "passed": True, "verdicts": [
            {"route": "/api/notes", "verdict": "protected"}, {"route": "/", "verdict": "not_applicable"},
        ]},
        "lighthouse": {"performance": 44, "accessibility": 100, "per_route": {"/": {"performance": 44, "accessibility": 100}}},
        # This lap's ZAP scan (criterion 13), clean: one Low alert, both passes, the production boot.
        "zap": {"run_id": "e3a7dd24", "lap": 0, "status": "complete", "boot": "production", "passes": ["anonymous", "signed_in"],
                "elapsed": 412.0, "filtered": [], "alerts": [
                    {"rule_id": "10036", "name": "Server Leaks Version Information", "risk": "Low", "confidence": "High",
                     "cwe": "CWE-497", "solution": "Suppress the Server header.", "instances": [
                         {"method": "GET", "url": "http://127.0.0.1:3100/", "path": "/", "param": "", "attack": "", "evidence": "Kestrel"}]},
                ]},
        "duplication_percent": 0.0, "duplication_clones": [],
        "manifest_problems": [], "readme_problems": [], "screenshots": 19,
    }
    return state, measurement


def _statuses(results: list[CriterionResult]) -> dict[str, str]:
    """Each criterion's status by id."""
    return {r.id: r.status for r in results}


def _demo_delivery_reads_before_finalize():
    """Self-check part 1: the golden fixture meets every criterion, and run failures, refused fixes and sign-in
    changes force No. Returns the fixture helpers the later parts reuse."""
    import copy

    def run(state: dict[str, Any], measurement: dict[str, Any] | None) -> list[CriterionResult]:
        """Every criterion's result for this state and measurement."""
        return evaluate(criteria_inputs_from_state(state, measurement))

    state, measurement = _blz_fixture()
    green = run(state, measurement)
    assert [r.id for r in green] == list(LABELS), [r.id for r in green]
    assert _statuses(green) == {
        "0": MET, "1": MET, "2": MET, "3": MET, "4": MET, "5": NOT_APPLICABLE, "6a": MET, "6b": MET,
        "7": MET, "8": MET, "9": MET, "10": MET, "11": MET, "12": MET, "13": MET, "14": NOT_APPLICABLE,
    }, _statuses(green)
    assert merge_ready(green)
    by_id = {r.id: r for r in green}
    # Delivery reads 26/26 before finalize -- never resolved_at, which reads 0/26 in the same run.
    assert by_id["9"].detail == "26 of 26 requested criteria delivered", by_id["9"].detail
    ci = criteria_inputs_from_state(state, measurement)
    assert app_health(ci)["score"] == 100 and delivery_counts(ci) == (26, 26)
    # The three fields T7 reads (merge-notes #35): the report renders app_health_category of THIS dict.
    assert len(ci.own_ac_ids) == 26 and ci.per_ac["US-0003.7"] == {"status": "pass"}
    assert app_health(ci) == report_scores.app_health_category(ci.app_health_inputs)
    assert ci.app_health_inputs["route_security"] == "protected"
    # Plan rev 4 C: the security-check evidence the report's blocks paint, already shaped -- the
    # route probe's (this run's probe only), the production route check's (this lap's only).
    assert ci.app_health_inputs["route_probe"]["counts"] == {"protected": 1, "not_applicable": 1}, ci.app_health_inputs["route_probe"]
    assert ci.app_health_inputs["prod_routes"] is None, "no production route check measured"
    checked = {"status": "complete", "rows": [], "probed": 0, "over_cap": 0, "run_id": state["run_id"], "lap": 0}
    with_check = criteria_inputs_from_state(state, {**measurement, "prod_routes": checked})
    assert with_check.app_health_inputs["prod_routes"]["status"] == "complete", with_check.app_health_inputs["prod_routes"]
    assert criteria_inputs_from_state(state, {**measurement, "prod_routes": {**checked, "lap": 1}}).app_health_inputs["prod_routes"] is None
    # The boot Lighthouse scored reaches the performance row's basis (e2e's lighthouse["boot"]).
    assert ci.app_health_inputs["perf_boot"] is None
    prod_lh = criteria_inputs_from_state(state, {**measurement, "lighthouse": {**measurement["lighthouse"], "boot": "production"}})
    assert prod_lh.app_health_inputs["perf_boot"] == "production" and "production boot" in app_health(prod_lh)["rows"][-1]["value"]
    # An empty or missing measurement is accepted: state-only fields stay, nothing measured is met.
    for empty in ({}, None):
        bare = criteria_inputs_from_state(state, empty)
        assert len(bare.own_ac_ids) == 26 and bare.per_ac == {} and bare.code_health is None, bare
        assert (app_health(bare)["score"], app_health(bare)["status"]) == (None, report_scores.NOT_MEASURED)
        assert delivery_counts(bare) == (None, 26) and not merge_ready(evaluate(bare))
    def _demo_delivery_reads_before_finalize_rest():
        """Suites not evaluated: Delivery is not measured (None delivered), as criterion 9 says -- the
        report and the gate read the same input the same way, never "0 of 26"."""
        # Suites not evaluated: Delivery is not measured (None delivered), as criterion 9 says -- the
        # report and the gate read the same input the same way, never "0 of 26".
        unevaluated = criteria_inputs_from_state(state, {**measurement, "ac_execution": {"status": "not_evaluated", "reason": "eval_raised"}})
        assert delivery_counts(unevaluated) == (None, 26) and {r.id: r for r in evaluate(unevaluated)}["9"].status == NOT_MEASURED
        assert report_scores.framework_category(dict(zip(("delivered", "total"), delivery_counts(unevaluated))))["status"] == NOT_MEASURED

        def variant(mutate_state: Any = None, mutate_measurement: Any = None) -> dict[str, CriterionResult]:
            """The criteria by id for deep copies of the fixture after optional state and measurement mutations."""
            s, m = copy.deepcopy(state), copy.deepcopy(measurement)
            if mutate_state:
                mutate_state(s)
            if mutate_measurement:
                mutate_measurement(m)
            return {r.id: r for r in run(s, m)}

        # 0: an injected run_failure forces No, and is never fixable; so does a refused targeted fix.
        failed = variant(lambda s: s.update(run_failure={"stage": "r_report", "type": "rebuild_cap_exceeded", "feedback": "boom"}))
        assert failed["0"].status == NOT_MET and "rebuild_cap_exceeded" in failed["0"].detail
        assert not merge_ready(list(failed.values())) and not fixable_items(list(failed.values()))
        assert variant(lambda s: s.update(targeted_fix_refused={"attempts": 2}))["0"].status == NOT_MET
        # Both carried (merge-notes #42): the detail names each, one unfixable item per blocker.
        both = variant(lambda s: s.update(run_failure={"stage": "r_report", "type": "rebuild_cap_exceeded", "feedback": "boom"},
                                          targeted_fix_refused={"attempts": 2}))["0"]
        assert "rebuild_cap_exceeded" in both.detail and exit_readiness_checks.TARGETED_FIX_REFUSED_MARKER in both.detail
        assert len(both.items) == 2 and not any(i.fixable for i in both.items)

        # 0 (R103): the sign-in blockers only a repository admin settles. Never fixable, so decide()
        # exits without a lap. An undecided posture never runs as merge-ready.
        from datetime import datetime, timezone

        from . import report_gate_nodes

        blocked = variant(lambda s: s["app_auth"].update(posture="blocked"))
        assert blocked["0"].status == NOT_MET and not any(i.fixable for i in blocked["0"].items), blocked["0"]
        assert blocked["0"].detail == (
            f"{SIGN_IN_UNDECIDED} -- a repository admin decides it in Repository Settings (/settings/acme/notes)"), blocked["0"].detail
        now = datetime.now(timezone.utc)
        where, why = report_gate_nodes.decide({}, list(blocked.values()), yolo=False, now=now)
        assert where == report_gate_nodes.EXIT_NODE and why.startswith("criterion 0 is not met"), (where, why)
        # Preserve (R53 as amended by R106, R144, R150, R151): metrics_compute compares, on GitHub, the
        # measured commit (the PR branch's head) with its merge-base with the source branch -- the app's own
        # sign-in files, and any file whose diff strips a sign-in line. Any change blocks; so does no baseline.
        def sign_in_run(changed: list[str] | None, posture: str = "preserve", **app_auth: Any) -> dict[str, CriterionResult]:
            """The criteria with this sign-in posture, app_auth fields and changed sign-in files."""
            return variant(lambda s: s["app_auth"].update(posture=posture, **app_auth),
                           lambda m: m.update(sign_in_changed=changed))

        tampered = sign_in_run(["middleware.ts"])
        return state, measurement, green, run, by_id, variant, tampered, sign_in_run
    return _demo_delivery_reads_before_finalize_rest()


def _demo_admin_s_auth_change(tampered, sign_in_run, variant):
    """Self-check part 2: an admin-acknowledged sign-in change, the inherited baseline and bypass findings, the
    Code Health criterion against the baseline, and a failing test. Returns helpers for part 3."""
    from unittest.mock import patch
    assert tampered["0"].status == NOT_MET and tampered["0"].detail == f"{SIGN_IN_CHANGED}: middleware.ts", tampered["0"]
    assert not fixable_items(list(tampered.values())) and not merge_ready(list(tampered.values()))
    kept = sign_in_run([], decision={"posture": "preserve", "decided_by": "ada"})
    assert kept["0"].status == MET and kept["7"].status == NOT_APPLICABLE, (kept["0"], kept["7"])
    assert kept["7"].detail == "Sign-in preserved (decided by ada): not probed by the platform", kept["7"].detail
    assert merge_ready(list(kept.values())), "preserved and untouched: the platform's own probe is not owed"
    assert sign_in_run([])["7"].detail == "Sign-in preserved (detected): not probed by the platform"
    unknown = sign_in_run(None)
    assert unknown["0"].status == NOT_MET and unknown["0"].detail.startswith(SIGN_IN_BASELINE_UNKNOWN), unknown["0"]
    # An admin's auth-change acknowledgment (checkpointed by the Specification gate) settles it; later
    # runs of the session diff from the baseline metrics_compute records then (R135).
    assert sign_in_run(["middleware.ts"], auth_change_ack={"acknowledged_by": "ada"})["0"].status == MET
    assert sign_in_run(None, auth_change_ack={"acknowledged_by": "ada"})["0"].status == MET
    # R151: off enforces nothing either, so the same comparison is the sign-in-removed check there (an
    # earlier ticket stripped every guard, so this one detected no sign-in and ran off).
    stripped = sign_in_run(["Controllers/UsersController.cs"], "off")
    assert stripped["0"].status == NOT_MET and stripped["0"].detail == (
        f"{SIGN_IN_REMOVED}: Controllers/UsersController.cs"), stripped["0"]
    assert stripped["7"].detail == "sign-in is off by repository setting", stripped["7"]
    assert sign_in_run(None, "off")["0"].detail.startswith(SIGN_IN_BASELINE_UNKNOWN), "off fails closed too"
    assert merge_ready(list(sign_in_run([], "off").values())), "off, nothing stripped: merge-ready"
    assert sign_in_run(["Controllers/UsersController.cs"], "off", auth_change_ack={"acknowledged_by": "ada"})["0"].status == MET
    assert sign_in_run(None, "enforce")["0"].status == MET, "enforce: the probe judges sign-in, not this comparison"

    # 1: a gating finding blocks with a fixable item; remediation's known_gaps (from STATE) exempts it.
    finding = {"finding_key": "eval00000001", "rule_id": "js.eval", "severity": "high", "title": "eval",
               "path": "apps/web/src/a.ts", "line": 4, "category": "sast", "fixable": True}
    gate = variant(mutate_measurement=lambda m: m["code_health"].update(gating_findings=[finding]))["1"]
    assert gate.status == NOT_MET and gate.items[0].fixable and gate.items[0].ref == {"finding_key": "eval00000001"}
    assert gate.detail == "1 gating finding(s) open (severity floor 'medium'; sign-in bypass findings gate at any severity)", gate.detail
    exempted = variant(
        lambda s: s["stages"]["remediation"]["approved_content"].update(known_gaps={
            "status": "present", "values": ["eval00000001: no fixed version published, tracked upstream"], "reason": ""}),
        lambda m: m["code_health"].update(gating_findings=[finding]),
    )
    assert exempted["1"].status == MET
    # A finding with no key is never exempted: "" is a substring of every known gap.
    keyless = variant(
        lambda s: s["stages"]["remediation"]["approved_content"].update(known_gaps={
            "status": "present", "values": ["eval00000001: no fixed version published, tracked upstream"], "reason": ""}),
        lambda m: m["code_health"].update(gating_findings=[{**finding, "finding_key": ""}]),
    )
    assert keyless["1"].status == NOT_MET, keyless["1"]
    assert variant(mutate_measurement=lambda m: m.update(code_health=None))["1"].status == NOT_MEASURED
    # metrics_compute stores {} when compute_code_health raised: that is no section, never "met".
    empty_ch = variant(mutate_measurement=lambda m: m.update(code_health={}))
    assert (empty_ch["1"].status, empty_ch["2"].status, empty_ch["10"].status) == (NOT_MEASURED,) * 3, empty_ch
    # Brownfield (merge-notes #30, today's is_gating rule): a QUALITY gating finding already in the
    # baseline snapshot (state) is inherited debt and does not gate; a security one in it still does.
    debt = {**finding, "finding_key": "debt00000001", "category": "maintainability", "rule_id": "high-cyclomatic-complexity"}

    def inherited_baseline(s: dict[str, Any]) -> None:
        """Gives the state a brownfield baseline snapshot holding two inherited finding keys."""
        s["baseline_snapshot"] = {"greenfield": False, "code_health_score": 100, "finding_keys": ["debt00000001", "eval00000001"],
                                  "coverage": {"line_rate": 100.0, "branch_rate": 100.0}}

    inherited = variant(inherited_baseline, lambda m: m["code_health"].update(gating_findings=[debt, finding]))["1"]
    assert inherited.status == NOT_MET and [i.ref for i in inherited.items] == [{"finding_key": "eval00000001"}], inherited
    def _demo_admin_s_auth_change_rest():
        """Checks greenfield quality findings gate, and how an inherited no_auth_bypass finding is judged."""
        assert variant(mutate_measurement=lambda m: m["code_health"].update(gating_findings=[debt]))["1"].status == NOT_MET, (
            "greenfield: every quality finding gates"
        )
        # Phase 2 (A12): a no_auth_bypass finding the brownfield snapshot already had, no more often than
        # there, is inherited; one more line with the key, a snapshot without bypass_counts, or a greenfield
        # run gates -- and known_gaps never closes one.
        bypass_rule = "opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet"
        bypass3 = {**finding, "finding_key": "bypass000001", "rule_id": bypass_rule, "path": "apps/api/Program.cs", "line": 3}
        bypass5 = {**bypass3, "line": 5}

        def bypass_baseline(counts: dict[str, int] | None, keys: tuple[str, ...] = ()) -> Any:
            """A state mutation installing a brownfield baseline with these bypass counts and extra finding keys."""
            def mutate(s: dict[str, Any]) -> None:
                """Installs the baseline snapshot."""
                s["baseline_snapshot"] = {"greenfield": False, "code_health_score": 100, "finding_keys": ["debt00000001", *keys],
                                          "coverage": {"line_rate": 100.0, "branch_rate": 100.0},
                                          **({"bypass_counts": counts} if counts is not None else {})}
            return mutate

        def c1(mutate_state: Any, gating: list[dict[str, Any]]) -> CriterionResult:
            """Criterion 1's result with this state mutation and these gating findings."""
            return variant(mutate_state, lambda m: m["code_health"].update(gating_findings=gating))["1"]

        assert c1(bypass_baseline({"bypass000001": 1}), [debt, bypass3]).status == MET
        assert c1(bypass_baseline({"bypass000001": 1}), [bypass3, bypass5]).status == NOT_MET, "one key, two lines now"
        assert c1(bypass_baseline(None, ("bypass000001",)), [bypass3]).status == NOT_MET, "finding_keys never exempt a bypass"
        gapped = variant(
            lambda s: s["stages"]["remediation"]["approved_content"].update(known_gaps={
                "status": "present", "values": ["bypass000001: multi-tenant by design, every tenant is a customer"], "reason": ""}),
            lambda m: m["code_health"].update(gating_findings=[bypass3]),
        )["1"]
        assert gapped.status == NOT_MET and [i.ref for i in gapped.items] == [{"finding_key": "bypass000001"}], gapped
        # A49 contract pin, criterion 1 half (code_health._demo holds the Code Health half).
        k3 = {**bypass3, "finding_key": "K"}
        assert c1(bypass_baseline({"K": 2}), [k3, {**k3, "line": 5}]).status == MET

        # 2: a degraded security-critical tool is not_met and never fixable (infra).
        degraded = variant(mutate_measurement=lambda m: m["code_health"].update(degraded=["gitleaks", "checkov"]))["2"]
        assert degraded.status == NOT_MET and "gitleaks" in degraded.detail and not any(i.fixable for i in degraded.items)
        # Task 0c (R120): semgrep, its platform pass and gitleaks block whatever the setting lists -- the
        # setting can add a critical tool, never remove one of these.
        with patch.object(config, "AIDW_SECURITY_CRITICAL_TOOL_NAMES", ["trivy"]):
            for tool in ("semgrep", "semgrep-platform", "gitleaks"):
                floor = variant(mutate_measurement=lambda m, t=tool: m["code_health"].update(degraded=[t]))["2"]
                assert floor.status == NOT_MET and tool in floor.detail, (tool, floor)
            assert variant(mutate_measurement=lambda m: m["code_health"].update(degraded=["trivy"]))["2"].status == NOT_MET
            assert variant(mutate_measurement=lambda m: m["code_health"].update(degraded=["osv-scanner"]))["2"].status == MET, (
                "a tool the setting dropped (not on the floor) is a score discount only"
            )

        # 3: below threshold -> the uncovered files; missing rates or another commit's rates -> not_measured.
        low = variant(mutate_measurement=lambda m: m["coverage"].update(
            line_rate=91.0, gaps=[{"file": "apps/api/Notes.cs", "line_rate": 60.0, "branch_rate": 50.0}]))
        assert low["3"].status == NOT_MET and low["3"].items[0].ref == {"path": "apps/api/Notes.cs", "line_rate": 60.0, "branch_rate": 50.0}
        # Progress: raising a gap file's coverage without clearing it is progress -- a different fingerprint,
        # so decide() does not stop the laps on "the last fix lap changed none of the failing items".
        better = variant(mutate_measurement=lambda m: m["coverage"].update(
            line_rate=91.0, gaps=[{"file": "apps/api/Notes.cs", "line_rate": 90.0, "branch_rate": 50.0}]))
        assert fingerprint(list(better.values())) != fingerprint(list(low.values()))
        assert variant(mutate_measurement=lambda m: m["coverage"].update(line_rate=None))["3"].status == NOT_MEASURED
        stale = variant(mutate_measurement=lambda m: m["coverage"].update(commit="0ld"))
        assert stale["3"].status == NOT_MEASURED and stale["11"].status == NOT_MEASURED, "stale coverage reaches no score"

        # 4: over threshold -> the clone pairs; unmeasured -> not_measured, never met.
        clone = {"path": "apps/web/a.ts", "start_line": 3, "duplicate_of": "apps/web/b.ts", "lines": 40}
        dup = variant(mutate_measurement=lambda m: m.update(duplication_percent=7.5, duplication_clones=[clone]))["4"]
        assert dup.status == NOT_MET and dup.items[0].ref["duplicate_of"] == "apps/web/b.ts"
        assert variant(mutate_measurement=lambda m: m.update(duplication_percent=None))["4"].status == NOT_MEASURED

        # 5: brownfield regression vs the baseline in STATE; greenfield is n/a.
        def brownfield(s: dict[str, Any]) -> None:
            """Gives the state a brownfield baseline with perfect scores."""
            s["baseline_snapshot"] = {"greenfield": False, "code_health_score": 100, "code_health_rows": {"security": 100},
                                      "coverage": {"line_rate": 100.0, "branch_rate": 100.0}, "finding_keys": ["k1"]}

        def regress(m: dict[str, Any]) -> None:
            """Drops this run's Code Health below the baseline and adds a finding."""
            m["code_health"]["category"].update(score=90)
            m["code_health"]["category"]["rows"][0].update(score=70)
            m["code_health"]["findings"] = [finding]

        regressed = variant(brownfield, regress)["5"]
        assert regressed.status == NOT_MET and "Code Health regressed 100 -> 90" in regressed.detail, regressed.detail
        assert regressed.items[0].ref == {"finding_key": "eval00000001"}, "the dropped row's findings are the items"
        assert variant(brownfield)["5"].status == MET
        # Nothing comparable (Code Health unmeasured, coverage from another commit) -> not measured, never met.
        nothing = variant(brownfield, lambda m: (m["code_health"]["category"].update(score=None), m["coverage"].update(commit="0ld")))
        assert nothing["5"].status == NOT_MEASURED
        # A baseline with nothing to score (no application code then) is nothing to regress from: not
        # applicable, never "not measured" on every later run the snapshot carries to.
        empty_base = variant(lambda s: (brownfield(s), s["baseline_snapshot"].update(
            code_health_score=None, code_health_status=NOT_APPLICABLE, coverage={"line_rate": None, "branch_rate": None})))
        assert empty_base["5"].status == NOT_APPLICABLE, empty_base["5"]

        # 6a: a failing test is a fixable item; a quarantined flaky test is excluded; no names -> not measured.
        def one_failing(m: dict[str, Any]) -> None:
            """Makes one test fail (101 of 102 pass)."""
            m["ac_execution"].update(failing_tests=["T.flaky"], overall_pass_rate={"passed": 101, "total": 102, "pct": 99.0})

        assert variant(mutate_measurement=one_failing)["6a"].items[0].ref == {"test": "T.flaky"}
        quarantined = variant(lambda s: s["test_hardening"]["flake_quarantine"].update({"T.flaky": {}}), one_failing)
        return finding, one_failing, quarantined
    return _demo_admin_s_auth_change_rest()


def _demo_b_failed_failing_specs(quarantined, variant, state, measurement, one_failing, run):
    """Self-check part 3: quarantined, waiting and not-applicable tests, criteria with none requested, API-only
    stacks and the UI probe. Returns the probe helpers for part 4."""
    import copy
    assert quarantined["6a"].status == MET and quarantined["11"].status == MET, quarantined["6a"]
    assert variant(mutate_measurement=lambda m: m["ac_execution"].pop("failing_tests"))["6a"].status == NOT_MEASURED
    no_criteria = variant(lambda s: s["stages"]["specification"].update(approved_content={"user_stories": []}))
    assert no_criteria["6a"].status == NOT_APPLICABLE and no_criteria["9"].status == NOT_APPLICABLE

    # 6b: failed -> the failing specs; skipped -> not measured; non-UI -> n/a.
    e2e_failed = variant(mutate_measurement=lambda m: m["e2e"].update(status="failed", failed_tests=[{"title": "[US-0004.1] delete", "error": "x"}]))
    assert e2e_failed["6b"].status == NOT_MET and e2e_failed["6b"].items[0].ref == {"spec": "[US-0004.1] delete"}
    assert variant(mutate_measurement=lambda m: m["e2e"].update(status="skipped"))["6b"].status == NOT_MEASURED

    # Waiting on config (spec Goal 8): ac_eval and e2e_run split a waiting test out of their failure
    # lists; the assembler unions both into config_waiting -- excluded from 6a/6b/9/11 by the same
    # mechanism as a quarantined flaky test, and named apart from those. Merge-ready holds.
    sends = "[US-0001.1][config:EMAIL_API_KEY] sends the receipt"
    banner = "[US-0002.1][config:EMAIL_API_KEY] shows the sent banner"

    def waiting(m: dict[str, Any]) -> None:
        """Moves one unit test and one e2e test to waiting on a blank EMAIL_API_KEY."""
        m["ac_execution"].update(failing_tests=[], waiting_tests={sends: ["EMAIL_API_KEY"]},
                                 overall_pass_rate={"passed": 101, "total": 101, "pct": 100.0})
        m["ac_execution"]["per_ac"]["US-0001.1"] = {"status": "waiting"}
        m["e2e"].update(passed=16, config_waiting={banner: ["EMAIL_API_KEY"]})

    waits = variant(mutate_measurement=waiting)
    assert merge_ready(list(waits.values())), {k: (r.status, r.detail) for k, r in waits.items() if r.status not in (MET, NOT_APPLICABLE)}
    assert waits["6a"].detail == f"101 of 101 tests pass; 1 test(s) waiting on config excluded: {sends}", waits["6a"].detail
    assert waits["6b"].detail == f"16 of 17 e2e tests passed; 1 waiting on config: {banner}", waits["6b"].detail
    assert waits["9"].status == MET and waits["9"].detail == (
        "25 of 26 requested criteria delivered; 1 waiting on config: US-0001.1"), waits["9"].detail
    w_state, w_measurement = copy.deepcopy(state), copy.deepcopy(measurement)
    waiting(w_measurement)
    assert criteria_inputs_from_state(w_state, w_measurement).config_waiting == {
        sends: ("EMAIL_API_KEY",), banner: ("EMAIL_API_KEY",)}
    # A stale e2e (or one that reached no verdict) excuses nothing.
    w_measurement["e2e"]["status"] = "stale"
    assert banner not in criteria_inputs_from_state(w_state, w_measurement).config_waiting
    # Named apart from quarantined flaky tests; a real failure beside a waiting one still fails 6a and 9,
    # with only the real one as an item.
    apart = variant(lambda s: s["test_hardening"]["flake_quarantine"].update({"T.flaky": {}}),
                    lambda m: (waiting(m), m["ac_execution"].update(
                        failing_tests=["T.flaky"], overall_pass_rate={"passed": 100, "total": 101, "pct": 99.0})))
    assert apart["6a"].status == MET and "1 quarantined flaky test(s) excluded" in apart["6a"].detail, apart["6a"].detail
    assert f"1 test(s) waiting on config excluded: {sends}" in apart["6a"].detail, apart["6a"].detail
    real = variant(mutate_measurement=lambda m: (waiting(m), m["ac_execution"].update(failing_tests=["T.real"]),
                                                 m["ac_execution"]["per_ac"].update({"US-0001.2": {"status": "fail"}})))
    assert real["6a"].status == NOT_MET and [i.ref for i in real["6a"].items] == [{"test": "T.real"}], real["6a"]
    def _demo_b_failed_failing_specs_rest():
        """Checks criterion 9's failing-spec items, and criterion 6a's wording when every unit test waits on config."""
        assert real["9"].status == NOT_MET and [i.ref for i in real["9"].items] == [{"ac_id": "US-0001.2"}], real["9"]
        # Every unit test waiting: the total is 0, and 6a says so (same verdict as before) instead of "no per-test results".
        all_wait = variant(mutate_measurement=lambda m: (waiting(m), m["ac_execution"].update(
            overall_pass_rate={"passed": 0, "total": 0, "pct": None})))
        assert all_wait["6a"].status == NOT_MEASURED, all_wait["6a"]
        assert all_wait["6a"].detail == f"every test waits on config: {sends}", all_wait["6a"].detail
        # No names at all keeps the old wording.
        assert variant(mutate_measurement=lambda m: m["ac_execution"].update(
            overall_pass_rate={"passed": 0, "total": 0, "pct": None}))["6a"].detail == "no per-test results were recorded"
        # A quarantined test missing from the last attempt is not "excluded" (it was never in the total).
        gone = variant(lambda s: s["test_hardening"]["flake_quarantine"].update({"T.flaky": {}}), lambda m: (
            one_failing(m), m["ac_execution"].update(last_attempt_failing=[])))
        assert "quarantined" not in gone["6a"].detail, gone["6a"].detail

        # Live fix 9: a skipped [config-unset:NAME] browser test whose NAME is set is not applicable --
        # e2e_run splits it out like a waiting one (an end-to-end path only: a suite skip is a failure in
        # run mode), and ac_eval lists the browser results it folds in; excluded from 6a/6b/9/11 the same
        # way and named apart ("not applicable while set"). Merge-ready holds; a stale e2e excuses nothing.
        share = "[US-0006.2][config-unset:LINK_SIGNING_SECRET] shows the not-configured notice"
        folded_na = "[US-0006.3][config-unset:PAGE_SIZE] shows the default page size"  # ac_eval's folded browser result

        def not_applicable(m: dict[str, Any]) -> None:
            """Moves one unit test and one e2e test to not applicable under their settings."""
            m["ac_execution"].update(failing_tests=[], not_applicable_tests={folded_na: ["PAGE_SIZE"]},
                                     overall_pass_rate={"passed": 101, "total": 101, "pct": 100.0})
            m["ac_execution"]["per_ac"]["US-0001.1"] = {"status": "not_applicable"}
            m["e2e"].update(passed=16, config_not_applicable={share: ["LINK_SIGNING_SECRET"]})

        nas = variant(mutate_measurement=not_applicable)
        assert merge_ready(list(nas.values())), {k: (r.status, r.detail) for k, r in nas.items() if r.status not in (MET, NOT_APPLICABLE)}
        assert nas["6a"].detail == f"101 of 101 tests pass; 1 test(s) not applicable while set excluded: {folded_na}", nas["6a"].detail
        assert nas["6b"].detail == f"16 of 17 e2e tests passed; 1 not applicable while set: {share}", nas["6b"].detail
        assert nas["9"].status == MET and nas["9"].detail == (
            "25 of 26 requested criteria delivered; 1 not applicable while set: US-0001.1"), nas["9"].detail
        n_state, n_measurement = copy.deepcopy(state), copy.deepcopy(measurement)
        not_applicable(n_measurement)
        assert criteria_inputs_from_state(n_state, n_measurement).config_not_applicable == {
            share: ("LINK_SIGNING_SECRET",), folded_na: ("PAGE_SIZE",)}
        n_measurement["e2e"]["status"] = "stale"
        assert share not in criteria_inputs_from_state(n_state, n_measurement).config_not_applicable
        # Never a 6b item, even with the e2e failed for a real reason beside it.
        failed_beside = variant(mutate_measurement=lambda m: (not_applicable(m), m["e2e"].update(
            status="failed", failed_tests=[{"title": "[US-0004.1] delete", "error": "x"}])))
        assert [i.ref for i in failed_beside["6b"].items] == [{"spec": "[US-0004.1] delete"}], failed_beside["6b"]

        def api_only(s: dict[str, Any]) -> None:
            """Makes the approved stack API-only (no UI framework)."""
            s["stages"]["tech-stack"]["approved_content"]["frameworks"] = ["ASP.NET Core"]

        api = variant(api_only)
        assert (api["6b"].status, api["8"].status, api["14"].status) == (NOT_APPLICABLE, NOT_APPLICABLE, NOT_APPLICABLE)

        # 8 names a touched-only audit that failed on a route this run did not touch, and still passes.
        noted = accessibility_criterion(True, {"accessibility": 100, "advisory_audits": ["target-size on /about"]})
        assert noted.status == MET and noted.detail.endswith("; on routes this run did not touch: target-size on /about"), noted

        # 14: this lap's runtime UI probe. A UI app passes only on a real scan; a blocking finding is a
        # fixable item; measuring nothing fails with its reason and no item.
        ui_stamp = {"run_id": state["run_id"], "lap": 0}
        ui_finding = {"check": "overflow", "route": "/notes", "viewport": "320x640", "selector": "main", "message": "too wide.", "fix": "Fit it."}

        def probed(ui_probe: Any) -> CriterionResult:
            """Criterion 14's result for this UI probe outcome."""
            return {r.id: r for r in run({**state, "design": None}, {**measurement, "ui_probe": ui_probe})}["14"]

        ui_passed = probed({**ui_stamp, "status": "passed", "routes_checked": 3, "advisory": [ui_finding], "errors": ["/x at 320x640: HTTP 500"]})
        assert ui_passed.status == MET and ui_passed.detail == "0 blocking, 1 advisory on 3 route(s); 1 not scanned, first: /x at 320x640: HTTP 500", ui_passed
        ui_failed = probed({**ui_stamp, "status": "failed", "routes_checked": 3, "blocking": [ui_finding, {**ui_finding, "viewport": "768x1024"}], "advisory": []})
        assert ui_failed.status == NOT_MET and ui_failed.detail == "2 blocking, 0 advisory on 3 route(s)", ui_failed
        return ui_stamp, ui_passed, probed, ui_failed
    return _demo_b_failed_failing_specs_rest()


def _demo_open_route_fixable_probe(ui_failed, probed, ui_stamp, ui_passed, state, measurement, variant, by_id, finding):
    """Self-check part 4: UI probe failures as fixable items, open routes, accessibility below the floor and the
    Code Health floor. Returns a Low-risk alert for part 5."""
    from pathlib import Path
    from unittest.mock import patch
    assert [i.text for i in ui_failed.items] == ["/notes at 320x640: overflow", "/notes at 768x1024: overflow"] and all(i.fixable for i in ui_failed.items), ui_failed
    assert ui_failed.items[0].ref == {"route": "/notes", "viewport": "320x640", "check": "overflow", "selector": "main"}, ui_failed
    assert ui_failed.items[0].detail == "too wide. Fix: Fit it.", ui_failed
    ui_nothing = probed({**ui_stamp, "status": "not_measured", "reason": "no route could be scanned"})
    assert ui_nothing.status == NOT_MEASURED and "no route could be scanned" in ui_nothing.detail and not ui_nothing.items, ui_nothing
    assert probed(None).status == NOT_MEASURED, "a UI app with no probe recorded never passes"
    assert probed({**ui_stamp, "status": "passed", "lap": 1}).status == NOT_MEASURED, "another lap's probe"
    assert probed({**ui_stamp, "status": "passed", "run_id": "older000"}).status == NOT_MEASURED, "another run's probe"
    assert probed({**ui_stamp, "status": "skipped", "reason": "this run started before the runtime UI probe existed"}).status == NOT_APPLICABLE
    assert "production boot failed" in responsive_criterion(True, None, {"prod_boot": {"status": "failed"}}).detail
    assert not merge_ready([ui_nothing]) and merge_ready([ui_passed]) and not merge_ready([ui_failed])
    assert criteria_inputs_from_state({**state, "design": None}, {**measurement, "ui_probe": {**ui_stamp, "status": "passed", "routes_checked": 1}}
                                      ).app_health_inputs["ui_probe"]["routes_checked"] == 1

    # 7: an open route is fixable; a probe from another lap or run is not measured (R50).
    open_route = variant(mutate_measurement=lambda m: m["auth_check"]["verdicts"].append(
        {"route": "/api/admin", "url": "http://x/api/admin", "status": 200, "allowlisted": False, "verdict": "violation"}))
    assert open_route["7"].status == NOT_MET and open_route["7"].items[0].ref["route"] == "/api/admin"
    # R60/R104: the blocker line the PR body carries in every mode is spec T4's access-control section.
    assert open_route["7"].detail == "access control violations found: 1 route(s) answered signed out", open_route["7"].detail
    # The route-security row drops to 0: (.30*100 + .30*100 + .15*0 + .15*100) / .90 = 83.3 -> 83, still >= 80, so
    # criterion 7 alone blocks -- one root cause, one blocker.
    assert open_route["11"].status == MET
    # Plan 2026-11-02 rev 4 D1: a route that errored signed out is a fixable item of its own.
    crashed = variant(mutate_measurement=lambda m: m["auth_check"]["verdicts"].append(
        {"route": "/api/notes", "url": "http://x/api/notes", "status": 500, "allowlisted": False, "verdict": "error"}))["7"]
    assert crashed.status == NOT_MET and crashed.items[0].ref["route"] == "/api/notes", crashed
    assert crashed.items[0].text == "/api/notes answered 500 signed out: it must be rejected by auth before its handler runs", crashed.items
    assert crashed.detail == "access control errors found: 1 route(s) errored signed out", crashed.detail
    # Final review I1: a probe that could not run (a platform fault) is not measured, and says so.
    no_probe = variant(mutate_measurement=lambda m: m["auth_check"].update(
        verdicts=[], passed=False, probe_error=True, feedback="the signed-out probe could not run: docker exec timed out"))["7"]
    assert no_probe.status == NOT_MEASURED and no_probe.detail == (
        "access control not verified: the signed-out probe could not run: docker exec timed out"), no_probe.detail
    def _demo_open_route_fixable_probe_rest():
        """Checks criterion 7 for a probe from another lap or run, its honest label and evidence, and the posture switch."""
        other_lap = variant(mutate_measurement=lambda m: m["auth_check"].update(lap=1))["7"]
        assert other_lap.status == NOT_MEASURED and other_lap.detail.startswith("access control not verified"), other_lap
        assert variant(mutate_measurement=lambda m: m["auth_check"].update(run_id="older000"))["7"].status == NOT_MEASURED
        # R121: an honest label, and a pass that states its evidence (the routes are agent-reported).
        assert by_id["7"].label == "Route security (anonymous probe)", by_id["7"].label
        assert by_id["7"].detail == (
            "signed-out probe: 1 protected route(s), 0 violations; agent-reported routes: 2 probed, 0 over the cap, "
            "0 inconclusive; sign-in plumbing paths not probed; role-to-role access not checked dynamically"), by_id["7"].detail
        # The posture is the only switch (R103): test users arm nothing, and off is not applicable.
        assert variant(lambda s: s.update(test_users=[]))["7"].status == MET, "test users no longer arm enforcement"
        off = variant(lambda s: s["app_auth"].update(posture="off"))["7"]
        assert (off.status, off.detail) == (NOT_APPLICABLE, "sign-in is off by repository setting"), off
        # G3-04: a checkpoint seeded before posture existed is legacy. The pre-Phase-1 trigger held (a
        # declared test user), so it is enforced and its probe is judged (R38).
        legacy = variant(lambda s: s.update(app_auth={"auth_mode": "required", "anonymous_routes": [], "secrets_present": False}))
        assert legacy["7"].status == MET and legacy["0"].status == MET, (legacy["0"], legacy["7"])
        # R62: enforce with e2e skipped (no UI framework, not startable) stays unmeasured -- fail closed --
        # and says why. R153: there is no "no HTTP surface" shortcut; a library, CLI or mobile repo gets
        # out of route security through a repo admin's mode `none` (posture off), above.
        skipped = variant(mutate_measurement=lambda m: (m["e2e"].update(
            status="skipped", skipped_reason="tech-stack detection found no UI framework in this repository"), m.update(auth_check=None)))["7"]
        assert skipped.status == NOT_MEASURED and skipped.detail == (
            "access control not verified: e2e was skipped, so the signed-out probe did not run "
            "(tech-stack detection found no UI framework in this repository)"), skipped.detail
        # Criterion 7 promises no later phase (ZAP design 2026-10-24 §14): it is the signed-out probe.
        assert "Phase " + "3" not in Path(__file__).read_text(encoding="utf-8")

        # 8: below LIGHTHOUSE_A11Y_MIN -> the routes below it; Lighthouse crashed -> not measured.
        def a11y_low(m: dict[str, Any]) -> None:
            """Drops the home route's accessibility to 85."""
            m["lighthouse"].update(accessibility=85, per_route={"/": {"accessibility": 85}, "/admin": {"accessibility": 100}})

        a11y = variant(mutate_measurement=a11y_low)["8"]
        assert a11y.status == NOT_MET and [i.ref["route"] for i in a11y.items] == ["/"]
        assert variant(mutate_measurement=lambda m: m.update(lighthouse=None))["8"].status == NOT_MEASURED

        # 9: an undelivered criterion is a fixable item.
        undelivered = variant(mutate_measurement=lambda m: m["ac_execution"]["per_ac"]["US-0003.7"].update(status="fail"))["9"]
        assert undelivered.status == NOT_MET and undelivered.items[0].ref == {"ac_id": "US-0003.7"}
        assert undelivered.detail == "25 of 26 requested criteria delivered"

        # 10: below the floor -> the dragging rows' findings; a multiplier-only deficit has no fixable item.
        def floor_breach(m: dict[str, Any], *, with_finding: bool) -> None:
            """Drops Code Health under the floor, with or without a finding to fix."""
            m["code_health"]["category"].update(score=74)
            m["code_health"]["category"]["rows"][0].update(score=60)
            m["code_health"]["findings"] = [finding] if with_finding else []

        breach = variant(mutate_measurement=lambda m: floor_breach(m, with_finding=True))["10"]
        assert breach.status == NOT_MET and breach.items[0].fixable
        assert variant(mutate_measurement=lambda m: floor_breach(m, with_finding=False))["10"].items == ()
        with patch.object(config, "AIDW_CODE_HEALTH_FLOOR", 70):
            assert variant(mutate_measurement=lambda m: floor_breach(m, with_finding=True))["10"].status == MET

        # 11: not startable -> n/a; a broken required measurement -> not measured, never a higher score.
        assert variant(lambda s: s["stages"]["tech-stack"]["approved_content"].update(startable=False))["11"].status == NOT_APPLICABLE
        assert variant(mutate_measurement=lambda m: m["lighthouse"].update(accessibility=None))["11"].status == NOT_MEASURED
        with patch.object(config, "AIDW_APP_HEALTH_FLOOR", 90):
            dragged = variant(mutate_measurement=lambda m: m["coverage"].update(
                line_rate=96.0, branch_rate=80.0, gaps=[{"file": "apps/api/Notes.cs", "line_rate": 90.0, "branch_rate": 50.0}]))
            # coverage row 92 -> (.30*92 + .30*100 + .15*100 + .15*100) / .90 = 97.3 -> 97 >= 90: still met.
            assert dragged["11"].status == MET
        with patch.object(config, "AIDW_APP_HEALTH_FLOOR", 99):
            redo = variant(mutate_measurement=lambda m: m["coverage"].update(
                line_rate=96.0, branch_rate=80.0, gaps=[{"file": "apps/api/Notes.cs", "line_rate": 90.0, "branch_rate": 50.0}]))
            assert redo["11"].status == NOT_MET and redo["11"].items[0].ref["path"] == "apps/api/Notes.cs", redo["11"]

        # 12: manifest/README problems fixable; zero screenshots on a UI app is not; unchecked -> not measured.
        books = variant(mutate_measurement=lambda m: m.update(
            manifest_problems=["manifest.json has no test_command for this stack"], readme_problems=["README.md has no H1 title"], screenshots=0))["12"]
        assert books.status == NOT_MET and [i.fixable for i in books.items] == [True, True, False], books.items
        assert variant(mutate_measurement=lambda m: m.update(manifest_problems=None))["12"].status == NOT_MEASURED

        # 13 (ZAP design 2026-10-24 §5): this lap's scan. Clean (a Low alert only) is met, with its counts.
        assert by_id["13"].detail == "High 0, Medium 0, Low 1, Info 0", by_id["13"].detail
        low = measurement["zap"]["alerts"]
        return low
    return _demo_open_route_fixable_probe_rest()


def _demo_medium_high_alert_production(variant, low, measurement, state, one_failing, run, finding):
    """Self-check part 5: DAST alerts by risk and boot, and no agent-planted repository file can change a
    criterion. Returns the expected results for part 6."""
    import copy
    from unittest.mock import patch
    csp = {"rule_id": "10038", "name": "CSP Header Not Set", "risk": "Medium", "confidence": "High", "cwe": "CWE-693",
           "solution": "Set the header.", "instances": [
               {"method": "GET", "url": f"http://127.0.0.1:3100{p}", "path": p, "param": "", "attack": "", "evidence": "<redacted>"}
               for p in ("/", "/notes")]}
    xss = {**csp, "rule_id": "40012", "name": "Cross Site Scripting (Reflected)", "risk": "High", "cwe": "CWE-79", "instances": [
        {"method": "GET", "url": "http://127.0.0.1:3101/api/search?q=x", "path": "/api/search", "param": "q",
         "attack": "<script>", "evidence": "<script>"}]}

    def scan(**zap: Any) -> dict[str, CriterionResult]:
        """The criteria with the ZAP measurement updated by `zap`."""
        return variant(mutate_measurement=lambda m: m["zap"].update(**zap))

    # A Medium or High alert of a production boot: one fixable item per alert per page, its detail the
    # masked fix text (zap_report.fix_entries for that page). Criterion 11 is untouched: DAST is display-only.
    alerting = scan(alerts=[*low, csp, xss])
    c13 = alerting["13"]
    assert c13.status == NOT_MET and not merge_ready(list(alerting.values())) and alerting["11"].status == MET, c13
    assert c13.detail == "2 Medium or High alert(s) open: High 1, Medium 1, Low 1, Info 0", c13.detail
    assert [i.ref for i in c13.items] == [{"rule": "10038", "method": "GET", "path": "/"}, {"rule": "10038", "method": "GET", "path": "/notes"},
                                          {"rule": "40012", "method": "GET", "path": "/api/search"}], c13.items
    assert c13.items[0].text == "ZAP: CSP Header Not Set GET /" and all(i.fixable for i in c13.items), c13.items[0]
    assert "Risk: Medium (confidence High), CWE-693" in c13.items[0].detail and "Solution: Set the header." in c13.items[0].detail
    assert "/notes" not in c13.items[0].detail and "parameter: q" in c13.items[2].detail, c13.items
    # Progress: fixing one of the two alerts, or one page of the site-wide one, moves the fingerprint.
    for fewer in ([*low, csp], [*low, {**csp, "instances": csp["instances"][1:]}, xss]):
        assert fingerprint(list(scan(alerts=fewer).values())) != fingerprint(list(alerting.values())), fewer
    def _demo_medium_high_alert_production_rest():
        """App Health's DAST row shows the counts and scores nothing."""
        # App Health's DAST row shows the counts and scores nothing.
        a_m = copy.deepcopy(measurement)
        a_m["zap"]["alerts"] = [csp, xss]
        a_health = app_health(criteria_inputs_from_state(state, a_m))
        dast_row = next(r for r in a_health["rows"] if r["key"] == "dast")
        assert (dast_row["value"], dast_row["scored"], a_health["score"]) == ("High 1, Medium 1, Low 0, Info 0", False, 100), dast_row
        # Filtered and development-boot alerts are counted, never blocking; no personas reads "anonymous only".
        assert scan(alerts=[], filtered=[csp])["13"].detail == "High 0, Medium 0, Low 0, Info 0; 1 filtered"
        dev_boot = scan(boot="development", alerts=[csp, xss])["13"]
        assert (dev_boot.status, dev_boot.detail) == (MET, "High 1, Medium 1, Low 0, Info 0; development boot"), dev_boot
        assert scan(passes=["anonymous"])["13"].detail == "High 0, Medium 0, Low 1, Info 0; anonymous only"
        # Cut off by its budget, or failed: not measured with the reason, never clean, never an item.
        for status, why in (("incomplete", "time budget"), ("failed", "ZAP failed")):
            cut = scan(status=status, alerts=[csp])["13"]
            assert cut.status == NOT_MEASURED and why in cut.detail and not cut.items, cut
        # Absent while a server tier exists: not measured (and says when the production boot failed).
        absent = variant(mutate_measurement=lambda m: m.pop("zap"))["13"]
        assert (absent.status, absent.detail) == (NOT_MEASURED, "dynamic security scan not run: no scan of this lap's app was recorded")
        no_prod = variant(mutate_measurement=lambda m: (m.pop("zap"), m["e2e"].update(prod_boot={"status": "failed"})))["13"]
        assert no_prod.detail == "dynamic security scan not run: the production boot failed", no_prod
        # A scan stamped with another lap or another run is dropped: not measured.
        assert scan(lap=1)["13"].status == NOT_MEASURED and scan(run_id="older000")["13"].status == NOT_MEASURED
        # No server tier at all (e2e's gate check skipped: nothing starts): not applicable. An e2e that
        # never ran recorded no reason, and fails closed.
        nothing = variant(mutate_measurement=lambda m: (m.pop("zap"), m["e2e"].update(
            status="skipped", skipped_reason="tech-stack detection found this application does not start")))["13"]
        assert (nothing.status, nothing.detail) == (
            NOT_APPLICABLE, "no app was booted to scan (tech-stack detection found this application does not start)"), nothing
        assert variant(mutate_measurement=lambda m: (m.pop("zap"), m["e2e"].update(status="skipped", skipped_reason=None)))["13"].status == NOT_MEASURED
        # A recorded scan is judged on its own merits even when e2e reported skipped-with-reason (the Task 8
        # seam: an API-only ZAP scan while e2e stays skipped must be judged, never read not-applicable).
        judged = variant(mutate_measurement=lambda m: (m["zap"].update(alerts=[csp]),
                         m["e2e"].update(status="skipped", skipped_reason="api-only, no e2e suite")))["13"]
        assert judged.status == NOT_MET, judged
        # YOLO gives the same verdict.
        yolo = variant(lambda s: s.update(code_gen_mode="yolo"), lambda m: m["zap"].update(alerts=[*low, csp, xss]))
        assert list(yolo.values()) == list(alerting.values())

        # YOLO: the verdict is identical in every mode (D3).
        assert list(variant(lambda s: s.update(code_gen_mode="yolo"), one_failing).values()) == list(variant(mutate_measurement=one_failing).values())

        # A measurement from another run is no measurement: every measured criterion is not_measured.
        stale_run = run(state, {**measurement, "run_id": "older000"})
        assert not merge_ready(stale_run)
        assert {r.id for r in stale_run if r.status == NOT_MEASURED} >= {"1", "2", "3", "4", "6a", "6b", "8", "9", "10", "12", "13"}

        # Trust rule: planted or edited agent-writable files change nothing. Every file the old gate read
        # is planted with a "clear" or contradicting value; the results must be byte-identical and no
        # file read may happen at all.
        from . import repo_files

        planted = {
            ".ai-dev-workflow/metrics-latest.json": json.dumps({"run_id": "e3a7dd24", "regression_gate": {"reasons": []}}),
            ".ai-dev-workflow/07-remediation.approved.json": json.dumps({"known_gaps": ["eval00000001: accepted, tracked separately"]}),
            ".ai-dev-workflow/spec/ledger.json": json.dumps({"entries": [{"id": "US-0003.7", "resolved_at": "2026-10-08"}]}),
            ".ai-dev-workflow/repo-scan-baseline.json": json.dumps({"summary": {"health_score": 0}, "findings": []}),
            "agent-work/e2e-report.json": json.dumps({"suites": [{"specs": [{"title": "[US-0003.7] x", "tests": [{"results": [{"status": "passed"}]}]}]}]}),
            "manifest.json": json.dumps({"app_check": {"apps": [{"name": "web"}]}, "test_command": "x", "coverage_commands": [1]}),
            ".ai-dev-workflow/targeted-fix-unresolved.json": json.dumps({"run_id": "e3a7dd24", "reasons": ["still broken"]}),
        }
        reads: list[str] = []

        async def _planted_read(_provider: Any, _thread_id: str, path: str) -> str | None:
            """Stand-in for repo_files.read_repo_file serving agent-planted files, recording each path read."""
            reads.append(path)
            return planted.get(path)

        def dirty(m: dict[str, Any]) -> None:
            """Adds a gating finding and fails one criterion's test."""
            m["code_health"]["gating_findings"] = [finding]
            m["ac_execution"]["per_ac"]["US-0003.7"]["status"] = "fail"

        expected = list(variant(mutate_measurement=dirty).values())
        with patch.object(repo_files, "read_repo_file", _planted_read):
            for path in planted:
                assert list(variant(mutate_measurement=dirty).values()) == expected, f"planted {path} changed a criterion"
        assert reads == [], f"criteria read agent-writable files: {reads}"
        return expected
    return _demo_medium_high_alert_production_rest()


def _demo_fixable_items_fingerprint_deduplicated(expected, green, one_failing, variant):
    """Self-check part 6: fixable items are deduplicated and their fingerprint is order-independent and moves
    only when the items move."""
    assert {r.id: r.status for r in expected}["1"] == NOT_MET and {r.id: r.status for r in expected}["9"] == NOT_MET

    # fixable_items / fingerprint: deduplicated, order-independent, moves only when the items move.
    dirty_results = expected
    items = fixable_items(dirty_results)
    assert [i.ref for i in items] == [{"finding_key": "eval00000001"}, {"ac_id": "US-0003.7"}], [i.ref for i in items]
    assert fingerprint(dirty_results) == fingerprint(list(reversed(dirty_results)))
    assert fingerprint(dirty_results) != fingerprint(green) and fingerprint(green) == hashlib.sha256(b"").hexdigest()

    # Fail closed, and the dict round trip T9 stores in state["report_gate"]["results"].
    crashed = report_failed_results("KeyError: 'x'")
    assert [r.id for r in crashed] == list(LABELS) and not merge_ready(crashed) and not fixable_items(crashed)
    def _demo_fixable_items_fingerprint_deduplicated_rest():
        """Checks a crashed report's detail and the result round trip, then failure output riding on items as detail."""
        assert crashed[0].detail == "report could not be built: KeyError: 'x'"
        assert [result_from_dict(json.loads(json.dumps(result_to_dict(r)))) for r in dirty_results] == dirty_results

        # Failure output (ac_execution["failure_details"], masked and trimmed by ac_eval) rides on the items as
        # `detail`: a test item gets its test's message, a per-criterion item a server-written line (runs,
        # passed, each failing test's message). Never part of ref, so never part of the fingerprint.
        def failing_with(details: dict[str, str] | None) -> list[CriterionResult]:
            """The criteria with one flaky failing test, carrying these failure details."""
            def mutate(m: dict[str, Any]) -> None:
                """Fails the test and sets the failure details."""
                one_failing(m)
                m["ac_execution"]["per_ac"]["US-0003.7"] = {"status": "fail", "runs": 3, "passed": 2, "flaky": True,
                                                            "test_names": ["T.flaky", "T.green"]}
                if details is not None:
                    m["ac_execution"]["failure_details"] = details
            return list(variant(mutate_measurement=mutate).values())

        plain, detailed = failing_with(None), failing_with({"T.flaky": "Expected 1, got 0"})
        # fingerprint_stable: the same failures with and without detail -- lap progress detection is unchanged.
        assert fingerprint(detailed) == fingerprint(plain) and fingerprint(detailed) != fingerprint(green)
        assert [i.ref for i in fixable_items(detailed)] == [i.ref for i in fixable_items(plain)] == [{"test": "T.flaky"}, {"ac_id": "US-0003.7"}]
        test_item, ac_item = fixable_items(detailed)
        assert (test_item.text, test_item.detail) == ("T.flaky", "Expected 1, got 0"), test_item
        assert ac_item.detail == "3 run(s), 2 passed\nT.flaky: Expected 1, got 0", ac_item.detail
        assert [i.detail for i in fixable_items(plain)] == ["", "3 run(s), 2 passed"], fixable_items(plain)
        # The detail round-trips through the checkpointed dict, and a result stored before it existed still loads.
        assert [result_from_dict(json.loads(json.dumps(result_to_dict(r)))) for r in detailed] == detailed
        stored = {"id": "6a", "label": LABELS["6a"], "status": NOT_MET, "detail": "1 test(s) failing",
                  "items": [{"text": "T.flaky", "fixable": True, "ref": {"test": "T.flaky"}}]}
        assert result_from_dict(stored).items == (CriterionItem("T.flaky", True, {"test": "T.flaky"}),), result_from_dict(stored)

        # 6b: a failed e2e test's error rides on its item as `detail`, head and tail both kept; ref (and so the
        # fingerprint) is unchanged, and waiting / not-applicable titles stay out.
        long_error = "HEADMARK " + "x" * 5000 + " TAILMARK"
        e2e_run = {"status": "failed", "failed_tests": [
            {"title": "t.long", "error": long_error}, {"title": "t.bare"}, {"title": "t.wait", "error": "w"}, {"title": "t.na", "error": "n"}]}
        with_error = e2e_criterion(True, e2e_run, waiting=["t.wait"], not_applicable=["t.na"])
        without = e2e_criterion(True, {"status": "failed", "failed_tests": [{"title": "t.long"}, {"title": "t.bare"}]})
        assert [i.ref for i in with_error.items] == [{"spec": "t.long"}, {"spec": "t.bare"}], with_error.items
        long_item, bare_item = with_error.items
        assert long_item.detail.startswith("HEADMARK") and long_item.detail.endswith("TAILMARK") and len(long_item.detail) < 2000, long_item.detail
        assert bare_item.detail == "", bare_item
        assert fingerprint([with_error]) == fingerprint([without]), "detail never moves the fingerprint"

        print("exit_criteria self-check: ok")
    _demo_fixable_items_fingerprint_deduplicated_rest()


def _demo() -> None:  # noqa: PLR0915 -- one self-check per criterion, deliberately flat
    """Offline self-check of every exit criterion: `cd agent && uv run python -m src.exit_criteria`."""
    state, measurement, green, run, by_id, variant, tampered, sign_in_run = _demo_delivery_reads_before_finalize()
    finding, one_failing, quarantined = _demo_admin_s_auth_change(tampered, sign_in_run, variant)
    ui_stamp, ui_passed, probed, ui_failed = _demo_b_failed_failing_specs(quarantined, variant, state, measurement, one_failing, run)
    low = _demo_open_route_fixable_probe(ui_failed, probed, ui_stamp, ui_passed, state, measurement, variant, by_id, finding)
    expected = _demo_medium_high_alert_production(variant, low, measurement, state, one_failing, run, finding)
    _demo_fixable_items_fingerprint_deduplicated(expected, green, one_failing, variant)


if __name__ == "__main__":
    _demo()
