"""The Metrics Report's three category scores (spec §5): Code Health, App Health and Framework
Effectiveness. Pure: no I/O, no clock. Every weight is read live from config at the point of use.

One rule set, shared: the report builder (metrics_report.py) renders these categories, and the
exit criteria (exit_criteria.py) gate on the same integers -- a floor compares the number the
reader sees, never a second computation of it.

Row status vocabulary:
  * measured        -- a real number this lap.
  * not_applicable  -- does not apply by design (accessibility on a non-UI app, route security when
                       the run does not enforce sign-in). Its weight is redistributed over the
                       measured rows.
  * not_measured    -- required, but the measurement is missing (a tool failed, Lighthouse crashed,
                       the probe did not run). It makes the whole category "not measured": breaking a
                       measurement can never raise a gated score.

`cd agent && uv run python -m src.report_scores`
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from . import config, repo_scan, zap_report
from .report_text import round_half_up

Row = dict  # {"key","label","value": str,"score": int|None,"status","scored": bool}
Category = dict  # {"key","label","score","status","basis","rows","issues": {"items","more"},"context"}
#   App Health also carries "dast": {"open","filtered": [row], "resolved": [title]} when a complete
#   scan has detail to show (dast_detail); the Metrics Report renders it as the DAST row's expander.

MEASURED = "measured"
NOT_MEASURED = "not_measured"
NOT_APPLICABLE = "not_applicable"

_NOT_MEASURED_TEXT = "not measured"
_NOT_APPLICABLE_TEXT = "n/a"

# Each category's fixed rows (key, label, scored), in display order. A row is never omitted (spec
# §3.1): the builders below emit exactly these (the self-check holds them to it), and the report
# renders them as "not measured" when a category is missing altogether.
CATEGORY_ROWS: dict[str, tuple[tuple[str, str, bool], ...]] = {
    "code_health": (("security", "Security", True), ("complexity", "Complexity", True),
                    ("duplication", "Duplication", True), ("maintainability", "Maintainability", True)),
    "app_health": (("coverage", "Test coverage", True), ("pass_rate", "Test pass rate", True),
                   ("route_security", "Route security", True), ("accessibility", "Accessibility", True),
                   ("dast", "DAST", False), ("performance", "Performance", False)),
    "framework": (("delivery", "Delivery", True), ("first_pass", "First-pass rate", True)),
}

# lizard's own rule id (repo_scan.parse_lizard): its findings score in Complexity, not Maintainability.
_COMPLEXITY_RULE_ID = "high-cyclomatic-complexity"


def _row(key: str, label: str, value: str, score: int | None, status: str, *, scored: bool = True) -> Row:
    """One scored row of a category: its key, label, displayed value, 0-100 score, status and whether it counts."""
    return {"key": key, "label": label, "value": value, "score": score, "status": status, "scored": scored}


def _clamped(value: float) -> int:
    """A raw score rounded half-up and clamped to 0..100."""
    return max(0, min(100, round_half_up(value)))


def _blend(rows: Sequence[Row], weights: dict[str, float]) -> tuple[float | None, str]:
    """Weighted mean of the measured scored rows' integers, weights renormalized over them."""
    scored = [r for r in rows if r["scored"]]
    if any(r["status"] == NOT_MEASURED for r in scored):
        return None, NOT_MEASURED
    measured = [r for r in scored if r["status"] == MEASURED]
    if not measured:
        return None, NOT_APPLICABLE
    used = {r["key"]: max(float(weights.get(r["key"]) or 0.0), 0.0) for r in measured}
    total = sum(used.values())
    if total <= 0:
        return None, NOT_MEASURED  # every applicable weight set to 0: nothing defensible to report
    return sum(r["score"] * used[r["key"]] for r in measured) / total, MEASURED


def score_category(rows: list[Row], weights: dict[str, float]) -> tuple[int | None, str]:
    """(score, status). not_applicable rows redistribute; a scored not_measured row makes the score
    None/"not_measured"; all rows not_applicable gives None/"not_applicable". ROUND_HALF_UP."""
    raw, status = _blend(rows, weights)
    return (None if raw is None else _clamped(raw)), status


def _basis(status: str, rows: Sequence[Row], measured_text: str) -> str:
    """The category's one-line basis: which scored rows could not be measured, 'Nothing to score', or
    `measured_text` when it was measured."""
    if status == NOT_MEASURED:
        missing = [r["label"] for r in rows if r["scored"] and r["status"] == NOT_MEASURED]
        return "Not measured: " + ", ".join(missing) + " could not be measured"
    if status == NOT_APPLICABLE:
        return "Nothing to score"
    return measured_text


def _category(
    key: str, label: str, rows: list[Row], weights: dict[str, float], measured_text: str,
    *, multiplier: float = 1.0, issues: Sequence[str] = (), total_issues: int = 0,
    context: Sequence[dict[str, str]] = (),
) -> Category:
    """A report category: the weighted blend of its rows (times `multiplier`, clamped), its status and basis,
    the rows, the first issues with a count of the rest, and context lines."""
    raw, status = _blend(rows, weights)
    return {
        "key": key, "label": label,
        "score": None if raw is None else _clamped(raw * multiplier),
        "status": status,
        "basis": _basis(status, rows, measured_text),
        "rows": rows,
        "issues": {"items": list(issues), "more": max(total_issues - len(issues), 0)},
        "context": list(context),
    }


# --- Code Health -------------------------------------------------------------------------------


def _code_health_nothing_to_scan(key: str, sub: float | None, feeders: Sequence[str], fraction: Any,
                                 status_by_tool: dict[Any, Any]) -> bool:
    """Whether an unscored Code Health row is not_applicable (its tools ran cleanly and found nothing to
    measure) rather than not_measured. A number with a failed feeder misses its input; health_score
    leaves Security None when no security tool applied (fraction stays 1.0) or when fewer than half of
    them completed (fraction < 0.5)."""
    if sub is not None:
        return False  # a feeding tool failed: the number misses its input
    if key == "security":
        return isinstance(fraction, (int, float)) and fraction >= 0.5
    return all(status_by_tool.get(t) in ("ok", "not_applicable") for t in feeders)


def _code_health_rows(subscores: dict[str, Any], values: dict[str, str], degraded: set[Any], fraction: Any,
                      status_by_tool: dict[Any, Any]) -> list[Row]:
    """The four Code Health rows in order: measured when the subscore exists and no feeding tool is
    degraded, else not_applicable or not_measured (_code_health_nothing_to_scan)."""
    rows: list[Row] = []
    for key, label, feeders in (
        ("security", "Security", ()),
        ("complexity", "Complexity", ("lizard",)),
        ("duplication", "Duplication", ("jscpd",)),
        ("maintainability", "Maintainability", ("interrogate", "nosem")),
    ):
        sub = subscores.get(key)
        if sub is not None and not degraded.intersection(feeders):
            rows.append(_row(key, label, values[key], _clamped(sub), MEASURED))
            continue
        nothing_to_scan = _code_health_nothing_to_scan(key, sub, feeders, fraction, status_by_tool)
        status = NOT_APPLICABLE if nothing_to_scan else NOT_MEASURED
        rows.append(_row(key, label, _NOT_APPLICABLE_TEXT if nothing_to_scan else _NOT_MEASURED_TEXT, None, status))
    return rows


def code_health_category(
    health: dict[str, Any], metrics: dict[str, Any], top_issues: list[str], total_issues: int,
    *, tools: Sequence[dict[str, Any]] = (),
) -> Category:
    """Security, Complexity, Duplication and Maintainability from `repo_scan.health_score(...)` run
    over the Code Health finding set (T4), renormalized HEALTH_WEIGHT_* over these four rows, times
    the security-tool coverage multiplier (whole score; the Security row shows the raw density
    score). Coverage, dependencies, accessibility, performance and AC rows are not part of it.

    Each row knows the tools that feed it. A row with a feeding tool in the scan's degraded set
    (status not ok/not_applicable -- the section's `degraded`) is not_measured even when
    health_score still computed a number: Maintainability without interrogate's docstring blend
    would otherwise score HIGHER. Security has no feeder here. scc's kloc only relieves a large app:
    health_score floors kloc (max(kloc or 0, min)), so a missing kloc scores exactly like the smallest
    app and can only lower Security, never raise it. The security scanners are not its feeders
    either: partial security-tool coverage is the whole-score multiplier, and under 50% health_score
    leaves Security None.
    A None subscore is not_applicable only when the tools behind it ran cleanly and found nothing
    to measure (`tools`: the scan's [{name, status}]); otherwise it is not_measured. Empty `tools`
    is fail-closed: every None is not_measured."""
    subscores = health.get("subscores") or {}
    basis = health.get("basis") or {}
    status_by_tool = {t.get("name"): t.get("status") for t in tools}
    degraded = {name for name, status in status_by_tool.items() if status not in ("ok", "not_applicable")}
    complexity = metrics.get("complexity") or {}
    duplication = metrics.get("duplication") or {}
    values = {
        "security": basis.get("security") or "",
        "complexity": f"mean CCN {complexity.get('mean_ccn')}, max {complexity.get('max_ccn')}",
        "duplication": f"{duplication.get('percent')}% duplicated",
        "maintainability": basis.get("maintainability") or "",
    }
    rows = _code_health_rows(subscores, values, degraded, health.get("coverage_fraction"), status_by_tool)
    multiplier = float(health.get("coverage_multiplier") or 1.0)
    weights = {
        "security": config.HEALTH_WEIGHT_SECURITY,
        "complexity": config.HEALTH_WEIGHT_COMPLEXITY,
        "duplication": config.HEALTH_WEIGHT_DUPLICATION,
        "maintainability": config.HEALTH_WEIGHT_MAINTAINABILITY,
    }
    measured = sum(1 for r in rows if r["status"] == MEASURED)
    return _category(
        "code_health", "Code Health", rows, weights,
        f"Weighted mean of {measured} rows x security-tool coverage factor {multiplier:.2f}",
        multiplier=multiplier, issues=top_issues, total_issues=total_issues,
    )


def code_health_row(finding: dict[str, Any]) -> str | None:
    """Which Code Health row a normalized finding dict (T4's section shape) counts against -- the
    same split health_score scores: lizard -> Complexity, duplication -> Duplication, the rest of
    maintainability (docstring coverage included) -> Maintainability, graded security categories
    -> Security. None for anything outside the four rows."""
    if finding.get("rule_id") == _COMPLEXITY_RULE_ID:
        return "complexity"
    category = finding.get("category")
    if category == "duplication":
        return "duplication"
    if category == "maintainability":
        return "maintainability"
    if category in repo_scan.SECURITY_GRADING_CATEGORIES:
        return "security"
    return None


# --- App Health --------------------------------------------------------------------------------


def route_security(auth_check: dict[str, Any] | None, *, enforced: bool, run_id: str) -> str:
    """Spec §5.2 / criterion 7, one rule: not_applicable when the run does not enforce sign-in
    (graph.auth_enforced, the predicate that runs the probe); not_measured unless the probe ran
    THIS run (its report carries this run_id, R50); violation on any violating route; error on any
    route that errored signed out (plan 2026-11-02 rev 4 D1: a 5xx, no answer or a redirect loop);
    protected when the probe passed with at least one protected route; otherwise not_measured."""
    if not enforced:
        return NOT_APPLICABLE
    check = auth_check or {}
    if not run_id or check.get("run_id") != run_id:
        return NOT_MEASURED
    verdicts = [v.get("verdict") for v in check.get("verdicts") or [] if isinstance(v, dict)]
    if "violation" in verdicts:
        return "violation"
    if "error" in verdicts:
        return "error"
    if check.get("passed") and "protected" in verdicts:
        return "protected"
    return NOT_MEASURED


def excused_failures(ac_execution: dict[str, Any], quarantined: Iterable[str]) -> set[str]:
    """The quarantined tests that failed IN THE LAST ATTEMPT -- the only ones the last-attempt total
    counts (a name that failed an earlier attempt and is absent from the last shrinks nothing).
    `last_attempt_failing` is execution_summary's; an older record without it falls back to every
    failing test."""
    failing = ac_execution.get("last_attempt_failing", ac_execution.get("failing_tests")) or []
    return set(failing) & set(quarantined)


def pass_rate_pct(ac_execution: dict[str, Any] | None, quarantined: Iterable[str]) -> float | None:
    """The whole-suite pass rate of the last eval attempt with quarantined flaky tests removed: a
    quarantined test that failed leaves the denominator (it is a risk, not a failure); one that
    passed still counts as a pass. None when the suites were not evaluated."""
    execution = ac_execution or {}
    if execution.get("status") != "evaluated":
        return None
    rate = execution.get("overall_pass_rate") or {}
    passed, total = rate.get("passed"), rate.get("total")
    if not isinstance(passed, int) or not isinstance(total, int):
        return None
    denominator = total - len(excused_failures(execution, quarantined))
    return round(100.0 * passed / denominator, 1) if denominator > 0 else None


_DAST_RISKS = (("High", "High"), ("Medium", "Medium"), ("Low", "Low"), ("Informational", "Info"))


def dast_summary(zap: dict[str, Any]) -> str:
    """A complete ZAP scan's counts (criterion 13's detail, App Health's DAST row): its open alerts
    by risk, the alerts an admin filter moved, and what weakens the scan -- a development boot (its
    alerts are reported, never blocking: ZAP design §11) or no signed-in pass (no personas, §10).
    Pure."""
    alerts = [a for a in zap.get("alerts") or [] if isinstance(a, dict)]
    parts = [", ".join(f"{label} {sum(1 for a in alerts if a.get('risk') == risk)}" for risk, label in _DAST_RISKS)]
    if zap.get("filtered"):
        parts.append(f"{len(zap['filtered'])} filtered")
    if zap.get("boot") != "production":
        parts.append("development boot")
    if set(zap.get("passes") or ()) == {"anonymous"}:
        parts.append("anonymous only")
    return "; ".join(parts)


def _dast_row(zap: dict[str, Any] | None, applies: bool) -> Row:
    """Display-only (P5): criterion 13 judges the scan; this row only shows its counts."""
    if not applies:
        return _row("dast", "DAST", _NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE, scored=False)
    status = (zap or {}).get("status")
    if status == "complete":
        return _row("dast", "DAST", dast_summary(zap or {}), None, MEASURED, scored=False)
    return _row("dast", "DAST", f"scan {status}" if status else _NOT_MEASURED_TEXT, None, NOT_MEASURED, scored=False)


def dast_detail(zap: dict[str, Any] | None, ever_blocking: dict[str, str] | None) -> dict[str, Any] | None:
    """The DAST block's detail (spec DAST display, P5; plan 2026-11-02 rev 4 C) for EVERY scan this
    lap recorded -- a clean one too, so the report shows that ZAP ran: its status and the reason it is
    not complete, the boot, the passes that finished, what it covered (targets, seed_count, and from
    the site-tree export the URLs mapped per origin and the seeds never reached; None = not
    recorded), its open alerts and the alerts an admin/default filter moved, each as {risk, name,
    method, path, count}, and the found-but-fixed titles: an alert the fixer was sent (Medium, High,
    Low) that a scan this run raised and the final, complete scan no longer reports. A partial scan's
    alerts are listed (they are real) but nothing reads as fixed from it. None when no scan was
    recorded. The frontend only paints these rows. Pure; strings are already masked by zap_report."""
    if not zap:
        return None
    complete = zap.get("status") == "complete"
    final = set(zap_report.fixable_fingerprints(zap)) if complete else set()  # type: ignore[arg-type]
    # A rule still open anywhere is never "fixed" on another path (final review M4: an alert on a hashed
    # asset path moves whenever a lap changes code).
    open_rules = {fp.split(" ", 1)[0] for fp in final}
    return {
        "status": zap.get("status") or "failed", "reason": str(zap.get("reason") or ""), "boot": zap.get("boot"),
        "passes": list(zap.get("passes") or []), "targets": list(zap.get("targets") or []),
        # None (not 0) for a scan recorded before coverage was: the report says "not recorded".
        "seed_count": zap.get("seed_count"), "mapped": zap.get("mapped"), "unseen": zap.get("unseen"),
        "open": zap_report.alert_rows(zap.get("alerts") or []),
        "filtered": zap_report.alert_rows(zap.get("filtered") or []),
        "resolved": [title for fp, title in (ever_blocking or {}).items()
                     if fp not in final and fp.split(" ", 1)[0] not in open_rules] if complete else [],
    }


def _counts(verdicts: Iterable[Any]) -> dict[str, int]:
    """How many times each verdict occurs, keyed by its string form."""
    out: dict[str, int] = {}
    for verdict in verdicts:
        out[str(verdict)] = out.get(str(verdict), 0) + 1
    return out


def route_probe_detail(auth_check: dict[str, Any] | None, *, enforced: bool, run_id: str) -> dict[str, Any] | None:
    """Criterion 7's evidence for the Route access block (plan rev 4 C): every route the signed-out
    probe sent, with its method, URL, status and verdict, the final URL cut to origin + path (an IdP
    authorize URL carries state, nonce and PKCE values), the verdict counts, and the probe's notes
    (probed, dropped_over_cap, spa_shell, the anonymous allowlist). None unless the run enforces
    sign-in and the probe is THIS run's -- route_security's own rule. Pure."""
    check = auth_check or {}
    if not enforced or not run_id or check.get("run_id") != run_id:
        return None
    rows = []
    for v in check.get("verdicts") or []:
        if not isinstance(v, dict):
            continue
        final = urlsplit(str(v.get("final_url") or ""))
        rows.append({"route": v.get("route"), "method": v.get("method"), "url": v.get("url"), "status": v.get("status"),
                     "verdict": v.get("verdict"), "final": urlunsplit((final.scheme, final.netloc, final.path, "", ""))})
    return {"probed": int(check.get("probed") or len(rows)), "dropped_over_cap": int(check.get("dropped_over_cap") or 0),
            "spa_shell": bool(check.get("spa_shell")), "anonymous_routes": list(check.get("anonymous_routes") or []),
            "counts": _counts(r["verdict"] for r in rows), "rows": rows}


def prod_routes_detail(prod_routes: dict[str, Any] | None) -> dict[str, Any] | None:
    """The Production route check block's detail (plan rev 4 A, C): the check's status and reason,
    every (tier, route) it requested with its source, status, final URL and verdict
    (gates/prod_routes), the verdict counts, and how many probes were sent and how many fell over the
    cap. None when no check was recorded this lap. Pure; e2e already cut the finals and masked them."""
    if not isinstance(prod_routes, dict):
        return None
    rows = [r for r in prod_routes.get("rows") or [] if isinstance(r, dict)]
    return {"status": prod_routes.get("status") or "failed", "reason": str(prod_routes.get("reason") or ""),
            "probed": int(prod_routes.get("probed") or 0), "over_cap": int(prod_routes.get("over_cap") or 0),
            "unchecked_tiers": list(prod_routes.get("unchecked_tiers") or []),
            "counts": _counts(r.get("verdict") for r in rows), "rows": rows}


def ui_probe_detail(ui_probe: dict[str, Any] | None) -> dict[str, Any] | None:
    """The runtime UI probe block's detail: its status and reason, each viewport's verdict, the
    blocking and advisory counts, the failing screenshots, the routes it could not scan and how many
    fell over the cap. None when no probe was recorded this lap. Pure; e2e already masked it."""
    if not isinstance(ui_probe, dict):
        return None
    return {"status": ui_probe.get("status") or "not_measured", "reason": str(ui_probe.get("reason") or ""),
            "routes_checked": int(ui_probe.get("routes_checked") or 0), "over_cap": int(ui_probe.get("over_cap") or 0),
            "blocking": len(ui_probe.get("blocking") or []), "advisory": len(ui_probe.get("advisory") or []),
            "viewports": list(ui_probe.get("viewports") or []), "screenshots": list(ui_probe.get("screenshots") or []),
            "errors": list(ui_probe.get("errors") or []), "notices": list(ui_probe.get("notices") or [])}


def _route_security_row(route: str) -> Row:
    """App Health's Route security row from route_security()'s verdict."""
    if route == "protected":
        return _row("route_security", "Route security", "protected, 0 violations", 100, MEASURED)
    if route == "violation":
        return _row("route_security", "Route security", "a route answered signed out", 0, MEASURED)
    if route == "error":
        return _row("route_security", "Route security", "a route errored signed out", 0, MEASURED)  # D1
    if route == NOT_APPLICABLE:
        return _row("route_security", "Route security", _NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE)
    return _row("route_security", "Route security", _NOT_MEASURED_TEXT, None, NOT_MEASURED)


def _unstartable_app_health() -> Category:
    """App Health for an app tech-stack marked not startable: every row not_applicable, no score."""
    rows = [
        _row(key, label, _NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE)
        for key, label in (
            ("coverage", "Test coverage"), ("pass_rate", "Test pass rate"),
            ("route_security", "Route security"), ("accessibility", "Accessibility"),
        )
    ]
    rows.append(_dast_row(None, False))
    rows.append(_row("performance", "Performance", _NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE, scored=False))
    return _category("app_health", "App Health", rows, {}, "", context=())


def _coverage_row(coverage: dict[str, Any] | None) -> Row:
    """Test coverage: 0.75 x line + 0.25 x branch, measured only when both are numbers (as criterion 3)."""
    line = (coverage or {}).get("line")
    branch = (coverage or {}).get("branch")
    if isinstance(line, (int, float)) and isinstance(branch, (int, float)):
        return _row("coverage", "Test coverage", f"line {line:.1f}%, branch {branch:.1f}%",
                    _clamped(0.75 * line + 0.25 * branch), MEASURED)
    return _row("coverage", "Test coverage", _NOT_MEASURED_TEXT, None, NOT_MEASURED)


def _pass_rate_row(pct: Any, quarantined: int) -> Row:
    """Test pass rate, noting quarantined flaky tests left out of it."""
    if isinstance(pct, (int, float)):
        value = f"{pct:.1f}% of tests passed" + (f", {quarantined} quarantined flaky test(s) excluded" if quarantined else "")
        return _row("pass_rate", "Test pass rate", value, _clamped(pct), MEASURED)
    return _row("pass_rate", "Test pass rate", _NOT_MEASURED_TEXT, None, NOT_MEASURED)


def _accessibility_row(ui_app: bool, a11y: Any) -> Row:
    """Accessibility: Lighthouse's worst route; not_applicable for an app with no UI."""
    if not ui_app:
        return _row("accessibility", "Accessibility", _NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE)
    if isinstance(a11y, (int, float)):
        return _row("accessibility", "Accessibility", f"Lighthouse {a11y:g}, worst route", _clamped(a11y), MEASURED)
    return _row("accessibility", "Accessibility", _NOT_MEASURED_TEXT, None, NOT_MEASURED)


def _performance_row(ui_app: bool, perf: Any, perf_boot: Any) -> Row:
    """Performance (unscored context): Lighthouse's worst route and which boot it scored."""
    if not ui_app:
        return _row("performance", "Performance", _NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE, scored=False)
    if isinstance(perf, (int, float)):
        # Which boot Lighthouse scored (e2e's lighthouse["boot"]); a score without one predates the
        # production boot, so it was the development boot.
        boot = "production boot" if perf_boot == "production" else "development boot"
        return _row("performance", "Performance", f"Lighthouse {perf:g}, worst route, {boot} (not scored)",
                    _clamped(perf), MEASURED, scored=False)
    return _row("performance", "Performance", _NOT_MEASURED_TEXT, None, NOT_MEASURED, scored=False)


def app_health_category(inputs: dict[str, Any]) -> Category | None:
    """Test coverage, Test pass rate, Route security, Accessibility, then DAST and Performance
    (both unscored context: P5, D4). `inputs`: coverage {line, branch} | None, pass_rate_pct,
    route_security (route_security() above), a11y, perf, perf_boot ("production" | "development": the
    boot Lighthouse scored), dast (this lap's e2e["zap"] or None), dast_applies (a server tier was
    booted to scan), ui_app, startable, quarantined_flaky.
    The whole category is not_applicable when tech-stack marked the app not startable."""
    if not inputs.get("startable", True):
        return _unstartable_app_health()
    ui_app = bool(inputs.get("ui_app"))
    rows: list[Row] = [
        _coverage_row(inputs.get("coverage")),
        _pass_rate_row(inputs.get("pass_rate_pct"), int(inputs.get("quarantined_flaky") or 0)),
        _route_security_row(inputs.get("route_security") or NOT_MEASURED),
        _accessibility_row(ui_app, inputs.get("a11y")),
        _dast_row(inputs.get("dast"), bool(inputs.get("dast_applies"))),
        _performance_row(ui_app, inputs.get("perf"), inputs.get("perf_boot")),
    ]

    weights = {
        "coverage": config.AIDW_APP_HEALTH_COVERAGE_WEIGHT,
        "pass_rate": config.AIDW_APP_HEALTH_PASS_RATE_WEIGHT,
        "route_security": config.AIDW_APP_HEALTH_ROUTE_SECURITY_WEIGHT,
        "accessibility": config.AIDW_APP_HEALTH_A11Y_WEIGHT,
    }
    measured = sum(1 for r in rows if r["scored"] and r["status"] == MEASURED)
    category = _category("app_health", "App Health", rows, weights, f"Weighted mean of {measured} rows")
    detail = dast_detail(inputs.get("dast"), inputs.get("dast_ever_blocking"))
    if detail is not None:
        category["dast"] = detail
    # The evidence blocks (plan rev 4 C), already shaped by route_probe_detail, prod_routes_detail and
    # ui_probe_detail in exit_criteria's app_health_inputs; absent keys stay absent.
    for key in ("route_probe", "prod_routes", "ui_probe"):
        if inputs.get(key) is not None:
            category[key] = inputs[key]
    return category


# --- Framework Effectiveness -------------------------------------------------------------------


def requested_criteria(specification: dict[str, Any] | None) -> list[str]:
    """This run's own live criteria, from the APPROVED specification in checkpointed state
    (stages.specification.approved_content -- never the ledger file): every acceptance criterion
    except deferred ones and those of a deferred story. Sorted, deduplicated."""
    ids: set[str] = set()
    for story in (specification or {}).get("user_stories") or []:
        if story.get("deferred"):
            continue
        for ac in story.get("acceptance_criteria") or []:
            if ac.get("id") and not ac.get("deferred"):
                ids.add(str(ac["id"]))
    return sorted(ids)


def delivery(own_ac_ids: list[str], per_ac: dict[str, dict]) -> tuple[int, int]:
    """(# own criteria whose per_ac status is "pass" in this lap's measurement, # own criteria).
    Never reads resolved_at/coded_run_id/tested_run_id: those lag the gate by construction."""
    delivered = sum(1 for ac_id in own_ac_ids if ((per_ac or {}).get(ac_id) or {}).get("status") == "pass")
    return delivered, len(own_ac_ids)


def _duration(seconds: int | float) -> str:
    """A duration in seconds as 'Hh MMm'."""
    total = int(seconds)
    return f"{total // 3600}h {total % 3600 // 60:02d}m"


def framework_category(inputs: dict[str, Any]) -> Category:
    """Delivery and First-pass rate (scored, AIDW_FRAMEWORK_*_WEIGHT); cost, wall time and estimated
    hours saved as unscored context. `inputs`: delivered (None with a total = the suites were not
    evaluated -> not measured), total (None/0 = no criteria -> n/a), first_pass, stages (None/0 ->
    n/a), cost_usd, wall_seconds, hours_saved."""
    rows: list[Row] = []
    delivered, total = inputs.get("delivered"), inputs.get("total")
    if total and delivered is None:
        rows.append(_row("delivery", "Delivery", _NOT_MEASURED_TEXT, None, NOT_MEASURED))
    elif total:
        rows.append(_row("delivery", "Delivery", f"{delivered} of {total} requested criteria",
                         _clamped(100.0 * delivered / total), MEASURED))
    else:
        rows.append(_row("delivery", "Delivery", "no criteria requested", None, NOT_APPLICABLE))
    first_pass, stages = inputs.get("first_pass"), inputs.get("stages")
    if stages:
        rows.append(_row("first_pass", "First-pass rate", f"{first_pass} of {stages} verified stages",
                         _clamped(100.0 * (first_pass or 0) / stages), MEASURED))
    else:
        rows.append(_row("first_pass", "First-pass rate", "no verified stage drafted", None, NOT_APPLICABLE))
    cost, wall, hours = inputs.get("cost_usd"), inputs.get("wall_seconds"), inputs.get("hours_saved")
    context = [
        {"label": "Cost", "value": f"${cost:.2f}" if isinstance(cost, (int, float)) else "unknown"},
        {"label": "Wall time", "value": _duration(wall) if isinstance(wall, (int, float)) else "unknown"},
        {"label": "Estimated hours saved", "value": f"{hours:.1f}" if isinstance(hours, (int, float)) else "unknown"},
    ]
    weights = {"delivery": config.AIDW_FRAMEWORK_DELIVERY_WEIGHT, "first_pass": config.AIDW_FRAMEWORK_FIRST_PASS_WEIGHT}
    return _category("framework", "Framework Effectiveness", rows, weights,
                     "Delivery and first-pass rate, weighted", context=context)


# --- self-check --------------------------------------------------------------------------------


def _demo() -> None:
    """Offline self-check of the report categories: `cd agent && uv run python -m src.report_scores`."""
    _a: Any
    blz_app_inputs: Any
    blz_auth: Any
    broken: Any
    dast_of: Any
    low: Any
    nx_code: Any
    patch: Any
    row: Any
    scan: Any
    blz_metrics: Any
    blz_tools: Any
    by_sev: Any
    def _s01_golden_fixture_blazor_run_e3() -> None:
        """Self-check part 1: the golden blazor run's numbers reproduce exactly, Code Health and App Health rows
        derive as documented, and DAST rows read the scan."""
        nonlocal _a, blz_app_inputs, blz_auth, blz_metrics, blz_tools, broken, by_sev, dast_of, low, nx_code, patch, row, scan
        from unittest.mock import patch

        # Golden fixture: blazor run e3a7dd24 (scratchpad blz-metrics.json), the numbers T4's
        # code-health scan reproduces for that commit: 0 findings, every security tool ok (bandit
        # n/a), 2.19 kloc, mean CCN 1.34 / max 11, 0.0% duplication, interrogate n/a.
        blz_tools = [{"name": n, "status": "ok"} for n in ("semgrep", "trivy", "gitleaks", "osv-scanner", "checkov",
                                                         "eslint-security", "lizard", "jscpd", "scc", "syft")]
        blz_tools += [{"name": "bandit", "status": "not_applicable"}, {"name": "interrogate", "status": "not_applicable"}]
        blz_metrics = {
            "complexity": {"mean_ccn": 1.34, "max_ccn": 11},
            "duplication": {"percent": 0.0},
            "size": {"languages": [{"name": "C#", "code": 2190}]},
        }
        by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        blz_health = repo_scan.health_score(
            security_by_severity=by_sev, security_measured=True, maintainability_count=0,
            metrics=blz_metrics, kloc=2.19, coverage_fraction=1.0,
        )
        blz_code = code_health_category(blz_health, blz_metrics, [], 0, tools=blz_tools)
        assert (blz_code["score"], blz_code["status"]) == (100, MEASURED), blz_code
        assert [(r["key"], r["label"], r["scored"]) for r in blz_code["rows"]] == list(CATEGORY_ROWS["code_health"])
        assert all(r["score"] == 100 for r in blz_code["rows"]), blz_code["rows"]

        # Golden fixture: nextjs run 922d30c1 (nx-exit.md): one low eslint finding (0.5 risk units,
        # 2.17 kloc -> Security 98.0), mean CCN 1.24 / max 10, 0.0% duplication, 0 maintainability.
        # (0.40*98 + 0.06*100 + 0.04*100 + 0.04*100) / 0.54 = 98.52 -> 99.
        nx_health = repo_scan.health_score(
            security_by_severity={**by_sev, "low": 1}, security_measured=True, maintainability_count=0,
            metrics={"complexity": {"mean_ccn": 1.24, "max_ccn": 10}, "duplication": {"percent": 0.0}},
            kloc=2.17, coverage_fraction=1.0,
        )
        nx_code = code_health_category(nx_health, {"complexity": {"mean_ccn": 1.24, "max_ccn": 10}, "duplication": {"percent": 0.0}},
                                       ["[low] sonarjs/no-nested-conditional @ apps/web/src/components/Header.tsx:7"], 1, tools=blz_tools)
        assert nx_code["rows"][0]["score"] == 98 and nx_code["score"] == 99, nx_code
        assert nx_code["issues"] == {"items": ["[low] sonarjs/no-nested-conditional @ apps/web/src/components/Header.tsx:7"], "more": 0}

    def _s01b_multiplier_and_not_measured() -> None:
        """Self-check part 1b: the coverage multiplier, not measured vs n/a, failed feeding tools never raising
        the score, and scc never feeding Security."""
        nonlocal _a, blz_app_inputs, blz_auth, blz_metrics, blz_tools, broken, by_sev, dast_of, low, nx_code, patch, row, scan

        # Multiplier applies to the whole score; Security shows the raw density score. 6 of 7
        # security tools ok -> sqrt(6/7) = 0.9258 -> 100 * 0.9258 = 92.58 -> 93.
        partial = repo_scan.health_score(
            security_by_severity=by_sev, security_measured=True, maintainability_count=0,
            metrics=blz_metrics, kloc=2.19, coverage_fraction=6 / 7,
        )
        partial_code = code_health_category(partial, blz_metrics, [], 0, tools=blz_tools)
        assert partial_code["rows"][0]["score"] == 100 and partial_code["score"] == 93, partial_code

        # Not measured vs n/a: lizard failed -> Complexity not_measured -> the category is not
        # measured; lizard ran clean on a tree with no functions -> n/a, weight redistributed.
        no_cx = {"duplication": {"percent": 0.0}}
        no_cx_health = repo_scan.health_score(
            security_by_severity=by_sev, security_measured=True, maintainability_count=0, metrics=no_cx,
            kloc=2.19, coverage_fraction=1.0,
        )
        failed = [t if t["name"] != "lizard" else {"name": "lizard", "status": "failed"} for t in blz_tools]
        assert code_health_category(no_cx_health, no_cx, [], 0, tools=failed)["status"] == NOT_MEASURED
        assert code_health_category(no_cx_health, no_cx, [], 0)["status"] == NOT_MEASURED, "no tool list is fail-closed"
        clean_empty = code_health_category(no_cx_health, no_cx, [], 0, tools=blz_tools)
        assert clean_empty["status"] == MEASURED and clean_empty["rows"][1]["status"] == NOT_APPLICABLE
        # Security: < 50% of security tools completed -> not measured; no security tool applied -> n/a.
        low = repo_scan.health_score(security_by_severity=by_sev, security_measured=True, maintainability_count=0,
                                     metrics=blz_metrics, kloc=2.19, coverage_fraction=0.4)
        assert code_health_category(low, blz_metrics, [], 0, tools=blz_tools)["rows"][0]["status"] == NOT_MEASURED
        none_applied = repo_scan.health_score(security_by_severity=by_sev, security_measured=False, maintainability_count=0,
                                              metrics=blz_metrics, kloc=2.19, coverage_fraction=1.0)
        assert code_health_category(none_applied, blz_metrics, [], 0, tools=blz_tools)["rows"][0]["status"] == NOT_APPLICABLE
        # A failed feeding tool never raises the score, even when health_score still computes a number: the
        # same tree (2 maintainability findings, 20% docstring coverage) with interrogate ok scores 97, and
        # with interrogate failed (no docstring %, so health_score's blend drops it) is not measured, never
        # 100. nosem (the other Maintainability feeder) likewise.
        py_tools = [t if t["name"] != "interrogate" else {"name": "interrogate", "status": "ok"} for t in blz_tools]
        py_tools.append({"name": "nosem", "status": "ok"})
        documented = {**blz_metrics, "documentation": {"python_docstring_coverage_percent": 20.0}}

        def py_code(
            metrics: dict[str, Any], tools: list[dict[str, Any]], kloc: float | None = 2.19, sev: dict[str, int] = by_sev,
        ) -> Category:
            """The Code Health category for a Python repo with these metrics and tools (two maintainability findings)."""
            health = repo_scan.health_score(security_by_severity=sev, security_measured=True, maintainability_count=2,
                                            metrics=metrics, kloc=kloc, coverage_fraction=1.0)
            return code_health_category(health, metrics, [], 0, tools=tools)

        assert (py_code(documented, py_tools)["score"], py_code(documented, py_tools)["status"]) == (97, MEASURED)
        for broken, row in (("interrogate", 3), ("nosem", 3)):
            tools = [t if t["name"] != broken else {"name": broken, "status": "failed"} for t in py_tools]
            lost = py_code(blz_metrics if broken == "interrogate" else documented, tools)
            assert (lost["score"], lost["status"]) == (None, NOT_MEASURED), (broken, lost)
            assert lost["rows"][row]["status"] == NOT_MEASURED and lost["rows"][row]["value"] == _NOT_MEASURED_TEXT, lost["rows"][row]
        # scc is no Security feeder: its kloc only relieves a large app, and a missing kloc density-scores
        # exactly like the smallest one (repo_scan._density_score floors kloc), so a failed scc can only
        # lower Security, never raise it -- the row stays measured, at the small-app score.
        risky = {**by_sev, "high": 2, "medium": 3}
        no_scc_tools = [t if t["name"] != "scc" else {"name": "scc", "status": "failed"} for t in py_tools]
        no_scc = py_code(documented, no_scc_tools, kloc=None, sev=risky)
        small = py_code(documented, py_tools, sev=risky)
        assert (no_scc["score"], no_scc["status"], no_scc["rows"][0]["score"], no_scc["rows"][0]["status"]) == (
            small["score"], MEASURED, small["rows"][0]["score"], MEASURED), (no_scc, small)
        large = py_code(documented, py_tools, kloc=40.0, sev=risky)
        assert large["rows"][0]["score"] > no_scc["rows"][0]["score"], "only a measured large app gets size relief"

    def _s01c_app_health_and_dast() -> None:
        """Self-check part 1c: the golden blazor App Health rows, the performance basis, and DAST as display only."""
        nonlocal _a, blz_app_inputs, blz_auth, blz_metrics, blz_tools, broken, by_sev, dast_of, low, nx_code, patch, row, scan

        # App Health, blazor: coverage 100/100, pass rate 102/102, auth probe protected (3 protected,
        # 0 violations, stamped this run), a11y 100, perf 44 (context only), DAST pending.
        blz_auth = {"run_id": "e3a7dd24", "passed": True, "verdicts": [
            {"verdict": "not_applicable"}, {"verdict": "protected"}, {"verdict": "inconclusive"},
            {"verdict": "protected"}, {"verdict": "protected"},
        ]}
        blz_exec = {"status": "evaluated", "overall_pass_rate": {"passed": 102, "total": 102, "pct": 100.0}, "failing_tests": []}
        assert route_security(blz_auth, enforced=True, run_id="e3a7dd24") == "protected"
        blz_app_inputs = {
            "coverage": {"line": 100.0, "branch": 100.0}, "pass_rate_pct": pass_rate_pct(blz_exec, ()),
            "route_security": route_security(blz_auth, enforced=True, run_id="e3a7dd24"),
            "a11y": 100, "perf": 44, "ui_app": True, "startable": True, "quarantined_flaky": 0,
        }
        blz_app = app_health_category(blz_app_inputs)
        assert (blz_app["score"], blz_app["status"]) == (100, MEASURED), blz_app
        assert [(r["key"], r["label"], r["scored"]) for r in blz_app["rows"]] == list(CATEGORY_ROWS["app_health"])
        perf_row = blz_app["rows"][-1]
        assert perf_row["scored"] is False and perf_row["score"] == 44, perf_row
        # The basis names the boot Lighthouse scored, never "dev server"; none recorded = the development boot.
        assert perf_row["value"] == "Lighthouse 44, worst route, development boot (not scored)", perf_row
        prod_row = app_health_category({**blz_app_inputs, "perf_boot": "production"})["rows"][-1]
        assert prod_row["value"] == "Lighthouse 44, worst route, production boot (not scored)", prod_row
        assert app_health_category({**blz_app_inputs, "perf_boot": "development"})["rows"][-1]["value"] == perf_row["value"]
        # DAST is display-only (P5): its counts render, and no scan -- alerting, cut off or missing --
        # moves the App Health score. Criterion 13 judges the scan.
        def _a(rule: str, name: str, risk: str, path: str) -> dict[str, Any]:
            """A canned ZAP alert of `risk` on `path`."""
            return {"rule_id": rule, "name": name, "risk": risk, "confidence": "High", "cwe": None, "solution": "",
                    "instances": [{"method": "GET", "url": f"http://127.0.0.1:3000{path}", "path": path,
                                   "param": "", "attack": "", "evidence": ""}]}

        scan = {"status": "complete", "boot": "production", "passes": ["anonymous", "signed_in"],
                "filtered": [_a("10020", "Missing Anti-clickjacking Header", "Medium", "/api/x")],
                "alerts": [_a("40012", "XSS", "High", "/s"), _a("10038", "CSP Not Set", "Medium", "/a"),
                           _a("10055", "CSP style-src", "Medium", "/b"), _a("10036", "Version", "Informational", "/c")]}

        def dast_of(**kw: Any) -> Row:
            """The DAST row of App Health for the golden inputs with `kw` overriding them."""
            return next(r for r in app_health_category({**blz_app_inputs, **kw})["rows"] if r["key"] == "dast")

        shown = dast_of(dast=scan, dast_applies=True)
        assert (shown["value"], shown["status"], shown["scored"]) == ("High 1, Medium 2, Low 0, Info 1; 1 filtered", MEASURED, False), shown
        for zap in (scan, {**scan, "status": "incomplete"}, None):
            assert app_health_category({**blz_app_inputs, "dast": zap, "dast_applies": True})["score"] == 100, zap
        assert dast_of(dast={**scan, "status": "failed"}, dast_applies=True)["value"] == "scan failed"
    _s01_golden_fixture_blazor_run_e3()
    _s01b_multiplier_and_not_measured()
    _s01c_app_health_and_dast()
    def _s02_dast_detail_p5_display_the_s() -> None:
        """Self-check part 2: the DAST summary and detail block -- open and filtered alerts, highest risk first."""
        nonlocal low
        assert dast_of(dast=None, dast_applies=True)["status"] == NOT_MEASURED and dast_of(dast=scan)["status"] == NOT_APPLICABLE
        assert dast_summary({**scan, "boot": "development", "passes": ["anonymous"], "filtered": []}) == (
            "High 1, Medium 2, Low 0, Info 1; development boot; anonymous only")

        # DAST detail (P5 display): the scan's open + filtered alerts, highest risk first, and the
        # found-but-fixed titles (a complete final scan only). Attached for every recorded scan.
        def detail_of(**kw: Any) -> dict[str, Any] | None:
            """The DAST detail block of App Health for the golden inputs with DAST applying and `kw` overriding."""
            return app_health_category({**blz_app_inputs, "dast_applies": True, **kw}).get("dast")

        det = detail_of(dast=scan)
        assert det and len(det["open"]) == 4 and det["open"][0]["risk"] == "High", det
        assert det["open"][0] == {"risk": "High", "name": "XSS", "method": "GET", "path": "/s", "count": 1}, det["open"][0]
        assert len(det["filtered"]) == 1 and det["filtered"][0]["name"].startswith("Missing"), det["filtered"]
        assert det["resolved"] == [], det  # nothing was ever blocking recorded
        # found-but-fixed: an earlier scan's blocking fp that the final scan no longer reports is "fixed";
        # a fp the final scan still blocks on is excluded.
        ever = {"99 GET /gone": "Old alert GET /gone", **zap_report.blocking_fingerprints(scan)}  # type: ignore[arg-type]
        assert detail_of(dast=scan, dast_ever_blocking=ever)["resolved"] == ["Old alert GET /gone"], ever
        clean = {**scan, "alerts": [_a("10036", "Version", "Informational", "/c")], "filtered": []}
        assert set(detail_of(dast=clean, dast_ever_blocking=ever)["resolved"]) == set(ever.values()), "a clean final scan fixed them all"
        assert detail_of(dast=None) is None
        assert "dast" not in app_health_category({**blz_app_inputs, "dast": None, "dast_applies": True}), "no detail -> no key"
        # Plan 2026-11-02 rev 4 C: EVERY recorded scan has a detail -- a clean one (so the report shows
        # that ZAP ran), a partial one (its alerts are real; nothing reads as fixed from it), a failed one
        # (its reason) -- carrying what it covered.
        covered = {"targets": [{"origin": "http://127.0.0.1:3000", "tier": "ui"}], "seed_count": 4,
                   "mapped": {"http://127.0.0.1:3000": 9}, "unseen": ["http://127.0.0.1:3000/gone"]}
        tidy = detail_of(dast={**scan, "alerts": [], "filtered": [], **covered})
        assert tidy and tidy["open"] == [] and tidy["filtered"] == [] and tidy["status"] == "complete", tidy
        assert (tidy["boot"], tidy["passes"], tidy["reason"]) == ("production", ["anonymous", "signed_in"], ""), tidy
        assert {k: tidy[k] for k in covered} == covered, tidy
        part = detail_of(dast={**scan, "status": "incomplete", "reason": "the signed-in pass did not finish"},
                         dast_ever_blocking={"99 GET /gone": "Old alert GET /gone"})
        assert part["status"] == "incomplete" and len(part["open"]) == 4 and part["resolved"] == [], part
        assert part["reason"] == "the signed-in pass did not finish" and part["mapped"] is None, part
        assert part["seed_count"] is None, "a scan recorded before coverage was: not recorded, never 0 seeds"
        gone = detail_of(dast={**scan, "status": "failed", "reason": "ZAP wrote no report (exit 1)", "alerts": [], "filtered": []})
        assert gone["status"] == "failed" and gone["reason"].startswith("ZAP wrote no report"), gone
        # Plan rev 4 D3: Lows are fixed too -- a Low still open is never "fixed"; one the final scan dropped is.
        low = _a("10021", "X-Content-Type-Options Missing", "Low", "/l")
        with_low = {**scan, "alerts": [*scan["alerts"], low]}
        ever_low = zap_report.fixable_fingerprints(with_low)  # type: ignore[arg-type]
        assert detail_of(dast=with_low, dast_ever_blocking=ever_low)["resolved"] == [], "a Low still open is not fixed"
        assert detail_of(dast=scan, dast_ever_blocking=ever_low)["resolved"] == ["X-Content-Type-Options Missing GET /l"]
        # Final review M4: an alert on a hashed asset path moves when a lap changes code -- never "fixed"
        # while the same rule is still open on another path.
        moved = {**scan, "alerts": [*scan["alerts"], _a("10021", "X-Content-Type-Options Missing", "Low", "/_next/b.js")]}
        ever_hash = zap_report.fixable_fingerprints({**scan, "alerts": [_a("10021", "X-Content-Type-Options Missing", "Low", "/_next/a.js")]})  # type: ignore[arg-type]
        assert detail_of(dast=moved, dast_ever_blocking=ever_hash)["resolved"] == [], "same rule still open elsewhere"

    def _s02b_probe_details() -> None:
        """Self-check part 2b: the route probe, production route and UI probe detail blocks."""
        nonlocal _a, blz_app_inputs, blz_auth, blz_metrics, blz_tools, broken, by_sev, dast_of, low, nx_code, patch, row, scan

        # The route probe's detail (criterion 7's evidence): every probed route with its answer, the final
        # URL cut to origin + path (an IdP authorize URL carries state, nonce and PKCE values), counted by
        # verdict; only for a probe of THIS run on an enforce run (route_security's own rule).
        probe = {**blz_auth, "probed": 3, "dropped_over_cap": 1, "spa_shell": False, "anonymous_routes": ["/health"],
                 "verdicts": [
                     {"route": "/notes", "url": "http://localhost:3000/notes", "method": "GET", "status": 200,
                      "final_url": "https://localhost:9400/t/authorize?state=s3cr3t&nonce=n", "allowlisted": False,
                      "verdict": "protected", "origin": "ui"},
                     {"route": "POST /api/notes", "url": "http://localhost:5000/api/notes", "method": "POST", "status": 500,
                      "final_url": "http://localhost:5000/api/notes", "allowlisted": False, "verdict": "error", "origin": "api"},
                     {"route": "/health", "url": "http://localhost:3000/health", "method": "GET", "status": 200,
                      "final_url": "http://localhost:3000/health", "allowlisted": True, "verdict": "anonymous_ok", "origin": "ui"}]}
        rp = route_probe_detail(probe, enforced=True, run_id="e3a7dd24")
        assert rp["counts"] == {"protected": 1, "error": 1, "anonymous_ok": 1}, rp["counts"]
        assert (rp["probed"], rp["dropped_over_cap"], rp["spa_shell"], rp["anonymous_routes"]) == (3, 1, False, ["/health"]), rp
        assert rp["rows"][0] == {"route": "/notes", "method": "GET", "url": "http://localhost:3000/notes", "status": 200,
                                 "verdict": "protected", "final": "https://localhost:9400/t/authorize"}, rp["rows"][0]
        assert "s3cr3t" not in repr(rp), "the final URL's query never reaches the report"
        assert route_probe_detail(probe, enforced=False, run_id="e3a7dd24") is None
        assert route_probe_detail({**probe, "run_id": "older000"}, enforced=True, run_id="e3a7dd24") is None, "R50"
        assert route_probe_detail(None, enforced=True, run_id="e3a7dd24") is None
        # The production route check's detail: its rows as recorded, counted by verdict, with its status.
        checked = {"status": "complete", "boot": "production", "probed": 2, "over_cap": 0, "passed": False, "reason": "",
                   "rows": [{"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/", "source": "launch", "status": 200,
                             "final": "http://127.0.0.1:3100/", "verdict": "ok"},
                            {"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/boom", "source": "spec", "status": 500,
                             "final": "http://127.0.0.1:3100/boom", "verdict": "error"}]}
        pr = prod_routes_detail(checked)
        assert (pr["status"], pr["probed"], pr["over_cap"], pr["counts"]) == ("complete", 2, 0, {"ok": 1, "error": 1}), pr
        assert pr["rows"] == checked["rows"] and prod_routes_detail(None) is None
        attached = app_health_category({**blz_app_inputs, "route_probe": rp, "prod_routes": pr})
        assert attached["route_probe"] is rp and attached["prod_routes"] is pr
        assert "route_probe" not in app_health_category(blz_app_inputs) and "prod_routes" not in app_health_category(blz_app_inputs)
        probed = ui_probe_detail({"status": "failed", "routes_checked": 2, "over_cap": 4, "blocking": [{"check": "overflow"}], "advisory": [{}, {}],
                                  "viewports": [{"viewport": "320x640", "status": "failed"}], "screenshots": [{"path": "a.png"}], "errors": ["x"]})
        assert (probed["blocking"], probed["advisory"], probed["routes_checked"], probed["over_cap"]) == (1, 2, 2, 4) and ui_probe_detail(None) is None, probed
        assert app_health_category({**blz_app_inputs, "ui_probe": probed})["ui_probe"] is probed
        assert "ui_probe" not in app_health_category(blz_app_inputs)
    def _s02c_weights_and_route_security() -> None:
        """Self-check part 2c: App Health's weighted rows and coverage blend, and the route-security mapping."""
        nonlocal _a, blz_app_inputs, blz_auth, blz_metrics, blz_tools, broken, by_sev, dast_of, low, nx_code, patch, row, scan

        # Weighted check off 100: coverage 80/80 -> 80; (.30*80 + .30*100 + .15*100 + .15*100) / .90 = 93.33 -> 93.
        assert app_health_category({**blz_app_inputs, "coverage": {"line": 80.0, "branch": 80.0}})["score"] == 93
        # Coverage blend is 0.75 line + 0.25 branch: 96/80 -> 92.
        assert app_health_category({**blz_app_inputs, "coverage": {"line": 96.0, "branch": 80.0}})["rows"][0]["score"] == 92
        # Line without branch is not measured (criterion 3's rule), never a line-only score: 96/70 gives
        # 97, and dropping the branch rate must not raise it to 99.
        assert app_health_category({**blz_app_inputs, "coverage": {"line": 96.0, "branch": 70.0}})["score"] == 97
        no_branch = app_health_category({**blz_app_inputs, "coverage": {"line": 96.0, "branch": None}})
        assert (no_branch["score"], no_branch["rows"][0]["status"]) == (None, NOT_MEASURED), no_branch
        # A violation scores the row 0: (.30*100 + .30*100 + .15*0 + .15*100) / .90 = 83.33 -> 83.
        assert app_health_category({**blz_app_inputs, "route_security": "violation"})["score"] == 83

        # Route security mapping.
        assert route_security(blz_auth, enforced=False, run_id="e3a7dd24") == NOT_APPLICABLE
        assert route_security({**blz_auth, "run_id": "older000"}, enforced=True, run_id="e3a7dd24") == NOT_MEASURED, "R50"
        assert route_security({k: v for k, v in blz_auth.items() if k != "run_id"}, enforced=True, run_id="e3a7dd24") == NOT_MEASURED
        assert route_security({**blz_auth, "verdicts": [{"verdict": "protected"}, {"verdict": "violation"}]},
                              enforced=True, run_id="e3a7dd24") == "violation"
        assert route_security({**blz_auth, "verdicts": [{"verdict": "inconclusive"}]}, enforced=True, run_id="e3a7dd24") == NOT_MEASURED
        # D1: a route that errored signed out is its own verdict (a violation still names first), scored 0.
        assert route_security({**blz_auth, "verdicts": [{"verdict": "protected"}, {"verdict": "error"}]},
                              enforced=True, run_id="e3a7dd24") == "error"
        assert route_security({**blz_auth, "verdicts": [{"verdict": "error"}, {"verdict": "violation"}]},
                              enforced=True, run_id="e3a7dd24") == "violation"
        errored = next(r for r in app_health_category({**blz_app_inputs, "route_security": "error"})["rows"] if r["key"] == "route_security")
        assert (errored["value"], errored["score"], errored["status"]) == ("a route errored signed out", 0, MEASURED), errored
        assert route_security(None, enforced=True, run_id="e3a7dd24") == NOT_MEASURED
    _s02_dast_detail_p5_display_the_s()
    _s02b_probe_details()
    _s02c_weights_and_route_security()
    def _s03_breaking_any_single_measurem() -> None:
        """Self-check part 3: breaking any single required measurement turns its category not measured, never a
        higher score."""
        nonlocal broken, row

        # Breaking any single measurement never raises a gated score: each required App Health input
        # broken alone turns the category not_measured (None), never a higher number.
        for broken in ({"coverage": None}, {"pass_rate_pct": None}, {"route_security": NOT_MEASURED}, {"a11y": None}):
            result = app_health_category({**blz_app_inputs, **broken, "coverage": broken.get("coverage", {"line": 80.0, "branch": 80.0})})
            assert result["score"] is None and result["status"] == NOT_MEASURED, (broken, result)
        for key in ("security", "complexity", "duplication", "maintainability"):
            rows = [dict(r) for r in nx_code["rows"]]
            for row in rows:
                if row["key"] == key:
                    row.update(score=None, status=NOT_MEASURED)
            assert score_category(rows, {"security": 0.4, "complexity": 0.06, "duplication": 0.04, "maintainability": 0.04}) == (None, NOT_MEASURED)
        # A broken perf measurement changes nothing (perf is context, D4).
        assert app_health_category({**blz_app_inputs, "perf": None})["score"] == 100
        # n/a cases: non-UI (no a11y/perf) and enforcement off redistribute; not startable is n/a.
        api_only = app_health_category({**blz_app_inputs, "ui_app": False, "a11y": None, "perf": None, "route_security": NOT_APPLICABLE})
        assert api_only["score"] == 100 and api_only["rows"][3]["status"] == NOT_APPLICABLE
        not_startable = app_health_category({**blz_app_inputs, "startable": False})
        assert (not_startable["score"], not_startable["status"]) == (None, NOT_APPLICABLE)

    def _s03b_pass_rate_and_framework() -> None:
        """Self-check part 3b: quarantined flaky tests, Framework Effectiveness, and requested_criteria."""
        nonlocal _a, blz_app_inputs, blz_auth, blz_metrics, blz_tools, broken, by_sev, dast_of, low, nx_code, patch, row, scan

        # Quarantined flaky tests leave the denominator: 9 passed of 10, the 1 failure quarantined -> 100.0.
        flaky_exec = {"status": "evaluated", "overall_pass_rate": {"passed": 9, "total": 10, "pct": 90.0}, "failing_tests": ["t_flaky"]}
        assert pass_rate_pct(flaky_exec, ["t_flaky"]) == 100.0 and pass_rate_pct(flaky_exec, []) == 90.0
        assert pass_rate_pct({"status": "not_evaluated"}, []) is None and pass_rate_pct(None, []) is None
        # A quarantined test that failed an EARLIER attempt but is missing from the last is not in the total:
        # it must not shrink the denominator (9 of 10 stays 90.0, never 9 of 9).
        gone_exec = {**flaky_exec, "last_attempt_failing": []}
        assert pass_rate_pct(gone_exec, ["t_flaky"]) == 90.0 and excused_failures(gone_exec, ["t_flaky"]) == set()
        assert pass_rate_pct({**flaky_exec, "last_attempt_failing": ["t_flaky"]}, ["t_flaky"]) == 100.0

        # Framework, blazor: Delivery 26/26 at gate time (never resolved_at, which read 0/26 in the
        # same fixture); first-pass from run events, documented sample 4 of 6 verified stages.
        blz_ids = [f"US-000{s}.{n}" for s, count in ((1, 4), (2, 5), (3, 7), (4, 5), (5, 5)) for n in range(1, count + 1)]
        assert len(blz_ids) == 26
        blz_per_ac = {ac_id: {"status": "pass"} for ac_id in blz_ids}
        delivered, total = delivery(blz_ids, blz_per_ac)
        assert (delivered, total) == (26, 26)
        blz_fw = framework_category({"delivered": 26, "total": 26, "first_pass": None, "stages": None,
                                     "cost_usd": 0.68047057, "wall_seconds": 1016, "hours_saved": 2.5})
        assert blz_fw["score"] == 100 and blz_fw["rows"][1]["status"] == NOT_APPLICABLE, blz_fw
        assert [(r["key"], r["label"], r["scored"]) for r in blz_fw["rows"]] == list(CATEGORY_ROWS["framework"])
        assert blz_fw["context"] == [
            {"label": "Cost", "value": "$0.68"}, {"label": "Wall time", "value": "0h 16m"},
            {"label": "Estimated hours saved", "value": "2.5"},
        ], blz_fw["context"]
        # 0.7*100 + 0.3*66.67 = 90.0 -> 90.
        assert framework_category({"delivered": 26, "total": 26, "first_pass": 4, "stages": 6})["score"] == 90
        # One undelivered criterion: 25/26 = 96.15 -> 96; 0.7*96 + 0.3*100 = 97.2 -> 97.
        assert framework_category({"delivered": 25, "total": 26, "first_pass": 6, "stages": 6})["score"] == 97
        assert framework_category({"delivered": 0, "total": 0})["status"] == NOT_APPLICABLE
        # Criteria requested but not evaluated (delivered None): not measured, never a measured 0 -- and
        # distinct from the n/a "no criteria requested" row.
        unevaluated = framework_category({"delivered": None, "total": 26, "first_pass": 6, "stages": 6})
        assert (unevaluated["score"], unevaluated["status"]) == (None, NOT_MEASURED), unevaluated
        assert unevaluated["rows"][0] == _row("delivery", "Delivery", _NOT_MEASURED_TEXT, None, NOT_MEASURED), unevaluated["rows"][0]
        assert framework_category({})["context"][0] == {"label": "Cost", "value": "unknown"}

        # requested_criteria: deferred AC and deferred story excluded, sorted.
        spec = {"user_stories": [
            {"id": "US-0002", "acceptance_criteria": [{"id": "US-0002.2"}, {"id": "US-0002.1", "deferred": True}]},
            {"id": "US-0001", "acceptance_criteria": [{"id": "US-0001.1"}]},
            {"id": "US-0003", "deferred": True, "acceptance_criteria": [{"id": "US-0003.1"}]},
        ]}
        assert requested_criteria(spec) == ["US-0001.1", "US-0002.2"] and requested_criteria(None) == []
        assert delivery(["US-0001.1", "US-0002.2"], {"US-0001.1": {"status": "pass"}, "US-0002.2": {"status": "fail"}}) == (1, 2)

    def _s03c_score_category_and_rows() -> None:
        """Self-check part 3c: score_category's edge cases, live weights, and code_health_row's four rows."""
        nonlocal _a, blz_app_inputs, blz_auth, blz_metrics, blz_tools, broken, by_sev, dast_of, low, nx_code, patch, row, scan

        # score_category: all n/a; zero weights fail closed; negative weights clamp to 0; half-up.
        na = [_row("a", "A", "n/a", None, NOT_APPLICABLE)]
        assert score_category(na, {"a": 1.0}) == (None, NOT_APPLICABLE)
        assert score_category([_row("a", "A", "", 80, MEASURED)], {"a": 0.0}) == (None, NOT_MEASURED)
        assert score_category([_row("a", "A", "", 80, MEASURED), _row("b", "B", "", 0, MEASURED)], {"a": 1.0, "b": -5.0}) == (80, MEASURED)
        assert score_category([_row("a", "A", "", 80, MEASURED), _row("b", "B", "", 81, MEASURED)], {"a": 1.0, "b": 1.0}) == (81, MEASURED)
        # Live weights: a patched setting is read at the point of use.
        with patch.object(config, "AIDW_FRAMEWORK_FIRST_PASS_WEIGHT", 0.0):
            assert framework_category({"delivered": 26, "total": 26, "first_pass": 0, "stages": 6})["score"] == 100

        # code_health_row: the four rows, and nothing else.
        assert code_health_row({"rule_id": "high-cyclomatic-complexity", "category": "maintainability"}) == "complexity"
        assert code_health_row({"rule_id": "docstring-coverage-under-threshold", "category": "maintainability"}) == "maintainability"
        assert code_health_row({"rule_id": "duplication-over-threshold", "category": "duplication"}) == "duplication"
        assert code_health_row({"rule_id": "CVE-1", "category": "vulnerability"}) == "security"
        assert code_health_row({"rule_id": "x", "category": "license"}) is None

        print("report_scores self-check: ok")
    _s03_breaking_any_single_measurem()
    _s03b_pass_rate_and_framework()
    _s03c_score_category_and_rows()


if __name__ == "__main__":
    _demo()
