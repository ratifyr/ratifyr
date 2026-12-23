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

from collections.abc import Iterable
from typing import Any

# The category model is ratifyr-report's and the Code Health category codescan's (ratifyr/images, MIT: their reports
# show the same categories); App Health and Framework below build on its row and blend helpers.
from codescan.scores import code_health_category
from codescan.scores import code_health_row as code_health_row  # read as report_scores.code_health_row (exit_criteria)
from ratifyr_report.scores import MEASURED, NOT_APPLICABLE, NOT_MEASURED, Category, Row, score_category
from ratifyr_report.scores import NOT_APPLICABLE_TEXT as _NOT_APPLICABLE_TEXT, NOT_MEASURED_TEXT as _NOT_MEASURED_TEXT
from ratifyr_report.scores import category as _category, clamped as _clamped, row as _row
# App Health's route security, accessibility, DAST and performance rows and the evidence details are appscan's (its
# App Scan category is built from them too); the names below are read as report_scores.<name> (exit_criteria).
from appscan.rows import accessibility_row, dast_detail, dast_row, performance_row, route_security_row
from appscan.rows import dast_summary as dast_summary, prod_routes_detail as prod_routes_detail
from appscan.rows import route_probe_detail as route_probe_detail, route_security as route_security
from appscan.rows import ui_probe_detail as ui_probe_detail

from . import config, repo_scan

#   App Health also carries "dast": {"open","filtered": [row], "resolved": [title]} when a complete
#   scan has detail to show (rows.dast_detail); the Metrics Report renders it as the DAST row's expander.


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


# --- Code Health -------------------------------------------------------------------------------


# --- App Health --------------------------------------------------------------------------------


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


def _unstartable_app_health() -> Category:
    """App Health for an app tech-stack marked not startable: every row not_applicable, no score."""
    rows = [
        _row(key, label, _NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE)
        for key, label in (
            ("coverage", "Test coverage"), ("pass_rate", "Test pass rate"),
            ("route_security", "Route security"), ("accessibility", "Accessibility"),
        )
    ]
    rows.append(dast_row(None, False))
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


def app_health_category(inputs: dict[str, Any]) -> Category | None:
    """Test coverage, Test pass rate, Route security, Accessibility, then DAST and Performance
    (both unscored context: P5, D4). `inputs`: coverage {line, branch} | None, pass_rate_pct,
    route_security (appscan's route_security()), a11y, perf, perf_boot ("production" | "development": the
    boot Lighthouse scored), dast (this lap's e2e["zap"] or None), dast_applies (a server tier was
    booted to scan), ui_app, startable, quarantined_flaky.
    The whole category is not_applicable when tech-stack marked the app not startable."""
    if not inputs.get("startable", True):
        return _unstartable_app_health()
    ui_app = bool(inputs.get("ui_app"))
    rows: list[Row] = [
        _coverage_row(inputs.get("coverage")),
        _pass_rate_row(inputs.get("pass_rate_pct"), int(inputs.get("quarantined_flaky") or 0)),
        route_security_row(inputs.get("route_security") or NOT_MEASURED),
        accessibility_row(ui_app, inputs.get("a11y")),
        dast_row(inputs.get("dast"), bool(inputs.get("dast_applies"))),
        performance_row(ui_app, inputs.get("perf"), inputs.get("perf_boot"), scored=False),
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
    def _s02_details_attached() -> None:
        """Self-check part 2: App Health carries appscan's DAST detail for a recorded scan (the found-but-fixed
        titles from dast_ever_blocking) and the evidence blocks it is handed; an absent one adds no key."""
        assert dast_of(dast=None, dast_applies=True)["status"] == NOT_MEASURED and dast_of(dast=scan)["status"] == NOT_APPLICABLE
        ever = {"99 GET /gone": "Old alert GET /gone"}
        det = app_health_category({**blz_app_inputs, "dast": scan, "dast_applies": True, "dast_ever_blocking": ever})["dast"]
        assert len(det["open"]) == 4 and det["resolved"] == ["Old alert GET /gone"], det
        assert "dast" not in app_health_category({**blz_app_inputs, "dast": None, "dast_applies": True}), "no detail -> no key"
        evidence = {"route_probe": {"rows": []}, "prod_routes": {"rows": []}, "ui_probe": {"status": "passed"}}
        attached = app_health_category({**blz_app_inputs, **evidence})
        assert all(attached[k] is v for k, v in evidence.items()), attached
        assert not set(evidence) & set(app_health_category(blz_app_inputs)), "absent keys stay absent"

    def _s02c_weights_and_route_security() -> None:
        """Self-check part 2c: App Health's weighted rows and coverage blend, and an errored route scoring 0."""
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
        # D1: a route that errored signed out scores the row 0 too.
        errored = next(r for r in app_health_category({**blz_app_inputs, "route_security": "error"})["rows"] if r["key"] == "route_security")
        assert (errored["value"], errored["score"], errored["status"]) == ("a route errored signed out", 0, MEASURED), errored
    _s02_details_attached()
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
