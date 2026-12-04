"""The Metrics Report: ONE builder and ONE renderer for every surface (spec 2026-10-08, sections 3-4).

`build_report(inputs, scope=...)` is the only place that decides the report's content, order, caps and
wording. It returns plain JSON (the "report model"). `render_html(report)` is the only renderer: one
Jinja2 template, used for the PR body, EXIT-REPORT.md, 09-metrics-exit.md and history/<run>-exit.md.
`standalone_html(report)` wraps the same fragment in a document for the sandboxed iframe and downloads.

Pure except the template load and two live config reads: the report-level settings (when the inputs carry
none) and the app's public origin for the light report's links.

Caps are CODE constants, not settings (spec 3.1): the report's fixed shape is a product decision, and the
size bound proven in `_demo` holds only for these values. Untrusted text (repo content, scanner output,
model slots) is cleaned, redacted and clipped here, BEFORE escaping; Jinja's autoescape is the only
escaping, and every href is built by `_links` from trusted owner/repo/sha plus a code-owned path list.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from . import config
from .redaction import redact_text
from .report_text import clean_text, clip, clip_middle, neutralize_github

logger = logging.getLogger(__name__)

REPORT_SCHEMA_VERSION = 1
SCORE_VERSION = 2

# --- Caps (spec 3.1). Code constants: the size bound in _demo is proven for exactly these. ---------
BLOCKERS_MAX = 5
BLOCKER_CHARS = 160
TITLE_CHARS = 72
SUMMARY_CHARS = 400
NEEDS_SETUP_MAX = 3
NEEDS_SETUP_CHARS = 120
STORIES_MAX = 3
STORY_CHARS = 80
NEW_DEPS_MAX = 3
DEP_CHARS = 60
BASIS_CHARS = 100
# Top issues (spec 3.1 rows 7-8, 3 x 120) are code_health.TOP_ISSUES x code_health.ISSUE_CHARS: T4 caps Code
# Health's into its cached section, and App Health's use the same two constants -- one cap, never redefined.
RISKS_MAX = 3
RISK_CHARS = 160
LABEL_CHARS = 32  # category, row, context and criterion labels (code-built, clipped as defense)
ROW_VALUE_CHARS = 96  # the longest designed value: DAST's counts with all three notes (report_scores.dast_summary)
CONTEXT_MAX = 3
CONTEXT_VALUE_CHARS = 40
CRITERION_LABEL_CHARS = 48
# App Health's DAST detail (P5 display): the open and filtered alert lists and the found-but-fixed
# titles, each capped like every other list so the size bound in _demo holds. Code constants, not
# settings: the report's shape is a product decision (spec 3.1).
DAST_ALERTS_MAX = 20  # per open/filtered list; the rest are "+N more"
DAST_RESOLVED_MAX = 10
DAST_NAME_CHARS = 60
DAST_LOCATION_CHARS = 80  # method + decoded path
DAST_RESOLVED_CHARS = 100
# The security-check evidence blocks under App Health (plan 2026-11-02 rev 4 C): the signed-out route
# probe, the production route check and the DAST scan, each with a one-line summary shown collapsed.
# Code constants like the DAST caps; the rows also give way first in _fit, and every row stays in
# report.json's raw App Health.
SECURITY_SUMMARY_CHARS = 320  # a block's summary: its criterion's own detail (criterion 7's runs ~230)
EVIDENCE_ROWS_MAX = 50  # per block table; the rest "+N more"
EVIDENCE_CELL_CHARS = 80  # a route, URL, origin or final URL (middle clip: both ends survive)
EVIDENCE_NOTE_CHARS = 200
DAST_UNSEEN_MAX = 20
CONFIG_NAMES_MAX = 5  # per configuration list: fill in, set secrets, proposed values (new settings are uncapped, I6)
CONFIG_NAME_CHARS = 48
CONFIG_VALUE_CHARS = 60
WAITING_TEST_CHARS = 100  # each waiting test's name; the list itself is uncapped (spec 2026-10-21 Goal 8)
OWNER_CHARS = 39  # GitHub's own maxima
REPO_CHARS = 100
BRANCH_CHARS = 100
SHA_CHARS = 64
DIGEST_CHARS = 12
PR_URL_CHARS = 300  # the Report tab's live PR link; a GitHub PR URL is far shorter

# GitHub refuses PR bodies over 65,536 characters: a platform ceiling, not a tunable. Only the shrink
# path (_fit) reads it, counting UTF-8 bytes (which bound the characters too). With the caps above,
# only the uncapped waiting-test and new-setting lists (spec 2026-10-21 Goals 8-9) can reach it (see _demo).
_PR_BODY_LIMIT = 65_536

_TEMPLATE_DIR = Path(__file__).parent / "report_templates"
_TEMPLATE_NAME = "metrics_report.html.j2"

# Readiness claims a model slot may not make while the verdict is No (spec 7).
_READINESS_CLAIM = re.compile(
    r"\b(?:safe to merge|ready (?:to|for) merg\w*|merge[- ]ready|good to merge|ok to merge|"
    r"can be merged|approved (?:to|for) merg\w*)\b",
    re.IGNORECASE,
)
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")

# Full-scope Details links: (label, "blob" | "tree", repo path). {run_id} is the only substitution.
_FULL_LINK_PATHS: tuple[tuple[str, str, str], ...] = (
    ("Findings (SARIF)", "blob", "{history}/{run_id}-findings.sarif"),
    ("SBOM", "blob", "{sbom}"),
    ("Traceability matrix", "blob", "{traceability}"),
    ("Screenshots", "tree", "{history}/{run_id}-screens"),
    ("report.json", "blob", "{history}/{run_id}-report.json"),
)
# Light-scope Details links: a closed (label, kind) list; kind is the `format` the app's
# GET /api/health-reports/{job_id} route serves as a download (T12/T13). Prefixed with
# AIDW_APP_PUBLIC_URL when that is an http(s) origin (nothing after host[:port]).
_LIGHT_LINKS: tuple[tuple[str, str], ...] = (("Findings (SARIF)", "sarif"), ("SBOM", "sbom"))
_LIGHT_HREF = "/api/health-reports/{job_id}?format={kind}"
_ORIGIN = re.compile(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?")

# report["full"]["settings"] (spec 4.3). Code Health's come from its section (T4: the snapshot behind
# digests.settings, taken when the commit was scanned). Judged: what the report gate compares with
# besides Code Health's settings -- the gate stores their values with the App Health category it
# judged (state["report_gate"]["judged"]), so a report built after a pause shows what was judged.
_JUDGED_SETTINGS = (
    "AIDW_CODE_HEALTH_FLOOR", "AIDW_APP_HEALTH_FLOOR", "LIGHTHOUSE_A11Y_MIN",
    "AIDW_APP_HEALTH_COVERAGE_WEIGHT", "AIDW_APP_HEALTH_PASS_RATE_WEIGHT",
    "AIDW_APP_HEALTH_ROUTE_SECURITY_WEIGHT", "AIDW_APP_HEALTH_A11Y_WEIGHT",
)
# Framework Effectiveness is scored when the report is built (its cost includes metrics-exit's own
# turn), so its weights are read then.
_FRAMEWORK_SETTINGS = ("AIDW_FRAMEWORK_DELIVERY_WEIGHT", "AIDW_FRAMEWORK_FIRST_PASS_WEIGHT")

# App Health's top issues (spec 3.1) are the items of these criteria when not met, in criterion order:
# the ones that judge an App Health row (3 coverage, 6a pass rate, 7 route security, 8 accessibility,
# 13 the display-only DAST row's scan), its floor (11), or an evidence block of its own (14 the runtime
# UI probe). 6b's e2e specs feed no App Health row.
_APP_HEALTH_CRITERIA = frozenset({"3", "6a", "7", "8", "11", "13", "14"})

_CATEGORY_FALLBACK_LABELS = {"code_health": "Code Health", "app_health": "App Health", "framework": "Framework Effectiveness"}


@dataclass(frozen=True)
class ModelSlots:
    """The metrics-exit model's only contribution: fixed, capped slots (spec 7). Clipped here, not
    by the response schema."""

    title: str
    change_summary: str
    needs_setup: tuple[str, ...]
    risk_notes: tuple[str, ...]


@dataclass(frozen=True)
class ReportInputs:
    """Everything build_report reads. Assembled by report_inputs.gather_report_inputs (full scope)
    or the light job (code scope); build_report never reaches past it."""

    owner: str
    repo: str
    branch: str
    sha: str | None  # the measured commit; None/"" = none measured (T11's degraded fallback)
    generated_at: str  # UTC ISO-8601, e.g. "2026-10-08T12:00:00Z"
    scope: str  # "code" | "full"
    yolo: bool
    code_health: dict  # CodeHealthSection (T4)
    app_health: dict | None  # Category (report_scores.app_health_category)
    framework: dict | None  # Category (report_scores.framework_category)
    criteria: list | None  # [exit_criteria.CriterionResult]; None = never evaluated this run
    merge_ready: bool | None  # state["report_gate"]["merge_ready"]
    slots: ModelSlots | None
    change: dict | None  # see report_inputs.gather_report_inputs for the keys
    risks: list[str]  # code-found risks, already in spec 3.1 #10 priority order
    extra_blockers: list[str]  # deterministic blockers that are not criteria (e.g. "report could not be built")
    run_id: str = ""  # full: the run id; code: the health-report job id. Only _links reads it.
    artifacts_sha: str | None = None  # commit that holds the linked artifacts (finalize); None = sha
    judged_settings: dict | None = None  # the gate's (report_gate.judged.settings); None = read live
    has_sbom: bool = True  # False: no SBOM was produced (finalize committed none), so no SBOM link
    has_screenshots: bool = True  # False: finalize committed no screenshots, so no Screenshots link
    # Spec 2026-10-21 Goals 8-9 (report_inputs.config_notice): {fill_in: [{name, tests}], set_secrets:
    # [{name, tests}], waiting_tests: [name], not_applicable: [{test, names}], new_settings: [{name, kind}],
    # proposed: [{name, value}]};
    # None = nothing to say.
    config_notice: dict | None = None
    # provenance.report_generator (finalize): {meta, line, status, seat_stamp} -- the generator meta, the
    # generator line (the PR description's: the PR body is this report), the license status line and
    # the over-seat stamp. None (a code-scope report): no generator footer.
    generator: dict | None = None


def model_slots(content: object) -> ModelSlots | None:
    """metrics-exit's approved content (a schemas_exit.MetricsExitSlots dict) as ModelSlots. None for
    anything else -- an old-shape MergeReadinessReport draft from before this change is treated as
    absent (spec 4.2), never half-read."""
    if not isinstance(content, dict) or not isinstance(content.get("change_summary"), str):
        return None

    def _strs(value: object) -> tuple[str, ...]:
        """A list's items as strings; () for anything that is not a list."""
        return tuple(str(v) for v in value) if isinstance(value, list) else ()

    return ModelSlots(
        title=str(content.get("pr_title") or ""),
        change_summary=content["change_summary"],
        needs_setup=_strs(content.get("needs_setup")),
        risk_notes=_strs(content.get("risk_notes")),
    )


def judged_settings() -> dict[str, Any]:
    """The live values of the settings the report gate judges with besides Code Health's. The gate
    stores them with its verdict (state["report_gate"]["judged"]["settings"], T9)."""
    return {name: getattr(config, name) for name in _JUDGED_SETTINGS}


def _settings(inputs: ReportInputs, section: dict, full: bool) -> dict[str, Any]:
    """report["full"]["settings"]: Code Health's from its section; in the full scope also Framework's
    weights (read now: Framework is scored now) and the judged ones (the gate's, else read now)."""
    out = dict(section.get("settings") or {})
    if full:
        out.update({name: getattr(config, name) for name in _FRAMEWORK_SETTINGS})
        out.update(inputs.judged_settings if inputs.judged_settings is not None else judged_settings())
    return out


# --- text --------------------------------------------------------------------------------------


def _text(value: object, limit: int | None, *, middle: bool = False) -> str:
    """Untrusted text -> display text, in report_text's order: Unicode hygiene, secret redaction,
    @mention / #ref / closing-keyword neutralizing, then the grapheme-safe clip -- last, so the cap
    still holds after neutralizing adds its U+2060s, and before escaping, so a clip never splits an
    entity. `middle` keeps both ends (paths and locations: the file name and line survive).
    `limit=None` skips the clip, for text another module already clipped (Code Health's top issues,
    T4, which neutralizes before its clip too)."""
    s = neutralize_github(redact_text(clean_text(value)))
    if limit is not None:
        s = clip_middle(s, limit) if middle else clip(s, limit)
    return s


def _code(value: object, limit: int | None) -> str:
    """An untrusted identifier shown inside <code> (a path, location, test or route): hygiene,
    redaction and a middle clip. Not neutralized: GitHub links no mention or issue reference inside
    <code> (spec 4.1), and a U+2060 there would break a copied path."""
    s = redact_text(clean_text(value))
    return s if limit is None else clip_middle(s, limit)


def _plain(value: object, limit: int, *, middle: bool = False) -> str:
    """Trusted identifiers (owner, repo, branch, sha): hygiene and clip only. Redaction would eat a
    40-hex sha; neutralizing is pointless inside <code>."""
    s = clean_text(value)
    return clip_middle(s, limit) if middle else clip(s, limit)


def _capped(values: object, max_items: int, chars: int, *, code: bool = False) -> dict:
    """`code=True`: identifiers rendered in <code> (_code: middle clip, never neutralized)."""
    texts = (_code(v, chars) if code else _text(v, chars) for v in (values or []))
    items = [t for t in dict.fromkeys(texts) if t]
    return {"items": items[:max_items], "more": max(0, len(items) - max_items)}


def _strip_readiness(text: str) -> str:
    """The text without any sentence that claims the change is ready (used while the verdict is No)."""
    return " ".join(s for s in _SENTENCE_SPLIT.split(text) if not _READINESS_CLAIM.search(s))


def _count(value: object) -> int | None:
    """The value when it is a non-negative int (a bool is not), else None."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _criterion_order(result: Any) -> tuple[int, str]:
    """Sort key for exit criteria: their leading number, then the full id (6a before 6b)."""
    match = re.match(r"\d+", str(result.id))
    return (int(match.group()) if match else 999, str(result.id))


# --- links -------------------------------------------------------------------------------------


def _links(
    owner: str, repo: str, sha: str | None, run_id: str, scope: str, *, sbom: bool = True, screenshots: bool = True,
) -> list[dict[str, str]]:
    """Every href in the report. Built ONLY here, from trusted owner/repo/sha/run_id plus the
    code-owned path lists above, each segment percent-encoded. No URL ever comes from report JSON
    or from text. Full scope: absolute github.com links. Code scope: the app's download routes, keyed
    by the light report's job id passed as `run_id`; absolute under AIDW_APP_PUBLIC_URL (read live),
    relative while it is unset (they then resolve only inside the app's own page). `sbom=False` leaves
    the SBOM link out: there is no SBOM for it to point at; `screenshots=False` likewise the
    Screenshots tree (full scope)."""
    seg = lambda s: quote(str(s), safe="")  # noqa: E731
    if scope == "code":
        origin = clean_text(config.AIDW_APP_PUBLIC_URL).rstrip("/")
        if origin and not _ORIGIN.fullmatch(origin):
            logger.warning("AIDW_APP_PUBLIC_URL %r is not an http(s) origin -- light report links stay relative", origin)
            origin = ""
        return [
            {"label": label, "href": origin + _LIGHT_HREF.format(job_id=seg(run_id), kind=kind)}
            for label, kind in _LIGHT_LINKS
            if sbom or label != "SBOM"
        ]
    if not sha:
        return []  # no measured commit (the degraded fallback): nothing to link to

    # Local imports: these modules are heavier than this pure one and import things that will
    # import it (exit_nodes -> metrics_report), so the constants are read at call time.
    from .exit_nodes import HISTORY_DIR
    from .metrics_nodes import TRACEABILITY_MATRIX_PATH
    from .repo_scan import SBOM_PATH

    out = []
    for label, kind, template in _FULL_LINK_PATHS:
        if (label == "SBOM" and not sbom) or (label == "Screenshots" and not screenshots):
            continue
        path = template.format(history=HISTORY_DIR, run_id=run_id, sbom=SBOM_PATH, traceability=TRACEABILITY_MATRIX_PATH)
        encoded = "/".join(seg(p) for p in path.split("/"))
        out.append({
            "label": label,
            "href": f"https://github.com/{seg(owner)}/{seg(repo)}/{kind}/{seg(sha)}/{encoded}",
        })
    return out


# --- parts -------------------------------------------------------------------------------------


def _code_health_issues(category: dict | None) -> dict:
    """Code Health's top issues as T4 built and capped them (merge ruling 29): text hygiene only, no
    re-clip, no re-count. `[severity] title @ path:line` splits at the last " @ " so the location
    renders in <code> (spec 4.1)."""
    issues = (category or {}).get("issues") or {}
    items = []
    for raw in issues.get("items") or []:
        head, sep, tail = clean_text(raw).rpartition(" @ ")
        items.append({"text": _text(head, None), "code": _code(tail, None)} if sep else {"text": _text(raw, None), "code": ""})
    return {"items": items, "more": _count(issues.get("more")) or 0}


def _app_health_issues(criteria: list | None) -> dict:
    """App Health's top issues (spec 3.1): the items of its not-met criteria in criterion order
    (`criteria` is sorted), deduplicated, capped like Code Health's. Each is an identifier-led line
    (a file, test or route), so it renders in <code>."""
    from .code_health import ISSUE_CHARS, TOP_ISSUES  # local: code_health pulls in repo_scan

    texts = [
        _code(item.text, ISSUE_CHARS)
        for c in criteria or [] if str(c.id) in _APP_HEALTH_CRITERIA and c.status == "not_met"
        for item in c.items
    ]
    unique = [t for t in dict.fromkeys(texts) if t]
    return {"items": [{"text": "", "code": t} for t in unique[:TOP_ISSUES]], "more": max(0, len(unique) - TOP_ISSUES)}


def _dast_detail_view(dast: dict | None) -> dict | None:
    """App Health's DAST detail as displayed (report_scores.dast_detail): every string cleaned and
    clipped, each list capped with a "+N more" tail. The alert text is already masked upstream; this
    is hygiene and size only. None when there is no detail (the template then omits the expander)."""
    if not dast:
        return None

    def alerts(items: list | None) -> dict:
        """The DAST alerts as displayed: risk, name and method-plus-path, each clipped, the count, capped with a
        +N more tail."""
        items = items or []
        shown = [
            {
                "risk": _text(r.get("risk"), LABEL_CHARS),
                "name": _text(r.get("name"), DAST_NAME_CHARS),
                "location": _code(f"{r.get('method', '')} {r.get('path', '')}".strip(), DAST_LOCATION_CHARS),
                "count": _count(r.get("count")) or 1,
            }
            for r in items[:DAST_ALERTS_MAX]
        ]
        return {"items": shown, "more": max(len(items) - DAST_ALERTS_MAX, 0)}

    resolved = dast.get("resolved") or []
    return {
        "open": alerts(dast.get("open")),
        "filtered": alerts(dast.get("filtered")),
        "resolved": {
            "items": [_text(t, DAST_RESOLVED_CHARS) for t in resolved[:DAST_RESOLVED_MAX]],
            "more": max(len(resolved) - DAST_RESOLVED_MAX, 0),
        },
    }


# Display copy for the evidence blocks' verdicts and route sources (server-side, like every label).
_PROBE_VERDICTS = {
    "protected": "protected (sign-in required)", "anonymous_ok": "public, as allowed",
    "violation": "VIOLATION: answered signed out", "error": "ERROR: failed before auth",
    "inconclusive": "inconclusive (404/405: no proof either way)", "not_applicable": "n/a (SPA shell page)",
}
_ROUTE_VERDICTS = {"ok": "ok", "not_found": "not found on this tier (not blocking)", "error": "BROKEN",
                   "missing": "MISSING on every tier", "absent": "not found on any tier (not blocking)"}
_UI_PROBE_VERDICTS = {"passed": "pass", "failed": "FAIL", "not_measured": "not measured (no route scanned)"}
_ROUTE_SOURCES = {"launch": "launch report", "api": "launch API route", "rule": "plan access rule",
                  "rule_write": "plan access rule (non-GET)", "param": "sample id", "spec": "test suite"}


def _evidence(title: str, summary: str, notes: list[str], head: list[str], code_cols: list[int], rows: list[list[str]]) -> dict:
    """One evidence block as displayed: title, summary, non-empty notes, table head, the code columns and the
    rows capped with a +N more tail."""
    return {"title": title, "summary": summary, "notes": [n for n in notes if n], "head": head, "code_cols": code_cols,
            "rows": {"items": rows[:EVIDENCE_ROWS_MAX], "more": max(0, len(rows) - EVIDENCE_ROWS_MAX)}}


def _scan_policy_block(code_health: dict) -> dict | None:
    """Code Health's scan policy evidence block (repo_scan_policy): every scope the repository's admins
    declared, the number of findings it took out of the score, and why -- rendered whenever a policy
    exists, a zero count included, so a scoped score always reads as one. None = no policy."""
    scoped = [s for s in code_health.get("scoped") or [] if isinstance(s, dict)]
    if not scoped:
        return None
    removed = sum(_count(s.get("count")) or 0 for s in scoped)
    return _evidence(
        "Scan policy", f"{len(scoped)} declared scope(s) took {removed} finding(s) out of the score",
        ["Declared by a repository admin in Repository Settings; secrets and critical findings are never scoped"],
        ["Tool", "Rule", "Under", "Removed", "Reason"], [0, 1, 2],
        [[_code(s.get("tool"), LABEL_CHARS), _code(s.get("rule_id"), EVIDENCE_CELL_CHARS),
          _code(", ".join(str(p) for p in s.get("paths") or []) or "whole repository", EVIDENCE_CELL_CHARS),
          str(_count(s.get("count")) or 0), _text(s.get("reason"), EVIDENCE_NOTE_CHARS)]
         for s in scoped],
    )


def _evidence_note(text: str) -> str:
    """An evidence note cleaned and clipped to its budget."""
    return _text(text, EVIDENCE_NOTE_CHARS)


def _evidence_cell(value: object) -> str:
    """An evidence table cell as code, middle-clipped to its budget."""
    return _code(value, EVIDENCE_CELL_CHARS)


def _evidence_status(value: object) -> str:
    """A count of answers as displayed: no answer for 0, ? when unknown."""
    n = _count(value)
    return "no answer" if n == 0 else (str(n) if n is not None else "?")


def _route_probe_evidence(app_health: dict, summary_text: str) -> dict:
    """_security_blocks' route access probe block (criterion 7's detail as its summary)."""
    probe = app_health.get("route_probe") or {}
    probe_notes: list[str] = []
    if probe:
        over = _count(probe.get("dropped_over_cap")) or 0
        probe_notes.append(_evidence_note(f"{_count(probe.get('probed')) or 0} request(s) sent signed out"
                                + (f"; {over} more over the probe cap (AIDW_AUTH_GATE_MAX_PROBES), not sent" if over else "")))
        if probe.get("spa_shell"):
            probe_notes.append(_evidence_note("SPA shell: the UI answers 200 for every path, so its API routes carry the verdict"))
        if probe.get("anonymous_routes"):
            probe_notes.append(_evidence_note("Public by design (anonymous allowlist): " + ", ".join(map(str, probe["anonymous_routes"]))))
        probe_notes.append(_evidence_note("Sign-in plumbing paths are not probed"))
    route_probe = _evidence(
        "Route access probe (signed out, development boot)", summary_text, probe_notes,
        ["Route", "Method", "URL", "Status", "Result", "Ended at"], [0, 2, 5],
        [[_evidence_cell(r.get("route")), _text(r.get("method"), LABEL_CHARS), _evidence_cell(r.get("url")), _evidence_status(r.get("status")),
          _PROBE_VERDICTS.get(str(r.get("verdict")), _text(r.get("verdict"), LABEL_CHARS)), _evidence_cell(r.get("final"))]
         for r in probe.get("rows") or []],
    )
    return route_probe


def _prod_routes_summary(check: dict | None, tiers: int) -> tuple[str, list[str]]:
    """The production route check block's summary and notes: not run (and why), or what its requests
    on `tiers` tier(s) found."""
    check_notes: list[str] = []
    if not check:
        return "not run in this lap", check_notes
    if check.get("status") != "complete":
        return f"not run: {check.get('reason') or 'no reason recorded'}", check_notes
    counts = check.get("counts") or {}
    broken = (_count(counts.get("error")) or 0) + (_count(counts.get("missing")) or 0)
    elsewhere = (_count(counts.get("not_found")) or 0) + (_count(counts.get("absent")) or 0)
    check_summary = (f"{_count(check.get('probed')) or 0} request(s) on {tiers} tier(s): "
                     f"{_count(counts.get('ok')) or 0} ok, {broken} broken"
                     + (f", {elsewhere} not found (not blocking)" if elsewhere else ""))
    check_notes.append(_evidence_note("Requested signed in as the widest test persona. A 5xx, no answer, a redirect loop, or a "
                            "plan access-rule route answering 404 on every tier blocks the run"))
    if check.get("unchecked_tiers"):
        check_notes.append(_evidence_note("Not checked (no production build, booted for development): "
                                + ", ".join(map(str, check["unchecked_tiers"]))))
    if _count(check.get("over_cap")):
        check_notes.append(_evidence_note(f"{check['over_cap']} more over the cap (AIDW_PROD_ROUTE_CHECK_MAX_PROBES), not sent"))
    return check_summary, check_notes


def _prod_routes_evidence(app_health: dict) -> dict:
    """_security_blocks' production route check block."""
    check = app_health.get("prod_routes")
    rows = [r for r in (check or {}).get("rows") or [] if isinstance(r, dict)]
    order = {origin: i for i, origin in enumerate(dict.fromkeys(str(r.get("origin")) for r in rows))}
    rows.sort(key=lambda r: order[str(r.get("origin"))])  # grouped by tier, route order kept
    check_summary, check_notes = _prod_routes_summary(check, len(order))
    prod_routes = _evidence(
        "Production route check (production boot)", _text(check_summary, SECURITY_SUMMARY_CHARS), check_notes,
        ["Tier", "Origin", "Route", "Known from", "Status", "Result"], [1, 2],
        [[_text(r.get("tier"), LABEL_CHARS), _evidence_cell(r.get("origin")), _evidence_cell(r.get("path")),
          _ROUTE_SOURCES.get(str(r.get("source")), _text(r.get("source"), LABEL_CHARS)), _evidence_status(r.get("status")),
          _ROUTE_VERDICTS.get(str(r.get("verdict")), _text(r.get("verdict"), LABEL_CHARS))] for r in rows],
    )
    return prod_routes


def _ui_probe_notes(ui_run: dict) -> list[str]:
    """The runtime UI probe block's notes: what it scanned, what it skipped over the cap, its screenshots,
    its notices and the routes it could not scan."""
    ui_notes: list[str] = []
    ui_notes.append(_evidence_note(f"{_count(ui_run.get('routes_checked')) or 0} route(s) scanned: {_count(ui_run.get('blocking')) or 0} "
                         f"blocking, {_count(ui_run.get('advisory')) or 0} advisory finding(s)"))
    if _count(ui_run.get("over_cap")):
        ui_notes.append(_evidence_note(f"{ui_run['over_cap']} more over the cap (AIDW_E2E_ROUTES_MAX), not scanned; routes this run touched go first"))
    # The name alone: the Screenshots link is its folder, and redact_text takes a whole repo path
    # for a secret-shaped run.
    ui_notes += [_evidence_note(f"Screenshot of {s.get('route')} at {s.get('viewport')}: {str(s.get('path')).rsplit('/', 1)[-1]}")
                 for s in ui_run.get("screenshots") or []]
    # A brand asset that never arrived, or a linted-out DESIGN.md: its checks did not run, so the
    # person reading a green probe must see it here. The Top risks list is capped and can drop it.
    ui_notes += [_evidence_note(str(n)) for n in ui_run.get("notices") or []]
    missed = ui_run.get("errors") or []
    ui_notes += [_evidence_note(f"Not scanned: {e}") for e in missed[:CONTEXT_MAX]]
    if len(missed) > CONTEXT_MAX:
        ui_notes.append(_evidence_note(f"+{len(missed) - CONTEXT_MAX} more not scanned (every one is in report.json)"))
    return ui_notes


def _ui_probe_evidence(app_health: dict, summary_text: str) -> dict:
    """_security_blocks' runtime UI probe block (criterion 14's detail as its summary)."""
    ui_run = app_health.get("ui_probe") or {}
    ui_notes = _ui_probe_notes(ui_run) if ui_run else []
    ui_probe = _evidence(
        "Runtime UI probe (responsive and brand, production boot)", summary_text, ui_notes,
        ["Viewport", "Result", "Routes scanned", "Blocking", "Advisory"], [0],
        [[_evidence_cell(v.get("viewport")), _UI_PROBE_VERDICTS.get(str(v.get("status")), _text(v.get("status"), LABEL_CHARS)),
          str(_count(v.get("measured")) or 0), str(_count(v.get("blocking")) or 0), str(_count(v.get("advisory")) or 0)]
         for v in ui_run.get("viewports") or []],
    )
    return ui_probe


def _dast_evidence(app_health: dict, summary_text: str) -> dict:
    """_security_blocks' DAST block (criterion 13's detail as its summary)."""
    zap = app_health.get("dast")
    empty = {"items": [], "more": 0}
    dast = _dast_detail_view(zap) or {"open": empty, "filtered": empty, "resolved": empty}
    dast_notes: list[str] = []
    unseen = empty
    clean = False
    if zap and "status" in zap:  # a judged App Health stored before these fields (final review M7) has none
        reason = clean_text(zap.get("reason"))
        dast_notes.append(_evidence_note(f"Status: {zap.get('status') or 'failed'}" + (f" ({reason})" if reason else "")))
        dast_notes.append(_evidence_note("Passes finished: " + (", ".join(map(str, zap.get("passes") or [])) or "none")))
        mapped = zap.get("mapped")
        for target in (zap.get("targets") or [])[:CONTEXT_MAX]:
            origin = str(target.get("origin"))
            where = f"{origin} ({target.get('tier')})"
            dast_notes.append(_evidence_note(f"{where}: {(mapped or {}).get(origin, 0)} URL(s) mapped" if mapped is not None
                                   else f"{where}: mapped URLs not recorded (the site-tree export is missing)"))
        seeds, missing = _count(zap.get("seed_count")), zap.get("unseen")
        if seeds is None:
            dast_notes.append(_evidence_note("Seeded routes and mapped URLs: not recorded (this scan predates coverage recording)"))
        elif missing is None:
            dast_notes.append(_evidence_note(f"Seeded routes: {seeds} (whether ZAP reached each is not recorded)"))
        else:
            dast_notes.append(_evidence_note(f"{seeds - len(missing)} of {seeds} seeded routes are in ZAP's site tree"))
            unseen = _capped(missing, DAST_UNSEEN_MAX, EVIDENCE_CELL_CHARS, code=True)
        clean = zap.get("status") == "complete" and not zap.get("open")
    dast = {**dast, "title": "DAST scan (ZAP, production boot)", "summary": summary_text, "notes": dast_notes,
            "unseen": unseen, "clean": clean}
    return dast


def _security_blocks(app_health: dict, criteria: list | None) -> dict:
    """App Health's evidence blocks as displayed (plan 2026-11-02 rev 4 C), each rendered even when
    everything passed -- that is the point: the reader sees every route the signed-out probe sent,
    every route the production boot answered, each viewport the UI probe opened, and that ZAP ran and
    what it reached. A block's summary is its criterion's own detail (7 for the probe, 13 for the scan,
    14 for the UI probe), so the words match the criteria and a check that did not run says why. Every string cleaned and clipped,
    each table capped with "+N more". The frontend paints these rows; nothing is decided there."""
    by_id = {str(c.id): c for c in criteria or []}

    def summary(cid: str) -> str:
        """The evidence block's summary: its criterion's own detail, or not measured."""
        c = by_id.get(cid)
        return _text(c.detail if c is not None and clean_text(c.detail) else "not measured", SECURITY_SUMMARY_CHARS)

    return {
        "route_probe": _route_probe_evidence(app_health, summary("7")),
        "prod_routes": _prod_routes_evidence(app_health),
        "ui_probe": _ui_probe_evidence(app_health, summary("14")),
        "dast": _dast_evidence(app_health, summary("13")),
    }


def prompt_view(report: dict) -> dict:
    """The report model as the metrics-exit draft prompt reads it: no uncapped long tail ("full"),
    and each security-check block cut to its title and summary -- its rows are evidence for a person,
    not for the model's slots, and would grow every draft prompt (plan rev 4 C)."""
    view = {key: value for key, value in report.items() if key != "full"}
    app = (view.get("categories") or {}).get("app_health")
    if isinstance(app, dict):
        app = {**app, **{key: {"title": app[key]["title"], "summary": app[key]["summary"]}
                         for key in ("route_probe", "prod_routes", "ui_probe", "dast")
                         if isinstance(app.get(key), dict) and "title" in app[key]}}
        view["categories"] = {**view["categories"], "app_health": app}
    return view


def _scan_data_context(code_health: dict, generated_at: str) -> list[dict]:
    """The Code Health context row stating the vulnerability data's date -- and its age, once past
    SCAN_DATA_MAX_AGE_DAYS at the time this report was generated. [] when the scan recorded none."""
    from . import repo_scan  # local: repo_scan is heavy, as report_scores' import notes

    try:
        when = datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        when = datetime.now(timezone.utc)
    status = repo_scan.scan_data_status(code_health.get("vulnerability_data_as_of"), when)
    if status is None:
        return []
    value = f"as of {status['as_of']}" + (f" ({status['age_days']} days old)" if status["notice"] else "")
    return [{"label": "Vulnerability data", "value": _text(value, CONTEXT_VALUE_CHARS)}]


def _category_view(key: str, category: dict | None, issues: dict, code_health: dict | None = None, generated_at: str = "") -> dict:
    """A Category (report_scores) as displayed: every string cleaned and clipped; `issues` is the
    category's ready issue list (_code_health_issues / _app_health_issues). A missing category in the
    full scope still renders, as "not measured" with its fixed rows (a row is never omitted)."""
    if category is None:
        from .report_scores import CATEGORY_ROWS  # local: report_scores pulls in repo_scan

        return {
            "key": key, "label": _CATEGORY_FALLBACK_LABELS[key], "score": None, "status": "not_measured",
            "basis": "not measured in this run", "issues": issues, "context": [], "dast": None,
            "rows": [
                {"key": k, "label": label, "value": "not measured", "score": None, "status": "not_measured", "scored": scored}
                for k, label, scored in CATEGORY_ROWS[key]
            ],
        }
    context = [
        {"label": _text(x.get("label"), LABEL_CHARS), "value": _text(x.get("value"), CONTEXT_VALUE_CHARS)}
        for x in (category.get("context") or [])[:CONTEXT_MAX]
    ]
    if code_health is not None:
        # The section names what it measured and with what (spec 5.1, 12): identical in both scopes.
        digests = code_health.get("digests") or {}
        context += [
            {"label": "Scanned commit", "value": clean_text(code_health.get("sha"))[:DIGEST_CHARS]},
            {"label": "Toolchain", "value": "sandbox toolchain " + clean_text(digests.get("toolchain"))[:DIGEST_CHARS]},
            {"label": "Settings digest", "value": clean_text(digests.get("settings"))[:DIGEST_CHARS]},
        ]
        degraded = sorted(str(d) for d in code_health.get("degraded") or [])
        if degraded:
            context.append({"label": "Tools that failed", "value": _text(", ".join(degraded), CONTEXT_VALUE_CHARS)})
        context += _scan_data_context(code_health, generated_at)
    return {
        "key": key,
        "label": _text(category.get("label"), LABEL_CHARS),
        "score": category.get("score"),
        "status": category.get("status") or "not_measured",
        "basis": _text(category.get("basis"), BASIS_CHARS),
        "rows": [
            {
                "key": str(row.get("key")),
                "label": _text(row.get("label"), LABEL_CHARS),
                "value": _text(row.get("value"), ROW_VALUE_CHARS),
                "score": row.get("score"),
                "status": row.get("status") or "not_measured",
                "scored": bool(row.get("scored", True)),
            }
            for row in category.get("rows") or []
        ],
        "issues": issues,
        "context": context,
        # App Health's evidence blocks (dast, route_probe, prod_routes, ui_probe) are added by build_report
        # (_security_blocks: they read the criteria); no other category has them.
        "dast": None,
    }


def _blocker_texts(criteria: list | None, extra: list[str], scope: str) -> list[str]:
    """Unmet and unmeasured criteria, then other deterministic blockers; uncapped, unclipped."""
    if scope != "full":
        return []
    out: list[str] = []
    if criteria is None:
        out.append("Exit criteria were not evaluated for this run.")
    for c in sorted(criteria or [], key=_criterion_order):
        detail = clean_text(c.detail)
        if c.status == "not_met":
            out.append(f"{clean_text(c.label)}: {detail}" if detail else f"{clean_text(c.label)}: not met")
        elif c.status == "not_measured":
            out.append(f"{clean_text(c.label)}: not measured" + (f" ({detail})" if detail else ""))
    out += sorted(clean_text(b) for b in extra)
    return [redact_text(b) for b in dict.fromkeys(b for b in out if b)]


def _config_parts(notice: dict | None) -> tuple[dict | None, dict | None]:
    """(report["config"]: capped and display-ready, report["full"]["config"]: every item) from
    ReportInputs.config_notice, or (None, None) when it has nothing to say. Only each item's known
    fields are kept, so a secret's value can never ride along: a new setting is a name and a kind, and
    a proposed value is an ordinary entry's (one marked secret is dropped)."""
    full = _config_full(notice or {})
    if not any(full.values()):
        return None, None
    return _config_view(full), full


def _config_full(n: dict) -> dict:
    """report["full"]["config"]: every item of the config notice, only its known fields kept."""
    rows = lambda key: [x for x in n.get(key) or [] if isinstance(x, dict)]  # noqa: E731
    counted = lambda key: [{"name": _code(x.get("name"), None), "tests": _count(x.get("tests")) or 0} for x in rows(key)]  # noqa: E731
    return {
        "fill_in": counted("fill_in"),
        "set_secrets": counted("set_secrets"),
        "waiting_tests": [_code(t, None) for t in n.get("waiting_tests") or []],
        # Live fix 9: a test and its [config-unset:] names -- never a value.
        "not_applicable": [{"test": _code(x.get("test"), None), "names": [_code(name, None) for name in x.get("names") or []]}
                           for x in rows("not_applicable")],
        "new_settings": [{"name": _code(x.get("name"), None), "kind": "secret" if x.get("kind") == "secret" else "value"}
                         for x in rows("new_settings")],
        "proposed": [{"name": _code(x.get("name"), None), "value": _code(x.get("value"), None)}
                     for x in rows("proposed") if not x.get("secret")],
    }


def _config_view(full: dict) -> dict:
    """report["config"]: the full config notice capped and clipped for display."""
    def cap(items: list, limit: int) -> dict:
        """The first items up to the limit, plus how many more there were."""
        return {"items": items[:limit], "more": max(0, len(items) - limit)}

    return {
        **{key: cap([{**x, "name": clip_middle(x["name"], CONFIG_NAME_CHARS)} for x in full[key]], CONFIG_NAMES_MAX)
           for key in ("fill_in", "set_secrets")},
        # Every one, by name (spec Goal 8), collapsed in the render; only _fit ever trims it.
        "waiting_tests": {"items": [clip_middle(t, WAITING_TEST_CHARS) for t in full["waiting_tests"]], "more": 0,
                          "count": len(full["waiting_tests"])},
        # Every one too (live fix 9): what was excused because its setting is set.
        "not_applicable": {"items": [{"test": clip_middle(x["test"], WAITING_TEST_CHARS),
                                      "names": [clip_middle(name, CONFIG_NAME_CHARS) for name in x["names"]]}
                                     for x in full["not_applicable"]], "more": 0},
        # Every one too (I6): what each environment must carry before this change ships there.
        "new_settings": {"items": [{**x, "name": clip_middle(x["name"], CONFIG_NAME_CHARS)} for x in full["new_settings"]], "more": 0},
        "proposed": cap([{"name": clip_middle(x["name"], CONFIG_NAME_CHARS), "value": clip_middle(x["value"], CONFIG_VALUE_CHARS)}
                         for x in full["proposed"]], CONFIG_NAMES_MAX),
    }


def _criterion_dict(c: Any) -> dict:
    """An exit criterion as plain JSON: id, label, status, detail and items, every text cleaned and secrets
    redacted, item refs in sorted key order."""
    return {
        "id": str(c.id), "label": clean_text(c.label), "status": str(c.status), "detail": redact_text(clean_text(c.detail)),
        "items": [
            {"text": redact_text(clean_text(i.text)), "fixable": bool(i.fixable), "ref": {str(k): v for k, v in sorted(dict(i.ref).items())}}
            for i in c.items
        ],
    }


def verdict_with_pr(report: dict, pr_url: object) -> dict:
    """Return `report` with the live PR link added to a merge-ready verdict (the Report tab's source,
    sessions_api, injects the session row's `pr_url` here -- a stored model predates it, and the row
    is always current). A no-op unless the report has a merge-ready verdict and `pr_url` is a real
    http(s) link. The URL is scheme-checked, not just escaped: autoescape stops attribute breakout but
    not a `javascript:`/`data:` href. The only href on the page that does not come from `_links`."""
    verdict = report.get("verdict")
    if not isinstance(verdict, dict) or not verdict.get("merge_ready"):
        return report
    text = clean_text(pr_url)[:PR_URL_CHARS]
    try:
        parts = urlsplit(text)
    except ValueError:
        return report
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return report
    return {**report, "verdict": {**verdict, "pr_url": text}}


def _merge_ready(full: bool, inputs: ReportInputs, criteria: list | None, blockers: list[str]) -> bool:
    """Whether the report may say merge-ready: a full-scope report, a gate verdict of Yes, judged criteria and
    nothing blocking (fails closed)."""
    return (
        full and inputs.merge_ready is True and criteria is not None and not blockers
    )


def _report_categories(inputs: ReportInputs, section: dict, criteria: list | None, full: bool) -> dict:
    """The report's score categories as displayed: Code Health with its scan-policy block, and in the full scope
    App Health (with its evidence blocks) and Framework."""
    categories = {
        "code_health": _category_view(
            "code_health", section.get("category"), _code_health_issues(section.get("category")), code_health=section,
            generated_at=inputs.generated_at,
        ),
        "app_health": _category_view("app_health", inputs.app_health, _app_health_issues(criteria)) if full else None,
        "framework": _category_view("framework", inputs.framework, {"items": [], "more": 0}) if full else None,
    }
    if categories["app_health"] is not None and inputs.app_health is not None:
        categories["app_health"].update(_security_blocks(inputs.app_health, criteria))
    if (policy_block := _scan_policy_block(section)) is not None:
        categories["code_health"]["scan_policy"] = policy_block
    return categories


def _change_lists(change: dict) -> tuple[list[str], list[str] | None, list[str] | None]:
    """(delivered stories, new dependencies, carried-over AC ids): cleaned, de-duplicated, sorted."""
    stories = sorted(dict.fromkeys(clean_text(s) for s in change.get("delivered_stories") or [] if clean_text(s)))
    deps = change.get("new_dependencies")
    deps_sorted = sorted(dict.fromkeys(clean_text(d) for d in deps or [] if clean_text(d))) if deps is not None else None
    carried_ids = change.get("carried_over_ac_ids")  # None: not measured (distinct from [])
    carried = sorted(dict.fromkeys(clean_text(a) for a in carried_ids if clean_text(a))) if carried_ids is not None else None
    return stories, deps_sorted, carried


def _report_risks(risk_texts: Any, slots: Any, blockers: list[str], slot: Callable[[str], str]) -> list[str]:
    """The risk notes to show: the computed ones plus the model's, cleaned, dropping any that repeats a blocker."""
    blocker_set = set(blockers)
    risk_candidates = [*risk_texts, *[slot(r) for r in (slots.risk_notes if slots else ())]]
    return [r for r in (clean_text(x) for x in risk_candidates) if r and redact_text(r) not in blocker_set]


def _summary_view(slots: Any, slot: Callable[[str], str]) -> dict:
    """The model's title, change summary and setup notes, cleaned and clipped (readiness claims dropped while
    the verdict is No)."""
    return {
        "title": _text(slot(slots.title), TITLE_CHARS),
        "change_summary": _text(slot(slots.change_summary), SUMMARY_CHARS),
        "needs_setup": [t for t in (_text(slot(s), NEEDS_SETUP_CHARS) for s in slots.needs_setup[:NEEDS_SETUP_MAX]) if t],
    }


def _change_view(change: dict, stories: list[str], deps_sorted: list[str] | None, carried: list[str] | None) -> dict:
    """The change as displayed: file, line and commit counts, delivered stories, new dependencies and the
    carried-over count, lists capped."""
    delivered = change.get("delivered")
    return {
        "files": _count(change.get("files")),
        "additions": _count(change.get("additions")),
        "deletions": _count(change.get("deletions")),
        "commits": _count(change.get("commits")),
        "delivered": {
            "done": _count(delivered[0]) if delivered else None,
            "total": _count(delivered[1]) if delivered else None,
            **{("stories" if k == "items" else k): v for k, v in _capped(stories, STORIES_MAX, STORY_CHARS).items()},
        },
        "new_dependencies": {
            "count": len(deps_sorted) if deps_sorted is not None else None,
            **_capped(deps_sorted, NEW_DEPS_MAX, DEP_CHARS, code=True),
        },
        "carried_over": len(carried) if carried is not None else None,
    }


def _scores(categories: dict) -> list[dict]:
    """One row per category present: key, label, score, status and basis."""
    return [
        {"key": key, "label": c["label"], "score": c["score"], "status": c["status"], "basis": c["basis"]}
        for key, c in categories.items() if c is not None
    ]


def _criteria_view(criteria: list) -> dict:
    """The exit criteria as displayed: how many are met of those that apply, and one clipped row each."""
    return {
        "met": sum(1 for c in criteria if c.status == "met"),
        "total": sum(1 for c in criteria if c.status != "not_applicable"),
        "rows": [
            {"id": str(c.id), "label": _text(c.label, CRITERION_LABEL_CHARS), "status": str(c.status), "detail": _text(c.detail, BLOCKER_CHARS)}
            for c in criteria
        ],
    }


_GENERATOR_CHARS = 300  # a line the server wrote from fixed copy and a signed licensee name; clip guards only


def _generator_view(generator: dict | None) -> dict | None:
    """report["generator"]: provenance.report_generator's copy, cleaned and clipped (the licensee
    name comes from the license token). None: no generator meta or footer."""
    if not generator:
        return None
    stamp = generator.get("seat_stamp")
    return {
        "meta": _plain(generator.get("meta"), _GENERATOR_CHARS), "line": _plain(generator.get("line"), _GENERATOR_CHARS),
        "status": _plain(generator.get("status"), _GENERATOR_CHARS), "seat_stamp": _plain(stamp, _GENERATOR_CHARS) if stamp else None,
    }


def build_report(inputs: ReportInputs, *, scope: str) -> dict:
    """The report model (JSON). `scope="code"` builds the Code Health report only: no verdict,
    blockers, summary, change, risks or criteria, and only the Code Health category."""
    if scope not in ("code", "full"):
        raise ValueError(f"scope must be 'code' or 'full', not {scope!r}")
    full = scope == "full"
    section = inputs.code_health or {}
    criteria = sorted(inputs.criteria, key=_criterion_order) if inputs.criteria is not None else None

    blockers = _blocker_texts(criteria, inputs.extra_blockers, scope)
    merge_ready = _merge_ready(full, inputs, criteria, blockers)  # fail closed: the gate's verdict AND nothing blocking in what this report shows

    def _slot(text: str) -> str:
        """A model-written text as shown: as written when merge-ready, otherwise cleaned with any readiness
        claim dropped."""
        return text if merge_ready else _strip_readiness(clean_text(text))

    slots = inputs.slots if full else None
    categories = _report_categories(inputs, section, criteria, full)
    change = inputs.change or {}
    stories, deps_sorted, carried = _change_lists(change)

    config_view, config_full = _config_parts(inputs.config_notice) if full else (None, None)
    risks = _report_risks(inputs.risks, slots, blockers, _slot)

    report: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "score_version": SCORE_VERSION,
        "scope": scope,
        "header": _report_header(inputs, full),
        "verdict": {"merge_ready": merge_ready, "yolo": bool(inputs.yolo)} if full else None,
        "blockers": _capped(blockers, BLOCKERS_MAX, BLOCKER_CHARS) if full else None,
        "summary": _summary_view(slots, _slot) if slots else None,
        "change": _change_view(change, stories, deps_sorted, carried) if full else None,
        "scores": _scores(categories),
        "categories": categories,
        "risks": _capped(risks, RISKS_MAX, RISK_CHARS) if full else None,
        "config": config_view,
        "criteria": _criteria_view(criteria) if full and criteria is not None else None,
        "links": _links(inputs.owner, inputs.repo, inputs.artifacts_sha or inputs.sha, inputs.run_id, scope,
                        sbom=inputs.has_sbom, screenshots=inputs.has_screenshots),
        "generator": _generator_view(inputs.generator),
        "full": _full_part(inputs, section, full, blockers=blockers, carried=carried, deps_sorted=deps_sorted,
                           stories=stories, criteria=criteria, config_full=config_full),
    }
    return _fit(report)


def _report_header(inputs: ReportInputs, full: bool) -> dict:
    """The report header: where and when it was measured, and which report it is."""
    return {
        "owner": _plain(inputs.owner, OWNER_CHARS),
        "repo": _plain(inputs.repo, REPO_CHARS),
        "branch": _plain(inputs.branch, BRANCH_CHARS, middle=True),
        "sha": _plain(inputs.sha, SHA_CHARS),
        "generated_at": _plain(inputs.generated_at, 32),
        "scope_label": "Full report" if full else "Code Health report",
    }


def _full_part(
    inputs: ReportInputs, section: dict, full: bool, *, blockers: list[str], carried: list[str] | None,
    deps_sorted: list[str] | None, stories: list[str], criteria: list | None, config_full: dict | None,
) -> dict:
    """report["full"]: every blocker, change list, criterion and config item uncapped, plus the raw
    measures, settings and digests."""
    return {
        "blockers": blockers,
        "carried_over_ac_ids": carried or [],
        "new_dependencies": deps_sorted or [],
        "delivered_stories": stories,
        "criteria": [_criterion_dict(c) for c in criteria or []],
        "config": config_full,
        "raw": {
            "code_health": {"category": section.get("category"), "measure": section.get("raw")},
            **({"app_health": inputs.app_health, "framework": inputs.framework} if full else {}),
        },
        "settings": _settings(inputs, section, full),
        "digests": dict(section.get("digests") or {}),
    }


# --- render ------------------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _template():
    """The report's Jinja template, built once: autoescaped, strict about undefined values, whitespace-trimmed."""
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=True,  # explicit: select_autoescape would NOT escape a *.html.j2 file
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=False,
    )
    return env.get_template(_TEMPLATE_NAME)


def render_html(report: dict) -> str:
    """The report fragment: the PR body and the committed exit markdown files, byte for byte."""
    return _template().render(r=_with_config_defaults(report))


# The configuration section's lists (spec 2026-10-21 Goals 8-9, live fix 9), each {items, more}.
_CONFIG_LISTS = ("fill_in", "set_secrets", "waiting_tests", "not_applicable", "new_settings", "proposed")


def _with_config_defaults(report: dict) -> dict:
    """`report` with its configuration section complete: a report stored (dbo.metrics_reports, the
    Report tab) before the section or one of its lists existed -- or before waiting_tests' count --
    renders under StrictUndefined with each missing piece empty. A current report renders as built."""
    report = {**report, "generator": report.get("generator")}  # a report stored before the generator footer
    cfg = report.get("config")
    if not isinstance(cfg, dict):
        return {**report, "config": None}
    lists = {key: {"items": [], "more": 0, **(cfg.get(key) if isinstance(cfg.get(key), dict) else {})} for key in _CONFIG_LISTS}
    waiting = lists["waiting_tests"]
    waiting.setdefault("count", len(waiting["items"]) + (waiting["more"] or 0))
    return {**report, "config": {**cfg, **lists}}


_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
_STANDALONE_CSS = (
    ":root{color-scheme:light dark;--fg:#1f2328;--muted:#59636e;--bg:#ffffff;--line:#d1d9e0;--code:#f6f8fa;--link:#0969da}"
    "@media (prefers-color-scheme:dark){:root{--fg:#f0f6fc;--muted:#9198a1;--bg:#0d1117;--line:#3d444d;--code:#151b23;--link:#4493f8}}"
    "body{margin:0;padding:16px 20px;background:var(--bg);color:var(--fg);"
    "font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif}"
    "h2{font-size:20px;margin:0 0 8px}"
    "h3{font-size:16px;margin:20px 0 6px;padding-bottom:4px;border-bottom:1px solid var(--line)}"
    "table{border-collapse:collapse;margin:6px 0;width:100%}"
    "th,td{border:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top}"
    "th{color:var(--muted);font-weight:600}ul{margin:4px 0;padding-left:20px}"
    "code{background:var(--code);padding:1px 4px;border-radius:4px;font-size:12px;overflow-wrap:anywhere}"
    "a{color:var(--link)}details{margin:12px 0}summary{cursor:pointer;font-weight:600}"
)


def standalone_html(report: dict) -> str:
    """The fragment in a self-contained document: its own light/dark stylesheet and a CSP that
    allows no script, no network and no form. Served to the Report tab's sandboxed iframe and saved
    by downloads; the fragment itself is never inserted into the app's DOM."""
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"{_CSP}\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>Metrics Report</title>\n"
        f"<style>{_STANDALONE_CSS}</style>\n</head>\n<body>\n"
        + render_html(report)
        + "\n</body>\n</html>\n"
    )


def _shrinkable(report: dict) -> list[tuple[dict, str]]:
    """Capped lists, lowest priority first. Code Health issues go last: shrinking them would break
    light/full parity, so only a report that is still over the limit after everything else loses them."""
    change = report.get("change") or {}
    cats = report.get("categories") or {}
    cfg = report.get("config") or {}
    holders = [
        # The uncapped lists go first: report.json keeps every name, and the capped slots stay whole.
        (cfg.get("waiting_tests"), "items"),
        (cfg.get("not_applicable"), "items"),
        (cfg.get("new_settings"), "items"),
        # Then the security-check evidence rows (plan rev 4 C): report.json's raw App Health keeps them all.
        *(((((cats.get("app_health") or {}).get(block) or {}).get(rows)), "items")
          for block, rows in (("route_probe", "rows"), ("prod_routes", "rows"), ("ui_probe", "rows"), ("dast", "unseen"))),
        (report.get("risks"), "items"),
        (cfg.get("proposed"), "items"),
        (cfg.get("set_secrets"), "items"),
        (cfg.get("fill_in"), "items"),
        (change.get("new_dependencies"), "items"),
        (change.get("delivered"), "stories"),
        ((cats.get("app_health") or {}).get("issues"), "items"),
        (report.get("blockers"), "items"),
        ((cats.get("code_health") or {}).get("issues"), "items"),
    ]
    return [(h, k) for h, k in holders if h]


def _size(report: dict) -> int:
    """The render's UTF-8 byte count: never below its characters or its UTF-16 units."""
    return len(render_html(report).encode("utf-8"))


def _fit(report: dict) -> dict:
    """Over the PR-body limit, drop list items deterministically, lowest-priority slot first, counting
    each into its "+N more". Never cuts the HTML. Defense in depth (spec 3.3) for the capped slots;
    the uncapped waiting-test and new-setting lists (spec 2026-10-21 Goals 8-9) reach it on their own."""
    size = _size(report)
    if size <= _PR_BODY_LIMIT:
        return report
    logger.error("metrics report: %d bytes exceeds the %d-character PR body limit -- shrinking lists", size, _PR_BODY_LIMIT)
    for holder, key in _shrinkable(report):
        # The longest prefix of this list that fits, found by bisection (a few renders, not one per
        # dropped item: the waiting-test list can be long); the dropped ones count into "+N more".
        items, more = list(holder[key]), holder["more"]
        lo, hi = 0, len(items)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            holder[key], holder["more"] = items[:mid], more + len(items) - mid
            if _size(report) <= _PR_BODY_LIMIT:
                lo = mid
            else:
                hi = mid - 1
        holder[key], holder["more"] = items[:lo], more + len(items) - lo
        if _size(report) <= _PR_BODY_LIMIT:
            return report
    logger.error("metrics report: still over the PR body limit after shrinking every capped list")
    return report


# --- self-check -------------------------------------------------------------------------------

_CRITERION_IDS = ("0", "1", "2", "3", "4", "5", "6a", "6b", "7", "8", "9", "10", "11", "12", "13", "14")


def _demo_category(key: str, label: str, n_rows: int, text: str, n_issues: int) -> dict:
    """Self-check fixture: a measured category with the given rows, issues and a context list past its cap,
    every text set to text."""
    return {
        "key": key, "label": label, "score": 81, "status": "measured", "basis": text,
        "rows": [
            {"key": f"r{i}", "label": text, "value": text, "score": 90, "status": "measured", "scored": True}
            for i in range(n_rows)
        ],
        "issues": {"items": [f"{text} {i}" for i in range(n_issues)], "more": 0},
        "context": [{"label": text, "value": text} for _ in range(CONTEXT_MAX + 2)],
    }


def _demo_inputs(text: str = "x", n: int = 3, *, scope: str = "full", **overrides: Any) -> ReportInputs:
    """Every untrusted slot filled with `text` and every list `n` long. Owner and repo stay at
    GitHub's maximum lengths in GitHub's own character set (they also feed the links)."""
    from . import code_health
    from .exit_criteria import CriterionItem, CriterionResult

    category = _demo_category("code_health", "Code Health", 4, text, n)
    # Shaped as T4 builds it: the top issues already capped and clipped, the rest counted.
    category["issues"] = {
        "items": [clip(f"{text} {i}", code_health.ISSUE_CHARS) for i in range(min(n, code_health.TOP_ISSUES))],
        "more": max(0, n - code_health.TOP_ISSUES),
    }
    section = {
        "sha": "a" * 40, "scanned_at": "2026-10-08T00:00:00Z", "digests": {"toolchain": "b" * 64, "settings": "c" * 64},
        "category": category,
        "findings": [], "gating_findings": [], "tools": [], "degraded": [text],
        "settings": {"HEALTH_WEIGHT_SECURITY": 0.55},  # scan-time value, deliberately not today's default
    }
    criteria = [
        CriterionResult(i, f"{text} {i}", "not_met", text, tuple(CriterionItem(f"{text} {j}", True, {"path": text}) for j in range(n)))
        for i in _CRITERION_IDS
    ]
    def _demo_inputs_rest() -> ReportInputs:
        """Builds the worst-case ReportInputs from the slot values prepared above and returns them."""
        base: dict[str, Any] = {
            "owner": "o" * OWNER_CHARS, "repo": "r" * REPO_CHARS, "branch": text, "sha": "a" * 40,
            "generated_at": "2026-10-08T12:00:00Z", "scope": scope, "yolo": True, "code_health": section,
            "app_health": _demo_category("app_health", "App Health", 6, text, n),
            "framework": _demo_category("framework", "Framework Effectiveness", 2, text, n),
            "criteria": criteria, "merge_ready": False,
            "slots": ModelSlots(text, text, tuple(f"{text}s{i}" for i in range(n)), tuple(f"{text}m{i}" for i in range(n))),
            "change": {
                "files": 10**9, "additions": 10**9, "deletions": 10**9, "commits": 10**9, "delivered": (10**6, 10**6),
                "delivered_stories": [f"{text}{i}" for i in range(n)], "new_dependencies": [f"{text}{i}" for i in range(n)],
                "carried_over_ac_ids": [f"US-{i:04d}.1" for i in range(n)],
            },
            "risks": [f"{text}r{i}" for i in range(n)], "extra_blockers": [f"{text}b{i}" for i in range(n)],
            "run_id": "abcd1234",
            "config_notice": {
                "fill_in": [{"name": f"{text}{i}", "tests": i} for i in range(n)],
                "set_secrets": [{"name": f"{text}s{i}", "tests": i} for i in range(n)],
                "waiting_tests": [f"{text}w{i}" for i in range(n)],
                "not_applicable": [{"test": f"{text}n{i}", "names": [f"{text}{i}"]} for i in range(n)],
                "new_settings": [{"name": f"{text}{i}", "kind": "value"} for i in range(n)],
                "proposed": [{"name": f"{text}{i}", "value": f"{text}v{i}"} for i in range(n)],
            },
        }
        return ReportInputs(**{**base, **overrides})
    return _demo_inputs_rest()


def _demo_digest() -> str:
    """sha256 of a full render whose list inputs come out of sets, so their order depends on
    PYTHONHASHSEED -- _demo runs this under several seeds in subprocesses and compares."""
    import hashlib

    plain = _demo_inputs("Fix the thing", 3)
    inputs = _demo_inputs(
        "Fix the thing", 3,
        change={
            **plain.change,
            "new_dependencies": list({f"pkg-{c}@1.0.{i}" for i, c in enumerate("qwertyuiopasdfgh")}),
            "carried_over_ac_ids": list({f"US-{i:04d}.2" for i in range(40)}),
            "delivered_stories": list({f"US-{i:04d} Story {i}" for i in range(12)}),
        },
        extra_blockers=list({"zeta blocker", "alpha blocker", "mid blocker"}),
    )
    return hashlib.sha256(render_html(build_report(inputs, scope="full")).encode("utf-8")).hexdigest()


def _demo() -> None:
    """`cd agent && uv run python -m src.metrics_report`."""
    CriterionItem: Any
    WJ: Any
    all_met: Any
    app: Any
    app_inputs: Any
    bare: Any
    base: Any
    big: Any
    checked: Any
    cjk_emoji: Any
    clean_scan: Any
    crit: Any
    fill: Any
    html_of: Any
    inputs: Any
    json: Any
    labels: Any
    light_report: Any
    linked: Any
    logged: Any
    me: Any
    mock: Any
    news: Any
    none_left: Any
    notice: Any
    o: Any
    os: Any
    out: Any
    plain: Any
    probe: Any
    quiet: Any
    r: Any
    random: Any
    ready: Any
    renders: Any
    replace: Any
    report_scores: Any
    scope: Any
    shrunk: Any
    small: Any
    subprocess: Any
    sys: Any
    def _s01_size_bound_spec_3_3_every_sl() -> None:
        """Self-check: the size bound with every slot at its cap in both scopes, and the designed score rows
        never cut."""
        nonlocal app_inputs, checked, cjk_emoji, clean_scan, crit, fill, html_of, inputs, json, me, mock, os, out, probe, random, renders, replace, report_scores, scope, shrunk, subprocess, sys
        import json
        import os
        import random
        import subprocess
        import sys
        from dataclasses import replace
        from unittest import mock

        me = sys.modules[__name__]
        renders = []

        def html_of(inputs: ReportInputs, scope: str = "full") -> str:
            """Builds and renders the report for the inputs, keeping the render for later checks."""
            out = render_html(build_report(inputs, scope=scope))
            renders.append(out)
            return out

        # --- size bound (spec 3.3): every slot at its cap with worst-case text, both scopes. The full
        # scope's waiting-test and new-setting lists are uncapped (spec 2026-10-21 Goals 8-9: every one by
        # name), so there the bound is the PR body limit itself, held by _fit -- in UTF-8 bytes, which bound
        # the characters and UTF-16 units too; the code scope's is a test constant sized from this worst case.
        light_max = 10_000
        cjk_emoji = chr(0x6F22) + chr(0x5B57) + chr(0x1F642)  # CJK and an astral emoji
        for fill in ("&" * 600, "&\"'<>" * 120, cjk_emoji * 200):
            for scope, bound in (("full", _PR_BODY_LIMIT), ("code", light_max)):
                inputs = _demo_inputs(fill, 300, scope=scope)
                with mock.patch.object(me.logger, "error"):  # the full worst case takes the shrink path
                    shrunk = build_report(inputs, scope=scope)
                out = render_html(shrunk)
                renders.append(out)
                assert len(out) <= bound, (scope, fill[:5], len(out))
                assert len(out.encode("utf-8")) <= bound, (scope, fill[:5], len(out.encode("utf-8")))
                assert len(out.encode("utf-16-le")) // 2 <= bound, (scope, fill[:5], "utf-16 units")
                if scope == "full":  # the uncapped lists gave way first; every capped slot is as without them
                    uncapped = ("waiting_tests", "not_applicable", "new_settings")
                    whole = build_report(replace(inputs, config_notice={**inputs.config_notice, **{k: [] for k in uncapped}}), scope=scope)
                    assert shrunk["config"]["waiting_tests"]["more"] > 0 and "every name is in report.json" in out, fill[:5]
                    assert all(shrunk[k] == whole[k] for k in ("blockers", "risks", "change", "categories", "summary")), fill[:5]
                    assert {k: v for k, v in shrunk["config"].items() if k not in uncapped} == {
                        k: v for k, v in whole["config"].items() if k not in uncapped}, fill[:5]

        def _s01_size_bound_spec_3_3_every_sl_rest() -> None:
            """The designed row values (report_scores' own strings, long realistic numbers) are never cut."""
            nonlocal app_inputs, checked, clean_scan, crit, probe, report_scores
            # --- the designed row values (report_scores' own strings, long realistic numbers) are never cut. ---
            from . import repo_scan, report_scores

            by_sev = {"critical": 0, "high": 12, "medium": 340, "low": 1500, "info": 0}
            metrics = {"complexity": {"mean_ccn": 12.34, "max_ccn": 123}, "duplication": {"percent": 12.3},
                       "documentation": {"python_docstring_coverage_percent": 20.0}}
            designed = [
                report_scores.code_health_category(
                    repo_scan.health_score(security_by_severity=by_sev, security_measured=True, maintainability_count=1234,
                                           metrics=metrics, kloc=kloc, coverage_fraction=1.0),
                    metrics, [], 0, tools=[{"name": n, "status": "failed" if kloc is None and n == "scc" else "ok"}
                                           for n in ("lizard", "jscpd", "interrogate", "nosem", "scc")],
                )
                for kloc in (0.0, 12345.6, None)  # None: scc failed, so the kloc reads unmeasured
            ]
            stress_alerts = [
                {"rule_id": "10038", "name": f"Alert {i}", "risk": r, "confidence": "High", "cwe": None, "solution": "",
                 "instances": [{"method": "GET", "url": f"http://x/p{i}", "path": f"/p{i}", "param": "", "attack": "", "evidence": ""}]}
                for i, r in enumerate(("High", "Medium", "Low", "Informational") * 999)
            ]
            designed.append(report_scores.app_health_category({
                "coverage": {"line": 100.0, "branch": 100.0}, "pass_rate_pct": 100.0, "route_security": "violation",
                "a11y": 100, "perf": 100, "ui_app": True, "startable": True, "quarantined_flaky": 999,
                "dast_applies": True,
                "dast": {"status": "complete", "boot": "production", "passes": ["anonymous"],
                         "filtered": stress_alerts, "alerts": stress_alerts},
                # 999 found-but-fixed titles (none match the final scan's paths), to stress the resolved cap.
                "dast_ever_blocking": {f"{i} GET /gone{i}": f"Fixed alert {i} GET /gone{i}" for i in range(999)},
            }))
            designed.append(report_scores.framework_category({"delivered": 1000, "total": 1000, "first_pass": 1000, "stages": 1000}))
            for category in designed:
                view = _category_view(category["key"], category, {"items": [], "more": 0})
                assert [r["value"] for r in view["rows"]] == [r["value"] for r in category["rows"]], view["rows"]

            # DAST block (P5 display; plan 2026-11-02 rev 4 C) renders: open + filtered tables, the
            # found-but-fixed list, each list capped with "+N more". The stress app_health has 3996 alerts
            # (open and filtered) and 999 fixed.
            dast_html = html_of(_demo_inputs("x", 3, app_health=designed[-2]))
            assert "<summary><b>DAST scan (ZAP, production boot)</b>: " in dast_html and "<b>Open alerts</b>" in dast_html, "DAST block"
            assert "<th>Risk</th><th>Alert</th><th>Location</th><th>Count</th>" in dast_html, "alert table head"
            assert "<b>Found and fixed during this run</b>" in dast_html, "found-but-fixed list"
            assert f"+{3996 - DAST_ALERTS_MAX} more" in dast_html, "open/filtered capped"
            assert f"+{999 - DAST_RESOLVED_MAX} more" in dast_html, "resolved capped"
            # The light (code) report has no App Health, so no security block.
            assert "<summary><b>" not in html_of(_demo_inputs("x", 3, scope="code", app_health=None), "code")

            # --- the security-check evidence blocks (plan rev 4 C): shown even when everything passed. ---
            from .exit_criteria import CriterionResult

            def crit(cid: str, status: str, detail: str) -> Any:
                """An exit-criterion result fixture with no items."""
                return CriterionResult(cid, f"c{cid}", status, detail, ())

            probe = report_scores.route_probe_detail({
                "run_id": "r1", "probed": 2, "dropped_over_cap": 0, "spa_shell": False, "anonymous_routes": ["/health"],
                "verdicts": [
                    {"route": "/notes", "url": "http://localhost:3000/notes", "method": "GET", "status": 200,
                     "final_url": "https://localhost:9400/t/authorize?state=s3cr3t", "allowlisted": False, "verdict": "protected"},
                    {"route": "POST /api/notes", "url": "http://localhost:5000/api/notes", "method": "POST", "status": 500,
                     "final_url": "http://localhost:5000/api/notes", "allowlisted": False, "verdict": "error"}]},
                enforced=True, run_id="r1")
            checked = report_scores.prod_routes_detail({"status": "complete", "probed": 2, "over_cap": 0, "reason": "", "rows": [
                {"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/", "source": "launch", "status": 200,
                 "final": "http://127.0.0.1:3100/", "verdict": "ok"},
                {"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/n/abc", "source": "spec", "status": 500,
                 "final": "http://127.0.0.1:3100/n/abc", "verdict": "error"}]})
            clean_scan = {"status": "complete", "boot": "production", "passes": ["anonymous", "signed-in"], "alerts": [],
                          "filtered": [], "targets": [{"origin": "http://127.0.0.1:3000", "tier": "ui"}], "seed_count": 5,
                          "mapped": {"http://127.0.0.1:3000": 9}, "unseen": ["http://127.0.0.1:3000/gone"]}
            app_inputs = {"coverage": {"line": 100.0, "branch": 100.0}, "pass_rate_pct": 100.0, "route_security": "error",
                          "a11y": 100, "perf": 100, "ui_app": True, "startable": True, "dast_applies": True}
        _s01_size_bound_spec_3_3_every_sl_rest()
    _s01_size_bound_spec_3_3_every_sl()
    def _s02_the_ui_probe_s_block_per_vie() -> None:
        """Self-check: the UI-probe, route-probe, production-boot and DAST evidence blocks, including scans
        recorded before a field existed and nothing recorded at all."""
        nonlocal app, bare, fill, linked, out, ready
        ui_run = report_scores.ui_probe_detail({
            "status": "failed", "routes_checked": 3, "over_cap": 4, "blocking": [{}, {}], "advisory": [{}],
            "viewports": [{"viewport": "320x640", "status": "failed", "measured": 3, "blocking": 2, "advisory": 0},
                          {"viewport": "768x1024", "status": "passed", "measured": 2, "blocking": 0, "advisory": 1},
                          {"viewport": "1280x800", "status": "not_measured", "measured": 0, "blocking": 0, "advisory": 0}],
            "screenshots": [{"route": "/dashboard", "viewport": "320x640", "path": ".ai-dev-workflow/history/r1-screens/ui-probe-dashboard-320x640.png"}],
            "errors": [f"/r{i} at 320x640: HTTP 500" for i in range(CONTEXT_MAX + 2)],
            "notices": ["Brand asset 'logo' (https://x.example/l.png) was not used: fetch failed"]})
        app = report_scores.app_health_category({**app_inputs, "dast": clean_scan, "route_probe": probe, "prod_routes": checked, "ui_probe": ui_run})
        crits = [crit("7", "not_met", "access control errors found: 1 route(s) errored signed out"),
                 crit("13", "met", "High 0, Medium 0, Low 0, Info 0"),
                 crit("14", "not_met", "2 blocking, 1 advisory on 3 route(s)")]
        out = html_of(_demo_inputs("x", 3, app_health=app, criteria=crits))
        assert "<summary><b>Route access probe (signed out, development boot)</b>: access control errors found" in out, out
        assert "protected (sign-in required)" in out and "ERROR: failed before auth" in out, "verdict labels"
        assert "https://localhost:9400/t/authorize" in out and "s3cr3t" not in out, "final URL cut to origin + path"
        assert "Public by design (anonymous allowlist): /health" in out, out
        assert "<summary><b>Production route check (production boot)</b>: 2 request(s) on 1 tier(s): 1 ok, 1 broken" in out, out
        assert "BROKEN" in out and "test suite" in out, "route-check labels"
        assert _ROUTE_SOURCES["rule_write"] == "plan access rule (non-GET)" and _ROUTE_SOURCES["api"] == "launch API route"
        assert "<summary><b>DAST scan (ZAP, production boot)</b>: High 0, Medium 0, Low 0, Info 0" in out, out
        assert "No alerts raised" in out and "Passes finished: anonymous, signed-in" in out, out
        # The UI probe's block: per-viewport verdicts, the counts, the failing screenshots, what went unscanned.
        assert "<summary><b>Runtime UI probe (responsive and brand, production boot)</b>: 2 blocking, 1 advisory on 3 route(s)" in out, out
        assert "<code>320x640</code></td><td>FAIL</td><td>3</td><td>2</td><td>0</td>" in out, out
        assert "<code>768x1024</code></td><td>pass</td><td>2</td><td>0</td><td>1</td>" in out, out
        assert "<code>1280x800</code></td><td>not measured (no route scanned)</td><td>0</td>" in out, out
        assert "3 route(s) scanned: 2 blocking, 1 advisory finding(s)" in out, out
        assert "4 more over the cap (AIDW_E2E_ROUTES_MAX), not scanned" in out, out
        assert "Screenshot of /dashboard at 320x640: ui-probe-dashboard-320x640.png" in out, out
        assert "Not scanned: /r0 at 320x640: HTTP 500" in out and "+2 more not scanned" in out, out
        assert "Brand asset &#39;logo&#39; (https://x.example/l.png) was not used: fetch failed" in out, "a green probe still names what it could not check"
        none_yet = html_of(_demo_inputs("x", 3, app_health=report_scores.app_health_category(app_inputs), criteria=[
            crit("14", "not_measured", "runtime UI probe not measured: no route could be scanned")]))
        assert "</b>: runtime UI probe not measured: no route could be scanned" in none_yet, "a probe that measured nothing says why"
        assert "http://127.0.0.1:3000 (ui): 9 URL(s) mapped" in out and "4 of 5 seeded routes are in ZAP&#39;s site tree" in out, out
        assert "<code>http://127.0.0.1:3000/gone</code>" in out, "the seed ZAP never reached is named"
        # A scan recorded before coverage was (run 9's): it says so, never "0 seeded routes".
        older = {k: v for k, v in clean_scan.items() if k not in ("targets", "seed_count", "mapped", "unseen")}
        def _s02_the_ui_probe_s_block_per_vie_rest() -> None:
            """Checks a DAST scan that predates coverage recording, and every evidence block rendered with nothing recorded."""
            nonlocal bare, fill, linked, ready
            old_scan = html_of(_demo_inputs("x", 3, app_health=report_scores.app_health_category({**app_inputs, "dast": older}), criteria=crits))
            assert "Seeded routes and mapped URLs: not recorded (this scan predates coverage recording)" in old_scan, old_scan
            # Nothing recorded: each block still renders, its summary saying why (its criterion's own words).
            bare_app = report_scores.app_health_category({**app_inputs, "route_security": "not_measured", "dast": None})
            bare = html_of(_demo_inputs("x", 3, app_health=bare_app, criteria=[
                crit("7", "not_measured", "access control not verified: e2e was skipped, so the signed-out probe did not run (x)"),
                crit("13", "not_measured", "dynamic security scan not run: the production boot failed")]))
            assert "<b>Route access probe (signed out, development boot)</b>: access control not verified: e2e was skipped" in bare
            assert "<b>Production route check (production boot)</b>: not run in this lap" in bare, bare
            assert "<b>DAST scan (ZAP, production boot)</b>: dynamic security scan not run: the production boot failed" in bare, bare
            failed = report_scores.app_health_category({**app_inputs, "prod_routes": report_scores.prod_routes_detail(
                {"status": "failed", "reason": "no production boot to scan (failed)", "rows": []})})
            assert "</b>: not run: no production boot to scan (failed)" in html_of(_demo_inputs("x", 3, app_health=failed, criteria=crits))
            # Final review C1: tiers that booted for development were not checked -- the block says which.
            unchecked = report_scores.app_health_category({**app_inputs, "prod_routes": report_scores.prod_routes_detail(
                {**checked, "rows": checked["rows"], "unchecked_tiers": ["apps/web"], "status": "complete", "probed": 2})})
            assert "Not checked (no production build, booted for development): apps/web" in html_of(
                _demo_inputs("x", 3, app_health=unchecked, criteria=crits))
            absent = report_scores.app_health_category({**app_inputs, "prod_routes": report_scores.prod_routes_detail(
                {**checked, "rows": [{**checked["rows"][0], "status": 404, "verdict": "absent"}]})})
            assert "not found on any tier (not blocking)" in html_of(_demo_inputs("x", 3, app_health=absent, criteria=crits))
            # Final review M7: a judged App Health stored before this deploy (the report gate's copy, reused at
            # finalize) carries the old DAST shape -- it must not read "Status: failed / Passes finished: none".
            old_shape = {**app, "dast": {k: app["dast"][k] for k in ("open", "filtered", "resolved")}}
            judged_old = html_of(_demo_inputs("x", 3, app_health=old_shape, criteria=crits))
            assert "Status: failed" not in judged_old and "Passes finished: none" not in judged_old, judged_old
            # Backward compatibility: a model stored before these fields (no route_probe / prod_routes, the
            # old DAST shape -- run 9's) still renders through standalone_html under StrictUndefined.
            legacy = build_report(_demo_inputs("x", 3, app_health=app, criteria=crits), scope="full")
            legacy_app = legacy["categories"]["app_health"]
            legacy_app.pop("route_probe"), legacy_app.pop("prod_routes"), legacy_app.pop("ui_probe")
            legacy_app["dast"] = {k: legacy_app["dast"][k] for k in ("open", "filtered", "resolved")}
            old = render_html(legacy)
            assert "<summary>DAST alerts" in old and "Route access probe" not in old and "Runtime UI probe" not in old, "old models render as they did"
            for cat in legacy["categories"].values():
                if cat is not None:
                    cat.pop("dast", None)
            assert "<summary>DAST alerts" not in render_html(legacy), "and with no DAST key at all"
            # The metrics-exit prompt gets each block's title and summary, never its rows.
            pv = prompt_view(build_report(_demo_inputs("x", 3, app_health=app, criteria=crits), scope="full"))
            assert "full" not in pv and all(set(pv["categories"]["app_health"][k]) == {"title", "summary"}
                                            for k in ("route_probe", "prod_routes", "ui_probe", "dast")), pv["categories"]["app_health"]
            # Size (spec 3.3): 300 evidence rows per block of worst-case text still fit the PR-body limit --
            # the evidence rows give way (counted in "+N more"; every row stays in report.json).
            for fill in ("&" * 600, cjk_emoji * 200):
                big_probe = {**probe, "rows": [{**probe["rows"][1], "route": fill, "url": fill, "final": fill}] * 300}
                big_check = {**checked, "rows": [{**checked["rows"][1], "path": fill, "origin": fill}] * 300}
                big_scan = {**clean_scan, "unseen": [fill] * 300, "mapped": {fill: 1}, "targets": [{"origin": fill, "tier": "ui"}]}
                big_app = report_scores.app_health_category({**app_inputs, "dast": big_scan, "route_probe": big_probe, "prod_routes": big_check})
                with mock.patch.object(me.logger, "error"):
                    fitted = build_report(_demo_inputs(fill, 300, app_health=big_app), scope="full")
                rendered = render_html(fitted)
                assert len(rendered.encode("utf-8")) <= _PR_BODY_LIMIT, (fill[:3], len(rendered.encode("utf-8")))
                assert fitted["categories"]["app_health"]["route_probe"]["rows"]["more"] > 0, "evidence rows gave way"

            # Verdict PR link (the Report tab's one live touch, injected by sessions_api from the session row):
            # added only to a merge-ready verdict with a real http(s) URL, scheme-checked, rendered under an
            # is-defined guard so a model without it never raises.
            ready = {**build_report(_demo_inputs("x", 3), scope="full"), "verdict": {"merge_ready": True, "yolo": False}}
            linked = verdict_with_pr(ready, "https://github.com/o/r/pull/25")
        _s02_the_ui_probe_s_block_per_vie_rest()
    _s02_the_ui_probe_s_block_per_vie()
    def _s03_structure_3_and_300_of_every() -> None:
        """Self-check: the PR link on the verdict, the same skeleton for 3 and 300 items, deterministic bytes,
        escaping of every untrusted slot, and links when no SBOM was produced."""
        nonlocal base, big, labels, o, out, scope, small
        assert linked["verdict"]["pr_url"] == "https://github.com/o/r/pull/25" and ready["verdict"].get("pr_url") is None
        assert 'href="https://github.com/o/r/pull/25"' in render_html(linked), "the PR link renders on the verdict"
        assert "Pull request:" not in render_html(ready), "no link, and no StrictUndefined raise, without injection"
        assert verdict_with_pr({**ready, "verdict": {"merge_ready": False}}, "https://x/p")["verdict"].get("pr_url") is None
        assert verdict_with_pr({**ready, "verdict": "nope"}, "https://x/p")["verdict"] == "nope", "non-dict verdict untouched"
        for bad in ("javascript:alert(1)", "data:text/html,x", "ftp://x/p", "/o/r/pull/1", "", None):
            assert verdict_with_pr(ready, bad) is ready, bad  # scheme/host check rejects -> same object, no link

        # --- structure: 3 and 300 of everything render the same skeleton; "+N more" counts the rest. ---
        def skeleton(out: str) -> list[str]:
            """The rendered report's structural tags in order."""
            return re.findall(r"<(h2|h3|table|tr|details|summary|ul)\b", out)

        small = build_report(_demo_inputs("x", 3), scope="full")
        big = build_report(_demo_inputs("x", 300), scope="full")
        assert skeleton(render_html(small)) == skeleton(render_html(big))
        assert big["change"]["new_dependencies"] == {"count": 300, "items": ["x0", "x1", "x10"], "more": 297}
        assert big["change"]["delivered"]["more"] == 297 and len(big["change"]["delivered"]["stories"]) == STORIES_MAX
        assert len(big["blockers"]["items"]) == BLOCKERS_MAX and big["blockers"]["more"] == len(_CRITERION_IDS) + 300 - BLOCKERS_MAX
        big_issues = _demo_inputs("x", 300).code_health["category"]["issues"]
        assert big["categories"]["code_health"]["issues"] == {
            "items": [{"text": t, "code": ""} for t in big_issues["items"]], "more": big_issues["more"],
        }, "Code Health issues are rendered as given (T4 capped them)"
        assert big["categories"]["app_health"]["issues"] == {
            "items": [{"text": "", "code": f"x {j}"} for j in range(3)], "more": 297,
        }, "App Health issues: its unmet criteria's items, deduplicated, capped like Code Health's"
        assert len(big["full"]["carried_over_ac_ids"]) == 300 and big["change"]["carried_over"] == 300
        assert len(big["full"]["blockers"]) == len(_CRITERION_IDS) + 300, "the JSON keeps every blocker, uncapped"
        assert [r["id"] for r in big["criteria"]["rows"]] == list(_CRITERION_IDS), "criteria sort by numeric id"

        # --- determinism: same inputs, shuffled equal-key inputs, other hash seeds -> same bytes. ---
        base = _demo_inputs("Fix", 5)
        assert html_of(base) == html_of(base)
        rng = random.Random(7)
        shuffled = replace(
            base,
            criteria=rng.sample(base.criteria, len(base.criteria)),
            extra_blockers=rng.sample(base.extra_blockers, len(base.extra_blockers)),
            change={
                **base.change,
                "delivered_stories": rng.sample(base.change["delivered_stories"], 5),
                "new_dependencies": rng.sample(base.change["new_dependencies"], 5),
                "carried_over_ac_ids": rng.sample(base.change["carried_over_ac_ids"], 5),
            },
        )
        assert html_of(shuffled) == html_of(base), "a shuffled input changed the output"
        agent_dir = Path(__file__).resolve().parents[1]
        digests = {
            subprocess.run(
                [sys.executable, "-c", "from src.metrics_report import _demo_digest; print(_demo_digest())"],
                cwd=agent_dir, env={**os.environ, "PYTHONHASHSEED": seed}, capture_output=True, text=True, check=True,
            ).stdout.strip()
            for seed in ("0", "1", "4242")
        }
        def _s03_structure_3_and_300_of_every_rest() -> None:
            """Checks the render is independent of PYTHONHASHSEED, then that every untrusted slot is escaped."""
            nonlocal labels, o, out, scope
            assert digests == {_demo_digest()}, f"output depends on PYTHONHASHSEED: {digests}"

            # --- escaping: every untrusted slot, text and attribute contexts, and the href allowlist. ---
            evil = "\"><img src=x onerror=alert(1)> javascript:alert(1) 'q' & <b>"
            out = html_of(_demo_inputs(evil, 3, owner='o"x', repo="r<y", run_id='r"1'))
            with mock.patch.object(config, "AIDW_APP_PUBLIC_URL", ""):
                out_code = html_of(_demo_inputs(evil, 3, scope="code", owner='o"x', repo="r<y", run_id="job/../x?y"), "code")
            allowed = {"h2", "h3", "table", "tr", "th", "td", "ul", "li", "b", "i", "code", "a", "details", "summary"}
            for o, prefix in ((out, "https://github.com/"), (out_code, "/api/health-reports/")):
                tags = set(re.findall(r"</?([a-zA-Z0-9]+)", o))
                assert "<img" not in o and tags <= allowed, tags - allowed
                anchors = re.findall(r"<a [^>]*>", o)
                assert anchors and all(
                    re.fullmatch(r'<a href="[^"<>]*" target="_blank" rel="noopener noreferrer">', a) for a in anchors
                ), anchors
                hrefs = re.findall(r'href="([^"]*)"', o)
                assert all(h.startswith(prefix) and "javascript:" not in h for h in hrefs), hrefs
            assert "/o%22x/r%3Cy/blob/" in out and "r%221-findings.sarif" in out, "owner/repo/run id percent-encoded"
            assert "/api/health-reports/job%2F..%2Fx%3Fy?format=sarif" in out_code
            assert _links("o", "r", "abc", "r1", "full")[3]["href"] == "https://github.com/o/r/tree/abc/.ai-dev-workflow/history/r1-screens"
            pinned = build_report(replace(base, artifacts_sha="f" * 40), scope="full")["links"]
            assert {link["href"].split("/")[6] for link in pinned} == {"f" * 40}, "links use the artifacts commit"
            # No SBOM produced: no SBOM link to 404, in either scope; every other link stays.
            for scope in ("full", "code"):
                labels = [link["label"] for link in build_report(replace(base, artifacts_sha="f" * 40, has_sbom=False), scope=scope)["links"]]
                assert "SBOM" not in labels and "Findings (SARIF)" in labels, (scope, labels)
        _s03_structure_3_and_300_of_every_rest()
    _s03_structure_3_and_300_of_every()
    def _s04_no_screenshots_committed_no() -> None:
        """Self-check: links when no screenshots were committed, absolute light links, nothing marked safe, and
        the text rules (mentions neutralized, bidi stripped, secrets redacted, grapheme-safe clips, readiness
        claims dropped)."""
        nonlocal CriterionItem, WJ, all_met, app, labels, o, ready
        # No screenshots committed: no Screenshots tree link to 404; every other link stays.
        labels = [link["label"] for link in build_report(replace(base, artifacts_sha="f" * 40, has_screenshots=False), scope="full")["links"]]
        assert "Screenshots" not in labels and {"SBOM", "report.json"} <= set(labels), labels
        # Light links are absolute under AIDW_APP_PUBLIC_URL (spec 3.1 #12: a downloaded report's links work);
        # a value that is not an http(s) origin is logged and ignored, never put into an href.
        for origin, want in (("https://aidw.example.com/", "https://aidw.example.com/api/"), ("javascript:alert(1)//", "/api/")):
            with mock.patch.object(config, "AIDW_APP_PUBLIC_URL", origin), mock.patch.object(me.logger, "warning") as warned:
                assert _links("o", "r", "s", "j", "code")[0]["href"] == want + "health-reports/j?format=sarif", origin
            assert warned.called == want.startswith("/"), origin

        # --- nothing is ever marked safe. ---
        banned = ("|" + "safe", "Mark" + "up(", "autoescape " + "false")
        for source in (_TEMPLATE_DIR / _TEMPLATE_NAME, Path(__file__)):
            text = source.read_text(encoding="utf-8")
            assert not any(b in text for b in banned), f"{source.name} disables escaping"

        # --- text: mentions/closing keywords neutralized, bidi/zero-width stripped, secrets redacted,
        # grapheme-safe clip, readiness claims dropped while the verdict is No. ---
        token = "ghp_" + "x1Y2z3" * 8
        RLO, ZWSP, ACUTE = chr(0x202E), chr(0x200B), chr(0x0301)  # bidi override, zero-width space, combining acute
        slots = ModelSlots(
            ("q" + ACUTE) * 60,
            f"Thanks @octocat, fixes #12. Ready to merge now. Hidden{RLO}dir{ZWSP} {token}.",
            ("Set AZURE_TENANT_ID",), ("All checks pass and it is safe to merge.", "Admin role lingers ~1h."),
        )
        report = build_report(replace(base, slots=slots, risks=[]), scope="full")
        o = render_html(report)
        assert "@octocat" not in o and "fixes #12" not in o and "#12" not in o
        assert RLO not in o and ZWSP not in o and token not in o and "&lt;redacted&gt;" in o
        def _s04_no_screenshots_committed_no_rest() -> None:
            """Checks the summary title's clipping and mention-neutralising, and located issue text in the code-health rows."""
            nonlocal CriterionItem, WJ, all_met, app, o, ready
            assert "Ready to merge now" not in o and "safe to merge" not in o and "Admin role lingers" in o
            assert report["summary"]["title"].endswith(ACUTE + chr(0x2026)), "a clip split a letter from its combining mark"
            WJ = chr(0x2060)  # word joiner: report_text.neutralize_github's insert
            loud = build_report(replace(base, slots=ModelSlots("@a #1 " * 20, "s", (), ())), scope="full")["summary"]["title"]
            assert len(loud) <= TITLE_CHARS and loud.startswith(f"@{WJ}a #{WJ}1"), "neutralize runs before the clip: the cap holds"
            located = {**base.code_health, "category": {
                **base.code_health["category"], "issues": {"items": ["[high] Fixes #12 for @bob @ src/@scope/a.ts:12"], "more": 4},
            }}
            o = render_html(build_report(replace(base, code_health=located), scope="full"))
            assert f"<li>[high] F{WJ}ixes #{WJ}12 for @{WJ}bob @ <code>src/@scope/a.ts:12</code></li>" in o, "location in <code>, as is"
            assert "<li>+4 more</li>" in o
            all_met = [replace(c, status="met") for c in base.criteria]
            ready = build_report(replace(base, slots=slots, merge_ready=True, extra_blockers=[], criteria=all_met), scope="full")
            assert ready["verdict"]["merge_ready"] is True and "Ready to merge now" in ready["summary"]["change_summary"]

            # --- fail closed; every blocker shown once. ---
            no_criteria = build_report(replace(base, criteria=None, merge_ready=True), scope="full")
            assert no_criteria["verdict"]["merge_ready"] is False
            assert no_criteria["blockers"]["items"][0] == "Exit criteria were not evaluated for this run."
            assert build_report(replace(base, criteria=all_met, merge_ready=True, extra_blockers=["exit report generation failed"]), scope="full")["verdict"]["merge_ready"] is False
            assert build_report(replace(base, criteria=all_met, merge_ready=False, extra_blockers=[]), scope="full")["verdict"]["merge_ready"] is False
            dup = build_report(
                replace(base, criteria=all_met, extra_blockers=["Coverage 90% < 95%"], risks=["Coverage 90% < 95%", "other risk"], slots=None),
                scope="full",
            )
            assert dup["blockers"]["items"] == ["Coverage 90% < 95%"] and dup["risks"]["items"] == ["other risk"], dup["risks"]
            assert dup["summary"] is None and "Not written: the metrics-exit model did not run" in render_html(dup)

            # --- n/a vs not measured, in rows, scores and criteria; a missing category still renders. ---
            app = _demo_category("app_health", "App Health", 0, "v", 0)
            app["rows"] = [
                {"key": "route_security", "label": "Route security", "value": "n/a", "score": None, "status": "not_applicable", "scored": True},
                {"key": "a11y", "label": "Accessibility", "value": "no score", "score": None, "status": "not_measured", "scored": True},
                # Display-only (P5): the scan's counts, never a subscore.
                report_scores._dast_row({"status": "complete", "boot": "production", "alerts": [{"risk": "Medium"}], "filtered": [{}]}, True),  # noqa: SLF001
                {"key": "perf", "label": "Performance", "value": "44", "score": 44, "status": "measured", "scored": False},
            ]
            app.update(score=None, status="not_measured")
            mixed = [replace(c, status=s) for c, s in zip(base.criteria, ("not_applicable", "not_measured", *(["met"] * 13)))]
            o = render_html(build_report(replace(base, app_health=app, framework=None, criteria=mixed), scope="full"))
            assert "<td>Route security</td><td>n/a</td><td>n/a</td>" in o
            assert "<td>Accessibility</td><td>no score</td><td>not measured</td>" in o
            assert "<td>DAST</td><td>High 0, Medium 1, Low 0, Info 0; 1 filtered</td><td>context, not scored</td>" in o, o
            assert "<td>Performance</td><td>44</td><td>context, not scored</td>" in o
            assert "<td>App Health</td><td>not measured</td>" in o
            assert "<h3>Framework Effectiveness</h3>" in o and "not measured in this run" in o
            assert "<summary>13 of 14 criteria met</summary>" in o
            assert re.search(r"<td>0</td><td>[^<]*</td><td>n/a</td>", o) and re.search(r"<td>1</td><td>[^<]*</td><td>not measured</td>", o)

            # --- App Health top issues: the items of its not-met criteria only (1 is Code Health's), in criterion order. ---
            from .exit_criteria import CriterionItem
        _s04_no_screenshots_committed_no_rest()
    _s04_no_screenshots_committed_no()
    def _s05_parity_the_same_cached_secti() -> None:
        """Self-check: the same cached Code Health section renders identically in both scopes, and a report with
        no measurement at all still renders, verdict No."""
        nonlocal bare, inputs, light_report, none_left, o, r

        picked = [
            replace(c, items=(CriterionItem(f"apps/web/{c.id}.ts: line 50.0%", True, {}),)) if c.id in ("1", "3", "8") else replace(c, status="met")
            for c in reversed(base.criteria)
        ]
        o = render_html(build_report(replace(base, criteria=picked), scope="full"))
        assert "<li><code>apps/web/3.ts: line 50.0%</code></li>\n<li><code>apps/web/8.ts: line 50.0%</code></li>\n</ul>" in o
        assert "apps/web/1.ts" not in o

        # --- parity: the same cached section renders byte-identical Code Health in both scopes. ---
        def code_health_block(o: str) -> str:
            """The Code Health part of a rendered report."""
            match = re.search(r"<h3>Code Health</h3>.*?(?=<h3>)", o, re.DOTALL)
            assert match, "no Code Health block"
            return match.group(0)

        light = replace(base, scope="code", app_health=None, framework=None, criteria=None, slots=None, change=None, risks=[], extra_blockers=[])
        assert code_health_block(html_of(base)) == code_health_block(html_of(light, "code"))
        light_report = build_report(light, scope="code")
        assert light_report["verdict"] is None and light_report["blockers"] is None and light_report["criteria"] is None
        assert [s["key"] for s in light_report["scores"]] == ["code_health"] and len(light_report["links"]) == 2

        # --- no measurement at all (T11's degraded fallback; merge ruling 55): an empty Code Health section, no
        # sha, no criteria. Still one report: Code Health "not measured", verdict No, no /blob/None/ links. ---
        bare = replace(
            base, sha=None, code_health={}, app_health=None, framework=None, criteria=None, merge_ready=False, slots=None,
            change=None, risks=[], extra_blockers=["exit report generation failed: boom"],
        )
        bare_report = build_report(bare, scope="full")
        o = html_of(bare)
        assert bare_report["verdict"]["merge_ready"] is False and bare_report["links"] == []
        assert bare_report["blockers"]["items"] == ["Exit criteria were not evaluated for this run.", "exit report generation failed: boom"]
        assert "<td>Code Health</td><td>not measured</td>" in o and "<h3>Code Health</h3>" in o and "<code>None</code>" not in o
        def _s05_parity_the_same_cached_secti_rest() -> None:
            """Checks unmeasured inputs read "not measured": the commit, every fixed row and the unmeasured categories."""
            nonlocal inputs, none_left, r
            assert "<td>Code Health</td><td>not measured</td>" in html_of(replace(bare, scope="code", extra_blockers=[]), "code")
            # A missing commit reads "not measured", never an empty <code></code>.
            assert "commit not measured" in o and "<code></code>" not in o and bare_report["header"]["sha"] == ""
            # A missing category still shows its fixed rows, each "not measured" (spec 3.1: a row is never
            # omitted), and an unmeasured category never claims "No open issues".
            for label in ("Security", "Complexity", "Duplication", "Maintainability", "Test coverage", "Test pass rate",
                          "Route security", "Accessibility", "Delivery", "First-pass rate"):
                assert f"<td>{label}</td><td>not measured</td><td>not measured</td>" in o, label
            for label in ("DAST", "Performance"):
                assert f"<td>{label}</td><td>not measured</td><td>context, not scored</td>" in o, label
            assert "No open issues" not in o and o.count("<li>Open issues: not measured</li>") == 2, o
            light_bare = html_of(replace(bare, scope="code", extra_blockers=[]), "code")
            assert "<td>Maintainability</td><td>not measured</td><td>not measured</td>" in light_bare and "No open issues" not in light_bare
            measured_clean = {**base.code_health, "category": {**base.code_health["category"], "issues": {"items": [], "more": 0}}}
            assert "<li>No open issues</li>" in html_of(replace(base, code_health=measured_clean)), "a measured category with none says so"
            # A scan policy is disclosed: every scope, its count and its reason, as a Code Health context row.
            _scoped = {**base.code_health, "scoped": [
                {"tool": "bandit", "rule_id": "B6*", "paths": ["agent"], "reason": "the agent execs tools", "count": 45},
                {"tool": "eslint-security", "rule_id": "security/detect-object-injection", "paths": [], "reason": "tooling scripts", "count": 0},
            ]}
            _scoped_html = html_of(replace(base, code_health=_scoped))
            assert "<summary><b>Scan policy</b>: 2 declared scope(s) took 45 finding(s) out of the score</summary>" in _scoped_html, _scoped_html
            assert "<tr><td><code>bandit</code></td><td><code>B6*</code></td><td><code>agent</code></td><td>45</td><td>the agent execs tools</td></tr>" in _scoped_html
            assert "<td><code>whole repository</code></td><td>0</td>" in _scoped_html, "a zero-count scope is still disclosed"
            assert "Scan policy" not in html_of(base), "no policy, no block"
            assert build_report(replace(base, code_health=_scoped), scope="code")["categories"]["code_health"]["scan_policy"]["rows"]["more"] == 0, "the light report carries it too"
            # --- the vulnerability data's date, and its age once past SCAN_DATA_MAX_AGE_DAYS (base: 2026-10-08) ---
            with mock.patch.object(config, "SCAN_DATA_MAX_AGE_DAYS", 14):
                assert "<li>Vulnerability data: as of 2026-10-01</li>" in html_of(
                    replace(base, code_health={**base.code_health, "vulnerability_data_as_of": "2026-10-01"}))
                assert "<li>Vulnerability data: as of 2026-09-01 (37 days old)</li>" in html_of(
                    replace(base, code_health={**base.code_health, "vulnerability_data_as_of": "2026-09-01"}), scope="code")
            assert "Vulnerability data:" not in html_of(base), "no recorded date, no row"

            # --- carried over: None (no change facts, key absent) is "not measured"; [] is a measured 0. The JSON
            # list stays a list either way (T10's prompt and T11 read it). ---
            unmeasured = {k: v for k, v in base.change.items() if k != "carried_over_ac_ids"}
            for inputs in (replace(base, change=None), replace(base, change=unmeasured), bare):
                r = build_report(inputs, scope="full")
                assert r["change"]["carried_over"] is None and r["full"]["carried_over_ac_ids"] == []
                assert "<li>Carried over: not measured</li>" in html_of(inputs) and "0 not delivered" not in renders[-1]
            none_left = build_report(replace(base, change={**base.change, "carried_over_ac_ids": []}), scope="full")
        _s05_parity_the_same_cached_secti_rest()
    _s05_parity_the_same_cached_secti()
    def _s06_new_dependencies_are_identif() -> None:
        """Self-check: new dependencies as code, and the configuration notice (fill in, secrets, waiting and
        not-applicable tests, new settings)."""
        nonlocal news, notice, o, quiet
        assert none_left["change"]["carried_over"] == 0 and "<li>Carried over: 0 not delivered</li>" in render_html(none_left)

        # --- new dependencies are identifiers in <code>: never neutralized, middle-clipped (the version survives). ---
        long_dep = "@scope/" + ".".join(["part"] * 16) + "@9.9.9"  # dotted: no 40-char run for redaction
        o = html_of(replace(base, change={**base.change, "new_dependencies": ["@auth/core@0.1.0", long_dep]}))
        assert "<li>New dependency: <code>@auth/core@0.1.0</code></li>" in o and WJ not in o
        assert re.search(r"<li>New dependency: <code>@scope/[a-z.]+" + chr(0x2026) + r"[a-z.]+@9\.9\.9</code></li>", o), "middle clip"

        # --- configuration notice (spec Goals 8-9): the four items, each name in <code>; a secret by name
        # only. A run whose only failures wait on config is still merge-ready, and says what to fill in. ---
        notice = {
            "fill_in": [{"name": "EMAIL_API_KEY", "tests": 2}, {"name": "MAIL_FROM", "tests": 1}],
            "waiting_tests": ["[US-0001.1][config:EMAIL_API_KEY] sends", "[US-0002.1][config:EMAIL_API_KEY] banner"],
            "new_settings": [{"name": "EMAIL_API_KEY", "kind": "secret"}, {"name": "PAGE_SIZE", "kind": "value"}],
            "proposed": [{"name": "PAGE_SIZE", "value": "20"}],
        }
        cfg = build_report(replace(base, criteria=all_met, merge_ready=True, extra_blockers=[], config_notice=notice), scope="full")
        o = html_of(replace(base, criteria=all_met, merge_ready=True, extra_blockers=[], config_notice=notice))
        assert cfg["verdict"]["merge_ready"] is True and "<b>Yes</b>" in o
        for heading in ("Fill in or confirm before these tests can pass", "New settings this change needs in your environments",
                        "Values proposed by the AI"):
            assert f"<b>{heading}</b>" in o, heading
        assert "<details>\n<summary>Tests waiting on config: 2 " in o, "every waiting test, collapsed"
        assert "<li><code>EMAIL_API_KEY</code>: 2 waiting tests</li>" in o and "<li><code>MAIL_FROM</code>: 1 waiting test</li>" in o, o
        assert "<li><code>[US-0002.1][config:EMAIL_API_KEY] banner</code></li>" in o
        assert "<li><code>EMAIL_API_KEY</code> (secret)</li>" in o and "<li><code>PAGE_SIZE</code> (value)</li>" in o
        assert "<li><code>PAGE_SIZE</code> = <code>20</code></li>" in o and "must exist in the app's own environments" in o
        assert cfg["full"]["config"] == {**notice, "set_secrets": [], "not_applicable": []}, "the JSON keeps every item, uncapped"
        # Live fix 9: the tests not applicable while their setting is set -- their own short list, each test
        # with its setting names (never a value), every one by name like the waiting tests.
        share = "[US-0006.2][config-unset:LINK_SIGNING_SECRET] shows the not-configured notice"
        na_notice = {**notice, "not_applicable": [{"test": share, "names": ["LINK_SIGNING_SECRET", "MAIL_FROM"]}]}
        o = html_of(replace(base, criteria=all_met, merge_ready=True, extra_blockers=[], config_notice=na_notice))
        assert "<b>Not applicable while set</b>" in o and f"<li><code>{share}</code> (LINK_SIGNING_SECRET, MAIL_FROM)</li>" in o, o
        na_report = build_report(replace(base, config_notice={"not_applicable": na_notice["not_applicable"]}), scope="full")
        assert na_report["full"]["config"]["not_applicable"] == na_notice["not_applicable"] and na_report["config"] is not None
        def _s06_new_dependencies_are_identif_rest() -> None:
            """I2: a secret that is set never sits under "fill in": it has its own line, saying why its tests
            still wait (only the running app gets a secret) -- each with its waiting-test count."""
            nonlocal news, o, quiet
            # I2: a secret that is set never sits under "fill in": it has its own line, saying why its tests
            # still wait (only the running app gets a secret) -- each with its waiting-test count.
            split = {**notice, "fill_in": [{"name": "MAIL_FROM", "tests": 1}], "set_secrets": [{"name": "EMAIL_API_KEY", "tests": 2}]}
            o = html_of(replace(base, config_notice=split))
            fill_at, set_at = o.index("<b>Fill in or confirm before these tests can pass</b>"), o.index(
                "<b>Set, but unit and integration tests never receive secrets</b>")
            assert "only the running app" in o and "<li><code>EMAIL_API_KEY</code>: 2 waiting tests</li>" in o[set_at:], o
            assert "EMAIL_API_KEY" not in o[fill_at:set_at] and "<li><code>MAIL_FROM</code>: 1 waiting test</li>" in o[fill_at:set_at], o
            assert build_report(replace(base, config_notice=split), scope="full")["full"]["config"]["set_secrets"] == split["set_secrets"]
            # A secret's value never reaches the notice, even handed one by mistake: secrets render by name only.
            leaky = {**notice, "new_settings": [{"name": "STRIPE_API_KEY", "kind": "secret", "value": "sk_live_leak"}],
                     "proposed": [{"name": "STRIPE_API_KEY", "value": "sk_live_leak", "secret": True}]}
            o = html_of(replace(base, config_notice=leaky))
            assert "sk_live_leak" not in o and "sk_live_leak" not in json.dumps(build_report(replace(base, config_notice=leaky), scope="full")), o
            # Nothing waiting, nothing new, nothing proposed: no section at all.
            quiet = replace(base, config_notice=None)
            assert build_report(quiet, scope="full")["config"] is None and "<h3>Configuration</h3>" not in html_of(quiet)
            empty = {"fill_in": [], "set_secrets": [], "waiting_tests": [], "new_settings": [], "proposed": []}
            assert build_report(replace(base, config_notice=empty), scope="full")["config"] is None
            assert build_report(replace(base, config_notice=notice), scope="code")["config"] is None, "code scope: no notice"
            # Every waiting test by name (spec Goal 8): 40 of them all render, under the PR body limit.
            forty = [f"[US-{i:04d}.1][config:EMAIL_API_KEY] sends the receipt for order kind {i}" for i in range(40)]
            listed = build_report(replace(base, config_notice={**notice, "waiting_tests": forty}), scope="full")
            o = render_html(listed)
            assert all(f"<li><code>{t}</code></li>" in o for t in forty) and len(o.encode("utf-8")) <= _PR_BODY_LIMIT, len(o)
            assert listed["config"]["waiting_tests"] == {"items": forty, "more": 0, "count": 40} and "Tests waiting on config: 40 " in o
            # I6: every new setting this change needs, by name -- uncapped like the waiting tests.
            news = [{"name": f"SETTING_{i:02d}", "kind": "secret" if i % 2 else "value"} for i in range(40)]
            listed = build_report(replace(base, config_notice={**notice, "new_settings": news}), scope="full")
            o = render_html(listed)
            assert listed["config"]["new_settings"] == {"items": news, "more": 0}, listed["config"]["new_settings"]
        _s06_new_dependencies_are_identif_rest()
    _s06_new_dependencies_are_identif()
    def _s07_past_the_other_lists_caps_n() -> None:
        """Self-check: +N more past each list's cap, stored reports missing newer keys still render, GitHub's
        HTML-block rules, and the plain-JSON model."""
        nonlocal logged, o, plain, shrunk
        assert all(f"<li><code>{x['name']}</code> ({x['kind']})</li>" in o for x in news) and len(o.encode("utf-8")) <= _PR_BODY_LIMIT
        # Past the other lists' caps: "+N more" in the render, every item in the JSON.
        many = {**notice, "proposed": [{"name": f"K{i}", "value": "v"} for i in range(CONFIG_NAMES_MAX + 3)]}
        capped = build_report(replace(base, config_notice=many), scope="full")
        assert capped["config"]["proposed"]["more"] == 3 and len(capped["full"]["config"]["proposed"]) == CONFIG_NAMES_MAX + 3
        assert "<li>+3 more</li>" in render_html(capped)
        # Stored reports (dbo.metrics_reports, which the Report tab renders) from before a config key
        # existed still render under StrictUndefined: the section arrived over several changes (the whole
        # section, then set_secrets, the waiting count, not_applicable) -- each missing piece reads empty.
        stored = json.loads(json.dumps(build_report(replace(base, config_notice=notice), scope="full")))
        assert "<h3>Configuration</h3>" not in standalone_html({k: v for k, v in stored.items() if k != "config"})
        first_shape = {**stored, "config": {**{k: stored["config"][k] for k in ("fill_in", "new_settings", "proposed")},
                                            "waiting_tests": {"items": stored["config"]["waiting_tests"]["items"], "more": 1}}}
        o = standalone_html(first_shape)
        assert "Tests waiting on config: 3 " in o and "Not applicable while set" not in o and "<b>Fill in or confirm" in o, o
        def _s07_past_the_other_lists_caps_n_rest() -> None:
            """Checks a stored report missing a config list still renders, then GitHub's HTML-block rules on every render."""
            nonlocal logged, o, plain, shrunk
            for missing in ("fill_in", "set_secrets", "waiting_tests", "not_applicable", "new_settings", "proposed"):
                assert "<h3>Configuration</h3>" in standalone_html({**stored, "config": {k: v for k, v in stored["config"].items() if k != missing}}), missing
            assert render_html(stored) == render_html(build_report(replace(base, config_notice=notice), scope="full")), "a current report renders as before"

            # --- GitHub HTML-block rules hold for every render above. ---
            for o in renders:
                assert "\n\n" not in o and not any(line.startswith("    ") or not line.strip() for line in o.splitlines())

            # --- the model is plain JSON; versions and the settings snapshot are in it. ---
            assert json.loads(json.dumps(big, sort_keys=True)) == big
            assert big["schema_version"] == REPORT_SCHEMA_VERSION and big["score_version"] == SCORE_VERSION
            # Settings: Code Health's from its section (scan time), Framework's live, the judged ones the gate's when given.
            assert set(big["full"]["settings"]) == {"HEALTH_WEIGHT_SECURITY", *_JUDGED_SETTINGS, *_FRAMEWORK_SETTINGS}
            assert big["full"]["settings"]["HEALTH_WEIGHT_SECURITY"] == 0.55 and light_report["full"]["settings"] == {"HEALTH_WEIGHT_SECURITY": 0.55}
            gate_judged = {**judged_settings(), "AIDW_APP_HEALTH_FLOOR": 7}
            assert build_report(replace(base, judged_settings=gate_judged), scope="full")["full"]["settings"]["AIDW_APP_HEALTH_FLOOR"] == 7

            # --- an old-shape draft is absent; a new-shape one converts. ---
            assert model_slots({"merge_ready": True, "pr_title": "t", "pr_description_markdown": "d"}) is None
            assert model_slots(None) is None
            assert model_slots({"pr_title": "T", "change_summary": "S", "needs_setup": ["a"], "risk_notes": ["b"]}) == ModelSlots("T", "S", ("a",), ("b",))

            # --- standalone: own light/dark stylesheet, the CSP, the same fragment, no script. ---
            doc = standalone_html(small)
            assert render_html(small) in doc and f'content="{_CSP}"' in doc and "prefers-color-scheme:dark" in doc
            assert "<script" not in doc.lower()

            # --- shrink: past the limit, lowest-priority list first (the uncapped waiting-test list, then the
            # risks); HTML never cut. ---
            plain = build_report(base, scope="full")
            with mock.patch.object(me, "_PR_BODY_LIMIT", len(render_html(plain)) - 10), mock.patch.object(me.logger, "error") as logged:
                shrunk = build_report(base, scope="full")
        _s07_past_the_other_lists_caps_n_rest()
    _s07_past_the_other_lists_caps_n()
    def _s08() -> None:
        """Self-check: fitting under the PR body limit trims the configuration list and then the risks, never
        the Code Health issues; the generator meta and footer render only when given, escaped, and a report
        stored before them renders as before."""
        assert shrunk["config"]["waiting_tests"]["more"] >= 1 and shrunk["risks"] == plain["risks"], shrunk["config"]["waiting_tests"]
        assert shrunk["categories"]["code_health"]["issues"] == plain["categories"]["code_health"]["issues"]
        assert logged.called and render_html(shrunk).endswith("</ul>")
        quiet_plain = build_report(quiet, scope="full")
        with mock.patch.object(me, "_PR_BODY_LIMIT", len(render_html(quiet_plain)) - 10), mock.patch.object(me.logger, "error"):
            quiet_shrunk = build_report(quiet, scope="full")
        assert len(quiet_shrunk["risks"]["items"]) == RISKS_MAX - 1 and quiet_shrunk["risks"]["more"] == quiet_plain["risks"]["more"] + 1

        # --- the generator meta and footer (design T): the server's copy, escaped, only when given. ---
        gen = {"meta": "ratifyr · Bancroftway Systems; provenance=0123456789ab; license=licensed",
               "line": "generator: ratifyr · Bancroftway Systems · provenance 0123456789ab",
               "status": "Licensed to <Acme & Co>", "seat_stamp": "12 of 10 seats used this month: more than the license covers."}
        g_out = render_html(build_report(replace(base, generator=gen), scope="full"))
        assert '<meta name="generator" content="ratifyr · Bancroftway Systems; provenance=0123456789ab; license=licensed">' in g_out
        assert "<li><i>Licensed to &lt;Acme &amp; Co&gt;</i></li>" in g_out and "more than the license covers" in g_out
        # The PR body IS this HTML (exit_nodes passes render_html's output), so the PR carries the line too.
        assert "<li><i>generator: ratifyr · Bancroftway Systems · provenance 0123456789ab</i></li>" in g_out
        kept = {"h2", "h3", "table", "tr", "th", "td", "ul", "li", "b", "i", "code", "a", "details", "summary", "meta"}
        assert set(re.findall(r"</?([a-zA-Z0-9]+)", g_out)) <= kept and "\n\n" not in g_out
        no_gen = render_html(build_report(base, scope="full"))
        assert 'name="generator"' not in no_gen and "provenance" not in no_gen
        stored_before = build_report(base, scope="full")
        stored_before.pop("generator")
        assert render_html(stored_before) == no_gen, "a report stored before the footer renders as before"

        print("metrics_report self-check: ok")
    _s08()


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.metrics_report
    _demo()
