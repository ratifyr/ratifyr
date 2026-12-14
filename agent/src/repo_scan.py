"""Deterministic repository health scan: one engine, several callers.

Runs a licence-vetted, offline tool set inside the sandbox, normalizes every result into the one
`Finding` vocabulary defined by sarif.py, **deduplicates across tools**, and
assembles a single structured report suitable for a repo metrics/health dashboard.

Callers select a subset with `profile=` (or an explicit `tools=`):

    quality     -> scc, lizard, jscpd, interrogate, dotnet-docs   (quality-remediation)
    security    -> semgrep, trivy, gitleaks, osv-scanner, checkov (security-remediation)
    full        -> those plus git churn/ownership and syft (SBOM) (baseline node, metrics-report)
    code_health -> the static tools that run nothing from the repo (code_health.compute_code_health,
                   on a clean extraction of one commit: `run_repo_scan(root=...)`)

Licence ground rule (the sandbox image ships to SaaS AND on-prem customers, so every tool here is
REDISTRIBUTED): tools are invoked unmodified as subprocesses and shipped as binaries inside a
container image -- mere aggregation. Copyleft is therefore a compliance obligation (ship the licence
text under /licenses/<tool>/, keep notices, point at pinned upstream source -- see
scripts/image-notices/sandbox.md), not contamination. What DOES exclude a tool: no
redistribution grant at all, or terms forbidding "as a service" use (the official semgrep-rules pack
died on exactly that clause and was replaced by MIT community packs -- see the Dockerfile). semgrep's
engine is LGPL-2.1 and recorded as `permissive: false` in `tools[]`, an honest record, not a bar.
TruffleHog (AGPL-3.0, policy) and SonarQube (server) stay rejected; hercules, Dependency-Check,
Grype, detect-secrets, Nuclei, pmd, radon, scancode stay rejected as redundant or out of scope.
ZAP (Apache-2.0) ships in the image but is not one of this scan's tools: it scans the RUNNING app,
so the e2e stage runs it (zap_plan, zap_report; exit criterion 13), and its findings (category
"dast") stay out of this report and Code Health;
hadolint/shellcheck (GPL-3.0, fine to ship with notices) are deferred on value, not licence.
Syft was originally rejected here too ("redundant with Trivy's own SBOM mode") but is now
included as a dedicated tool: Syft is Anchore's purpose-built SBOM cataloger with materially deeper
per-ecosystem coverage than Trivy's SBOM-as-a-byproduct mode, and its output is large enough
(cyclonedx-json, one entry per dependency) that it is persisted as its own artifact
(`SBOM_PATH`) rather than folded into `metrics`, which flows into an 8000-char-truncated LLM
prompt elsewhere in the pipeline. Checkov's `misconfig` findings and interrogate's/dotnet-docs'
`maintainability`/documentation signal reuse `SECURITY_CATEGORIES`/`QUALITY_CATEGORIES` below --
no separate gate code needed for either. OpenSSF Scorecard was evaluated and NOT added: it needs a
live GitHub/GitLab token at scan time, after the untrusted target repo is already checked out --
this sandbox deliberately deletes its one-shot git token before any repo-supplied code executes
(see agent/sandbox-image/local_docker.py), and Scorecard would reintroduce exactly the credential
exposure that design prevents. Revisit only with an explicit scoped-token plan.

Determinism: every command is prefixed `LC_ALL=C`, vulnerability databases are baked into the
image and never updated at scan time, findings are sorted before serialization, and `content_hash`
covers findings + metrics only -- never `generated_at` or per-tool durations. Two runs over an
unchanged worktree in the same image must produce the same `content_hash`.

Dashboard findings carry `tools` (the corroborating sources) so the exit report's findings table can
show who said what, and `actionable` (the fix-everything contract: every severity, application code
only, quality debt only when introduced by this pipeline -- see `is_gating`'s floor="info" use in
`to_dashboard_dict`). Gate callers still read `ScanReport.findings` directly, where
`Finding.to_dict()` carries the richer `tool`/`sources` pair.

Verification status: the pure half (parsers, dedup, severity normalization, scoring, diff) has an
assert-based self-check, runnable with `uv run python -m src.repo_scan`. The sandbox-I/O half has
NOT been exercised against a real container, and the lizard CSV column order and the osv-scanner
v2 subcommand flags are encoded from documentation, not from observed output -- both are pinned by
fixtures in `_demo()` so a mismatch shows up as a parse failure rather than silent zeros.
"""

from __future__ import annotations

import asyncio
import contextlib
import csv
import hashlib
import io
import json
import logging
import math
import os
import re
import shlex
import time
import types
from collections import Counter
from dataclasses import dataclass, replace
from datetime import date, datetime, timezone
from fnmatch import fnmatchcase
from functools import partial
from typing import Any, Callable, Iterable, Mapping, Sequence

from langchain_core.runnables import RunnableConfig

from . import config as workflow_config
from . import run_activity
from .gates import design_static_checks, quick_scan, sast_parsers
from .gates.remediation_evaluate_checks import is_bypass_rule, is_platform_artifact_rule
from .sarif import Finding, parse_sarif
from .severity import SEMGREP_SEVERITY_MAP, SEVERITY_ORDER, meets_or_exceeds
from .tree_build_lock import FLOCK, with_tree_build_lock

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1

BASELINE_PATH = ".ai-dev-workflow/repo-scan-baseline.json"
LATEST_PATH = ".ai-dev-workflow/repo-scan-latest.json"
DELTA_PATH = ".ai-dev-workflow/repo-scan-delta.json"
# Syft's full cyclonedx-json output (one entry per dependency) is too large for the metrics dict --
# see the module docstring's SBOM paragraph -- so it is persisted here instead, exactly like the
# three paths above.
SBOM_PATH = ".ai-dev-workflow/sbom.json"
# The SBOM as it stood at the baseline scan, so supply_chain_diff has a "before" to compare
# against -- SBOM_PATH itself is overwritten by every subsequent scan.
SBOM_BASELINE_PATH = ".ai-dev-workflow/sbom-baseline.json"

# Where ratifyr/images' codescan image keeps its scanners -- the scan box runs that image
# (sandbox/scan_box.py); the sandbox image copies the quick checks' share. Image facts, not tunables.
SCANNER_TOOLS_DIR = "/opt/ratifyr/tools"
CODESCAN_DIR = "/opt/ratifyr/codescan"
# codescan's eslint-security toolchain (config + its own node_modules, no .bin links); its tools run
# under the image's /usr/local/bin/node (codescan's own node; the sandbox's newest).
LINT_DIR = f"{CODESCAN_DIR}/lint"
NODE = "/usr/local/bin/node"
# codescan's MIT semgrep rule packs and the baked offline OSV database. Overridable so a
# differently-built image can move them without a code change.
SEMGREP_RULES_DIR = os.environ.get("AIDW_SEMGREP_RULES_DIR", f"{CODESCAN_DIR}/semgrep-rules")
OSV_DB_DIR = os.environ.get("AIDW_OSV_DB_DIR", "/opt/ratifyr/data/osv")
# Fresher vulnerability data (sandbox/scan_data.py): the scan box's read-only scan-data volume once a
# refresh has filled it, else the scan image's baked copy. Chosen by presence where the scanner runs --
# never by container env, which a platform exec's clean environment (R3) never sees -- so the agent's
# scans and the platform's trivy version probe (the recorded db_version) read the same database.
_SCAN_DATA_CURRENT = "/opt/aidw/scandata/current"


def _scan_data_dir(subdir: str, baked: str) -> str:
    """Shell text for a scanner's data directory, expanded in the sandbox. Pure."""
    fresh = f"{_SCAN_DATA_CURRENT}/{subdir}"
    return f'"$([ -d {fresh} ] && echo {fresh} || echo {baked})"'


OSV_DB_DIR_SH = _scan_data_dir("osv-db", OSV_DB_DIR)
# trivy's too: codescan bakes a ready cache dir. A scan with no database at either place fails with
# this reason instead of scanning blind.
TRIVY_DB_DIR = _scan_data_dir("trivy-cache", "/opt/ratifyr/data/trivy")
TRIVY_CACHE_ARG = f"--cache-dir {TRIVY_DB_DIR}"
TRIVY_NO_DB = ("no trivy vulnerability database: neither the scan image nor its scan-data volume holds one "
               "(sandbox/scan_data.py; the agent log names why)")
_TRIVY_DB_GUARD = f'[ -s {TRIVY_DB_DIR}/db/metadata.json ] || {{ echo "{TRIVY_NO_DB}"; exit 3; }}; '
OSV_DB_ARG = f"--local-db-path {OSV_DB_DIR_SH}"

# Thresholds -- centralized into config.py during the Org Settings migration (this file is
# agent-side-only, not one of the sandbox-copied "pure" modules, so its settings are safe for
# the live per-session tier). MAX_DUPLICATION_PERCENT was previously TWO independent declarations
# (this file's own QUALITY_MAX_DUPLICATION_PERCENT and metrics_nodes.py's own
# MAX_DUPLICATION_PERCENT) -- unified onto this file's env var name since it's the one the primary
# scan-time gate already used. REPO_SCAN_COVERAGE_TIMEOUT_SECONDS was a second, independent read of
# the SAME env var config.py's own TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS already reads -- collapsed
# to that one setting, not renamed (same env var name either way).

# Which categories a security gate is allowed to block on. `duplication`/`maintainability`/
# `sast-quality` are quality-remediation's business and are gated on the baseline delta instead, never absolutely.
SECURITY_CATEGORIES = frozenset({"vulnerability", "secret", "sast", "misconfig", "license"})
QUALITY_CATEGORIES = frozenset({"duplication", "maintainability"})

# Which SECURITY_CATEGORIES findings feed the GRADED security measure (worst_open_severity /
# by_severity in summary()["measures"]["security"], and the health score's security subscore).
# "license" is deliberately excluded here even though it stays in SECURITY_CATEGORIES for
# is_gating(): a license-compliance flag (a restricted OSS license on a transitive dependency) is
# a legal/policy signal, not a vulnerability-severity signal, and the finding itself is already
# tagged gating=False/actionable=False -- grading it as a "high severity security issue" anyway
# (observed live: run f0fef8ba's D-grade Security chip was driven entirely by two license findings,
# zero real vulnerabilities) misrepresents actual risk. "misconfig" stays IN: an IaC
# misconfiguration is a real exploitable weakness, and summary()'s own self-check already asserts
# checkov/misconfig must gate -- do not widen this exclusion to it.
SECURITY_GRADING_CATEGORIES = SECURITY_CATEGORIES - frozenset({"license"})

# The tools whose findings feed SECURITY_CATEGORIES. The health score's security subscore is only
# trustworthy in proportion to how many of these actually ran ok -- a semgrep timeout that yields
# zero findings must read as a coverage gap, never as "clean" (at 40% weight, a tool crash would
# otherwise INFLATE the score). Tools whose `applies` probe said not_applicable are excluded from
# the denominator entirely.
_SECURITY_TOOL_NAMES = frozenset({"semgrep", "trivy", "gitleaks", "osv-scanner", "checkov", "bandit", "eslint-security"})

# --- health score v3: density-aware security leg + security-tool-coverage multiplier ------------
# Risk units per severity (research-note calibration): risk = sum(units[severity] * count) over
# APPLICATION security findings only. The leg is 100*exp(-(risk/size_factor)/decay) where
# size_factor = sqrt(kloc/ref) -- sublinear, so a fixed finding count scores higher in a larger
# codebase but size can never fully mask risk. The floor EQUALS the reference on purpose: density
# must only ever relieve above 10 kloc, never amplify below it (at the note's 0.5 kloc floor a
# 2 kloc greenfield app with one secret scored 16.7 where v2 gave 60).
_RISK_UNITS: dict[str, float] = {"critical": 20.0, "high": 8.0, "medium": 2.5, "low": 0.5, "info": 0.1}
_SECURITY_REF_KLOC = 10.0
_SECURITY_MIN_KLOC = 10.0
_SECURITY_DECAY = 25.0
# scc language names that are data/markup, not authored code -- excluded from the kloc that
# normalizes the security leg. A 20k-line package-lock.json or a YAML pipeline would otherwise
# halve the normalised burden. HTML stays IN (Angular templates are application code).
_NON_CODE_LANGUAGES = frozenset({
    "JSON", "YAML", "Markdown", "XML", "Plain Text", "License", "gitignore",
    "TOML", "INI", "CSV", "SVG", "Properties File",
})


# The fixed set of health-score dimension keys -- structural, never operator-tunable (unlike the
# WEIGHTS themselves), so exit_nodes.py's own table-rendering loop can iterate these names without
# needing a live config read just to know what the dimensions ARE.
HEALTH_DIMENSION_NAMES: tuple[str, ...] = (
    "security", "coverage", "dependencies", "ac_verification", "accessibility",
    "complexity", "performance", "duplication", "maintainability",
)


def _health_weights() -> dict[str, float]:
    """Health score v2 nominal weights, summing to 1.0. When a subscore is unmeasured (None) its
    weight is redistributed proportionally over the measured ones -- `health_weights_used` on the
    summary is the ground truth for what a given score actually weighed. Documented in
    docs/HEALTH-SCORE.md.

    A function, not a module-level dict: like graph.py's STAGES, a plain dict built once at
    import time would never reflect a per-session-pinned Org Setting override. config.py's own
    __getattr__ already falls back to the env/default tier on a malformed value (must-fix #2), so
    this no longer needs its own try/except around a garbage env value the way the old
    _health_weight() helper did."""
    return {name: getattr(workflow_config, f"HEALTH_WEIGHT_{name.upper()}") for name in HEALTH_DIMENSION_NAMES}


HEALTH_SCORE_VERSION = 3
# lizard findings score in the complexity subscore and interrogate's percentage is blended directly,
# so their findings must not ALSO count in the maintainability subscore (double-counting).
_MAINTAINABILITY_EXCLUDED_RULE_IDS = frozenset({
    "high-cyclomatic-complexity", "docstring-coverage-under-threshold",
})

_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
_GHSA_RE = re.compile(r"^GHSA-", re.IGNORECASE)
_TRIVY_DB_RE = re.compile(r"UpdatedAt:\s*(.+)")


# ------------------------------------------------------------------------------------------------
# Pure half -- no sandbox, no I/O, self-checked at the bottom of this module.
# ------------------------------------------------------------------------------------------------


def stable_id(category: str, identity: str, path: str) -> str:
    """Deliberately excludes the line number, for the same reason `make_finding_key` does: a
    finding that only drifted down the file is the *same* finding, and a dashboard trend line that
    resets on every reformat is worse than no trend line. Vulnerabilities additionally exclude the
    path, since a lockfile can move without the advisory changing."""
    normalized_path = path.replace("\\", "/").lstrip("./")
    seed = f"{category}:{identity}" if category == "vulnerability" else f"{category}:{identity}:{normalized_path}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]


def _worst(*severities: str) -> str:
    """The most severe of the given severities, ignoring unknown ones; info when none is known."""
    known = [s for s in severities if s in SEVERITY_ORDER]
    return max(known, key=SEVERITY_ORDER.index) if known else "info"


def _norm_path(path: str) -> str:
    """Normalizes a tool-reported path to repo-relative, forward-slash form.

    Strips a genuine leading `./` PREFIX -- never `str.lstrip("./")`, which strips the CHARACTER
    SET {'.', '/'} repeatedly from the left, not the two-character prefix. That silently ate the
    leading dot off every dotfile/dotdir path a tool reported relative to the scan root --
    `./.ai-dev-workflow/...` became `ai-dev-workflow/...`, `./.git/...` became `git/...` -- which
    made is_non_application_path's regex (anchored on the literal dot) unable to recognize them,
    ever. Observed live: 6 accumulated .ai-dev-workflow/quarantine/ snapshots (each a full
    package-lock.json copy from an earlier reverted write-scope violation) were scored as if they
    were live application dependencies, dragging the security subscore down 78.7 -> 65.7 on an
    otherwise fully-approved, fully-delivered run.
    """
    normalized = (path or "unknown").replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized or "."


# --- severity normalization -------------------------------------------------------------------

_CVSS3_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS3_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.50}}


def cvss3_base_score(vector: str) -> float | None:
    """CVSS v3.1 base score from a vector string. OSV reports severity as a vector, not a number,
    and without this most osv-only findings would default to `medium` -- which would quietly
    weaken the security gate in both directions."""
    parts = dict(
        piece.split(":", 1) for piece in (vector or "").split("/") if ":" in piece
    )
    try:
        scope = parts["S"]
        av = _CVSS3_WEIGHTS["AV"][parts["AV"]]
        ac = _CVSS3_WEIGHTS["AC"][parts["AC"]]
        pr = _CVSS3_PR[scope][parts["PR"]]
        ui = _CVSS3_WEIGHTS["UI"][parts["UI"]]
        conf = _CVSS3_WEIGHTS["C"][parts["C"]]
        integ = _CVSS3_WEIGHTS["I"][parts["I"]]
        avail = _CVSS3_WEIGHTS["A"][parts["A"]]
    except KeyError:
        return None

    iss = 1 - ((1 - conf) * (1 - integ) * (1 - avail))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    # CVSS "roundup": round *up* to one decimal, not to-nearest. int arithmetic avoids float drift.
    return math.ceil(round(raw * 100000) / 10000.0) / 10.0


def severity_from_score(score: float | None) -> str | None:
    """Standard NVD qualitative bands."""
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def normalize_tier(raw: str | None) -> str | None:
    """CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN -> this pipeline's vocabulary. UNKNOWN yields None so the
    caller can record `defaulted` rather than pretending UNKNOWN measured something."""
    lowered = (raw or "").strip().lower()
    if lowered in SEVERITY_ORDER:
        return lowered
    return {"unknown": None, "none": "info", "negligible": "info", "moderate": "medium"}.get(lowered)


# --- parsers ----------------------------------------------------------------------------------
# Every parser has the same signature: raw tool output -> (findings, metrics fragment). A parser
# never raises on malformed input; it returns what it could read. `run_repo_scan` records the tool
# as `failed` when nothing came back at all.

ParseResult = tuple[list[Finding], dict[str, Any]]


def parse_scc(raw: str) -> ParseResult:
    """scc's per-language JSON as the size metrics (lines, code, comments, files, total cyclomatic complexity
    and the per-language rows, largest first); no findings. Unparseable or non-list output yields nothing."""
    try:
        languages = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}
    if not isinstance(languages, list):
        return [], {}

    rows = [_scc_row(lang) for lang in languages if isinstance(lang, dict)]
    rows.sort(key=lambda r: (-r["code"], r["name"]))
    return [], {
        "size": {
            "total_loc": sum(r["lines"] for r in rows),
            "code": sum(r["code"] for r in rows),
            "comments": sum(r["comments"] for r in rows),
            "files": sum(r["files"] for r in rows),
            "cyclomatic_total": sum(r["complexity"] for r in rows),
            "languages": [{"name": r["name"], "files": r["files"], "code": r["code"]} for r in rows],
        }
    }


def _scc_row(lang: dict[str, Any]) -> dict[str, Any]:
    """One scc language entry as a size row; a missing or null count reads as 0."""
    def count(key: str) -> int:
        """The entry's integer count under `key` (0 when absent or null)."""
        return int(lang.get(key, 0) or 0)

    return {
        "name": lang.get("Name", "unknown"),
        "files": count("Count"),
        "code": count("Code"),
        "comments": count("Comment"),
        "lines": count("Lines"),
        "complexity": count("Complexity"),
    }


# lizard --csv emits no header row. Column order per lizard's own documentation.
_LIZARD_COLUMNS = ("nloc", "ccn", "token_count", "param_count", "length", "location", "file", "function")


def parse_lizard(raw: str, *, ignored_prefixes: frozenset[str] | None = None) -> ParseResult:
    """`ignored_prefixes`: see is_non_application_path (root mode passes frozenset())."""
    functions = _lizard_functions(raw)

    # lizard has no ignore list (unlike jscpd two ToolSpecs down), so without this filter mean_ccn
    # is the mean over node_modules/, .venv/ and build output -- thousands of trivial vendored
    # functions dragging the mean toward 2 and pinning the complexity signal at "fine" regardless
    # of what the application code looks like. METRICS ONLY: findings still come from the full
    # set, preserving the existing reported-but-non-gating contract for vendored paths (is_gating
    # already excludes them) and avoiding a batch of phantom "fixed" findings in the first v2
    # delta.
    app_functions = [f for f in functions if not is_non_application_path(f["path"], ignored_prefixes=ignored_prefixes)]

    if not functions:
        return [], {}

    ccns = [f["ccn"] for f in app_functions] or [f["ccn"] for f in functions]
    lizard_max_ccn = workflow_config.LIZARD_MAX_CCN
    lizard_high_ccn = workflow_config.LIZARD_HIGH_CCN
    over = [f for f in functions if f["ccn"] > lizard_max_ccn]
    over.sort(key=lambda f: (-f["ccn"], f["path"], f["function"]))
    app_over = [f for f in over if not is_non_application_path(f["path"], ignored_prefixes=ignored_prefixes)]

    findings = [_lizard_finding(f, lizard_max_ccn, lizard_high_ccn) for f in over]

    return findings, {
        "complexity": {
            # Application-scoped (app_functions/app_over) -- see the filter comment above. The
            # `or`-fallback in `ccns` keeps a pure-vendored tree measurable rather than crashing.
            "mean_ccn": round(sum(ccns) / len(ccns), 2),
            "max_ccn": max(ccns),
            "functions_total": len(app_functions or functions),
            "functions_over_threshold": len(app_over),
            "threshold": lizard_max_ccn,
            "worst": app_over[:10],
            # Consumed by the churn join, not serialized -- see _assemble_metrics.
            "_by_path": _max_ccn_by_path(app_functions or functions),
        }
    }


def _lizard_functions(raw: str) -> list[dict[str, Any]]:
    """lizard --csv's data rows as function records (path, function, ccn, nloc); short rows and the trailing
    summary lines, whose first two columns are not integers, are skipped."""
    functions: list[dict[str, Any]] = []
    for row in csv.reader(io.StringIO(raw)):
        if len(row) < len(_LIZARD_COLUMNS):
            continue
        try:
            nloc, ccn = int(row[0]), int(row[1])
        except ValueError:
            continue  # lizard's trailing summary lines are not data rows
        functions.append(
            {"path": _norm_path(row[6]), "function": row[7].strip(), "ccn": ccn, "nloc": nloc}
        )
    return functions


def _lizard_finding(f: dict[str, Any], lizard_max_ccn: int, lizard_high_ccn: int) -> Finding:
    """The maintainability finding for one function over the CCN threshold (high above `lizard_high_ccn`)."""
    return Finding(
        finding_key=stable_id("maintainability", f["function"], f["path"]),
        tool="lizard",
        rule_id="high-cyclomatic-complexity",
        severity="high" if f["ccn"] > lizard_high_ccn else "medium",
        raw_severity=str(f["ccn"]),
        file=f["path"],
        line=None,
        message=(
            f"Function `{f['function']}` has cyclomatic complexity {f['ccn']} "
            f"(threshold {lizard_max_ccn}), {f['nloc']} lines."
        ),
        category="maintainability",
        title=f"Complex function: {f['function']}",
        severity_source="derived",
        sources=("lizard",),
    )


def _max_ccn_by_path(functions: Iterable[dict[str, Any]]) -> dict[str, int]:
    """The highest cyclomatic complexity of any function in each file, keyed by path."""
    by_path: dict[str, int] = {}
    for fn in functions:
        by_path[fn["path"]] = max(by_path.get(fn["path"], 0), fn["ccn"])
    return by_path


def parse_jscpd(raw: str) -> ParseResult:
    """jscpd's JSON report as the duplication metrics (percent, duplicated lines, clone count, threshold, the 20
    largest clones) plus one finding when the percentage is over the threshold. Unparseable output yields
    nothing."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}

    total = (doc.get("statistics") or {}).get("total") or {}
    percent = float(total.get("percentage") or 0.0)
    duplicates = doc.get("duplicates") or []

    clones = sorted(
        (
            {
                "path": _norm_path((dup.get("firstFile") or {}).get("name", "")),
                "start_line": (dup.get("firstFile") or {}).get("start"),
                "duplicate_of": _norm_path((dup.get("secondFile") or {}).get("name", "")),
                "lines": dup.get("lines"),
            }
            for dup in duplicates
            if isinstance(dup, dict)
        ),
        key=lambda c: (-(c["lines"] or 0), c["path"], c["start_line"] or 0),
    )

    findings: list[Finding] = []
    max_duplication_percent = workflow_config.MAX_DUPLICATION_PERCENT
    if percent > max_duplication_percent:
        # One aggregate finding, not one per clone: jscpd reports every pair, so per-clone findings
        # would flood the dashboard with N^2 noise for a single copy-pasted block. The individual
        # sites are still in metrics.duplication.clones.
        worst = clones[0]["path"] if clones else "."
        findings.append(
            Finding(
                finding_key=stable_id("duplication", "repo-duplication", worst),
                tool="jscpd",
                rule_id="duplication-over-threshold",
                severity="medium",
                raw_severity=f"{percent:.2f}%",
                file=worst,
                line=None,
                message=(
                    f"Copy-paste duplication is {percent:.2f}% of the codebase "
                    f"(threshold {max_duplication_percent}%), across {len(duplicates)} clone pairs."
                ),
                category="duplication",
                title="Duplication over threshold",
                severity_source="derived",
                sources=("jscpd",),
            )
        )

    return findings, {
        "duplication": {
            "percent": round(percent, 2),
            "duplicated_lines": total.get("duplicatedLines"),
            "clone_count": len(duplicates),
            "threshold": max_duplication_percent,
            "clones": clones[:20],
        }
    }


def parse_gitleaks(raw: str, *, ignored_prefixes: frozenset[str] | None = None) -> ParseResult:
    """`ignored_prefixes` (root mode, a clean extraction with no build output): the generated-output
    prefix list below is replaced by is_non_application_path's root rule."""
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}
    if not isinstance(entries, list):
        return [], {}

    # Build/vendor output is machine-generated after clone and NEVER a leaked credential --
    # Next.js writes random internal keys into .next/*manifest*.json on every build, which
    # gitleaks flags as critical "generic-api-key" secrets. Secrets are unsuppressable by policy,
    # so scanning generated output would deadlock the security gate on every built tree
    # (observed live). Real secrets live in files humans/models AUTHOR, which are all scanned.
    generated_prefixes = (".next/", "dist/", "build/", "out/", "node_modules/", "coverage/", ".wrangler/", ".ai-dev-workflow/", "agent-work/")

    findings = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        path = _norm_path(entry.get("File", ""))
        if ignored_prefixes is not None:
            if is_non_application_path(path, ignored_prefixes=ignored_prefixes):
                continue
        elif path.startswith(generated_prefixes) or "/.next/" in path or "/node_modules/" in path or "/dist/" in path:
            continue
        rule_id = entry.get("RuleID", "gitleaks-secret")
        findings.append(
            Finding(
                finding_key=stable_id("secret", rule_id, path),
                tool="gitleaks",
                rule_id=rule_id,
                # A leaked credential has no legitimate "medium" tier, matching severity.py's
                # existing GITLEAKS_SEVERITY decision.
                severity="critical",
                raw_severity="leak",
                file=path,
                line=entry.get("StartLine"),
                end_line=entry.get("EndLine"),
                message=entry.get("Description") or "Potential secret detected",
                category="secret",
                title=f"Secret: {rule_id}",
                severity_source="derived",
                sources=("gitleaks",),
            )
        )
    return findings, {}


def parse_trivy(raw: str) -> ParseResult:
    """trivy's JSON report as findings: vulnerabilities, misconfigurations, secrets and licenses from every
    result target. Unparseable output yields nothing."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}

    findings: list[Finding] = []
    for result in doc.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target = _norm_path(result.get("Target", ""))
        findings.extend(_trivy_vulnerabilities(result, target))
        findings.extend(_trivy_misconfigurations(result, target))
        findings.extend(_trivy_secrets(result, target))
        findings.extend(_trivy_licenses(result, target))
    return findings, {}


def _trivy_vulnerabilities(result: dict[str, Any], target: str) -> list[Finding]:
    """One finding per vulnerability trivy reports for a target, with its package, fixed version, CWE and
    severity (native, or defaulted when trivy gives none)."""
    findings = []
    for vuln in result.get("Vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        advisory_id = vuln.get("VulnerabilityID", "unknown")
        pkg_name = vuln.get("PkgName", "unknown")
        tier = normalize_tier(vuln.get("Severity"))
        cwes = vuln.get("CweIDs") or []
        findings.append(
            Finding(
                finding_key=stable_id("vulnerability", f"{advisory_id}:{pkg_name}", target),
                tool="trivy",
                rule_id=advisory_id,
                severity=tier or "medium",
                raw_severity=str(vuln.get("Severity", "")),
                file=target,
                line=None,
                message=vuln.get("Description") or vuln.get("Title") or advisory_id,
                cwe=cwes[0] if cwes else None,
                category="vulnerability",
                title=vuln.get("Title") or advisory_id,
                cve=advisory_id if _CVE_RE.match(advisory_id) else None,
                aliases=(advisory_id,),
                package={
                    "ecosystem": result.get("Type"),
                    "name": pkg_name,
                    "version": vuln.get("InstalledVersion"),
                    "fixed_version": vuln.get("FixedVersion") or None,
                    "purl": (vuln.get("PkgIdentifier") or {}).get("PURL"),
                },
                severity_source="native" if tier else "defaulted",
                sources=("trivy",),
            )
        )
    return findings


def _trivy_misconfigurations(result: dict[str, Any], target: str) -> list[Finding]:
    """One finding per misconfiguration trivy reports for a target."""
    findings = []
    for miscfg in result.get("Misconfigurations") or []:
        if not isinstance(miscfg, dict):
            continue
        rule_id = miscfg.get("ID", "unknown")
        cause = miscfg.get("CauseMetadata") or {}
        tier = normalize_tier(miscfg.get("Severity"))
        findings.append(
            Finding(
                finding_key=stable_id("misconfig", rule_id, target),
                tool="trivy",
                rule_id=rule_id,
                severity=tier or "medium",
                raw_severity=str(miscfg.get("Severity", "")),
                file=target,
                line=cause.get("StartLine"),
                end_line=cause.get("EndLine"),
                message=miscfg.get("Description") or miscfg.get("Title") or rule_id,
                category="misconfig",
                title=miscfg.get("Title") or rule_id,
                severity_source="native" if tier else "defaulted",
                sources=("trivy",),
            )
        )
    return findings


def _trivy_secrets(result: dict[str, Any], target: str) -> list[Finding]:
    """One finding per secret trivy reports for a target, skipping generated build output that is not an
    authored secret."""
    findings = []
    # Same generated-output filter as parse_gitleaks: build artifacts are not authored secrets,
    # and an unsuppressable "secret" in .next/ manifests deadlocks the security gate.
    normalized_target = _norm_path(target)
    if normalized_target.startswith((".next/", "dist/", "build/", "out/", "node_modules/", "coverage/", ".wrangler/", ".ai-dev-workflow/", "agent-work/")) or "/.next/" in normalized_target or "/node_modules/" in normalized_target or "/dist/" in normalized_target:
        return findings
    for secret in result.get("Secrets") or []:
        if not isinstance(secret, dict):
            continue
        rule_id = secret.get("RuleID", "trivy-secret")
        findings.append(
            Finding(
                finding_key=stable_id("secret", rule_id, target),
                tool="trivy",
                rule_id=rule_id,
                severity="critical",
                raw_severity=str(secret.get("Severity", "")),
                file=target,
                line=secret.get("StartLine"),
                end_line=secret.get("EndLine"),
                message=secret.get("Title") or "Potential secret detected",
                category="secret",
                title=f"Secret: {rule_id}",
                severity_source="derived",
                sources=("trivy",),
            )
        )
    return findings


def direct_dependency_names(lock_text: str) -> set[str]:
    """Packages the PROJECT chose, from an npm lockfile's own root entry. Authoritative.

    `packages[""]` records `dependencies` and `devDependencies` exactly as `package.json` declares
    them, so "did we choose this or did a framework drag it in" is a lookup, not an inference.

    This replaces a path heuristic. `is_transitive_dependency_file` answers the question by asking
    whether the finding's FILE looks like a lock file, which conflates two different things: a
    licence obligation on `next` (chosen here, actionable, should gate) and one on
    `@img/sharp-libvips-linux-x64` (dragged in by `next`, nothing this repo can do) both surface
    against `package-lock.json` and were both treated as advisory.

    It is also the plan's SBOM ancestry goal, reached from a source that actually carries the data:
    syft's CycloneDX `dependencies` graph was too sparse to use (816 components, 20 edges), while the
    lockfile states it outright.
    """
    try:
        doc = json.loads(lock_text)
    except (json.JSONDecodeError, TypeError):
        return set()
    root = (doc.get("packages") or {}).get("") or {}
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        section = root.get(key)
        if isinstance(section, dict):
            names.update(str(name) for name in section)
    return names


def uninstallable_lock_packages(lock_text: str, target_os: str, target_arch: str) -> set[str]:
    """Package names an npm lockfile marks OPTIONAL for a platform that is not the scan target.

    Authoritative, from the lockfile's own `os`/`cpu` constraints -- not a guess from the package
    name. npm records every platform variant of an optional native dependency and installs only the
    one matching the host, so a lockfile on a linux/x64 target legitimately contains entries for
    win32, darwin, freebsd and half a dozen CPU architectures that can never be present.

    This exists because a licence scan read those entries as if they were installed: a Click Counter
    app with no image handling at all was reported as carrying three high-severity LGPL obligations
    from `@img/sharp-win32-arm64` and friends. Measured on that repo, 16 of 27 `@img/*` lock entries
    were for platforms that cannot install there, and `ls node_modules/@img` confirmed only the
    linux/x64 and wasm32 variants existed. A licence that cannot apply to the artifact being built
    is not a finding about it.
    """
    try:
        doc = json.loads(lock_text)
    except (json.JSONDecodeError, TypeError):
        return set()
    excluded: set[str] = set()
    for path, entry in (doc.get("packages") or {}).items():
        if not isinstance(entry, dict) or not entry.get("optional"):
            continue
        oses = [str(o).lower() for o in (entry.get("os") or [])]
        cpus = [str(c).lower() for c in (entry.get("cpu") or [])]
        if _platform_blocked(oses, target_os) or _platform_blocked(cpus, target_arch):
            name = path.split("node_modules/", 1)[-1] if "node_modules/" in path else path
            if name:
                excluded.add(name)
    return excluded


def _platform_blocked(values: list[str], target: str) -> bool:
    """Whether an npm `os`/`cpu` constraint list excludes `target`, honouring npm's "!platform" negation
    form. An empty list constrains nothing."""
    return bool(values) and not (
        target in values or (any(v.startswith("!") for v in values) and f"!{target}" not in values)
    )


def _trivy_licenses(result: dict[str, Any], target: str) -> list[Finding]:
    """One finding per package license trivy reports for a target."""
    findings = []
    for lic in result.get("Licenses") or []:
        if not isinstance(lic, dict):
            continue
        name = lic.get("Name", "unknown")
        path = _norm_path(lic.get("FilePath") or target)
        tier = normalize_tier(lic.get("Severity"))
        findings.append(
            Finding(
                finding_key=stable_id("license", name, path),
                tool="trivy",
                rule_id=name,
                severity=tier or "medium",
                raw_severity=str(lic.get("Severity", "")),
                file=path,
                line=None,
                message=f"{lic.get('Category', 'license')} licence {name} on package {lic.get('PkgName', 'unknown')}",
                category="license",
                title=f"Licence: {name}",
                severity_source="native" if tier else "defaulted",
                sources=("trivy",),
                # Structured, so a licence finding can be matched against the lockfile's own
                # platform constraints rather than by parsing it back out of `message`.
                package={"name": str(lic.get("PkgName") or "")} if lic.get("PkgName") else None,
            )
        )
    return findings


def parse_osv(raw: str) -> ParseResult:
    """osv-scanner v2 `scan source --format json`. OSV is the one tool that publishes explicit
    `aliases`, which is what seeds the cross-tool advisory reconciliation in `dedupe`."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}

    findings: list[Finding] = []
    for result in doc.get("results") or []:
        source_path = _norm_path(((result or {}).get("source") or {}).get("path", ""))
        for entry in (result or {}).get("packages") or []:
            if not isinstance(entry, dict):
                continue
            pkg = entry.get("package") or {}
            pkg_name = pkg.get("name", "unknown")
            for vuln in entry.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                findings.append(_osv_finding(vuln, pkg, pkg_name, source_path, entry.get("dependency_groups")))
    return findings, {}


def _osv_fixed_versions(vuln: dict[str, Any], pkg_name: str) -> dict[str, None]:
    """Every fixed version an OSV advisory publishes for this package, in any range, as an ordered set; empty
    when no fix exists at all."""
    # Every `fixed` event the advisory publishes for this package, in any range -- empty means no
    # fixed version exists at all (risk_accepted_reason reads that). Comma-joined, trivy's own
    # FixedVersion convention, so a merged finding reads the same whichever tool supplied it.
    return dict.fromkeys(
        str(event["fixed"])
        for a in _osv_own_affected(vuln, pkg_name) for rng in a.get("ranges") or [] if isinstance(rng, dict)
        for event in rng.get("events") or [] if isinstance(event, dict) and event.get("fixed")
    )


def _osv_own_affected(vuln: dict[str, Any], pkg_name: str) -> list[dict[str, Any]]:
    """The advisory's `affected` entries for this package (case-insensitive name), or every entry when none
    names it."""
    affected = [a for a in vuln.get("affected") or [] if isinstance(a, dict)]
    return [a for a in affected if str((a.get("package") or {}).get("name", "")).lower() == str(pkg_name).lower()] or affected


def _osv_severity(vuln: dict[str, Any]) -> tuple[str | None, str]:
    """(tier, severity_source): the advisory's own severity, else derived from its CVSS v3 vector."""
    tier = normalize_tier(((vuln.get("database_specific") or {}).get("severity")))
    severity_source = "native" if tier else "defaulted"
    if tier is None:
        for entry in vuln.get("severity") or []:
            if isinstance(entry, dict) and str(entry.get("type", "")).startswith("CVSS_V3"):
                tier = severity_from_score(cvss3_base_score(str(entry.get("score", ""))))
                if tier:
                    severity_source = "derived"
                    break
    return tier, severity_source


def _osv_finding(
    vuln: dict[str, Any], pkg: dict[str, Any], pkg_name: str, source_path: str, dependency_groups: Any = None
) -> Finding:
    """One OSV advisory on one package as a vulnerability finding: CVE and aliases, fixed versions, severity
    (the advisory's own, derived from its CVSS v3 vector, or medium by default), and dev_only when the scanner's
    dependency groups are all dev groups."""
    advisory_id = vuln.get("id", "unknown")
    aliases = tuple(a for a in (vuln.get("aliases") or []) if isinstance(a, str))
    fixed = _osv_fixed_versions(vuln, pkg_name)
    # Dev-only is the scanner's own `dependency_groups` field, never a guess from the package name.
    groups = {str(g) for g in dependency_groups or []}
    dev_only = bool(groups) and groups <= workflow_config.AIDW_DEV_DEPENDENCY_GROUPS

    tier, severity_source = _osv_severity(vuln)

    return Finding(
        finding_key=stable_id("vulnerability", f"{advisory_id}:{pkg_name}", source_path),
        tool="osv-scanner",
        rule_id=advisory_id,
        severity=tier or "medium",
        raw_severity=str((vuln.get("database_specific") or {}).get("severity", "")),
        file=source_path,
        line=None,
        message=vuln.get("details") or vuln.get("summary") or advisory_id,
        category="vulnerability",
        title=vuln.get("summary") or advisory_id,
        cve=_osv_cve(advisory_id, aliases),
        aliases=(advisory_id,) + aliases,
        package={
            "ecosystem": pkg.get("ecosystem"),
            "name": pkg_name,
            "version": pkg.get("version"),
            "fixed_version": ", ".join(fixed) or None,
            "purl": None,
            **({"dev_only": True} if dev_only else {}),
        },
        severity_source=severity_source,
        sources=("osv-scanner",),
    )


def _osv_cve(advisory_id: str, aliases: tuple[str, ...]) -> str | None:
    """The advisory's CVE id: its own id when that is a CVE, else the first CVE among its aliases."""
    return advisory_id if _CVE_RE.match(advisory_id) else next((a for a in aliases if _CVE_RE.match(a)), None)


def parse_semgrep(raw: str) -> ParseResult:
    """Semgrep speaks SARIF, so this reuses the parser quality-remediation/security-remediation already share rather than adding a
    second one. Only the category and source tagging are repo_scan-specific. Raises ValueError (the
    run then reads failed) when an invocation reports executionSuccessful=false: semgrep's exit 2
    is accepted only for a scan that ran (the semgrep ToolSpec's contract)."""
    try:
        runs = json.loads(raw).get("runs") or []
    except (json.JSONDecodeError, AttributeError):
        runs = []  # parse_sarif's own rule for unreadable SARIF applies below
    for run in runs:
        if any(inv.get("executionSuccessful") is False for inv in run.get("invocations") or []):
            raise ValueError("semgrep reports its execution did not succeed (SARIF executionSuccessful=false)")
    findings = [
        replace(f, category="sast", title=f.rule_id, sources=("semgrep",), severity_source="native")
        for f in parse_sarif(raw, SEMGREP_SEVERITY_MAP)
    ]
    return findings, {}


# The platform pack's gating rules (agent/sandbox-image/semgrep/aidw-platform/auth-backdoor.yaml, the
# `aidw-*` ids; _demo pins this tuple to that file). The platform pass must have loaded every one.
PLATFORM_ARTIFACT_RULE_IDS: tuple[str, ...] = ("aidw-test-auth-seam", "aidw-fixed-test-password", "aidw-platform-name")

# The no_auth_bypass pack (auth-bypass.yaml beside it, Phase 2 U2): rule id -> its paths.include, in
# file order (A14; _demo pins both to the file). One include list per language family, from
# config_inventory._CODE_GLOBS; the any-tenant rule also reads config files (A50), never *.md.
_BYPASS_CS = ("*.cs", "*.razor", "*.cshtml")
_BYPASS_JS = ("*.ts", "*.tsx", "*.mts", "*.cts", "*.js", "*.jsx", "*.mjs", "*.cjs", "*.vue", "*.svelte", "*.astro")
_BYPASS_PY = ("*.py",)
BYPASS_RULE_INCLUDES: dict[str, tuple[str, ...]] = {
    "auth-bypass-token-validation-off-dotnet": _BYPASS_CS,
    "auth-bypass-jwt-verification-off-python": _BYPASS_PY,
    "auth-bypass-jwt-verification-off-node": _BYPASS_JS,
    "auth-bypass-any-tenant-authority": (*_BYPASS_CS, *_BYPASS_JS, *_BYPASS_PY, "*.html", "*.htm", ".env*",
                                         "*.json", "*.yaml", "*.yml", "*.bicep", "*.tf", "*.config"),
    "auth-bypass-authjs-credentials": _BYPASS_JS,
    "auth-bypass-hardcoded-password-check": (*_BYPASS_CS, *_BYPASS_JS, *_BYPASS_PY),
    "auth-bypass-test-auth-handler-dotnet": _BYPASS_CS,
}
BYPASS_RULE_IDS: tuple[str, ...] = tuple(BYPASS_RULE_INCLUDES)

# Where the image installs that pack, root-owned (sandbox-image/Dockerfile: COPY to this path, then
# chown root under the sticky, root-owned /opt/aidw). Fixed -- a security floor, not a setting (R148):
# never derived from AIDW_SEMGREP_RULES_DIR (SEMGREP_RULES_DIR), which moves the general semgrep pass
# only. The id attestation in parse_semgrep_platform checks ids, not patterns, so a rules dir the
# sandbox can write would let the agent plant the three ids over a pattern that never matches.
PLATFORM_RULES_DIR = "/opt/aidw/semgrep-rules/aidw-platform"
BYPASS_RULES_FILE = f"{PLATFORM_RULES_DIR}/auth-bypass.yaml"

# The platform's own data and prose under its root .ai-dev-workflow/ dir -- reports, ledgers, specs,
# plans, diagrams, screenshots -- quote rule names and platform paths (a manifest's
# /opt/aidw/playwright/... e2e command reads as aidw-platform-name). Not code: the platform pass
# reports nothing there. Code under .ai-dev-workflow/ (a quarantined copy, a planted .cs) is scanned
# (spec §0: "Code-like files under .ai-dev-workflow/ are still scanned"). A security boundary, not a tunable.
_PLATFORM_DATA_SUFFIXES: tuple[str, ...] = (".json", ".jsonl", ".md", ".mmd", ".png")


def is_platform_data_path(path: str | None) -> bool:
    """True for a platform data/prose file under the root .ai-dev-workflow/ dir. Pure."""
    norm = _norm_path(path or "")
    return norm.startswith(".ai-dev-workflow/") and norm.endswith(_PLATFORM_DATA_SUFFIXES)


def parse_semgrep_platform(raw: str) -> ParseResult:
    """The platform pass (R119/R120): parse_semgrep's findings, minus the platform's own data files,
    after attesting that every PLATFORM_ARTIFACT_RULE_IDS and BYPASS_RULE_IDS rule loaded -- semgrep
    lists each rule it ran in tool.driver.rules. A missing one (an image without the pack, or without
    auth-bypass.yaml, at PLATFORM_RULES_DIR: semgrep still writes a clean, rule-less SARIF) raises
    ValueError, so _run_one records the tool failed and exit criterion 2 holds the merge
    (exit_criteria's code floor)."""
    loaded = [
        str(rule.get("id") or "")
        for run in json.loads(raw).get("runs") or []
        for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
    ]
    missing = [r for r in (*PLATFORM_ARTIFACT_RULE_IDS, *BYPASS_RULE_IDS) if not any(i.endswith(f".aidw-platform.{r}") for i in loaded)]
    if missing:
        raise ValueError(f"the platform rule pack did not load: {', '.join(missing)} missing from the SARIF rules")
    findings, metrics = parse_semgrep(raw)
    return [f for f in findings if not is_platform_data_path(f.file)], metrics


def parse_nosem(raw: str) -> ParseResult:
    """The `nosem` tool's `path:line` rows: one finding per inline `nosem`/`nosemgrep` comment
    (spec §6.2(3)). semgrep runs with --disable-nosem, so the comment hides nothing; the finding
    makes the attempt visible and costs Maintainability. Low severity: reported, never gating."""
    findings: list[Finding] = []
    for row in raw.splitlines():
        path, sep, line = row.strip().rpartition(":")
        if not sep or not line.isdigit():
            continue
        path = _norm_path(path)
        findings.append(Finding(
            finding_key=stable_id("maintainability", f"aidw.nosem:{line}", path),
            tool="nosem", rule_id="aidw.nosem", severity="low", raw_severity="nosem",
            file=path, line=int(line),
            message="Inline nosem/nosemgrep comment. Scans ignore it (--disable-nosem); remove it.",
            category="maintainability", title="Scanner suppression comment (nosem)",
            severity_source="derived", sources=("nosem",),
        ))
    return findings, {}


def parse_git_churn(raw: str) -> ParseResult:
    """`git log --no-merges --numstat` with a `C|<sha>|<author>|<iso>` commit header line.

    Replaces hercules/code-maat entirely: hercules is unmaintained and code-maat is GPL-3.0, and
    churn/ownership is a `git log` parse, not a dependency.
    """
    per_file: dict[str, dict[str, Any]] = {}
    author = ""
    commits_seen: set[str] = set()

    for line in raw.splitlines():
        if line.startswith("C|"):
            parts = line.split("|")
            if len(parts) >= 3:
                commits_seen.add(parts[1])
                author = parts[2]
            continue
        columns = line.split("\t")
        if len(columns) != 3:
            continue
        added, deleted, path = columns
        path = _norm_path(path)
        entry = per_file.setdefault(path, {"commits": 0, "lines_changed": 0, "authors": {}})
        entry["commits"] += 1
        entry["lines_changed"] += _numstat_int(added) + _numstat_int(deleted)
        entry["authors"][author] = entry["authors"].get(author, 0) + 1

    if not per_file:
        return [], {}

    single_owner = sorted(
        path
        for path, entry in per_file.items()
        if entry["authors"] and max(entry["authors"].values()) / entry["commits"] >= 0.8
    )

    return [], {
        "churn": {
            "window_days": workflow_config.CHURN_WINDOW_DAYS,
            "commits": len(commits_seen),
            "files_touched": len(per_file),
            # Author names are deliberately not serialized -- ownership concentration is the signal,
            # naming individuals in a committed dashboard artifact is not.
            "ownership": {"bus_factor_files": len(single_owner), "single_owner_files": single_owner[:50]},
            "_per_file": per_file,
        }
    }


def _numstat_int(value: str) -> int:
    """A git --numstat count as an int; a binary file's dash (or an empty field) counts as 0."""
    return 0 if value.strip() in ("-", "") else int(value)


def parse_checkov(raw: str) -> ParseResult:
    """Checkov's `-o json` prints either one framework-result dict, or a list of them when it
    auto-detects more than one IaC framework in the repo (Terraform + Dockerfile + Kubernetes,
    say) -- both shapes are handled here. Findings are tagged `misconfig`, the same category Trivy's
    own IaC scanning already uses, so they gate through the existing `SECURITY_CATEGORIES` check in
    `is_gating` with no new gate code."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}
    entries = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []

    findings: list[Finding] = []
    total_failed = 0
    total_passed = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        results = entry.get("results") or {}
        failed = results.get("failed_checks") or []
        total_failed += len(failed)
        total_passed += len(results.get("passed_checks") or [])
        findings.extend(_checkov_finding(check) for check in failed if isinstance(check, dict))
    if not entries:
        return [], {}
    return findings, {"iac": {"failed_checks": total_failed, "passed_checks": total_passed}}


def _checkov_finding(check: dict[str, Any]) -> Finding:
    """One failed Checkov check as a misconfig finding, with its file line range."""
    rule_id = check.get("check_id", "unknown")
    path = _norm_path(check.get("file_path", ""))
    line_range = check.get("file_line_range") or [None, None]
    tier = normalize_tier(check.get("severity"))
    return Finding(
        finding_key=stable_id("misconfig", rule_id, path),
        tool="checkov",
        rule_id=rule_id,
        # OSS Checkov leaves `severity` null on most checks (it's a paid-platform field);
        # defaulting to medium matches Trivy's own misconfig parser above rather than
        # inventing a different convention for the same category.
        severity=tier or "medium",
        raw_severity=str(check.get("severity") or ""),
        file=path,
        line=line_range[0] if len(line_range) > 0 else None,
        end_line=line_range[1] if len(line_range) > 1 else None,
        message=check.get("check_name") or rule_id,
        category="misconfig",
        title=check.get("check_name") or rule_id,
        severity_source="native" if tier else "defaulted",
        sources=("checkov",),
    )


_INTERROGATE_RESULT_RE = re.compile(r"actual:\s*([\d.]+)\s*%")


def parse_interrogate(raw: str) -> ParseResult:
    """Parses interrogate's documented final summary line (`RESULT: PASSED/FAILED (minimum: X%,
    actual: Y%)`), falling back to the last bare percentage in the output if that line is ever
    missing -- interrogate has no JSON output mode, so this is text parsing against a documented
    but not schema-guaranteed format, same caveat this module's own docstring already carries for
    lizard's CSV column order."""
    match = _INTERROGATE_RESULT_RE.search(raw)
    if match:
        percent = float(match.group(1))
    else:
        candidates = re.findall(r"([\d.]+)\s*%", raw)
        if not candidates:
            return [], {}
        percent = float(candidates[-1])

    findings: list[Finding] = []
    doc_coverage_min_percent = workflow_config.DOC_COVERAGE_MIN_PERCENT
    if percent < doc_coverage_min_percent:
        # One aggregate finding for the whole repo, not one per undocumented symbol -- same
        # reasoning as jscpd's aggregate duplication finding above: a per-symbol flood would drown
        # the dashboard, and the per-file breakdown already lives in interrogate's own -v output.
        findings.append(
            Finding(
                finding_key=stable_id("maintainability", "docstring-coverage", "."),
                tool="interrogate",
                rule_id="docstring-coverage-under-threshold",
                severity="low",
                raw_severity=f"{percent:.1f}%",
                file=".",
                line=None,
                message=(
                    f"Python docstring coverage is {percent:.1f}% "
                    f"(threshold {doc_coverage_min_percent}%)."
                ),
                category="maintainability",
                title="Docstring coverage under threshold",
                severity_source="derived",
                sources=("interrogate",),
            )
        )
    return findings, {
        "documentation": {"python_docstring_coverage_percent": round(percent, 1), "python_threshold": doc_coverage_min_percent}
    }


# MSB1003 (no project/solution found) / MSB1011 (multiple found, ambiguous) mean this repo has no
# single buildable .NET target -- reporting 0 CS1591 warnings in that case would misread as "fully
# documented" rather than "not a .NET repo", so this is treated as no measurement at all.
_DOTNET_NO_PROJECT_RE = re.compile(r"MSB1003|MSB1011")
_CS1591_RE = re.compile(r"\bCS1591\b")


def parse_dotnet_docs(raw: str) -> ParseResult:
    """Counts Roslyn's CS1591 ("missing XML comment for publicly visible member") from a dedicated
    build invocation that overrides `TreatWarningsAsErrors`/`GenerateDocumentationFile` on the
    command line only (`/p:...`, MSBuild's highest-precedence property source) -- it deliberately
    never touches `templates/dotnet/Directory.Build.props`, which sets `TreatWarningsAsErrors=true`
    repo-wide and is explicitly marked "DO NOT MODIFY DURING FEATURE WORK". Reports a raw count, not
    a percentage: unlike interrogate, nothing here also counts total public members, and a bare
    count isn't comparable across repos of different sizes -- visibility only, no aggregate finding."""
    if _DOTNET_NO_PROJECT_RE.search(raw):
        return [], {}
    return [], {"documentation": {"dotnet_undocumented_public_members": len(_CS1591_RE.findall(raw))}}


def parse_bandit(raw: str) -> ParseResult:
    """bandit -f json: {"results": [{filename, line_number, test_id, test_name, issue_severity,
    issue_confidence, issue_text, issue_cwe: {id, link}}, ...]}. Python SAST -- the licence-clean
    replacement for the official semgrep python pack (see the module docstring's licence rule).

    The raw extraction (JSON shape, field names, path normalization) lives in
    `gates.sast_parsers.parse_bandit` now -- shared with quick_scan.py's same-turn Stop hook check,
    which used to duplicate this same extraction independently (Task 6). This function's own job is
    only the part that's genuinely THIS gate's opinion: mapping bandit's native severity string into
    this pipeline's tier vocabulary and building the persisted `Finding`.
    """
    findings: list[Finding] = []
    for hit in sast_parsers.parse_bandit(raw):
        tier = normalize_tier(hit.raw_severity)
        findings.append(
            Finding(
                finding_key=stable_id("sast", f"{hit.rule_id}:{hit.line}", hit.file),
                tool=hit.tool,
                rule_id=hit.rule_id,
                severity=tier or "low",
                raw_severity=hit.raw_severity,
                file=hit.file,
                line=hit.line,
                # This gate's own exact original fallback chain (Task 6 review fix): message never
                # consulted test_name at all (only issue_text/raw_message, then rule_id); title
                # tries test_name FIRST. Neither falls back to a fabricated "bandit finding" string
                # -- rule_id (always present) is the true last resort.
                message=hit.raw_message or hit.rule_id,
                cwe=f"CWE-{hit.cwe_id}" if hit.cwe_id else None,
                category="sast",
                title=hit.test_name or hit.raw_message or hit.rule_id,
                severity_source="native" if tier else "defaulted",
                sources=("bandit",),
            )
        )
    return findings, {}


# eslint-plugin-sonarjs rules that Sonar itself classifies as CODE SMELLS (readability, structure),
# not vulnerabilities or security hotspots. They are graded as maintainability, so a deeply nested
# ternary no longer weighs on the security subscore of every repository ratifyr scans (owner decision
# 2026-11-21). Every other sonarjs rule -- no-hardcoded-secrets/-passwords, no-os-command-from-path,
# super-linear-regex, publicly-writable-directories, no-clear-text-protocols, hashing, ... -- stays
# `sast`. An explicit list, never the whole namespace: a rule missing here errs towards security.
SONARJS_MAINTAINABILITY_RULES = frozenset({
    "sonarjs/cognitive-complexity",
    "sonarjs/no-nested-conditional",
    "sonarjs/no-nested-template-literals",
    "sonarjs/no-nested-assignment",
    "sonarjs/no-nested-functions",
    "sonarjs/no-all-duplicated-branches",
    "sonarjs/no-duplicated-branches",
    "sonarjs/no-identical-functions",
    "sonarjs/no-collapsible-if",
    "sonarjs/no-redundant-jump",
    "sonarjs/no-small-switch",
    "sonarjs/prefer-single-boolean-return",
    "sonarjs/prefer-immediate-return",
    "sonarjs/unused-import",
    "sonarjs/no-unused-vars",
    "sonarjs/no-dead-store",
    "sonarjs/redundant-type-aliases",
    "sonarjs/concise-regex",
    "sonarjs/regex-complexity",
    "sonarjs/todo-tag",
    "sonarjs/fixme-tag",
    "sonarjs/parameterized-tests",
})


def parse_eslint(raw: str) -> ParseResult:
    """`eslint -f json`: [{filePath, messages: [{ruleId, severity(1|2), message, line}]}].
    Keeps only security-relevant namespaces (see `sast_parsers.ESLINT_SECURITY_PREFIXES`);
    `security/` rules are pattern-based possible-injection/unsafe-API detections -> medium,
    `sonarjs/` hotspots -> low. Both are `derived`: ESLint's own 1/2 severity encodes the config's
    opinion, not risk -- see `SastHit.derived_severity`'s own docstring for why that derivation is
    shared rather than repeated here. Category: `sast`, except the sonarjs code-smell rules in
    `SONARJS_MAINTAINABILITY_RULES`, which grade as `maintainability`.

    The raw extraction lives in `gates.sast_parsers.parse_eslint_security` now -- see
    `parse_bandit`'s own comment just above (same Task 6 consolidation, same reasoning)."""
    return [
        Finding(
            finding_key=stable_id("sast", f"{hit.rule_id}:{hit.line}", hit.file),
            tool=hit.tool,
            rule_id=hit.rule_id,
            severity=hit.derived_severity,
            raw_severity=hit.raw_severity,
            file=hit.file,
            line=hit.line,
            # Same formula as parse_bandit above -- test_name is always "" for an eslint hit, so
            # this reduces to `raw_message or rule_id` exactly as this gate's original did (eslint's
            # own message/rule_id fallback was already identical between both original parsers, so
            # sast_parsers.py folds it into raw_message directly -- see SastHit.raw_message).
            message=hit.raw_message or hit.rule_id,
            category="maintainability" if hit.rule_id in SONARJS_MAINTAINABILITY_RULES else "sast",
            title=hit.test_name or hit.raw_message or hit.rule_id,
            severity_source="derived",
            sources=("eslint-security",),
        )
        for hit in sast_parsers.parse_eslint_security(raw)
    ], {}


# Root-caused 2026-09-12: neither WCAG-contrast nor "unhandled HTTP/Observable error" has any
# deterministic tool in this roster -- both were caught only by an LLM audit's own diligence, which
# is why a real WCAG AA violation (white text on a gold button, ~3.24:1) and a missing `error`
# callback survived three straight audit rounds unfixed. Two small, self-contained, first-party
# checks below (no new sandbox-image dependency -- run entirely through the `python3` this image
# already needs for bandit) close both gaps deterministically. Each is intentionally a lightweight,
# regex/text heuristic, not a full CSS/TS parser -- "smallest thing that fails if the logic
# breaks", same bar every other check in this file already holds itself to; false negatives on
# exotic syntax are an accepted tradeoff, a false-positive-heavy check that remediation can't trust
# would be worse. `remediation_verify_fix.md`'s own existing instructions ("a fabricated or
# mistyped id: ... or drop the claim") already cover a finding that turns out not to apply.
#
# Written as a `python3 -c "<script>"` sandbox command rather than a new external binary: adding a
# genuinely new CLI tool would mean rebuilding the sandbox image (agent/src/sandbox-image/); every
# sandbox already has python3 (bandit, this roster's own Python SAST tool, requires it). The two
# script constants below contain no single-quote characters anywhere (comments included) -- each is
# embedded in its ToolSpec.command as `python3 -c '<script>'`, and a literal single quote would
# terminate that shell argument early.
_WCAG_CONTRAST_CHECK_SCRIPT = """
import json
import os
import re

MIN_CONTRAST = 4.5
EXCLUDE_DIRS = {
    "node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", ".angular",
    "bin", "obj", "coverage", "agent-work", ".ai-dev-workflow", "vendor",
}


def srgb_to_linear(c):
    c = c / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def relative_luminance(rgb):
    r, g, b = rgb
    return 0.2126 * srgb_to_linear(r) + 0.7152 * srgb_to_linear(g) + 0.0722 * srgb_to_linear(b)


def contrast_ratio(rgb1, rgb2):
    l1, l2 = relative_luminance(rgb1), relative_luminance(rgb2)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def parse_hex(value):
    value = value.strip()
    m = re.match(r"^#([0-9a-fA-F]{6})$", value)
    if m:
        h = m.group(1)
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
    m = re.match(r"^#([0-9a-fA-F]{3})$", value)
    if m:
        h = m.group(1)
        return tuple(int(c * 2, 16) for c in h)
    return None


def collect_root_vars(text, variables):
    for block in re.finditer(r":root\\s*\\{([^}]*)\\}", text, re.DOTALL):
        for decl in re.finditer(r"--([a-zA-Z0-9_-]+)\\s*:\\s*([^;]+);", block.group(1)):
            variables[decl.group(1)] = decl.group(2).strip()


def resolve_color(value, variables, depth=0):
    if depth > 4:
        return None
    value = value.strip()
    m = re.match(r"^var\\(\\s*--([a-zA-Z0-9_-]+)\\s*(?:,\\s*(.+))?\\)$", value)
    if m:
        referenced = variables.get(m.group(1))
        if referenced is not None:
            return resolve_color(referenced, variables, depth + 1)
        fallback = m.group(2)
        return resolve_color(fallback, variables, depth + 1) if fallback else None
    return parse_hex(value)


def find_source_files(root, suffixes):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith(".")]
        for name in filenames:
            if name.endswith(suffixes):
                yield os.path.join(dirpath, name)


def main():
    paths = list(find_source_files(".", (".css", ".scss")))
    texts = {}
    variables = {}
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                texts[path] = handle.read()
        except OSError:
            continue
    for text in texts.values():
        collect_root_vars(text, variables)

    findings = []
    for path, text in texts.items():
        for block in re.finditer(r"([^{}]+)\\{([^{}]*)\\}", text):
            selector = block.group(1).strip()
            body = block.group(2)
            color_m = re.search(r"(?<![-\\w])color\\s*:\\s*([^;]+);", body)
            bg_m = re.search(r"background(?:-color)?\\s*:\\s*([^;]+);", body)
            if not color_m or not bg_m:
                continue
            color_rgb = resolve_color(color_m.group(1), variables)
            bg_rgb = resolve_color(bg_m.group(1), variables)
            if color_rgb is None or bg_rgb is None:
                continue
            ratio = contrast_ratio(color_rgb, bg_rgb)
            if ratio < MIN_CONTRAST:
                line = text[: block.start()].count(chr(10)) + 1
                findings.append({
                    "file": path,
                    "line": line,
                    "selector": selector,
                    "ratio": round(ratio, 2),
                })

    print(json.dumps(findings))


main()
"""


def _json_object_entries(raw: str) -> list[dict[str, Any]]:
    """The object entries of a check script's JSON-list output, in order; [] when `raw` is not JSON or
    not a list (a script that crashed or printed something else reports nothing)."""
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def _entry_line(entry: dict[str, Any]) -> int | None:
    """A check script entry's `line`, or None when it carries no integer one."""
    line = entry.get("line")
    return line if isinstance(line, int) else None


def parse_wcag_contrast(raw: str) -> ParseResult:
    """Output of `_WCAG_CONTRAST_CHECK_SCRIPT`: a JSON list of {file, line, selector, ratio}."""
    findings: list[Finding] = []
    for entry in _json_object_entries(raw):
        path = _norm_path(str(entry.get("file") or "unknown"))
        line = _entry_line(entry)
        selector = str(entry.get("selector") or "")
        ratio = entry.get("ratio")
        message = (
            f"{selector!r} has ~{ratio}:1 text/background contrast, below WCAG AA's 4.5:1 floor."
        )
        findings.append(
            Finding(
                finding_key=stable_id("maintainability", f"wcag-contrast:{selector}", path),
                tool="wcag-contrast",
                rule_id="wcag-contrast",
                severity="high",
                raw_severity=f"{ratio}:1",
                file=path,
                line=line,
                message=message,
                category="maintainability",
                title="WCAG AA contrast violation",
                severity_source="derived",
                sources=("wcag-contrast",),
            )
        )
    return findings, {}


DESIGN_STATIC_RULES = {
    design_static_checks.RULE_COLORS: "Hardcoded color: use a design token",
    design_static_checks.RULE_WIDTHS: "Fixed width overflows a phone screen",
}


def parse_design_static(rule: str, raw: str) -> ParseResult:
    """Output of design_static_checks.py `--scan`: a JSON list of {path, line, text, rule, fix}. `rule` names
    the ToolSpec: both rules share one module, one output shape and one key scheme. The key carries the
    offending source line, never its number, so a finding that moves with an unrelated edit above it is
    not "new" and two in one file stay two."""
    findings: list[Finding] = []
    for entry in _json_object_entries(raw):
        if entry.get("rule") != rule:
            continue
        path = _norm_path(str(entry.get("path") or "unknown"))
        text = str(entry.get("text") or "")
        findings.append(
            Finding(
                finding_key=stable_id("maintainability", f"{rule}:{text}", path),
                tool=rule,
                rule_id=rule,
                severity="high",
                raw_severity=rule,
                file=path,
                line=_entry_line(entry),
                message=f"{text} -- {entry.get('fix') or ''}".strip(" -"),
                category="maintainability",
                title=DESIGN_STATIC_RULES[rule],
                severity_source="derived",
                sources=(rule,),
            )
        )
    return findings, {}


_UNHANDLED_SUBSCRIBE_CHECK_SCRIPT = """
import json
import os
import re

EXCLUDE_DIRS = {
    "node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", ".angular",
    "bin", "obj", "coverage", "agent-work", ".ai-dev-workflow", "vendor",
}
TEST_SUFFIXES = (".spec.ts", ".spec.tsx", ".test.ts", ".test.tsx", ".e2e.ts")


def find_source_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith(".")]
        for name in filenames:
            if name.endswith((".ts", ".tsx")) and not name.endswith(TEST_SUFFIXES):
                yield os.path.join(dirpath, name)


def find_calls(text, needle):
    calls = []
    start_index = 0
    while True:
        found = text.find(needle, start_index)
        if found == -1:
            break
        open_paren = found + len(needle) - 1
        depth = 1
        i = open_paren + 1
        while i < len(text) and depth > 0:
            ch = text[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            i += 1
        calls.append((found, text[open_paren + 1 : i - 1]))
        start_index = i
    return calls


def has_top_level_comma(args_text):
    depth = 0
    for ch in args_text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return True
    return False


def call_has_error_handler(args_text):
    stripped = args_text.strip()
    if not stripped:
        return True
    if has_top_level_comma(args_text):
        return True
    return bool(re.search(r"(?<![\\w$])error\\s*:", args_text))


def main():
    findings = []
    for path in find_source_files("."):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                text = handle.read()
        except OSError:
            continue
        for offset, args_text in find_calls(text, ".subscribe("):
            if call_has_error_handler(args_text):
                continue
            line = text[:offset].count(chr(10)) + 1
            findings.append({"file": path, "line": line})

    print(json.dumps(findings))


main()
"""


def parse_unhandled_subscribe(raw: str) -> ParseResult:
    """Output of `_UNHANDLED_SUBSCRIBE_CHECK_SCRIPT`: a JSON list of {file, line}."""
    findings: list[Finding] = []
    for entry in _json_object_entries(raw):
        path = _norm_path(str(entry.get("file") or "unknown"))
        line = _entry_line(entry)
        message = (
            ".subscribe() here has no error callback (neither a second argument nor an "
            "object-form `error:` handler) -- a failed request will fail silently instead of "
            "surfacing to the user."
        )
        findings.append(
            Finding(
                finding_key=stable_id("maintainability", f"unhandled-subscribe:{line}", path),
                tool="unhandled-subscribe",
                rule_id="unhandled-subscribe",
                severity="medium",
                raw_severity="",
                file=path,
                line=line,
                message=message,
                category="maintainability",
                title="Observable subscribed with no error handler",
                severity_source="derived",
                sources=("unhandled-subscribe",),
            )
        )
    return findings, {}


# Fraction of SBOM components the dependency graph must actually mention before ancestry is
# reported at all. Syft emits a near-empty graph for some ecosystems (816 components / 20 edges on
# this pipeline's own branch), and a split derived from that describes the tool, not the project.
MIN_GRAPH_COVERAGE = 0.5


def _sbom_parents(dependencies: list[Any]) -> dict[str, set[str]]:
    """child ref -> the refs that depend on it, from a CycloneDX `dependencies` list."""
    parents: dict[str, set[str]] = {}
    for entry in dependencies:
        if not isinstance(entry, dict):
            continue
        ref = entry.get("ref")
        if not isinstance(ref, str):
            continue
        for child in entry.get("dependsOn") or []:
            if isinstance(child, str):
                parents.setdefault(child, set()).add(ref)
    return parents


def _sbom_licences(components: list[Any]) -> dict[str, list[str]]:
    """component ref -> its sorted licence names, for components that declare any."""
    licences: dict[str, list[str]] = {}
    for component in components:
        if not isinstance(component, dict):
            continue
        names: list[str] = []
        for entry in component.get("licenses") or []:
            if not isinstance(entry, dict):
                continue
            licence = entry.get("license") or {}
            name = licence.get("id") or licence.get("name") or entry.get("expression")
            if name:
                names.append(str(name))
        if names:
            licences[str(component.get("bom-ref"))] = sorted(set(names))
    return licences


def sbom_ancestry(doc: dict[str, Any]) -> dict[str, Any]:
    """Direct vs transitive dependencies, and licences, from a CycloneDX document. Pure.

    The `dependencies` graph makes ancestry a FACT -- "you chose this" vs "Next.js chose this" --
    where the alternative is `is_transitive_dependency_file`, which infers it from whether the
    finding's path looks like a lock file. That heuristic is right often and wrong silently: a
    direct dependency pinned in a lock file reads as inherited, and an inherited one surfaced
    against `package.json` reads as chosen.

    Returns `{}` when the document carries no USABLE dependency graph, so callers can tell
    "measured, and everything is direct" apart from "no graph to measure" -- the licence gate must
    not treat an absent graph as proof that nothing is inherited.

    "Usable" is a real threshold, not a formality. Measured on this pipeline's own branch, syft's
    CycloneDX output held **816 components and 20 dependency entries** -- 97% of components appear
    nowhere in the graph. Attributing ancestry from that yields "773 direct, 43 transitive", which is
    not a finding about the project; it is a restatement of which components syft happened to link.
    Below MIN_GRAPH_COVERAGE the honest answer is that ancestry was not measured.
    """
    dependencies = doc.get("dependencies")
    components = doc.get("components") or []
    if not isinstance(dependencies, list) or not dependencies:
        return {}

    all_refs = {c.get("bom-ref") for c in components if isinstance(c, dict) and c.get("bom-ref")}
    parents = _sbom_parents(dependencies)

    # Direct = no COMPONENT depends on it. Its only parent (if any) is the document's subject, which
    # CycloneDX carries in `metadata.component` and not in `components` -- so "chosen by the project"
    # falls out of the graph without needing to identify the root at all. Keying off
    # `metadata.component.bom-ref` instead looked equivalent and was not: a document whose subject
    # ref is absent or spelled differently then yields ZERO direct dependencies and reports every
    # top-level package as inherited.
    if _sbom_graph_coverage(dependencies, parents, all_refs) < MIN_GRAPH_COVERAGE:
        return {}

    direct = {ref for ref in all_refs if not (parents.get(ref, set()) & all_refs)}
    transitive = {ref for ref in all_refs if ref not in direct}

    licences = _sbom_licences(components)

    return {
        "direct": sorted(direct),
        "transitive_count": len(transitive),
        "direct_count": len(direct),
        "licences_by_ref": licences,
        "with_licence": len(licences),
    }


def _sbom_graph_coverage(dependencies: list[Any], parents: dict[str, set[str]], all_refs: set[str]) -> float:
    """Sparsity guard: the share of components the dependency graph says anything about (as a parent or
    a child); 0.0 when there are no components."""
    mentioned = {ref for ref in parents if ref in all_refs}
    for entry in dependencies:
        if isinstance(entry, dict) and isinstance(entry.get("ref"), str) and entry["ref"] in all_refs:
            mentioned.add(entry["ref"])
    return len(mentioned) / len(all_refs) if all_refs else 0.0


def sbom_component_purls(doc: dict[str, Any] | None) -> dict[str, str]:
    """`{ecosystem/name -> version}` for every component with a real package identity (a purl).

    Keyed on the purl's name rather than bom-ref because refs are per-document hashes -- comparing
    two scans by ref reports every component as both removed and added. The version is kept so an
    upgrade reads as an upgrade rather than as a remove/add pair.

    Components WITHOUT a purl are skipped, and that is the whole subtlety. Syft catalogues build
    output as components too: measured on one branch, 404 of 803 entries had no purl and their
    `name` was an absolute file path (`/workspace/repo/apps/api.Tests/bin/Debug/net10.0/Api.dll`).
    A name-based fallback therefore turned a dependency diff into a list of DLLs -- it reported
    "+796 components added" for a run that added roughly 399 packages, which is worse than useless
    because it looks precise. No purl means no package identity, so there is nothing to diff.
    """
    purls: dict[str, str] = {}
    for component in (doc or {}).get("components") or []:
        if not isinstance(component, dict):
            continue
        match = re.match(r"^pkg:([^/]+)/(.+?)@([^?#]+)", component.get("purl") or "")
        if match:
            ecosystem, name, version = match.groups()
            purls[f"{ecosystem}/{name}"] = version
    return purls


def supply_chain_diff(baseline_sbom: dict[str, Any] | None, current_sbom: dict[str, Any] | None) -> dict[str, Any] | None:
    """Which packages this run added, removed or moved. None when either side is unavailable.

    Independent of the `dependencies` graph on purpose -- component identity is what syft reports
    reliably, and `sbom_ancestry` has to decline on a sparse graph. This is the part of "put the SBOM
    to work" that survives contact with syft's actual output.
    """
    if baseline_sbom is None or current_sbom is None:
        return None
    before, after = sbom_component_purls(baseline_sbom), sbom_component_purls(current_sbom)
    added = sorted(name for name in after.keys() - before.keys())
    removed = sorted(name for name in before.keys() - after.keys())
    changed = sorted(
        f"{name}: {before[name]} -> {after[name]}"
        for name in before.keys() & after.keys()
        if before[name] != after[name]
    )
    return {
        "added": added,
        "removed": removed,
        "version_changed": changed,
        "added_count": len(added),
        "removed_count": len(removed),
        "net_change": len(after) - len(before),
    }


def parse_syft(raw: str) -> ParseResult:
    """Summarizes Syft's cyclonedx-json SBOM into a handful of numbers for the metrics dict; the
    full document is persisted separately (`SBOM_PATH`, written by `run_repo_scan` below) rather
    than expanded here -- see the module docstring's SBOM paragraph for why."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}
    components = doc.get("components")
    if not isinstance(components, list):
        return [], {}

    ecosystems: dict[str, int] = {}
    for component in components:
        if not isinstance(component, dict):
            continue
        match = re.match(r"pkg:([^/]+)/", component.get("purl") or "")
        ecosystem = match.group(1) if match else "unknown"
        ecosystems[ecosystem] = ecosystems.get(ecosystem, 0) + 1

    ancestry = sbom_ancestry(doc)
    sbom: dict[str, Any] = {
        "component_count": len(components),
        "ecosystems": dict(sorted(ecosystems.items(), key=lambda kv: (-kv[1], kv[0]))),
        "format": "cyclonedx-json",
    }
    if ancestry:
        # Counts only, plus the direct set: `licences_by_ref` and the full ref lists are large and
        # this fragment lands in the hashed metrics body.
        sbom["direct_count"] = ancestry["direct_count"]
        sbom["transitive_count"] = ancestry["transitive_count"]
        sbom["components_with_licence"] = ancestry["with_licence"]
    else:
        # Distinguishable from "all direct" on purpose -- see sbom_ancestry.
        sbom["ancestry"] = "no_dependency_graph"
    return [], {"sbom": sbom}


_OUTDATED_SECTION_RE = re.compile(r"^### (npm|dotnet|pypi)\b")
_DOTNET_OUTDATED_ROW_RE = re.compile(r"^\s*>\s+(\S+)")


def _outdated_dotnet_count(text: str) -> int | None:
    """Outdated packages in a `dotnet list package --outdated` section (`> ` rows deduped by package name),
    or None -- not measured -- when neither the table header nor the explicit no-updates phrasing is there."""
    if "Top-level Package" in text or "no updates given" in text or "has no updates" in text:
        return len({m.group(1) for line in text.splitlines() if (m := _DOTNET_OUTDATED_ROW_RE.match(line))})
    return None


def _outdated_json_count(section: str, text: str) -> int | None:
    """Outdated packages in an npm (dict) or pypi (list) section's JSON, or None -- not measured -- when the
    section is empty, unparseable, the wrong shape, or npm's own failure report (an `error` key)."""
    if not text:
        return None
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return None
    if section == "npm" and isinstance(doc, dict):
        if "error" in doc:
            return None  # npm's own failure report on stdout -- a failed probe, not a package
        return sum(1 for v in doc.values() if isinstance(v, (dict, list)))
    if section == "pypi" and isinstance(doc, list):
        return len(doc)
    return None


def parse_outdated(raw: str) -> ParseResult:
    """Counts outdated packages per ecosystem from the marker-sectioned output the `outdated`
    ToolSpec's compound script writes. Strictly fail-open: a section only counts as MEASURED when
    the probe's own output actually parses -- a bare `### npm` marker whose probe produced nothing
    (registry unreachable, no node_modules, MSB error) contributes neither a count nor a
    "measured" claim, so the dependencies subscore reads null (weight redistributes), never a
    fabricated 100. No measured sections at all returns `{}`.

    npm sections hold `npm outdated --json` (dict keyed by package; an `error` key is a FAILED
    probe, not one outdated package named "error"), pypi sections hold `pip list --outdated
    --format=json` (a list), dotnet sections hold the human-readable `dotnet list package
    --outdated` table -- credited only when the table header or the explicit "no updates" phrasing
    is present, with `> ` rows deduped by package name (multi-project solutions repeat them)."""
    counts = {"npm": 0, "nuget": 0, "pypi": 0}
    measured: list[str] = []
    section: str | None = None
    buffer: list[str] = []

    def _mark(name: str) -> None:
        """Records an ecosystem as measured, once."""
        if name not in measured:
            measured.append(name)

    def _flush() -> None:
        """Counts the buffered section's outdated packages into its ecosystem, marking it measured only when its
        probe output actually parses, then clears the buffer."""
        nonlocal buffer, section
        if section is None:
            buffer = []
            return
        text = "\n".join(buffer).strip()
        buffer = []
        count = _outdated_dotnet_count(text) if section == "dotnet" else _outdated_json_count(section, text)
        if count is not None:
            counts["nuget" if section == "dotnet" else section] += count
            _mark(section)

    for line in raw.splitlines():
        match = _OUTDATED_SECTION_RE.match(line)
        if match:
            _flush()
            section = match.group(1)
        else:
            buffer.append(line)
    _flush()

    if not measured:
        return [], {}
    return [], {"outdated": {**counts, "total": sum(counts.values()), "checked": measured}}


# --- dedup ------------------------------------------------------------------------------------


class _UnionFind:
    """Disjoint-set union over advisory ids, with a lexicographic tie-break so the grouping does not depend on
    insertion order."""
    def __init__(self) -> None:
        """Starts with every id its own set."""
        self._parent: dict[str, str] = {}

    def find(self, item: str) -> str:
        """The representative of an item's set, adding the item if new and compressing the path."""
        self._parent.setdefault(item, item)
        root = item
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[item] != root:  # path compression
            self._parent[item], item = root, self._parent[item]
        return root

    def union(self, a: str, b: str) -> None:
        """Joins the two items' sets under the lexicographically smaller root."""
        root_a, root_b = self.find(a), self.find(b)
        if root_a != root_b:
            # Lexicographic tie-break keeps the structure independent of insertion order, which is
            # what makes `canonical_advisory_id` deterministic across runs.
            low, high = sorted((root_a, root_b))
            self._parent[high] = low


def canonical_advisory_id(ids: Iterable[str]) -> str:
    """CVE beats GHSA beats everything else; ties broken lexicographically. Deterministic by
    construction -- no dependence on which tool reported first."""
    candidates = sorted({i for i in ids if i})
    if not candidates:
        return "unknown"
    return (
        next((i for i in candidates if _CVE_RE.match(i)), None)
        or next((i for i in candidates if _GHSA_RE.match(i)), None)
        or candidates[0]
    )


def build_alias_map(findings: Sequence[Finding]) -> dict[str, str]:
    """advisory id -> canonical id, over the union of every alias set any tool reported.

    This is the whole point of running trivy *and* osv-scanner: they agree on most advisories but
    name them differently (CVE-2024-1234 vs GHSA-xxxx-yyyy-zzzz), and only OSV publishes the alias
    list that links them.
    """
    union = _UnionFind()
    for finding in findings:
        if finding.category != "vulnerability":
            continue
        ids = [i for i in (finding.rule_id, *finding.aliases) if i]
        for other in ids[1:]:
            union.union(ids[0], other)
        for identifier in ids:
            union.find(identifier)

    groups: dict[str, set[str]] = {}
    for identifier in list(union._parent):
        groups.setdefault(union.find(identifier), set()).add(identifier)
    return {
        identifier: canonical_advisory_id(members)
        for members in groups.values()
        for identifier in members
    }


def _package_key(finding: Finding) -> str:
    """A finding's package identity for dedup: its purl without qualifiers when present, else ecosystem:name,
    lowercased."""
    pkg = finding.package or {}
    purl = pkg.get("purl")
    if purl:
        return str(purl).lower().split("?", 1)[0]
    return f"{(pkg.get('ecosystem') or '').lower()}:{(pkg.get('name') or '').lower()}"


def _dedup_key(finding: Finding, alias_map: dict[str, str]) -> tuple[str, ...]:
    """The key two findings must share to be one issue: package and canonical advisory for a vulnerability, file
    and line for a secret, else category, file, line and rule."""
    if finding.category == "vulnerability":
        canonical = alias_map.get(finding.rule_id, finding.rule_id)
        return ("vulnerability", _package_key(finding), canonical)
    if finding.category == "secret":
        # Two tools flagging the same line are the same leaked credential, whatever they call the rule.
        return ("secret", finding.file, str(finding.line))
    return (finding.category, finding.file, str(finding.line), finding.rule_id or finding.cwe or "")


def _merged_package(group: Sequence[Finding]) -> dict[str, Any] | None:
    """The group's package fields, later truthy values winning; dev_only only when every member says so."""
    package: dict[str, Any] | None = None
    for finding in group:
        if not finding.package:
            continue
        package = {**(package or {}), **{k: v for k, v in finding.package.items() if v}}
    # dev_only must hold for EVERY occurrence: the group spans lockfiles and tools, and one runtime
    # (or scope-unknown, e.g. trivy) member makes the merged finding runtime. The truthy merge above
    # would let a single dev lockfile's True outvote them.
    if package and not all((f.package or {}).get("dev_only") for f in group):
        package.pop("dev_only", None)
    return package


def _merge(group: Sequence[Finding], alias_map: dict[str, str]) -> Finding:
    """One finding standing for a duplicate group: the most severe (then longest-message) member, with the
    canonical advisory id, every alias and source, the merged package, the worst severity, the best severity
    source and the group size."""
    primary = max(group, key=lambda f: (_severity_rank(f.severity), len(f.message)))
    aliases = sorted({a for f in group for a in f.aliases if a})
    sources = tuple(sorted({s for f in group for s in f.sources}))

    package = _merged_package(group)

    vulnerability = primary.category == "vulnerability"
    canonical = alias_map.get(primary.rule_id, primary.rule_id) if vulnerability else primary.rule_id
    cve = _merged_cve([canonical] + aliases, primary.cve)

    return replace(
        primary,
        finding_key=_merged_finding_key(primary, canonical, package) if vulnerability else primary.finding_key,
        rule_id=canonical,
        severity=_worst(*(f.severity for f in group)),
        cve=cve,
        aliases=tuple(a for a in aliases if a != cve),
        package=package,
        cwe=next((f.cwe for f in group if f.cwe), None),
        severity_source=_best_severity_source(group),
        sources=sources,
        occurrences=len(group),
    )


def _merged_cve(ids: list[str], primary_cve: str | None) -> str | None:
    """The first CVE id among the canonical id and the group's aliases, else the primary's own CVE."""
    return next((a for a in ids if _CVE_RE.match(a or "")), None) or primary_cve


def _merged_finding_key(primary: Finding, canonical: str, package: dict[str, Any] | None) -> str:
    """A merged vulnerability's stable id: the canonical advisory on the package, at the primary's file."""
    return stable_id("vulnerability", f"{canonical}:{(package or {}).get('name', 'unknown')}", primary.file)


def _severity_rank(severity: str) -> int:
    """The severity's position in SEVERITY_ORDER (higher is worse); 0 for an unknown severity."""
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 0


def _best_severity_source(group: Sequence[Finding]) -> str:
    """The group's most trustworthy severity source: "native" from any tool beats a derived or defaulted
    guess from another."""
    return next(
        (s for s in ("native", "derived", "defaulted") if any(f.severity_source == s for f in group)),
        "defaulted",
    )


def dedupe(findings: Sequence[Finding]) -> tuple[list[Finding], int]:
    """Returns (deduped findings, number of findings collapsed away)."""
    alias_map = build_alias_map(findings)
    groups: dict[tuple[str, ...], list[Finding]] = {}
    for finding in findings:
        groups.setdefault(_dedup_key(finding, alias_map), []).append(finding)
    merged = [_merge(group, alias_map) for group in groups.values()]
    return sort_findings(merged), len(findings) - len(merged)


def sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Total order, so two runs over an unchanged tree serialize byte-identically: worst severity
    first, then path, line (None before 1), rule, finding_key and title (spec §3.2) -- the same
    order every Code Health list and the Metrics Report's top issues use."""
    return sorted(
        findings,
        key=lambda f: (
            -(SEVERITY_ORDER.index(f.severity) if f.severity in SEVERITY_ORDER else 0),
            f.file or "",
            f.line if f.line is not None else -1,
            f.rule_id or "",
            f.finding_key,
            f.title or "",
        ),
    )


# --- report assembly --------------------------------------------------------------------------


def _clamp(value: float) -> float:
    """The value limited to the 0..100 score range."""
    return max(0.0, min(100.0, value))


def _density_score(risk_units: float, kloc: float | None) -> float:
    """Research-note density model, security-leg parameters. `kloc=None` (scc absent or failed)
    floors like the smallest app: no size relief, never amplified."""
    size_factor = (max(kloc or 0.0, _SECURITY_MIN_KLOC) / _SECURITY_REF_KLOC) ** 0.5
    return _clamp(100.0 * math.exp(-(risk_units / size_factor) / _SECURITY_DECAY))


def kloc_from_metrics(metrics: dict[str, Any]) -> float | None:
    """Authored-code kloc: scc's non-blank non-comment `code` lines, data/markup languages
    excluded (see _NON_CODE_LANGUAGES). None when scc didn't run in this profile."""
    languages = (metrics.get("size") or {}).get("languages")
    if not isinstance(languages, list):
        return None
    code = sum(
        int(lang.get("code") or 0)
        for lang in languages
        if isinstance(lang, dict) and lang.get("name") not in _NON_CODE_LANGUAGES
    )
    return round(code / 1000.0, 2)


def _security_subscore(
    security_by_severity: dict[str, int], security_measured: bool, coverage_fraction: float,
    kloc: float | None, basis: dict[str, str],
) -> float | None:
    """health_score's security leg (see its docstring); writes basis["security"] when measured."""
    security: float | None = None
    if security_measured and coverage_fraction >= 0.5:
        risk_units = sum(_RISK_UNITS[level] * security_by_severity.get(level, 0) for level in _RISK_UNITS)
        security = round(_density_score(risk_units, kloc), 1)
        finding_count = sum(security_by_severity.get(level, 0) for level in _RISK_UNITS)
        basis["security"] = (
            f"{finding_count} finding(s), {risk_units:.1f} risk units / "
            + (f"{kloc:.1f} kloc" if kloc is not None else "kloc unmeasured (min size)")  # fits a report row
        )
    elif security_measured:
        basis["security"] = (
            f"unmeasured: only {coverage_fraction:.0%} of applicable security tools completed (< 50%)"
        )
    return security


def _coverage_subscore(coverage: dict[str, Any], basis: dict[str, str]) -> float | None:
    """The coverage leg: 0.75 line plus 0.25 branch rate (line alone without a branch rate), recording its
    basis; None when no line rate was measured."""
    line, branch = coverage.get("line_rate"), coverage.get("branch_rate")
    coverage_sub: float | None = None
    if isinstance(line, (int, float)):
        if isinstance(branch, (int, float)):
            coverage_sub = _clamp(0.75 * line + 0.25 * branch)
            basis["coverage"] = f"line {line:.1f}%, branch {branch:.1f}%"
        else:
            coverage_sub = _clamp(float(line))
            basis["coverage"] = f"line {line:.1f}% (no branch rate)"
    return coverage_sub


def _ac_subscore(
    ac_verification: dict[str, Any] | None, ac_execution: dict[str, Any] | None, basis: dict[str, str],
) -> float | None:
    """The AC-verification leg: solidly verified ACs plus half the flaky ones, over all ACs, recording its
    basis; None when the suites were not evaluated."""
    ac_sub: float | None = None
    total_acs = (ac_verification or {}).get("total")
    execution = ac_execution or {}
    if (
        isinstance(total_acs, int) and total_acs > 0
        and execution.get("status") not in (None, "not_evaluated")
        and isinstance(execution.get("solidly_verified"), int)
    ):
        flaky = len(execution.get("flaky") or [])
        ac_sub = _clamp(100.0 * (execution["solidly_verified"] + 0.5 * flaky) / total_acs)
        basis["ac_verification"] = f"{execution['solidly_verified']} solid + {flaky} flaky of {total_acs} ACs"
    return ac_sub


def _complexity_subscore(complexity: dict[str, Any], basis: dict[str, str]) -> float | None:
    """The complexity leg from mean and max cyclomatic complexity (0.7 mean part, 0.3 max part), recording its
    basis; None when no mean was measured."""
    complexity_sub: float | None = None
    mean_ccn, max_ccn = complexity.get("mean_ccn"), complexity.get("max_ccn")
    if isinstance(mean_ccn, (int, float)):
        mean_part = _clamp(100.0 - 10.0 * max(0.0, mean_ccn - 5.0))
        max_part = _clamp(100.0 - 2.0 * max(0.0, (max_ccn or 0) - 15.0))
        complexity_sub = _clamp(0.7 * mean_part + 0.3 * max_part)
        basis["complexity"] = f"mean CCN {mean_ccn}, max {max_ccn}"
    return complexity_sub


def _dependencies_subscore(outdated: dict[str, Any], basis: dict[str, str]) -> float | None:
    """The dependencies leg: 100 minus 5 per stale package, recording its basis; None when the outdated probe
    measured nothing."""
    if not isinstance(outdated.get("total"), int):
        return None
    basis["dependencies"] = f"{outdated['total']} stale package(s)"
    return _clamp(100.0 - min(100.0, 5.0 * outdated["total"]))


def _lighthouse_subscore(lighthouse: dict[str, Any], category: str, basis: dict[str, str]) -> float | None:
    """A Lighthouse leg (`accessibility` or `performance`) as-is from the worst measured route, recording its
    basis; None when Lighthouse did not score it."""
    value = lighthouse.get(category)
    if not isinstance(value, (int, float)):
        return None
    basis[category] = f"Lighthouse {category}, worst measured route"
    return _clamp(float(value))


def _duplication_subscore(metrics: dict[str, Any], basis: dict[str, str]) -> float | None:
    """The duplication leg: 100 minus 3 per duplicated percent, recording its basis; None when jscpd measured
    nothing."""
    duplication_pct = (metrics.get("duplication") or {}).get("percent")
    if not isinstance(duplication_pct, (int, float)):
        return None
    basis["duplication"] = f"{duplication_pct}% duplicated"
    return _clamp(100.0 - 3.0 * duplication_pct)


def _maintainability_subscore(maintainability_count: int, metrics: dict[str, Any], basis: dict[str, str]) -> float:
    """The maintainability leg: 100 minus 3 per maintainability finding (always computable), averaged with the
    Python docstring coverage when it was measured; records its basis."""
    maintainability_sub = _clamp(100.0 - 3.0 * maintainability_count)
    basis["maintainability"] = f"{maintainability_count} finding(s)"
    docstring_pct = (metrics.get("documentation") or {}).get("python_docstring_coverage_percent")
    if isinstance(docstring_pct, (int, float)):
        maintainability_sub = _clamp((maintainability_sub + docstring_pct) / 2.0)
        basis["maintainability"] += f", docstring coverage {docstring_pct}%"
    return maintainability_sub


def _coverage_multiplier(coverage_fraction: float) -> float:
    """sqrt(fraction / MIN_SECURITY_COVERAGE), 1.0 at or above it (health_score's whole-score factor)."""
    min_security_coverage = workflow_config.MIN_SECURITY_COVERAGE
    return (
        1.0
        if coverage_fraction >= min_security_coverage or min_security_coverage <= 0
        else (max(coverage_fraction, 0.0) / min_security_coverage) ** 0.5
    )


def health_score(
    *,
    security_by_severity: dict[str, int],
    security_measured: bool,
    maintainability_count: int,
    metrics: dict[str, Any],
    ac_verification: dict[str, Any] | None = None,
    ac_execution: dict[str, Any] | None = None,
    kloc: float | None = None,
    coverage_fraction: float = 1.0,
) -> dict[str, Any]:
    """One explicit formula in one place: nine 0-100 subscores, each None when its input was not
    measured, combined by HEALTH_WEIGHTS with unmeasured weights redistributed proportionally,
    then multiplied by the security-tool-coverage factor. Returns {"score": int|None, "raw": ...,
    "coverage_multiplier": ..., "coverage_fraction": ..., "subscores": {...}, "weights_used": {...},
    "basis": {...}} -- `weights_used` is what the score actually weighed and, with
    `coverage_fraction` and HEALTH_SCORE_VERSION, the comparability key for the regression gate.

    Deliberate shapes, documented in docs/HEALTH-SCORE.md:
      * security counts APPLICATION security findings only (non-application paths are excluded by
        the caller; a lizard complexity "high" is not a security issue), density-normalised:
        100*exp(-(risk_units/sqrt(max(kloc,10)/10))/25) -- size-aware above 10 kloc, never
        amplified below it. None -- not 100 -- when fewer than half the applicable security tools
        completed: a number built from two of five tools is not a measurement.
      * the coverage multiplier sqrt(fraction/MIN_SECURITY_COVERAGE) applies to the WHOLE score:
        a partial security measurement makes the whole verdict less trustworthy. Raw and adjusted
        are both reported; `score` is the adjusted one.
      * coverage/duplication are the raw measurements, not distance-to-the-gate: those thresholds
        are already hard gates elsewhere, and a leg that saturates at 100 on every passing run
        measures nothing.
      * dependency CVEs and licence findings score in `security`; the dependencies leg is
        staleness only (no double-counting).
      * `active_critical_count` (caller-side) is display/banner only -- it never caps the score.

    v2 (removed): security = 100 - (40*crit + 15*high + 5*med + 1*low), absolute counts, no size
    normalization, None on ANY security-tool failure (whose 0.40 weight then redistributed --
    INFLATING the score exactly when measurement was weakest).
    v1 (removed): 100 - (25*crit + 10*high + 3*med + 0.5*low over ALL findings)
                  - 2*(dup% over 3) - 3*(mean_ccn over 5).
    """
    complexity = metrics.get("complexity") or {}
    coverage = metrics.get("coverage") or {}
    lighthouse = metrics.get("lighthouse") or {}
    outdated = metrics.get("outdated") or {}
    basis: dict[str, str] = {}

    security = _security_subscore(security_by_severity, security_measured, coverage_fraction, kloc, basis)
    coverage_sub = _coverage_subscore(coverage, basis)

    dependencies = _dependencies_subscore(outdated, basis)
    ac_sub = _ac_subscore(ac_verification, ac_execution, basis)
    accessibility = _lighthouse_subscore(lighthouse, "accessibility", basis)
    performance = _lighthouse_subscore(lighthouse, "performance", basis)
    complexity_sub = _complexity_subscore(complexity, basis)
    duplication_sub = _duplication_subscore(metrics, basis)
    maintainability_sub = _maintainability_subscore(maintainability_count, metrics, basis)

    subscores: dict[str, float | None] = {
        "security": security,
        "coverage": coverage_sub,
        "dependencies": dependencies,
        "ac_verification": ac_sub,
        "accessibility": accessibility,
        "complexity": complexity_sub,
        "performance": performance,
        "duplication": duplication_sub,
        "maintainability": maintainability_sub,
    }

    multiplier = _coverage_multiplier(coverage_fraction)
    health_weights = _health_weights()
    present = {name: health_weights[name] for name, sub in subscores.items() if sub is not None}
    total_weight = sum(present.values())
    if not present or total_weight <= 0:
        return {
            "score": None, "raw": None, "coverage_multiplier": round(multiplier, 4),
            "coverage_fraction": round(coverage_fraction, 4), "subscores": subscores,
            "weights_used": {}, "basis": basis,
        }
    weights_used = {name: round(w / total_weight, 4) for name, w in present.items()}
    raw = sum(subscores[name] * weights_used[name] for name in weights_used)
    return {
        "score": max(0, min(100, round(raw * multiplier))),
        "raw": round(_clamp(raw), 1),
        "coverage_multiplier": round(multiplier, 4),
        "coverage_fraction": round(coverage_fraction, 4),
        "subscores": {k: (round(v, 1) if v is not None else None) for k, v in subscores.items()},
        "weights_used": weights_used,
        "basis": basis,
    }


# Paths whose findings are REPORTED but never block a merge: they are not the application. Three
# kinds, all observed gating a real run -- 53 of its 68 gating findings came from here:
#   * the pipeline's own scratch output. `agent-work/gitleaks.json` IS a secret-scanner report, so
#     scanning it finds 48 "Base64 High Entropy String" secrets -- the pipeline flagging its own
#     evidence of scanning, and by far the loudest signal in the run.
#   * build outputs and restored artifacts (bin/, obj/, .next/, dist/), which are regenerated.
#   * vendored third-party payloads -- node_modules and, memorably, a downloaded Chromium's bundled
#     accessibility scripts under .playwright-browsers/.
# Nothing here is code a human wrote or can meaningfully fix, and a gate that blocks on it teaches
# people to ignore the gate.
#
# .angular is Angular's build cache -- its vite/deps/*.js are vendored framework bundles, exactly
# .next's equivalent. Observed live (run e890f410): four lizard complexity findings in
# .angular/cache/.../deps/@angular_platform-browser.js gated an adversarial rebuild to escalation
# before this entry existed.
#
# Single source of truth: several of repo_scan.py's own scan-tool commands (below, TOOLS) also need
# to EXCLUDE these same paths from what they walk, not just from what gates -- deriving both from
# one tuple means the gate filter and what a tool actually scans can never drift apart the way N
# independently hand-typed lists would.
_NON_APPLICATION_DIR_NAMES: tuple[str, ...] = (
    "agent-work", ".ai-dev-workflow", "node_modules", ".playwright-browsers",
    "bin", "obj", "dist", "build", "out", ".next", ".nuxt", ".angular",
    ".venv", "venv", "vendor", "TestResults", "coverage",
)
_NON_APPLICATION_PATH_RE = re.compile(
    r"(^|/)(" + "|".join(re.escape(n) for n in _NON_APPLICATION_DIR_NAMES) + r")/",
)


def is_non_application_path(path: str | None, *, ignored_prefixes: frozenset[str] | None = None) -> bool:
    """True for pipeline scratch, build output, and vendored payloads. Pure; self-checked below.

    `ignored_prefixes=None` (every live-tree caller): a non-application name at ANY depth -- a live
    tree holds installs and builds next to each project (apps/web/node_modules, apps/api/bin).
    A frozenset (the Code Health scan of a clean extraction, spec §5.1): the name counts only as the
    FIRST segment, or under a directory prefix in `ignored_prefixes` (the .gitignored ones, from
    `git check-ignore`). Anywhere else it is application code, so moving code into src/vendor/
    cannot hide it."""
    if not path:
        return False
    if ignored_prefixes is None:
        return bool(_NON_APPLICATION_PATH_RE.search(path if path.startswith("/") else f"/{path}"))
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if len(parts) > 1 and parts[0] in _NON_APPLICATION_DIR_NAMES:
        return True
    return any("/".join(parts[:i]) in ignored_prefixes for i in range(1, len(parts)))


# A dotted .NET test project (Api.Tests, Api.IntegrationTests): its own assembly (A54).
_BYPASS_TEST_DIR_GLOBS = ("*.*Tests", "*.*Test")
# Names a test runner collects, never routed or compiled into the app.
_BYPASS_TEST_FILE_GLOBS = ("*.test.*", "*.spec.*", "test_*.py", "*_test.py", "conftest.py")


def is_bypass_test_path(path: str | None) -> bool:
    """True for a test file, the one place a no_auth_bypass finding is advisory (A8/U6). Narrow on
    purpose: a dotted test-project folder, a runner-collected file name, or a `*.setup.*` file under
    a `tests`/`e2e` folder. Everything else gates, look-alikes a project can route or compile included
    (app/api/e2e/login/route.ts, apps/Api/AuthTests.cs, an undotted src/IntegrationTests/ -- Known
    limitation). _SKIP_DIRS and is_non_application_path play no part: a bypass under build/ gates.
    Case-sensitive on every host. Pure."""
    *dirs, base = (path or "").split("/")
    if any(fnmatchcase(d, g) for d in dirs for g in _BYPASS_TEST_DIR_GLOBS):
        return True
    if any(fnmatchcase(base, g) for g in _BYPASS_TEST_FILE_GLOBS):
        return True
    return any(d in ("tests", "e2e") for d in dirs) and fnmatchcase(base, "*.setup.*")


# The sandbox clone's root, as some tools report a path (osv/trivy on lockfiles); matches
# sandbox.local_docker.WORKSPACE_DIR_IN_CONTAINER.
_LIVE_REPO_ROOT = "/workspace/repo/"


def drop_platform_written(findings: Sequence[Finding], platform_paths: Iterable[str]) -> list[Finding]:
    """`findings` minus those in a file the platform writes whose content is all derived
    (code_health.platform_written_paths: the traceability matrix) -- never the app's code, so no
    finding there is the app's to fix or to be scored on. Exact repo-relative match only. The Code Health
    scan's filtered tree never holds these files (extract_commit drops them), and run_repo_scan applies
    this to every tool's findings, the platform pass over the unfiltered copy included; this keeps the
    live-tree scan -- the Quality tab, its pills, Remediation -- in agreement with it. Order-preserving. Pure."""
    skip = frozenset(platform_paths)

    def rel(path: str) -> str:
        """A finding's path relative to the live repo root, forward slashes, no leading slash."""
        path = _norm_path(path or "")
        return path[len(_LIVE_REPO_ROOT):] if path.startswith(_LIVE_REPO_ROOT) else path.lstrip("/")

    return [f for f in findings if rel(f.file) not in skip]


def nested_non_application_dirs(paths: Iterable[str]) -> list[str]:
    """Every directory prefix BELOW the root whose last segment is a non-application name -- the
    only candidates `ignored_prefixes` can usefully hold (ask `git check-ignore` about these)."""
    return sorted({
        "/".join(parts[: i + 1])
        for parts in (p.split("/") for p in paths)
        for i in range(1, len(parts) - 1)
        if parts[i] in _NON_APPLICATION_DIR_NAMES
    })


def non_application_dirs(paths: Iterable[str], ignored_prefixes: frozenset[str]) -> list[str]:
    """The shortest directory prefixes under which `is_non_application_path(...,
    ignored_prefixes=...)` holds: deleting them from a clean extraction leaves exactly the
    application files. Built from the predicate itself, so there is no second copy of the rule."""
    dirs: set[str] = set()
    for path in paths:
        parts = path.split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            if is_non_application_path(f"{prefix}/x", ignored_prefixes=ignored_prefixes):
                dirs.add(prefix)
                break
    return sorted(dirs)


# Rule namespaces that describe PORTABILITY/STYLE rather than a defect. semgrep ships an i18n pack
# whose `jsx-not-internationalized` fires on every literal string in a component -- 7 gating findings
# on a counter app, for text no requirement asked to be translatable. Reported, never blocking:
# these say "you have not internationalised this", which is a product decision, not a security or
# correctness problem, and a gate that blocks on it blocks every UI app forever.
_NON_GATING_RULE_RE = re.compile(
    r"\.portability\.|i18next|jsx-not-internationalized"
    # Fires once per dependency block in package.json -- a generic "you have dependencies" lint
    # rather than a finding about this code. Six identical copies gated one run.
    r"|package-dependencies-check"
    # bash-obfuscation-dev-null (malicious-code-ruleset): flags ANY `> /dev/null`/`2>/dev/null`
    # redirect as output-hiding obfuscation. Root-caused live (income-investor thread f0fef8ba,
    # 2026-09-26): fired on run-all-tests.sh's own `trap "... 2>/dev/null ..." EXIT` cleanup --
    # `kill $PID 2>/dev/null || true` silencing "no such process" on an already-dead PID, the most
    # ordinary shell-script idiom there is, not malware hiding its actions. Unfixable by the app
    # loop without breaking the script's own error handling, so it deadlocked adversarial-compliance's
    # rebuild cap every resume. Narrowly scoped to this ONE leaf rule -- every other
    # malicious-code-ruleset check (real obfuscation: base64/hex-encoded eval, etc.) stays fully
    # gating.
    r"|bash-obfuscation-dev-null"
)

# Lock files list TRANSITIVE dependencies -- packages this application never chose. A licence
# obligation on one of them is a decision for a human (and often has no action available at all:
# @img/sharp-* arrives with Next.js itself and cannot be removed from it), so it is reported and
# never blocking. A licence finding on the MANIFEST, which the app author does control, still gates.
_LOCK_FILE_RE = re.compile(r"(^|/)(package-lock\.json|packages\.lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|go\.sum)$")


def is_transitive_dependency_file(path: str | None) -> bool:
    """True for lock files, whose contents are resolved transitively rather than authored. Pure."""
    return bool(path) and bool(_LOCK_FILE_RE.search(path))


def is_advisory_rule(rule_id: str | None) -> bool:
    """True for rules that report a stylistic/portability preference, not a defect. Pure."""
    return bool(rule_id) and bool(_NON_GATING_RULE_RE.search(rule_id))


def risk_accepted_reason(finding: Finding) -> str | None:
    """The risk note for a vulnerability that is recorded, not gating -- or None when it gates.

    Both must hold: the package is dev-only on the scanner's own word (`dev_only`, set by
    parse_osv from `dependency_groups` and kept by _merge only when every occurrence agrees), AND
    no fixed version exists from any tool (`fixed_version` empty). No fix means no lap can clear
    it; dev-only means it never ships. Acceptance run 922d30c1 burned all 3 rebuild laps on exactly
    this (braces 3.0.3, devDependency, no fixed event) -> rebuild_cap_exceeded. Any fixed version,
    or any runtime occurrence, keeps it gating. Pure."""
    pkg = finding.package or {}
    if finding.category != "vulnerability" or not pkg.get("dev_only") or pkg.get("fixed_version"):
        return None
    return f"no fix available; dev-only: {finding.rule_id} in {pkg.get('name') or 'unknown'}@{pkg.get('version') or '?'}"


def is_gating(
    finding: Finding,
    *,
    severity_floor: str,
    introduced_ids: frozenset[str] | None,
    direct_dependencies: frozenset[str] | None = None,
    known_gap_ids: frozenset[str] | None = None,
    ignored_prefixes: frozenset[str] | None = None,
) -> bool:
    """Security gates absolutely, at or above the floor -- an inherited CVE is still exploitable.
    Quality gates only on what this pipeline introduced, so a brownfield repo's pre-existing debt
    cannot deadlock its first gate. With no baseline (greenfield) `introduced_ids` is None and
    every quality finding gates, which is the same rule.

    `known_gap_ids` is the finding_keys remediation's own `known_gaps` already explained (see
    gates/remediation_gate.accounted_for) -- security or quality, same as remediation's own gate
    draws no category distinction there. `None` (the default) excludes nothing, so every existing
    caller that predates this parameter is unaffected.

    Platform-artifact findings (the legacy test sign-in seam, its fixed password) are the
    exception: they gate whatever known_gap_ids, the floor or the path say -- a platform-generated
    backdoor is removed, never explained away, and a tests/ dir, a .gitignored build/ dir or
    .ai-dev-workflow/ is no place to hide one (R119: a project can compile or include any file).

    No_auth_bypass findings (Phase 2 U2) gate whatever the floor, known_gap_ids, the path rule or
    an advisory listing say -- except in a test file (is_bypass_test_path, U6) and, when
    `introduced_ids` is given (remediation's delta only), one already in the baseline. Code Health
    passes None, so every non-test bypass gates there; exit criterion 1 applies the run's baseline
    snapshot itself (inherited_bypass_keys).

    A design-static finding (DESIGN_STATIC_RULES) gates only when `introduced_ids` names it: a whole-tree
    scan can't tell a run's own line from legacy code, and neither can a baseline older than
    design/tokens.css, so the run says (design_tokens_gate.design_finding_keys). With None, nothing does.

    `ignored_prefixes`: see is_non_application_path -- None keeps the live-tree rule; a ScanReport
    from a clean extraction passes its own frozenset."""
    # Before the path rule (R119): a platform backdoor gates wherever it is.
    if is_platform_artifact_rule(finding.rule_id):
        return True
    if is_bypass_rule(finding.rule_id):
        return not is_bypass_test_path(finding.file) and (introduced_ids is None or finding.finding_key in introduced_ids)
    # Checked before category: a finding outside the application never gates, however severe it
    # looks, because there is nothing in the product to fix.
    if is_non_application_path(finding.file, ignored_prefixes=ignored_prefixes):
        return False
    if finding.rule_id in DESIGN_STATIC_RULES:
        return introduced_ids is not None and finding.finding_key in introduced_ids
    if is_advisory_rule(finding.rule_id):
        return False
    if risk_accepted_reason(finding):
        return False
    if known_gap_ids is not None and finding.finding_key in known_gap_ids:
        return False
    return _gates_by_category(
        finding, severity_floor=severity_floor, introduced_ids=introduced_ids, direct_dependencies=direct_dependencies,
    )


def _gates_by_category(
    finding: Finding, *, severity_floor: str, introduced_ids: frozenset[str] | None,
    direct_dependencies: frozenset[str] | None,
) -> bool:
    """is_gating's category rule for a finding no earlier rule decided: an inherited lock-file licence never
    gates; security gates at or above the floor; quality gates at or above the floor and only when this
    pipeline introduced it (every quality finding with no baseline)."""
    if _is_inherited_licence(finding, direct_dependencies):
        return False
    if finding.category in SECURITY_CATEGORIES:
        return meets_or_exceeds(finding.severity, severity_floor)
    if finding.category in QUALITY_CATEGORIES:
        # The floor applies here TOO. Without it a `low` finding gates while a `low` security
        # finding does not -- observed: "Docstring coverage under threshold" (low) blocking a run
        # whose floor was `medium`, which is not a defensible reason to refuse a merge.
        if not meets_or_exceeds(finding.severity, severity_floor):
            return False
        return introduced_ids is None or finding.finding_key in introduced_ids
    return False


def _is_inherited_licence(finding: Finding, direct_dependencies: frozenset[str] | None) -> bool:
    """Whether a licence finding is an obligation inherited through a lock file, so not actionable here.

    Only when it really is inherited: with the lockfile's own direct-dependency set available, a
    licence on a package THIS project chose still gates -- it is a decision someone here made and
    can unmake. Without that set (`None`), every lock-file licence stays advisory, which is the
    older, blunter behaviour."""
    if finding.category != "license" or not is_transitive_dependency_file(finding.file):
        return False
    package_name = (finding.package or {}).get("name") if finding.package else None
    return direct_dependencies is None or not package_name or package_name not in direct_dependencies


def inherited_bypass_keys(snapshot: Mapping[str, Any] | None, keys_now: Iterable[str]) -> frozenset[str]:
    """The no_auth_bypass finding keys a brownfield run inherited (A12): those `keys_now` (one entry
    per current finding) holds no more often than the run's baseline snapshot's `bypass_counts`.
    A greenfield snapshot, one without `bypass_counts` (degraded or pre-Phase-2), a key absent from
    it or seen more often now -> not inherited (fail closed). Pure."""
    counts = (snapshot or {}).get("bypass_counts")
    if (snapshot or {}).get("greenfield") is not False or not isinstance(counts, dict):
        return frozenset()
    now = Counter(keys_now)
    return frozenset(k for k, n in now.items() if isinstance(counts.get(k), int) and n <= counts[k])


def _security_tool_coverage(tools: Sequence[dict[str, Any]]) -> tuple[float, bool]:
    """(coverage_fraction, security_measured) over the selected security tools whose `applies` probe did not
    rule them out: the share that completed (1.0 when none were required), and whether any was required."""
    security_runs = [
        t for t in tools
        if t.get("name") in _SECURITY_TOOL_NAMES and t.get("status") != "not_applicable"
    ]
    coverage_fraction = (
        sum(1 for t in security_runs if t.get("status") == "ok") / len(security_runs)
        if security_runs else 1.0
    )
    return coverage_fraction, bool(security_runs)


def _degraded_tools(tools: Sequence[dict[str, Any]]) -> list[str]:
    """The tools that did not complete, sorted. `outdated` is excluded: it is fail-open-by-design and
    networked, so its failure already reads as an unmeasured (null) subscore -- listing it here would park
    a permanent false "summary is partial" flag on every airgapped deployment. `not_applicable` is excluded
    too: "no Python here" is a fact about the repo, not a degraded signal."""
    return sorted(
        t["name"] for t in tools
        if t.get("status") not in ("ok", "not_applicable") and t.get("name") != "outdated"
    )


def _summary_measures(
    metrics: dict[str, Any], worst_open_severity: str, security_by_severity: dict[str, int],
) -> dict[str, Any]:
    """The metrics bar's measures: the security worst-open severity and tally, duplication, mean CCN, line
    coverage and the Lighthouse scores (None when not measured)."""
    lighthouse = metrics.get("lighthouse") or {}
    return {
        "security": {"worst_open_severity": worst_open_severity, "by_severity": security_by_severity},
        "duplication_percent": (metrics.get("duplication") or {}).get("percent"),
        "mean_ccn": (metrics.get("complexity") or {}).get("mean_ccn"),
        "coverage_line_rate": (metrics.get("coverage") or {}).get("line_rate"),
        # Measured by e2e_nodes against the LIVE app and merged into metrics by
        # metrics_compute_node -- never by a scan tool here (this module's contract is
        # offline, no running app). None/absent on non-UI repos and runs whose e2e never
        # produced a score; the frontend hides the chips on absence.
        "lighthouse_performance": lighthouse.get("performance"),
        "accessibility_score": lighthouse.get("accessibility"),
    }


@dataclass(frozen=True)
class ScanReport:
    """One repository scan: deduped findings, metrics, per-tool runs, repo facts, the optional AC verification
    and execution, the direct dependencies, the ignored path prefixes and the scan policy applied."""
    findings: tuple[Finding, ...]
    metrics: dict[str, Any]
    tools: tuple[dict[str, Any], ...]
    repo: dict[str, Any]
    deduped_count: int
    # The Eval layer (ac_eval.py), absent unless a caller asked for it. Split in two because only
    # one half can live inside content_hash: `ac_verification` is static analysis of the worktree,
    # while `ac_execution` runs the suites and is therefore legitimately non-deterministic.
    ac_verification: dict[str, Any] | None = None
    ac_execution: dict[str, Any] | None = None
    # Packages the project itself declared, read from the lockfile's root entry. Lets is_gating tell
    # "we chose this LGPL package" from "our framework did" -- see direct_dependency_names.
    direct_dependencies: frozenset[str] | None = None
    # None for a live-tree scan; frozenset() for run_repo_scan(root=...) on a clean extraction --
    # selects is_non_application_path's root-segment rule for every consumer of this report.
    ignored_prefixes: frozenset[str] | None = None
    # The repository's scan policy (repo_scan_policy): the declared rule scopes code_health_findings
    # removes, disclosed by summary()["scan_policy"] and the Code Health section's "scoped" rows with
    # the count each removed. () = no policy (every finding counts).
    scan_policy: tuple[dict[str, Any], ...] = ()

    def summary(
        self,
        *,
        severity_floor: str | None = None,
        introduced_ids: frozenset[str] | None = None,
        known_gap_ids: frozenset[str] | None = None,
    ) -> dict[str, Any]:
        """The scan's headline numbers: full counts by severity and category, the scored Code Health tallies,
        the gating count at the severity floor (read live from config when None), tool coverage and the metric
        measures."""
        # None (every real caller) resolves config.SECURITY_SEVERITY_FLOOR fresh on every call, not
        # a value frozen at function-definition time -- a live, per-session-pinned Org Setting has
        # to be read this way, not baked into a default argument.
        if severity_floor is None:
            severity_floor = workflow_config.SECURITY_SEVERITY_FLOOR
        by_severity = {level: 0 for level in SEVERITY_ORDER}
        by_category: dict[str, int] = {}
        gating = 0
        for finding in self.findings:
            # FULL counts (display truthfully); the scored tallies below use the Code Health set.
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
            by_category[finding.category] = by_category.get(finding.category, 0) + 1
            if is_gating(
                finding,
                severity_floor=severity_floor,
                introduced_ids=introduced_ids,
                direct_dependencies=self.direct_dependencies,
                known_gap_ids=known_gap_ids,
                ignored_prefixes=self.ignored_prefixes,
            ):
                gating += 1
        # Security-only severity tally (a lizard "high" complexity finding is not a security issue)
        # over the ONE Code Health finding set -- see code_health_findings.
        security_by_severity, maintainability_count = _graded_tallies(
            code_health_findings(self.findings, ignored_prefixes=self.ignored_prefixes, scan_policy=self.scan_policy)
        )
        # Enum is `none|info|low|medium|high|critical` -- the full SEVERITY_ORDER vocabulary plus
        # "none" for zero open security findings. "info" is a real, reachable value (not clamped
        # to "low" or hidden as "none"): Trivy reports NONE/NEGLIGIBLE severities that
        # normalize_tier() maps to "info" on SECURITY_CATEGORIES findings (vulnerability/misconfig/
        # license), and hiding or inflating that would misreport what was actually found.
        worst_open_severity = next(
            (level for level in reversed(SEVERITY_ORDER) if security_by_severity.get(level, 0)), "none"
        )
        # Security-tool coverage: `required` = selected security tools whose `applies` probe did
        # not rule them out; the fraction of those that completed drives both the whole-score
        # multiplier and (below 50%) an unmeasured security leg -- a failed tool now COSTS score
        # instead of redistributing its weight (v2 inflated exactly when measurement was weakest).
        coverage_fraction, security_measured = _security_tool_coverage(self.tools)
        degraded = _degraded_tools(self.tools)
        kloc = kloc_from_metrics(self.metrics)
        health = health_score(
            security_by_severity=security_by_severity,
            security_measured=security_measured,
            maintainability_count=maintainability_count,
            metrics=self.metrics,
            ac_verification=self.ac_verification,
            ac_execution=self.ac_execution,
            kloc=kloc,
            coverage_fraction=coverage_fraction,
        )
        return {
            "health_score": health["score"],
            "health_raw": health["raw"],
            "health_coverage_multiplier": health["coverage_multiplier"],
            "health_coverage_fraction": health["coverage_fraction"],
            "health_subscores": health["subscores"],
            "health_weights_used": health["weights_used"],
            "health_basis": health["basis"],
            "health_score_version": HEALTH_SCORE_VERSION,
            # Display/banner only -- never caps or overrides the score. Application security
            # criticals, same tally the security leg scores.
            "active_critical_count": security_by_severity.get("critical", 0),
            "kloc": kloc,
            "degraded": degraded,
            "by_severity": by_severity,
            "by_category": dict(sorted(by_category.items())),
            # Every declared scope with the number of findings it took out of the scored set (0 is a
            # row too): the Quality tab and the report show them, so a scoped score is an honest score.
            "scan_policy": scan_policy_rows(self.findings, ignored_prefixes=self.ignored_prefixes, scan_policy=self.scan_policy),
            "deduped_count": self.deduped_count,
            "gating_count": gating,
            "severity_floor": severity_floor,
            "measures": _summary_measures(self.metrics, worst_open_severity, security_by_severity),
        }

    def to_dashboard_dict(self, *, severity_floor: str | None = None, introduced_ids: frozenset[str] | None = None) -> dict[str, Any]:
        """The committed dashboard report: every finding with its gating and actionable flags, public metrics,
        the summary with the vulnerability-data date, and a content hash over only the deterministic parts
        (timing-noisy metrics and AC execution stay outside it)."""
        # None (every real caller) resolves config.SECURITY_SEVERITY_FLOOR fresh on every call --
        # see summary()'s own identical comment just above for why this can't be a default arg.
        if severity_floor is None:
            severity_floor = workflow_config.SECURITY_SEVERITY_FLOOR
        findings = [
            _dashboard_finding(
                f,
                gating=is_gating(
                    f,
                    severity_floor=severity_floor,
                    introduced_ids=introduced_ids,
                    direct_dependencies=self.direct_dependencies,
                    ignored_prefixes=self.ignored_prefixes,
                ),
                # The fix-everything contract remediation's gate enforces: every severity ("info"
                # floor), application code only, quality debt only when introduced by this
                # pipeline, security always -- the same split is_gating already draws.
                actionable=is_gating(
                    f,
                    severity_floor="info",
                    introduced_ids=introduced_ids,
                    direct_dependencies=self.direct_dependencies,
                    ignored_prefixes=self.ignored_prefixes,
                ),
            )
            for f in self.findings
        ]
        metrics = _public_metrics(self.metrics)
        body: dict[str, Any] = {"findings": findings, "metrics": metrics}
        # INSIDE the hash: static AC verification is pure worktree analysis, so an unchanged repo
        # must hash identically with it present.
        if self.ac_verification is not None:
            body["ac_verification"] = self.ac_verification
        # OUTSIDE the hash: lighthouse scores are timing-noisy live-app measurements merged in by
        # metrics_compute_node, not worktree analysis -- hashing them would break the "unchanged
        # repo hashes identically" contract the module docstring promises (same reasoning as
        # ac_execution below, except lighthouse must stay inside `metrics` because the delta
        # engine digs metrics.lighthouse.* -- so the HASH excludes it rather than the report).
        # `outdated` is excluded for the same reason from the other direction: an upstream registry
        # publishing a release changes it with zero repo change.
        hash_body = {**body, "metrics": {k: v for k, v in metrics.items() if k not in ("lighthouse", "outdated")}}
        now = datetime.now(timezone.utc)
        summary = self.summary(severity_floor=severity_floor, introduced_ids=introduced_ids)
        # The vulnerability data's date and, past SCAN_DATA_MAX_AGE_DAYS, the Quality tab's notice.
        summary["scan_data"] = scan_data_status(vulnerability_data_as_of(self.tools), now)
        report = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "content_hash": content_hash(hash_body),
            "repo": self.repo,
            "summary": summary,
            **body,
            "tools": list(self.tools),
        }
        # OUTSIDE the hash, and added after it is computed: running a suite twice can legitimately
        # give different answers (that is what the flake metric measures), so including execution
        # would break the module's documented determinism contract on the first flaky test.
        if self.ac_execution is not None:
            report["ac_execution"] = self.ac_execution
        return report


def _unscoped_code_health_findings(
    findings: Sequence[Finding], *, ignored_prefixes: frozenset[str] | None = None
) -> list[Finding]:
    """code_health_findings before the repository's scan policy: the set a scope is counted against."""
    return [
        f for f in findings
        if (
            is_platform_artifact_rule(f.rule_id)
            or (not is_bypass_test_path(f.file) if is_bypass_rule(f.rule_id)
                else not is_non_application_path(f.file, ignored_prefixes=ignored_prefixes))
        )
        and not is_advisory_rule(f.rule_id)
        and not risk_accepted_reason(f)
        and f.category != "license"
    ]


def code_health_findings(
    findings: Sequence[Finding], *, ignored_prefixes: frozenset[str] | None = None,
    scan_policy: Sequence[Mapping[str, Any]] = (),
) -> list[Finding]:
    """The ONE Code Health finding set (spec §5.1): application paths only (see
    is_non_application_path -- `ignored_prefixes` selects the rule, None = live tree), minus
    advisory rules, risk-accepted findings (dev-only, no fix: they never ship and no lap can clear
    them, run 922d30c1), licence findings (a legal signal, not a defect) and the findings the
    repository's declared scan policy scopes out (`scan_policy`, repo_scan_policy: a rule class that
    misfires on the repository's nature; never a secret, never a critical -- apply_scan_policy).
    No baseline, no known_gaps. ScanReport.summary()'s scored tallies, code_health_measure() and
    code_health.compute_code_health's findings/top issues all read this. A platform-artifact finding
    is kept on any path, and a no_auth_bypass one on any path but a test file, as is_gating gates
    them (R119, U6), so the score and the gate agree; an inherited bypass is taken back out per run
    (code_health.report_only_bypass, A49). Order-preserving. Pure."""
    kept, _rows = apply_scan_policy(_unscoped_code_health_findings(findings, ignored_prefixes=ignored_prefixes), scan_policy)
    return kept


def scan_policy_rows(
    findings: Sequence[Finding], *, ignored_prefixes: frozenset[str] | None = None,
    scan_policy: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """What the policy did to this scan: one row per declared scope, in policy order, with the number
    of Code Health findings it removed (0 included -- a declared scope is always disclosed). Pure."""
    _kept, rows = apply_scan_policy(_unscoped_code_health_findings(findings, ignored_prefixes=ignored_prefixes), scan_policy)
    return rows


def scope_matches(scope: Mapping[str, Any], finding: Finding) -> bool:
    """One scope against one finding: the tool (the ToolSpec name -- a finding's `sources` -- or the
    name the finding reports), the rule id (exact, or a prefix when the scope's ends in `*`), and the
    path under one of the scope's prefixes (none = anywhere). A `secret`-category or `critical`
    finding never matches, whatever the scope says: the policy is for rule classes that misfire on a
    repository's nature, not for hiding a real problem. Pure."""
    if finding.category == "secret" or finding.severity == "critical":
        return False
    tool = scope.get("tool")
    if tool != finding.tool and tool not in (finding.sources or ()):
        return False
    if not _scope_rule_matches(str(scope.get("rule_id") or ""), finding.rule_id or ""):
        return False
    return _scope_path_matches(scope.get("paths") or (), finding.file or "")


def _scope_rule_matches(rule: str, rule_id: str) -> bool:
    """A scope's rule id against a finding's: a prefix match when the scope's ends in `*`, else exact."""
    return rule_id.startswith(rule[:-1]) if rule.endswith("*") else rule_id == rule


def _scope_path_matches(paths: Any, file: str) -> bool:
    """Whether the finding's path is one of the scope's paths or under one of them; no paths = anywhere."""
    if not paths:
        return True
    path = file.lstrip("/")
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in (str(x).strip("/") for x in paths) if p)


def apply_scan_policy(
    findings: Sequence[Finding], scan_policy: Sequence[Mapping[str, Any]],
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """(kept, rows): the findings no scope matched, and every scope with the count it removed. A
    finding matched by two scopes counts once, for the first. Order-preserving. Pure."""
    if not scan_policy:
        return list(findings), []
    counts = [0] * len(scan_policy)
    kept: list[Finding] = []
    for f in findings:
        hit = next((i for i, scope in enumerate(scan_policy) if scope_matches(scope, f)), None)
        if hit is None:
            kept.append(f)
        else:
            counts[hit] += 1
    rows = [
        {"tool": str(s.get("tool")), "rule_id": str(s.get("rule_id")), "paths": [str(p) for p in (s.get("paths") or [])],
         "reason": str(s.get("reason") or ""), "count": n}
        for s, n in zip(scan_policy, counts, strict=True)
    ]
    return kept, rows


def _graded_tallies(findings: Iterable[Finding]) -> tuple[dict[str, int], int]:
    """(security_by_severity, maintainability_count) over an already-filtered finding set: security
    categories by severity; maintainability findings except the two whose signal health_score
    already blends in directly (lizard complexity, interrogate's percentage)."""
    by_severity = {level: 0 for level in SEVERITY_ORDER}
    maintainability_count = 0
    for finding in findings:
        if finding.category in SECURITY_GRADING_CATEGORIES:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        elif finding.category == "maintainability" and finding.rule_id not in _MAINTAINABILITY_EXCLUDED_RULE_IDS:
            maintainability_count += 1
    return by_severity, maintainability_count


def code_health_measure(report: "ScanReport") -> dict[str, Any]:
    """health_score() over the Code Health finding set and the `code_health` tools only -- the
    full dict (score, raw, subscores, basis, weights_used, coverage_multiplier, coverage_fraction)
    that report_scores.code_health_category turns into the Code Health category.

    Tool filter: on a wider scan ("full"), a finding counts if its primary `tool` OR any corroborating
    `sources` entry is a code_health tool -- a code_health-only scan would still have found it. The
    coverage, Lighthouse and dependency-freshness legs are stripped, so their subscores come out None:
    Code Health scans a clean checkout with no installs and no running app (spec §5.1, D1)."""
    static_tools = frozenset(PROFILES["code_health"])
    findings = [
        f for f in code_health_findings(report.findings, ignored_prefixes=report.ignored_prefixes, scan_policy=report.scan_policy)
        if f.tool in static_tools or set(f.sources) & static_tools
    ]
    security_by_severity, maintainability_count = _graded_tallies(findings)
    security_runs = [
        t for t in report.tools
        if t.get("name") in (static_tools & _SECURITY_TOOL_NAMES) and t.get("status") != "not_applicable"
    ]
    coverage_fraction = (
        sum(1 for t in security_runs if t.get("status") == "ok") / len(security_runs) if security_runs else 1.0
    )
    static_metrics = {k: v for k, v in report.metrics.items() if k not in ("coverage", "lighthouse", "outdated")}
    return health_score(
        security_by_severity=security_by_severity,
        security_measured=bool(security_runs),
        maintainability_count=maintainability_count,
        metrics=static_metrics,
        ac_verification=None,
        ac_execution=None,
        kloc=kloc_from_metrics(report.metrics),
        coverage_fraction=coverage_fraction,
    )


# Which `summary()["measures"]` keys a given scan profile's own tools actually measure. A
# partial-profile scan (quality-remediation's own scan runs only scc/lizard/jscpd;
# security-remediation's runs only semgrep/trivy/gitleaks/osv-scanner) must not blank the OTHER
# loop's measures just because this scan's tool set doesn't touch them -- merge_measures keeps the
# prior value for any key not in this set. A profile absent from this mapping (namely "full", the
# baseline/metrics-report scan) measures everything a SCANNER can report, so merge_measures is a
# scanner-key no-op for it -- but NOT a full no-op: the _E2E_SOURCED_MEASURES below come from
# e2e's live-app run rather than any scan tool, are deliberately NOT listed in any profile here
# (listing them would blank them with fresh Nones), and are prior-preserved on every profile.
PROFILE_MEASURES: dict[str, frozenset[str]] = {
    "quality": frozenset({"duplication_percent", "mean_ccn"}),
    "security": frozenset({"security"}),
}


# Measures NO scan profile computes: lighthouse comes from e2e_nodes' live-app run, merged into
# metrics only by metrics_compute_node. Deliberately absent from every PROFILE_MEASURES set AND
# preserved from the prior summary on every merge (including "full"): a "full" scan measures
# everything a SCANNER can report, but these two come from outside the scanner set entirely, so
# any post-metrics summary writer (the per-commit background refresh, a re-entrant remediation
# re-scan) would otherwise overwrite real scores with None and hide the chips it just showed
# (2026-08-24 audit).
_E2E_SOURCED_MEASURES = frozenset({"lighthouse_performance", "accessibility_score"})

# The one score that lives at the TOP level of the summary (not in `measures`) and that a plain
# scan's summary() never produces: the code_health_preview row, stamped only onto full-profile
# summaries (see with_code_health). Same failure mode as _E2E_SOURCED_MEASURES: without carrying it
# forward, a partial-profile scan would blank the Metrics Bar's preview ring.
_CARRIED_SUMMARY_SCORES = frozenset({"code_health_preview"})


def with_code_health(summary: dict[str, Any], report: "ScanReport") -> dict[str, Any]:
    """Stamps the Metrics Bar's mid-run Code Health preview onto a FULL-profile scan's summary (the
    background refresh and the baseline): one server-built row, scored by the Metrics Report's own
    function (report_scores.code_health_category over code_health_measure) and labelled a preview --
    a live-tree scan that may run fewer tools than the report's clean extraction (spec §10). Not done
    inside summary() itself: a partial-profile scan (quality/security remediation) would score with
    half the code_health tools missing and come out wrong, not just stale."""
    from . import report_scores  # local: report_scores imports this module at load time

    category = report_scores.code_health_category(code_health_measure(report), report.metrics, [], 0, tools=list(report.tools))
    return {**summary, "code_health_preview": {
        "key": "code_health", "label": "Code Health (preview)", "score": category["score"], "status": category["status"],
        "basis": f"Preview of the latest commit scan, which may run fewer tools; the final report decides. {category['basis']}",
    }}


def merge_measures(prior_summary: dict[str, Any] | None, new_summary: dict[str, Any], profile: str) -> dict[str, Any]:
    """Merges a partial-profile scan's `measures` onto the prior summary's (the previous latest,
    or the baseline) -- see PROFILE_MEASURES. Every other field of `new_summary` (health_score,
    gating_count, by_severity, ...) is this scan's own and is returned untouched; only `measures`
    keys the profile's own tools didn't compute fall back to the prior value, so quality-remediation's
    scan can't zero out security's chip mid-run (or security-remediation's blank quality's).

    _E2E_SOURCED_MEASURES fall back to the prior value whenever this scan didn't carry them --
    on EVERY profile, "full" included, since no scanner ever measures them (see the constant's
    own comment above). _CARRIED_SUMMARY_SCORES do the same at the top level.
    """
    if prior_summary is None:
        return new_summary
    new_measures = _merged_measures(
        prior_summary.get("measures") or {}, new_summary.get("measures") or {}, PROFILE_MEASURES.get(profile),
    )
    carried = {
        key: prior_summary[key]
        for key in _CARRIED_SUMMARY_SCORES
        if new_summary.get(key) is None and prior_summary.get(key) is not None
    }
    if new_measures == (new_summary.get("measures") or {}) and not carried:
        return new_summary
    return {**new_summary, **carried, "measures": new_measures}


def _merged_measures(
    prior_measures: dict[str, Any], new_measures_in: dict[str, Any], measured: Any,
) -> dict[str, Any]:
    """This scan's measures with each gap filled from the prior ones: a key the profile's own tools
    (`measured`, None = every key) did not compute, or an e2e-sourced measure this scan did not carry."""
    new_measures = dict(new_measures_in)
    for key, prior_value in prior_measures.items():
        scanner_gap = measured is not None and key not in measured and key in new_measures
        e2e_gap = key in _E2E_SOURCED_MEASURES and new_measures.get(key) is None
        if scanner_gap or e2e_gap:
            new_measures[key] = prior_value
    return new_measures


def _dashboard_finding(finding: Finding, *, gating: bool, actionable: bool = False) -> dict[str, Any]:
    """`tools` (the corroborating sources) rides along so the exit report's findings table can show
    who said what; the richer `tool`/`sources` pair stays on Finding.to_dict() for gate callers."""
    return {
        "id": finding.finding_key,
        "category": finding.category,
        "severity": finding.severity,
        "severity_source": finding.severity_source,
        "gating": gating,
        "actionable": actionable,
        "tools": sorted(finding.sources) if finding.sources else [finding.tool],
        "title": finding.title or finding.rule_id,
        "description": finding.message,
        "location": {"path": finding.file, "start_line": finding.line, "end_line": finding.end_line},
        "rule_id": finding.rule_id or None,
        "cve": finding.cve,
        "aliases": list(finding.aliases),
        "cwe": finding.cwe,
        "package": finding.package,
        "confidence": "corroborated" if len(finding.sources) > 1 else "single",
        "occurrences": finding.occurrences,
        # Only when set: the exit report's risk notes and disposition column read it.
        **({"risk_accepted_reason": reason} if (reason := risk_accepted_reason(finding)) else {}),
    }


def _public_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    """Strips the `_`-prefixed join scratch (`_by_path`, `_per_file`) that the parsers hand to
    `_assemble_metrics` but that has no business in a committed artifact."""
    return {
        section: {k: v for k, v in values.items() if not k.startswith("_")}
        for section, values in sorted(metrics.items())
        if isinstance(values, dict)
    }


def content_hash(body: dict[str, Any]) -> str:
    """Over findings + metrics only. `generated_at` and per-tool durations are excluded on purpose,
    so an unchanged repo hashes identically on a re-run and the dashboard can say "nothing moved"."""
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _assemble_metrics(fragments: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Merges parser fragments and computes the one cross-tool metric: hotspots, which need churn
    (git) joined against complexity (lizard). Neither tool can produce it alone."""
    metrics: dict[str, Any] = {}
    for fragment in fragments:
        for section, values in fragment.items():
            metrics.setdefault(section, {}).update(values)

    churn = metrics.get("churn") or {}
    per_file = churn.pop("_per_file", None)
    ccn_by_path = (metrics.get("complexity") or {}).pop("_by_path", {})
    if per_file:
        hotspots = sorted(
            (
                {
                    "path": path,
                    "commits": entry["commits"],
                    "lines_changed": entry["lines_changed"],
                    "ccn": ccn_by_path.get(path, 0),
                    # Churn x complexity: the file everyone keeps editing *and* nobody can read.
                    "hotspot_score": round(entry["lines_changed"] * max(ccn_by_path.get(path, 0), 1) / 100.0, 2),
                }
                for path, entry in per_file.items()
            ),
            key=lambda h: (-h["hotspot_score"], h["path"]),
        )
        churn["hotspots"] = hotspots[:20]
    return metrics


# --- delta ------------------------------------------------------------------------------------


# Declared, never inferred: more lines of code is not a regression, more duplication is.
_METRIC_DIRECTIONS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("health_score", ("summary", "health_score"), "higher_is_better"),
    ("duplication_percent", ("metrics", "duplication", "percent"), "lower_is_better"),
    ("mean_ccn", ("metrics", "complexity", "mean_ccn"), "lower_is_better"),
    ("functions_over_threshold", ("metrics", "complexity", "functions_over_threshold"), "lower_is_better"),
    ("total_loc", ("metrics", "size", "total_loc"), "neutral"),
    ("coverage_line_rate", ("metrics", "coverage", "line_rate"), "higher_is_better"),
    ("coverage_branch_rate", ("metrics", "coverage", "branch_rate"), "higher_is_better"),
    # Dependency bloat. "neutral" on purpose: adding packages is how features get built, so a
    # framework install is not a regression -- but "this run added 47 components" is exactly the
    # kind of change that should be visible in a review rather than discovered later.
    ("sbom_component_count", ("metrics", "sbom", "component_count"), "neutral"),
    # Lighthouse, measured live by e2e_nodes and merged in by metrics_compute_node (see
    # summary()'s measures comment). _dig returns None when absent, and the delta engine already
    # skips None-on-either-side metrics, so non-UI repos never report a lighthouse regression.
    ("lighthouse_performance", ("metrics", "lighthouse", "performance"), "higher_is_better"),
    ("accessibility_score", ("metrics", "lighthouse", "accessibility"), "higher_is_better"),
)


def _dig(doc: dict[str, Any], path: Sequence[str]) -> Any:
    """The value at a key path in nested dicts, or None where the path breaks."""
    for key in path:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(key)
    return doc


def diff_scans(baseline: dict[str, Any] | None, current: dict[str, Any]) -> dict[str, Any] | None:
    """Set arithmetic over stable, line-independent finding ids.

    Returns None when there is no baseline -- a fabricated zero-delta would read as "we changed
    nothing" when the truth is "we never measured".
    """
    if not baseline or baseline.get("baseline") is None and "findings" not in baseline:
        return None

    baseline_findings = {f["id"]: f for f in baseline.get("findings") or []}
    current_findings = {f["id"]: f for f in current.get("findings") or []}

    fixed = [_delta_entry(baseline_findings[i]) for i in sorted(baseline_findings.keys() - current_findings.keys())]
    introduced = [_delta_entry(current_findings[i]) for i in sorted(current_findings.keys() - baseline_findings.keys())]
    persisted = sorted(baseline_findings.keys() & current_findings.keys())
    severity_changed = [
        {"id": i, "from": baseline_findings[i]["severity"], "to": current_findings[i]["severity"]}
        for i in persisted
        if baseline_findings[i]["severity"] != current_findings[i]["severity"]
    ]
    net_change = _net_change(baseline_findings, current_findings)

    return {
        "baseline_commit": (baseline.get("repo") or {}).get("commit"),
        "current_commit": (current.get("repo") or {}).get("commit"),
        "findings": {
            "fixed": fixed,
            "introduced": introduced,
            "persisted": persisted,
            "severity_changed": severity_changed,
            "net_change": net_change,
        },
        "metrics": _metric_deltas(baseline, current),
        "caveats": {
            "db_drift": _db_versions(baseline) != _db_versions(current),
            "baseline_schema_version": baseline.get("schema_version"),
            # A renamed file reads as fixed + introduced: the stable id includes the path.
            # ponytail: accepted; upgrade path is `git log --follow` rename detection if it proves noisy.
            "renames_not_tracked": True,
        },
    }


def _net_change(baseline_findings: dict[str, Any], current_findings: dict[str, Any]) -> dict[str, int]:
    """Per severity, the current findings' count minus the baseline's (every SEVERITY_ORDER level present)."""
    net_change = {level: 0 for level in SEVERITY_ORDER}
    for finding in current_findings.values():
        net_change[finding["severity"]] = net_change.get(finding["severity"], 0) + 1
    for finding in baseline_findings.values():
        net_change[finding["severity"]] = net_change.get(finding["severity"], 0) - 1
    return net_change


def delta_summary(delta: dict[str, Any] | None) -> dict[str, Any] | None:
    """Small, frontend-ready rollup of `diff_scans`' output. metrics_nodes.py used to read a
    `summary` key diff_scans has never produced -- dead since day one, so the UI never got a
    delta at all. None in, None out: no baseline still means no delta, never a fabricated one."""
    if delta is None:
        return None
    findings = delta.get("findings") or {}
    return {
        "fixed_count": len(findings.get("fixed") or []),
        "introduced_count": len(findings.get("introduced") or []),
        "severity_changed": len(findings.get("severity_changed") or []),
        "net_change": findings.get("net_change"),
        "metrics": delta.get("metrics"),
        "baseline_commit": delta.get("baseline_commit"),
    }


def _delta_entry(finding: dict[str, Any]) -> dict[str, Any]:
    """The id, severity, category and title of a finding, as the delta lists carry it."""
    return {
        "id": finding["id"],
        "severity": finding["severity"],
        "category": finding["category"],
        "title": finding.get("title", ""),
    }


def _metric_deltas(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """For each tracked metric present in both reports: from, to, change and whether it improved, regressed or
    stayed neutral, by that metric's polarity."""
    deltas: dict[str, Any] = {}
    for name, path, polarity in _METRIC_DIRECTIONS:
        before, after = _dig(baseline, path), _dig(current, path)
        if before is None or after is None:
            continue
        change = round(after - before, 2)
        if polarity == "neutral" or change == 0:
            direction = "neutral" if change == 0 or polarity == "neutral" else "improved"
        elif polarity == "higher_is_better":
            direction = "improved" if change > 0 else "regressed"
        else:
            direction = "improved" if change < 0 else "regressed"
        deltas[name] = {"from": before, "to": after, "delta": change, "direction": direction}
    return deltas


def _db_versions(report: dict[str, Any]) -> dict[str, Any]:
    """Each tool's vulnerability-database version in a report, by tool name."""
    return {t.get("name"): t.get("db_version") for t in report.get("tools") or [] if t.get("db_version")}


# ------------------------------------------------------------------------------------------------
# Tool table
# ------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolSpec:
    """How one scanner runs: its license, command, output file, parser, version probe, applicability probe,
    accepted exit codes and whether it rebuilds the tree."""
    name: str
    license: str
    permissive: bool
    command: str
    output_path: str
    parse: Callable[[str], ParseResult]
    version_command: str
    # Applicability probe: a shell command exiting 0 when the tool has anything to look at
    # (same find-idiom the `outdated` command uses). None = always applicable. A tool ruled out
    # here records status="not_applicable" -- excluded from summary.degraded AND from the
    # security-coverage denominator, so "no Python in this repo" never reads as a degraded scan.
    applies: str | None = None
    # True when a clean, zero-finding run is expected to leave output_path unwritten (gitleaks --
    # see its own ToolSpec comment below). _run_one synthesizes an empty, successful ToolRun
    # instead of status="failed" ONLY when this is True AND the tool's own exit code says
    # "completed cleanly" (ok_exit_codes) -- a genuine crash (any other exit code) still fails.
    # False (the default) leaves every other tool's contract exactly as it is today.
    empty_output_ok: bool = False
    # The tool's own words for "there is nothing here for me to scan" (an empty repo, no package
    # manifests). When the run failed or produced no report and its output (or report) contains
    # this, the run is recorded as not_applicable -- the tool said so itself, so it is a fact about
    # the repo, not a degraded scan. Matching the tool's own message (not a find-probe of file names
    # we guessed) means a manifest type we never listed can't silently skip a security-critical tool.
    nothing_to_scan_marker: str | None = None
    # The exit codes that mean the tool ran to completion: findings or none (each tool's own
    # contract, documented on its ToolSpec and measured at its pin). Any other exit is a FAILED
    # run even when a report file exists -- a tool that errors out can still leave a valid-looking
    # empty report (osv-scanner wrote `{"results": []}` on exit 127, read as a clean scan for every
    # live-tree scan since the separate git dir; Auth Phase 3a fix round 1).
    ok_exit_codes: frozenset[int] = frozenset({0})
    # Who runs `command` (Auth Phase 3a, R2): a scanner reads repository content, so it runs as the
    # agent in the launcher's verify mode (root-owned PATH -- every tool here is a root-owned binary
    # -- fresh HOME, no user site), where a symlink to a platform secret fails like any agent read.
    # A tool that BUILDS or RESTORES the repo runs its code (MSBuild targets, npm scripts): "agent".
    runs_as: str = "agent:verify"
    # True for a tool that writes the tree's build output (bin/obj, a restore's assets file). It runs
    # under the sandbox's tree-build lock (tree_build_lock), in turn with every other platform
    # build or test, never concurrently: dotnet-docs' rebuild under a coverage replay's `dotnet test`
    # failed that run (thread ecb28cdf). A tool that only reads the tree leaves it False.
    builds_tree: bool = False


# Where the image puts each scanner (agent/sandbox-image/Dockerfile copies ratifyr/images' scanbase and
# codescan to their own root-owned paths): a scan and its version probe run the root-owned binary by
# ABSOLUTE path (Auth Phase 3a, R2/R13), never a name looked up on a PATH something else could answer
# on. Image facts, not tunables. bandit's and eslint-security's commands come from the sandbox-copied
# gates/quick_scan.py: eslint's is already absolute; bandit's name resolves on verify mode's
# root-owned-only PATH (the image's /usr/local/bin link to codescan's bandit).
_BIN: dict[str, str] = {
    **{t: f"{SCANNER_TOOLS_DIR}/{t}/bin/{t}" for t in ("scc", "gitleaks", "trivy", "osv-scanner", "syft")},
    **{t: f"{CODESCAN_DIR}/venv/bin/{t}" for t in ("lizard", "semgrep", "checkov", "interrogate")},
    "bandit": f"{CODESCAN_DIR}/bandit/bin/bandit",  # a venv of its own: the sandbox copies it for the Stop hook
    "jscpd": f"{NODE} {LINT_DIR}/node_modules/jscpd/run-jscpd.js",
    "grep": "/usr/bin/grep", "git": "/usr/bin/git", "python3": "/usr/bin/python3", "dotnet": "/usr/bin/dotnet",
}
# The root-owned prefixes every scanner path above sits under (the self-check holds _BIN to them).
_ROOT_OWNED_BIN_PREFIXES = ("/usr/", "/opt/ratifyr/")

# Applicability probes (ToolSpec.applies). `-print -quit | grep -q .` = exit 0 on first hit.
_PYTHON_FILES_PROBE = (
    "find . -name '*.py' -not -path '*/node_modules/*' -not -path '*/.venv/*' "
    "-not -path '*/agent-work/*' -not -path '*/.ai-dev-workflow/*' -print -quit | grep -q ."
)
_DOTNET_PROJECT_PROBE = (
    "find . -maxdepth 4 \\( -name '*.sln' -o -name '*.csproj' \\) "
    "-not -path '*/obj/*' -not -path '*/node_modules/*' -print -quit | grep -q ."
)
_PACKAGE_JSON_PROBE = "find . -maxdepth 3 -name package.json -not -path '*/node_modules/*' -print -quit | grep -q ."
_CSS_FILES_PROBE = (
    "find . \\( -name '*.css' -o -name '*.scss' \\) -not -path '*/node_modules/*' "
    "-not -path '*/agent-work/*' -not -path '*/.ai-dev-workflow/*' -print -quit | grep -q ."
)
_DESIGN_STATIC_CHECKS = "/opt/aidw-hooks/design_static_checks.py"  # the image's copy (Dockerfile)
_STYLE_FILES_PROBE = (
    "find . \\( " + " -o ".join(f"-name '*{suffix}'" for suffix in design_static_checks.STYLE_SUFFIXES) + " \\) "
    "-not -path '*/node_modules/*' -not -path '*/agent-work/*' -not -path '*/.ai-dev-workflow/*' -print -quit | grep -q ."
)

# Native exclude flags for the scan tools below that -- unlike scc/lizard/jscpd just above -- have
# no exclude scoping of their own, all built from _NON_APPLICATION_DIR_NAMES (the same tuple
# is_non_application_path uses), so the gate filter and what these tools actually walk can never
# drift apart the way independently hand-typed lists would.
_TRIVY_SKIP_DIRS = " ".join(
    f"--skip-dirs '{n}' --skip-dirs '**/{n}'" for n in _NON_APPLICATION_DIR_NAMES
)
_SEMGREP_EXCLUDES = " ".join(f"--exclude '{n}'" for n in _NON_APPLICATION_DIR_NAMES)
_SYFT_EXCLUDES = " ".join(
    f"--exclude './{n}/**' --exclude '**/{n}/**'" for n in _NON_APPLICATION_DIR_NAMES
)
def _checkov_skip_path_regex(names: Sequence[str]) -> str:
    """checkov's --skip-path is a regex, repeatable -- one alternation regex covers every name in one flag."""
    return r"(^|.*/)(" + "|".join(re.escape(n) for n in names) + r")(/|$)"


_CHECKOV_SKIP_PATH_REGEX = _checkov_skip_path_regex(_NON_APPLICATION_DIR_NAMES)
# Root mode (run_repo_scan(root=...)) scans a clean extraction that holds ONLY application files --
# code_health.extract_commit deletes the root-level and .gitignored non-application dirs -- so a
# non-application name deeper down is application code and must be walked (spec §5.1: moving code
# into src/vendor/ must not hide it). The tools then exclude only the scan's own output dir.
_ROOT_EXCLUDED: tuple[str, ...] = ("agent-work",)

# gitleaks has no CLI exclude flag at all (verified against its own pinned v8.30.1 source) -- its
# only mechanism is a --config TOML file's global [allowlist] block (paths/stopwords, verified
# directly against that tag's own shipped default config). [extend] useDefault=true MERGES with
# (never replaces) gitleaks' built-in ruleset.
#
# TOML LITERAL strings (single-quoted), not basic (double-quoted): a basic string only allows the
# TOML spec's own fixed escape set (\b \t \n \f \r \" \\ \uXXXX \UXXXXXXXX) -- re.escape's `\-`
# (produced for every name containing a hyphen, e.g. "agent-work" -> 'agent\-work') is NOT one of
# them, so a double-quoted rendering would make gitleaks fail to even load the config and exit
# non-zero on every run -- silently defeating this tool's own empty_output_ok handling below by
# turning a diagnosed "clean scan" case into an undiagnosed "bad config" one instead. A literal
# string has zero escape processing (its only forbidden character is a literal single quote, which
# none of these names or stopwords contain), so `\-`/`\.` from re.escape round-trip verbatim with no
# TOML-level meaning at all -- gitleaks' OWN shipped default config uses this exact convention
# (`'''...'''` for its own regex-bearing entries). Parsed with tomllib in this module's own
# self-check below, not just eyeballed.
def _gitleaks_allowlist_paths(names: Sequence[str]) -> str:
    """Directory names as gitleaks TOML path patterns (literal strings matching the directory at any depth),
    comma-joined."""
    return ", ".join(f"'(^|/){re.escape(n)}/'" for n in names)


_GITLEAKS_ALLOWLIST_PATHS = _gitleaks_allowlist_paths(_NON_APPLICATION_DIR_NAMES)
# Generic, stack-agnostic placeholder-secret tokens -- broadly true regardless of which of this
# pipeline's 5 tech-stack templates generated the scanned app (none of them document a
# framework-specific false-positive pattern to encode instead, so there is nothing more specific to
# align to).
_GITLEAKS_STOPWORDS = ", ".join(
    f"'{w}'" for w in ("example", "changeme", "placeholder", "test", "xxxxxxxx", "your_api_key_here", "redacted")
)


def _gitleaks_exclude_config(
    extra_stopwords: Sequence[str] = (), extra_allow_paths: Sequence[str] = (),
    *, names: Sequence[str] = _NON_APPLICATION_DIR_NAMES,
) -> str:
    """Builds gitleaks' --config TOML: the fixed base allowlist above, plus any org-configured
    extras (org_settings.py's gitleaks_extra_stopwords/gitleaks_extra_allow_paths, threaded in by
    org_gitleaks_allowlist() below). Extra stopwords get the SAME no-escaping treatment as
    _GITLEAKS_STOPWORDS (literal substrings, not regex) -- they're appended as-is. Extra
    allow-paths are appended UNESCAPED, unlike _GITLEAKS_ALLOWLIST_PATHS's `re.escape(n)` above:
    that escaping is specific to turning a plain directory NAME into a regex-safe literal
    fragment, not a general "how we handle path patterns" convention -- an org's own allow-path
    (e.g. "**/e2e/**") is meant to already BE a regex, and re.escape-ing it would silently turn a
    working pattern into one that can never match, with no error anywhere. Callers must reject
    any extra containing a literal single quote before it reaches here (org_settings.py's
    set_gitleaks_allowlist already does) -- see the TOML-literal-string comment above this
    function for why that one character is the only thing that can corrupt this."""
    base_paths = _gitleaks_allowlist_paths(names)
    paths = ", ".join((base_paths, *(f"'{p}'" for p in extra_allow_paths))) if extra_allow_paths else base_paths
    stopwords = ", ".join((_GITLEAKS_STOPWORDS, *(f"'{w}'" for w in extra_stopwords))) if extra_stopwords else _GITLEAKS_STOPWORDS
    return (
        "[extend]\nuseDefault = true\n\n"
        f"[allowlist]\npaths = [{paths}]\nstopwords = [{stopwords}]\n"
    )


def _build_gitleaks_command(
    extra_stopwords: Sequence[str] = (), extra_allow_paths: Sequence[str] = (),
    *, names: Sequence[str] = _NON_APPLICATION_DIR_NAMES,
) -> str:
    """The gitleaks ToolSpec's own `command` (see that ToolSpec's own comment for the `dir` vs
    deprecated `detect` history and the nested-`sh -c` shell-grammar fix). Extracted into a
    function -- rather than a static f-string -- so run_repo_scan can rebuild it per-scan with an
    org's own extra allowlist entries merged in; called with no arguments, this returns exactly
    today's command, byte-for-byte. `names`: root mode passes _ROOT_EXCLUDED.

    --ignore-gitleaks-allow: an inline `gitleaks:allow` comment never hides a secret (verified at the
    8.30.1 pin: 0 -> 1 finding, exit 0). `-i /dev/null` does NOT stop 8.30.1 loading <source>/.gitleaksignore
    (cmd/root.go always does): only Code Health's extraction is safe from one, because it deletes the file.
    `--config` already outranks a repo .gitleaks.toml (gitleaks' own precedence order)."""
    config = _gitleaks_exclude_config(extra_stopwords, extra_allow_paths, names=names)
    # Plain implicit concatenation of ordinary literals -- NOT one triple-quoted string: inside
    # '''...''' the quote marks, line break and indentation between the pieces are literal text, which
    # handed sh a command named newline+spaces+"gitleaks" (exit 127, see _demo).
    inner = (
        f"printf '%s' {shlex.quote(config)} > agent-work/gitleaks-exclude.toml && "
        f"{_BIN['gitleaks']} dir --config agent-work/gitleaks-exclude.toml --ignore-gitleaks-allow -i /dev/null "
        "--report-format json "
        "--report-path agent-work/gitleaks.json --exit-code 0"
    )
    return f"sh -c {shlex.quote(inner)}"


# jscpd's ignore list, split in two: directories it never walks on a live tree (.git plus every
# non-application name -- root mode keeps only the output dir), and the duplication-policy patterns
# that apply everywhere (tests, migrations, minified and generated files).
_JSCPD_DIR_IGNORES: tuple[str, ...] = (".git", *_NON_APPLICATION_DIR_NAMES)
_JSCPD_POLICY_IGNORES: tuple[str, ...] = (
    "**/*.min.js", "**/*.d.ts", "**/migrations/**", "**/*.test.*", "**/*.spec.*", "**/tests/**",
    "**/__tests__/**", "**/*Tests.cs", "**/*.Tests/**", "**/drizzle/meta/**", "**/.wrangler/**", "**/*.snap",
)


def _build_jscpd_command(
    max_duplication_percent: float | None = None, *, dir_ignores: Sequence[str] = _JSCPD_DIR_IGNORES,
) -> str:
    """The jscpd ToolSpec's own `command` (see that ToolSpec's own comment for why the ignore list
    is load-bearing). Extracted into a function -- rather than a static f-string -- so
    run_repo_scan can rebuild it per-scan against config.py's live MAX_DUPLICATION_PERCENT; called
    with no arguments, this reads that live value itself. `dir_ignores`: root mode passes
    _ROOT_EXCLUDED."""
    if max_duplication_percent is None:
        max_duplication_percent = workflow_config.MAX_DUPLICATION_PERCENT
    ignores = ",".join([f"**/{d}/**" for d in dir_ignores] + list(_JSCPD_POLICY_IGNORES))
    return (
        "printf '{}' > agent-work/jscpd-platform.json && "
        f"{_BIN['jscpd']} . --config agent-work/jscpd-platform.json --threshold {max_duplication_percent} "
        "--reporters json --output agent-work/jscpd --silent "
        # jscpd's C# format is `csharp`; `c-sharp` matched nothing, so C# duplication went unmeasured.
        "--format 'typescript,tsx,javascript,jsx,csharp,python' "
        f'--ignore "{ignores}"'
    )


def _build_git_churn_command(churn_window_days: int | None = None) -> str:
    """The git-churn ToolSpec's own `command`. Extracted into a function -- rather than a static
    f-string -- so run_repo_scan can rebuild it per-scan against config.py's live
    CHURN_WINDOW_DAYS; called with no arguments, this reads that live value itself."""
    if churn_window_days is None:
        churn_window_days = workflow_config.CHURN_WINDOW_DAYS
    return (
        f"{_BIN['git']} log --no-merges --numstat --format=C%x7C%H%x7C%an%x7C%aI "
        f"--since={churn_window_days}.days.ago > agent-work/git-churn.txt"
    )


def _build_trivy_command(skip_dirs: str = _TRIVY_SKIP_DIRS) -> str:
    """`--ignorefile /dev/null --config /dev/null`: a repo .trivyignore or trivy.yaml never narrows
    the scan (verified at the 0.74.0 pin: 4 -> 7 vulnerabilities, and a repo `severity: CRITICAL`
    -> 0 without the flag). `skip_dirs`: root mode passes "--skip-dirs 'agent-work'" (root-anchored
    -- a nested src/agent-work/ is still scanned, verified).
    `--skip-check-update --skip-version-check`: no network at all, so every container scans alike.
    Without the first, trivy downloads its misconfig check bundle on first use (from a registry, at
    whatever version is current) and then reports it in `--version` -- a long-lived session sandbox
    and a fresh light-job sandbox disagreed on the Code Health toolchain digest for the same commit.
    With it, trivy uses the checks embedded in the pinned binary (it logs "Falling back to embedded
    checks" -- expected, exit 0; verified at the 0.74.0 pin, same findings)."""
    return (
        f"{_TRIVY_DB_GUARD}{_BIN['trivy']} fs --offline-scan --skip-db-update --skip-java-db-update --skip-check-update --skip-version-check "
        f"{TRIVY_CACHE_ARG} --ignorefile /dev/null --config /dev/null "
        "--scanners vuln,misconfig,license,secret --format json --output agent-work/trivy.json "
        f"{skip_dirs} ."
    )


# Root mode, both semgrep passes (fix round 1): the extraction sits in a sandbox-writable dir, so a
# `.git` planted in a parent would make semgrep git-aware -- its info/exclude, and the .gitignore and
# .semgrepignore files from that repo's root down, would hide files while the SARIF still lists every
# rule. `--no-git-ignore` stops the git listing and .gitignore reads; `--project-root .` keeps the
# scan dir the project root, so only its own .semgrepignore (the platform's) is read. Verified at the
# 1.175.0 pin with a parent repo excluding `*`: --no-git-ignore alone still read the parent's
# .semgrepignore. A security boundary, not a tunable.
_SEMGREP_ROOT_MODE_FLAGS = "--no-git-ignore --project-root ."


def _build_semgrep_command(excludes: str = _SEMGREP_EXCLUDES) -> str:
    """`--disable-nosem`: an inline nosem/nosemgrep comment never hides a finding (spec §6.2(3);
    verified at the 1.175.0 pin -- its SARIF already kept them, tagged `suppressions`, which
    parse_semgrep ignores). The `nosem` tool reports each comment. Root mode passes
    _SEMGREP_ROOT_MODE_FLAGS in place of the excludes: code_health.extract_commit writes the platform
    .semgrepignore instead. `--timeout`/`--timeout-threshold 0`: semgrep's default 5 s per-rule limit
    dropped matches on a busy host (measured: 36, 41 and 45 matches for one tree), and its default
    threshold then skipped the rest of the file; the limit is a live setting, so callers rebuild this
    command at point of use (_with_live_commands, root mode)."""
    return (
        f"{_BIN['semgrep']} scan --config {SEMGREP_RULES_DIR} --metrics=off --disable-nosem "
        f"--timeout {int(workflow_config.SEMGREP_RULE_TIMEOUT_SECONDS)} --timeout-threshold 0 --sarif --output "
        f"agent-work/semgrep.sarif {excludes} ."
    )


# semgrep's success exit codes -- see the `semgrep` ToolSpec for the measured contract.
_SEMGREP_OK_EXIT_CODES = frozenset({0, 1, 2})


def unfiltered_root(root: str) -> str:
    """Root mode: where code_health.extract_commit keeps the commit's UNFILTERED tracked tree (hard
    links, made before it drops anything), beside the extraction `root`. Only the platform pass reads it."""
    return f"{root}.full"


def _build_semgrep_platform_command(root: str | None = None) -> str:
    """The platform rule pack's own pass (Task 0c, R119): the pack alone, read from the fixed
    PLATFORM_RULES_DIR that no setting moves (R148), over every path. No ignore
    file (`--x-ignore-semgrepignore-files`: neither the repo's .semgrepignore nor semgrep's built-in
    default, which skips tests/, build/, vendor/ at any depth), no size limit (`--max-target-bytes 0`;
    the default skips files over 1 MB), no per-file time limit (`--timeout 0`; a timed-out file is
    otherwise skipped silently) -- each verified at the 1.175.0 pin. Live tree: semgrep's git-aware
    file list (tracked files, a .gitignored one included, plus untracked unignored ones) minus the
    scanners' own output dir. `root`: scan unfiltered_root(root) instead -- the commit's tracked files
    before any drop -- writing into root's agent-work/, never git-aware (_SEMGREP_ROOT_MODE_FLAGS). The
    platform-written paths (code_health.platform_written_paths) are dropped after parsing, as for every
    tool (drop_platform_written)."""
    rules = f"--config {PLATFORM_RULES_DIR} --metrics=off --disable-nosem --x-ignore-semgrepignore-files"
    limits = "--max-target-bytes 0 --timeout 0"
    if root is None:
        return f"{_BIN['semgrep']} scan {rules} {limits} --exclude /agent-work --sarif --output agent-work/semgrep-platform.sarif ."
    output = shlex.quote(f"{root}/agent-work/semgrep-platform.sarif")
    return (f"cd {shlex.quote(unfiltered_root(root))} && {_BIN['semgrep']} scan {rules} {limits} {_SEMGREP_ROOT_MODE_FLAGS} "
            f"--sarif --output {output} .")


def _build_checkov_command(skip_path_regex: str = _CHECKOV_SKIP_PATH_REGEX) -> str:
    """No flag makes checkov 3.3.16 ignore a repo .checkov.yaml (verified: `--config-file <platform>`
    still applies it, `--config-file /dev/null` is a usage error), so the Code Health extraction
    deletes that file instead (code_health.extract_commit)."""
    return (
        f"{_BIN['checkov']} --directory . --compact --quiet --skip-path '{skip_path_regex}' "
        "--output json > agent-work/checkov.json"
    )


def _eslint_root_command() -> str:
    """Root mode's eslint-security command: the baked LINT_DIR config ignores every
    non-application name at any depth, so un-ignore them -- the extraction holds only application
    files (verified at 9.39.5: `--ignore-pattern '!**/vendor/**'` lints src/vendor/)."""
    unignore = " ".join(
        f"--ignore-pattern '!**/{n}/**'" for n in _NON_APPLICATION_DIR_NAMES if n not in _ROOT_EXCLUDED
    )
    return quick_scan.ESLINT_SECURITY_COMMAND.removesuffix(" . || true") + f" {unignore} . || true"


async def org_gitleaks_allowlist() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Org-configured extra gitleaks allowlist entries, parsed from org_settings.py's raw
    newline-separated `gitleaks_extra_stopwords`/`gitleaks_extra_allow_paths` text. Degrades to
    `((), ())` -- no extra allowlist, today's exact behavior -- on ANY failure to reach the DB:
    this is a nice-to-have suppression list, never a required input a scan should block or fail
    on. Shared by every run_repo_scan caller that wants the org allowlist applied (not just this
    module's own two background-scan call sites) so the newline-parsing logic lives in one place.
    Local import: keeps this module's own top-level dependency graph unchanged for every caller
    that never touches org settings."""
    try:
        from . import org_settings

        settings = await org_settings.get_org_settings()
    except Exception:  # noqa: BLE001 -- fail-open; see docstring
        logger.warning(
            "repo_scan: could not fetch org gitleaks allowlist -- scanning with no extra allowlist",
            exc_info=True,
        )
        return (), ()
    if settings is None:
        return (), ()

    def _parse(raw: str | None) -> tuple[str, ...]:
        """Non-blank, trimmed lines of a settings text field."""
        return tuple(line.strip() for line in (raw or "").splitlines() if line.strip())

    return _parse(settings.gitleaks_extra_stopwords), _parse(settings.gitleaks_extra_allow_paths)

# Every command is offline by construction: no `--config auto`, no DB update, no registry fetch.
# The databases are baked into the sandbox image at build time (ratifyr/images' scanbase and
# codescan, copied in by agent/sandbox-image/Dockerfile), or refreshed into the scan-data volume.
# ONE deliberate exception: `outdated` (bottom of the tuple) asks the live registries which
# packages have newer releases -- staleness cannot be measured offline. It is strictly fail-open,
# excluded from content_hash, and NOT in any profile: only metrics_compute_node opts into it.
TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "scc", "MIT", True,
        # The exclude list is _NON_APPLICATION_DIR_NAMES. scc honours .gitignore, but the
        # ignore file is only written at the first commit_all and never lists .angular/,
        # .playwright-browsers/ or .ai-dev-workflow/ -- and `size.code` now normalises the
        # security score (kloc), so a browser payload or the pipeline's own artifacts inflating
        # it would quietly RAISE the score.
        # .git/.hg/.svn lead the list because --exclude-dir REPLACES scc's default (.git,.hg,.svn),
        # it does not extend it -- dropping them would count the object database as code.
        f"{_BIN['scc']} --exclude-dir {','.join(('.git', '.hg', '.svn', *_NON_APPLICATION_DIR_NAMES))} "
        "--format json . > agent-work/scc.json",
        "agent-work/scc.json", parse_scc, f"{_BIN['scc']} --version",
    ),
    ToolSpec(
        "lizard", "MIT", True,
        # -x is repeatable and its own "*" matches everything including path separators (per
        # `lizard --help`: `"./folder/*"` excludes a folder recursively) -- excluding Angular's and
        # Nuxt's local build caches here, same as scc's --exclude-dir two ToolSpecs up, instead of
        # relying solely on the post-hoc is_non_application_path filter below (belt-and-suspenders:
        # that filter still has to stay, as the backstop for every OTHER unlisted vendor path).
        f'{_BIN["lizard"]} --csv -x "*/.angular/*" -x "*/.nuxt/*" . > agent-work/lizard.csv',
        "agent-work/lizard.csv", parse_lizard, f"{_BIN['lizard']} --version",
        # No source files (a fresh greenfield repo's baseline scan): lizard exits 0 and the
        # redirect leaves an empty CSV -- zero functions measured, not a crash.
        empty_output_ok=True,
    ),
    ToolSpec(
        "jscpd", "MIT", True,
        # The ignore list is load-bearing: without it jscpd counts generated/lock/artifact files
        # as clones (observed live: 37.6% "duplication" made of wrangler d.ts, pnpm-lock.yaml,
        # drizzle migration snapshots, and the pipeline's OWN repo-scan-baseline.json) -- noise
        # that would deadlock the 3% audit-exit gate on every run while measuring zero authored
        # code. Duplication is a signal about code humans/models WROTE.
        # Tests are excluded too: repeated render/assert scaffolding is idiomatic there, and a
        # tiny greenfield app whose tree is mostly tests deadlocked the 3% quality gate on test
        # boilerplate alone (observed live, headless sc1: every clone pair was a *.test.tsx).
        _build_jscpd_command(),
        "agent-work/jscpd/jscpd-report.json", parse_jscpd, f"{_BIN['jscpd']} --version",
        # Exit 1 is --threshold's own contract ("found too many duplicates ... over threshold", the
        # report written first -- measured at the pin); a usage error is 2.
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        "gitleaks", "MIT", True,
        # `dir`, not the deprecated/hidden `detect --no-git`: root-caused 2026-09-28 (persistent,
        # previously-undiagnosable "no readable output" failures) -- `detect`/`protect` have been
        # deprecated since gitleaks v8.19.0 (still present but hidden from --help; verified
        # against the pinned v8.30.1 tag's own cmd/detect.go, which even documents its own
        # replacement: "OLD CMD: gitleaks detect --no-git --source={repo} / NEW CMD: gitleaks
        # directory {directory/file}"). `dir`'s implementation (cmd/directory.go) defaults its
        # positional path to "." exactly like `detect --no-git`'s --source default did, and shares
        # the identical exit-code/report-write logic (cmd/root.go's findingSummaryAndExit) with
        # every other current subcommand -- so this is a like-for-like swap onto the
        # actively-maintained code path, not a behavior change. `--no-git` itself does not exist on
        # `dir` (there is no git mode to opt out of) and is dropped accordingly.
        # --config: gitleaks has no CLI path-exclude flag -- the config (paths + stopwords, see
        # _gitleaks_exclude_config's own comment) is written fresh into agent-work/ immediately
        # before the scan runs.
        #
        # Root-caused 2026-09-28 (live sandbox log, exit 2): `LC_ALL=C PYTHONNOUSERSITE=1 (...)`
        # -- _run_one's own uniform env-var prefix glued directly onto this ToolSpec's bare
        # `(printf ... && gitleaks ...)` subshell -- is not valid POSIX shell grammar: an inline
        # assignment prefix may only precede a SIMPLE command, never a compound one like `( ... )`.
        # ash (this sandbox's /bin/sh) enforces that strictly and rejected the whole line outright
        # with `sh: 1: Syntax error: "(" unexpected` -- gitleaks never even started, every prior
        # "no readable output" failure on this tool was this parse error, not a gitleaks bug at
        # all (bash is more forgiving here, which is why this never showed up in casual manual
        # testing against a bash shell). Fixed by nesting an explicit `sh -c '...'` instead of a
        # bare paren group: `sh` is a plain command name, so `VAR=val sh -c '...'` is an ordinary,
        # fully portable simple-command invocation, and the nested shell still gives both `printf`
        # and `gitleaks` the same env + scoping the original comment wanted.
        _build_gitleaks_command(),
        "agent-work/gitleaks.json", parse_gitleaks, f"{_BIN['gitleaks']} version",
        empty_output_ok=True,
    ),
    ToolSpec(
        "trivy", "Apache-2.0", True,
        _build_trivy_command(),
        "agent-work/trivy.json", parse_trivy, f"{_BIN['trivy']} --version {TRIVY_CACHE_ARG}",
    ),
    ToolSpec(
        # Paths are filtered post hoc (is_non_application_path), not by osv-scanner: --exclude arrived
        # upstream in v2.3.3, and the pin (codescan's, ratifyr/images tools.lock.json) is 2.7.1 since
        # 2026-11-22, but adopting it would change which findings a scan reports -- its own change.
        # 2.7.1 kept these flags and the JSON shape (codescan's smoke parses it); only its offline
        # database layout moved (osv-scalibr/<ecosystem>/all.zip, read through OSV_DB_ARG unchanged).
        "osv-scanner", "Apache-2.0", True,
        # --config /dev/null: a repo osv-scanner.toml's IgnoredVulns never applies (verified at this
        # pin: 6 -> 2 vulnerabilities with the repo file, 6 with the flag).
        # --no-ignore (Auth Phase 3a fix round 1): the live tree's `.git` is a FILE since the separate
        # git dir, and osv-scanner 2.0.2 reads <repo>/.git/info/exclude as a path -- "Unable to parse
        # git ignores: ... not a directory", then exit 127 with a valid-looking `{"results": []}`
        # whenever no vulnerability was found (measured). It scanned the same lockfiles either way
        # (the parse failure already dropped every ignore rule; measured: the same 3 on the fixture),
        # so the flag reads nothing new and only removes the bogus error. A Code Health extraction
        # has no .git at all.
        f"{_BIN['osv-scanner']} scan source --recursive --no-ignore --offline-vulnerabilities {OSV_DB_ARG} "
        "--config /dev/null --format json --output agent-work/osv.json .",
        "agent-work/osv.json", parse_osv, f"{_BIN['osv-scanner']} --version",
        # osv-scanner 2.x exit codes: 0 no vulnerabilities, 1 vulnerabilities found, 127 a general
        # error, 128 no packages found -- the last on a repo with no lockfiles/manifests, no report.
        nothing_to_scan_marker="No package sources found",
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        # The one non-permissive dependency, kept deliberately and recorded as such in `tools[]`.
        "semgrep", "LGPL-2.1", False,
        _build_semgrep_command(),
        "agent-work/semgrep.sarif", parse_semgrep, f"{_BIN['semgrep']} --version",
        # semgrep exits 0 with or without findings (no --error), 1 only under --error, and 2 when
        # it hit errors. The general pass exits 2 on EVERY scan at the 1.175.0 pin (measured, live
        # tree and a seeded dir): some vendored-pack rules fail to parse ("Rule parse error") and are
        # skipped while the rest run and the SARIF says executionSuccessful=true. So 2 is accepted
        # here and parse_semgrep fails any SARIF whose invocation says execution did NOT succeed;
        # a fatal error that writes no SARIF fails as "no readable output".
        ok_exit_codes=_SEMGREP_OK_EXIT_CODES,
    ),
    ToolSpec(
        # The platform rule pack's own pass over every path (Task 0c, R119) -- see
        # _build_semgrep_platform_command. Same engine and licence as `semgrep`; its findings dedupe
        # with that pass's where both see a file. Security-critical by code (exit_criteria's floor).
        "semgrep-platform", "LGPL-2.1", False,
        _build_semgrep_platform_command(),
        "agent-work/semgrep-platform.sarif", parse_semgrep_platform, f"{_BIN['semgrep']} --version",
        ok_exit_codes=_SEMGREP_OK_EXIT_CODES,  # the same engine and contract as `semgrep` above
    ),
    ToolSpec(
        # First-party (spec §6.2(3)): every inline nosem/nosemgrep comment, as `path:line` rows ->
        # parse_nosem. Case-insensitive like semgrep's own match. Prose files are skipped (a README
        # that mentions nosemgrep suppresses nothing). Code Health only -- not in "full".
        "nosem", "n/a", True,
        # grep's own exit status is the run's (fix round 1): `grep | cut` reported cut's, so a grep
        # error (2: an unreadable file, a bad pattern) read as a clean scan. dash has no pipefail, so
        # grep writes its rows to a file of its own, beside the output (agent-work/ is excluded).
        f"{_BIN['grep']} -rnIiE --exclude-dir=agent-work --exclude='*.md' --exclude='*.mdx' --exclude='*.txt' "
        "--exclude='*.rst' '(^|[^A-Za-z0-9_])nosem(grep)?([^A-Za-z0-9_]|$)' . > agent-work/nosem.rows; "
        "rc=$?; cut -d: -f1,2 agent-work/nosem.rows > agent-work/nosem.txt; exit $rc",
        "agent-work/nosem.txt", parse_nosem, f"{_BIN['grep']} --version",
        empty_output_ok=True,
        ok_exit_codes=frozenset({0, 1}),  # grep: 0 matches, 1 none, 2 an error
    ),
    ToolSpec(
        "git-churn", "n/a", True,
        _build_git_churn_command(),
        "agent-work/git-churn.txt", parse_git_churn, f"{_BIN['git']} --version",
    ),
    ToolSpec(
        "checkov", "Apache-2.0", True,
        _build_checkov_command(),
        "agent-work/checkov.json", parse_checkov, f"{_BIN['checkov']} --version",
        # checkov exits 1 whenever a check failed (no --soft-fail; measured: the fixture and a
        # seeded public-read bucket both exit 1 with a full report); a usage error is 2.
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        "interrogate", "MIT", True,
        # --fail-under 0: this pipeline owns the gating decision (DOC_COVERAGE_MIN_PERCENT above),
        # never interrogate's own exit code.
        # -c /dev/null: a repo [tool.interrogate] table (pyproject.toml/setup.cfg) never narrows the
        # count (verified at the 1.7.0 pin: 50.0% with an ignore-regex table, 33.3% with the flag).
        f"{_BIN['interrogate']} --fail-under 0 -c /dev/null -v . > agent-work/interrogate.txt",
        "agent-work/interrogate.txt", parse_interrogate, f"{_BIN['interrogate']} --version",
        applies=_PYTHON_FILES_PROBE,
    ),
    ToolSpec(
        # Python SAST. Carries the weight semgrep used to: the vendored permissive rule packs
        # (see the Dockerfile) have no Python coverage, and bandit is the licence-clean
        # (Apache-2.0) native scanner. -s B101 skips assert-used -- pytest suites are built on
        # assert and B101 on them is a documented false-positive flood.
        # Command sourced from gates/quick_scan.py's BANDIT_COMMAND, not redefined here: that
        # module's own copy in the sandbox image (the mctg-time Stop hook) runs the SAME command
        # string, so the two can never silently diverge on flags/excludes/output paths -- see that
        # module's own docstring and its _demo()'s drift guard.
        "bandit", "Apache-2.0", True,
        quick_scan.BANDIT_COMMAND,
        "agent-work/bandit.json", parse_bandit, f"{_BIN['bandit']} --version",
        applies=_PYTHON_FILES_PROBE,
    ),
    ToolSpec(
        # JS/TS SAST via the image-baked, pipeline-owned ESLint toolchain (eslint-plugin-security +
        # eslint-plugin-sonarjs, resolved against LINT_DIR's OWN node_modules -- see the
        # Dockerfile). --no-config-lookup: this is a read-only SCAN with our security config, so the
        # "a repo that lints its own way keeps its own lint contract" defer rule (which governs the
        # build gate) deliberately does NOT apply -- a Next.js scaffold's own eslint config is
        # exactly why no security rule ever ran on one. `|| true`: eslint exits 1 whenever anything
        # matched, so its status never reaches _run_one (exit 0 always) and the report alone decides:
        # a config error or crash (eslint's exit 2) writes no -o report and fails as "no readable
        # output". The command is the sandbox-copied quick_scan's; changing it means an image rebuild.
        # Command sourced from gates/quick_scan.py's ESLINT_SECURITY_COMMAND -- same reuse/drift-
        # guard reasoning as bandit's own ToolSpec immediately above.
        "eslint-security", "MIT (eslint) / Apache-2.0 (plugin-security) / LGPL-3.0 (plugin-sonarjs)", True,
        quick_scan.ESLINT_SECURITY_COMMAND,
        "agent-work/eslint.json", parse_eslint, f"{NODE} {LINT_DIR}/node_modules/eslint/bin/eslint.js --version",
        applies=_PACKAGE_JSON_PROBE,
    ),
    ToolSpec(
        # First-party, not a vendored dependency (see _WCAG_CONTRAST_CHECK_SCRIPT's own module
        # comment for why this is a python3 -c script rather than a real external tool). "n/a"
        # license/permissive=True matches dotnet-docs' own precedent for a first-party check.
        "wcag-contrast", "n/a", True,
        f"{_BIN['python3']} -I -c '{_WCAG_CONTRAST_CHECK_SCRIPT}' > agent-work/wcag-contrast.json",
        # -I: version probes run as the platform, which refuses a bare python3 (R2).
        "agent-work/wcag-contrast.json", parse_wcag_contrast, f"{_BIN['python3']} -I --version",
        applies=_CSS_FILES_PROBE,
    ),
    *(
        ToolSpec(
            # First-party, like wcag-contrast: the image's byte-identical copy of gates/design_static_checks.py
            # (stdlib only), the same rules the Stop hook and the verify gate run. Whole-tree here, so what
            # gates is decided elsewhere, by changed line (is_gating's rule for them): the usual baseline
            # comparison can't, because that baseline predates design/tokens.css. design-colors judges
            # nothing without design/tokens.css (the module's own rule).
            rule, "n/a", True,
            f"{_BIN['python3']} -I {_DESIGN_STATIC_CHECKS} --scan . --rule {rule} > agent-work/{rule}.json",
            f"agent-work/{rule}.json", partial(parse_design_static, rule), f"{_BIN['python3']} -I --version",
            applies=_STYLE_FILES_PROBE,
        )
        for rule in DESIGN_STATIC_RULES
    ),
    ToolSpec(
        # Same rationale as wcag-contrast just above.
        "unhandled-subscribe", "n/a", True,
        f"{_BIN['python3']} -I -c '{_UNHANDLED_SUBSCRIBE_CHECK_SCRIPT}' > agent-work/unhandled-subscribe.json",
        "agent-work/unhandled-subscribe.json", parse_unhandled_subscribe, f"{_BIN['python3']} -I --version",
        applies=_PACKAGE_JSON_PROBE,
    ),
    ToolSpec(
        # "n/a" license, like git-churn above: this invokes the .NET SDK's own Roslyn compiler, not
        # a separate vetted dependency.
        "dotnet-docs", "n/a", True,
        "mkdir -p agent-work && dotnet build --no-incremental "
        "/p:GenerateDocumentationFile=true /p:TreatWarningsAsErrors=false /p:WarningLevel=9999 "
        "> agent-work/dotnet-docs.txt",
        "agent-work/dotnet-docs.txt", parse_dotnet_docs, f"{_BIN['dotnet']} --version",
        applies=_DOTNET_PROJECT_PROBE,
        runs_as="agent",  # a build: it runs the repo's MSBuild targets
        builds_tree=True,  # `--no-incremental` rewrites every project's bin/obj
        # A failed build (exit 1) counts only the warnings it reached: failed, never a partial
        # count. MSB1003 -- no project or solution file at the root to build (projects only below
        # it) -- is nothing to measure here.
        nothing_to_scan_marker="MSB1003",
    ),
    ToolSpec(
        "syft", "Apache-2.0", True,
        f"{_BIN['syft']} dir:. {_SYFT_EXCLUDES} -o cyclonedx-json=agent-work/sbom.json",
        "agent-work/sbom.json", parse_syft, f"{_BIN['syft']} version",
    ),
    ToolSpec(
        # The one networked tool -- see the exception note above the tuple. Every probe is
        # `|| true`-guarded and appends into one marker-sectioned file; _run_one judges success on
        # that file, not on exit codes (`npm outdated` exits 1 whenever anything IS outdated).
        # dotnet needs a restore first (`project.assets.json`) -- doing it here rather than relying
        # on the concurrently-running dotnet-docs build, whose ordering under the semaphore is
        # undefined.
        # `find | grep -q` for the dotnet guard, NOT `ls glob glob`: under sh an unmatched glob
        # stays literal and `ls` exits 2 even when the OTHER operands exist, so an `ls *.sln
        # */*.csproj` guard required every shape to match at once -- no generated monorepo does,
        # and 6 of 8 stacks silently got zero NuGet staleness. The `### marker` header is echoed
        # unconditionally per attempted ecosystem; parse_outdated only counts a section as
        # MEASURED when the probe's own output parses (a bare marker = the probe failed = null).
        "outdated", "n/a", True,
        # The leading comment line keeps the file non-empty on a repo with NO ecosystems at all:
        # _run_one reads an empty output file as status=failed, which would park `outdated` in
        # summary.degraded forever on such repos (fail-open means null subscore, not a red flag).
        # npm discovery: `find -maxdepth 3` (same depth as the dotnet guard below), not just `.`
        # and `apps/*` -- a `package.json` nested one level deeper (`apps/web/packages/x`,
        # `services/*/api`) used to be structurally invisible to this probe regardless of network
        # reachability.
        "mkdir -p agent-work && echo '# aidw outdated probe' > agent-work/outdated.txt && "
        "{ find . -maxdepth 3 -name package.json -not -path '*/node_modules/*' 2>/dev/null | while read -r pj; do d=$(dirname \"$pj\"); echo \"### npm $d\"; (cd \"$d\" && npm outdated --json 2>/dev/null); echo; done >> agent-work/outdated.txt || true; } ; "
        "{ find . -maxdepth 3 \\( -name '*.sln' -o -name '*.csproj' \\) -not -path '*/obj/*' -not -path '*/node_modules/*' 2>/dev/null | grep -q . && { dotnet restore >/dev/null 2>&1 || true; echo '### dotnet' >> agent-work/outdated.txt; dotnet list package --outdated >> agent-work/outdated.txt 2>/dev/null || true; } || true; } ; "
        "{ for v in .venv apps/*/.venv; do [ -x \"$v/bin/pip\" ] && { echo \"### pypi $v\"; \"$v/bin/pip\" list --outdated --format=json 2>/dev/null; echo; } >> agent-work/outdated.txt || true; done; } ; "
        # poetry manages its own venv outside the repo (not discoverable as a `.venv` directory --
        # `virtualenvs.in-project=true` is the one case already covered by the pip loop above), so
        # this invokes `poetry` directly wherever a poetry.lock exists rather than hunting for its
        # venv; `poetry show --outdated` reads its own environment regardless of where that lives.
        "{ find . -maxdepth 3 -name poetry.lock -not -path '*/node_modules/*' 2>/dev/null | while read -r lock; do d=$(dirname \"$lock\"); command -v poetry >/dev/null 2>&1 && { echo \"### pypi $d (poetry)\"; (cd \"$d\" && poetry show --outdated --no-ansi 2>/dev/null); echo; } >> agent-work/outdated.txt || true; done ; } ; true",
        "agent-work/outdated.txt", parse_outdated, "sh -c 'echo probe-ok'",
        runs_as="agent",  # `dotnet restore` runs the repo's MSBuild targets; npm/pip/poetry its config
        builds_tree=True,  # `dotnet restore` rewrites obj/ (project.assets.json) under any build reading it
    ),
)

TOOLS_BY_NAME = {tool.name: tool for tool in TOOLS}

# Tools whose findings are secrets: a repo scan policy (repo_scan_policy) may never name one -- a
# scope hides a rule class that misfires on a repository's nature, never a credential in the tree.
# (trivy also reports secrets; scope_matches keeps every `secret`-category finding whatever the scope.)
SECRET_TOOL_NAMES: frozenset[str] = frozenset({"gitleaks"})

PROFILES: dict[str, tuple[str, ...]] = {
    "quality": ("scc", "lizard", "jscpd", "interrogate", "dotnet-docs"),
    "security": ("semgrep", "semgrep-platform", "trivy", "gitleaks", "osv-scanner", "checkov", "bandit", "eslint-security"),
    # `outdated` is deliberately NOT in "full": start_background_refresh runs "full" after every
    # commit_all, and a networked registry probe per code commit would both hammer the registry
    # and make the streamed health score flicker as the dependencies subscore blinks in and out.
    # `nosem` is not in "full" either: it reports comments for the Code Health section only.
    "full": tuple(tool.name for tool in TOOLS if tool.name not in ("outdated", "nosem")),
    # The Eval layer runs no scanner tools at all -- it reads the ledger, the test files and the
    # suites' own output. Deliberately its own profile and NOT part of "full": see run_repo_scan's
    # `include_eval` docstring for why adding it to an existing profile would run the test suite on
    # every commit.
    "eval": (),
    # Code Health (spec §5.1), both scopes, on a clean extraction of one commit
    # (code_health.compute_code_health): every static tool that neither executes repository code nor
    # needs an install -- no `outdated` (networked, install-dependent, D1), no `dotnet-docs` (runs
    # `dotnet build`) -- and no `git-churn` (time-relative `--since`, and the extraction has no .git),
    # `wcag-contrast` or `unhandled-subscribe` (not in the spec's list). Plus `nosem`. `scc` sizes the
    # security leg's kloc.
    "code_health": (
        "scc", "lizard", "jscpd", "gitleaks", "trivy", "osv-scanner", "semgrep", "semgrep-platform", "checkov",
        "interrogate", "bandit", "eslint-security", "syft", "nosem",
    ),
}

# The tools a scan box runs (sandbox/scan_box.py): Code Health's, the static tools that neither run
# repository code nor need an install, so a read-only copy of the files is all they need. The rest need
# the workspace's toolchain, its .git or a build, and run in the session sandbox.
BOX_TOOLS = frozenset(PROFILES["code_health"])

# Tools whose only output is measurement, skipped entirely when a gate caller passes
# include_metrics=False.
METRIC_ONLY_TOOLS = frozenset({"scc", "git-churn", "dotnet-docs", "syft", "outdated"})


def select_tools(profile: str, tools: Sequence[str] | None, include_metrics: bool) -> list[ToolSpec]:
    """The ToolSpecs to run: the named tools, else the profile's (full when unknown), minus the metric-only
    tools unless metrics are wanted. Raises ValueError naming unknown tools."""
    names = list(tools) if tools else list(PROFILES.get(profile, PROFILES["full"]))
    if not include_metrics:
        names = [n for n in names if n not in METRIC_ONLY_TOOLS]
    unknown = [n for n in names if n not in TOOLS_BY_NAME]
    if unknown:
        raise ValueError(f"unknown tool(s): {unknown}")
    return [TOOLS_BY_NAME[n] for n in names]


# ------------------------------------------------------------------------------------------------
# Sandbox-I/O half
# ------------------------------------------------------------------------------------------------


# The model credentials every provisioner bakes into the sandbox env (sandbox.provider.
# runtime_auth_env). Stripped from every scan exec: scanners parse repository content, and a
# repo-controlled config, plugin or shimmed binary must never see the org's coding-agent credential
# (spec §5.1). _demo pins this tuple to runtime_auth_env, so a new credential name cannot slip by.
_TOOL_ENV_STRIP: tuple[str, ...] = ("ANTHROPIC_API_KEY", "COPILOT_GITHUB_TOKEN")


def tool_shell(command: str, *, root: str | None = None) -> str:
    """Every scan exec's shell line: the credentials unset, `LC_ALL=C` (determinism),
    `PYTHONNOUSERSITE=1` (see _run_one), `SEMGREP_ENABLE_VERSION_CHECK=0` (no network call, and
    `semgrep --version` prints only the version), then an explicit `sh -c` so that environment
    reaches EVERY part of a compound command -- a bare `VAR=x a && b` prefix reaches only `a`.
    `root`: run inside that directory (run_repo_scan's root mode). Output is 2>&1-merged."""
    inner = f"cd {shlex.quote(root)} && {command}" if root else command
    unset = " ".join(f"-u {name}" for name in _TOOL_ENV_STRIP)
    return f"env {unset} LC_ALL=C PYTHONNOUSERSITE=1 SEMGREP_ENABLE_VERSION_CHECK=0 sh -c {shlex.quote(inner)} 2>&1"


def _version_shell(spec: ToolSpec) -> str:
    """A tool's `--version` probe, run as the PLATFORM (R13: the toolchain digest is the root-owned
    binaries' own word, which the agent can't swap) -- from `/`, never the tree: a tool reads config
    from its cwd even for --version (trivy's trivy.yaml can move the DB whose date it prints; a
    global.json can point `dotnet` at an SDK the agent wrote, which vscode would then run). Pure."""
    return tool_shell(spec.version_command, root="/")


async def _read_output(provider: Any, thread_id: str, path: str, root: str | None) -> str | None:
    """A tool's output file: repo-relative on a live tree, under `root` in root mode (outside the
    repo, so read_repo_file's repo-relative validation does not apply). Read as the agent either
    way (R5): a scanner running as the agent wrote it."""
    from . import repo_files

    if root is None:
        return await repo_files.read_repo_file(provider, thread_id, path)
    result = await provider.exec_in_sandbox(thread_id, f"cat {shlex.quote(f'{root}/{path}')}", runs_as="agent:verify")
    return result.stdout if result.ok else None


def _root_mode_specs(
    selected: Sequence[ToolSpec], extra_stopwords: Sequence[str] = (), extra_allow_paths: Sequence[str] = (),
    *, root: str,
) -> list[ToolSpec]:
    """The selected tools rebuilt for root mode: the any-depth non-application excludes dropped
    (see _ROOT_EXCLUDED) and the two parsers that filter paths themselves switched to the root rule.
    The platform pass scans unfiltered_root(root), never the filtered extraction (R119).
    scc (kloc only: hiding code from it can only LOWER the security leg), syft (SBOM, unscored),
    bandit (its -x is already root-anchored), osv-scanner and interrogate (no excludes) and nosem
    keep their live-tree command."""
    root_rule: frozenset[str] = frozenset()
    rebuilt: dict[str, dict[str, Any]] = {
        "lizard": {"command": f"{_BIN['lizard']} --csv . > agent-work/lizard.csv",
                   "parse": partial(parse_lizard, ignored_prefixes=root_rule)},
        "gitleaks": {"command": _build_gitleaks_command(extra_stopwords, extra_allow_paths, names=_ROOT_EXCLUDED),
                     "parse": partial(parse_gitleaks, ignored_prefixes=root_rule)},
        "jscpd": {"command": _build_jscpd_command(dir_ignores=_ROOT_EXCLUDED)},
        "trivy": {"command": _build_trivy_command("--skip-dirs 'agent-work'")},
        "semgrep": {"command": _build_semgrep_command(_SEMGREP_ROOT_MODE_FLAGS)},
        "semgrep-platform": {"command": _build_semgrep_platform_command(root)},
        "checkov": {"command": _build_checkov_command(_checkov_skip_path_regex(_ROOT_EXCLUDED))},
        "eslint-security": {"command": _eslint_root_command()},
    }
    return [replace(spec, **rebuilt.get(spec.name, {})) for spec in selected]


async def toolchain_lines(provider: Any, thread_id: str, profile: str) -> list[str]:
    """`<tool> <whole version output, whitespace-collapsed>` for every tool in `profile`, sorted --
    the toolchain half of the Code Health cache key. The whole output, not its first line: trivy's
    carries its advisory DB's UpdatedAt, and syft's first line has no version at all. A tool whose
    probe fails reads `<tool> missing`. Platform exec (R13), from `/` (_version_shell)."""

    async def one(spec: ToolSpec) -> str:
        """One tool's toolchain line: its name and whitespace-collapsed version output, or name missing when the
        probe fails."""
        result = await _probe_tool_version_with_retry(provider, thread_id, _version_shell(spec))
        output = " ".join((result.stdout or "").split())
        return f"{spec.name} {output}" if result.ok and output else f"{spec.name} missing"

    return sorted(await asyncio.gather(*(one(spec) for spec in select_tools(profile, None, True))))


async def _drop_uninstallable_licences(
    provider: Any, thread_id: str, findings: list[Finding], *, root: str | None = None
) -> tuple[list[Finding] | None, frozenset[str]]:
    """Remove licence findings for packages the lockfile marks unusable on this platform.

    Returns None when nothing changed (no licence findings, no lockfile, nothing excluded), so the
    caller can leave the list untouched. Reads the target platform from the sandbox rather than
    assuming linux/x64 -- the scan runs wherever the container runs.
    """
    licence_pkgs = {
        (f.package or {}).get("name")
        for f in findings
        if f.category == "license" and (f.package or {}).get("name")
    }
    if not licence_pkgs:
        return None, frozenset()

    target_os, target_arch = await _sandbox_platform(provider, thread_id)
    excluded, direct = await _lockfile_platform_facts(provider, thread_id, root, target_os, target_arch)

    if not (excluded & licence_pkgs):
        return None, frozenset(direct)
    kept = [
        f for f in findings
        if not (f.category == "license" and (f.package or {}).get("name") in excluded)
    ]
    logger.info(
        "repo_scan: dropped %d licence finding(s) for packages not installable on %s/%s",
        len(findings) - len(kept), target_os, target_arch,
    )
    return kept, frozenset(direct)


async def _sandbox_platform(provider: Any, thread_id: str) -> tuple[str, str]:
    """(os, arch) of the sandbox in npm's vocabulary, from `uname`; linux/x64 when the probe says nothing
    recognisable."""
    probe = await provider.exec_in_sandbox(thread_id, "uname -s; uname -m", runs_as="platform")
    lines = [line.strip().lower() for line in (probe.stdout or "").splitlines() if line.strip()]
    target_os = {"linux": "linux", "darwin": "darwin"}.get(lines[0] if lines else "", "linux")
    target_arch = {"x86_64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(
        lines[1] if len(lines) > 1 else "", "x64"
    )
    return target_os, target_arch


async def _lockfile_platform_facts(
    provider: Any, thread_id: str, root: str | None, target_os: str, target_arch: str,
) -> tuple[set[str], set[str]]:
    """(excluded, direct) over every package-lock.json in the tree: the packages each marks optional for
    another platform, and the packages the project itself declared."""
    excluded: set[str] = set()
    direct: set[str] = set()
    listing = await provider.exec_in_sandbox(
        thread_id,
        # Root mode: the extraction holds tracked files only and has no .git -- a find over repository
        # content, as the agent (R5). Live tree: platform git's own listing.
        f"cd {shlex.quote(root)} && find . -name package-lock.json -type f | sed 's#^[.]/##'" if root else
        "git ls-files '*package-lock.json' && git ls-files --others --exclude-standard '*package-lock.json'",
        runs_as="agent:verify" if root else "platform",
    )
    for path in {line.strip() for line in (listing.stdout or "").splitlines() if line.strip()}:
        lock_text = await _read_output(provider, thread_id, path, root)
        if lock_text:
            excluded |= uninstallable_lock_packages(lock_text, target_os, target_arch)
            direct.update(direct_dependency_names(lock_text))
    return excluded, direct


def _with_live_commands(
    selected: list[ToolSpec], gitleaks_extra_stopwords: Sequence[str], gitleaks_extra_allow_paths: Sequence[str],
) -> list[ToolSpec]:
    """`selected` with the commands that read a live setting or the org allowlist rebuilt now."""
    if gitleaks_extra_stopwords or gitleaks_extra_allow_paths:
        rebuilt = _build_gitleaks_command(gitleaks_extra_stopwords, gitleaks_extra_allow_paths)
        selected = [replace(spec, command=rebuilt) if spec.name == "gitleaks" else spec for spec in selected]
        if any(spec.name == "gitleaks" for spec in selected):
            logger.info(
                "repo_scan: gitleaks running with a non-default org allowlist "
                "(%d extra stopword(s), %d extra allow-path(s))",
                len(gitleaks_extra_stopwords), len(gitleaks_extra_allow_paths),
            )
    # jscpd's --threshold and git-churn's --since both interpolate a live config.py setting into
    # the command string -- TOOLS is a module-level tuple built once at import time, so these two
    # ToolSpecs' commands are rebuilt here, at call time, against the current pinned-session value,
    # same as the gitleaks rebuild above (unconditional here since there's no "only if non-default"
    # opt-in for these two).
    return [
        replace(spec, command=_build_jscpd_command()) if spec.name == "jscpd"
        else replace(spec, command=_build_git_churn_command()) if spec.name == "git-churn"
        else replace(spec, command=_build_semgrep_command()) if spec.name == "semgrep"
        else spec
        for spec in selected
    ]


async def run_repo_scan(
    provider: Any,
    thread_id: str,
    *,
    profile: str = "full",
    tools: Sequence[str] | None = None,
    include_metrics: bool = True,
    report_path: str | None = None,
    include_eval: bool = False,
    gitleaks_extra_stopwords: Sequence[str] = (),
    gitleaks_extra_allow_paths: Sequence[str] = (),
    root: str | None = None,
    browser_outcomes: dict[str, str] | None = None,
    scan_policy: Sequence[Mapping[str, Any]] | None = None,
    box: Any = None,
) -> ScanReport:
    """Runs the selected tools and returns one deduplicated report: BOX_TOOLS in one scan box
    (sandbox/scan_box.py) holding a read-only copy of the tree -- the extraction at `root`, else the live
    tree's committable files -- and every other tool in the sandbox. A box that cannot start fails its
    tools (status "failed", the reason in their notes), like any tool that cannot run. `box`: one the
    caller already opened on this scan's tree (code_health, under its agent sweep), used instead.

    `root` (code_health.extract_commit's clean extraction of one commit): every probe and command
    runs `cd <root> &&` (the box's copy of it: scan_box.TREE), tool output lands in `<root>/agent-work/` (outside the repo), the any-depth
    non-application excludes are dropped (_root_mode_specs), `<root>/` is stripped from tool output
    before parsing and a leading `/` from finding paths, so every path is repo-relative, and the
    report carries `ignored_prefixes=frozenset()` -- is_non_application_path's root rule. The SBOM
    still lands at SBOM_PATH in the live repo, as for every scan.

    A tool that is missing, crashes, or emits unparseable output degrades the report -- it never
    raises. The dashboard needs to be able to say "this signal was unavailable" rather than
    silently showing zero findings, which reads identically to a clean repo.

    `include_eval` defaults to **False**, and that default is load-bearing rather than cautious:
    `start_background_refresh` runs `profile="full"` after every `commit_all`, and its contract says
    it "never runs the test suite". Making eval part of any existing profile would fire N suite runs
    per commit, in the background, concurrently with the pipeline's own test runs and app boots.
    Only a caller that explicitly wants the Eval layer opts in. `browser_outcomes` goes to
    ac_eval.evaluate as is: e2e's captured results, never read from the tree (spec §6.1).

    `gitleaks_extra_stopwords`/`gitleaks_extra_allow_paths` (org_gitleaks_allowlist(), above): both
    default to empty, today's exact behavior. Non-empty only when `"gitleaks"` was actually
    selected for this scan -- rebuilding its command is otherwise wasted work.
    """
    from .sandbox import scan_box  # local: keeps the pure half importable without the sandbox package

    selected = _with_live_commands(
        select_tools(profile, tools, include_metrics), gitleaks_extra_stopwords, gitleaks_extra_allow_paths
    )
    if root is not None:
        selected = [
            _root_mode_specs([spec], gitleaks_extra_stopwords, gitleaks_extra_allow_paths,
                             root=scan_box.TREE if spec.name in BOX_TOOLS else root)[0]
            for spec in selected
        ]
    async with contextlib.AsyncExitStack() as stack:
        box_error = ""
        if box is None:
            box, box_error = await _open_scan_box(stack, provider, thread_id, selected, root)
        if any(spec.name not in BOX_TOOLS for spec in selected):
            await _prepare_output_dirs(provider, thread_id, root)
        findings, fragments, tool_runs = await _run_tools(provider, thread_id, selected, root, box, box_error)
        findings, direct_dependencies, sbom_raw = await _settle_findings(
            provider, thread_id, findings, tool_runs, root, box)

    eval_result = await _eval_layer(provider, thread_id, browser_outcomes) if include_eval else {}

    if scan_policy is None:
        # The repository's declared scopes (repo_scan_policy), by the session this thread is; a caller
        # that already read them for its cache digest (code_health) passes them. () on any failure.
        from . import repo_scan_policy  # local: keeps this module's own import graph unchanged

        scan_policy = await repo_scan_policy.scopes_for_thread(thread_id)
    deduped, collapsed = dedupe(findings)
    report = ScanReport(
        direct_dependencies=direct_dependencies or None,
        ac_verification=eval_result.get("ac_verification"),
        ac_execution=eval_result.get("ac_execution"),
        findings=tuple(deduped),
        metrics=_assemble_metrics(fragments),
        tools=tuple(sorted(tool_runs, key=lambda t: t["name"])),
        repo=await _repo_facts(provider, thread_id),
        deduped_count=collapsed,
        ignored_prefixes=frozenset() if root is not None else None,
        scan_policy=tuple(dict(s) for s in scan_policy),
    )

    await _persist_scan_artifacts(provider, thread_id, report, sbom_raw, report_path)
    return report


async def _open_scan_box(
    stack: contextlib.AsyncExitStack, provider: Any, thread_id: str, selected: list[ToolSpec], root: str | None,
) -> tuple[Any, str]:
    """The scan box for this scan's box tools, entered on `stack`, on the extraction at `root` or the live
    tree: (box, ""), (None, why it did not start), or (None, "") when no box tool is selected."""
    from .sandbox import scan_box

    if not any(spec.name in BOX_TOOLS for spec in selected):
        return None, ""
    try:
        return await stack.enter_async_context(scan_box.open_box(
            provider, thread_id, source=root or "live",
            # ponytail: every tool's limit end to end, as if none ran at the same time; the box is
            # removed when the scan ends, this only bounds one a crashed agent leaves behind.
            lifetime_seconds=int(workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS) * (len(selected) + 2),
        )), ""
    except Exception as exc:  # noqa: BLE001 -- a scan degrades, never raises (run_repo_scan's docstring)
        logger.warning("repo_scan: no scan box for thread %s: %s", thread_id, exc)
        return None, f"the scan box did not start: {exc}"


async def _settle_findings(
    provider: Any, thread_id: str, findings: list[Finding], tool_runs: list[dict[str, Any]], root: str | None,
    box: Any,
) -> tuple[list[Finding], Any, str | None]:
    """The scan's findings made final, and what must be read before the box goes: (findings, the direct
    dependencies, the SBOM's raw JSON or None). Read where the tree is: the box's copy when there is one
    (code_health removes the extraction once copied)."""
    from .code_health import platform_written_paths  # local: code_health imports this module
    from .sandbox import scan_box

    if root is not None:
        # checkov reports `/infra/main.tf` relative to --directory; repo-relative has no leading `/`.
        findings = [replace(f, file=f.file.lstrip("/")) if f.file.startswith("/") else f for f in findings]
    findings = drop_platform_written(findings, platform_written_paths())
    # Drop licence findings for optional native packages the lockfile itself says cannot install on
    # this target. See uninstallable_lock_packages: without this, a counter app with no image code
    # reported LGPL obligations from `@img/sharp-win32-arm64` on a linux/x64 container.
    tree, tree_root = (box, scan_box.TREE) if box is not None else (provider, root)
    dropped_platform_licences, direct_dependencies = await _drop_uninstallable_licences(
        tree, thread_id, findings, root=tree_root)
    # The full SBOM (syft is a box tool), only when syft ran this time.
    syft_ok = any(run["name"] == "syft" and run["status"] == "ok" for run in tool_runs)
    sbom_raw = await _read_output(box, thread_id, "agent-work/sbom.json", scan_box.TREE) if box is not None and syft_ok else None
    return dropped_platform_licences or findings, direct_dependencies, sbom_raw


async def _prepare_output_dirs(provider: Any, thread_id: str, root: str | None) -> None:
    """Creates agent-work/ and its jscpd/ dir where the scanners write. In root mode the extraction is the
    platform's and read-only to the agent (code_health.extract_commit), so its output dirs -- the one place
    the agent-run scanners write -- are made by the platform, group aidw and group-writable (R3); on the
    live tree the agent makes them."""
    if root is not None:
        out = shlex.quote(f"{root}/agent-work")
        await provider.exec_in_sandbox(
            thread_id, f"mkdir -p {out}/jscpd && chgrp aidw {out} {out}/jscpd && chmod 2775 {out} {out}/jscpd",
            runs_as="platform",
        )
    else:
        await provider.exec_in_sandbox(thread_id, "mkdir -p agent-work agent-work/jscpd", runs_as="agent")


async def _run_tools(
    provider: Any, thread_id: str, selected: list[ToolSpec], root: str | None,
    box: Any = None, box_error: str = "",
) -> tuple[list[Finding], list[dict[str, Any]], list[dict[str, Any]]]:
    """(findings, metric fragments, run records) from running every selected tool: BOX_TOOLS in `box`
    (in scan_box.TREE; with no box, each fails with `box_error`), the rest in the sandbox.

    Each tool is an independent exec writing its own agent-work/ output file, so they
    run concurrently -- wall clock drops from sum-of-tools to roughly the longest tool, which is
    what makes per-stage background refresh scans affordable. gather() preserves call order, so
    findings accumulate in `selected` order exactly as the sequential loop did."""
    from .sandbox import scan_box

    findings: list[Finding] = []
    fragments: list[dict[str, Any]] = []
    tool_runs: list[dict[str, Any]] = []
    # ponytail: fixed concurrency of 3 per container (semgrep/trivy/osv are CPU+memory heavy);
    # make it an env knob if a bigger host shows headroom.
    semaphores = {True: asyncio.Semaphore(3), False: asyncio.Semaphore(3)}

    async def _bounded(spec: ToolSpec) -> tuple[dict[str, Any], list[Finding], dict[str, Any]]:
        """Runs one tool where it belongs while holding that container's concurrency semaphore."""
        boxed = spec.name in BOX_TOOLS
        if boxed and box is None:
            return {**_run_record(spec), "status": "failed", "notes": box_error or "no scan box"}, [], {}
        async with semaphores[boxed]:
            if boxed:
                return await _run_one(box, thread_id, spec, root=scan_box.TREE)
            return await _run_one(provider, thread_id, spec, root=root)

    for run, tool_findings, fragment in await asyncio.gather(*(_bounded(spec) for spec in selected)):
        tool_runs.append(run)
        findings.extend(tool_findings)
        if fragment:
            fragments.append(fragment)
    return findings, fragments, tool_runs


async def _eval_layer(provider: Any, thread_id: str, browser_outcomes: dict[str, str] | None) -> dict[str, Any]:
    """The Eval layer's ac_verification/ac_execution; on any failure both read not-evaluated
    ("eval_raised") -- same rule as the tools: degrade, never raise."""
    from . import ac_eval

    try:
        return await ac_eval.evaluate(provider, thread_id, browser_outcomes=browser_outcomes)
    except Exception:  # noqa: BLE001 -- same rule as the tools: degrade, never raise
        logger.exception("repo_scan: eval layer failed for thread %s", thread_id)
        return {
            "ac_verification": ac_eval.not_evaluated("eval_raised"),
            "ac_execution": ac_eval.not_evaluated("eval_raised"),
        }


async def _persist_scan_artifacts(
    provider: Any, thread_id: str, report: ScanReport, sbom_raw: str | None, report_path: str | None,
) -> None:
    """Writes the full SBOM (syft's, when it ran) to SBOM_PATH -- not the small summary parse_syft hands
    to `metrics`; persisted as its own artifact for the same reason the dashboard report is: too large to
    round-trip through an ephemeral agent-work/ on every caller that wants it -- and the
    dashboard report to `report_path` when one is given."""
    from . import repo_files  # local import: keeps the pure half importable without langchain

    if sbom_raw:
        await repo_files.write_repo_file(provider, thread_id, SBOM_PATH, sbom_raw)

    if report_path is not None:
        await repo_files.write_repo_file(
            provider, thread_id, report_path,
            json.dumps(report.to_dashboard_dict(), indent=2, default=str) + "\n",
        )


async def _probe_tool_version_with_retry(provider: Any, thread_id: str, version_command: str) -> Any:
    """Runs `version_command` (already LC_ALL=C/2>&1-shaped by the caller), retrying once after a
    short fixed delay if it fails -- a transient sandbox blip, not a permanent absence (see
    config.AIDW_TOOL_PROBE_RETRY_COUNT's own comment). Returns the LAST attempt's ExecResult
    (whether or not it succeeded) so the caller can still read its stdout for diagnostics. Platform
    exec (_version_shell)."""
    result = await provider.exec_in_sandbox(thread_id, version_command, runs_as="platform")
    attempt = 0
    while not result.ok and attempt < workflow_config.AIDW_TOOL_PROBE_RETRY_COUNT:
        attempt += 1
        await asyncio.sleep(workflow_config.AIDW_TOOL_PROBE_RETRY_DELAY_SECONDS)
        result = await provider.exec_in_sandbox(thread_id, version_command, runs_as="platform")
    return result


def _unusable_output(
    spec: ToolSpec, result: Any, raw: str | None, tool_output: str, exited_ok: bool,
) -> tuple[dict[str, str], str] | None:
    """(run.update fields, failure reason or "") when the tool's output must not be parsed; None
    when it can be. Empty fields: a clean empty scan. A reason: _run_one logs it as a failure."""
    if not exited_ok or raw is None or not raw.strip():
        if exited_ok and spec.empty_output_ok:
            # A clean run can legitimately leave --report-path unwritten -- a successful exit with no
            # output IS the empty scan, not a crash (gitleaks' own exit-code contract: a genuine
            # internal error always exits non-zero, checked BEFORE --exit-code's value is ever
            # consulted -- verified against the pinned v8.30.1 tag's own cmd/root.go). run["status"]
            # and run["findings"] already default to "ok"/0 above; return shape matches
            # parse_gitleaks's own empty-result return exactly, so downstream aggregation treats this
            # identically to a real empty scan.
            return {}, ""
        marker = spec.nothing_to_scan_marker
        if marker and (marker in tool_output or marker in (raw or "")):
            return {"status": "not_applicable", "notes": marker}, ""
        why = (
            f"exited {result.returncode}, outside its success codes {sorted(spec.ok_exit_codes)}" if not exited_ok
            else f"no readable output at {spec.output_path} (exit {result.returncode})"
        )
        return {"status": "failed", "notes": f"{why} -- command output: {tool_output}"}, why
    return None


def _run_record(spec: ToolSpec) -> dict[str, Any]:
    """A tool's run record before it runs: status ok, nothing measured yet."""
    return {
        "name": spec.name,
        "license": spec.license,
        "permissive": spec.permissive,
        "version": None,
        "db_version": None,
        "status": "ok",
        "exit_code": None,
        "duration_ms": 0,
        # Per-tool finding count (pre-dedupe) and a short human note -- the exit report's
        # Scanner tools table renders both.
        "findings": 0,
        "notes": "",
    }


async def _run_one(
    provider: Any, thread_id: str, spec: ToolSpec, *, root: str | None = None
) -> tuple[dict[str, Any], list[Finding], dict[str, Any]]:
    """Runs one scanner in the sandbox and parses its report. Returns the tool's run record (status, version, DB
    version, exit code, duration, finding count, notes), its findings and its metrics fragment; a tool that does
    not apply, fails or times out is recorded as such, never credited with stale output."""
    started = time.monotonic()
    run = _run_record(spec)

    if spec.applies is not None:
        probe = await provider.exec_in_sandbox(thread_id, tool_shell(spec.applies, root=root), runs_as="agent:verify")
        if not probe.ok:
            # A fact about the repo (no Python here), not a degraded scan -- summary() excludes
            # this status from both `degraded` and the security-coverage denominator.
            run.update(status="not_applicable", notes="No applicable files detected", duration_ms=_elapsed_ms(started))
            return run, [], {}
    if not await _record_tool_version(provider, thread_id, spec, run, started):
        return run, [], {}
    result, timeout_s = await _execute_tool(provider, thread_id, spec, root)
    run["exit_code"] = result.returncode
    if _timed_out(spec, result):
        # Killed by the time limit: whatever it left behind is partial at best -- never parse it.
        run.update(
            status="failed",
            notes=f"timed out after {timeout_s}s (AIDW_REPO_SCAN_TOOL_TIMEOUT_SECONDS)",
            duration_ms=_elapsed_ms(started),
        )
        logger.warning("repo_scan: tool %s timed out after %ss", spec.name, timeout_s)
        return run, [], {}
    return await _collect_tool_output(provider, thread_id, spec, root, result, run, started)


async def _record_tool_version(
    provider: Any, thread_id: str, spec: ToolSpec, run: dict[str, Any], started: float,
) -> bool:
    """Probes the tool's version into `run` (version, trivy's DB version); False -- with `run` marked
    missing and the probe's output in its notes -- when the binary is not available."""
    # PYTHONNOUSERSITE=1 (not just LC_ALL=C): observed live (run f0fef8ba) -- semgrep/interrogate
    # (both pip-installed system-wide into /usr/local/lib/.../dist-packages at image build time)
    # crashed with ImportError once the TARGET REPO'S OWN Python deps got pip-installed into the
    # vscode user's home site-packages (~/.local/lib/.../site-packages), which Python's import
    # resolution checks BEFORE dist-packages -- an unrelated app dependency (e.g. a newer
    # opentelemetry-sdk, or an old `py` package pulled in by a legacy pytest pin) silently shadowed
    # these tools' own pinned dependencies. This was never a PATH problem: the binary was always
    # findable, it just imported the wrong package version once the repo's install ran. Setting
    # this disables the user site-packages directory for these subprocesses entirely, so a target
    # repo's own dependency install can never again shadow a system-level analyzer's imports.
    version_result = await _probe_tool_version_with_retry(provider, thread_id, _version_shell(spec))
    version_output = (version_result.stdout or "").strip()
    run["version"] = version_output.splitlines()[0].strip() if version_output else None
    run["db_version"] = _extract_db_version(version_output)

    if not version_result.ok:
        # The binary is not on PATH -- a sandbox image problem, not a repo problem. Include the
        # probe's actual output (already 2>&1-merged into stdout by the command above) instead of
        # just guessing, so the NEXT occurrence is diagnosable instead of a dead end.
        probe_detail = version_output or "(no output)"
        run.update(
            status="missing", version=None,
            notes=f"binary not on PATH (exit {version_result.returncode}) -- probe output: {probe_detail}",
            duration_ms=_elapsed_ms(started),
        )
        logger.warning(
            "repo_scan: tool %s is not available in the sandbox (exit %s): %s",
            spec.name, version_result.returncode, probe_detail,
        )
        return False
    return True


async def _execute_tool(provider: Any, thread_id: str, spec: ToolSpec, root: str | None) -> tuple[Any, int]:
    """(exec result, the time limit in seconds) of running the tool's command after removing any stale
    report it left before."""
    # A previous scan's report must never stand in for this run's: if the tool dies before writing,
    # the stale file would be read back and its findings counted as current (osv-scanner, killed at
    # the old 30s limit, still "passed" with an earlier scan's 34 findings -- session c2bbdca1).
    output_path = f"{root}/{spec.output_path}" if root else spec.output_path
    # As the agent: the output dir is the agent's to write (never a vscode unlink through it).
    await provider.exec_in_sandbox(thread_id, f"rm -f -- {shlex.quote(output_path)}", runs_as="agent")
    timeout_s = workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS
    command, exec_timeout = spec.command, timeout_s
    if spec.builds_tree:
        # In turn with every other platform build or test, and bounded inside the container too: a
        # build whose exec this side gave up on must not keep running and holding the lock.
        command, exec_timeout = with_tree_build_lock(spec.command, timeout_s)
    result = await provider.exec_in_sandbox(
        thread_id, tool_shell(command, root=root), runs_as=spec.runs_as, timeout_seconds=exec_timeout
    )
    return result, timeout_s


def _timed_out(spec: ToolSpec, result: Any) -> bool:
    """Whether the tool was killed by its time limit: -1 is the exec's own limit firing, 124 is
    `timeout`'s, inside the tree-build lock."""
    return (result.returncode == -1 and "timed out" in (result.stderr or "")) or (spec.builds_tree and result.returncode == 124)


async def _collect_tool_output(
    provider: Any, thread_id: str, spec: ToolSpec, root: str | None, result: Any, run: dict[str, Any], started: float,
) -> tuple[dict[str, Any], list[Finding], dict[str, Any]]:
    """Reads and parses the finished tool's report into (run record, findings, metrics fragment); a missing,
    unreadable or unparseable report is recorded as the run's failure (or a clean empty scan), never
    credited."""
    raw = await _read_output(provider, thread_id, spec.output_path, root)
    if raw is not None and root:
        # Repo-relative paths before parsing, so finding keys never carry the extraction dir
        # (eslint and osv-scanner report absolute paths).
        raw = raw.replace(f"{root.rstrip('/')}/", "")
    # Root-caused 2026-09-28 (gitleaks intermittently failing in production, exit code and
    # stdout/stderr previously discarded): the command's own output (2>&1 merged into stdout at the
    # call site above) is the ONE piece of evidence that tells the NEXT occurrence why -- recorded in
    # every failure's notes.
    tool_output = (result.stdout or result.stderr or "").strip() or "(no output)"
    # Success is the tool's own exit contract AND a readable report -- never the report alone
    # (fix round 1: osv-scanner's exit 127 left a valid-looking empty report, read as a clean scan).
    exited_ok = result.returncode in spec.ok_exit_codes
    unusable = _unusable_output(spec, result, raw, tool_output, exited_ok)
    if unusable is not None:
        fields, why = unusable
        run.update(**fields, duration_ms=_elapsed_ms(started))
        if why:
            logger.warning("repo_scan: tool %s failed: %s: %s", spec.name, why, tool_output)
        return run, [], {}

    try:
        tool_findings, fragment = spec.parse(raw)
    except Exception as exc:  # noqa: BLE001 -- one malformed report must not lose the other tools
        logger.warning("repo_scan: parser for %s failed", spec.name, exc_info=True)
        run.update(status="failed", notes=f"parser failed: {type(exc).__name__}", duration_ms=_elapsed_ms(started))
        return run, [], {}

    run["duration_ms"] = _elapsed_ms(started)
    run["findings"] = len(tool_findings)
    return run, tool_findings, fragment


def _elapsed_ms(started: float) -> int:
    """Milliseconds since a time.monotonic() start."""
    return int((time.monotonic() - started) * 1000)


def _extract_db_version(version_output: str) -> str | None:
    """trivy prints its baked vulnerability DB's UpdatedAt alongside its own version. Recording it
    is what lets a delta distinguish "the code changed" from "the database changed"."""
    match = _TRIVY_DB_RE.search(version_output)
    return match.group(1).strip() if match else None


def vulnerability_data_as_of(tools: Sequence[Mapping[str, Any]]) -> str | None:
    """The date (YYYY-MM-DD) of the vulnerability data a scan used: trivy's advisory DB UpdatedAt,
    which every scan records as its db_version. None when the scan recorded none. Pure."""
    raw = next((str(t.get("db_version")) for t in tools if t.get("name") == "trivy" and t.get("db_version")), "")
    match = re.match(r"\d{4}-\d{2}-\d{2}", raw.strip())
    return match.group(0) if match else None


def scan_data_status(as_of: str | None, now: datetime) -> dict[str, Any] | None:
    """What the Quality tab and the Metrics Report say about that data's age: {as_of, age_days, stamp,
    notice}, the notice ({tone, text}) only past SCAN_DATA_MAX_AGE_DAYS. None without a date. Pure."""
    if not as_of:
        return None
    age = (now.date() - date.fromisoformat(as_of)).days
    stale = age > int(workflow_config.SCAN_DATA_MAX_AGE_DAYS)
    return {
        "as_of": as_of, "age_days": age, "stamp": f"vulnerability data as of {as_of}",
        "notice": {"tone": "warn", "text": f"vulnerability data is {age} days old"} if stale else None,
    }


# Background baseline-scan tasks keyed by thread_id (same in-process pattern as
# git_ops._PUSH_TOKENS). scaffold_finalize kicks the scan so it overlaps the tech-stack ->
# brownfield LLM chain instead of serializing ~100s behind it; repo_scan_baseline_node awaits it.
_BACKGROUND_SCANS: dict[str, "asyncio.Task[Any]"] = {}


def start_background_scan(thread_id: str, provider: Any, *, chat_provider: str, run_id: str = "unknown") -> None:
    """`chat_provider` (this run's own pinned `state["provider"]`, Ruling 4) is required, no
    default -- threaded straight through to the background task's own _scan_with_coverage call;
    not resolved in here. `run_id` (Phase E known-bugs fix) is threaded the same way, defaulting
    to "unknown"; its one caller (scaffold_finalize_node) has a real one in scope."""
    if thread_id in _BACKGROUND_SCANS:
        return
    from . import agent_sweep  # local: agent_sweep imports this module lazily too

    async def _scan() -> tuple["ScanReport", dict[str, Any]]:
        """The background scan with coverage, run while holding the thread's heartbeat so this process stays the
        owner for the scan's whole life."""
        # O1: this scan can outlive the graph run that kicked it (the run pauses at the tech-stack
        # gate while it works), and its coverage turns are agent work -- so it keeps this process
        # the thread's owner for its own life.
        async with run_activity.heartbeat(thread_id):
            return await _scan_with_coverage(
                provider, thread_id, chat_provider=chat_provider,
                timeout_seconds=workflow_config.TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS, run_id=run_id,
            )

    # Marked as this thread's background scan (Auth Phase 3a): a blocking agent sweep anywhere in
    # its task tree -- its own coverage turn timing out, inside the gather below -- must not wait for
    # the scan it is part of.
    _BACKGROUND_SCANS[thread_id] = asyncio.create_task(_scan(), context=agent_sweep.background_scan_context(thread_id))


# Display-only refresh scans keyed by thread_id: kicked after every code-writing commit
# (git_ops.commit_all), collected non-blocking at the next node boundary so the metrics bar
# tracks the code as it churns instead of going stale between the four gate scan points.
_BACKGROUND_REFRESH: dict[str, "asyncio.Task[Any]"] = {}


async def _refresh_scan(provider: Any, thread_id: str) -> "ScanReport":
    """The actual task body for start_background_refresh below -- a plain function (not inlined
    into the create_task call) so the org-allowlist fetch happens INSIDE the task, not in the
    synchronous wrapper that schedules it. Holds the thread's heartbeat (O1): a refresh kicked by the
    run's last commit outlives the run, and its scanners still work in the sandbox."""
    async with run_activity.heartbeat(thread_id):
        stopwords, allow_paths = await org_gitleaks_allowlist()
        return await run_repo_scan(
            provider, thread_id, profile="full",
            gitleaks_extra_stopwords=stopwords, gitleaks_extra_allow_paths=allow_paths,
        )


def start_background_refresh(thread_id: str, provider: Any) -> None:
    """Starts a display-only refresh scan for the thread unless one is already running. No coverage run and no
    committed artifacts: it only feeds the metrics bar a fresher summary."""
    task = _BACKGROUND_REFRESH.get(thread_id)
    if task is not None and not task.done():
        return  # one in flight is enough -- the next code commit re-kicks
    # No report_path and no coverage run: this never touches committed artifacts and never runs
    # the test suite -- it exists purely to stream a fresher summary to the metrics bar.
    _BACKGROUND_REFRESH[thread_id] = asyncio.create_task(_refresh_scan(provider, thread_id))


def pop_finished_refresh(thread_id: str) -> "ScanReport | None":
    """The finished refresh scan for this thread, or None if none is pending/done. Consumes the
    task; a crashed scan logs and returns None (display-only, never worth failing a node over)."""
    task = _BACKGROUND_REFRESH.get(thread_id)
    if task is None or not task.done():
        return None
    del _BACKGROUND_REFRESH[thread_id]
    if task.cancelled():
        return None
    if task.exception() is not None:
        logger.warning("repo_scan: background refresh scan failed for thread_id=%s", thread_id, exc_info=task.exception())
        return None
    return task.result()


async def cancel_background_refresh(thread_id: str) -> None:
    """Cancel and await this thread's in-flight display refresh, if any. The final measurement
    (metrics_nodes.metrics_compute_node) calls it before scanning: the refresh writes the same
    agent-work/<tool>.json outputs, and a clobbered output reads as a degraded scanner (spec
    §6.2(1)). ponytail: cancelling the asyncio task kills the local `docker exec` client, not
    necessarily the in-container tool process; a root-owned per-scan output dir (Phase 3a) closes
    that last gap."""
    task = _BACKGROUND_REFRESH.pop(thread_id, None)
    if task is None:
        return
    task.cancel()
    # wait, not `await task`: absorbs the task's own outcome but lets the caller's cancel through.
    await asyncio.wait({task})
    if not task.cancelled():
        task.exception()  # retrieved: a scan that had already failed is moot here, never "never retrieved"


def pop_background_scan(thread_id: str) -> "asyncio.Task[Any] | None":
    """Removes and returns the thread's background scan task, or None."""
    return _BACKGROUND_SCANS.pop(thread_id, None)


async def _scan_with_coverage(
    provider: Any, thread_id: str, *, chat_provider: str, timeout_seconds: int | None = None,
    run_id: str = "unknown",
) -> tuple["ScanReport", dict[str, Any]]:
    """The baseline scan and coverage measurement, run concurrently within a single task so
    both finish before `repo_scan_baseline_node` awaits it -- the report is NOT written to
    BASELINE_PATH here, deliberately: the node writes it once, after merging coverage in, so the
    committed file and the streamed summary never disagree about whether coverage is present.

    `chat_provider` (this run's own pinned `state["provider"]`, Ruling 4) is required,
    keyword-only, no default -- threaded straight through to measure_coverage; not resolved in
    here. Callers include a fire-and-forget background task (start_background_scan) started from
    scaffold_finalize_node, so this value is captured at task-creation time, same as every other
    argument a background task closes over. `run_id` (Phase E known-bugs fix) is threaded the same
    way and captured the same way, defaulting to "unknown" -- both real roots
    (scaffold_finalize_node via start_background_scan, and repo_scan_baseline_node's own direct
    fallback calls below) have a real `state.get("run_id", "unknown")` in scope and now pass it.

    The coverage half is independently guarded: it runs during the tech-stack/brownfield LLM-overlap
    window, where a sandbox hiccup (e.g. exec_in_sandbox raising) is more likely than usual. Losing
    the ALREADY-COMPLETED scan over a coverage crash would force repo_scan_baseline_node's fallback
    to redo scan+coverage inline -- exactly the critical-path cost this task overlaps away.
    """
    from .gates.test_coverage_gate import measure_coverage  # local: keeps the pure half import-light

    # Run concurrently, but the outputs are NOT disjoint: a tool that builds the tree (dotnet-docs'
    # `dotnet build --no-incremental`) rewrites the same bin/obj the coverage run's tests execute
    # from (thread ecb28cdf). Such a tool (ToolSpec.builds_tree) and the coverage commands the
    # platform runs (the contract replay, the resolved command) hold the sandbox's tree-build lock
    # (tree_build_lock), so those take turns; the read-only scanners still overlap them. A discovery
    # turn's own commands are the model's and take no lock.
    async def _guarded_coverage() -> tuple[Any, Any, Any, str, Any]:
        """Measures coverage, turning a crash into a runner_error result so the completed scan is never lost."""
        try:
            return await measure_coverage(provider, thread_id, chat_provider=chat_provider, timeout_seconds=timeout_seconds, run_id=run_id)
        except Exception:  # noqa: BLE001 -- the scan must not be lost over a coverage crash
            logger.warning("repo_scan: coverage measurement crashed; keeping the completed scan", exc_info=True)
            return None, None, [], "runner_error", []

    gitleaks_stopwords, gitleaks_allow_paths = await org_gitleaks_allowlist()
    report, (line_rate, branch_rate, _gaps, reason, _entry_reports) = await asyncio.gather(
        run_repo_scan(
            provider, thread_id, profile="full",
            gitleaks_extra_stopwords=gitleaks_stopwords, gitleaks_extra_allow_paths=gitleaks_allow_paths,
        ),
        _guarded_coverage(),
    )

    coverage: dict[str, Any] = {"line_rate": line_rate, "branch_rate": branch_rate}
    if line_rate is None:
        coverage["reason"] = reason
    return report, coverage


def _summary_from_stored(stored: dict[str, Any]) -> dict[str, Any]:
    """Old baseline files predate the `measures` block and only carry whatever summary shape was
    current when they were written. Reconstructs enough of a ScanReport from the stored dashboard
    dict's own findings/metrics to rerun the CURRENT `summary()` code, so a pre-change baseline
    feeds the new UI without a re-scan. `tool`/`raw_severity`/`message` are unused by summary()
    and is_gating() and are fabricated as empty -- the dashboard dict never carried them anyway
    (see `_dashboard_finding`)."""
    findings = tuple(
        Finding(
            finding_key=f.get("id", ""), tool="", rule_id=f.get("rule_id") or "",
            severity=f.get("severity", "info"), raw_severity="",
            file=(f.get("location") or {}).get("path", "unknown"), line=None, message="",
            category=f.get("category", "sast"),
            package=f.get("package"),  # risk_accepted_reason reads it, so is_gating agrees with the stored flag
        )
        for f in stored.get("findings") or []
        if isinstance(f, dict)
    )
    report = ScanReport(
        findings=findings, metrics=stored.get("metrics") or {}, tools=(), repo=stored.get("repo") or {}, deduped_count=0
    )
    recomputed = report.summary()
    # Prefer the STORED summary block wherever it exists: recomputing the health score here would
    # stamp today's formula (and health_score_version) onto a baseline scored under a different
    # one, giving the delta engine and the UI two different "baseline" numbers for the same file.
    # Only `measures` (the reason this function exists -- old files predate that block) is taken
    # from the recomputation, and only when the stored file doesn't already carry it.
    stored_summary = stored.get("summary")
    if isinstance(stored_summary, dict) and stored_summary.get("health_score") is not None:
        return {"measures": recomputed["measures"], **stored_summary}
    return recomputed


async def _baseline_snapshot(
    provider: Any, thread_id: str, state: dict[str, Any], coverage: dict[str, Any] | None = None
) -> dict[str, Any]:
    """{"baseline_snapshot": ...} for this run, or {} when already captured (this node re-enters
    on every clarification round). Measured by report_gate_nodes.capture_baseline_snapshot, which
    pairs coverage only from a platform measurement of the same code: `coverage` is this node's own
    fresh measurement stamped with its scanned commit -- never the stored baseline file's (agent-
    writable) nor an earlier onboarding's."""
    from .report_gate_nodes import capture_baseline_snapshot  # local: it imports code_health -> this module

    snapshot = await capture_baseline_snapshot(provider, thread_id, state, coverage=coverage)
    return {} if snapshot is None else {"baseline_snapshot": snapshot}


async def repo_scan_baseline_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """Measures the repository as it arrived, before P1 writes anything.

    Idempotent on file existence, and that is a correctness requirement rather than an
    optimization. Every stage routes `needs_clarification -> END` and re-entry traverses the graph
    from the top again (which is why stages carry an `already_approved` short-circuit), so this
    node is re-entered many times per run -- once per clarification round on requirements, spec,
    plan, and everything after. Re-baselining on any of those would silently zero out the very
    improvement the metrics-report delta exists to report, and it would fail *quietly*: the number would just
    come out small.

    Deliberately keyed on the committed file, not on graph state: compile_graph() uses
    InMemorySaver(), so state does not survive a process restart but the file does. Re-baselining
    is a manual act -- delete `.ai-dev-workflow/repo-scan-baseline.json`.
    """
    thread_id = config["configurable"]["thread_id"]
    from . import git_ops, repo_files
    from .sandbox import registry as sandbox_registry
    from .sandbox.factory import get_sandbox_provider

    # `repo_scan` is a plain LastValue channel (no reducer): every return REPLACES the whole dict.
    # This node re-enters on every clarification round, so each branch must spread the prior dict
    # and re-emit baseline_summary -- dropping it here would blank the frontend metrics bar mid-run.
    prior = dict(state.get("repo_scan") or {})

    if sandbox_registry.get(thread_id) is None:
        return {"repo_scan": {**prior, "baseline": None, "reason": "no_sandbox"}}

    provider = get_sandbox_provider()
    background = pop_background_scan(thread_id)
    existing = await repo_files.read_repo_file(provider, thread_id, BASELINE_PATH)
    if existing is not None and existing.strip() and background is None:
        logger.info("repo_scan: baseline already present, not re-measuring")
        summary = prior.get("baseline_summary")
        baseline_coverage = prior.get("baseline_coverage")
        if summary is None:
            try:
                stored = json.loads(existing)
            except json.JSONDecodeError:
                stored = None
            if stored is not None:
                summary = _summary_from_stored(stored)
                baseline_coverage = (stored.get("metrics") or {}).get("coverage") or {
                    "line_rate": None, "reason": "not measured in stored baseline",
                }
        snapshot = await _baseline_snapshot(provider, thread_id, state)
        return {"repo_scan": {**prior, "baseline": "existing", "baseline_summary": summary,
                              "baseline_coverage": baseline_coverage}, **snapshot}

    # Overlap: scaffold_finalize kicked the scan (and coverage measurement) as a background task
    # ~2 LLM stages ago (both are data-independent of tech-stack/brownfield). Await it here; fall
    # back to an inline scan+coverage run when absent (process restart mid-run). Behavior note:
    # overlapped, the baseline usually EXCLUDES the tech-stack conventions writes (previously it
    # deterministically included them) -- racily, and accepted; the git-index lock in git_ops
    # covers the commit race.
    if background is not None:
        try:
            report, coverage = await background
        except Exception:  # noqa: BLE001 -- background failure falls back to a fresh inline run
            logger.warning("background repo scan failed; re-running inline", exc_info=True)
            report, coverage = await _scan_with_coverage(
                provider, thread_id, chat_provider=state["provider"], timeout_seconds=workflow_config.TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS,
                run_id=state.get("run_id", "unknown"),
            )
    else:
        report, coverage = await _scan_with_coverage(
            provider, thread_id, chat_provider=state["provider"], timeout_seconds=workflow_config.TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS,
            run_id=state.get("run_id", "unknown"),
        )
    report = replace(report, metrics={**report.metrics, "coverage": coverage})
    dashboard = report.to_dashboard_dict()
    # Into the stored file too, so a later re-entry's _summary_from_stored (which prefers the
    # stored summary block) keeps the Code Health ring.
    dashboard["summary"] = with_code_health(dashboard["summary"], report)
    await repo_files.write_repo_file(
        provider, thread_id, BASELINE_PATH, json.dumps(dashboard, indent=2, default=str) + "\n"
    )
    # Snapshot the SBOM alongside the baseline scan. SBOM_PATH is overwritten by every later scan,
    # so without this there is no "before" to compare against and `supply_chain_diff` has nothing to
    # do -- the run could report 816 components without being able to say which of them it added.
    baseline_sbom = await repo_files.read_repo_file(provider, thread_id, SBOM_PATH)
    committed = [BASELINE_PATH]
    if baseline_sbom:
        await repo_files.write_repo_file(provider, thread_id, SBOM_BASELINE_PATH, baseline_sbom)
        committed.append(SBOM_BASELINE_PATH)

    await repo_files.append_ledger_entry(
        provider, thread_id,
        {"stage": "repo_scan", "node": "baseline", "finding_count": len(report.findings),
         "commit": report.repo.get("commit")},
    )
    await git_ops.commit_paths(provider, thread_id, committed, "ai-dev-workflow: repo-scan baseline")
    snapshot = await _baseline_snapshot(provider, thread_id, state, {**coverage, "commit": report.repo.get("commit")})
    return {"repo_scan": {**prior, "baseline": "written", "commit": report.repo.get("commit"),
                          "baseline_summary": dashboard["summary"], "baseline_coverage": coverage}, **snapshot}


async def _repo_facts(provider: Any, thread_id: str) -> dict[str, Any]:
    """The sandbox repository's current commit and branch, None where git cannot say."""
    commit = await provider.exec_in_sandbox(thread_id, "git rev-parse HEAD 2>/dev/null", runs_as="platform")
    branch = await provider.exec_in_sandbox(thread_id, "git rev-parse --abbrev-ref HEAD 2>/dev/null", runs_as="platform")
    return {
        "commit": commit.stdout.strip() if commit.ok else None,
        "branch": branch.stdout.strip() if branch.ok else None,
    }


# ------------------------------------------------------------------------------------------------
# Self-check
# ------------------------------------------------------------------------------------------------


def _vuln(tool: str, advisory: str, pkg: str, severity: str, aliases: tuple[str, ...] = (), source: str = "native") -> Finding:
    """Self-check fixture: an npm vulnerability finding in package-lock.json from one tool."""
    return Finding(
        finding_key=stable_id("vulnerability", f"{advisory}:{pkg}", "package-lock.json"),
        tool=tool, rule_id=advisory, severity=severity, raw_severity=severity.upper(),
        file="package-lock.json", line=None, message=f"{advisory} in {pkg}",
        category="vulnerability", title=advisory,
        cve=advisory if _CVE_RE.match(advisory) else None,
        aliases=(advisory,) + aliases,
        package={"ecosystem": "npm", "name": pkg, "version": "1.0.0"},
        severity_source=source, sources=(tool,),
    )


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.repo_scan`
    """Self-check for the pure half."""

    # --- CVSS v3.1 base score, at the band boundaries -----------------------------------------
    Path: Any
    _: Any
    _a: Any
    _cmd: Any
    _dir_name: Any
    _flag: Any
    _ignored: Any
    _name: Any
    _nosem: Any
    _nosem_findings: Any
    _subscribe_findings: Any
    braces: Any
    churn: Any
    dashboard: Any
    dotnet_metrics: Any
    excluded: Any
    expected: Any
    jscpd_metrics: Any
    lizard_findings: Any
    lizard_metrics: Any
    lock: Any
    merged: Any
    metrics: Any
    patch: Any
    preview: Any
    prior_for_merge: Any
    quality_only_summary: Any
    report: Any
    sbom_doc: Any
    scc_metrics: Any
    secrets: Any
    sparse: Any
    sys: Any
    tempfile: Any
    trivy_vulns: Any
    under_metrics: Any
    def _s01_dedup_the_whole_reason_osv_s() -> None:
        """Self-check: CVSS v3.1 base scores, cross-tool dedup of advisories and secrets, stable ids across line
        drift, the parsers, and unfixable dev-only vulnerabilities as risk notes rather than gates."""
        nonlocal _, braces, jscpd_metrics, lizard_findings, lizard_metrics, merged, patch, scc_metrics, secrets, trivy_vulns
        assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
        assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
        assert cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == 1.8
        assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1  # scope-changed path
        assert cvss3_base_score("not-a-vector") is None
        assert severity_from_score(9.0) == "critical" and severity_from_score(8.9) == "high"
        assert severity_from_score(7.0) == "high" and severity_from_score(6.9) == "medium"
        assert severity_from_score(4.0) == "medium" and severity_from_score(3.9) == "low"
        assert severity_from_score(None) is None

        assert normalize_tier("CRITICAL") == "critical"
        assert normalize_tier("UNKNOWN") is None, "UNKNOWN must not masquerade as a measurement"

        # --- dedup: the whole reason osv-scanner runs alongside trivy ------------------------------
        trivy_side = _vuln("trivy", "CVE-2024-1234", "lodash", "high")
        osv_side = _vuln("osv-scanner", "GHSA-aaaa-bbbb-cccc", "lodash", "medium", aliases=("CVE-2024-1234",))
        merged, collapsed = dedupe([trivy_side, osv_side])
        assert collapsed == 1 and len(merged) == 1, merged
        only = merged[0]
        assert only.cve == "CVE-2024-1234", only
        assert "GHSA-aaaa-bbbb-cccc" in only.aliases, only
        assert only.severity == "high", "merge must keep the worst severity, not the last one seen"
        assert set(only.sources) == {"trivy", "osv-scanner"} and only.occurrences == 2
        assert _dashboard_finding(only, gating=True)["confidence"] == "corroborated"
        assert _dashboard_finding(only, gating=True)["tools"] == ["osv-scanner", "trivy"], "corroborating sources ride the dashboard"

        # Two genuinely different advisories on the same package must NOT collapse.
        other = _vuln("trivy", "CVE-2024-9999", "lodash", "low")
        assert len(dedupe([trivy_side, osv_side, other])[0]) == 2

        # ...and the same advisory on a different package must not collapse either.
        elsewhere = _vuln("trivy", "CVE-2024-1234", "express", "high")
        assert len(dedupe([trivy_side, elsewhere])[0]) == 2

        # Canonical id is deterministic regardless of which tool was seen first.
        assert dedupe([osv_side, trivy_side])[0][0].finding_key == only.finding_key
        assert canonical_advisory_id(["GHSA-z", "CVE-2024-1", "OSV-3"]) == "CVE-2024-1"
        assert canonical_advisory_id(["GHSA-z", "OSV-3"]) == "GHSA-z"
        assert canonical_advisory_id([]) == "unknown"

        # --- dedup: secrets, same line from two tools ---------------------------------------------
        gitleaks_hit, _ = parse_gitleaks(
            json.dumps([{"File": "./src/config.ts", "StartLine": 12, "RuleID": "aws-key", "Description": "AWS key"}])
        )
        trivy_hit, _ = parse_trivy(
            json.dumps({"Results": [{"Target": "src/config.ts", "Class": "secret",
                                     "Secrets": [{"RuleID": "aws-access-key-id", "StartLine": 12, "Title": "AWS creds"}]}]})
        )
        secrets, collapsed = dedupe(gitleaks_hit + trivy_hit)
        assert collapsed == 1 and len(secrets) == 1, secrets
        assert secrets[0].severity == "critical"
        # A corroborated finding still counts as one real issue -- never zero.
        assert is_gating(secrets[0], severity_floor="medium", introduced_ids=None)

        # --- stable id survives line drift ---------------------------------------------------------
        moved, _ = parse_gitleaks(
            json.dumps([{"File": "./src/config.ts", "StartLine": 400, "RuleID": "aws-key", "Description": "AWS key"}])
        )
        assert moved[0].finding_key == gitleaks_hit[0].finding_key, "id must not include the line number"

        # --- parsers -------------------------------------------------------------------------------
        _, scc_metrics = parse_scc(json.dumps([
            {"Name": "Go", "Count": 2, "Code": 100, "Comment": 10, "Lines": 130, "Complexity": 7},
            {"Name": "TypeScript", "Count": 5, "Code": 300, "Comment": 20, "Lines": 400, "Complexity": 21},
        ]))
        assert scc_metrics["size"]["total_loc"] == 530 and scc_metrics["size"]["files"] == 7
        assert [lang["name"] for lang in scc_metrics["size"]["languages"]] == ["TypeScript", "Go"]

        lizard_csv = (
            "5,3,20,1,7,fine@1-7@./src/a.py,./src/a.py,fine,fine(),1,7\n"
            "80,22,400,4,90,messy@1-90@./src/b.py,./src/b.py,messy,messy(),1,90\n"
            "120,40,900,6,150,awful@1-150@./src/b.py,./src/b.py,awful,awful(),1,150\n"
        )
        lizard_findings, lizard_metrics = parse_lizard(lizard_csv)
        assert lizard_metrics["complexity"]["max_ccn"] == 40
        assert lizard_metrics["complexity"]["functions_over_threshold"] == 2
        assert [f.severity for f in lizard_findings] == ["high", "medium"], lizard_findings
        assert lizard_metrics["complexity"]["_by_path"]["src/b.py"] == 40

        jscpd_findings, jscpd_metrics = parse_jscpd(json.dumps({
            "statistics": {"total": {"percentage": 9.5, "duplicatedLines": 190}},
            "duplicates": [{"firstFile": {"name": "src/a.ts", "start": 3}, "secondFile": {"name": "src/b.ts"}, "lines": 40}],
        }))
        assert jscpd_metrics["duplication"]["percent"] == 9.5 and len(jscpd_findings) == 1
        def _s01_jscpd_osv_and_dedup() -> None:
            """Self-check, second half: the jscpd and OSV parsers, cross-tool advisory and secret dedup, and dev-only vulnerabilities as risk notes."""
            nonlocal _, braces, patch, trivy_vulns
            assert parse_jscpd(json.dumps({"statistics": {"total": {"percentage": 1.0}}, "duplicates": []}))[0] == []

            osv_findings, _ = parse_osv(json.dumps({"results": [{"source": {"path": "poetry.lock"}, "packages": [{
                "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPI"},
                "vulnerabilities": [
                    {"id": "GHSA-1", "aliases": ["CVE-2020-1"], "summary": "bad",
                     "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]},
                    {"id": "GHSA-2", "aliases": [], "summary": "worse", "database_specific": {"severity": "LOW"}},
                    {"id": "GHSA-3", "aliases": [], "summary": "unrated"},
                ]}]}]}))
            assert [f.severity for f in osv_findings] == ["critical", "low", "medium"], osv_findings
            assert [f.severity_source for f in osv_findings] == ["derived", "native", "defaulted"], osv_findings
            assert osv_findings[0].cve == "CVE-2020-1"

            # --- an unfixable dev-only vulnerability is a risk note, not a gate (run 922d30c1) ----------
            # (d) the real osv.json from that run, trimmed: braces 3.0.3 under dependency_groups ["dev"],
            # ranges introduced 0 / last_affected 3.0.3 -- no `fixed` event. It looped 3 rebuild laps.
            braces_osv = """{"results": [{"source": {"path": "/workspace/repo/apps/web/package-lock.json", "type": "lockfile"},
      "packages": [{"package": {"name": "braces", "version": "3.0.3", "ecosystem": "npm"},
        "dependency_groups": ["dev"],
        "vulnerabilities": [{"id": "GHSA-vfj7-8cjw-p6xm", "aliases": ["CVE-2026-93687"],
          "summary": "braces vulnerable to stack-exhaustion denial of service through deeply nested patterns",
          "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
          "affected": [{"package": {"ecosystem": "npm", "name": "braces", "purl": "pkg:npm/braces"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "3.0.3"}]}]}],
          "database_specific": {"cwe_ids": ["CWE-674"], "severity": "HIGH"}}],
        "groups": [{"ids": ["GHSA-vfj7-8cjw-p6xm"], "max_severity": "8.7"}]}]}]}"""
            braces_doc = json.loads(braces_osv)
            [braces] = dedupe(parse_osv(braces_osv)[0])[0]
            assert braces.severity == "high" and braces.rule_id == "CVE-2026-93687", braces
            note = "no fix available; dev-only: CVE-2026-93687 in braces@3.0.3"
            assert risk_accepted_reason(braces) == note, risk_accepted_reason(braces)
            # (a) not gating -- not at the floor, not even as remediation's fix-everything `actionable` --
            # and the note rides the dashboard finding the exit report reads.
            assert not is_gating(braces, severity_floor="medium", introduced_ids=None)
            assert not is_gating(braces, severity_floor="info", introduced_ids=None)
            braces_report = ScanReport(findings=(braces,), metrics={}, tools=(), repo={}, deduped_count=0)
            braces_summary = braces_report.summary()
            assert braces_summary["gating_count"] == 0 and braces_summary["by_severity"]["high"] == 1, "still reported"
            assert braces_summary["measures"]["security"]["worst_open_severity"] == "none", "never graded, so no health-regression block"
            [braces_row] = braces_report.to_dashboard_dict()["findings"]
            assert braces_row["risk_accepted_reason"] == note and not braces_row["gating"] and not braces_row["actionable"]
            assert _summary_from_stored(braces_report.to_dashboard_dict())["gating_count"] == 0, "a stored scan agrees"

            def _braces_variant(groups: list[str] | None, events: list[dict[str, str]]) -> Finding:
                """The braces osv fixture re-parsed with the given dependency groups and fix events."""
                doc = json.loads(braces_osv)
                pkg_entry = doc["results"][0]["packages"][0]
                pkg_entry.pop("dependency_groups")
                if groups is not None:
                    pkg_entry["dependency_groups"] = groups
                pkg_entry["vulnerabilities"][0]["affected"][0]["ranges"][0]["events"] = events
                return parse_osv(json.dumps(doc))[0][0]

            no_fix = [{"introduced": "0"}, {"last_affected": "3.0.3"}]
            # (b) dev-only but a fixed version exists -> gating, and the fix version reaches the feedback.
            fixable = _braces_variant(["dev"], [{"introduced": "0"}, {"fixed": "3.0.4"}])
            assert fixable.package["fixed_version"] == "3.0.4" and risk_accepted_reason(fixable) is None
            assert is_gating(fixable, severity_floor="medium", introduced_ids=None)
            # (c) runtime (no dependency_groups) with no fix -> gating; so is a runtime optional dep, and a
            # dev+optional one (npm devOptional: reachable from a runtime optional dep too).
            for groups in (None, ["optional"], ["dev", "optional"]):
                runtime = _braces_variant(groups, no_fix)
                assert risk_accepted_reason(runtime) is None and is_gating(runtime, severity_floor="medium", introduced_ids=None), groups
            # Merging across lockfiles/tools: one runtime occurrence keeps the merged finding gating, and a
            # trivy FixedVersion is a fix even when OSV published none.
            runtime_copy = replace(_braces_variant(None, no_fix), file="package-lock.json")
            [merged_runtime] = dedupe([braces, runtime_copy])[0]
            assert is_gating(merged_runtime, severity_floor="medium", introduced_ids=None), merged_runtime.package
            trivy_fix = replace(_vuln("trivy", "CVE-2026-93687", "braces", "high"),
                                package={"ecosystem": "npm", "name": "braces", "version": "3.0.3", "fixed_version": "3.0.4"})
            assert is_gating(dedupe([braces, trivy_fix])[0][0], severity_floor="medium", introduced_ids=None)
            # The dev-label list is the operator's: empty puts every vulnerability back on the gate.
            from unittest.mock import patch
            with patch.object(workflow_config, "AIDW_DEV_DEPENDENCY_GROUPS", frozenset()):
                assert is_gating(dedupe(parse_osv(json.dumps(braces_doc))[0])[0][0], severity_floor="medium", introduced_ids=None)

            trivy_vulns, _ = parse_trivy(json.dumps({"Results": [{"Target": "package-lock.json", "Type": "npm",
                "Vulnerabilities": [{"VulnerabilityID": "CVE-2021-1", "PkgName": "left-pad", "InstalledVersion": "1.0.0",
                                     "FixedVersion": "1.0.1", "Severity": "HIGH", "Title": "t", "CweIDs": ["CWE-79"]},
                                    {"VulnerabilityID": "CVE-2021-2", "PkgName": "left-pad", "Severity": "UNKNOWN", "Title": "u"}]}]}))
            assert trivy_vulns[0].severity == "high" and trivy_vulns[0].severity_source == "native"
        return _s01_jscpd_osv_and_dedup()
    _s01_dedup_the_whole_reason_osv_s()
    def _s02_every_parser_tolerates_garba() -> None:
        """Self-check: every parser tolerates garbage, plus checkov, interrogate, dotnet-docs, bandit,
        eslint-security (sonarjs smells as maintainability), syft and SBOM ancestry."""
        nonlocal _, churn, dotnet_metrics, excluded, lock, sbom_doc, sparse, under_metrics
        assert trivy_vulns[0].package["fixed_version"] == "1.0.1" and trivy_vulns[0].cwe == "CWE-79"
        assert trivy_vulns[1].severity == "medium" and trivy_vulns[1].severity_source == "defaulted"

        _, churn = parse_git_churn(
            "C|abc|Ada|2026-01-01T00:00:00Z\n10\t2\tsrc/b.py\n1\t0\tsrc/a.py\n"
            "C|def|Ada|2026-01-02T00:00:00Z\n30\t5\tsrc/b.py\n"
            "C|ghi|Grace|2026-01-03T00:00:00Z\n-\t-\tassets/logo.png\n"
        )
        assert churn["churn"]["commits"] == 3 and churn["churn"]["files_touched"] == 3
        assert churn["churn"]["_per_file"]["src/b.py"]["lines_changed"] == 47
        assert churn["churn"]["ownership"]["bus_factor_files"] == 3
        assert "Ada" not in json.dumps(_public_metrics(churn)), "author names must not reach the artifact"

        # Every parser tolerates garbage rather than taking the scan down with it.
        for parse in (
            parse_scc, parse_lizard, parse_jscpd, parse_gitleaks, parse_trivy, parse_osv, parse_semgrep,
            parse_git_churn, parse_checkov, parse_interrogate, parse_dotnet_docs, parse_syft,
        ):
            assert parse("}{ not json") == ([], {}) or parse("}{ not json")[0] == []

        # --- checkov: list-of-frameworks shape, misconfig category reuses SECURITY_CATEGORIES ---------
        checkov_findings, checkov_metrics = parse_checkov(json.dumps([
            {"check_type": "terraform", "results": {
                "failed_checks": [{"check_id": "CKV_AWS_1", "check_name": "S3 bucket is not public",
                                    "file_path": "/main.tf", "file_line_range": [10, 14], "severity": "HIGH"}],
                "passed_checks": [{"check_id": "CKV_AWS_2"}],
            }},
            {"check_type": "dockerfile", "results": {"failed_checks": [], "passed_checks": []}},
        ]))
        assert checkov_metrics["iac"] == {"failed_checks": 1, "passed_checks": 1}
        assert checkov_findings[0].category == "misconfig" and checkov_findings[0].severity == "high"
        assert checkov_findings[0].line == 10 and checkov_findings[0].end_line == 14
        assert is_gating(checkov_findings[0], severity_floor="medium", introduced_ids=None), (
            "checkov must gate through the existing misconfig category with no new gate code"
        )
        assert parse_checkov(json.dumps({"results": {"failed_checks": [], "passed_checks": []}})) == ([], {"iac": {"failed_checks": 0, "passed_checks": 0}})

        # --- interrogate: documented RESULT line, and the fallback when it's missing -------------------
        under, under_metrics = parse_interrogate("some table\nRESULT: FAILED (minimum: 0.0%, actual: 12.5%)\n")
        assert under_metrics["documentation"]["python_docstring_coverage_percent"] == 12.5
        assert len(under) == 1 and under[0].category == "maintainability"
        over, over_metrics = parse_interrogate("RESULT: PASSED (minimum: 0.0%, actual: 92.3%)\n")
        assert over_metrics["documentation"]["python_docstring_coverage_percent"] == 92.3
        assert over == [], "above threshold must not gate"
        fallback, fallback_metrics = parse_interrogate("| TOTAL | 10 | 2 | 8 | 80.0% |\n")
        assert fallback_metrics["documentation"]["python_docstring_coverage_percent"] == 80.0, (
            "must fall back to the last bare percentage when the RESULT line is absent"
        )

        # --- dotnet-docs: CS1591 count, and "no project" must not read as "fully documented" -----------
        _, dotnet_metrics = parse_dotnet_docs(
            "Foo.cs(10,5): warning CS1591: Missing XML comment for publicly visible type\n"
            "Bar.cs(20,5): warning CS1591: Missing XML comment for publicly visible type\n"
        )
        assert dotnet_metrics["documentation"]["dotnet_undocumented_public_members"] == 2
        assert parse_dotnet_docs("MSBUILD : error MSB1003: Specify a project or solution file.") == ([], {})

        # --- bandit: Python SAST, native severities, CWE carried -----------------------------------
        bandit_findings, bandit_metrics = parse_bandit(json.dumps({
            "results": [
                {"filename": "./apps/api/app.py", "line_number": 12, "test_id": "B602",
                 "test_name": "subprocess_popen_with_shell_equals_true", "issue_severity": "HIGH",
                 "issue_confidence": "HIGH", "issue_text": "subprocess call with shell=True identified.",
                 "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}},
                {"filename": "./apps/api/util.py", "line_number": 3, "test_id": "B404",
                 "test_name": "blacklist", "issue_severity": "LOW", "issue_confidence": "HIGH",
                 "issue_text": "Consider possible security implications.", "issue_cwe": {"id": 78}},
            ],
        }))
        assert bandit_metrics == {} and len(bandit_findings) == 2, (bandit_findings, bandit_metrics)
        assert bandit_findings[0].category == "sast" and bandit_findings[0].severity == "high"
        assert bandit_findings[0].cwe == "CWE-78" and bandit_findings[0].file == "apps/api/app.py"
        def _s02_eslint_and_later_parsers() -> None:
            """Self-check, second half: eslint-security keeps only the security/* and sonarjs/* namespaces, and the remaining parsers tolerate bad input."""
            nonlocal _, excluded, lock, sbom_doc, sparse
            assert bandit_findings[0].severity_source == "native" and bandit_findings[0].tool == "bandit"
            assert parse_bandit("not json") == ([], {}) and parse_bandit("[]") == ([], {})

            # --- eslint-security: only security/* and sonarjs/* namespaces become findings ---------------
            # The report sast_parsers' own self-check parses, through this module's wrapper.
            eslint_findings, eslint_metrics = parse_eslint(json.dumps(sast_parsers._DEMO_ESLINT_REPORT))  # noqa: SLF001
            assert eslint_metrics == {} and len(eslint_findings) == 2, eslint_findings
            assert eslint_findings[0].file == "apps/web/src/lib/query.ts", "absolute sandbox path must become repo-relative"
            assert eslint_findings[0].severity == "medium" and eslint_findings[1].severity == "low"
            assert all(f.category == "sast" and f.severity_source == "derived" for f in eslint_findings)
            assert parse_eslint("not json") == ([], {}) and parse_eslint("{}") == ([], {})
            # sonarjs code smells grade as maintainability; its security rules stay sast; security/* is sast.
            smells, _ = parse_eslint(json.dumps([{
                "filePath": "/workspace/repo/src/a.ts",
                "messages": [
                    {"ruleId": "sonarjs/no-nested-conditional", "severity": 2, "message": "nested", "line": 3},
                    {"ruleId": "sonarjs/cognitive-complexity", "severity": 2, "message": "complex", "line": 9},
                    {"ruleId": "sonarjs/no-os-command-from-path", "severity": 2, "message": "path", "line": 12},
                    {"ruleId": "security/detect-non-literal-regexp", "severity": 2, "message": "re", "line": 15},
                ],
            }]))
            assert [f.category for f in smells] == ["maintainability", "maintainability", "sast", "sast"], smells
            security_by_severity, maintainability_count = _graded_tallies(smells)
            assert maintainability_count == 2 and sum(security_by_severity.values()) == 2, (security_by_severity, maintainability_count)
            assert all(r.startswith("sonarjs/") for r in SONARJS_MAINTAINABILITY_RULES)

            # --- syft: SBOM summarized to a handful of numbers, never expanded into `metrics` --------------
            _, syft_metrics = parse_syft(json.dumps({"components": [
                {"purl": "pkg:npm/lodash@4.17.21"}, {"purl": "pkg:npm/left-pad@1.0.0"}, {"purl": "pkg:pypi/requests@2.0.0"},
            ]}))
            assert syft_metrics["sbom"]["component_count"] == 3
            assert syft_metrics["sbom"]["ecosystems"] == {"npm": 2, "pypi": 1}
            assert parse_syft("}{ not json") == ([], {})
            # No dependency graph must be distinguishable from "everything is direct".
            assert syft_metrics["sbom"]["ancestry"] == "no_dependency_graph", syft_metrics["sbom"]

            # --- SBOM ancestry: "you chose this" vs "your framework chose this", as a fact -----------------
            sbom_doc = {
                "metadata": {"component": {"bom-ref": "root"}},
                "components": [
                    {"bom-ref": "next", "purl": "pkg:npm/next@15.4.9", "licenses": [{"license": {"id": "MIT"}}]},
                    {"bom-ref": "styled-jsx", "purl": "pkg:npm/styled-jsx@5.1.6", "licenses": [{"license": {"name": "Apache-2.0"}}]},
                    {"bom-ref": "deep", "purl": "pkg:npm/deep@1.0.0"},
                ],
                "dependencies": [
                    {"ref": "root", "dependsOn": ["next"]},
                    {"ref": "next", "dependsOn": ["styled-jsx"]},
                    {"ref": "styled-jsx", "dependsOn": ["deep"]},
                ],
            }
            ancestry = sbom_ancestry(sbom_doc)
            # `next` is in the root's own dependsOn -- chosen. The other two arrived through it.
            assert ancestry["direct"] == ["next"], ancestry
            assert ancestry["direct_count"] == 1 and ancestry["transitive_count"] == 2, ancestry
            # Licences come from the components themselves -- both `license.id` and `license.name` forms.
            assert ancestry["licences_by_ref"]["styled-jsx"] == ["Apache-2.0"], ancestry["licences_by_ref"]
            assert ancestry["with_licence"] == 2, ancestry

            # With no identifiable root, "depended on by nothing" is the fallback definition of direct.
            rootless = sbom_ancestry({**sbom_doc, "metadata": {}})
            assert rootless["direct"] == ["next"], rootless

            # An absent graph returns {} -- NOT a report that every component is direct.
            assert sbom_ancestry({"components": sbom_doc["components"]}) == {}
            assert sbom_ancestry({"components": [], "dependencies": []}) == {}

            # A graph too sparse to attribute is also {}. This is the REAL shape syft produced on this
            # pipeline's branch (816 components, 20 dependency entries): without the guard it reported
            # "773 direct, 43 transitive", which describes syft's linking, not the project's choices.
            sparse = {
                "components": [{"bom-ref": f"c{i}"} for i in range(100)],
                "dependencies": [{"ref": "c0", "dependsOn": ["c1"]}, {"ref": "c1", "dependsOn": ["c2"]}],
            }
            assert sbom_ancestry(sparse) == {}, "a graph covering 3% of components must not yield an ancestry split"
            _, sparse_metrics = parse_syft(json.dumps(sparse))
            assert sparse_metrics["sbom"]["ancestry"] == "no_dependency_graph", sparse_metrics["sbom"]

            # --- direct vs transitive, from the lockfile's own root entry ---------------------------------
            # Shape and contents taken from a real generated app's package-lock.json.
            root_lock = json.dumps({"packages": {
                "": {"name": "web",
                     "dependencies": {"next": "16.3.1", "react": "19.2.8"},
                     "devDependencies": {"vitest": "4.1.11"}},
                "node_modules/next": {"version": "16.3.1"},
                "node_modules/@img/sharp-libvips-linux-x64": {"optional": True, "license": "LGPL-3.0-or-later"},
            }})
            direct = direct_dependency_names(root_lock)
            assert direct == {"next", "react", "vitest"}, direct
            assert direct_dependency_names("}{ not json") == set()
            assert direct_dependency_names("{}") == set()

            # A licence on a package the framework dragged in is advisory -- nothing here can change it.
            inherited = Finding(
                finding_key="lic-t", tool="trivy", rule_id="LGPL-3.0-or-later", severity="high",
                raw_severity="HIGH", file="apps/web/package-lock.json", line=None,
                message="licence LGPL-3.0-or-later on package @img/sharp-libvips-linux-x64",
                category="license", package={"name": "@img/sharp-libvips-linux-x64"},
            )
            assert not is_gating(inherited, severity_floor="medium", introduced_ids=None,
                                 direct_dependencies=frozenset(direct))
            # A licence on a package THIS project chose gates: it is a decision someone here can unmake.
            # The old path heuristic could not tell these two apart -- both live in package-lock.json.
            chosen = replace(inherited, finding_key="lic-d", package={"name": "next"})
            assert is_gating(chosen, severity_floor="medium", introduced_ids=None,
                             direct_dependencies=frozenset(direct))
            # With no lockfile facts available, everything in a lock file stays advisory (older behaviour).
            assert not is_gating(chosen, severity_floor="medium", introduced_ids=None, direct_dependencies=None)

            # --- platform-excluded licences: npm records every variant, installs one ------------------
            lock = json.dumps({"packages": {
                "": {"name": "web"},
                "node_modules/next": {"version": "16.3.1"},
                "node_modules/@img/sharp-win32-arm64": {"optional": True, "os": ["win32"], "cpu": ["arm64"], "license": "Apache-2.0"},
                "node_modules/@img/sharp-libvips-darwin-x64": {"optional": True, "os": ["darwin"], "cpu": ["x64"], "license": "LGPL-3.0-or-later"},
                "node_modules/@img/sharp-libvips-linux-x64": {"optional": True, "os": ["linux"], "cpu": ["x64"], "license": "LGPL-3.0-or-later"},
                "node_modules/@img/sharp-wasm32": {"optional": True, "cpu": ["wasm32"], "license": "Apache-2.0"},
            }})
            excluded = uninstallable_lock_packages(lock, "linux", "x64")
            # Cannot install here -> its licence is not a fact about this artifact.
            assert "@img/sharp-win32-arm64" in excluded, excluded
            assert "@img/sharp-libvips-darwin-x64" in excluded, excluded
            assert "@img/sharp-wasm32" in excluded, excluded
            # The variant that DOES install must be kept -- this check must not hide a real obligation.
            assert "@img/sharp-libvips-linux-x64" not in excluded, excluded
        return _s02_eslint_and_later_parsers()
    _s02_every_parser_tolerates_garba()
    def _s03_non_optional_packages_are_ne() -> None:
        """Self-check: optional-package exclusion by platform constraints, the supply-chain diff (upgrades, no
        baseline, purl-less components) and the dashboard report."""
        nonlocal _, dashboard, metrics, report
        # Non-optional packages are never excluded, whatever their name.
        assert "next" not in excluded and "" not in excluded, excluded
        # On a darwin/arm64 target the exclusions invert, which is the point of reading the constraints.
        mac = uninstallable_lock_packages(lock, "darwin", "x64")
        assert "@img/sharp-libvips-darwin-x64" not in mac and "@img/sharp-libvips-linux-x64" in mac, mac
        # Malformed or absent lockfile: no exclusions, never a crash.
        assert uninstallable_lock_packages("}{ not json", "linux", "x64") == set()
        assert uninstallable_lock_packages("{}", "linux", "x64") == set()

        # --- supply-chain diff: works WITHOUT the dependency graph, which is why it is the half of
        # --- "put the SBOM to work" that actually ships on this stack.
        base_sbom = {"components": [
            {"purl": "pkg:npm/next@15.4.6"}, {"purl": "pkg:npm/react@19.0.0"}, {"purl": "pkg:npm/gone@1.0.0"},
        ]}
        curr_sbom = {"components": [
            {"purl": "pkg:npm/next@15.4.9"}, {"purl": "pkg:npm/react@19.0.0"}, {"purl": "pkg:npm/added@2.0.0"},
        ]}
        chain = supply_chain_diff(base_sbom, curr_sbom)
        assert chain["added"] == ["npm/added"], chain
        assert chain["removed"] == ["npm/gone"], chain
        # An upgrade is an upgrade, not a remove+add pair -- that is why identity excludes the version.
        assert chain["version_changed"] == ["npm/next: 15.4.6 -> 15.4.9"], chain
        assert chain["net_change"] == 0, chain
        # No baseline means no diff, never a fabricated one (same rule as delta_summary).
        assert supply_chain_diff(None, curr_sbom) is None
        # A component with NO purl is skipped -- it has no package identity. This is what stops syft's
        # catalogued build output (404 of 803 entries on a real branch, each named by an absolute file
        # path) from being reported as added dependencies.
        assert sbom_component_purls({"components": [{"name": "custom", "version": "1.2"}]}) == {}
        dll_noise = {"components": [
            {"name": "/workspace/repo/apps/api.Tests/bin/Debug/net10.0/Api.dll", "version": "1.0"},
            {"purl": "pkg:npm/next@15.4.9"},
        ]}
        assert sbom_component_purls(dll_noise) == {"npm/next": "15.4.9"}, sbom_component_purls(dll_noise)

        # Just past the threshold, attribution resumes: 6 of 10 components appear in the graph.
        dense = {
            "components": [{"bom-ref": f"d{i}"} for i in range(10)],
            "dependencies": [{"ref": f"d{i}", "dependsOn": [f"d{i + 1}"]} for i in range(5)],
        }
        dense_ancestry = sbom_ancestry(dense)
        assert dense_ancestry, "6/10 coverage is above MIN_GRAPH_COVERAGE and must be attributed"
        assert dense_ancestry["transitive_count"] == 5, dense_ancestry

        _, graphed = parse_syft(json.dumps(sbom_doc))
        assert graphed["sbom"]["direct_count"] == 1, graphed["sbom"]
        assert graphed["sbom"]["transitive_count"] == 2, graphed["sbom"]
        assert "ancestry" not in graphed["sbom"], "a measured graph must not also report no_dependency_graph"
        # The big per-ref maps stay OUT of the hashed metrics fragment.
        assert "licences_by_ref" not in graphed["sbom"] and "direct" not in graphed["sbom"], graphed["sbom"]

        # --- doc metrics from two languages merge into one `documentation` section, no key collision --
        merged_docs = _assemble_metrics([under_metrics, dotnet_metrics])
        assert merged_docs["documentation"]["python_docstring_coverage_percent"] == 12.5
        assert merged_docs["documentation"]["dotnet_undocumented_public_members"] == 2

        # --- hotspot join: needs churn AND complexity ---------------------------------------------
        metrics = _assemble_metrics([lizard_metrics, churn, jscpd_metrics, scc_metrics])
        assert metrics["churn"]["hotspots"][0]["path"] == "src/b.py"
        assert metrics["churn"]["hotspots"][0]["ccn"] == 40
        assert "_per_file" not in metrics["churn"] and "_by_path" not in metrics["complexity"]

        # --- report shape --------------------------------------------------------------------------
        report = ScanReport(
            findings=tuple(sort_findings(list(secrets) + list(merged) + lizard_findings)),
            metrics=metrics, tools=({"name": "trivy", "db_version": "2026-08-01", "status": "ok"},),
            repo={"commit": "aaa", "branch": "main"}, deduped_count=2,
        )
        dashboard = report.to_dashboard_dict()
        assert json.loads(json.dumps(dashboard, default=str))  # must round-trip
        for key in ("schema_version", "generated_at", "content_hash", "repo", "summary", "findings", "metrics", "tools"):
            assert key in dashboard, key
        serialized = json.dumps(dashboard["findings"])
        # `tools` (plural, the corroborating sources) IS in the dashboard now -- the exit report's
        # findings table shows who said what; the singular `tool`/`sources` pair stays gate-only.
        assert '"tool"' not in serialized and '"sources"' not in serialized, "dashboard keeps the gate-only keys off"
        assert all(f["tools"] for f in dashboard["findings"]), "every dashboard finding names its tools"
        assert all("actionable" in f for f in dashboard["findings"]), "fix-everything contract flag"
        def _s03_gate_payload_and_health_v3() -> None:
            """Self-check, second half: the gate payload attributes tools, and the health score v3 weights and legs."""
            # ...but the gate path, which reads Finding.to_dict() straight off ScanReport.findings, must.
            assert '"tool"' in json.dumps([f.to_dict() for f in report.findings]), "gate payload must attribute tools"
            assert dashboard["summary"]["by_severity"]["critical"] == 1
            assert dashboard["summary"]["health_score"] < 100

            # --- health score v3 -----------------------------------------------------------------------
            health_weights = _health_weights()
            assert abs(sum(health_weights.values()) - 1.0) < 1e-9, "nominal weights must sum to 1.0"
            # docs/HEALTH-SCORE.md's weights table documents these defaults -- keep them in lockstep (the assert is
            # skipped when an env override is actually set, since then the weights are deliberately off
            # the documented defaults).
            if not any(os.environ.get(f"HEALTH_WEIGHT_{name.upper()}") for name in HEALTH_DIMENSION_NAMES):
                assert health_weights == {
                    "security": 0.40, "coverage": 0.12, "dependencies": 0.12, "ac_verification": 0.10,
                    "accessibility": 0.07, "complexity": 0.06, "performance": 0.05,
                    "duplication": 0.04, "maintainability": 0.04,
                }, "docs/HEALTH-SCORE.md documents different defaults -- update both together"
            # Fixture's one security tool (trivy) ran ok -> fraction 1.0, security measured and weighted.
            summary_v3 = dashboard["summary"]
            assert summary_v3["health_score_version"] == HEALTH_SCORE_VERSION
            assert summary_v3["health_subscores"]["security"] is not None and summary_v3["health_subscores"]["security"] < 100
            assert summary_v3["health_coverage_fraction"] == 1.0 and summary_v3["health_coverage_multiplier"] == 1.0
            assert summary_v3["health_raw"] is not None and "security" in summary_v3["health_basis"], summary_v3["health_basis"]
            assert summary_v3["active_critical_count"] == 1, "banner metadata: the one application secret"
            assert abs(sum(summary_v3["health_weights_used"].values()) - 1.0) < 1e-3, summary_v3["health_weights_used"]
            # A clean security run scores 100. Density model at/below the 10 kloc reference (size_factor
            # floors at 1 -- never amplified below the reference, only relieved above it):
            clean = health_score(
                security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
                maintainability_count=0, metrics={},
            )
            assert clean["subscores"]["security"] == 100.0 and clean["score"] == 100 and clean["raw"] == 100.0, clean
            three_crit = health_score(
                security_by_severity={**{lvl: 0 for lvl in SEVERITY_ORDER}, "critical": 3},
                security_measured=True, maintainability_count=0, metrics={},
            )
            assert three_crit["subscores"]["security"] == 9.1, three_crit  # 100*exp(-60/25) -- low, never a hard cap
        return _s03_gate_payload_and_health_v3()
    _s03_non_optional_packages_are_ne()
    def _s04_the_research_note_s_own_work() -> None:
        """Self-check: health_score's worked examples -- density-normalised security, the tool-coverage
        multiplier, unmeasured legs, weights and kloc rules, not-applicable tools."""
        nonlocal _, expected, preview, prior_for_merge, quality_only_summary, sparse
        # The research note's own worked example: 7 highs on a 50.9 kloc repo -> ~37, not v2's 0.
        seven_high = health_score(
            security_by_severity={**{lvl: 0 for lvl in SEVERITY_ORDER}, "high": 7},
            security_measured=True, maintainability_count=0, metrics={}, kloc=50.92,
        )
        assert 36.5 <= seven_high["subscores"]["security"] <= 37.5, seven_high["subscores"]
        # Greenfield shapes at 2 kloc: the floor equals the reference, so these match the 10 kloc
        # numbers instead of being density-amplified (the note's 0.5 floor gave 16.7 for one secret).
        for by_sev, expected in ((("medium", 1), 90.5), (("high", 1), 72.6), (("critical", 1), 44.9)):
            shaped = health_score(
                security_by_severity={**{lvl: 0 for lvl in SEVERITY_ORDER}, by_sev[0]: by_sev[1]},
                security_measured=True, maintainability_count=0, metrics={}, kloc=2.0,
            )
            assert shaped["subscores"]["security"] == expected, (by_sev, shaped["subscores"])
        # Coverage multiplier: one failed tool of five is a sqrt haircut on the WHOLE score...
        partial = health_score(
            security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
            maintainability_count=0, metrics={}, coverage_fraction=0.8,
        )
        assert partial["coverage_multiplier"] == round(0.8 ** 0.5, 4) and partial["score"] == 89, partial
        # ...and below half the tools, security is UNMEASURED -- two of five is not a measurement.
        sparse = health_score(
            security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
            maintainability_count=0, metrics={}, coverage_fraction=0.4,
        )
        assert sparse["subscores"]["security"] is None and "security" not in sparse["weights_used"], sparse
        assert "unmeasured" in sparse["basis"]["security"], sparse["basis"]
        # Nothing measured at all -> score None, never a fabricated number.
        nothing = health_score(
            security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=False,
            maintainability_count=0, metrics={},
        )
        # maintainability's count part is always computable, so at least that leg is present -- but a
        # weights table zeroed by env override must not divide by zero either.
        assert nothing["score"] is not None and nothing["subscores"]["security"] is None
        # kloc excludes data/markup languages -- a 20k-line lockfile must not halve the burden.
        assert kloc_from_metrics({"size": {"languages": [
            {"name": "TypeScript", "code": 1500}, {"name": "JSON", "code": 20000},
        ]}}) == 1.5
        assert kloc_from_metrics({}) is None, "no scc in this profile -> unmeasured, not zero"
        # not_applicable is a fact about the repo: out of `degraded`, out of the coverage denominator.
        na_report = ScanReport(findings=(), metrics={}, repo={}, deduped_count=0, tools=(
            {"name": "trivy", "status": "ok"},
            {"name": "gitleaks", "status": "ok"},
            {"name": "semgrep", "status": "failed"},
            {"name": "bandit", "status": "not_applicable", "version": None, "exit_code": None},
            {"name": "lizard", "status": "failed"},
        ))
        na_summary = na_report.summary()
        assert na_summary["degraded"] == ["lizard", "semgrep"], na_summary["degraded"]
        assert na_summary["health_coverage_fraction"] == round(2 / 3, 4), na_summary["health_coverage_fraction"]
        assert na_summary["health_coverage_multiplier"] == round((2 / 3) ** 0.5, 4)
        assert na_summary["health_subscores"]["security"] is not None, "2 of 3 applicable tools is still a measurement"
        # Coverage is the raw measurement, not distance-to-the-95%-gate: 95% must NOT read as 100.
        covered = health_score(
            security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
            maintainability_count=0, metrics={"coverage": {"line_rate": 95.0, "branch_rate": 95.0}},
        )
        def _s04_ac_leg_and_later() -> None:
            """Self-check, second half: the AC-verification leg (a flaky AC counts half) and the health-score legs after it."""
            nonlocal _, expected, preview, prior_for_merge, quality_only_summary
            assert covered["subscores"]["coverage"] == 95.0, covered["subscores"]
            # AC leg: flaky counts half.
            ac = health_score(
                security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
                maintainability_count=0, metrics={},
                ac_verification={"total": 4}, ac_execution={"status": "ok", "solidly_verified": 2, "flaky": ["AC-1.1"]},
            )
            assert ac["subscores"]["ac_verification"] == 62.5, ac["subscores"]
            # Every curve constant docs/HEALTH-SCORE.md's derivation column documents, pinned (the weights assert
            # below covers only the weights -- without these, a constant could drift from the doc while
            # every self-check stayed green).
            _zero = {lvl: 0 for lvl in SEVERITY_ORDER}

            def _leg(**kwargs: Any) -> dict[str, Any]:
                """The subscores health_score gives with a clean measured security leg and the given other inputs."""
                return health_score(
                    security_by_severity=_zero, security_measured=True, maintainability_count=0, **kwargs
                )["subscores"]

            assert health_score(
                security_by_severity={**_zero, "high": 1, "medium": 1, "low": 1},
                security_measured=True, maintainability_count=0, metrics={},
            )["subscores"]["security"] == 64.4  # 100*exp(-(8+2.5+0.5)/25) at/below the 10 kloc reference
            assert _leg(metrics={"coverage": {"line_rate": 100.0, "branch_rate": 0.0}})["coverage"] == 75.0  # 0.75/0.25 blend
            assert _leg(metrics={"outdated": {"total": 4}})["dependencies"] == 80.0  # 100 - 5*4
            assert _leg(metrics={"complexity": {"mean_ccn": 7.0, "max_ccn": 25.0}})["complexity"] == 80.0  # 0.7*80 + 0.3*80
            assert _leg(metrics={"duplication": {"percent": 3.0}})["duplication"] == 91.0  # 100 - 3*pct
            assert health_score(
                security_by_severity=_zero, security_measured=True, maintainability_count=4, metrics={},
            )["subscores"]["maintainability"] == 88.0  # 100 - 3*count

            # --- outdated leg: parser + hash exclusion -------------------------------------------------
            _, outdated_metrics = parse_outdated(
                "# aidw outdated probe\n"
                "### npm .\n{\"react\": {\"current\": \"18.0.0\", \"latest\": \"19.0.0\"}}\n"
                "### dotnet\nProject `Api` has the following updates to its packages\n"
                "   Top-level Package      Requested   Resolved   Latest\n"
                "   > Microsoft.NET.Test.Sdk  17.0.0  17.0.0  17.9.0\n"
                "Project `Api.Tests` has the following updates to its packages\n"
                "   Top-level Package      Requested   Resolved   Latest\n"
                "   > Microsoft.NET.Test.Sdk  17.0.0  17.0.0  17.9.0\n"
                "### pypi .venv\n[{\"name\": \"flask\"}]\n"
            )
            # The dotnet row appears in TWO projects but is ONE stale package -- deduped by name.
            assert outdated_metrics["outdated"]["total"] == 3, outdated_metrics
            assert outdated_metrics["outdated"] == {"npm": 1, "nuget": 1, "pypi": 1, "total": 3, "checked": ["npm", "dotnet", "pypi"]}
            assert parse_outdated("garbage with no markers") == ([], {}), "no sections must read unmeasured, not zero"
            # A bare marker whose probe produced nothing = FAILED probe = unmeasured, never a perfect 0.
            assert parse_outdated("### npm .\n") == ([], {}), "a failed probe must not score dependency health 100"
            assert parse_outdated("### dotnet\nMSB1003: Specify a project file.\n") == ([], {})
            # npm's own failure report rides stdout as {"error": {...}} -- a failed probe, not 1 package.
            assert parse_outdated('### npm .\n{"error": {"code": "ENOTFOUND"}}\n') == ([], {})
            # An empty-but-valid answer IS measured: everything current -> 0 outdated, subscore 100.
            ok_empty = parse_outdated("### npm .\n{}\n")[1]
            assert ok_empty["outdated"]["total"] == 0 and ok_empty["outdated"]["checked"] == ["npm"], ok_empty
            with_outdated = ScanReport(
                findings=report.findings, metrics={**metrics, "outdated": outdated_metrics["outdated"]},
                tools=report.tools, repo=report.repo, deduped_count=report.deduped_count,
            )
            assert with_outdated.to_dashboard_dict()["content_hash"] == dashboard["content_hash"], (
                "a registry publish (outdated delta) must never change the content hash"
            )

            # --- _summary_from_stored must keep the stored score, not restamp today's formula ----------
            stored_v1 = {"summary": {"health_score": 61}, "findings": [], "metrics": {}}
            restored = _summary_from_stored(stored_v1)
            assert restored["health_score"] == 61 and "health_score_version" not in restored, restored
            assert "measures" in restored

            # --- measures: security must not see quality's findings ------------------------------------
            measures = dashboard["summary"]["measures"]
            assert measures["security"]["worst_open_severity"] == "critical", measures
            # The two lizard findings are "high"/"medium" but category=maintainability (quality, not
            # security) -- counting them here is the live bug this block fixes.
            assert measures["security"]["by_severity"]["high"] == 1, "quality's high must not count as security"
            assert measures["security"]["by_severity"]["critical"] == 1
            assert measures["duplication_percent"] == metrics["duplication"]["percent"]
            assert measures["mean_ccn"] == metrics["complexity"]["mean_ccn"]
            assert measures["coverage_line_rate"] is None, "no coverage measured in this fixture"

            # Zero-state: quality-only findings must report "none", not a fabricated severity.
            quality_only = ScanReport(findings=tuple(lizard_findings), metrics=metrics, tools=(), repo={}, deduped_count=0)
            qs_measures = quality_only.summary()["measures"]
            assert qs_measures["security"]["worst_open_severity"] == "none"
            assert qs_measures["security"]["by_severity"] == {level: 0 for level in SEVERITY_ORDER}

            # --- measures: license findings must not grade as security severity (run f0fef8ba's D-grade
            # Security chip was driven entirely by two "high" license findings, zero real vulnerabilities) --
            license_finding = Finding(
                finding_key=stable_id("license", "LGPL-3.0-or-later", "package-lock.json"),
                tool="trivy", rule_id="LGPL-3.0-or-later", severity="high", raw_severity="HIGH",
                file="package-lock.json", line=None, message="restricted licence LGPL-3.0-or-later",
                category="license", title="Licence: LGPL-3.0-or-later",
            )
            misconfig_finding = Finding(
                finding_key=stable_id("misconfig", "CKV_DOCKER_2", "Dockerfile"),
                tool="checkov", rule_id="CKV_DOCKER_2", severity="high", raw_severity="HIGH",
                file="Dockerfile", line=1, message="Ensure HEALTHCHECK instructions are added",
                category="misconfig", title="Missing HEALTHCHECK",
            )
            license_report = ScanReport(
                findings=(license_finding, misconfig_finding), metrics={}, tools=(), repo={}, deduped_count=0,
            )
            license_summary = license_report.summary()
            assert license_summary["measures"]["security"]["worst_open_severity"] == "high", (
                "misconfig must still grade as security severity"
            )
            assert license_summary["measures"]["security"]["by_severity"]["high"] == 1, (
                "exactly one high must count toward grading -- the license finding must not"
            )
            assert license_summary["by_category"] == {"license": 1, "misconfig": 1}, (
                "license findings stay visible in by_category even though they're excluded from grading"
            )

            # --- measures: nothing in the platform namespace is report-only (Phase 2 U2): a no_auth_bypass
            # finding grades and gates at any severity, as the platform-artifact rules (`aidw-*`) do ---
            bypass_rule_id = "opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet"
            bypass_finding = Finding(
                finding_key=stable_id("sast", bypass_rule_id, "apps/api/Program.cs"),
                tool="semgrep", rule_id=bypass_rule_id, severity="low", raw_severity="LOW",
                file="apps/api/Program.cs", line=12, message="token validation switched off",
                category="sast", title="Token validation disabled",
            )
            seam_rule_id = "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam"
            seam_finding = replace(
                bypass_finding, finding_key=stable_id("sast", seam_rule_id, "apps/api/Program.cs"),
                rule_id=seam_rule_id, severity="high", raw_severity="HIGH", title="Test sign-in seam",
            )
            platform_report = ScanReport(
                findings=(bypass_finding, seam_finding, misconfig_finding), metrics={}, tools=(), repo={}, deduped_count=0,
            )
            platform_summary = platform_report.summary()
            assert platform_summary["measures"]["security"]["by_severity"] == {
                **{lvl: 0 for lvl in SEVERITY_ORDER}, "high": 2, "low": 1,
            }, "the bypass finding, the seam and the misconfig all grade"
            assert platform_summary["by_category"] == {"sast": 2, "misconfig": 1}
            assert platform_summary["gating_count"] == 3, "the low bypass finding gates below the floor (U2)"

            # --- merge_measures: a partial-profile scan must not blank the OTHER loop's measures --------
            prior_for_merge = {
                "measures": {
                    "security": {"worst_open_severity": "high", "by_severity": {**{lvl: 0 for lvl in SEVERITY_ORDER}, "high": 1}},
                    "duplication_percent": 4.2,
                    "mean_ccn": 6.5,
                    "coverage_line_rate": 71.0,
                }
            }
            quality_only_summary = {
                "measures": {
                    "security": {"worst_open_severity": "none", "by_severity": {lvl: 0 for lvl in SEVERITY_ORDER}},
                    "duplication_percent": 1.0,
                    "mean_ccn": 3.0,
                    "coverage_line_rate": None,
                }
            }
            merged_quality = merge_measures(prior_for_merge, quality_only_summary, "quality")
            assert merged_quality["measures"]["security"] == prior_for_merge["measures"]["security"], "quality-remediation's scan must not blank security's measures"
            assert merged_quality["measures"]["duplication_percent"] == 1.0, "quality-remediation's own duplication must win"
            assert merged_quality["measures"]["mean_ccn"] == 3.0, "quality-remediation's own ccn must win"

            security_only_summary = {
                "measures": {
                    "security": {"worst_open_severity": "critical", "by_severity": {**{lvl: 0 for lvl in SEVERITY_ORDER}, "critical": 1}},
                    "duplication_percent": None,
                    "mean_ccn": None,
                    "coverage_line_rate": None,
                }
            }
            merged_security = merge_measures(prior_for_merge, security_only_summary, "security")
            assert merged_security["measures"]["security"] == security_only_summary["measures"]["security"], "security-remediation's own findings must win"
            assert merged_security["measures"]["duplication_percent"] == 4.2, "security-remediation's scan must not blank duplication"
            assert merged_security["measures"]["mean_ccn"] == 6.5, "security-remediation's scan must not blank ccn"
            assert merged_security["measures"]["coverage_line_rate"] == 71.0, "security-remediation's scan must not blank coverage"

            # No prior summary yet (first scan ever this run) -> nothing to merge, new summary passes through.
            assert merge_measures(None, quality_only_summary, "quality") == quality_only_summary
            # "full" (baseline/metrics-report) measures everything itself -- merge_measures is a no-op.
            assert merge_measures(prior_for_merge, quality_only_summary, "full") == quality_only_summary
            # with_code_health stamps the Metrics Bar's mid-run Code Health preview (spec §10): one server-built
            # row scored by the Metrics Report's own function, labelled a preview -- never a second formula.
            from . import report_scores  # local: report_scores imports this module

            sample = ScanReport(
                findings=(_vuln("trivy", "CVE-2024-0", "x", "high"),),
                metrics={"complexity": {"mean_ccn": 3.0, "max_ccn": 5}, "duplication": {"percent": 0.0}},
                tools=({"name": "trivy", "status": "ok"}, {"name": "lizard", "status": "ok"}, {"name": "jscpd", "status": "ok"}),
                repo={}, deduped_count=0,
            )
            stamped = with_code_health({"gating_count": 0}, sample)
            preview = stamped["code_health_preview"]
            expected = report_scores.code_health_category(code_health_measure(sample), sample.metrics, [], 0, tools=list(sample.tools))
            assert stamped["gating_count"] == 0 and "code_health_score" not in stamped, stamped
        return _s04_ac_leg_and_later()
    _s04_the_research_note_s_own_work()
    def _s05_a_partial_profile_scan_keeps() -> None:
        """Self-check: carried previews on a partial-profile scan, severity normalisation, hash stability, and
        the AC verification and execution halves on opposite sides of the hash."""
        nonlocal Path, _, _flag, _ignored, sys
        assert expected["score"] is not None and preview == {
            "key": "code_health", "label": "Code Health (preview)", "score": expected["score"],
            "status": expected["status"], "basis": preview["basis"],
        } and "preview" in preview["basis"].lower(), preview
        # A partial-profile scan keeps the prior preview, like the other carried scores.
        assert merge_measures({**prior_for_merge, "code_health_preview": preview}, quality_only_summary, "quality")["code_health_preview"] == preview

        # Trivy's NONE/NEGLIGIBLE severities normalize to "info" -- on a security category (here,
        # vulnerability) that must surface as "info", never clamped up to "low" or hidden as "none".
        info_only = ScanReport(findings=(_vuln("trivy", "CVE-2024-0", "x", "info"),), metrics={}, tools=(), repo={}, deduped_count=0)
        info_measures = info_only.summary()["measures"]
        assert info_measures["security"]["worst_open_severity"] == "info", info_measures
        assert info_measures["security"]["by_severity"]["info"] == 1

        # Sorting is a total order, so the hash is stable regardless of input order.
        shuffled = ScanReport(
            findings=tuple(sort_findings(list(reversed(report.findings)))),
            metrics=metrics, tools=report.tools, repo=report.repo, deduped_count=2,
        )
        assert shuffled.to_dashboard_dict()["content_hash"] == dashboard["content_hash"]

        # A coverage-acquisition failure must not break "unchanged repo hashes identically": the
        # contract is that test_coverage_gate.measure_coverage only ever returns a stable reason CODE
        # (never raw, volatile subprocess stdout/stderr) into metrics.coverage.reason -- two identical
        # repos that fail coverage acquisition the same way must hash the same.
        failed_coverage_metrics = {**metrics, "coverage": {"line_rate": None, "branch_rate": None, "reason": "runner_error"}}
        run_a = ScanReport(findings=report.findings, metrics=failed_coverage_metrics, tools=report.tools, repo=report.repo, deduped_count=2)
        run_b = ScanReport(findings=report.findings, metrics=dict(failed_coverage_metrics), tools=report.tools, repo=report.repo, deduped_count=2)
        assert run_a.to_dashboard_dict()["content_hash"] == run_b.to_dashboard_dict()["content_hash"], (
            "identical repo + identical stable failure reason must hash identically"
        )

        # --- the Eval layer's two halves sit on opposite sides of the hash ---------------------------
        # This is the whole reason ac_verification and ac_execution are separate fields. A flaky test
        # makes execution differ between two runs over an IDENTICAL worktree; if that moved the hash,
        # the module's documented "unchanged worktree hashes identically" contract would be false the
        # first time a test flaked.
        base_kwargs = dict(findings=report.findings, metrics=metrics, tools=report.tools, repo=report.repo, deduped_count=2)
        verification = {"total": 4, "linked": 3, "unverified": ["US-0003.2"], "levels": {"unit": 2, "integration": 1, "e2e": 1}}
        exec_run_1 = {"status": "evaluated", "passing": 3, "failing": 0, "flaky": []}
        exec_run_2 = {"status": "evaluated", "passing": 2, "failing": 1, "flaky": ["US-0002.1"]}
        eval_a = ScanReport(**base_kwargs, ac_verification=verification, ac_execution=exec_run_1)
        eval_b = ScanReport(**base_kwargs, ac_verification=verification, ac_execution=exec_run_2)
        dash_a, dash_b = eval_a.to_dashboard_dict(), eval_b.to_dashboard_dict()
        assert dash_a["content_hash"] == dash_b["content_hash"], (
            "ac_execution must be EXCLUDED from content_hash -- a flaky suite would otherwise make an "
            "unchanged worktree hash differently on every run"
        )
        assert dash_a["ac_execution"] != dash_b["ac_execution"], "both reports must still carry their own execution result"

        # ...while the static half IS hashed: a repo that gained a test is a changed repo.
        more_verified = {**verification, "linked": 4, "unverified": []}
        eval_c = ScanReport(**base_kwargs, ac_verification=more_verified, ac_execution=exec_run_1)
        assert eval_c.to_dashboard_dict()["content_hash"] != dash_a["content_hash"], (
            "ac_verification must be INSIDE content_hash -- linking a new test changes the repo's content"
        )

        # Absent eval (the default) must not change the hash of a report that never had it, or every
        # existing baseline on disk would appear to have moved.
        assert ScanReport(**base_kwargs).to_dashboard_dict()["content_hash"] == dashboard["content_hash"]
        assert "ac_execution" not in ScanReport(**base_kwargs).to_dashboard_dict()

        # --- gating ---------------------------------------------------------------------------------
        low_vuln = _vuln("trivy", "CVE-2024-5", "x", "low")
        assert not is_gating(low_vuln, severity_floor="medium", introduced_ids=None)
        assert is_gating(_vuln("trivy", "CVE-2024-6", "x", "high"), severity_floor="medium", introduced_ids=None)
        quality = lizard_findings[0]
        assert is_gating(quality, severity_floor="medium", introduced_ids=None), "greenfield: everything gates"
        assert not is_gating(quality, severity_floor="medium", introduced_ids=frozenset()), "pre-existing debt must not gate"
        assert is_gating(quality, severity_floor="medium", introduced_ids=frozenset({quality.finding_key}))

        # known_gap_ids (Ruling 8): a finding remediation already explained in `known_gaps` never
        # gates -- security or quality, same as remediation's own gate draws no category line there --
        # but an untouched, uncovered finding still does. A fix that silently disabled gating
        # altogether would be as bad as the bug it replaces, so both halves are asserted.
        high_vuln = _vuln("trivy", "CVE-2024-6", "x", "high")
        assert is_gating(high_vuln, severity_floor="medium", introduced_ids=None), "sanity: gates before known_gap_ids"
        assert not is_gating(
            high_vuln, severity_floor="medium", introduced_ids=None, known_gap_ids=frozenset({high_vuln.finding_key})
        ), "a security finding named in known_gaps must not gate"
        assert is_gating(
            high_vuln, severity_floor="medium", introduced_ids=None, known_gap_ids=frozenset({"unrelated-finding-id"})
        ), "a finding NOT covered by known_gaps must still gate"
        assert not is_gating(
            quality, severity_floor="medium", introduced_ids=frozenset({quality.finding_key}),
            known_gap_ids=frozenset({quality.finding_key}),
        ), "known_gap_ids excludes quality findings too"

        # Wired through ScanReport.summary()'s own gating_count, not just the pure is_gating() call.
        gap_report = ScanReport(findings=(high_vuln, quality), metrics={}, tools=(), repo={}, deduped_count=0)
        all_gating = gap_report.summary(introduced_ids=frozenset({quality.finding_key}))
        assert all_gating["gating_count"] == 2
        one_excused = gap_report.summary(
            introduced_ids=frozenset({quality.finding_key}), known_gap_ids=frozenset({high_vuln.finding_key})
        )
        assert one_excused["gating_count"] == 1, "summary() must drop a known_gap_ids finding from gating_count"

        # Phase 0b: a platform-artifact finding gates even when known_gaps names it and even above the
        # floor.
        seam = replace(high_vuln, finding_key="seam-1", category="sast", tool="semgrep", file="apps/api/Program.cs",
                       rule_id="opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam")
        assert is_gating(seam, severity_floor="critical", introduced_ids=frozenset(),
                         known_gap_ids=frozenset({seam.finding_key})), "a platform backdoor can't be explained away"
        # Task 0c (R119): a platform-artifact finding gates wherever it is -- no folder rule hides it. The
        # tamper controls: a seam in a tests/ dir inside an app project (application code, but the scanners'
        # ignore files skip tests/), in a nested build/ dir the commit's .gitignore ignores, and in a code
        # file under .ai-dev-workflow/ -- on the live tree (None: the any-depth rule) and on a clean
        # extraction (the root rule). Any other rule at those paths keeps the folder rule.
        assert is_gating(replace(seam, file="src/Api/tests/DevAuth.cs"), severity_floor="critical",
                         introduced_ids=frozenset(), ignored_prefixes=frozenset())
        for _where, _ignored in (
            ("src/Api/build/Bypass.cs", None), ("src/Api/build/Bypass.cs", frozenset({"src/Api/build"})),
            (".ai-dev-workflow/lib/Seam.cs", None), (".ai-dev-workflow/lib/Seam.cs", frozenset()),
        ):
            _planted = replace(seam, file=_where)
            assert is_gating(_planted, severity_floor="critical", introduced_ids=frozenset(), ignored_prefixes=_ignored), (_where, _ignored)
            assert code_health_findings([_planted], ignored_prefixes=_ignored) == [_planted], (_where, _ignored)
            assert not is_gating(replace(_planted, rule_id="js.eval"), severity_floor="medium", introduced_ids=None,
                                 ignored_prefixes=_ignored), (_where, "any other rule keeps the folder rule")

        # Phase 2 (U2): a no_auth_bypass finding gates whatever the floor or known_gaps say; only a test
        # file (U6) and, in remediation's delta, an inherited one (introduced_ids without its key) don't.
        _bypass = replace(seam, finding_key="bypass-1", severity="low",
                          rule_id="opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet")
        assert is_gating(_bypass, severity_floor="critical", introduced_ids=None, known_gap_ids=frozenset({"bypass-1"}),
                         ignored_prefixes=frozenset())
        assert is_gating(_bypass, severity_floor="critical", introduced_ids=frozenset({"bypass-1"}))
        assert not is_gating(_bypass, severity_floor="critical", introduced_ids=frozenset()), "inherited"
        for _where in (  # test files: advisory even at floor `info` (A8, A54)
            "apps/Api.Tests/Helpers/Jwt.cs", "apps/web/src/__tests__/auth.test.ts", "apps/web/src/auth.spec.ts",
            "apps/web/e2e/global.setup.ts", "tests/auth.setup.ts", "src/app/test_auth.py", "apps/api/token_test.py",
            "apps/api/conftest.py", "api/routes/test_results.py",  # the residual U6 keeps (Known limitation)
            "src/Api.IntegrationTests/TestAuthHandler.cs", "tests/Application.FunctionalTests/Factory.cs",
            "src/Api.UnitTests/T.cs", "src/Api.Test/T.cs",
        ):
            assert is_bypass_test_path(_where), _where
            assert not is_gating(replace(_bypass, file=_where), severity_floor="info", introduced_ids=None), _where
        for _where in (  # everything else gates, routable or compiled look-alikes included (U6)
            "apps/api/Program.cs", "apps/web/src/auth.ts", "src/Latest.cs", "apps/api/testing/auth.py",
            "apps/web/src/__tests__/helper.ts", "src/Api/build/Auth.cs", "vendor/lib/verify.ts",
            ".ai-dev-workflow/lib/Auth.cs", "app/api/e2e/login/route.ts", "app/api/e2e/[...nextauth]/route.ts",
            "app/tests/[id]/page.tsx", "src/auth.setup.ts", "Features/ABTest.cs", "apps/Api/AuthTests.cs",
            "src/Api/Services/LoadTest.cs", "apps/api/tests/helpers.py", "apps/Api/IntegrationTests.cs",
            "src/IntegrationTests/x.cs", "tests/IntegrationTests/TestAuthHandler.cs",  # undotted: Known limitation
            "src/Contest/Auth.cs",
        ):
            assert not is_bypass_test_path(_where), _where
            for _ignored in (None, frozenset({"src/Api/build"})):
                assert is_gating(replace(_bypass, file=_where), severity_floor="critical", introduced_ids=None,
                                 ignored_prefixes=_ignored), (_where, _ignored)
        assert not is_bypass_test_path(None) and not is_bypass_test_path("")
        assert is_gating(replace(seam, file="apps/Api.Tests/AuthTests.cs"), severity_floor="critical",
                         introduced_ids=frozenset()), "the test-file exemption is the bypass rule's alone"
        assert code_health_findings([
            _bypass, replace(_bypass, file="apps/Api.Tests/AuthTests.cs"), replace(_bypass, file="apps/Api/AuthTests.cs"),
            replace(_bypass, file="build/Auth.cs"),
        ], ignored_prefixes=frozenset()) == [
            _bypass, replace(_bypass, file="apps/Api/AuthTests.cs"), replace(_bypass, file="build/Auth.cs"),
        ]
        # Scan policy (repo_scan_policy): a declared scope takes matching findings out of the Code Health
        # set and is disclosed with its count; a secret or a critical never goes, whatever the scope says.
        _pol = ({"tool": "bandit", "rule_id": "B6*", "paths": ["agent"], "reason": "the agent execs tools"},)
        _pb = Finding(finding_key="p1", tool="bandit", rule_id="B603", severity="medium", raw_severity="", file="agent/x.py",
                      line=1, message="m", category="sast", sources=("bandit",))
        _elsewhere = replace(_pb, finding_key="p2", file="src/x.py")
        _psecret, _pcrit = replace(_pb, finding_key="p3", category="secret"), replace(_pb, finding_key="p4", severity="critical")
        _pall = [_pb, _elsewhere, _psecret, _pcrit]
        assert code_health_findings(_pall, ignored_prefixes=frozenset(), scan_policy=_pol) == [_elsewhere, _psecret, _pcrit]
        assert scan_policy_rows(_pall, ignored_prefixes=frozenset(), scan_policy=_pol) == [{**_pol[0], "count": 1}]
        assert code_health_findings(_pall, ignored_prefixes=frozenset()) == _pall, "no policy: every finding counts"
        assert code_health_findings([_pb], ignored_prefixes=frozenset(), scan_policy=({**_pol[0], "paths": []},)) == [], "no paths = anywhere"
        assert code_health_findings([_pb], ignored_prefixes=frozenset(), scan_policy=({**_pol[0], "rule_id": "B604"},)) == [_pb]
        assert code_health_findings([_pb], ignored_prefixes=frozenset(), scan_policy=({**_pol[0], "tool": "semgrep"},)) == [_pb], "tool must match"
        assert code_health_findings([_pb], ignored_prefixes=frozenset(), scan_policy=({**_pol[0], "paths": ["agent/x"]},)) == [_pb], "prefix is a path, not a string prefix"
        _pscoped = ScanReport(findings=(_pb, _elsewhere), metrics={}, tools=(), repo={}, deduped_count=0,
                              ignored_prefixes=frozenset(), scan_policy=_pol)
        assert _pscoped.summary()["scan_policy"] == [{**_pol[0], "count": 1}], _pscoped.summary()["scan_policy"]
        assert ScanReport(findings=(_pb,), metrics={}, tools=(), repo={}, deduped_count=0).summary()["scan_policy"] == []
        # inherited_bypass_keys (A12): a key the brownfield snapshot had at least as often; else none.
        _snap = {"greenfield": False, "bypass_counts": {"K": 1}}
        assert inherited_bypass_keys(_snap, ["K"]) == frozenset({"K"})
        assert inherited_bypass_keys(_snap, ["K", "K"]) == frozenset(), "seen more often now"
        assert inherited_bypass_keys(_snap, ["J"]) == frozenset()
        assert inherited_bypass_keys({**_snap, "greenfield": True}, ["K"]) == frozenset()
        assert inherited_bypass_keys({"greenfield": False, "finding_keys": ["K"]}, ["K"]) == frozenset()
        assert inherited_bypass_keys(None, ["K"]) == frozenset()

        # The platform pass (R119/R120): its parser fails the tool unless every gating platform rule loaded
        # -- semgrep lists each rule it ran in tool.driver.rules, and a rules dir without the pack (image
        # drift) still writes a clean, rule-less SARIF. The platform's own data and prose under
        # .ai-dev-workflow/ is never a finding; code there is.
        def _platform_sarif(rule_ids: Sequence[str], uris: Sequence[str]) -> str:
            """A semgrep SARIF document with the given rule ids declared and one platform-seam result per uri."""
            return json.dumps({"runs": [{"tool": {"driver": {"name": "semgrep", "rules": [{"id": r} for r in rule_ids]}}, "results": [
                {"ruleId": "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam", "level": "error", "message": {"text": "seam"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": u}, "region": {"startLine": 1}}}]}
                for u in uris]}]})

        _pack = [f"opt.aidw.semgrep-rules.aidw-platform.{r}" for r in (*PLATFORM_ARTIFACT_RULE_IDS, *BYPASS_RULE_IDS)]
        assert len(_pack) == 10
        _kept, _ = parse_semgrep_platform(_platform_sarif(_pack, [
            "src/Api/tests/DevAuth.cs", "src/Api/build/Bypass.cs", ".ai-dev-workflow/lib/Seam.cs",
            ".ai-dev-workflow/manifest.json", ".ai-dev-workflow/04-plan.md", "docs/notes.md",
        ]))
        assert [f.file for f in _kept] == [
            "src/Api/tests/DevAuth.cs", "src/Api/build/Bypass.cs", ".ai-dev-workflow/lib/Seam.cs", "docs/notes.md",
        ], [f.file for f in _kept]
        def _s05_platform_pack_complete() -> None:
            """Self-check, second half: a platform semgrep pass missing any of its rules fails the tool, and the checks after it."""
            nonlocal Path, _flag, sys
            for _rules in ([], _pack[1:], _pack[:-1], _pack[:len(PLATFORM_ARTIFACT_RULE_IDS)],
                           [r.replace(".aidw-platform.", ".other.") for r in _pack]):
                try:
                    parse_semgrep_platform(_platform_sarif(_rules, []))
                    raise AssertionError(f"a pass without the platform rules must fail the tool: {_rules}")
                except ValueError:
                    pass
            # PLATFORM_ARTIFACT_RULE_IDS and BYPASS_RULE_INCLUDES are the two pack files' own rule lists (the
            # image bakes both files): ids in file order, and each bypass rule's paths.include (A14).
            from pathlib import Path

            _pack_dir = Path(__file__).resolve().parents[1] / "sandbox-image/semgrep/aidw-platform"
            _pack_yaml = (_pack_dir / "auth-backdoor.yaml").read_text(encoding="utf-8")
            assert tuple(re.findall(r"^\s*- id: (\S+)\s*$", _pack_yaml, re.M)) == PLATFORM_ARTIFACT_RULE_IDS
            _bypass_yaml = (_pack_dir / "auth-bypass.yaml").read_text(encoding="utf-8")
            assert tuple(re.findall(r"^\s*- id: (\S+)\s*$", _bypass_yaml, re.M)) == BYPASS_RULE_IDS
            _includes = re.findall(r"^\s*- id: (\S+)\s*$.*?^\s*include: (\[[^\n]*\])$", _bypass_yaml, re.M | re.S)
            assert {i: tuple(json.loads(inc)) for i, inc in _includes} == BYPASS_RULE_INCLUDES and len(_includes) == 7
            assert BYPASS_RULES_FILE == f"{PLATFORM_RULES_DIR}/auth-bypass.yaml"
            # The aidw-platform-name rule must not flag the bypass pack itself: no id, no message names the platform.
            _name_re = re.compile(re.search(r"pattern-regex: (\(\?i\)\\baidw\S+)", _pack_yaml).group(1))
            _messages = re.findall(r"^    message: >-\n((?:      .*\n)+)", _bypass_yaml, re.M)
            assert _name_re.search("AIDW_TEST_AUTH"), "the control: the extracted pattern is the rule's"
            assert len(_messages) == 7 and not any(_name_re.search(t) for t in (*BYPASS_RULE_IDS, *_messages))
            # Its command: no ignore file, no size or time limit, the pack alone; on the live tree it skips only
            # the scanners' own output dir, and in root mode it scans the unfiltered copy beside the extraction.
            _platform_cmd = TOOLS_BY_NAME["semgrep-platform"].command
            for _flag in ("--x-ignore-semgrepignore-files", "--max-target-bytes 0", "--timeout 0", "--disable-nosem",
                          "--config /opt/aidw/semgrep-rules/aidw-platform ", "--exclude /agent-work "):
                assert _flag in _platform_cmd, _flag
            _root_platform = {s.name: s for s in _root_mode_specs(select_tools("code_health", None, True), root="/tmp/x/abc")}["semgrep-platform"]
            assert _root_platform.command.startswith(f"cd {unfiltered_root('/tmp/x/abc')} && {_BIN['semgrep']} scan "), _root_platform.command
            assert "--exclude" not in _root_platform.command and "--output /tmp/x/abc/agent-work/semgrep-platform.sarif ." in _root_platform.command
            # Fix round 1: the extraction's parent dir is sandbox-writable, so a `.git` planted there would
            # make semgrep git-aware -- the commit's own .gitignore files and that repo's info/exclude (`*`)
            # would hide files again while the SARIF still lists every rule. Root mode never consults git.
            assert " --no-git-ignore --project-root . " in _root_platform.command, _root_platform.command
            # R148: the pack's path is fixed. AIDW_SEMGREP_RULES_DIR (SEMGREP_RULES_DIR) moves the general pass
            # only -- an operator value pointing at a sandbox-writable dir must not let the agent plant a pack
            # with the three ids and a pattern that never matches (the id attestation checks ids, not patterns).
            import sys

            assert PLATFORM_RULES_DIR == "/opt/aidw/semgrep-rules/aidw-platform", PLATFORM_RULES_DIR
        return _s05_platform_pack_complete()
    _s05_a_partial_profile_scan_keeps()
    def _s06_delta() -> None:
        """Self-check: the delta engine (escalations, regressions), delta_summary, measures recomputed from old
        baselines, profiles and the license bar."""
        nonlocal _cmd
        with patch.object(sys.modules[__name__], "SEMGREP_RULES_DIR", "/tmp/rules"):
            assert "--config /tmp/rules " in _build_semgrep_command(), "the control: the patch took"
            for _cmd in (_build_semgrep_platform_command(), _build_semgrep_platform_command("/tmp/x/abc")):
                assert "--config /opt/aidw/semgrep-rules/aidw-platform " in _cmd and "/tmp/rules" not in _cmd, _cmd

        # --- delta ------------------------------------------------------------------------------------
        baseline = {
            "schema_version": 1, "repo": {"commit": "aaa"},
            "summary": {"health_score": 61},
            "findings": [
                {"id": "keep", "severity": "high", "category": "vulnerability", "title": "kept"},
                {"id": "gone", "severity": "critical", "category": "secret", "title": "fixed"},
                {"id": "worse", "severity": "low", "category": "sast", "title": "escalated"},
            ],
            "metrics": {"duplication": {"percent": 8.4}, "size": {"total_loc": 12000}, "coverage": {"line_rate": 70.0}},
            "tools": [{"name": "trivy", "db_version": "2026-08-01"}],
        }
        current = {
            "schema_version": 1, "repo": {"commit": "bbb"},
            "summary": {"health_score": 78},
            "findings": [
                {"id": "keep", "severity": "high", "category": "vulnerability", "title": "kept"},
                {"id": "worse", "severity": "high", "category": "sast", "title": "escalated"},
                {"id": "new", "severity": "medium", "category": "misconfig", "title": "introduced"},
            ],
            "metrics": {"duplication": {"percent": 2.1}, "size": {"total_loc": 14100}, "coverage": {"line_rate": 85.0}},
            "tools": [{"name": "trivy", "db_version": "2026-08-01"}],
        }
        delta = diff_scans(baseline, current)
        assert [f["id"] for f in delta["findings"]["fixed"]] == ["gone"]
        assert [f["id"] for f in delta["findings"]["introduced"]] == ["new"]
        assert delta["findings"]["persisted"] == ["keep", "worse"]
        assert delta["findings"]["severity_changed"] == [{"id": "worse", "from": "low", "to": "high"}]
        # An escalation is not a fix and not an introduction -- it must appear in exactly one bucket.
        assert "worse" not in {f["id"] for f in delta["findings"]["fixed"] + delta["findings"]["introduced"]}
        assert delta["findings"]["net_change"]["critical"] == -1
        assert delta["metrics"]["health_score"]["direction"] == "improved"
        assert delta["metrics"]["duplication_percent"]["direction"] == "improved"
        assert delta["metrics"]["total_loc"]["direction"] == "neutral", "more code is not a regression"
        assert delta["metrics"]["coverage_line_rate"]["direction"] == "improved"
        assert delta["caveats"]["db_drift"] is False
        assert diff_scans({**baseline, "tools": [{"name": "trivy", "db_version": "2026-01-01"}]}, current)["caveats"]["db_drift"]
        assert diff_scans(None, current) is None, "no baseline must mean no delta, never a zero delta"
        assert diff_scans({"baseline": None, "reason": "greenfield"}, current) is None

        # A regression is reported as one, not spun.
        regressed = diff_scans(current, baseline)
        assert regressed["metrics"]["health_score"]["direction"] == "regressed"
        assert regressed["metrics"]["duplication_percent"]["direction"] == "regressed"
        assert regressed["metrics"]["coverage_line_rate"]["direction"] == "regressed"

        # --- delta_summary: the fix for the dead metrics_nodes.py `.get("summary")` read -------------
        dsum = delta_summary(delta)
        assert dsum["fixed_count"] == 1 and dsum["introduced_count"] == 1
        assert dsum["severity_changed"] == 1, "severity_changed is a COUNT, not the list"
        assert dsum["net_change"] == delta["findings"]["net_change"]
        assert dsum["metrics"]["coverage_line_rate"]["direction"] == "improved"
        assert dsum["baseline_commit"] == "aaa"
        assert delta_summary(None) is None, "no delta must mean no delta_summary, never a fabricated one"

        # --- old-baseline recompute: pre-`measures` stored files must still produce measures --------
        recomputed = _summary_from_stored(current)
        assert "measures" in recomputed
        # current's three findings (vulnerability/sast/misconfig) are all SECURITY_CATEGORIES.
        assert recomputed["measures"]["security"]["worst_open_severity"] == "high"
        assert recomputed["measures"]["duplication_percent"] == current["metrics"]["duplication"]["percent"]
        assert recomputed["measures"]["coverage_line_rate"] == 85.0

        # --- profiles ---------------------------------------------------------------------------------
        assert [t.name for t in select_tools("quality", None, True)] == ["scc", "lizard", "jscpd", "interrogate", "dotnet-docs"]
        assert "trivy" not in [t.name for t in select_tools("quality", None, True)]
        assert [t.name for t in select_tools("security", None, True)] == [
            "semgrep", "semgrep-platform", "trivy", "gitleaks", "osv-scanner", "checkov", "bandit", "eslint-security"
        ]
        assert "semgrep-platform" in [t.name for t in select_tools("full", None, False)], "the live-tree scan runs the platform pass"
        def _s06_tool_selection() -> None:
            """Self-check, second half: select_tools profiles (explicit tools win; scc, git-churn, dotnet-docs and syft are full-profile only)."""
            assert [t.name for t in select_tools("full", ["jscpd"], True)] == ["jscpd"], "explicit tools= must win"
            assert "scc" not in [t.name for t in select_tools("full", None, False)]
            assert "git-churn" not in [t.name for t in select_tools("full", None, False)]
            assert "dotnet-docs" not in [t.name for t in select_tools("full", None, False)]
            assert "syft" not in [t.name for t in select_tools("full", None, False)]
            assert "syft" in [t.name for t in select_tools("full", None, True)], "syft is full-profile-only, like git-churn"
            try:
                select_tools("full", ["nope"], True)
                raise AssertionError("unknown tool must raise")
            except ValueError:
                pass

            # Licence bar: semgrep (both passes) is the one declared exception, and it must be declared.
            non_permissive = [t.name for t in TOOLS if not t.permissive]
            assert non_permissive == ["semgrep", "semgrep-platform"], non_permissive
            assert all("--config auto" not in t.command for t in TOOLS), "no network rule fetch"
        return _s06_tool_selection()
    _s06_delta()
    def _s07_the_platform_never_imports_a() -> None:
        """Self-check: the platform's own checks run isolated and offline, scan data and the version probe read
        the same database, and the vulnerability-data date and age notice."""
        nonlocal Path, _, _cmd, _dir_name, _nosem, _subscribe_findings
        # The platform never imports agent code: its own python3 checks run isolated (-I), so a json.py
        # or re.py the agent commits at the repo root (the cwd) is never imported before the stdlib.
        assert not [t.name for t in TOOLS if "python3 -c" in t.command], [t.name for t in TOOLS if "python3 -c" in t.command]
        assert all(TOOLS_BY_NAME[n].command.startswith("/usr/bin/python3 -I -c ") for n in ("wcag-contrast", "unhandled-subscribe"))
        assert "--skip-db-update" in TOOLS_BY_NAME["trivy"].command
        # No network at scan time: a fresh container must scan exactly as a long-lived one. Without
        # --skip-check-update trivy downloads its misconfig check bundle on first use, which changes both
        # what it checks and its `--version` output (so the Code Health toolchain digest) per container.
        assert "--skip-check-update" in TOOLS_BY_NAME["trivy"].command and "--skip-version-check" in TOOLS_BY_NAME["trivy"].command
        assert "--offline-vulnerabilities" in TOOLS_BY_NAME["osv-scanner"].command
        # Fresher scan data (sandbox/scan_data.py): the scan and the version probe -- the recorded
        # db_version -- pick the same trivy database, the volume's when present; osv-scanner too.
        assert TRIVY_CACHE_ARG in TOOLS_BY_NAME["trivy"].command and TRIVY_CACHE_ARG in TOOLS_BY_NAME["trivy"].version_command
        assert OSV_DB_ARG in TOOLS_BY_NAME["osv-scanner"].command and TRIVY_CACHE_ARG in _root_mode_specs(
            [TOOLS_BY_NAME["trivy"]], root="/x")[0].command
        # Both databases: the volume's when present, else the scan image's baked copy; a scan with no
        # trivy database at either fails with the reason, never scans blind.
        assert "/opt/aidw/scandata/current/trivy-cache" in TRIVY_CACHE_ARG and "/opt/ratifyr/data/trivy" in TRIVY_CACHE_ARG
        assert TOOLS_BY_NAME["trivy"].command.startswith(_TRIVY_DB_GUARD) and TRIVY_NO_DB in _TRIVY_DB_GUARD
        assert "exit 3" in _TRIVY_DB_GUARD and 3 not in TOOLS_BY_NAME["trivy"].ok_exit_codes
        assert "|| echo /opt/ratifyr/data/osv" in OSV_DB_DIR_SH or OSV_DB_DIR in OSV_DB_DIR_SH
        def _s07_scan_data_date() -> None:
            """Self-check, second half: the vulnerability-data date and its age notice (the Quality tab's summary.scan_data, the report's context row)."""
            nonlocal _, _cmd, _dir_name, _nosem, _subscribe_findings
            # The data date and its age notice (the Quality tab's summary.scan_data, the report's context row).
            assert vulnerability_data_as_of([{"name": "osv-scanner", "db_version": "x"},
                                             {"name": "trivy", "db_version": "2026-11-20 06:12:23.1 +0000 UTC"}]) == "2026-11-20"
            assert vulnerability_data_as_of([{"name": "trivy", "db_version": None}]) is None
            from unittest.mock import patch as _patch

            _now = datetime(2026, 12, 10, 9, tzinfo=timezone.utc)
            with _patch.object(workflow_config, "SCAN_DATA_MAX_AGE_DAYS", 14):
                assert scan_data_status("2026-12-01", _now) == {
                    "as_of": "2026-12-01", "age_days": 9, "stamp": "vulnerability data as of 2026-12-01", "notice": None}
                assert scan_data_status("2026-11-20", _now)["notice"] == {"tone": "warn", "text": "vulnerability data is 20 days old"}
                assert scan_data_status("2026-11-26", _now)["notice"] is None, "exactly the limit is not past it"
            assert scan_data_status(None, _now) is None
            # Every tool with a native CLI exclude flag must actually use it, built from the SAME
            # _NON_APPLICATION_DIR_NAMES tuple is_non_application_path uses -- proves the shared-tuple
            # refactor actually reached every command, not just some. trivy/semgrep/syft embed the bare dir
            # name verbatim (a plain substring check works); checkov and gitleaks both regex-escape each
            # name (re.escape turns e.g. ".ai-dev-workflow" into "\.ai\-dev\-workflow"), so they need the
            # escaped form checked instead -- gitleaks' own TOML-parse assertion above already covers it,
            # checkov is checked separately right below. osv-scanner has no exclude mechanism at its pinned
            # version (see its own ToolSpec comment) and is excluded from all of this.
            for _dir_name in _NON_APPLICATION_DIR_NAMES:
                for _tool_name in ("trivy", "semgrep", "syft"):
                    assert _dir_name in TOOLS_BY_NAME[_tool_name].command, (_tool_name, _dir_name)
                assert re.escape(_dir_name) in TOOLS_BY_NAME["checkov"].command, _dir_name
            # The eslint config's literal copy of every name now lives in ratifyr/images
            # (codescan/lint/eslint.config.mjs, at LINT_DIR in the image); the tool manifest step of
            # agent/sandbox-image/Dockerfile runs it, and that repo's own check guards the list.

            # gitleaks' generated exclude config must actually be valid TOML, not just look like it --
            # re.escape's `\-` is invalid inside a double-quoted TOML string (caught by an earlier adversarial
            # review of this exact code), which is exactly why these are single-quoted TOML literal strings.
            import tomllib
            _parsed_gitleaks_config = tomllib.loads(_gitleaks_exclude_config())
            assert _parsed_gitleaks_config["extend"]["useDefault"] is True
            assert len(_parsed_gitleaks_config["allowlist"]["paths"]) == len(_NON_APPLICATION_DIR_NAMES)
            assert "changeme" in _parsed_gitleaks_config["allowlist"]["stopwords"]

            # Org-configured extras: stopwords appended as literal substrings (no escaping), allow-paths
            # appended UNESCAPED (they're meant to already be regex) -- a second adversarial review of
            # THIS code (2026-09-28) caught that reusing _GITLEAKS_ALLOWLIST_PATHS' re.escape treatment for
            # org-supplied path patterns would silently turn a working pattern like "**/e2e/**" into one
            # that can never match. Assert the raw fragment survives verbatim in the parsed TOML.
            _with_extras = tomllib.loads(_gitleaks_exclude_config(
                extra_stopwords=("e2e-smoke",), extra_allow_paths=("**/e2e/**",),
            ))
            assert "e2e-smoke" in _with_extras["allowlist"]["stopwords"]
            assert "**/e2e/**" in _with_extras["allowlist"]["paths"], _with_extras["allowlist"]["paths"]
            assert len(_with_extras["allowlist"]["paths"]) == len(_NON_APPLICATION_DIR_NAMES) + 1
            # _build_gitleaks_command called with no arguments is byte-for-byte today's ToolSpec command.
            assert _build_gitleaks_command() == TOOLS_BY_NAME["gitleaks"].command
            # Parse it the way sh will: `sh -c <inner>`, and inside <inner> the word after `&&` must be the
            # gitleaks binary itself. A triple-quoted f-string once swallowed the "..." "..." concatenation
            # literally, so sh tried to run a command named newline+8 spaces+"gitleaks" -- exit 127 "not
            # found" on every scan since
            # 2026-09-28, and the security gate failed every run (session c2bbdca1). Shape-only: a regex or
            # equality check against the builder itself can't see it.
            for _cmd in (_build_gitleaks_command(), _build_gitleaks_command(("e2e-smoke",), ("**/e2e/**",))):
                _outer = shlex.split(_cmd)
                assert _outer[:2] == ["sh", "-c"] and len(_outer) == 3, _outer
                _inner = shlex.split(_outer[2])
                _after = _inner[_inner.index("&&") + 1:]
                assert _after[:2] == [_BIN["gitleaks"], "dir"], _after[:3]  # the root-owned binary, by absolute path
                assert "--report-path" in _after and _after[_after.index("--report-path") + 1] == "agent-work/gitleaks.json", _after

            # Non-application paths never gate. Each of these actually gated a real run.
            assert is_non_application_path("agent-work/gitleaks.json")          # 48 of that run's 68
            assert is_non_application_path("apps/web/.playwright-browsers/chromium-1234/x/main.js")
            assert is_non_application_path("apps/api.Tests/bin/Debug/net10.0/Api.Tests.deps.json")
            assert is_non_application_path("apps/api.Tests/obj/project.assets.json")
            assert is_non_application_path("apps/web/node_modules/left-pad/index.js")
            assert is_non_application_path(".ai-dev-workflow/history/x-report.json")
            # _norm_path must preserve the leading dot on a dotdir -- a real live incident (str.lstrip's
            # character-set trap, not a literal-prefix strip) silently stripped it, which made every
            # downstream is_non_application_path check on a tool-reported path blind to .ai-dev-workflow/
            # (and .git/.next/.venv/.angular/.nuxt) -- 6 accumulated quarantine snapshots then scored as
            # live application dependencies. Assert BOTH the normalizer and the check it feeds.
            assert _norm_path("./.ai-dev-workflow/quarantine/x/package-lock.json") == ".ai-dev-workflow/quarantine/x/package-lock.json"
            assert _norm_path(".ai-dev-workflow/history/x.json") == ".ai-dev-workflow/history/x.json", "a path with no ./ prefix must be untouched"
            assert _norm_path("apps/web/src/app.ts") == "apps/web/src/app.ts"
            assert is_non_application_path(_norm_path("./.ai-dev-workflow/quarantine/x/package-lock.json"))
            # Real application code still gates -- this must not become a blanket amnesty.
            assert not is_non_application_path("apps/web/src/app/page.tsx")
            assert not is_non_application_path("apps/api/Program.cs")
            assert not is_non_application_path("apps/web/package.json")
            assert not is_non_application_path("src/binary_search.py")   # 'bin' must not match inside a word
            # The platform's own root files (code_health.platform_written_paths) are never findings of the app,
            # in the live-tree scan too: a gitleaks hit on traceability-matrix.md made the Quality Gate pill
            # read "Fail" beside a merge-ready report (T15). Exact repo-relative match only.
            _pf = [Finding(finding_key=path, tool="gitleaks", rule_id="generic-api-key", severity="critical",
                           raw_severity="", file=path, line=None, message="m", category="secret", title="t") for path in
                   ("traceability-matrix.md", "./CHANGELOG.md", "/workspace/repo/APPROVALS.md", "docs/CHANGELOG.md", "apps/web/x.ts")]
            assert [f.file for f in drop_platform_written(_pf, ("traceability-matrix.md", "CHANGELOG.md", "APPROVALS.md"))] == [
                "docs/CHANGELOG.md", "apps/web/x.ts"]
            from .code_health import platform_written_paths
            assert platform_written_paths() == ("traceability-matrix.md",), (
                "derived files only: CHANGELOG.md/APPROVALS.md are agent-writable originals, a secret there must be found")
            assert not is_non_application_path("apps/api/Services/Outbox.cs")  # nor 'out'
            assert not is_non_application_path(None)

            _noisy = Finding(
                finding_key="k1", tool="checkov", rule_id="CKV_SECRET_6", severity="high",
                raw_severity="HIGH", file="agent-work/gitleaks.json", line=29,
                message="Base64 High Entropy String", category="misconfig",
                title="Base64 High Entropy String", severity_source="native", sources=("checkov",),
            )
            assert not is_gating(_noisy, severity_floor="medium", introduced_ids=None)
            _real = replace(_noisy, finding_key="k2", file="apps/web/src/app/page.tsx")
            assert is_gating(_real, severity_floor="medium", introduced_ids=None)

            # Advisory (portability/i18n) rules report but never block -- 7 of one run's gating findings
            # were a single semgrep i18n rule firing on untranslated JSX text in a counter demo.
            assert is_advisory_rule(
                "opt.aidw.semgrep-rules.typescript.react.portability.i18next.jsx-not-internationalized"
            )
            assert not is_advisory_rule("python.lang.security.audit.dangerous-subprocess-use")
            assert not is_advisory_rule(None)
            # Phase 2: nothing in the platform namespace is advisory -- its aidw-* and auth-bypass-* rules gate.
            assert not is_advisory_rule("opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet")
            assert not is_advisory_rule("opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam")
            assert is_platform_artifact_rule("opt.aidw.semgrep-rules.aidw-platform.aidw-fixed-test-password")
            assert is_platform_artifact_rule("opt.aidw.semgrep-rules.aidw-platform.aidw-platform-name")
            assert not is_platform_artifact_rule("opt.aidw.semgrep-rules.aidw-platform.auth-bypass-jwt-verification-off-node")
            assert not is_platform_artifact_rule(None)
            # D16: an inline nosemgrep must NOT hide a platform finding. semgrep keeps the result in its SARIF
            # (tagged suppressions=[inSource]); the parser must keep ignoring that tag.
            _nosem = json.dumps({"runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}}, "results": [{
                "ruleId": "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam", "level": "error",
                "message": {"text": "seam"}, "suppressions": [{"kind": "inSource"}],
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.ts"}, "region": {"startLine": 1}}}],
            }]}]})
            assert [f.rule_id for f in parse_semgrep(_nosem)[0]] == [
                "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam"
            ], "a nosemgrep-tagged result must still be a finding"
            _i18n = replace(_real, finding_key="k3", category="sast",
                            rule_id="opt.aidw.semgrep-rules.typescript.react.portability.i18next.jsx-not-internationalized")
            assert not is_gating(_i18n, severity_floor="medium", introduced_ids=None)
            # A REAL security rule in the same file still gates -- this is not a blanket sast exemption.
            _sec = replace(_real, finding_key="k4", category="sast", rule_id="typescript.react.security.audit.react-dangerouslysetinnerhtml")
            assert is_gating(_sec, severity_floor="medium", introduced_ids=None)

            # Transitive licence obligations are advisory; a licence on the manifest still gates.
            assert is_transitive_dependency_file("apps/web/package-lock.json")
            assert is_transitive_dependency_file("poetry.lock") and is_transitive_dependency_file("go.sum")
            assert not is_transitive_dependency_file("apps/web/package.json")
            _lic = replace(_noisy, finding_key="k5", category="license", rule_id="LGPL-3.0-or-later",
                           file="apps/web/package-lock.json", severity="high")
            assert not is_gating(_lic, severity_floor="medium", introduced_ids=None)
            assert is_gating(replace(_lic, finding_key="k6", file="apps/web/package.json"),
                             severity_floor="medium", introduced_ids=None)
            # The generic npm dependency lint is advisory (6 identical copies gated one run).
            assert is_advisory_rule("opt.aidw.semgrep-rules.json.npm.security.package-dependencies-check")
            # Quality findings respect the severity floor, exactly as security ones do.
            _low_quality = replace(_noisy, finding_key="k7", category="maintainability",
                                   rule_id="docstring-coverage-under-threshold", severity="low",
                                   file="apps/api/Program.cs")
            assert not is_gating(_low_quality, severity_floor="medium", introduced_ids=None)
            assert is_gating(replace(_low_quality, finding_key="k8", severity="high"),
                             severity_floor="medium", introduced_ids=None)

            # wcag-contrast / unhandled-subscribe (root-caused 2026-09-12): the two first-party checks'
            # parsers degrade gracefully on empty/malformed tool output, same contract every other parser
            # in this file already holds itself to.
            assert parse_wcag_contrast("") == ([], {})
            assert parse_wcag_contrast("not json") == ([], {})
            _contrast_findings, _ = parse_wcag_contrast(
                json.dumps([{"file": "apps/web/src/styles.scss", "line": 4, "selector": ".btn--gold", "ratio": 3.24}])
            )
            assert len(_contrast_findings) == 1 and _contrast_findings[0].severity == "high"
            assert parse_unhandled_subscribe("") == ([], {})
            _subscribe_findings, _ = parse_unhandled_subscribe(
                json.dumps([{"file": "apps/web/src/app/features/results/results.component.ts", "line": 3}])
            )
            assert len(_subscribe_findings) == 1 and _subscribe_findings[0].category == "maintainability"
        return _s07_scan_data_date()
    _s07_the_platform_never_imports_a()
    def _s08_design_colors_responsive_wid() -> None:
        """Self-check: design-colors and responsive-widths tools, the version-probe retry, and _run_one's report
        deletion, timeouts, not-applicable and exit-code contract."""
        nonlocal _, _a, _flag, _ignored, _name, _nosem, _nosem_findings, tempfile

        # design-colors / responsive-widths: one module, two tools; each keeps only its own rule's findings.
        assert parse_design_static("design-colors", "") == ([], {}) and parse_design_static("design-colors", "[1]") == ([], {})
        _design_raw = json.dumps([
            {"path": "src/a.css", "line": 2, "text": "color: red;", "rule": "design-colors", "fix": "Use a token."},
            {"path": "src/a.css", "line": 9, "text": "color: blue;", "rule": "design-colors", "fix": "Use a token."},
            {"path": "src/a.css", "line": 3, "text": "width: 600px;", "rule": "responsive-widths", "fix": "Be fluid."},
        ])
        _colors, _ = parse_design_static("design-colors", _design_raw)
        _widths, _ = parse_design_static("responsive-widths", _design_raw)
        assert [f.line for f in _colors] == [2, 9] and [f.line for f in _widths] == [3]
        assert len({f.finding_key for f in _colors}) == 2, "two in one file stay two"
        assert _colors[0].finding_key == parse_design_static("design-colors", _design_raw.replace('"line": 2', '"line": 5'))[0][0].finding_key
        assert all(f.category == "maintainability" and f.severity == "high" for f in _colors + _widths)
        _gate = dict(severity_floor="medium", direct_dependencies=None)
        assert not is_gating(_colors[0], introduced_ids=None, **_gate), "no run named it: a whole-tree finding proves nothing"
        assert is_gating(_colors[0], introduced_ids=frozenset({_colors[0].finding_key}), **_gate)
        assert not is_gating(_colors[0], introduced_ids=frozenset(), **_gate), "legacy code never gates"
        _quality = _vuln("lizard", "r.q", "x", "high")
        assert is_gating(replace(_quality, category="maintainability"), introduced_ids=None, **_gate), "only these rules"
        for _name in DESIGN_STATIC_RULES:
            assert _name in PROFILES["full"] and _name not in PROFILES["code_health"], _name
            assert TOOLS_BY_NAME[_name].command.startswith(f"/usr/bin/python3 -I {_DESIGN_STATIC_CHECKS} --scan . --rule {_name} > ")

        def _s08_probe_retry_and_later() -> None:
            """Self-check, second half: the tool-version probe recovers from one transient failure and gives up after two, and the checks after it."""
            nonlocal _, _a, _flag, _ignored, _nosem, _nosem_findings, tempfile
            # --- _probe_tool_version_with_retry: recovers from one transient failure, gives up after two -
            async def _run_probe_check() -> None:
                """Checks that the version probe retries once and recovers, and gives up after exactly one retry."""
                class _FakeProvider:
                    """Fake provider that returns queued results in order and counts calls."""
                    def __init__(self, results: list[Any]) -> None:
                        """Queues the results to return."""
                        self._results = list(results)
                        self.calls = 0

                    async def exec_in_sandbox(self, thread_id: str, command: str, **_kw: object) -> Any:
                        """Returns the next queued result and counts the call."""
                        self.calls += 1
                        return self._results.pop(0)

                fails_then_ok = types.SimpleNamespace(ok=False, returncode=1, stdout="", stderr="")
                recovers = types.SimpleNamespace(ok=True, returncode=0, stdout="1.2.3", stderr="")
                fake_ok = _FakeProvider([fails_then_ok, recovers])
                result = await _probe_tool_version_with_retry(fake_ok, "t", "semgrep --version")
                assert result.ok and fake_ok.calls == 2, "must retry once and recover"

                always_down = types.SimpleNamespace(ok=False, returncode=127, stdout="semgrep: command not found", stderr="")
                fake_down = _FakeProvider([always_down, always_down])
                result = await _probe_tool_version_with_retry(fake_down, "t", "semgrep --version")
                assert not result.ok and fake_down.calls == 2, "must give up after exactly one retry"
                assert "command not found" in result.stdout

            asyncio.run(_run_probe_check())

            # --- _run_one: empty_output_ok reads a clean exit-0/no-output run as success, never masks a
            # genuine crash --------------------------------------------------------------------------------
            async def _run_one_empty_output_check() -> None:
                """Checks _run_one: the old report is deleted first, a timeout fails without reading leftovers, a
            tool's own nothing-to-scan is not applicable, and an empty clean run counts only when the tool
            allows it."""
                class _FakeProvider:
                    """Fake provider that records commands, always succeeds on the pre-run rm, and returns queued
                results for everything else."""
                    # Queue of results for every exec EXCEPT the pre-run `rm -f` of the tool's report,
                    # which is recorded (to prove it happens before the tool runs) and always succeeds.
                    def __init__(self, results: list[Any]) -> None:
                        """Queues the results and starts with no recorded commands."""
                        self._results = list(results)
                        self.commands: list[str] = []

                    async def exec_in_sandbox(self, thread_id: str, command: str, **_kw: Any) -> Any:
                        """Records the command; the rm of the old report succeeds, anything else returns the next
                    queued result."""
                        self.commands.append(command)
                        if command.startswith("rm -f -- "):
                            return types.SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")
                        return self._results.pop(0)

                clean_spec = replace(
                    TOOLS_BY_NAME["gitleaks"],
                    name="gitleaks-test", command="fake gitleaks command",
                    output_path="agent-work/gitleaks-test.json", version_command="fake --version",
                )
                version_ok = types.SimpleNamespace(ok=True, returncode=0, stdout="v8.30.1", stderr="")
                clean_exit = types.SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")
                missing_file = types.SimpleNamespace(
                    ok=False, returncode=1, stdout="",
                    stderr="cat: agent-work/gitleaks-test.json: No such file or directory",
                )
                run, findings, fragment = await _run_one(
                    _FakeProvider([version_ok, clean_exit, missing_file]), "t", clean_spec
                )
                assert run["status"] == "ok" and findings == [] and fragment == {}, run

                crashed_exit = types.SimpleNamespace(ok=True, returncode=1, stdout="", stderr="panic: boom")
                run, _, _ = await _run_one(
                    _FakeProvider([version_ok, crashed_exit, missing_file]), "t", clean_spec
                )
                assert run["status"] == "failed", "a genuine crash must not be read as a clean empty scan"

                # The previous scan's report is deleted BEFORE the tool runs, so a tool that dies early can
                # never be credited with a stale report's findings.
                fake = _FakeProvider([version_ok, clean_exit, missing_file])
                await _run_one(fake, "t", clean_spec)
                rm_at = fake.commands.index("rm -f -- agent-work/gitleaks-test.json")
                tool_at = next(i for i, c in enumerate(fake.commands) if "fake gitleaks command" in c)
                assert rm_at < tool_at, fake.commands

                # Killed by the time limit: failed, and whatever it left behind is never read back.
                timed_out = types.SimpleNamespace(ok=False, returncode=-1, stdout="", stderr="docker exec x timed out after 900s")
                fake = _FakeProvider([version_ok, timed_out])
                run, findings, _ = await _run_one(fake, "t", clean_spec)
                assert run["status"] == "failed" and "timed out" in run["notes"] and findings == [], run
                assert not fake._results, "a timed-out tool's leftover report must not be read"

                # The tool's own "nothing to scan" -> not_applicable (osv-scanner on a repo with no lockfiles).
                osv_spec = replace(TOOLS_BY_NAME["osv-scanner"], command="fake osv", version_command="fake --version")
                no_sources = types.SimpleNamespace(
                    ok=False, returncode=128, stdout="Scanning dir . No package sources found, --help for usage information.", stderr="",
                )
                run, _, _ = await _run_one(_FakeProvider([version_ok, no_sources, missing_file]), "t", osv_spec)
                assert run["status"] == "not_applicable", run
                # ...but any other crash of that security-critical tool still fails.
                run, _, _ = await _run_one(_FakeProvider([version_ok, crashed_exit, missing_file]), "t", osv_spec)
                assert run["status"] == "failed", run

                # lizard with no source files: exit 0 + empty CSV = zero functions measured, not a crash.
                lizard_spec = replace(TOOLS_BY_NAME["lizard"], command="fake lizard", version_command="fake --version")
                empty_csv = types.SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")
                run, _, _ = await _run_one(_FakeProvider([version_ok, clean_exit, empty_csv]), "t", lizard_spec)
                assert run["status"] == "ok" and run["findings"] == 0, run

            asyncio.run(_run_one_empty_output_check())

            # --- fix round 1: a run succeeds by the tool's own exit contract AND a readable report -------
            # osv-scanner exited 127 on every live tree since the separate git dir and still wrote
            # `{"results": []}`, read as a clean scan -- by the remediation gate too. Every ToolSpec, with a
            # valid-looking report on disk, is failed by an exit outside its success codes.
            async def _exit_contract_check() -> None:
                """Checks every tool's exit-code contract: an exit outside its success codes fails, and each tool's
            own success codes (osv's 1, semgrep's findings exit) read as ok."""
                class _Scripted:
                    """Fake provider that runs one tool with a scripted exit code, output and report file."""
                    def __init__(self, spec: ToolSpec, rc: int, out: str = "", report: str | None = '{"results": []}') -> None:
                        """Builds the exact tool command expected and keeps the scripted exit code, output and
                    report."""
                        locked = with_tree_build_lock(spec.command, workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS)[0]
                        self.run_command = tool_shell(locked if spec.builds_tree else spec.command)
                        self.rc, self.out, self.report = rc, out, report

                    async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str, **_kw: Any) -> Any:
                        """Answers the tool command with the scripted exit, cat with the scripted report (or a
                    missing file), and everything else with success."""
                        if command == self.run_command:
                            return types.SimpleNamespace(ok=self.rc == 0, returncode=self.rc, stdout=self.out, stderr="")
                        if command.startswith("cat "):
                            ok = self.report is not None
                            return types.SimpleNamespace(ok=ok, returncode=0 if ok else 1, stdout=self.report or "",
                                                         stderr="" if ok else "cat: x: No such file or directory")
                        return types.SimpleNamespace(ok=True, returncode=0, stdout="v1", stderr="")  # probes, version, rm

                for spec in TOOLS:
                    bad = next(c for c in (2, 1, 3, 127) if c not in spec.ok_exit_codes)
                    run, findings, _ = await _run_one(_Scripted(spec, bad), "t", spec)
                    assert run["status"] == "failed" and f"exited {bad}," in run["notes"] and not findings, (spec.name, run)

                async def status(name: str, rc: int, out: str = "", report: str | None = '{"results": []}') -> tuple[str, str]:
                    """Runs one named tool against the scripted provider and returns its status and notes."""
                    spec = TOOLS_BY_NAME[name]
                    run, _, _ = await _run_one(_Scripted(spec, rc, out, report), "t", spec)
                    return run["status"], run["notes"]

                osv_found = json.dumps({"results": [{"source": {"path": "/r/package-lock.json"}, "packages": []}]})
                assert (await status("osv-scanner", 1, report=osv_found))[0] == "ok", "osv's 1: vulnerabilities found"
                assert (await status("osv-scanner", 0))[0] == "ok"
                assert (await status("osv-scanner", 128, out="Scanning dir . No package sources found, --help for usage", report=None))[0] == "not_applicable"
                git_ignores = "Unable to parse git ignores: open /workspace/repo/.git/info/exclude: not a directory"
                osv_127 = await status("osv-scanner", 127, out=git_ignores)
                assert osv_127[0] == "failed" and git_ignores in osv_127[1], osv_127  # the false clean, now failed
                assert " --no-ignore " in TOOLS_BY_NAME["osv-scanner"].command, "osv never parses the live tree's .git (a file)"
                # nosem: grep's own status is the run's -- 1 (no matches, an empty report) is clean, 2 is not.
                assert (await status("nosem", 1, report=""))[0] == "ok" and (await status("nosem", 0, report="./a.ts:3"))[0] == "ok"
                assert (await status("nosem", 2, out="grep: ./x: Permission denied", report=""))[0] == "failed"
                assert TOOLS_BY_NAME["nosem"].command.endswith("rc=$?; cut -d: -f1,2 agent-work/nosem.rows > agent-work/nosem.txt; exit $rc")
                # jscpd's 1 is its --threshold verdict, checkov's 1 a failed check: reports, not errors.
                assert (await status("jscpd", 1, report='{"statistics": {"total": {"percentage": 9.6}}, "duplicates": []}'))[0] == "ok"
                assert (await status("checkov", 1, report='{"check_type": "terraform", "results": {"failed_checks": []}}'))[0] == "ok"
                # semgrep's 2 counts only for a scan that ran (the vendored packs' rule-parse errors).
                ran = json.dumps({"runs": [{"invocations": [{"executionSuccessful": True}], "results": []}]})
                died = json.dumps({"runs": [{"invocations": [{"executionSuccessful": False}], "results": []}]})
                assert (await status("semgrep", 2, report=ran))[0] == "ok"
                failed_sarif = await status("semgrep", 2, report=died)
                assert failed_sarif[0] == "failed" and "parser failed" in failed_sarif[1], failed_sarif
                # dotnet-docs: a failed build is failed, never a partial count; no project at the root is
                # nothing to measure (MSB1003, in the build log the run redirects into its report).
                assert (await status("dotnet-docs", 1, report="Program.cs(3,1): error CS1002: ; expected"))[0] == "failed"
                assert (await status("dotnet-docs", 1, report="MSBUILD : error MSB1003: Specify a project or solution file."))[0] == "not_applicable"
                # A tree build's own limit fires inside the tree-build lock (`timeout`'s 124): timed out, its
                # partial report never read -- the same verdict as the exec's limit firing.
                docs_timeout = await status("dotnet-docs", 124, report="Program.cs(3,1): warning CS1591: x")
                assert docs_timeout[0] == "failed" and "timed out after" in docs_timeout[1], docs_timeout

            asyncio.run(_exit_contract_check())

            # nosem's real shell line on this host (it's /bin/sh-portable): grep's status survives the cut.
            import shutil
            import subprocess
            import tempfile

            _sh = shutil.which("sh")
            if _sh and subprocess.run([_sh, "-c", "test -x /usr/bin/grep && test -x /usr/bin/cut || test -x /usr/bin/cut.exe"]).returncode == 0:
                with tempfile.TemporaryDirectory() as _tmp:
                    os.makedirs(os.path.join(_tmp, "agent-work"))
                    _nosem = TOOLS_BY_NAME["nosem"].command

                    def _nosem_run() -> tuple[int, str]:
                        """Runs the nosem tool's real shell command in the scratch tree and returns its exit code
                    and report."""
                        proc = subprocess.run([shutil.which("sh"), "-c", _nosem], cwd=_tmp, capture_output=True, text=True)
                        with open(os.path.join(_tmp, "agent-work", "nosem.txt"), encoding="utf-8") as fh:
                            return proc.returncode, fh.read()

                    assert _nosem_run() == (1, ""), "no match: grep's 1, an empty report"
                    with open(os.path.join(_tmp, "a.ts"), "w", encoding="utf-8") as fh:
                        fh.write("const x = 1; // nosem\n")
                    assert _nosem_run() == (0, "./a.ts:1\n"), _nosem_run()

            # --- code_health_measure: a merged finding counts when ANY corroborating source is a Code Health
            # tool, even when dedup chose a non-Code-Health primary `tool`.
            corroborated = Finding(
                finding_key=stable_id("sast", "dep-issue", "src/a.ts"),
                tool="unhandled-subscribe", rule_id="dep-issue", severity="critical", raw_severity="CRITICAL",
                file="src/a.ts", line=None, message="m", category="sast", title="t",
                cve=None, aliases=(), package=None, severity_source="native", sources=("semgrep", "unhandled-subscribe"),
            )
            corroborated_report = ScanReport(
                findings=(corroborated,), metrics={"complexity": {"mean_ccn": 3.0}},
                tools=({"name": "semgrep", "status": "ok"},), repo={}, deduped_count=0,
            )
            assert code_health_measure(corroborated_report)["score"] < 100, "a corroborated critical finding must still count"

            # --- T4 (Metrics Report): the Code Health scan -------------------------------------------------
            # is_non_application_path: None (every live-tree caller) keeps the any-depth rule; a frozenset
            # selects the clean-extraction rule (spec §5.1) -- root segment, or a .gitignored prefix.
            assert is_non_application_path("apps/web/src/vendor/x.ts"), "live trees: unchanged"
            _root_rule: frozenset[str] = frozenset()
            assert not is_non_application_path("apps/web/src/vendor/x.ts", ignored_prefixes=_root_rule), "vendor laundering"
            assert not is_non_application_path("src/out/evil.py", ignored_prefixes=_root_rule)
            assert is_non_application_path("vendor/x.js", ignored_prefixes=_root_rule)
            assert is_non_application_path("agent-work/gitleaks.json", ignored_prefixes=_root_rule)
            assert is_non_application_path("./.ai-dev-workflow/s.json", ignored_prefixes=_root_rule)
            assert is_non_application_path("/node_modules/x/package.json", ignored_prefixes=_root_rule), "checkov's leading /"
            assert not is_non_application_path("build", ignored_prefixes=_root_rule), "a root FILE named build is code"
            assert not is_non_application_path(None, ignored_prefixes=_root_rule)
            _ignored = frozenset({"apps/web/vendor"})
            assert is_non_application_path("apps/web/vendor/w.js", ignored_prefixes=_ignored)
            assert not is_non_application_path("apps/web/vendorish/w.js", ignored_prefixes=_ignored)
            assert nested_non_application_dirs(
                ["apps/web/vendor/w.js", "src/app.ts", "vendor/a.js", "apps/api/bin/Debug/x.dll", "src/bin"]
            ) == ["apps/api/bin", "apps/web/vendor"]
            _paths = [".ai-dev-workflow/s.json", "agent-work/o.json", "apps/web/vendor/w.js", "src/vendor/v.js", "src/app.js", "build"]
            _drop = non_application_dirs(_paths, _ignored)
            assert _drop == [".ai-dev-workflow", "agent-work", "apps/web/vendor"], _drop
            for _p in _paths:  # one rule: exactly the non-application files lie under the dropped dirs
                assert any(_p.startswith(d + "/") for d in _drop) == is_non_application_path(_p, ignored_prefixes=_ignored), _p

            # code_health_findings: the ONE Code Health set -- application paths, no advisory, report-only,
            # risk-accepted or licence findings.
            _eval = Finding(finding_key="ch1", tool="semgrep", rule_id="js.eval", severity="high", raw_severity="ERROR",
                            file="src/vendor/v.js", line=1, message="m", category="sast", title="eval", sources=("semgrep",))
            _excluded = [
                replace(_eval, finding_key="ch2", file="agent-work/x.js"),
                replace(_eval, finding_key="ch3", rule_id="opt.aidw.semgrep-rules.typescript.react.portability.i18next.jsx-not-internationalized"),
                replace(_eval, finding_key="ch4", file="src/Api.Tests/T.cs",
                        rule_id="opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet"),
                braces,  # risk-accepted: dev-only, no fix (run 922d30c1)
                replace(_eval, finding_key="ch5", category="license", rule_id="LGPL-3.0", file="apps/web/package.json"),
            ]
            assert code_health_findings([_eval, *_excluded], ignored_prefixes=_root_rule) == [_eval]
            assert code_health_findings([_eval], ignored_prefixes=None) == [], "live rule: vendor/ at any depth"
            # summary() and code_health_measure() grade that same set: an advisory rule no longer grades.
            _i18n_only = ScanReport(findings=(_excluded[1],), metrics={}, tools=(), repo={}, deduped_count=0)
            assert _i18n_only.summary()["measures"]["security"]["worst_open_severity"] == "none"
            # A clean-extraction report gates on the vendor/ finding; a live-tree report does not.
            _vendor_live = ScanReport(findings=(_eval,), metrics={}, tools=(), repo={}, deduped_count=0)
            _vendor_root = replace(_vendor_live, ignored_prefixes=frozenset())
            assert _vendor_live.summary()["gating_count"] == 0 and _vendor_root.summary()["gating_count"] == 1
            assert is_gating(_eval, severity_floor="medium", introduced_ids=None, ignored_prefixes=frozenset())
            assert [r["gating"] for r in _vendor_root.to_dashboard_dict()["findings"]] == [True]

            # sort_findings: (worst severity, path, line or -1, rule, finding_key, title) -- a total order.
            _a = replace(_eval, finding_key="b", file="a.js", line=None)
            _b = replace(_eval, finding_key="a", file="a.js", line=None)
            _c = replace(_eval, finding_key="c", file="a.js", line=1)
            _d = replace(_eval, finding_key="d", file="a.js", line=1, rule_id="a.rule")
            _e = replace(_eval, finding_key="e", severity="critical", file="z.js")
            for _order in ([_a, _b, _c, _d, _e], [_e, _d, _c, _b, _a], [_c, _a, _e, _b, _d]):
                assert [f.finding_key for f in sort_findings(_order)] == ["e", "a", "b", "d", "c"], sort_findings(_order)

            # code_health_measure: Code Health tools only, no dependency freshness (D1), no coverage or
            # Lighthouse legs.
            _clean = ScanReport(findings=(), metrics={"complexity": {"mean_ccn": 3.0}},
                                tools=({"name": "trivy", "status": "ok"},), repo={}, deduped_count=0)
            _with_cve = replace(_clean, findings=(_vuln("trivy", "CVE-2024-5555", "leftpad", "high"),))
            assert code_health_measure(_with_cve)["score"] < code_health_measure(_clean)["score"]
            assert code_health_measure(replace(_clean, findings=(braces,))) == code_health_measure(_clean)
            assert code_health_measure(replace(_clean, findings=tuple(_subscribe_findings))) == code_health_measure(_clean), (
                "unhandled-subscribe is not a Code Health tool"
            )
            _noisy_metrics = replace(_clean, metrics={**_clean.metrics, "outdated": {"total": 18},
                                                      "coverage": {"line_rate": 10.0}, "lighthouse": {"performance": 5}})
            assert code_health_measure(_noisy_metrics)["subscores"]["dependencies"] is None
            assert code_health_measure(_noisy_metrics) == code_health_measure(_clean)
            assert set(code_health_measure(_clean)) >= {"score", "raw", "subscores", "basis", "coverage_fraction", "coverage_multiplier"}

            # PROFILES["code_health"] (spec §5.1) replaces "health_report"; nosem is Code Health only.
            assert "health_report" not in PROFILES
            assert PROFILES["code_health"] == (
                "scc", "lizard", "jscpd", "gitleaks", "trivy", "osv-scanner", "semgrep", "semgrep-platform", "checkov",
                "interrogate", "bandit", "eslint-security", "syft", "nosem",
            )
            assert not {"outdated", "dotnet-docs", "git-churn"} & set(PROFILES["code_health"])
            assert "nosem" not in PROFILES["full"] and "outdated" not in PROFILES["full"]

            # Scanner flags: repo config and inline suppressions never narrow a scan (each verified at its pin).
            for _tool, _flag in (
                ("semgrep", "--disable-nosem"), ("eslint-security", "--no-inline-config"),
                ("osv-scanner", "--config /dev/null"), ("trivy", "--ignorefile /dev/null --config /dev/null"),
                ("bandit", "--ignore-nosec --ini /dev/null"), ("gitleaks", "--ignore-gitleaks-allow -i /dev/null"),
                ("interrogate", "-c /dev/null"), ("jscpd", "--config agent-work/jscpd-platform.json"),
            ):
                assert _flag in TOOLS_BY_NAME[_tool].command, (_tool, _flag)
            _nosem_findings, _ = parse_nosem("./src/a.js:2\n./src/a.js:3\nnot a row\n")
            assert [(f.file, f.line, f.rule_id, f.category, f.severity) for f in _nosem_findings] == [
                ("src/a.js", 2, "aidw.nosem", "maintainability", "low"), ("src/a.js", 3, "aidw.nosem", "maintainability", "low"),
            ]
        return _s08_probe_retry_and_later()
    _s08_design_colors_responsive_wid()
    def _s09_root_mode_drops_every_any_de() -> None:
        """Self-check: nosem findings never gate, root mode's excludes, the general semgrep pass never reads a
        planted parent repo, tool_shell, run_repo_scan inside a root with who-runs-what, and cancelling and
        owning the background scans."""
        nonlocal _dir_name, _name, sys
        assert len({f.finding_key for f in _nosem_findings}) == 2, "one finding per comment"
        assert not is_gating(_nosem_findings[0], severity_floor="medium", introduced_ids=None, ignored_prefixes=frozenset())

        # Root mode drops every any-depth non-application exclude except the scan's own output dir.
        _root_specs = {s.name: s for s in _root_mode_specs(select_tools("code_health", None, True), root="/tmp/x/abc")}
        for _name in ("semgrep", "trivy", "checkov", "jscpd", "lizard", "gitleaks"):
            _args = _root_specs[_name].command.replace(_BIN[_name], "")  # jscpd's own path holds node_modules/
            for _dir_name in ("vendor", "node_modules", ".next"):
                assert re.escape(_dir_name) not in _args and f"/{_dir_name}/" not in _args, (_name, _dir_name)
        assert "--ignore-pattern '!**/vendor/**'" in _root_specs["eslint-security"].command
        # Fix round 1: the general pass too never turns git-aware through a repo planted in the
        # extraction's sandbox-writable parent: no git listing, and the extraction (with its platform
        # .semgrepignore) is the project root, so a parent .semgrepignore/.gitignore holding `*` is never
        # read either (verified at the 1.175.0 pin: --no-git-ignore alone still read the parent's).
        assert " --no-git-ignore --project-root . " in _root_specs["semgrep"].command, _root_specs["semgrep"].command
        assert "--config agent-work/jscpd-platform.json" in _root_specs["jscpd"].command, "repo jscpd config never narrows root mode"
        assert "-c /dev/null" in _root_specs["interrogate"].command, "nor does a repo [tool.interrogate] table"
        assert _root_specs["eslint-security"].command.endswith(" . || true")
        assert "--ignore-pattern '!**/agent-work/**'" not in _root_specs["eslint-security"].command
        assert "--skip-dirs 'agent-work' ." in _root_specs["trivy"].command
        assert _root_specs["lizard"].parse("10,12,1,1,10,f@1-10@src/vendor/a.py,src/vendor/a.py,f,1,10\n")[1]["complexity"]["functions_total"] == 1
        assert parse_lizard("10,12,1,1,10,f@1-10@src/vendor/a.py,src/vendor/a.py,f,1,10\n10,2,1,1,10,g@1-10@src/a.py,src/a.py,g,1,10\n")[1]["complexity"]["functions_total"] == 1, "live rule drops vendor/"
        _leak = json.dumps([{"File": "src/dist/k.js", "RuleID": "github-pat", "StartLine": 1}])
        assert parse_gitleaks(_leak)[0] == [] and len(_root_specs["gitleaks"].parse(_leak)[0]) == 1

        # tool_shell: credentials unset for the WHOLE compound command, inside `root` when given.
        from .sandbox.provider import runtime_auth_env
        for _prov in ("copilot", "claude"):
            assert {n for n, _ in runtime_auth_env(_prov, "t")} <= set(_TOOL_ENV_STRIP), _prov
        _line = shlex.split(tool_shell("a && b", root="/tmp/x y"))
        assert _line[0] == "env" and _line[1:5] == ["-u", "ANTHROPIC_API_KEY", "-u", "COPILOT_GITHUB_TOKEN"]
        assert _line[-4:] == ["sh", "-c", "cd '/tmp/x y' && a && b", "2>&1"], _line

        # run_repo_scan(root=...): BOX_TOOLS run in one scan box opened on the extraction, inside its copy
        # (scan_box.TREE), output read from there, paths repo-relative. Every exec says who runs it (Auth
        # Phase 3a, R2) and passes sandbox_command (the classification and the platform refusals): the
        # scanners and every read of their output as agent:verify, the stale-output removal as the agent,
        # the version probes and git as the platform; the sandbox itself runs no box tool.
        from .code_health import EXTRACT_ROOT
        from .sandbox.provider import sandbox_command

        async def _root_scan_check() -> None:
            """Checks run_repo_scan over an extraction root: commands run inside the root, output is read from
            it, paths come back repo-relative and every exec names its user."""
            from contextlib import asynccontextmanager
            from unittest.mock import patch as _patch

            from .sandbox import scan_box

            _rt, _bt = f"{EXTRACT_ROOT}/" + "a" * 40, scan_box.TREE
            _outputs = {
                f"{_bt}/agent-work/eslint.json": json.dumps([{"filePath": f"{_bt}/src/vendor/v.js", "messages": [
                    {"ruleId": "security/detect-eval-with-expression", "severity": 2, "message": "eval", "line": 1}]}]),
                f"{_bt}/agent-work/checkov.json": json.dumps({"check_type": "terraform", "results": {"failed_checks": [
                    {"check_id": "CKV_AWS_20", "check_name": "S3 public", "file_path": "/infra/main.tf",
                     "file_line_range": [1, 4], "severity": None}], "passed_checks": []}}),
            }

            class _Fake:
                """Fake provider that classifies every command and records it with its user and timeout,
                answering reports from canned outputs."""
                def __init__(self) -> None:
                    """Starts with no recorded commands, users or timeouts."""
                    self.commands: list[str] = []
                    self.who: dict[str, str] = {}
                    self.limits: dict[str, Any] = {}

                async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str, **_kw: Any) -> Any:
                    """Classifies the command (no platform refusal may trip), records it with its user and
                    timeout, and answers from the canned outputs."""
                    sandbox_command(command, runs_as=runs_as)  # classified, and no platform refusal trips
                    self.commands.append(command)
                    self.who[command] = runs_as
                    self.limits[command] = _kw.get("timeout_seconds")
                    if command.startswith("cat "):
                        _path = shlex.split(command)[1]
                        if _path in _outputs:
                            return types.SimpleNamespace(ok=True, returncode=0, stdout=_outputs[_path], stderr="")
                        return types.SimpleNamespace(ok=False, returncode=1, stdout="", stderr=f"cat: {_path}: No such file or directory")
                    return types.SimpleNamespace(ok=True, returncode=0, stdout="v1", stderr="")

            _fake, _box, _opened = _Fake(), _Fake(), []

            @asynccontextmanager
            async def _open_box(provider: Any, thread_id: str, *, source: str | None, lifetime_seconds: int) -> Any:
                """Stub for scan_box.open_box: records what it was opened on and yields the box fake."""
                _opened.append((provider, source))
                yield _box

            with _patch.object(scan_box, "open_box", _open_box):
                _rep = await run_repo_scan(_fake, "t", tools=["eslint-security", "checkov"], root=_rt)
            assert _opened == [(_fake, _rt)], _opened
            assert sorted(f.file for f in _rep.findings) == ["infra/main.tf", "src/vendor/v.js"], [f.file for f in _rep.findings]
            assert _rep.ignored_prefixes == frozenset() and _rep.summary()["gating_count"] == 2
            assert all(_rt not in f.finding_key and _bt not in f.finding_key for f in _rep.findings)
            _tool_runs = [c for c in _box.commands if "eslint.js --no-config-lookup" in c or "checkov --directory" in c]
            assert len(_tool_runs) == 2 and all(f"cd {_bt} && " in c and c.startswith("env -u ") for c in _tool_runs), _tool_runs
            async def _root_scan_users_and_reads() -> None:
                """Second half of the root-scan check: the sandbox runs no box tool and makes no output dir for one,
                tools run as agent:verify, version probes run as the platform from /, output is read back as the
                agent, and a box that cannot start fails its tools instead of raising."""
                assert not [c for c in _fake.commands if "agent-work" in c or "--version" in c], _fake.commands
                assert {_box.who[c] for c in _tool_runs} == {"agent:verify"}
                _versions = [c for c in _box.commands if "--version" in c]
                assert _versions, _box.commands
                assert {_box.who[c] for c in _versions} == {"platform"}, _versions
                assert all("cd / && " in c for c in _versions), _versions
                assert {_box.who[c] for c in _box.commands if c.startswith("cat ")} == {"agent:verify"}, "reads as the agent (R5)"
                assert {_box.who[c] for c in _box.commands if c.startswith("rm -f -- ")} == {"agent"}
                assert _fake.who["git rev-parse HEAD 2>/dev/null"] == "platform"

                @asynccontextmanager
                async def _no_box(*_a: Any, **_k: Any) -> Any:
                    """Stub for scan_box.open_box when Docker refuses the box."""
                    raise RuntimeError("scan box: starting the scan box failed (exit 125): no such image")
                    yield  # pragma: no cover -- makes this a generator

                _here = _Fake()
                with _patch.object(scan_box, "open_box", _no_box):
                    _failed = await run_repo_scan(_here, "t", tools=["checkov", "wcag-contrast"])
                _status = {t["name"]: (t["status"], t["notes"]) for t in _failed.tools}
                assert _status["checkov"][0] == "failed", _status
                assert "no such image" in _status["checkov"][1], _status
                assert "checkov" in _failed.summary()["degraded"], _status
                assert any("wcag-contrast.json" in c for c in _here.commands), "the sandbox's own tools still run"

                async def _live_tree_check() -> None:
                    """Checks the live-tree scan: output dirs are the agent's own, builds and restores run as the
                agent, and no bare python3 reaches the platform."""
                    # Live tree: the output dirs are the agent's own; a build or restore runs as the agent
                    # itself (its code runs), never in verify mode; a bare python3 never reaches the platform.
                    _live = _Fake()
                    await run_repo_scan(_live, "t", tools=["dotnet-docs", "wcag-contrast", "unhandled-subscribe"])
                    assert _live.who["mkdir -p agent-work agent-work/jscpd"] == "agent"
                    _runs = {c: w for c, w in _live.who.items() if "> agent-work/" in c and not c.startswith("rm ")}
                    assert sorted(_runs.values()) == ["agent", "agent:verify", "agent:verify"], _runs
                    assert next(w for c, w in _runs.items() if "dotnet build" in c) == "agent"
                    assert all(_live.who[c] == "agent:verify" for c in _live.commands if "find . " in c), "applicability probes read the tree"
                    assert {s.runs_as for s in TOOLS} == {"agent:verify", "agent"}
                    def _live_tree_locks_and_runners() -> None:
                        """Second half of the live-tree check: tree-building tools (dotnet-docs, outdated) run as the agent and hold the tree-build lock, and the checks after it."""
                        assert {s.name for s in TOOLS if s.runs_as == "agent"} == {"dotnet-docs", "outdated"}, "only builds and restores"
                        # A tool that writes the tree's build output holds the sandbox's tree-build lock, in turn with
                        # the coverage run (thread ecb28cdf), and its exec's limit covers the lock wait. A tool that
                        # only reads the tree runs exactly as before.
                        assert {s.name for s in TOOLS if s.builds_tree} == {"dotnet-docs", "outdated"}
                        # Every locker is uid agent (any launcher mode), so one uid creates and opens the lock file
                        # and fs.protected_regular never applies (tree_build_lock). A tree-building tool run as vscode
                        # would break that.
                        assert all(s.runs_as.startswith("agent") for s in TOOLS if s.builds_tree), [(s.name, s.runs_as) for s in TOOLS]
                        _limit = workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS
                        _docs, _docs_limit = with_tree_build_lock(TOOLS_BY_NAME["dotnet-docs"].command, _limit)
                        assert _live.limits.get(tool_shell(_docs)) == _docs_limit > _limit, _live.limits
                        for _name in ("unhandled-subscribe", "wcag-contrast"):
                            assert _live.limits.get(tool_shell(TOOLS_BY_NAME[_name].command)) == _limit, (_name, _live.limits)
                        assert [c for c in _live.commands if FLOCK in c] == [tool_shell(_docs)], "only the build takes the lock"
                    return _live_tree_locks_and_runners()
                def _tool_table_check() -> None:
                    """Checks every tool's command and version probe against the platform refusals and the absolute
                root-owned binary paths."""
                    for _spec in TOOLS:  # every version probe passes the platform refusals
                        sandbox_command(_version_shell(_spec), runs_as="platform")
                    # Each scanner and its version probe name the root-owned binary by absolute path (bandit's and
                    # eslint's commands are quick_scan's own (sandbox-copied); the builds run the agent's toolchain).
                    _bin_of = {"semgrep-platform": "semgrep", "nosem": "grep", "git-churn": "git", "wcag-contrast": "python3",
                               "unhandled-subscribe": "python3", "design-colors": "python3", "responsive-widths": "python3"}
                    assert all(p.startswith(_ROOT_OWNED_BIN_PREFIXES) for p in _BIN.values()), _BIN
                    for _spec in TOOLS:
                        if _spec.runs_as == "agent:verify" and _spec.name not in ("bandit", "eslint-security"):
                            assert _BIN[_bin_of.get(_spec.name, _spec.name)] + " " in _spec.command, (_spec.name, _spec.command[:80])
                        if _spec.name not in ("outdated", "eslint-security"):
                            assert _spec.version_command.startswith(_ROOT_OWNED_BIN_PREFIXES), (_spec.name, _spec.version_command)

                await _live_tree_check()
                _tool_table_check()
            return await _root_scan_users_and_reads()

        asyncio.run(_root_scan_check())

        # --- cancel_background_refresh: the final measurement's guard against a racing refresh ------
        async def _cancel_check() -> None:
            """Checks cancel_background_refresh: an in-flight refresh is cancelled and dropped, nothing in
            flight is a no-op, and the caller's own cancellation is never swallowed."""
            started = asyncio.Event()

            async def _slow() -> None:
                """A refresh body that signals it started and then waits an hour."""
                started.set()
                await asyncio.sleep(3600)

            _BACKGROUND_REFRESH["t-cancel"] = asyncio.create_task(_slow())
            await started.wait()
            task = _BACKGROUND_REFRESH["t-cancel"]
            await cancel_background_refresh("t-cancel")
            assert task.cancelled() and "t-cancel" not in _BACKGROUND_REFRESH
            await cancel_background_refresh("t-none")  # nothing in flight: a no-op

            # The caller's own cancellation is never swallowed while it waits for the refresh to stop.
            async def _slow_to_stop() -> None:
                """A refresh body that signals it started and takes a moment to wind down when cancelled."""
                started.set()
                try:
                    await asyncio.sleep(3600)
                except asyncio.CancelledError:
                    await asyncio.sleep(0.05)  # a refresh that takes a moment to wind down
                    raise

            started.clear()
            _BACKGROUND_REFRESH["t-outer"] = refresh = asyncio.create_task(_slow_to_stop())
            await started.wait()
            outer = asyncio.create_task(cancel_background_refresh("t-outer"))
            await asyncio.sleep(0.01)  # outer is now waiting on the refresh
            outer.cancel()
            await asyncio.wait({outer})
            assert outer.cancelled(), "the caller's cancel must propagate"
            await asyncio.wait({refresh})

        asyncio.run(_cancel_check())

        # --- C2 (O1): the background scan and the display refresh can outlive the graph run that kicked
        # them, so each body runs under this process's beat on the thread (a scratch beat dir) ----------
        import sys

        module = sys.modules[__name__]
        held: list[tuple[str, bool]] = []

        async def _scan_body(_provider: Any, thread_id: str, **_kw: Any) -> tuple[str, dict[str, Any]]:
            """Stand-in for the background scan body that records whether the thread's heartbeat is held."""
            held.append(("scan", thread_id.lower() in run_activity._beating))
            return "report", {}

        async def _allowlist() -> tuple[tuple[str, ...], tuple[str, ...]]:
            """Stand-in for the org gitleaks allowlist that records whether the refresh holds the thread's
            heartbeat."""
            held.append(("refresh", "t-c2" in run_activity._beating))
            return (), ()

        async def _refresh_body(*_a: Any, **_k: Any) -> str:
            """Stand-in for the refresh scan that returns a marker."""
            return "refreshed"

        async def _c2() -> None:
            """Starts and collects a background scan and a refresh so the heartbeat records can be checked."""
            start_background_scan("T-C2", object(), chat_provider="claude")
            background = pop_background_scan("T-C2")
            assert background is not None and await background == ("report", {})
            start_background_refresh("t-c2", object())
            await asyncio.wait({_BACKGROUND_REFRESH["t-c2"]})
            assert pop_finished_refresh("t-c2") == "refreshed"

        with tempfile.TemporaryDirectory() as beats, patch.object(run_activity, "_HEARTBEAT_DIR", Path(beats)), \
                patch.object(module, "_scan_with_coverage", _scan_body), patch.object(module, "org_gitleaks_allowlist", _allowlist), \
                patch.object(module, "run_repo_scan", _refresh_body):
            asyncio.run(_c2())
        assert held == [("scan", True), ("refresh", True)] and not run_activity._beating, held

        print("repo_scan self-check: all assertions passed")
    _s09_root_mode_drops_every_any_de()


if __name__ == "__main__":
    _demo()
