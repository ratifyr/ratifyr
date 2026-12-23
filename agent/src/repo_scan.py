"""Deterministic repository health scan: one engine, several callers.

Runs a licence-vetted, offline tool set -- codescan's (BOX_TOOLS) as one `codescan scan` in a scan box
(sandbox/scan_box.py), and the sandbox's own git-churn, dotnet-docs and outdated (TOOLS) -- normalizes
every result into the one `Finding` vocabulary defined by codescan's sarif module, **deduplicates
across tools**, and assembles a single structured report suitable for a repo metrics/health dashboard.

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
ZAP (Apache-2.0) is not one of this scan's tools: it scans the RUNNING app, so the e2e stage runs it
in the appscan container (exit criterion 13), and its findings (category "dast") stay out of this
report and Code Health;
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
import hashlib
import json
import logging
import os
import re
import shlex
import time
import types
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

from langchain_core.runnables import RunnableConfig

from . import config as workflow_config
from . import run_activity
from codescan import sast_parsers
# codescan's scan core and Code Health scorer (ratifyr/images, MIT; the ratifyr-codescan package): the scanner
# parsers, deduplication, path rules, gating, scan-policy application, the scanners' commands and health_score live
# there and nowhere else; this module keeps ratifyr's own checks and runs the scan: codescan's CLI in a scan box
# for codescan's tools, this module's runner in the sandbox for the rest. codescan reads its settings and the
# image's install facts through config.py's binding (codescan.settings.bind).
from codescan import settings as codescan_settings
from codescan import tools as codescan_tools
from codescan.settings import RATIFYR_TUNED
from codescan.core import (
    DESIGN_STATIC_RULES, ParseResult, SONARJS_MAINTAINABILITY_RULES, ToolSpec, _CVE_RE, _TOOL_ENV_STRIP,
    _assemble_metrics, _extract_db_version, _norm_path, _unusable_output, canonical_advisory_id,
    code_health_findings, cvss3_base_score, dedupe, direct_dependency_names, is_advisory_rule, is_bypass_test_path,
    is_gating, is_non_application_path, is_transitive_dependency_file, nested_non_application_dirs,
    non_application_dirs, normalize_tier, parse_bandit, parse_checkov, parse_eslint, parse_gitleaks,
    parse_interrogate, parse_jscpd, parse_lizard, parse_osv, parse_scc, parse_semgrep, parse_syft, parse_trivy,
    risk_accepted_reason, sbom_ancestry, scan_policy_rows, severity_from_score, sort_findings, stable_id,
    tool_shell, uninstallable_lock_packages
)
from codescan.health import measure as health_measure
from codescan.health import (
    HEALTH_DIMENSION_NAMES, HEALTH_SCORE_VERSION, _SECURITY_TOOL_NAMES, _graded_tallies, _health_weights,
    health_score, kloc_from_metrics
)
from codescan.rules import is_platform_artifact_rule
from codescan.scores import scan_data_status, vulnerability_data_as_of
from codescan.rules import is_bypass_rule as is_bypass_rule  # read as repo_scan.is_bypass_rule (exit_criteria, exit_nodes, ...)
# Read by other modules as repo_scan.<name> (exit_criteria, report_scores, design_tokens_gate, repo_scan_policy,
# code_health, test_coverage_gate), and by this module's self-check.
from codescan.core import BYPASS_RULE_IDS as BYPASS_RULE_IDS, BYPASS_RULE_INCLUDES as BYPASS_RULE_INCLUDES
from codescan.core import PLATFORM_ARTIFACT_RULE_IDS as PLATFORM_ARTIFACT_RULE_IDS, PLATFORM_RULES_DIR as PLATFORM_RULES_DIR
from codescan.core import is_platform_data_path as is_platform_data_path, parse_design_static as parse_design_static
from codescan.core import parse_nosem as parse_nosem, parse_semgrep_platform as parse_semgrep_platform
from codescan.core import parse_unhandled_subscribe as parse_unhandled_subscribe, parse_wcag_contrast as parse_wcag_contrast
from codescan.core import unfiltered_root as unfiltered_root, _NON_APPLICATION_DIR_NAMES as _NON_APPLICATION_DIR_NAMES
from codescan.core import QUALITY_CATEGORIES as QUALITY_CATEGORIES, _BYPASS_TEST_DIR_GLOBS as _BYPASS_TEST_DIR_GLOBS
from codescan.core import _BYPASS_TEST_FILE_GLOBS as _BYPASS_TEST_FILE_GLOBS, apply_scan_policy as apply_scan_policy
from codescan.health import SECURITY_GRADING_CATEGORIES as SECURITY_GRADING_CATEGORIES, _density_score as _density_score
from ratifyr_report import redaction
from ratifyr_report.sarif import Finding
from ratifyr_report.severity import SEVERITY_ORDER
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

# Fresher vulnerability data (sandbox/scan_data.py): the scan box's read-only scan-data volume once a
# refresh has filled it, else the scan image's baked copy (codescan's own folders). Chosen by presence where
# the scanner runs -- never by container env -- so the box's scanners and the Code Health cache key
# (code_health._platform_data_line) read the same database. Shell text: the box's codescan run gets it
# verbatim (box_env) and interpolates it into the tools' shell commands.
_SCAN_DATA_CURRENT = "/opt/aidw/scandata/current"


def _scan_data_dir(subdir: str, baked: str) -> str:
    """Shell text for a scanner's data directory, expanded where the scanner runs. Pure."""
    fresh = f"{_SCAN_DATA_CURRENT}/{subdir}"
    return f'"$([ -d {fresh} ] && echo {fresh} || echo {baked})"'


OSV_DB_DIR_SH = _scan_data_dir("osv-db", codescan_settings.OSV_DB_DIR)
TRIVY_DB_DIR = _scan_data_dir("trivy-cache", codescan_settings.TRIVY_DB_DIR)

# Thresholds -- centralized into config.py during the Org Settings migration (this file is
# agent-side-only, not one of the sandbox-copied "pure" modules, so its settings are safe for
# the live per-session tier). MAX_DUPLICATION_PERCENT was previously TWO independent declarations
# (this file's own QUALITY_MAX_DUPLICATION_PERCENT and metrics_nodes.py's own
# MAX_DUPLICATION_PERCENT) -- unified onto this file's env var name since it's the one the primary
# scan-time gate already used. REPO_SCAN_COVERAGE_TIMEOUT_SECONDS was a second, independent read of
# the SAME env var config.py's own TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS already reads -- collapsed
# to that one setting, not renamed (same env var name either way).


# ------------------------------------------------------------------------------------------------
# Pure half -- no sandbox, no I/O, self-checked at the bottom of this module.
# ------------------------------------------------------------------------------------------------


# --- severity normalization -------------------------------------------------------------------


# --- parsers ----------------------------------------------------------------------------------
# Every parser has the same signature: raw tool output -> (findings, metrics fragment). A parser
# never raises on malformed input; it returns what it could read. `run_repo_scan` records the tool
# as `failed` when nothing came back at all.


# The platform pack (PLATFORM_ARTIFACT_RULE_IDS, BYPASS_RULE_INCLUDES/IDS at PLATFORM_RULES_DIR) and the platform
# pass's parser (parse_semgrep_platform) are codescan's, imported above; _demo pins both to the pack's yaml.
# The no_auth_bypass pack's own file, which gates/test_coverage_gate.py runs by itself; the scan image carries it.
BYPASS_RULES_FILE = f"{PLATFORM_RULES_DIR}/auth-bypass.yaml"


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


# --- report assembly --------------------------------------------------------------------------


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
    # codescan's scorer (health.measure: tallies, security-tool coverage, the stripped legs) over the code_health
    # tools' runs; its result's "version" is codescan's stamp, which this dict never carried.
    doc = health_measure(findings, [t for t in report.tools if t.get("name") in static_tools], report.metrics)
    return {k: v for k, v in doc.items() if k != "version"}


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


# The sandbox tools' binaries, by ABSOLUTE path (Auth Phase 3a, R2/R13): a scan and its version probe never
# look a name up on a PATH something else could answer on. Image facts, not tunables.
_GIT, _DOTNET = "/usr/bin/git", "/usr/bin/dotnet"
# codescan's CLI in the scan image (sandbox/scan_box.py), which runs every box tool.
CODESCAN_CLI = "/opt/ratifyr/codescan/bin/codescan"

_DOTNET_PROJECT_PROBE = (
    "find . -maxdepth 4 \\( -name '*.sln' -o -name '*.csproj' \\) "
    "-not -path '*/obj/*' -not -path '*/node_modules/*' -print -quit | grep -q ."
)


def _build_git_churn_command(churn_window_days: int | None = None) -> str:
    """The git-churn ToolSpec's own `command`. Extracted into a function -- rather than a static
    f-string -- so run_repo_scan can rebuild it per-scan against config.py's live
    CHURN_WINDOW_DAYS; called with no arguments, this reads that live value itself."""
    if churn_window_days is None:
        churn_window_days = workflow_config.CHURN_WINDOW_DAYS
    return (
        f"{_GIT} log --no-merges --numstat --format=C%x7C%H%x7C%an%x7C%aI "
        f"--since={churn_window_days}.days.ago > agent-work/git-churn.txt"
    )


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


# The box tools: codescan's ratifyr profile -- the static tools that neither run repository code nor need an
# install, so a read-only copy of the files is all they need. They run as one `codescan scan` in a scan box
# (sandbox/scan_box.py); codescan's image holds their binaries, rule packs and baked data, offline by
# construction (the databases are baked at its build, or refreshed into the scan-data volume,
# sandbox/scan_data.py).
BOX_TOOLS: frozenset[str] = frozenset(spec.name for spec in codescan_tools.PROFILES["ratifyr"])

# The sandbox tools: they need the workspace's toolchain, its .git or a build.
# ONE deliberate exception to "offline": `outdated` (bottom of the tuple) asks the live registries which
# packages have newer releases -- staleness cannot be measured offline. It is strictly fail-open,
# excluded from content_hash, and NOT in any profile: only metrics_compute_node opts into it.
TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "git-churn", "n/a", True,
        _build_git_churn_command(),
        "agent-work/git-churn.txt", parse_git_churn, f"{_GIT} --version",
    ),
    ToolSpec(
        # "n/a" license, like git-churn above: this invokes the .NET SDK's own Roslyn compiler, not
        # a separate vetted dependency.
        "dotnet-docs", "n/a", True,
        "mkdir -p agent-work && dotnet build --no-incremental "
        "/p:GenerateDocumentationFile=true /p:TreatWarningsAsErrors=false /p:WarningLevel=9999 "
        "> agent-work/dotnet-docs.txt",
        "agent-work/dotnet-docs.txt", parse_dotnet_docs, f"{_DOTNET} --version",
        applies=_DOTNET_PROJECT_PROBE,
        runs_as="agent",  # a build: it runs the repo's MSBuild targets
        builds_tree=True,  # `--no-incremental` rewrites every project's bin/obj
        # A failed build (exit 1) counts only the warnings it reached: failed, never a partial
        # count. MSB1003 -- no project or solution file at the root to build (projects only below
        # it) -- is nothing to measure here.
        nothing_to_scan_marker="MSB1003",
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

# Every tool by name: codescan's ratifyr specs (their licence and permissive flag; the commands are the
# image's, never run from here) and the sandbox's. config.py's scan-policy binding reads the names
# (codescan's KNOWN_SCAN_TOOLS).
TOOLS_BY_NAME: dict[str, ToolSpec] = {
    **{spec.name: spec for spec in codescan_tools.PROFILES["ratifyr"]}, **{spec.name: spec for spec in TOOLS},
}

PROFILES: dict[str, tuple[str, ...]] = {
    "quality": ("scc", "lizard", "jscpd", "interrogate", "dotnet-docs"),
    "security": ("semgrep", "semgrep-platform", "trivy", "gitleaks", "osv-scanner", "checkov", "bandit", "eslint-security"),
    # `outdated` is deliberately NOT in "full": start_background_refresh runs "full" after every
    # commit_all, and a networked registry probe per code commit would both hammer the registry
    # and make the streamed health score flicker as the dependencies subscore blinks in and out.
    # `nosem` is not in "full" either: it reports comments for the Code Health section only.
    "full": (*(spec.name for spec in codescan_tools.PROFILES["ratifyr"] if spec.name != "nosem"), "git-churn", "dotnet-docs"),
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

# Tools whose only output is measurement, skipped entirely when a gate caller passes
# include_metrics=False.
METRIC_ONLY_TOOLS = frozenset({"scc", "git-churn", "dotnet-docs", "syft", "outdated"})


def select_tools(profile: str, tools: Sequence[str] | None, include_metrics: bool) -> tuple[list[str], list[ToolSpec]]:
    """The tools to run, split by where they run: (the box tools' names, the sandbox tools' specs) -- the
    named tools, else the profile's (full when unknown), minus the metric-only tools unless metrics are
    wanted. Raises ValueError naming unknown tools."""
    names = list(tools) if tools else list(PROFILES.get(profile, PROFILES["full"]))
    if not include_metrics:
        names = [n for n in names if n not in METRIC_ONLY_TOOLS]
    unknown = [n for n in names if n not in TOOLS_BY_NAME]
    if unknown:
        raise ValueError(f"unknown tool(s): {unknown}")
    return [n for n in names if n in BOX_TOOLS], [TOOLS_BY_NAME[n] for n in names if n not in BOX_TOOLS]


# ------------------------------------------------------------------------------------------------
# Sandbox-I/O half
# ------------------------------------------------------------------------------------------------


def _version_shell(spec: ToolSpec) -> str:
    """A tool's `--version` probe, run as the PLATFORM (R13: the toolchain digest is the root-owned
    binaries' own word, which the agent can't swap) -- from `/`, never the tree: a tool reads config
    from its cwd even for --version (a global.json can point `dotnet` at an SDK the agent wrote, which
    vscode would then run). Pure."""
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


_TOOLCHAIN_SPLIT = "--- codescan version ---"


async def toolchain_lines(probe_box: Any, thread_id: str) -> list[str]:
    """The toolchain half of the Code Health cache key, from a probe box (scan_box.open_box with
    source=None) in one exec: `codescan tools` (`<tool> <version>` per scanner, sorted) and one
    `codescan-version <manifest>` line (`codescan version`: the image, its build time, its rule packs and
    its baked databases' dates), whitespace-collapsed. `["codescan missing"]` when the probe fails."""
    command = f"{CODESCAN_CLI} tools && echo {shlex.quote(_TOOLCHAIN_SPLIT)} && {CODESCAN_CLI} version"
    result = await _probe_tool_version_with_retry(probe_box, thread_id, command)
    tools_text, split, version_text = (result.stdout or "").partition(_TOOLCHAIN_SPLIT)
    lines = sorted(" ".join(line.split()) for line in tools_text.splitlines() if line.strip())
    manifest = " ".join(version_text.split())
    if not (result.ok and split and lines and manifest):
        return ["codescan missing"]
    return [*lines, f"codescan-version {manifest}"]


def _env_text(value: Any) -> str:
    """A setting's value as the environment text codescan's parser reads back: a set as sorted
    comma-separated names, anything else as str(). Pure."""
    if isinstance(value, (set, frozenset, list, tuple)):
        return ",".join(sorted(str(v) for v in value))
    return str(value)


def box_env() -> dict[str, str]:
    """The `docker exec -e` env of the box's codescan run, read live: every codescan setting ratifyr tunes
    (codescan.settings.RATIFYR_TUNED, through config.py's binding), the OSV and trivy database folders as
    the scan-data shell text (the fresher volume when a refresh filled it, else the image's baked copy;
    codescan interpolates it into the tools' shell commands), and the per-tool time limit
    (REPO_SCAN_TOOL_TIMEOUT_SECONDS, as codescan's CODESCAN_TOOL_TIMEOUT_SECONDS)."""
    env = {var: _env_text(getattr(codescan_settings, name)) for name, var in RATIFYR_TUNED.items()}
    env[RATIFYR_TUNED["OSV_DB_DIR"]] = OSV_DB_DIR_SH
    env[RATIFYR_TUNED["TRIVY_DB_DIR"]] = TRIVY_DB_DIR
    env["CODESCAN_TOOL_TIMEOUT_SECONDS"] = str(int(workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS))
    return env


def codescan_command(
    box_tools: Sequence[str], *, root_mode: bool, gitleaks_extra_stopwords: Sequence[str] = (),
    gitleaks_extra_allow_paths: Sequence[str] = (),
) -> str:
    """The box's one exec: `codescan scan` over the box's tree with the ratifyr profile, only `box_tools`,
    JSON on stdout and progress lines on stderr. syft's SBOM to the box's tmpfs (`--sbom`); the org's
    gitleaks allowlist when it has entries and gitleaks runs; semgrep-platform over every path (R119,
    `--platform-tree`): the commit's unfiltered twin in root mode (scan_box.TREE_FULL), the live tree's
    whole snapshot otherwise -- codescan's own copy drops the root-level non-application folders. The tree is
    the exact file set (`--resolved-tree`): ratifyr resolved it (the commit, or the live tree's snapshot), so
    codescan neither runs git nor reads a .gitignore in it. No `--policy`: ratifyr applies its scan policy to
    raw_findings itself. Pure."""
    from .sandbox import scan_box  # local: keeps the pure half importable without the sandbox package

    argv = [CODESCAN_CLI, "scan", scan_box.TREE, "--profile", "ratifyr", "--tools", ",".join(box_tools),
            "--format", "json", "--progress", "--resolved-tree"]
    if "syft" in box_tools:
        argv += ["--sbom", f"{scan_box.TREE}/{_BOX_SBOM}"]
    if "gitleaks" in box_tools:
        argv += [arg for word in gitleaks_extra_stopwords for arg in ("--gitleaks-stopword", word)]
        argv += [arg for path in gitleaks_extra_allow_paths for arg in ("--gitleaks-allow-path", path)]
    if "semgrep-platform" in box_tools:
        argv += ["--platform-tree", scan_box.TREE_FULL if root_mode else scan_box.TREE]
    return shlex.join(argv)


# Where the box's codescan run writes syft's SBOM: its tmpfs, under the box's tree.
_BOX_SBOM = "agent-work/sbom.json"


@dataclass(frozen=True)
class _BoxRun:
    """What the box's codescan run gave: findings (codescan's raw_findings), its metrics, one run record per
    box tool, the direct dependency names its licence rule read (None when it read none), the duplicates
    it collapsed, syft's SBOM (None unless syft ran clean) and lizard's highest CCN per file (None when
    lizard did not run), for the churn hotspots."""
    findings: list[Finding]
    metrics: dict[str, Any]
    tool_runs: list[dict[str, Any]]
    direct_dependencies: frozenset[str] | None = None
    deduped: int = 0
    sbom_raw: str | None = None
    complexity_by_path: dict[str, Any] | None = None


def _failed_box_run(box_tools: Sequence[str], notes: str) -> _BoxRun:
    """Every box tool failed with `notes`: nothing measured (degrade, never raise)."""
    return _BoxRun([], {}, [{**_run_record(TOOLS_BY_NAME[n]), "status": "failed", "notes": notes} for n in box_tools])


def _box_result(doc: Any) -> _BoxRun:
    """codescan's JSON document as a _BoxRun (no SBOM yet). Raises KeyError, TypeError or ValueError on a
    document that is not codescan's. complexity_by_path is read with .get: codescan 1.2.0 has no such field."""
    findings = [
        Finding(**{**entry, "aliases": tuple(entry.get("aliases") or ()), "sources": tuple(entry.get("sources") or ())})
        for entry in doc["raw_findings"]
    ]
    direct, by_path = doc.get("direct_dependencies"), doc.get("complexity_by_path")
    return _BoxRun(findings, dict(doc["metrics"]), [dict(run) for run in doc["tools"]],
                   frozenset(direct) if direct else None, int(doc["summary"]["deduped"]),
                   complexity_by_path=dict(by_path) if by_path else None)


def _codescan_stderr(stderr: str, thread_id: str) -> str:
    """codescan's stderr minus its progress lines, masked: the shapes of secrets and this session's known
    values never reach a run record."""
    text = "\n".join(line for line in stderr.splitlines() if not line.startswith('{"event"')).strip()
    return redaction.mask_known(redaction.redact_text(text), redaction.secrets_for(thread_id)) or "(no output)"


async def _run_box(
    box: Any, thread_id: str, box_tools: Sequence[str], *, root_mode: bool,
    gitleaks_extra_stopwords: Sequence[str] = (), gitleaks_extra_allow_paths: Sequence[str] = (),
) -> _BoxRun:
    """Runs the box tools as one `codescan scan` in `box` and reads its JSON -- whatever the exit code: 1 is
    codescan's own gate, 2 with a document a degraded tool (its record says "failed"). No document (a usage
    error, a crash, the time limit) fails every box tool with the masked stderr. Reads syft's SBOM from the
    box before it goes."""
    limit = int(workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS)
    if gitleaks_extra_stopwords or gitleaks_extra_allow_paths:
        logger.info("repo_scan: gitleaks running with a non-default org allowlist (%d extra stopword(s), "
                    "%d extra allow-path(s))", len(gitleaks_extra_stopwords), len(gitleaks_extra_allow_paths))
    result = await box.exec_in_sandbox(
        thread_id, codescan_command(box_tools, root_mode=root_mode, gitleaks_extra_stopwords=gitleaks_extra_stopwords,
                                    gitleaks_extra_allow_paths=gitleaks_extra_allow_paths),
        # ponytail: every tool's limit end to end, as if none ran at the same time.
        runs_as="agent:verify", timeout_seconds=limit * (len(box_tools) + 1), env=box_env(),
    )
    try:
        box_run = _box_result(json.loads(result.stdout or ""))
    except (ValueError, KeyError, TypeError, AttributeError):
        notes = f"codescan exited {result.returncode} with no result: {_codescan_stderr(result.stderr or '', thread_id)}"
        logger.warning("repo_scan: the box's codescan run failed for thread %s: %s", thread_id, notes)
        return _failed_box_run(box_tools, notes)
    if any(run.get("name") == "syft" and run.get("status") == "ok" for run in box_run.tool_runs):
        sbom = await box.exec_in_sandbox(thread_id, f"cat {_BOX_SBOM}", runs_as="agent:verify")
        box_run = replace(box_run, sbom_raw=sbom.stdout if sbom.ok else None)
    return box_run


def _with_live_commands(selected: list[ToolSpec]) -> list[ToolSpec]:
    """`selected` with git-churn's command rebuilt now: its --since interpolates config.py's live
    CHURN_WINDOW_DAYS, and TOOLS is built once at import time."""
    return [replace(spec, command=_build_git_churn_command()) if spec.name == "git-churn" else spec for spec in selected]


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
    """Runs the selected tools and returns one deduplicated report: BOX_TOOLS as one `codescan scan` in a
    scan box (sandbox/scan_box.py) holding a read-only copy of the tree -- the extraction at `root`, else
    the live tree's committable files -- and every other tool (TOOLS) in the sandbox, at the same time. A
    box that cannot start fails its tools (status "failed", the reason in their notes), like any tool that
    cannot run. `box`: one the caller already opened on this scan's tree (code_health, under its agent
    sweep), used instead.

    codescan prepares its own copy of the box's tree (the root-level non-application rule, D1), strips the
    tree from every path, drops licence findings for packages the lockfile cannot install here and reads
    the direct dependencies; its raw_findings (deduplicated, before Code Health's filter and any policy)
    are this report's box findings. `root` (code_health.extract_commit's clean extraction of one commit):
    the sandbox tools run `cd <root> &&` with their output in `<root>/agent-work/`, and the report
    carries `ignored_prefixes=frozenset()` -- is_non_application_path's root rule. The SBOM still lands
    at SBOM_PATH in the live repo, as for every scan.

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
    default to empty, today's exact behavior; passed to codescan only when gitleaks runs.
    """
    from .code_health import platform_written_paths  # local: code_health imports this module

    box_tools, sandbox_specs = select_tools(profile, tools, include_metrics)
    sandbox_specs = _with_live_commands(sandbox_specs)
    async with contextlib.AsyncExitStack() as stack:
        box_error = ""
        if box is None and box_tools:
            box, box_error = await _open_scan_box(stack, provider, thread_id, box_tools, root)

        async def boxed() -> _BoxRun:
            """The box tools' run, or each failed with why there is no box."""
            if not box_tools:
                return _BoxRun([], {}, [])
            if box is None:
                return _failed_box_run(box_tools, box_error or "no scan box")
            return await _run_box(box, thread_id, box_tools, root_mode=root is not None,
                                  gitleaks_extra_stopwords=gitleaks_extra_stopwords,
                                  gitleaks_extra_allow_paths=gitleaks_extra_allow_paths)

        box_run, (findings, fragments, tool_runs) = await asyncio.gather(
            boxed(), _run_sandbox_tools(provider, thread_id, sandbox_specs, root))

    eval_result = await _eval_layer(provider, thread_id, browser_outcomes) if include_eval else {}

    if scan_policy is None:
        # The repository's declared scopes (repo_scan_policy), by the session this thread is; a caller
        # that already read them for its cache digest (code_health) passes them. () on any failure.
        from . import repo_scan_policy  # local: keeps this module's own import graph unchanged

        scan_policy = await repo_scan_policy.scopes_for_thread(thread_id)
    deduped, collapsed = dedupe(drop_platform_written([*box_run.findings, *findings], platform_written_paths()))
    report = ScanReport(
        direct_dependencies=box_run.direct_dependencies,
        ac_verification=eval_result.get("ac_verification"),
        ac_execution=eval_result.get("ac_execution"),
        findings=tuple(deduped),
        # codescan's own join: lizard's CCN per file (the box's) against git-churn's files (the sandbox's).
        metrics=_assemble_metrics([
            box_run.metrics,
            *([{"complexity": {"_by_path": box_run.complexity_by_path}}] if box_run.complexity_by_path else []),
            *fragments,
        ]),
        tools=tuple(sorted([*box_run.tool_runs, *tool_runs], key=lambda t: t["name"])),
        repo=await _repo_facts(provider, thread_id),
        deduped_count=box_run.deduped + collapsed,
        ignored_prefixes=frozenset() if root is not None else None,
        scan_policy=tuple(dict(s) for s in scan_policy),
    )

    await _persist_scan_artifacts(provider, thread_id, report, box_run.sbom_raw, report_path)
    return report


async def _open_scan_box(
    stack: contextlib.AsyncExitStack, provider: Any, thread_id: str, box_tools: Sequence[str], root: str | None,
) -> tuple[Any, str]:
    """The scan box for this scan's box tools, entered on `stack`, on the extraction at `root` or the live
    tree: (box, "") or (None, why it did not start)."""
    from .sandbox import scan_box

    try:
        return await stack.enter_async_context(scan_box.open_box(
            provider, thread_id, source=root or "live",
            # ponytail: every tool's limit end to end, as if none ran at the same time; the box is
            # removed when the scan ends, this only bounds one a crashed agent leaves behind.
            lifetime_seconds=int(workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS) * (len(box_tools) + 2),
        )), ""
    except Exception as exc:  # noqa: BLE001 -- a scan degrades, never raises (run_repo_scan's docstring)
        logger.warning("repo_scan: no scan box for thread %s: %s", thread_id, exc)
        return None, f"the scan box did not start: {exc}"


async def _prepare_output_dirs(provider: Any, thread_id: str, root: str | None) -> None:
    """Creates agent-work/ where the sandbox tools write. In root mode the extraction is the platform's and
    read-only to the agent (code_health.extract_commit), so its output dir -- the one place the agent-run
    tools write -- is made by the platform, group aidw and group-writable (R3); on the live tree the agent
    makes it."""
    if root is not None:
        out = shlex.quote(f"{root}/agent-work")
        await provider.exec_in_sandbox(
            thread_id, f"mkdir -p {out} && chgrp aidw {out} && chmod 2775 {out}", runs_as="platform",
        )
    else:
        await provider.exec_in_sandbox(thread_id, "mkdir -p agent-work", runs_as="agent")


async def _run_sandbox_tools(
    provider: Any, thread_id: str, selected: list[ToolSpec], root: str | None,
) -> tuple[list[Finding], list[dict[str, Any]], list[dict[str, Any]]]:
    """(findings, metric fragments, run records) from running every selected sandbox tool.

    Each tool is an independent exec writing its own agent-work/ output file, so they run
    concurrently. gather() preserves call order, so findings accumulate in `selected` order."""
    findings: list[Finding] = []
    fragments: list[dict[str, Any]] = []
    tool_runs: list[dict[str, Any]] = []
    if not selected:
        return findings, fragments, tool_runs
    await _prepare_output_dirs(provider, thread_id, root)
    for run, tool_findings, fragment in await asyncio.gather(*(_run_one(provider, thread_id, s, root=root) for s in selected)):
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

    # codescan names the design-static rules (core.DESIGN_STATIC_RULES); its design_static_checks emits these ids.
    from codescan import design_static_checks

    assert set(DESIGN_STATIC_RULES) == {design_static_checks.RULE_COLORS, design_static_checks.RULE_WIDTHS}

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
            # The pack files and their rule tests are codescan's (`codescan selftest`). Path: the later checks use it.
            from pathlib import Path

            assert BYPASS_RULES_FILE == f"{PLATFORM_RULES_DIR}/auth-bypass.yaml"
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
        def _sel(profile: str, tools: list[str] | None = None, metrics: bool = True) -> list[str]:
            """select_tools' names: the box tools', then the sandbox tools'."""
            boxed, sandboxed = select_tools(profile, tools, metrics)
            return [*boxed, *(spec.name for spec in sandboxed)]

        assert _sel("quality") == ["scc", "lizard", "jscpd", "interrogate", "dotnet-docs"]
        assert select_tools("quality", None, True)[0] == ["scc", "lizard", "jscpd", "interrogate"], "split by where they run"
        assert _sel("security") == ["semgrep", "semgrep-platform", "trivy", "gitleaks", "osv-scanner", "checkov", "bandit", "eslint-security"]
        assert "semgrep-platform" in _sel("full", None, False), "the live-tree scan runs the platform pass"
        def _s06_tool_selection() -> None:
            """Self-check, second half: select_tools profiles (explicit tools win; scc, git-churn, dotnet-docs and syft are full-profile only)."""
            assert _sel("full", ["jscpd"]) == ["jscpd"], "explicit tools= must win"
            for _metric_only in ("scc", "git-churn", "dotnet-docs", "syft"):
                assert _metric_only not in _sel("full", None, False), _metric_only
            assert "syft" in _sel("full"), "syft is full-profile-only, like git-churn"
            try:
                select_tools("full", ["nope"], True)
                raise AssertionError("unknown tool must raise")
            except ValueError:
                pass
            # Where each tool runs: codescan's ratifyr profile in the box, the rest in the sandbox; "full" is
            # every tool but nosem (Code Health only) and outdated (networked).
            assert {s.name for s in TOOLS} == {"git-churn", "dotnet-docs", "outdated"} and not BOX_TOOLS & {s.name for s in TOOLS}
            assert BOX_TOOLS == {*PROFILES["code_health"], "wcag-contrast", "design-colors", "responsive-widths", "unhandled-subscribe"}
            assert set(TOOLS_BY_NAME) == BOX_TOOLS | {s.name for s in TOOLS}
            assert set(PROFILES["full"]) == (BOX_TOOLS - {"nosem"}) | {"git-churn", "dotnet-docs"}

            # Licence bar: semgrep (both passes) is the one declared exception, and it must be declared.
            non_permissive = [t.name for t in TOOLS_BY_NAME.values() if not t.permissive]
            assert non_permissive == ["semgrep", "semgrep-platform"], non_permissive
            assert all("--config auto" not in t.command for t in TOOLS_BY_NAME.values()), "no network rule fetch"
        return _s06_tool_selection()
    _s06_delta()
    def _s07_the_platform_never_imports_a() -> None:
        """Self-check: the platform's own checks run isolated and offline, scan data and the version probe read
        the same database, and the vulnerability-data date and age notice."""
        nonlocal Path, _, _cmd, _dir_name, _nosem, _subscribe_findings
        # Fresher scan data (sandbox/scan_data.py): the box's codescan run reads both databases from the
        # scan-data volume when present, else the scan image's baked copy -- the shell text the Code Health
        # cache key hashes too (code_health._platform_data_line).
        _env = box_env()
        assert _env["AIDW_TRIVY_DB_DIR"] == TRIVY_DB_DIR and _env["AIDW_OSV_DB_DIR"] == OSV_DB_DIR_SH, _env
        assert "/opt/aidw/scandata/current/trivy-cache" in TRIVY_DB_DIR and "|| echo /opt/ratifyr/data/trivy)" in TRIVY_DB_DIR
        assert "/opt/aidw/scandata/current/osv-db" in OSV_DB_DIR_SH and "|| echo /opt/ratifyr/data/osv)" in OSV_DB_DIR_SH
        assert _env_text(frozenset({"b", "a"})) == "a,b" and _env_text(0.4) == "0.4" and _env_text(30) == "30"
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
            assert _name in PROFILES["full"] and _name in BOX_TOOLS and _name not in PROFILES["code_health"], _name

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

                # dotnet-docs: a failed build is failed, never a partial count; no project at the root is
                # nothing to measure (MSB1003, in the build log the run redirects into its report).
                assert (await status("dotnet-docs", 1, report="Program.cs(3,1): error CS1002: ; expected"))[0] == "failed"
                assert (await status("dotnet-docs", 1, report="MSBUILD : error MSB1003: Specify a project or solution file."))[0] == "not_applicable"
                # A tree build's own limit fires inside the tree-build lock (`timeout`'s 124): timed out, its
                # partial report never read -- the same verdict as the exec's limit firing.
                docs_timeout = await status("dotnet-docs", 124, report="Program.cs(3,1): warning CS1591: x")
                assert docs_timeout[0] == "failed" and "timed out after" in docs_timeout[1], docs_timeout

            asyncio.run(_exit_contract_check())

            import tempfile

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

        # The parsers' path rules: the live rule drops vendor/ at any depth (codescan applies the root rule in its box).
        assert parse_lizard("10,12,1,1,10,f@1-10@src/vendor/a.py,src/vendor/a.py,f,1,10\n10,2,1,1,10,g@1-10@src/a.py,src/a.py,g,1,10\n")[1]["complexity"]["functions_total"] == 1, "live rule drops vendor/"
        _leak = json.dumps([{"File": "src/dist/k.js", "RuleID": "github-pat", "StartLine": 1}])
        assert parse_gitleaks(_leak)[0] == [] and len(parse_gitleaks(_leak, ignored_prefixes=frozenset())[0]) == 1

        # tool_shell: credentials unset for the WHOLE compound command, inside `root` when given.
        from .sandbox.provider import runtime_auth_env
        for _prov in ("copilot", "claude"):
            assert {n for n, _ in runtime_auth_env(_prov, "t")} <= set(_TOOL_ENV_STRIP), _prov
        _line = shlex.split(tool_shell("a && b", root="/tmp/x y"))
        assert _line[0] == "env" and _line[1:5] == ["-u", "ANTHROPIC_API_KEY", "-u", "COPILOT_GITHUB_TOKEN"]
        assert _line[-4:] == ["sh", "-c", "cd '/tmp/x y' && a && b", "2>&1"], _line

        # run_repo_scan: the box tools run as ONE `codescan scan` in a scan box opened on the tree -- the
        # extraction in root mode, else the live tree -- and its JSON is read whatever the exit code; the
        # sandbox runs only git-churn, dotnet-docs and outdated. Every sandbox exec says who runs it (Auth
        # Phase 3a, R2) and passes sandbox_command (the classification and the platform refusals).
        from .code_health import EXTRACT_ROOT
        from .sandbox import scan_box
        from .sandbox.provider import sandbox_command

        def _cs_finding(key: str, tool: str, rule: str, severity: str, category: str, file: str) -> dict[str, Any]:
            """One raw_findings entry as codescan 1.2.0 writes it."""
            return {"finding_key": key, "tool": tool, "rule_id": rule, "severity": severity, "raw_severity": severity.upper(),
                    "file": file, "line": 2, "message": "m", "cwe": None, "status": "open", "category": category,
                    "title": rule, "end_line": None, "cve": None, "aliases": [], "package": None,
                    "severity_source": "native", "sources": [tool], "occurrences": 1}

        def _cs_run(name: str, status: str = "ok", notes: str = "") -> dict[str, Any]:
            """One tools[] entry as codescan 1.2.0 writes it."""
            return {"name": name, "license": TOOLS_BY_NAME[name].license, "permissive": TOOLS_BY_NAME[name].permissive,
                    "version": f"{name} 1.0", "db_version": None, "status": status, "exit_code": 0, "duration_ms": 5,
                    "findings": 0, "notes": notes}

        # A recorded codescan 1.2.0 run (bandit, gitleaks, nosem, scc, syft over a one-file Python tree whose one line
        # shells out and carries a nosem comment), trimmed to what is read, plus a finding in a file the
        # platform writes itself (code_health.platform_written_paths), and 1.2.1's complexity_by_path (null:
        # lizard did not run).
        _recorded: dict[str, Any] = {
            "schema_version": 1, "target": "/scan/tree", "severity_floor": "medium",
            "tools": [_cs_run("bandit"), _cs_run("gitleaks"), _cs_run("nosem"), _cs_run("scc"), _cs_run("syft")],
            "metrics": {"size": {"total_loc": 2, "code": 2, "comments": 0, "files": 1, "cyclomatic_total": 0,
                                 "languages": [{"name": "Python", "files": 1, "code": 2}]}},
            "summary": {"findings": 2, "gating": 1, "by_severity": {"high": 1, "low": 1}, "degraded": [], "deduped": 1,
                        "all_findings": 3},
            "raw_findings": [
                _cs_finding("62c011d50c81", "bandit", "B605", "high", "sast", "app.py"),
                _cs_finding("328d1e751255", "nosem", "aidw.nosem", "low", "maintainability", "app.py"),
                _cs_finding("9a9a9a9a9a9a", "bandit", "B105", "high", "sast", "traceability-matrix.md"),
            ],
            "direct_dependencies": ["left-pad"],
            "complexity_by_path": None,
        }
        _sbom_text = '{"bomFormat": "CycloneDX"}'

        class _Box:
            """Stand-in scan box: answers the codescan run from a script and the SBOM read; records every exec."""
            def __init__(self, rc: int, stdout: str, stderr: str = "") -> None:
                """Keeps the scripted exit code and output."""
                self.rc, self.stdout, self.stderr = rc, stdout, stderr
                self.calls: list[tuple[str, str, Any, Any]] = []

            async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str, **_kw: Any) -> Any:
                """Records the exec (command, user, limit, env) and answers it."""
                self.calls.append((command, runs_as, _kw.get("timeout_seconds"), _kw.get("env")))
                if command.startswith(f"{CODESCAN_CLI} scan "):
                    return types.SimpleNamespace(ok=self.rc == 0, returncode=self.rc, stdout=self.stdout, stderr=self.stderr)
                assert command == f"cat {_BOX_SBOM}", command
                return types.SimpleNamespace(ok=True, returncode=0, stdout=_sbom_text, stderr="")

        class _Fake:
            """Fake sandbox that classifies every command and records it with its user, timeout and stdin."""
            def __init__(self) -> None:
                """Starts with no recorded commands, users, timeouts or writes."""
                self.commands: list[str] = []
                self.who: dict[str, str] = {}
                self.limits: dict[str, Any] = {}
                self.stdin: dict[str, Any] = {}

            async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str, **_kw: Any) -> Any:
                """Classifies the command (no platform refusal may trip), records it and succeeds."""
                sandbox_command(command, runs_as=runs_as)
                self.commands.append(command)
                self.who[command] = runs_as
                self.limits[command] = _kw.get("timeout_seconds")
                self.stdin[command] = _kw.get("stdin")
                return types.SimpleNamespace(ok=True, returncode=0, stdout="v1", stderr="")

        # run_repo_scan's box half, in four checks: the codescan argv and env with the report from its JSON and the
        # SBOM read; exit 2 with and without a document; which tools open a box at all; churn hotspots.
        from contextlib import asynccontextmanager
        from unittest.mock import patch as _patch

        _rt, _opened = f"{EXTRACT_ROOT}/" + "a" * 40, []
        _five = ["bandit", "gitleaks", "nosem", "scc", "syft"]

        def _opener(box: Any) -> Any:
            """A stub for scan_box.open_box that records what it was opened on and yields `box`."""
            @asynccontextmanager
            async def _open_box(provider: Any, thread_id: str, *, source: str | None, lifetime_seconds: int) -> Any:
                """Records the open and yields the box fake."""
                _opened.append((provider, source))
                yield box
            return _open_box

        def _assert_box_argv(_cmd: str, _who: str, _limit: Any, _env: dict[str, str]) -> None:
            """(1) The argv: the ratifyr profile, JSON, only the selected box tools, the allowlist only when it has
            entries, the SBOM to the box's tmpfs, no --policy; -e for every tuned setting, read live."""
            assert shlex.split(_cmd) == [
                CODESCAN_CLI, "scan", "/scan/tree", "--profile", "ratifyr", "--tools", "bandit,gitleaks,nosem,scc,syft",
                "--format", "json", "--progress", "--resolved-tree", "--sbom", "/scan/tree/agent-work/sbom.json",
                "--gitleaks-stopword", "e2e-smoke",
            ], _cmd
            assert _who == "agent:verify" and _limit == int(workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS) * 6, (_who, _limit)
            assert set(_env) == {*RATIFYR_TUNED.values(), "CODESCAN_TOOL_TIMEOUT_SECONDS"} and _env["LIZARD_MAX_CCN"] == "17", _env
            assert _env["AIDW_TRIVY_DB_DIR"] == TRIVY_DB_DIR and _env["AIDW_OSV_DB_DIR"] == OSV_DB_DIR_SH, _env
            assert _env["AIDW_SEMGREP_RULES_DIR"] == "/opt/ratifyr/codescan/semgrep-rules", "ratifyr's path: rule ids keep it"
            assert _env["AIDW_DEV_DEPENDENCY_GROUPS"] == "dev,devDependencies,optional-dev", _env
            assert _env["CODESCAN_TOOL_TIMEOUT_SECONDS"] == str(int(workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS))
            assert codescan_command(["semgrep-platform"], root_mode=True).endswith(" --platform-tree /scan/tree.full")
            assert codescan_command(["semgrep-platform"], root_mode=False).endswith(" --platform-tree /scan/tree")
            assert "--platform-tree" not in codescan_command(["semgrep"], root_mode=True)
            assert "--gitleaks" not in codescan_command(["gitleaks"], root_mode=True), "no allowlist flags when it is empty"
            assert "--gitleaks" not in codescan_command(["scc"], root_mode=True, gitleaks_extra_stopwords=("w",))
            assert "--sbom" not in codescan_command(["scc"], root_mode=True) and "--policy" not in _cmd
            assert all("--resolved-tree" in shlex.split(codescan_command(["scc"], root_mode=m)) for m in (True, False))

        async def _box_scan_check() -> None:
            """Checks run_repo_scan's box half: the codescan argv and env, the report from its JSON and the SBOM read."""
            _fake, _box = _Fake(), _Box(1, json.dumps(_recorded), '{"event": "done", "gating": 1, "health": null}\n')
            _policy = [{"tool": "bandit", "rule_id": "B605", "paths": []}]
            with _patch.object(scan_box, "open_box", _opener(_box)), _patch.object(workflow_config, "LIZARD_MAX_CCN", 17):
                _rep = await run_repo_scan(_fake, "t", tools=_five, root=_rt, scan_policy=_policy,
                                           gitleaks_extra_stopwords=("e2e-smoke",))
            (_cmd, _who, _limit, _env), (_sbom_read, *_) = _box.calls
            _assert_box_argv(_cmd, _who, _limit, _env)
            # (2) The report: every raw_findings entry but the platform-written one, a policy-scoped one included
            # (Code Health's set drops it), codescan's metrics, tools, direct dependencies and dedupe count.
            assert _opened == [(_fake, _rt)], _opened
            assert [f.finding_key for f in _rep.findings] == ["62c011d50c81", "328d1e751255"], _rep.findings
            assert all(isinstance(f.aliases, tuple) and isinstance(f.sources, tuple) for f in _rep.findings)
            assert [f.finding_key for f in code_health_findings(
                _rep.findings, ignored_prefixes=_rep.ignored_prefixes, scan_policy=_rep.scan_policy)] == ["328d1e751255"]
            assert _rep.direct_dependencies == frozenset({"left-pad"}) and _rep.deduped_count == 1, _rep.deduped_count
            assert _rep.metrics["size"]["code"] == 2 and _rep.ignored_prefixes == frozenset()
            assert [t["name"] for t in _rep.tools] == _five and _rep.summary()["degraded"] == []
            # (4) syft ran clean: its SBOM is read from the box and lands at SBOM_PATH; the sandbox ran no box tool.
            assert _sbom_read == f"cat {_BOX_SBOM}"
            assert [s for c, s in _fake.stdin.items() if SBOM_PATH in c] == [_sbom_text.encode()], _fake.stdin
            assert not [c for c in _fake.commands if "agent-work" in c], _fake.commands

        async def _box_exit_check() -> None:
            """Checks codescan's exit 2: with a document the degraded tool is failed; without one every box tool is."""
            # (3) Exit 2 with a document: the degraded tool is failed, every finding kept, no SBOM read.
            _degraded = {**_recorded, "tools": [*_recorded["tools"][:4], _cs_run("syft", "failed", "syft exited 1")],
                         "summary": {**_recorded["summary"], "degraded": ["syft"]}}
            _box2 = _Box(2, json.dumps(_degraded))
            with _patch.object(scan_box, "open_box", _opener(_box2)):
                _rep2 = await run_repo_scan(_Fake(), "t", tools=_five, root=_rt, scan_policy=())
            assert {t["name"]: t["status"] for t in _rep2.tools}["syft"] == "failed" and len(_rep2.findings) == 2
            assert "syft" in _rep2.summary()["degraded"] and len(_box2.calls) == 1, _box2.calls
            # ...without one (a usage error, a crash): every box tool failed, codescan's stderr in the notes, masked
            # (secret-shaped runs and this session's known values), its progress lines dropped.
            redaction.register_secrets("t-mask", "pw-known-1234")
            try:
                _box3 = _Box(2, "", '{"event": "tool", "tool": "scc"}\ncodescan: error: ' + "k" * 44 + " pw-known-1234\n")
                with _patch.object(scan_box, "open_box", _opener(_box3)):
                    _rep3 = await run_repo_scan(_Fake(), "t-mask", tools=["scc", "bandit"], root=_rt, scan_policy=())
            finally:
                redaction.forget_secrets("t-mask")
            _notes = {t["name"]: (t["status"], t["notes"]) for t in _rep3.tools}
            assert set(_notes) == {"scc", "bandit"} and {s for s, _ in _notes.values()} == {"failed"}, _notes
            assert _notes["scc"][1] == "codescan exited 2 with no result: codescan: error: <redacted> <redacted>", _notes
            assert not _rep3.findings and set(_rep3.summary()["degraded"]) >= {"bandit"}

        async def _box_open_check() -> None:
            """Checks which requests open a box: a sandbox-only one opens none, and a box that cannot start fails its
            tools without raising."""
            # (4) A sandbox-only request opens no box; a box that cannot start fails its tools, never raises.
            def _no_open(*_a: Any, **_k: Any) -> Any:
                """Stub for scan_box.open_box that must not be reached."""
                raise AssertionError("git-churn alone must not open a scan box")

            _churn = _Fake()
            with _patch.object(scan_box, "open_box", _no_open):
                _rep4 = await run_repo_scan(_churn, "t", tools=("git-churn",), scan_policy=())
            assert [t["name"] for t in _rep4.tools] == ["git-churn"] and any(" log --no-merges " in c for c in _churn.commands)

            @asynccontextmanager
            async def _no_box(*_a: Any, **_k: Any) -> Any:
                """Stub for scan_box.open_box when Docker refuses the box."""
                raise RuntimeError("scan box: starting the scan box failed (exit 125): no such image")
                yield  # pragma: no cover -- makes this a generator

            _here = _Fake()
            with _patch.object(scan_box, "open_box", _no_box):
                _failed = await run_repo_scan(_here, "t", tools=["checkov", "dotnet-docs"], scan_policy=())
            _status = {t["name"]: (t["status"], t["notes"]) for t in _failed.tools}
            assert _status["checkov"][0] == "failed" and "no such image" in _status["checkov"][1], _status
            assert "checkov" in _failed.summary()["degraded"], _status
            assert any("dotnet build" in c for c in _here.commands), "the sandbox's own tools still run"

        async def _box_churn_check() -> None:
            """Checks churn hotspots: codescan's complexity_by_path joins git-churn's files."""
            # (5) Churn hotspots: codescan's complexity_by_path (the box's lizard) joins git-churn's files (the
            # sandbox's) through codescan's own _assemble_metrics; null (lizard did not run) gives ccn 0.
            class _ChurnFake(_Fake):
                """_Fake whose git-churn output is one commit changing app.py by 4 lines."""
                async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str, **_kw: Any) -> Any:
                    """Answers the git-churn output read; every other exec as _Fake."""
                    result = await super().exec_in_sandbox(thread_id, command, runs_as=runs_as, **_kw)
                    if command.startswith("cat ") and "agent-work/git-churn.txt" in command:
                        return types.SimpleNamespace(ok=True, returncode=0, stderr="",
                                                     stdout="C|s1|a|2026-01-01T00:00:00Z\n3\t1\tapp.py\n")
                    return result

            _lizard = {**_recorded, "tools": [*_recorded["tools"], _cs_run("lizard")], "complexity_by_path": {"app.py": 7},
                       "metrics": {**_recorded["metrics"], "complexity": {"mean_ccn": 7.0, "max_ccn": 7}}}
            for _doc, _ccn, _score in ((_lizard, 7, 0.28), (_recorded, 0, 0.04)):
                with _patch.object(scan_box, "open_box", _opener(_Box(0, json.dumps(_doc)))):
                    _rep5 = await run_repo_scan(_ChurnFake(), "t", tools=[*_five, "lizard", "git-churn"], root=_rt,
                                                scan_policy=())
                assert _rep5.metrics["churn"]["hotspots"] == [{"path": "app.py", "commits": 1, "lines_changed": 4,
                                                               "ccn": _ccn, "hotspot_score": _score}], _rep5.metrics
                assert "_per_file" not in _rep5.metrics["churn"] and "_by_path" not in _rep5.metrics.get("complexity", {})
            assert _rep5.metrics.keys() == {"size", "churn"}, "no complexity section when lizard did not run"

        asyncio.run(_box_scan_check())
        asyncio.run(_box_exit_check())
        asyncio.run(_box_open_check())
        asyncio.run(_box_churn_check())

        async def _live_tree_check() -> None:
            """Checks the sandbox tools on the live tree: output dirs are the agent's own, builds and restores run
            as the agent and hold the tree-build lock, every version probe passes the platform refusals, and the
            toolchain lines come from the probe box's codescan in one exec."""
            # Live tree: the output dir is the agent's own; a build or restore runs as the agent itself (its code
            # runs), never in verify mode.
            _live = _Fake()
            await run_repo_scan(_live, "t", tools=["dotnet-docs", "git-churn"], scan_policy=())
            assert _live.who["mkdir -p agent-work"] == "agent"
            _runs = {c: w for c, w in _live.who.items() if "> agent-work/" in c and not c.startswith("rm ")}
            assert sorted(_runs.values()) == ["agent", "agent:verify"], _runs
            assert next(w for c, w in _runs.items() if "dotnet build" in c) == "agent"
            assert all(_live.who[c] == "agent:verify" for c in _live.commands if "find . " in c), "applicability probes read the tree"
            assert {s.runs_as for s in TOOLS} == {"agent:verify", "agent"}
            assert {s.name for s in TOOLS if s.runs_as == "agent"} == {"dotnet-docs", "outdated"}, "only builds and restores"
            _assert_tree_build_lock(_live)

        def _assert_tree_build_lock(_live: Any) -> None:
            """A tool that writes the tree's build output holds the tree-build lock; one that only reads it does not."""
            # A tool that writes the tree's build output holds the sandbox's tree-build lock, in turn with the
            # coverage run (thread ecb28cdf), and its exec's limit covers the lock wait. A tool that only reads the
            # tree runs exactly as before. Every locker is uid agent (any launcher mode), so one uid creates and
            # opens the lock file and fs.protected_regular never applies (tree_build_lock).
            assert {s.name for s in TOOLS if s.builds_tree} == {"dotnet-docs", "outdated"}
            assert all(s.runs_as.startswith("agent") for s in TOOLS if s.builds_tree), [(s.name, s.runs_as) for s in TOOLS]
            _limit = workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS
            _docs, _docs_limit = with_tree_build_lock(TOOLS_BY_NAME["dotnet-docs"].command, _limit)
            assert _live.limits.get(tool_shell(_docs)) == _docs_limit > _limit, _live.limits
            assert _live.limits.get(tool_shell(_build_git_churn_command())) == _limit, _live.limits
            assert [c for c in _live.commands if FLOCK in c] == [tool_shell(_docs)], "only the build takes the lock"

        def _assert_version_probes() -> None:
            """Every version probe passes the platform refusals and names a root-owned binary by absolute path."""
            # Every version probe passes the platform refusals and names a root-owned binary by absolute path
            # (outdated's is a bare echo).
            for _spec in TOOLS:
                sandbox_command(_version_shell(_spec), runs_as="platform")
                assert _spec.name == "outdated" or _spec.version_command.startswith("/usr/bin/"), _spec.version_command
            assert _build_git_churn_command().startswith("/usr/bin/git log ")

        async def _toolchain_check() -> None:
            """Checks toolchain_lines: one exec of the probe box's codescan, its lines collapsed and sorted."""
            # toolchain_lines: `codescan tools` and `codescan version` in one exec, collapsed and sorted.
            from unittest.mock import patch as _patch

            class _ProbeBox:
                """Stand-in probe box: answers the one toolchain exec."""
                def __init__(self, rc: int, stdout: str) -> None:
                    """Keeps the scripted exit code and output."""
                    self.rc, self.stdout, self.commands = rc, stdout, list[str]()

                async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str, **_kw: Any) -> Any:
                    """Records the exec and answers it from the script."""
                    self.commands.append(command)
                    return types.SimpleNamespace(ok=self.rc == 0, returncode=self.rc, stdout=self.stdout, stderr="")

            _probe = _ProbeBox(0, f"trivy 0.77.0\nbandit 1.9.4\n{_TOOLCHAIN_SPLIT}\n{{\n  \"image\": \"codescan\"\n}}\n")
            assert await toolchain_lines(_probe, "t") == ["bandit 1.9.4", "trivy 0.77.0", 'codescan-version { "image": "codescan" }']
            assert len(_probe.commands) == 1 and _probe.commands[0].startswith(f"{CODESCAN_CLI} tools && "), _probe.commands
            with _patch.object(workflow_config, "AIDW_TOOL_PROBE_RETRY_DELAY_SECONDS", 0):
                assert await toolchain_lines(_ProbeBox(127, "sh: codescan: not found"), "t") == ["codescan missing"]

        asyncio.run(_live_tree_check())
        _assert_version_probes()
        asyncio.run(_toolchain_check())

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


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.repo_scan
    # Through the PACKAGE name: config.py's codescan binding reads the scan image's facts from src.repo_scan, so the
    # self-check's patch.object(sys.modules[__name__], ...) must patch that module, not a second __main__ copy.
    from src.repo_scan import _demo as _packaged_demo

    _packaged_demo()
