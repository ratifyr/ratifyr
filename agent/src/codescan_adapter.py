"""The agent-side half of codescan (public-release plan, Phase 1b): read `codescan scan --format json`
output and score it with the agent's own health_score, through repo_scan.code_health_measure -- the
same function the Code Health section uses (code_health.build_section). codescan runs the tools and
parsers (copied from repo_scan); the score, its weights and the floor stay here, in one place.

    uv run python -m src.codescan_adapter <codescan.json> [--scan-policy <file>] [--exceptions <osv-scanner.toml>] [--badge <out>]

Prints a Markdown summary (the CI dogfood job appends it to the job summary) and exits 1 when the
score is below AIDW_CODE_HEALTH_FLOOR or could not be computed, else 0.

`--exceptions`: the owner's rule for vendor-blocked advisories (2026-11-21/22) -- an advisory listed in
osv-scanner.toml's IgnoredVulns with an `ignoreUntil` still in the future is left out of the score and
named under "Documented exceptions"; an entry without a date, or past it, counts again.

Finding ids are codescan's, kept as they are: its parsers are copies of repo_scan's, so an id equals
what repo_scan gives the same finding (the self-check pins this for one parser). The policy file is
the repository's scan policy document (.github/scan-policy.json). codescan may already have applied
it (`codescan scan --policy`); then its `scoped` rows must name exactly the same scopes, or the
score would rest on findings removed under rules this policy does not disclose."""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
import tomllib
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, repo_scan, repo_scan_policy
from .sarif import Finding

SCHEMA_VERSION = 1  # codescan's result schema this adapter reads
_FIELDS = frozenset(f.name for f in dataclasses.fields(Finding))
_TUPLE_FIELDS = ("aliases", "sources")


def load_policy(path: Path) -> tuple[dict[str, Any], ...]:
    """The scopes of a scan-policy file, validated by the agent's own rules; SystemExit naming every problem."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    problems = repo_scan_policy.policy_problems(doc)
    if problems:
        raise SystemExit(f"invalid scan policy {path}:\n  " + "\n  ".join(problems))
    return tuple(repo_scan_policy.normalize_policy(doc)["scopes"])


def _finding(d: dict[str, Any]) -> Finding:
    """One codescan finding (asdict of its copied Finding) as the agent's Finding. A field this agent
    doesn't know means the two copies drifted: ValueError rather than a silently partial finding."""
    unknown = set(d) - _FIELDS
    if unknown:
        raise ValueError(f"codescan finding carries fields this agent does not know: {sorted(unknown)}")
    fields: dict[str, Any] = {k: tuple(v) if k in _TUPLE_FIELDS and v is not None else v for k, v in d.items()}
    return Finding(**fields)


def _scope_key(scope: dict[str, Any]) -> tuple[str, str, tuple[str, ...]]:
    """A scan-policy scope's identity: tool, rule id and its paths sorted with trailing slashes dropped."""
    return str(scope.get("tool")), str(scope.get("rule_id")), tuple(sorted(str(p).rstrip("/") for p in scope.get("paths") or ()))


def report_from_codescan(result: dict[str, Any], scan_policy: Sequence[dict[str, Any]] = ()) -> repo_scan.ScanReport:
    """A ScanReport over codescan's findings, tools and metrics, scanned in root mode (a clean tree)."""
    if result.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"codescan result schema_version {result.get('schema_version')!r}, this adapter reads {SCHEMA_VERSION}")
    return repo_scan.ScanReport(
        findings=tuple(_finding(d) for d in result["findings"]),
        metrics=dict(result.get("metrics") or {}),
        tools=tuple(result["tools"]),
        repo={"target": result.get("target")},
        deduped_count=int((result.get("summary") or {}).get("deduped") or 0),
        ignored_prefixes=frozenset(),
        scan_policy=tuple(scan_policy),
    )


def policy_rows(result: dict[str, Any], report: repo_scan.ScanReport) -> list[dict[str, Any]]:
    """Every declared scope with the findings it removed: codescan's count (when it applied the policy)
    plus what applying it here removed. ValueError when codescan applied a different set of scopes."""
    rows = repo_scan.scan_policy_rows(report.findings, ignored_prefixes=report.ignored_prefixes, scan_policy=report.scan_policy)
    applied = result.get("scoped") or []
    if not applied:
        return rows
    if [_scope_key(s) for s in applied] != [_scope_key(s) for s in report.scan_policy]:
        raise ValueError("codescan applied a different scan policy than --scan-policy names; pass the same file to both")
    return [{**row, "count": row["count"] + int(done.get("count") or 0)} for row, done in zip(rows, applied, strict=True)]


def load_exceptions(path: Path, now: datetime | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """osv-scanner.toml's IgnoredVulns split into (active, expired). Active needs an `ignoreUntil` in the
    future; a missing or unreadable date is expired (fails closed: the advisory counts)."""
    now = now or datetime.now(timezone.utc)
    active: list[dict[str, Any]] = []
    expired: list[dict[str, Any]] = []
    for entry in tomllib.loads(path.read_text(encoding="utf-8")).get("IgnoredVulns") or []:
        until = entry.get("ignoreUntil")
        if isinstance(until, str):
            until = datetime.fromisoformat(until.replace("Z", "+00:00"))
        live = isinstance(until, datetime) and until.tzinfo is not None and until > now
        (active if live else expired).append(entry)
    return active, expired


def split_exceptions(report: repo_scan.ScanReport, active: Sequence[dict[str, Any]]) -> tuple[repo_scan.ScanReport, list[tuple[Finding, dict[str, Any]]]]:
    """The report without the vulnerability findings an active exception names (by advisory id, CVE or
    alias), and those findings each with its entry."""
    by_id = {str(e.get("id")): e for e in active if e.get("id")}
    kept: list[Finding] = []
    excepted: list[tuple[Finding, dict[str, Any]]] = []
    for f in report.findings:
        entry = next((by_id[i] for i in (f.rule_id, f.cve, *(f.aliases or ())) if i in by_id), None) if f.category == "vulnerability" else None
        if entry is None:
            kept.append(f)
        else:
            excepted.append((f, entry))
    return dataclasses.replace(report, findings=tuple(kept)), excepted


def _package_label(f: Finding) -> str:
    """How an excepted finding names its package: name@version, or the finding's file when it carries no
    package."""
    pkg = f.package or {}
    return f"{pkg.get('name')}@{pkg.get('version')}" if pkg.get("name") else f.file


def exceptions_markdown(excepted: Sequence[tuple[Finding, dict[str, Any]]], expired: Sequence[dict[str, Any]]) -> str:
    """The disclosure: every advisory left out of the score, and every expired entry that counts again."""
    lines: list[str] = []
    if excepted:
        lines += ["", f"Documented exceptions (vendor-blocked, left out of the score): {len(excepted)}.", "",
                  "| Advisory | Package | Severity | Until | Reason |", "|---|---|---|---|---|"]
        lines += [f"| {e.get('id')} | {_package_label(f)} | {f.severity} | {e.get('ignoreUntil')} | {e.get('reason', '')} |"
                  for f, e in excepted]
    if expired:
        lines += ["", "Expired exceptions (counted again): " + ", ".join(str(e.get("id")) for e in expired) + "."]
    return "\n".join(lines) + ("\n" if lines else "")


_PARITY_KEYS = ("score", "raw", "subscores", "weights_used", "coverage_fraction", "coverage_multiplier", "basis")


def health_parity(result: dict[str, Any], scan_policy: Sequence[dict[str, Any]] = ()) -> list[str]:
    """Where codescan's own Code Health (its `health` block: the MIT copy of health_score in ratifyr/images,
    owner decision 2026-11-29) differs from this agent's code_health_measure over the same findings, one line
    per differing key; [] when they agree. Compare before applying --exceptions: codescan scored what it was
    given."""
    theirs = result.get("health")
    if not isinstance(theirs, dict):
        return ["the codescan result has no `health` block: the pinned codescan image predates the copied score"]
    ours = repo_scan.code_health_measure(report_from_codescan(result, scan_policy))
    return [f"{k}: codescan {theirs.get(k)!r}, agent {ours.get(k)!r}" for k in _PARITY_KEYS if theirs.get(k) != ours.get(k)]


def _verdict(score: int | None, floor: int) -> tuple[bool, str]:
    """Whether the score passes the floor, with the phrase the summary shows; an unmeasured score never passes."""
    if score is None:
        return False, "not measured (fewer than half the security tools completed, or none applied)"
    return score >= floor, ("at or above the floor" if score >= floor else "below the floor")


def badge(score: int | None, floor: int) -> dict[str, Any]:
    """shields.io endpoint JSON (Phase A badges: self-reported)."""
    if score is None:
        return {"schemaVersion": 1, "label": "code health", "message": "not measured", "color": "lightgrey"}
    color = "brightgreen" if score >= floor else ("orange" if score >= floor - 20 else "red")
    return {"schemaVersion": 1, "label": "code health", "message": f"{score} · self-reported", "color": color}


def summary_markdown(measure: dict[str, Any], rows: list[dict[str, Any]], degraded: Sequence[str], floor: int) -> str:
    """The job-summary text: score against the floor, every subscore (unmeasured ones named), the policy."""
    ok, verdict = _verdict(measure.get("score"), floor)
    weights = measure.get("weights_used") or {}
    lines = [
        "### Code Health (agent side)", "",
        f"Score **{measure.get('score')}** / 100, floor {floor}: {verdict}.",
        f"Raw {measure.get('raw')} × security-tool coverage multiplier {measure.get('coverage_multiplier')} "
        f"(coverage fraction {measure.get('coverage_fraction')}).",
        "", "| Subscore | Value | Weight used |", "|---|---|---|",
    ]
    for name, value in (measure.get("subscores") or {}).items():
        shown = "not measured in CI (weight redistributed)" if value is None else value
        lines.append(f"| {name} | {shown} | {weights.get(name, 0)} |")
    if degraded:
        lines += ["", f"Incomplete scan: {', '.join(degraded)} did not finish."]
    if rows:
        lines += ["", f"Scan policy: {len(rows)} scopes, {sum(r['count'] for r in rows)} findings scoped.", "",
                  "| Tool | Rule | Removed | Reason |", "|---|---|---|---|"]
        lines += [f"| {r['tool']} | `{r['rule_id']}` | {r['count']} | {r['reason']} |" for r in rows]
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    """Scores a codescan JSON result: applies the scan policy and the documented exceptions, prints the job
    summary and the exceptions disclosure, writes the badge JSON when asked, and exits 0 only when the score is
    at or above the floor."""
    ap = argparse.ArgumentParser(prog="codescan_adapter", description="Score a codescan JSON result with health_score.")
    ap.add_argument("result", type=Path)
    ap.add_argument("--scan-policy", type=Path)
    ap.add_argument("--exceptions", type=Path)
    ap.add_argument("--badge", type=Path)
    ap.add_argument("--check-parity", action="store_true",
                    help="only compare codescan's own score with this agent's; exit 1 on any difference")
    args = ap.parse_args(argv)
    result = json.loads(args.result.read_text(encoding="utf-8"))
    if args.check_parity:
        drift = health_parity(result, load_policy(args.scan_policy) if args.scan_policy else ())
        sys.stdout.write("Code Health parity: " + ("codescan and the agent agree.\n" if not drift else "DIFFERS\n- " + "\n- ".join(drift) + "\n"))
        return 1 if drift else 0
    report = report_from_codescan(result, load_policy(args.scan_policy) if args.scan_policy else ())
    active, expired = load_exceptions(args.exceptions) if args.exceptions else ([], [])
    report, excepted = split_exceptions(report, active)
    rows = policy_rows(result, report)
    measure = repo_scan.code_health_measure(report)
    floor = int(config.AIDW_CODE_HEALTH_FLOOR)
    sys.stdout.write(summary_markdown(measure, rows, (result.get("summary") or {}).get("degraded") or [], floor))
    sys.stdout.write(exceptions_markdown(excepted, expired))
    if args.badge:
        args.badge.write_text(json.dumps(badge(measure.get("score"), floor)) + "\n", encoding="utf-8")
    return 0 if _verdict(measure.get("score"), floor)[0] else 1


# --- self-check ------------------------------------------------------------------------------------

_SCOPED_KEY = "6df667147462"  # stable_id("sast", "B105:3", "agent/src/secrets_demo.py")
_KEPT_KEY = "f831901bc1f4"  # stable_id("sast", "B602:7", "agent/src/runner.py")


def _fixture_finding(key: str, rule: str, path: str, line: int, severity: str) -> dict[str, Any]:
    """A finding as codescan's JSON carries it (asdict of the copied Finding: lists, every field)."""
    return {"finding_key": key, "tool": "bandit", "rule_id": rule, "severity": severity, "raw_severity": severity.upper(),
            "file": path, "line": line, "message": rule, "cwe": None, "status": "open", "category": "sast", "title": rule,
            "end_line": None, "cve": None, "aliases": [], "package": None, "severity_source": "native",
            "sources": ["bandit"], "occurrences": 1}


def _fixture(*, scoped: list[dict[str, Any]] | None = None, with_scoped_finding: bool = True) -> dict[str, Any]:
    """A codescan result fixture: one kept bandit finding, optionally one the scan policy scopes, every tool ok,
    and the given scoped entries."""
    findings = [_fixture_finding(_KEPT_KEY, "B602", "agent/src/runner.py", 7, "medium")]
    if with_scoped_finding:
        findings.append(_fixture_finding(_SCOPED_KEY, "B105", "agent/src/secrets_demo.py", 3, "low"))
    tools = [{"name": n, "status": "ok"} for n in ("bandit", "gitleaks", "semgrep", "scc", "lizard", "jscpd")]
    return {"schema_version": 1, "target": "/src", "tools": tools, "findings": findings, "gating_findings": [],
            "scoped": scoped or [], "metrics": {"duplication": {"percent": 1.0}},
            "summary": {"findings": len(findings), "gating": 0, "degraded": [], "deduped": 0}}


def _demo_ids() -> None:
    """codescan's ids are repo_scan's: the agent's own bandit parser gives the fixture's keys, and the
    adapter keeps them. If repo_scan's id scheme moves, this fails -- refresh codescan's copy."""
    raw = json.dumps({"results": [
        {"filename": "./agent/src/secrets_demo.py", "line_number": 3, "test_id": "B105", "issue_severity": "LOW"},
        {"filename": "agent/src/runner.py", "line_number": 7, "test_id": "B602", "issue_severity": "MEDIUM"},
    ]})
    parsed, _ = repo_scan.parse_bandit(raw)
    assert [f.finding_key for f in parsed] == [_SCOPED_KEY, _KEPT_KEY], [f.finding_key for f in parsed]
    report = report_from_codescan(_fixture())
    assert sorted(f.finding_key for f in report.findings) == sorted([_SCOPED_KEY, _KEPT_KEY])
    assert all(isinstance(f.sources, tuple) for f in report.findings)


def _demo_policy(policy: tuple[dict[str, Any], ...]) -> None:
    """The scope removes the B105 finding here, or carries codescan's count when codescan removed it."""
    plain = repo_scan.code_health_measure(report_from_codescan(_fixture()))
    report = report_from_codescan(_fixture(), policy)
    scoped = repo_scan.code_health_measure(report)
    assert [r["count"] for r in policy_rows(_fixture(), report)] == [1]
    assert scoped["subscores"]["security"] > plain["subscores"]["security"], (plain["subscores"], scoped["subscores"])
    already = _fixture(scoped=[{**policy[0], "count": 1}], with_scoped_finding=False)
    report = report_from_codescan(already, policy)
    assert [r["count"] for r in policy_rows(already, report)] == [1]
    assert repo_scan.code_health_measure(report)["score"] == scoped["score"]
    other = _fixture(scoped=[{**policy[0], "rule_id": "B106", "count": 4}], with_scoped_finding=False)
    try:
        policy_rows(other, report_from_codescan(other, policy))
        raise AssertionError("a different codescan-applied policy must refuse")
    except ValueError:
        pass


def _demo_main(policy_file: Path, result_file: Path, badge_file: Path) -> None:
    """Below the floor exits 1, at or above exits 0; the badge is shields endpoint JSON; unmeasured legs are named."""
    import contextlib
    import io
    from unittest.mock import patch

    args = [str(result_file), "--scan-policy", str(policy_file), "--badge", str(badge_file)]
    out = io.StringIO()
    with patch.object(config, "AIDW_CODE_HEALTH_FLOOR", 101), contextlib.redirect_stdout(out):
        assert main(args) == 1
    assert "below the floor" in out.getvalue() and "| coverage | not measured in CI" in out.getvalue(), out.getvalue()
    shown = json.loads(badge_file.read_text(encoding="utf-8"))
    assert set(shown) == {"schemaVersion", "label", "message", "color"} and shown["schemaVersion"] == 1, shown
    assert shown["color"] == "red" or shown["color"] == "orange", shown
    with patch.object(config, "AIDW_CODE_HEALTH_FLOOR", 0), contextlib.redirect_stdout(io.StringIO()):
        assert main(args) == 0
    assert json.loads(badge_file.read_text(encoding="utf-8"))["color"] == "brightgreen"
    assert badge(None, 80)["message"] == "not measured" and _verdict(None, 0)[0] is False


def _demo_exceptions(tmp: str) -> None:
    """An active exception leaves its advisory out of the score and discloses it; an expired or undated
    one counts again; a sast finding is never matched."""
    vuln = {**_fixture_finding("aaaaaaaaaaaa", "CVE-2023-54404", "package-lock.json", 0, "high"), "category": "vulnerability",
            "cve": "CVE-2023-54404", "aliases": ["GHSA-mrhx-c7xc-m3w5"], "package": {"name": "zod", "version": "3.25.76", "ecosystem": "npm"}, "tool": "osv-scanner"}
    result = {**_fixture(), "findings": [*_fixture()["findings"], vuln]}
    toml = Path(tmp, "osv-scanner.toml")
    toml.write_text('[[IgnoredVulns]]\nid = "GHSA-mrhx-c7xc-m3w5"\nignoreUntil = 2027-02-19T00:00:00Z\nreason = "vendor-blocked"\n\n'
                    '[[IgnoredVulns]]\nid = "GHSA-old"\nignoreUntil = 2026-01-01T00:00:00Z\n\n'
                    '[[IgnoredVulns]]\nid = "B602"\n', encoding="utf-8")
    now = datetime(2026, 11, 22, tzinfo=timezone.utc)
    active, expired = load_exceptions(toml, now)
    assert [e["id"] for e in active] == ["GHSA-mrhx-c7xc-m3w5"] and [e["id"] for e in expired] == ["GHSA-old", "B602"], (active, expired)
    full = report_from_codescan(result)
    kept, excepted = split_exceptions(full, active)
    assert [f.finding_key for f, _ in excepted] == ["aaaaaaaaaaaa"] and len(kept.findings) == len(full.findings) - 1
    assert repo_scan.code_health_measure(kept)["subscores"]["security"] > repo_scan.code_health_measure(full)["subscores"]["security"]
    text = exceptions_markdown(excepted, expired)
    assert "GHSA-mrhx-c7xc-m3w5" in text and "zod@3.25.76" in text and "counted again): GHSA-old, B602" in text, text
    later, _ = load_exceptions(toml, datetime(2027, 3, 1, tzinfo=timezone.utc))
    assert split_exceptions(full, later)[1] == [], "past its date the advisory counts again"


def _demo_parity() -> None:
    """codescan's health equal to the agent's passes; a changed score, or no health block, is named."""
    result = _fixture()
    same = {**result, "health": repo_scan.code_health_measure(report_from_codescan(result))}
    assert health_parity(same) == [], health_parity(same)
    off = {**same, "health": {**same["health"], "score": (same["health"]["score"] or 0) + 1}}
    assert [d.split(":")[0] for d in health_parity(off)] == ["score"], health_parity(off)
    assert "no `health` block" in health_parity(result)[0]


def _demo() -> None:
    """`cd agent && uv run python -m src.codescan_adapter --self-check` (offline, hand-made fixture)."""
    import tempfile

    _demo_ids()
    _demo_parity()
    with tempfile.TemporaryDirectory() as tmp:
        _demo_exceptions(tmp)
    with tempfile.TemporaryDirectory() as tmp:
        policy_file, result_file = Path(tmp, "policy.json"), Path(tmp, "codescan.json")
        policy_file.write_text(json.dumps({"version": 1, "scopes": [
            {"tool": "bandit", "rule_id": "B105", "paths": ["agent/src"], "reason": "secret names, not secrets"}]}), encoding="utf-8")
        result_file.write_text(json.dumps(_fixture()), encoding="utf-8")
        _demo_policy(load_policy(policy_file))
        _demo_main(policy_file, result_file, Path(tmp, "badge.json"))
    for drifted in ({**_fixture(), "schema_version": 2},
                    {**_fixture(), "findings": [{**_fixture_finding(_KEPT_KEY, "B602", "a.py", 1, "low"), "new_field": 1}]}):
        try:
            report_from_codescan(drifted)
            raise AssertionError("schema drift must refuse")
        except ValueError:
            pass
    print("codescan_adapter self-check: ok")


if __name__ == "__main__":
    if sys.argv[1:] in ([], ["--self-check"]):
        _demo()
    else:
        sys.exit(main())
