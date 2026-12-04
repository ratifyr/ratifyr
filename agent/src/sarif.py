"""Shared SARIF 2.1.0 parser -- used by both quality-remediation (Roslyn/SonarAnalyzer) and security-remediation (Semgrep/Trivy),
each of which speaks SARIF, into one common `Finding` shape (plan's own design intent: "one
shared parser"). gitleaks does not emit SARIF -- security-remediation's own scan node parses its native JSON
report separately and constructs `Finding`s directly, reusing `finding_key` for consistency.

`Finding` carries a second, optional tier of fields (category/cve/aliases/package/...) used by
repo_scan.py's cross-tool dedup and dashboard report. They are deliberately optional and are
omitted from `to_dict()` when left at their defaults, so quality-remediation/security-remediation's triage prompts -- which
json.dumps() these dicts straight into an LLM context -- do not grow a tail of nulls.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    """One normalised scanner finding: its stable key, tool, rule, severity, location and message, plus
    the optional enrichment fields (category, CVE, package, aliases, sources) the report and gates
    read."""
    finding_key: str
    tool: str
    rule_id: str
    severity: str
    raw_severity: str
    file: str
    line: int | None
    message: str
    cwe: str | None = None
    status: str = "open"

    # Optional second tier -- see module docstring. Tuples, not lists: this dataclass is frozen.
    category: str = "sast"
    title: str = ""
    end_line: int | None = None
    cve: str | None = None
    aliases: tuple[str, ...] = ()
    package: dict[str, Any] | None = None
    severity_source: str = "native"
    sources: tuple[str, ...] = ()
    occurrences: int = 1

    def to_dict(self) -> dict[str, Any]:
        """The finding as a JSON-ready dict: the always-present fields, plus each optional field only when
        it differs from its default (tuples become lists)."""
        base = {
            "finding_key": self.finding_key,
            "tool": self.tool,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "raw_severity": self.raw_severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "cwe": self.cwe,
            "status": self.status,
        }
        for name, default in _OPTIONAL_FIELDS:
            value = getattr(self, name)
            if value != default:
                base[name] = list(value) if isinstance(value, tuple) else value
        return base


_OPTIONAL_FIELDS: tuple[tuple[str, Any], ...] = (
    ("category", "sast"),
    ("title", ""),
    ("end_line", None),
    ("cve", None),
    ("aliases", ()),
    ("package", None),
    ("severity_source", "native"),
    ("sources", ()),
    ("occurrences", 1),
)


def make_finding_key(tool: str, rule_id: str, file: str) -> str:
    """Deliberately excludes line number (per the plan) -- so a finding surviving unrelated line
    drift elsewhere in the file doesn't false-trigger re-triage as if it were a brand-new finding.
    """
    normalized_path = file.replace("\\", "/").lstrip("./")
    digest = hashlib.sha256(f"{tool}:{rule_id}:{normalized_path}".encode("utf-8")).hexdigest()
    return digest[:12]


def parse_sarif(raw_json: str, severity_map: dict[str, str] | None = None) -> list[Finding]:
    """Parses a SARIF log's runs[].results[] into Finding objects.

    severity_map translates a run's own SARIF `level` ("error"/"warning"/"note"/"none") into this
    pipeline's normalized severity vocabulary. quality-remediation doesn't need the low/medium/high/critical tiers
    security-remediation does (its exit gate only cares about "error" vs everything else) -- callers pass whatever
    mapping their own severity.py module defines; unmapped levels pass through unchanged.
    """
    try:
        doc = json.loads(raw_json)
    except json.JSONDecodeError:
        return []

    severity_map = severity_map or {}
    findings: list[Finding] = []

    for run in doc.get("runs", []):
        tool_name = run.get("tool", {}).get("driver", {}).get("name", "unknown")
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "unknown-rule")
            level = result.get("level", "warning")
            message = result.get("message", {}).get("text", "")

            file_path = "unknown"
            line: int | None = None
            locations = result.get("locations") or []
            if locations:
                physical = locations[0].get("physicalLocation", {})
                file_path = physical.get("artifactLocation", {}).get("uri", "unknown")
                region = physical.get("region", {})
                line = region.get("startLine")

            cwe = None
            for tag in (result.get("properties", {}) or {}).get("tags", []) or []:
                if isinstance(tag, str) and tag.upper().startswith("CWE-"):
                    cwe = tag.upper()
                    break

            findings.append(
                Finding(
                    finding_key=make_finding_key(tool_name, rule_id, file_path),
                    tool=tool_name,
                    rule_id=rule_id,
                    severity=severity_map.get(level, level),
                    raw_severity=level,
                    file=file_path,
                    line=line,
                    message=message,
                    cwe=cwe,
                )
            )

    return findings


# repo_scan's normalized severity -> SARIF level (the same table the deleted client-side
# src/lib/sarif-export.ts used, so a downloaded file reads the same as before).
_SEVERITY_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "none": "none"}


def findings_to_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """SARIF 2.1.0 built server-side from NORMALIZED findings (code_health's finding dicts: rule_id,
    severity, title, path, line, finding_key, tool, category) -- never a tool's raw SARIF, so no
    `region.snippet` can re-commit a secret line (spec §4.2, D15). One run, one driver, one result
    per finding, rules in sorted order; finding text is redacted. The ONE SARIF writer: exit
    finalize commits it, the light job (health_report.py) stores it. Pure.

    SARIF validity: `uri` is a URI reference, so the path is percent-encoded (a space or `#` is
    otherwise invalid); `region` only for a positive whole line (`startLine` must be >= 1, and a
    bool is an int in Python); no `partialFingerprints` when the finding has no key."""
    from urllib.parse import quote

    from .redaction import redact_text  # local: keeps this module's import surface what it was

    rule_ids = sorted({str(f.get("rule_id") or "unknown") for f in findings})
    results = []
    for f in findings:
        location: dict[str, Any] = {"artifactLocation": {"uri": quote(str(f.get("path") or "unknown"), safe="/")}}
        line = f.get("line")
        if isinstance(line, int) and not isinstance(line, bool) and line > 0:
            location["region"] = {"startLine": line}
        result: dict[str, Any] = {
            "ruleId": str(f.get("rule_id") or "unknown"),
            "level": _SEVERITY_TO_LEVEL.get(str(f.get("severity") or ""), "warning"),
            "message": {"text": redact_text(str(f.get("title") or "(no description)"))},
            "locations": [{"physicalLocation": location}],
            "properties": {"tool": f.get("tool"), "category": f.get("category")},
        }
        if f.get("finding_key"):
            result["partialFingerprints"] = {"aidwFindingKey/v1": str(f["finding_key"])}
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ai-dev-workflow", "informationUri": "https://github.com", "rules": [{"id": r} for r in rule_ids]}},
            "results": results,
        }],
    }


def _demo() -> None:
    """`cd agent && uv run python -m src.sarif`."""
    secret = "A" * 48
    findings = [
        {"rule_id": "py.eval", "severity": "high", "title": f"eval of input near {secret}", "path": "app.py", "line": 3,
         "finding_key": "k1", "tool": "semgrep", "category": "sast"},
        {"rule_id": "CVE-2026-1", "severity": "medium", "title": "braces ReDoS", "path": "package-lock.json", "line": None,
         "finding_key": "k2", "tool": "osv-scanner", "category": "vulnerability"},
    ]
    doc = findings_to_sarif(findings)
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0" and [r["id"] for r in run["tool"]["driver"]["rules"]] == ["CVE-2026-1", "py.eval"]
    first, second = run["results"]
    assert first["level"] == "error" and first["locations"][0]["physicalLocation"]["region"] == {"startLine": 3}
    assert secret not in first["message"]["text"] and "<redacted>" in first["message"]["text"], first
    assert "region" not in second["locations"][0]["physicalLocation"] and second["level"] == "warning"
    assert "snippet" not in json.dumps(doc), "never a code snippet"
    assert first["partialFingerprints"] == {"aidwFindingKey/v1": "k1"}
    assert findings_to_sarif([])["runs"][0]["results"] == []
    # The URI is a percent-encoded URI reference; a region only for a positive whole line; no empty fingerprint.
    odd = findings_to_sarif([
        {"rule_id": "r", "severity": "low", "title": "t", "path": "src/my file#1.ts", "line": 0, "finding_key": ""},
        {"rule_id": "r", "severity": "low", "title": "t", "path": "a.py", "line": True, "finding_key": "k"},
    ])["runs"][0]["results"]
    assert odd[0]["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "src/my%20file%231.ts"}}, odd[0]
    assert "partialFingerprints" not in odd[0], "an empty finding_key is omitted, not sent as an empty fingerprint"
    assert "region" not in odd[1]["locations"][0]["physicalLocation"], "a bool is not a line number"
    # Round-trips through this module's own parser (the shape other tools' SARIF already takes).
    parsed = parse_sarif(json.dumps(doc), {"error": "high", "warning": "medium"})
    assert [(p.rule_id, p.file, p.line, p.severity) for p in parsed] == [("py.eval", "app.py", 3, "high"), ("CVE-2026-1", "package-lock.json", None, "medium")]
    print("sarif self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
