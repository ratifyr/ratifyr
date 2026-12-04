"""Pure, minimal-dependency (`defusedxml` -- now baked into the sandbox image specifically for
this file, see Dockerfile's DEFUSEDXML_VERSION; a plain `dataclass`, not `pydantic`, needs no such
install) coverage-artifact parsing -- extracted from `test_coverage_gate.py` (2026-09-21) so the
sandbox's own same-turn Stop hook (sandbox-image/hooks/check-coverage-stop.mjs) can run the REAL
threshold check by shelling out to `python3` on this ONE file, instead of a hand-ported JavaScript
reimplementation drifting from it -- the same rationale as `test_quality_checks.py`'s own
extraction; see that module's docstring for the full argument.

Uses `defusedxml.ElementTree`, matching `test_coverage_gate.py`'s own choice exactly rather than
substituting stdlib `xml.etree` -- even though the XML this module parses is a coverage artifact
the SAME sandboxed test run just generated for itself (`_replay_coverage_contract`'s own
delete-then-rerun recipe), not input from outside this sandbox, a compromised test-toolchain
dependency (`pytest-cov`/`coverlet`/etc.) could still craft a malicious artifact, and the parser
duplicating in two different XML libraries would itself be exactly the kind of drift this
extraction pattern exists to prevent. `CoverageContractEntry` is a plain `dataclass` instead of
`pydantic.BaseModel` (manual validation in `_load_coverage_contract` replaces pydantic's
constructor-time checks one-for-one) since pydantic genuinely isn't installed in the sandbox and
adding it there would cost far more than this one small model is worth.

`test_coverage_gate.py` imports every name below UNCHANGED (this is a pure code-move for the
parsing/contract/merge logic, not a fork); its own self-check is the proof this extraction changed
no behavior. `CoverageEntry` (the pydantic model used for the coverage-run LLM's structured output
schema) intentionally stays in `test_coverage_gate.py` -- that one genuinely needs pydantic for
schema generation, and never runs inside the sandbox.

`judge_entry` is THE per-entry rule both sides apply (2026-10-16, found live on angular-dotnet: a
contract whose root `dotnet test` entry named an artifact coverlet never wrote there was kept, and
measured, on its vitest half alone): a contract entry counts only if its replay exited 0 and left a
fresh, parseable artifact at its declared path, and a rate is computed only from a complete set --
one broken entry fails the whole measurement with a message naming it, never a silent drop.

CLI mode (`python3 coverage_parsing.py --check-hook`, stdin: JSON `{"entries": [<judge_entry's
facts>, ...]}`, stdout: JSON `{"line_rate": float|null, "branch_rate": float|null, "gaps":
[{"file":..., "line_rate":..., "branch_rate":...}, ...], "errors": [str, ...]}`) is what the Stop
hook actually invokes, plus `"rediscover": bool`. Non-empty `errors` means a broken entry: rates
are null and the hook must BLOCK with those messages -- unless `rediscover` is true (no entry is
clean and none is `fixable`: every command ran cleanly and left nothing, not even a same-named file
elsewhere), the one case the gate re-discovers the contract instead of failing it, so the hook
fails open there to agree with it. Null rates with no errors means nothing was handed over to
judge -- the hook fails open on that too.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any

import defusedxml.ElementTree as ET

# THE single source of truth for this threshold (Org Settings migration, found live: config.py
# deliberately does NOT define its own MIN_COVERAGE_PERCENT -- see that file's own comment next to
# where it would otherwise be). test_coverage_gate.py and metrics_nodes.py both import this exact
# name from here, not from config.py, since config.py itself pulls in dependencies this sandbox-
# side module must not have, and this way agent-side/sandbox-side enforcement can never disagree.
MIN_COVERAGE_PERCENT = float(os.environ.get("MIN_COVERAGE_PERCENT", "95.0"))

_CONTRACT_FORMATS = frozenset({"cobertura", "istanbul-json-summary"})

# Files no model authored and no test can meaningfully cover: compiler/source-generator output.
# Copied unchanged from test_coverage_gate.py -- see that module's own comment for the live
# incident (RegexGenerator.g.cs) that motivated it.
_GENERATED_FILE_RE = re.compile(
    r"(^|[/\\])(obj|bin|node_modules|\.next|dist|build)([/\\])"
    r"|\.(g|g\.i|generated|designer)\.(cs|ts|js)$"
    r"|\.d\.ts$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CoverageGap:
    """One file under the coverage floor: its path and its line and branch rates, as percentages."""
    file: str
    line_rate: float
    branch_rate: float


@dataclass(frozen=True)
class _Counts:
    """Covered/total counts, mergeable across stacks (rates are not -- a 10-line worker and a
    10k-line app would weigh equally)."""

    lines_covered: int
    lines_total: int
    branches_covered: int
    branches_total: int
    gaps: list[CoverageGap] = field(default_factory=list)


@dataclass(frozen=True)
class CoverageContractEntry:
    """One test root that was actually run with coverage -- the plain-dataclass twin of
    test_coverage_gate.py's pydantic `CoverageEntry`, used wherever validation doesn't need a
    schema (contract-file parsing, the sandbox-side hook)."""

    root: str
    command: str
    artifact: str
    format: str


def _parse_cobertura_counts(raw_xml: str) -> tuple[_Counts | None, str]:
    """Covered and valid line and branch counts, plus the per-class files under the floor, from a
    Cobertura XML report; (None, reason) when it cannot be parsed or instruments no lines. Pure."""
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return None, "artifact failed to parse as Cobertura XML"
    try:
        lc, lt = int(root.get("lines-covered", "0")), int(root.get("lines-valid", "0"))
        bc, bt = int(root.get("branches-covered", "0")), int(root.get("branches-valid", "0"))
    except ValueError:
        return None, "Cobertura root counters are not integers"
    if lt == 0:
        return None, "Cobertura artifact reports zero valid lines -- nothing was instrumented"
    gaps: list[CoverageGap] = []
    for cls in root.iter("class"):
        cls_lines_covered, cls_lines_total, covered_branches, total_branches, uncovered_lines = _class_tally(cls)
        name = cls.get("filename", cls.get("name", "?"))
        if _GENERATED_FILE_RE.search(name):
            lc -= cls_lines_covered
            lt -= cls_lines_total
            bc -= covered_branches
            bt -= total_branches
            continue
        gap = _class_gap(name, float(cls.get("line-rate", "1")) * 100, covered_branches, total_branches, uncovered_lines)
        if gap is not None:
            gaps.append(gap)
    if lt <= 0:
        return None, "every instrumented line is in generated code -- nothing authored was measured"
    return _Counts(lc, lt, max(bc, 0), max(bt, 0), gaps), ""


def _class_tally(cls: Any) -> tuple[int, int, int, int, list[str]]:
    """One Cobertura <class>'s (lines covered, lines total, branches covered, branches total,
    partially-covered branch line numbers). A line number listed twice counts once. Pure."""
    covered_branches = total_branches = 0
    lines_covered = lines_total = 0
    uncovered_lines: list[str] = []
    seen_lines: set[str] = set()
    for line in cls.iter("line"):
        if (num := line.get("number")) is not None:
            if num in seen_lines:
                continue
            seen_lines.add(num)
        lines_total += 1
        lines_covered += _line_hit(line)
        branch = _line_branches(line)
        if branch is None:
            continue
        hit, total = branch
        covered_branches += hit
        total_branches += total
        if hit < total and (number := line.get("number")) and number not in uncovered_lines:
            uncovered_lines.append(number)
    return lines_covered, lines_total, covered_branches, total_branches, uncovered_lines


def _line_hit(line: Any) -> int:
    """1 when a Cobertura <line> was executed (hits > 0), else 0 -- a non-integer hits counts 0."""
    try:
        return 1 if int(line.get("hits", "0") or "0") > 0 else 0
    except ValueError:
        return 0


def _line_branches(line: Any) -> tuple[int, int] | None:
    """A branch <line>'s (covered, total) from its condition-coverage `(h/t)`, or None when the line
    is not a branch or carries no readable count."""
    if (line.get("branch") or "").lower() != "true":
        return None
    match = re.search(r"\((\d+)/(\d+)\)", line.get("condition-coverage", ""))
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def _class_gap(name: str, line_rate: float, covered_branches: int, total_branches: int,
               uncovered_lines: list[str]) -> CoverageGap | None:
    """The CoverageGap for a class under MIN_COVERAGE_PERCENT on lines or branches (no branches is
    100%), naming up to 20 partially-covered branch lines; None when it meets the floor."""
    branch_rate = (100.0 * covered_branches / total_branches) if total_branches else 100.0
    if line_rate >= MIN_COVERAGE_PERCENT and branch_rate >= MIN_COVERAGE_PERCENT:
        return None
    if uncovered_lines:
        name = f"{name} (partially-covered branch lines: {', '.join(uncovered_lines[:20])})"
    return CoverageGap(file=name, line_rate=line_rate, branch_rate=branch_rate)


def _parse_istanbul_counts(raw: str) -> tuple[_Counts | None, str]:
    """Covered and total line and branch counts, plus the files under the floor, from an istanbul
    json-summary; (None, reason) when it cannot be parsed or reports zero lines. Pure."""
    try:
        summary = json.loads(raw)
    except json.JSONDecodeError:
        return None, "artifact failed to parse as istanbul json-summary"

    def _count(entry: dict, key: str, field_name: str) -> int:
        """The integer count at entry[key][field_name], or 0 when absent or not a number."""
        try:
            return int(entry.get(key, {}).get(field_name, 0))
        except (TypeError, ValueError):
            return 0

    total = summary.get("total", {})
    lt, lc = _count(total, "lines", "total"), _count(total, "lines", "covered")
    bt, bc = _count(total, "branches", "total"), _count(total, "branches", "covered")
    if lt == 0:
        return None, "istanbul summary reports zero total lines -- nothing was instrumented"

    def _pct(entry: dict, key: str, default: float) -> float:
        """The percentage at entry[key]["pct"], or default when absent or not a number."""
        try:
            return float(entry.get(key, {}).get("pct", default))
        except (TypeError, ValueError):
            return default

    gaps: list[CoverageGap] = []
    for file_path, entry in summary.items():
        if file_path == "total" or not isinstance(entry, dict):
            continue
        file_line_rate = _pct(entry, "lines", 100)
        file_branch_rate = 100.0 if _count(entry, "branches", "total") == 0 else _pct(entry, "branches", 100)
        if file_line_rate < MIN_COVERAGE_PERCENT or file_branch_rate < MIN_COVERAGE_PERCENT:
            gaps.append(CoverageGap(file=file_path, line_rate=file_line_rate, branch_rate=file_branch_rate))
    return _Counts(lc, lt, bc, bt, gaps), ""


def _load_coverage_contract(raw: str | None) -> list[CoverageContractEntry]:
    """Validated entries from a committed coverage-commands.json, or [] when absent/unusable.
    Pure. Every entry must carry a non-empty command, a repo-relative artifact path and a known
    format -- anything else means the contract is not replayable and discovery must run. Manual
    validation replaces pydantic's constructor-time checks (no pydantic in the sandbox)."""
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return []
    entries: list[CoverageContractEntry] = []
    for item in (parsed or {}).get("entries") or []:
        entry = _contract_entry(item)
        if entry is None:
            return []
        entries.append(entry)
    return entries


def _contract_entry(item: Any) -> CoverageContractEntry | None:
    """One coverage-contract entry, or None when it is not replayable: not an object, a non-string
    field, an empty command or artifact, an unknown format, or an artifact path that is absolute or
    climbs out with `..`."""
    if not isinstance(item, dict):
        return None
    command, artifact, fmt, root = item.get("command"), item.get("artifact"), item.get("format"), item.get("root", "")
    if not isinstance(command, str) or not isinstance(artifact, str) or not isinstance(fmt, str) or not isinstance(root, str):
        return None
    if not command.strip() or not artifact.strip() or fmt not in _CONTRACT_FORMATS:
        return None
    if artifact.startswith("/") or ".." in artifact.split("/"):
        return None
    return CoverageContractEntry(root=root, command=command, artifact=artifact, format=fmt)


def merge_counts(counts_list: list[_Counts]) -> tuple[float, float, list[CoverageGap]]:
    """Line-weighted merge across every replayed entry -- same arithmetic as
    test_coverage_gate.py's own `_run_coverage_via_ghcp` aggregation, extracted so the hook and
    the host gate can never compute the aggregate two different ways."""
    lines_total = sum(c.lines_total for c in counts_list)
    lines_covered = sum(c.lines_covered for c in counts_list)
    branches_total = sum(c.branches_total for c in counts_list)
    branches_covered = sum(c.branches_covered for c in counts_list)
    line_rate = 100.0 * lines_covered / lines_total if lines_total else 0.0
    # No branch points anywhere is vacuously satisfied, not a 0% failure -- matches
    # test_coverage_gate.py's own aggregation exactly (the one place this module's logic is a
    # pure extraction, not a fork: this arithmetic must never read differently in two places).
    branch_rate = 100.0 * branches_covered / branches_total if branches_total else 100.0
    gaps = [g for c in counts_list for g in c.gaps]
    return line_rate, branch_rate, gaps


def judge_entry(facts: dict[str, Any]) -> tuple[_Counts | None, str]:
    """One contract entry's verdict -- the rule the gate (test_coverage_gate._judge_entries) and
    the Stop hook (via evaluate_entries) both apply, so they can never disagree. `facts` is the
    entry (`root`, `command`, `artifact`, `format`) plus what its caller observed: `error` (a
    problem found before judging, e.g. an invalid path), `exit_code` (None when the caller did not
    run the command itself), `stale`, `content` (None = no artifact at the declared path),
    `found_elsewhere` (files with the artifact's name this run wrote under the entry's root) and
    `found_content` (the sole such file's content, when exactly one -- judged in the declared
    artifact's place). Returns (counts, "") or
    (None, a message naming the entry, its command, its artifact and what went wrong -- the first
    of: a non-zero exit, `error`, a stale artifact, no artifact, an unparseable one). The hint
    only points at the file -- correcting the contract stays the fixer's job, never the gate's."""
    exit_code = facts.get("exit_code")
    problem = f"exited {exit_code}" if exit_code not in (None, 0) else str(facts.get("error") or "")
    counts: _Counts | None = None
    # The report's own content: the declared artifact when this run wrote it there, else the one
    # fresh same-named file this run wrote elsewhere under the entry's root (`found_content`, which
    # the caller reads only when exactly one such file exists). A tool that picks a run-varying path
    # -- dotnet's XPlat collector writes TestResults/<guid>/ afresh every run, coverlet a per-project
    # dir -- leaves nothing at a pinned path on replay yet still produced a valid report; judging on
    # it makes the contract replay deterministically, with no model to re-pin a path that changes
    # every run anyway. A fresh file found elsewhere also supersedes a stale declared one.
    content = facts.get("found_content")
    if content is None and not facts.get("stale"):
        content = facts.get("content")
    if not problem and content is None:
        problem = "stale artifact (written before this run)" if facts.get("stale") else "no artifact at its declared path"
    if not problem:
        counts, parse_error = (
            _parse_cobertura_counts(str(content)) if facts.get("format") == "cobertura"
            else _parse_istanbul_counts(str(content))
        )
        if counts is None:
            problem = f"unparseable artifact: {parse_error}"
    if not problem:
        return counts, ""
    return None, _entry_failure(facts, problem)


def _entry_failure(facts: dict[str, Any], problem: str) -> str:
    """judge_entry's failure message: the entry, its command and artifact, what went wrong, and --
    when this run wrote a same-named file elsewhere -- where, so the fixer corrects the path."""
    elsewhere = [str(p) for p in facts.get("found_elsewhere") or []]
    hint = (
        f"; this run wrote a file with that name at {', '.join(elsewhere)} -- correct this entry's "
        "artifact path in the coverage contract"
        if elsewhere else ""
    )
    return (
        f"coverage contract entry [{facts.get('root') or '.'}] `{facts.get('command')}` "
        f"(artifact {facts.get('artifact')}): {problem}{hint}"
    )


def fixable(facts: dict[str, Any]) -> bool:
    """Whether a broken entry's own facts tell the fixer what to change: a non-zero exit, a report
    this run wrote elsewhere, an artifact present but unparseable, or a problem found before judging.
    The alternative -- a command that exited 0 and left nothing anywhere -- may be a contract that no
    longer matches the tree, the one case the gate re-discovers instead of failing (and the hook,
    agreeing, fails open). A contract with any fixable entry is never re-discovered around."""
    return (
        facts.get("exit_code") not in (None, 0)
        or bool(facts.get("found_elsewhere"))
        or facts.get("content") is not None
        or bool(facts.get("error"))
    )


def evaluate_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """The Stop hook's actual question: given what each replayed entry produced, is coverage over
    threshold? All-or-nothing, like the gate: any entry `judge_entry` rejects nulls the rates and
    lands in `errors` (the hook blocks on those), so a rate is never computed from a partial set.
    `rediscover`: no entry is clean and none is `fixable` -- the gate's re-discovery case. Null
    rates with no errors means there was nothing to judge -- the hook fails open on that."""
    counts: list[_Counts] = []
    errors: list[str] = []
    any_fixable = False
    for entry in entries:
        parsed, error = judge_entry(entry)
        if parsed is None:
            errors.append(error)
            any_fixable = any_fixable or fixable(entry)
        else:
            counts.append(parsed)

    if errors or not counts:
        return {
            "line_rate": None, "branch_rate": None, "gaps": [], "errors": errors,
            "rediscover": bool(errors) and not counts and not any_fixable,
        }

    line_rate, branch_rate, gaps = merge_counts(counts)
    return {
        "line_rate": line_rate,
        "branch_rate": branch_rate,
        "gaps": [{"file": g.file, "line_rate": g.line_rate, "branch_rate": g.branch_rate} for g in gaps],
        "errors": errors,
        "rediscover": False,
    }


def _demo() -> None:  # pragma: no cover -- `cd agent && python -m src.gates.coverage_parsing`

    """Self-check: `cd agent && python -m src.gates.coverage_parsing`. Covers both parsers, contract
    loading and the rule that one broken entry fails the whole measurement."""
    cobertura_ok = (
        '<coverage lines-covered="9" lines-valid="10" branches-covered="1" branches-valid="2">'
        '<packages><package><classes>'
        '<class filename="a.py" line-rate="0.9">'
        '<lines><line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/></lines>'
        "</class>"
        "</classes></package></packages></coverage>"
    )
    counts, err = _parse_cobertura_counts(cobertura_ok)
    assert counts is not None and err == ""
    assert counts.lines_covered == 9 and counts.lines_total == 10
    assert counts.branches_covered == 1 and counts.branches_total == 2
    assert len(counts.gaps) == 1 and counts.gaps[0].file.startswith("a.py")

    generated = cobertura_ok.replace('filename="a.py"', 'filename="dist/bundle.g.ts"')
    counts2, _ = _parse_cobertura_counts(generated)
    assert counts2 is not None and counts2.gaps == [], "generated-code classes must not appear as gaps"

    bad_xml_counts, bad_xml_err = _parse_cobertura_counts("<not-xml")
    assert bad_xml_counts is None and "Cobertura" in bad_xml_err

    istanbul_ok = json.dumps({
        "total": {"lines": {"total": 10, "covered": 10, "pct": 100}, "branches": {"total": 0, "covered": 0, "pct": 100}},
        "src/ok.ts": {"lines": {"total": 5, "covered": 5, "pct": 100}, "branches": {"total": 0, "covered": 0, "pct": 100}},
        "src/bad.ts": {"lines": {"total": 5, "covered": 2, "pct": 40}, "branches": {"total": 0, "covered": 0, "pct": 100}},
    })
    icounts, ierr = _parse_istanbul_counts(istanbul_ok)
    assert icounts is not None and ierr == ""
    def _demo_part2() -> None:
        """_demo, continued: A partial contract (the live angular-dotnet case): the root dotnet entry's artifact is not at; its declared path, the vitest entry is fine. The rate must...."""
        nonlocal _
        assert icounts.lines_covered == 10 and icounts.lines_total == 10
        assert len(icounts.gaps) == 1 and icounts.gaps[0].file == "src/bad.ts"

        contract_raw = json.dumps({
            "entries": [
                {"root": "apps/web", "command": "npx vitest run --coverage", "artifact": "apps/web/coverage/coverage-summary.json", "format": "istanbul-json-summary"},
                {"root": "apps/api", "command": "pytest --cov=.", "artifact": "apps/api/coverage.xml", "format": "cobertura"},
            ]
        })
        entries = _load_coverage_contract(contract_raw)
        assert len(entries) == 2 and entries[0].format == "istanbul-json-summary" and entries[1].root == "apps/api"

        assert _load_coverage_contract(json.dumps({"entries": [{"root": "", "command": "", "artifact": "x", "format": "cobertura"}]})) == [], (
            "an empty command must invalidate the whole contract"
        )
        assert _load_coverage_contract(json.dumps({"entries": [{"root": "", "command": "x", "artifact": "../escape", "format": "cobertura"}]})) == [], (
            "an artifact path escaping the repo must invalidate the whole contract"
        )
        assert _load_coverage_contract(None) == [] and _load_coverage_contract("not json") == []

        line_rate, branch_rate, gaps = merge_counts([counts, icounts])
        assert round(line_rate, 2) == round(100.0 * (9 + 10) / (10 + 10), 2)
        assert len(gaps) == 2  # one from each entry's own gaps

        zero_branch_line_rate, zero_branch_rate, _ = merge_counts([_Counts(5, 5, 0, 0, [])])
        assert zero_branch_line_rate == 100.0 and zero_branch_rate == 100.0, (
            "an aggregate with zero branch points anywhere must read as vacuously satisfied (100.0), "
            "not a 0% failure -- this must match test_coverage_gate.py's own merge exactly"
        )

        cobertura_full = (
            '<coverage lines-covered="10" lines-valid="10" branches-covered="2" branches-valid="2">'
            '<packages><package><classes>'
            '<class filename="a.py" line-rate="1.0">'
            '<lines><line number="1" hits="1" branch="true" condition-coverage="100% (2/2)"/></lines>'
            "</class>"
            "</classes></package></packages></coverage>"
        )
        passing = evaluate_entries([{"format": "cobertura", "content": cobertura_full}])
        assert passing["line_rate"] == 100.0 and passing["branch_rate"] == 100.0 and passing["gaps"] == [], passing

        dotnet: Any
        vitest: Any

        def _s01_partial_contract() -> None:
            """A partial contract (one entry's artifact landed elsewhere) fails the whole measurement and
        names the broken entry, its command, its artifact and where the file went."""
            nonlocal dotnet, vitest
            # A partial contract (the live angular-dotnet case): the root dotnet entry's artifact is not at
            # its declared path, the vitest entry is fine. The rate must NOT come from the vitest half, and
            # the error must name the broken entry, its command, its artifact and where the file went.
            dotnet = {"root": "", "command": "dotnet test /p:CollectCoverage=true", "artifact": "TestResults/coverage.cobertura.xml", "format": "cobertura"}
            vitest = {"root": "apps/web", "command": "npx vitest run --coverage", "artifact": "apps/web/coverage/coverage-summary.json", "format": "istanbul-json-summary"}
            partial = evaluate_entries([
                {**dotnet, "exit_code": 0, "content": None, "found_elsewhere": ["apps/api.Tests/TestResults/coverage.cobertura.xml"]},
                {**vitest, "exit_code": 0, "content": istanbul_ok},
            ])
            assert partial["line_rate"] is None and partial["branch_rate"] is None and partial["gaps"] == [], partial
            assert partial["errors"] == [
                "coverage contract entry [.] `dotnet test /p:CollectCoverage=true` (artifact TestResults/coverage.cobertura.xml): "
                "no artifact at its declared path; this run wrote a file with that name at "
                "apps/api.Tests/TestResults/coverage.cobertura.xml -- correct this entry's artifact path in the coverage contract"
            ], partial["errors"]

            # The same live dotnet case, but the caller found exactly one fresh same-named file this run and
            # read it (found_content): the entry is judged on that file, so the contract replays
            # deterministically even though dotnet's XPlat collector writes a new TestResults/<guid>/ every run.
            resolved = evaluate_entries([
                {**dotnet, "exit_code": 0, "content": None,
                 "found_elsewhere": ["apps/api.Tests/TestResults/0c66ab2e/coverage.cobertura.xml"],
                 "found_content": cobertura_full},
                {**vitest, "exit_code": 0, "content": istanbul_ok},
            ])
            assert resolved["line_rate"] == 100.0 and resolved["errors"] == [], resolved
            # A fresh file found elsewhere supersedes a stale declared artifact, too.
            assert judge_entry({**dotnet, "stale": True, "content": None, "found_content": cobertura_full})[0] is not None
            # An unparseable namesake is still an error, and still points at where the file went.
            unparses = judge_entry({**dotnet, "content": None,
                                    "found_elsewhere": ["apps/api.Tests/TestResults/g/coverage.cobertura.xml"],
                                    "found_content": "<not-xml"})
            assert unparses[0] is None and "unparseable artifact" in unparses[1], unparses

        def _s02_broken_entries() -> None:
            # Every other way an entry can be broken fails the set the same way, naming that entry.
            """Every other way an entry can break (non-zero exit, stale or unparseable artifact, invalid path)
        fails the set the same way, naming that entry."""
            for broken, expected in (
                ({**dotnet, "exit_code": 1, "content": cobertura_full}, "): exited 1"),
                ({**dotnet, "stale": True, "content": cobertura_full}, "): stale artifact (written before this run)"),
                ({**dotnet, "content": "<not-xml"}, "): unparseable artifact: artifact failed to parse as Cobertura XML"),
                ({**dotnet, "content": ""}, "): unparseable artifact: artifact failed to parse as Cobertura XML"),
                ({**dotnet, "error": "invalid artifact path: x"}, "): invalid artifact path: x"),
            ):
                verdict = evaluate_entries([broken, {**vitest, "exit_code": 0, "content": istanbul_ok}])
                assert verdict["line_rate"] is None and len(verdict["errors"]) == 1, verdict
                assert verdict["errors"][0].startswith("coverage contract entry [.] `dotnet test") and verdict["errors"][0].endswith(expected), verdict
            assert judge_entry({**dotnet, "exit_code": None, "content": cobertura_full})[0] is not None, (
                "exit_code None = the caller did not run the command itself (a discovery run) -- not a failure"
            )

            # Both entries fresh and parseable: the line-weighted merge of BOTH.
            both = evaluate_entries([
                {**dotnet, "exit_code": 0, "content": cobertura_full},
                {**vitest, "exit_code": 0, "content": istanbul_ok},
            ])
            assert both["errors"] == [] and both["line_rate"] == 100.0, both

            nothing = evaluate_entries([])
            assert nothing["line_rate"] is None and nothing["errors"] == [] and not nothing["rediscover"], "nothing to judge: the hook fails open"

            # Re-discovery (the gate) / fail-open (the hook) only when no entry is clean and none is fixable:
            # every command exited 0 and left nothing, not even a same-named file elsewhere.
            silent = {**dotnet, "exit_code": 0, "content": None}
            assert evaluate_entries([silent, {**vitest, "exit_code": 0, "content": None}])["rediscover"] is True
            assert evaluate_entries([silent, {**vitest, "exit_code": 0, "stale": True, "content": None}])["rediscover"] is True
            for clue in ({"found_elsewhere": ["apps/api.Tests/TestResults/coverage.cobertura.xml"]}, {"content": "<not-xml"}, {"exit_code": 1}):
                verdict = evaluate_entries([{**silent, **clue}, {**vitest, "exit_code": 0, "content": None}])
                assert verdict["errors"] and verdict["rediscover"] is False, (clue, verdict)
            assert evaluate_entries([silent, {**vitest, "exit_code": 0, "content": istanbul_ok}])["rediscover"] is False, (
                "a clean entry beside a silent one is a partial contract, never re-discovered"
            )
            assert both["rediscover"] is False

        _s01_partial_contract()
        _s02_broken_entries()

        print("coverage_parsing self-check: all assertions passed")
    _demo_part2()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--check-hook":
        # The Stop hook's own entry point: JSON {"entries": [...]} on stdin, JSON result on
        # stdout. Deliberately the ONLY thing this branch does -- no sandbox access beyond what
        # the hook already ran and handed over as data.
        payload = json.loads(sys.stdin.read())
        json.dump(evaluate_entries(payload.get("entries") or []), sys.stdout)
    else:
        _demo()
