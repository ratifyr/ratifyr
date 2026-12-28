"""One place to turn a test runner's report file into `{test name -> pass|fail}`.

These parsers previously lived in the two nodes that happened to need them first
(`test_hardening_nodes._parse_trx` / `_parse_vitest_json`, `e2e_nodes._parse_playwright_json`).
repo_scan's eval layer is the third consumer, and three copies of "what did the suite actually do"
is how the three drift apart -- so they moved here and the original modules import them.

Everything in this module is pure: a string in, a dict out. No sandbox, no I/O, self-checked at the
bottom. That matters because the eval layer's headline number ("how many acceptance criteria are
verified by a test that actually passes") is only as trustworthy as these parsers, and a parser
nobody can run in isolation is a parser nobody checks.
"""

from __future__ import annotations

import json
import re
from typing import Any

# defusedxml, not stdlib ElementTree: a .trx is produced inside the sandbox by a test suite an LLM
# wrote, so it is not trusted input, and stdlib's parser is vulnerable to entity-expansion and
# external-entity attacks by default. test_hardening_nodes already used defusedxml here -- the
# stdlib import was a regression introduced while moving this function, not a decision.
import defusedxml.ElementTree as ET

# US-0001.2 / US-0001-2 / "US-0001.2:" -- the forms an AC id takes inside a test NAME, which is
# where the runner reports it. Deliberately tolerant of the '.'/'-' split because .NET test names
# cannot contain '.' in some attribute forms and models emit both.
# Every spelling an AC id takes inside a test NAME. All three forms below are real, taken from this
# pipeline's own generated suites:
#
#   US-0001.2   the canonical ledger form (Playwright titles, which are free text)
#   US_0001_2   identifier-safe (a C# method name cannot contain '-' or '.')
#   US00012     punctuation stripped entirely -- `TestUS00012ResolveStateDirectory...`
#
# The third one is why this regex exists in this shape. A matcher that knew only the first two
# attributed ZERO of ten real passing .NET tests to any criterion, and then reported "10 criteria
# never exercised" -- a wrong answer indistinguishable from a true one.
#
# Separators are optional, so the story is pinned at 4 digits and everything after it is the
# criterion number: `US00012` is unambiguously US-0001.2, `US000112` is US-0001.12. The trailing
# `(?!\d)` stops `US00012` from matching inside `US000123`.
#
# No leading boundary, deliberately: the compact form appears mid-identifier (`TestUS00012...`), so
# requiring one would miss exactly the case this was written for. The cost is that a name like
# `BUS00012` would match; crediting a criterion that is not there is a worse-than-ideal trade, but
# strictly better than crediting nothing, and no real test name looks like that.
#
# Separators are ANY run of non-alphanumerics (or none) on both sides of the story number, rather
# than an enumerated set. Listing them is how this stayed broken: `[-_]?` handled
# `TestUS00012Resolve` and `us-0001_2` but silently missed `US 0001.2` and `Test.US.0001.2.Works`,
# and each miss reads as "this criterion has no tests" rather than as a parse failure.
_AC_IN_NAME_RE = re.compile(r"(?:US|AC)[^A-Za-z0-9]{0,2}(\d{4})[^A-Za-z0-9]{0,2}(\d+)(?!\d)", re.IGNORECASE)


# The canonical form: the ledger id, punctuation intact, bracketed at the front of the test's
# DISPLAY name -- `[US-0001.2] counter loads persisted value`.
#
# This is the primary attribution mechanism, and it is deliberately a display name rather than a
# framework trait. Both alternatives were probed against a real runner before choosing:
#
#   xUnit `[Trait("AC","US-0001.2")]`  -- the value NEVER reaches the .trx. No <Properties>, no
#                                         <TestCategory>; the string "US-0001.2" appears nowhere in
#                                         the file. A parser for it would read a field that does not
#                                         exist.
#   xUnit `[Fact(DisplayName = "...")]` -- becomes the trx's own `testName` attribute, verbatim,
#                                         punctuation and all. Confirmed on a live `dotnet test`.
#
# So the display name IS the structured field here, and it works identically for vitest and
# Playwright, where `test('[US-0001.2] ...')` is already the natural way to write it. Crucially it
# removes the reason the old scheme was brittle: a C# METHOD name cannot contain `-` or `.`, which
# forced `TestUS00012...` and the punctuation-stripped matching that silently failed. A display name
# has no such restriction.
_CANONICAL_AC_RE = re.compile(r"\[(US-\d{4}\.\d+)\]")


def attributed_ac_ids(test_name: str) -> tuple[list[str], str]:
    """`(ids, mechanism)` where mechanism is 'canonical' | 'fallback' | 'none'.

    Canonical bracketed ids win outright. The tolerant name matcher below is kept as a FALLBACK for
    suites written before the convention (and for pytest, whose method names cannot carry
    punctuation either), but the mechanism is returned so callers can report how often the reliable
    path was actually used -- a fallback nobody measures is a fallback that quietly becomes the norm.
    """
    canonical = _CANONICAL_AC_RE.findall(test_name or "")
    if canonical:
        deduped: list[str] = []
        for ac_id in canonical:
            if ac_id.upper() not in {d.upper() for d in deduped}:
                deduped.append(ac_id.upper())
        return deduped, "canonical"
    tolerant = ac_ids_in_name(test_name)
    return tolerant, "fallback" if tolerant else "none"


def attribution_health(test_names: list[str]) -> dict[str, int]:
    """How each test in a suite was attributed. Surfaced so the convention's adoption is visible."""
    tally = {"canonical": 0, "fallback": 0, "unattributed": 0}
    for name in test_names:
        _, mechanism = attributed_ac_ids(name)
        tally["unattributed" if mechanism == "none" else mechanism] += 1
    return tally


def ac_ids_in_name(test_name: str) -> list[str]:
    """Every AC id mentioned in a test name, normalised to `US-0001.2`.

    One test can legitimately cover several criteria, so this returns a list rather than the first
    match -- crediting only the first would under-count verification for exactly the well-written
    integration tests we want to encourage.
    """
    seen: list[str] = []
    for story, criterion in _AC_IN_NAME_RE.findall(test_name or ""):
        # Always normalised to the ledger's `US-` prefix: models re-prefix ids as `AC-0003.6`
        # despite instructions, and the NUMBERING is what identifies the criterion -- the same
        # rule ac_coverage_gate.id_variants applies.
        normalized = f"US-{story}.{criterion}"
        if normalized not in seen:
            seen.append(normalized)
    return seen


def parse_trx(raw_xml: str) -> dict[str, str]:
    """testName -> 'pass'|'fail', from a Visual Studio Test Results (.trx) file."""
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return {}
    ns = {"t": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}
    results: dict[str, str] = {}
    for result in root.findall(".//t:UnitTestResult", ns) or root.findall(".//UnitTestResult"):
        name = result.get("testName", "unknown")
        outcome = result.get("outcome", "")
        results[name] = "pass" if outcome.lower() == "passed" else "fail"
    return results


def parse_junit_xml(raw_xml: str) -> dict[str, str]:
    """testName -> 'pass'|'fail', from a JUnit XML report -- pytest's own built-in `--junitxml`
    (stdlib-adjacent, no plugin needed), also the format go test/gotestsum and JVM's
    surefire/gradle emit, so this one parser covers every runner not already handled above.

    name = "<classname>::<name>" when classname is present (pytest's own convention) so an AC id
    embedded in either half (a parametrize id in `name`, a module path in `classname`) survives
    for test_results.attributed_ac_ids/ac_ids_in_name to find -- no new attribution logic needed,
    the existing tolerant matcher is already stack-agnostic.
    """
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return {}
    results: dict[str, str] = {}
    # findall(".//testcase") matches both a bare <testsuite> root (go test/gotestsum) and a
    # <testsuites> wrapper (pytest, surefire) at any depth.
    for case in root.findall(".//testcase"):
        classname = case.get("classname") or ""
        name = case.get("name") or "unknown"
        full_name = f"{classname}::{name}" if classname else name
        # <failure>/<error>/<skipped> all count as not-pass -- same strict "only a literal pass
        # counts" rule parse_trx already applies to non-"Passed" outcomes, so a quarantined-flaky
        # test doesn't silently credit a criterion no attempt actually verified this run.
        not_passed = any(case.find(tag) is not None for tag in ("failure", "error", "skipped"))
        results[full_name] = "fail" if not_passed else "pass"
    return results


def parse_vitest_json(raw_json: str) -> dict[str, str]:
    """testName -> 'pass'|'fail', from vitest/jest `--reporter=json`."""
    try:
        doc = json.loads(raw_json)
    except json.JSONDecodeError:
        return {}
    results: dict[str, str] = {}
    for test_result in doc.get("testResults", []):
        for assertion in test_result.get("assertionResults", []):
            name = assertion.get("fullName") or assertion.get("title", "unknown")
            results[name] = "pass" if assertion.get("status") == "passed" else "fail"
    return results


def _iter_specs(suite: dict[str, Any]) -> Any:
    """Playwright nests suites arbitrarily deep; specs can appear at any level."""
    yield from suite.get("specs") or []
    for child in suite.get("suites") or []:
        yield from _iter_specs(child)


def _screenshot_path(outcome: dict[str, Any]) -> Any:
    """The result's screenshot attachment path, or None."""
    return next(
        (a.get("path") for a in (outcome.get("attachments") or []) if a.get("name") == "screenshot" and a.get("path")),
        None,
    )


def _failed_entry(title: str, outcome: dict[str, Any], skipped: bool, shot: Any) -> dict[str, Any]:
    """parse_playwright_json's failed_tests entry for a test whose last result did not pass."""
    error = ((outcome.get("error") or {}).get("message")) or outcome.get("status") or "unknown failure"
    # A hung test's top-level message is just "Test timeout of 30000ms exceeded" --
    # the actionable part (WHICH awaited call hung, with a code frame pointing at
    # the spec line) lives in results[].errors[].message. Observed live: 8 fix laps
    # burned on two hanging journeys whose feedback never named the hanging call.
    for extra in outcome.get("errors") or []:
        frame = str((extra or {}).get("message") or "")
        if frame and frame not in error:
            error = f"{error}\n{frame}"
    entry: dict[str, Any] = {"title": title, "error": str(error)}
    # Live fix 9: a skip is flagged from the report's own status, never its reason text
    # -- a `[config-unset:NAME]` test that skipped is not applicable, one that failed is not.
    if skipped:
        entry["skipped"] = True
    # Surfacing the same screenshot here too is what lets e2e_fix_node hand the fix
    # loop a path to actually LOOK at instead of reasoning from the stack trace
    # alone (user requirement 2026-09-01: "make sure the agent is looking at the
    # screenshots").
    if shot:
        entry["screenshot"] = shot
    return entry


def _final_outcome(test: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """A test's LAST result (retries add results; only the final one decides pass/fail) and whether
    it is skipped. Skipped only when EVERY result skipped: a test that failed and then skipped on its
    retry ran (and stays a failure, never not applicable -- live fix 9)."""
    results = test.get("results") or []
    outcome = results[-1] if results else {}
    return outcome, bool(results) and all(r.get("status") == "skipped" for r in results)


def _no_test_failures(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """The synthetic failed_tests entries for a report that ran no tests: playwright's own top-level
    `errors` (something broke before any test could run) when it recorded any, else one entry saying
    the report held neither tests nor errors -- never an empty list (see parse_playwright_json)."""
    top_errors = doc.get("errors") or []
    if not top_errors:
        return [{"title": "e2e suite", "error": "e2e-report.json contained no tests and no top-level errors"}]
    failures = []
    for err in top_errors:
        message = err.get("message") if isinstance(err, dict) else str(err)
        failures.append({"title": "e2e suite setup", "error": str(message or err)})
    return failures


def parse_playwright_json(raw_json: str) -> dict[str, Any]:
    """Playwright's `--reporter=json` output -> {passed, failed_tests: [{title, error, skipped?}], total}.
    A test's outcome is judged on its LAST result only -- retries produce multiple results for the
    same test, and only the final one decides pass/fail.

    NEVER returns total==0 with an empty failed_tests: that shape is indistinguishable from "ran
    zero tests, so vacuously all passed", which would route the run straight past the fix/escalate
    loop on exactly the failures (a globalSetup throw, a config syntax error, a suite that never
    actually started) it exists to catch. Malformed JSON and a structurally-empty report each get
    their own synthetic failed_tests entry instead; playwright's own top-level `errors` (set when
    something broke before any test could run) are surfaced as real failures when present.
    """
    try:
        doc = json.loads(raw_json)
    except json.JSONDecodeError:
        return {
            "passed": 0, "total": 0,
            "failed_tests": [{"title": "e2e report", "error": "e2e-report.json was not valid JSON"}],
            "screenshot_attachments": [],
            "executed_ac_ids": [],
        }

    passed = 0
    total = 0
    failed_tests: list[dict[str, Any]] = []
    # Every AC id an EXECUTED test's title embeds, regardless of pass/fail -- independent evidence
    # that a real test ran for that criterion, as distinct from screenshot_attachments below (which
    # only proves a screenshot landed; a test can run and fail to attach one, the exact class of
    # bug the attachment-sourced harvest above exists to shrink). "skipped" is excluded: it proves
    # nothing ran, and (separately) a skip already becomes its own failed_tests entry below, so
    # nothing silently passes either way -- this only controls whether a skip's AC id counts as "an
    # executed test exists" for e2e_nodes.match_wireframe_coverage's own, independent test-existence
    # check.
    executed_ac_ids: set[str] = set()
    # Every test's screenshot attachment, pass or fail (screenshot: 'on' is mandated in every
    # playwright.config this pipeline writes, ac_to_tests_draft.md, so Playwright attaches one to
    # every result regardless of outcome). This is the e2e harvest's authoritative source of
    # "which screenshots exist and where" -- each entry's path is only ever recorded here after
    # Playwright's own attach() for it has resolved, so it is race-free by construction, unlike
    # the `find`-over-test-results/ this replaced (root-caused live on income-investor thread
    # f0fef8ba as a harness-side exec-timeout bug, not a Playwright timing issue -- see
    # e2e_nodes.py's suite-exec call site for the full story).
    screenshot_attachments: list[dict[str, str]] = []
    for suite in doc.get("suites") or []:
        for spec in _iter_specs(suite):
            title = spec.get("title", "unknown")
            for test in spec.get("tests") or []:
                total += 1
                outcome, skipped = _final_outcome(test)
                if not skipped:
                    ac_ids, _mechanism = attributed_ac_ids(title)
                    executed_ac_ids.update(i.upper() for i in ac_ids)
                shot = _screenshot_path(outcome)
                if shot:
                    screenshot_attachments.append({"title": title, "path": shot})
                if outcome.get("status") == "passed":
                    passed += 1
                else:
                    failed_tests.append(_failed_entry(title, outcome, skipped, shot))

    if total == 0:
        failed_tests.extend(_no_test_failures(doc))

    return {
        "passed": passed, "failed_tests": failed_tests, "total": total,
        "screenshot_attachments": screenshot_attachments,
        "executed_ac_ids": sorted(executed_ac_ids),
    }


def playwright_outcomes(raw_json: str) -> dict[str, str]:
    """parse_playwright_json reshaped as `{title -> pass|fail}`, for the eval layer.

    A title that both passed and failed within one report (parameterised projects -- the same spec
    run against chromium and firefox) counts as a FAIL: "it passes in one browser" is not the
    property being measured.
    """
    parsed = parse_playwright_json(raw_json)
    failed = {entry["title"] for entry in parsed["failed_tests"]}
    outcomes: dict[str, str] = {}
    try:
        doc = json.loads(raw_json)
    except json.JSONDecodeError:
        return {entry["title"]: "fail" for entry in parsed["failed_tests"]}
    for suite in doc.get("suites") or []:
        for spec in _iter_specs(suite):
            title = spec.get("title", "unknown")
            outcomes[title] = "fail" if title in failed else "pass"
    for entry in parsed["failed_tests"]:  # synthetic setup/empty-report failures have no spec
        outcomes.setdefault(entry["title"], "fail")
    return outcomes


def report_outcomes(path: str, contents: str) -> dict[str, str]:
    """`{test name -> pass|fail}` from one runner report: a `.json` path is vitest/jest or Playwright JSON;
    anything else is read as XML, a .trx or JUnit (pytest's `--junitxml`, go, JVM). XML is never handed to the
    Playwright reader, which turns an unreadable report into one synthetic failure. Pure."""
    if path.lower().endswith(".json"):
        return parse_vitest_json(contents) or playwright_outcomes(contents)
    return parse_trx(contents) or parse_junit_xml(contents)


def _child_text(element: Any, *path: str) -> str:
    """The stripped text at `path` (local tag names, any namespace) below `element`; "" when absent."""
    for step in path:
        element = next((c for c in element if c.tag.rsplit("}", 1)[-1] == step), None)
        if element is None:
            return ""
    return (element.text or "").strip()


def _trx_messages(raw: str) -> dict[str, str]:
    """Failed tests' first failure line from a .NET TRX file, keyed by test name (the error message, else the
    first stack frame)."""
    root = ET.fromstring(raw)
    messages: dict[str, str] = {}
    for result in root.iter():
        if result.tag.rsplit("}", 1)[-1] != "UnitTestResult" or (result.get("outcome") or "").lower() == "passed":
            continue
        stack = _child_text(result, "Output", "ErrorInfo", "StackTrace")
        first_frame = next((line.strip() for line in stack.splitlines() if line.strip()), "")
        message = "\n".join(p for p in (_child_text(result, "Output", "ErrorInfo", "Message"), first_frame) if p)
        if message:
            messages.setdefault(result.get("testName", "unknown"), message)
    return messages


def _junit_messages(raw: str) -> dict[str, str]:
    """Failed or errored tests' failure message from a JUnit XML file, keyed by classname.name."""
    messages: dict[str, str] = {}
    for case in ET.fromstring(raw).findall(".//testcase"):
        failure = case.find("failure")
        failure = failure if failure is not None else case.find("error")
        if failure is None:
            continue
        classname, name = case.get("classname") or "", case.get("name") or "unknown"
        message = "\n".join(p for p in ((failure.get("message") or "").strip(), (failure.text or "").strip()) if p)
        if message:
            messages.setdefault(f"{classname}::{name}" if classname else name, message)
    return messages


def _vitest_messages(raw: str) -> dict[str, str]:
    """Failed tests' first failure message from a vitest JSON report, keyed by full test name."""
    messages: dict[str, str] = {}
    for test_result in json.loads(raw).get("testResults", []):
        for assertion in test_result.get("assertionResults", []):
            raw_failures = assertion.get("failureMessages")
            failures = [str(m) for m in raw_failures if m] if isinstance(raw_failures, list) else []
            if assertion.get("status") != "passed" and failures:
                messages.setdefault(assertion.get("fullName") or assertion.get("title", "unknown"), failures[0])
    return messages


def _playwright_messages(raw: str) -> dict[str, str]:
    """Failed tests' error text from a Playwright JSON report, keyed by test title."""
    messages: dict[str, str] = {}
    for entry in parse_playwright_json(raw)["failed_tests"]:
        messages.setdefault(entry["title"], entry["error"])
    return messages


_MESSAGE_PARSERS = {"trx": _trx_messages, "junit": _junit_messages, "vitest": _vitest_messages, "playwright": _playwright_messages}


def failure_messages(fmt: str, raw: str) -> dict[str, str]:
    """`{test name -> its first failure message}` for the failed tests of one report, keyed exactly as
    that format's outcome parser keys them: TRX ErrorInfo Message plus the first StackTrace line; JUnit
    `<failure>`/`<error>` message attribute and text; vitest/jest failureMessages[0]; Playwright's
    `error`. A failed test with no message is left out. Unparseable or unknown format -> {}.

    Never raises: the messages are evidence for the fixer only, and a report shaped in a way nobody
    foresaw must never void the measurement its outcomes already made."""
    parser = _MESSAGE_PARSERS.get(fmt)
    if parser is None:
        return {}
    try:
        return parser(raw)
    except Exception:  # noqa: BLE001 -- enrichment only; see the docstring
        return {}


def merge_outcomes(*outcome_maps: dict[str, str]) -> dict[str, str]:
    """Union of several runners' results. A name failing anywhere fails overall."""
    merged: dict[str, str] = {}
    for outcomes in outcome_maps:
        for name, result in outcomes.items():
            if merged.get(name) == "fail" or result == "fail":
                merged[name] = "fail"
            else:
                merged[name] = result
    return merged


def repo_relative(path: str) -> str | None:
    """A model-reported path normalised to repo-relative, or None when it escapes the repo.

    Models report absolute container paths despite being asked for repo-relative ones (observed:
    '/workspace/repo/test-results-0/test-results-0.trx'), and repo_files rejects those with a
    ValueError that used to propagate straight out of the node and kill the run.
    """
    cleaned = (path or "").strip()
    if not cleaned:
        return None
    for prefix in ("/workspace/repo/", "workspace/repo/", "./"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):]
            break
    if cleaned.startswith("/") or ".." in cleaned.split("/"):
        return None
    return cleaned or None


def _demo() -> None:
    """`cd agent && uv run python -m src.test_results`."""
    trx = """<?xml version="1.0"?>
    <TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
      <Results>
        <UnitTestResult testName="Increment_US-0001.1_ReturnsOne" outcome="Passed" />
        <UnitTestResult testName="Reset_US-0003.2_ClearsValue" outcome="Failed" />
      </Results>
    </TestRun>"""
    parsed = parse_trx(trx)
    assert parsed == {"Increment_US-0001.1_ReturnsOne": "pass", "Reset_US-0003.2_ClearsValue": "fail"}, parsed

    # AC extraction: both separators, case-insensitive, multiple ids, and no false positives.
    assert ac_ids_in_name("Increment_US-0001.1_ReturnsOne") == ["US-0001.1"]
    assert ac_ids_in_name("covers US-0001-2 and us-0002.3") == ["US-0001.2", "US-0002.3"]
    assert ac_ids_in_name("no ids here") == []
    # A bare story id with no criterion number is NOT an AC id and must not be invented into one.
    assert ac_ids_in_name("US-0001 general behaviour") == []

    junit = """<?xml version="1.0"?>
    <testsuites>
      <testsuite name="tests.test_counter">
        <testcase classname="tests.test_counter" name="test_increment_US-0001_1_returns_one" />
        <testcase classname="tests.test_counter" name="test_reset_US-0003_2_clears_value">
          <failure message="assert 1 == 0" />
        </testcase>
        <testcase classname="tests.test_counter" name="test_quarantined_flaky">
          <skipped message="flaky" />
        </testcase>
      </testsuite>
    </testsuites>"""
    parsed_junit = parse_junit_xml(junit)
    assert parsed_junit == {
        "tests.test_counter::test_increment_US-0001_1_returns_one": "pass",
        "tests.test_counter::test_reset_US-0003_2_clears_value": "fail",
        "tests.test_counter::test_quarantined_flaky": "fail",
    }, parsed_junit
    # A bare <testsuite> root (no <testsuites> wrapper, e.g. go test/gotestsum) parses the same way.
    bare_root = """<testsuite name="pkg">
      <testcase classname="pkg" name="TestOk" />
      <testcase classname="pkg" name="TestBad"><error message="boom" /></testcase>
    </testsuite>"""
    assert parse_junit_xml(bare_root) == {"pkg::TestOk": "pass", "pkg::TestBad": "fail"}
    assert parse_junit_xml("not xml") == {}
    # One report by path: pytest's JUnit XML is read as JUnit, never as a Playwright report's synthetic failure.
    assert report_outcomes("agent-work/red-gate-pytest.junit.xml", junit) == parsed_junit
    assert report_outcomes("agent-work/run.txt", "no report here") == {}

    vitest = json.dumps({"testResults": [{"assertionResults": [
        {"fullName": "counter US-0002.1 increments", "status": "passed"},
        {"fullName": "counter US-0002.2 resets", "status": "failed"},
    ]}]})
    assert parse_vitest_json(vitest) == {"counter US-0002.1 increments": "pass", "counter US-0002.2 resets": "fail"}

    playwright = json.dumps({"suites": [{"specs": [
        {"title": "US-0005.1 renders", "tests": [{"results": [{"status": "passed"}]}]},
        {"title": "US-0005.2 persists", "tests": [{"results": [{"status": "failed", "error": {"message": "boom"}}]}]},
    ]}]})
    assert playwright_outcomes(playwright) == {"US-0005.1 renders": "pass", "US-0005.2 persists": "fail"}
    assert report_outcomes("r/a.trx", trx) == parsed and report_outcomes("r/v.json", vitest) == parse_vitest_json(vitest)
    assert report_outcomes("r/p.json", playwright) == playwright_outcomes(playwright)

    # A retried test is judged on its LAST result, and an empty report never reads as "all passed".
    retried = json.dumps({"suites": [{"specs": [
        {"title": "flaky", "tests": [{"results": [{"status": "failed"}, {"status": "passed"}]}]}]}]})
    assert parse_playwright_json(retried)["passed"] == 1

    # A failure's own screenshot attachment surfaces onto its failed_tests entry (user requirement
    # 2026-09-01: the e2e fix loop must be able to actually look at what the browser rendered, not
    # just read the stack trace) -- a non-screenshot attachment (e.g. a trace.zip) or no attachments
    # at all must never add a `screenshot` key.
    with_shot = json.dumps({"suites": [{"specs": [{"title": "t", "tests": [{"results": [{
        "status": "failed", "error": {"message": "boom"},
        "attachments": [
            {"name": "trace", "path": "/x/trace.zip"},
            {"name": "screenshot", "path": "/x/test-results/t/test-failed-1.png"},
        ],
    }]}]}]}]})
    assert parse_playwright_json(with_shot)["failed_tests"][0]["screenshot"] == "/x/test-results/t/test-failed-1.png"
    without_shot = json.dumps({"suites": [{"specs": [{"title": "t", "tests": [{"results": [
        {"status": "failed", "error": {"message": "boom"}, "attachments": [{"name": "trace", "path": "/x/trace.zip"}]}
    ]}]}]}]})
    assert "screenshot" not in parse_playwright_json(without_shot)["failed_tests"][0]

    # A PASSING test's screenshot attachment must ALSO land in screenshot_attachments -- this is
    # the e2e harvest's sole source for "which screenshots exist" (replacing a `find` over
    # test-results/), so a passing test's evidence must not be silently dropped the way it used to
    # be when only the failed_tests branch ever looked at attachments.
    passing_with_shot = json.dumps({"suites": [{"specs": [{"title": "US-0009.1 t", "tests": [{"results": [{
        "status": "passed",
        "attachments": [{"name": "screenshot", "path": "/x/test-results/t/test-finished-1.png"}],
    }]}]}]}]})
    assert parse_playwright_json(passing_with_shot)["screenshot_attachments"] == [
        {"title": "US-0009.1 t", "path": "/x/test-results/t/test-finished-1.png"}
    ]

    # executed_ac_ids: independent of screenshot_attachments -- a FAILING test with no screenshot
    # still counts as "an executed test exists" for its AC id, and a "skipped" test never does even
    # though it has its own spec entry.
    mixed_execution = json.dumps({"suites": [{"specs": [
        {"title": "[US-0010.1] fails, no shot", "tests": [{"results": [{"status": "failed", "error": {"message": "boom"}}]}]},
        {"title": "[US-0010.2] skipped", "tests": [{"results": [{"status": "skipped"}]}]},
    ]}]})
    assert parse_playwright_json(mixed_execution)["executed_ac_ids"] == ["US-0010.1"], parse_playwright_json(mixed_execution)
    # A skip is "did not pass" in every parser, so a skipped test reaches the waiting-on-config split
    # (app_config.waiting_tests) exactly like a failed one -- the tag decides, never the skip reason.
    # Live fix 9: a skip is flagged on its entry from the report's own status (never its reason text),
    # so a `[config-unset:NAME]` test that skipped is told from one that failed.
    assert {"title": "[US-0010.2] skipped", "error": "skipped", "skipped": True} in parse_playwright_json(mixed_execution)["failed_tests"]
    assert "skipped" not in parse_playwright_json(mixed_execution)["failed_tests"][0], "a failure is never flagged"
    # ...and only when EVERY result skipped: a test that failed on attempt 1 and skipped on its retry
    # stays a failure (never not applicable) -- and it did execute.
    retry_skip = parse_playwright_json(json.dumps({"suites": [{"specs": [{"title": "[US-0010.3] failed, then skipped", "tests": [
        {"results": [{"status": "failed", "error": {"message": "boom"}}, {"status": "skipped"}]}]}]}]}))
    assert "skipped" not in retry_skip["failed_tests"][0] and retry_skip["executed_ac_ids"] == ["US-0010.3"], retry_skip
    assert playwright_outcomes(mixed_execution)["[US-0010.2] skipped"] == "fail"
    assert parse_trx('<TestRun><Results><UnitTestResult testName="t" outcome="NotExecuted" /></Results></TestRun>') == {"t": "fail"}
    assert parse_vitest_json(json.dumps({"testResults": [{"assertionResults": [{"fullName": "t", "status": "skipped"}]}]})) == {"t": "fail"}

    empty = parse_playwright_json(json.dumps({"suites": []}))
    assert empty["total"] == 0 and empty["failed_tests"], empty

    # Same title passing in one project and failing in another is a FAIL overall.
    cross_project = json.dumps({"suites": [
        {"specs": [{"title": "dual", "tests": [{"results": [{"status": "passed"}]}]}]},
        {"specs": [{"title": "dual", "tests": [{"results": [{"status": "failed"}]}]}]},
    ]})
    assert playwright_outcomes(cross_project) == {"dual": "fail"}

    assert merge_outcomes({"a": "pass"}, {"a": "fail", "b": "pass"}) == {"a": "fail", "b": "pass"}
    assert merge_outcomes({"a": "fail"}, {"a": "pass"}) == {"a": "fail"}

    assert repo_relative("/workspace/repo/x.trx") == "x.trx"
    assert repo_relative("../escape") is None
    assert repo_relative("") is None
    # A dot-directory must survive the "./" strip -- `lstrip("./")` would eat the leading dot and
    # produce a path that does not exist.
    assert repo_relative("./.ai-dev-workflow/history/x.json") == ".ai-dev-workflow/history/x.json"
    assert repo_relative("./agent-work/e2e-report.json") == "agent-work/e2e-report.json"

    # --- canonical attribution (primary) vs tolerant name matching (measured fallback) -----------
    # The exact string a live `dotnet test` put in the trx for [Fact(DisplayName = "[US-0001.2] ...")].
    real_display_name = "[US-0001.2] counter loads persisted value"
    assert attributed_ac_ids(real_display_name) == (["US-0001.2"], "canonical")
    # Playwright's natural form is already canonical.
    assert attributed_ac_ids("[US-0003.2] decrement at zero shows message") == (["US-0003.2"], "canonical")
    # A method name with punctuation stripped still attributes -- via the fallback, and it says so.
    assert attributed_ac_ids("Api.Tests.T.TestUS00012Resolve") == (["US-0001.2"], "fallback")
    # A test naming no criterion is 'none', never silently credited to one.
    assert attributed_ac_ids("ProgramConstructorIsReachable") == ([], "none")
    # Canonical wins outright when both forms are present, so one test is not counted twice over.
    both = attributed_ac_ids("[US-0005.1] covers TestUS00099Thing")
    assert both == (["US-0005.1"], "canonical"), both
    # Several criteria in one display name are all credited.
    assert attributed_ac_ids("[US-0001.1] and [US-0001.2] both")[0] == ["US-0001.1", "US-0001.2"]

    health = attribution_health([real_display_name, "TestUS00012Resolve", "HelperMethod"])
    assert health == {"canonical": 1, "fallback": 1, "unattributed": 1}, health

    # --- failure_messages: each failed test's first failure message, every format AC-Eval parses ----
    # Failed tests only, keyed exactly as the outcome parser keys them; the outcome parsers stay as they are.
    trx_failed = """<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>
      <UnitTestResult testName="ok" outcome="Passed" />
      <UnitTestResult testName="[US-0001.2] saves" outcome="Failed"><Output><ErrorInfo>
        <Message>Assert.Equal() Failure: expected 1, got 0</Message>
        <StackTrace>   at Api.Tests.NoteTests.Saves() in /src/NoteTests.cs:line 12
   at System.RuntimeMethodHandle.InvokeMethod()</StackTrace>
      </ErrorInfo></Output></UnitTestResult>
      <UnitTestResult testName="never ran" outcome="NotExecuted" />
    </Results></TestRun>"""
    assert failure_messages("trx", trx_failed) == {
        "[US-0001.2] saves": "Assert.Equal() Failure: expected 1, got 0\nat Api.Tests.NoteTests.Saves() in /src/NoteTests.cs:line 12",
    }, failure_messages("trx", trx_failed)
    assert parse_trx(trx_failed) == {"ok": "pass", "[US-0001.2] saves": "fail", "never ran": "fail"}
    bare_trx = '<TestRun><Results><UnitTestResult testName="t" outcome="Failed"><Output><ErrorInfo><Message>boom</Message></ErrorInfo></Output></UnitTestResult></Results></TestRun>'
    assert failure_messages("trx", bare_trx) == {"t": "boom"}
    junit_failed = """<testsuite name="pkg">
      <testcase classname="pkg" name="test_ok" />
      <testcase classname="pkg" name="test_bad"><failure message="assert 1 == 0">def test_bad():
&gt;       assert 1 == 0</failure></testcase>
      <testcase classname="pkg" name="test_err"><error message="ImportError: no module x" /></testcase>
      <testcase classname="pkg" name="test_skip"><skipped message="flaky" /></testcase>
    </testsuite>"""
    assert failure_messages("junit", junit_failed) == {
        "pkg::test_bad": "assert 1 == 0\ndef test_bad():\n>       assert 1 == 0",
        "pkg::test_err": "ImportError: no module x",
    }, failure_messages("junit", junit_failed)
    vitest_failed = json.dumps({"testResults": [{"assertionResults": [
        {"fullName": "counter increments", "status": "passed", "failureMessages": []},
        {"fullName": "counter resets", "status": "failed", "failureMessages": ["AssertionError: expected 2 to be 0", "second"]},
    ]}]})
    assert failure_messages("vitest", vitest_failed) == {"counter resets": "AssertionError: expected 2 to be 0"}
    assert failure_messages("playwright", playwright) == {"US-0005.2 persists": "boom"}
    assert failure_messages("trx", "not xml") == {} and failure_messages("vitest", "{") == {}
    assert failure_messages("unknown-format", trx_failed) == {}
    # Evidence only, so it never raises (a raise would void the measurement): a scalar failureMessages
    # or a malformed report yields no message, never an exception or a one-character "message".
    scalar = json.dumps({"testResults": [{"assertionResults": [
        {"fullName": "a", "status": "failed", "failureMessages": "boom"},
        {"fullName": "b", "status": "failed", "failureMessages": 7},
        {"fullName": "c", "status": "failed", "failureMessages": ["real"]},
    ]}]})
    assert failure_messages("vitest", scalar) == {"c": "real"}, failure_messages("vitest", scalar)
    assert failure_messages("vitest", json.dumps({"testResults": 5})) == {}
    assert failure_messages("playwright", json.dumps({"suites": [{"specs": 3}]})) == {}

    print("test_results self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
