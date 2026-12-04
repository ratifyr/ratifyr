"""AC-lifecycle residue/attribution/protection checks -- extracted from `ac_coverage_gate.py` and
`write_scope_gate.py` (Task 13) specifically so the sandbox's own same-turn Stop hook
(sandbox-image/hooks/check-ac-residue-stop.mjs) can run the REAL checks by shelling out to
`python3` on this ONE file, instead of a hand-ported JavaScript reimplementation drifting from it --
same reasoning as `test_quality_checks.py`'s own extraction (2026-09-19), applied to
`verify_ac_to_tests`'s (`write_scope_gate.py`) OWN hard rules, which until now had zero same-turn
coverage at all: only the test-*content*-quality axis (`test_quality_checks.py`) was hook-covered;
the ledger-integrity/retired-deferred-completed-residue/attribution/screenshot-mode/ui-relevant-e2e
rules were entirely graph-side, so a violation was only ever caught a full draft->audit->verify
round-trip later.

Split into two halves per function:

  - A PURE function (`*_violations`, `unattributed_tests`, `ui_relevant_ac_ids`,
    `ui_relevant_missing_e2e`, `check_screenshot_capture_mode`, `find_ac_id_hits`) that takes
    already-gathered data (ledger entries, a `{path: contents}` test-file dict, a grep-hits dict)
    and returns violation messages. Every one of these is provably a straight code-move from
    `ac_coverage_gate.py`/`write_scope_gate.py` -- see each function's own docstring for its
    original home.
  - An async, `SandboxProvider`-based wrapper (`check_ledger_integrity`, `check_retired_ac_residue`,
    `check_deferred_ac_residue`, `check_completed_ac_protection`) that gathers that data via
    `provider.exec_in_sandbox` (an UNCAPPED `git`/grep scan -- see `_TEST_FILE_LISTING`'s own
    comment for why capping it would silently miss residue past the cap) and delegates the actual
    decision to the pure function above it. `ac_coverage_gate.py`/`write_scope_gate.py` import and
    call these wrappers completely unchanged -- same signature, same external behavior -- this is a
    relocation, not a rewrite.

The Stop hook has no `SandboxProvider` (it runs INSIDE the sandbox already, with direct filesystem
and git access) and gathers its own `test_files`/`ledger_entries`/etc. locally, then calls the SAME
pure functions above via this file's `--check-hook` CLI entry point -- never a second copy of the
decision logic. `find_ac_id_hits` is the hook's own local equivalent of `_grep_test_files_for_ids`
(same matching semantics, `test_quality_checks.ac_ids_in_name`, just operating on an
already-in-memory dict instead of shelling out to grep via a remote provider).

Why a subprocess, not a straight import: this file must stay import-light enough to run standalone
inside the sandbox via bare `python3` (no pip packages beyond what the image already installs for
`test_quality_checks.py`, which is nothing beyond stdlib) -- everything upstream of
`ac_coverage_gate.py`/`write_scope_gate.py` (`schemas.py`, `sandbox/provider.py`, `spec_ledger.py`,
this pipeline's DB drivers and Azure SDKs) lives entirely outside the sandbox and is never copied
into the image. `test_quality_checks` is imported (both modules already ship to
`/opt/aidw-hooks/`, landing in the same flat directory, so `import test_quality_checks` resolves
there the same way a script's own directory is always on `sys.path[0]`) for `count_tests_per_ac`/
`ac_ids_in_name`/`id_variants` -- reusing the ALREADY-hook-safe versions rather than pulling in
`test_results.py` (a `defusedxml` dependency) a second time for logic that is already byte-identical
between the two modules.
"""

from __future__ import annotations

import re
from typing import Any

try:
    from .test_quality_checks import _ATTR_ONLY_LINE_RE, ac_ids_in_name, count_tests_per_ac, id_variants
except ImportError:
    # Run standalone (`python3 ac_residue_checks.py --check-hook`, the sandbox's own invocation --
    # see this module's own docstring): no package context, so the relative import above raises;
    # both files land flat in /opt/aidw-hooks/, so a script's own directory (always sys.path[0])
    # resolves this absolute form instead.
    from test_quality_checks import _ATTR_ONLY_LINE_RE, ac_ids_in_name, count_tests_per_ac, id_variants  # type: ignore[no-redef]
try:
    from .write_scope_checks import check_hook_cli
except ImportError:
    # Standalone, as above: write_scope_checks.py also lands flat in /opt/aidw-hooks/ (and sits beside
    # this file in agent/src/gates/).
    from write_scope_checks import check_hook_cli  # type: ignore[no-redef]

# Mirrors spec_ledger.LEDGER_PATH's value -- not imported (spec_ledger.py pulls in repo_files/
# SandboxProvider, well outside what a sandbox-shipped hook module may depend on), same "duplicate
# the path STRING, never the ledger-reading logic" tradeoff check-ledger-sync-stop.mjs's own
# identical `LEDGER_PATH` constant already accepts for the same reason, JS side.
LEDGER_PATH = ".ai-dev-workflow/spec/ledger.json"

# One definition of "the test files in this tree" -- ported verbatim from ac_coverage_gate.py's own
# `_TEST_FILE_LISTING` (moved here unchanged; that module now imports this one). `test-?results`
# with -i, not the old case-sensitive bare `TestResults`: that spelling is .NET's, and Playwright
# writes its failure artifacts to `test-results/` (hyphen, lowercase) which sailed straight
# through -- one e2e run's screenshots then crowded real sources out of the depth listing, and
# reading a `test-failed-1.png` as source crashed the run outright. The binary-extension denylist
# exists because artifacts can be named anything and still match (test|spec).
# The path filter is its own constant so a path list from somewhere other than `git ls-files` (the
# test inventory's `git diff --name-status` against a baseline) is filtered by the exact same rules.
_TEST_PATH_FILTER = (
    "grep -iE '(test|spec)' "
    r"| grep -viE '(^|/)(node_modules|\.playwright-browsers|bin|obj|dist|build|\.next|\.venv|vendor|test-?results|coverage|\.ai-dev-workflow|agent-work)/' "
    r"| grep -viE '\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|mp4|webm|woff2?|ttf|eot|dll|exe|so|dylib|pyc|class|jar)$'"
)
_TEST_FILE_LISTING = f"git ls-files -co --exclude-standard | {_TEST_PATH_FILTER}"

# The subset of a "test declaration" that carries a NAME (a `test(...)`/`it(...)`/`describe(...)`
# call, or a method signature) -- a bare `[Fact]`/`[Theory]` attribute line matches neither alone,
# it is the line ABOVE the name in every generated .NET suite. Ported verbatim from
# ac_coverage_gate.py.
_NAMED_TEST_DECL_RE = re.compile(
    r"\b(?:test|it|describe)\s*\("
    r"|\b(?:public|internal|private)\s+(?:async\s+)?[\w<>\[\],\s]+?\s+\w+\s*\(",
    re.IGNORECASE,
)
_TEST_ATTRIBUTE_RE = re.compile(r"^\s*\[\s*(Fact|Theory|Test|TestMethod|TestCase)\b", re.IGNORECASE)
_JS_TEST_CALL_RE = re.compile(r"\b(?:test|it)\s*(?:\.\w+)?\s*\(\s*['\"`]", re.IGNORECASE)
# Name-extraction halves of the declaration walk below (`test_declarations`): a JS test's title
# string, a .NET test's DisplayName (where the generated suites put the `[US-0001.2]` id), the
# method name otherwise, and a pytest function -- pytest is one of `schemas_codegen.TestFramework`'s
# supported frameworks, so a walk that never saw it reported a pytest suite as "no tests here".
_JS_TEST_TITLE_RE = re.compile(r"""\b(?:test|it)\s*(?:\.\w+)?\s*\(\s*(['"`])(.*?)\1""", re.IGNORECASE)
# xUnit's DisplayName, or NUnit's TestName (`[TestCase(1, TestName = "[US-0001.2] ...")]`).
_DISPLAY_NAME_RE = re.compile(r'(?:DisplayName|TestName)\s*=\s*@?"((?:[^"\\]|\\.)*)"')
_METHOD_NAME_RE = re.compile(r"(\w+)\s*\(")
_PYTEST_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+(test_\w*)\s*\(")
# A JS table test, `it.each(table)('[US-0001.2] title', fn)` or test.each`table`('...', fn): its
# title is the SECOND call's string argument, usually on a later line than the `.each` (the table
# comes first). `_EACH_CALL_RE` finds that second call; group 2 is None when the title is not a
# literal.
_JS_EACH_RE = re.compile(r"\b(?:test|it)\s*\.\s*each\b")
_EACH_CALL_RE = re.compile(r"""[)`]\s*\(\s*(?:(['"`])(.*?)\1)?""")
# A coarse ERE for `grep -E -i` that is a superset of every line `test_declarations` can act on
# (attribute, JS call, method signature, pytest def) -- the grep only narrows what crosses the exec
# boundary; `test_declarations` re-decides every candidate line exactly.
TEST_DECL_CANDIDATE_ERE = (
    r"(test|it)[[:space:]]*(\.[[:alnum:]_]+)?[[:space:]]*\("
    r"|\[[[:space:]]*(Fact|Theory|Test|TestMethod|TestCase)"
    r"|(public|internal|private)[[:space:]]"
    r"|def[[:space:]]+test_"
)


def test_declarations(lines: list[tuple[int, str]]) -> list[tuple[int, str, list[str]]]:
    """`(line number, test name, AC ids)` per test declaration in one file's `(line number, text)`
    lines. Pure. The ONE definition of "this line declares a test", shared by `unattributed_tests`
    below and the test inventory (test_inventory.py).

    A test is a JS `test(...)`/`it(...)` call with a string title, a JS `it.each(...)`/`test.each`
    table whose title is a literal, a .NET method signature whose previous non-blank line is a
    test attribute (`[Fact]`, `[Theory]`, ...; other attribute-only lines such as `[InlineData(1)]`
    may sit between them), or a pytest `def test_...`. A method signature with no test attribute
    above it is a HELPER -- a constructor, a Dispose, a CreateClient factory. Measured on a real
    suite: counting those reported 4 orphans in a file where every actual test was correctly named.
    A .NET test's AC ids come from its attribute line too, since the generated suites put
    `[US-0001.2]` in DisplayName.

    `lines` may be sparse (grep candidate lines plus context): a gap in line numbers means unseen
    lines sat in between, so an attribute above the gap no longer counts as "directly above", and
    a `.each` title is never looked for across one."""
    decls: list[tuple[int, str, list[str]]] = []
    attribute: str | None = None
    prev_no: int | None = None
    for index, (line_no, line) in enumerate(lines):
        if prev_no is not None and line_no != prev_no + 1:
            attribute = None
        prev_no = line_no
        stripped = line.strip()
        if not stripped:
            continue
        if _TEST_ATTRIBUTE_RE.search(stripped):
            # Joined, not replaced: NUnit stacks one `[TestCase(..., TestName = "[US-...]")]` per case.
            attribute = f"{attribute} {stripped}" if attribute else stripped
            continue
        if attribute is not None and _ATTR_ONLY_LINE_RE.match(stripped):
            continue  # `[InlineData(1)]` between `[Theory]` and its method: still that test's header
        attr, attribute = attribute, None
        decl = _declaration(lines, index, line_no, line, stripped, attr)
        if decl is not None:
            decls.append(decl)
    return decls


def _declaration(
    lines: list[tuple[int, str]], index: int, line_no: int, line: str, stripped: str, attr: str | None,
) -> tuple[int, str, list[str]] | None:
    """The `(line number, test name, AC ids)` one non-attribute line declares, or None: a JS
    `test(...)`/`it(...)` call, a `.each` table with a literal title, a .NET method signature under
    the test attribute `attr`, or a pytest `def test_...`. Checked in that order; the first kind the
    line matches decides, so a `.each` line with no literal title declares nothing. Pure."""
    if _JS_TEST_CALL_RE.search(stripped):
        title = _JS_TEST_TITLE_RE.search(stripped)
        return (line_no, title.group(2) if title else stripped, sorted(set(ac_ids_in_name(stripped))))
    if _JS_EACH_RE.search(_code_part(stripped)):  # a `.each` inside a comment opens no table
        each_title = _each_title(lines, index)
        return (line_no, each_title, sorted(set(ac_ids_in_name(each_title)))) if each_title else None
    if attr is not None and _NAMED_TEST_DECL_RE.search(stripped):
        display = _DISPLAY_NAME_RE.search(attr)
        method = _METHOD_NAME_RE.search(stripped)
        name = display.group(1) if display else (method.group(1) if method else stripped)
        return (line_no, name, sorted(set(ac_ids_in_name(attr)) | set(ac_ids_in_name(stripped))))
    pytest_def = _PYTEST_DEF_RE.match(line)
    if pytest_def:
        return (line_no, pytest_def.group(1), sorted(set(ac_ids_in_name(stripped))))
    return None


def _code_part(line: str) -> str:
    """`line` before any `//` comment, or "" for a `*`/`/*` block-comment line. Only ever used to
    ignore what a comment says (a `//` inside a string literal cuts early, which only hides more)."""
    stripped = line.lstrip()
    return "" if stripped.startswith(("*", "/*")) else line.split("//", 1)[0]


def _each_title(lines: list[tuple[int, str]], start: int) -> str | None:
    """The literal title of the `.each` table test opened at `lines[start]`: the string argument of
    the first second-call opening (`)(` or `` `( ``) on it or the contiguous lines below it, or None
    (the title is a variable, or a gap, the next test declaration or the end of input comes first:
    no table holds a test, so a scan that reaches one has left this statement). Not a line window
    or a `;`: a long table, or a row whose function body ends a line with `;`, would go uncredited."""
    prev_no = lines[start][0] - 1
    for line_no, line in lines[start:]:
        if line_no != prev_no + 1:
            return None
        code = _code_part(line)
        if line_no != lines[start][0] and (_JS_TEST_CALL_RE.search(code) or _JS_EACH_RE.search(code)):
            return None
        prev_no = line_no
        if call := _EACH_CALL_RE.search(line):
            return call.group(2)
    return None


def uncovered_ac_ids(eligible_ac_ids: list[str], test_files: dict[str, str]) -> list[str]:
    """The eligible criteria (this ticket's, not yet delivered) that no test declaration names,
    sorted. Pure. Mirrors the gate's `ac_tests.coverage` ("no test found covering: ...").

    "Names" is `test_declarations`' attribution (ac_ids_in_name, boundary-aware: US-0002.10 never
    credits US-0002.1). An id only a helper, a comment or a describe title mentions stays uncovered:
    the gate credits what the runner reports per test, and in the RED phase also any line of a test
    file naming the id, so this is the stricter reading -- a test must carry its criterion's id."""
    named = {
        ac
        for contents in (test_files or {}).values()
        for _line_no, _name, ids in test_declarations(list(enumerate(contents.splitlines(), start=1)))
        for ac in ids
    }
    return sorted(set(eligible_ac_ids) - named)


def modified_ac_ids(entries: list[dict[str, Any]], run_id: str) -> set[str]:
    """The criteria reworded in `run_id`. Pure. A copy of `spec_ledger.change_status(entry, run_id)
    == "modified"`, which this leaf cannot import: deleted, deferred, activated and new take
    precedence, and what is left is modified when `last_revised_run_id == run_id`.
    `spec_ledger._demo` holds the two equal over every branch."""
    return {
        e["id"]
        for e in entries or []
        if e.get("kind") == "acceptance_criterion"
        and e.get("last_revised_run_id") == run_id
        and e.get("status") not in ("retired", "deferred")
        and e.get("activated_run_id") != run_id
        and e.get("first_seen_run_id") != run_id
    }


def stale_reworded_tests(modified: set[str], test_files: dict[str, str], touched: set[str]) -> dict[str, list[str]]:
    """{reworded criterion -> sorted test files that name it in a test declaration and that this run
    did not touch}. Pure. The same-turn half of the gate's `ac_tests.modified_tests_rewritten`: the
    gate rejects a reworded criterion's test that still passes against today's code, and a test file
    nobody touched still asserts the old wording. Naming is `test_declarations`' (boundary-aware)."""
    stale: dict[str, list[str]] = {}
    for path, contents in sorted((test_files or {}).items()):
        if path in touched:
            continue
        named = {ac for _no, _name, ids in test_declarations(list(enumerate(contents.splitlines(), start=1))) for ac in ids}
        for ac in sorted(named & modified):
            stale.setdefault(ac, []).append(path)
    return stale

# `screenshot: 'on'` or `screenshot: "on"`, either quote style, whitespace-tolerant around the
# colon. Ported verbatim from write_scope_gate.py.
_SCREENSHOT_ON_RE = re.compile(r"""screenshot\s*:\s*['"]on['"]""")


def check_screenshot_capture_mode(config_source: str) -> bool:
    """True if a playwright.config's `use` block sets `screenshot: 'on'` -- the setting this
    stage's own prompt mandates (ac_to_tests_draft.md, ac_to_tests_greenfield_segment.md) so a
    PASSING suite still yields visual evidence, not just failures (Playwright's own default is
    only-on-failure). Pure. Moved here unchanged from write_scope_gate.py, which imports it back --
    a standalone content check on `playwright.config.ts`, unlike everything gated on
    `write_scope_checks`'s own changed-paths output."""
    return bool(_SCREENSHOT_ON_RE.search(config_source))


async def _grep_test_files_for_ids(
    provider: Any, thread_id: str, ac_ids: set[str]
) -> dict[str, set[str]]:
    """{test file path -> AC ids named on its lines}, for the given ids only. Moved here unchanged
    from ac_coverage_gate.py (that module imports it back).

    Two-stage matching: `grep -F` with id_variants finds CANDIDATE lines cheaply, then
    ac_ids_in_name re-parses each line boundary-aware -- a raw variant substring test would credit
    US-0001.1 for a line naming only US-0001.12 (the `(?!\\d)` tail is what the variants list cannot
    express in `grep -F`)."""
    import shlex

    if not ac_ids:
        return {}
    patterns = " ".join(f"-e {shlex.quote(v)}" for ac in sorted(ac_ids) for v in id_variants(ac))
    grep = await provider.exec_in_sandbox(
        thread_id,
        f"{_TEST_FILE_LISTING} | xargs -r -d '\\n' grep -H -n -F {patterns} -- 2>/dev/null || true",
        runs_as="agent:verify",  # greps the agent's test files (Auth Phase 3a, R5)
    )
    hits: dict[str, set[str]] = {}
    for line in (grep.stdout or "").splitlines():
        path, _, rest = line.partition(":")
        _lineno, _, text = rest.partition(":")
        found = set(ac_ids_in_name(text)) & ac_ids
        if found and path:
            hits.setdefault(path, set()).update(found)
    return hits


def find_ac_id_hits(test_files: dict[str, str], ac_ids: set[str]) -> dict[str, set[str]]:
    """The Stop hook's own local equivalent of `_grep_test_files_for_ids`, for a `test_files` dict
    already gathered from disk (no `SandboxProvider`, no grep subprocess -- the hook already read
    every file's content to build this dict, so it scans it directly). Pure.

    Same matching semantics as `_grep_test_files_for_ids` (line-by-line `ac_ids_in_name`, scoped to
    `ac_ids`), just without that function's cheap `grep -F` candidate-filtering pre-pass -- with the
    whole file already in memory there is nothing to pre-filter for."""
    if not ac_ids:
        return {}
    hits: dict[str, set[str]] = {}
    for path, contents in (test_files or {}).items():
        found: set[str] = set()
        for line in contents.splitlines():
            found.update(set(ac_ids_in_name(line)) & ac_ids)
        if found:
            hits[path] = found
    return hits


def ledger_integrity_violations(diff_stdout: str) -> list[str]:
    """Pure decision half of `check_ledger_integrity`: given `git diff --name-only -- ledger.json`'s
    stdout, the violation message (empty if the diff is clean)."""
    if not (diff_stdout or "").strip():
        return []
    return [
        f"{LEDGER_PATH} was modified during this stage -- the spec ledger is pipeline-owned and "
        "never writable by an agent; the change has been reverted. Do not touch it."
    ]


async def check_ledger_integrity(provider: Any, thread_id: str) -> list[str]:
    """The spec ledger is pipeline-owned truth every gate reads, yet it sits inside the write-scope
    whitelist (.ai-dev-workflow/) any agent can write to. Every pipeline writer commits its own
    ledger writes, so an UNCOMMITTED diff on it at gate time is agent tampering: revert it and fail
    the lap so the feedback says so. Moved here unchanged from ac_coverage_gate.py (that module
    imports it back), now delegating its message-building to `ledger_integrity_violations` above."""
    import shlex

    diff = await provider.exec_in_sandbox(thread_id, f"git diff --name-only -- {shlex.quote(LEDGER_PATH)}", runs_as="platform")
    violations = ledger_integrity_violations(diff.stdout)
    if violations:
        await provider.exec_in_sandbox(thread_id, f"git checkout -- {shlex.quote(LEDGER_PATH)}", runs_as="platform")
    return violations


def retired_ac_residue_violations(hits: dict[str, set[str]]) -> list[str]:
    """Pure decision half of `check_retired_ac_residue`: given {test file path -> retired AC ids it
    still names}, the violation message (empty if nothing hit)."""
    if not hits:
        return []
    detail = "; ".join(f"{path}: {', '.join(sorted(ids))}" for path, ids in sorted(hits.items()))
    return [
        "test files still reference retired AC ids -- these criteria were removed from the "
        "Specification, so remove those test cases (if a file is left with no other test, delete "
        f"every line of it -- the pipeline deletes an emptied test file): {detail}"
    ]


async def check_retired_ac_residue(
    provider: Any, thread_id: str, entries: list[dict[str, Any]]
) -> list[str]:
    """Deletion propagation, test side: once a Specification retires an AC, no test file may still
    reference its id. Runs at ac-to-tests verify AND again on the provenance-gated rebuilds
    (rebuild._provenance_reasons) -- later stages can write tests too. Moved here unchanged
    from ac_coverage_gate.py (that module imports it back), now delegating its message-building to
    `retired_ac_residue_violations` above."""
    retired = {
        e["id"]
        for e in entries
        if e.get("kind") == "acceptance_criterion" and e.get("status") == "retired"
    }
    hits = await _grep_test_files_for_ids(provider, thread_id, retired)
    return retired_ac_residue_violations(hits)


def deferred_ac_residue_violations(hits: dict[str, set[str]]) -> list[str]:
    """Pure decision half of `check_deferred_ac_residue`: given {test file path -> NEVER-DELIVERED
    deferred AC ids it still names}, the violation message (empty if nothing hit)."""
    if not hits:
        return []
    detail = "; ".join(f"{path}: {', '.join(sorted(ids))}" for path, ids in sorted(hits.items()))
    return [
        "test files reference DEFERRED criteria that were never built -- deferred scope is parked, "
        f"not in this ticket: delete those test cases (no code may be demanded for them): {detail}"
    ]


async def check_deferred_ac_residue(
    provider: Any, thread_id: str, entries: list[dict[str, Any]]
) -> list[str]:
    """Deferral containment, test side (user requirement 2026-08-31): a NEVER-DELIVERED deferred
    criterion must have no test naming it -- a red test citing a deferred id would drag the whole
    parked feature into the build, because minimal-code-to-green's job is 'make every failing
    test pass'. Delivered-then-deferred criteria (coded_run_id set) keep their tests on purpose:
    the code stays in the tree, parked, and its regression tests with it. Runs at the same two
    call sites as check_retired_ac_residue (ac-to-tests verify, last rebuild gate). Moved here
    unchanged from ac_coverage_gate.py (that module imports it back), now delegating its
    message-building to `deferred_ac_residue_violations` above."""
    parked_unbuilt = {
        e["id"]
        for e in entries
        if e.get("kind") == "acceptance_criterion"
        and e.get("status") == "deferred"
        and not e.get("coded_run_id")
    }
    hits = await _grep_test_files_for_ids(provider, thread_id, parked_unbuilt)
    return deferred_ac_residue_violations(hits)


def completed_ac_protection_violations(completed: set[str], present: set[str]) -> list[str]:
    """Pure decision half of `check_completed_ac_protection`: given the completed AC ids and the
    ids still PRESENT somewhere in the test tree, the violation message(s) for whichever completed
    ids are no longer present anywhere (empty if none)."""
    problems: list[str] = []
    for ac_id in sorted(completed - present):
        problems.append(
            f"no test file names completed criterion {ac_id} any more -- its regression tests were "
            "deleted or renamed; restore them (completed criteria keep their tests)"
        )
    return problems


def completed_ac_ids(entries: list[dict[str, Any]]) -> set[str]:
    """Live criteria whose regression tests are protected: delivered (`coded_run_id`) AND with the
    runner-reported test names a healthy metrics run recorded (`test_ids`, spec_ledger.stamp_delivery).
    Pure. Shared by `check_completed_ac_protection` and `run_check_hook` so both agree.

    `test_ids` is the evidence that tests naming this id ever existed. The brownfield baseline
    pre-stamps `coded_run_id` on every reverse-engineered criterion (graph.py's brownfield plan
    approval) while the repo's existing tests carry none of those freshly minted ids -- without this
    condition the first ticket's verify demanded "restore" tests that never existed, which no
    redraft can satisfy. Such a criterion becomes protected once a clean run stamps real names."""
    return {
        e["id"]
        for e in entries
        if e.get("kind") == "acceptance_criterion"
        and e.get("status") in ("active", "revised")
        and e.get("coded_run_id")
        and e.get("test_ids")
    }


async def check_completed_ac_protection(
    provider: Any, thread_id: str, baseline_commit: str | None, entries: list[dict[str, Any]]
) -> list[str]:
    """Completed criteria (`completed_ac_ids`: coded_run_id and test_ids stamped by a healthy
    metrics run) are settled: their regression tests must survive. Incidental shared-code/file edits are deliberately NOT policed
    -- the regression suite guards behavior, and this stage's own tooling (create/edit, no delete)
    routinely rewrites a whole test file to add new cases, which a line-level diff cannot tell
    apart from genuine rework of the untouched ones sitting in the same file. An earlier
    line-diff-based "no added line may mention a completed AC" check was removed after it fired on
    exactly that: a normal whole-file rewrite for NEW work reads every pre-existing line as
    "added," false-flagging every completed AC the file happens to also cover (observed live: one
    rewritten controller test file alone false-flagged 8 already-delivered criteria). Presence is
    the check that actually matters and cannot be fooled by reformatting.

    Id-presence (does any test file still name the id), never runner-reported test-name grepping:
    runner names are FQNs/joined titles that don't exist verbatim in source. An AC coded but with
    no tests on disk at all is a deletion either way. `baseline_commit` is unused now (kept in the
    signature -- callers already pass it, and a future precision check may want it again).

    Moved here unchanged from ac_coverage_gate.py (that module imports it back), now delegating its
    message-building to `completed_ac_protection_violations` above."""
    del baseline_commit
    completed = completed_ac_ids(entries)
    if not completed:
        return []
    present: set[str] = set()
    for ids in (await _grep_test_files_for_ids(provider, thread_id, completed)).values():
        present.update(ids)
    return completed_ac_protection_violations(completed, present)


def unattributed_tests(ac_ids: list[str], test_files: dict[str, str]) -> dict[str, int]:
    """Per file, how many test declarations carry NO recognisable AC id. Pure. Moved here unchanged
    from ac_coverage_gate.py (that module imports it back).

    The generic safety net for this whole class of defect. Attribution works by finding an AC id
    inside a model-authored test name, and no pattern can cover a convention nobody controls -- four
    spellings had to be added reactively, each discovered only after a run had already reported "0
    tests" for criteria that were tested. The failure mode is what makes it dangerous: an unmatched
    name is indistinguishable from an untested criterion, so the gate reports a confident zero.

    A file full of test declarations where NOTHING matched is therefore reported as an attribution
    problem, not as an absence of tests. That distinction is the whole point: "I could not read this"
    and "there is nothing here" must never look the same.
    """
    out: dict[str, int] = {}
    known = set(ac_ids)
    for path, contents in (test_files or {}).items():
        decls = test_declarations(list(enumerate(contents.splitlines(), start=1)))
        unmatched = sum(1 for _line_no, _name, ids in decls if not set(ids) & known)
        if unmatched:
            out[path] = unmatched
    return out


def ui_relevant_ac_ids(content_dict: dict[str, Any], active_ac_ids: list[str]) -> set[str]:
    """ACs the stage itself marked user-facing, from its own coverage_plan. Pure. Moved here
    unchanged from ac_coverage_gate.py's `_ui_relevant_ac_ids` (that module imports it back under
    this same public name).

    The model's `ui_relevant` flag is used here rather than a guess from the AC text: it already has
    to decide this to choose a test kind, and requiring an e2e test for a criterion nobody considers
    user-facing would force browser tests onto pure calculation rules.
    """
    plan = ((content_dict or {}).get("test_suite") or {}).get("coverage_plan") or []
    flagged = {str(entry.get("ac_id")) for entry in plan if entry.get("ui_relevant")}
    return {ac for ac in active_ac_ids if ac in flagged}


def ui_relevant_missing_e2e(ac: str, per_level: dict[str, int], ui_relevant: set[str]) -> list[str]:
    """Pure: the one-line "no end-to-end test, and this criterion is user-facing" shortfall,
    extracted out of `ac_coverage_gate.depth_shortfalls`'s own per-AC problem list (that function
    calls this directly instead of keeping its own inline copy) so a same-turn hook can run just
    this one check, given only what the test files themselves show, without the rest of
    `depth_shortfalls`'s GREEN-phase-only/count-based checks."""
    if ac in ui_relevant and per_level["e2e"] < 1:
        return ["no end-to-end test, and this criterion is user-facing"]
    return []


def run_check_hook(payload: dict[str, Any]) -> dict[str, Any]:
    """Everything the `--check-hook` CLI reports, computed once over one shared payload -- the same
    function a unit test can call directly, so the CLI wrapper below has no logic of its own to
    drift from what a caller importing this module gets.

    `payload` keys (all optional -- a missing key just skips that check, same fail-open-per-check
    posture every sibling hook takes):
      - `ledger_diff`: raw stdout of `git diff --name-only -- <ledger path>` (ledger integrity)
      - `ledger_entries`: the ledger's own `entries` list (retired/deferred/completed residue,
        unattributed-tests' own "any real ledger AC id, ever" universe)
      - `test_files`: {path: contents} for every test file the hook could read this turn, CAPPED
        (the hook's own `TEST_FILE_LISTING_CAP`) -- used for `unattributed_tests` and (via
        `coverage_plan` below) the ui_relevant-e2e/`count_tests_per_ac` check, matching the
        first-60 half of `ac_coverage_gate.check_ac_coverage`'s per-AC listing (ruling R4 keeps the
        hook at 60: that ui_relevant-e2e count is a dead rule).
      - `residue_test_files`: {path: contents}, UNCAPPED -- used for retired/deferred residue and
        completed-AC protection ONLY, mirroring `_grep_test_files_for_ids`'s own uncapped
        `_TEST_FILE_LISTING` scan those three provider-based checks use. `completed_protection` is
        an ABSENCE-IMPLIES-VIOLATION check: a completed AC's regression test genuinely surviving
        past the cap must never read as "deleted" just because a capped listing didn't reach it --
        that would same-turn hard-block something the real (uncapped) gate correctly allows. Falls
        back to `test_files` when omitted, so a caller/test that only ever exercised the single-set
        shape keeps working unchanged.
      - `eligible_ac_ids`: this ticket's not-yet-delivered criteria (the hook's `eligibleAcIds`),
        or None when they can't be computed. Yields `uncovered_ac_ids`, read over
        `residue_test_files` too: it is absence-implies-violation like `completed_protection`, so
        a criterion whose only test sits past the cap must never read as untested.
      - `run_id` + `touched_paths` (the paths this run changed: untracked, plus the diff against
        the baseline): both present yields `stale_reworded` (`stale_reworded_tests`), over
        `residue_test_files`, for the criteria reworded in `run_id` -- only this ticket's when
        `eligible_ac_ids` is given, the gate's own scope.
      - `playwright_config`: a playwright.config.* file's contents, or None if none was found
      - `coverage_plan`: the ac-to-tests draft's own `test_suite.coverage_plan` list (ui_relevant
        flags) -- may be stale by one turn (the draft is persisted by the orchestrator between
        turns, not by the model itself), same "best-effort nudge, never the authority" posture as
        every provider-based check's own real-time verify counterpart.
    """
    ledger_entries = payload.get("ledger_entries") or []
    test_files = payload.get("test_files") or {}
    residue_test_files = payload.get("residue_test_files")
    if residue_test_files is None:
        residue_test_files = test_files

    retired, deferred, all_ledger_ac_ids, active_ac_ids = _ledger_ac_sets(ledger_entries)
    completed = completed_ac_ids(ledger_entries)

    present: set[str] = set()
    for ids in find_ac_id_hits(residue_test_files, completed).values():
        present.update(ids)

    retired_hits = find_ac_id_hits(residue_test_files, retired)
    deferred_hits = find_ac_id_hits(residue_test_files, deferred)
    result: dict[str, Any] = {
        "ledger_integrity": ledger_integrity_violations(payload.get("ledger_diff") or ""),
        "retired_residue": retired_ac_residue_violations(retired_hits),
        "deferred_residue": deferred_ac_residue_violations(deferred_hits),
        "completed_protection": completed_ac_protection_violations(completed, present),
        # The AC ids the three prose lists above name, machine-readable, so the Stop hook can tell a
        # NEW finding from a re-worded one without parsing the prose.
        "residue_ac_ids": {
            "retired": sorted(set().union(*retired_hits.values())),
            "deferred": sorted(set().union(*deferred_hits.values())),
            "completed": sorted(completed - present),
        },
        "unattributed_tests": unattributed_tests(all_ledger_ac_ids, test_files),
    }

    eligible_ac_ids = payload.get("eligible_ac_ids")
    if eligible_ac_ids is not None:
        result["uncovered_ac_ids"] = uncovered_ac_ids(eligible_ac_ids, residue_test_files)

    run_id = payload.get("run_id")
    touched = payload.get("touched_paths")
    if run_id and touched is not None:
        modified = modified_ac_ids(ledger_entries, run_id)
        if eligible_ac_ids is not None:
            modified &= set(eligible_ac_ids)
        result["stale_reworded"] = stale_reworded_tests(modified, residue_test_files, set(touched))

    playwright_config = payload.get("playwright_config")
    if playwright_config is not None:
        result["screenshot_missing"] = not check_screenshot_capture_mode(playwright_config)

    coverage_plan = payload.get("coverage_plan")
    if coverage_plan is not None and test_files:
        result["ui_relevant_missing_e2e"] = _ui_relevant_missing_e2e(
            coverage_plan, test_files, active_ac_ids, all_ledger_ac_ids,
        )

    return result


def _ledger_ac_sets(ledger_entries: list[dict[str, Any]]) -> tuple[set[str], set[str], list[str], list[str]]:
    """(retired, deferred-and-never-coded, every ledger AC id, active-or-revised AC ids). Pure."""
    retired = {
        e["id"] for e in ledger_entries
        if e.get("kind") == "acceptance_criterion" and e.get("status") == "retired"
    }
    deferred = {
        e["id"] for e in ledger_entries
        if e.get("kind") == "acceptance_criterion"
        and e.get("status") == "deferred"
        and not e.get("coded_run_id")
    }
    all_ledger_ac_ids = [e["id"] for e in ledger_entries if e.get("kind") == "acceptance_criterion"]
    active_ac_ids = [
        e["id"] for e in ledger_entries
        if e.get("kind") == "acceptance_criterion" and e.get("status") in ("active", "revised")
    ]
    return retired, deferred, all_ledger_ac_ids, active_ac_ids


def _ui_relevant_missing_e2e(
    coverage_plan: Any, test_files: dict[str, str], active_ac_ids: list[str], all_ledger_ac_ids: list[str],
) -> dict[str, list[str]]:
    """Per active AC flagged ui_relevant in the coverage plan, what its tests lack. Pure."""
    ac_ids_in_tests = sorted({ac for ac in active_ac_ids} | set(all_ledger_ac_ids))
    counts = count_tests_per_ac(ac_ids_in_tests, test_files)
    ui_relevant = ui_relevant_ac_ids({"test_suite": {"coverage_plan": coverage_plan}}, active_ac_ids)
    missing_e2e: dict[str, list[str]] = {}
    for ac in active_ac_ids:
        problems = ui_relevant_missing_e2e(ac, counts.get(ac, {"unit": 0, "integration": 0, "e2e": 0}), ui_relevant)
        if problems:
            missing_e2e[ac] = problems
    return missing_e2e


# Self-check ledger, shared with ac_coverage_gate's self-check: one story, one completed AC (coded,
# with a named test) and one retired AC.
_DEMO_LEDGER_ENTRIES: list[dict[str, Any]] = [
    {"id": "US-0001", "kind": "user_story", "status": "active"},
    {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active", "coded_run_id": "r1",
     "test_ids": ["[US-0001.1] works"]},
    {"id": "US-0002.1", "kind": "acceptance_criterion", "status": "retired"},
]


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.gates.ac_residue_checks` (no sandbox, no DB --
    every function here except the four provider-based wrappers is pure, and those four are
    self-checked by ac_coverage_gate.py's own `_demo_provenance_checks` against a fake provider,
    unchanged by this move)."""

    # --- ledger_integrity_violations -------------------------------------------------------------
    assert ledger_integrity_violations("") == []
    assert ledger_integrity_violations("   \n") == []
    tampered = ledger_integrity_violations(f" M {LEDGER_PATH}\n")
    assert tampered and LEDGER_PATH in tampered[0], tampered

    # --- retired/deferred/completed, pure halves --------------------------------------------------
    assert retired_ac_residue_violations({}) == []
    retired_hit = retired_ac_residue_violations({"apps/web/x.spec.ts": {"US-0002.1"}})
    assert retired_hit and "US-0002.1" in retired_hit[0], retired_hit

    assert deferred_ac_residue_violations({}) == []
    deferred_hit = deferred_ac_residue_violations({"apps/web/y.spec.ts": {"US-0004.1"}})
    assert deferred_hit and "US-0004.1" in deferred_hit[0], deferred_hit

    assert completed_ac_protection_violations({"US-0001.1"}, {"US-0001.1"}) == []
    deleted = completed_ac_protection_violations({"US-0001.1"}, set())
    assert deleted and "US-0001.1" in deleted[0], deleted
    # A completed AC surviving in a file that ALSO grew unrelated new tests is still fine -- presence
    # is the whole check, and this is the shape that used to false-flag before protection-B's removal.
    assert completed_ac_protection_violations({"US-0001.1", "US-0003.1"}, {"US-0001.1", "US-0003.1"}) == []

    # --- completed_ac_ids: protection needs recorded test names, not just a delivery stamp --------
    # The brownfield baseline pre-stamps coded_run_id with no test_ids; the repo's existing tests
    # never named those freshly minted ids, so protecting them demanded tests that never existed.
    protected = completed_ac_ids([
        {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active", "coded_run_id": "r1", "test_ids": ["t"]},
        {"id": "US-0001.2", "kind": "acceptance_criterion", "status": "active", "coded_run_id": "brownfield"},
        {"id": "US-0001.3", "kind": "acceptance_criterion", "status": "retired", "coded_run_id": "r1", "test_ids": ["t"]},
        {"id": "US-0001.4", "kind": "acceptance_criterion", "status": "active", "test_ids": ["t"]},
    ])
    assert protected == {"US-0001.1"}, protected

    # --- test_declarations: the one "this line declares a test" walk ------------------------------
    def decls(text: str) -> list[tuple[int, str, list[str]]]:
        """Runs test_declarations over the given text numbered from line 1."""
        return test_declarations(list(enumerate(text.splitlines(), start=1)))

    assert decls("test('[US-0001.2] adds a note', async () => {});\ndescribe('suite', () => {});") == [
        (1, "[US-0001.2] adds a note", ["US-0001.2"])
    ], "JS title extracted; describe is not a test"
    assert decls("it.only(\"[US-0001.3] x\", () => {});")[0][1] == "[US-0001.3] x"
    dotnet = decls(
        '[Fact(DisplayName = "[US-0002.1] rejects empty")]\n'
        "public async Task Rejects_Empty()\n"
        "{\n}\n"
        "public void Helper() { }\n"
        "[Theory]\n\n"
        "public void TestUS00022Works(int x) { }\n"
    )
    assert dotnet == [
        (2, "[US-0002.1] rejects empty", ["US-0002.1"]),
        (8, "TestUS00022Works", ["US-0002.2"]),
    ], dotnet
    assert decls("class TestNotes:\n    def test_us_0003_1_lists(self):\n        pass\n    def helper(self): pass\n") == [
        (2, "test_us_0003_1_lists", ["US-0003.1"])
    ]
    # Sparse grep output: an attribute separated from the method by unseen lines is not "above" it.
    assert test_declarations([(1, "[Fact]"), (5, "public void Lonely() { }")]) == []
    assert test_declarations([(4, "[Fact]"), (5, "public void Adjacent() { }")]) == [(5, "Adjacent", [])]
    # xUnit's usual [Theory]: [InlineData] rows sit between the attribute and the method.
    assert decls(
        '[Theory(DisplayName = "[US-0002.3] rejects")]\n[InlineData(1)]\n[InlineData(2)]\npublic void Rejects(int n) { }\n'
        "[Theory]\n[MemberData(nameof(Cases))]\npublic void Test_US_0002_4_Lists(int n) { }\n"
    ) == [(4, "[US-0002.3] rejects", ["US-0002.3"]), (7, "Test_US_0002_4_Lists", ["US-0002.4"])]
    # JS table tests: the title is the second call's argument, often below the table.
    assert decls(
        "it.each([[1], [2]])('[US-0003.2] adds %i', (n) => {});\n"
        "it.each([\n  { a: 1 },\n  {\n    a: 2,\n  },\n])('[US-0003.3] keeps $a', ({ a }) => {\n  expect(a).toBe(a);\n});\n"
        "test.each`\n  a    | b\n  ${1} | ${2}\n`(\"[US-0003.4] sums $a\", ({ a }) => {});\n"
        "it.each(cases)(title, () => {});\n"
    ) == [
        (1, "[US-0003.2] adds %i", ["US-0003.2"]),
        (2, "[US-0003.3] keeps $a", ["US-0003.3"]),
        (10, "[US-0003.4] sums $a", ["US-0003.4"]),
    ]
    # Sparse lines: a `.each` title past a gap is never claimed.
    assert test_declarations([(1, "it.each(["), (9, "])('[US-0003.5] x', () => {});")]) == []
    # A `.each` in a comment opens no table, so a later unrelated literal is never its title...
    assert decls("// it.each would fold these\nconst w = make()('[US-0003.6] fixture');\n") == []
    assert decls("/*\n * it.each would fold these\n */\nconst w = make()('[US-0003.6] fixture');\n") == []
    # ...a real one's scan ends at the next test declaration (it left the statement)...
    assert decls(
        "const run = it.each;\ntest('[US-0003.7] real', () => {\n  run(rows)('[US-0003.8] nope');\n});\n"
    ) == [(2, "[US-0003.7] real", ["US-0003.7"])]
    # ...but not at a comment inside its table.
    assert decls("it.each([\n  // rows test.each also feeds: http://example.test\n  [1],\n])('[US-0003.9] y', (n) => {});\n") == [
        (1, "[US-0003.9] y", ["US-0003.9"])
    ]
    # NUnit: stacked [TestCase(..., TestName = "...")] rows all credit their ids; the first names it.
    assert decls(
        '[TestCase(1, TestName = "[US-0006.1] one")]\n[TestCase(2, TestName = "[US-0006.2] two")]\n'
        "public void Adds(int n) { }\n"
    ) == [(3, "[US-0006.1] one", ["US-0006.1", "US-0006.2"])]

    # --- find_ac_id_hits: the hook's local equivalent of _grep_test_files_for_ids -----------------
    assert find_ac_id_hits({}, {"US-0001.1"}) == {}
    assert find_ac_id_hits({"t.spec.ts": "irrelevant"}, set()) == {}
    hit_files = {
        "apps/web/x.spec.ts": "test('[US-0002.1] old feature', () => {});",
        "apps/web/y.spec.ts": "test('[US-0009.9] unrelated', () => {});",
    }
    assert find_ac_id_hits(hit_files, {"US-0002.1"}) == {"apps/web/x.spec.ts": {"US-0002.1"}}
    assert find_ac_id_hits(hit_files, {"US-0002.1", "US-0009.9"}) == {
        "apps/web/x.spec.ts": {"US-0002.1"}, "apps/web/y.spec.ts": {"US-0009.9"},
    }

    # --- unattributed_tests: known-good input doesn't flag, known-bad does ------------------------
    named_ok = {"t/T.cs": "[Fact]\npublic void TestUS00011Works(){ Assert.True(x); }\n"}
    assert unattributed_tests(["US-0001.1"], named_ok) == {}
    anonymous = {
        "t/CounterTests.cs": (
            "[Fact]\npublic void IncrementAddsOne(){ Assert.Equal(1, c.Value); }\n"
            "[Fact]\npublic void DecrementSubtractsOne(){ Assert.Equal(0, c.Value); }\n"
        )
    }
    assert unattributed_tests(["US-0001.1"], anonymous) == {"t/CounterTests.cs": 2}
    helpers_only = {"t/T.cs": "public CounterTests(){ }\npublic void Dispose(){ }\n"}
    assert unattributed_tests(["US-0001.1"], helpers_only) == {}, "helpers are not tests"

    # --- uncovered_ac_ids: eligible criteria no test declaration names ----------------------------
    coverage_suite = {
        "web/a.test.ts": (
            "it.each([\n  [1],\n])('[US-0005.1] adds %i', (n) => {\n  expect(n).toBe(n);\n});\n"
            "// US-0005.4 is covered by the api suite\n"
            "const seed = () => '[US-0005.4] fixture';\n"
            "describe('[US-0005.6] notes', () => {\n  it('lists them', () => {});\n});\n"
            "test('[US-0002.10] other', () => {});\n"
        ),
        "api/T.cs": (
            '[Theory(DisplayName = "[US-0005.2] rejects")]\n[InlineData(1)]\npublic void Rejects(int n) { }\n'
            "public void Seed_US_0005_5() { }\n"
        ),
        "api/test_lists.py": '@pytest.mark.parametrize("n", [1])\ndef test_us_0005_3_lists(n):\n    assert n\n',
    }
    eligible = ["US-0005.1", "US-0005.2", "US-0005.3", "US-0005.4", "US-0005.5", "US-0005.6", "US-0002.1", "US-0002.10"]
    # Credited: it.each, [Theory]+[InlineData], pytest, US-0002.10. Not: a comment (5.4), a helper
    # (5.4 string, 5.5 method), a describe title (5.6), a prefix of a named id (US-0002.1).
    assert uncovered_ac_ids(eligible, coverage_suite) == ["US-0002.1", "US-0005.4", "US-0005.5", "US-0005.6"]
    assert uncovered_ac_ids([], coverage_suite) == []
    assert uncovered_ac_ids(["US-0005.1"], {}) == ["US-0005.1"]

    # --- modified_ac_ids: one entry per change_status branch, only "modified" survives ------------
    def ac(ac_id: str, status: str = "active", **runs: str) -> dict[str, Any]:
        """Builds a minimal acceptance-criterion ledger entry with the given status and run-id fields."""
        return {"id": ac_id, "kind": "acceptance_criterion", "status": status, **runs}

    branches = [
        ac("US-0007.1", "retired", first_seen_run_id="r0", last_revised_run_id="r"),  # deleted
        ac("US-0007.2", "deferred", first_seen_run_id="r0", last_revised_run_id="r"),  # deferred
        ac("US-0007.3", activated_run_id="r", first_seen_run_id="r0", last_revised_run_id="r"),  # activated
        ac("US-0007.4", first_seen_run_id="r", last_revised_run_id="r"),  # new
        ac("US-0007.5", "revised", first_seen_run_id="r0", last_revised_run_id="r"),  # modified
        ac("US-0007.6", first_seen_run_id="r0", last_revised_run_id="r"),  # modified (active)
        ac("US-0007.7", first_seen_run_id="r0", last_revised_run_id="r0"),  # unchanged
        ac("US-0007.8", "retired", first_seen_run_id="r0", last_revised_run_id="r0"),  # unchanged
        {"id": "US-0007", "kind": "user_story", "status": "active", "first_seen_run_id": "r0", "last_revised_run_id": "r"},
    ]
    assert modified_ac_ids(branches, "r") == {"US-0007.5", "US-0007.6"}, modified_ac_ids(branches, "r")
    assert modified_ac_ids(branches, "r9") == set()
    assert modified_ac_ids([], "r") == set()

    # --- stale_reworded_tests: untouched files naming a reworded id in a test declaration ---------
    reworded_suite = {
        "api/notes.test.ts": "test('[US-0007.5] serves notes', () => {});\n",  # untouched: stale
        "api/touched.test.ts": "test('[US-0007.5] serves notes', () => {});\n",  # this run edited it
        "api/other.test.ts": "test('[US-0007.7] unchanged', () => {});\n",  # names an unchanged id
        "api/prefix.test.ts": "test('[US-0007.50] a longer id', () => {});\n",  # US-0007.5 is a prefix only
        "api/comment.test.ts": "// US-0007.6 was reworded\nconst x = 1;\n",  # no test declaration
    }
    assert stale_reworded_tests({"US-0007.5", "US-0007.6"}, reworded_suite, {"api/touched.test.ts"}) == {
        "US-0007.5": ["api/notes.test.ts"]
    }
    assert stale_reworded_tests(set(), reworded_suite, set()) == {}

    # --- ui_relevant_ac_ids / ui_relevant_missing_e2e ----------------------------------------------
    plan = {"test_suite": {"coverage_plan": [
        {"ac_id": "US-0001.1", "ui_relevant": True},
        {"ac_id": "US-0002.1", "ui_relevant": False},
    ]}}
    assert ui_relevant_ac_ids(plan, ["US-0001.1", "US-0002.1"]) == {"US-0001.1"}
    assert ui_relevant_missing_e2e(
        "US-0001.1", {"unit": 3, "integration": 0, "e2e": 0}, {"US-0001.1"}
    ) == ["no end-to-end test, and this criterion is user-facing"]
    # Not ui_relevant -- no e2e requirement even with zero e2e tests.
    assert ui_relevant_missing_e2e("US-0002.1", {"unit": 3, "integration": 0, "e2e": 0}, {"US-0001.1"}) == []
    # ui_relevant WITH an e2e test -- clears.
    assert ui_relevant_missing_e2e("US-0001.1", {"unit": 0, "integration": 0, "e2e": 1}, {"US-0001.1"}) == []

    # --- check_screenshot_capture_mode: content check, not path check ------------------------------
    assert check_screenshot_capture_mode("use: { screenshot: 'on', baseURL: process.env.BASE_URL }")
    assert check_screenshot_capture_mode('use: { screenshot: "on" }')
    assert not check_screenshot_capture_mode("use: { baseURL: process.env.BASE_URL }")
    assert not check_screenshot_capture_mode("use: { screenshot: 'only-on-failure' }")

    # --- run_check_hook: the CLI entry point's own shared function ---------------------------------
    ledger_entries = [*_DEMO_LEDGER_ENTRIES, {"id": "US-0003.1", "kind": "acceptance_criterion", "status": "deferred"}]
    payload = {
        "ledger_diff": "",
        "ledger_entries": ledger_entries,
        "test_files": {
            "apps/web/x.spec.ts": (
                "test('[US-0002.1] retired feature still here', () => {});\n"
                "test('[US-0003.1] deferred feature still here', () => {});\n"
            ),
            "apps/api.Tests/OrphanTests.cs": "[Fact]\npublic void SomeUnrelatedHelperTest(){ Assert.True(true); }\n",
        },
        "playwright_config": "use: { baseURL: process.env.BASE_URL }",
        "coverage_plan": [{"ac_id": "US-0001.1", "ui_relevant": True}],
    }
    out = run_check_hook(payload)
    assert out["ledger_integrity"] == []
    assert out["retired_residue"] and "US-0002.1" in out["retired_residue"][0]
    assert out["deferred_residue"] and "US-0003.1" in out["deferred_residue"][0]
    # US-0001.1 is completed (coded_run_id) but names no test anywhere in this payload -- flagged.
    assert out["completed_protection"] and "US-0001.1" in out["completed_protection"][0]
    assert out["residue_ac_ids"] == {"retired": ["US-0002.1"], "deferred": ["US-0003.1"], "completed": ["US-0001.1"]}, out
    assert out["unattributed_tests"] == {"apps/api.Tests/OrphanTests.cs": 1}
    assert out["screenshot_missing"] is True
    assert "US-0001.1" in out["ui_relevant_missing_e2e"], out["ui_relevant_missing_e2e"]

    # --- residue_test_files: the completed-AC-past-the-cap false-block this must NOT produce -------
    # US-0004.1 is completed and its ONLY surviving regression test lives in a file that the hook's
    # own CAPPED `test_files` listing never reached (position 61+ in a maturing multi-ticket repo,
    # simulated here by simply leaving it out of `test_files` entirely). Reusing the SAME capped
    # `test_files` for completed-AC protection (the bug this fix closes) would misreport it as
    # deleted -- reproduced first, then shown fixed by the separate uncapped `residue_test_files`.
    past_cap_entries = [
        {"id": "US-0004", "kind": "user_story", "status": "active"},
        {"id": "US-0004.1", "kind": "acceptance_criterion", "status": "active", "coded_run_id": "r2",
         "test_ids": ["TestUS00041StillHere"]},
    ]
    past_cap_test_files = {
        "apps/api.Tests/UnrelatedTests.cs": "[Fact]\npublic void SomeUnrelatedTest(){ Assert.True(true); }\n",
    }
    past_cap_residue_files = {
        **past_cap_test_files,
        "apps/api.Tests/z_position_61/SurvivingTests.cs": (
            "[Fact]\npublic void TestUS00041StillHere(){ Assert.True(true); }\n"
        ),
    }
    bug_reproduced = run_check_hook({
        "ledger_entries": past_cap_entries,
        "test_files": past_cap_test_files,  # no residue_test_files -- falls back to the capped set
    })
    assert bug_reproduced["completed_protection"] and "US-0004.1" in bug_reproduced["completed_protection"][0], (
        "sanity check: without a separate uncapped set, a past-the-cap survivor IS misreported as "
        f"deleted -- {bug_reproduced['completed_protection']}"
    )
    fixed = run_check_hook({
        "ledger_entries": past_cap_entries,
        "test_files": past_cap_test_files,
        "residue_test_files": past_cap_residue_files,
    })
    assert fixed["completed_protection"] == [], (
        "completed_protection must NOT flag a regression test that survives past the capped "
        f"test_files set once residue_test_files (uncapped) is supplied -- {fixed['completed_protection']}"
    )

    # --- uncovered_ac_ids through run_check_hook: only with eligible ids, read past the cap -------
    assert "uncovered_ac_ids" not in fixed, "no eligible_ac_ids, no uncovered check"
    past_cap_uncovered = run_check_hook({
        "ledger_entries": past_cap_entries,
        "test_files": past_cap_test_files,
        "residue_test_files": past_cap_residue_files,
        "eligible_ac_ids": ["US-0004.1", "US-0004.2"],
    })
    assert past_cap_uncovered["uncovered_ac_ids"] == ["US-0004.2"], past_cap_uncovered

    # --- stale_reworded through run_check_hook: needs both run_id and touched_paths ---------------
    reworded_payload = {"ledger_entries": branches, "residue_test_files": reworded_suite}
    assert "stale_reworded" not in run_check_hook({**reworded_payload, "touched_paths": []}), "no run_id, no check"
    assert "stale_reworded" not in run_check_hook({**reworded_payload, "run_id": "r"}), "no touched set, no check"
    assert run_check_hook({**reworded_payload, "run_id": "r", "touched_paths": ["api/touched.test.ts"]})[
        "stale_reworded"
    ] == {"US-0007.5": ["api/notes.test.ts"]}
    # eligible_ac_ids given: only this ticket's reworded criteria (the gate's own scope).
    assert run_check_hook({**reworded_payload, "run_id": "r", "touched_paths": [], "eligible_ac_ids": ["US-0007.6"]})[
        "stale_reworded"
    ] == {}

    # A minimal payload (nothing gathered yet -- e.g. an in-flight first turn) must not crash and
    # must report nothing.
    empty_out = run_check_hook({})
    assert empty_out["ledger_integrity"] == []
    assert empty_out["retired_residue"] == []
    assert empty_out["unattributed_tests"] == {}
    assert "screenshot_missing" not in empty_out
    assert "ui_relevant_missing_e2e" not in empty_out

    print("ac_residue_checks self-check: all assertions passed")


if __name__ == "__main__":
    # The Stop hook's own entry point: a JSON payload (see run_check_hook's own docstring for its shape)
    # on stdin, JSON results on stdout -- or, with no `--check-hook`, the self-check.
    check_hook_cli(run_check_hook, _demo)
