"""P4's AC-coverage half of the deterministic_verify gate: every active Acceptance Criterion in
.ai-dev-workflow/spec/ledger.json must have at least one test whose name embeds its AC id, and that test must
currently be FAILING (a passing "new" test before any implementation exists is almost certainly
tautological -- this is TDD's RED step, checked mechanically rather than trusted to the model's
own self-report).

Pass/fail now comes from the runners' own STRUCTURED reports (`.trx`, vitest/jest JSON, Playwright
JSON) via `status_from_structured_reports`. Console-text scraping remains only as a fallback for a
suite whose runner offers no machine-readable reporter, and whatever the structured reports decide is
final -- the text pass cannot overwrite it.

That ordering is the fix for a specific, real defect this module's docstring used to disclaim: a stub
named `Test_US_0003_1_..._WhenCapacityOverlapDuplicateAndWeeklyMaxRulesPass_Succeeds` threw
NotImplementedException, so it was correctly RED, but "RulesPass" made the text-marker match read it
as PASSING -- the gate then rejected it as tautological and no redraft could ever fix it. A `.trx`
carries `outcome="Failed"` and cannot be misread that way. Console output has a layout; a report has
a schema.

Attribution (which test covers which criterion) prefers the canonical `[US-0001.2]` id in the test's
DISPLAY name, which every runner reports verbatim; see `test_results.attributed_ac_ids` for why that
beats both a mangled method name and an xUnit `[Trait]` (whose value never reaches the trx at all).
"""

from __future__ import annotations

import json
import logging
import re
import shlex
from dataclasses import dataclass
from typing import Any

from .. import chat_model, config, repo_files, stack_runner, tech_stack_signals, test_results, workflow_persistence
from ..schemas import legacy_tech_stack, scaffold_provided_ids
from ..tree_build_lock import with_tree_build_lock
from . import test_quality_checks
from .checks import Check, CheckLog
from .ac_residue_checks import (
    _DEMO_LEDGER_ENTRIES,
    _TEST_FILE_LISTING,
    check_completed_ac_protection,
    check_deferred_ac_residue,
    check_ledger_integrity,
    check_retired_ac_residue,
    ui_relevant_ac_ids as _ui_relevant_ac_ids,
    ui_relevant_missing_e2e,
    unattributed_tests,
)
from .test_quality_checks import (
    AC_MENTION_ERE,
    MAX_TEST_BODY_SIMILARITY,
    MIN_DISTINCT_ASSERTIONS_PER_AC,
    MIN_NON_E2E_TESTS_PER_AC,
    MIN_TESTS_BEFORE_ASSERTION_CHECK,
    ac_ids_in_name,
    asserting_test_count,
    classify_test_level,
    count_tests_per_ac,
    distinct_assertion_targets,
    flaky_navigation_waits,
    id_variants,
    non_testid_locators,
    _tests_for_ac,
)
from .write_scope_checks import _is_pipeline_owned, _is_test_path
from ..sandbox.provider import SandboxProvider
from pydantic import BaseModel, model_validator

from ..schemas import StageReport
from ..spec_ledger import LEDGER_PATH, change_status, own_ac_ids_from_specification

logger = logging.getLogger(__name__)

# Where the test-run agent tees the suite's complete console output for this gate to read.
AC_TEST_OUTPUT_PATH = "agent-work/ac-test-output.txt"


# ac_test_run.md's <<planned_test_files>> for a run with no approved test plan to account for.
NO_PLANNED_TEST_FILES = "   (no planned list for this run -- find every test root yourself; leave `files` empty)"


class SuiteRun(BaseModel):
    """One test root the run agent found and ran (or tried to)."""

    root: str
    files: list[str] = []
    """The planned test files (as listed in the prompt) this root's runner covers."""
    ran: bool = True
    """False when the runner stopped before running a single test."""
    reason: str = ""
    """When `ran` is false: the runner's own error line, verbatim."""


# The runner report names the test-run prompt prescribes (prompts/ac_test_run.md), and the only
# `artifacts` entries AcTestRunReport takes as result_artifacts when that list is empty.
_RUNNER_REPORT_NAME_RE = re.compile(r"\.trx$|(^|/)ac-run-[^/]*\.json$", re.IGNORECASE)


class AcTestRunReport(StageReport):
    """What the test-run agent must report (prompts/ac_test_run.md)."""

    output_artifact: str = ""
    exit_ok: bool = False
    suites: list[SuiteRun] = []
    """Every test root the agent found, the planned test files each covers, and whether its runner
    ran any test. Stack-agnostic on purpose. A root that produced no results otherwise just vanished
    from `result_artifacts` while the other roots' results read as the whole suite (2026-10-01: a
    web suite whose config never loaded was silently absent from the TDD-red verdict) -- the red
    gate now requires every planned test file under some suite, so a suite can't drop out unseen."""
    result_artifacts: list[str] = []
    """Machine-readable runner reports (.trx / vitest-json / playwright-json).

    These are preferred over `output_artifact` for deciding which tests passed. Console text has a
    LAYOUT, not a schema: deciding pass/fail from it means matching words like "pass" in lines that
    also contain test names, and a test called `...RulesPass_Succeeds` was once read as passing when
    it was a stub throwing NotImplementedException. A `.trx` says `outcome="Failed"`.
    """

    @model_validator(mode="after")
    def _result_artifacts_from_artifacts(self) -> "AcTestRunReport":
        """A run that saved its runner reports but listed them only under `artifacts` still counts.
        Observed live (run cbeaf19f): the red-gate turn wrote ac-run.trx and both ac-run-*.json,
        listed them in `artifacts`, left `result_artifacts` empty -- the gate read "no parseable
        runner report" and a whole fix lap plus a second red-gate run were spent on a correct red
        run. Only the report names the run prompt prescribes are taken -- `*.trx` and
        `ac-run-*.json`, the ones cleared before every lap, so they are this lap's -- never any
        other .json/.xml: the outcome parsers read an arbitrary JSON object (package.json,
        .last-run.json) as a made-up failing test, which would let the TDD-red gate pass on no
        real report."""
        if not self.result_artifacts:
            self.result_artifacts = [a for a in self.artifacts if _RUNNER_REPORT_NAME_RE.search(a)]
        return self


# One line of a test runner's console output naming a test and its outcome -- covers dotnet test's
# default console logger, vitest's default reporter, and jest/playwright's default reporters
# closely enough for this purpose (all print a pass/fail glyph or word beside the test name).
# Outcome markers are matched as WORDS/GLYPHS, never as bare substrings of the whole line. The
# line contains the test's own NAME, and names legitimately contain these words -- observed live:
# `Test_US_0003_1_AssignStaff_WhenCapacityOverlapDuplicateAndWeeklyMaxRulesPass_Succeeds` was a
# stub that threw NotImplementedException (correctly RED), but "RulesPass" made a substring match
# classify it as PASSING, so the gate rejected it as tautological and no redraft could ever fix it.
_FAIL_MARKERS = ("fail", "failed", "✗", "×")
_PASS_MARKERS = ("pass", "passed", "ok", "✓", "√")

# A word boundary that treats identifier characters (including _) as part of a word, so "RulesPass"
# does not match "pass" while "Passed:" and "[PASS]" do.
def _has_marker(line: str, markers: tuple[str, ...]) -> bool:
    """Whether the line carries any of the pass or fail markers as a whole word (letters, digits and _ count as
    word characters, so RulesPass is not a pass); the symbol markers match anywhere."""
    lowered = line.lower()
    for marker in markers:
        if marker in ("✗", "×", "✓", "√"):
            if marker in line:
                return True
            continue
        for match in re.finditer(re.escape(marker), lowered):
            before = lowered[match.start() - 1] if match.start() else " "
            after_index = match.end()
            after = lowered[after_index] if after_index < len(lowered) else " "
            if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
                return True
    return False


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_PATH_TOKEN_RE = re.compile(r"[\w@./\\-]+\.[A-Za-z0-9]+")


def _extract_failed_files(lines: list[str]) -> list[str]:
    """File paths named on file-level FAIL/ERROR lines. Greenfield TDD-red tests routinely die at
    IMPORT (the module under test doesn't exist yet, its dependency isn't installed yet) -- the
    runner then prints one FAIL line per file and never reaches per-test name lines, so the ids
    inside those files are invisible to the per-line scan and must be attributed via the files."""
    failed: list[str] = []
    for line in lines:
        upper = line.upper()
        if "FAIL" not in upper and "ERROR" not in upper:
            continue
        for token in _PATH_TOKEN_RE.findall(line):
            if "/" in token and (".test." in token or ".spec." in token or "test" in token.lower()):
                failed.append(token)
    return sorted(set(failed))


def resolve_test_command(tech_stack: dict[str, Any]) -> str | None:
    """Public: exit's manifest completion records this as the manifest's test_command.

    Consults the tech-stack stage's own detected `testing_frameworks`/`package_managers`
    (already derived from the repo's real lockfile/devDependencies by the tech-stack-conventions
    skill -- schemas.TechStack, not guessed here) before falling back to a generic per-language
    command. Previously this ignored both fields entirely and always guessed the same
    vitest-or-jest / bare-python command regardless of what was actually detected -- wrong for a
    repo using e.g. mocha, poetry, or uv, and wrong at the exit gate specifically, since that
    guess is what gets written into the manifest and replayed against the repo's real test suite
    (Task: Tickets View audit finding). Also applies `ecosystem_root_prefix` for node/python, the
    same monorepo-root fix `dotnet_root_prefix` already has below -- a bare command at the wrong
    directory fails immediately, same failure class as .NET's MSB1003.

    KNOWN LIMITATION, tracked deliberately (Task 6 toolchain-command reuse, requirement 1): this
    resolves exactly ONE stack (the first branch below that matches -- dotnet, else ts/js, else
    python), never a genuine polyglot monorepo's SECOND stack (e.g. a dotnet backend + a separate
    React frontend both have their own test suites; only the dotnet branch fires). Before Task 6,
    that single-stack answer only ever reached a human-facing manifest field with zero execution
    consequence (exit_nodes.py's `test_command`, informational only) -- Task 6 made it the default,
    LLM-skipping answer `run_resolved_test_command` executes DIRECTLY at up to 4 execution sites
    (`rebuild.py`'s TDD-red gate, `ac_coverage_gate.py`'s own ac-test-run, `test_hardening_nodes.py`'s
    test-hardening-run) whose correctness this pipeline's TDD-red/coverage contracts actually rely
    on. A dual-stack repo's second stack's tests are simply invisible to a resolved-path run -- the
    zero-outcomes-triggers-rediscovery guard at each call site only protects against "nothing at
    all", not "real but incomplete coverage of one stack out of two". This is a materially larger
    blast radius than before Task 6, not a new bug introduced by it -- if a genuine polyglot repo's
    red-gate/coverage correctness regresses, look here first before assuming the resolved command
    itself is wrong.
    """
    languages = [str(l).lower() for l in tech_stack_signals.presence_values(tech_stack, "languages")]
    testing_frameworks = [str(t).lower() for t in tech_stack_signals.presence_values(tech_stack, "testing_frameworks")]
    package_managers = [str(p).lower() for p in tech_stack_signals.presence_values(tech_stack, "package_managers")]

    if tech_stack_signals.dotnet_detected(tech_stack):
        return f"{tech_stack_signals.dotnet_root_prefix(tech_stack)}dotnet test --logger 'console;verbosity=normal'"

    if "typescript" in languages or "javascript" in languages:
        prefix = tech_stack_signals.ecosystem_root_prefix(tech_stack, "node")
        if "vitest" in testing_frameworks:
            return f"{prefix}npx --yes vitest run --reporter=verbose"
        if "jest" in testing_frameworks:
            return f"{prefix}npx --yes jest --verbose"
        if "mocha" in testing_frameworks:
            return f"{prefix}npx --yes mocha"
        # Detection inconclusive -- same generic guess as before, now at least root-prefixed.
        return f"{prefix}npx --yes vitest run --reporter=verbose || npx --yes jest --verbose"

    if "python" in languages:
        prefix = tech_stack_signals.ecosystem_root_prefix(tech_stack, "python")
        runner = "poetry run" if "poetry" in package_managers else "uv run" if "uv" in package_managers else "python -m"
        return f"{prefix}{runner} pytest -v"

    return None


def resolve_test_report_format(tech_stack: dict[str, Any]) -> tuple[str, str] | None:
    """(resolve_test_command()'s resolved base command, machine-readable report format) for a
    stack shape this pipeline already knows how to parse structurally -- `"trx"` (test_results.
    parse_trx) or `"vitest-json"` (test_results.parse_vitest_json, which also reads jest's `--json`
    shape) -- else None.

    None covers every shape resolve_test_command() itself has no SINGLE confident answer for: no
    detected stack at all, mocha (no reporter format this pipeline already parses), python/pytest
    (same), or the ambiguous "vitest-or-jest" `||`-joined fallback command (two candidate tools,
    not one -- augmenting either half with a reporter flag would silently drop the other). Callers
    (run_resolved_test_command below, test_hardening_nodes.py) fall through to their existing LLM
    discovery turn in every one of these cases, unchanged -- same "resolver's table doesn't cover
    this" contract resolve_test_command's own None already has.
    """
    command = resolve_test_command(tech_stack)
    if not command or " || " in command:
        return None
    if "dotnet test" in command:
        return command, "trx"
    if "vitest run" in command or ("jest" in command and "vitest" not in command):
        return command, "vitest-json"
    return None


def with_test_reporter(command: str, fmt: str, output_path: str) -> str:
    """`command` (resolve_test_report_format()'s base command) augmented with the SAME
    machine-readable reporter flag `prompts/ac_test_run.md` already instructs a discovery agent to
    add itself, writing to `output_path` (repo-relative), regardless of any `cd` prefix baked into
    `command` by `dotnet_root_prefix`/`ecosystem_root_prefix` for a monorepo.

    `REPO_ROOT="$(pwd)"` is captured FIRST, before any such `cd` -- the sandbox always execs a fresh
    command at the repo root, so this is always the repo root regardless of what `command` does
    next -- and `output_path` is anchored to it explicitly, so the report lands at the same
    repo-relative path `repo_files.read_repo_file` reads back regardless of which directory the
    test tool itself ran from.
    """
    if fmt == "trx":
        flag = f'--logger "trx;LogFileName=$REPO_ROOT/{output_path}"'
    elif "vitest run" in command:
        flag = f"--reporter=json --outputFile=$REPO_ROOT/{output_path}"
    else:  # jest
        flag = f"--json --outputFile=$REPO_ROOT/{output_path}"
    return f'REPO_ROOT="$(pwd)"; {command} {flag}'


async def clear_runner_artifacts(provider: SandboxProvider, thread_id: str, tee_path: str) -> None:
    """Fresh-lap evidence guard, run before every test run whose reports a gate then parses: the
    write-scope gate treats runner artifacts (ac-run-*.json, test-results/, *.trx) as
    pipeline-owned, so a PREVIOUS lap's reports survive on disk. Deletes them along with the tee --
    stale evidence must never pass (or fail) a lap. Shared by this gate and rebuild's TDD-red gate,
    whose model-run fallback once reported lap 1's agent-work/*.trx path on every later lap, so the
    gate re-read lap 1's one passing test while the fresh run had all 25 failing (2026-10-01)."""
    await provider.exec_in_sandbox(
        thread_id,
        f"rm -f {shlex.quote(tee_path)}; "
        "find . \\( -name node_modules -o -name .git -o -name .playwright-browsers \\) -prune -o "
        "-type f \\( -iname 'ac-run-*.json' -o -iname '*.trx' \\) -print0 | xargs -0 -r rm -f; "
        "find . \\( -name node_modules -o -name .git \\) -prune -o "
        "-type d \\( -name test-results -o -name TestResults \\) -print0 | xargs -0 -r rm -rf",
        runs_as="agent",  # the agent's own runner artifacts
    )


async def run_resolved_test_command(
    provider: SandboxProvider, thread_id: str, tech_stack: dict[str, Any], *, output_path_base: str,
) -> AcTestRunReport | None:
    """Deterministic first choice before any LLM discovery turn (Task 6, requirement 1): run
    resolve_test_command()'s answer directly, augmented with `with_test_reporter`, and synthesize
    an AcTestRunReport shaped exactly like a real discovery turn's -- so every downstream consumer
    (parsing `result_artifacts`, checking `exit_ok`, the zero-outcomes-triggers-rediscovery guard
    each of this function's 3 callers already has or adds) runs completely unchanged regardless of
    which path produced it. Mirrors `rebuild._replay_build`/`test_coverage_gate.
    _replay_coverage_contract`'s own "no model in the loop, judge the tree as it is now" shape.

    Returns None -- never a report claiming success -- when `resolve_test_report_format` has no
    answer for this stack, or the deterministic run produced no readable artifact at all. Callers
    MUST fall through to their existing LLM discovery turn in either case; this function does not
    decide "zero outcomes" for them (that parse happens downstream of `result_artifacts`,
    identically for either path, which is what actually enforces the correctness guard).
    """
    resolved = resolve_test_report_format(tech_stack)
    if resolved is None:
        return None
    base_command, fmt = resolved
    output_path = f"{output_path_base}.{'trx' if fmt == 'trx' else 'json'}"
    await provider.exec_in_sandbox(thread_id, f"mkdir -p agent-work; rm -f {shlex.quote(output_path)}", runs_as="agent")
    # Under the sandbox's tree-build lock (tree_build_lock), bounded by a whole suite run's limit
    # (EVAL_TIMEOUT_SECONDS). It used to get the exec's 30s docker-admin default, which killed any
    # .NET suite past 30s every time, and the run fell through to a paid discovery turn.
    locked, exec_timeout = with_tree_build_lock(
        with_test_reporter(base_command, fmt, output_path), config.EVAL_TIMEOUT_SECONDS
    )
    result = await provider.exec_in_sandbox(thread_id, locked, timeout_seconds=exec_timeout, runs_as="agent")
    raw = await repo_files.read_repo_file(provider, thread_id, output_path)
    if not raw:
        return None
    return AcTestRunReport(
        success=True, ready_for_next_stage=True, exit_ok=result.ok,
        result_artifacts=[output_path],
        summary=f"resolved deterministically via resolve_test_command(), no discovery turn: {base_command}",
    )


# --- per-AC test DEPTH -------------------------------------------------------------------------
# The threshold is PHASE-DEPENDENT. The full requirement is 2 tests below the browser layer per
# criterion, but ac-to-tests writes every test BEFORE any implementation exists: there is no module
# to unit-test yet, so the model reaches for the one level that can be written against nothing -- a
# Playwright spec. Enforcing 2 there produced three consecutive fresh runs that escalated at the cap
# on "only 0 test(s) below the browser layer", having written `Api.Tests.csproj` and no `.cs` files
# at all. So the RED phase (here) asks for 0 -- a deliberate reduction, not an oversight, with a
# compensating control: `MIN_NON_E2E_TESTS_PER_AC` (the FULL threshold, plus the anti-padding
# checks -- fiat-stub/absence-only/distinct-assertion/near-duplicate) moved to test_quality_checks.py
# (2026-09-21, imported above), enforced at minimal-code-to-green via
# `test_coverage_gate.check_ac_depth`/`test_quality_checks.ac_depth_report` -- where the
# implementation exists and a unit test is a thing that can actually be written. That is the plan's
# own audit finding A3.
#
# What ac-to-tests still enforces: at least one test naming every criterion, those tests actually
# failing (TDD red, checked mechanically), an e2e test for every criterion the stage marks
# ui_relevant. Raise this above 0 only with evidence that the drafting model has started writing
# below-browser tests at this phase. See config.py's own entry for this setting -- centralized
# there as part of the Org Settings migration.


def duplicate_test_bodies(ac_id: str, test_files: dict[str, str]) -> int:
    """How many of this AC's tests are near-duplicates of an earlier one. Pure.

    difflib rather than jscpd: jscpd runs in the sandbox over the whole repo and reports a repo-wide
    percentage, which cannot answer "are THIS criterion's three tests actually three tests".
    """
    return len(duplicate_test_pairs(ac_id, test_files))


def duplicate_test_pairs(ac_id: str, test_files: dict[str, str]) -> list[tuple[str, str]]:
    """(duplicate test label, original test label) per near-duplicate, so feedback names both --
    thin AC-scoped wrapper around test_quality_checks.duplicate_pairs (see that function's
    docstring for the alpha-normalisation reasoning, run d8b09f43/US-0005.1)."""
    return test_quality_checks.duplicate_pairs(_tests_for_ac(ac_id, test_files))


# Same physical rulebook for ac_to_tests_draft.md and ac_to_tests_audit.md (user directive,
# 2026-09-17, same reasoning as SPECIFICATION_HARD_RULES/specification_shared_segment.md): both
# prompts used to independently hand-type these two rules, and a check against the REAL gate below
# found their matcher lists had already drifted incomplete -- neither prompt mentioned
# toBeNull()/toBeUndefined()/toBeEmpty(), Assert.DoesNotContain, or the Python
# assertIsNone/assertFalse/assertNotIn matchers test_quality_checks._ABSENCE_ASSERTION_RE actually
# enforces (imported via that module below). One physical copy, read off the real regexes, closes
# that drift permanently instead of re-typing a third (still possibly incomplete) list here.
AC_TO_TESTS_NAMING_RULES: tuple[str, ...] = (
    "Every test must carry its criterion id in the exact canonical form the ledger spells it "
    "(`US-0001.2`), in the test's DISPLAY name -- square-bracketed at the start "
    "(`[US-0001.2] ...`) for a language whose test runner reports an arbitrary string (Playwright, "
    "pytest), or in an xUnit/NUnit `DisplayName` for a language whose method name cannot contain "
    "`-`/`.` (a C# method name mangles the id, and `[Trait(\"AC\", ...)]` does NOT work -- its "
    "value never reaches the .trx report at all). A name that mangles the id still usually works "
    "via a fallback matcher, but the fallback is counted and reported -- use the bracketed/"
    "DisplayName form so attribution is exact, not inferred.",
    "A test that asserts that something is ABSENT before any assertion that anything IS present "
    "is rejected, even if an anchor follows later -- on a page/object that never rendered/was "
    "never built, every absence "
    "check is trivially true, so such a test would pass identically against a completely broken "
    "app. This covers, across every runner this pipeline supports: Playwright's `toHaveCount(0)`, "
    "`.not.*`, `toBeNull()`, `toBeUndefined()`, `toBeEmpty()`; xUnit/NUnit's `Assert.Null`/"
    "`Assert.Empty`/`Assert.False`/`Assert.DoesNotContain`; and Python's `assertIsNone`/"
    "`assertFalse`/`assertNotIn`. Before the first absence assertion, anchor on something that "
    "must exist for the scenario to be meaningful (`toBeVisible()`, `Assert.NotNull`, a rendered "
    "element/text) -- this applies even to a 'does not show X'/'no longer renders Y' negative test: "
    "prove the page rendered, THEN prove X is absent.",
    # Enforced by check_ac_coverage's AC_MODIFIED_TESTS_STALE check (not a naming rule, but the same
    # one-physical-copy reason: draft and audit must read the rule the gate applies).
    "A criterion the Specification marks `change: \"modified\"` was reworded this run, and its "
    "existing tests (grep for its id) still assert the OLD wording against code that implements it. "
    "EVERY test naming it must fail against the current code, a test of a part the rewording did not "
    "change (ordering, error handling, an empty state) included: drive each through what the "
    "rewording changed -- a persona the old wording excluded, through the real role check; the new "
    "value or response -- or remove a test that never reaches the changed code and cover that part "
    "through the changed path instead. Each row of a table-driven test is its own test, so a row for a "
    "persona the old wording already allowed (an Admin, `@as:all-roles`) is rejected too. A test of a "
    "reworded criterion that still passes is rejected -- left in place, it would make the build stage "
    "stub out working code.",
)

# Same one-physical-copy strategy as AC_TO_TESTS_NAMING_RULES above, for a DIFFERENT reason: this
# is advisory, not gate-enforced -- no Python check below can judge whether a test actually proves
# a range/absence claim, so unlike its sibling this tuple has no matching deterministic_verify
# branch to stay honest against. Root-caused LIVE (income-investor session f0fef8ba, 2026-09-19,
# ac-to-tests cycles 0->1 and 1->2): both real audit findings that round shared one shape a test
# anchored only at a rule's own NAMED reference points cannot distinguish the correct
# implementation from a plausible, wrong one. "US-0018.1 ... covered ONLY by
# apps/web/tests/e2e/evaluator.spec.ts ... No unit or integration test anywhere in the suite
# submits more than 2 holdings to the Evaluator to prove the absence of a cap" -- a test with 1-2
# holdings passes an Evaluator that secretly caps at 3. "the spec requires ... smoothly
# interpolated ... a naive step-function implementation (if <= green: 1.0 elif >= red: 0.0 else:
# 0.5) would pass every one of these tests" -- tests only at the two threshold constants cannot
# tell a step function from a true interpolation. draft_rules/audit_rules concatenate this WITH
# AC_TO_TESTS_NAMING_RULES (graph.py) so both roles read the identical text, same reasoning as
# specification_shared_segment.md.
AC_TO_TESTS_COVERAGE_GUIDANCE: tuple[str, ...] = (
    "A rule stated as a claim ACROSS A RANGE or an ABSENCE OF A LIMIT ('accepts any number of X', "
    "'no minimum or maximum', 'smoothly interpolated between thresholds', 'unbounded') is not "
    "proven by tests anchored only at the rule's own named reference points (the couple of example "
    "values the AC text or the neighbouring code happen to mention, or the threshold constants "
    "themselves) -- those also pass a WRONG implementation that hard-codes a cap just past them, or "
    "that steps between thresholds instead of truly interpolating. Also probe a value that would "
    "expose such a wrong implementation: well beyond any example given (many more items than any "
    "case named in the AC, to prove no hidden cap), or strictly BETWEEN two named thresholds, not "
    "just AT them (to prove genuine interpolation rather than a step function). Before finishing, "
    "ask of each such rule: would a plausible but wrong implementation still pass every test I wrote "
    "for it? If yes, add the one that would catch it.",
    "When a rule you can state this way is implemented beneath the UI (a validator, a service "
    "function, a pure calculation), prove it directly at that layer even if a browser-level test "
    "for the same journey also exists -- a UI test that the app accepted the input proves the UI "
    "forwarded it, not that the underlying function itself carries no limit.",
)


def absence_only_test_labels(ac_id: str, test_files: dict[str, str]) -> list[str]:
    """Labels of this AC's tests that assert absence before any presence anchor -- thin
    AC-scoped wrapper around test_quality_checks.absence_only_labels (see that function's
    docstring for the presence-anchor reasoning, observed live on blazor-dotnet US-0006.1)."""
    return test_quality_checks.absence_only_labels(_tests_for_ac(ac_id, test_files))


def fiat_stub_tests(ac_id: str, test_files: dict[str, str]) -> int:
    """How many of this AC's tests fail by fiat -- their only assertion is an unconditional failure.

    Distinct from the assertion-FREE stub asserting_test_count already tolerates: an empty skeleton
    is the documented RED-phase form, while `Assert.True(false, "RED: ...")` is red paint -- it makes
    the suite fail without encoding any behavior, pads the depth counts, and (being a one-liner)
    trips the near-duplicate check with feedback the drafting model has proven unable to act on
    (observed live: 96 fiat stubs, 6 laps burned re-wording two stub messages). A body with at
    least one real assertion alongside a fiat one is NOT counted -- e.g. Assert.Fail inside a catch
    block guarding a genuine act-assert path.
    """
    return len(fiat_stub_labels(ac_id, test_files))


def fiat_stub_labels(ac_id: str, test_files: dict[str, str]) -> list[str]:
    """The fiat-failing tests' labels ("path :: decl line"), so feedback names what to rewrite --
    thin AC-scoped wrapper around test_quality_checks.fiat_stub_labels."""
    return test_quality_checks.fiat_stub_labels(_tests_for_ac(ac_id, test_files))


def category_spread(content_dict: dict[str, Any], ac_id: str) -> set[str]:
    """The test categories the stage itself claims for this AC, from its own coverage_plan."""
    plan = ((content_dict or {}).get("test_suite") or {}).get("coverage_plan") or []
    categories: set[str] = set()
    for entry in plan:
        if str(entry.get("ac_id")) != ac_id:
            continue
        for key in ("categories", "category"):
            value = entry.get(key)
            if isinstance(value, str):
                categories.add(value)
            elif isinstance(value, list):
                categories.update(str(v) for v in value)
    return {c for c in categories if c}


def _per_report_outcomes(reports: dict[str, str]) -> list[dict[str, str]]:
    """`{test name -> 'pass'|'fail'}` per runner report, format chosen by extension (an
    unrecognised file is skipped rather than guessed at). Pure."""
    out: list[dict[str, str]] = []
    for path, contents in (reports or {}).items():
        lowered = path.lower()
        if lowered.endswith(".trx"):
            out.append(test_results.parse_trx(contents))
        elif lowered.endswith(".json"):
            # vitest/jest and playwright both emit JSON with different shapes; try both and take
            # whichever actually parsed, rather than inferring intent from the filename.
            out.append(test_results.parse_vitest_json(contents) or test_results.playwright_outcomes(contents))
    return out


def structured_report_outcomes(reports: dict[str, str]) -> dict[str, str]:
    """Every runner-reported test's outcome across all reports, merged (a name failing in any
    report is a fail). Pure."""
    merged: dict[str, str] = {}
    for outcomes in _per_report_outcomes(reports):
        for name, result in outcomes.items():
            merged[name] = "fail" if "fail" in (merged.get(name), result) else result
    return merged


def status_from_structured_reports(
    ac_ids: list[str], reports: dict[str, str]
) -> tuple[dict[str, str], dict[str, int]]:
    """`({ac_id -> 'pass'|'fail'}, attribution tally)` from runner reports keyed by path. Pure.

    The authoritative path. `reports` maps a file path to its contents; the format is chosen by
    extension, so an unrecognised file is skipped rather than guessed at. An AC fails if ANY test
    attributed to it failed -- the same rule the eval layer applies, for the same reason.

    Replaces deciding pass/fail from console text, which the module docstring has long flagged as a
    known shortcut. That shortcut had a real failure: a stub named
    `Test_US_0003_1_..._WhenCapacityOverlapDuplicateAndWeeklyMaxRulesPass_Succeeds` threw
    NotImplementedException -- correctly RED -- but "RulesPass" made a marker match classify it as
    PASSING, so the gate rejected it as tautological and no redraft could fix it. A `.trx` carries
    `outcome="Failed"` and cannot be misread that way.
    """
    known = set(ac_ids)
    per_ac: dict[str, str] = {}
    tally = {"canonical": 0, "fallback": 0, "unattributed": 0}
    for outcomes in _per_report_outcomes(reports):
        for name, result in outcomes.items():
            ids, mechanism = test_results.attributed_ac_ids(name)
            tally["unattributed" if mechanism == "none" else mechanism] += 1
            for ac_id in ids:
                if ac_id not in known:
                    continue
                if per_ac.get(ac_id) == "fail" or result == "fail":
                    per_ac[ac_id] = "fail"
                else:
                    per_ac[ac_id] = "pass"
    return per_ac, tally


# The file-level lint checks' listing cap (ruling C7): they read only a listing's first 60 test
# files, as they always have and as check-testid-locators-stop.mjs does, so the gate never blocks on
# a file the in-turn hook can't see. A fixed parity value, not a setting.
LINT_LISTING_CAP = 60


def per_ac_test_listing(listing: str) -> str:
    """R4's per-AC depth listing over `listing` (a `git ls-files -co ... | <filter>` pipeline): its
    first 60 paths, which are all the file-level lint checks read (helper files and files naming no
    AC included; ruling C7), then every listed text file (`-I`: never a binary artifact) whose
    contents match AC_MENTION_ERE, uncapped, so a criterion's count never stops at the 60th file. A
    path can appear twice; the caller drops the repeat, keeping the first, so the first 60 stay
    first. Exits 0 whatever matched. Pure.

    `ls-files -co`, not `git grep`: every test a turn writes is untracked until the platform commits
    after a green build, and `git grep` skips untracked files."""
    return (
        f"{{ {listing} | head -{LINT_LISTING_CAP}; "
        f"{listing} | xargs -r -d '\\n' grep -l -I -i -E {shlex.quote(AC_MENTION_ERE)} -- 2>/dev/null; }} || true"
    )


def _test_shape_problems(ac: str, test_files: dict[str, str]) -> list[str]:
    """depth_shortfalls: the AC's tests that pass without proving anything, named directly -- fiat
    failures (placeholder bodies) first, then absence-only tests."""
    problems: list[str] = []
    stub_labels = fiat_stub_labels(ac, test_files)
    if stub_labels:
        named = "; ".join(stub_labels[:3]) + (
            f"; and {len(stub_labels) - 3} more" if len(stub_labels) > 3 else ""
        )
        problems.append(
            f"{len(stub_labels)} of its test(s) fail by fiat (Assert.True(false) / "
            f"Assert.Fail / expect(true).toBe(false) placeholder bodies): {named} -- "
            "write the real arrange-act-assert against the not-yet-existing API instead; "
            "a compile or module-resolution failure is the expected RED signal at this stage"
        )

    # Absence-only tests, named right after the fiat stubs and for the same reason: both
    # are shapes that pass without proving anything, and both need naming directly rather
    # than being described in the abstract. The fix is one line, so the feedback says so.
    absence_labels = absence_only_test_labels(ac, test_files)
    if absence_labels:
        named = "; ".join(absence_labels[:3]) + (
            f"; and {len(absence_labels) - 3} more" if len(absence_labels) > 3 else ""
        )
        problems.append(
            f"{len(absence_labels)} of its test(s) assert absence (toHaveCount(0), "
            f".not.*, expect(...).resolves.toBeUndefined(), Assert.Null/False and friends) "
            f"before any assertion that something is present: {named} -- an anchor that "
            "only comes AFTER the absence checks proves nothing about the state they ran "
            "against, and when nothing rendered "
            "or nothing was called, every such check is trivially true, so these pass "
            "against a blank screen (or a function that does nothing) and would pass just "
            "as well if the app were entirely broken. Add a positive anchor FIRST, matched "
            "to what the test drives: a browser/component test anchors on the page "
            "(`await expect(page.getByTestId('...')).toBeVisible()` / a rendered element), "
            "while a unit test of an API client/service/store anchors on the observable "
            "call or state (`expect(fetchMock).toHaveBeenCalledWith('/api/tasks/1', "
            "expect.objectContaining({method: 'DELETE'}))`, or assert the store no longer "
            "contains the item AFTER first asserting it did). `resolves` alone proves only "
            "that no exception was thrown"
        )
    return problems


def _padding_problems(ac: str, test_files: dict[str, str] | None, min_non_e2e: int) -> list[str]:
    """depth_shortfalls' anti-padding checks for an AC with enough asserting tests: too few distinct
    assertion targets, and near-duplicate test bodies."""
    problems: list[str] = []
    # Anti-padding, only where there are tests to inspect: an AC with no tests already failed
    # above, and reporting "0 distinct assertions" alongside that is noise.
    # Counted over tests that ACTUALLY ASSERT, not all tests: RED-phase stubs assert nothing by
    # design, and including them turns correct TDD work into a padding finding.
    asserting = asserting_test_count(ac, test_files) if test_files else 0
    if asserting >= MIN_TESTS_BEFORE_ASSERTION_CHECK:
        targets = distinct_assertion_targets(ac, test_files)
        if len(targets) < MIN_DISTINCT_ASSERTIONS_PER_AC:
            problems.append(
                f"{asserting} asserting test(s) but only {len(targets)} distinct assertion "
                f"target(s) (need {MIN_DISTINCT_ASSERTIONS_PER_AC}) -- tests asserting the same "
                f"expression with a different literal are one test, not several"
            )
        pairs = duplicate_test_pairs(ac, test_files)
        if pairs:
            named = "; ".join(f"'{dup}' duplicates '{orig}'" for dup, orig in pairs[:3]) + (
                f"; and {len(pairs) - 3} more" if len(pairs) > 3 else ""
            )
            problems.append(
                f"{len(pairs)} of its test(s) are near-duplicate bodies of another test for the "
                f"same criterion (>= {int(MAX_TEST_BODY_SIMILARITY * 100)}% similar): {named} -- "
                "if the two tests have the SAME SHAPE and differ only in the inputs and expected "
                "values plugged into it, fold them into ONE table-driven test that keeps every "
                "case and its exact expected value (it.each/test.each/describe.each in JS/TS, "
                "xUnit [Theory]+[InlineData], NUnit [TestCase], pytest @pytest.mark.parametrize, "
                "or a loop over cases calling test(...) once per case in Playwright) -- that is "
                "still coverage for every case, as one declaration instead of several near-"
                "identical ones. Only when they are genuinely DIFFERENT BEHAVIORS, make the named "
                "duplicate assert a different observable (status code, header, store/state value, "
                "error path), or test the same behavior at a different layer (unit on the class + "
                "integration over HTTP). Rearranging the same assert is still a duplicate. A "
                f"table still counts as only ONE test toward the {min_non_e2e} "
                "below-the-browser-layer minimum -- if folding leaves this criterion with fewer, "
                "keep a test of a genuinely different behavior (an error path, a boundary) or at "
                "another layer alongside it"
            )
    return problems


def depth_shortfalls(
    counts: dict[str, dict[str, int]],
    ui_relevant: set[str],
    min_non_e2e: int = MIN_NON_E2E_TESTS_PER_AC,
    test_files: dict[str, str] | None = None,
    content_dict: dict[str, Any] | None = None,
) -> dict[str, list[str]]:
    """Per AC, the depth requirements it fails. Pure, so the thresholds are testable without a repo.

    `test_files`/`content_dict` are optional: without them only the count-based checks run, which is
    what the caller does when it could not read the test files at all.
    """
    shortfalls: dict[str, list[str]] = {}
    for ac, per_level in counts.items():
        problems: list[str] = []
        non_e2e = per_level["unit"] + per_level["integration"]
        total_tests = non_e2e + per_level["e2e"]
        if non_e2e < min_non_e2e:
            problems.append(
                f"only {non_e2e} test(s) below the browser layer (need {min_non_e2e}: unit and/or "
                f"integration -- a browser test cannot prove a rule beneath the UI)"
            )
        problems.extend(ui_relevant_missing_e2e(ac, per_level, ui_relevant))

        # Fiat-failure stubs are named FIRST and directly: they are what the model actually writes
        # when it wants red without work, and letting them fall through to the near-duplicate check
        # produces feedback about similarity the model answers by re-wording messages forever.
        if test_files:
            problems.extend(_test_shape_problems(ac, test_files))

        problems.extend(_padding_problems(ac, test_files, min_non_e2e))

        if content_dict is not None and total_tests > 0:
            categories = category_spread(content_dict, ac)
            if categories and categories <= {"happy_path"}:
                problems.append(
                    "every declared test category is happy_path -- a criterion needs at least one "
                    "negative, edge or adversarial case to be considered tested"
                )

        if problems:
            shortfalls[ac] = problems
    return shortfalls


@dataclass(frozen=True)
class AcCoverageOutcome:
    """The ac-to-tests coverage verdict: whether it passed, the feedback for the next draft, and the report."""
    passed: bool
    feedback: str
    report: dict[str, Any]


# Per-sub-check rows for check_ac_coverage (gates/checks.py). write_scope_gate.VERIFY_CHECKS
# prepends its own and re-exports the whole gate's list in execution order.
AC_CRITERIA_TO_COVER = Check(
    "ac_tests.criteria_to_cover", "Criteria to cover",
    "The ticket has acceptance criteria that still need tests. If every one is already delivered "
    "(or the ticket only retires criteria), there is nothing new to cover and the gate passes here.",
    "blocking",
)
AC_TEST_RUN = Check(
    "ac_tests.test_run", "Test suite ran",
    "The test suite was actually run and produced output this gate can read. Without it, coverage "
    "cannot be judged at all -- that is an infrastructure problem, not a coverage gap.",
    "blocking",
)
AC_COVERAGE = Check(
    "ac_tests.coverage", "Every criterion has a test",
    "Each acceptance criterion is named by at least one test, so nothing the ticket promises goes "
    "untested.",
    "collected",
)
AC_NOT_TAUTOLOGICAL = Check(
    "ac_tests.not_tautological", "Tests fail before implementation",
    "No test passes before the feature exists. A test that is already green with no code behind it "
    "almost certainly asserts nothing real.",
    "collected",
)
AC_SCAFFOLD_PROVIDED = Check(
    "ac_tests.scaffold_provided", "Criteria the scaffold already satisfies",
    "Criteria the approved plan marks as delivered by the scaffold itself may have every test "
    "passing already; they are listed here instead of failing the check above.",
    "advisory", condition="only when such a criterion's tests already pass",
)
AC_MODIFIED_TESTS_STALE = Check(
    "ac_tests.modified_tests_rewritten", "Reworded criteria's tests rewritten",
    "Every test of a criterion reworded this run fails before implementation. One that still "
    "passes -- asserting the old behaviour, or a part the rewording did not change -- would make "
    "the red gate stub delivered code instead of the stale test being rewritten.",
    "collected", condition="only when a criterion was reworded this run and the runner wrote a structured report",
)
AC_DEPTH = Check(
    "ac_tests.depth", "Criteria tested in depth",
    "Each criterion's tests are real and distinct: none fails by fiat or asserts only that something "
    "is absent, they are not near-copies asserting the same thing, and enough of them sit below the "
    "UI when this phase sets a minimum.",
    "collected", condition="only when the repository has test files",
)
AC_TESTID_LOCATORS = Check(
    "ac_tests.testid_locators", "Browser tests use data-testid",
    "End-to-end specs locate elements only by data-testid. Role, text or CSS locators can silently "
    "match a framework-injected element instead of the real one.",
    "collected",
)
AC_NAV_WAITS = Check(
    "ac_tests.nav_waits", "No flaky navigation waits",
    "End-to-end specs avoid waitForNavigation() and networkidle waits, which race multi-step "
    "redirects or never resolve; they assert on a visible element instead.",
    "collected",
)
AC_COVERAGE_CHECKS: tuple[Check, ...] = (
    AC_CRITERIA_TO_COVER, AC_TEST_RUN, AC_COVERAGE, AC_NOT_TAUTOLOGICAL, AC_SCAFFOLD_PROVIDED,
    AC_MODIFIED_TESTS_STALE, AC_DEPTH, AC_TESTID_LOCATORS, AC_NAV_WAITS,
)


async def approved_plan_scaffold_provided(
    provider: SandboxProvider, thread_id: str, baseline_commit: str | None,
) -> frozenset[str]:
    """The approved plan's scaffold_provided_criteria ids, read from 04-plan.approved.json AS
    COMMITTED AT `baseline_commit` (git show), never the working tree: ac-to-tests' write scope
    blanket-exempts .ai-dev-workflow/ (write_scope_checks._is_pipeline_owned), so this stage's own
    edit to that file would survive into this verify. The baseline is HEAD at this stage's first
    draft (graph.make_draft_node, capture_baseline_commit; a rewind resets it), which is after the
    plan's approval committed the file (graph._persist_if_sandboxed -> commit_ai_dev_workflow) and
    before any ac-to-tests turn. This verify has no GraphState, so the checkpointed approved_content
    the red gate reads is not reachable here; the baseline commit is the tamper-proof copy of the
    same content. Empty when there is no baseline or the file is not in it."""
    if not baseline_commit:
        return frozenset()
    spec = shlex.quote(f"{baseline_commit}:{workflow_persistence.PLAN_APPROVED_PATH}")
    result = await provider.exec_in_sandbox(thread_id, f"git show {spec} 2>/dev/null", runs_as="platform")
    if not result.ok:
        return frozenset()
    try:
        return scaffold_provided_ids(json.loads(result.stdout or ""))
    except json.JSONDecodeError:
        return frozenset()


def _ledger_ac_ids(raw_ledger: str | None) -> tuple[list[dict[str, Any]], list[str], list[str], dict[str, str]]:
    """The ledger's entries, its active AC ids, every AC id (retired included -- see
    unattributed_tests's own call site: that check's question, "did a real human ever write this AC
    id anywhere in the ledger", doesn't care whether the AC is still active), and AC id -> coded_run_id.
    An unreadable ledger yields empties. Pure."""
    ledger_entries: list[dict[str, Any]] = []
    active_ac_ids: list[str] = []
    all_ledger_ac_ids: list[str] = []
    coded_by_id: dict[str, str] = {}
    if raw_ledger is not None:
        try:
            ledger_entries = json.loads(raw_ledger).get("entries", [])
            active_ac_ids = [
                e["id"] for e in ledger_entries if e.get("kind") == "acceptance_criterion" and e.get("status") in ("active", "revised")
            ]
            all_ledger_ac_ids = [e["id"] for e in ledger_entries if e.get("kind") == "acceptance_criterion"]
            coded_by_id = {
                e["id"]: e["coded_run_id"]
                for e in ledger_entries
                if e.get("kind") == "acceptance_criterion" and e.get("coded_run_id")
            }
        except json.JSONDecodeError:
            pass
    return ledger_entries, active_ac_ids, all_ledger_ac_ids, coded_by_id


def _own_spec_scope(raw_spec: str | None) -> tuple[set[str], bool, list[str]]:
    """This ticket's own AC ids from the approved Specification, whether it parsed, and its
    retired ids (ACs + USs). An unreadable spec yields (set(), False, []). Pure."""
    own_ac_ids: set[str] = set()
    spec_parsed = False
    spec_retired: list[str] = []
    if raw_spec is not None:
        try:
            spec_doc = json.loads(raw_spec)
            own_ac_ids = own_ac_ids_from_specification(spec_doc)
            spec_retired = list(spec_doc.get("retired_ac_ids") or []) + list(spec_doc.get("retired_us_ids") or [])
            spec_parsed = True
        except json.JSONDecodeError:
            pass
    return own_ac_ids, spec_parsed, spec_retired


def _nothing_to_cover(log: CheckLog, completed_excluded: list[str], spec_retired: list[str]) -> AcCoverageOutcome:
    """Every own criterion is already delivered, and/or this is a deletion-only ticket (a spec with
    no stories, only retirements). Nothing new to cover is a PASS here -- trustworthy because coded
    stamps exist only from regression-clean metrics runs."""
    log.passed(
        AC_CRITERIA_TO_COVER,
        f"nothing to cover: all {len(completed_excluded)} criteria already delivered"
        if completed_excluded else "nothing to cover: ticket only retires criteria",
    )
    return AcCoverageOutcome(
        passed=True,
        feedback=(
            "No acceptance criteria await test coverage: "
            + (
                f"all {len(completed_excluded)} of this ticket's criteria are already coded and tested "
                "(ledger stamps)"
                if completed_excluded
                else "this ticket only retires criteria"
            )
            + " -- no new coverage required."
        ),
        report={"eligible": [], "completed_ac_ids_excluded": completed_excluded, "spec_retired": spec_retired},
    )


async def _run_ac_tests(
    provider: SandboxProvider, thread_id: str, *, chat_provider: str, run_id: str, lap: int,
) -> tuple[Any, str | None]:
    """Clear the runner artifacts and run the suite: resolve_test_command() first, deterministically,
    before any LLM turn (Task 6) -- only when it produces nothing usable (no answer for this stack, or
    its run's own artifact parses to zero outcomes -- decided further down, uniformly for either
    path) does a GHCP session run at all. Returns (run_report, console tee or None)."""
    await clear_runner_artifacts(provider, thread_id, AC_TEST_OUTPUT_PATH)
    tech_stack = await workflow_persistence.read_tech_stack_json(provider, thread_id)
    run_report = await run_resolved_test_command(
        provider, thread_id, tech_stack, output_path_base="agent-work/ac-test-resolved"
    )
    if run_report is None:
        # A GHCP session finds every test root and runs it, teeing the complete console output to
        # a file this gate then reads. Replaces "an audit model guesses a test command, Python
        # execs it" -- that guess kept running the wrong tool from the wrong directory on
        # generated monorepos, producing an MSB1003-style error instead of any test output, which
        # read here as "no AC is covered" and deadlocked the stage at its verify cap.
        run_report = await stack_runner.run_and_report(
            thread_id,
            stage_key="ac-test-run",
            prompt_name="ac_test_run",
            schema=AcTestRunReport,
            provider=chat_provider,
            run_id=run_id,
            lap=lap,
            output_path=AC_TEST_OUTPUT_PATH,
            planned_test_files=NO_PLANNED_TEST_FILES,
        )
    output = await repo_files.read_repo_file(provider, thread_id, AC_TEST_OUTPUT_PATH)
    return run_report, output


async def _structured_runner_reports(provider: SandboxProvider, thread_id: str, run_report: Any) -> dict[str, str]:
    """PREFERRED evidence: the runners' own structured reports (.trx / vitest-json / playwright-json),
    read BEFORE deciding anything about the console tee -- observed live (2026-08-30, greenfield
    angular-dotnet): the run agent produced a complete Playwright JSON every lap while (falsely)
    claiming it had also written the tee; the old missing-tee short-circuit threw that real
    evidence away and burned identical infra laps to halt."""
    structured_reports: dict[str, str] = {}
    for artifact in run_report.result_artifacts or []:
        rel = test_results.repo_relative(artifact)
        if not rel:
            continue
        contents = await repo_files.read_repo_file(provider, thread_id, rel)
        if contents:
            structured_reports[rel] = contents
    return structured_reports


async def _no_test_output(
    log: CheckLog, run_report: Any, thread_id: str, *, chat_provider: str, run_id: str, lap: int,
) -> AcCoverageOutcome:
    """No console tee and no structured report: an infra failure, never a coverage gap.
    run_report.summary is a SEPARATE session's (ac-test-run, not this draft's own) account of what
    happened, and it is frequently the actual diagnosis -- observed live: a .NET build failure (an
    analyzer rule violation) meant no .trx/console tee was ever produced, but run_report.error was
    empty (the runner considered "I investigated and explained the failure" a success) while
    run_report.summary named the exact file and rule. Dropping it left the draft session with a
    generic "no test output" message and nothing to act on."""
    diagnosis = run_report.error or run_report.summary or "no test output was captured"
    claimed = AC_TEST_OUTPUT_PATH in (run_report.summary or "") or bool(run_report.output_artifact)
    # The "ac-test-run" sub-agent session is keyed by (thread_id, "ac-test-run",
    # chat_model.lap_role("draft", run_id, lap)) -- until 2026-09-19 this close passed the bare
    # "draft" role and evicted nothing (see chat_model.lap_role) -- and,
    # unlike the stage's own draft session, nothing ever resets it on a bad turn -- so a session
    # that once fails to produce the tee/structured reports stays stuck replaying that same
    # failure on every later ac-to-tests lap (observed live: two INFRA RETRY attempts with
    # byte-identical diagnosis and unchanged paths, tripping the stall detector at the same
    # moment the infra-retry cap was reached). Close it here so the NEXT invocation -- this
    # verify's own retry, or a future lap's -- gets a fresh attempt instead of resuming the
    # same broken transcript.
    await chat_model.close_session(
        thread_id, "ac-test-run", chat_model.lap_role("draft", run_id, lap), provider=chat_provider
    )
    log.infra(AC_TEST_RUN, f"no test output or runner report captured: {diagnosis}")
    return AcCoverageOutcome(
        passed=False,
        feedback=(
            "The test suite could not be run, so AC coverage cannot be verified -- this is an "
            f"infra failure, not a coverage gap: {diagnosis}"
            + (
                f" NOTE: the run report claimed console output was captured to {AC_TEST_OUTPUT_PATH}, "
                "but no such file exists and no structured runner report was found either -- "
                "that claim was false; the output file MUST actually be written."
                if claimed else ""
            )
        ),
        report={"infra_error": "test_run_failed", "run_summary": run_report.summary},
    )


def _classify_console_lines(lines: list[str], active_ac_ids: list[str], ac_line_status: dict[str, str]) -> None:
    """Console scraping, the fallback for a suite whose runner offered no machine-readable reporter:
    per AC id, does any line naming it look like a FAIL, a PASS, or neither. Whatever the structured
    reports decided (already in `ac_line_status`) is FINAL -- a schema'd `outcome="Failed"` beats a
    line of text that happens to contain the word "pass". Mutates `ac_line_status`."""
    decided_by_schema = set(ac_line_status)
    active = set(active_ac_ids)
    for line in lines:
        # Boundary-aware (ac_ids_in_name), never a raw id substring: US-0001.1 must not take the
        # status of a line naming only US-0001.12.
        ac_ids_in_line = active.intersection(ac_ids_in_name(line))
        if not ac_ids_in_line:
            continue
        is_fail = _has_marker(line, _FAIL_MARKERS)
        is_pass = _has_marker(line, _PASS_MARKERS)
        for ac_id in ac_ids_in_line - decided_by_schema:
            if is_fail:
                ac_line_status[ac_id] = "fail"
            elif is_pass and ac_line_status.get(ac_id) != "fail":
                ac_line_status[ac_id] = "pass"
            elif ac_id not in ac_line_status:
                ac_line_status[ac_id] = "unknown"


async def _grep_tree_for_missing(
    provider: SandboxProvider, thread_id: str, missing: list[str], ac_line_status: dict[str, str],
) -> None:
    """An id embedded in ANY test file in the tree counts as covered-and-failing (mutates
    `ac_line_status`). Piped into xargs, not interpolated: `git ls-files -co` lists UNTRACKED files
    too, so a vendored directory (a browser npm downloaded into apps/web, say) can contribute
    thousands of /test|spec/ matches and push a single command line past the OS argv limit -- which
    killed metrics_compute's identical scan with "[WinError 206] The filename or extension is too
    long". Fixed here as well because the bug is the pattern, not the one call site."""
    id_patterns = " ".join(f"-e {shlex.quote(v)}" for ac in missing for v in id_variants(ac))
    excluded = "/(node_modules|\\.playwright-browsers|bin|obj|dist|build|\\.next|\\.venv|vendor|TestResults|coverage)/"
    grep = await provider.exec_in_sandbox(
        thread_id,
        "git ls-files -co --exclude-standard "
        "| grep -iE '(test|spec)' "
        f"| grep -vE {shlex.quote(excluded)} "
        f"| xargs -r -d '\\n' grep -h -F {id_patterns} -- 2>/dev/null | sort -u || true",
        runs_as="agent:verify",  # greps the agent's test files (R5)
    )
    # Two-stage, like ac_residue_checks: grep -F finds candidate lines, ac_ids_in_name re-parses
    # them boundary-aware -- `grep -o` printed US-0002.1 out of a line naming only US-0002.10.
    found_ids = {ac for line in (grep.stdout or "").splitlines() for ac in ac_ids_in_name(line)}
    for ac in missing:
        if ac in found_ids:
            ac_line_status[ac] = "fail"


def _stale_modified_tests(
    ledger_entries: list[dict[str, Any]], active_ac_ids: list[str], run_id: str, structured_reports: dict[str, str],
) -> tuple[set[str], list[str]]:
    """Reworded criteria: an AC counts as red when ANY of its tests fails, so a reworded criterion's
    old tests -- still asserting the old behaviour, still passing against the delivered code -- slip
    through next to one new failing test. The TDD-red gate then fails on every passing test of a
    new/modified criterion (rebuild.eligible_red_verdict) and its scaffold-only fixer stubs the
    DELIVERED code to turn them red, instead of the stale test being rewritten. Same function and
    same "modified" predicate the red gate uses, applied here where the tests can still be fixed.
    New criteria are left to the red gate (stubbing scaffold is fine). Returns (modified_ids, stale)."""
    entries_by_id = {e.get("id"): e for e in ledger_entries}
    modified_ids = {
        ac for ac in active_ac_ids
        if ac in entries_by_id and change_status(entries_by_id[ac], run_id) == "modified"
    }
    stale_modified: list[str] = []
    if modified_ids and structured_reports:
        from ..rebuild import eligible_red_verdict  # lazy: rebuild imports the gates package

        _red, stale_modified, _failed = eligible_red_verdict(structured_report_outcomes(structured_reports), modified_ids)
    return modified_ids, stale_modified


async def _read_listed_test_files(provider: SandboxProvider, thread_id: str) -> tuple[dict[str, str], dict[str, str]]:
    """The first 60 test files plus every one naming an AC (R4, per_ac_test_listing): this pass reads
    each listed file, so the files naming no AC stay capped; the grep-only residue/protection checks
    use the uncapped _TEST_FILE_LISTING. As agent:verify: it greps the agent's files. Returns
    (test_files -- the whole union the per-AC checks read, lint_files -- its first 60 for the
    file-level lint checks, C7)."""
    listing = await provider.exec_in_sandbox(
        thread_id, per_ac_test_listing(_TEST_FILE_LISTING), runs_as="agent:verify"
    )
    test_paths = list(dict.fromkeys(line.strip() for line in (listing.stdout or "").splitlines() if line.strip()))
    test_files: dict[str, str] = {}
    for path in test_paths:
        contents = await repo_files.read_repo_file(provider, thread_id, path)
        if contents is not None:
            test_files[path] = contents
    lint_files = {path: test_files[path] for path in test_paths[:LINT_LISTING_CAP] if path in test_files}
    return test_files, lint_files


async def _depth_check(
    provider: SandboxProvider, thread_id: str, *, active_ac_ids: list[str], all_ledger_ac_ids: list[str],
    content_dict: dict[str, Any], test_files: dict[str, str], lint_files: dict[str, str],
) -> tuple[dict[str, list[str]], dict[str, Any]]:
    """DEPTH: a criterion with one happy-path assertion is not a tested criterion. Reads the test
    files themselves rather than the runner output, because levels are decided by content (an
    integration test is one that stands up a real host -- see _INTEGRATION_SYMBOLS) and .NET keeps
    every level in one project, so a path proves nothing except e2e. Returns (depth_shortfall, depth_report)."""
    depth_report: dict[str, Any] = {}
    depth_shortfall: dict[str, list[str]] = {}
    if not test_files:
        return depth_shortfall, depth_report
    # Same tech-stack root the ac-to-tests prompt's web-root segment and write_scope_gate's
    # own boolean e2e check resolve (write_scope_gate._resolve_web_root) -- keeps a misplaced
    # e2e-shaped file from padding the "e2e" bucket here too, the same flattening bug this
    # whole gate exists to catch. Lazy import: write_scope_gate imports THIS module at call
    # time (verify_ac_to_tests), so a module-level import here would be circular.
    from .write_scope_gate import _resolve_web_root

    resolved_root, strict = await _resolve_web_root(provider, thread_id)
    counts = count_tests_per_ac(active_ac_ids, test_files, resolved_root if strict else None)
    ui_relevant = _ui_relevant_ac_ids(content_dict, active_ac_ids)
    # RED-phase threshold: this gate runs at ac-to-tests, before any implementation exists.
    # See config.MIN_NON_E2E_TESTS_PER_AC_RED for why it is not the full requirement.
    depth_shortfall = depth_shortfalls(
        counts,
        ui_relevant,
        min_non_e2e=config.MIN_NON_E2E_TESTS_PER_AC_RED,
        test_files=test_files,
        content_dict=content_dict,
    )
    depth_report = {"counts_per_ac": counts, "ui_relevant": sorted(ui_relevant)}
    # Attribution health, recorded whether or not the gate blocks. A criterion reported as
    # untested while its file is full of tests nothing could attribute is a PARSE failure, and
    # the feedback has to say so -- telling a model to "add tests for US-0001.1" when it already
    # wrote five is how a stage burns its whole budget.
    orphans = unattributed_tests(all_ledger_ac_ids, lint_files)
    if orphans:
        depth_report["unattributed_tests"] = orphans
    return depth_shortfall, depth_report


def _scope_active_ids(
    log: CheckLog, active_ac_ids: list[str], *, own_ac_ids: set[str], spec_parsed: bool, spec_retired: list[str],
    coded_by_id: dict[str, str],
) -> tuple[list[str], AcCoverageOutcome | None]:
    """Ruling 7's ticket scoping, then the work-queue scoping: criteria already delivered by a
    healthy run (coded_run_id stamped by metrics_compute, cleared by spec approval when the
    requirement's wording really changed) are never re-presented for test work. Only applied when
    the approved Specification was actually read -- the unparseable-spec fallback keeps the old
    unscoped behavior rather than manufacturing a vacuous pass out of an infra hiccup. Returns
    (active_ac_ids, an early outcome or None); logs AC_CRITERIA_TO_COVER either way."""
    if own_ac_ids:
        active_ac_ids = [ac for ac in active_ac_ids if ac in own_ac_ids]
    if spec_parsed:
        completed_excluded = sorted(ac for ac in active_ac_ids if ac in coded_by_id)
        active_ac_ids = [ac for ac in active_ac_ids if ac not in coded_by_id]
        if not active_ac_ids and (completed_excluded or spec_retired):
            return active_ac_ids, _nothing_to_cover(log, completed_excluded, spec_retired)
    if not active_ac_ids:
        log.failed(AC_CRITERIA_TO_COVER, "the spec ledger has no active acceptance criteria")
        return active_ac_ids, AcCoverageOutcome(
            passed=False,
            feedback=".ai-dev-workflow/spec/ledger.json has no active Acceptance Criteria -- P2 must be approved with real ACs before P4 can run.",
            report={},
        )
    log.passed(AC_CRITERIA_TO_COVER, f"{len(active_ac_ids)} criteria await coverage")
    return active_ac_ids, None


def _log_test_run(log: CheckLog, run_report: Any, structured_reports: dict[str, str], tee_missing: bool) -> None:
    """The AC_TEST_RUN row (and the warning when only structured reports exist)."""
    if tee_missing:
        logger.warning(
            "ac coverage: console tee %s missing but %d structured runner report(s) exist -- "
            "proceeding on runner reports (%s)",
            AC_TEST_OUTPUT_PATH, len(structured_reports),
            "resolved deterministically, no discovery turn ran" if "resolved deterministically" in (run_report.summary or "")
            else "the run agent's tee claim was not honored",
        )
    log.passed(
        AC_TEST_RUN,
        f"{len(structured_reports)} structured runner report(s)" + ("" if tee_missing else " + console output")
        if structured_reports else "console output only",
    )


def _ac_line_statuses(active_ac_ids: list[str], structured_reports: dict[str, str], lines: list[str]) -> dict[str, str]:
    """Per AC id: pass / fail / unknown. `structured_reports` is PREFERRED and FINAL; console
    scraping fills in the rest (see _classify_console_lines)."""
    ac_line_status: dict[str, str] = {}
    attribution_tally: dict[str, int] = {}
    if structured_reports:
        ac_line_status, attribution_tally = status_from_structured_reports(active_ac_ids, structured_reports)
        logger.info(
            "ac coverage: %d AC status(es) from %d structured report(s) (attribution %s)",
            len(ac_line_status), len(structured_reports), attribution_tally,
        )
    _classify_console_lines(lines, active_ac_ids, ac_line_status)
    return ac_line_status


async def _split_scaffold_green(
    provider: SandboxProvider, thread_id: str, tautological: list[str], baseline_commit: str | None,
) -> tuple[list[str], list[str]]:
    """Criteria the approved plan marks as delivered by the scaffold may legitimately be green
    already (the same exemption the TDD-red gate applies): advisory, never a redraft.
    Returns (tautological, scaffold_green)."""
    scaffold_green: list[str] = []
    if tautological:
        provided = await approved_plan_scaffold_provided(provider, thread_id, baseline_commit)
        scaffold_green = [ac for ac in tautological if ac in provided]
        tautological = [ac for ac in tautological if ac not in provided]
    return tautological, scaffold_green


def _stale_preview(stale_modified: list[str]) -> str:
    """The stale tests, capped at REBUILD_PASSED_TESTS_PREVIEW_MAX names."""
    preview_max = config.REBUILD_PASSED_TESTS_PREVIEW_MAX
    return ", ".join(stale_modified[:preview_max]) + (
        f", and {len(stale_modified) - preview_max} more" if len(stale_modified) > preview_max else ""
    )


def _log_coverage_rows(
    log: CheckLog, *, missing: list[str], tautological: list[str], scaffold_green: list[str], modified_ids: set[str],
    structured_reports: dict[str, str], stale_modified: list[str], stale_preview: str, test_files: dict[str, str],
    depth_shortfall: dict[str, list[str]], testid_violations: dict[str, list[str]], nav_wait_violations: dict[str, list[str]],
) -> None:
    """One row per sub-check, in the gate screen's order."""
    if missing:
        log.failed(AC_COVERAGE, "no test found covering: " + "; ".join(missing))
    else:
        log.passed(AC_COVERAGE)
    if tautological:
        log.failed(AC_NOT_TAUTOLOGICAL, "already passing pre-implementation: " + "; ".join(tautological))
    else:
        log.passed(AC_NOT_TAUTOLOGICAL)
    if scaffold_green:
        log.advisory(AC_SCAFFOLD_PROVIDED, "already passing, provided by the scaffold (plan): " + "; ".join(scaffold_green))
    else:
        log.skipped(AC_SCAFFOLD_PROVIDED, "no criterion the plan marks as provided by the scaffold is already passing")
    if not modified_ids:
        log.skipped(AC_MODIFIED_TESTS_STALE, "no criterion was reworded this run")
    elif not structured_reports:
        log.skipped(AC_MODIFIED_TESTS_STALE, "no structured runner report to read per-test outcomes from")
    elif stale_modified:
        log.failed(AC_MODIFIED_TESTS_STALE, f"still passing: {stale_preview}")
    else:
        log.passed(AC_MODIFIED_TESTS_STALE)
    if not test_files:
        log.skipped(AC_DEPTH, "no test files found to read")
    elif depth_shortfall:
        log.failed(AC_DEPTH, "; ".join(f"{ac}: {' and '.join(p)}" for ac, p in sorted(depth_shortfall.items())))
    else:
        log.passed(AC_DEPTH)
    for check, violations in ((AC_TESTID_LOCATORS, testid_violations), (AC_NAV_WAITS, nav_wait_violations)):
        if violations:
            log.failed(check, "; ".join(sorted(violations)))
        else:
            log.passed(check)


def _named_violations(violations: dict[str, list[str]]) -> str:
    """`path: a, b, c (+N more)` per file, files sorted."""
    return "; ".join(
        f"{path}: {', '.join(snippets[:3])}" + (f" (+{len(snippets) - 3} more)" if len(snippets) > 3 else "")
        for path, snippets in sorted(violations.items())
    )


def _coverage_failure_reasons(
    *, missing: list[str], tautological: list[str], stale_modified: list[str], modified_ids: set[str], stale_preview: str,
    depth_report: dict[str, Any], depth_shortfall: dict[str, list[str]], testid_violations: dict[str, list[str]],
    nav_wait_violations: dict[str, list[str]],
) -> list[str]:
    """The redraft feedback, one reason per failing sub-check. Pure."""
    reasons = []
    if depth_report.get("unattributed_tests") and missing:
        total_orphans = sum(depth_report["unattributed_tests"].values())
        reasons.append(
            f"ATTRIBUTION WARNING: {total_orphans} test declaration(s) carry no recognisable "
            f"AC id ({', '.join(depth_report['unattributed_tests'])}). Criteria listed below as "
            f"untested may in fact be tested by those. Every test must name its criterion in its "
            f"own name (e.g. `Test_US_0001_2_...`, `TestUS00012...`, or `[US-0001.2] ...` in a "
            f"Playwright title) -- a test that covers a criterion without naming it cannot be "
            f"credited to it"
        )
    if depth_shortfall:
        reasons.append(
            "these ACs are not tested deeply enough: "
            + "; ".join(f"{ac}: {' and '.join(problems)}" for ac, problems in sorted(depth_shortfall.items()))
        )
    if missing:
        reasons.append(f"no test found covering: {missing}")
    if tautological:
        reasons.append(
            f"these ACs' tests are already PASSING with no implementation yet, which almost "
            f"certainly means they're tautological (assertion-free or trivially true): {tautological}"
        )
    if stale_modified:
        reasons.append(
            f"these tests of reworded criteria ({', '.join(sorted(modified_ids))}) still PASS against "
            f"the current code, so they assert the criterion's OLD behaviour: {stale_preview} -- "
            "every test naming a reworded criterion must fail against the current code, a test of "
            "a part the rewording did not change included: drive each through what the rewording "
            "changed (a persona the old wording excluded, through the real role check; the new value "
            "or response), so the current code makes it fail, or remove a test that never reaches "
            "the changed code and cover that part through the changed path instead. Each row of a "
            "table-driven test (it.each, [Theory], a loop of test() calls) is its own test: drop rows "
            "and tags for personas the old wording already allowed (an Admin, @as:all-roles), or check "
            "them inside one test that also drives an excluded persona"
        )
    if testid_violations:
        reasons.append(
            f"these e2e spec(s) locate elements by role/text/CSS instead of data-testid, which "
            f"can silently match a framework-injected element instead of the real one: {_named_violations(testid_violations)} "
            f"-- use page.getByTestId(...) only"
        )
    if nav_wait_violations:
        reasons.append(
            f"these e2e spec(s) use waitForNavigation() or a networkidle wait condition, which "
            f"can race a multi-hop redirect or never resolve: {_named_violations(nav_wait_violations)} -- replace with a "
            f"locator-based assertion, e.g. expect(locator).toBeVisible()"
        )
    return reasons


async def _missing_after_tree_grep(
    provider: SandboxProvider, thread_id: str, active_ac_ids: list[str], ac_line_status: dict[str, str],
    result_ok: bool,
) -> list[str]:
    """check_ac_coverage: the active AC ids no output line classified, after the tree-grep fallback
    (which records what it finds in `ac_line_status`) has run for a suite that is RED as a whole or
    has no passing test so far."""
    missing = [ac for ac in active_ac_ids if ac not in ac_line_status]

    # Primary fallback for anything the per-line scan missed, and only while the suite as a
    # whole is RED (result not ok -- in this stage's TDD-red contract it always is): an id
    # embedded in ANY test file in the tree counts as covered-and-failing. Runner reporters
    # differ in which per-file/per-test lines they print (observed live, run 9: one file's ids
    # never appeared in the output the gate captured while a replay saw them) -- what actually
    # matters, "the test exists and nothing is green", is checkable from the tree + exit code
    # without trusting reporter formatting at all. Tautological (green) ids can't hide here:
    # a green test printed its ✓ line and was classified "pass" above.
    # `not result_ok` is the honest case; `all red so far` covers a runner whose self-reported
    # exit_ok is wrong (it is an LLM-reported field) while every classified test is failing --
    # in the RED phase that is exactly the state tree-grep evidence is valid for. A single green
    # test disables the widening, so a tautological suite still cannot hide behind it.
    all_red_so_far = "pass" not in ac_line_status.values()
    if missing and (not result_ok or all_red_so_far):
        await _grep_tree_for_missing(provider, thread_id, missing, ac_line_status)
        missing = [ac for ac in active_ac_ids if ac not in ac_line_status]
    return missing


def _coverage_outcome(
    *, active_ac_ids: list[str], missing: list[str], tautological: list[str], stale_modified: Any,
    modified_ids: Any, stale_preview: Any, depth_report: Any, depth_shortfall: Any, testid_violations: Any,
    nav_wait_violations: Any, result_ok: bool, lines: list[str],
) -> AcCoverageOutcome:
    """check_ac_coverage's verdict: failed, with every reason and the diagnostics to reconstruct
    them, when any AC is missing, tautological, stale, too shallow, or its specs break the locator or
    navigation-wait conventions; else passed."""
    if missing or tautological or stale_modified or depth_shortfall or testid_violations or nav_wait_violations:
        reasons = _coverage_failure_reasons(
            missing=missing, tautological=tautological, stale_modified=stale_modified, modified_ids=modified_ids,
            stale_preview=stale_preview, depth_report=depth_report, depth_shortfall=depth_shortfall,
            testid_violations=testid_violations, nav_wait_violations=nav_wait_violations,
        )
        return AcCoverageOutcome(
            passed=False,
            feedback="; ".join(reasons),
            report={
                "missing": missing,
                "tautological": tautological,
                "stale_modified_tests": stale_modified,
                "depth": depth_report,
                "depth_shortfall": depth_shortfall,
                "testid_violations": testid_violations,
                "nav_wait_violations": nav_wait_violations,
                "active_ac_ids": active_ac_ids,
                # Diagnostics: enough to reconstruct WHY the scan missed an id without rerunning.
                "runner_exit_ok": result_ok,
                "failed_files_seen": _extract_failed_files(lines),
                "output_tail": "\n".join(lines[-40:]),
            },
        )

    return AcCoverageOutcome(
        passed=True,
        feedback=f"All {len(active_ac_ids)} active AC(s) have a covering test, correctly failing pre-implementation.",
        report={"active_ac_ids": active_ac_ids},
    )


async def check_ac_coverage(
    provider: SandboxProvider, thread_id: str, content_dict: dict[str, Any], *, chat_provider: str,
    run_id: str = "unknown", lap: int = 0, log: CheckLog | None = None, baseline_commit: str | None = None,
) -> AcCoverageOutcome:
    """`chat_provider` (this run's own pinned `state["provider"]`, Ruling 4) is required,
    keyword-only, no default -- threaded straight through to stack_runner.run_and_report below,
    which now requires it itself; not resolved in here. `run_id` (Phase E known-bugs fix) is
    threaded the same way, defaulting to "unknown" -- its caller (verify_ac_to_tests) already
    carries a real one in scope. `lap` (session-poisoning fix) is the stage's verify_cycle_count,
    threaded straight through to run_and_report's own `lap` kwarg below so a redraft lap that
    re-runs ac-test-run gets a fresh session instead of resuming every prior lap's growing one.
    `log` (optional) receives one row per sub-check evaluated; None = a private throwaway log."""
    if log is None:
        log = CheckLog("ac-to-tests_verify", AC_COVERAGE_CHECKS)
    ledger_entries, active_ac_ids, all_ledger_ac_ids, coded_by_id = _ledger_ac_ids(
        await repo_files.read_repo_file(provider, thread_id, LEDGER_PATH)
    )

    # unattributed_tests (below) reads all_ledger_ac_ids, not active_ac_ids -- see that list's own
    # comment (review finding on the original Ruling 7 fix, sharpened by Task 10 sweep item
    # #10): that check answers "does this test declaration name ANY real ledger AC, ever" --
    # distinguishing "I could not read this test" from "there is nothing here" -- not "does this
    # test belong to my ticket" or even "is this AC still active". Every other consumer below
    # legitimately wants the ticket-scoped, active-only list; that one call site does not.

    # Ruling 7: scope down to THIS TICKET's own ACs, right at the source, before ANY downstream
    # check (missing/tautological/depth/attribution -- all below -- read active_ac_ids uniformly).
    # Unscoped, this list is the WHOLE PROJECT's ledger -- every ticket ever filed. On a project's
    # second ticket, an earlier ticket's own AC is still "active" and its test is legitimately
    # PASSING (shipped) -- the tautological check further down would then flag it as a fake-green
    # RED-phase test forever, deterministically failing every ticket after the first. Same "this
    # ticket's own AC ids" computation spec_ledger.hydrate_ac_to_tests_ticket_mode_context already
    # uses for the identical question; read from the sandbox's own persisted file (this gate has
    # thread_id/provider, never a GraphState) instead of deriving it a second, possibly-diverging
    # way. Falls back to the old, unscoped list if the approved Specification can't be read/parsed
    # (should not happen -- specification is a hard prerequisite stage -- but an infra hiccup here
    # should not manufacture a NEW false coverage gap on top of it).
    own_ac_ids, spec_parsed, spec_retired = _own_spec_scope(
        await repo_files.read_repo_file(provider, thread_id, workflow_persistence.SPECIFICATION_APPROVED_PATH)
    )
    active_ac_ids, early = _scope_active_ids(
        log, active_ac_ids, own_ac_ids=own_ac_ids, spec_parsed=spec_parsed, spec_retired=spec_retired, coded_by_id=coded_by_id,
    )
    if early is not None:
        return early

    run_report, output = await _run_ac_tests(provider, thread_id, chat_provider=chat_provider, run_id=run_id, lap=lap)
    structured_reports = await _structured_runner_reports(provider, thread_id, run_report)

    tee_missing = output is None
    if tee_missing and not structured_reports:
        return await _no_test_output(log, run_report, thread_id, chat_provider=chat_provider, run_id=run_id, lap=lap)
    _log_test_run(log, run_report, structured_reports, tee_missing)
    if tee_missing:
        output = ""
    # The suite is expected RED at this stage; exit_ok is the runner's own exit status, which the
    # tree-grep fallback below keys off exactly as the old exec's returncode did.
    result_ok = run_report.exit_ok
    # Strip ANSI color codes -- vitest/jest colorize even without a TTY here, and escapes sitting
    # inside a line break naive marker/path matching.
    lines = [_ANSI_RE.sub("", line) for line in output.splitlines()]

    # Per AC id: does any line naming it look like a FAIL, a PASS, or neither (ambiguous/no match).
    # Ledger ids are `US-\d{4}.\d+`, as spec_ledger mints them; a line's ids come from
    # ac_ids_in_name (every id_variants spelling, boundary-aware), kept to the ledger's active ids.
    # Observed live (headless run 3): an AC-\d{4}-only regex found none of the ledger's
    # US-0001.1-style ids, so every AC read as uncovered and the stage deadlocked at the cap.
    # `structured_reports` (loaded above, before the missing-tee decision) is PREFERRED; console
    # scraping is the fallback for a suite whose runner offered no machine-readable reporter.
    ac_line_status = _ac_line_statuses(active_ac_ids, structured_reports, lines)

    missing = await _missing_after_tree_grep(provider, thread_id, active_ac_ids, ac_line_status, result_ok)

    tautological, scaffold_green = await _split_scaffold_green(
        provider, thread_id, [ac for ac in active_ac_ids if ac_line_status.get(ac) == "pass"], baseline_commit,
    )

    modified_ids, stale_modified = _stale_modified_tests(ledger_entries, active_ac_ids, run_id, structured_reports)

    test_files, lint_files = await _read_listed_test_files(provider, thread_id)
    depth_shortfall, depth_report = await _depth_check(
        provider, thread_id, active_ac_ids=active_ac_ids, all_ledger_ac_ids=all_ledger_ac_ids,
        content_dict=content_dict, test_files=test_files, lint_files=lint_files,
    )

    # data-testid-only locator convention (2026-09-21): every e2e spec must locate elements via
    # page.getByTestId(...) only -- see non_testid_locators' own docstring for the live incident
    # (a bare `input`/`getByRole` locator silently matching a Next.js Server Action's own hidden
    # field instead of the real one). Enforced HERE (test authorship time) as well as at
    # minimal-code-to-green and e2e-fix (test_coverage_gate.check_ac_depth / e2e_run_node), since a
    # violation can be introduced at any of the three stages that touch these same spec files.
    testid_violations = non_testid_locators(lint_files)
    # waitForNavigation()/networkidle anti-pattern (2026-09-23): same reasoning and same three
    # enforcement points as the testid convention just above -- see flaky_navigation_waits' own
    # docstring for the live incident (a shared signIn() helper racing a multi-hop auth redirect
    # regressed a whole e2e suite).
    nav_wait_violations = flaky_navigation_waits(lint_files)

    stale_preview = _stale_preview(stale_modified)
    _log_coverage_rows(
        log, missing=missing, tautological=tautological, scaffold_green=scaffold_green, modified_ids=modified_ids,
        structured_reports=structured_reports, stale_modified=stale_modified, stale_preview=stale_preview,
        test_files=test_files, depth_shortfall=depth_shortfall, testid_violations=testid_violations,
        nav_wait_violations=nav_wait_violations,
    )

    return _coverage_outcome(
        active_ac_ids=active_ac_ids, missing=missing, tautological=tautological, stale_modified=stale_modified,
        modified_ids=modified_ids, stale_preview=stale_preview, depth_report=depth_report,
        depth_shortfall=depth_shortfall, testid_violations=testid_violations,
        nav_wait_violations=nav_wait_violations, result_ok=result_ok, lines=lines,
    )


class _DemoResult:
    """Self-check fake exec result: success with the given stdout, or a missing-file failure."""

    def __init__(self, ok: bool, stdout: str = "") -> None:
        """Sets the outcome, exit code and output."""
        self.ok, self.returncode, self.stdout, self.stderr = ok, 0 if ok else 1, stdout, "" if ok else "No such file or directory"


class _DemoSandbox:
    """Self-check stub sandbox (this module's and test_coverage_gate's): records every command, user
    and timeout; `files` seeds what `read_repo_file` (a `cat` exec) returns; every other command succeeds."""

    def __init__(self, files: dict[str, str] | None = None) -> None:
        """Seeds the files a cat returns and starts with no recorded commands, users or timeouts."""
        self.files = dict(files or {})
        self.commands: list[str] = []
        self.runs_as: list[object] = []
        self.limits: list[object] = []

    async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object) -> _DemoResult:
        """Records the command, user and timeout; serves cat from the seeded files and succeeds otherwise."""
        self.commands.append(command)
        self.runs_as.append(_kw.get("runs_as"))
        self.limits.append(_kw.get("timeout_seconds"))
        if command.startswith("cat "):
            path = command[len("cat "):].strip()
            for candidate_path, content in self.files.items():
                if path == shlex.quote(candidate_path):
                    return _DemoResult(True, content) if content is not None else _DemoResult(False)
            return _DemoResult(False)
        return _DemoResult(True)


def _demo() -> None:
    """`cd agent && uv run python -m src.gates.ac_coverage_gate`."""
    import asyncio

    # resolve_test_command: TechStack's languages/dotnet fields are PresenceList/DotnetStatus objects, so a
    # fixture needs every required field (tech_stack_signals.demo_tech_stack), not just the one under test.
    _ts = tech_stack_signals.demo_tech_stack

    assert resolve_test_command(_ts(dotnet={"status": "detected", "solution_root": "src"})) == (
        "cd src && dotnet test --logger 'console;verbosity=normal'"
    )
    assert resolve_test_command(
        _ts(languages={"status": "present", "values": ["TypeScript"]})
    ) == "npx --yes vitest run --reporter=verbose || npx --yes jest --verbose"
    assert resolve_test_command(
        _ts(languages={"status": "present", "values": ["Python"]})
    ) == "python -m pytest -v"
    assert resolve_test_command({}) is None
    assert resolve_test_command(_ts()) is None

    # Task: Tickets View brownfield-gap fix -- consults testing_frameworks/package_managers
    # (already detected by the tech-stack-conventions skill from the repo's own lockfile/
    # devDependencies) instead of guessing generically once they're actually present.
    assert resolve_test_command(
        _ts(
            languages={"status": "present", "values": ["TypeScript"]},
            testing_frameworks={"status": "present", "values": ["vitest"]},
        )
    ) == "npx --yes vitest run --reporter=verbose"
    assert resolve_test_command(
        _ts(
            languages={"status": "present", "values": ["JavaScript"]},
            testing_frameworks={"status": "present", "values": ["jest"]},
        )
    ) == "npx --yes jest --verbose"
    assert resolve_test_command(
        _ts(
            languages={"status": "present", "values": ["JavaScript"]},
            testing_frameworks={"status": "present", "values": ["mocha"]},
        )
    ) == "npx --yes mocha"
    assert resolve_test_command(
        _ts(
            languages={"status": "present", "values": ["Python"]},
            testing_frameworks={"status": "present", "values": ["pytest"]},
            package_managers={"status": "present", "values": ["poetry"]},
        )
    ) == "poetry run pytest -v"
    assert resolve_test_command(
        _ts(
            languages={"status": "present", "values": ["Python"]},
            package_managers={"status": "present", "values": ["uv"]},
        )
    ) == "uv run pytest -v"
    # A detected non-root workspace (monorepo) must cd into it first -- the same fix
    # dotnet_root_prefix already gets for .NET, now extended to node/python via
    # ecosystem_root_prefix, so a bare command doesn't die at the wrong directory (MSB1003's own
    # JS/Python equivalent: "no package.json/pyproject.toml here").
    assert resolve_test_command(
        _ts(
            languages={"status": "present", "values": ["TypeScript"]},
            testing_frameworks={"status": "present", "values": ["vitest"]},
            convention_roots=[{"ecosystem": "node", "status": "present", "root": "apps/web", "reason": ""}],
        )
    ) == "cd apps/web && npx --yes vitest run --reporter=verbose"

    # Genuinely legacy on-disk shape (old dotnet_detected/dotnet_solution_root pair) must resolve
    # correctly too, not silently fall through to "no command" for an already-onboarded .NET repo.
    legacy = legacy_tech_stack(summary="legacy", dotnet_detected=True, dotnet_solution_root="src/Api")
    assert resolve_test_command(legacy) == "cd src/Api && dotnet test --logger 'console;verbosity=normal'"

    # --- Task 6: resolve_test_report_format / with_test_reporter / run_resolved_test_command -----
    # Only the shapes resolve_test_command() answers UNAMBIGUOUSLY get a reporter format -- the
    # ambiguous vitest-or-jest guess, mocha, and python/pytest all have no format this pipeline
    # already parses, so resolve_test_report_format must say None for every one of them (falling
    # through to LLM discovery, unchanged).
    assert resolve_test_report_format(_ts()) is None, "no resolver answer at all"
    assert resolve_test_report_format(
        _ts(languages={"status": "present", "values": ["TypeScript"]})
    ) is None, "the ambiguous vitest-or-jest `||` fallback has two candidate tools, not one"
    assert resolve_test_report_format(
        _ts(languages={"status": "present", "values": ["JavaScript"]}, testing_frameworks={"status": "present", "values": ["mocha"]})
    ) is None, "mocha has no reporter format this pipeline already parses"
    assert resolve_test_report_format(
        _ts(languages={"status": "present", "values": ["Python"]})
    ) is None, "pytest has no reporter format this pipeline already parses"

    dotnet_resolved = resolve_test_report_format(_ts(dotnet={"status": "detected", "solution_root": "src"}))
    assert dotnet_resolved == ("cd src && dotnet test --logger 'console;verbosity=normal'", "trx")
    vitest_resolved = resolve_test_report_format(
        _ts(languages={"status": "present", "values": ["TypeScript"]}, testing_frameworks={"status": "present", "values": ["vitest"]})
    )
    assert vitest_resolved == ("npx --yes vitest run --reporter=verbose", "vitest-json")
    jest_resolved = resolve_test_report_format(
        _ts(languages={"status": "present", "values": ["JavaScript"]}, testing_frameworks={"status": "present", "values": ["jest"]})
    )
    assert jest_resolved == ("npx --yes jest --verbose", "vitest-json")

    dotnet_augmented = with_test_reporter(*dotnet_resolved, "agent-work/x.trx")
    assert dotnet_augmented == (
        'REPO_ROOT="$(pwd)"; cd src && dotnet test --logger \'console;verbosity=normal\' '
        '--logger "trx;LogFileName=$REPO_ROOT/agent-work/x.trx"'
    ), dotnet_augmented
    vitest_augmented = with_test_reporter(*vitest_resolved, "agent-work/x.json")
    assert vitest_augmented == (
        'REPO_ROOT="$(pwd)"; npx --yes vitest run --reporter=verbose '
        '--reporter=json --outputFile=$REPO_ROOT/agent-work/x.json'
    ), vitest_augmented
    jest_augmented = with_test_reporter(*jest_resolved, "agent-work/x.json")
    assert jest_augmented == (
        'REPO_ROOT="$(pwd)"; npx --yes jest --verbose --json --outputFile=$REPO_ROOT/agent-work/x.json'
    ), jest_augmented

    # resolver-first-then-fallback: a resolver answer whose run produces a real artifact -> a
    # synthesized report with NO discovery turn at all (result_artifacts point at the resolved
    # path; summary says so).
    vitest_json = json.dumps({"testResults": [{"assertionResults": [
        {"fullName": "T1", "status": "passed"},
    ]}]})
    stub = _DemoSandbox()

    async def _run() -> AcTestRunReport | None:
        """Seeds the vitest JSON artifact and runs the resolved test command over the stub provider."""
        # The provider doesn't actually know how to run a real vitest -- seed the artifact
        # AFTER exec_in_sandbox runs, by pre-registering it under the exact path
        # run_resolved_test_command will read back (output_path_base + ".json" for vitest-json).
        stub.files["agent-work/demo-resolved.json"] = vitest_json
        return await run_resolved_test_command(
            stub, "t", _ts(languages={"status": "present", "values": ["TypeScript"]}, testing_frameworks={"status": "present", "values": ["vitest"]}),
            output_path_base="agent-work/demo-resolved",
        )

    from unittest.mock import patch as _patch

    with _patch.object(config, "EVAL_TIMEOUT_SECONDS", 777):  # read live, at the run
        resolved_report = asyncio.run(_run())
    assert resolved_report is not None and resolved_report.success is True
    assert resolved_report.result_artifacts == ["agent-work/demo-resolved.json"]
    assert "resolve_test_command()" in resolved_report.summary
    # Runner reports listed only under `artifacts` still count (run cbeaf19f); explicit
    # result_artifacts are never overridden; non-report artifacts are not taken.
    listed_only = AcTestRunReport(success=True, ready_for_next_stage=True, summary="s", artifacts=[
        "agent-work/red-gate-output.txt", "apps/api.Tests/TR/ac-run.trx", "apps/web/ac-run-vitest.json",
        "apps/web/test-results/",
    ])
    assert listed_only.result_artifacts == ["apps/api.Tests/TR/ac-run.trx", "apps/web/ac-run-vitest.json"]
    # Never a non-report .json/.xml: the outcome parsers would read it as a made-up failing test.
    not_reports = AcTestRunReport(success=True, ready_for_next_stage=True, summary="s", artifacts=[
        "apps/web/package-lock.json", "apps/web/package.json", "apps/web/test-results/.last-run.json",
        "coverage.cobertura.xml", "junit.xml",
    ])
    assert not_reports.result_artifacts == [], not_reports.result_artifacts
    explicit = AcTestRunReport(success=True, ready_for_next_stage=True, summary="s",
                               artifacts=["a.trx"], result_artifacts=["b.trx"])
    assert explicit.result_artifacts == ["b.trx"]
    assert any("vitest run" in c and "--outputFile=" in c for c in stub.commands), stub.commands
    # The reset and the run are the agent's; the report is read back as agent:verify (R5).
    assert stub.runs_as == ["agent", "agent", "agent:verify"], list(zip(stub.commands, stub.runs_as))
    # The run holds the sandbox's tree-build lock, bounded by a whole suite run's limit
    # (EVAL_TIMEOUT_SECONDS), never the 30s docker-admin one: inside the container and at the exec.
    vitest_base = resolve_test_report_format(
        _ts(languages={"status": "present", "values": ["TypeScript"]}, testing_frameworks={"status": "present", "values": ["vitest"]})
    )
    assert vitest_base is not None
    with _patch.object(config, "EVAL_TIMEOUT_SECONDS", 777):
        expected = with_tree_build_lock(with_test_reporter(*vitest_base, "agent-work/demo-resolved.json"), 777)
    assert (stub.commands[1], stub.limits[1]) == expected, list(zip(stub.commands, stub.limits))
    assert " timeout -k 30 777 sh -c " in stub.commands[1] and stub.limits[1] > 777, stub.commands[1]

    # No resolver answer at all -> None, never a fabricated success.
    assert asyncio.run(run_resolved_test_command(_DemoSandbox(), "t", _ts(), output_path_base="x")) is None

    # Resolver answers, but the run produced NOTHING readable (e.g. the tool isn't actually
    # installed/no test ever ran) -> None, never treated as "0 outcomes = 0 failed" (Task 6's own
    # critical correctness guard) -- the CALLER's own `if outcomes/report is None:` fallback is what
    # actually enforces this, but this function must not paper over it with a fake success.
    class _NoArtifactProvider(_DemoSandbox):
        """The stub provider, but no artifact is ever readable: every cat fails."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object) -> _DemoResult:
            """Records the command; every cat fails and everything else succeeds."""
            self.commands.append(command)
            return _DemoResult(False) if command.startswith("cat ") else _DemoResult(True)

    assert asyncio.run(run_resolved_test_command(
        _NoArtifactProvider(), "t",
        _ts(languages={"status": "present", "values": ["TypeScript"]}, testing_frameworks={"status": "present", "values": ["vitest"]}),
        output_path_base="agent-work/never-written",
    )) is None

    # Level classification: e2e by PATH (the only level a path proves), integration by SYMBOL,
    # because .NET keeps unit and integration tests in one project and often one file.
    assert classify_test_level("apps/web/tests/e2e/a.spec.ts", "x") == "e2e"
    assert classify_test_level("apps/api.Tests/T.cs", "new WebApplicationFactory<Program>();") == "integration"
    assert classify_test_level("apps/api.Tests/T.cs", "Assert.Equal(1, s.Value);") == "unit"
    # resolved_root defaults to None (unchanged, location-only regex) -- every call site above and
    # every existing count_tests_per_ac self-test below stays correct without passing it.
    assert classify_test_level("e2e/login.spec.ts", "x") == "e2e"
    # Passed explicitly (ac-to-tests' own RED-phase depth check does this), the SAME path is a
    # misplaced spec relative to the resolved web-app root -- Playwright's testDir would never run
    # it from there, so it no longer counts as "e2e", falling through to unit/integration-by-symbol
    # like any other file instead of padding the e2e bucket on a browser test that can't run.
    assert classify_test_level("e2e/login.spec.ts", "x", "apps/web") == "unit"
    assert classify_test_level("apps/web/tests/e2e/a.spec.ts", "x", "apps/web") == "e2e"

    # Counting is per TEST, not per file: one file routinely holds several tests for one criterion.
    files = {
        "apps/api.Tests/CounterTests.cs":
            "[Fact] public void Test_US_0001_1_A(){}\n[Fact] public void Test_US_0001_1_B(){}",
        "apps/api.Tests/IntegrationTests.cs":
            "new WebApplicationFactory<Program>();\n[Fact] public void Test_US_0002_1_C(){}",
        "apps/web/tests/e2e/a.spec.ts": "test('[US-0001.1] loads', async () => {});",
    }
    counts = count_tests_per_ac(["US-0001.1", "US-0002.1"], files)
    assert counts["US-0001.1"] == {"unit": 2, "integration": 0, "e2e": 1}, counts
    assert counts["US-0002.1"] == {"unit": 0, "integration": 1, "e2e": 0}, counts

    # Same files, but the e2e spec is at a misplaced path relative to a confidently-resolved root:
    # with resolved_root passed explicitly, it drops out of the "e2e" bucket (unchanged default
    # behavior above still counts it, proving the parameter is additive, not a breaking change).
    misplaced_files = dict(files)
    misplaced_files["e2e/a.spec.ts"] = misplaced_files.pop("apps/web/tests/e2e/a.spec.ts")
    misplaced_counts = count_tests_per_ac(["US-0001.1", "US-0002.1"], misplaced_files, "apps/web")
    assert misplaced_counts["US-0001.1"] == {"unit": 3, "integration": 0, "e2e": 0}, misplaced_counts

    # US-0001.1 satisfies both thresholds; US-0002.1 fails depth AND has no browser test.
    short = depth_shortfalls(counts, ui_relevant={"US-0001.1", "US-0002.1"})
    assert "US-0001.1" not in short
    assert len(short["US-0002.1"]) == 2, short
    # A non-user-facing AC is NOT required to have an e2e test -- otherwise every calculation rule
    # would be forced through a browser.
    assert len(depth_shortfalls(counts, ui_relevant=set())["US-0002.1"]) == 1

    # The e2e requirement follows the stage's own ui_relevant flag, not a guess from the AC text.
    plan = {"test_suite": {"coverage_plan": [
        {"ac_id": "US-0001.1", "ui_relevant": True},
        {"ac_id": "US-0002.1", "ui_relevant": False},
    ]}}
    assert _ui_relevant_ac_ids(plan, ["US-0001.1", "US-0002.1"]) == {"US-0001.1"}

    # Fiat-failure stubs are named directly (the real 2026-08-20 shape: DisplayName attribute line,
    # method on the next, body only Assert.True(false, ...)). A real test alongside is untouched,
    # and a fiat call guarding a genuine assertion does not make a test a stub. This two-line shape
    # (DisplayName attribute, then the method signature that completes it) is also
    # test_quality_checks._iter_tests' own merge-continuation fixture: the label below must stay the
    # DisplayName line (carrying the id), not the bodyless method signature a naive split would
    # have produced.
    fiat_files = {
        "apps/api.Tests/tests/T.cs": (
            '[Fact(DisplayName = "[US-0006.1] borrower summary lists books")]\n'
            "public void US_0006_1_Lists() {\n"
            '    Assert.True(false, "RED: not implemented yet.");\n'
            "}\n"
            '[Fact(DisplayName = "[US-0006.1] returned books excluded")]\n'
            "public void US_0006_1_Excluded() {\n"
            "    var summary = service.Summarize(borrower);\n"
            "    Assert.Empty(summary.ActiveLoans);\n"
            '    if (wrong) Assert.Fail("unreachable");\n'
            "}\n"
        )
    }
    labels = fiat_stub_labels("US-0006.1", fiat_files)
    assert len(labels) == 1 and "borrower summary lists books" in labels[0], labels

    # Absence-only tests: every assertion checks that something is NOT there, so the whole test is
    # trivially true on a page that never rendered. Taken verbatim from the live blazor-dotnet run
    # whose screenshot for this exact test came back a 5,482-byte blank while the test "passed".
    _absence_body = "\n".join([
        "test('[US-0006.1] no sign-in, sign-up, or account UI is present', async ({ page }) => {",
        "  await page.goto('/');",
        "  await expect(page.getByText(/sign in/i)).toHaveCount(0);",
        "  await expect(page.locator(\"input[type='password']\")).toHaveCount(0);",
        "});",
    ])
    assert absence_only_test_labels("US-0006.1", {"apps/web/tests/e2e/counter.spec.ts": _absence_body}), (
        "absence-only test must be flagged"
    )
    # The same test with a presence anchor is fine -- the anchor cannot pass until the app renders,
    # which is what makes the absence checks mean anything. One added line clears it.
    _anchored_body = "\n".join([
        "test('[US-0006.1] no sign-in, sign-up, or account UI is present', async ({ page }) => {",
        "  await page.goto('/');",
        "  await expect(page.getByTestId('counter-value')).toBeVisible();",
        "  await expect(page.getByText(/sign in/i)).toHaveCount(0);",
        "});",
    ])
    assert not absence_only_test_labels("US-0006.1", {"apps/web/tests/e2e/counter.spec.ts": _anchored_body}), (
        "a test with a presence anchor must NOT be flagged -- the anchor forces a render first"
    )
    # Ruling P32: the same anchor AFTER the absence checks does not clear it -- order decides.
    _late_anchor_body = _anchored_body.replace(
        "  await expect(page.getByTestId('counter-value')).toBeVisible();\n", ""
    ).replace("});", "  await expect(page.getByTestId('counter-value')).toBeVisible();\n});")
    assert absence_only_test_labels("US-0006.1", {"apps/web/tests/e2e/counter.spec.ts": _late_anchor_body}), (
        "an absence check before the first presence anchor must be flagged"
    )
    # A RED-phase stub asserting nothing at all is the fiat/count checks' business, not this one.
    assert not absence_only_test_labels("US-0006.1", {
        "t.spec.ts": "test('[US-0006.1] pending', async ({ page }) => { await page.goto('/'); });",
    }), "a test with no assertions at all must not be reported as absence-only"

    # Near-duplicate pairs carry both names, so the feedback points at the exact tests to rewrite --
    # count-only feedback sent a live run rewriting the Playwright spec for 6 laps while the
    # duplicate pair sat in the .NET unit file.
    dup_files = {
        "apps/api.Tests/tests/D.cs": (
            "[Fact] public void US_0007_1_A(){ var r = svc.Add(book); Assert.Equal(1, r.Count); }\n"
            "[Fact] public void US_0007_1_B(){ var r = svc.Add(book); Assert.Equal(1, r.Count); }\n"
        )
    }
    pairs = duplicate_test_pairs("US-0007.1", dup_files)
    assert len(pairs) == 1 and "US_0007_1_B" in pairs[0][0] and "US_0007_1_A" in pairs[0][1], pairs

    _demo_similar_plumbing_different_assertion(asyncio)


def _demo_similar_plumbing_different_assertion(asyncio) -> None:
    """Self-check, continued from _demo: Similar plumbing, DIFFERENT assertion targets = not duplicates."""
    # Similar plumbing, DIFFERENT assertion targets = not duplicates. The tiny-test false positive
    # observed live (run d8b09f43, US-0005.1): short bodies are mostly shared boilerplate, so the
    # text ratio saturates for any two of them -- the assertion-target condition is what tells a
    # store-state test apart from a payload test that arranges identically.
    layered_files = {
        "apps/api.Tests/tests/L.cs": (
            "[Fact] public void US_0007_2_A(){ var r = svc.Add(book); Assert.Equal(1, r.Count); }\n"
            "[Fact] public void US_0007_2_B(){ var r = svc.Add(book); Assert.Equal(1, r.Items.Length); }\n"
        )
    }
    assert duplicate_test_pairs("US-0007.2", layered_files) == [], (
        "near-identical bodies with different assertion targets must NOT be duplicates"
    )

    # The rename dodge: same test, method + local renamed wholesale. Alpha indexing makes the
    # streams identical and the member access (.Count) stays literal on both sides -- flagged.
    dodge_files = {
        "apps/api.Tests/tests/R.cs": (
            "[Fact] public void US_0007_3_A(){ var r = svc.Add(book); Assert.Equal(1, r.Count); }\n"
            "[Fact] public void US_0007_3_B(){ var outcome = svc.Add(book); Assert.Equal(1, outcome.Count); }\n"
        )
    }
    # Run cacc3a97: a test for US-0002.10 is no test of US-0002.1 -- a prefix id is never credited,
    # so two same-shape tests for those two criteria are not "duplicates for the same criterion".
    prefix_files = {
        "tests/unit/admin.test.ts": (
            "it('[US-0002.1] heading for a Member', async () => { render(P); expect(screen.getByTestId('h')).toBeTruthy(); });\n"
            "it('[US-0002.10] heading for no role', async () => { render(P); expect(screen.getByTestId('h')).toBeTruthy(); });\n"
        )
    }
    assert duplicate_test_pairs("US-0002.1", prefix_files) == [], duplicate_test_pairs("US-0002.1", prefix_files)

    dodge_pairs = duplicate_test_pairs("US-0007.3", dodge_files)
    assert len(dodge_pairs) == 1 and "US_0007_3_B" in dodge_pairs[0][0], (
        "a renamed-local clone must still be flagged", dodge_pairs,
    )

    # The .NET shape this pipeline actually generates: `[Fact]` on one line, the criterion id inside
    # a PascalCase method name on the next, with all punctuation stripped. Every part of this was
    # invisible to the counter until both the compact id variant and the method-declaration pattern
    # existed -- a real file with 14 tests scored 0 for every criterion, so the depth gate would have
    # demanded tests that were already written.
    dotnet_real = {
        "apps/api.Tests/CounterApiIntegrationTests.cs": (
            "using Microsoft.AspNetCore.Mvc.Testing;\n"
            "public class CounterApiIntegrationTests : IClassFixture<WebApplicationFactory<Program>> {\n"
            "    [Fact]\n"
            "    public void TestUS00011ResolveStateDirectoryFallsBackToAppData() {\n"
            "        Assert.Equal(expected, actual.Path);\n"
            "    }\n"
            "    [Fact]\n"
            "    public void TestUS00012ResolveStateDirectoryUsesExplicitSetting() {\n"
            "        Assert.True(result.IsExplicit);\n"
            "    }\n"
            "}\n"
        )
    }
    dotnet_counts = count_tests_per_ac(["US-0001.1", "US-0001.2"], dotnet_real)
    assert dotnet_counts["US-0001.1"]["integration"] == 1, dotnet_counts
    assert dotnet_counts["US-0001.2"]["integration"] == 1, dotnet_counts
    assert id_variants("US-0001.2") == ["AC-0001.2", "AC00012", "AC_0001_2", "US-0001.2", "US00012", "US_0001_2"], (
        id_variants("US-0001.2")
    )

    # --- structured reports decide pass/fail; console text is only the fallback -------------------
    # Shape and attribute names taken verbatim from a real `dotnet test --logger trx` run, including
    # the DisplayName-derived testName that carries the canonical id.
    real_trx = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
        '<UnitTestResult testName="[US-0001.2] counter loads persisted value" outcome="Passed" />'
        '<UnitTestResult testName="[US-0003.4] decrement is rejected at zero" outcome="Failed" />'
        '<UnitTestResult testName="Api.Tests.T.TestUS00021IncrementPersists" outcome="Passed" />'
        '<UnitTestResult testName="ProgramConstructorIsReachable" outcome="Passed" />'
        "</Results></TestRun>"
    )
    status, tally = status_from_structured_reports(
        ["US-0001.2", "US-0003.4", "US-0002.1"], {"TR/ac-run.trx": real_trx}
    )
    assert status == {"US-0001.2": "pass", "US-0003.4": "fail", "US-0002.1": "pass"}, status
    # Two canonical display names, one punctuation-stripped method name, one test naming no criterion.
    assert tally == {"canonical": 2, "fallback": 1, "unattributed": 1}, tally

    # The failure the console scraper actually made: a stub whose NAME contains "RulesPass" while its
    # outcome is Failed. A schema cannot be misread that way.
    trap = (
        '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
        '<UnitTestResult testName="[US-0003.1] AssignStaff_WhenWeeklyMaxRulesPass_Succeeds" outcome="Failed" />'
        "</Results></TestRun>"
    )
    trap_status, _ = status_from_structured_reports(["US-0003.1"], {"a.trx": trap})
    assert trap_status == {"US-0003.1": "fail"}, trap_status
    assert _has_marker("AssignStaff_WhenWeeklyMaxRulesPass_Succeeds", _PASS_MARKERS) is False

    # An unrecognised artifact is skipped, never guessed at; no reports means no opinion.
    assert status_from_structured_reports(["US-0001.1"], {"notes.txt": "whatever"}) == ({}, {"canonical": 0, "fallback": 0, "unattributed": 0})
    assert status_from_structured_reports(["US-0001.1"], {})[0] == {}

    # --- attribution health: "could not read it" must never look like "nothing is there" --------
    # A file whose tests all name their criterion: nothing unattributed.
    named_ok = {"t/T.cs": "[Fact]\npublic void TestUS00011Works(){ Assert.True(x); }\n"}
    assert unattributed_tests(["US-0001.1"], named_ok) == {}, unattributed_tests(["US-0001.1"], named_ok)

    # The dangerous shape: three real tests, none naming a criterion. Without this the gate reports a
    # confident "no test found covering US-0001.1" and the redraft is told to write tests that exist.
    anonymous = {
        "t/CounterTests.cs": (
            "[Fact]\npublic void IncrementAddsOne(){ Assert.Equal(1, c.Value); }\n"
            "[Fact]\npublic void DecrementSubtractsOne(){ Assert.Equal(0, c.Value); }\n"
            "[Fact]\npublic void ResetReturnsToZero(){ Assert.Equal(0, c.Value); }\n"
        )
    }
    orphans = unattributed_tests(["US-0001.1"], anonymous)
    assert orphans == {"t/CounterTests.cs": 3}, orphans
    # A criterion mentioned in ANOTHER criterion's test does not silence the warning for this one.
    assert unattributed_tests(["US-0009.9"], named_ok) == {"t/T.cs": 1}
    assert unattributed_tests([], {}) == {}

    # Helpers are not tests. A constructor, a Dispose and a factory method all match the method
    # signature pattern; counting them reported 4 orphans in a real suite where every test WAS
    # correctly named, which would have sent a redraft chasing a problem that did not exist.
    helpers_only = {
        "t/T.cs": (
            "public CounterTests(){ }\n"
            "public void Dispose(){ }\n"
            "private HttpClient CreateClient(){ return null; }\n"
        )
    }
    assert unattributed_tests(["US-0001.1"], helpers_only) == {}, unattributed_tests(["US-0001.1"], helpers_only)
    # A JS test call is name-bearing on its own, with no attribute line above it.
    js_anon = {"t/x.spec.ts": "test('increments the counter', async () => {});\n"}
    assert unattributed_tests(["US-0001.1"], js_anon) == {"t/x.spec.ts": 1}

    # --- anti-padding ---------------------------------------------------------------------------
    # Three tests, one assertion target: the same expression with a different literal each time.
    # This is the shape a count-only gate rewards, so it must NOT pass.
    padded = {
        "t/PadTests.cs": (
            "[Fact] public void Test_US_0009_1_A(){ Assert.Equal(1, counter.Value); }\n"
            "[Fact] public void Test_US_0009_1_B(){ Assert.Equal(2, counter.Value); }\n"
            "[Fact] public void Test_US_0009_1_C(){ Assert.Equal(3, counter.Value); }\n"
        )
    }
    assert len(distinct_assertion_targets("US-0009.1", padded)) == 1, distinct_assertion_targets("US-0009.1", padded)
    padded_counts = count_tests_per_ac(["US-0009.1"], padded)
    padded_short = depth_shortfalls(padded_counts, ui_relevant=set(), test_files=padded)
    assert any("distinct assertion target" in p for p in padded_short["US-0009.1"]), padded_short

    # TWO value-based tests on one criterion must NOT be called padding. Literals are normalised, so
    # "increment shows 1" and "decrement shows 0" collapse to a single assertion target -- and that
    # is the correct way to test a counter, not a trick. Below MIN_TESTS_BEFORE_ASSERTION_CHECK the
    # count thresholds govern instead.
    value_based = {
        "t/CounterTests.cs": (
            "[Fact] public void TestUS00021IncrementShowsOne(){ Assert.Equal(1, c.Value); }\n"
            "[Fact] public void TestUS00021DecrementShowsZero(){ Assert.Equal(0, c.Value); }\n"
        )
    }
    assert len(distinct_assertion_targets("US-0002.1", value_based)) == 1  # one target, by design
    value_counts = count_tests_per_ac(["US-0002.1"], value_based)
    assert value_counts["US-0002.1"]["unit"] == 2, value_counts
    value_short = depth_shortfalls(value_counts, ui_relevant=set(), test_files=value_based)
    assert not any("distinct assertion" in p for p in value_short.get("US-0002.1", [])), value_short
    # RED-phase stubs must NOT read as padding. These are the real generated shapes from a live run
    # that escalated on this exact case: four .NET tests that throw NotImplementedException (no
    # assertions at all) plus one Playwright test with a single real expect. "5 tests, 1 distinct
    # target" looked like padding and was correct TDD for its phase.
    red_phase = {
        "apps/api.Tests/CounterApiIntegrationTests.cs": (
            "public class T : IClassFixture<WebApplicationFactory<Program>> {\n"
            "    [Fact]\n    public void Test_US_0001_1_CountReadIsReturned() {\n"
            '        throw new NotImplementedException("US-0001.1: GET /counter not implemented yet.");\n    }\n'
            "    [Fact]\n    public void Test_US_0001_1_NumericContract() {\n"
            '        throw new NotImplementedException("US-0001.1: contract validation not implemented yet.");\n    }\n'
            "    [Fact]\n    public void Test_US_0001_1_ThirdStub() {\n"
            '        throw new NotImplementedException("US-0001.1: not implemented yet.");\n    }\n}\n'
        ),
        "apps/web/tests/e2e/counter.spec.ts": (
            "test('[US-0001.1] loads default', async ({ page }) => {\n"
            "  await expect(page.getByTestId('counter-value')).toHaveText('0');\n});\n"
        ),
    }
    assert asserting_test_count("US-0001.1", red_phase) == 1, asserting_test_count("US-0001.1", red_phase)
    red_counts = count_tests_per_ac(["US-0001.1"], red_phase)
    assert red_counts["US-0001.1"]["integration"] + red_counts["US-0001.1"]["e2e"] >= 4, red_counts
    red_short = depth_shortfalls(
        red_counts, ui_relevant={"US-0001.1"}, test_files=red_phase
    )
    assert not any("distinct assertion" in p for p in red_short.get("US-0001.1", [])), red_short

    # Add a third test in the same shape and the check DOES fire -- three tests that are one test.
    padded_three = {
        "t/CounterTests.cs": value_based["t/CounterTests.cs"]
        + "[Fact] public void TestUS00021AlsoShowsTwo(){ Assert.Equal(2, c.Value); }\n"
    }
    three_short = depth_shortfalls(
        count_tests_per_ac(["US-0002.1"], padded_three), ui_relevant=set(), test_files=padded_three
    )
    assert any("distinct assertion" in p for p in three_short["US-0002.1"]), three_short

    # Genuinely different assertions on the same criterion PASS -- the check must not punish real
    # tests that happen to share a criterion.
    real = {
        "t/RealTests.cs": (
            "[Fact] public void Test_US_0010_1_A(){ Assert.Equal(1, counter.Value); }\n"
            "[Fact] public void Test_US_0010_1_B(){ Assert.True(counter.CanReset); }\n"
        )
    }
    assert len(distinct_assertion_targets("US-0010.1", real)) == 2
    real_short = depth_shortfalls(count_tests_per_ac(["US-0010.1"], real), ui_relevant=set(), test_files=real)
    assert not any("distinct assertion" in p for p in real_short.get("US-0010.1", [])), real_short

    # Copy-pasted bodies count once. Identical bodies under two names is the cheapest padding there
    # is, and the count-based check alone cannot see it.
    cloned = {
        "t/CloneTests.cs": (
            "[Fact] public void Test_US_0011_1_A(){\n  var c = new Counter();\n  c.Increment();\n  Assert.Equal(1, c.Value);\n}\n"
            "[Fact] public void Test_US_0011_1_B(){\n  var c = new Counter();\n  c.Increment();\n  Assert.Equal(1, c.Value);\n}\n"
        )
    }
    assert duplicate_test_bodies("US-0011.1", cloned) == 1, duplicate_test_bodies("US-0011.1", cloned)
    assert duplicate_test_bodies("US-0010.1", real) == 0

    # Category spread: all-happy_path is flagged; a mixed set is not.
    happy_only = {"test_suite": {"coverage_plan": [{"ac_id": "US-0012.1", "categories": ["happy_path"]}]}}
    mixed = {"test_suite": {"coverage_plan": [{"ac_id": "US-0012.1", "categories": ["happy_path", "negative"]}]}}
    spread_files = {
        "t/SpreadTests.cs": (
            "[Fact] public void Test_US_0012_1_A(){ Assert.Equal(1, c.Value); }\n"
            "[Fact] public void Test_US_0012_1_B(){ Assert.True(c.Ok); }\n"
        )
    }
    spread_counts = count_tests_per_ac(["US-0012.1"], spread_files)
    flagged = depth_shortfalls(spread_counts, set(), test_files=spread_files, content_dict=happy_only)
    assert any("happy_path" in p for p in flagged["US-0012.1"]), flagged
    unflagged = depth_shortfalls(spread_counts, set(), test_files=spread_files, content_dict=mixed)
    assert not any("happy_path" in p for p in unflagged.get("US-0012.1", [])), unflagged

    # With no test files readable, only the count-based checks run -- an unreadable worktree must not
    # manufacture assertion-padding findings.
    assert not any(
        "distinct assertion" in p for p in depth_shortfalls(padded_counts, set()).get("US-0009.1", [])
    )

    # min_non_e2e=0 (the RED-phase setting) disables the below-browser requirement entirely, while
    # the e2e requirement for a user-facing criterion still applies. Both halves asserted, because
    # the whole point of the phase split is that one relaxes and the other does not.
    e2e_only_counts = {"US-0013.1": {"unit": 0, "integration": 0, "e2e": 1}}
    assert depth_shortfalls(e2e_only_counts, ui_relevant={"US-0013.1"}, min_non_e2e=0) == {}
    assert "below the browser layer" in depth_shortfalls(
        e2e_only_counts, ui_relevant=set(), min_non_e2e=2
    )["US-0013.1"][0]
    no_e2e_counts = {"US-0013.2": {"unit": 3, "integration": 0, "e2e": 0}}
    assert "no end-to-end test" in depth_shortfalls(
        no_e2e_counts, ui_relevant={"US-0013.2"}, min_non_e2e=0
    )["US-0013.2"][0]

    # --- Ruling 7: check_ac_coverage itself must not flag an EARLIER ticket's shipped, correctly-
    # passing AC as tautological -- reproduces the exact deterministic second-ticket failure this
    # fix closes, end to end, not just at the level of a pure helper. Full assertions live in
    # _demo_ticket_scoping below (needs asyncio + hand-rolled sandbox fakes, kept out of the main
    # body above since every other assertion here is synchronous and pure).
    asyncio.run(_demo_ticket_scoping())
    asyncio.run(_demo_provenance_checks())
    _demo_per_ac_listing(_TEST_FILE_LISTING)

    print("ac_coverage_gate self-check: all assertions passed")


def _demo_per_ac_listing(listing: str) -> None:
    """per_ac_test_listing(listing), the real shell string, run by the host's `sh` and git in a temp
    repo (ruling C4; skipped when either is absent). test_coverage_gate's self-check runs it on its
    own listing too. 62 test files, only the 61st and 62nd (sorted) naming an AC, the 62nd untracked,
    plus a ledger, an app file and an agent-work file naming it: the union is the listing's first 60
    plus both AC files, and nothing else. `ls-files -co` lists untracked files first, so the 62nd
    lands inside the first 60 and the 61st is the one only the uncapped half finds. With no file
    naming an AC it still exits 0 and adds nothing."""
    import os
    import shutil
    import subprocess
    import tempfile

    sh, git = shutil.which("sh"), shutil.which("git")
    if sh is None or git is None:
        print("per-AC listing self-check skipped: no sh or git on PATH")
        return
    ac_files = ["tests/t60.test.ts", "tests/t61.test.ts"]
    named = "test('[US-0001.1] counts every note', () => { expect(count()).toBe(1); });\n"
    with tempfile.TemporaryDirectory() as root:
        # git never searches above the temp dir: an enclosing work tree can't answer for it.
        env = {**os.environ, "GIT_CEILING_DIRECTORIES": os.path.dirname(root)}

        def _sh(command: str) -> subprocess.CompletedProcess[str]:
            """Runs a command through sh -c in the throwaway repo."""
            return subprocess.run([sh, "-c", command], cwd=root, env=env, capture_output=True, text=True)

        def _write(files: dict[str, str]) -> None:
            """Writes the given files into the throwaway repo with LF line endings."""
            for rel, content in files.items():
                os.makedirs(os.path.join(root, os.path.dirname(rel)), exist_ok=True)
                with open(os.path.join(root, rel), "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)

        _write({f"tests/t{i:02d}.test.ts": named if f"tests/t{i:02d}.test.ts" in ac_files else "export const x = 1;\n" for i in range(62)})
        _write({p: '{"id": "US-0001.1"}\n' for p in (".ai-dev-workflow/spec/ledger.json", "apps/api/Notes.cs", "agent-work/r.json")})
        assert _sh("git init -q && git add -A && git rm -q --cached tests/t61.test.ts").returncode == 0

        def _union() -> tuple[list[str], list[str]]:
            """Runs the per-AC listing and the plain listing in the throwaway repo and returns (the per-AC
            listing deduplicated, the plain listing)."""
            result = _sh(per_ac_test_listing(listing))
            assert result.returncode == 0, (result.returncode, result.stderr)
            listed = _sh(listing).stdout.split()
            return list(dict.fromkeys(result.stdout.split())), listed

        union, listed = _union()
        assert len(listed) == 62 and listed[0] == "tests/t61.test.ts" and "tests/t60.test.ts" not in listed[:60], listed
        assert union == listed[:60] + ["tests/t60.test.ts"], union
        assert set(union) == set(listed[:60]) | set(ac_files), union

        _write({p: "export const x = 1;\n" for p in ac_files})  # no file names an AC now
        union, listed = _union()
        assert union == listed[:60], union
    print("per-AC listing self-check: real sh + git, union of the first 60 and the AC files")


async def _demo_provenance_checks() -> None:
    """check_ledger_integrity / check_retired_ac_residue / check_completed_ac_protection against
    fake providers that mock the ACTUAL commands each issues -- not the `cat <path>`-style fake
    _demo_ticket_scoping uses, which none of these three match.

    The protection-B removal (this module's own history) is the case worth pinning permanently:
    a completed AC's test surviving unmoved must never be flagged just because the SAME file also
    grew new, unrelated test methods -- exactly the false positive observed live (one rewritten
    controller test file false-flagged 8 already-delivered criteria)."""

    class _FakeExecResult:
        """Fake exec result with chosen success and stdout."""
        def __init__(self, ok: bool = True, stdout: str = "") -> None:
            """Sets the outcome and the output."""
            self.ok = ok
            self.stdout = stdout

    class _FakeGrepProvider:
        """Serves the two commands these functions actually issue: `git diff --name-only -- <path>`
        (check_ledger_integrity) and `<listing> | xargs ... grep -H -n -F ...` (the shared id-grep
        both residue and protection use). `files` maps a test file path to its full content;
        matching is done in Python (real grep semantics), not string substring, so line/path
        attribution is exact."""

        def __init__(self, files: dict[str, str], ledger_diff: str = "") -> None:
            """Keeps the test files and the ledger diff to serve."""
            self._files = files
            self._ledger_diff = ledger_diff

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object):  # noqa: ANN201
            """Serves the ledger git diff (as the platform) and the id-grep over the seeded files with real
            path:line attribution (as agent:verify); anything else succeeds empty."""
            # The ledger check is platform git; the id-grep reads the agent's test files (R5).
            expected = "agent:verify" if "grep -H -n -F" in command else "platform"
            assert _kw.get("runs_as") == expected, (command, _kw)
            if command.startswith("git diff --name-only -- "):
                return _FakeExecResult(True, self._ledger_diff)
            if "grep -H -n -F" in command:
                out_lines = []
                for path, content in self._files.items():
                    for lineno, text in enumerate(content.splitlines(), start=1):
                        out_lines.append(f"{path}:{lineno}:{text}")
                return _FakeExecResult(True, "\n".join(out_lines))
            return _FakeExecResult(True, "")

    # check_ledger_integrity: clean diff -> no problems; tampered ledger -> flagged (revert is a
    # real `git checkout` call this fake just no-ops, only the detection is asserted here).
    assert await check_ledger_integrity(_FakeGrepProvider({}), "t") == []
    tampered = await check_ledger_integrity(_FakeGrepProvider({}, ledger_diff=f" M {LEDGER_PATH}\n"), "t")
    assert tampered and LEDGER_PATH in tampered[0], tampered

    entries = _DEMO_LEDGER_ENTRIES  # one story, one completed AC, one retired AC

    # check_retired_ac_residue: a retired AC's id still present in a test file is flagged.
    residue = await check_retired_ac_residue(
        _FakeGrepProvider({"apps/web/x.spec.ts": "test('[US-0002.1] old feature', () => {});"}),
        "t", entries,
    )
    assert residue and "US-0002.1" in residue[0], residue
    assert await check_retired_ac_residue(_FakeGrepProvider({}), "t", entries) == []

    # check_deferred_ac_residue (2026-08-31): a NEVER-BUILT deferred AC named by a test is flagged
    # (a red test would drag parked scope into the build); a delivered-then-deferred AC keeps its
    # tests (the code stays in the tree, parked, its regression tests with it).
    deferred_entries = entries + [
        {"id": "US-0004.1", "kind": "acceptance_criterion", "status": "deferred"},
        {"id": "US-0004.2", "kind": "acceptance_criterion", "status": "deferred", "coded_run_id": "r1"},
    ]
    parked = await check_deferred_ac_residue(
        _FakeGrepProvider({"apps/web/y.spec.ts": "test('[US-0004.1] deferred thing', () => {});"}),
        "t", deferred_entries,
    )
    assert parked and "US-0004.1" in parked[0], parked
    assert await check_deferred_ac_residue(
        _FakeGrepProvider({"apps/web/y.spec.ts": "test('[US-0004.2] built then parked', () => {});"}),
        "t", deferred_entries,
    ) == [], "delivered-then-deferred tests must survive"

    # check_completed_ac_protection: presence-only now (protection-B removed). The completed AC's
    # test surviving anywhere in the tree is enough, EVEN when the same file also grew unrelated
    # new test methods around it -- the exact whole-file-rewrite shape that used to false-flag.
    rewritten_file_with_survivor_and_new_work = (
        "test('[US-0001.1] still here, reformatted', () => {});\n"
        "test('[US-0003.1] brand new unrelated work', () => {});\n"
    )
    ok = await check_completed_ac_protection(
        _FakeGrepProvider({"apps/web/x.spec.ts": rewritten_file_with_survivor_and_new_work}),
        "t", "baseline-sha", entries,
    )
    assert ok == [], ok

    # Deletion is still caught: the completed AC's id is nowhere in the tree any more.
    deleted = await check_completed_ac_protection(
        _FakeGrepProvider({"apps/web/x.spec.ts": "test('[US-0003.1] unrelated only', () => {});"}),
        "t", "baseline-sha", entries,
    )
    assert deleted and "US-0001.1" in deleted[0], deleted

    # Brownfield baseline: delivery pre-stamped, no recorded test names -- the repo's existing tests
    # never carried the minted id, so there is nothing to "restore" and nothing is flagged.
    brownfield_entries = [
        {"id": "US-0005.1", "kind": "acceptance_criterion", "status": "active", "coded_run_id": "bf"},
    ]
    assert await check_completed_ac_protection(
        _FakeGrepProvider({"tests/LegacyTests.cs": "[Fact]\npublic void Works() { }\n"}),
        "t", "baseline-sha", brownfield_entries,
    ) == []


# PR #20's real approved ac-to-tests suite (bancroftway/empty_sample_repo, thread 9cfa877f, commit
# a223743), pasted whole as R4's regression fixture: _demo_ticket_scoping lists it past the 60th file.
_DEMO_PR20_SUITE: dict[str, str] = {
    'tests/unit/sort-order.test.ts': (
        "import { afterEach, describe, expect, it, vi } from 'vitest';\n"
        "import type { Note } from '@/lib/notes';\n"
        'import {\n'
        '  DEFAULT_SORT_ORDER,\n'
        '  parseSortOrder,\n'
        '  readSavedSortOrder,\n'
        '  saveSortOrder,\n'
        '  sortNotes,\n'
        "} from '@/lib/sort-order';\n"
        '\n'
        "const A: Note = { id: 1, text: 'A', createdAt: '2026-01-01T09:00:00Z' };\n"
        "const B: Note = { id: 2, text: 'B', createdAt: '2026-01-02T09:00:00Z' };\n"
        "const C: Note = { id: 3, text: 'C', createdAt: '2026-01-03T09:00:00Z' };\n"
        '\n'
        'const ids = (notes: Note[]) => notes.map((n) => n.id);\n'
        '\n'
        'afterEach(() => {\n'
        '  vi.unstubAllGlobals();\n'
        '});\n'
        '\n'
        "describe('sortNotes', () => {\n"
        "  it('[US-0003.2] newest puts the most recent createdAt first', () => {\n"
        "    expect(ids(sortNotes([B, C, A], 'newest'))).toEqual([3, 2, 1]);\n"
        '  });\n'
        '\n'
        "  it('[US-0003.2] the default order is newest', () => {\n"
        "    expect(DEFAULT_SORT_ORDER).toBe('newest');\n"
        '  });\n'
        '\n'
        "  it('[US-0003.3] oldest puts the least recent createdAt first', () => {\n"
        "    expect(ids(sortNotes([B, C, A], 'oldest'))).toEqual([1, 2, 3]);\n"
        '  });\n'
        '\n'
        "  it('[US-0003.3] sorts by time, not by id, and handles 500 notes with no cap', () => {\n"
        '    const many: Note[] = Array.from({ length: 500 }, (_, i) => ({\n'
        '      id: i + 1,\n'
        '      text: `n${i}`,\n'
        '      // id order is the reverse of time order\n'
        '      createdAt: new Date(Date.UTC(2026, 0, 1) + (500 - i) * 60_000).toISOString(),\n'
        '    }));\n'
        "    const oldest = sortNotes(many, 'oldest');\n"
        '    expect(oldest).toHaveLength(500);\n'
        '    expect(oldest[0].id).toBe(500);\n'
        '    expect(oldest[499].id).toBe(1);\n'
        '  });\n'
        '\n'
        "  it('[US-0003.11] equal createdAt keeps one repeatable order and oldest is the exact reverse', () => {\n"
        "    const t = '2026-02-01T00:00:00Z';\n"
        '    const tied: Note[] = [\n'
        "      { id: 5, text: 'five', createdAt: t },\n"
        "      { id: 4, text: 'four', createdAt: t },\n"
        "      { id: 6, text: 'six', createdAt: t },\n"
        '    ];\n'
        "    const newest = ids(sortNotes(tied, 'newest'));\n"
        '    expect(newest).toEqual([6, 5, 4]);\n'
        "    expect(ids(sortNotes([...tied].reverse(), 'newest'))).toEqual(newest);\n"
        "    expect(ids(sortNotes(tied, 'oldest'))).toEqual([...newest].reverse());\n"
        '  });\n'
        '\n'
        "  it('[US-0003.11] sortNotes returns a new array and does not change the input', () => {\n"
        '    const input = [B, C, A];\n'
        '    const before = JSON.stringify(input);\n'
        "    const result = sortNotes(input, 'newest');\n"
        '    expect(ids(result)).toEqual([3, 2, 1]);\n'
        '    expect(result).not.toBe(input);\n'
        '    expect(JSON.stringify(input)).toBe(before);\n'
        '  });\n'
        '\n'
        "  it('[US-0003.11] notes whose createdAt does not parse sort by id only', () => {\n"
        '    const bad = [\n'
        "      { id: 1, text: 'a' },\n"
        "      { id: 3, text: 'c', createdAt: 'not a date' },\n"
        "      { id: 2, text: 'b' },\n"
        '    ] as unknown as Note[];\n'
        "    expect(ids(sortNotes(bad, 'newest'))).toEqual([3, 2, 1]);\n"
        "    expect(ids(sortNotes(bad, 'oldest'))).toEqual([1, 2, 3]);\n"
        '  });\n'
        '});\n'
        '\n'
        "describe('parseSortOrder', () => {\n"
        '  it.each([\n'
        "    ['oldest', 'oldest'],\n"
        "    ['newest', 'newest'],\n"
        "    [null, 'newest'],\n"
        "    [undefined, 'newest'],\n"
        "    [42, 'newest'],\n"
        "    ['sideways', 'newest'],\n"
        "    ['OLDEST', 'newest'],\n"
        "    ['', 'newest'],\n"
        "  ])('[US-0003.6] parseSortOrder(%j) is %s', (raw, expected) => {\n"
        '    expect(parseSortOrder(raw)).toBe(expected);\n'
        '  });\n'
        '});\n'
        '\n'
        "describe('saved choice', () => {\n"
        "  it('[US-0003.4] readSavedSortOrder returns the choice stored under notes-sort-order', () => {\n"
        "    const getItem = vi.fn((key: string) => (key === 'notes-sort-order' ? 'oldest' : null));\n"
        "    vi.stubGlobal('localStorage', { getItem, setItem: vi.fn() });\n"
        "    expect(readSavedSortOrder()).toBe('oldest');\n"
        "    expect(getItem).toHaveBeenCalledWith('notes-sort-order');\n"
        '  });\n'
        '\n'
        "  it('[US-0003.4] saveSortOrder writes the choice under notes-sort-order', () => {\n"
        '    const setItem = vi.fn();\n'
        "    vi.stubGlobal('localStorage', { getItem: vi.fn(), setItem });\n"
        "    saveSortOrder('oldest');\n"
        "    expect(setItem).toHaveBeenCalledWith('notes-sort-order', 'oldest');\n"
        '  });\n'
        '\n'
        "  it('[US-0003.6] an unknown or missing saved value falls back to newest', () => {\n"
        "    vi.stubGlobal('localStorage', { getItem: () => 'sideways', setItem: vi.fn() });\n"
        "    expect(readSavedSortOrder()).toBe('newest');\n"
        "    vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });\n"
        "    expect(readSavedSortOrder()).toBe('newest');\n"
        '  });\n'
        '\n'
        "  it('[US-0003.13] unreadable storage falls back to newest without throwing', () => {\n"
        "    vi.stubGlobal('localStorage', {\n"
        '      getItem: () => {\n'
        "        throw new Error('blocked');\n"
        '      },\n'
        '      setItem: vi.fn(),\n'
        '    });\n'
        "    expect(readSavedSortOrder()).toBe('newest');\n"
        "    vi.stubGlobal('localStorage', undefined);\n"
        "    expect(readSavedSortOrder()).toBe('newest');\n"
        '  });\n'
        '\n'
        "  it('[US-0003.13] saveSortOrder does nothing when storage throws', () => {\n"
        '    const attempts: string[] = [];\n'
        "    vi.stubGlobal('localStorage', {\n"
        '      getItem: vi.fn(),\n'
        '      setItem: (key: string, value: string) => {\n'
        '        attempts.push(`${key}=${value}`);\n'
        "        throw new Error('quota');\n"
        '      },\n'
        '    });\n'
        "    saveSortOrder('oldest');\n"
        "    expect(attempts).toEqual(['notes-sort-order=oldest']);\n"
        '  });\n'
        '});\n'
    ),
    'tests/unit/notes-data.test.ts': (
        "import { beforeEach, describe, expect, it, vi } from 'vitest';\n"
        '\n'
        'const authMock = vi.fn();\n'
        "vi.mock('@/auth', () => ({ auth: () => authMock() }));\n"
        '\n'
        "import { listNotes } from '@/lib/notes';\n"
        '\n'
        "describe('listNotes', () => {\n"
        '  beforeEach(() => {\n'
        '    authMock.mockReset();\n'
        '    delete process.env.SUPABASE_URL;\n'
        '    delete process.env.SUPABASE_ANON_KEY;\n'
        '  });\n'
        '\n'
        "  it('[US-0001.6] listNotes rejects with Unauthorized when there is no session', async () => {\n"
        '    authMock.mockResolvedValue(null);\n'
        "    await expect(listNotes()).rejects.toThrow('Unauthorized');\n"
        '  });\n'
        '\n'
        "  it('[US-0001.4] listNotes returns the notes for a signed-in session', async () => {\n"
        "    authMock.mockResolvedValue({ user: { name: 'A', email: 'a@example.test', roles: [] } });\n"
        '    const notes = await listNotes();\n'
        '    expect(notes).toHaveLength(3);\n'
        "    expect(notes[0]).toEqual({ id: 1, text: 'Buy milk', createdAt: '2026-01-01T09:00:00Z' });\n"
        '  });\n'
        '\n'
        "  it('[US-0003.2] sample notes carry fixed, increasing createdAt values', async () => {\n"
        "    authMock.mockResolvedValue({ user: { name: 'A', email: 'a@example.test', roles: [] } });\n"
        '    const notes = await listNotes();\n'
        '    expect(notes.map((n) => n.createdAt)).toEqual([\n'
        "      '2026-01-01T09:00:00Z',\n"
        "      '2026-01-02T09:00:00Z',\n"
        "      '2026-01-03T09:00:00Z',\n"
        '    ]);\n'
        '  });\n'
        '});\n'
    ),
    'tests/unit/admin-notes-panel.test.ts': (
        "import { createElement } from 'react';\n"
        "import { renderToStaticMarkup } from 'react-dom/server';\n"
        "import { describe, expect, it } from 'vitest';\n"
        "import { AdminNotesView, type State } from '@/components/admin-notes-panel';\n"
        '\n'
        'const render = (state: State) => renderToStaticMarkup(createElement(AdminNotesView, { state }));\n'
        'const notes = [\n'
        "  { id: 7, text: 'Buy milk' },\n"
        "  { id: 9, text: 'Call the plumber' },\n"
        '];\n'
        '\n'
        "describe('AdminNotesView', () => {\n"
        "  it('[US-0002.1] renders one row per note with its id in its own element', () => {\n"
        "    const html = render({ status: 'ready', notes });\n"
        '    expect(html.match(/<li /g)).toHaveLength(2);\n'
        '    expect(html).toContain(\'<span data-testid="admin-note-id" class="id">7</span>\');\n'
        '    expect(html).toContain(\'<span data-testid="admin-note-id" class="id">9</span>\');\n'
        '  });\n'
        '\n'
        "  it('[US-0002.1] shows the note text after the id', () => {\n"
        "    const html = render({ status: 'ready', notes });\n"
        "    expect(html.indexOf('>7<')).toBeLessThan(html.indexOf('Buy milk'));\n"
        '  });\n'
        '\n'
        "  it('[US-0002.2] renders every note it is given, from any user, without filtering', () => {\n"
        '    const many = Array.from({ length: 25 }, (_, i) => ({ id: i + 1, text: `n${i + 1}` }));\n'
        "    const html = render({ status: 'ready', notes: many });\n"
        '    expect(html.match(/data-testid="admin-note-item"/g)).toHaveLength(25);\n'
        '  });\n'
        '\n'
        "  it('[US-0002.2] keeps ids in the order the API returned them', () => {\n"
        "    const html = render({ status: 'ready', notes: [{ id: 12, text: 'a' }, { id: 3, text: 'b' }] });\n"
        "    expect(html.indexOf('>12<')).toBeLessThan(html.indexOf('>3<'));\n"
        '  });\n'
        '\n'
        "  it('[US-0002.3] renders an empty list with No notes yet and no Access denied', () => {\n"
        "    const html = render({ status: 'ready', notes: [] });\n"
        '    expect(html).toContain(\'<ul data-testid="admin-notes-list"\');\n'
        "    expect(html).toContain('No notes yet');\n"
        "    expect(html).not.toContain('<li');\n"
        "    expect(html).not.toContain('Access denied');\n"
        '  });\n'
        '\n'
        "  it('[US-0002.3] shows No notes yet only when the list is empty', () => {\n"
        "    const html = render({ status: 'ready', notes });\n"
        "    expect(html).toContain('<li');\n"
        "    expect(html).not.toContain('No notes yet');\n"
        '  });\n'
        '\n'
        "  it('[US-0002.8] renders an alert with Could not load notes and no list when failed', () => {\n"
        "    const html = render({ status: 'failed' });\n"
        '    expect(html).toContain(\'role="alert"\');\n'
        "    expect(html).toContain('Could not load notes');\n"
        "    expect(html).not.toContain('<ul');\n"
        "    expect(html).not.toContain('Access denied');\n"
        '  });\n'
        '\n'
        "  it('[US-0002.8] shows only Loading notes, with no list or error, while loading', () => {\n"
        "    const html = render({ status: 'loading' });\n"
        "    expect(html).toContain('Loading notes');\n"
        "    expect(html).not.toContain('<ul');\n"
        "    expect(html).not.toContain('Could not load notes');\n"
        '  });\n'
        '});\n'
    ),
    'tests/e2e/notes-created-at.spec.ts': (
        "import { expect, test } from '@playwright/test';\n"
        '\n'
        "test('[US-0003.2] GET /api/notes as a signed-in user returns every note with id, text and a createdAt that parses as a date', { tag: '@as:no-role' }, async ({ request }) => {\n"
        "  const response = await request.get('/api/notes', { maxRedirects: 0 });\n"
        '  expect(response.status()).toBe(200);\n'
        '  const body = await response.json();\n'
        '  expect(Array.isArray(body.notes)).toBe(true);\n'
        '  expect(body.notes.length).toBeGreaterThan(0);\n'
        '  for (const n of body.notes) {\n'
        "    expect(typeof n.id).toBe('number');\n"
        "    expect(typeof n.text).toBe('string');\n"
        "    expect(typeof n.createdAt).toBe('string');\n"
        '    expect(Number.isNaN(Date.parse(n.createdAt))).toBe(false);\n'
        '  }\n'
        '});\n'
    ),
    'tests/e2e/sort-order-toggle.spec.ts': (
        "import { expect, test } from '@playwright/test';\n"
        '\n'
        '// Expected test ids: sort-order-toggle (fieldset), sort-order-newest, sort-order-oldest (radios),\n'
        '// notes-count, note-item.\n'
        '\n'
        'const NOTES = [\n'
        "  { id: 1, text: 'Note A', createdAt: '2026-01-01T09:00:00Z' },\n"
        "  { id: 2, text: 'Note B', createdAt: '2026-01-02T09:00:00Z' },\n"
        '];\n'
        '\n'
        'test.beforeEach(async ({ page }) => {\n'
        "  await page.route('**/api/notes', (route) => route.fulfill({ status: 200, json: { notes: NOTES } }));\n"
        '});\n'
        '\n'
        "test('[US-0003.1] shows exactly two choices, Newest first and Oldest first, with Newest first marked selected', { tag: '@as:no-role' }, async ({ page }) => {\n"
        "  await page.goto('/');\n"
        "  await expect(page.getByTestId('sort-order-toggle')).toBeVisible();\n"
        "  await expect(page.getByTestId('sort-order-newest')).toBeChecked();\n"
        "  await expect(page.getByTestId('sort-order-oldest')).not.toBeChecked();\n"
        "  await expect(page.getByTestId('sort-order-newest')).toHaveCount(1);\n"
        "  await expect(page.getByTestId('sort-order-oldest')).toHaveCount(1);\n"
        "  await expect(page.getByTestId('sort-order-toggle')).toContainText('Newest first');\n"
        "  await expect(page.getByTestId('sort-order-toggle')).toContainText('Oldest first');\n"
        '  // toggle sits above the count label and list\n'
        '  const above = await page.evaluate(() => {\n'
        '    const t = document.querySelector(\'[data-testid="sort-order-toggle"]\');\n'
        '    const c = document.querySelector(\'[data-testid="notes-count"]\');\n'
        '    if (!t || !c) return false;\n'
        '    return Boolean(t.compareDocumentPosition(c) & Node.DOCUMENT_POSITION_FOLLOWING);\n'
        '  });\n'
        '  expect(above).toBe(true);\n'
        '});\n'
        '\n'
        "test('[US-0003.12] the toggle takes focus, ArrowDown moves the choice to Oldest first, and each choice has a text label', { tag: '@as:no-role' }, async ({ page }) => {\n"
        "  await page.goto('/');\n"
        "  await expect(page.getByTestId('sort-order-toggle')).toBeVisible();\n"
        "  await expect(page.getByTestId('sort-order-newest')).toHaveAccessibleName('Newest first');\n"
        "  await expect(page.getByTestId('sort-order-oldest')).toHaveAccessibleName('Oldest first');\n"
        "  await page.keyboard.press('Tab');\n"
        "  await expect(page.getByTestId('sort-order-newest')).toBeFocused();\n"
        "  await page.keyboard.press('ArrowDown');\n"
        "  await expect(page.getByTestId('sort-order-oldest')).toBeChecked();\n"
        "  await expect(page.getByTestId('sort-order-oldest')).toBeFocused();\n"
        "  await expect(page.getByTestId('note-item').first()).toHaveText('Note A');\n"
        '});\n'
    ),
    'tests/e2e/sort-order.spec.ts': (
        "import { expect, test, type Page } from '@playwright/test';\n"
        '\n'
        '// Expected test ids: sort-order-newest, sort-order-oldest, notes-count, note-item, notes-error,\n'
        '// notes-loading, notes-list.\n'
        '\n'
        "const KEY = 'notes-sort-order';\n"
        "const A = { id: 1, text: 'Note A', createdAt: '2026-01-01T09:00:00Z' };\n"
        "const B = { id: 2, text: 'Note B', createdAt: '2026-01-02T09:00:00Z' };\n"
        "const C = { id: 3, text: 'Note C', createdAt: '2026-01-03T09:00:00Z' };\n"
        '// API order is deliberately neither newest nor oldest first.\n'
        'const SCRAMBLED = [B, C, A];\n'
        '\n'
        'async function mockNotes(page: Page, notes: unknown[] = SCRAMBLED) {\n'
        "  await page.route('**/api/notes', (route) => route.fulfill({ status: 200, json: { notes } }));\n"
        '}\n'
        '\n'
        'async function saveChoice(page: Page, value: string) {\n'
        '  await page.addInitScript(([k, v]) => window.localStorage.setItem(k, v), [KEY, value]);\n'
        '}\n'
        '\n'
        "const NEWEST = ['Note C', 'Note B', 'Note A'];\n"
        "const OLDEST = ['Note A', 'Note B', 'Note C'];\n"
        '\n'
        "test.describe('[US-0003.2] sort order', () => {\n"
        "  test('[US-0003.2] with no saved choice, Newest first is selected and the list runs from newest to oldest', { tag: '@as:no-role' }, async ({ page }) => {\n"
        '    await mockNotes(page);\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('sort-order-newest')).toBeChecked();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(NEWEST);\n"
        '  });\n'
        '\n'
        "  test('[US-0003.3] picking Oldest first reorders the list at once with no page load, and Newest first restores it', { tag: '@as:no-role' }, async ({ page }) => {\n"
        '    await mockNotes(page);\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(NEWEST);\n"
        '    await page.evaluate(() => {\n'
        "      (window as unknown as { __marker: string }).__marker = 'same-page';\n"
        '    });\n'
        "    await page.getByTestId('sort-order-oldest').check();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(OLDEST);\n"
        "    await page.getByTestId('sort-order-newest').check();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(NEWEST);\n"
        "    expect(await page.evaluate(() => (window as unknown as { __marker?: string }).__marker)).toBe('same-page');\n"
        '  });\n'
        '\n'
        "  test('[US-0003.4] after picking Oldest first and reloading, Oldest first is selected and the list is oldest first', { tag: '@as:no-role' }, async ({ page }) => {\n"
        '    await mockNotes(page);\n'
        "    await page.goto('/');\n"
        "    await page.getByTestId('sort-order-oldest').check();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(OLDEST);\n"
        '    await page.reload();\n'
        "    await expect(page.getByTestId('sort-order-oldest')).toBeChecked();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(OLDEST);\n"
        '  });\n'
        '\n'
        "  test('[US-0003.5] a note added on the next refresh appears first under Newest first and last under Oldest first', { tag: '@as:no-role' }, async ({ page }) => {\n"
        '    test.setTimeout(45_000);\n'
        "    const added = { id: 4, text: 'Note D', createdAt: '2026-01-04T09:00:00Z' };\n"
        '    let withNew = false;\n'
        "    await page.route('**/api/notes', (route) =>\n"
        '      route.fulfill({ status: 200, json: { notes: withNew ? [...SCRAMBLED, added] : SCRAMBLED } }),\n'
        '    );\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(NEWEST);\n"
        '    withNew = true;\n'
        "    await expect(page.getByTestId('note-item')).toHaveText(['Note D', ...NEWEST], { timeout: 15_000 });\n"
        '    withNew = false;\n'
        "    await expect(page.getByTestId('note-item')).toHaveText(NEWEST, { timeout: 15_000 });\n"
        "    await page.getByTestId('sort-order-oldest').check();\n"
        '    withNew = true;\n'
        "    await expect(page.getByTestId('note-item')).toHaveText([...OLDEST, 'Note D'], { timeout: 15_000 });\n"
        '  });\n'
        '\n'
        "  test('[US-0003.6] a saved value of sideways shows Newest first selected with no error text', { tag: '@as:no-role' }, async ({ page }) => {\n"
        "    await saveChoice(page, 'sideways');\n"
        '    await mockNotes(page);\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('sort-order-newest')).toBeChecked();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(NEWEST);\n"
        "    await expect(page.getByTestId('notes-error')).toHaveCount(0);\n"
        '  });\n'
        '\n'
        "  test('[US-0003.7] changing the order keeps the same notes and the same count label text', { tag: '@as:no-role' }, async ({ page }) => {\n"
        '    await mockNotes(page);\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('notes-count')).toHaveText('3 notes');\n"
        "    const before = [...(await page.getByTestId('note-item').allTextContents())].sort();\n"
        "    await page.getByTestId('sort-order-oldest').check();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(OLDEST);\n"
        "    await expect(page.getByTestId('notes-count')).toHaveText('3 notes');\n"
        "    const after = [...(await page.getByTestId('note-item').allTextContents())].sort();\n"
        '    expect(after).toEqual(before);\n'
        '  });\n'
        '\n'
        "  test('[US-0003.10] while the notes load, no toggle and no list are shown; once loaded, the list is in the chosen order', { tag: '@as:no-role' }, async ({ page }) => {\n"
        "    await saveChoice(page, 'oldest');\n"
        '    let release!: () => void;\n'
        '    const gate = new Promise<void>((resolve) => {\n'
        '      release = resolve;\n'
        '    });\n'
        "    await page.route('**/api/notes', async (route) => {\n"
        '      await gate;\n'
        '      await route.fulfill({ status: 200, json: { notes: SCRAMBLED } });\n'
        '    });\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('notes-loading')).toBeVisible();\n"
        "    await expect(page.getByTestId('sort-order-toggle')).toHaveCount(0);\n"
        "    await expect(page.getByTestId('notes-list')).toHaveCount(0);\n"
        '    release();\n'
        "    await expect(page.getByTestId('sort-order-oldest')).toBeChecked();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(OLDEST);\n"
        '  });\n'
        '\n'
        "  test('[US-0003.11] notes with the same createdAt stay in the same order and Oldest first is the exact reverse', { tag: '@as:no-role' }, async ({ page }) => {\n"
        "    const t = '2026-03-01T00:00:00Z';\n"
        '    await mockNotes(page, [\n'
        "      { id: 5, text: 'Note E', createdAt: t },\n"
        "      { id: 4, text: 'Note D', createdAt: t },\n"
        "      { id: 6, text: 'Note F', createdAt: t },\n"
        '    ]);\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(['Note F', 'Note E', 'Note D']);\n"
        "    await page.getByTestId('sort-order-oldest').check();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(['Note D', 'Note E', 'Note F']);\n"
        '  });\n'
        '\n'
        "  test('[US-0003.13] with localStorage blocked, picking Oldest first reorders the list and no error text appears', { tag: '@as:no-role' }, async ({ page }) => {\n"
        '    await page.addInitScript(() => {\n'
        '      const fail = () => {\n'
        "        throw new Error('storage blocked');\n"
        '      };\n'
        '      Storage.prototype.getItem = fail;\n'
        '      Storage.prototype.setItem = fail;\n'
        '    });\n'
        '    await mockNotes(page);\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('sort-order-newest')).toBeChecked();\n"
        "    await page.getByTestId('sort-order-oldest').check();\n"
        "    await expect(page.getByTestId('note-item')).toHaveText(OLDEST);\n"
        "    await expect(page.getByTestId('notes-error')).toHaveCount(0);\n"
        '  });\n'
        '});\n'
    ),
    'tests/e2e/sort-order-roles.spec.ts': (
        "import { expect, test } from '@playwright/test';\n"
        '\n'
        '// Expected test ids: sort-order-toggle, sort-order-newest, sort-order-oldest.\n'
        '\n'
        "for (const tag of ['@as:role-admin', '@as:role-member', '@as:all-roles', '@as:no-role']) {\n"
        '  test(`[US-0003.8] shows the sort toggle on the notes page as ${tag}`, { tag }, async ({ page }) => {\n'
        "    await page.route('**/api/notes', (route) =>\n"
        "      route.fulfill({ status: 200, json: { notes: [{ id: 1, text: 'Note A', createdAt: '2026-01-01T09:00:00Z' }] } }),\n"
        '    );\n'
        "    await page.goto('/');\n"
        "    await expect(page.getByTestId('sort-order-toggle')).toBeVisible();\n"
        "    await expect(page.getByTestId('sort-order-newest')).toHaveCount(1);\n"
        "    await expect(page.getByTestId('sort-order-oldest')).toHaveCount(1);\n"
        '  });\n'
        '}\n'
    ),
    'tests/e2e/admin-sort-isolation.spec.ts': (
        "import { expect, test } from '@playwright/test';\n"
        '\n'
        '// Expected test ids: sort-order-oldest, admin-note-id.\n'
        '\n'
        "test('[US-0003.9] /admin/notes keeps the API order when Oldest first is saved', { tag: '@as:role-admin' }, async ({ page }) => {\n"
        "  await page.addInitScript(() => window.localStorage.setItem('notes-sort-order', 'oldest'));\n"
        "  await page.route('**/api/notes', (route) =>\n"
        '    route.fulfill({\n'
        '      status: 200,\n'
        '      json: {\n'
        '        notes: [\n'
        "          { id: 2, text: 'Note B', createdAt: '2026-01-02T09:00:00Z' },\n"
        "          { id: 1, text: 'Note A', createdAt: '2026-01-01T09:00:00Z' },\n"
        '        ],\n'
        '      },\n'
        '    }),\n'
        '  );\n'
        "  await page.route('**/api/admin/notes', (route) =>\n"
        '    route.fulfill({\n'
        '      status: 200,\n'
        '      json: {\n'
        '        notes: [\n'
        "          { id: 12, text: 'Twelve', createdAt: '2026-01-12T09:00:00Z' },\n"
        "          { id: 7, text: 'Seven', createdAt: '2026-01-07T09:00:00Z' },\n"
        '        ],\n'
        '      },\n'
        '    }),\n'
        '  );\n'
        '  // Oldest first is really in force on the normal list...\n'
        "  await page.goto('/');\n"
        "  await expect(page.getByTestId('sort-order-oldest')).toBeChecked();\n"
        '  // ...yet the admin list stays in the order the API sent.\n'
        "  await page.goto('/admin/notes');\n"
        "  await expect(page.getByTestId('admin-note-id')).toHaveText(['12', '7']);\n"
        '});\n'
    ),
}
# count_tests_per_ac over it, per level, for the ticket's 13 criteria.
_DEMO_PR20_COUNTS: dict[str, dict[str, int]] = {
    'US-0003.1': {'unit': 0, 'integration': 0, 'e2e': 1},
    'US-0003.2': {'unit': 3, 'integration': 0, 'e2e': 3},
    'US-0003.3': {'unit': 2, 'integration': 0, 'e2e': 1},
    'US-0003.4': {'unit': 2, 'integration': 0, 'e2e': 1},
    'US-0003.5': {'unit': 0, 'integration': 0, 'e2e': 1},
    'US-0003.6': {'unit': 2, 'integration': 0, 'e2e': 1},
    'US-0003.7': {'unit': 0, 'integration': 0, 'e2e': 1},
    'US-0003.8': {'unit': 0, 'integration': 0, 'e2e': 1},
    'US-0003.9': {'unit': 0, 'integration': 0, 'e2e': 1},
    'US-0003.10': {'unit': 0, 'integration': 0, 'e2e': 1},
    'US-0003.11': {'unit': 3, 'integration': 0, 'e2e': 1},
    'US-0003.12': {'unit': 0, 'integration': 0, 'e2e': 1},
    'US-0003.13': {'unit': 2, 'integration': 0, 'e2e': 1},
}


async def _demo_ticket_scoping() -> None:
    """Reproduces Ruling 7's exact bug against check_ac_coverage itself: ticket #1's AC test is
    recorded PASSING (shipped, green, correct) in a structured report; ticket #2's own new AC is
    recorded FAILING (correct RED). Both halves of the fix are asserted, because a scope that
    accidentally swallows the RED-step check entirely would be at least as bad as the bug:

      (a) ticket #1's already-green AC must never be flagged tautological (or even considered --
          it must not appear in active_ac_ids at all once scoped to ticket #2's own Specification).
      (b) if ticket #2's OWN new AC were ALSO suspiciously green pre-implementation, the gate must
          still catch it -- proving the fix narrowed the check's SCOPE, not its existence.
    """
    class _FakeExecResult:
        """Fake exec result with chosen success and stdout."""
        def __init__(self, ok: bool = True, stdout: str = "") -> None:
            """Sets the outcome and the output."""
            self.ok = ok
            self.stdout = stdout

    class _FakeCoverageProvider:
        """Serves `cat <path>` for the paths this scenario cares about (the project ledger, ticket
        #2's own approved Specification, the console tee, and one .trx). The depth-scan's own
        listing (per_ac_test_listing, matched as the exact command) answers as the shell would
        from `test_listing` and `files`: its first 60, then each of them naming an AC, so the
        attribution-scoping scenario below can seed real test file paths for
        unattributed_tests to read. Every OTHER exec_in_sandbox call (the `rm -f` reset, the
        missing-AC grep fallback) is inert -- ok with empty output -- since this scenario's
        pass/fail decision comes entirely from the structured report, exactly as
        status_from_structured_reports' own docstring says it should."""

        def __init__(
            self, files: dict[str, str], test_listing: list[str] | None = None, tree_lines: list[str] | None = None,
        ) -> None:
            """Keeps the files, the test-file listing and the lines the missing-criterion tree-grep sees."""
            self._files = files
            self._test_listing = test_listing or []
            self._tree_lines = tree_lines or []  # test-file lines the missing-criterion tree-grep sees

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object):  # noqa: ANN201
            """Classifies each command by its user, then answers the per-AC listing and the tree-grep the way
            the shell would and serves cat from the seeded files; anything else succeeds empty."""
            from ..sandbox.provider import sandbox_command

            # Every exec of a gate run says who runs it (R2), and a platform one passes R2's refusals.
            runs_as = _kw.get("runs_as")
            assert runs_as is not None, command
            sandbox_command(command, runs_as=runs_as)  # type: ignore[arg-type]
            if command == per_ac_test_listing(_TEST_FILE_LISTING):
                assert runs_as == "agent:verify", (command, runs_as)  # greps the agent's files (R5)
                # The shell's own output shape: the first 60, then every listed file naming an AC
                # (repeats included -- the gate drops them).
                mention = re.compile(AC_MENTION_ERE, re.IGNORECASE)
                named = [p for p in self._test_listing if any(mention.search(line) for line in self._files.get(p, "").splitlines())]
                return _FakeExecResult(True, "\n".join(self._test_listing[:60] + named))
            if "xargs -r -d" in command:  # the tree-grep: `grep -F -e P...` (-o: the matches only)
                assert runs_as == "agent:verify", (command, runs_as)  # reads the agent's files (R5)
                return self._tree_grep(command)
            for path, content in self._files.items():
                if path in command:
                    return _FakeExecResult(True, content)
            return _FakeExecResult(True, "")

        def _tree_grep(self, command: str) -> "_FakeExecResult":
            """Answers the missing-criterion tree-grep as grep -F would over the seeded tree lines: each
            line holding any `-e` pattern, or with -o each matched pattern, deduplicated and sorted."""
            argv = shlex.split(command)
            patterns = [arg for flag, arg in zip(argv, argv[1:]) if flag == "-e"]
            hits = [line for line in self._tree_lines if any(p in line for p in patterns)]
            if " -o " in command:
                hits = [p for line in hits for p in patterns if p in line]
            return _FakeExecResult(True, "\n".join(sorted(set(hits))))

    # The WHOLE PROJECT's ledger: ticket #1's US-0001.1 (shipped, still "active" -- retirement is
    # not what makes an old AC stop needing coverage, see spec_ledger.sync_ledger) plus ticket #2's
    # own, brand-new US-0002.1.
    # US-0003/.1 are RETIRED -- present only for the attribution scenario (c) below, which needs a
    # retired AC with a correctly-named test to prove Task 10 sweep item #10's fix. Retired status
    # already correctly excludes them from active_ac_ids (and therefore from outcome/outcome2/
    # outcome3's own assertions above, which never mention US-0003), so adding them here is safe.
    ledger = json.dumps({"entries": [
        {"id": "US-0001", "kind": "user_story", "status": "active"},
        {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0002", "kind": "user_story", "status": "active"},
        {"id": "US-0002.1", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0003", "kind": "user_story", "status": "retired"},
        {"id": "US-0003.1", "kind": "acceptance_criterion", "status": "retired"},
    ]})
    # Ticket #2's OWN approved Specification cites only its own story -- exactly what
    # own_ac_ids_from_specification (spec_ledger.py) reads.
    ticket2_spec = json.dumps({
        "title": "Ticket 2", "summary": "...",
        "user_stories": [{
            "id": "US-0002", "title": "Ticket 2 story", "narrative": "...",
            "acceptance_criteria": [{"id": "US-0002.1", "description": "Ticket 2's own new rule."}],
        }],
    })
    trx_correct_red = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
        '<UnitTestResult testName="[US-0001.1] ticket 1 feature, already shipped" outcome="Passed" />'
        '<UnitTestResult testName="[US-0002.1] ticket 2 new rule" outcome="Failed" />'
        "</Results></TestRun>"
    )
    base_files = {
        LEDGER_PATH: ledger,
        workflow_persistence.SPECIFICATION_APPROVED_PATH: ticket2_spec,
        AC_TEST_OUTPUT_PATH: "test run finished, suite is red overall\n",
        "TestResults/ac-run.trx": trx_correct_red,
    }

    original_run_and_report = stack_runner.run_and_report

    async def _fake_run_and_report(*_args, **_kwargs) -> AcTestRunReport:
        """Stand-in for the test run: the suite exited non-zero and left one .trx artifact."""
        return AcTestRunReport(exit_ok=False, result_artifacts=["TestResults/ac-run.trx"])

    stack_runner.run_and_report = _fake_run_and_report
    try:
        await _demo_ts_scoping(_FakeCoverageProvider, _FakeExecResult, base_files, trx_correct_red)
        await _demo_ts_attribution(_FakeCoverageProvider, ledger, ticket2_spec)
        await _demo_ts_reworded(_FakeCoverageProvider, base_files)
        await _demo_ts_console_and_cap(_FakeCoverageProvider, _fake_run_and_report)
    finally:
        stack_runner.run_and_report = original_run_and_report


async def _demo_ts_scoping(Provider: Any, ExecResult: Any, base_files: dict[str, str], trx_correct_red: str) -> None:
    """(a) ticket #1's green AC excluded, (b) ticket #2's own fake-green AC still caught, (b') scaffold exemption, the no-spec fallback."""
    # (a) Ticket #1's shipped, green AC must be excluded entirely -- not merely un-flagged.
    pass_log = CheckLog("ac-to-tests_verify", AC_COVERAGE_CHECKS, strict=True)
    outcome = await check_ac_coverage(
        Provider(base_files), "t", {}, chat_provider="claude", log=pass_log
    )
    assert [(r.id, r.status) for r in pass_log.results()] == [
        ("ac_tests.criteria_to_cover", "passed"), ("ac_tests.test_run", "passed"), ("ac_tests.coverage", "passed"),
        ("ac_tests.not_tautological", "passed"), ("ac_tests.scaffold_provided", "skipped"),
        ("ac_tests.modified_tests_rewritten", "skipped"),
        ("ac_tests.depth", "skipped"), ("ac_tests.testid_locators", "passed"), ("ac_tests.nav_waits", "passed"),
    ], pass_log.results()
    assert outcome.report.get("active_ac_ids") == ["US-0002.1"], (
        "ticket #1's own already-shipped AC leaked into a scope that should be ticket #2-only: "
        f"{outcome.report}"
    )
    assert "US-0001.1" not in outcome.report.get("tautological", []), outcome.report
    assert outcome.passed, (
        "ticket #2's own AC is correctly RED and covered -- this must PASS, not be blocked by "
        f"an earlier ticket's unrelated green test: {outcome.feedback}"
    )

    # (b) The negative control: if ticket #2's OWN new AC were ALSO green pre-implementation,
    # the RED-step check must still catch IT -- proving scope narrowed, not disabled.
    trx_tautological = trx_correct_red.replace(
        '[US-0002.1] ticket 2 new rule" outcome="Failed"',
        '[US-0002.1] ticket 2 new rule" outcome="Passed"',
    )
    assert "Passed" in trx_tautological and trx_tautological != trx_correct_red
    tautological_files = {**base_files, "TestResults/ac-run.trx": trx_tautological}
    taut_log = CheckLog("ac-to-tests_verify", AC_COVERAGE_CHECKS, strict=True)
    outcome2 = await check_ac_coverage(
        Provider(tautological_files), "t", {}, chat_provider="claude", log=taut_log
    )
    taut_rows = {r.id: r for r in taut_log.results()}
    assert taut_rows["ac_tests.not_tautological"].status == "failed", taut_rows
    assert "US-0002.1" in (taut_rows["ac_tests.not_tautological"].detail or ""), taut_rows
    assert not outcome2.passed, "ticket #2's own tautological (fake-green) AC must still block"
    assert outcome2.report.get("tautological") == ["US-0002.1"], outcome2.report

    # (b') ...unless the approved plan marks US-0002.1 as delivered by the scaffold: then it is
    # an advisory row, not a failure. The list is read from the plan AS COMMITTED at the
    # stage's baseline (git show), so no baseline means no exemption.
    listed_plan = json.dumps({"scaffold_provided_criteria": [{"ac_id": "US-0002.1", "reason": "r"}]})
    shown: list[str] = []

    class _PlanAtBaseline(Provider):
        """The coverage fake, plus the approved plan readable only at the baseline commit through git show."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object):  # noqa: ANN201
            """Records reads of the approved plan and answers them only for git show at base1; defers everything
            else to the coverage fake."""
            if workflow_persistence.PLAN_APPROVED_PATH in command:
                shown.append(command)
                ok = command.startswith("git show base1:")
                return ExecResult(ok, listed_plan if ok else "")
            return await super().exec_in_sandbox(_thread_id, command, **_kw)

    for baseline, exempt in (("base1", True), (None, False)):
        scaf_log = CheckLog("ac-to-tests_verify", AC_COVERAGE_CHECKS, strict=True)
        scaf = await check_ac_coverage(
            _PlanAtBaseline(tautological_files), "t", {}, chat_provider="claude", log=scaf_log, baseline_commit=baseline,
        )
        scaf_rows = {r.id: r for r in scaf_log.results()}
        assert scaf.passed is exempt and (scaf.report.get("tautological") or []) == ([] if exempt else ["US-0002.1"]), scaf.report
        assert scaf_rows["ac_tests.scaffold_provided"].status == ("advisory" if exempt else "skipped"), scaf_rows
        assert scaf_rows["ac_tests.not_tautological"].status == ("passed" if exempt else "failed"), scaf_rows
    assert shown == ["git show base1:.ai-dev-workflow/04-plan.approved.json 2>/dev/null"], shown

    # Fallback: an unreadable/absent approved Specification must not crash, and must fall back
    # to the pre-fix unscoped list rather than manufacturing a NEW "no active ACs" false gap --
    # this should never happen in practice (specification is a hard prerequisite stage), but
    # this proves the fallback is "old behavior", not a silent, different failure.
    no_spec_files = {k: v for k, v in base_files.items() if k != workflow_persistence.SPECIFICATION_APPROVED_PATH}
    outcome3 = await check_ac_coverage(
        Provider(no_spec_files), "t", {}, chat_provider="claude"
    )
    assert outcome3.report.get("active_ac_ids") == ["US-0001.1", "US-0002.1"], outcome3.report
    assert outcome3.report.get("tautological") == ["US-0001.1"], outcome3.report


async def _demo_ts_attribution(Provider: Any, ledger: str, ticket2_spec: str) -> None:
    """(c) unattributed_tests reads the whole ledger; an empty ledger returns early."""
    # (c) Review finding on this same fix: unattributed_tests must keep reading the WHOLE
    # ledger's active ids, not the now-scoped active_ac_ids -- it answers "is this ANY real AC"
    # (attribution health), not "is this MY ticket's AC". Seed the depth-scan's repo-wide
    # listing (which is never diff/ticket-scoped) with ticket #1's own correctly-named,
    # already-shipped test file alongside a genuinely unattributed one. Ticket #2's own AC is
    # left uncovered here (no trx entry for it) purely to reach the failure branch that
    # actually attaches depth_report to the outcome -- see check_ac_coverage's success return,
    # which omits "depth" entirely when nothing failed.
    attribution_files = {
        LEDGER_PATH: ledger,
        workflow_persistence.SPECIFICATION_APPROVED_PATH: ticket2_spec,
        AC_TEST_OUTPUT_PATH: "test run finished\n",
        "TestResults/ac-run.trx": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
            '<UnitTestResult testName="[US-0001.1] ticket 1 feature, already shipped" outcome="Passed" />'
            "</Results></TestRun>"
        ),
        "apps/api.Tests/Ticket1Tests.cs": "[Fact]\npublic void TestUS00011AlreadyShipped(){ Assert.True(true); }\n",
        "apps/api.Tests/OrphanTests.cs": "[Fact]\npublic void SomeGenuinelyUnrelatedHelperTest(){ Assert.True(true); }\n",
        # Task 10 sweep item #10: a test correctly naming a now-RETIRED AC (US-0003.1) must not
        # be misreported as unattributed either -- unattributed_tests answers "did a real human
        # ever write this AC id anywhere in the ledger", which doesn't stop being true just
        # because the AC was later retired.
        "apps/api.Tests/RetiredTests.cs": "[Fact]\npublic void TestUS00031NowRetired(){ Assert.True(true); }\n",
    }
    outcome4 = await check_ac_coverage(
        Provider(
            attribution_files,
            test_listing=["apps/api.Tests/Ticket1Tests.cs", "apps/api.Tests/OrphanTests.cs", "apps/api.Tests/RetiredTests.cs"],
        ),
        "t", {}, chat_provider="claude",
    )
    orphans = outcome4.report.get("depth", {}).get("unattributed_tests", {})
    assert "apps/api.Tests/Ticket1Tests.cs" not in orphans, (
        "ticket #1's own correctly-named, already-shipped test must not be misreported as "
        f"unattributed just because it falls outside ticket #2's own scope: {orphans}"
    )
    assert "apps/api.Tests/RetiredTests.cs" not in orphans, (
        "a test correctly naming a now-RETIRED AC must not be misreported as unattributed "
        f"(Task 10 sweep item #10): {orphans}"
    )
    assert orphans == {"apps/api.Tests/OrphanTests.cs": 1}, (
        f"a genuinely unattributed test (names no real AC id at all) must still be caught -- "
        f"the distinction must be restored, not silenced entirely: {orphans}"
    )

    # Early return: an empty ledger fails criteria_to_cover and records nothing after it.
    empty_log = CheckLog("ac-to-tests_verify", AC_COVERAGE_CHECKS, strict=True)
    empty = await check_ac_coverage(
        Provider({LEDGER_PATH: json.dumps({"entries": []})}), "t", {}, chat_provider="claude", log=empty_log
    )
    assert not empty.passed
    assert [(r.id, r.status) for r in empty_log.results()] == [("ac_tests.criteria_to_cover", "failed")], empty_log.results()


async def _demo_ts_reworded(Provider: Any, base_files: dict[str, str]) -> None:
    """(d) a reworded criterion's old test that still passes is caught."""
    # (d) Reworded criterion: US-0002.1 was revised THIS run (r2). One new test is correctly red,
    # but the criterion's old test still passes against the delivered code -- the AC reads red
    # overall (any-fail rule), so only the modified-tests check can catch the stale test before
    # the red gate stubs working code over it.
    reworded_ledger = json.dumps({"entries": [
        {"id": "US-0002", "kind": "user_story", "status": "active"},
        {"id": "US-0002.1", "kind": "acceptance_criterion", "status": "revised",
         "first_seen_run_id": "r1", "last_revised_run_id": "r2"},
    ]})

    def _trx(old_outcome: str) -> str:
        """A .trx result with the reworded test failing and the old-wording test in the given outcome."""
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
            '<UnitTestResult testName="[US-0002.1] new wording rejects blanks" outcome="Failed" />'
            f'<UnitTestResult testName="[US-0002.1] old wording accepts blanks" outcome="{old_outcome}" />'
            "</Results></TestRun>"
        )

    reworded_files = {**base_files, LEDGER_PATH: reworded_ledger, "TestResults/ac-run.trx": _trx("Passed")}
    stale_log = CheckLog("ac-to-tests_verify", AC_COVERAGE_CHECKS, strict=True)
    stale = await check_ac_coverage(
        Provider(reworded_files), "t", {}, chat_provider="claude", run_id="r2", log=stale_log
    )
    stale_row = {r.id: r for r in stale_log.results()}["ac_tests.modified_tests_rewritten"]
    assert stale_row.status == "failed" and "old wording accepts blanks" in (stale_row.detail or ""), stale_row
    assert not stale.passed and stale.report.get("tautological") == [], stale.report
    assert stale.report.get("stale_modified_tests") == ["[US-0002.1] old wording accepts blanks"], stale.report
    # Same files, a later run: the criterion is no longer "modified" for that run, so not checked.
    assert (await check_ac_coverage(
        Provider(reworded_files), "t", {}, chat_provider="claude", run_id="r3"
    )).passed
    # Old test rewritten (now red too): passes.
    rewritten_log = CheckLog("ac-to-tests_verify", AC_COVERAGE_CHECKS, strict=True)
    rewritten = await check_ac_coverage(
        Provider({**reworded_files, "TestResults/ac-run.trx": _trx("Failed")}),
        "t", {}, chat_provider="claude", run_id="r2", log=rewritten_log,
    )
    assert rewritten.passed, rewritten.feedback
    assert {r.id: r.status for r in rewritten_log.results()}["ac_tests.modified_tests_rewritten"] == "passed"


async def _demo_ts_console_and_cap(Provider: Any, fake_run_and_report: Any) -> None:
    """(e) console fallback never matches an id as a prefix; (f) R4: tests past the 60th file count, lint reads the first 60."""
    # (e) Console fallback (no structured report), run cacc3a97: an id is never matched as a
    # prefix of a longer one. A `✓ [US-0001.12]` tee line must not mark US-0001.1 passing, and
    # the tree-grep finding only `[US-0002.10]` must not credit missing US-0002.1.
    prefix_ledger = json.dumps({"entries": [
        {"id": "US-0001", "kind": "user_story", "status": "active"},
        {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0001.12", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0002", "kind": "user_story", "status": "active"},
        {"id": "US-0002.1", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0002.10", "kind": "acceptance_criterion", "status": "active"},
    ]})
    prefix_spec = json.dumps({"title": "T", "summary": "...", "user_stories": [
        {"id": s, "title": s, "narrative": "...", "acceptance_criteria": [{"id": a, "description": a} for a in acs]}
        for s, acs in (("US-0001", ("US-0001.1", "US-0001.12")), ("US-0002", ("US-0002.1", "US-0002.10")))
    ]})
    prefix_files = {
        LEDGER_PATH: prefix_ledger, workflow_persistence.SPECIFICATION_APPROVED_PATH: prefix_spec,
        AC_TEST_OUTPUT_PATH: "✗ [US-0002.10] heading and panel\n✓ [US-0001.12] shows the twelfth item\n",
    }

    async def _console_only(*_args, **_kwargs) -> AcTestRunReport:
        """Stand-in for the test run: the suite exited non-zero and left no structured artifact, only console
        output."""
        return AcTestRunReport(exit_ok=False, result_artifacts=[])

    stack_runner.run_and_report = _console_only
    prefix_log = CheckLog("ac-to-tests_verify", AC_COVERAGE_CHECKS, strict=True)
    prefixed = await check_ac_coverage(
        Provider(prefix_files, tree_lines=["it('[US-0002.10] heading and panel', () => {"]),
        "t", {}, chat_provider="claude", log=prefix_log,
    )
    prefix_rows = {r.id: r for r in prefix_log.results()}
    assert prefixed.report.get("tautological") == ["US-0001.12"], prefixed.report
    assert prefix_rows["ac_tests.coverage"].detail == "no test found covering: US-0001.1; US-0002.1", prefix_rows

    # (f) R4: tests past the 60th listed file still count, and the lint checks read only the
    # first 60 (C7). PR #20's real approved suite sits at positions 61-68, behind a shared e2e
    # helper naming no AC (with a waitForNavigation), a test naming none, and 58 files naming
    # nothing. At 69, an AC file with lint violations of its own: counted, never linted.
    late = "tests/e2e/zz-late.spec.ts"
    late_body = (
        "test('[US-0003.1] late', async ({ page }) => {\n  await page.getByRole('button').click();\n"
        "  await page.waitForNavigation();\n  await expect(page.getByTestId('x')).toBeVisible();\n});\n"
    )
    pr20_ids = list(_DEMO_PR20_COUNTS)
    assert count_tests_per_ac(pr20_ids, _DEMO_PR20_SUITE) == _DEMO_PR20_COUNTS
    pr20_files = {
        LEDGER_PATH: json.dumps({"entries": [{"id": "US-0003", "kind": "user_story", "status": "active"}] + [
            {"id": ac, "kind": "acceptance_criterion", "status": "active"} for ac in pr20_ids]}),
        workflow_persistence.SPECIFICATION_APPROVED_PATH: json.dumps({"title": "T", "summary": "...", "user_stories": [{
            "id": "US-0003", "title": "Sort", "narrative": "...",
            "acceptance_criteria": [{"id": ac, "description": ac} for ac in pr20_ids]}]}),
        AC_TEST_OUTPUT_PATH: "test run finished\n",
        "TestResults/ac-run.trx": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
            + "".join(f'<UnitTestResult testName="[{ac}] red" outcome="Failed" />' for ac in pr20_ids)
            + "</Results></TestRun>"
        ),
        "tests/e2e/helpers/auth.ts": "export async function signIn(page) {\n  await page.waitForNavigation();\n}\n",
        "tests/unit/orphan.test.ts": "test('formats a date', () => { expect(fmt(day)).toBe('Mon'); });\n",
        **_DEMO_PR20_SUITE,
        late: late_body,
    }
    listed = ["tests/e2e/helpers/auth.ts", "tests/unit/orphan.test.ts"]
    listed += [f"tests/unit/f{i:02d}.test.ts" for i in range(58)] + list(_DEMO_PR20_SUITE) + [late]
    stack_runner.run_and_report = fake_run_and_report
    uncapped = await check_ac_coverage(
        Provider(pr20_files, test_listing=listed), "t", {}, chat_provider="claude",
    )
    with_late = {**_DEMO_PR20_COUNTS, "US-0003.1": {"unit": 0, "integration": 0, "e2e": 2}}
    assert uncapped.report["depth"]["counts_per_ac"] == with_late, uncapped.report["depth"]
    assert list(uncapped.report["nav_wait_violations"]) == ["tests/e2e/helpers/auth.ts"], uncapped.report
    assert late not in uncapped.report["testid_violations"], uncapped.report  # getByRole past the 60th
    assert non_testid_locators({late: late_body}) and flaky_navigation_waits({late: late_body})  # would be
    assert uncapped.report["depth"]["unattributed_tests"].get("tests/unit/orphan.test.ts") == 1, uncapped.report


if __name__ == "__main__":
    _demo()
