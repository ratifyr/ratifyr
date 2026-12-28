"""The Eval layer: how many acceptance criteria are actually verified by tests that actually pass.

repo_scan answers "what is wrong with this code". This answers the question the pipeline is really
judged on -- "is the thing we were asked to build demonstrably built" -- and it does so for any
repository with a ledger and a test suite, without an LLM anywhere in the loop.

Two halves, deliberately kept apart:

- **`ac_verification` -- static.** Which criteria have tests naming them, and at which levels. Pure
  analysis of the worktree, so it is part of the scan's `content_hash`: an unchanged repo must
  produce an unchanged verification report.
- **`ac_execution` -- dynamic.** What happened when the suites actually ran, per criterion, over
  several attempts so flakiness is visible. This CANNOT be part of `content_hash` -- repo_scan's
  contract is that two runs over an unchanged worktree hash identically, and a flaky test breaks
  that by definition. It is excluded exactly as `generated_at` and per-tool durations are.

The headline number is `solidly_verified`: criteria that are linked to a test AND green AND not
flaky. "Linked" alone is the number that flatters; this one is the number that means something.

**Failure is reported, never faked.** Every way this can fail to measure -- no ledger, no tests, no
runnable command, a runner that crashes -- yields `status: "not_evaluated"` with a stable reason
code. A fabricated zero and a real zero must never look alike, which is the same rule the coverage
gate learned when stale artifacts summed to a fictional 88.9%.
"""

from __future__ import annotations

import json
import logging
import re
import shlex
from collections.abc import Awaitable, Callable, Iterable, Iterator
from contextlib import contextmanager
from typing import Any

from ratifyr_report import redaction
from . import app_config, config, repo_files, spec_ledger, test_results
from .config_names import test_config_deps, test_config_unset_deps
from .text_truncate import truncate_middle
from .test_results import attributed_ac_ids, attribution_health
from .gates.ac_coverage_gate import classify_test_level, count_tests_per_ac
from .tree_build_lock import NEVER_FINISHED_EXITS, with_tree_build_lock
from .sandbox.provider import SandboxProvider

logger = logging.getLogger(__name__)

_TEST_LISTING_COMMAND = (
    "git ls-files -co --exclude-standard | grep -iE '(test|spec)' "
    r"| grep -vE '(^|/)(node_modules|\.playwright-browsers|bin|obj|dist|build|\.next|\.venv|vendor|TestResults|coverage|\.ai-dev-workflow|agent-work)/' "
    "| head -200 || true"
)


# ------------------------------------------------------------------------------------------------
# Pure half -- self-checked at the bottom of this module.
# ------------------------------------------------------------------------------------------------


def verification_summary(ac_ids: list[str], test_files: dict[str, str]) -> dict[str, Any]:
    """Static: which criteria are named by tests, and at which levels.

    `levels` counts CRITERIA per level, not tests: "9 criteria have an e2e test" is the pyramid
    people want to read, whereas a test count is dominated by whichever suite happens to be
    chattiest. Per-criterion test counts stay available in `counts_per_ac`.
    """
    counts = count_tests_per_ac(ac_ids, test_files) if test_files else {}
    levels = {"unit": 0, "integration": 0, "e2e": 0}
    linked: list[str] = []
    unverified: list[str] = []
    e2e_only: list[str] = []
    for ac_id in ac_ids:
        per_level = counts.get(ac_id) or {}
        present = [level for level in ("unit", "integration", "e2e") if per_level.get(level, 0) > 0]
        for level in present:
            levels[level] += 1
        if present:
            linked.append(ac_id)
            if present == ["e2e"]:
                e2e_only.append(ac_id)
        else:
            unverified.append(ac_id)
    return {
        "total": len(ac_ids),
        "linked": len(linked),
        "unverified": unverified,
        "levels": levels,
        "e2e_only": e2e_only,
        "counts_per_ac": counts,
    }


# Outcomes excused from every sum (never a run, a failure, a flake or part of the pass rate): a test
# waiting on config (spec Goal 8) and one not applicable while its setting is set (live fix 9).
_EXCUSED_OUTCOMES = ("waiting", "not_applicable")
_KNOWN_OUTCOMES = ("pass", *_EXCUSED_OUTCOMES, "fail")


def attribute_outcomes(ac_ids: list[str], outcomes: dict[str, str]) -> dict[str, str]:
    """`{ac_id -> 'pass'|'waiting'|'not_applicable'|'fail'}` for one attempt, from `{test name -> the
    same}`.

    One failing test naming the criterion means `fail`, regardless of how many others passed -- the
    alternative rewards adding a second, easier test next to a failing one. Else `pass` if any test
    passed (an excused test never drags it down); `waiting` when ALL its tests are excused and one
    waits; `not_applicable` when all are not applicable.
    """
    known = set(ac_ids)
    per_ac: dict[str, str] = {}
    # An excused test never drags down a criterion whose other tests passed: fail > pass > waiting >
    # not_applicable.
    rank = {"not_applicable": 0, "waiting": 1, "pass": 2, "fail": 3}
    for test_name, result in outcomes.items():
        # Canonical `[US-0001.2]` first, tolerant name matching only as a fallback -- see
        # test_results.attributed_ac_ids for why the display name is the reliable channel and the
        # punctuation-stripped method name is not.
        ids, _mechanism = attributed_ac_ids(test_name)
        result = result if result in _KNOWN_OUTCOMES else "fail"
        for ac_id in ids:
            if ac_id not in known:
                continue
            per_ac[ac_id] = max(per_ac.get(ac_id, result), result, key=rank.__getitem__)
    return per_ac


def _per_ac_rows(
    ac_ids: list[str], per_attempt: list[dict[str, str]], attempts: list[dict[str, str]],
) -> tuple[dict[str, dict[str, Any]], int, int, int, list[str]]:
    """execution_summary's per-criterion rows and its pass/fail/not-run counts (extracted;
    behaviour unchanged)."""
    per_ac: dict[str, dict[str, Any]] = {}
    passing = failing = not_run = 0
    solidly_verified: list[str] = []
    for ac_id in ac_ids:
        per_ac[ac_id] = row = _ac_row(ac_id, per_attempt, attempts)
        if row["status"] == "not_run":
            not_run += 1
        elif row["status"] == "pass":
            passing += 1
            solidly_verified.append(ac_id)
        elif row["status"] == "fail":
            failing += 1
    return per_ac, passing, failing, not_run, solidly_verified


def _ac_row(ac_id: str, per_attempt: list[dict[str, str]], attempts: list[dict[str, str]]) -> dict[str, Any]:
    """One criterion's execution row: runs, passes, flake flag, status (not_run when no attempt saw it;
    waiting / not_applicable when every result was excused) and the test names attributing to it. Pure."""
    seen = [results[ac_id] for results in per_attempt if ac_id in results]
    if not seen:
        return {"runs": 0, "passed": 0, "flaky": False, "status": "not_run"}
    # Excused results (waiting, not applicable) are not runs: flake arithmetic is over the others only.
    ran = [result for result in seen if result not in _EXCUSED_OUTCOMES]
    passed = sum(1 for result in ran if result == "pass")
    flaky = 0 < passed < len(ran)
    # "waiting" / "not_applicable": every result was excused -- not delivered, not a failure.
    status = ("pass" if passed == len(ran) else "fail") if ran else ("waiting" if "waiting" in seen else "not_applicable")
    # The runner-reported test names attributing to this criterion -- MEASURED provenance,
    # recorded on the ledger as `test_ids` when the criterion passes (metrics_compute_node).
    test_names = sorted(
        {
            name
            for outcomes in attempts
            for name in outcomes
            if ac_id in attributed_ac_ids(name)[0]
        }
    )
    return {
        "runs": len(ran), "passed": passed, "flaky": flaky, "status": status,
        "waiting_runs": seen.count("waiting"), "test_names": test_names,
    }


def _excused_tests(
    attempts: list[dict[str, str]],
) -> tuple[dict[str, list[str]], dict[str, Any], dict[str, Any]]:
    """execution_summary's per-test outcome history and its waiting / not-applicable tests
    (extracted; behaviour unchanged)."""
    history: dict[str, list[str]] = {}
    for outcomes in attempts:
        for name, outcome in outcomes.items():
            history.setdefault(name, []).append(outcome)

    def excused(kind: str) -> list[str]:
        """Tests whose last outcome is `kind` and that never failed in any attempt (only passes or excused outcomes)."""
        return [name for name, seen_outcomes in sorted(history.items())
                if seen_outcomes[-1] == kind and all(o == "pass" or o in _EXCUSED_OUTCOMES for o in seen_outcomes)]

    waiting_tests = {name: test_config_deps(name) for name in excused("waiting")}
    not_applicable_tests = {name: test_config_unset_deps(name) for name in excused("not_applicable")}
    return history, waiting_tests, not_applicable_tests


def _failing_tests(history: dict[str, list[str]]) -> tuple[set[str], list[str]]:
    """execution_summary's tests that ever really failed, and those still failing (extracted;
    behaviour unchanged)."""
    failed_once = {name for name, seen_outcomes in history.items() if any(o != "pass" and o not in _EXCUSED_OUTCOMES for o in seen_outcomes)}
    failing_tests = sorted(name for name in failed_once if history[name][-1] != "pass")
    return failed_once, failing_tests


def _overall_pass_rate(last_attempt: dict[str, str], waiting_tests: Any, not_applicable_tests: Any) -> dict[str, Any]:
    """The last attempt's whole-suite pass rate: {passed, total, pct}, where total leaves out the tests
    waiting on config or not applicable, and pct is None when nothing counts. Pure."""
    overall_total = len(last_attempt) - sum(1 for name in last_attempt if name in waiting_tests or name in not_applicable_tests)
    overall_passed = sum(1 for outcome in last_attempt.values() if outcome == "pass")
    return {
        "passed": overall_passed,
        "total": overall_total,
        "pct": round(100.0 * overall_passed / overall_total, 1) if overall_total else None,
    }


def execution_summary(
    ac_ids: list[str], attempts: list[dict[str, str]], failure_details: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Dynamic: per-criterion run/pass counts, flake flags, and the solidly-verified headline.

    `attempts` is one `{test name -> pass|fail|waiting|not_applicable}` map per run of the suites
    (waiting and not_applicable are excused outcomes: no run, no failure, outside the pass rate).
    `failure_details` is
    `{test name -> its masked, trimmed failure output}` from _run_suites.
    """
    if not attempts:
        return {"status": "not_evaluated", "reason": "no_attempts_recorded"}

    per_attempt = [attribute_outcomes(ac_ids, outcomes) for outcomes in attempts]
    per_ac, passing, failing, not_run, solidly_verified = _per_ac_rows(ac_ids, per_attempt, attempts)

    flaky_ids = sorted(ac_id for ac_id, row in per_ac.items() if row["flaky"])
    # Whole-suite pass rate (traceability-matrix plan, App Health score) -- deliberately ALL tests
    # in the LAST attempt, not just ones `attribute_outcomes` could tie to an AC id: `per_ac` above
    # only sees AC-attributed tests, but a repo's suite (infra tests, pre-existing tests never
    # bracket-tagged) is bigger than that. "Last attempt" mirrors parse_playwright_json's own
    # "judged on its LAST result only" convention -- a retry that eventually passes should count as
    # passing, not average in its earlier failures.
    last_attempt = attempts[-1]
    # A test waiting on config (spec Goal 8) is split out: never a failing test, a fix item or part of
    # the pass rate -- listed by name, with the settings it waits on, for the report and the PR.
    # Browser results are folded into attempt 0 only, so waiting names come from every attempt.
    # A name waits only if it never failed in any attempt and its LAST observation is "waiting"; a
    # not-applicable one (live fix 9, listed apart with its [config-unset:] names) likewise.
    history, waiting_tests, not_applicable_tests = _excused_tests(attempts)
    # Named, not just counted: the exit criteria list the failing tests as fix items, and App Health's
    # pass rate excludes a quarantined flaky test only by name (report_scores.pass_rate_pct).
    # A real failure in any attempt is never excused by a later wait (only a final pass clears it).
    failed_once, failing_tests = _failing_tests(history)
    details = failure_details or {}
    with_output = [name for name in (*failing_tests, *sorted(failed_once - set(failing_tests))) if name in details]
    return {
        "status": "evaluated",
        "attempts": len(attempts),
        "passing": passing,
        "failing": failing,
        "not_run": not_run,
        "flaky": flaky_ids,
        # Linked AND green AND not flaky. A criterion that passes 2 of 3 runs is NOT solidly
        # verified -- it is a criterion whose test sometimes agrees with it.
        "solidly_verified": len(solidly_verified),
        "per_ac": per_ac,
        "overall_pass_rate": _overall_pass_rate(last_attempt, waiting_tests, not_applicable_tests),
        "failing_tests": failing_tests,
        # The failing tests the last attempt ran: the only ones overall_pass_rate's total counts, so the
        # only ones a quarantine may take out of it (report_scores.excused_failures).
        "last_attempt_failing": [name for name in failing_tests if name in last_attempt],
        # The report fix lap's evidence (exit_criteria item `detail`): each failing test's output, then a
        # flaky test's from its failing attempt, up to REPORT_FIX_FAILURE_DETAILS_MAX (it is checkpointed
        # and committed every lap). Never for a test that only waited or was not applicable.
        "failure_details": {name: details[name] for name in with_output[:config.REPORT_FIX_FAILURE_DETAILS_MAX]},
        "waiting_tests": waiting_tests,
        "not_applicable_tests": not_applicable_tests,
    }


def not_evaluated(reason: str) -> dict[str, Any]:
    """The only shape allowed to represent "could not measure". Never a zero."""
    return {"status": "not_evaluated", "reason": reason}


# `pytest` as a word of its own (`.venv/bin/pytest`, `-m pytest`), never inside `pytest-cov` or `pytest.ini`.
_PYTEST_WORD = re.compile(r"(?<![\w.-])pytest(?![\w.-])", re.IGNORECASE)


def _pytest_invocation(command: str) -> str:
    """The declared invocation up to its last `pytest` word (`.venv/bin/python -m pytest`, `uv run pytest`): it names
    the interpreter the repo installed pytest into; a bare `pytest` when no such word stands alone. Pure."""
    ends = [match.end() for match in _PYTEST_WORD.finditer(command)]
    return command[:ends[-1]] if ends else "pytest"


def result_command(root: str, command: str, config_set: Iterable[str] = ()) -> tuple[str, str, str] | None:
    """Turn a coverage-commands entry into one that also emits a parseable RESULT file.

    `config_set`: the settings that have a value for this run-mode suite (app_config.run_mode_configured:
    confirmed ordinary names, never a secret). A Playwright suite always gets it as `E2E_CONFIG_SET`,
    empty when none, so a test's `process.env.E2E_CONFIG_SET.split(',')` never crashes.

    Returns `(shell command, artifact path, format)`, or None when the runner is not one whose
    result format we can parse. The mapping is deliberately narrow -- guessing build commands per
    stack is what this pipeline spent 25 runs removing -- so an unrecognised runner degrades to
    `not_evaluated` rather than to an invented command.
    """
    lowered = command.lower()
    prefix = f"cd {shlex.quote(root)} && " if root and root not in (".", "./") else ""
    if "dotnet test" in lowered:
        artifact = f"{root.rstrip('/')}/TestResults/ac-eval.trx" if root not in ("", ".", "./") else "TestResults/ac-eval.trx"
        return (
            f'{prefix}dotnet test --logger "trx;LogFileName=ac-eval.trx" --results-directory TestResults',
            artifact,
            "trx",
        )
    if "playwright test" in lowered:
        artifact = f"{root.rstrip('/')}/ac-eval-playwright.json" if root not in ("", ".", "./") else "ac-eval-playwright.json"
        return (
            f"{prefix}E2E_CONFIG_SET={shlex.quote(','.join(sorted(config_set)))} npx playwright test --reporter=json > ac-eval-playwright.json 2>/dev/null || true",
            artifact,
            "playwright",
        )
    if "vitest" in lowered or "jest" in lowered or "npm test" in lowered or "npm run test" in lowered:
        artifact = f"{root.rstrip('/')}/ac-eval-vitest.json" if root not in ("", ".", "./") else "ac-eval-vitest.json"
        return (
            f"{prefix}npx vitest run --reporter=json --outputFile=ac-eval-vitest.json || true",
            artifact,
            "vitest",
        )
    if "pytest" in lowered:
        # --junitxml is pytest's own built-in flag (no plugin dependency, unlike pytest-json-report
        # which may not be preinstalled in the sandbox image) -- emits the same JUnit XML format
        # go test/gotestsum and JVM's surefire/gradle also use, so one parser covers all of them.
        # The declared invocation is kept (_pytest_invocation). A bare `pytest` is often not on PATH --
        # run 4c08874d's deps lived in the repo's .venv, so every attempt left no result file and
        # criterion 6a read "not measured".
        invocation = _pytest_invocation(command)
        artifact = f"{root.rstrip('/')}/ac-eval-junit.xml" if root not in ("", ".", "./") else "ac-eval-junit.xml"
        return (
            f"{prefix}{invocation} --junitxml=ac-eval-junit.xml || true",
            artifact,
            "junit",
        )
    return None


def parse_artifact(fmt: str, raw: str) -> dict[str, str]:
    """Per-test outcomes from a result artifact of `fmt` (trx, vitest, playwright, junit); {} for an unknown format."""
    if fmt == "trx":
        return test_results.parse_trx(raw)
    if fmt == "vitest":
        return test_results.parse_vitest_json(raw)
    if fmt == "playwright":
        return test_results.playwright_outcomes(raw)
    if fmt == "junit":
        return test_results.parse_junit_xml(raw)
    return {}


# ------------------------------------------------------------------------------------------------
# Sandbox-I/O half
# ------------------------------------------------------------------------------------------------


async def _collect_test_files(provider: SandboxProvider, thread_id: str) -> dict[str, str]:
    """The repository's test files and their contents, listed with platform find and read one by one
    (unreadable files skipped)."""
    listing = await provider.exec_in_sandbox(thread_id, _TEST_LISTING_COMMAND, runs_as="platform")
    paths = [line.strip() for line in (listing.stdout or "").splitlines() if line.strip()]
    files: dict[str, str] = {}
    for path in paths:
        contents = await repo_files.read_repo_file(provider, thread_id, path)
        if contents is not None:
            files[path] = contents
    return files


async def _ac_ids(provider: SandboxProvider, thread_id: str) -> list[str]:
    """The live criterion ids (US-0001.2 style, active or revised) from the spec ledger, sorted; retired and
    story-level ids never count."""
    entries = await spec_ledger.load_ledger(provider, thread_id)
    ids: list[str] = []
    for entry in entries:
        entry_id = str(entry.get("id") or "")
        # Criterion-level ids only (US-0001.2), not story-level ones (US-0001): a story is not a
        # testable assertion, and counting it would inflate the denominator.
        #
        # Live, retired excluded: a retired criterion's tests are REQUIRED to be gone (deletion
        # propagation, gates/ac_coverage_gate.check_retired_ac_residue) -- counting it here reads
        # a correctly-deleted feature as "unverified" and drags ac_verification/ac_execution down
        # for every ticket that ever deletes anything, which is the opposite of what those
        # subscores are meant to measure. Observed live: retiring one story (3 ACs) plus one
        # already-broken carryover AC pushed health_score from 81 to 74 on an otherwise
        # fully-approved run -- a deletion-only ticket must never look like a quality regression.
        if "." in entry_id and entry.get("status") in ("active", "revised"):
            ids.append(entry_id)
    return sorted(set(ids))


def _runnable_suites(entries: list[dict[str, Any]], config_set: Iterable[str], notes: list[str]) -> list[tuple[str, str, str]]:
    """(command, result artifact, format) for each declared suite whose runner is recognised; each
    unrecognised one is skipped with a note."""
    runnable: list[tuple[str, str, str]] = []
    for entry in entries:
        root = str(entry.get("root") or "")
        command = str(entry.get("command") or "")
        resolved = result_command(root, command, config_set)
        if resolved is None:
            notes.append(f"unrecognised runner, skipped: {command!r} in {root or '.'}")
            continue
        runnable.append(resolved)
    return runnable


async def _run_suites(
    provider: SandboxProvider, thread_id: str, entries: list[dict[str, Any]], attempts: int,
    failure_details: dict[str, str] | None = None, config_set: Iterable[str] = (),
) -> tuple[list[dict[str, str]], list[str]]:
    """Run every recognised suite `attempts` times. Returns (per-attempt outcome maps, notes).

    `failure_details`, when given, is filled with `{test name -> failure output}` from each failing
    test's most recent failing attempt: masked with the thread's registered secrets BEFORE it is cut
    to its head and tail (R12: no half of a secret survives the cut), as e2e_nodes._boot_log_tail."""
    notes: list[str] = []
    runnable = _runnable_suites(entries, config_set, notes)

    per_attempt: list[dict[str, str]] = []
    # Suites whose last attempt never finished: later attempts skip them, so a hung suite costs one
    # EVAL_TIMEOUT_SECONDS, never one per attempt.
    never_finished: set[str] = set()
    for attempt in range(attempts):
        outcomes: dict[str, str] = {}
        for command, artifact, fmt in runnable:
            if command in never_finished:
                continue
            # Bounded in the shell, under the sandbox's tree-build lock (tree_build_lock: one platform
            # build or test at a time), and the exec's own limit covers that bound plus the lock wait.
            # The previous run's result file goes first: a suite that no longer builds, or one the
            # timeout kills, must read as "no results", never as the last run's outcomes.
            limit = config.EVAL_TIMEOUT_SECONDS
            locked, exec_timeout = with_tree_build_lock(command, limit)
            result = await provider.exec_in_sandbox(
                thread_id, f"rm -f {shlex.quote(artifact)}; {locked}", timeout_seconds=exec_timeout,
                runs_as="agent",  # the repo's own suite
            )
            if result.returncode in NEVER_FINISHED_EXITS:
                # Recorded once. Whatever it wrote before it was stopped is still read below: the
                # artifact was deleted first, so it can only be this run's.
                never_finished.add(command)
                notes.append(
                    f"attempt {attempt + 1}: {command!r} never finished (exit {result.returncode}: its "
                    f"{limit}s limit, or the build-lock wait) -- not run again"
                )
            raw = await repo_files.read_repo_file(provider, thread_id, artifact)
            if raw is None:
                notes.append(f"attempt {attempt + 1}: no result artifact at {artifact}")
                continue
            parsed = parse_artifact(fmt, raw)
            if not parsed:
                notes.append(f"attempt {attempt + 1}: {artifact} produced no parseable results")
                continue
            outcomes = test_results.merge_outcomes(outcomes, parsed)
            if failure_details is not None:
                secrets = redaction.secrets_for(thread_id)
                head, tail = config.REPORT_FIX_FAILURE_HEAD_CHARS, config.REPORT_FIX_FAILURE_TAIL_CHARS
                for name, message in test_results.failure_messages(fmt, raw).items():
                    failure_details[name] = truncate_middle(redaction.mask_known(message, secrets), head, tail)
            if not result.ok:
                # A non-zero exit with parseable results is normal (tests failed). Recorded, not
                # treated as an infrastructure error -- the results are the evidence either way.
                logger.debug("eval: %s exited %s with parseable results", command, result.returncode)
        if outcomes:
            per_attempt.append(outcomes)
        else:
            notes.append(f"attempt {attempt + 1}: no suite produced results")
    return per_attempt, notes


async def unit_outcomes(provider: SandboxProvider, thread_id: str) -> dict[str, str] | None:
    """One run of every suite the coverage-commands contract declares: `{test name -> pass|fail}`.
    None when there is no usable contract or no suite produced results -- the caller then has no
    evidence either way. The adversarial-compliance minor-sweep guard compares a run before and
    after the sweep (adversarial_gate.guard_minor_sweep)."""
    raw = await repo_files.read_repo_file(provider, thread_id, config.COVERAGE_COMMANDS_PATH)
    try:
        entries = (json.loads(raw) or {}).get("entries") or [] if raw is not None else []
    except json.JSONDecodeError:
        entries = []
    if not entries:
        return None
    per_attempt, _notes = await _run_suites(
        provider, thread_id, entries, 1, config_set=await app_config.run_mode_configured(thread_id))
    return per_attempt[0] if per_attempt else None


async def _classify_suite_outcomes(
    provider: SandboxProvider, thread_id: str, per_attempt: list[dict[str, str]],
) -> list[dict[str, str]]:
    """evaluate's suite outcomes as pass/fail, then run mode's waiting-on-config split (extracted;
    behaviour unchanged)."""
    # A suite result is pass or fail, nothing else: an excused status ("waiting", "not_applicable") is
    # only ever minted by its validated split -- run mode's just below, e2e_run's for browser results
    # (live fix 9 amendment) -- never carried in by an outcome map.
    per_attempt = [{name: "pass" if o == "pass" else "fail" for name, o in outcomes.items()} for outcomes in per_attempt]
    # Spec Goal 8, run mode: a suite failure whose every [config:NAME] is blank in config.env and read
    # by the app's code waits on config. Classified before the browser fold: a browser test's outcome
    # is e2e_run's to classify against its own boot's blank set (it arrives already "waiting"). Only a
    # name that passed in no attempt may wait: a waiting result is no run, so [fail, fail, pass] would
    # otherwise read as one clean pass and hide a flaky test.
    passed_once = {name for outcomes in per_attempt for name, o in outcomes.items() if o == "pass"}
    waiting = await app_config.waiting_on_config(
        provider, thread_id, sorted({name for outcomes in per_attempt for name, o in outcomes.items() if o == "fail"} - passed_once),
    )
    per_attempt = [{name: "waiting" if name in waiting and o == "fail" else o for name, o in outcomes.items()} for outcomes in per_attempt]
    return per_attempt


async def evaluate(
    provider: SandboxProvider, thread_id: str, *, attempts: int | None = None, run_suites: bool = True,
    browser_outcomes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """`{"ac_verification": {...}, "ac_execution": {...}}`.

    `run_suites=False` gives the static half only, which is what a caller wanting a hashable report
    without paying for N suite runs should ask for.

    `browser_outcomes`: this run's Playwright results `{test name -> pass|fail}`, READ by e2e_run from
    the report path it wrote and captured into state (spec 6.1 trust rule) -- never a find over the
    agent-writable tree, where any stage could plant a passing e2e-report.json. Not executed here: a
    browser suite needs the app booted, which only the e2e cluster does. None = no browser evidence.

    `attempts`: None (default) resolves config.EVAL_ATTEMPTS fresh on every call, not a value frozen
    at function-definition time -- a live, per-session-pinned Org Setting has to be read this way,
    not baked into a default argument."""
    if attempts is None:
        attempts = config.EVAL_ATTEMPTS
    ac_ids = await _ac_ids(provider, thread_id)
    if not ac_ids:
        return {"ac_verification": not_evaluated("no_ledger_entries"), "ac_execution": not_evaluated("no_ledger_entries")}

    test_files = await _collect_test_files(provider, thread_id)
    verification = verification_summary(ac_ids, test_files)
    if not test_files:
        return {"ac_verification": verification, "ac_execution": not_evaluated("no_test_files")}
    if not run_suites:
        return {"ac_verification": verification, "ac_execution": not_evaluated("execution_not_requested")}

    raw_commands = await repo_files.read_repo_file(provider, thread_id, config.COVERAGE_COMMANDS_PATH)
    if raw_commands is None:
        return {"ac_verification": verification, "ac_execution": not_evaluated("no_coverage_commands_contract")}
    try:
        entries = (json.loads(raw_commands) or {}).get("entries") or []
    except json.JSONDecodeError:
        return {"ac_verification": verification, "ac_execution": not_evaluated("coverage_commands_unparseable")}
    if not entries:
        return {"ac_verification": verification, "ac_execution": not_evaluated("no_test_commands_declared")}

    failure_details: dict[str, str] = {}
    per_attempt, notes = await _run_suites(
        provider, thread_id, entries, attempts, failure_details, await app_config.run_mode_configured(thread_id))
    per_attempt = await _classify_suite_outcomes(provider, thread_id, per_attempt)
    return {"ac_verification": verification,
            "ac_execution": _execution(ac_ids, per_attempt, notes, failure_details, browser_outcomes)}


def _execution(
    ac_ids: list[str], per_attempt: list[dict[str, str]], notes: list[str], failure_details: dict[str, str],
    browser_outcomes: dict[str, str] | None,
) -> dict[str, Any]:
    """evaluate's ac_execution half from the suite runs: browser evidence folded into the first attempt,
    then the execution summary with its notes and attribution health, or not_evaluated when no suite
    produced results."""
    # Browser evidence is folded into the FIRST attempt only, because it IS one observation -- the
    # report was written by a single e2e run. Spreading it across all attempts would claim three
    # runs' worth of confidence (and a flake rate) from one, which is the sort of arithmetic that
    # makes a metric worse than no metric.
    if browser_outcomes:
        notes.append("browser results captured by e2e_run (1 observation, not re-run)")
        if per_attempt:
            per_attempt[0] = test_results.merge_outcomes(per_attempt[0], browser_outcomes)
        else:
            per_attempt = [dict(browser_outcomes)]

    if not per_attempt:
        execution = not_evaluated("no_suite_produced_results")
        execution["notes"] = notes[:20]
    else:
        execution = execution_summary(ac_ids, per_attempt, failure_details)
        if notes:
            execution["notes"] = notes[:20]
        # How the suite's tests were attributed to criteria. Reported because the canonical
        # `[US-0001.2]` display-name form is the reliable channel and the tolerant name matcher is a
        # fallback -- if `fallback` dominates, the convention is not being followed and attribution
        # is one naming change away from silently reporting zeros again.
        execution["attribution"] = attribution_health(sorted({n for a in per_attempt for n in a}))
    return execution


def _demo() -> None:
    """`cd agent && uv run python -m src.ac_eval`."""
    ac_ids = ["US-0001.1", "US-0001.2", "US-0002.1", "US-0003.2"]
    test_files = {
        "apps/api.Tests/CounterTests.cs": (
            "using Microsoft.AspNetCore.Mvc.Testing;\n"
            "public class T { [Fact] public void Increment_US-0001.1_Works() {} \n"
            "[Fact] public void Reset_US_0002_1_Works() {} }"
        ),
        "apps/web/e2e/counter.spec.ts": "test('US-0001.2 persists', async () => {});",
    }
    verification = verification_summary(ac_ids, test_files)
    assert verification["total"] == 4, verification
    # US-0003.2 is named by no test at all.
    assert verification["unverified"] == ["US-0003.2"], verification
    assert verification["linked"] == 3, verification
    # US-0001.2 lives only in the e2e spec -- proven at the browser layer and nowhere else, which is
    # a fact worth surfacing rather than averaging away.
    assert verification["e2e_only"] == ["US-0001.2"], verification
    assert verification["levels"]["e2e"] == 1, verification["levels"]

    # A criterion is pass for an attempt only if EVERY test naming it passed.
    outcomes = {"Increment_US-0001.1_Works": "pass", "Other_US-0001.1_Case": "fail"}
    assert attribute_outcomes(ac_ids, outcomes)["US-0001.1"] == "fail"

    # Flake detection across attempts, and the headline excluding the flaky one.
    attempts = [
        {"Increment_US-0001.1_Works": "pass", "US-0002.1 thing": "pass"},
        {"Increment_US-0001.1_Works": "fail", "US-0002.1 thing": "pass"},
        {"Increment_US-0001.1_Works": "pass", "US-0002.1 thing": "pass"},
    ]
    summary = execution_summary(ac_ids, attempts)
    assert summary["per_ac"]["US-0001.1"] == {
        "runs": 3, "passed": 2, "flaky": True, "status": "fail",
        "waiting_runs": 0, "test_names": ["Increment_US-0001.1_Works"],
    }, summary["per_ac"]
    assert summary["per_ac"]["US-0002.1"]["status"] == "pass"
    # Measured provenance: the runner-reported names attributing to the criterion.
    assert summary["per_ac"]["US-0002.1"]["test_names"] == ["US-0002.1 thing"]
    assert summary["flaky"] == ["US-0001.1"], summary
    # Only US-0002.1 is linked AND green AND stable.
    assert summary["solidly_verified"] == 1, summary
    # Criteria no test touched are not_run, never counted as passing.
    assert summary["per_ac"]["US-0003.2"]["status"] == "not_run"
    assert summary["not_run"] == 2, summary  # US-0001.2 and US-0003.2

    # App Health's whole-suite pass rate: judged on the LAST attempt only (both tests pass there,
    # even though the first attempt's flaky test failed) -- a retry that eventually passes counts.
    assert summary["overall_pass_rate"] == {"passed": 2, "total": 2, "pct": 100.0}
    mixed_last_attempt = execution_summary(ac_ids, [*attempts, {"Increment_US-0001.1_Works": "fail", "US-0002.1 thing": "pass"}])
    assert mixed_last_attempt["overall_pass_rate"] == {"passed": 1, "total": 2, "pct": 50.0}
    assert summary["failing_tests"] == [], summary["failing_tests"]
    assert summary["last_attempt_failing"] == [], summary["last_attempt_failing"]
    # A name that failed an earlier attempt and is absent from the last is failing, but not in the last total.
    vanished = execution_summary(ac_ids, [{"US-0002.1 thing": "pass", "gone_test": "fail"}, {"US-0002.1 thing": "pass"}])
    assert vanished["failing_tests"] == ["gone_test"] and vanished["last_attempt_failing"] == [], vanished
    assert vanished["overall_pass_rate"]["total"] == 1, vanished
    assert mixed_last_attempt["last_attempt_failing"] == ["Increment_US-0001.1_Works"], mixed_last_attempt
    assert mixed_last_attempt["failing_tests"] == ["Increment_US-0001.1_Works"], mixed_last_attempt["failing_tests"]
    # failure_details: the failure output of every failing test and every flaky test's failing attempt
    # (the flaky one here ends on a pass); a test that never failed carries none.
    details = {"Increment_US-0001.1_Works": "Expected 1, got 0", "US-0002.1 thing": "stale", "gone": "x"}
    assert execution_summary(ac_ids, attempts, details)["failure_details"] == {"Increment_US-0001.1_Works": "Expected 1, got 0"}
    assert summary["failure_details"] == {}, "no failure output recorded, none reported"
    # Capped by REPORT_FIX_FAILURE_DETAILS_MAX: the failing tests first (sorted), then the flaky ones --
    # even a flaky name that sorts first waits behind every failing one.
    capped_runs = [{"T.a": "fail", "T.b": "fail", "T.c": "fail", "T.d": "fail"}, {"T.a": "pass", "T.b": "fail", "T.c": "fail", "T.d": "fail"}]
    capped_details = {name: f"{name} broke" for name in ("T.a", "T.b", "T.c", "T.d")}
    from unittest import mock

    with mock.patch.object(config, "REPORT_FIX_FAILURE_DETAILS_MAX", 3):
        assert list(execution_summary(ac_ids, capped_runs, capped_details)["failure_details"]) == ["T.b", "T.c", "T.d"]
    with mock.patch.object(config, "REPORT_FIX_FAILURE_DETAILS_MAX", 10):
        assert list(execution_summary(ac_ids, capped_runs, capped_details)["failure_details"]) == ["T.b", "T.c", "T.d", "T.a"]

    # Waiting on config (spec Goal 8): a "waiting" outcome (evaluate marks a suite failure so through
    # app_config.waiting_on_config; e2e_run marks its own browser ones) is split out of failing_tests
    # into waiting_tests, leaves the pass-rate denominator, and makes its criterion "waiting", never
    # "fail" -- unless a real failure names the same criterion.
    waiting_name = "[US-0001.1][config:EMAIL_API_KEY] sends the receipt"
    w = execution_summary(ac_ids, [{waiting_name: "waiting", "US-0002.1 thing": "pass", "US-0003.2 real": "fail"}])
    assert w["failing_tests"] == ["US-0003.2 real"], w["failing_tests"]
    assert w["waiting_tests"] == {waiting_name: ["EMAIL_API_KEY"]}, w["waiting_tests"]
    assert w["overall_pass_rate"] == {"passed": 1, "total": 2, "pct": 50.0}, w["overall_pass_rate"]
    assert w["per_ac"]["US-0001.1"]["status"] == "waiting" and w["per_ac"]["US-0003.2"]["status"] == "fail", w["per_ac"]
    assert w["solidly_verified"] == 1 and w["failing"] == 1, w
    beside = execution_summary(ac_ids, [{waiting_name: "waiting", "US-0001.1 other": "fail"}])
    assert beside["per_ac"]["US-0001.1"]["status"] == "fail", beside["per_ac"]
    assert execution_summary(ac_ids, [{"US-0002.1 thing": "pass"}])["waiting_tests"] == {}

    # Live fix 8: a waiting browser result (folded into attempt 0 only) never makes a criterion flaky
    # or failed; waiting results are not runs; browser waiting names reach waiting_tests.
    bw = "[US-0001.1][config:EMAIL_API_KEY] browser share"
    unit = "US-0001.1 unit"
    a = execution_summary(ac_ids, [{unit: "pass", bw: "waiting"}, {unit: "pass"}, {unit: "pass"}])
    row = a["per_ac"]["US-0001.1"]
    assert (row["status"], row["flaky"], row["runs"], row["passed"], row["waiting_runs"]) == ("pass", False, 3, 3, 0), row
    assert a["waiting_tests"] == {bw: ["EMAIL_API_KEY"]} and a["flaky"] == [], a
    assert a["overall_pass_rate"] == {"passed": 1, "total": 1, "pct": 100.0}, a["overall_pass_rate"]
    only = execution_summary(ac_ids, [{bw: "waiting"}, {}, {}])["per_ac"]["US-0001.1"]
    assert (only["status"], only["runs"], only["waiting_runs"]) == ("waiting", 0, 1), only
    assert execution_summary(ac_ids, [{unit: "pass", bw: "fail"}])["per_ac"]["US-0001.1"]["status"] == "fail"
    d = execution_summary(ac_ids, [{unit: "pass", bw: "waiting"}, {unit: "fail"}, {unit: "pass"}])["per_ac"]["US-0001.1"]
    assert (d["status"], d["flaky"], d["runs"], d["passed"]) == ("fail", True, 3, 2), d
    assert attribute_outcomes(ac_ids, {unit: "pass", bw: "waiting"}) == {"US-0001.1": "pass"}
    wf = execution_summary(ac_ids, [{bw: "waiting"}, {bw: "fail"}])
    assert wf["waiting_tests"] == {} and bw in wf["failing_tests"], wf
    fw = execution_summary(ac_ids, [{bw: "fail"}, {bw: "waiting"}])
    assert fw["waiting_tests"] == {} and bw in fw["failing_tests"], fw
    assert execution_summary(ac_ids, [{bw: "waiting"}, {bw: "pass"}])["waiting_tests"] == {}
    assert execution_summary(ac_ids, [{bw: "waiting"}, {unit: "pass"}])["waiting_tests"] == {bw: ["EMAIL_API_KEY"]}

    # Live fix 9: "not_applicable" (e2e_run marks a skipped [config-unset:NAME] browser test whose NAME
    # is set) counts like "waiting" in every sum -- never a run, a failure, a flake or part of the pass
    # rate -- and is listed apart. A criterion with only such results is "not_applicable", never "pass".
    na = "[US-0001.1][config-unset:EMAIL_API_KEY] shows the not-configured notice"
    n = execution_summary(ac_ids, [{unit: "pass", na: "not_applicable"}, {unit: "pass"}, {unit: "pass"}])
    row = n["per_ac"]["US-0001.1"]
    assert (row["status"], row["flaky"], row["runs"], row["passed"]) == ("pass", False, 3, 3), row
    assert (n["not_applicable_tests"], n["waiting_tests"], n["failing_tests"], n["flaky"]) == ({na: ["EMAIL_API_KEY"]}, {}, [], []), n
    assert n["overall_pass_rate"] == {"passed": 1, "total": 1, "pct": 100.0}, n["overall_pass_rate"]
    alone = execution_summary(ac_ids, [{na: "not_applicable"}, {}, {}])
    only = alone["per_ac"]["US-0001.1"]
    assert (only["status"], only["runs"], only["waiting_runs"], alone["passing"], alone["failing"], alone["solidly_verified"]) == (
        "not_applicable", 0, 0, 0, 0, 0), alone
    assert attribute_outcomes(ac_ids, {na: "not_applicable"}) == {"US-0001.1": "not_applicable"}
    assert attribute_outcomes(ac_ids, {na: "not_applicable", bw: "waiting"}) == {"US-0001.1": "waiting"}
    assert attribute_outcomes(ac_ids, {na: "not_applicable", unit: "fail"}) == {"US-0001.1": "fail"}
    failed_later = execution_summary(ac_ids, [{na: "not_applicable"}, {na: "fail"}])
    assert failed_later["not_applicable_tests"] == {} and na in failed_later["failing_tests"], failed_later
    assert execution_summary(ac_ids, [{"US-0002.1 thing": "pass"}])["not_applicable_tests"] == {}

    # "Could not measure" is never a zero.
    assert execution_summary(ac_ids, []) == {"status": "not_evaluated", "reason": "no_attempts_recorded"}
    assert not_evaluated("no_test_files")["status"] == "not_evaluated"

    # Command derivation: recognised runners only, and each emits a parseable artifact.
    dotnet = result_command("apps/api.Tests", 'dotnet test --collect:"XPlat Code Coverage"')
    assert dotnet is not None and dotnet[2] == "trx"
    assert dotnet[1] == "apps/api.Tests/TestResults/ac-eval.trx", dotnet
    assert dotnet[0].startswith("cd apps/api.Tests && "), dotnet[0]
    # A root needing quoting gets it -- the command is assembled into a shell string, so a path with
    # a space must not split into two arguments.
    spaced = result_command("apps/my tests", "dotnet test")
    assert spaced[0].startswith("cd 'apps/my tests' && "), spaced[0]
    assert result_command("apps/web", "npx playwright test")[2] == "playwright"
    assert result_command("apps/web", "npm run test:unit")[2] == "vitest"
    # Run-mode Playwright always exports E2E_CONFIG_SET (names only; empty when none), like e2e_nodes.
    pw_set = result_command("apps/web", "npx playwright test", ["PAGE_SIZE", "API_BASE_URL"])
    assert pw_set[0] == (
        "cd apps/web && E2E_CONFIG_SET=API_BASE_URL,PAGE_SIZE npx playwright test --reporter=json > ac-eval-playwright.json 2>/dev/null || true"
    ), pw_set[0]
    assert "E2E_CONFIG_SET='' npx playwright test" in result_command("apps/web", "npx playwright test")[0]
    assert "E2E_CONFIG_SET" not in result_command("apps/web", "npx vitest run")[0]
    pytest_cmd = result_command("services/api", "pytest")
    assert pytest_cmd is not None and pytest_cmd[2] == "junit"
    assert pytest_cmd[1] == "services/api/ac-eval-junit.xml", pytest_cmd
    assert pytest_cmd[0].startswith("cd services/api && pytest --junitxml="), pytest_cmd[0]
    # The declared interpreter survives; its own arguments (coverage) do not (run 4c08874d).
    venv_cmd = result_command("", ".venv/bin/python -m pytest --cov=app --cov-report=xml:coverage.xml")
    assert venv_cmd[0] == ".venv/bin/python -m pytest --junitxml=ac-eval-junit.xml || true", venv_cmd[0]
    uv_cmd = result_command("api", "pip install pytest-cov && uv run pytest -q -c pytest.ini")
    assert uv_cmd[0] == "cd api && pip install pytest-cov && uv run pytest --junitxml=ac-eval-junit.xml || true", uv_cmd[0]
    assert result_command("", "pytest-watch")[0] == "pytest --junitxml=ac-eval-junit.xml || true"
    # An unrecognised runner yields None -- NOT an invented command.
    assert result_command("svc", "bazel test //...") is None
    assert result_command("svc", "make check") is None

    # Parsers are reached through the shared module, so a format we claim to support really parses.
    trx = (
        '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
        '<UnitTestResult testName="Increment_US-0001.1_Works" outcome="Passed" />'
        "</Results></TestRun>"
    )
    assert parse_artifact("trx", trx) == {"Increment_US-0001.1_Works": "pass"}
    assert parse_artifact("unknown-format", trx) == {}
    junit = '<testsuite><testcase name="test_US-0002_1_ok" /></testsuite>'
    assert parse_artifact("junit", junit) == {"test_US-0002_1_ok": "pass"}

    # classify_test_level is imported rather than reimplemented -- assert the contract we rely on.
    assert classify_test_level("apps/web/e2e/x.spec.ts", "") == "e2e"

    # Attribution must handle the punctuation-stripped .NET form. These are REAL test names from a
    # live run whose 10 passing tests attributed to ZERO criteria before ac_ids_in_name was used
    # here -- and then reported "10 criteria never exercised", which read exactly like a true result.
    real_names = {
        "Api.Tests.CounterApiIntegrationTests.TestUS00012ResolveStateDirectoryUsesExplicitSetting": "pass",
        "Api.Tests.CounterApiIntegrationTests.TestUS00034DecrementAtZeroIsRejectedByLowerBound": "pass",
        "Api.Tests.ProgramCoverageTests.ProgramProtectedConstructorIsReachableForCoverage": "pass",
    }
    real_ids = ["US-0001.2", "US-0003.4", "US-0009.9"]
    attributed = attribute_outcomes(real_ids, real_names)
    assert attributed == {"US-0001.2": "pass", "US-0003.4": "pass"}, attributed
    # A test naming no criterion is not attributed to one, and an unexercised criterion stays not_run.
    assert execution_summary(real_ids, [real_names])["per_ac"]["US-0009.9"]["status"] == "not_run"

    import asyncio

    asyncio.run(_demo_ac_ids_excludes_retired())
    asyncio.run(_demo_browser_outcomes_trust())
    asyncio.run(_demo_waiting_split())
    asyncio.run(_demo_stale_artifact())
    asyncio.run(_demo_failure_detail_masked())

    print("ac_eval self-check: all assertions passed")


class _DemoExecResult:
    """Self-check ExecResult stand-in: a result that succeeded or failed, with this stdout."""

    def __init__(self, ok: bool, stdout: str = "") -> None:
        """A result that succeeded or failed, with this stdout."""
        self.ok, self.returncode, self.stdout, self.stderr = ok, 0 if ok else 1, stdout, ""


@contextmanager
def _demo_evaluate_inputs(
    ac_ids: Callable[..., Awaitable[list[str]]], run_suites: Callable[..., Awaitable[Any]],
    read: Callable[..., Awaitable[str | None]],
) -> Iterator[None]:
    """Self-check helper: evaluate's inputs stubbed until the block exits -- `_ac_ids`, `_run_suites` and
    repo_files.read_repo_file by the given stand-ins, `_collect_test_files` by one test naming US-0001.1."""
    import sys
    from unittest import mock

    async def _files(*_a: Any) -> dict[str, str]:
        """Stand-in for _collect_test_files: one test naming US-0001.1."""
        return {"apps/api/T.cs": "US-0001.1"}

    me = sys.modules[__name__]
    with (
        mock.patch.object(me, "_ac_ids", ac_ids), mock.patch.object(me, "_collect_test_files", _files),
        mock.patch.object(me, "_run_suites", run_suites), mock.patch.object(repo_files, "read_repo_file", read),
    ):
        yield


async def _demo_failure_detail_masked() -> None:
    """Review focus 2: a failure message never carries a registered secret, raw or JSON-escaped. It is
    masked with the thread's registered secrets BEFORE the head/tail cut (so no half of a secret
    survives the cut), and the message kept is the most recent failing attempt's."""
    from unittest import mock

    from ratifyr_report import redaction

    secret = 'tok_Zq9"Zq9Zq9Zq9Zq9Zq9Zq9Zq9'  # a quote, so its JSON-escaped form differs from the raw one
    name = "[US-0001.1] saves the note"

    def trx(message: str) -> str:
        """A one-test TRX report whose test failed with `message`."""
        return (
            '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>'
            f'<UnitTestResult testName="{name}" outcome="Failed"><Output><ErrorInfo><Message>{message}</Message>'
            "<StackTrace>   at T.Saves()\n   at X.Y()</StackTrace></ErrorInfo></Output></UnitTestResult></Results></TestRun>"
        )

    escaped = json.dumps(secret)[1:-1]
    reports = iter([trx("first attempt"), trx(f"HEAD auth={secret} body={escaped} " + "m" * 500 + f" {secret} TAIL")])
    current: dict[str, str] = {}

    class _Provider:
        """Fake sandbox: each suite run fails and leaves the next canned report, which `cat` then reads."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> _DemoExecResult:
            """Answers `cat` with the current report; any other command loads the next report and fails."""
            if command.startswith("cat "):
                return _DemoExecResult(True, current["raw"])
            current["raw"] = next(reports)
            return _DemoExecResult(False)  # the suite ran and a test failed

    redaction.register_secrets("t-mask", secret)
    details: dict[str, str] = {}
    try:
        with mock.patch.object(config, "REPORT_FIX_FAILURE_HEAD_CHARS", 30), mock.patch.object(config, "REPORT_FIX_FAILURE_TAIL_CHARS", 30):
            per_attempt, _notes = await _run_suites(_Provider(), "t-mask", [{"root": ".", "command": "dotnet test"}], 2, details)
    finally:
        redaction.forget_secrets("t-mask")
    assert per_attempt == [{name: "fail"}, {name: "fail"}], per_attempt
    got = details[name]
    assert "Zq9" not in got, f"a registered secret (or part of one) survived: {got!r}"
    # Masked first, then cut: the head and the tail each end on the mask, never on half a secret.
    assert got.startswith(f"HEAD auth={redaction.MASK} body=") and got.endswith(f"{redaction.MASK} TAIL\nat T.Saves()"), got
    assert "chars omitted" in got and "first attempt" not in got, got


async def _demo_ac_ids_excludes_retired() -> None:
    """_ac_ids must never count a retired criterion: its tests are REQUIRED to be gone (deletion
    propagation), so counting it as 'unverified' would read a correctly-deleted feature as a
    quality regression -- reproduces the exact live incident (retiring one story dropped
    health_score 81 -> 74 on an otherwise fully-approved run)."""

    class _FakeResult:
        """Minimal ExecResult stand-in."""
        def __init__(self, ok: bool, stdout: str = "") -> None:
            """A result that succeeded or failed, with this stdout."""
            self.ok = ok
            self.stdout = stdout

    class _FakeProvider:
        """Fake sandbox serving files by path."""
        def __init__(self, files: dict[str, str]) -> None:
            """A sandbox holding these files."""
            self._files = files

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object):  # noqa: ANN201
            """The content of the first file the command names, or a failure."""
            for path, content in self._files.items():
                if path in command:
                    return _FakeResult(True, content)
            return _FakeResult(False)

    ledger = json.dumps({"entries": [
        {"id": "US-0001", "kind": "user_story", "status": "active"},
        {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0002", "kind": "user_story", "status": "retired"},
        {"id": "US-0002.1", "kind": "acceptance_criterion", "status": "retired"},
        {"id": "US-0002.2", "kind": "acceptance_criterion", "status": "retired"},
    ]})
    ids = await _ac_ids(_FakeProvider({spec_ledger.LEDGER_PATH: ledger}), "t")
    assert ids == ["US-0001.1"], ids


async def _demo_stale_artifact() -> None:
    """A suite that no longer builds writes no result file: the previous run's file must not stand in
    for it (a minor sweep that broke the build would otherwise read as "nothing regressed")."""
    artifact = "ac-eval-vitest.json"
    files = {artifact: json.dumps({"testResults": [{"assertionResults": [{"fullName": "old", "status": "passed"}]}]})}

    suite, *_ = result_command(".", "npx vitest run")  # type: ignore[misc]
    # The suite runs under the sandbox's tree-build lock, its exec bounded by its limit plus the wait.
    locked, exec_timeout = with_tree_build_lock(suite, config.EVAL_TIMEOUT_SECONDS)

    class _Provider:
        """Fake sandbox where the suite deletes its old result file and then fails to build, writing no new one."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> _DemoExecResult:
            """Checks the users (report read as agent:verify, suite as agent) and the locked command; drops the stale
            artifact on the suite run and fails."""
            if command.startswith("cat "):
                assert _kw.get("runs_as") == "agent:verify", _kw  # reading the suite's report (R5)
                return _DemoExecResult(artifact in files, files.get(artifact, ""))
            if command.startswith(f"rm -f {artifact}; "):
                assert _kw.get("runs_as") == "agent", _kw  # the repo's own suite runs as the agent
                assert (command, _kw.get("timeout_seconds")) == (f"rm -f {artifact}; {locked}", exec_timeout), (command, _kw)
                files.pop(artifact, None)
            return _DemoExecResult(False)  # the suite itself fails to build: no new result file

    per_attempt, notes = await _run_suites(_Provider(), "t", [{"root": ".", "command": "npx vitest run"}], 1)
    assert per_attempt == [] and any("no result artifact" in n for n in notes), (per_attempt, notes)

    # The configured set reaches a run-mode Playwright suite (and only it) through _run_suites.
    seen_cmds: list[str] = []

    class _Spy:
        """Fake sandbox that records every command and fails it."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> _DemoExecResult:
            """Records the command and fails."""
            seen_cmds.append(command)
            return _DemoExecResult(False)

    await _run_suites(_Spy(), "t", [{"root": ".", "command": "npx playwright test"}], 1, config_set=["PAGE_SIZE"])
    assert any("E2E_CONFIG_SET=PAGE_SIZE npx playwright test" in c for c in seen_cmds), seen_cmds

    # A suite whose attempt never finished (its limit fired: 124; or the lock wait ran out: 75) is
    # recorded once and not run again; the other suite still runs every attempt.
    for stuck_exit in sorted(NEVER_FINISHED_EXITS):
        api, *_ = result_command("apps/api", "dotnet test")  # type: ignore[misc]
        runs: list[str] = []

        class _Stuck:
            """Fake sandbox where the API suite never finishes (exit `stuck_exit`) and the web suite passes."""
            async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> _DemoExecResult:
                """Records which suite ran; the dotnet suite exits with the never-finished code, others with 0."""
                if command.startswith("cat "):
                    return _DemoExecResult(False)
                runs.append("api" if "dotnet test" in command else "web")
                result = _DemoExecResult(True)
                result.returncode = stuck_exit if "dotnet test" in command else 0
                return result

        _, notes = await _run_suites(
            _Stuck(), "t", [{"root": "apps/api", "command": "dotnet test"}, {"root": ".", "command": "npx vitest run"}], 3,
        )
        assert runs == ["api", "web", "web", "web"], (stuck_exit, runs)
        stuck_notes = [n for n in notes if "never finished" in n]
        assert len(stuck_notes) == 1 and stuck_notes[0].startswith(f"attempt 1: {api!r} never finished (exit {stuck_exit}"), notes


async def _demo_browser_outcomes_trust() -> None:
    """Spec 6.1 trust rule: browser outcomes come only from what e2e_run captured into state (the
    `browser_outcomes` argument), never from an e2e-report.json found in the agent-writable tree --
    a planted passing spec must change no per_ac status."""
    from unittest import mock

    planted_path = "apps/web/e2e-report.json"
    planted = json.dumps({"suites": [{"specs": [{"title": "[US-0003.7] x", "tests": [{"results": [{"status": "passed"}]}]}]}]})

    class _Result:
        """A successful ExecResult stand-in with this stdout."""
        def __init__(self, stdout: str = "") -> None:
            """A successful result with this stdout."""
            self.ok, self.returncode, self.stdout, self.stderr = True, 0, stdout, ""

    class _Provider:
        """Fake sandbox whose find for e2e-report.json lists only the agent-planted report."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> _Result:
            """Lists the planted report for an e2e-report.json search, nothing otherwise."""
            return _Result(f"./{planted_path}\n" if "e2e-report.json" in command else "")

    async def _ids(*_a: Any) -> list[str]:
        """Stand-in for _ac_ids: two live criteria."""
        return ["US-0001.1", "US-0003.7"]

    passed_sets: list[Any] = []

    async def _suites(*_a: Any) -> tuple[list[dict[str, str]], list[str]]:
        """Stand-in for _run_suites: records the configured set it received and passes one test."""
        passed_sets.append(_a[5])  # the run-mode configured set reaches the suites
        return [{"[US-0001.1] adds": "pass"}], []

    async def _read(_p: Any, _t: str, path: str) -> str | None:
        """Stand-in for repo_files.read_repo_file: the planted report, or a one-suite coverage contract."""
        return planted if path == planted_path else json.dumps({"entries": [{"root": ".", "command": "dotnet test"}]})

    with (
        _demo_evaluate_inputs(_ids, _suites, _read),
        mock.patch.object(app_config, "run_mode_configured", mock.AsyncMock(return_value=["PAGE_SIZE"])),
    ):
        alone = (await evaluate(_Provider(), "t", attempts=1))["ac_execution"]
        assert alone["per_ac"]["US-0003.7"]["status"] == "not_run", "a planted e2e-report.json changed a criterion"
        assert alone["per_ac"]["US-0001.1"]["status"] == "pass"
        captured = (await evaluate(_Provider(), "t", attempts=1, browser_outcomes={"[US-0003.7] x": "fail"}))["ac_execution"]
        assert captured["per_ac"]["US-0003.7"]["status"] == "fail", "e2e's captured outcomes are folded into attempt 1"
        assert passed_sets == [["PAGE_SIZE"]] * 2, passed_sets


async def _demo_waiting_split() -> None:
    """evaluate splits the suites' waiting tests out of failing_tests (run mode, through
    app_config.waiting_on_config): every dep blank in config.env and read by the app's code. A test
    with one dep set stays failing. Browser outcomes are e2e's to classify (their boot's blank set),
    never reclassified here."""
    from unittest import mock

    from . import session_store

    waits = "[US-0001.1][config:EMAIL_API_KEY] sends the receipt"
    one_set = "[US-0001.2][config:EMAIL_API_KEY][config:MAIL_FROM] copies the sender"
    browser_fail = "[US-0002.1][config:EMAIL_API_KEY] shows the sent banner"
    # Live fix 6: a unit test that skipped itself (trx NotExecuted) waits exactly like a failed one.
    skipped = "[US-0001.3][config:EMAIL_API_KEY] skips itself when blank"
    skipped_run = test_results.parse_trx(f'<TestRun><Results><UnitTestResult testName="{skipped}" outcome="NotExecuted" /></Results></TestRun>')

    async def _ids(*_a: Any) -> list[str]:
        """Stand-in for _ac_ids: four live criteria across two stories."""
        return ["US-0001.1", "US-0001.2", "US-0002.1", "US-0002.2"]

    async def _suites(*_a: Any) -> tuple[list[dict[str, str]], list[str]]:
        """Stand-in for _run_suites: one test waiting on a blank setting, one real failure, one pass, plus skips."""
        _a[4].update({one_set: "Expected 'ada@x' got ''", waits: "EMAIL_API_KEY is blank"})  # _run_suites' failure output
        return [{waits: "fail", one_set: "fail", "[US-0002.2] totals": "pass", **skipped_run}], []

    async def _read(_p: Any, _t: str, _path: str) -> str | None:
        """Stand-in for repo_files.read_repo_file: a one-suite coverage contract."""
        return json.dumps({"entries": [{"root": ".", "command": "dotnet test"}]})

    status = app_config.ConfigStatus(blank={"EMAIL_API_KEY"}, read={"EMAIL_API_KEY", "MAIL_FROM"})
    with (
        _demo_evaluate_inputs(_ids, _suites, _read),
        mock.patch.object(session_store, "get_session", mock.AsyncMock(return_value={"owner": "o", "repo": "r"})),
        mock.patch.object(app_config, "config_status", mock.AsyncMock(return_value=status)) as looked_up,
        mock.patch.object(app_config, "run_mode_configured", mock.AsyncMock(return_value=[])),
    ):
        got = (await evaluate(object(), "t", attempts=1, browser_outcomes={browser_fail: "fail"}))["ac_execution"]
    assert got["failing_tests"] == [one_set, browser_fail], got["failing_tests"]
    assert got["waiting_tests"] == {waits: ["EMAIL_API_KEY"], skipped: ["EMAIL_API_KEY"]}, got["waiting_tests"]
    # The suites' failure output reaches ac_execution for the failing test; a waiting one is no failure.
    assert got["failure_details"] == {one_set: "Expected 'ada@x' got ''"}, got["failure_details"]
    assert got["per_ac"]["US-0001.1"]["status"] == "waiting" and got["per_ac"]["US-0001.2"]["status"] == "fail", got["per_ac"]
    assert got["per_ac"]["US-0002.1"]["status"] == "fail", "a browser failure is e2e's to classify, never run mode's"
    assert looked_up.await_args.kwargs["deps"] == {"EMAIL_API_KEY", "MAIL_FROM"}, looked_up.await_args

    # Final review: a name that passed in ANY attempt is never waiting -- [fail, fail, pass] tagged on a
    # blank, read setting is flaky and failing as before F8 (a waiting result is no run, so it would
    # otherwise read as one clean pass).
    async def _flaky(*_a: Any) -> tuple[list[dict[str, str]], list[str]]:
        """Stand-in for _run_suites: the waiting test fails twice, then passes."""
        return [{waits: "fail"}, {waits: "fail"}, {waits: "pass"}], []

    with (
        _demo_evaluate_inputs(_ids, _flaky, _read),
        mock.patch.object(session_store, "get_session", mock.AsyncMock(return_value={"owner": "o", "repo": "r"})),
        mock.patch.object(app_config, "config_status", mock.AsyncMock(return_value=status)),
        mock.patch.object(app_config, "run_mode_configured", mock.AsyncMock(return_value=[])),
    ):
        got = (await evaluate(object(), "t", attempts=3))["ac_execution"]
    row = got["per_ac"]["US-0001.1"]
    assert got["waiting_tests"] == {} and (row["status"], row["flaky"], row["runs"], row["passed"]) == ("fail", True, 3, 1), got
    assert got["flaky"] == ["US-0001.1"], got["flaky"]

    # Live fix 9 amendment: "not_applicable" comes only from e2e_run's validated split (its captured
    # browser outcomes: skipped, tag clean, every name set at the boot AND read). A suite result can never
    # mint one -- whatever a run-mode outcome map holds besides pass/fail reads as a failure.
    planted = "[US-0002.2][config-unset:PAGE_SIZE] a suite claims not applicable"
    share = "[US-0002.1][config-unset:LINK_SIGNING_SECRET] share is not configured"

    async def _planted(*_a: Any) -> tuple[list[dict[str, str]], list[str]]:
        """Stand-in for _run_suites: a planted not-applicable outcome beside a real pass."""
        return [{planted: "not_applicable", "[US-0001.1] ok": "pass"}], []

    with (
        _demo_evaluate_inputs(_ids, _planted, _read),
        mock.patch.object(app_config, "run_mode_configured", mock.AsyncMock(return_value=[])),
    ):
        got = (await evaluate(object(), "t", attempts=1, browser_outcomes={share: "not_applicable"}))["ac_execution"]
    assert got["failing_tests"] == [planted] and got["per_ac"]["US-0002.2"]["status"] == "fail", got
    assert got["not_applicable_tests"] == {share: ["LINK_SIGNING_SECRET"]} and got["per_ac"]["US-0002.1"]["status"] == "not_applicable", got


if __name__ == "__main__":
    _demo()
