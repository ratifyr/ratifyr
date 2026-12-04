"""test-hardening -- full test suite + flake quarantine. A deterministic run node (with retries) + one
narrow read-only LLM node for judgment (filing tickets), exactly as scoped in the plan, nothing
more.

Chain: test_hardening_run_tests (deterministic, retries) -> route(any stable_fail -> test_hardening_regression_gate
[terminal run_failure, out of test-hardening's own scope to resolve] | else -> test_hardening_flake_triage) ->
test_hardening_flake_triage (read-only) -> test_hardening_mint_tickets (deterministic: allocates real US-#### ids via
spec_ledger.py, never the LLM) -> test_hardening_exit_check (deterministic) -> route(pass -> next | fail ->
test_hardening_exit_escalate [should not normally happen, since mint_tickets always links every entry --
included so this stage never silently proceeds on an unexpected gap]).

Verification status: NOT exercised against a real sandbox, same caveat as quality-remediation/security-remediation/audit-cluster. trx (.NET)
and vitest-json (JS/TS) parsing are both written from documented schema shape, not confirmed live.
"""

from __future__ import annotations

import json
import logging
from typing import Any, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.runnables import RunnableConfig

from . import config as workflow_config
from . import app_config, fixer_guard, git_ops, model_config, repo_files, run_failure, spec_ledger, stack_runner, test_results, workflow_persistence
from .chat_model import ainvoke_structured, get_chat_model_for_thread
from .e2e_nodes import fix_turn_model
from .prompt_loader import load_prompt, load_prompt_pair, render_prompt
from .sandbox import registry as sandbox_registry
from .sandbox.factory import get_sandbox_provider
from .schemas import StageReport
from .schemas_test_hardening import FlakeTriageResponse
from .tree_build_lock import NEVER_FINISHED_EXITS, with_tree_build_lock

logger = logging.getLogger(__name__)

FLAKE_QUARANTINE_PATH = ".ai-dev-workflow/test_hardening/flake-quarantine.json"

# Placeholder the discovery agent leaves in its command/result path; Python substitutes the
# attempt number so repeated runs don't overwrite each other's result files.
_ATTEMPT_TOKEN = "__ATTEMPT__"


class TestCommandReport(StageReport):
    """What the test-command discovery agent must report (prompts/test_hardening_run.md)."""

    command: str = ""
    result_path: str = ""
    format: str = ""


FLAKE_TRIAGE_SYSTEM_PROMPT = load_prompt("test_hardening_flake_triage")


class TestHardeningState(TypedDict):
    """The test-hardening stage's state: attempts and fix laps used, each test's outcomes across attempts,
    stable failures, flaky tests and their quarantine tickets, tests waiting on config, and whether the stage
    could verify and exit cleanly."""
    attempt: int
    test_outcomes: dict[str, list[str]]  # test_name -> ["pass"|"fail", ...] across attempts
    stable_fail: list[str]
    flaky: list[str]
    flake_quarantine: dict[str, dict[str, Any]]  # test_name -> {ticket_id, title, narrative}
    last_exit_ok: bool
    cannot_verify: bool  # sandbox missing at run time -- the suite never ran, escalate not pass
    fix_attempt: int  # stable-regression fix laps used (test_hardening_fix_node)
    config_waiting: dict[str, list[str]]  # stable failures waiting on config (spec 2026-10-21 Goal 8): not regressions


def default_test_hardening_state() -> TestHardeningState:
    """A fresh test-hardening state: nothing run, nothing failing, nothing quarantined."""
    return {"attempt": 0, "fix_attempt": 0, "test_outcomes": {}, "stable_fail": [], "flaky": [], "flake_quarantine": {}, "last_exit_ok": False, "cannot_verify": False, "config_waiting": {}}


# Moved to test_results.py: repo_scan's eval layer needs the same parsers, and three copies of
# "what did the suite actually do" is how the three drift apart. Aliased rather than
# call-site-renamed so the diff stays reviewable.
_parse_trx = test_results.parse_trx
_parse_vitest_json = test_results.parse_vitest_json
_repo_relative = test_results.repo_relative


async def _run_test_attempts(
    provider: Any, thread_id: str, discovery: TestCommandReport,
) -> dict[str, list[str]] | None:
    """Runs `discovery`'s command TEST_HARDENING_TOTAL_ATTEMPTS times, substituting the attempt
    token into both command and result path each time -- exactly what
    test_hardening_run_tests_node always did inline; extracted (Task 6) so a resolver-produced
    synthetic `discovery` (resolve_test_command()'s answer, wired in before any LLM turn) and a
    real discovery turn's report run through the IDENTICAL loop.

    Returns None when `discovery.result_path` resolves outside the repo (a bad report -- the
    caller aborts the node exactly as before this extraction); `{}` when every attempt
    legitimately produced no readable/parseable result file (the caller's own guard decides
    whether that means "nothing to harden" or "try the next fallback").
    """
    outcomes: dict[str, list[str]] = {}
    for attempt in range(workflow_config.TEST_HARDENING_TOTAL_ATTEMPTS):
        command = discovery.command.replace(_ATTEMPT_TOKEN, str(attempt))
        result_path = _repo_relative(discovery.result_path.replace(_ATTEMPT_TOKEN, str(attempt)))
        if result_path is None:
            # A path outside the repo is a bad report, not a reason to kill the run. Previously the
            # reported '/workspace/repo/test-results-0/test-results-0.trx' reached read_repo_file
            # verbatim and its ValueError propagated out of the node, ending an otherwise healthy
            # run with a stack trace instead of a stage result.
            logger.warning(
                "test-hardening: reported result_path %r is not inside the repo -- skipping flake check",
                discovery.result_path,
            )
            return None
        # Under the sandbox's tree-build lock (tree_build_lock), bounded by a whole suite run's limit
        # (EVAL_TIMEOUT_SECONDS). It used to get the exec's 30s docker-admin default: a .NET suite
        # past 30s was killed on every attempt, and flake detection passed with nothing measured.
        locked, exec_timeout = with_tree_build_lock(command, workflow_config.EVAL_TIMEOUT_SECONDS)
        result = await provider.exec_in_sandbox(thread_id, locked, timeout_seconds=exec_timeout, runs_as="agent")  # the repo's own suite
        if result.returncode in NEVER_FINISHED_EXITS:
            # Its limit fired, or the lock wait ran out: another attempt would wait as long again.
            # What earlier attempts recorded stands; this one's partial report is never read.
            logger.warning(
                "test-hardening: attempt %d never finished (exit %s) -- skipping the remaining attempts",
                attempt + 1, result.returncode,
            )
            break
        raw_result = await repo_files.read_repo_file(provider, thread_id, result_path)
        if raw_result is None:
            continue
        per_test = (
            _parse_trx(raw_result) if discovery.format == "trx" or result_path.endswith(".trx")
            else _parse_vitest_json(raw_result)
        )
        for test_name, outcome in per_test.items():
            outcomes.setdefault(test_name, []).append(outcome)
    return outcomes


async def test_hardening_run_tests_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """Runs the repository's test suite several times with the same command (resolved deterministically, else
    discovered by the model once) and records stable failures, flaky tests and tests waiting on config; writes
    the flake quarantine file and a ledger entry. No sandbox marks the stage cannot-verify."""
    thread_id = config["configurable"]["thread_id"]
    test_hardening = dict(state.get("test_hardening") or default_test_hardening_state())
    if sandbox_registry.get(thread_id) is None:
        # No sandbox means the test suite could not run. Escalate to a human rather than treat an
        # unrun suite as green (route reads cannot_verify).
        test_hardening["last_exit_ok"] = False
        test_hardening["cannot_verify"] = True
        return {"test_hardening": test_hardening}

    provider = get_sandbox_provider()
    # Clear the sticky no-sandbox flag: it survives END-terminated runs in the checkpoint, and
    # the router checks it FIRST -- without this a healthy resubmit insta-fails.
    test_hardening["cannot_verify"] = False

    await provider.exec_in_sandbox(thread_id, "mkdir -p agent-work", runs_as="agent")

    outcomes = await _gather_outcomes(state, test_hardening, provider, thread_id)
    if outcomes is None:
        test_hardening["last_exit_ok"] = True
        return {"test_hardening": test_hardening}

    stable_fail = [name for name, results in outcomes.items() if results and all(r == "fail" for r in results)]
    flaky = [name for name, results in outcomes.items() if len(set(results)) > 1]
    # Spec 2026-10-21 Goal 8: a stable failure waiting on config (every [config:NAME] blank in run mode
    # and read by the app's code) is not a regression -- never a fix lap or a terminal run_failure.
    waiting = await app_config.waiting_on_config(provider, thread_id, stable_fail)
    stable_fail = [name for name in stable_fail if name not in waiting]

    test_hardening["test_outcomes"] = outcomes
    test_hardening["config_waiting"] = waiting
    test_hardening["stable_fail"] = stable_fail
    test_hardening["flaky"] = flaky
    for name in flaky:
        test_hardening["flake_quarantine"].setdefault(name, {"linked_id": None, "ticket_title": "", "ticket_narrative": ""})

    await repo_files.write_repo_file(provider, thread_id, FLAKE_QUARANTINE_PATH, json.dumps(test_hardening["flake_quarantine"], indent=2) + "\n")
    await repo_files.append_ledger_entry(
        provider, thread_id, {"stage": "test_hardening", "node": "run_tests", "stable_fail_count": len(stable_fail), "flaky_count": len(flaky)}
    )
    return {"test_hardening": test_hardening}


async def _gather_outcomes(
    state: dict[str, Any], test_hardening: dict[str, Any], provider: Any, thread_id: str,
) -> dict[str, list[str]] | None:
    """Per-test outcomes over repeated runs of ONE command: the deterministically resolved command
    first, the model-discovered one when that has no answer or its runs parsed nothing. None when the
    node should stop with nothing to harden (no usable command, or a result path the runner refused)."""
    # resolve_test_command() first, deterministically, before any LLM turn (Task 6): only when it
    # has no answer for this stack, or its resolved command's own attempts all produce zero
    # parseable outcomes, does the real GHCP discovery turn below run at all -- a resolved command
    # that produces nothing must trigger that fresh discovery, not get silently read as "nothing to
    # harden" (the same guard requirement 1 also adds at rebuild.py/ac_coverage_gate.py).
    from .gates.ac_coverage_gate import resolve_test_report_format, with_test_reporter  # local: same "avoids import at module load" precedent as rebuild.py's own ac_coverage_gate import

    outcomes: dict[str, list[str]] | None = None
    tech_stack = await workflow_persistence.read_tech_stack_json(provider, thread_id)
    resolved = resolve_test_report_format(tech_stack)
    if resolved is not None:
        base_command, fmt = resolved
        result_path_template = f"agent-work/test-hardening-resolved-{_ATTEMPT_TOKEN}.{'trx' if fmt == 'trx' else 'json'}"
        resolved_discovery = TestCommandReport(
            success=True, ready_for_next_stage=True, format=fmt, result_path=result_path_template,
            command=with_test_reporter(base_command, fmt, result_path_template),
        )
        outcomes = await _run_test_attempts(provider, thread_id, resolved_discovery)
        if outcomes is None:
            # Bad path from OUR OWN synthesized report should never happen (we built it), but the
            # shared helper's contract is "abort the node" regardless of which discovery produced
            # it -- honour it uniformly rather than special-casing this caller.
            return None
        if outcomes:
            return outcomes

    # GHCP discovers and PROVES the test command once (canned per-stack commands guessed the
    # wrong root on generated monorepos); Python then repeats that exact command N times. The
    # repetition deliberately stays here: flake detection compares runs of an IDENTICAL
    # command, and a model re-deciding the invocation each round would make the comparison
    # meaningless.
    discovery = await stack_runner.run_and_report(
        thread_id,
        stage_key="test-hardening-run",
        prompt_name="test_hardening_run",
        schema=TestCommandReport,
        provider=state["provider"],
        run_id=state.get("run_id", "unknown"),
        # Session-poisoning fix: test_hardening_fix_node loops back into this same node
        # (graph.py's test_hardening_fix -> test_hardening_run_tests edge), so this discovery call
        # re-fires every fix lap -- a static key would --resume the same growing session across
        # every one. fix_attempt is this stage's own existing per-lap counter.
        lap=test_hardening.get("fix_attempt", 0),
        attempt_token=_ATTEMPT_TOKEN,
    )
    if not discovery.success or not discovery.command or _ATTEMPT_TOKEN not in discovery.result_path:
        # No usable command: treat as "nothing to harden" exactly as an unmapped stack did before,
        # rather than blocking the pipeline on a flake check that cannot run.
        logger.warning("test-hardening: no usable test command discovered (%s)", discovery.error)
        return None
    return await _run_test_attempts(provider, thread_id, discovery)


def make_test_hardening_route_after_run() -> Any:
    """The router after a test run (see route)."""
    def route(state: dict[str, Any]) -> str:
        """regression when the suite could not run or the fix laps are spent on stable failures; fix while laps
        remain; triage otherwise (including a stack with nothing to harden)."""
        test_hardening = state.get("test_hardening") or default_test_hardening_state()
        if test_hardening.get("cannot_verify"):
            return "regression"  # no sandbox -- the suite never ran; a human must see it
        if test_hardening.get("last_exit_ok") and not test_hardening.get("test_outcomes"):
            return "triage"  # no test-command mapping for this stack -- nothing to gate on
        if test_hardening["stable_fail"]:
            # The loop's job is to FIX the regression, not to end the run (user directive
            # 2026-08-21) -- observed live: an e2e fix lap left a frontend api migration
            # half-finished, 5 unit tests went stably red, and the run ended with nothing in the
            # pipeline empowered to repair it. The cap keeps a truly-stuck loop bounded.
            if test_hardening.get("fix_attempt", 0) < workflow_config.TEST_HARDENING_MAX_FIX_CYCLES:
                return "fix"
            return "regression"
        return "triage"

    return route


async def test_hardening_fix_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """One bounded repair lap for a STABLE test regression, mirroring e2e_fix_node: fresh Copilot
    session per lap (a reused session's history eventually answers "already addressed" and edits
    nothing -- measured on e2e's loop), autopilot write access, then back to run_tests for the
    deterministic re-check."""
    thread_id = config["configurable"]["thread_id"]
    test_hardening = dict(state.get("test_hardening") or default_test_hardening_state())
    if sandbox_registry.get(thread_id) is None:
        return {"test_hardening": test_hardening}

    provider = get_sandbox_provider()
    system, template = load_prompt_pair("test_hardening_fix")
    prompt = render_prompt(template, stable_fail_json=json.dumps(test_hardening.get("stable_fail") or [], indent=2))
    model = fix_turn_model(thread_id, "test-hardening", test_hardening.get("fix_attempt", 0) + 1, state)
    from .graph import get_app_auth, policy_segments  # lazy: graph imports this module

    # One suppression vocabulary for every fixer (fixer_guard.begin_turn / end_turn below); under
    # preserve the guard also freezes the app's own sign-in files (R107).
    guard = await fixer_guard.begin_turn(provider, thread_id, app_auth=get_app_auth(state))
    timed_out = ""
    try:
        await model.ainvoke([SystemMessage(content=system), *policy_segments(state, kind="fixer"), HumanMessage(content=prompt)])
    except (TimeoutError, RuntimeError) as exc:  # a failed session is a failed lap, not a dead run -- e2e_fix's rule
        timed_out = str(exc)
        logger.warning("test-hardening fix lap lost to a Copilot session failure, counting the lap: %s", exc)
    await fixer_guard.end_turn(provider, thread_id, guard, stage="test_hardening")

    test_hardening["fix_attempt"] = test_hardening.get("fix_attempt", 0) + 1
    entry: dict[str, Any] = {"stage": "test_hardening", "node": "fix", "attempt": test_hardening["fix_attempt"]}
    if timed_out:
        entry["timeout"] = timed_out
    if model._last_usage is not None:  # noqa: SLF001 -- same access every LLM node uses
        entry["token_usage"] = model._last_usage
    await repo_files.append_ledger_entry(provider, thread_id, entry)
    await git_ops.commit_all(provider, thread_id, "ai-dev-workflow: test regression fix cycle")
    return {"test_hardening": test_hardening}


async def test_hardening_regression_gate_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """A real regression (consistently failing across every attempt) is out of test-hardening's own
    scope to resolve -- the run ENDs with run_failure set (no human pause; fix out-of-band and
    resubmit)."""
    thread_id = config["configurable"]["thread_id"]
    test_hardening = state.get("test_hardening") or default_test_hardening_state()
    if test_hardening.get("cannot_verify"):
        payload = {"stage": "test_hardening", "type": "cannot_verify", "reason": "no sandbox -- test suite did not run"}
        detail = payload["reason"]
    else:
        payload = {"stage": "test_hardening", "type": "stable_test_regression", "stable_fail": test_hardening["stable_fail"]}
        detail = json.dumps(payload["stable_fail"])
    payload = await run_failure.record_run_failure_and_reset(
        thread_id, state.get("run_id"), payload=payload, detail_for_classification=detail,
        # This node's edge always continues into metrics-exit_draft in this SAME sandbox (see
        # graph.py _wire_test_hardening) -- only tear it down here when there genuinely is none.
        keep_sandbox=not test_hardening.get("cannot_verify"),
    )
    reset = dict(test_hardening)
    reset["cannot_verify"] = False
    return {"test_hardening": reset, "run_failure": payload}


async def test_hardening_flake_triage_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """Asks the model to triage every untriaged flaky test -- link it to an existing ticket it duplicates, or
    propose a new ticket's title and narrative -- records each decision in the quarantine and appends a ledger
    entry with the token usage. Does nothing without untriaged flakes or a sandbox."""
    thread_id = config["configurable"]["thread_id"]
    test_hardening = dict(state.get("test_hardening") or default_test_hardening_state())
    untriaged = [name for name, entry in test_hardening["flake_quarantine"].items() if entry.get("linked_id") is None and not entry.get("ticket_title")]
    if not untriaged or sandbox_registry.get(thread_id) is None:
        return {"test_hardening": test_hardening}

    model = get_chat_model_for_thread(
        thread_id,
        "test-hardening-flake-triage",
        "draft",
        provider=state["provider"],
        # Task 3b (Part 2 Ruling 10) fix-round-3 -- same mechanism/fix as every other graph-node
        # call site in this task.
        run_id=state.get("run_id", "unknown"),
        model_name=model_config.get_model_name("test-hardening-flake-triage", "draft", state["provider"]),
        sandbox=sandbox_registry.get(thread_id),
        available_tools=workflow_config.READ_ONLY_AVAILABLE_TOOLS,
    )
    prompt = f"Flaky tests needing triage: {json.dumps(untriaged)}"
    response = await ainvoke_structured(
        model, [SystemMessage(content=FLAKE_TRIAGE_SYSTEM_PROMPT), HumanMessage(content=prompt)], FlakeTriageResponse
    )
    quarantine = dict(test_hardening["flake_quarantine"])
    for decision in response.decisions:
        entry = dict(quarantine.get(decision.test_name, {"linked_id": None, "ticket_title": "", "ticket_narrative": ""}))
        if decision.likely_duplicate_of:
            entry["linked_id"] = decision.likely_duplicate_of
        else:
            entry["ticket_title"] = decision.new_ticket_title
            entry["ticket_narrative"] = decision.new_ticket_narrative
        quarantine[decision.test_name] = entry
    test_hardening["flake_quarantine"] = quarantine
    provider = get_sandbox_provider()
    await repo_files.append_ledger_entry(provider, thread_id, {"stage": "test_hardening", "node": "flake_triage", "token_usage": model._last_usage})
    return {"test_hardening": test_hardening}


async def test_hardening_mint_tickets_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """Deterministic: allocates the actual US-#### id for every net-new ticket the triage node
    proposed -- never LLM-authored, per spec_ledger.py's own allocation contract."""
    thread_id = config["configurable"]["thread_id"]
    test_hardening = dict(state.get("test_hardening") or default_test_hardening_state())
    if sandbox_registry.get(thread_id) is None:
        return {"test_hardening": test_hardening}

    provider = get_sandbox_provider()
    ledger_entries = await spec_ledger.load_ledger(provider, thread_id)
    quarantine = dict(test_hardening["flake_quarantine"])
    run_id = state.get("run_id", "unknown")

    for test_name, entry in quarantine.items():
        if entry.get("linked_id") or not entry.get("ticket_title"):
            continue
        new_id = spec_ledger.allocate_next_id(ledger_entries, "user_story")
        ledger_entries.append(
            {
                "id": new_id,
                "kind": "user_story",
                "status": "active",
                "title": f"[Flaky test] {entry['ticket_title']}",
                "first_seen_run_id": run_id,
                "last_revised_run_id": run_id,
            }
        )
        quarantine[test_name] = {**entry, "linked_id": new_id}

    test_hardening["flake_quarantine"] = quarantine
    await spec_ledger.save_ledger(provider, thread_id, ledger_entries)
    await repo_files.write_repo_file(provider, thread_id, FLAKE_QUARANTINE_PATH, json.dumps(quarantine, indent=2) + "\n")
    await git_ops.commit_paths(provider, thread_id, [spec_ledger.LEDGER_PATH, FLAKE_QUARANTINE_PATH], "ai-dev-workflow: test_hardening flake tickets")
    return {"test_hardening": test_hardening}


async def test_hardening_exit_check_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """Marks the stage's exit clean when there are no stable failures and every quarantined flake is linked to a
    ticket."""
    test_hardening = dict(state.get("test_hardening") or default_test_hardening_state())
    all_linked = all(entry.get("linked_id") for entry in test_hardening["flake_quarantine"].values())
    test_hardening["last_exit_ok"] = not test_hardening["stable_fail"] and all_linked
    return {"test_hardening": test_hardening}


def make_test_hardening_route_after_exit() -> Any:
    """The router after the exit check (see route)."""
    def route(state: dict[str, Any]) -> str:
        """next when the exit check passed, escalate otherwise."""
        test_hardening = state.get("test_hardening") or default_test_hardening_state()
        return "next" if test_hardening.get("last_exit_ok") else "escalate"

    return route


async def test_hardening_exit_escalate_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """Should not normally fire -- test_hardening_mint_tickets links every entry deterministically.
    Present so an unexpected gap (e.g. the triage LLM never returned a decision for some test)
    ENDs the run with run_failure set rather than silently passing the gate."""
    thread_id = config["configurable"]["thread_id"]
    test_hardening = state.get("test_hardening") or default_test_hardening_state()
    payload = {"stage": "test_hardening", "type": "flake_quarantine_incomplete", "flake_quarantine": test_hardening["flake_quarantine"]}
    payload = await run_failure.record_run_failure_and_reset(
        thread_id, state.get("run_id"),
        payload=payload,
        detail_for_classification=json.dumps(test_hardening["flake_quarantine"]),
        # Always routes into metrics-exit_draft in this SAME sandbox (see graph.py
        # _wire_test_hardening) -- there is no cannot_verify case at this node.
        keep_sandbox=True,
    )
    return {"run_failure": payload}


def _demo() -> None:
    """`cd agent && uv run python -m src.test_hardening_nodes`."""
    import asyncio

    assert default_test_hardening_state()["config_waiting"] == {}, "rule 6: every declared key has a default"
    assert set(default_test_hardening_state()) == set(TestHardeningState.__annotations__), "default covers the TypedDict"

    from . import repo_files as _repo_files_mod

    from types import SimpleNamespace
    from unittest.mock import patch as _patch

    class _StubProvider:
        """Fake provider that records each test command and its timeout and returns a fixed exit code; asserts
        the suite runs as the agent."""
        def __init__(self, returncode: int = 0) -> None:
            """Starts with no recorded commands and the exit code to return."""
            self.commands: list[str] = []
            self.limits: list[object] = []
            self.returncode = returncode

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object) -> SimpleNamespace:
            """Records the command and timeout and returns the fixed exit code."""
            assert _kw.get("runs_as") == "agent", (command, _kw)  # the repo's own suite runs as the agent
            self.commands.append(command)
            self.limits.append(_kw.get("timeout_seconds"))
            return SimpleNamespace(returncode=self.returncode)

    provider = _StubProvider()

    # _run_test_attempts: a result_path that escapes the repo (test_results.repo_relative's own
    # "starts with / and matches none of the known container prefixes" case) must ABORT (None),
    # never be silently skipped as "nothing to harden" -- test_hardening_run_tests_node's own
    # caller treats None as "kill the node", {} as "legitimately nothing, maybe fall through".
    bad_discovery = TestCommandReport(
        success=True, command=f"echo {_ATTEMPT_TOKEN}",
        result_path=f"/etc/out-{_ATTEMPT_TOKEN}.trx", format="trx",
    )
    assert asyncio.run(_run_test_attempts(provider, "t", bad_discovery)) is None, (
        "an outside-the-repo result_path must abort, not silently skip"
    )

    original_read = _repo_files_mod.read_repo_file

    # Task 6 correctness guard: a command that runs cleanly on every attempt but never produces a
    # readable artifact must come back {} (usable-but-empty), NEVER None -- {} is exactly the
    # signal test_hardening_run_tests_node's own `if not outcomes:` uses to fall through to a
    # fresh LLM discovery turn instead of silently reading the resolved path as "nothing to harden".
    async def _fake_read_none(*_a: Any, **_k: Any) -> None:
        """Stand-in for repo_files.read_repo_file: no artifact is ever readable."""
        return None

    _repo_files_mod.read_repo_file = _fake_read_none
    try:
        empty_discovery = TestCommandReport(
            success=True, command=f"echo {_ATTEMPT_TOKEN}",
            result_path=f"agent-work/out-{_ATTEMPT_TOKEN}.trx", format="trx",
        )
        assert asyncio.run(_run_test_attempts(provider, "t", empty_discovery)) == {}, (
            "no readable artifact on any attempt must be {} (usable-but-empty), never None"
        )
    finally:
        _repo_files_mod.read_repo_file = original_read

    # A resolved command that DOES parse -- outcomes accumulate across every attempt (flake
    # detection needs every attempt's own result, not just the first).
    trx_pass = (
        '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">'
        '<Results><UnitTestResult testName="T1" outcome="Passed" /></Results></TestRun>'
    )

    async def _fake_read_trx(*_a: Any, **_k: Any) -> str:
        """Stand-in for repo_files.read_repo_file: a .trx with one passing test."""
        return trx_pass

    _repo_files_mod.read_repo_file = _fake_read_trx
    try:
        good_discovery = TestCommandReport(
            success=True, command=f"echo {_ATTEMPT_TOKEN}",
            result_path=f"agent-work/out-{_ATTEMPT_TOKEN}.trx", format="trx",
        )
        with _patch.object(workflow_config, "EVAL_TIMEOUT_SECONDS", 777):  # read live, per attempt
            good_result = asyncio.run(_run_test_attempts(provider, "t", good_discovery))
            # Each attempt holds the sandbox's tree-build lock, bounded by a whole suite run's
            # limit (EVAL_TIMEOUT_SECONDS) -- never the 30s docker-admin one.
            last = with_tree_build_lock(f"echo {workflow_config.TEST_HARDENING_TOTAL_ATTEMPTS - 1}", 777)
        assert good_result is not None and "T1" in good_result, good_result
        assert len(good_result["T1"]) == workflow_config.TEST_HARDENING_TOTAL_ATTEMPTS, (
            "must accumulate one outcome per attempt, not just the first/last"
        )
        assert all(o == "pass" for o in good_result["T1"])
        assert (provider.commands[-1], provider.limits[-1]) == last, (provider.commands[-1], provider.limits[-1])
        assert " timeout -k 30 777 sh -c " in provider.commands[-1], provider.commands[-1]

        # An attempt that never finished -- its limit fired (124) or the lock wait ran out (75) --
        # ends the attempts: one run, no report read (a killed run's file is partial or stale).
        for never_finished in sorted(NEVER_FINISHED_EXITS):
            stuck = _StubProvider(returncode=never_finished)
            assert asyncio.run(_run_test_attempts(stuck, "t", good_discovery)) == {}, never_finished
            assert len(stuck.commands) == 1, (never_finished, stuck.commands)
        failing = _StubProvider(returncode=1)  # failing tests are an answer: every attempt runs
        assert len(asyncio.run(_run_test_attempts(failing, "t", good_discovery))["T1"]) == workflow_config.TEST_HARDENING_TOTAL_ATTEMPTS
    finally:
        _repo_files_mod.read_repo_file = original_read

    # Spec 2026-10-21 Goal 8: a stable failure waiting on config is not a regression -- no fix lap, no
    # terminal run_failure; a real stable failure beside it still routes to fix.
    import sys
    from unittest.mock import AsyncMock

    from .gates import ac_coverage_gate

    waits, real ="[US-0001.1][config:EMAIL_API_KEY] sends", "T.real"
    stable = {waits: ["fail"] * 3, real: ["fail"] * 3, "T.ok": ["pass"] * 3}
    for outcomes, want in ((stable, "fix"), ({waits: ["fail"] * 3}, "triage")):
        with _patch.object(sandbox_registry, "get", lambda _t: object()), \
                _patch.object(sys.modules[__name__], "get_sandbox_provider", lambda: provider), \
                _patch.object(workflow_persistence, "read_tech_stack_json", AsyncMock(return_value={})), \
                _patch.object(ac_coverage_gate, "resolve_test_report_format", lambda _ts: ("dotnet test", "trx")), \
                _patch.object(sys.modules[__name__], "_run_test_attempts", AsyncMock(return_value=outcomes)), \
                _patch.object(_repo_files_mod, "write_repo_file", AsyncMock()), \
                _patch.object(_repo_files_mod, "append_ledger_entry", AsyncMock()), \
                _patch.object(app_config, "waiting_on_config", AsyncMock(return_value={waits: ["EMAIL_API_KEY"]})):
            ran = asyncio.run(test_hardening_run_tests_node({"provider": "claude"}, {"configurable": {"thread_id": "t"}}))
        th = ran["test_hardening"]
        assert waits not in th["stable_fail"] and th["config_waiting"] == {waits: ["EMAIL_API_KEY"]}, th
        assert make_test_hardening_route_after_run()({"test_hardening": th}) == want, (outcomes, th)

    print("test_hardening_nodes self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
