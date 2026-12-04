"""How this pipeline asks a coding agent to run something in the repo and report back.

Why this module exists: for 25+ headless runs, Python guessed the stack-specific shell command
for a generated app (`dotnet test` at the repo root, a canned vitest invocation, an LLM-guessed
build command run blindly) and the guess kept being wrong -- MSB1003, zero instrumented lines,
Playwright specs pulled into a unit run. The repo layout is knowable only by looking at it, so
the looking is delegated to a coding-agent session with real tools, and Python keeps the part
that must stay deterministic: parsing artifacts, checking freshness, applying thresholds.

The reporting contract: the session does its real work with its tools, then responds with a
final assistant message that is a single JSON object matching the stage's `schema`.
structured_output.ainvoke_structured (Task 4) is what actually enforces this -- it prompts for
that JSON, validates the response against the Pydantic schema, and on a mismatch feeds the model
back the exact validation error and asks again, up to its own retry budget, before raising. This
module's job stops at catching that raise and synthesizing the same success=False report shape it
already produces on every other failure path, so one bad stage session degrades the run instead
of crashing it.

This used to be a client-side terminal-tool call (`Tool(name="report_stage_output",
is_terminal=True)`, validated by a handler running in THIS process) that only worked because
Copilot ran as a persistent SDK session able to call back into that in-memory handler. Once
Copilot moved to per-turn CLI-exec there was no live process left for a `copilot -p` subprocess to
call back into, so that mechanism silently stopped working -- every call synthesized a
success=False report regardless of what the session actually did. ainvoke_structured's
prompt-and-validate approach needs nothing but `model.ainvoke()`, which both providers implement,
so it is now the one path for both.
"""

from __future__ import annotations

import logging
from typing import Any, TypeVar

from langchain_core.messages import HumanMessage, SystemMessage

from . import model_config, repo_files, run_event_store, run_event_stream
from .chat_model import ainvoke_structured, close_session, get_chat_model_for_thread, lap_role
from .prompt_loader import load_prompt_pair, render_prompt
from .run_events import RunEvent, RunEventType
from .sandbox import registry as sandbox_registry
from .schemas import StageReport

logger = logging.getLogger(__name__)

ReportT = TypeVar("ReportT", bound=StageReport)

# Appended to prompts the same way WELL_FORMED_JSON_RULES is. Its value is NOT the list -- the
# session's own skill.invoked events already give us that, and they cannot be forged. Its value is
# the DISAGREEMENT: a skill claimed here but absent from the log lands in the stage record's
# `unsubstantiated`, which is the fabrication signature that has cost this pipeline the most (one
# session reported "Added required Playwright e2e skeleton files (config + spec)" on four
# consecutive turns having made zero write calls).
SKILLS_REPORT_RULES = """
Also report `skills_invoked`: the exact names of the skills you invoked with your `skill` tool during
this turn (a plugin slash command counts -- report its bare name), plus any subagents you launched,
reported as `agent:<name>` -- and only those. Do not list a skill you merely read about, intended to
use, or believe would have been appropriate. This is cross-checked against the session's own recorded
invocations, so a name you did not actually invoke is visible as an unsubstantiated claim -- an empty
list is a perfectly good answer, an inaccurate one is not.
"""

# Appended to every prompt this module sends. Belt-and-braces next to ainvoke_structured's own
# schema validation: that validate-and-retry loop is what actually guarantees shape, but nudging
# the model away from fenced/decorated payloads up front costs nothing and cuts the reject-retry
# round trips.
WELL_FORMED_JSON_RULES = """
Reporting rules (strict):
- Report ONLY by responding with the JSON object described in your instructions, as your final
  message. Your work is not complete until you send that JSON -- do not finish with a prose
  answer instead.
- Pass real JSON values: double-quoted keys and strings, no trailing commas, no code fences, no
  commentary before or after the JSON, booleans as true/false (never "true"), numbers unquoted.
- Every required field must be present. If something failed, set success=false and put the real
  reason in `error` -- never report success for work you did not actually complete.
- Report only what you actually observed. Do not report a file path you did not create, or a
  command result you did not see.
""".strip()


async def run_and_report(
    thread_id: str,
    *,
    stage_key: str,
    prompt_name: str,
    schema: type[ReportT],
    provider: str,  # reserved against **render_values below -- no current prompt template has a
    # `{provider}` placeholder, but a future one that adds one would silently stop reaching
    # render_prompt (it would bind here instead) rather than erroring; worth knowing if that ever
    # needs debugging.
    run_id: str = "unknown",
    lap: int = 0,
    available_tools: list[str] | None = None,
    model_name: str | None = None,
    **render_values: str,
) -> ReportT:
    """Run one coding-agent session that does real work in the sandbox and reports through `schema`.

    `provider` is required, keyword-only, no default (Ruling 4,
    docs/superpowers/plans/part-4-org-settings-tasks.md): this run's own pinned `state["provider"]`,
    threaded in by every caller. This function has no `state` of its own -- it is a helper every one
    of its callers is itself a graph node (or a hook that received `state` directly) that calls
    into -- so it cannot resolve the provider itself; get_chat_model_for_thread's own required
    `provider` argument (Ruling 4) means it has to come from somewhere, and reading get_provider()
    fresh in here instead would silently let a run drift onto a live setting change mid-run, exactly
    the bug Ruling 4 exists to close everywhere else in this module.

    `run_id` (Phase E known-bugs fix): optional, defaults to "unknown" -- same reasoning as
    `provider` above, this function has no `state` of its own, so a real run_id (when the caller
    has one -- graph.py's own `state.get("run_id", "unknown")` sentinel convention) must be threaded
    in from outside rather than resolved here. Defaulting to "unknown" rather than requiring it
    keeps every pre-existing caller working unchanged; without it, a Copilot turn run through this
    function tags its own tool-call RunEvents "unknown" regardless of whether a real run_id was
    available one frame up.

    `lap` (session-poisoning fix, mirrors graph.py's draft/audit/fix nodes and rebuild.py's
    make_fix_node): a static "draft" session role let a caller invoked repeatedly for the same
    `stage_key` (e.g. ac-to-tests' own verify gate re-running `ac-test-run` every redraft lap)
    --resume the exact same growing session every time. Defaults to 0, which keeps a genuinely
    single-shot caller (one that never re-invokes this with the same stage_key) behaving exactly as
    before -- only a caller that DOES loop needs to pass its own real lap/attempt number.

    Always returns a report -- never raises for model misbehavior. If the session ends without a
    valid report (or there is no sandbox at all), a success=False report is synthesized so the
    caller routes into its own existing failure path instead of the run dying. Every outcome,
    including the synthesized failure, is appended to the ledger before returning.
    """
    sandbox = sandbox_registry.get(thread_id)
    if sandbox is None:
        return await _ledger(
            thread_id,
            stage_key,
            schema(success=False, ready_for_next_stage=False, error="no sandbox available -- nothing was run"),
            sandboxed=False,
        )

    last_usage: dict[str, Any] | None = None
    model = None
    try:
        # Every call starts a FRESH session: its report must describe the tree as it is NOW, and a
        # resumed one answers from memory. Observed live (run c2bbdca1, 2026-10-01): the TDD-red
        # gate re-ran this stage_key each fix cycle without a new `lap`, so cycles 1-3 resumed
        # cycle 0's session and re-reported its "suite never ran" with zero tool calls -- after the
        # fix had already landed -- sending three fixers after an error that no longer existed.
        # Enforced here, for every caller, instead of relying on each loop to remember `lap`.
        role = lap_role("draft", run_id, lap)
        await close_session(thread_id, stage_key, role, provider=provider)
        model = get_chat_model_for_thread(
            thread_id,
            stage_key,
            role,
            provider=provider,
            run_id=run_id,
            model_name=model_name or model_config.get_model_name(stage_key, "draft", provider) or model_config.get_model_name("stack-run", "draft", provider),
            sandbox=sandbox,
            agent_mode="autopilot",
            available_tools=available_tools,
        )
        system, template = load_prompt_pair(prompt_name)
        prompt = render_prompt(template, **render_values)
        messages = [
            SystemMessage(content=system),
            HumanMessage(content=f"{prompt}\n\n{WELL_FORMED_JSON_RULES}\n{SKILLS_REPORT_RULES}"),
        ]
        # ainvoke_structured owns the "no report -> nudge -> give up" loop internally (its own
        # validate-and-retry, up to its own attempt budget) -- a turn ending in prose instead of
        # the required JSON (observed live: the coverage session answered in text and never
        # reported) is exactly the mismatch it retries on, so nothing here needs to duplicate that
        # loop. It either returns a valid `schema` instance or raises once its retries are spent,
        # which the except below turns into the same synthesized failure as any other session error.
        report = await ainvoke_structured(model, messages, schema)
        # Overview-tab rebuild-row cost fix (2026-09-22): every OTHER LLM-driving node in this
        # codebase reads model._last_usage right after its own ainvoke() and attaches it to a
        # cost-bearing event -- this function built the model but never returned it to any of its
        # 4 callers (e2e-run, ac-test-run, coverage-run, rebuild.py's rebuild/red-gate discovery
        # turns), so none of them could do that. Captured here, once, so _ledger below can record
        # it for all 4 instead of patching each call site. # noqa: SLF001, same private-attribute
        # access every one of those other call sites already uses.
        last_usage = model._last_usage
    except Exception as exc:  # noqa: BLE001 -- a failed stage must not kill the run
        logger.warning("stack_runner session failed for stage_key=%s", stage_key, exc_info=True)
        return await _ledger(
            thread_id,
            stage_key,
            schema(success=False, ready_for_next_stage=False, error=f"session error: {exc}"),
            run_id=run_id,
            # The failed session's turns still cost money -- record them like the success path.
            last_usage=model._last_usage if model is not None else None,  # noqa: SLF001
        )
    return await _ledger(thread_id, stage_key, report, run_id=run_id, last_usage=last_usage)


async def _ledger(
    thread_id: str, stage_key: str, report: ReportT, *, sandboxed: bool = True,
    run_id: str = "unknown", last_usage: dict[str, Any] | None = None,
) -> ReportT:
    """The choke point that makes "every stage reports" structurally true rather than a
    convention: nothing returns from run_and_report without passing through here.

    `last_usage` (Overview-tab rebuild-row cost fix, 2026-09-22): included in the ledger row
    (fixes metrics_nodes.py's _sum_token_usage for e2e-run/ac-test-run/coverage-run/rebuild/
    red-gate, which previously had no token_usage key at all) AND emitted as its own durable+live
    RunEvent (node="stage_run"), tagged with the caller's own stage_key so it groups with that
    placement/stage's other events -- this is the event the Overview-tab summary sums cost from.
    append_event/emit_live are both fail-soft internally (their own docstrings), matching every
    other RunEvent site in this codebase -- no extra try/except needed here."""
    if last_usage is not None:
        event = await run_event_store.append_event(RunEvent(
            run_id=run_id, session_id=thread_id, type=RunEventType.NODE_FINISHED,
            stage=stage_key, node="stage_run", summary="stack_runner turn finished",
            token_usage=last_usage,
        ))
        await run_event_stream.emit_live(event)
    if sandboxed and sandbox_registry.get(thread_id) is not None:
        from .sandbox.factory import get_sandbox_provider

        try:
            await repo_files.append_ledger_entry(
                get_sandbox_provider(),
                thread_id,
                {
                    "stage": stage_key,
                    "node": "stage_report",
                    "success": report.success,
                    "ready_for_next_stage": report.ready_for_next_stage,
                    "error": report.error,
                    "summary": report.summary,
                    "artifacts": report.artifacts,
                    "token_usage": last_usage,
                },
            )
        except Exception:  # noqa: BLE001 -- ledger write must never mask the report itself
            logger.warning("failed to ledger stage report for %s", stage_key, exc_info=True)
    return report


def _demo() -> None:
    """`cd agent && uv run python -m src.stack_runner`: every call closes its session first, so a
    looping caller that never varies `lap` still gets a fresh session each time."""
    import asyncio
    from unittest.mock import patch

    calls: list[tuple[str, ...]] = []

    async def _close(thread_id: str, stage: str, role: str, *, provider: str) -> None:
        """Stub for closing a CLI session: records the call."""
        calls.append(("close", stage, role))

    def _model(thread_id: str, stage: str, role: str, **_kw: Any) -> Any:
        """Stub for building the chat model: records the call, then stops the run right after session setup."""
        calls.append(("model", stage, role))
        raise RuntimeError("stop after the session setup")

    async def _no_ledger(*_a: Any, **_k: Any) -> None:
        """Stub for the ledger read: there is no ledger."""
        return None

    with patch.object(sandbox_registry, "get", lambda _t: object()), \
            patch(f"{__name__}.close_session", _close), \
            patch(f"{__name__}.get_chat_model_for_thread", _model), \
            patch.object(repo_files, "append_ledger_entry", _no_ledger), \
            patch("src.sandbox.factory.get_sandbox_provider", lambda: object()):
        for _ in range(2):
            report = asyncio.run(run_and_report(
                "t", stage_key="red-gate-x", prompt_name="ac_test_run", schema=StageReport, provider="claude",
                run_id="r1",
            ))
            assert report.success is False
    # Two calls, same stage_key and lap: closed then built, twice -- never a resumed session.
    assert [c[0] for c in calls] == ["close", "model", "close", "model"], calls
    assert calls[0][1:] == calls[1][1:] == calls[2][1:], calls
    print("stack_runner self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
