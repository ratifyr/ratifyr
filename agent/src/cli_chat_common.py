"""What the two CLI-exec chat models share: claude_chat_model.ClaudeChatModel and
copilot_chat_model.CopilotChatModel both drive a CLI as a per-turn subprocess exec inside the sandbox
(cli_agent_exec.run_turn), so their constructor fields, factory options, per-turn session bookkeeping,
run-event persistence and the AIDW_* identity env vars every turn carries are defined once, here.
What differs (argv, stream format, usage shape, transcript reads) stays in each provider module.

A leaf for both providers: it imports neither of them, so there is no circular import to duplicate
around (the reason the env-prefix helpers below used to exist twice). The self-check helpers at the
bottom are the cases both providers run against their own model, factory and session cache.
"""
from __future__ import annotations

import asyncio
import functools
import logging
import shlex
from collections.abc import Callable
from typing import Any, ClassVar, Literal, TypedDict

from langchain_core.callbacks import AsyncCallbackManagerForLLMRun, CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage
from langchain_core.outputs import ChatResult

from . import config, run_event_store, run_event_stream
from .cli_agent_exec import _RESUME_REJECTED_MARKERS, ResumeState, SessionCache, classify_resume
from .run_events import RunEvent, RunEventType
from .sandbox import SandboxSession

AgentMode = Literal["interactive", "plan", "autopilot", "shell"]


class ChatModelOptions(TypedDict, total=False):
    """The optional keyword arguments of every provider's get_chat_model_for_thread (and of
    chat_model's dispatcher, which forwards them unchanged): CliChatModel's optional fields, same
    names and meaning. A key left out takes the field's own default."""

    run_id: str | None
    baseline_commit: str | None
    model_name: str | None
    sandbox: SandboxSession | None
    agent_mode: AgentMode
    available_tools: list[str] | None
    excluded_tools: list[str] | None
    pre_tool_use_hook: Any | None
    mcp_servers: dict[str, Any] | None
    custom_agents: list[dict] | None
    agent: str | None
    tools: list[Any] | None
    disabled_skills: list[str] | None


class CliChatModel(BaseChatModel):
    """The shape both CLI-exec chat models share, so a caller builds either provider's model from the
    same stage/role wiring without a provider-specific branch.

    This process holds no session object open: each turn is a fresh CLI invocation, and continuity
    comes entirely from the session id the CLI itself returned on the previous turn (Claude:
    `--resume <id>`, Copilot: `--session-id <id>`), cached in the provider's own SessionCache under
    _session_key. A subclass sets session_cache and implements _llm_type, _agenerate and
    _agenerate_inner.
    """

    thread_id: str
    stage: str
    role: str
    # Task 3b (Part 2 Ruling 10): the graph's real per-run id, threaded in by the dispatcher
    # (chat_model.get_chat_model_for_thread) at construction time from whichever caller has one on
    # hand -- graph.py's draft/audit/fix call sites pass state["run_id"]; a caller this task doesn't
    # touch (e2e_nodes.py, metrics_nodes.py, ...) simply doesn't pass one, leaving this None, same
    # as before. _event_context falls back to the "unknown" sentinel only in that case, matching
    # graph.py's own `state.get("run_id", "unknown")` convention for "not available" rather than
    # inventing a second one.
    run_id: str | None = None
    # Task 5 (Part 4l): same threaded-in-by-the-dispatcher shape as run_id above, for the same
    # reason -- graph.py's draft/audit/fix call sites that already capture a real baseline_commit
    # on `state["stages"][stage_spec.key]` pass it; a caller with no such stage entry (e.g. the
    # synthetic "targeted-fix" role, or any stage whose StageSpec never sets
    # capture_baseline_commit) simply doesn't, leaving this None -- not a regression, just "this
    # turn has no baseline to diff against" (gates/write_scope_gate.py and
    # gates/remediation_gate.py already treat a None baseline_commit the same way). Read by
    # baseline_commit_env_prefix below to expose it to the sandboxed turn as AIDW_BASELINE_COMMIT.
    baseline_commit: str | None = None
    model_name: str | None = None
    # Purely a gating flag, not a live-connection selector: unlike the old Copilot SDK version
    # (which spawned a local child process when this was None), every turn of either provider
    # always execs through cli_agent_exec.run_turn, which requires a sandbox already registered for
    # thread_id regardless of this field's value. Kept only to gate the sandbox-filesystem-only
    # bits (--plugin-dir, disabled_skills): a locally-spawned (no-sandbox) process has no such
    # content to point at.
    sandbox: SandboxSession | None = None

    # Agent Plugin / write-access controls (Part A of the plugin plan): one kwarg vocabulary for
    # both providers. available_tools/excluded_tools entries are source-qualified
    # ("builtin:<name>") per copilot._mode.ToolSet's original vocabulary -- already the Copilot
    # CLI's own --available-tools/--excluded-tools shape, translated onto Claude's own flags by
    # claude_chat_model._map_tool_names -- so a call site does not need to know which provider is
    # active to build them (config.READ_ONLY_AVAILABLE_TOOLS, config.COPILOT_DISABLED_SKILLS).
    agent_mode: AgentMode = "plan"
    available_tools: list[str] | None = None
    excluded_tools: list[str] | None = None
    # Never translated into a flag -- see the logger.warning at its one use site in each
    # provider's _agenerate_inner for why (no CLI equivalent for this SDK-only hook).
    pre_tool_use_hook: Any | None = None
    mcp_servers: dict[str, Any] | None = None

    # Custom agents. On Copilot only `agent` (a name string) has a verified CLI flag
    # (--agent=<name>); custom_agents (inline ad-hoc definitions) does not -- see the logger.warning
    # at its use site in copilot_chat_model's _agenerate_inner.
    custom_agents: list[dict] | None = None
    agent: str | None = None

    # Copilot SDK terminal-tool objects. Never translated into a flag -- see the logger.warning at
    # its one use site in each provider's _agenerate_inner; structured output goes through
    # structured_output.ainvoke_structured instead (and, on Claude, ClaudeChatModel.response_schema).
    tools: list[Any] | None = None

    # Per-stage override of config.COPILOT_DISABLED_SKILLS, reused as-is -- same plugin-marketplace
    # content both CLIs load via --plugin-dir, so the same two mandate-style skills need silencing
    # on both. Claude works around it with --append-system-prompt; the verified Copilot CLI flags
    # table has no equivalent flag at all -- see the logger.warning at its use site there.
    disabled_skills: list[str] | None = None

    # This provider's own session-id + resume-state cache (the provider module's _session_cache):
    # evicting one provider's sessions must never touch the other's.
    session_cache: ClassVar[SessionCache]

    @property
    def _session_key(self) -> str:
        """The key this model's CLI session is cached under: thread, stage and role."""
        return f"{self.thread_id}:{self.stage}:{self.role}"

    def _event_context(self) -> dict[str, str]:
        """The run, session, stage and node every run event from this model's turns is filed under.
        run_id falls back to the "unknown" sentinel only for a caller not yet wired to pass one (see
        the run_id field)."""
        return {"run_id": self.run_id or "unknown", "session_id": self.thread_id, "stage": self.stage, "node": self.role}

    def _identity_env_prefix(self) -> str:
        """The identity env vars every turn of either CLI carries, whatever the role: AIDW_STAGE,
        then AIDW_RUN_ID and AIDW_BASELINE_COMMIT when known (each helper below)."""
        return stage_env_prefix(self.stage) + run_id_env_prefix(self.run_id) + baseline_commit_env_prefix(self.baseline_commit)

    def _turn_options(self, classify_event: Callable[..., list[RunEvent]]) -> dict[str, Any]:
        """run_turn's keyword options for one turn: the turn timeout (config.
        CLI_AGENT_TURN_TIMEOUT_SECONDS, read live) and the per-line classifier.

        Agent Narration Drawer feature: each JSONL line is classified the instant run_turn's own
        incremental poll loop sees it complete -- with the exact same per-line classifier the
        provider's post-turn batch path uses (its _classify_one_event), just invoked one line at a
        time. With no results_by_tool_use_id, a tool_use streamed before its tool_result line arrives
        gets no result/is_error, permanently -- see Claude's _classify_one_event docstring for why
        that is an accepted trade-off, not an oversight."""
        return {
            "timeout_seconds": config.CLI_AGENT_TURN_TIMEOUT_SECONDS,
            "classify_line": functools.partial(classify_event, **self._event_context()),
        }

    def _record_failed_resume(self, session_id: str | None, result: Any) -> None:
        """A failed turn's resume state, recorded before its raise (each provider's empty-stdout and
        nonzero-exit guards): "rejected" when the CLI's output carries a resume-rejection marker,
        else "unknown". No-op when no session was being resumed."""
        if session_id:
            combined_text = f"{result.stdout} {result.stderr}"
            rejected = any(marker in combined_text.lower() for marker in _RESUME_REJECTED_MARKERS)
            self.session_cache.record_resume_state(self._session_key, "rejected" if rejected else "unknown")

    def _classify_turn_resume(
        self, session_id: str | None, new_session_id: str | None, is_error: bool, final: dict[str, Any],
    ) -> ResumeState | None:
        """Phase E audit C-2: this turn's resume continuity, classified from what was actually
        observed -- None when no resume was requested (a fresh session's first turn makes no
        continuity claim) -- recorded in the session cache and logged when "unknown". See
        cli_agent_exec.classify_resume for the tri-state rule and the real experiment it is built
        from. Each provider calls this before its is_error raise so the message can carry it."""
        resume_state = classify_resume(
            session_id, new_session_id, is_error, str(final.get("result") or ""), _RESUME_REJECTED_MARKERS,
        )
        if resume_state is not None:
            self.session_cache.record_resume_state(self._session_key, resume_state)
            if resume_state == "unknown":
                logging.getLogger(type(self).__module__).warning(
                    "resume continuity for session %r at %r is UNKNOWN this turn (requested=%r "
                    "returned=%r is_error=%s) -- never assumed continuous without a matching id",
                    session_id, self._session_key, session_id, new_session_id, is_error,
                )
        return resume_state

    async def _persist_intermediate_events(
        self, translate: Callable[..., list[RunEvent]], events: list[dict[str, Any]], result: Any,
    ) -> None:
        """Every intermediate line of the turn not already streamed live (all of `events` except the
        terminal result line), translated by the provider's `translate`, batch-appended in ONE
        round trip (run_event_store.append_events), then emitted live one by one (emit_live is an
        in-process custom-event dispatch, not a DB write). Both calls fail soft internally.

        Agent Narration Drawer feature: result.streamed_line_count checkpoints how many of these
        lines run_turn's own incremental poll loop already classified, persisted and emitted during
        the turn (_turn_options' classifier) -- slicing from that index avoids double-persisting or
        double-emitting anything streaming already handled. A no-op slice (events[:-1]) whenever
        streaming covered everything except the always-excluded terminal line, the normal case."""
        translated_events = translate(events[result.streamed_line_count:-1], **self._event_context())
        if translated_events:
            translated_events = await run_event_store.append_events(translated_events)
            for translated_event in translated_events:
                await run_event_stream.emit_live(translated_event)

    async def _resend_in_full(
        self,
        messages: list[BaseMessage],
        session_id: str | None,
        new_session_id: str | None,
        stop: list[str] | None = None,
        run_manager: AsyncCallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        """A trimmed retry prompt that landed on a session other than the resumed one, re-sent once,
        in full, on a fresh session. A trimmed prompt only makes sense in the session that already
        holds the rest; real resume rejections are loud (the CLI exits nonzero), so this guards the
        never-observed silent fresh start. Can't loop: close_session drops the id, so the re-send has
        nothing to trim against."""
        logging.getLogger(type(self).__module__).warning(
            "%s: trimmed retry prompt landed on session %r, not the resumed %r -- re-sending the "
            "full prompt on a fresh session", self._session_key, new_session_id, session_id,
        )
        self.session_cache.close_session(self.thread_id, self.stage, self.role)
        return await self._agenerate_inner(messages, stop=stop, run_manager=run_manager, **kwargs)

    async def _agenerate_inner(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: AsyncCallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        """One CLI turn in the thread's sandbox -- each provider implements its own."""
        raise NotImplementedError

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        """Synchronous entry point LangChain requires: runs the async turn (_agenerate) to completion."""
        return asyncio.run(self._agenerate(messages, stop=stop, run_manager=None, **kwargs))


def stage_env_prefix(stage: str) -> str:
    """Shell env-var prefix `"AIDW_STAGE=<stage> "`, unconditional -- unlike each provider's
    `_required_skills_env_prefix`/`_full_read_env_prefix`, this is set on EVERY turn, regardless of
    role, because "which stage is this" is true independent of draft/audit.

    Root-caused 2026-09-19 (income-investor session 5c555dac): sandbox-image/hooks/
    check-citation-drop-stop.mjs's own header claimed "a turn for any OTHER stage simply never has
    .ai-dev-workflow/spec/draft-specification.json to find" -- false. That file is a scratch
    sketchpad that OUTLIVES specification's own approval for the rest of the ticket, so plan's own
    draft/audit turns have it sitting right there in the working directory too, readable (and, via
    a write-scope violation logged the same run, even briefly writable) by a session that has no
    business examining it. Worse: that hook's citation-drop heuristic is a FALSE POSITIVE by
    construction on any approved GREENFIELD specification once the ledger is populated -- every
    entry legitimately carries `existing_us_id: null`/`existing_ac_id: null` (nothing was
    pre-existing to cite), which the hook cannot distinguish from a genuine mass citation-drop.
    Confirmed live: this fired FOUR TIMES across plan's own draft turn, over content plan never
    touches, and the model's fourth attempt to satisfy it degraded into a prose explanation instead
    of the required JSON response, crashing structured_output.ainvoke_structured's own JSON parse
    and taking the whole run down uncaught (session 5c555dac, run c-lap-2's own draft-6941ef8f-1).

    This env var is the general fix: any Stop hook whose own check only makes sense for ONE stage
    must gate on `AIDW_STAGE`, not infer scope from file existence -- a scratch file's presence
    proves only that SOME earlier stage wrote it, never which stage is running now.
    """
    return f"AIDW_STAGE={shlex.quote(stage)} "


def run_id_env_prefix(run_id: str | None) -> str:
    """Shell env-var prefix `"AIDW_RUN_ID=<run_id> "`, same unconditional-every-turn treatment as
    stage_env_prefix above -- Task 5 (Part 4l): exposes this run's id (CliChatModel.run_id) to the
    sandboxed turn, so later Stop hooks (Tasks 11-14) can key a deterministic check to the current
    run without the host having to teach them anything new about it.

    Returns "" when run_id is None (an older call site that doesn't thread one through yet) --
    omitted entirely rather than a literal "AIDW_RUN_ID=None " a Stop hook could mistake for a real
    id.
    """
    if not run_id:
        return ""
    return f"AIDW_RUN_ID={shlex.quote(run_id)} "


def baseline_commit_env_prefix(baseline_commit: str | None) -> str:
    """Shell env-var prefix `"AIDW_BASELINE_COMMIT=<sha> "`, same unconditional-every-turn
    treatment as stage_env_prefix above -- Task 5 (Part 4l): exposes the stage's captured baseline
    commit (CliChatModel.baseline_commit) so a later Stop hook (one of Tasks 11-14) can diff the
    sandbox's current tree against it directly, the same reference point gates/write_scope_gate.py
    and gates/remediation_gate.py already diff against host-side.

    Returns "" when baseline_commit is None -- most stages never capture one
    (StageSpec.capture_baseline_commit defaults to False), and both gate modules above already
    treat a None baseline_commit as "nothing to diff against, nothing to flag." Omitting the var
    entirely (rather than setting it to "") keeps a Stop hook's own `if (!process.env.
    AIDW_BASELINE_COMMIT)` check working the same way for "not captured" either way, without it
    ever reading an empty string as a valid (if odd) git ref.
    """
    if not baseline_commit:
        return ""
    return f"AIDW_BASELINE_COMMIT={shlex.quote(baseline_commit)} "


# A long base64-shaped fake-secret-looking token for the redaction self-checks: 52 chars,
# comfortably over redaction's 40-char floor.
DEMO_SECRET = "ghp_" + "x1Y2z3" * 8


def check_session_cache(cache: SessionCache) -> None:
    """Self-check, run by each provider against its own cache: one thread's dead sandbox evicts only
    its own cached CLI sessions and resume states, never another thread's; close_session drops one
    key; a REJECTED classification drops the cached id and a fresh id clears the stale verdict."""
    session_ids, resume_states = cache.session_ids, cache.resume_states
    doomed, survivor = "thread-doomed", "thread-survivor"
    for thread in (doomed, survivor):
        for suffix in ("specification:draft", "plan:audit"):
            session_ids[f"{thread}:{suffix}"] = f"sess-{thread}-{suffix}"
            # Phase E audit C-2: resume_states must mirror session_ids' own eviction shape --
            # seeded here so every eviction below is proven to clear BOTH dicts.
            resume_states[f"{thread}:{suffix}"] = "unknown"

    cache.forget_thread_sessions(doomed)
    assert not [k for k in session_ids if k.startswith(f"{doomed}:")], "doomed sessions survived"
    assert len([k for k in session_ids if k.startswith(f"{survivor}:")]) == 2, "evicted the wrong thread"
    assert not [k for k in resume_states if k.startswith(f"{doomed}:")], "doomed resume_states survived"
    assert len([k for k in resume_states if k.startswith(f"{survivor}:")]) == 2, (
        "forget_thread_sessions evicted the wrong thread's resume_states"
    )
    cache.forget_thread_sessions("never-existed")  # must not raise

    cache.close_session(survivor, "specification", "draft")
    assert cache.get_session_id(survivor, "specification", "draft") is None, "close_session did not evict"
    assert cache.get_session_id(survivor, "plan", "audit") is not None, "close_session evicted the wrong key"
    assert cache.get_resume_state(survivor, "specification", "draft") is None, "close_session did not evict resume_state"
    assert cache.get_resume_state(survivor, "plan", "audit") == "unknown", "close_session evicted the wrong resume_state key"

    cache.forget_thread_sessions(survivor)  # what chat_model.close_thread_session does on run end
    assert not [k for k in session_ids if k.startswith(f"{survivor}:")], "close_thread_session did not evict"
    assert not [k for k in resume_states if k.startswith(f"{survivor}:")], (
        "close_thread_session did not evict resume_states"
    )
    assert cache.get_resume_state("thread-never-seen", "x", "y") is None, "an unseen key must report None, not raise"
    _check_rejected_resume_pins(cache)


def _check_rejected_resume_pins(cache: SessionCache) -> None:
    """check_session_cache, continued -- Phase E review (Important 1) and its residual, pinned
    directly against the real functions _agenerate_inner calls, not a re-derived tautology."""
    session_ids, resume_states = cache.session_ids, cache.resume_states
    # A REJECTED classification must drop the cached session id outright.
    pin_key = "pin-thread:pin-stage:draft"
    session_ids[pin_key] = "dead-session-id"
    cache.record_resume_state(pin_key, "rejected")
    assert pin_key not in session_ids, "a REJECTED classification must drop the cached session id"
    assert resume_states[pin_key] == "rejected"

    # Every OTHER classification must leave a good cached id alone -- REJECTED is the only one
    # that drops it.
    session_ids[pin_key] = "still-good-session-id"
    harmless_states: tuple[ResumeState, ...] = ("unknown", "resumed")
    for harmless_state in harmless_states:
        cache.record_resume_state(pin_key, harmless_state)
        assert session_ids[pin_key] == "still-good-session-id", (
            f"{harmless_state!r} must NOT drop the cached session id, only 'rejected' does"
        )
    resume_states.pop(pin_key, None)
    session_ids.pop(pin_key, None)

    # Residual: rejected -> pop -> the very next turn requests no resume (classify_resume(None, ...)
    # returns None by contract) -> cache_session_id must still clear the stale "rejected" verdict
    # when it caches the fresh, unrelated new id, even though record_resume_state itself never ran
    # this turn (resume_state is None, not "rejected").
    session_ids[pin_key] = "dead-session-id"
    cache.record_resume_state(pin_key, "rejected")
    assert pin_key not in session_ids and resume_states[pin_key] == "rejected"  # pre-condition

    fresh_new_id = "brand-new-unrelated-session-id"
    cache.cache_session_id(pin_key, fresh_new_id, None)  # None: no resume was requested this turn
    assert session_ids[pin_key] == fresh_new_id
    assert pin_key not in resume_states, (
        "a stale 'rejected' verdict from the OLD id must not survive to mislabel the fresh new id"
    )
    resume_states.pop(pin_key, None)
    session_ids.pop(pin_key, None)


def check_redacted_capture(
    translate: Callable[..., list[RunEvent]],
    tool_call_events: list[dict[str, Any]],
    narration_events: list[dict[str, Any]],
) -> None:
    """Self-check, Task 5 (Part 2 run-visibility) and Phase E audit finding 3, run by each provider
    with its own translator: DEMO_SECRET inside a tool call (`tool_call_events`) and inside the
    model's own narration (`narration_events`) must not survive into either sink a translated
    RunEvent reaches -- the JSON text run_event_store.append_event would INSERT (mirrored via
    json.dumps; append_event itself needs a live DB pool these self-checks never open) and the dict
    run_event_stream.emit_live dispatches live (_json_safe_payload is pure, called directly)."""
    import json

    context = {"run_id": "run-secret", "session_id": "thread-secret", "stage": "specification", "node": "draft"}
    secret_translated = translate(tool_call_events, **context)
    assert len(secret_translated) == 1, secret_translated
    secret_event = secret_translated[0]
    assert DEMO_SECRET not in (secret_event.summary or ""), "token leaked into summary"
    stored_json = json.dumps(secret_event.payload)
    assert DEMO_SECRET not in stored_json, f"token leaked into the JSON the DB would store: {stored_json}"
    assert "<redacted>" in stored_json, "payload was not actually scrubbed, just happened to omit the field"
    emitted_json = json.dumps(run_event_stream._json_safe_payload(secret_event))
    assert DEMO_SECRET not in emitted_json, f"token leaked into the dict emit_live dispatches live: {emitted_json}"

    secret_reasoning_translated = translate(narration_events, **context)
    assert len(secret_reasoning_translated) == 1, secret_reasoning_translated
    secret_reasoning_event = secret_reasoning_translated[0]
    assert secret_reasoning_event.type is RunEventType.REASONING
    assert DEMO_SECRET not in (secret_reasoning_event.summary or ""), "token leaked into REASONING summary"
    reasoning_stored_json = json.dumps(secret_reasoning_event.payload)
    assert DEMO_SECRET not in reasoning_stored_json, f"token leaked into REASONING payload: {reasoning_stored_json}"
    assert "<redacted>" in reasoning_stored_json, "REASONING payload was not actually scrubbed"


def check_run_id_threading(factory: Callable[..., CliChatModel]) -> None:
    """Self-check, Task 5 (Part 4l), run by each provider with its own get_chat_model_for_thread:
    baseline_commit threads through the constructor the same way run_id does -- additive, not a
    replacement, so both thread through independently -- and AIDW_STAGE's own position/format in the
    composed command prefix is unchanged by the two prefixes spliced in right after it."""
    both_known = factory("t", "s", "r", run_id="run-real-123", baseline_commit="abc123def")
    assert both_known.run_id == "run-real-123" and both_known.baseline_commit == "abc123def", (
        "run_id and baseline_commit must both thread through the constructor when both are known"
    )
    neither_known = factory("t", "s", "r")
    assert neither_known.run_id is None and neither_known.baseline_commit is None, (
        "omitting both must leave both None, exactly like omitting run_id alone already did"
    )
    composed = (
        stage_env_prefix(both_known.stage)
        + run_id_env_prefix(both_known.run_id)
        + baseline_commit_env_prefix(both_known.baseline_commit)
    )
    assert composed == "AIDW_STAGE=s AIDW_RUN_ID=run-real-123 AIDW_BASELINE_COMMIT=abc123def ", (
        f"unexpected composed env prefix: {composed!r}"
    )
    composed_neither = (
        stage_env_prefix(neither_known.stage)
        + run_id_env_prefix(neither_known.run_id)
        + baseline_commit_env_prefix(neither_known.baseline_commit)
    )
    assert composed_neither == "AIDW_STAGE=s ", (
        "with neither run_id nor baseline_commit known, AIDW_STAGE's own prefix must be emitted "
        f"exactly as before (unchanged), with nothing appended: {composed_neither!r}"
    )


def drive_structured_demo(model: BaseChatModel, module: str, fake_run_turn: Callable[..., Any]) -> None:
    """Self-check helper both providers' end-to-end retry cases share: one ainvoke_structured call on
    `model` for a spec-sized prompt, with `module`'s run_turn replaced by `fake_run_turn` and no
    sandbox provider; asserts the parsed reply is {"ok": true}."""
    from unittest.mock import patch

    from langchain_core.messages import HumanMessage, SystemMessage
    from pydantic import BaseModel

    from .structured_output import ainvoke_structured

    class _DemoReply(BaseModel):
        """The minimal structured reply the turn cases parse."""
        ok: bool

    spec_messages = [SystemMessage(content="BIG-SPEC body"), HumanMessage(content="write the thing")]
    with patch(f"{module}.run_turn", fake_run_turn), patch(f"{module}.get_sandbox_provider", lambda: None):
        parsed = asyncio.run(ainvoke_structured(model, spec_messages, _DemoReply))
    assert parsed.ok is True


def _demo() -> None:
    """Self-check of the pure env-prefix helpers (the model, factory and cache cases run from each
    provider's own self-check, against that provider)."""
    # stage_env_prefix: unconditional -- every stage, every role, no gating at all. Root-caused
    # 2026-09-19: check-citation-drop-stop.mjs fired during PLAN's own turn over specification
    # content plan never touches, because it inferred stage from a scratch file's mere presence
    # instead of being told directly.
    assert stage_env_prefix("specification") == "AIDW_STAGE=specification "
    assert stage_env_prefix("plan") == "AIDW_STAGE=plan "
    # Task 5 (Part 4l): same unconditional shape, but each omits its var entirely (not
    # "=None"/"=") when the value isn't known, since most call sites still don't have one on hand.
    assert run_id_env_prefix("run-real-123") == "AIDW_RUN_ID=run-real-123 "
    assert run_id_env_prefix(None) == "", "no run_id known -- must omit the var, not emit 'None'"
    assert baseline_commit_env_prefix("abc123def") == "AIDW_BASELINE_COMMIT=abc123def "
    assert baseline_commit_env_prefix(None) == "", (
        "most stages never capture a baseline_commit -- must omit the var, matching how "
        "gates/write_scope_gate.py and gates/remediation_gate.py already treat None as 'nothing "
        "to diff against'"
    )
    print("cli_chat_common self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
