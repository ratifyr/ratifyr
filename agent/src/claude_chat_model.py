"""LangChain chat-model adapter backed by the Claude Code CLI, run as a per-turn subprocess exec
inside the sandbox (cli_agent_exec.py's module docstring covers the shared runner both provider
modules build on).

Unlike copilot_chat_model.py's CopilotChatModel, which holds a live SDK session -- a persistent
TCP-connected object this process keeps open across turns -- there is no client or connection
object here: the CLI itself is stateless between invocations, and the whole of a session's state
is the CLI's own `session_id` string, threaded back in via `--resume` on every turn after the
first. That is why session eviction (chat_model's close_thread_session, forget_thread_sessions and
close_session, on this module's _session_cache) is a pure dict pop rather than the async
disconnect/client-close dance Copilot's equivalents perform -- there is nothing live to close.

Full-authority mode is achieved differently too: Copilot pauses for a permission-request callback
unless one auto-approves every call; the Claude CLI has no such callback, so write access is
controlled entirely by --permission-mode, derived from `agent_mode` on every turn.

This module deliberately imports nothing from the `copilot` package. The kwarg vocabulary below
matches CopilotChatModel's field NAMES (so a caller can build either provider's model from the
same stage/role wiring without a provider-specific branch), but not its SDK-specific field TYPES
-- copilot_chat_model.py is itself slated to drop its own `from copilot import ...` lines once it
is rewritten onto this same CLI-exec shape, so this module reaching into that package for types
would only add a dependency everything else here is in the process of removing.

Update (task-4-report.md, Part 2 Task 4): `claude --help`, checked against the then-pinned CLI
version (2.1.126; the Dockerfile's `ARG CLAUDE_CODE_CLI_VERSION` has since moved to 2.1.241 --
2026-08-24, for the bundled built-in skills -- and every contract point below must be re-verified
against a rebuilt image whenever that pin moves), documents a third `--output-format` value beyond
the plain "text"/"json" this module used until now: "stream-json" ("realtime streaming"), gated
further by `--include-partial-messages`/`--include-hook-events` (both "only works with
--output-format=stream-json"). A real, disclosed, minimal verification call against this exact
pinned version (one turn, `--model haiku`, prompt "Use the Bash tool to run exactly this command:
echo hello-verify. Then stop, do nothing else.", run in an isolated scratch directory outside this
repo, `--permission-mode bypassPermissions --no-session-persistence`) confirmed three things
`--help`'s own text does not state: (1) `-p --output-format stream-json` fails outright ("Error:
When using --print, --output-format=stream-json requires --verbose") unless `--verbose` is also
passed -- an undocumented required companion flag, caught for free by a first attempt that failed
client-side before anything was actually spent; (2) with `--verbose` added, the CLI emits genuine
multi-line NDJSON to stdout -- the same "many small JSON objects, last one result-shaped" contract
this module already knew Copilot's (confusingly-also-named) `--output-format json` has (see
copilot_chat_model.py), not the single terminal object plain `--output-format json` gives Claude;
(3) the real captured assistant-message tool-call line is the same envelope this module's own
read_skill_invocations below already treats as CONFIRMED REAL from a real on-disk transcript
(`{"type": "assistant", "message": {"content": [{"type": "tool_use", "id": ..., "name": ...,
"input": ...}]}}`), plus a matching `{"type": "user", "message": {"content": [{"type":
"tool_result", "tool_use_id": ..., "content": ..., "is_error": ...}]}}` line -- two
independently-derived pieces of evidence in this exact codebase now agree on one real shape, not
one inference standing alone. Full transcript, real cost (a few cents against the operator's own
`claude.ai` team-subscription seat, not a separate API key -- see task-4-report.md), and credential
disclosure: task-4-report.md. This is why `_agenerate_inner` below now parses stdout as NDJSON
(`_parse_claude_jsonl`) and reads the terminal line's fields (is_error/result/session_id/usage/
total_cost_usd -- same key names as before, just read from `events[-1]` instead of the one parsed
object) instead of `json.loads(result.stdout)` directly. Unlike Copilot's Task 3 (where the
multi-line shape was already the design from day one and only ADDING intermediate-line handling
was in scope), switching Claude's own output format to get tool-call granularity necessarily
changes how the final line is parsed too -- the old single-object code would otherwise crash
outright (`json.JSONDecodeError: Extra data`) against genuinely multi-line stdout.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import json
import logging
import os
import shlex
import uuid
from collections.abc import Iterable, Iterator
from typing import Any, ClassVar, Unpack

from langchain_core.callbacks import AsyncCallbackManagerForLLMRun
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import BaseModel, PrivateAttr

from . import cli_chat_common, config
from . import telemetry
from .full_read_checks import _covers_whole_file
from .session_roles import role_matches
from .cli_chat_common import ChatModelOptions, CliChatModel
from .cli_agent_exec import (
    _SCRATCH_DIR,
    AGENT_SCRATCH_DIR,
    ResumeState,
    SessionCache,
    flatten_messages_to_prompt,
    merge_usage,
    parse_jsonl_line,
    run_turn,
    write_scratch_file,
)
from .prompt_loader import load_prompt
from ratifyr_report.redaction import redact_text, redact_value
from .run_events import RunEvent, RunEventType
from .sandbox import SandboxProvider, get_sandbox_provider, is_expected_missing_file
from .tool_grant import grant_env_prefix

logger = logging.getLogger(__name__)

# Shared session-id + resume-state cache (cli_agent_exec.SessionCache -- see its docstring for the
# keying, eviction, and Phase E audit C-2 tri-state rules both providers used to duplicate here).
# This module's own instance, never shared with copilot_chat_model's: evicting one provider's
# sessions must not touch the other's. The two dict aliases below are the SAME objects as the
# cache's own (not copies) -- chat_model._demo and this module's _demo reach them by these names.
_session_cache = SessionCache("Claude")
_session_ids = _session_cache.session_ids
_resume_states = _session_cache.resume_states


# Copilot and Claude ship disjoint tool vocabularies, so a caller's available_tools/excluded_tools
# list -- written once, in Copilot's own "builtin:<name>" vocabulary (config.
# READ_ONLY_AVAILABLE_TOOLS) -- needs translating rather than passing through unchanged. Two
# Copilot names collapse onto Claude's single "Edit" tool (apply_patch and edit are the same
# operation under different Copilot-internal names); builtin:task_complete and builtin:ask_user are
# Copilot-native turn-control concepts with no Claude CLI tool at all.
_TOOL_NAME_MAP: dict[str, str] = {
    "builtin:view": "Read",
    "builtin:grep": "Grep",
    "builtin:glob": "Glob",
    "builtin:edit": "Edit",
    "builtin:create": "Write",
    "builtin:apply_patch": "Edit",
    "builtin:bash": "Bash",
    "builtin:skill": "Skill",
    # Claude's subagent-launch tool. Without this entry, any stage allowlist naming it was
    # silently dropped by _map_tool_names, so prompts that mandate subagent use
    # (subagent-driven-development, dispatching-parallel-agents, the code-simplifier agent)
    # instructed the model to use a tool the --tools flag had stripped -- a real dangling-mandate
    # bug found in the 2026-08-24 plan audit, not a new capability. "Agent", not "Task": a live
    # 2.1.241 container spike's transcript records the launch as
    # {"type":"tool_use","name":"Agent","input":{"subagent_type":...}} -- read_skill_invocations
    # accepts both spellings defensively, but the --tools grant must use the real name.
    "builtin:task": "Agent",
}

# Claude Code's project-transcript directory name is every non-alphanumeric character of the
# turn's cwd replaced with "-". Every turn in this pipeline execs with cwd /workspace/repo (sandbox
# providers always `exec -w /workspace/repo` -- see local_docker.py's WORKSPACE_DIR_IN_CONTAINER),
# so the slug is a fixed string here, not something to compute per-thread. Confirmed against a
# real local transcript during this plan's own prep AND, since then, byte-for-byte against a real
# Linux container run -- no longer the unverified guess task-2-brief.md originally flagged it as.
# read_skill_invocations still fails open (returns None) on any read failure regardless, the same
# "unverifiable" contract gates/skill_gate.py already relies on for Copilot -- kept as a defensive
# backstop, not because this path is expected to drift. The CLI runs as the agent user (Auth Phase
# 3a), so its home -- and every transcript -- is /home/agent's, read back as `agent:verify` (R7).
_CLAUDE_PROJECTS_DIR = "/home/agent/.claude/projects/-workspace-repo"


# config.READ_ONLY_AVAILABLE_TOOLS permanently includes these two Copilot-native turn-control
# concepts (builtin:task_complete, builtin:ask_user), which have no Claude CLI tool at all and
# never will -- every caller that reuses that shared allowlist hits them on literally every turn
# under AGENT_PROVIDER=claude. _map_tool_names logs these at debug rather than warning so a
# genuinely unexpected unmapped name -- a caller typo, a new Copilot tool this map hasn't caught
# up to -- still stands out instead of drowning in expected, permanent noise.
_KNOWN_PERMANENTLY_UNMAPPED = {"builtin:task_complete", "builtin:ask_user"}


def _map_tool_names(names: list[str]) -> list[str]:
    """Translate a Copilot-vocabulary tool list to Claude CLI tool names, de-duped, in order.

    Unmapped entries are dropped rather than raised or silently kept -- passing an unrecognized
    name straight through to --tools/--disallowedTools would either be rejected by the CLI or
    silently ignored by it, and a caller reusing a read-only allowlist across both providers needs
    to know its allowlist just got narrower on this one, not fail outright over a tool that was
    never a real Claude concept to begin with. Logged at warning for a genuinely unexpected name,
    at debug for the two names in _KNOWN_PERMANENTLY_UNMAPPED above (expected on every turn, not a
    caller mistake).
    """
    mapped: list[str] = []
    unmapped: list[str] = []
    unexpected: list[str] = []
    for name in names:
        claude_name = _TOOL_NAME_MAP.get(name)
        if claude_name is None:
            unmapped.append(name)
            if name not in _KNOWN_PERMANENTLY_UNMAPPED:
                unexpected.append(name)
        elif claude_name not in mapped:
            mapped.append(claude_name)
    if unexpected:
        logger.warning("no Claude tool-name mapping for %s -- dropped from this turn's tool list", unexpected)
    elif unmapped:
        logger.debug("no Claude tool-name mapping for %s -- dropped from this turn's tool list", unmapped)
    return mapped


# Extensions for the real attachment mimeTypes RequirementsView.tsx's useAttachments config can
# actually produce (accept: "image/*,application/pdf,.doc,.docx,.txt,.md" -- part-3-attachments-
# research-notes.md section 3/6) -- not a general mimeType->extension table, just enough for what
# this pipeline's one real attachment source sends today. An unrecognized mimeType falls back to
# ".bin" in _prepare_attachment below rather than growing this table speculatively.
_ATTACHMENT_EXT_BY_MIME: dict[str, str] = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "application/pdf": ".pdf",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
}


def _prepare_attachment(item: dict[str, Any], index: int, scratch_prefix: str) -> tuple[str, bytes, str] | None:
    """Decide whether one non-text AG-UI InputContent dict is a real, decodable attachment, and if
    so, its scratch-file path, decoded bytes, and the prompt-text line that will reference it.

    Only handles `source.type == "data"` (base64 inline) -- confirmed (part-3-attachments-
    research-notes.md section 1/3) as the only shape RequirementsView.tsx's useAttachments
    actually produces today, since no onUpload backend is configured. A `source.type == "url"`
    part, the theoretical `type == "binary"` union member, or an undecodable/malformed payload
    all return None -- dropped with a warning by the caller, same as every non-text part was
    before this function existed, not guessed at.

    Pure (no I/O) on purpose: the one caller (_messages_to_prompt) does the actual scratch-file
    write, so this half stays unit-testable in _demo() without a live sandbox, matching this
    module's and cli_agent_exec.py's existing "pure half only" self-check convention.

    The returned label tells the model to read the file rather than embedding the bytes in the
    prompt text itself -- confirmed empirically (task-13) against the real pinned `claude` CLI
    that this is what actually works: `--file` requires a CLAUDE_CODE_SESSION_ACCESS_TOKEN this
    pipeline has no reason to provision ("Error: Session token required for file downloads"), and
    an inline base64 image block over `--input-format stream-json` reaches the model with no
    visual content at all (its own transcript showed it reasoning "I need... a file path" and
    asking for one) -- but a real local path mentioned in plain prompt text is exactly what
    Claude Code's own built-in Read tool (already unrestricted for this stage/role, see
    config.READ_ONLY_AVAILABLE_TOOLS's "builtin:view" -> "Read" mapping) already knows how to open,
    images included, with zero new CLI flags and zero new credentials.
    """
    source = item.get("source")
    if not isinstance(source, dict) or source.get("type") != "data":
        return None
    value = source.get("value")
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None

    ext = _ATTACHMENT_EXT_BY_MIME.get(source.get("mimeType", ""), ".bin")
    path = f"{scratch_prefix}.attach{index}{ext}"
    metadata = item.get("metadata")
    filename = metadata.get("filename") if isinstance(metadata, dict) else None
    kind = item.get("type") if isinstance(item.get("type"), str) else "file"
    described = f'{kind} "{filename}"' if filename else kind
    label = f"[Attached {described} -- read the file at {path} to see its contents.]"
    return path, raw, label


async def _messages_to_prompt(
    provider: SandboxProvider, thread_id: str, scratch_prefix: str, messages: list[BaseMessage]
) -> str:
    """Flatten a LangChain message list into a single Claude CLI prompt string.

    The text-flatten core is cli_agent_exec.flatten_messages_to_prompt, shared with
    copilot_chat_model._messages_to_prompt (SystemMessage gets an "Instructions:" prefix,
    everything else passes through verbatim, parts joined with a blank line). Unlike that provider
    (which drops all multimodal content -- no confirmed CLI mechanism exists for Copilot, Ruling
    9), a real non-text attachment part here is first decoded and written to its own file under
    `scratch_prefix` -- an AGENT_SCRATCH_DIR prefix, written as the agent, since the CLI (the agent
    user) opens it by path; the caller removes them after the turn -- then replaced
    with a text part referencing that path -- see _prepare_attachment's docstring for why a path
    reference, not a CLI flag, is what actually works. Only a part _prepare_attachment recognizes
    gets this treatment; anything else (a `source.type == "url"` part, the theoretical `binary`
    union member, an undecodable payload) is left for the shared flattener to drop with a warning,
    exactly as before.
    """
    processed: list[BaseMessage] = []
    attachment_index = 0
    for message in messages:
        content = message.content
        if isinstance(content, list):
            new_content: list[Any] = []
            for item in content:
                if isinstance(item, dict) and item.get("type") == "text":
                    new_content.append(item)
                    continue
                attachment_index += 1
                prepared = _prepare_attachment(item, attachment_index, scratch_prefix) if isinstance(item, dict) else None
                if prepared is None:
                    new_content.append(item)  # not a decodable attachment -- the flattener drops it with a warning
                    continue
                path, raw, label = prepared
                await write_scratch_file(provider, thread_id, path, raw, runs_as="agent")
                new_content.append({"type": "text", "text": label})
            message = message.model_copy(update={"content": new_content})
        processed.append(message)
    return flatten_messages_to_prompt(
        processed,
        "dropped %d non-text content part(s) -- not a decodable data-sourced "
        "attachment (url-sourced or malformed)",
    )


def _init_session_id(partial_stdout: str) -> str | None:
    """session_id from the stream-json `system`/`init` line of a (possibly truncated) turn's
    stdout -- emitted at turn start, so present even when the turn was killed long before its
    result line. None when no such line parsed."""
    for event in _parse_claude_jsonl(partial_stdout or ""):
        if event.get("type") == "system" and event.get("subtype") == "init" and event.get("session_id"):
            return str(event["session_id"])
    return None


def _parse_claude_jsonl(stdout: str) -> list[dict[str, Any]]:
    """Parse `claude -p --output-format stream-json --verbose`'s NDJSON stdout into a list of
    per-line event dicts, one dict per line.

    Mirrors copilot_chat_model._parse_copilot_jsonl's defensive per-line parsing exactly (each
    line parsed independently, so one malformed/non-JSON line cannot crash the whole turn -- it is
    simply skipped; only dict-shaped lines are kept). Does NOT need that function's other half
    (its defensive "scan every line for session_id" trick, worked around there because Copilot's
    real casing turned out broken): task-4-report.md confirmed real that Claude's own session_id
    appears, under a consistent key name, directly on the terminal `type: "result"` line -- the
    same line every existing caller already treats as authoritative for is_error/result/usage/
    total_cost_usd. The caller (_agenerate_inner) is what decides `events[-1]` is that line; this
    function only parses.
    """
    # Line parsing itself is now the shared cli_agent_exec.parse_jsonl_line (Agent Narration
    # Drawer feature) -- the incremental streaming path in run_turn applies the exact same rule,
    # so TurnResult.streamed_line_count (a plain index into this function's own returned list)
    # stays meaningful for both.
    events: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        parsed_line = parse_jsonl_line(line)
        if parsed_line is not None:
            events.append(parsed_line)
    return events


def _assistant_texts(events: list[dict[str, Any]]) -> list[str]:
    """Every non-empty text block this turn's own model sent after the turn's last tool call, in
    order.

    The `result` line carries only the LAST one. When background-task chatter follows the reply,
    the reply survives only here: in run fcc2431f's remediation draft a wait loop timed out after
    the JSON report, the CLI re-invoked the model, and its one prose line became the result.
    structured_output.ainvoke_structured falls back to these texts. A text with any tool call
    after it (the model's or a subagent's) is dropped: that later work may have made it stale. A
    subagent's text (its line carries a `parent_tool_use_id`) is not this model's reply, so it is
    left out.
    """
    texts: list[str] = []
    for event in events:
        if event.get("type") == "tool_progress":
            texts.clear()  # tool work still running after the reply can change files: stale too
            continue
        message = event.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if event.get("type") != "assistant" or not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use":
                texts.clear()
            elif (
                block.get("type") == "text" and not event.get("parent_tool_use_id")
                and isinstance(block.get("text"), str) and block["text"]
            ):
                texts.append(block["text"])
    return texts


_REASONING_HEAD_CHARS = 160


def _classify_one_event(
    raw_event: dict[str, Any],
    *,
    run_id: str,
    session_id: str,
    stage: str,
    node: str,
    results_by_tool_use_id: dict[str, dict[str, Any]] | None = None,
) -> list[RunEvent]:
    """Classify ONE already-parsed Claude JSONL line into zero or more RunEvents.

    Extracted from _translate_intermediate_events' own per-line loop body (Agent Narration Drawer
    feature) so cli_agent_exec.run_turn's incremental streaming path can classify a single line the
    instant it arrives, while _translate_intermediate_events itself stays a two-pass batch wrapper
    (build the full tool_use/tool_result correlation lookup first, THEN classify every line against
    it) -- see that function's own docstring below for the full behavioral contract this preserves
    unchanged for the batch/legacy path.

    results_by_tool_use_id is the SAME correlation lookup _translate_intermediate_events builds
    from the WHOLE batch before ever calling this function -- passed through unchanged there. None
    (the live/incremental call site's own choice, cli_agent_exec.claude_chat_model's classify_line
    closure) means no lookup exists yet: a tool_use streamed before its matching tool_result line
    has arrived simply gets no result/is_error in its payload, PERMANENTLY (persistence here is a
    one-shot insert, never updated later once a result does arrive) -- an accepted, documented
    trade-off (Agent Narration Drawer design), invisible to a drawer that never renders raw tool
    results/arguments in the first place. A future consumer of dbo.run_events that DOES need this
    field on live-streamed rows would need a tool_use_id -> seq backfill mechanism this deliberately
    does not build, since nothing today needs it.
    """
    lookup = results_by_tool_use_id or {}
    message = raw_event.get("message")
    if not isinstance(message, dict):
        return []
    content = message.get("content")
    if not isinstance(content, list):
        return []

    events: list[RunEvent] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        block_type = block.get("type")

        if block_type in ("thinking", "text"):
            event = _reasoning_event(block, block_type, run_id=run_id, session_id=session_id, stage=stage, node=node)
            if event is not None:
                events.append(event)
            continue

        if block_type != "tool_use":
            continue
        events.append(_tool_call_event(block, lookup, run_id=run_id, session_id=session_id, stage=stage, node=node))
    return events


def _reasoning_event(
    block: dict[str, Any], block_type: str, *, run_id: str, session_id: str, stage: str, node: str,
) -> RunEvent | None:
    """_classify_one_event for a thinking/text block: a REASONING event headed by the text's first
    _REASONING_HEAD_CHARS characters, or None for an empty block (nothing to narrate)."""
    text = block.get("thinking") if block_type == "thinking" else block.get("text")
    text = text if isinstance(text, str) else ""
    if not text:
        return None  # nothing to narrate (e.g. an empty text block) -- no event for it
    head = text[:_REASONING_HEAD_CHARS]
    if len(text) > _REASONING_HEAD_CHARS:
        head += "..."
    return RunEvent(
        run_id=run_id,
        session_id=session_id,
        type=RunEventType.REASONING,
        stage=stage,
        node=node,
        summary=redact_text(head),
        payload=redact_value({"kind": block_type, "text": text}),
    )


def _tool_call_event(
    block: dict[str, Any], lookup: dict[str, dict[str, Any]], *, run_id: str, session_id: str, stage: str, node: str,
) -> RunEvent:
    """_classify_one_event for a tool_use block: a TOOL_CALL event carrying the call, plus its result
    when `lookup` already holds the matching tool_result."""
    name = block.get("name") or "unknown"
    payload: dict[str, Any] = {"name": name, "input": block.get("input")}
    tool_use_id = block.get("id")
    result_block = lookup.get(tool_use_id) if isinstance(tool_use_id, str) else None
    if result_block is not None:
        payload["result"] = result_block["content"]
        payload["is_error"] = result_block["is_error"]
        if result_block["timestamp"] is not None:
            payload["result_ts"] = result_block["timestamp"]
    return RunEvent(
        run_id=run_id,
        session_id=session_id,
        type=RunEventType.TOOL_CALL,
        stage=stage,
        node=node,
        # Task 5 (Part 2 run-visibility): real captured tool-call content (a Bash
        # command, its output, ...) reaching a human-facing event log for the first
        # time -- scrub it here, before this RunEvent reaches run_event_store.
        # append_event/run_event_stream.emit_live. Same shared helper as
        # copilot_chat_model.py's identical call site and telemetry.py's own
        # long-standing command scrub (redaction.py).
        summary=redact_text(f"tool call: {name}"),
        payload=redact_value(payload),
    )


def _translate_intermediate_events(
    intermediate_events: list[dict[str, Any]],
    *,
    run_id: str,
    session_id: str,
    stage: str,
    node: str,
) -> list[RunEvent]:
    """Translate Claude's intermediate (non-final) parsed NDJSON lines into Task-1-shaped
    RunEvents, tool-call granularity (task-4-brief.md, mirroring task-3-brief.md's Copilot
    instruction). `_agenerate_inner` passes `events[:-1]` here -- every parsed line except the
    last, which stays the result-shaped summary line handled separately.

    CONFIRMED REAL (task-4-report.md: one real, disclosed, minimal `claude -p --output-format
    stream-json --verbose` turn against the then-pinned CLI version, 2.1.126; shape re-confirmed
    live against the current 2.1.241 pin on 2026-08-24): an
    assistant-role line whose `message.content` list contains a block shaped `{"type": "tool_use",
    "id": ..., "name": ..., "input": ...}` for each tool the model invokes -- the exact same
    envelope this module's own read_skill_invocations below already treats as confirmed real from
    a real on-disk transcript, not a fresh guess. Every other line shape observed in that same real
    capture (`type: "system"` init/hook lines, `type: "rate_limit_event"`) has no `message.content`
    list at all and is silently skipped by the `isinstance` guards below, the same defensive-skip
    spirit `_parse_claude_jsonl` already applies to a malformed line.

    Unlike copilot_chat_model._translate_intermediate_events (whose `tool.call_start`/
    `tool.call_end` become two independent, uncorrelated RunEvents -- flagged in task-3's own
    review as a consumer gotcha, not a deliberate design choice), Claude's real shape carries a
    genuine correlating id: a `tool_use` block's `id` is echoed back on the matching `{"type":
    "user", "message": {"content": [{"type": "tool_result", "tool_use_id": ..., "content": ...,
    "is_error": ...}]}}` line once the tool finishes. This function uses that id to fold the result
    into the SAME RunEvent as its call (one full call+result per tool invocation, not two
    fragments) -- a real improvement the Copilot side has no id to make, not scope creep. A
    tool_use with no matching tool_result yet (unusual for a completed turn, but not impossible if
    a turn errors out mid-call) still yields a RunEvent, just without a "result"/"is_error" payload
    key -- fails soft, never drops the call itself.

    Phase E audit finding 3 (capture half): `type: "thinking"`/`type: "text"` content blocks --
    previously deliberately NOT translated (see this module's git history for the original
    reasoning: matching Task 3's then-current Copilot scope, not a broader granularity) -- now
    become one RunEventType.REASONING event PER BLOCK. One event per contiguous block, never
    per-token/per-line, is already what this CLI's real captured shape gives for free: every real
    sample seen in this module (including the fresh one behind classify_resume's own docstring)
    delivers a "thinking" or "text" block as one COMPLETE block on its own assistant-role line, not
    as fragmentary deltas across many lines -- this pipeline never passes
    `--include-partial-messages`, so there is no sub-block streaming to coalesce here. `summary`
    is a short head of the text (never the full text -- that stays in `payload` only); both are
    redacted through the same redact_text/redact_value calls the TOOL_CALL path below already
    uses, since agent narration is exactly as capable of echoing a secret-shaped string as a tool
    call's own input/output is.

    Phase E audit finding 6 (capture half): the real captured `tool_result` line carries a real
    `"timestamp"` field (module's own `_demo()` sample); the matching `tool_use` line does not.
    That timestamp lives on the tool_result's OUTER envelope (the line), not inside the
    `tool_result` content block itself -- `results_by_tool_use_id` below now keeps both. Folded
    into the TOOL_CALL payload as `result_ts` when present, never fabricating a start time or a
    duration -- this makes a real per-call span derivable later (once a real start time is ALSO
    captured) without inventing one now.
    """
    results_by_tool_use_id: dict[str, dict[str, Any]] = {}
    for raw_event in intermediate_events:
        message = raw_event.get("message")
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                tool_use_id = block.get("tool_use_id")
                if isinstance(tool_use_id, str):
                    results_by_tool_use_id[tool_use_id] = {
                        "content": block.get("content"),
                        "is_error": block.get("is_error"),
                        # Real (finding 6): the timestamp is on raw_event, not the block itself.
                        "timestamp": raw_event.get("timestamp"),
                    }

    translated: list[RunEvent] = []
    for raw_event in intermediate_events:
        translated.extend(
            _classify_one_event(
                raw_event, run_id=run_id, session_id=session_id, stage=stage, node=node,
                results_by_tool_use_id=results_by_tool_use_id,
            )
        )
    return translated


class ClaudeChatModel(CliChatModel):
    """A LangChain chat model driving the Claude Code CLI as a per-turn subprocess exec inside the
    sandbox (cli_agent_exec.run_turn), matching CopilotChatModel's public shape so a caller can
    build either provider's model from the same stage/role wiring without a provider-specific
    branch.

    Session lifecycle is the opposite of Copilot's: this process holds no session object open.
    Each turn is a fresh CLI invocation; continuity comes entirely from `--resume <session_id>`,
    where session_id is whatever the CLI itself returned from the previous turn (parsed from
    --output-format stream-json's terminal line, Task 4 -- previously plain --output-format json's
    one terminal object; same field name either way), cached in this module's _session_ids dict
    keyed the same way Copilot keys _sessions. Fields and session bookkeeping shared with Copilot live
    on CliChatModel.
    """

    session_cache: ClassVar[SessionCache] = _session_cache

    # Claude-only: the Copilot SDK has no schema-constrained-output primitive to mirror, so there
    # is nothing equivalent on CopilotChatModel. Maps to --json-schema; the structured-output
    # caller (src/stack_runner.py, Task 9) sets this instead of passing a tools=[...] terminal-tool
    # object.
    response_schema: type[BaseModel] | None = None

    # Same shape as CopilotChatModel._last_usage (model/input_tokens/output_tokens/cost), plus the
    # terminal result line's cache_read_input_tokens/cache_creation_input_tokens (None when a CLI
    # build omits them -- "not reported", never a fabricated 0). A RUNNING TOTAL over every turn
    # this instance made (cli_agent_exec.merge_usage): ainvoke_structured's validation retries and
    # a guard re-send all count, not just the last attempt. Each node builds its own instance and
    # writes its ledger/run-event usage once, so the total is that node's spend. `cost` is each
    # turn's own share -- the CLI reports total_cost_usd cumulatively on --resume
    # (SessionCache.turn_cost).
    _last_usage: dict[str, Any] | None = PrivateAttr(default=None)

    @property
    def _llm_type(self) -> str:
        """LangChain's model type tag for this provider."""
        return "claude-code"

    async def _agenerate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: AsyncCallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        """One model turn wrapped in an LLM tracing span; records the turn's token usage on the span and adds it
        to the model's running total."""
        # Copied unchanged from copilot_chat_model.py -- this wrapping (span naming, attributes,
        # the _last_usage reset/read) is provider-agnostic, it only touches self.thread_id/stage/
        # role/model_name and self._agenerate_inner.
        with telemetry.tracer.start_as_current_span(
            f"llm/{self.stage}/{self.role}",
            attributes={
                "thread_id": self.thread_id,
                "stage": self.stage,
                "role": self.role,
                "gen_ai.request.model": self.model_name or "default",
            },
        ) as llm_span:
            # _agenerate_inner accumulates into _last_usage; isolate this call's share so the span
            # never carries a previous call's numbers, then fold it back into the running total --
            # in `finally`, so a turn that raised (an is_error result, a re-sent guard turn) still
            # counts.
            prior_usage, self._last_usage = self._last_usage, None
            try:
                result = await self._agenerate_inner(messages, stop=stop, run_manager=run_manager, **kwargs)
            finally:
                call_usage = self._last_usage
                self._last_usage = merge_usage(prior_usage, call_usage)
            if call_usage is not None:
                llm_span.set_attribute("gen_ai.usage.input_tokens", call_usage["input_tokens"])
                llm_span.set_attribute("gen_ai.usage.output_tokens", call_usage["output_tokens"])
                llm_span.set_attribute("gen_ai.response.model", call_usage["model"])
            return result

    def _build_argv(self, session_id: str | None) -> list[str]:
        """The CLI argv up to --agent, every flag decided before the prompt is built (extracted
        from _agenerate_inner; behaviour unchanged)."""
        # Task 4 (Part 2 run-visibility): "stream-json" (real, confirmed against this pipeline's
        # own pinned CLI version -- see this module's own docstring and task-4-report.md), not
        # plain "json", is what actually gives per-tool-call granularity -- "json" is a single
        # terminal object with no intermediate lines at all. --verbose is not optional here: a real
        # invocation (not --help's own text, which never mentions this) confirmed `-p
        # --output-format stream-json` fails outright without it ("Error: When using --print,
        # --output-format=stream-json requires --verbose").
        argv = ["claude", "-p", "--output-format", "stream-json", "--verbose"]
        if session_id:
            argv += ["--resume", session_id]

        permission_mode = {
            "plan": "plan",
            "autopilot": "bypassPermissions",
            "shell": "bypassPermissions",
            "interactive": "default",
        }.get(self.agent_mode, "default")
        argv += ["--permission-mode", permission_mode]
        argv += self._tool_flags()

        if self.pre_tool_use_hook is not None:
            logger.warning(
                "ClaudeChatModel.pre_tool_use_hook is set but Layer 1 write-scope enforcement has "
                "no CLI equivalent to translate it into -- Layer 2's git-diff gate "
                "(gates/write_scope_gate.py) is authoritative regardless, so this turn proceeds "
                "without it"
            )
        if self.tools:
            logger.warning(
                "ClaudeChatModel.tools is set but the Copilot SDK terminal-tool mechanism does not "
                "exist for the Claude CLI -- use response_schema instead (src/stack_runner.py, "
                "Task 9); this turn ignores it"
            )

        argv += self._plugin_flags()

        if self.model_name:
            argv += ["--model", self.model_name]
        # Dev-speed knob, not a per-stage config (unlike model_name/models.yaml): --effort
        # (low/medium/high/xhigh/max, `claude --help`) trades reasoning depth for latency on
        # whatever model is already chosen. Blanket env var, not threaded through StageSpec --
        # meant to be flipped for a local dev run, not tuned per stage.
        cli_effort = os.environ.get("AIDW_CLI_EFFORT")
        if cli_effort:
            argv += ["--effort", cli_effort]
        if self.custom_agents:
            argv += ["--agents", json.dumps(self.custom_agents)]
        if self.agent:
            argv += ["--agent", self.agent]
        return argv

    def _tool_flags(self) -> list[str]:
        """_build_argv: this turn's --tools (allowlist) or --disallowedTools (blocklist) flag, or none."""
        # available_tools (allowlist) wins over excluded_tools (blocklist) when both are set --
        # same allowlist-is-authoritative precedent as CopilotChatModel (Phase A0's spike found
        # blocklisting incomplete; an allowlist is the only reliable read-only boundary).
        if self.available_tools:
            mapped = _map_tool_names(self.available_tools)
            if mapped:
                return ["--tools", ",".join(mapped)]
        elif self.excluded_tools:
            mapped = _map_tool_names(self.excluded_tools)
            if mapped:
                return ["--disallowedTools", ",".join(mapped)]
        return []

    def _plugin_flags(self) -> list[str]:
        """_build_argv: one --plugin-dir per plugin directory (sandboxed turns only), then the
        disabled-skills system-prompt line when any skill is disabled."""
        flags: list[str] = []
        # [] (not None) in the no-sandbox branch on purpose, unlike Copilot's plugin_directories --
        # this list is iterated directly below to emit one --plugin-dir per entry.
        plugin_directories: list[str] = config.COPILOT_PLUGIN_DIRECTORIES if self.sandbox is not None else []
        for directory in plugin_directories:
            flags += ["--plugin-dir", directory]

        # Same gating as the old SDK version's copilot_chat_model._get_session: skills only exist
        # because --plugin-dir loaded them, so with no plugin dirs there is nothing to disable
        # regardless of what disabled_skills says.
        disabled_skills = (
            (self.disabled_skills if self.disabled_skills is not None else config.COPILOT_DISABLED_SKILLS)
            if plugin_directories
            else None
        )
        if disabled_skills:
            flags += [
                "--append-system-prompt",
                "Do not invoke these skills this turn under any circumstances: "
                f"{', '.join(disabled_skills)}.",
            ]
        return flags

    def _append_config_args(self, argv: list[str]) -> None:
        """--mcp-config and --json-schema, appended to `argv` in place after the prompt is built
        (extracted from _agenerate_inner; behaviour unchanged)."""
        if self.mcp_servers:
            # Judgment call, unconfirmed against the live CLI this session (unlike the flags table
            # in the task brief): {"mcpServers": {...}} is Claude Code's documented .mcp.json/
            # --mcp-config file shape, and each per-server dict is passed through unreshaped on the
            # assumption both CLIs consume the same command/args/env server-config fields -- the
            # same kind of reuse the --plugin-dir marketplace format above already relies on. If
            # this shape is wrong, the CLI rejects it and the is_error check below fails this turn
            # loud, not silently. Passed inline (--mcp-config takes JSON text as well as a path):
            # the CLI runs as the agent user, which can't open vscode's scratch dir.
            argv += ["--mcp-config", json.dumps({"mcpServers": self.mcp_servers})]

        if self.response_schema is not None:
            argv += ["--json-schema", json.dumps(self.response_schema.model_json_schema())]

    def _record_killed_turn(
        self, exc: TimeoutError, session_id: str | None, messages: list[BaseMessage],
    ) -> str | None:
        """Resume bookkeeping for a turn run_turn killed on timeout; returns the session id the
        raise below reports (extracted from _agenerate_inner; behaviour unchanged)."""
        if not session_id:
            # First turn on this key: nothing was cached, but the killed turn's own stdout
            # head carries the `system/init` line with the session it was running as -- cache
            # it so the retry --resumes that transcript (90 minutes of context and tool
            # results) instead of starting over. See cli_agent_exec.TurnTimeout.
            session_id = _init_session_id(getattr(exc, "partial_stdout", ""))
            if session_id:
                _session_cache.cache_session_id(self._session_key, session_id, None)
        if session_id:
            _resume_states[self._session_key] = "unknown"
            # The killed turn's session did receive this prompt -- an identical infra retry
            # can send a short "continue" instead of the whole prompt again.
            _session_cache.record_sent(self._session_key, session_id, messages, None)
            logger.warning(
                "Claude turn for %r was killed mid-turn -- resume continuity for cached "
                "session %r is now UNKNOWN (kept, not dropped: a real experiment showed a "
                "killed session can still resume cleanly). The next turn's own --resume "
                "attempt will classify the real outcome.",
                self._session_key, session_id,
            )
        return session_id

    def _account_turn(
        self, final: dict[str, Any], events: list[dict[str, Any]], session_id: str | None,
    ) -> tuple[bool, Any, ResumeState | None]:
        """Usage and resume continuity from the terminal event, before any raise (extracted from
        _agenerate_inner; behaviour unchanged)."""
        is_error = bool(final.get("is_error"))
        new_session_id = final.get("session_id")
        if not new_session_id and not is_error:
            # Diagnostic added 2026-09-17 (run dd4a22bf-9447-4cda-bf6d-80bd508c78e5): the
            # "events[-1] is always the result-shaped summary" assumption two comments above was
            # never actually seen to fail before -- when it does, get_session_id silently returns
            # None for the rest of this stage's laps (no cache entry ever written), which then
            # shows up several layers away as skill_gate's FAILED SHUT and
            # _verify_specification_ledger's "did not prove it read the ENTIRE file", with nothing
            # closer to here explaining why. Logs the actual terminal event's shape so the next
            # occurrence is diagnosable from one line instead of a multi-hour transcript dig.
            logger.warning(
                "%s: CLI turn completed without error but the terminal event carried no "
                "session_id -- get_session_id will return None for this (thread,stage,role) until "
                "a later turn succeeds. terminal event type=%r keys=%r events_count=%d "
                "last_3_types=%r",
                self._session_key, final.get("type"), sorted(final.keys()), len(events),
                [e.get("type") for e in events[-3:]],
            )

        # Counted here, before any raise below, so a turn that reports is_error (or gets re-sent
        # by the trimmed-prompt guard) still lands in the running total.
        usage = final.get("usage") or {}
        self._last_usage = merge_usage(self._last_usage, {
            # Not read from the CLI response like the keys below -- `claude --output-format
            # stream-json`'s terminal line reports no model field at all, so the requested model
            # name is the best available label.
            "model": self.model_name or "default",
            "input_tokens": usage.get("input_tokens", 0),
            "output_tokens": usage.get("output_tokens", 0),
            "cache_read_input_tokens": usage.get("cache_read_input_tokens"),
            "cache_creation_input_tokens": usage.get("cache_creation_input_tokens"),
            "cost": _session_cache.turn_cost(self._session_key, new_session_id, final.get("total_cost_usd")),
        })

        # This turn's resume continuity (--resume), classified before _agenerate_inner's is_error
        # raise so the raised message can carry it (Spec: "surface the state in exception messages").
        return is_error, new_session_id, self._classify_turn_resume(session_id, new_session_id, is_error, final)

    async def _agenerate_inner(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: AsyncCallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        """Runs one Claude Code CLI turn in the session's sandbox: builds the argv and env, sends only the
        messages the cached CLI session has not seen, streams the CLI's events live, and returns the final reply
        with its usage; raises on a failed turn."""
        provider = get_sandbox_provider()
        session_id = _session_ids.get(self._session_key)

        argv = self._build_argv(session_id)

        # The turn's own files (prompt, output, exit status) share this prefix in vscode's private
        # scratch dir -- run_turn's cleanup (`rm -f {scratch_prefix}*`) removes them together.
        # Attachments the CLI opens by path go under the agent's twin prefix instead (the CLI runs
        # as the agent user, which can't read vscode's dir); removed after the turn below.
        turn_name = f"turn-claude-{self.stage}-{self.role}-{uuid.uuid4().hex}"
        scratch_prefix = f"{_SCRATCH_DIR}/{turn_name}"
        attach_prefix = f"{AGENT_SCRATCH_DIR}/{turn_name}"
        # Computed here (not up near provider/session_id above) because attachment parts, if any,
        # get written to their own files under attach_prefix -- see _prepare_attachment.
        # A validation retry (ainvoke_structured) or an infra re-send into the SAME resumed session
        # sends only what that session has not seen yet -- never the whole prompt (spec, plan,
        # schema, worked example) a second time. None = no proof the session holds the prefix: full
        # prompt, as before. [] = an identical re-send of an interrupted turn: a short "continue".
        unsent = _session_cache.unsent_suffix(self._session_key, session_id, messages)
        if unsent == []:
            unsent = [HumanMessage(content=load_prompt("cli_resume_continuation_segment"))]
        prompt = await _messages_to_prompt(provider, self.thread_id, attach_prefix, unsent or messages)

        self._append_config_args(argv)

        command = (
            self._identity_env_prefix()
            + grant_env_prefix(self.available_tools, self.excluded_tools)  # same grant as --tools above
            + _required_skills_env_prefix(self.stage, self.role)
            + _full_read_env_prefix(self.stage, self.role)
            + _plugin_hook_env_prefix(self.stage)
            + _rtk_env_prefix(self.stage)
            + shlex.join(argv)
        )

        try:
            result = await run_turn(
                provider, self.thread_id, command, prompt, scratch_prefix, **self._turn_options(_classify_one_event),
            )
        except TimeoutError as exc:
            # Phase E audit C-2: cli_agent_exec.run_turn's own SIGKILL-the-process-group path just
            # fired. Mark this session's resume continuity UNKNOWN -- never leave the prior
            # classification (if any) standing unqualified, and never silently drop the cached id
            # either. See classify_resume's own docstring for the real experiment this is based
            # on: one real Claude session, killed this exact way (`timeout -s KILL` mid-tool-call),
            # later `--resume`d CLEANLY (same session_id, no error). Unconditionally dropping the
            # id here would trade a real, sometimes-avoidable loss of accumulated context/budget
            # for a hypothetical corruption that this experiment did not actually observe. Keeping
            # it lets the next turn's own real --resume attempt -- and this same classification
            # logic, applied to THAT attempt's real outcome -- decide for real, which is what makes
            # this legible instead of either silently trusting or silently discarding.
            session_id = self._record_killed_turn(exc, session_id, messages)
            raise TimeoutError(
                f"{exc} -- resume continuity for session {session_id!r} at "
                f"{self._session_key!r} is now UNKNOWN (killed mid-turn)"
            ) from exc
        finally:
            if attach_prefix in prompt:  # this turn wrote attachments: the agent's copies go with it
                with contextlib.suppress(Exception):
                    await provider.exec_in_sandbox(
                        self.thread_id, f"rm -f {shlex.quote(attach_prefix)}.attach*", runs_as="agent"
                    )

        # Task 4 (Part 2 run-visibility): stdout is now NDJSON (this module's own docstring/
        # task-4-report.md), not one terminal object -- `json.loads(result.stdout)` directly would
        # raise on genuinely multi-line output ("Extra data"). Every line is parsed independently
        # (one malformed line can't sink the whole turn); a totally empty/unparseable stdout still
        # fails loud, matching copilot_chat_model's identical guard for the identical situation.
        events = _parse_claude_jsonl(result.stdout)
        if not events:
            # Phase E audit C-2: a resume the CLI rejects outright, before ever invoking the model,
            # would plausibly look exactly like this -- empty/unparseable stdout, a message on
            # stderr only (this module's own docstring records exactly this shape of failure for a
            # different bad invocation: "Error: When using --print, --output-format=stream-json
            # requires --verbose" arrived on stderr with no stdout at all). No real captured
            # example of an actual resume rejection exists anywhere in this codebase yet -- this
            # task's one real killed-turn experiment resumed cleanly instead (classify_resume's own
            # docstring) -- so this classifies defensively from the real text actually on hand
            # rather than claim more than is known.
            self._record_failed_resume(session_id, result)
            raise RuntimeError(
                f"Claude CLI turn for {self._session_key!r} produced no parseable "
                f"--output-format stream-json lines (resume_state="
                f"{_resume_states.get(self._session_key)!r}): stdout={result.stdout!r}\n"
                f"stderr={result.stderr!r}"
            )

        if result.exit_code != 0:
            # The backgrounded vscode shell's own `echo $? > exit_path`
            # (sandbox.provider.detached_agent_command) captured the CLI PROCESS's real exit
            # status -- nonzero here means it crashed/was killed partway through (OOM, signal,
            # uncaught exception), NOT that it cleanly reported an application-level error via its
            # own JSON (that path exits 0; is_error is read from the terminal line below). events
            # can still be non-empty (some JSONL emitted before the crash) -- events[-1] would
            # then be an INTERMEDIATE event, not the terminal result, which is exactly why this
            # check must run before "final = events[-1]" treats it as one. Classified the same
            # defensive way as the empty-events guard above: a resume-rejection marker match is
            # recorded, but a mid-turn crash is never itself assumed to BE a resume rejection.
            self._record_failed_resume(session_id, result)
            raise RuntimeError(
                f"Claude CLI process for {self._session_key!r} exited with code {result.exit_code} "
                f"before completing (resume_state={_resume_states.get(self._session_key)!r}); "
                f"last parsed event={events[-1] if events else None!r} stdout={result.stdout!r}\n"
                f"stderr={result.stderr!r}"
            )

        # Best-effort guess, confirmed real for this pipeline's own pinned CLI version
        # (task-4-report.md): the LAST line is the result-shaped summary event, exactly the same
        # is_error/result/session_id/usage/total_cost_usd/stop_reason keys the old single-object
        # `--output-format json` response had -- only WHERE they live changed (events[-1] instead
        # of the one parsed object), not their names.
        final = events[-1]
        is_error, new_session_id, resume_state = self._account_turn(final, events, session_id)

        if is_error:
            raise RuntimeError(
                f"Claude CLI turn for {self._session_key!r} reported an error "
                f"(stop_reason={final.get('stop_reason')!r}, resume_state={resume_state!r}): "
                f"{final.get('result')!r}"
            )

        if new_session_id:
            _session_cache.cache_session_id(self._session_key, new_session_id, resume_state)

        # Task 4 (Part 2 run-visibility) + Phase E audit finding 5: every intermediate NDJSON line
        # this turn produced (all of `events` except the final result-shaped line, handled above),
        # translated and appended in ONE round trip -- the Spec's "batched... not one write per X"
        # requirement is about the append_events call, not about making the live stream batch too.
        await self._persist_intermediate_events(_translate_intermediate_events, events, result)

        if unsent is not None and resume_state != "resumed":
            # Real resume rejections are loud here (the CLI exits 1, raised above).
            return await self._resend_in_full(messages, session_id, new_session_id, stop=stop, run_manager=run_manager, **kwargs)
        if new_session_id:
            _session_cache.record_sent(self._session_key, new_session_id, messages, final.get("result", ""))

        return ChatResult(generations=[ChatGeneration(message=AIMessage(
            content=final.get("result", ""), additional_kwargs={"assistant_texts": _assistant_texts(events)},
        ))])

def get_chat_model_for_thread(
    thread_id: str,
    stage: str,
    role: str,
    *,
    response_schema: type[BaseModel] | None = None,
    **options: Unpack[ChatModelOptions],
) -> ClaudeChatModel:
    """Return the chat model for the given LangGraph thread's (stage, role) Claude session.

    Same stage/role keying rationale as copilot_chat_model.get_chat_model_for_thread (a single
    thread can have up to four persistent sessions open, one per (stage, role) pair, each on a
    possibly-different model) -- see this module's _session_ids docstring.

    No github_token-equivalent parameter here: the Claude CLI authenticates from the sandbox
    container's own environment (see secret_env_names below), not from anything this process
    passes in.

    run_id (Task 3b, Part 2 Ruling 10): optional, defaults to None -- see CliChatModel.run_id's
    own comment for who passes a real value.

    baseline_commit (Task 5, Part 4l): optional, defaults to None, same "caller passes it if it has
    one on hand" shape as run_id -- see CliChatModel.baseline_commit's own comment.

    Every other option is a CliChatModel field (cli_chat_common.ChatModelOptions).
    """
    return ClaudeChatModel(thread_id=thread_id, stage=stage, role=role, response_schema=response_schema, **options)


def _stage_matches(stage: str, keys: Iterable[str]) -> bool:
    """A stage key, or a key prefix ending in '-' (rebuild- covers every rebuild-<spec> turn)."""
    return any(stage == key or (key.endswith("-") and stage.startswith(key)) for key in keys)


def required_skills(stage: str, provider: str) -> list[str]:
    """config.REQUIRED_SKILLS_BY_STAGE for `stage`, minus any skill a vendored plugin hook already
    keeps on in this provider's turns (config.HOOK_PROVIDED_SKILLS) -- unless the operator switched
    that hook off (config.PLUGIN_HOOKS_OFF, read live). Copilot turns run no plugin hooks."""
    skills = list(config.REQUIRED_SKILLS_BY_STAGE.get(stage, []))
    if provider != "claude":
        return skills
    covered = config.HOOK_PROVIDED_SKILLS.get(stage, {})
    off = config.PLUGIN_HOOKS_OFF
    return [s for s in skills if not (s in covered and covered[s] not in off)]


def _rtk_env_prefix(stage: str) -> str:
    """`AIDW_RTK=1 ` for stages in config.RTK_STAGES (read live) -- the sandbox's RTK PreToolUse
    hook wrapper (sandbox-image/hooks/rtk-pretooluse.mjs) does nothing without it."""
    return "AIDW_RTK=1 " if _stage_matches(stage, config.RTK_STAGES) else ""


def _plugin_hook_env_prefix(stage: str) -> str:
    """Env prefix setting each vendored plugin hook's mode for this turn -- the server decides what
    is active where (config.PLUGIN_HOOK_DOC_STAGES / PONYTAIL_MODE_BY_STAGE /
    IMPECCABLE_HOOK_STAGES), and config.PLUGIN_HOOKS_OFF (read live) is the operator's kill switch.
    The hooks run as children of the CLI process, so they inherit these exactly like AIDW_STAGE.
    """
    off = config.PLUGIN_HOOKS_OFF
    caveman = "off" if "caveman" in off or stage in config.PLUGIN_HOOK_DOC_STAGES else "caveman"
    ponytail = next((mode for key, mode in config.PONYTAIL_MODE_BY_STAGE.items() if _stage_matches(stage, [key])), "off")
    if "ponytail" in off:
        ponytail = "off"
    impeccable_on = "impeccable" not in off and stage in config.IMPECCABLE_HOOK_STAGES
    return (
        f"CAVEMAN_DEFAULT_MODE={caveman} PONYTAIL_DEFAULT_MODE={ponytail} "
        + ("" if impeccable_on else "IMPECCABLE_HOOK_DISABLED=1 ")
    )


def _required_skills_env_prefix(stage: str, role: str) -> str:
    """Shell env-var prefix (e.g. `"AIDW_REQUIRED_SKILLS=brainstorming,grill-me "`, or `""`) for
    the skill-enforcement Stop hook (sandbox-image/hooks/require-skills-stop.mjs, baked into
    /etc/claude-code/managed-settings.json): activated per-turn via this env var, draft role only
    -- every REQUIRED_SKILLS_BY_STAGE entry's full list is documented in that stage's own
    *_draft.md prompt (confirmed by reading all of them, 2026-09-17), so audit's own session never
    receives this var and can never be blocked for a skill its own prompt never asked it to invoke.

    Prefixed onto the shell command string by the caller, not passed via a separate exec env=
    param -- run_turn hands the whole command to the launcher's `sh -c` (inside sudo, which would
    drop a prefix in front of it), so a plain POSIX `VAR=value cmd` prefix is all this needs.

    Same-turn, deterministic version of what gates/skill_gate.py already enforces post-hoc at the
    graph level (a live run skipped an explicit "MANDATORY, NOT ADVISORY" prompt instruction twice
    in a row) -- skill_gate.py stays the fail-closed backstop for whenever this hook is
    unavailable (Copilot has no hook equivalent) or otherwise bypassed.

    Root-caused 2026-09-19 (income-investor session 5905ba13): this compared `role` against the
    bare literal `"draft"`, but every REAL draft call (graph.py's make_draft_node, via
    `chat_model.lap_role("draft", run_id, cycle)`) has keyed sessions `draft-<run_id>-<cycle>`
    since the fresh-session-per-lap fix -- BEFORE this function itself existed (2026-09-17). The
    comparison was written against a role shape that was already stale the day it was added, so in
    production `role != "draft"` was true on every single call, this returned `""` unconditionally,
    AIDW_REQUIRED_SKILLS was never set, and the Stop hook exited 0 before reading anything --
    completely inert since the day it shipped. The unit test below asserting the literal `"draft"`
    string passed the whole time and gave false confidence; it tested a shape no real caller uses.
    plan's own draft skipped `writing-plans` in this exact session with zero Stop-hook pushback,
    caught only by skill_gate.py's post-hoc backstop one redraft lap later -- the fail-closed
    backstop worked exactly as designed, but the same-turn hook this function exists to arm never
    fired even once.

    Fixed by routing through `session_roles.role_matches` (2026-09-19) rather than re-writing the
    same hand-rolled comparison correctly in place: a THIRD hand-written copy of this exact
    equality/prefix check (after gates/skill_gate.py's `invoked_skills` and this very bug) is how
    the next drift happens. `session_roles.py` is a leaf module (no project imports) specifically
    so this file and copilot_chat_model.py can both call the real, single recognizer directly
    without the circular import that forces `chat_model.py` itself to stay unimported here.
    """
    if not role_matches(role, "draft"):
        return ""
    skills = required_skills(stage, "claude")
    if not skills:
        return ""
    return f"AIDW_REQUIRED_SKILLS={shlex.quote(','.join(skills))} "


def _full_read_env_prefix(stage: str, role: str) -> str:
    """Shell env-var prefix (e.g. `"AIDW_AUDIT_FULL_READ_FILE=.ai-dev-workflow/spec/draft-\
specification.json "`, or `""`) for the same-turn full-read-proof Stop hook
    (sandbox-image/hooks/check-full-read-stop.mjs): activated per-turn, AUDIT role only --
    inverted from `_required_skills_env_prefix` above (that one arms draft; specification_audit.md/
    plan_audit.md's own "View it first, in full" instruction is what the AUDIT session's prompt
    actually demands every pass, never the draft's).

    Same mechanism, same file (config.AUDIT_FULL_READ_FILE_BY_STAGE, that constant's own docstring
    has the full cross-module-cycle reasoning for why it's a literal, not an import), same
    `role_matches`-based recognition -- built 2026-09-19 as the same-turn counterpart of the
    Review-depth safety net (graph.py's _verify_specification_ledger / gates/diagram_gate.py's
    _load_and_sync_plan_steps), which only ever caught a partial re-read POST-HOC, after a whole
    draft->audit->verify round-trip. Same posture as _required_skills_env_prefix: this is a
    same-turn NUDGE, never a replacement for that deterministic gate, which stays the fail-closed
    backstop for whenever this hook is unavailable, misconfigured, or bypassed some other way.
    """
    if not role_matches(role, "audit"):
        return ""
    full_read_file = config.AUDIT_FULL_READ_FILE_BY_STAGE.get(stage)
    if not full_read_file:
        return ""
    return f"AIDW_AUDIT_FULL_READ_FILE={shlex.quote(full_read_file)} "


def normalize_skill_name(name: str) -> str:
    """One bare skill name from whatever form a transcript or self-report carries.

    Plugin-loaded skills can appear plugin-qualified ("code-review:code-review"); models
    self-reporting sometimes write the slash-command spelling ("/code-review"). Both collapse to
    the bare name the required-skills config uses, so gate matching stays plain string equality.
    Shared with gates/skill_gate.py's self-report comparison -- one normalization, not two.
    Degenerate inputs (whitespace, a bare "/", a trailing-colon fragment) normalize to "" --
    callers drop falsy results rather than record empty-string noise.
    """
    return name.strip().strip("/").rsplit(":", 1)[-1].strip()


_PLUGIN_HOOK_BANNERS = (("CAVEMAN MODE ACTIVE", "hook:caveman"), ("PONYTAIL MODE ACTIVE", "hook:ponytail"))


def _skill_names(stdout: str) -> list[str]:
    """read_skill_invocations' walk over one transcript's lines (extracted; behaviour unchanged)."""
    names: list[str] = []

    def _record(name: str) -> None:
        """Adds a skill name once, keeping first-seen order."""
        if name and name not in names:
            names.append(name)

    for entry in _transcript_entries(stdout):
        attachment = entry.get("attachment")
        if isinstance(attachment, dict) and str(attachment.get("type", "")).startswith("hook"):
            # A vendored plugin hook's injected context (SessionStart/UserPromptSubmit) -- recorded
            # as "hook:<plugin>" so each stage's persisted skills evidence shows the always-on modes
            # really fired. Telemetry only: no stage requires a hook: name.
            hook_text = json.dumps(attachment.get("content"))
            for banner, label in _PLUGIN_HOOK_BANNERS:
                if banner in hook_text:
                    _record(label)
            continue
        for block in _assistant_content(entry):
            name = _invocation_name(block)
            if name is not None:
                _record(name)
    return names


def _transcript_entries(stdout: str) -> Iterator[Any]:
    """Each non-blank transcript line that parses as JSON, parsed, in order; any other line is skipped."""
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        yield entry


def _assistant_content(entry: Any) -> list[Any]:
    """A transcript entry's content blocks when it is an assistant-role entry carrying a list, else []."""
    if entry.get("type") != "assistant":
        return []
    content = (entry.get("message") or {}).get("content")
    return content if isinstance(content, list) else []


def _invocation_name(block: Any) -> str | None:
    """_skill_names: the name one content block's Skill call or Task/Agent launch records, or None."""
    if not (isinstance(block, dict) and block.get("type") == "tool_use"):
        return None
    tool = block.get("name")
    block_input = block.get("input")
    if not isinstance(block_input, dict):
        # A malformed line must degrade to "not an invocation", never crash the gate
        # (fail-open contract) -- `or {}` alone still let a truthy non-dict through.
        return None
    if tool == "Skill":
        name = block_input.get("skill")
        return normalize_skill_name(name) if isinstance(name, str) else None
    if tool in ("Task", "Agent"):
        subagent = block_input.get("subagent_type")
        return f"agent:{normalize_skill_name(subagent)}" if isinstance(subagent, str) else None
    return None


async def read_skill_invocations(provider: SandboxProvider, thread_id: str, session_id: str) -> list[str] | None:
    """Skill/command/agent names this Claude session actually invoked, read from its own
    transcript, or None if unverifiable -- see _CLAUDE_PROJECTS_DIR's docstring for the fail-open
    contract this follows (an infrastructure gap here must never masquerade as "no skills were
    invoked").

    Transcript line shape per task-2-brief.md, confirmed there against a real transcript during
    this plan's own prep: an assistant-role JSONL entry (`type == "assistant"`) whose
    `message.content` contains a block shaped
    `{"type": "tool_use", "name": "Skill", "input": {"skill": "<name>"}}`. Two extensions
    (2026-08-24 plan, "extend gate detection to commands/agents"):

    - Plugin slash COMMANDS are unified into the Skill tool by the CLI (there is no SlashCommand
      tool), so they already arrive through the same branch -- the only work is normalizing a
      possibly plugin-qualified name ("code-review:code-review") to its bare form.
    - AGENT launches appear as a Task tool_use ("Agent" accepted defensively -- the tool's public
      name has moved before) whose input carries `subagent_type`; recorded as
      "agent:<bare name>" so a required-skills entry can demand a subagent by name while staying
      distinguishable from a Skill invocation. Caveat: only the LAUNCH is visible here -- a skill
      invoked *inside* the subagent lives in that child's own separate transcript, never this
      one, so never make such an inner skill required.
    """
    path = shlex.quote(f"{_CLAUDE_PROJECTS_DIR}/{session_id}.jsonl")
    result = await provider.exec_in_sandbox(thread_id, f"cat {path}", runs_as="agent:verify")
    if not result.ok or not (result.stdout or "").strip():
        # Root-caused 2026-09-17 (income-investor run 1352296c): this used to redirect stderr to
        # /dev/null inside the container, so gates/skill_gate.py's own "FAILED SHUT" log line, when
        # this came back unreadable, carried zero information about why -- turning a real incident
        # into a multi-hour transcript-archaeology exercise instead of one log line. No
        # `2>/dev/null` now; warn whenever this ISN'T the one truly expected shape. Unlike
        # repo_files.read_repo_file's general case, a missing transcript file is inherently MORE
        # suspicious here: `session_id` is only ever passed in once a real Claude session is known
        # to exist, so its transcript ought to be there -- both a genuine read failure AND a
        # successful-but-empty read are worth logging, not just a non-1 exit code.
        if not is_expected_missing_file(result) or (result.ok and not (result.stdout or "").strip()):
            logger.warning(
                "read_skill_invocations: unreadable transcript for session_id=%r (returncode=%d, "
                "stdout_len=%d, stderr=%r)",
                session_id, result.returncode, len(result.stdout or ""), result.stderr,
            )
        return None

    return _skill_names(result.stdout)


def _read_ranges(stdout: str, file_path: str) -> list[tuple[int, int]]:
    """read_full_file_reads' line ranges of every `Read` of `file_path` in one transcript (extracted;
    behaviour unchanged)."""
    target = file_path.replace("\\", "/").lstrip("/")
    ranges: list[tuple[int, int]] = []

    for entry in _transcript_entries(stdout):
        for block in _assistant_content(entry):
            read_range = _read_range(block, target)
            if read_range is not None:
                ranges.append(read_range)
    return ranges


def _read_range(block: Any, target: str) -> tuple[int, int] | None:
    """_read_ranges: the (first, last) line one content block's `Read` of `target` covers, or None for
    any other block."""
    if not (isinstance(block, dict) and block.get("type") == "tool_use" and block.get("name") == "Read"):
        return None
    block_input = block.get("input")
    if not isinstance(block_input, dict):
        return None
    read_path = block_input.get("file_path")
    if not isinstance(read_path, str):
        return None
    normalized = read_path.replace("\\", "/").lstrip("/")
    if normalized != target and not normalized.endswith(f"/{target}"):
        return None
    offset = block_input.get("offset")
    limit = block_input.get("limit")
    start = offset if isinstance(offset, int) and offset > 0 else 1
    span = limit if isinstance(limit, int) and limit > 0 else config.READ_TOOL_DEFAULT_WINDOW_LINES
    return (start, start + span - 1)


async def read_full_file_reads(
    provider: SandboxProvider, thread_id: str, session_id: str, file_path: str, total_lines: int
) -> bool | None:
    """Whether this Claude session's own transcript proves `file_path` was read in full (every
    line covered by at least one `Read` call), or None if unverifiable -- same
    _CLAUDE_PROJECTS_DIR fail-open contract as read_skill_invocations (an infrastructure gap here
    must never masquerade as "the file was not fully read").

    Built for the review-depth safety net (graph.py's specification/plan verify, Part 3 of the
    file-based-editing plan): file-based editing lets a model touch only the one entry feedback
    named and never re-examine the rest, so this is the deterministic, transcript-verified proof a
    full read actually happened this lap -- not a self-reported checklist, the same reasoning
    read_skill_invocations already applies to skill invocations.

    Transcript line shape (confirmed against this very module's own captured transcript,
    2026-09-16 -- a real session showing plain reads, offset+limit reads, and offset-only reads):
    an assistant-role JSONL entry whose `message.content` contains a block shaped
    `{"type": "tool_use", "name": "Read", "input": {"file_path": ..., "offset": ..., "limit":
    ...}}`. `offset`/`limit` are both absent on an unparameterized read (whole small file in one
    call); an absent `offset` means "start at line 1"; an absent `limit` means the CLI's own
    default read window (`config.READ_TOOL_DEFAULT_WINDOW_LINES`). Several `Read` calls across one
    session's laps are merged (interval union) so two partial reads that together cover the file
    (e.g. lines 1-2000, then 2001-3000) count the same as one call would have.

    `file_path` may be given relative (as callers here always have it) while the transcript's own
    `input.file_path` is typically absolute inside the sandbox -- matched by suffix, not equality.
    """
    path = shlex.quote(f"{_CLAUDE_PROJECTS_DIR}/{session_id}.jsonl")
    result = await provider.exec_in_sandbox(thread_id, f"cat {path}", runs_as="agent:verify")
    if not result.ok or not (result.stdout or "").strip():
        # Same fix, same reasoning as read_skill_invocations just above: no `2>/dev/null`, so a
        # genuinely unexpected read failure is distinguishable from an ordinary missing transcript.
        if not is_expected_missing_file(result) or (result.ok and not (result.stdout or "").strip()):
            logger.warning(
                "read_full_file_reads: unreadable transcript for session_id=%r (returncode=%d, "
                "stdout_len=%d, stderr=%r)",
                session_id, result.returncode, len(result.stdout or ""), result.stderr,
            )
        return None

    ranges = _read_ranges(result.stdout, file_path)

    if not ranges:
        return False
    return _covers_whole_file(ranges, total_lines)


def secret_env_names() -> set[str]:
    """Env var names the sandbox container must already have set for this provider's CLI to
    authenticate.

    Unlike Copilot (whose github_token is a constructor kwarg on CopilotChatModel, honored only in
    local/no-sandbox mode -- see that class's own docstring), the Claude CLI reads its own auth
    directly from the container's environment on every exec, and this module never spawns it any
    other way. There is deliberately no anthropic_api_key kwarg here to plumb through: whatever
    provisions the sandbox is the thing that must ensure this name is set there, and this function
    is how it discovers what name to set for this provider.

    One of the two reaches the CLI: ANTHROPIC_API_KEY (the org's API key in the container env, or the
    operator's env fallback), or CLAUDE_CODE_OAUTH_TOKEN (the Claude subscription token of whoever acted
    on the session last, which run-as-agent reads from cli.env and which then replaces the API key).

    Re-exported as the same `secret_env_names()` symbol via chat_model.py for both providers, but
    NOT the same contract: copilot_chat_model.py's function of this name means something else
    entirely (a --secret-env-vars masking/redaction list for that turn's own shell output, not an
    auth-source declaration -- see that module's own docstring). A reader who only ever looks at
    one provider's version should not assume the other works the same way.
    """
    return {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"}


def _demo_argv_prompt_and_events() -> None:
    """Self-check: tool-name mapping, the CLI argv and env prefixes, prompt building with attachments, and the
    classification of CLI stream events into run events."""
    # Known Copilot-vocabulary names translate and de-dupe; a fully-unknown name is dropped, not
    # silently kept or raised on.
    mapped = _map_tool_names(["builtin:view", "builtin:edit", "builtin:apply_patch", "builtin:task_complete"])
    assert mapped == ["Read", "Edit"], f"expected de-duped known names only, got {mapped}"
    all_known = _map_tool_names(
        ["builtin:grep", "builtin:glob", "builtin:bash", "builtin:skill", "builtin:create", "builtin:task"]
    )
    assert all_known == ["Grep", "Glob", "Bash", "Skill", "Write", "Agent"], f"unexpected mapping: {all_known}"
    assert _map_tool_names(["builtin:ask_user"]) == [], "fully-unknown list should map to empty, not raise"

    # normalize_skill_name: qualified plugin names, slash-command spellings, and bare names all
    # collapse to the same gate-matchable form.
    assert normalize_skill_name("code-review:code-review") == "code-review"
    assert normalize_skill_name("/code-review") == "code-review"
    assert normalize_skill_name(" ponytail ") == "ponytail"
    assert normalize_skill_name("security-review") == "security-review"
    # Degenerate inputs collapse to "" (callers drop falsy results), trailing slash stripped.
    assert normalize_skill_name("code-review/") == "code-review"
    assert normalize_skill_name("  /  ") == ""
    assert normalize_skill_name("x:") == ""

    # _required_skills_env_prefix: draft role for a stage with required skills gets the prefix;
    # audit role (and a stage with none configured) get nothing to prepend.
    assert _required_skills_env_prefix("specification", "draft") == "AIDW_REQUIRED_SKILLS=brainstorming,grill-me "
    assert _required_skills_env_prefix("specification", "audit") == "", (
        "audit's own prompt never asks for these skills -- must never be blocked for skipping them"
    )
    assert _required_skills_env_prefix("tech-stack", "draft") == "", "no required skills configured for this stage"
    # The REAL shape every production caller actually passes (chat_model.lap_role("draft", ...)),
    # not the bare "draft" literal above -- root-caused 2026-09-19: this function returned "" for
    # every one of these until fixed, silently disarming the Stop hook on every real turn since the
    # day fresh-session-per-lap shipped, while the bare-literal assertion above passed throughout.
    assert _required_skills_env_prefix("plan", "draft-73bc09ec-0") == "AIDW_REQUIRED_SKILLS=writing-plans ", (
        "a real per-lap draft role (draft-<run_id>-<cycle>) must still arm the Stop hook"
    )
    assert _required_skills_env_prefix("plan", "audit-73bc09ec-0") == "", (
        "a per-lap AUDIT role must never arm the Stop hook -- its own prompt never asks for these skills"
    )

    # _full_read_env_prefix: the INVERSE asymmetry of _required_skills_env_prefix -- audit role
    # arms it, draft role (and a stage with none configured) get nothing.
    assert _full_read_env_prefix("specification", "audit-73bc09ec-0") == (
        "AIDW_AUDIT_FULL_READ_FILE=.ai-dev-workflow/spec/draft-specification.json "
    )
    assert _full_read_env_prefix("plan", "audit-73bc09ec-0") == (
        "AIDW_AUDIT_FULL_READ_FILE=.ai-dev-workflow/plan/_draft/steps.json "
    )
    assert _full_read_env_prefix("specification", "draft-73bc09ec-0") == "", (
        "the DRAFT role must never arm this hook -- only the audit's own prompt demands a full re-read"
    )
    assert _full_read_env_prefix("brownfield-spec", "audit-73bc09ec-0") == "", (
        "brownfield-spec has has_audit_role=False -- no audit role ever exists to arm this for"
    )
    # Drift guard: config.AUDIT_FULL_READ_FILE_BY_STAGE's literals must equal the REAL constants
    # they duplicate (see that dict's own docstring for why it can't just import them). Local
    # imports, well after both modules are fully loaded, so this cannot introduce the cycle the
    # duplication itself exists to avoid.
    from . import spec_ledger
    from .gates import diagram_gate

    assert config.AUDIT_FULL_READ_FILE_BY_STAGE["specification"] == spec_ledger.DRAFT_SPEC_PATH, (
        "config.AUDIT_FULL_READ_FILE_BY_STAGE['specification'] has drifted from spec_ledger.DRAFT_SPEC_PATH"
    )
    assert config.AUDIT_FULL_READ_FILE_BY_STAGE["plan"] == diagram_gate.DRAFT_STEPS_PATH, (
        "config.AUDIT_FULL_READ_FILE_BY_STAGE['plan'] has drifted from diagram_gate.DRAFT_STEPS_PATH"
    )

    # Task 3b (Part 2 Ruling 10): run_id threads through the constructor same as CopilotChatModel's
    # (shape parity, even though nothing here reads it yet -- see ClaudeChatModel.run_id's comment).
    assert get_chat_model_for_thread("t", "s", "r", run_id="run-real-123").run_id == "run-real-123", (
        "run_id did not thread through the constructor"
    )
    assert get_chat_model_for_thread("t", "s", "r").run_id is None, "omitting run_id must leave it None"

    cli_chat_common.check_run_id_threading(get_chat_model_for_thread)

    # AIDW_SHELL (live fix 1) / AIDW_WRITE: a turn whose tool grant has no shell, or no file-edit tool
    # (a read-only audit), says so, so a Stop hook never nudges it to run a command or fix a file it
    # cannot. Derived from the same available/excluded_tools the --tools/--disallowedTools argv above
    # is built from (tool_grant), and in the composed command.
    import inspect

    no_shell = get_chat_model_for_thread("t", "s", "r", available_tools=["builtin:view", "builtin:grep", "builtin:edit", "builtin:create", "builtin:skill"])
    with_shell = get_chat_model_for_thread("t", "s", "r", available_tools=["builtin:view", "builtin:bash"])
    read_only = get_chat_model_for_thread("t", "s", "r", available_tools=config.READ_ONLY_AVAILABLE_TOOLS)
    assert grant_env_prefix(no_shell.available_tools, no_shell.excluded_tools) == "AIDW_SHELL=0 AIDW_WRITE=1 "
    assert grant_env_prefix(with_shell.available_tools, with_shell.excluded_tools) == "AIDW_SHELL=1 AIDW_WRITE=1 "  # a shell can write files
    assert grant_env_prefix(read_only.available_tools, read_only.excluded_tools) == "AIDW_SHELL=0 AIDW_WRITE=0 "
    assert "grant_env_prefix(self.available_tools, self.excluded_tools)" in inspect.getsource(ClaudeChatModel._agenerate_inner), (
        "the turn's env prefix must carry AIDW_SHELL and AIDW_WRITE, derived from the same grant as --tools"
    )

    # _prepare_attachment (task-13): the pure decode/shape half of attachment forwarding -- the
    # actual write_scratch_file call needs a live sandbox, same "pure half only" scoping as
    # everything else in this self-check, but this is the one branch worth locking in given it's a
    # real parser over untrusted frontend-supplied dicts (AG-UI InputContent), not a one-liner.
    real_png = base64.b64encode(b"\x89PNG\r\n\x1a\n-fake-but-decodable-bytes").decode("ascii")
    prepared = _prepare_attachment(
        {"type": "image", "source": {"type": "data", "value": real_png, "mimeType": "image/png"}},
        1,
        f"{AGENT_SCRATCH_DIR}/turn-abc",
    )
    assert prepared is not None, "well-formed data-sourced image attachment should not be dropped"
    path, raw, label = prepared
    assert path == "/home/agent/tmp/turn-abc.attach1.png", f"unexpected scratch path: {path}"
    assert raw == base64.b64decode(real_png), "decoded bytes should match the original payload exactly"
    assert path in label and "image" in label, f"label should name the kind and reference the path: {label!r}"

    # Unrecognized mimeType falls back to .bin rather than raising or guessing an extension.
    unknown_mime = _prepare_attachment(
        {"type": "document", "source": {"type": "data", "value": real_png, "mimeType": "application/x-weird"}},
        2,
        f"{AGENT_SCRATCH_DIR}/turn-abc",
    )
    assert unknown_mime is not None and unknown_mime[0].endswith(".bin"), "unknown mimeType should fall back to .bin"

    # A filename in metadata is surfaced in the label for a more useful prompt reference.
    named = _prepare_attachment(
        {
            "type": "image",
            "source": {"type": "data", "value": real_png, "mimeType": "image/png"},
            "metadata": {"filename": "screenshot.png"},
        },
        3,
        f"{AGENT_SCRATCH_DIR}/turn-abc",
    )
    assert named is not None and "screenshot.png" in named[2], "filename metadata should appear in the label"

    # Shapes this pipeline's one real frontend source never actually produces today (url-sourced,
    # the theoretical "binary" union member) are dropped, not guessed at -- same as malformed
    # base64 and a part with no "source" key at all.
    assert _prepare_attachment(
        {"type": "image", "source": {"type": "url", "value": "https://example.com/x.png"}}, 4, "/tmp/x"
    ) is None, "url-sourced attachments are not handled -- no upload backend exists to have produced one"
    assert _prepare_attachment(
        {"type": "binary", "mimeType": "image/png", "data": real_png}, 4, "/tmp/x"
    ) is None, "the flat 'binary' InputContent variant (no nested source) is not handled"
    assert _prepare_attachment(
        {"type": "image", "source": {"type": "data", "value": "not-valid-base64!!!", "mimeType": "image/png"}},
        4,
        "/tmp/x",
    ) is None, "undecodable base64 should be dropped, not raise"

    # Auth Phase 3a (R7): the CLI runs as the agent user, so an attachment it opens by path is
    # written AS the agent (over stdin) into the agent's own scratch, and a transcript is read back
    # as agent:verify from the agent's home -- never by the platform through a path the agent owns.
    from .sandbox.provider import ExecResult

    class _Recorder:
        """Stand-in sandbox provider that records every exec and succeeds."""
        def __init__(self) -> None:
            """Starts an empty call log."""
            self.calls: list[tuple[str, Any, Any]] = []

        async def exec_in_sandbox(self, _thread_id: str, command: str, **kw: Any) -> ExecResult:
            """Records the command, its runs_as and stdin, and succeeds."""
            self.calls.append((command, kw.get("runs_as"), kw.get("stdin")))
            return ExecResult(0, "", "")

    rec = _Recorder()
    attached = HumanMessage(content=[{"type": "image", "source": {"type": "data", "value": real_png, "mimeType": "image/png"}}])
    flat = asyncio.run(_messages_to_prompt(rec, "t", f"{AGENT_SCRATCH_DIR}/turn-abc", [attached]))  # type: ignore[arg-type]
    assert rec.calls == [(
        "mkdir -p /home/agent/tmp && cat > /home/agent/tmp/turn-abc.attach1.png", "agent", base64.b64decode(real_png),
    )], rec.calls
    assert "/home/agent/tmp/turn-abc.attach1.png" in flat, flat
    rec.calls.clear()
    assert asyncio.run(read_skill_invocations(rec, "t", "sess-1")) is None  # type: ignore[arg-type]
    assert asyncio.run(read_full_file_reads(rec, "t", "sess-1", "a.md", 3)) is None  # type: ignore[arg-type]
    assert rec.calls == [("cat /home/agent/.claude/projects/-workspace-repo/sess-1.jsonl", "agent:verify", None)] * 2, rec.calls

    # --- Task 4 (Part 2 run-visibility): _parse_claude_jsonl / _translate_intermediate_events ---
    #
    # REAL captured shape (task-4-report.md has the full transcript, cost, and credential
    # disclosure): one real, disclosed, minimal `claude -p --output-format stream-json --verbose`
    # invocation against the then-pinned CLI version (2.1.126; terminal-line shape re-confirmed
    # live on the current 2.1.241 pin, 2026-08-24), prompt "Use the Bash
    # tool to run exactly this command: echo hello-verify. Then stop, do nothing else.",
    # `--model haiku`. `session_id`/`uuid`/tool_use `id` values below are copied verbatim (random
    # UUIDs, nothing sensitive); the `system`/init line's tools/mcp_servers/slash_commands lists
    # and the `usage` sub-dicts on the two assistant lines are trimmed to short stand-ins (the real
    # ones are large and carry no test signal here) -- everything else, including the surprising
    # bits (an empty `"result":""` on a genuinely successful turn, because the prompt said "then
    # stop" and the model took it literally), is byte-for-byte what was captured.
    real_shape_jsonl = (
        '{"type":"system","subtype":"init","cwd":"/workspace/repo","session_id":'
        '"cf9ce8f4-8863-463f-acc9-82e19fab0f59","tools":["Bash","Read","Edit"],"mcp_servers":[],'
        '"model":"claude-haiku-4-5-20251001","permissionMode":"bypassPermissions",'
        '"apiKeySource":"none","claude_code_version":"2.1.126",'
        '"uuid":"1b6757b7-a59a-450e-b8e9-894e0ffa9a26"}\n'
        '{"type":"assistant","message":{"model":"claude-haiku-4-5-20251001",'
        '"id":"msg_011CeLGf4gHcp3LmA8QPVDpH","type":"message","role":"assistant","content":'
        '[{"type":"thinking","thinking":"The user is asking me to run echo hello-verify, then '
        'stop.","signature":"trimmed"}],"stop_reason":null,"usage":{"input_tokens":10,'
        '"output_tokens":8}},"parent_tool_use_id":null,'
        '"session_id":"cf9ce8f4-8863-463f-acc9-82e19fab0f59",'
        '"uuid":"962294a3-f4bd-4be7-b0da-374ab6cd32e4"}\n'
        '{"type":"assistant","message":{"model":"claude-haiku-4-5-20251001",'
        '"id":"msg_011CeLGf4gHcp3LmA8QPVDpH","type":"message","role":"assistant","content":'
        '[{"type":"tool_use","id":"toolu_01TPxxQyXkVt2ZFAUepbdmqt","name":"Bash","input":'
        '{"command":"echo hello-verify","description":"Run verification command"},"caller":'
        '{"type":"direct"}}],"stop_reason":null,"usage":{"input_tokens":10,"output_tokens":8}},'
        '"parent_tool_use_id":null,"session_id":"cf9ce8f4-8863-463f-acc9-82e19fab0f59",'
        '"uuid":"18f0b459-3747-4aec-ace1-b6de6d670b7a"}\n'
        '{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1787520600,'
        '"rateLimitType":"five_hour","overageStatus":"rejected",'
        '"overageDisabledReason":"org_level_disabled","isUsingOverage":false},'
        '"uuid":"999757f8-aeef-476f-8e21-afbd1dec2950",'
        '"session_id":"cf9ce8f4-8863-463f-acc9-82e19fab0f59"}\n'
        '{"type":"user","message":{"role":"user","content":[{"tool_use_id":'
        '"toolu_01TPxxQyXkVt2ZFAUepbdmqt","type":"tool_result","content":"hello-verify",'
        '"is_error":false}]},"parent_tool_use_id":null,'
        '"session_id":"cf9ce8f4-8863-463f-acc9-82e19fab0f59",'
        '"uuid":"82033a77-9f5b-4943-b783-3aa47235acdd",'
        '"timestamp":"2026-08-23T19:57:39.403Z"}\n'
        '{"type":"result","subtype":"success","is_error":false,"duration_ms":8138,'
        '"num_turns":2,"result":"","stop_reason":"end_turn",'
        '"session_id":"cf9ce8f4-8863-463f-acc9-82e19fab0f59",'
        '"total_cost_usd":0.023036500000000005,'
        '"usage":{"input_tokens":18,"output_tokens":196}}\n'
    )
    real_events = _parse_claude_jsonl(real_shape_jsonl)
    assert len(real_events) == 6, f"expected 6 parsed real-shape events, got {len(real_events)}"

    # The terminal line's fields are read by _agenerate_inner exactly as before (same key names),
    # just from events[-1] instead of the one whole-stdout-parsed object -- asserted directly here
    # since that call site itself needs a live sandbox+CLI exec to exercise end to end.
    real_final = real_events[-1]
    assert real_final["is_error"] is False
    assert real_final["session_id"] == "cf9ce8f4-8863-463f-acc9-82e19fab0f59"
    assert real_final["total_cost_usd"] == 0.023036500000000005
    assert real_final["usage"] == {"input_tokens": 18, "output_tokens": 196}
    # A real, slightly funny edge case worth locking in: "result" can be genuinely EMPTY on a
    # successful (is_error=False) turn if the model produces no final text block (here, because
    # the prompt said "then stop" and it took that literally) -- AIMessage(content="") must not be
    # treated as a parse failure by anything downstream.
    assert real_final["result"] == "", "a successful turn can legitimately have an empty result"

    # The actual point: fed through the translator, the one real tool_use+tool_result pair becomes
    # exactly ONE fully-correlated RunEvent (name, input, AND result folded together via the real
    # tool_use_id/id correlation -- see _translate_intermediate_events' own docstring for why this
    # is possible for Claude but not for Copilot's own uncorrelated pair).
    #
    # Phase E audit finding 3 (capture half): this exact real capture ALSO contains a real
    # "thinking" block (line 2, unchanged since task-4) that was previously dropped on the floor --
    # it now yields its own REASONING event, so this proof runs against the same real sample
    # task-4 already captured, not a freshly-invented fixture built to agree with the new code.
    real_translated = _translate_intermediate_events(
        real_events[:-1], run_id="run-real", session_id="thread-real", stage="specification", node="draft",
    )
    assert len(real_translated) == 2, (
        f"expected 1 REASONING + 1 correlated tool-call RunEvent, got {len(real_translated)}"
    )
    real_reasoning, real_event = real_translated
    assert real_reasoning.type is RunEventType.REASONING
    assert real_reasoning.run_id == "run-real" and real_reasoning.session_id == "thread-real"
    assert real_reasoning.summary == "The user is asking me to run echo hello-verify, then stop."
    assert real_reasoning.payload == {
        "kind": "thinking",
        "text": "The user is asking me to run echo hello-verify, then stop.",
    }
    assert real_event.type is RunEventType.TOOL_CALL
    assert real_event.run_id == "run-real" and real_event.session_id == "thread-real"
    assert real_event.stage == "specification" and real_event.node == "draft"
    assert real_event.summary == "tool call: Bash"
    assert real_event.payload == {
        "name": "Bash",
        "input": {"command": "echo hello-verify", "description": "Run verification command"},
        "result": "hello-verify",
        "is_error": False,
        # Phase E audit finding 6 (capture half): the real tool_result line's own real timestamp,
        # never fabricated -- see _translate_intermediate_events' own docstring.
        "result_ts": "2026-08-23T19:57:39.403Z",
    }
    assert real_event.seq is None and real_event.ts is None, "append_event fills these in, not the translator"

    # Fails-soft branch, not present in the one real capture (that turn's single tool call WAS
    # cleanly paired) -- a tool_use with no matching tool_result yet must still yield a RunEvent,
    # just without "result"/"is_error" payload keys, rather than being dropped. Clearly a synthetic
    # addition for this one branch, not claimed as real.
    unpaired_jsonl = (
        '{"type":"assistant","message":{"content":[{"type":"tool_use",'
        '"id":"toolu_SYNTHETIC_no_result","name":"Read","input":{"file_path":"a.py"}}]},'
        '"session_id":"s"}\n'
    )
    unpaired_events = _parse_claude_jsonl(unpaired_jsonl)
    unpaired_translated = _translate_intermediate_events(
        unpaired_events, run_id="r", session_id="s", stage="st", node="n"
    )
    assert len(unpaired_translated) == 1
    assert unpaired_translated[0].payload == {"name": "Read", "input": {"file_path": "a.py"}}, (
        "an unpaired tool_use must still produce a RunEvent, just without result/is_error keys"
    )

    # Phase E audit finding 3: synthetic coverage for branches the one real capture doesn't
    # exercise -- a "text" block (the real capture only has "thinking"), a block long enough to
    # need its summary head-truncated, and an empty block that must yield NO event at all (nothing
    # to narrate). Clearly labelled synthetic, not claimed as real.
    long_text = "word " * 40  # 200 chars, over _REASONING_HEAD_CHARS=160
    reasoning_jsonl = (
        json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": long_text}]}}) + "\n"
        + json.dumps({"type": "assistant", "message": {"content": [{"type": "thinking", "thinking": ""}]}}) + "\n"
    )
    reasoning_events = _parse_claude_jsonl(reasoning_jsonl)
    reasoning_translated = _translate_intermediate_events(
        reasoning_events, run_id="r", session_id="s", stage="st", node="n"
    )
    assert len(reasoning_translated) == 1, "an empty thinking/text block must yield no event -- nothing to narrate"
    long_event = reasoning_translated[0]
    assert long_event.type is RunEventType.REASONING
    assert long_event.payload == {"kind": "text", "text": long_text}, "full text always in payload, never truncated"
    assert long_event.summary == long_text[:160] + "...", "summary should be a truncated head, not the full text"
    assert len(long_event.summary) < len(long_text), "summary must actually be shorter than the full text"

    # A garbage/non-JSON line, and a JSON line that isn't an object, must not crash the parser --
    # both are skipped, not fatal (mirrors copilot_chat_model._parse_copilot_jsonl's identical
    # guard).
    garbage_events = _parse_claude_jsonl('not json at all\n[1, 2, 3]\n{"type": "result", "is_error": false}\n')
    assert len(garbage_events) == 1, f"malformed/non-dict lines should be skipped, got {garbage_events}"

    # Fully empty/unparseable stdout: the parser itself just reports an empty list and never raises
    # -- _agenerate_inner is what turns that into a RuntimeError.
    assert _parse_claude_jsonl("not json\n\n   \n") == []

    # No intermediate lines at all (a turn whose only NDJSON line is the final result) must yield
    # an empty list, not an error -- _agenerate_inner's events[:-1] is [] in that case.
    assert _translate_intermediate_events([], run_id="r", session_id="s", stage="st", node="n") == []


def _demo_redaction_and_turns() -> None:
    """Self-check: secrets are redacted where events are captured, usage accumulates across turns, a resumed
    session sends only unseen messages, and a JSON reply is found even when other text follows it."""
    # --- Task 5 (Part 2 run-visibility): redaction at the actual capture path ---
    #
    # The shared proof (cli_chat_common.check_redacted_capture), fed Claude's own stream shapes: the
    # fake secret injected into BOTH a tool_use's `input` (the command) and its paired tool_result's
    # `content` (the output) -- task-5-brief's own example is exactly "a Bash tool's command/output"
    # -- and into the model's own thinking narration.
    fake_secret = cli_chat_common.DEMO_SECRET
    secret_use_line = json.dumps({
        "type": "assistant",
        "message": {"content": [{
            "type": "tool_use", "id": "toolu_secret", "name": "Bash",
            "input": {"command": f"echo {fake_secret}"},
        }]},
    }) + "\n"
    secret_result_line = json.dumps({
        "type": "user",
        "message": {"content": [{
            "type": "tool_result", "tool_use_id": "toolu_secret",
            "content": f"token-in-output: {fake_secret}", "is_error": False,
        }]},
    }) + "\n"
    secret_events = _parse_claude_jsonl(secret_use_line + secret_result_line)

    # Phase E audit finding 3's own redaction requirement ("redacted with the same redact_text/
    # redact_value calls the TOOL_CALL path already uses on the same line"): a secret-shaped string
    # inside the model's own narration, scrubbed exactly like one inside a tool call.
    secret_thinking_line = json.dumps({
        "type": "assistant",
        "message": {"content": [{"type": "thinking", "thinking": f"the token is {fake_secret}, using it now"}]},
    }) + "\n"
    secret_reasoning_events = _parse_claude_jsonl(secret_thinking_line)
    cli_chat_common.check_redacted_capture(_translate_intermediate_events, secret_events, secret_reasoning_events)

    # _init_session_id: the init line names the session at turn START, so a killed turn's
    # truncated stdout still yields a resumable id; garbage/absent lines yield None.
    killed_head = (
        '{"type":"system","subtype":"init","cwd":"/workspace/repo","session_id":"abc-123","tools":[]}\n'
        '{"type":"assistant","message":{"content":[{"type":"text","text":"working"}]}}\n'
        '{"type":"assistant","mess'  # truncated mid-line by the kill
    )
    assert _init_session_id(killed_head) == "abc-123"
    assert _init_session_id('{"type":"assistant","message":{}}\n') is None
    assert _init_session_id("") is None

    # _covers_whole_file: the pure interval-union half of read_full_file_reads (the transcript-exec
    # half needs a sandbox, same "pure half only" scoping as everywhere else in this self-check) --
    # extracted to full_read_checks.py (2026-09-29) and imported here UNCHANGED. full_read_checks.py's
    # own self-check proves every case at the source; this proves the import wiring.
    from . import full_read_checks

    assert _covers_whole_file is full_read_checks._covers_whole_file, "read_full_file_reads must use the shared rule"

    # End to end through ainvoke_structured with run_turn stubbed: a validation retry resumes the
    # same session and sends ONLY the retry note (not the spec again); usage sums across attempts;
    # cost is each turn's share of the CLI's session-cumulative total_cost_usd.
    from unittest.mock import patch

    from .cli_agent_exec import TurnResult
    from .structured_output import ainvoke_structured

    def _result_line(session: str, text: str, cost: float) -> str:
        """One CLI stream result line for `session` with the given text and cost."""
        return json.dumps({
            "type": "result", "is_error": False, "session_id": session, "result": text, "total_cost_usd": cost,
            "usage": {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 100, "cache_creation_input_tokens": 1},
        }) + "\n"

    def _drive(thread: str, replies: list[str]) -> tuple[list[tuple[str, str]], ClaudeChatModel]:
        """Runs turns of a fresh model against canned replies; returns the CLI calls made and the model."""
        calls: list[tuple[str, str]] = []

        async def fake_run_turn(provider, thread_id, command, prompt, scratch_prefix, **kwargs):
            """Stub for one CLI turn: records the command and prompt and answers the next reply."""
            calls.append((command, prompt))
            return TurnResult(stdout=replies[len(calls) - 1], stderr="", exit_code=0)

        demo_model = ClaudeChatModel(thread_id=thread, stage="specification", role="draft")
        cli_chat_common.drive_structured_demo(demo_model, __name__, fake_run_turn)
        return calls, demo_model

    calls, demo_model = _drive("thread-dedup", [
        _result_line("sess-a", "not json", 0.02),
        _result_line("sess-a", '{"ok": true}', 0.025),
    ])
    assert len(calls) == 2
    assert "BIG-SPEC" in calls[0][1] and "--resume" not in calls[0][0]
    assert "--resume sess-a" in calls[1][0], calls[1][0]
    assert "BIG-SPEC" not in calls[1][1] and calls[1][1].startswith("That response was rejected"), calls[1][1][:200]
    usage = demo_model._last_usage
    assert usage["input_tokens"] == 20 and usage["cache_read_input_tokens"] == 200, usage
    assert abs(usage["cost"] - 0.025) < 1e-12, f"cumulative cost must not be summed twice: {usage}"

    # The never-observed silent fresh start: the trimmed retry comes back on a DIFFERENT session --
    # re-sent once, in full, with no --resume; all three turns' cost counts.
    calls, demo_model = _drive("thread-guard", [
        _result_line("sess-b", "not json", 0.02),
        _result_line("sess-other", "not json", 0.01),
        _result_line("sess-c", '{"ok": true}', 0.03),
    ])
    assert len(calls) == 3
    assert "BIG-SPEC" not in calls[1][1] and "--resume sess-b" in calls[1][0]
    assert "BIG-SPEC" in calls[2][1] and "--resume" not in calls[2][0], "guard re-send must be full and fresh"
    assert abs(demo_model._last_usage["cost"] - 0.06) < 1e-12, demo_model._last_usage

    # Run fcc2431f's remediation draft, a trimmed copy of the real stream: the model sent its JSON
    # report, a background wait loop timed out afterwards, the CLI re-invoked the model, and its one
    # prose line became the final result. `content` stays that result; `assistant_texts` holds the
    # main-agent texts after the turn's last tool call, in order (the subagent's text, and the
    # lead-in with tool work after it, are left out); ainvoke_structured takes the report from the
    # same CLI turn instead of spending a retry. The same report with a tool call after it may be
    # stale, so it is never the fallback: that turn retries, as before.
    from .schemas_remediation import RemediationDraftResponse

    report = json.dumps({
        "readiness": True, "clarifying_questions": [],
        "remediation_summary": "I read repo-scan-latest.json. It has 8 findings and none is actionable.",
        "findings_addressed": {"status": "absent", "values": [], "reason": "No actionable findings."},
        "dependencies_upgraded": {"status": "absent", "values": [], "reason": "No vulnerability findings."},
        "known_gaps": {"status": "absent", "values": [], "reason": "No actionable finding was left open."},
        "skills_invoked": ["security-review:security-review", "agent:code-simplifier:code-simplifier"],
    })
    chatter = (
        "The background wait loop hit its time limit and was stopped. It was only a status check, so "
        "nothing is lost. The simplifier had already finished and made no edits, so the report I sent stands."
    )
    subagent = "toolu_01JE7E13vZWTKoqHKNhqxkgD"

    def _line(**fields: Any) -> str:
        """One CLI stream JSON line with the fixed session id."""
        return json.dumps({**fields, "session_id": "39f960e9"}) + "\n"

    def _text(text: str, parent: str | None = None) -> str:
        """An assistant text line, optionally inside a subagent's tool call."""
        return _line(type="assistant", parent_tool_use_id=parent, message={"role": "assistant", "content": [{"type": "text", "text": text}]})

    def _tool_use(parent: str | None = None) -> str:
        """An assistant tool_use line, optionally inside a subagent's tool call."""
        block = {"type": "tool_use", "id": "toolu_x", "name": "Bash", "input": {"command": "true"}}
        return _line(type="assistant", parent_tool_use_id=parent, message={"role": "assistant", "content": [block]})

    def _result(text: str, index: int) -> str:
        """A result line carrying `text` at the given result index."""
        return _line(type="result", subtype="success", is_error=False, result=text, result_index=index, total_cost_usd=0.24)

    real_stream = (
        _line(type="system", subtype="init")
        + _text("Scope is small. I'll read the auth-relevant source.")
        + _tool_use()
        + _tool_use(parent=subagent)
        + _text("No changes made.", parent=subagent)
        + _text(report)
        + _result(report, 0)
        + _line(type="system", subtype="task_notification", task_id="bdq4ak26m", status="stopped")
        + _line(type="system", subtype="init")
        + _text(chatter)
        + _result(chatter, 1)
    )
    stale_stream = _line(type="system", subtype="init") + _text(report) + _tool_use() + _text(chatter) + _result(chatter, 0)
    assert _assistant_texts(_parse_claude_jsonl(stale_stream)) == [chatter]
    assert _assistant_texts(_parse_claude_jsonl(_text(report) + _tool_use(parent=subagent) + _text(chatter))) == [chatter], (
        "a subagent's tool call after the report is later work too"
    )
    # Tool work still running after the report (its progress heartbeat) can change files: stale too.
    assert _assistant_texts(_parse_claude_jsonl(_text(report) + _line(type="tool_progress") + _text(chatter))) == [chatter]
    streams: list[str] = []

    async def replay_run_turn(provider, thread_id, command, prompt, scratch_prefix, **kwargs):
        """Stub for one CLI turn: replays the next canned stream as already streamed."""
        stdout = streams.pop(0)
        # Every line but the terminal one already streamed live -- the normal case; nothing for
        # this self-check to persist.
        return TurnResult(stdout=stdout, stderr="", exit_code=0, streamed_line_count=stdout.count("\n") - 1)

    def _remediation_model(thread: str) -> ClaudeChatModel:
        """A remediation draft model for `thread`."""
        return ClaudeChatModel(thread_id=thread, stage="remediation", role="draft")

    with patch(f"{__name__}.run_turn", replay_run_turn), patch(f"{__name__}.get_sandbox_provider", lambda: None):
        streams[:] = [real_stream]
        replay_message = asyncio.run(_remediation_model("thread-bg-chatter").ainvoke([HumanMessage(content="remediate")]))
        assert replay_message.content == chatter, "content is still the result line's text"
        assert replay_message.additional_kwargs["assistant_texts"] == [report, chatter], replay_message.additional_kwargs
        streams[:] = [real_stream]
        replayed = asyncio.run(ainvoke_structured(
            _remediation_model("thread-bg-chatter-2"), [HumanMessage(content="remediate")], RemediationDraftResponse,
        ))
        assert replayed.readiness is True and not streams, "the report is taken on the first CLI turn: no retry"
        streams[:] = [stale_stream, _text(report) + _result(report, 0)]
        retried = asyncio.run(ainvoke_structured(
            _remediation_model("thread-stale-report"), [HumanMessage(content="remediate")], RemediationDraftResponse,
        ))
        assert retried.readiness is True and not streams, "a report with tool work after it is not taken: the turn retries"

    # _plugin_hook_env_prefix: the server decides each plugin hook's mode per stage; the
    # PLUGIN_HOOKS_OFF kill switch beats every map.
    with patch.object(config, "PLUGIN_HOOKS_OFF", frozenset()):
        mctg = _plugin_hook_env_prefix("minimal-code-to-green")
        assert "CAVEMAN_DEFAULT_MODE=caveman " in mctg and "PONYTAIL_DEFAULT_MODE=ultra " in mctg, mctg
        assert "IMPECCABLE_HOOK_DISABLED" not in mctg, "impeccable's hook runs where its design segments do"
        spec = _plugin_hook_env_prefix("specification")
        assert "CAVEMAN_DEFAULT_MODE=off " in spec and "PONYTAIL_DEFAULT_MODE=off " in spec, spec
        assert "IMPECCABLE_HOOK_DISABLED=1 " in spec
        assert "PONYTAIL_DEFAULT_MODE=full " in _plugin_hook_env_prefix("rebuild-r_ac_to_tests"), "prefix key"
        tests = _plugin_hook_env_prefix("ac-to-tests")
        assert "PONYTAIL_DEFAULT_MODE=off " in tests and "CAVEMAN_DEFAULT_MODE=caveman " in tests, tests
        assert "PONYTAIL_DEFAULT_MODE=off " in _plugin_hook_env_prefix("rebuild"), "a prefix key needs its '-'"
    with patch.object(config, "PLUGIN_HOOKS_OFF", frozenset({"caveman", "ponytail", "impeccable"})):
        killed = _plugin_hook_env_prefix("minimal-code-to-green")
        assert killed == "CAVEMAN_DEFAULT_MODE=off PONYTAIL_DEFAULT_MODE=off IMPECCABLE_HOOK_DISABLED=1 ", killed

    # required_skills: a skill a running plugin hook keeps on is not demanded again as a Skill call
    # in a Claude turn; Copilot (no plugin hooks) and a switched-off hook get the full list.
    with patch.object(config, "PLUGIN_HOOKS_OFF", frozenset()):
        assert "ponytail" not in required_skills("minimal-code-to-green", "claude")
        assert "executing-plans" in required_skills("minimal-code-to-green", "claude")
        assert "ponytail" in required_skills("minimal-code-to-green", "copilot")
        assert "AIDW_REQUIRED_SKILLS=" in _required_skills_env_prefix("minimal-code-to-green", "draft")
        assert "ponytail" not in _required_skills_env_prefix("minimal-code-to-green", "draft")
    with patch.object(config, "PLUGIN_HOOKS_OFF", frozenset({"ponytail"})):
        assert "ponytail" in required_skills("minimal-code-to-green", "claude"), "hook off -> skill required again"

    # _rtk_env_prefix: on for the fix-loop stages (incl. every rebuild-<spec> turn via the prefix
    # key), never for a turn whose console output a gate parses -- RTK keeps only failures.
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("AIDW_RTK_STAGES", None)
        assert _rtk_env_prefix("minimal-code-to-green") == "AIDW_RTK=1 "
        assert _rtk_env_prefix("rebuild-r_ac_to_tests") == "AIDW_RTK=1 "
        for artifact_turn in ("ac-test-run", "coverage-run", "e2e-run", "test-hardening-run", "red-gate-r_ac_to_tests", "specification"):
            assert _rtk_env_prefix(artifact_turn) == "", artifact_turn
    with patch.object(config, "RTK_STAGES", frozenset()):
        assert _rtk_env_prefix("minimal-code-to-green") == "", "empty RTK_STAGES = RTK off"

    print("claude_chat_model self-check: all assertions passed")


def _demo() -> None:
    """Self-check for the pure tool-name mapping and the session-cache eviction path (the live
    CLI-exec path needs a sandbox -- see cli_agent_exec.py's and copilot_chat_model.py's own demos
    for the same "pure half only" scoping).
    """
    _demo_argv_prompt_and_events()
    # Session-cache eviction: one thread's dead sandbox must not evict another thread's live
    # sessions -- the shared case, against this module's own cache.
    cli_chat_common.check_session_cache(_session_cache)
    _demo_redaction_and_turns()


if __name__ == "__main__":
    # Re-dispatch through the PACKAGE name on purpose. `python -m src.claude_chat_model` loads this
    # file as "__main__", so a direct `_demo()` call would import this module a second time as a
    # non-package import -- splitting this module's own module-level `_session_ids` dict across two
    # sys.modules entries and silently breaking the eviction self-check above. Re-dispatching
    # through `from src.claude_chat_model import` ensures there is only one copy of this module in
    # sys.modules. This convention is unconditional across this codebase (see cli_agent_exec.py,
    # copilot_chat_model.py).
    from src.claude_chat_model import _demo as _packaged_demo

    _packaged_demo()
