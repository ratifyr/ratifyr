"""LangChain chat-model adapter backed by the GitHub Copilot CLI, run as a per-turn subprocess exec
inside the sandbox (cli_agent_exec.py's module docstring covers the shared runner both provider
modules build on).

This replaces the previous SDK-based implementation, which held a persistent TCP-connected
CopilotClient/CopilotSession pair open for the life of a LangGraph thread (session.send(), a
SessionEventType event stream, on_permission_request callbacks). None of that exists anymore: like
claude_chat_model.py, the CLI itself is stateless between invocations, and the whole of a session's
state is the CLI's own `session_id` string, threaded back in via `--session-id` on every turn after
the first (see _session_ids below). Full-authority mode (BR-6) is likewise no longer a
create_session(on_permission_request=PermissionHandler.approve_all) callback -- it is the
unconditional `--no-ask-user` flag _agenerate_inner passes on every turn.

This module deliberately imports nothing from the `copilot` package anymore, for the same reason
claude_chat_model.py never did: the SDK types (CopilotClient, CopilotSession, MCPServerConfig,
PreToolUseHandler, ...) only ever modeled the now-retired persistent session, and
part-1-provider-unification-tasks/progress.md's own task-dependency table requires this module's
`from copilot import ...` lines gone before a later task removes the `github-copilot-sdk` pip
dependency entirely.

UNVERIFIED against real output, stated plainly rather than papered over (task-3-brief.md): GitHub's
own reference docs confirm `copilot -p --output-format=json` emits JSONL (one JSON object per line,
unlike Claude's single terminal object), but no real invocation's actual per-line content was
sampled before writing this module -- no `copilot` binary is installed or authenticated in this dev
environment to sample one against (confirmed empirically: `which copilot` finds nothing here).
_parse_copilot_jsonl/_agenerate_inner below therefore treat the LAST parsed line as the
result-shaped summary event (by analogy with Claude's one-object shape) for
result/is_error/usage/total_cost_usd, but scan EVERY parsed line for a `session_id` field rather
than assuming its position, per the brief's explicit instruction -- the highest-risk unverified
guess in this whole module. A completely unparseable stream fails loud (RuntimeError); an
unexpected-but-parseable shape degrades to falsy defaults plus a logged warning rather than
crashing. Fixing this parser against a real container's real output is Task 12's (final
verification) named job, not a defect being hidden here.

Update (task-3-report.md, Part 2 Task 3): in a later dev environment, `which copilot` still finds
nothing (no persistent PATH install here either), but `npx --yes @github/copilot` fetches and runs
a real, authenticatable CLI on demand -- combined with a `gh auth token` credential, this produced
the first real output from this CLI seen anywhere in this project's history (task-3-report.md has
the full transcript and circumstances). It confirms the non-final-line envelope shape (a
dot-namespaced `type` string, a `data` dict, `id`/`timestamp`/`parentId`, optional `ephemeral`) but
hit a real quota_exceeded error before the model ever invoked a tool, so a real tool-call-shaped
line is still unconfirmed -- see _translate_intermediate_events' own docstring below. It also
surfaced a concrete, real gap in the session_id scan just below: the real terminal line's own
session identifier is camelCase `sessionId`, not the snake_case `session_id` this module scans
for, so real multi-turn `--session-id` continuity is very likely broken today. That is final-line
parsing, out of THIS task's scope (task-3-brief.md: "the existing final-result parsing... is
untouched") -- flagged here rather than silently carried forward uncorrected.

Update (Phase E known-bugs fix, this task): the two gaps flagged directly above are now fixed.
_parse_copilot_jsonl checks "sessionId" first (snake_case kept only as a cheap, non-contractual
fallback), so --session-id continuity now works against the real capture instead of silently never
firing. Separately, the real capture's `usage` object ({"premiumRequests", "totalApiDurationMs",
"sessionDurationMs", "codeChanges"}) shares no keys with the input_tokens/output_tokens this module
used to read with a fabricated `0` default -- _extract_usage (defined below _parse_copilot_jsonl)
now reads them with no fabricated default, so "not reported" comes back None rather than a
misleading "measured zero"; premiumRequests (the one real cost-adjacent number this CLI version
actually reports) is surfaced under its own name instead. Both fixes are proven against the same
real captured sample in _demo(), not a fixture invented to agree with the code.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shlex
import uuid
from typing import Any, ClassVar, Unpack

from langchain_core.callbacks import AsyncCallbackManagerForLLMRun
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import PrivateAttr

from . import config
from . import telemetry
from . import cli_chat_common
from .cli_chat_common import ChatModelOptions, CliChatModel
from .session_roles import role_matches
from .cli_agent_exec import (
    _SCRATCH_DIR,
    SessionCache,
    flatten_messages_to_prompt,
    parse_jsonl_line,
    run_turn,
)
from .prompt_loader import load_prompt
from ratifyr_report.redaction import redact_text, redact_value
from .run_events import RunEvent, RunEventType
from .sandbox import SandboxProvider, get_sandbox_provider
from .tool_grant import grant_env_prefix

logger = logging.getLogger(__name__)

# Shared session-id + resume-state cache (cli_agent_exec.SessionCache -- see its docstring for the
# keying, eviction, and Phase E audit C-2 tri-state rules both providers used to duplicate here).
# This module's own instance, never shared with claude_chat_model's: evicting one provider's
# sessions must not touch the other's. The Copilot side of the resume classification is
# QUOTA-BLOCKED (module docstring: no authenticated `copilot` binary in this environment) -- the
# RULE is identical to Claude's (same shared classify_resume call), but every real-world trigger of
# it here is inference, never confirmed against a real killed-then-resumed Copilot session. The two
# dict aliases below are the SAME objects as the cache's own (not copies) -- chat_model._demo and
# this module's _demo reach them by these names.
_session_cache = SessionCache("Copilot")
_session_ids = _session_cache.session_ids
_resume_states = _session_cache.resume_states

# Allowlist entries that name Claude-only capabilities and must never reach this CLI's
# --available-tools/--excluded-tools: builtin:task is Claude's subagent-launch tool (Agent),
# added to shared stage allowlists 2026-08-24 -- Copilot has no equivalent, and an unknown
# builtin here is unverified behavior (reject vs ignore), so it is filtered rather than risked.
_CLAUDE_ONLY_TOOLS = frozenset({"builtin:task"})


def _messages_to_prompt(messages: list[BaseMessage]) -> str:
    """Flatten a LangChain message list into a single Copilot CLI prompt string.

    The text-flatten core is cli_agent_exec.flatten_messages_to_prompt, shared with
    claude_chat_model._messages_to_prompt (SystemMessage gets an "Instructions:" prefix, everything
    else passes through verbatim, parts joined with a blank line). Unlike Claude's wrapper, this
    one drops ALL multimodal content instead of translating any of it to an attachment. The old SDK
    version translated image_url parts into a Copilot Attachment over the live session
    (_content_part_to_attachment, now deleted along with the rest of the SDK plumbing); the
    verified Copilot CLI flags table (task-3-brief.md) has no attachment/file flag to translate one
    into over `-p`'s stdin-string interface, and no stage in this pipeline currently sends Copilot
    an image. Not attempted here as a ponytail-style deliberate cut, not an oversight -- same
    upgrade path as Claude's: mirror write_scratch_file for binary payloads and pass the result via
    a flag per part, if a real Copilot CLI flag for it is ever confirmed.
    """
    return flatten_messages_to_prompt(
        messages,
        "dropped %d non-text content part(s) -- CopilotChatModel has no multimodal "
        "support over the CLI",
    )


def _parse_copilot_jsonl(stdout: str) -> tuple[list[dict[str, Any]], str | None]:
    """Parse `copilot -p --output-format json`'s JSONL stdout into (events, session_id).

    Pure and side-effect-free so _demo can exercise the genuinely uncertain part of this module
    (see the module docstring) without a live sandbox. Each line is parsed independently so one
    malformed/non-JSON line cannot crash the whole turn -- it is simply skipped, the same defensive
    per-line handling gates/skill_gate.py already uses reading Copilot's other JSONL log
    (session-state/events.jsonl). Only dict-shaped lines are kept, so every caller can treat every
    element of `events` as a dict without a repeated isinstance check.

    session_id is the one field scanned across EVERY line rather than assumed to live only on the
    last one -- the brief's explicit defensive instruction, because this is the highest-risk
    unverified guess in this whole module. The LAST occurrence found wins, on the assumption a
    later event is at least as authoritative as an earlier one if more than one line happens to
    carry it.
    """
    # Line parsing itself is now the shared cli_agent_exec.parse_jsonl_line (Agent Narration
    # Drawer feature) -- the incremental streaming path in run_turn applies the exact same rule,
    # so TurnResult.streamed_line_count (a plain index into this function's own `events` list)
    # stays meaningful for both. Session-id scanning below is unchanged, still specific to this
    # provider's own unconfirmed-key-name guess.
    events: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        parsed_line = parse_jsonl_line(line)
        if parsed_line is not None:
            events.append(parsed_line)

    session_id: str | None = None
    for event in events:
        # Real capture (2026-08-23, task-3-report.md): the CLI's own terminal line names this
        # field camelCase "sessionId", checked first since it is the one confirmed-real key.
        # "session_id" stays as a cheap fallback -- never observed, not contractual, but free to
        # keep in case some line/future CLI version reports the snake_case spelling instead.
        candidate = event.get("sessionId") or event.get("session_id")
        if isinstance(candidate, str) and candidate:
            session_id = candidate
    return events, session_id


def _reply_text(events: list[dict[str, Any]], final: dict[str, Any]) -> str:
    """The turn's final assistant reply. The real CLI's terminal `result` line carries no text at
    all -- only sessionId/exitCode/usage (captured live 2026-10-06, v1.0.91) -- so reading
    final["result"] returned "" for every real turn and every structured stage failed validation.
    The reply is the last non-empty `assistant.message` event's `data.content`; a `result` text
    field, if a CLI build ever sends one, still wins."""
    if isinstance(final.get("result"), str):
        return final["result"]
    for event in reversed(events):
        if event.get("type") == "assistant.message":
            content = (event.get("data") or {}).get("content")
            if isinstance(content, str) and content:
                return content
    return ""


def _assistant_texts(events: list[dict[str, Any]]) -> list[str]:
    """Every non-empty `assistant.message` content after the turn's last tool call, in order --
    the earlier replies _reply_text's "last one wins" drops, which
    structured_output.ainvoke_structured falls back to when the last one is not the answer
    (claude_chat_model._assistant_texts has the full story). A message that requests tools is
    followed by that work, so it clears everything before it, its own content included."""
    texts: list[str] = []
    for event in events:
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        if data.get("toolRequests") or str(event.get("type", "")).startswith("tool."):
            texts.clear()
        elif event.get("type") == "assistant.message" and isinstance(data.get("content"), str) and data["content"]:
            texts.append(data["content"])
    return texts


def _extract_usage(final: dict[str, Any], model_name: str | None) -> dict[str, Any]:
    """Build the `_last_usage`-shaped dict from a turn's final result-shaped JSONL line.

    Pure, so _demo can assert this against the real captured sample without a live sandbox (same
    "pure half only" scoping as _parse_copilot_jsonl above) -- _agenerate_inner just calls this and
    assigns the result to self._last_usage.

    Real capture (2026-08-23, task-3-report.md): the terminal line's `usage` object is
    {"premiumRequests": 0, "totalApiDurationMs": ..., "sessionDurationMs": ..., "codeChanges":
    {...}} -- it shares NO keys with input_tokens/output_tokens, and there is no total_cost_usd
    anywhere on the line. Reading those with a fabricated `0`/None default (the old code) made
    Copilot's token/cost tracking silently report "measured zero" for every real turn, which is a
    different claim than the true one: this CLI version does not report a token count or a dollar
    cost at all. `.get()` with no fabricated default is used instead, so a genuinely absent number
    comes back None -- the same "never fabricate a 0" principle claude_chat_model.py's own
    _last_usage comment states. Old snake_case keys are kept as the read path (not renamed) in case
    a future CLI version reports them; premiumRequests -- GitHub Copilot's own billing unit, the one
    real cost-adjacent number this version does report -- is surfaced under its own honest name
    rather than mislabeled as a token count or a dollar cost, which it is neither.
    """
    usage = final.get("usage") or {}
    return {
        "model": model_name or "default",
        "input_tokens": usage.get("input_tokens"),
        "output_tokens": usage.get("output_tokens"),
        "cost": final.get("total_cost_usd"),
        "premium_requests": usage.get("premiumRequests"),
    }


def _tool_call_event(
    data: dict[str, Any], verb: str, ts: Any, *, run_id: str, session_id: str, stage: str, node: str,
) -> RunEvent:
    """One `tool.*` line's TOOL_CALL RunEvent: the tool's name from whichever plausible key carries
    it (falling back to the event's verb, then "unknown"), the line's data copied (never mutated)
    with its envelope timestamp, and both summary and payload redacted."""
    # Defensive key-name scan (same spirit as _parse_copilot_jsonl's own session_id scan
    # just above): which key actually carries the tool's name is exactly as unconfirmed as
    # the "tool.*" namespace guess itself, so try the plausible spellings rather than
    # committing to one -- `verb` (e.g. "call_start" in "tool.call_start") is the
    # last-resort fallback so a tool call with no recognizable name field still yields a
    # non-empty summary.
    tool_name = data.get("name") or data.get("toolName") or data.get("tool_name") or verb or "unknown"
    payload = dict(data)  # copy -- never mutate the caller's own parsed event in place
    if ts is not None:
        payload["envelope_ts"] = ts
    return RunEvent(
        run_id=run_id,
        session_id=session_id,
        type=RunEventType.TOOL_CALL,
        stage=stage,
        node=node,
        # Task 5 (Part 2 run-visibility): this is real captured tool-call content
        # reaching a human-facing event log for the first time -- redact_text/
        # redact_value (redaction.py, shared with telemetry.py's own long-standing
        # command scrub) scrub it here, before this RunEvent ever reaches
        # run_event_store.append_event/run_event_stream.emit_live.
        summary=redact_text(f"tool call: {tool_name}"),
        payload=redact_value(payload),
    )


def _classify_one_event(
    raw_event: dict[str, Any],
    *,
    run_id: str,
    session_id: str,
    stage: str,
    node: str,
) -> list[RunEvent]:
    """Classify ONE already-parsed Copilot JSONL line into zero or more RunEvents.

    Extracted from _translate_intermediate_events' own per-line loop body (Agent Narration Drawer
    feature) so cli_agent_exec.run_turn's incremental streaming path can classify a single line the
    instant it arrives, while _translate_intermediate_events itself stays a thin batch wrapper --
    see that function's own docstring for the full behavioral contract this preserves unchanged.
    Returns a list (not Optional) for shape parity with claude_chat_model._classify_one_event,
    even though this provider's own per-line classification never yields more than one event.
    """
    event_type = raw_event.get("type")
    if not isinstance(event_type, str):
        return []
    namespace, _, verb = event_type.partition(".")
    raw_data = raw_event.get("data")
    data = raw_data if isinstance(raw_data, dict) else {}
    ts = raw_event.get("timestamp")

    if namespace == "tool":
        return [_tool_call_event(data, verb, ts, run_id=run_id, session_id=session_id, stage=stage, node=node)]

    if event_type == "assistant.message_delta":
        # `deltaContent` is the real CLI's field (captured live 2026-10-06, v1.0.91).
        text = data.get("deltaContent") or data.get("text") or data.get("content")
        if not isinstance(text, str) or not text:
            return []  # surprise shape, or genuinely nothing to narrate -- never fabricate
        head = text[:160]
        if len(text) > 160:
            head += "..."
        payload = {"text": text}
        if ts is not None:
            payload["envelope_ts"] = ts
        return [
            RunEvent(
                run_id=run_id,
                session_id=session_id,
                type=RunEventType.REASONING,
                stage=stage,
                node=node,
                summary=redact_text(head),
                payload=redact_value(payload),
            )
        ]
    return []


def _translate_intermediate_events(
    intermediate_events: list[dict[str, Any]],
    *,
    run_id: str,
    session_id: str,
    stage: str,
    node: str,
) -> list[RunEvent]:
    """Translate Copilot's intermediate (non-final) parsed JSONL lines into Task-1-shaped
    RunEvents, tool-call granularity where a line represents one (task-3-brief.md). `_agenerate_inner`
    passes `events[:-1]` here -- every parsed line EXCEPT the last, which stays the result-shaped
    summary line handled separately and left untouched by this task.

    Not every intermediate line becomes a RunEvent: only ones this function can positively identify
    as tool-call-shaped do (task-3's explicit instruction -- "not every line necessarily is one").
    Everything else (session/status bookkeeping, plain assistant text, ...) is silently skipped,
    the same defensive-skip spirit _parse_copilot_jsonl already applies to a malformed line.

    CONFIRMED REAL (task-3-report.md: a real, authenticated `copilot -p --output-format json`
    invocation, captured 2026-08-23 via `npx --yes @github/copilot` + a `gh auth token` credential
    -- the first real output from this CLI seen anywhere in this project's history): every
    intermediate line carries a dot-namespaced `type` string ("session.mcp_server_status_changed",
    "user.message", "assistant.turn_start", "model.call_start", "assistant.turn_end",
    "assistant.idle", ...), an event-specific `data` dict (sometimes empty), an `id`, a `timestamp`,
    and a `parentId`; some additionally carry `ephemeral: true` for transient UI-status noise. That
    real capture hit a real quota_exceeded error before the model ever invoked a tool, so it
    contains ZERO real tool-call-shaped lines -- there is no confirmed-real example of one anywhere
    yet (module docstring). The `namespace == "tool"` check below is therefore a defensible
    INFERENCE from the one confirmed-real naming convention above (a tool call plausibly lives
    under its own single-word "tool" domain, exactly the way session/user/assistant/model each get
    their own) -- NOT a confirmed-real shape. Task 14's whole-Part sweep against a real Copilot run
    is what actually proves or disproves this guess; flagged here rather than papered over, the
    same standard this module already holds `_parse_copilot_jsonl` to.

    Phase E audit finding 3 (capture half), same INFERENCE caveat as the "tool" namespace guess
    above (this provider is quota-blocked -- module docstring -- so nothing here is confirmed
    against real narration content): an `assistant.message_delta` line -- the exact type string
    this module's own docstring already names as one of the real confirmed `type` values this CLI
    emits, just never captured carrying real content (the one real capture hit quota first) --
    becomes a RunEventType.REASONING event when `data` carries a plausible text field (`text` or
    `content`, the same defensive multi-spelling-scan spirit `_parse_copilot_jsonl`'s own
    session_id lookup already uses for an unconfirmed key name). Any other shape for that line --
    no `data`, no text-shaped field inside it, an empty string -- is silently skipped rather than
    fabricated: fail-soft on a surprise shape is the same standing contract every guess in this
    module already follows.

    Phase E audit finding 6 (capture half): every real captured envelope line -- tool-shaped or
    not -- carries a real `timestamp` sibling field (module docstring: "an `id`, a `timestamp`,
    and a `parentId`"). Folded into every event's payload as `envelope_ts` when present, never
    fabricated when the line happens to lack one -- named distinctly from `RunEvent.ts` (the
    dataclass field DB-assigns on append) so nothing downstream conflates the CLI's own reported
    timestamp with the store's insertion timestamp; they answer different questions.
    """
    translated: list[RunEvent] = []
    for raw_event in intermediate_events:
        translated.extend(
            _classify_one_event(raw_event, run_id=run_id, session_id=session_id, stage=stage, node=node)
        )
    return translated


def _required_skills_env_prefix(stage: str, role: str) -> str:
    """Shell env-var prefix for the skill-enforcement Stop hook, Copilot side -- mirrors
    claude_chat_model._required_skills_env_prefix exactly (same config source, same draft-only
    scoping, same reasoning; duplicated rather than shared to avoid a circular import between the
    two provider modules, matching this file's existing per-provider-helper convention, e.g.
    _map_tool_names existing independently in both files rather than one importing the other's --
    but see `session_roles.role_matches` below: the ROLE-RECOGNITION half of this function no
    longer needs that duplication, only the stage-lookup/env-string-formatting half around it).

    User directive, 2026-09-17: the skill-enforcement Stop hook generalizes to both providers --
    confirmed live that Copilot CLI 1.0.86-2 has its own real hooks mechanism (`copilot help
    config`'s `hooks`/`disableAllHooks` keys), with a `Stop` event firing `stop_hook_active`/
    `transcript_path` in its stdin JSON, close enough to Claude Code's own shape that
    sandbox-image/hooks/require-skills-stop.mjs needed no stdin-handling changes, only a second
    transcript-line shape to recognize (Copilot's dedicated `{"type":"skill.invoked","data":
    {"name":...}}` event, vs Claude's generic tool_use block named "Skill").

    Root-caused 2026-09-19: mirrors claude_chat_model._required_skills_env_prefix's identical bug
    (see that function's own docstring) -- `role != "draft"` compared against a role shape
    (`draft-<run_id>-<cycle>`) no real caller has used since the fresh-session-per-lap fix, so this
    returned `""` unconditionally on every real call. Copilot's own Stop-hook wiring inherits the
    same fix, even though skill_gate.py's post-hoc verification is permanently unavailable for this
    provider regardless (config.py's REQUIRED_SKILLS_BY_STAGE comment) -- this hook was the only
    enforcement Copilot ever had for these skills, so its being dead mattered MORE here, not less.
    Fixed via `session_roles.role_matches` (a leaf module, safe for both provider files to import
    directly) rather than re-writing the same hand-rolled check correctly a second time.
    """
    if not role_matches(role, "draft"):
        return ""
    required_skills = config.REQUIRED_SKILLS_BY_STAGE.get(stage, [])
    if not required_skills:
        return ""
    return f"AIDW_REQUIRED_SKILLS={shlex.quote(','.join(required_skills))} "


def _full_read_env_prefix(_stage: str, _role: str) -> str:
    """Copilot side of claude_chat_model._full_read_env_prefix -- ALWAYS returns "" (parameters
    unused, prefixed with `_` on purpose), never "sometimes empty" the way the Claude version is.

    NOT a placeholder to fill in later without further work: `read_full_file_reads` above is a
    documented, permanent-until-verified capability gap for this provider (no confirmed CLI-exec
    transcript equivalent exists for a generic tool call the way Claude's tool_use blocks are
    confirmed against a real captured sample -- see that function's own docstring). Arming
    sandbox-image/hooks/check-full-read-stop.mjs's transcript-coverage check for Copilot without
    that confirmation would mean guessing at a transcript shape this codebase has never verified --
    exactly the "confirm against reality, don't just assume" line read_skill_invocations/
    read_full_file_reads already refuse to cross. Until someone captures a real Copilot turn's
    transcript and confirms what a generic tool call (not just the dedicated `skill.invoked`
    event require-skills-stop.mjs already relies on) looks like there, this stays a hard `""` --
    never gated on stage/role at all, so a call site here can never accidentally arm a check this
    provider cannot honestly support.
    """
    return ""


def _build_copilot_command(argv: list[str], timeout_seconds: int, env_prefix: str = "") -> str:
    """Build the Copilot turn's command, which feeds `-p` its value from stdin via shell expansion.

    Pure string construction, no I/O -- so _demo can assert its exact shape without a live sandbox
    (same "pure half only" scoping as _parse_copilot_jsonl above). See the call site in
    _agenerate_inner for why `-p` gets its value this way at all (the real CLI has no stdin-fed
    prompt mode). The whole string is what the launcher's `sh -c` runs as the agent user, and
    run_turn's vscode shell redirects the prompt file into its stdin (R7: the agent never opens
    vscode's turn files, it only gets the descriptor) -- so `$(cat)` reads the prompt.

    argv[0] must be "copilot" (the caller's own hardcoded first element, never touched again after
    construction) -- everything in argv[1:] is flags only; `-p`'s value is never one of them.
    """
    assert argv and argv[0] == "copilot", f"expected argv[0] == 'copilot', got argv={argv!r}"
    # Double-quoted command substitution: the shell fixes where this quoted argument starts and
    # ends from THIS literal text, before it ever runs `cat` -- the prompt's bytes only appear
    # afterward, already-parsed, dropped into that one argument slot. A double-quoted
    # substitution's result is never re-split, glob-expanded, or re-parsed for further
    # substitution, so nothing the prompt could contain (quotes, backticks, `$(...)`, semicolons,
    # newlines) can widen its own quoting or inject a second command.
    return (
        f'{env_prefix}COPILOT_TASK_WAIT_TIMEOUT_SECONDS={timeout_seconds} copilot -p "$(cat)" '
        f"{shlex.join(argv[1:])}"
    )


def _apply_disabled_skills_instruction(prompt: str, disabled_skills: list[str] | None) -> str:
    """Prepend the Spec's soft `disabled_skills` instruction to the prompt text, or return
    `prompt` unchanged when there is nothing to disable (Phase E audit I-4).

    The Spec: "`disabled_skills` stays a soft `--append-system-prompt` instruction for both"
    providers. Claude has that flag; the verified Copilot CLI flags table has no equivalent (or
    any) system-prompt-append flag at all, and inventing one would be exactly the "speculative
    extra flag beyond the brief's table" this codebase's own review culture already warns against
    elsewhere in this module. The Spec's own fallback needs no flag, though: the identical
    instruction text claude_chat_model.py passes via --append-system-prompt (see that module's
    `_agenerate_inner`) works exactly as well prepended to the prompt TEXT itself, which every
    Copilot turn already sends over `-p`. This regressed a real capability the pre-rewrite SDK
    path enforced (`disabled_skills=disabled_skills` passed into the old SDK session) --
    confirmed live (config.py's own COPILOT_DISABLED_SKILLS comment): with these two skills
    reachable, a draft stage spent its whole turn invoking skills instead of writing code. A
    prompt-level instruction is soft (a model can still ignore it -- the same ceiling
    --append-system-prompt itself has on the Claude side), but strictly better than the
    unconditional silent drop this replaces.

    Pure, so _demo can assert the exact text without a live sandbox -- same "pure half only"
    scoping as _build_copilot_command above.
    """
    if not disabled_skills:
        return prompt
    return (
        "Do not invoke these skills this turn under any circumstances: "
        f"{', '.join(disabled_skills)}.\n\n{prompt}"
    )


class CopilotChatModel(CliChatModel):
    """A LangChain chat model driving the GitHub Copilot CLI as a per-turn subprocess exec inside
    the sandbox (cli_agent_exec.run_turn), matching ClaudeChatModel's public shape -- see this
    module's own docstring for why there is no live client/session object anymore.

    Session lifecycle mirrors ClaudeChatModel's exactly: each turn is a fresh CLI invocation,
    continuity comes entirely from `--session-id <session_id>`, where session_id is whatever the
    CLI itself returned from the previous turn (parsed from the JSONL --output-format=json stream),
    cached in this module's _session_ids dict keyed the same way Claude keys its own. Fields and
    session bookkeeping shared with Claude live on CliChatModel.
    """

    session_cache: ClassVar[SessionCache] = _session_cache

    # Same core shape as claude_chat_model.ClaudeChatModel._last_usage (model/input_tokens/
    # output_tokens/cost), for the provider-agnostic OTEL span attributes _agenerate sets below,
    # plus one Copilot-only key (premium_requests) -- see _extract_usage's own docstring for the
    # real 2026-08-23 capture this is built from. reasoning_tokens/cache_read_tokens/
    # cache_write_tokens are NOT included -- unlike the old SDK's ASSISTANT_USAGE event, this CLI's
    # real usage shape reports none of them, and a fabricated 0 would read as "measured zero"
    # instead of "not reported" to anything that later reads this dict.
    _last_usage: dict[str, Any] | None = PrivateAttr(default=None)

    @property
    def _llm_type(self) -> str:
        """LangChain's identifier for this chat model type."""
        return "github-copilot"

    async def _agenerate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: AsyncCallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        # Provider-agnostic wrapping (span naming, attributes, the _last_usage reset/read) --
        # identical to claude_chat_model.ClaudeChatModel._agenerate, it only touches
        # self.thread_id/stage/role/model_name and self._agenerate_inner.
        """Runs one Copilot turn inside an llm/<stage>/<role> tracing span and attaches the turn's
        reported token usage and model to it."""
        with telemetry.tracer.start_as_current_span(
            f"llm/{self.stage}/{self.role}",
            attributes={
                "thread_id": self.thread_id,
                "stage": self.stage,
                "role": self.role,
                "gen_ai.request.model": self.model_name or "default",
            },
        ) as llm_span:
            self._last_usage = None  # never attach a previous call's numbers to this span
            result = await self._agenerate_inner(messages, stop=stop, run_manager=run_manager, **kwargs)
            if self._last_usage is not None:
                # input_tokens/output_tokens are None, not 0, when this CLI version's real usage
                # shape doesn't report them (_extract_usage's own docstring) -- set_attribute
                # rejects a None value (logs an error, does not raise), so it is only called when
                # there is a real number to attach; an unreported count means no attribute at all,
                # never a fabricated 0 span value.
                if self._last_usage["input_tokens"] is not None:
                    llm_span.set_attribute("gen_ai.usage.input_tokens", self._last_usage["input_tokens"])
                if self._last_usage["output_tokens"] is not None:
                    llm_span.set_attribute("gen_ai.usage.output_tokens", self._last_usage["output_tokens"])
                llm_span.set_attribute("gen_ai.response.model", self._last_usage["model"])
            return result

    def _effective_mode(self) -> str:
        """The --mode value for this turn: agent_mode as-is, except "shell", which has no verified
        Copilot CLI value and falls back to "autopilot" (logged)."""
        mode = self.agent_mode
        if mode == "shell":
            # Only interactive|plan|autopilot are documented for --mode in the verified flags
            # table -- "shell" is a value this codebase's own Literal defines for other purposes
            # (see claude_chat_model's --permission-mode mapping), not a confirmed Copilot CLI
            # value. Falling back rather than guessing the CLI accepts an unlisted value.
            logger.info(
                "agent_mode='shell' has no verified --mode value for the Copilot CLI -- falling "
                "back to 'autopilot' for this turn (stage=%s role=%s)",
                self.stage,
                self.role,
            )
            mode = "autopilot"
        return mode

    def _tool_filter_flags(self) -> list[str]:
        """--available-tools (the allowlist wins when both are set) or --excluded-tools, each minus
        the Claude-only tools; [] when neither is set or nothing is left after filtering."""
        # Copilot's own vocabulary ("builtin:<name>", config.READ_ONLY_AVAILABLE_TOOLS) already IS
        # --available-tools/--excluded-tools' native shape -- passed straight through, no mapping
        # table needed here (contrast claude_chat_model._map_tool_names). Allowlist wins over
        # blocklist when both are set, same precedent as the old SDK version and Claude's CLI
        # mapping (Phase A0's spike: blocklisting is incomplete, an allowlist is the only reliable
        # read-only boundary).
        #
        # _CLAUDE_ONLY_TOOLS is the one exception to "passed straight through": builtin:task names
        # Claude's subagent-launch tool (Agent) and exists in no Copilot CLI vocabulary. Stage
        # allowlists are written once for both providers, so it must be filtered here rather than
        # trusted to be "silently ignored" -- whether this CLI rejects or ignores an unknown
        # builtin is unverified, and a rejected flag would fail every minimal-code-to-green/
        # remediation draft turn under this provider (2026-08-24 audit).
        if self.available_tools:
            passthrough = [t for t in self.available_tools if t not in _CLAUDE_ONLY_TOOLS]
            return ["--available-tools", ",".join(passthrough)] if passthrough else []
        if self.excluded_tools:
            passthrough = [t for t in self.excluded_tools if t not in _CLAUDE_ONLY_TOOLS]
            return ["--excluded-tools", ",".join(passthrough)] if passthrough else []
        return []

    def _warn_unsupported_fields(self) -> None:
        """Logs a warning for each set field this CLI has no equivalent for (a pre-tool-use hook,
        terminal tools, inline custom agents); the turn proceeds without them."""
        if self.pre_tool_use_hook is not None:
            logger.warning(
                "CopilotChatModel.pre_tool_use_hook is set but Layer 1 write-scope enforcement has "
                "no CLI equivalent to translate it into -- Layer 2's git-diff gate "
                "(gates/write_scope_gate.py) is authoritative regardless, so this turn proceeds "
                "without it"
            )
        if self.tools:
            logger.warning(
                "CopilotChatModel.tools is set but there is no CLI terminal-tool mechanism to "
                "translate it into -- structured_output.ainvoke_structured's JSON-schema-prompting "
                "retry loop is this provider's structured-output mechanism instead; this turn "
                "ignores it"
            )
        if self.custom_agents:
            logger.warning(
                "CopilotChatModel.custom_agents is set but the verified Copilot CLI flags table "
                "(task-3-brief.md) has only --agent=<name> to select a predefined agent (already "
                "covered by self.agent below), no flag for inline custom-agent definitions -- this "
                "turn ignores it"
            )

    def _build_argv(self, session_id: str | None, prompt: str) -> tuple[list[str], str]:
        """The CLI argv up to --agent, and the prompt with the disabled-skills instruction prepended
        (extracted from _agenerate_inner; behaviour unchanged)."""
        # `-p`'s own value is deliberately NOT put in argv here (unlike Claude's stdin-fed
        # `["claude", "-p", ...]` -- see claude_chat_model.py, confirmed working). Verified against
        # the real CLI, v1.0.79 (task-12-report.md "BUG A"): `-p`/`--prompt` has no stdin-fed mode
        # at all -- it always requires the prompt as `-p`'s own next argv token, no matter what's
        # piped in. 4 independent real-CLI probes confirmed this: bare `-p` followed by more flags
        # -> "Invalid command format ... prompt was not quoted"; `-p` with no following token ->
        # "argument missing"; `-p` with an explicit quoted value -> proceeds past parsing straight
        # to the auth check; `-p -` -> "-" taken as a literal 1-char prompt, not a stdin marker.
        # cli_agent_exec.run_turn's stdin redirection (`< scratch_prefix`) is correct for and
        # required by Claude, but is simply not a mechanism this CLI ever reads its prompt from.
        # `-p`'s real value is supplied via shell expansion of that same stdin, right before
        # `command` is built below, near the end of this function -- see the comment there.
        argv = ["copilot", "--output-format", "json"]
        # --session-id, not the flags-table-documented --resume: --resume alone opens an
        # interactive picker that needs a TTY a headless sandbox exec never has, whereas
        # --session-id resumes the exact id with no prompt (task-3-brief.md's explicit preference).
        if session_id:
            argv += ["--session-id", session_id]

        argv += ["--mode", self._effective_mode()]

        # Full-authority mode (BR-6): unconditional, unlike the old SDK's
        # on_permission_request=PermissionHandler.approve_all callback -- there is no per-call-site
        # opt-out because no stage in this pipeline ever wants an interactive pause here; the only
        # pauses in this system are the Gates implemented as LangGraph interrupts.
        argv.append("--no-ask-user")

        # Always included, not conditional on secrets actually being in play this turn -- the
        # brief is unconditional here ("--secret-env-vars always includes whatever
        # secret_env_names() returns"), and sorted() keeps the built command deterministic/testable
        # rather than varying with set iteration order.
        argv += ["--secret-env-vars", ",".join(sorted(secret_env_names()))]

        argv += self._tool_filter_flags()

        self._warn_unsupported_fields()

        # [] (not None) in the no-sandbox branch on purpose -- iterated directly below to emit one
        # --plugin-dir per entry.
        plugin_directories: list[str] = config.COPILOT_PLUGIN_DIRECTORIES if self.sandbox is not None else []
        for directory in plugin_directories:
            argv += ["--plugin-dir", directory]

        # Same gating as the old SDK version's _get_session: skills only exist because
        # --plugin-dir loaded them, so with no plugin dirs there is nothing to disable regardless
        # of what disabled_skills says.
        disabled_skills = (
            (self.disabled_skills if self.disabled_skills is not None else config.COPILOT_DISABLED_SKILLS)
            if plugin_directories
            else None
        )
        # Phase E audit I-4: see _apply_disabled_skills_instruction's own docstring for why this
        # is a prompt-text prepend rather than a CLI flag, and why that is the Spec-required
        # fallback rather than a workaround.
        prompt = _apply_disabled_skills_instruction(prompt, disabled_skills)

        if self.model_name:
            argv += ["--model", self.model_name]
        if self.agent:
            argv += ["--agent", self.agent]
        return argv, prompt

    def _record_killed_turn(self, session_id: str | None, messages: list[BaseMessage]) -> None:
        """A turn killed mid-turn (timeout): when a session was being resumed, marks its resume
        continuity "unknown" (kept, never dropped) and records the prompt as sent, so an identical
        infra retry can send a short "continue" instead. No-op without a session id."""
        if not session_id:
            return
        _resume_states[self._session_key] = "unknown"
        # The killed turn's session did receive this prompt -- an identical infra retry
        # can send a short "continue" instead of the whole prompt again.
        _session_cache.record_sent(self._session_key, session_id, messages, None)
        logger.warning(
            "Copilot turn for %r was killed mid-turn -- resume continuity for cached "
            "session %r is now UNKNOWN (kept, not dropped). The next turn's own "
            "--session-id attempt will classify the real outcome.",
            self._session_key, session_id,
        )

    async def _parsed_turn_events(self, result: Any, session_id: str | None) -> tuple[list[dict[str, Any]], str | None]:
        """The turn's parsed JSONL events and the session id the CLI reported. Persists the
        intermediate events first, so a crash mid-turn keeps that visibility. Raises RuntimeError
        (after recording the failed resume) when stdout held no parseable line or the CLI process
        exited nonzero."""
        events, new_session_id = _parse_copilot_jsonl(result.stdout)
        if not events:
            # Phase E audit C-2: a resume the CLI rejects outright, before ever invoking the model,
            # would plausibly produce no parseable stdout at all -- same reasoning as
            # claude_chat_model's identical guard. No real captured example of an actual Copilot
            # resume rejection exists (quota-blocked); classify defensively from the real text on
            # hand rather than claim more than is known.
            self._record_failed_resume(session_id, result)
            raise RuntimeError(
                f"Copilot CLI turn for {self._session_key!r} produced no parseable JSONL lines "
                f"under --output-format json (resume_state="
                f"{_resume_states.get(self._session_key)!r}): stdout={result.stdout!r}\n"
                f"stderr={result.stderr!r}"
            )

        # Task 3 (Part 2 run-visibility) + Phase E audit finding 5: every intermediate JSONL line
        # this turn produced, translated and appended in ONE round trip -- see
        # _translate_intermediate_events' own docstring for exactly what is/isn't confirmed real about
        # which lines qualify. Task 3b (Part 2 Ruling 10): self.run_id is the graph's real per-run
        # id; previously always "unknown" (task-3-report.md), which left events not retrievable via
        # run_event_store.list_events(run_id) for a specific run.
        await self._persist_intermediate_events(_translate_intermediate_events, events, result)

        if result.exit_code != 0:
            # Same reasoning as claude_chat_model's identical check: the backgrounded shell
            # wrapper's own `echo $? > exit_path` captured the CLI PROCESS's real exit status --
            # nonzero means it crashed/was killed partway through, not that it cleanly reported an
            # application-level error (that path exits 0). events can still be non-empty (partial
            # output before the crash), so events[-1] below would be an INTERMEDIATE event, not
            # the terminal result -- this must run first. Intermediate events were already
            # persisted above so a crash mid-turn doesn't lose that visibility.
            self._record_failed_resume(session_id, result)
            raise RuntimeError(
                f"Copilot CLI process for {self._session_key!r} exited with code {result.exit_code} "
                f"before completing (resume_state={_resume_states.get(self._session_key)!r}); "
                f"last parsed event={events[-1] if events else None!r} stdout={result.stdout!r}\n"
                f"stderr={result.stderr!r}"
            )
        return events, new_session_id

    async def _agenerate_inner(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: AsyncCallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        """Runs one turn of the Copilot CLI in the thread's sandbox: resumes the cached session when there
        is one and sends only the messages it has not seen, records the turn's events, and returns the
        reply as a ChatResult. Raises when the CLI turn fails."""
        provider = get_sandbox_provider()
        session_id = _session_ids.get(self._session_key)
        # Same retry de-dup as claude_chat_model: a validation retry or infra re-send into the SAME
        # resumed session sends only what it has not seen, never the whole prompt again. Confirmed
        # live 2026-10-06 (CLI 1.0.91): `--session-id <returned id>` resumes that exact session,
        # returns the identical sessionId, and keeps its context.
        unsent = _session_cache.unsent_suffix(self._session_key, session_id, messages)
        if unsent == []:
            unsent = [HumanMessage(content=load_prompt("cli_resume_continuation_segment"))]
        prompt = _messages_to_prompt(unsent or messages)

        argv, prompt = self._build_argv(session_id, prompt)

        # The turn's own files (the prompt, output, exit status) share this prefix in vscode's
        # private scratch dir -- run_turn's cleanup (`rm -f {scratch_prefix}*`) removes them together.
        scratch_prefix = f"{_SCRATCH_DIR}/turn-copilot-{self.stage}-{self.role}-{uuid.uuid4().hex}"

        if self.mcp_servers:
            # Judgment call, unconfirmed against a live CLI -- same class of gap as
            # claude_chat_model's own --mcp-config guess (see that module's comment at its
            # equivalent line). {"mcpServers": {...}} is a near-universal MCP config convention
            # (Claude Code, VS Code, Claude Desktop all use it), and the flags table's own
            # "--additional-mcp-config=<json or @file>" syntax takes the JSON inline -- inline, since
            # the CLI runs as the agent user, which can't open vscode's scratch dir. Each per-server
            # dict is passed through unreshaped. If this guess is wrong, the CLI rejects it and the
            # is_error check below fails this turn loud, not silently.
            argv += ["--additional-mcp-config", json.dumps({"mcpServers": self.mcp_servers})]

        # COPILOT_TASK_WAIT_TIMEOUT_SECONDS (task-3-brief.md): Copilot's own internal task-wait
        # timeout defaults to 600s and, left unset, can return early on a legitimately long
        # backgrounded shell command the CLI itself spawned -- well inside our own outer timeout
        # below. Scoped to just this one command via a leading POSIX shell assignment (`VAR=val
        # cmd`) INSIDE the command: run_turn hands the whole string to the launcher's `sh -c`, and
        # sudo would drop an assignment in front of it.
        #
        # Bug A fix (task-12-report.md / task-12b-report.md): `-p` gets its value from shell
        # expansion, not argv or stdin -- see the comment on `argv = ["copilot", ...]` above for
        # why stdin (this shared runner's normal mechanism, and Claude's own, confirmed-working
        # one) cannot work for this CLI at all. The expansion is `"$(cat)"` over the agent shell's
        # own stdin, which run_turn's vscode shell redirects from the prompt file (Auth Phase 3a,
        # R7) -- the agent never opens vscode's turn files. _build_copilot_command's docstring
        # covers why arbitrary prompt content can't escape the double-quoted substitution. The
        # command is spliced in whole: every provider now hands commands on with shlex quoting
        # (the old double-quoted ACI template that once forced a separate wrapper FILE is gone).
        #
        # Two known fidelity gaps versus the old (broken) stdin path, neither a correctness risk
        # for this pipeline's real prompts, both worth stating plainly rather than leaving implicit:
        # - POSIX command substitution always strips trailing newlines from `$(cat)`'s output --
        #   irrelevant here since _messages_to_prompt never appends one and a stripped trailing
        #   newline has no semantic effect on an LLM prompt.
        # - A NUL byte in prompt content would be silently truncated (argv strings are
        #   NUL-terminated in the shell/kernel, unlike a stdin byte stream) -- not a realistic risk
        #   for LLM conversation text, and not currently checked for.
        # ponytail: `$(cat)` becomes a single argv word at exec time, capped by the container
        # kernel's MAX_ARG_STRLEN (128 KiB per argv element on Linux) -- measured, distant for this
        # pipeline's real prompts (largest static prompt template is ~17KB,
        # src/prompts/ac_to_tests_draft.md; every other interpolated block is already
        # hard-truncated well under it -- e.g. preflight_nodes.py's [:4000]/[:20000], graph.py's
        # [:8000], several [-4000:]/[-3000:] truncations elsewhere), unlike the old stdin path this
        # replaces, which had no such ceiling at all. No real workaround exists short of shrinking
        # the prompt further or a CLI-side file-based prompt flag (which does not exist today) -- a
        # `read` builtin would still land the prompt in one argv-sized shell word to hand `-p`, so
        # it would hit the identical ceiling, not raise it; that is not an upgrade path, just a
        # different way to write the same failure.
        command = _build_copilot_command(
            argv, config.CLI_AGENT_TURN_TIMEOUT_SECONDS,
            env_prefix=(
                self._identity_env_prefix()
                + grant_env_prefix(self.available_tools, self.excluded_tools)  # same grant as --available-tools above
                + _required_skills_env_prefix(self.stage, self.role)
                + _full_read_env_prefix(self.stage, self.role)  # always "" -- see that function's own docstring
                # The vendored plugin hooks (caveman/ponytail/impeccable) are only verified under
                # Claude Code; under Copilot they stay off -- its prompts still mandate those skills.
                + "CAVEMAN_DEFAULT_MODE=off PONYTAIL_DEFAULT_MODE=off IMPECCABLE_HOOK_DISABLED=1 "
            ),
        )

        try:
            result = await run_turn(
                provider, self.thread_id, command, prompt, scratch_prefix, **self._turn_options(_classify_one_event),
            )
        except TimeoutError as exc:
            # Phase E audit C-2: same shape as claude_chat_model's identical guard -- see this
            # module's own _RESUME_REJECTED_MARKERS comment for why the classification RULE is
            # shared but every trigger of it here is inference (quota-blocked, no real killed-then-
            # resumed Copilot session was or could be captured for this task). Marked "unknown",
            # never dropped outright -- the real Claude-side experiment (cli_agent_exec.
            # classify_resume's own docstring) showed a killed session can resume cleanly, and there
            # is no reason to assume Copilot's CLI is strictly worse at this than Claude's; keeping
            # the id lets the next turn's own real --session-id attempt decide for real.
            self._record_killed_turn(session_id, messages)
            raise TimeoutError(
                f"{exc} -- resume continuity for session {session_id!r} at "
                f"{self._session_key!r} is now UNKNOWN (killed mid-turn)"
            ) from exc

        events, new_session_id = await self._parsed_turn_events(result, session_id)

        # Best-effort guess, NOT confirmed against real output (module docstring): the LAST line is
        # the result-shaped summary event, by analogy with Claude's single terminal JSON object
        # carrying result/is_error/usage/total_cost_usd together. Every element of `events` is
        # guaranteed dict-shaped by _parse_copilot_jsonl, so no isinstance check is needed here.
        final = events[-1]
        if not ({"result", "is_error", "usage"} & final.keys()):
            logger.warning(
                "Copilot CLI turn for %r: the last JSONL line has none of result/is_error/usage -- "
                "the 'final line is the result-shaped summary event' guess (module docstring) may "
                "not hold for this CLI version; got keys=%s",
                self._session_key,
                sorted(final.keys()),
            )

        is_error = bool(final.get("is_error"))
        # Before the is_error raise below, so a turn that reported an error still shows what it
        # spent (premium_requests) to a caller's failure-path ledger write.
        self._last_usage = _extract_usage(final, self.model_name)

        # This turn's resume continuity (--session-id), classified before the is_error raise below
        # so the raised message can carry it.
        resume_state = self._classify_turn_resume(session_id, new_session_id, is_error, final)

        if is_error:
            raise RuntimeError(
                f"Copilot CLI turn for {self._session_key!r} reported an error "
                f"(stop_reason={final.get('stop_reason')!r}, resume_state={resume_state!r}): "
                f"{final.get('result')!r}"
            )

        if new_session_id:
            _session_cache.cache_session_id(self._session_key, new_session_id, resume_state)

        if unsent is not None and resume_state != "resumed":
            return await self._resend_in_full(messages, session_id, new_session_id, stop=stop, run_manager=run_manager, **kwargs)
        reply = _reply_text(events, final)
        if new_session_id:
            _session_cache.record_sent(self._session_key, new_session_id, messages, reply)

        return ChatResult(generations=[ChatGeneration(message=AIMessage(
            content=reply, additional_kwargs={"assistant_texts": _assistant_texts(events)},
        ))])

def get_chat_model_for_thread(
    thread_id: str, stage: str, role: str, **options: Unpack[ChatModelOptions],
) -> CopilotChatModel:
    """Return the chat model for the given LangGraph thread's (stage, role) Copilot session.

    Every other kwarg name and default is unchanged from the pre-rewrite SDK version -- every call
    site in this codebase (graph.py, e2e_nodes.py, metrics_nodes.py, preflight_nodes.py,
    test_hardening_nodes.py, rebuild.py) depends on this surface staying stable; only
    _agenerate_inner's insides changed. (The old SDK version's github_token kwarg is gone: nothing
    read it since the CLI-exec rewrite -- the sandbox's own COPILOT_GITHUB_TOKEN env var, see
    secret_env_names below, is what the copilot CLI actually authenticates from.)

    run_id (Task 3b, Part 2 Ruling 10): optional, defaults to None -- see CliChatModel.run_id's
    own comment for who passes a real value and why a caller that doesn't is not a regression.

    baseline_commit (Task 5, Part 4l): optional, defaults to None, same "caller passes it if it has
    one on hand" shape as run_id -- see CliChatModel.baseline_commit's own comment.

    Every option is a CliChatModel field (cli_chat_common.ChatModelOptions).
    """
    return CopilotChatModel(thread_id=thread_id, stage=stage, role=role, **options)


async def read_skill_invocations(provider: SandboxProvider, thread_id: str, session_id: str) -> list[str] | None:
    """Skill names this Copilot session actually invoked, or None if unverifiable.

    Currently always None. The old SDK-server implementation read
    `.copilot/session-state/<session_id>/events.jsonl` under the CLI's home -- /home/agent since
    Auth Phase 3a, read back as `agent:verify` should it ever be wired again (R7) -- written by the persistent
    `copilot --server` process this module no longer starts (see this module's own docstring).
    Per task-3-brief.md: do not assume a bare `copilot -p` invocation writes an equivalent log --
    that would be inventing a verified fact this session has no way to check (no `copilot` binary
    is installed or authenticated in this dev environment; see the module docstring). Until someone
    confirms a real headless-CLI equivalent exists and wires it up here, this fails open
    unconditionally, matching gates/skill_gate.py's own contract: an infrastructure gap must never
    masquerade as "no skills were invoked" (that would fail CLOSED on a stage that actually did the
    work). This is a genuine, reportable capability gap, not a bug hidden behind a passing return
    value -- skill_gate.py's check_required_skills already treats verified=False (which a None here
    produces, transitively, once a later task wires this in) as "cannot enforce," not "enforcement
    passed."
    """
    return None


async def read_full_file_reads(
    provider: SandboxProvider, thread_id: str, session_id: str, file_path: str, total_lines: int
) -> bool | None:
    """Whether this Copilot session's own transcript proves `file_path` was read in full, or None
    if unverifiable. Currently always None -- same standing capability gap as
    read_skill_invocations above (no CLI-exec transcript equivalent exists for Copilot yet), not a
    per-call decision. gates callers already treat this the same way they treat
    read_skill_invocations returning None: an infrastructure gap, not evidence the file was only
    partially read.
    """
    return None


def secret_env_names() -> set[str]:
    """Names to redact from this turn's own shell output via --secret-env-vars (see
    _agenerate_inner) -- a masking/redaction list, NOT a declaration of what actually authenticates
    the CLI (fix-round-1 correction: the docstring here previously conflated the two). If the
    wrapped shell command a turn runs happens to echo one of these names' value, the CLI scrubs it
    from its own output; nothing here sets or reads any of these values itself.

    COPILOT_GITHUB_TOKEN is the one that matters today -- sandbox/provider.py's provision()
    docstring and local_docker.py/azure_aci.py are what actually write the real secret there.
    COPILOT_SDK_AUTH_TOKEN/COPILOT_CONNECTION_TOKEN gated the now-retired `copilot --server`
    process (per entrypoint.sh's own history) and are never set by anything anymore; GITHUB_TOKEN
    is listed defensively even though this codebase deliberately no longer sets it for Copilot's
    sandbox env (task-12b fix-round-1: a plain GITHUB_TOKEN is also read ambiently by `gh`/git/npm
    inside the sandbox, which is exactly what COPILOT_GITHUB_TOKEN avoids). All four are harmless
    to list even when unset -- redacting a name that never appears in the output is a no-op, not an
    error.

    Re-exported as the same `secret_env_names()` symbol via chat_model.py for both providers, but
    NOT the same contract: claude_chat_model.py's function of this name means something else
    entirely (env var names the sandbox must already have set for that CLI to authenticate, not a
    redaction list -- see that module's own docstring). A reader who only ever looks at one
    provider's version should not assume the other works the same way. The asymmetry runs deeper
    than naming, too: the Claude CLI has no `--secret-env-vars` equivalent at all, so there is
    currently no redaction mechanism for anything a Claude turn's own shell output might echo --
    a real, previously-undocumented gap.
    """
    return {"COPILOT_SDK_AUTH_TOKEN", "COPILOT_CONNECTION_TOKEN", "COPILOT_GITHUB_TOKEN", "GITHUB_TOKEN"}


def _demo_command_and_events() -> None:
    # Bug A fix (task-12b): `-p` gets an explicit, double-quoted command-substitution value --
    # never bare/stdin-fed (the real CLI has no such mode -- see _agenerate_inner's own comment on
    # `argv = ["copilot", ...]`) and never the raw prompt text inlined (would re-blow
    # config.EXEC_CMD_BUDGET_CHARS for a large prompt). Auth Phase 3a (R7): the substitution reads
    # the agent shell's own stdin -- `$(cat)`, never a path, since the agent can't open vscode's
    # turn files. Exact-match, not a substring check, so any reordering/re-quoting regression fails
    # loud here rather than only against a live container.
    """Self-check of the exact CLI command the turn builds (the prompt read from the agent shell's stdin,
    the required-skills prefix, the timeout) and of the event classification."""
    wrapper = _build_copilot_command(["copilot", "--output-format", "json", "--mode", "plan"], 1800)
    assert wrapper == (
        'COPILOT_TASK_WAIT_TIMEOUT_SECONDS=1800 copilot -p "$(cat)" --output-format json --mode plan'
    ), f"unexpected command shape: {wrapper!r}"
    # The command crosses the launcher as ONE argument, and the agent's shell sees exactly this text.
    from .sandbox.provider import sandbox_command
    assert shlex.split(sandbox_command(wrapper, runs_as="agent:cli"))[-1] == wrapper

    # _required_skills_env_prefix (Copilot side) + its threading into the wrapper script: draft
    # role for a stage with required skills gets the prefix, prepended before the timeout env var;
    # audit role (and a stage with none configured) get nothing.
    assert _required_skills_env_prefix("specification", "draft") == "AIDW_REQUIRED_SKILLS=brainstorming,grill-me "
    assert _required_skills_env_prefix("specification", "audit") == ""
    assert _required_skills_env_prefix("tech-stack", "draft") == ""
    # The REAL per-lap shape every production caller passes -- see claude_chat_model.py's identical
    # assertion/root-cause comment (2026-09-19): this returned "" for every one of these until
    # fixed, silently disarming the Stop hook on every real Copilot turn too.
    assert _required_skills_env_prefix("plan", "draft-73bc09ec-0") == "AIDW_REQUIRED_SKILLS=writing-plans "
    assert _required_skills_env_prefix("plan", "audit-73bc09ec-0") == ""
    # _full_read_env_prefix: hard "" always, whatever stage/role -- this provider has no confirmed
    # transcript shape to arm sandbox-image/hooks/check-full-read-stop.mjs against (see that
    # function's own docstring).
    assert _full_read_env_prefix("specification", "audit-73bc09ec-0") == ""
    assert _full_read_env_prefix("plan", "audit-73bc09ec-0") == ""
    wrapper_with_skills = _build_copilot_command(
        ["copilot"], 60, env_prefix=_required_skills_env_prefix("specification", "draft"),
    )
    assert wrapper_with_skills.startswith("AIDW_REQUIRED_SKILLS=brainstorming,grill-me COPILOT_TASK_WAIT_TIMEOUT_SECONDS="), (
        f"required-skills env prefix must precede the timeout env var: {wrapper_with_skills!r}"
    )

    # Defensive scan: session_id shows up on an EARLY line, not the (more likely, per this
    # module's own guess) final line -- must still be found. This is exactly the defensive
    # behavior task-3-brief.md calls for, since the real per-line shape is unverified.
    stdout_session_id_early = (
        '{"type": "delta", "session_id": "sess-early", "text": "..."}\n'
        '{"type": "delta", "text": "more..."}\n'
        '{"result": "done", "usage": {"input_tokens": 3, "output_tokens": 2}}\n'
    )
    events, session_id = _parse_copilot_jsonl(stdout_session_id_early)
    assert session_id == "sess-early", f"defensive scan should find session_id on an early line, got {session_id!r}"
    assert len(events) == 3, f"expected 3 parsed JSONL events, got {len(events)}"
    assert events[-1]["result"] == "done", "last line should be treated as the result-shaped event"

    # A garbage/non-JSON line, and a JSON line that isn't an object, must not crash the parser --
    # both are skipped, not fatal.
    events, session_id = _parse_copilot_jsonl('not json at all\n[1, 2, 3]\n{"result": "ok", "session_id": "s1"}\n')
    assert len(events) == 1, f"malformed/non-dict lines should be skipped, got {events}"
    assert session_id == "s1"

    # Fully empty/unparseable stdout: the parser itself just reports an empty events list and
    # never raises -- _agenerate_inner is what turns that into a RuntimeError.
    events, session_id = _parse_copilot_jsonl("not json\n\n   \n")
    assert events == [] and session_id is None

    # --- Task 3 (Part 2 run-visibility): _translate_intermediate_events self-check ---
    #
    # Part A -- REAL captured shape (task-3-report.md has the full transcript and circumstances):
    # a real, authenticated `copilot -p --output-format json` invocation, run via `npx --yes
    # @github/copilot` + a `gh auth token` credential on 2026-08-23 -- the first real output from
    # this CLI seen anywhere in this project's history (the module docstring's original "no
    # copilot binary is installed or authenticated" was accurate for the environment part-1's
    # task-3/task-12 reports were written in, not this one). It hit a real, genuine 402
    # quota_exceeded error before the model ever invoked a tool, so it proves the real non-tool-call
    # envelope shape (dot-namespaced `type`, a `data` dict, `id`/`timestamp`/`parentId`, optional
    # `ephemeral`) but contains ZERO real tool-call-shaped lines. `id`/`timestamp`/`parentId`/
    # `sessionId` values below are copied verbatim (random UUIDs/timestamps, nothing sensitive);
    # `data` payloads are trimmed of this-machine-local specifics (personal MCP server names,
    # absolute file paths, an unrelated project's content) that carried no test signal for what is
    # being checked here -- the KEYS and STRUCTURE are exactly as captured.
    real_shape_jsonl = (
        '{"type": "session.tools_updated", "data": {"model": "claude-sonnet-5"}, "ephemeral": true, '
        '"id": "31813b9e-70ef-410f-ba5b-eb4134ab24ec", "timestamp": "2026-08-23T18:50:42.305Z", '
        '"parentId": "ee6716ea-9e8c-4cbc-8faf-5d34a6c27f97"}\n'
        '{"type": "user.message", "data": {"content": "reply with exactly: hello"}, '
        '"id": "c91b0d13-6432-4b27-b545-bdda158e214f", "timestamp": "2026-08-23T18:50:42.315Z", '
        '"parentId": "ee6716ea-9e8c-4cbc-8faf-5d34a6c27f97"}\n'
        '{"type": "assistant.turn_end", "data": {"turnId": "0"}, '
        '"id": "8304d712-7080-44ec-be6a-d997488b70f4", "timestamp": "2026-08-23T18:50:42.725Z", '
        '"parentId": "c61e3b31-b4da-4369-bf57-4dc925acfe18"}\n'
        '{"type": "assistant.idle", "data": {}, "ephemeral": true, '
        '"id": "d5289a42-7a0f-43b5-98c0-5594626f1911", "timestamp": "2026-08-23T18:50:42.735Z", '
        '"parentId": "a55990ad-7426-4d4e-90ad-8bd2dd519077"}\n'
        '{"type": "result", "timestamp": "2026-08-23T18:50:42.775Z", '
        '"sessionId": "8d6fbad9-d488-4558-90bd-a8e8bffac2ab", "exitCode": 1, '
        '"usage": {"premiumRequests": 0, "totalApiDurationMs": 0, "sessionDurationMs": 5559, '
        '"codeChanges": {"linesAdded": 0, "linesRemoved": 0, "filesModified": []}}}\n'
    )
    real_events, real_session_id = _parse_copilot_jsonl(real_shape_jsonl)
    assert len(real_events) == 5, f"expected 5 parsed real-shape events, got {len(real_events)}"
    # Phase E known-bugs fix (this task) -- proof, not a tripwire: the real terminal line's session
    # identifier is camelCase "sessionId", not the snake_case "session_id" _parse_copilot_jsonl
    # used to scan for exclusively -- against genuinely real output, new_session_id used to come
    # back None every turn, silently breaking --session-id multi-turn continuity. This used to
    # assert `real_session_id is None` (a known-bug tripwire, pinned so a future fix would trip it
    # and have to update the comment); now flipped into a proof the fix actually works against the
    # real captured sample.
    assert real_session_id == "8d6fbad9-d488-4558-90bd-a8e8bffac2ab", (
        f"expected the real camelCase 'sessionId' to be found by the defensive scan, got {real_session_id!r}"
    )
    # The actual point of Part A: fed through the translation function, real captured non-tool-call
    # lines must yield ZERO RunEvents -- proves "not every line is a tool call" against genuinely
    # real data, not just a synthetic fixture built to already agree with the code under test.
    real_translated = _translate_intermediate_events(
        real_events[:-1], run_id="run-real", session_id="thread-real", stage="specification", node="draft",
    )
    assert real_translated == [], f"real non-tool-call lines must translate to nothing, got {real_translated}"

    # Phase E known-bugs fix (this task) -- _extract_usage against the SAME real captured sample's
    # final ("result") line: the real usage object has no input_tokens/output_tokens and the real
    # line has no total_cost_usd at all, so both must come back None (honest absence), never a
    # fabricated 0 -- and premiumRequests (a real, actually-reported 0 in this capture, not a
    # synthesized default) must surface under its own premium_requests key.
    real_usage = _extract_usage(real_events[-1], "claude-sonnet-5")
    assert real_usage == {
        "model": "claude-sonnet-5",
        "input_tokens": None,
        "output_tokens": None,
        "cost": None,
        "premium_requests": 0,
    }, f"real usage sample must parse honestly (no fabricated 0s for unreported tokens/cost): {real_usage}"

    # Part B -- SYNTHETIC, explicitly NOT confirmed real (module docstring / task-3-report.md): no
    # real tool-call-shaped line has ever been captured (Part A's real turn failed on quota before
    # the model could invoke one). This fixture is this session's own best-effort, clearly-labeled
    # GUESS at what one might look like, built only by extending the one real, confirmed naming
    # convention from Part A (a dot-namespaced "<domain>.<verb>" `type`, sharing session/user/
    # assistant/model's own single-word-domain shape) to a plausible "tool" domain -- never treat
    # this as ground truth.
    synthetic_jsonl = (
        '{"type": "tool.call_start", "data": {"name": "str_replace_editor", "input": {"path": "a.py"}}, '
        '"id": "syn-1", "timestamp": "2026-01-01T00:00:00.000Z", "parentId": "syn-0"}\n'
        '{"type": "assistant.message_delta", "data": {"text": "..."}, "ephemeral": true, '
        '"id": "syn-2", "timestamp": "2026-01-01T00:00:00.100Z", "parentId": "syn-0"}\n'
        '{"type": "tool.call_end", "data": {"toolName": "bash", "exitCode": 0}, '
        '"id": "syn-3", "timestamp": "2026-01-01T00:00:00.200Z", "parentId": "syn-0"}\n'
        '{"result": "done", "is_error": false, "usage": {"input_tokens": 5, "output_tokens": 3}}\n'
    )
    synthetic_events, _ = _parse_copilot_jsonl(synthetic_jsonl)
    assert len(synthetic_events) == 4
    # This fixture's final line uses the OLD hypothetical shape ({"input_tokens": 5,
    # "output_tokens": 3}, no premiumRequests/total_cost_usd) -- proves _extract_usage's kept-cheap
    # snake_case fallback still works if some future CLI version reports it, and that a genuinely
    # absent field (premium_requests here) comes back None rather than a fabricated 0.
    synthetic_usage = _extract_usage(synthetic_events[-1], None)
    assert synthetic_usage == {
        "model": "default",
        "input_tokens": 5,
        "output_tokens": 3,
        "cost": None,
        "premium_requests": None,
    }, f"old-shape input_tokens/output_tokens keys must still work as a fallback: {synthetic_usage}"
    synthetic_translated = _translate_intermediate_events(
        synthetic_events[:-1],  # drop the final result-shaped line, exactly like _agenerate_inner does
        run_id="run-1", session_id="thread-1", stage="specification", node="draft",
    )
    # Phase E audit finding 3 (capture half): the assistant.message_delta line, previously
    # skipped entirely, now yields a REASONING event of its own -- so all 3 of the 3 intermediate
    # lines translate, not 2. "Not every line is a tool call" still holds (skip-if-unrecognized is
    # still the rule); it's just no longer "everything that isn't a tool call is dropped."
    assert len(synthetic_translated) == 3, (
        f"expected 2 tool-call + 1 REASONING RunEvent, got {len(synthetic_translated)}"
    )
    tool_start, reasoning_event, tool_end = synthetic_translated
    assert tool_start.type is RunEventType.TOOL_CALL and tool_end.type is RunEventType.TOOL_CALL
    assert reasoning_event.type is RunEventType.REASONING
    assert all(e.run_id == "run-1" and e.session_id == "thread-1" for e in synthetic_translated)
    assert all(e.stage == "specification" and e.node == "draft" for e in synthetic_translated)
    # Phase E audit finding 6 (capture half): every one of these synthetic lines carries a real-
    # shaped "timestamp" sibling field (matching the module's own confirmed-real envelope shape);
    # each translated payload must carry it forward as envelope_ts, never fabricating one where
    # absent.
    assert tool_start.payload == {
        "name": "str_replace_editor", "input": {"path": "a.py"}, "envelope_ts": "2026-01-01T00:00:00.000Z",
    }
    assert tool_start.summary == "tool call: str_replace_editor"
    assert reasoning_event.payload == {"text": "...", "envelope_ts": "2026-01-01T00:00:00.100Z"}
    assert reasoning_event.summary == "..."
    assert tool_end.payload == {
        "toolName": "bash", "exitCode": 0, "envelope_ts": "2026-01-01T00:00:00.200Z",
    }
    assert tool_end.summary == "tool call: bash"
    # seq/ts are never pre-set by the translator -- append_event (run_event_store.py) fills those
    # in on actual persistence, the same contract as every other RunEvent built in this codebase.
    # (RunEvent.ts, the dataclass field, is distinct from the payload's own envelope_ts above.)
    assert all(e.seq is None and e.ts is None for e in synthetic_translated)

    # A surprise shape for assistant.message_delta -- no recognizable text field, or an explicitly
    # empty one -- must be silently skipped, never fabricated (module's own fail-soft contract).
    surprise_jsonl = (
        json.dumps({"type": "assistant.message_delta", "data": {"unexpected": "shape"}, "timestamp": "t"}) + "\n"
        + json.dumps({"type": "assistant.message_delta", "data": {"text": ""}, "timestamp": "t"}) + "\n"
    )
    surprise_events, _ = _parse_copilot_jsonl(surprise_jsonl)
    assert _translate_intermediate_events(
        surprise_events, run_id="r", session_id="s", stage="st", node="n"
    ) == [], "an unrecognized or empty assistant.message_delta shape must yield no event, not a guess"

    # No intermediate lines at all (a turn whose only JSONL line is the final result) must yield
    # an empty list, not an error -- _agenerate_inner's events[:-1] is [] in that case.
    assert _translate_intermediate_events([], run_id="r", session_id="s", stage="st", node="n") == []

    # --- Task 3b (Part 2 Ruling 10): run_id threads through the constructor into self.run_id, and
    # _agenerate_inner's own fallback expression (`self.run_id or "unknown"`) no longer collapses a
    # real value down to the placeholder. _agenerate_inner itself needs a live sandbox+CLI exec
    # (module docstring's "pure half only" scoping), so this exercises the exact expression at its
    # call site directly rather than the whole turn.
    real_run_id_model = get_chat_model_for_thread("t", "s", "r", run_id="run-real-123")
    assert real_run_id_model.run_id == "run-real-123", "run_id did not thread through the constructor"
    assert (real_run_id_model.run_id or "unknown") == "run-real-123", (
        "a real run_id must not fall back to the 'unknown' sentinel"
    )
    no_run_id_model = get_chat_model_for_thread("t", "s", "r")
    assert no_run_id_model.run_id is None, "omitting run_id must leave it None, not a silently-injected default"
    assert (no_run_id_model.run_id or "unknown") == "unknown", (
        "omitting run_id must still fall back to the pre-existing 'unknown' sentinel"
    )

    cli_chat_common.check_run_id_threading(get_chat_model_for_thread)
    # AIDW_SHELL / AIDW_WRITE ride every Copilot turn too, from the same grant as --available-tools.
    import inspect

    assert "grant_env_prefix(self.available_tools, self.excluded_tools)" in inspect.getsource(CopilotChatModel._agenerate_inner)


def _demo_skills_and_redaction() -> None:
    """Self-check: the disabled-skills instruction, the secret env names, read_skill_invocations' fail-open
    contract, and secret redaction at the event capture path."""
    # Phase E audit I-4: _apply_disabled_skills_instruction, pure and directly testable (the
    # actual _agenerate_inner call site needs a live sandbox -- see this module's own "pure half
    # only" scoping convention).
    assert _apply_disabled_skills_instruction("do the work", None) == "do the work", (
        "no disabled_skills -- prompt must pass through completely unchanged"
    )
    assert _apply_disabled_skills_instruction("do the work", []) == "do the work", (
        "an empty disabled_skills list is the same as None -- nothing to disable"
    )
    injected = _apply_disabled_skills_instruction("do the work", ["using-superpowers", "brainstorming"])
    assert injected == (
        "Do not invoke these skills this turn under any circumstances: "
        "using-superpowers, brainstorming.\n\ndo the work"
    ), f"unexpected instruction text/placement: {injected!r}"
    assert injected.endswith("do the work"), "the original prompt content must survive verbatim, just prefixed"

    assert secret_env_names() == {
        "COPILOT_SDK_AUTH_TOKEN",
        "COPILOT_CONNECTION_TOKEN",
        "COPILOT_GITHUB_TOKEN",
        "GITHUB_TOKEN",
    }

    # read_skill_invocations must fail open unconditionally (module docstring) -- None args are
    # safe here because the function never touches them, by contract.
    assert asyncio.run(read_skill_invocations(None, "thread", "session")) is None, "must always fail open"

    # --- Task 5 (Part 2 run-visibility): redaction at the actual capture path ---
    #
    # The concrete proof task-5-brief.md asks for (cli_chat_common.check_redacted_capture), fed this
    # module's own JSONL shapes: the fake secret in a tool call's input and in the model's own
    # (inferred) narration.
    fake_secret = cli_chat_common.DEMO_SECRET
    secret_line = json.dumps({
        "type": "tool.call_start",
        "data": {"name": "bash", "input": {"command": f"curl -H Authorization:Bearer_{fake_secret}"}},
        "id": "sec-1", "timestamp": "2026-01-01T00:00:00.000Z", "parentId": "sec-0",
    }) + "\n"
    secret_events, _ = _parse_copilot_jsonl(secret_line)

    # Phase E audit finding 3's own redaction requirement, Copilot side: a secret-shaped string
    # inside the model's own (inferred) narration must be scrubbed exactly like one inside a tool
    # call's input/output is.
    secret_delta_line = json.dumps({
        "type": "assistant.message_delta",
        "data": {"text": f"the token is {fake_secret}, using it now"},
        "timestamp": "2026-01-01T00:00:00.000Z",
    }) + "\n"
    secret_reasoning_events, _ = _parse_copilot_jsonl(secret_delta_line)
    cli_chat_common.check_redacted_capture(_translate_intermediate_events, secret_events, secret_reasoning_events)

    # _reply_text: the real CLI's reply lives in the last assistant.message, never on the terminal
    # result line (shape captured live 2026-10-06, CLI 1.0.91, trimmed to the relevant lines).
    live_events, live_sid = _parse_copilot_jsonl(
        '{"type": "user.message", "data": {"content": "What code word?"}}\n'
        '{"type": "assistant.message", "data": {"content": "", "toolRequests": [{"name": "view"}]}}\n'
        '{"type": "assistant.message", "data": {"content": "ZEBRA-7731", "toolRequests": []}}\n'
        '{"type": "assistant.turn_end", "data": {"turnId": "0"}}\n'
        '{"type": "result", "sessionId": "0acdb9de", "exitCode": 0, "usage": {"premiumRequests": 2}}\n'
    )
    assert _reply_text(live_events, live_events[-1]) == "ZEBRA-7731" and live_sid == "0acdb9de"
    assert _assistant_texts(live_events) == ["ZEBRA-7731"], "an empty tool-request message is not a text"
    assert _assistant_texts([
        {"type": "assistant.message", "data": {"content": '{"ok": true}'}},
        {"type": "user.message", "data": {"content": "not the model"}},
        {"type": "assistant.message", "data": {"content": "chatter"}},
    ]) == ['{"ok": true}', "chatter"]
    assert _assistant_texts([
        {"type": "assistant.message", "data": {"content": '{"ok": true}'}},
        {"type": "assistant.message", "data": {"content": "one more fix", "toolRequests": [{"name": "edit"}]}},
        {"type": "assistant.message", "data": {"content": "chatter"}},
    ]) == ["chatter"], "a reply with tool work after it may be stale -- never a fallback"
    assert _reply_text([{"result": "done"}], {"result": "done"}) == "done", "a result text field still wins"
    assert _reply_text([{"type": "result"}], {"type": "result"}) == ""


def _demo_structured_retry() -> None:
    # End to end through ainvoke_structured with the sandbox stubbed: a validation retry resumes the
    # same session (--session-id) and sends ONLY the retry note, not the spec again.
    """Self-check, end to end with the sandbox stubbed: a validation retry resumes the same session and
    sends only the retry note, never the specification again."""
    from .cli_agent_exec import TurnResult

    def _copilot_turn(session: str, text: str) -> str:
        """One canned Copilot CLI turn: an assistant message with the given text and a result line
        carrying the session id."""
        return (
            json.dumps({"type": "assistant.message", "data": {"content": text}}) + "\n"
            + json.dumps({"type": "result", "sessionId": session, "exitCode": 0, "usage": {"premiumRequests": 1}}) + "\n"
        )

    replies = [_copilot_turn("sess-a", "not json"), _copilot_turn("sess-a", '{"ok": true}')]
    prompts: list[str] = []
    wrappers: list[str] = []

    async def fake_run_turn(provider, thread_id, command, prompt, scratch_prefix, **kwargs):
        """Stand-in for run_turn: records the prompt and command and answers with the next canned turn."""
        prompts.append(prompt)
        wrappers.append(command)
        assert scratch_prefix.startswith("/home/vscode/tmp/turn-copilot-specification-draft-"), scratch_prefix
        return TurnResult(stdout=replies[len(prompts) - 1], stderr="", exit_code=0)

    demo_model = CopilotChatModel(thread_id="thread-dedup", stage="specification", role="draft")
    cli_chat_common.drive_structured_demo(demo_model, __name__, fake_run_turn)
    assert len(prompts) == 2 and "BIG-SPEC" in prompts[0] and "--session-id" not in wrappers[0]
    assert "--session-id sess-a" in wrappers[1], wrappers[1]
    assert "BIG-SPEC" not in prompts[1] and prompts[1].startswith("That response was rejected"), prompts[1][:200]

    print("copilot_chat_model self-check: all assertions passed")


def _demo() -> None:
    """Self-check for the JSONL parser's defensive scanning (session_id found on ANY line, not
    just the assumed-final one, and now the real camelCase "sessionId" key -- Phase E known-bugs
    fix), the Bug A wrapper-script shape (task-12b), _translate_intermediate_events (Task 3, Part 2
    -- both against a real captured shape and a clearly-labeled synthetic one, see that function's
    own docstring), _extract_usage's honest-absence usage parsing (Phase E known-bugs fix, same
    real + synthetic samples), and the session-cache eviction path -- the live CLI-exec path needs
    a sandbox, see cli_agent_exec.py's and claude_chat_model.py's own demos for the same "pure half
    only" scoping.
    """
    _demo_command_and_events()
    # Session-cache eviction: one thread's dead sandbox must not evict another thread's live
    # sessions -- the shared case, against this module's own cache.
    cli_chat_common.check_session_cache(_session_cache)
    _demo_skills_and_redaction()
    _demo_structured_retry()


if __name__ == "__main__":
    # Re-dispatch through the PACKAGE name on purpose. `python -m src.copilot_chat_model` loads
    # this file as "__main__", so a direct `_demo()` call would import this module a second time as
    # a non-package import -- splitting this module's own module-level `_session_ids` dict across
    # two sys.modules entries and silently breaking both the eviction self-check above and
    # the production eviction path, which reaches this module by its package name (chat_model's
    # forget_thread_sessions_everywhere, called from sandbox teardown). Re-dispatching through
    # `from src.copilot_chat_model import` ensures there is only one copy of this module in
    # sys.modules. This convention is unconditional across this codebase (see cli_agent_exec.py,
    # claude_chat_model.py).
    from src.copilot_chat_model import _demo as _packaged_demo

    _packaged_demo()
