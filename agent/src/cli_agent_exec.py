"""Shared CLI-subprocess runner for per-turn provider execution inside the sandbox.

Both providers (GitHub Copilot and Claude Code) become per-turn subprocess execs launched
inside the sandbox. This module factors out what's identical between them: scratch-file
writing, backgrounded turn launch, polling, timeout handling, and cleanup. Only the argv
construction and per-line/whole-output JSON parsing differ per provider (Tasks 2 and 3).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import json
import logging
import os
import shlex
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal, NoReturn

from langchain_core.messages import AIMessage, BaseMessage, SystemMessage

from . import agent_sweep
from . import config
from . import run_event_store
from . import run_event_stream
from ratifyr_report.redaction import mask_known, secrets_for
from .run_events import RunEvent, RunEventType
from .sandbox.provider import PLATFORM_TMP, SandboxProvider

logger = logging.getLogger(__name__)

# A turn's own files -- prompt, stdout, stderr, exit status, pid -- named `turn-*` in vscode's 0700
# scratch dir (R3/R7): vscode's shell opens them and the agent CLI only gets the descriptors, so the
# agent can neither read another turn's prompt nor forge an exit status.
_SCRATCH_DIR = PLATFORM_TMP
# Files the agent CLI itself opens by path (a turn's attachments): the agent's own home, which the
# platform writes into as the agent. An image fact, not a tunable.
AGENT_SCRATCH_DIR = "/home/agent/tmp"

def _llm_io_log_path() -> Path:
    """Host-side sink for AIDW_LOG_LLM_IO: raw per-turn stdout (both providers' stream-json/JSONL
    already carries every tool call, including the literal path argument of every file write), so
    a Phase 0-style spike can grep what path the model actually asked to write to, without a
    per-tool-call parser this shared runner has no reason to own otherwise."""
    return Path(os.environ.get("AIDW_LOG_LLM_IO_PATH") or (Path(__file__).parent.parent / "agent-work" / "llm-io.jsonl"))


# A single completion-wait exec blocks (via the remote `timeout`/`tail --pid` below) for up to
# this long before returning to let the host loop re-check its own deadline and re-touch
# last_active (config.SANDBOX_IDLE_TIMEOUT_SECONDS, 600 by default -- this is comfortably
# under that with margin to spare). Replaces a fixed-interval host-side poll (2026-09-01: a
# runaway stack of those, each issuing its own `docker exec` every few seconds, hammered Docker
# Desktop's API into a VM reset). One exec call per chunk instead of one every few seconds cuts
# call volume ~60x on a long turn while still noticing completion within a second or two, since
# the remote wait itself is event-driven (`tail --pid`), not a sleep loop.
_ACTIVITY_CHUNK_SECONDS = 300.0

# Agent Narration Drawer feature: a MUCH shorter per-iteration chunk than the plain-completion-wait
# loop above uses, ONLY for a caller that passes classify_line to run_turn (both provider chat
# models, as of this feature). classify_line=None skips this branch and the exec-call cadence
# entirely, keeping _ACTIVITY_CHUNK_SECONDS's original ~18-calls-per-turn shape for anything that
# doesn't need live narration. Env-overridable so an operator can dial this down without a code
# change -- same override convention as AIDW_SANDBOX_IDLE_TIMEOUT (config.py).
#
# ponytail: ~40x more host-side exec calls than the 300s cadence for a full-length turn (5400s/7s
# ~= 771 vs 5400s/300s ~= 18) -- a real, accepted trade-off (deliberately NOT the same failure shape
# as the 2026-09-01 Docker Desktop incident above, which was many OVERLAPPING independent pollers;
# this is one well-behaved loop at a fixed cadence), not a free lunch. If a real deployment's exec
# volume ever becomes a problem, raise AIDW_NARRATION_POLL_SECONDS first before touching this code.
_NARRATION_POLL_SECONDS = float(os.environ.get("AIDW_NARRATION_POLL_SECONDS", "7.0"))

# Per-poll tail-read cap: bounds one exec call's response size regardless of how much a turn wrote
# since the last poll. A burst bigger than this is simply consumed across more than one iteration
# (byte_offset only advances by what was actually read) -- see run_turn's DONE-but-hit-cap handling.
_MAX_TAIL_BYTES = 2 * 1024 * 1024

# Delimiter lines wrapping the base64 tail payload in a streaming poll's combined stdout, so the
# host can locate it by structure (index of these exact lines) rather than by substring-searching
# for DONE/DEAD/PENDING -- a base64 blob can coincidentally contain any of those three words.
_TAIL_MARKER_START = "===TAIL-B64-START==="
_TAIL_MARKER_END = "===TAIL-B64-END==="

# How often, at most, the poll loop runs the turn watchdog's scan (_watchdog_scan). Not a tunable:
# the operator's knob is the cap itself (config.AGENT_PROCESS_MAX_SECONDS); this only bounds how late
# past it a kill lands, at one short agent exec per interval.
_WATCHDOG_INTERVAL_SECONDS = 60.0


def parse_jsonl_line(line: str) -> dict[str, Any] | None:
    """Parse one JSONL line into a dict, or None if it's blank, malformed, or not object-shaped.

    Extracted from copilot_chat_model._parse_copilot_jsonl/claude_chat_model._parse_claude_jsonl's
    near-identical per-line bodies (Agent Narration Drawer feature) so run_turn's own incremental
    streaming below and both providers' whole-buffer batch parsers apply the EXACT SAME
    line-acceptance rule -- TurnResult.streamed_line_count is a plain index into the batch parsers'
    own `events` list, and that index is only meaningful if both paths agree on which lines count.
    """
    line = line.strip()
    if not line:
        return None
    try:
        parsed = json.loads(line)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _split_tail_poll_output(stdout_text: str) -> tuple[str, str]:
    """Split one streaming poll iteration's combined stdout into (base64_tail_payload, status).

    status is DONE/DEAD/PENDING -- the LAST non-empty line, matched exactly, never a substring
    search (see _TAIL_MARKER_START/_TAIL_MARKER_END's own comment for why). base64_tail_payload is
    whatever sits between the two marker lines (normally a single line -- tr -d '\\n' guarantees
    the base64 command's own output carries no embedded newlines), joined defensively in case a
    future change ever splits it further. Missing markers entirely (e.g. the tail-read commands
    themselves failed) falls back to treating the whole output as status text -- the same leniency
    the original substring-search had, so a transient shell hiccup degrades to "no new bytes this
    poll," never a crash.
    """
    lines = stdout_text.split("\n")
    try:
        start_idx = lines.index(_TAIL_MARKER_START)
        end_idx = lines.index(_TAIL_MARKER_END, start_idx + 1)
    except ValueError:
        status = next((line.strip() for line in reversed(lines) if line.strip()), "")
        return "", status
    payload = "".join(lines[start_idx + 1 : end_idx])
    status = next((line.strip() for line in reversed(lines[end_idx + 1 :]) if line.strip()), "")
    return payload, status


@dataclass
class TurnResult:
    """Result of a backgrounded provider turn execution."""

    stdout: str
    stderr: str
    exit_code: int
    # Agent Narration Drawer feature: number of complete JSONL lines already streamed live during
    # the turn (0 when run_turn was called with classify_line=None). Callers slice their own
    # post-hoc parsed `events` list from this index (events[streamed_line_count:-1]) instead of
    # re-translating everything the streaming path already handled -- see run_turn's docstring.
    streamed_line_count: int = 0
    # Processes the turn watchdog killed during the turn (_watchdog_scan).
    watchdog_kills: int = 0


class TurnTimeout(TimeoutError):
    """run_turn's timeout, carrying whatever the CLI had streamed to stdout before the kill.

    The stream-json `system/init` line -- and with it the session_id -- is emitted at turn START,
    so a killed turn's partial output still names the session a retry can `--resume`. Observed
    live (run d16959d3): three 40-minute minimal-code-to-green turns, each killed at the ceiling,
    each retried as a FRESH session because the id was only ever read from the final result line
    that a killed turn never produces -- 2.4 hours of work re-derived three times."""

    def __init__(self, message: str, partial_stdout: str = "") -> None:
        """Keeps the killed turn's partial stdout, which still names the session a retry can resume."""
        super().__init__(message)
        self.partial_stdout = partial_stdout


class TurnCrashed(TurnTimeout):
    """The backgrounded CLI process died (crash/OOM/signal) WITHOUT ever writing exit_path,
    detected via /proc/$PID/stat's zombie state instead of exhausting the full timeout_seconds
    budget waiting on a file that will never appear. Subclasses TurnTimeout (not a bare
    RuntimeError): both chat models' `except TimeoutError` handlers already do exactly the right
    thing for "the turn didn't finish" -- cache the partial stdout's session id for --resume,
    mark resume continuity unknown (never dropped), re-raise with a clearer message -- so this
    needs ZERO call-site changes in claude_chat_model.py/copilot_chat_model.py; only the message
    text (and how fast this fires vs. a real timeout) tells the two apart.
    """


# Phase E audit C-2 ("Resume-rejected is not a distinct signal ... collapsed exactly as the Spec
# forbade"): shared tri-state vocabulary for both claude_chat_model.py and copilot_chat_model.py,
# which each hold their own per-provider SessionCache instance (see that class below) -- the STATE
# lives with the callers, this module has no `--resume`/`--session-id` argv knowledge; the
# classification VOCABULARY and RULE are shared, the same split RunEventType (run_events.py) makes
# between "what the value means" and "who writes it."
ResumeState = Literal["resumed", "rejected", "unknown"]


def classify_resume(
    requested_id: str | None,
    returned_id: str | None,
    is_error: bool,
    error_text: str,
    rejected_markers: tuple[str, ...],
) -> ResumeState | None:
    """Classify one completed turn's resume continuity against what the CLI actually reported --
    never against what a caller merely hoped for.

    Returns None when `requested_id` is falsy: no `--resume`/`--session-id` was requested this
    turn, so there is no continuity claim to classify (a fresh session succeeding says nothing
    about a PRIOR session's fate -- callers must leave any earlier `_resume_states` entry for a
    different key untouched in that case, not overwrite it with a verdict about an unrelated turn).

    Real experiment (Phase E, fix-e3a-report.md -- Spec Verification 4, "the single highest-risk
    untested behavior in the whole shared runner"): one real Claude Code turn (haiku,
    `--output-format stream-json --verbose`, forced into a long `sleep 180` Bash tool call) was
    SIGKILLed mid-tool-call via `timeout -s KILL 8`, confirmed genuinely killed (exit 137, no
    terminal `result` line ever written). A real `claude --resume <that session_id>` attempt
    immediately after came back CLEAN: `is_error: false`, the terminal line's own `session_id`
    EQUAL to the requested id, model replied coherently. So a killed-mid-tool-call session is NOT
    automatically unresumable -- this function's job is to tell the three real outcomes apart
    after observing one, never to assume the worst (or the best) before that.

    - REJECTED: `is_error` and `error_text` positively matches one of `rejected_markers` -- a
      provider-specific set of substrings. Neither provider has a real captured example of an
      actual rejection message yet (this experiment's one real resume attempt succeeded instead)
      -- see each call site's own comment for why its marker tuple is labelled inference.
    - RESUMED: not `is_error` and `returned_id == requested_id` -- the terminal line's own report
      of which session it used matches what was asked for. This is what the real experiment above
      actually observed.
    - UNKNOWN: anything else that isn't "no resume requested" -- a different `returned_id` (a
      silent fresh start), a missing/unparseable one, or an `is_error` turn that matches none of
      the rejection markers. Conservative default: never claim RESUMED without the id match
      actually confirming it.
    """
    if not requested_id:
        return None
    if is_error and any(marker in error_text.lower() for marker in rejected_markers):
        return "rejected"
    if not is_error and returned_id == requested_id:
        return "resumed"
    return "unknown"


# CLI error text that positively indicates a rejected resume, checked case-insensitively.
# INFERENCE, not confirmed real: the one real killed-turn experiment classify_resume is built from
# (fix-e3a-report.md) resumed CLEANLY -- no real rejection message has been captured for EITHER
# provider's CLI anywhere in this codebase. These are a defensible guess at plausible phrasing;
# classify_resume's own conservative default (UNKNOWN, not REJECTED, when no marker matches) means
# a wrong guess here only under-detects REJECTED into UNKNOWN, it never mis-labels an unrelated
# error as a resume rejection.
_RESUME_REJECTED_MARKERS: tuple[str, ...] = (
    "no conversation found",
    "session not found",
    "no such session",
    "invalid session",
    "unable to resume",
)


def merge_usage(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any] | None:
    """Sum two per-turn usage dicts (both providers' `_last_usage` shape). Numbers add; None means
    "not reported" and never erases or zeroes a reported number; anything else (the `model`
    label) takes the newer value."""
    if a is None:
        return None if b is None else dict(b)
    if b is None:
        return dict(a)
    merged = dict(a)
    for key, value in b.items():
        prior = merged.get(key)
        numeric = isinstance(value, (int, float)) and not isinstance(value, bool)
        prior_numeric = isinstance(prior, (int, float)) and not isinstance(prior, bool)
        if numeric and prior_numeric:
            merged[key] = prior + value
        elif value is not None:
            merged[key] = value
    return merged


def _message_text(message: BaseMessage) -> str:
    """A message's text: its string content, or the joined text parts of a multi-part content list."""
    content = message.content
    if isinstance(content, list):
        return "\n".join(str(item.get("text", "")) for item in content if isinstance(item, dict) and item.get("type") == "text")
    return str(content)


def _has_non_text_part(message: BaseMessage) -> bool:
    """Whether a message carries any part that is not text (an image or other attachment)."""
    content = message.content
    return isinstance(content, list) and any(not (isinstance(item, dict) and item.get("type") == "text") for item in content)


def _messages_fingerprint(messages: list[BaseMessage]) -> str:
    """A sha256 over each message's type and text, so what a session was already sent can be compared without
    keeping the messages."""
    digest = hashlib.sha256()
    for message in messages:
        digest.update(f"{message.type}\x1f{_message_text(message)}\x1e".encode())
    return digest.hexdigest()


class SessionCache:
    """Per-provider session-id + resume-state cache, keyed "{thread_id}:{stage}:{role}".

    A single LangGraph thread runs multiple stages, each with a draft and an audit role, and each
    of those (stage, role) pairs is its own independent CLI conversation (its own
    --resume/--session-id chain). The value is the CLI's own session_id string, nothing more --
    there is no client or connection object to key alongside it under the per-turn CLI-exec model.

    Both provider modules used to carry byte-identical copies of these dicts and methods; the
    STATE still lives with each provider (each module holds its own instance -- eviction of one
    provider's sessions must never touch the other's), only the mechanics are shared here.
    `provider_label` only affects log text.

    `resume_states` (Phase E audit C-2) mirrors `session_ids`' keying and eviction: an absent key
    means "no resume has ever been attempted for this key yet", deliberately distinct from
    "unknown" (attempted, outcome unconfirmed) -- see classify_resume above for the tri-state rule.
    """

    def __init__(self, provider_label: str) -> None:
        """Empty caches of session ids, resume states, what each session was sent and its last reported cost."""
        self.provider_label = provider_label
        self.session_ids: dict[str, str] = {}
        self.resume_states: dict[str, ResumeState] = {}
        # What each session has already been sent: (session_id, message count, fingerprint of
        # those messages, the reply text -- None when the turn was killed before replying). A
        # fingerprint, not the messages themselves: those carry whole specs and base64
        # attachments, held for every per-lap key until the sandbox goes away.
        self.sent: dict[str, tuple[str, int, str, str | None]] = {}
        # Last `total_cost_usd` seen per session -- the CLI reports it CUMULATIVELY on --resume
        # (measured 2026-10-05, CLI 2.1.289: a fresh haiku turn reported 0.035833, its resumed
        # follow-up 0.0429309 = the first + the follow-up's own usage). See turn_cost.
        self.cost_totals: dict[str, tuple[str, float]] = {}

    def _drop(self, session_key: str) -> None:
        """Forgets everything cached for one session key."""
        self.session_ids.pop(session_key, None)
        self.resume_states.pop(session_key, None)
        self.sent.pop(session_key, None)
        self.cost_totals.pop(session_key, None)

    def record_resume_state(self, session_key: str, resume_state: ResumeState) -> None:
        """Record this turn's resume classification for `session_key`, and drop the cached session
        id outright when it was positively REJECTED (Phase E review, Important 1) -- a dead id must
        never survive to be resumed again: infra_retry's own backoff would otherwise resume the
        SAME dead session two more times before the stage escalates infra_exhausted.
        """
        if resume_state == "rejected":
            self._drop(session_key)
        self.resume_states[session_key] = resume_state

    def record_sent(self, session_key: str, session_id: str, messages: list[BaseMessage], reply: str | None) -> None:
        """Remember that `session_id` now holds `messages` (and `reply`, None if the turn was
        killed first), so the next turn on this key can send only what is new -- unsent_suffix."""
        self.sent[session_key] = (session_id, len(messages), _messages_fingerprint(messages), reply)

    def unsent_suffix(self, session_key: str, session_id: str | None, messages: list[BaseMessage]) -> list[BaseMessage] | None:
        """The part of `messages` a resumed `session_id` has not seen yet.

        Returns None (= send the full list, today's behavior) unless `messages` provably extends
        what record_sent recorded for this exact session id: same leading messages (fingerprint),
        then the session's own reply. Returns [] when `messages` is exactly what the session
        already received -- an infra/timeout retry re-sending an interrupted turn -- so the caller
        can send a short "continue" note instead of the whole prompt again. Never trims across an
        attachment: those live in per-turn scratch files that are deleted after each turn, so a
        trimmed retry would point the session at paths that no longer exist.
        """
        prior = self.sent.get(session_key)
        if not session_id or prior is None or prior[0] != session_id:
            return None
        _, count, fingerprint, reply = prior
        if len(messages) < count or any(_has_non_text_part(m) for m in messages[:count]):
            return None
        if _messages_fingerprint(messages[:count]) != fingerprint:
            return None
        if len(messages) == count:
            return []
        reply_message = messages[count]
        if reply is None or not isinstance(reply_message, AIMessage) or _message_text(reply_message) != reply:
            return None
        return messages[count + 1:] or None

    def turn_cost(self, session_key: str, session_id: str | None, cumulative: float | None) -> float | None:
        """This turn's share of the CLI's session-cumulative `total_cost_usd` (see cost_totals).

        A value BELOW the last one seen for the same session means the CLI stopped reporting
        cumulatively (a version change) -- warned and counted raw, never clamped to zero, so a
        semantics flip shows up in the logs instead of silently zeroing every retry's cost.
        """
        if cumulative is None or not session_id:
            return cumulative
        prior_id, prior = self.cost_totals.get(session_key, (None, 0.0))
        self.cost_totals[session_key] = (session_id, cumulative)
        if prior_id != session_id:
            return cumulative
        if cumulative < prior:
            logger.warning(
                "%s total_cost_usd for session %r went DOWN (%s -> %s) -- the CLI no longer reports "
                "it cumulatively on resume; counting this turn's value raw",
                self.provider_label, session_id, prior, cumulative,
            )
            return cumulative
        return cumulative - prior

    def cache_session_id(self, session_key: str, new_session_id: str, resume_state: ResumeState | None) -> None:
        """Cache the CLI's returned session id for the next turn, and drop any resume-state verdict
        that no longer describes it (Phase E review residual).

        The invariant: a `resume_states` entry must never describe a session id that is no longer
        the one cached under this key. classify_resume only ever returns "resumed" when the
        returned id equals the id actually asked to resume -- the ONE case where the verdict just
        recorded is genuinely about the id being cached here. Every other case (None: no resume
        requested this turn, e.g. right after a REJECTED id was popped; "unknown" with a different
        returned id: a suspected silent fresh start) means the id being cached has no verdict of
        its own yet, so any stale entry must be cleared rather than left to mislabel it.
        """
        self.session_ids[session_key] = new_session_id
        if resume_state != "resumed":
            self.resume_states.pop(session_key, None)

    def forget_thread_sessions(self, thread_id: str) -> None:
        """Drop every cached session id (and resume verdict) for a thread whose sandbox is gone."""
        prefix = f"{thread_id}:"
        keys = {*self.session_ids, *self.resume_states, *self.sent, *self.cost_totals}
        stale = [key for key in keys if key.startswith(prefix)]
        for key in stale:
            self._drop(key)
        if stale:
            logger.info(
                "forgot %d %s session id(s) for thread_id=%s (sandbox gone)",
                len(stale), self.provider_label, thread_id,
            )

    def close_session(self, thread_id: str, stage: str, role: str) -> None:
        """Drop one (thread, stage, role) session id -- and any stale resume verdict -- so the next
        call starts fresh."""
        session_key = f"{thread_id}:{stage}:{role}"
        self._drop(session_key)
        logger.info("closed %s session %r so the next attempt starts fresh", self.provider_label, session_key)

    def get_session_id(self, thread_id: str, stage: str, role: str) -> str | None:
        """The CLI session id cached for this thread, stage and role, or None."""
        return self.session_ids.get(f"{thread_id}:{stage}:{role}")

    def get_resume_state(self, thread_id: str, stage: str, role: str) -> ResumeState | None:
        """The resume state cached for this thread, stage and role, or None when no resume was attempted."""
        return self.resume_states.get(f"{thread_id}:{stage}:{role}")


def flatten_messages_to_prompt(messages: list[BaseMessage], drop_warning: str) -> str:
    """Flatten a LangChain message list into a single CLI prompt string -- the text core shared by
    both providers' _messages_to_prompt wrappers: a SystemMessage gets an "Instructions:" prefix,
    everything else passes through verbatim, list-shaped content keeps only its text-typed parts
    (anything else is dropped, warned once per message via `drop_warning` -- a logging format
    string with one %d slot for the dropped count), and messages are joined with a blank line.
    """
    parts: list[str] = []
    for message in messages:
        content = message.content
        if isinstance(content, list):
            text_parts: list[str] = []
            dropped = 0
            for item in content:
                if isinstance(item, dict) and item.get("type") == "text":
                    text_parts.append(str(item.get("text", "")))
                else:
                    dropped += 1
            if dropped:
                logger.warning(drop_warning, dropped)
            text = "\n".join(text_parts)
        else:
            text = str(content)

        if isinstance(message, SystemMessage):
            parts.append(f"Instructions:\n{text}")
        else:
            parts.append(text)
    return "\n\n".join(parts)


async def write_scratch_file(
    provider: SandboxProvider, thread_id: str, path: str, content: str | bytes, *, runs_as: str = "platform",
) -> None:
    """Writes content to an absolute path, its parent made as needed, with the bytes on stdin --
    never in the command string, which carries no argv-size limit, no quoting hazard, and nothing a
    platform refusal could match by accident (R2/R10). `runs_as` "platform" for vscode's own
    scratch (a turn's prompt, under _SCRATCH_DIR); "agent" for a file the agent CLI opens by path
    (under AGENT_SCRATCH_DIR), written as the agent so it never needs vscode's private dir.

    `content` may be `str` (prompt text) or raw `bytes` (task-13: decoded attachment payloads --
    screenshots/documents forwarded to Claude); bytes go through untouched, since a PNG's raw
    bytes are not valid UTF-8 in general.
    """
    raw = content if isinstance(content, bytes) else content.encode("utf-8")
    parent_dir = path.rsplit("/", 1)[0] or "/"
    result = await provider.exec_in_sandbox(
        thread_id, f"mkdir -p {shlex.quote(parent_dir)} && cat > {shlex.quote(path)}", runs_as=runs_as, stdin=raw,
    )
    if not result.ok:
        raise RuntimeError(f"failed to write {path}: {result.stderr}")


async def stop_cli_turns(provider: SandboxProvider, thread_id: str) -> int:
    """Stops every agent CLI turn in this session's sandbox -- with everything else the agent left
    running: a turn runs as the agent user, so the agent sweep's kill step is the one way to stop it
    (agent_sweep.kill_agent_processes). Only for a moment when NO live turn of this process may
    exist there (main.py's lifespan shutdown, after cancelling every run; reattach does the same
    through its provision exec). Observed live (session c2bbdca1): the agent restarted mid-turn and
    the in-container Claude CLI kept writing an implementation into the workspace for another 50
    minutes, which a later resume then built against. Returns the kill rounds (agent_sweep.
    parse_swept: 1 usually, more when something kept respawning), or -1 when it could not run.
    Fail-soft and idempotent."""
    return await agent_sweep.kill_agent_processes(provider, thread_id)


def _pid_state_probe_script(pid_path: str) -> str:
    """POSIX sh expression: echoes DEAD if the pid in pid_path is confirmed dead
    (/proc/$pid/stat unreadable, or its 3rd field is Z -- a zombie). ALIVE otherwise, including when
    pid_path is empty/unreadable (nothing recorded yet -- an instant-early race, deliberately not
    treated as dead).

    The pid is vscode's own wrapper shell (provider.detached_agent_command: setsid and nohup exec in
    place, so `$!` is the `sh -c` that runs the launcher and then writes the exit status), never the
    agent CLI behind sudo -- so vscode can read its /proc entry, and it lives exactly as long as the
    turn. Naive whitespace field-splitting of /proc/pid/stat is generally unsafe (its 2nd field,
    comm, is parenthesized and can itself contain spaces or `)`) but safe here: comm is always the
    literal 2-byte string "sh".
    """
    quoted = shlex.quote(pid_path)
    return (
        f"p=$(cat {quoted} 2>/dev/null); "
        f'if [ -z "$p" ]; then echo ALIVE; else '
        f's=$(cut -d" " -f3 /proc/"$p"/stat 2>/dev/null); '
        f'if [ -z "$s" ] || [ "$s" = Z ]; then echo DEAD; else echo ALIVE; fi; fi'
    )


# The turn watchdog's scan, run as the agent mid-turn (watchdog_command). The agent sweep's kill-all
# can't run mid-turn: it would take the app and every other agent exec with it. So this kills only
# inside the turn's own tree. The turn's root is the top-level agent process -- its parent not the
# agent's (the launcher's sudo) -- whose `sh -c` argument is this turn's whole command, the one that
# starts with the AIDW_STAGE=/AIDW_RUN_ID= prefix, matched by sha256: exact, so two turns sharing a
# stage and run never claim each other's tree, and the command text, which may carry a value, never
# crosses the exec. The image's dash forks for that command (it never execs in place), so the
# root's direct child is the CLI. Kept alive: the root, the CLI, and every shell (SHELLS, by the
# executable's name) -- Copilot's bash tool keeps one session shell for the whole turn, idle or not;
# killed: any other process deeper (what the CLI started) older than the cap, a hung build under a
# kept shell included. A pure shell loop outlives the cap; the whole-turn timeout covers it. A
# platform run/verify/app exec is a separate top-level process, never under the root. Prints one
# JSON line, {"killed": [{pid, comm, age_s}], "roots": <roots matched>}, never a cmdline; 0 roots
# means the watchdog can't see the turn (the host warns).
# ponytail: a pid that exits and is reused by another agent process between the snapshot and the kill
# gets the SIGKILL; a microsecond window, agent-only (kill can't reach another uid). Pidfds if it bites.
_WATCHDOG_SCRIPT = r'''import hashlib, json, os, signal, sys

# Executable names never killed, only what they run.
SHELLS = frozenset({"bash", "sh", "dash", "ash", "zsh"})


def find_roots(procs, uid, root_digest):
    """procs: {pid: (ppid, uid, state, start_s, comm, exe, argv)}, exe the executable's basename.
    The turn's root: a top-level process of `uid` whose `sh -c` argument hashes to root_digest."""
    return [
        pid for pid, (ppid, puid, _state, _start, _comm, _exe, argv) in procs.items()
        if puid == uid and procs.get(ppid, (0, None))[1] != uid
        and len(argv) > 2 and argv[1] == b"-c" and hashlib.sha256(argv[2]).hexdigest() == root_digest
    ]


def select_over_age(procs, uid, root_digest, cap_s, now_s):
    """Every live process of `uid`, not a shell, older than cap_s two or more levels below the
    turn's root, as [{pid, comm, age_s}]."""
    if cap_s <= 0:
        return []
    children = {}
    for pid, proc in procs.items():
        children.setdefault(proc[0], []).append(pid)
    roots = find_roots(procs, uid, root_digest)
    level = [cli for root in roots for cli in children.get(root, [])]  # the CLI: never selected
    seen, picked = {*roots, *level}, []
    while level:
        level = [pid for parent in level for pid in children.get(parent, []) if pid not in seen]
        seen.update(level)
        for pid in level:
            _ppid, puid, state, start_s, comm, exe, _argv = procs[pid]
            age = now_s - start_s
            if puid == uid and state != "Z" and exe not in SHELLS and age > cap_s:
                picked.append({"pid": pid, "comm": comm, "age_s": int(age)})
    return picked


def read_procs(uid, ticks_per_s):
    procs = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as handle:
                stat = handle.read()
            with open(f"/proc/{name}/status", "rb") as handle:
                owner = next(int(line.split()[1]) for line in handle if line.startswith(b"Uid:"))
            argv, exe = [], ""
            if owner == uid:
                with open(f"/proc/{name}/cmdline", "rb") as handle:
                    argv = handle.read().split(b"\0")
                try:
                    exe = os.path.basename(os.readlink(f"/proc/{name}/exe"))
                except OSError:
                    pass  # unreadable (a non-dumpable process): not a shell
            head, _, tail = stat.rpartition(b")")  # comm may itself hold ")" or spaces
            fields = tail.split()  # fields[0] is stat field 3 (state); field 22 (start time) is [19]
            procs[int(name)] = (int(fields[1]), owner, fields[0].decode(), int(fields[19]) / ticks_per_s,
                                head.partition(b"(")[2].decode(errors="replace"), exe, argv)
        except (OSError, StopIteration, ValueError, IndexError):
            continue  # gone mid-scan
    return procs


def main():
    root_digest, cap_s = sys.argv[1], float(sys.argv[2])
    uid = os.getuid()
    with open("/proc/uptime") as handle:
        now_s = float(handle.read().split()[0])
    procs = read_procs(uid, os.sysconf("SC_CLK_TCK"))
    procs.pop(os.getpid(), None)
    killed = []
    for proc in select_over_age(procs, uid, root_digest, cap_s, now_s):
        try:
            os.kill(proc["pid"], signal.SIGKILL)
        except OSError:
            continue  # exited since the snapshot
        killed.append(proc)
    print(json.dumps({"killed": killed, "roots": len(find_roots(procs, uid, root_digest))}))


if __name__ == "__main__":
    main()
'''


def watchdog_command(turn_command: str, cap_seconds: int) -> str:
    """The turn watchdog's scan for the turn launched with `turn_command`, killing what is older than
    `cap_seconds` -- an exec for runs_as="agent" (_WATCHDOG_SCRIPT). `exec` makes the root-owned
    interpreter the exec's only process, and -I keeps the agent's PYTHON* env, user site and cwd out
    of it. Pure."""
    digest = hashlib.sha256(turn_command.encode()).hexdigest()
    return f"exec /usr/bin/python3 -I -c {shlex.quote(_WATCHDOG_SCRIPT)} {digest} {int(cap_seconds)}"


async def _watchdog_scan(provider: SandboxProvider, thread_id: str, command: str) -> tuple[int, int | None]:
    """One watchdog scan of the turn launched with `command`, against config.AGENT_PROCESS_MAX_SECONDS
    (read live; 0 or less runs nothing). Logs a WARNING per kill -- the process name and age only,
    never its arguments. Returns (how many it killed, how many roots it matched -- None when no scan
    ran). Run as the agent inside the turn's held slot, so it passes the agent gate. A scan that fails
    or times out is logged and reads (0, None): the watchdog never fails a turn (a cancellation still
    propagates)."""
    cap = config.AGENT_PROCESS_MAX_SECONDS
    if cap <= 0:
        return 0, None
    try:
        result = await provider.exec_in_sandbox(thread_id, watchdog_command(command, cap), runs_as="agent")
        if not result.ok:
            raise RuntimeError(f"the scan exited {result.returncode}")
        report = json.loads(result.stdout.strip().splitlines()[-1])
        killed, roots = report["killed"], int(report["roots"])
        for proc in killed:
            logger.warning(
                "turn watchdog for thread_id=%s killed %r, %ss old -- one agent process may run %ss "
                "(AIDW_AGENT_PROCESS_MAX_SECONDS)", thread_id, str(proc["comm"])[:32], int(proc["age_s"]), cap,
            )
        return len(killed), roots
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("turn watchdog scan failed for thread_id=%s -- ignored", thread_id, exc_info=True)
        return 0, None


class _NarrationStreamer:
    """Incremental JSONL-line consumer backing run_turn's Agent Narration Drawer streaming.

    Extracted as its own class (rather than closures inline inside run_turn) specifically so
    _demo() can drive the one-line-lag flush contract directly with a fake classify_line and
    monkeypatched run_event_store/run_event_stream, without a live sandbox -- see that function's
    own docstring for the full contract this implements.
    """

    def __init__(self, classify_line: Callable[[dict[str, Any]], list[RunEvent]]) -> None:
        """Starts at byte 0 with an empty line buffer and nothing pending."""
        self._classify_line = classify_line
        self.byte_offset = 0
        self.streamed_line_count = 0
        self._line_buffer = ""
        self._pending_events: list[RunEvent] = []

    async def flush_pending(self) -> None:
        """Appends the held-back events to the run's event log and emits them live; failures are logged and
        never abort the turn."""
        if not self._pending_events:
            return
        # append_events/emit_live are already fail-soft internally (their own docstrings) -- this
        # try/except is belt-and-suspenders against something else going wrong in this call, not a
        # second copy of their own error handling.
        try:
            appended = await run_event_store.append_events(self._pending_events)
            for appended_event in appended:
                await run_event_stream.emit_live(appended_event)
        except Exception:  # noqa: BLE001 -- narration streaming must never abort the real turn
            logger.warning("failed to flush streamed narration events -- continuing turn", exc_info=True)
        self._pending_events = []

    async def consume_tail(self, new_bytes: bytes) -> None:
        """Takes newly read output bytes, completes buffered lines, flushes the previous line's events and
        holds back this line's (one-line lag, so the final result line is never narrated twice)."""
        if not new_bytes:
            return
        self.byte_offset += len(new_bytes)
        # ponytail: errors="replace" can mangle a multi-byte UTF-8 character that straddles the
        # _MAX_TAIL_BYTES cap exactly on an incomplete trailing line -- extremely rare (requires
        # hitting that boundary mid-character AND mid-line) and cosmetic (one possibly-garbled
        # display character in narration text, nothing functional -- the unconditional final `cat`
        # of out_path in run_turn is still byte-exact). Upgrade path: track the line buffer as raw
        # bytes instead of decoded text if this ever actually bites.
        text = self._line_buffer + new_bytes.decode("utf-8", errors="replace")
        text_lines = text.split("\n")
        self._line_buffer = text_lines.pop()
        for raw_line in text_lines:
            parsed = parse_jsonl_line(raw_line)
            if parsed is None:
                continue
            self.streamed_line_count += 1
            # One-line-lag: only flush the PREVIOUS line's classified events once a next line has
            # actually arrived, proving the held-back one wasn't the turn's terminal result line.
            await self.flush_pending()
            try:
                self._pending_events = self._classify_line(parsed) or []
            except Exception:  # noqa: BLE001 -- a bad line must never abort the real turn
                logger.warning(
                    "classify_line raised for a streamed JSONL line -- dropping narration for it",
                    exc_info=True,
                )
                self._pending_events = []


async def run_turn(
    provider: SandboxProvider,
    thread_id: str,
    command: str,
    prompt: str,
    scratch_prefix: str,
    timeout_seconds: float,
    *,
    classify_line: Callable[[dict[str, Any]], list[RunEvent]] | None = None,
) -> TurnResult:
    """Executes a backgrounded provider CLI turn in the sandbox.

    The provider's CLI invocation (argv already built by the caller as a single shell-safe
    string via shlex.join) is launched backgrounded and polled to keep the sandbox idle-reaper's
    clock ticking -- multi-minute turns would otherwise time out.

    Args:
        provider: Sandbox provider.
        thread_id: Thread ID.
        command: Shell-safe provider CLI invocation (pre-built via shlex.join).
        prompt: Prompt text to write to scratch file.
        scratch_prefix: Absolute prefix for scratch files (prompt_path = f"{scratch_prefix}").
        timeout_seconds: Timeout for the entire turn.
        classify_line: Agent Narration Drawer feature. When given, turns on incremental narration
            streaming: every complete JSONL line the CLI writes to its output file during the turn
            is parsed (parse_jsonl_line) and handed to this callback, which classifies it into zero
            or more already-persistence-ready RunEvents (each provider chat model supplies its own
            per-line classifier -- see copilot_chat_model._classify_one_event/
            claude_chat_model._classify_one_event). This function owns WHEN a classified event
            reaches run_event_store/run_event_stream (a one-line-lag flush: a line's events are
            held until the NEXT line arrives, proving the held-back one wasn't the turn's terminal
            result line, which is never a narration event); classify_line itself stays pure. None
            (the default) skips the tail-read entirely -- zero exec-call-cadence cost for a caller
            that doesn't want live narration, and the completion-wait loop is byte-for-byte the
            original _ACTIVITY_CHUNK_SECONDS-chunked behavior in that case.

    Returns:
        TurnResult with stdout, stderr, exit_code, and streamed_line_count (0 when classify_line is
        None) -- the number of complete JSONL lines already streamed live, so callers can slice
        their own post-hoc parsed `events` list from that index instead of re-processing everything
        the streaming path already handled -- and watchdog_kills: the processes the turn watchdog
        killed (_watchdog_scan, config.AGENT_PROCESS_MAX_SECONDS; timeout_seconds stays the outer
        backstop).

    Raises:
        TimeoutError: If the turn does not complete within timeout_seconds.
        RuntimeError: If file operations fail.

    The CLI runs as the agent user (`command` is handed whole to the launcher's cli mode, so its
    env assignments sit inside it -- sudo drops any in front), launched in the background by
    vscode's shell, which owns the turn's files (exec_in_sandbox's `detach`, R7). The turn holds an
    agent slot for its whole life -- its CLI outlives the exec that launched it -- and every exit
    ends in an agent sweep, which is also the only thing that can stop a CLI still running: vscode
    can't signal the agent's processes. A finished turn gets the non-blocking end-of-turn sweep
    (P12). A turn that timed out, crashed or errored gets the blocking sweep before this raises
    (ruling P14), so its CLI is dead before any retry starts editing the same tree or resumes the
    same session; if that sweep's kill fails, RuntimeError replaces the turn's own exception
    (chained to it): the caller must not retry as if the CLI were stopped. A cancelled turn (Stop,
    agent shutdown) kills at once, best-effort -- no scan await, no drain -- and always re-raises
    its CancelledError (ruling P16): shutdown cancels once and waits with no timeout, so a
    cancellation must end promptly and stay a cancellation.
    """
    finished = cancelled = False
    try:
        async with agent_sweep.agent_slot(thread_id, "agent:cli"):
            result = await _run_turn_in_slot(provider, thread_id, command, prompt, scratch_prefix, timeout_seconds, classify_line)
        finished = True
        return result
    except asyncio.CancelledError:
        cancelled = True
        raise
    finally:
        # On EVERY exit path: cancelling this coroutine (agent shutdown's
        # run_activity.cancel_all_tasks, the Stop button) or any error mid-poll only abandons the
        # WAIT, and the CLI kept writing into the workspace with nobody left to read its result
        # (session c2bbdca1: 50 more minutes of edits) -- the sweep stops it, with anything the
        # agent started in the background. Then the turn's files go (rm -f with the glob takes the
        # prompt and every sibling), best-effort.
        try:
            if finished:
                await agent_sweep.after_turn(provider, thread_id)
            elif cancelled:
                await agent_sweep.kill_agent_processes(provider, thread_id)  # logs a failure, never raises
            else:
                await agent_sweep.sweep(provider, thread_id)
        finally:
            with contextlib.suppress(Exception):
                await provider.exec_in_sandbox(thread_id, f"rm -f {shlex.quote(scratch_prefix)}*", runs_as="platform")


def _poll_wait_command(
    chunk: float, pid_path: str, exit_path: str, out_path: str, streaming: bool,
    streamer: _NarrationStreamer | None,
) -> str:
    """One poll's sandbox command: wait for the exit file (bounded by `timeout`), then report
    DONE/DEAD/PENDING, tailing new stdout when streaming (extracted from _run_turn_in_slot;
    behaviour unchanged)."""
    probe = _pid_state_probe_script(pid_path)
    # The nested `timeout N sh -c '...'` is a separate process -- shell functions don't
    # cross that boundary -- so the probe body is inlined both places rather than defined
    # once as a function; it's four lines, not worth the indirection.
    inner_script = (
        f"while [ ! -f {shlex.quote(exit_path)} ]; do "
        f'state=$({probe}); [ "$state" = DEAD ] && break; sleep 2; done'
    )
    status_check = (
        f"if [ -f {shlex.quote(exit_path)} ]; then echo DONE; "
        f'else state=$({probe}); if [ "$state" = DEAD ]; then echo DEAD; else echo PENDING; fi; fi'
    )
    if streaming:
        # Folded into the SAME per-iteration exec call as the completion check above --
        # not a second exec call every poll, which would double an already ~40x call-volume
        # increase (_NARRATION_POLL_SECONDS' own comment). The tailed bytes are base64'd
        # BEFORE they cross exec_in_sandbox's own `.strip()` (local_docker._run_docker /
        # azure_aci._run_az): splicing raw bytes into that same `.strip()`-ed stdout would
        # silently corrupt trailing whitespace/newlines and drift byte_offset. `tr -d '\n'`
        # strips base64's own line-wrapping so the payload is exactly one line between the
        # two markers (_split_tail_poll_output's own docstring).
        assert streamer is not None  # streaming implies classify_line was given
        wait_cmd = (
            f"timeout {int(chunk) + 1} sh -c {shlex.quote(inner_script)} 2>/dev/null; "
            f"echo {shlex.quote(_TAIL_MARKER_START)}; "
            f"tail -c +{streamer.byte_offset + 1} {shlex.quote(out_path)} 2>/dev/null "
            f"| head -c {_MAX_TAIL_BYTES} | base64 | tr -d '\\n'; "
            f"echo ''; "
            f"echo {shlex.quote(_TAIL_MARKER_END)}; "
            f"{status_check}"
        )
    else:
        wait_cmd = f"timeout {int(chunk) + 1} sh -c {shlex.quote(inner_script)} 2>/dev/null; {status_check}"
    return wait_cmd


async def _consume_streamed_poll(
    provider: SandboxProvider, thread_id: str, check_result: Any, streamer: _NarrationStreamer,
    out_path: str, pid_path: str, exit_path: str, elapsed: float, timeout_seconds: float,
) -> bool:
    """One streaming poll's output: feed new stdout to the narration streamer; True when the turn
    is done, raises TurnCrashed when its process died (extracted from _run_turn_in_slot;
    behaviour unchanged)."""
    stdout_text = check_result.stdout if check_result.ok else ""
    b64_payload, status = _split_tail_poll_output(stdout_text)
    new_bytes = b""
    if b64_payload:
        try:
            new_bytes = base64.b64decode(b64_payload)
        except (binascii.Error, ValueError):
            new_bytes = b""
    # A read that hit the cap may not have reached the current end of out_path yet --
    # if DONE also fired this same iteration, don't break (and don't discard pending as
    # "presumed terminal") until a follow-up, uncapped read actually catches up. Once
    # exit_path exists, the wrapped `timeout N sh -c '...'` above returns near-instantly
    # on every subsequent iteration (its `while` condition is false immediately), so
    # this costs a few fast extra round trips, never a real wait.
    hit_cap = len(new_bytes) >= _MAX_TAIL_BYTES
    await streamer.consume_tail(new_bytes)
    if status == "DONE" and not hit_cap:
        return True
    if status == "DEAD":
        await streamer.flush_pending()
        partial = await provider.exec_in_sandbox(
            thread_id, f"head -c 65536 {shlex.quote(out_path)} 2>/dev/null || true", runs_as="platform"
        )
        raise TurnCrashed(
            f"backgrounded turn process (pid file {pid_path}) died without writing "
            f"{exit_path} -- zombie/gone in /proc, exit code never captured "
            f"(elapsed={elapsed:.0f}s of {timeout_seconds}s budget)",
            partial_stdout=partial.stdout if partial.ok else "",
        )
    return False


async def _read_turn_files(
    provider: SandboxProvider, thread_id: str, out_path: str, err_path: str, exit_path: str,
) -> tuple[str, str, int]:
    """A finished turn's stdout, stderr and exit code (extracted from _run_turn_in_slot; behaviour
    unchanged)."""
    # Read results. Long timeout, not the fast-admin default: a 90-minute turn's stdout can
    # be megabytes of tool events (see the head -c 65536 comment above) and this reads it back
    # unbounded/untruncated.
    stdout_result = await provider.exec_in_sandbox(
        thread_id, f"cat {shlex.quote(out_path)} 2>/dev/null || true", runs_as="platform",
        timeout_seconds=config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
    )
    stdout = stdout_result.stdout if stdout_result.ok else ""

    stderr_result = await provider.exec_in_sandbox(
        thread_id, f"cat {shlex.quote(err_path)} 2>/dev/null || true", runs_as="platform",
        timeout_seconds=config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
    )
    stderr = stderr_result.stdout if stderr_result.ok else ""

    exit_code_result = await provider.exec_in_sandbox(
        thread_id, f"cat {shlex.quote(exit_path)} 2>/dev/null || echo 1", runs_as="platform",
        timeout_seconds=config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
    )
    try:
        exit_code = int(exit_code_result.stdout.strip()) if exit_code_result.ok else 1
    except (ValueError, AttributeError):
        exit_code = 1
    return stdout, stderr, exit_code


def _log_llm_io(thread_id: str, command: str, exit_code: int, stdout: str) -> None:
    """The opt-in host-side LLM I/O log line (extracted from _run_turn_in_slot; behaviour
    unchanged)."""
    if os.environ.get("AIDW_LOG_LLM_IO"):
        # Best-effort, never the reason a turn fails -- same contract as record_toolchain's
        # host-side sink (preflight_nodes.py).
        try:
            log_path = _llm_io_log_path()
            log_path.parent.mkdir(parents=True, exist_ok=True)
            known = secrets_for(thread_id)  # masked by value (R12): the CLI's output can echo any of them
            with log_path.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        {
                            "thread_id": thread_id,
                            "command": mask_known(command, known)[:200],
                            "exit_code": exit_code,
                            "stdout": mask_known(stdout, known),
                        }
                    )
                    + "\n"
                )
        except OSError:
            logger.warning("could not append to the host-side LLM I/O log", exc_info=True)


async def _raise_turn_timeout(
    provider: SandboxProvider, thread_id: str, streamer: _NarrationStreamer | None, out_path: str,
    timeout_seconds: float,
) -> NoReturn:
    """_run_turn_in_slot's timeout: flushes any pending narration, then raises TurnTimeout carrying
    the head of the turn's stdout."""
    if streamer is not None:
        # A killed turn has no terminal result line -- whatever's pending is genuine,
        # real, in-progress narration, not a presumed-terminal line to discard. Without
        # this, a killed/timed-out turn's in-flight narration was silently lost entirely
        # (the flip side of the same TurnTimeout.partial_stdout comment above, applied
        # to narration instead of session-id recovery).
        await streamer.flush_pending()
    # Head only: the init line is the first line, and a 90-minute turn's stdout can
    # be megabytes of tool events nobody needs here.
    partial = await provider.exec_in_sandbox(
        thread_id, f"head -c 65536 {shlex.quote(out_path)} 2>/dev/null || true", runs_as="platform"
    )
    raise TurnTimeout(
        f"turn did not complete within {timeout_seconds} seconds",
        partial_stdout=partial.stdout if partial.ok else "",
    )


async def _watchdog_pass(provider: SandboxProvider, thread_id: str, command: str, blind: bool) -> tuple[int, bool]:
    """_run_turn_in_slot's turn watchdog pass: (processes it killed, whether the watchdog has found
    itself blind this turn) -- warned about once per turn, the first time it finds no process."""
    killed, roots = await _watchdog_scan(provider, thread_id, command)
    if roots == 0 and not blind:  # once per turn: a launcher change must not disable it silently
        logger.warning(
            "turn watchdog for thread_id=%s found no process running this turn's command -- it "
            "can't bound this turn's processes (did the launcher or /bin/sh change, or was the "
            "turn just ending?)", thread_id,
        )
        return killed, True
    return killed, blind


async def _raise_turn_crashed(
    provider: SandboxProvider, thread_id: str, out_path: str, pid_path: str, exit_path: str, elapsed: float,
    timeout_seconds: float,
) -> NoReturn:
    """_run_turn_in_slot's dead-process exit: raises TurnCrashed carrying the head of the turn's stdout."""
    partial = await provider.exec_in_sandbox(
        thread_id, f"head -c 65536 {shlex.quote(out_path)} 2>/dev/null || true", runs_as="platform"
    )
    raise TurnCrashed(
        f"backgrounded turn process (pid file {pid_path}) died without writing "
        f"{exit_path} -- zombie/gone in /proc, exit code never captured "
        f"(elapsed={elapsed:.0f}s of {timeout_seconds}s budget)",
        partial_stdout=partial.stdout if partial.ok else "",
    )


async def _run_turn_in_slot(
    provider: SandboxProvider,
    thread_id: str,
    command: str,
    prompt: str,
    scratch_prefix: str,
    timeout_seconds: float,
    classify_line: Callable[[dict[str, Any]], list[RunEvent]] | None,
) -> TurnResult:
    """run_turn's body: write the prompt, launch, poll, read the result. Every exec but the launch
    reads or writes vscode's own turn files, so it runs as the platform."""
    prompt_path = scratch_prefix
    pid_path = f"{scratch_prefix}.pid"
    out_path = f"{scratch_prefix}.out"
    err_path = f"{scratch_prefix}.err"
    exit_path = f"{scratch_prefix}.exit"

    streaming = classify_line is not None
    # Scoped to this one run_turn() call only -- nothing here survives past this function
    # returning or raising, and nothing needs to.
    streamer = _NarrationStreamer(classify_line) if classify_line is not None else None

    # Write prompt to scratch file.
    await write_scratch_file(provider, thread_id, prompt_path, prompt)

    result = await provider.exec_in_sandbox(thread_id, command, runs_as="agent:cli", detach=scratch_prefix)
    if not result.ok:
        raise RuntimeError(f"failed to launch turn: {result.stderr}")

    # Poll for completion.
    start_time = time.time()
    watchdog_at, watchdog_kills, watchdog_blind = time.monotonic(), 0, False
    while True:
        elapsed = time.time() - start_time
        remaining = timeout_seconds - elapsed
        if remaining <= 0:
            # Timeout: raise; run_turn's end-of-turn sweep then stops the CLI.
            await _raise_turn_timeout(provider, thread_id, streamer, out_path, timeout_seconds)

        # The turn watchdog, between polls (every pass here after the first followed a PENDING one).
        if time.monotonic() - watchdog_at >= _WATCHDOG_INTERVAL_SECONDS:
            watchdog_at = time.monotonic()
            killed, watchdog_blind = await _watchdog_pass(provider, thread_id, command, watchdog_blind)
            watchdog_kills += killed

        # Block inside the sandbox until the exit file appears or this chunk elapses,
        # whichever first -- `timeout` bounds the remote wait so this exec always returns on
        # its own (no host-side cancellation, so nothing is left running in the sandbox).
        #
        # NOT `tail --pid=<turn pid>` (what this used to be): this sandbox's PID 1 is a bare
        # `sleep infinity` (no init/reaper), so every backgrounded turn's process becomes an
        # unreaped ZOMBIE the instant it exits rather than disappearing -- confirmed live
        # 2026-09-01, `ps aux` showed dozens of `[sh] <defunct>` entries, one per chunk, going
        # back to session start. `kill -0`/`tail --pid` both see a zombie's PID as still
        # "alive" (the /proc entry persists until something reaps it, which never happens
        # here), so `tail --pid` never returned early -- it silently degraded into "always
        # block the full chunk," turning a turn that finished in under a minute (confirmed:
        # .exit file timestamped ~60s after start) into a 5-minute wait before the host loop
        # ever rechecked. Polling the exit file directly has no such failure mode -- a file's
        # existence doesn't depend on process-reaping semantics -- and the 2s remote sleep
        # interval is still all inside one exec call, so it costs nothing extra host-side.
        chunk = min(remaining, _NARRATION_POLL_SECONDS if streaming else _ACTIVITY_CHUNK_SECONDS)
        wait_cmd = _poll_wait_command(chunk, pid_path, exit_path, out_path, streaming, streamer)
        check_result = await asyncio.wait_for(
            provider.exec_in_sandbox(thread_id, wait_cmd, timeout_seconds=chunk + 20.0, runs_as="platform"),
            timeout=chunk + 30.0,
        )
        if streaming:
            assert streamer is not None
            if await _consume_streamed_poll(
                provider, thread_id, check_result, streamer, out_path, pid_path, exit_path, elapsed,
                timeout_seconds,
            ):
                break
            continue
        if check_result.ok and "DONE" in check_result.stdout:
            break
        if check_result.ok and "DEAD" in check_result.stdout:
            await _raise_turn_crashed(provider, thread_id, out_path, pid_path, exit_path, elapsed, timeout_seconds)

    stdout, stderr, exit_code = await _read_turn_files(provider, thread_id, out_path, err_path, exit_path)

    _log_llm_io(thread_id, command, exit_code, stdout)

    return TurnResult(
        stdout=stdout, stderr=stderr, exit_code=exit_code,
        streamed_line_count=streamer.streamed_line_count if streamer is not None else 0,
        watchdog_kills=watchdog_kills,
    )


def _demo_parsing_and_events() -> None:
    """Self-check part 1: resume classification, stream-json parsing, event classification and the narration
    streamer's one-line-lag flush."""
    assert _SCRATCH_DIR == "/home/vscode/tmp" and AGENT_SCRATCH_DIR == "/home/agent/tmp"

    # --- Phase E audit C-2: classify_resume, including the REAL killed-turn experiment's outcome ---
    #
    # No resume requested this turn -> nothing to classify, regardless of how the turn went.
    assert classify_resume(None, "any-id", False, "", ()) is None
    assert classify_resume("", "any-id", True, "session not found", ("session not found",)) is None

    # REAL (fix-e3a-report.md): a Claude turn SIGKILLed mid-tool-call, then really `--resume`d --
    # came back with the SAME session_id and is_error=False. This is exactly RESUMED, not a
    # hedge -- the real experiment's own actual result, not a synthetic stand-in for it.
    real_requested = "96d76a68-6f54-47d3-97ac-c75b896b0717"
    assert classify_resume(real_requested, real_requested, False, "resumed-ok", ()) == "resumed"

    # A returned id that DIFFERS from what was requested is a silent-fresh-start suspect, even
    # with is_error=False -- never trust a same-shaped success to mean "continued," only a
    # matching id does.
    assert classify_resume(real_requested, "some-other-session-id", False, "ok", ()) == "unknown"

    # A missing/unparseable returned id on an otherwise-clean turn: still unknown, not resumed --
    # no id match was actually confirmed.
    assert classify_resume(real_requested, None, False, "ok", ()) == "unknown"

    # is_error=True with text matching one of the caller's (inference-labelled) rejection markers
    # -> REJECTED. Synthetic: neither provider has a real captured rejection message yet (module
    # docstring), so this exercises the marker-matching RULE, not a claim about real CLI text.
    assert classify_resume(real_requested, None, True, "Error: no conversation found for that id", (
        "no conversation found",
    )) == "rejected"

    # is_error=True but the text matches none of the markers: conservative default is UNKNOWN, not
    # a guessed REJECTED -- an unrelated content-level error must not be misread as a resume
    # rejection just because a resume happened to be requested that turn.
    assert classify_resume(real_requested, None, True, "Error: the model output was truncated", (
        "no conversation found",
    )) == "unknown"

    # TurnTimeout is a TimeoutError (existing `except TimeoutError` handlers keep working) that
    # carries the killed turn's stdout head for session-id recovery.
    timeout_exc = TurnTimeout("turn did not complete within 5 seconds", partial_stdout='{"type":"system","subtype":"init"}')
    assert isinstance(timeout_exc, TimeoutError) and "init" in timeout_exc.partial_stdout
    assert TurnTimeout("x").partial_stdout == ""

    # TurnCrashed subclasses TurnTimeout (itself a TimeoutError) -- both chat models' existing
    # `except TimeoutError` handlers must catch it with zero call-site changes.
    crashed_exc = TurnCrashed("died without writing exit_path", partial_stdout='{"type":"system"}')
    assert isinstance(crashed_exc, TurnTimeout) and isinstance(crashed_exc, TimeoutError)
    assert crashed_exc.partial_stdout == '{"type":"system"}'

    # _pid_state_probe_script: pure string construction, no live /proc reads here -- checks the
    # shell expression shape (echoes ALIVE for an empty pid file, DEAD for a Z state or a missing
    # /proc entry), not real process state.
    probe = _pid_state_probe_script(f"{_SCRATCH_DIR}/turn-test.pid")
    assert f"{_SCRATCH_DIR}/turn-test.pid" in probe
    assert 'echo ALIVE' in probe and 'echo DEAD' in probe
    assert '"$s" = Z' in probe, "must check the zombie state character"

    # --- Agent Narration Drawer feature: parse_jsonl_line ---
    assert parse_jsonl_line("") is None
    assert parse_jsonl_line("   ") is None
    assert parse_jsonl_line("not json") is None
    assert parse_jsonl_line("[1, 2, 3]") is None, "a JSON array is not object-shaped"
    assert parse_jsonl_line('{"a": 1}') == {"a": 1}
    assert parse_jsonl_line('  {"a": 1}  ') == {"a": 1}, "surrounding whitespace must be stripped"

    # --- _split_tail_poll_output: marker-delimited payload/status extraction ---
    combined = f"{_TAIL_MARKER_START}\nSGVsbG8=\n{_TAIL_MARKER_END}\nDONE"
    payload, status = _split_tail_poll_output(combined)
    assert payload == "SGVsbG8=" and status == "DONE", (payload, status)

    empty_payload_combined = f"{_TAIL_MARKER_START}\n\n{_TAIL_MARKER_END}\nPENDING"
    payload, status = _split_tail_poll_output(empty_payload_combined)
    assert payload == "" and status == "PENDING", (payload, status)

    # A base64 blob that happens to spell DONE/DEAD must never be mistaken for the status line --
    # only the LAST non-empty line (past the END marker) counts.
    tricky_combined = f"{_TAIL_MARKER_START}\nDEADBEEFDONE==\n{_TAIL_MARKER_END}\nPENDING"
    payload, status = _split_tail_poll_output(tricky_combined)
    assert payload == "DEADBEEFDONE==" and status == "PENDING", (
        f"a payload containing DONE/DEAD as substrings must not be mistaken for the status: {(payload, status)}"
    )

    # Missing markers entirely (e.g. the tail-read commands themselves failed) falls back to
    # treating the whole output as status text -- same leniency the old substring search had.
    payload, status = _split_tail_poll_output("DONE")
    assert payload == "" and status == "DONE"

    # --- _NarrationStreamer: the one-line-lag flush contract ---
    #
    # Fake persistence: records what was "persisted"/"emitted" without a real DB or graph run, same
    # monkeypatching technique run_event_store._demo()/copilot_chat_model._demo() already use
    # ("plain global reassignment").
    flushed_batches: list[list[RunEvent]] = []
    emitted: list[RunEvent] = []

    async def _fake_append_events(events: list[RunEvent]) -> list[RunEvent]:
        """Stub for run_event_store.append_events: records the batch and returns it."""
        flushed_batches.append(list(events))
        return events

    async def _fake_emit_live(event: RunEvent) -> None:
        """Stub for run_event_stream.emit_live: records the event."""
        emitted.append(event)

    real_append_events = run_event_store.append_events
    real_emit_live = run_event_stream.emit_live
    run_event_store.append_events = _fake_append_events
    run_event_stream.emit_live = _fake_emit_live

    def _fake_classify(parsed: dict[str, Any]) -> list[RunEvent]:
        """One reasoning event per line, its summary the line's marker."""
        return [RunEvent(run_id="r", session_id="s", type=RunEventType.REASONING, summary=parsed["marker"])]

    try:
        streamer = _NarrationStreamer(_fake_classify)

        async def _drive() -> None:
            # Two complete lines arrive in the SAME tail read: line1 flushes the instant line2 is
            # recognized (a next line arriving is what proves the held-back one wasn't terminal --
            # batch boundaries don't matter, only line-arrival order does), leaving line2 pending.
            """Feeds the streamer chunks and asserts when each line's events flush."""
            await streamer.consume_tail(b'{"marker": "line1"}\n{"marker": "line2"}\n')
            assert [e.summary for e in emitted] == ["line1"], (
                f"line1 should flush as soon as line2 proved it wasn't terminal, got {[e.summary for e in emitted]}"
            )
            assert streamer.streamed_line_count == 2

            # A third line, in a LATER tail read, flushes line2 (the previously held-back line).
            await streamer.consume_tail(b'{"marker": "line3"}\n')
            assert [e.summary for e in emitted] == ["line1", "line2"], (
                f"expected line1 and line2 flushed, line3 still pending, got {[e.summary for e in emitted]}"
            )

        asyncio.run(_drive())

        # Simulated DONE: run_turn simply never calls flush_pending again on this path -- line3
        # stays pending forever, discarded as the presumed terminal line (nothing new appears).
        assert [e.summary for e in emitted] == ["line1", "line2"], (
            "DONE must discard the final pending line, not flush it"
        )

        # Simulated DEAD/timeout instead: flush_pending IS called explicitly (run_turn's own
        # timeout/DEAD branches) -- the pending line3 must flush, not be discarded, since a killed
        # turn has no terminal result line at all.
        asyncio.run(streamer.flush_pending())
        assert [e.summary for e in emitted] == ["line1", "line2", "line3"], (
            f"DEAD/timeout must flush the pending line too, got {[e.summary for e in emitted]}"
        )
        assert len(flushed_batches) == 3 and all(len(batch) == 1 for batch in flushed_batches)

        # A classify_line that raises must not crash the streamer -- the bad line's narration is
        # dropped, but streamed_line_count still advances (matches the legacy parser's own
        # per-line-independent skip contract) and the turn keeps going.
        def _raising_classify(parsed: dict[str, Any]) -> list[RunEvent]:
            """A classifier that always raises, to prove a bad line never aborts the turn."""
            raise ValueError("boom")

        raising_streamer = _NarrationStreamer(_raising_classify)
        asyncio.run(raising_streamer.consume_tail(b'{"marker": "x"}\n{"marker": "y"}\n'))
        assert raising_streamer.streamed_line_count == 2, "a raising classify_line must not stop line counting"
    finally:
        run_event_store.append_events = real_append_events
        run_event_stream.emit_live = real_emit_live


def _demo_turn_sweep_and_slots() -> tuple[Any, ...]:
    # --- Orphaned CLI turns (session c2bbdca1): the CLI runs as the agent user, so the agent
    # sweep's kill step -- run as agent, through the launcher -- is what stops one. ---
    """Self-check part 2: stopping orphaned CLI turns, run_turn's slots, cancellation, secret masking and the
    sweep it runs; returns what the watchdog part reuses."""
    from . import agent_sweep as sweep_mod
    from .sandbox.provider import ExecResult, sandbox_command

    class _OrphanSandbox:
        """An orphaned turn that respawns once the first time it is swept (one mop-up round after
        the shell's own kill), nothing after."""

        def __init__(self) -> None:
            """One respawn left to mop up, and nothing seen yet."""
            self.mop_up, self.seen = 1, []

        async def exec_in_sandbox(self, _thread_id: str, command: str, **kwargs: Any) -> ExecResult:
            """Records the command and who ran it, and reports one swept round the first time only."""
            self.seen.append((command, kwargs.get("runs_as")))
            rounds, self.mop_up = self.mop_up, 0
            return ExecResult(0, f"aidw-swept={rounds}", "")

    class _GoneSandbox:
        """A sandbox that no longer exists: every exec raises."""
        async def exec_in_sandbox(self, *_args: Any, **_kwargs: Any) -> ExecResult:
            """Raises, as an exec on a removed sandbox does."""
            raise RuntimeError("no active sandbox")

    orphan_sandbox = _OrphanSandbox()
    assert asyncio.run(stop_cli_turns(orphan_sandbox, "t")) == 2, "the shell's kill plus one mop-up round"
    assert asyncio.run(stop_cli_turns(orphan_sandbox, "t")) == 1, "a second sweep: the shell's kill alone"
    assert orphan_sandbox.seen == [(sweep_mod.KILL_AGENT_PROCESSES, "agent")] * 2, orphan_sandbox.seen
    assert asyncio.run(stop_cli_turns(_GoneSandbox(), "t")) == -1, "a missing sandbox must not raise"

    class _TurnSandbox:
        """Records every exec as (command, runs_as, detach, stdin), holding an agent slot like the
        real providers do; the completion wait reports DONE, or blocks until cancelled."""

        def __init__(self, done: bool) -> None:
            """Whether the turn's completion wait reports done, an empty call log, and the event other execs
            wait on."""
            self.done, self.calls = done, []
            self.release = asyncio.Event()  # a `scan-exec` (another agent exec in flight) waits on it

        async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str | None = None,
                                  detach: str | None = None, stdin: bytes | None = None, **_kw: Any) -> ExecResult:
            """Classifies the command, holds an agent slot like the real providers and records the call; the
            completion wait reports done or blocks until cancelled."""
            sandbox_command(command, runs_as=runs_as, detach=detach)  # classified, and past R2's refusals
            async with sweep_mod.agent_slot(thread_id, runs_as):
                self.calls.append((command, runs_as, detach, stdin))
                if command.startswith("timeout ") and not self.done:
                    await asyncio.sleep(3600)
                if command == "scan-exec":
                    await self.release.wait()
                    self.calls.append(("scan-exec done", runs_as, None, None))
                if command == sweep_mod.KILL_AGENT_PROCESSES:
                    return ExecResult(0, "aidw-swept=0", "")
                return ExecResult(0, "DONE" if command.startswith("timeout ") else "0", "")

        def runs(self) -> list[tuple[str, str | None]]:
            """The recorded calls as (command, runs_as)."""
            return [(c, r) for c, r, _d, _s in self.calls]

    sweep_tail = [(sweep_mod.KILL_AGENT_PROCESSES, "agent"), (sweep_mod.GROUP_WRITE_PASS, "agent:verify")]

    # A finished turn (R7): the prompt goes to vscode's own turn file over stdin; the CLI command
    # crosses whole to the cli launcher, detached onto the turn's files; every poll and read is the
    # platform's; then the end-of-turn sweep, then the turn's files go.
    prefix = f"{_SCRATCH_DIR}/turn-y"
    finished_turn = _TurnSandbox(done=True)
    asyncio.run(run_turn(finished_turn, "t-done", "AIDW_STAGE=x claude -p", "prompt", prefix, 60))
    calls = finished_turn.calls
    assert calls[0] == (f"mkdir -p {_SCRATCH_DIR} && cat > {prefix}", "platform", None, b"prompt"), calls[0]
    assert calls[1] == ("AIDW_STAGE=x claude -p", "agent:cli", prefix, None), calls[1]
    assert finished_turn.runs()[-3:] == [*sweep_tail, (f"rm -f {prefix}*", "platform")], finished_turn.runs()
    assert all(r == "platform" for _c, r in finished_turn.runs()[2:-3]), finished_turn.runs()

    # R12: llm-io.jsonl never holds a registered secret, raw or JSON-escaped in the CLI's stream-json.
    import tempfile
    from unittest.mock import patch

    from ratifyr_report.redaction import forget_secrets, register_secrets

    planted = "pw;'$(v) 1\"q"

    class _EchoesSecret(_TurnSandbox):
        """A turn sandbox whose turn output echoes a planted secret, to prove it is masked."""
        async def exec_in_sandbox(self, thread_id: str, command: str, **kwargs: Any) -> ExecResult:
            """Answers the read of the turn's output with a line carrying the planted secret."""
            result = await super().exec_in_sandbox(thread_id, command, **kwargs)
            if command.startswith("cat ") and ".out" in command:
                return ExecResult(0, json.dumps({"type": "result", "result": f"env: DB={planted}"}) + "\n", "")
            return result

    register_secrets("t-io", planted)
    with tempfile.TemporaryDirectory() as tmp, patch.dict(
        os.environ, {"AIDW_LOG_LLM_IO": "1", "AIDW_LOG_LLM_IO_PATH": f"{tmp}/llm-io.jsonl"}
    ):
        try:
            turn = asyncio.run(run_turn(_EchoesSecret(done=True), "t-io", f"DB={planted} claude -p", "p", f"{_SCRATCH_DIR}/turn-io", 60))
        finally:
            forget_secrets("t-io")
        logged = Path(f"{tmp}/llm-io.jsonl").read_text(encoding="utf-8")
    assert planted in turn.stdout or json.dumps(planted)[1:-1] in turn.stdout, "the turn itself still gets its output"
    entry = json.loads(logged)
    assert planted not in logged and json.dumps(planted)[1:-1] not in logged, logged
    assert entry["command"] == "DB=<redacted> claude -p" and "DB=<redacted>" in entry["stdout"], entry

    # A cancelled turn (agent shutdown, the Stop button) and a timed-out one: the sweep -- the only
    # thing that can stop an agent CLI -- runs before the turn's files are removed.
    async def _run_and_cancel(sandbox: _TurnSandbox) -> None:
        """Starts a turn, waits until its completion wait is running, then cancels it."""
        task = asyncio.create_task(run_turn(sandbox, "t-cancel", "claude -p", "prompt", f"{_SCRATCH_DIR}/turn-x", 60))
        while not any(c.startswith("timeout ") for c, *_ in sandbox.calls):
            await asyncio.sleep(0)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    cancelled = _TurnSandbox(done=False)
    asyncio.run(_run_and_cancel(cancelled))
    # P16: a cancellation kills at once (the kill step alone, past the gate) -- no group-write pass.
    assert cancelled.runs()[-2:] == [sweep_tail[0], (f"rm -f {_SCRATCH_DIR}/turn-x*", "platform")], cancelled.runs()
    assert sweep_tail[1] not in cancelled.runs(), cancelled.runs()
    timed_out = _TurnSandbox(done=False)
    try:
        asyncio.run(run_turn(timed_out, "t-timeout", "claude -p", "prompt", f"{_SCRATCH_DIR}/turn-z", 0))
        raise AssertionError("a zero budget must time out")
    except TurnTimeout:
        pass
    assert timed_out.runs()[-4:] == [
        (f"head -c 65536 {_SCRATCH_DIR}/turn-z.out 2>/dev/null || true", "platform"), *sweep_tail,
        (f"rm -f {_SCRATCH_DIR}/turn-z*", "platform"),
    ], timed_out.runs()

    # Ruling P14 -- with another agent exec in flight (a background scan's), the two endings differ.
    # An unfinished (timed-out) turn sweeps BLOCKING before it raises: it claims the sandbox (an
    # agent exec that arrives meanwhile waits), drains the in-flight exec, then kills -- so its CLI
    # is dead before the caller can retry. A finished turn defers to the in-flight exec instead.
    async def _with_exec_in_flight(sandbox: _TurnSandbox, thread: str, budget: float) -> tuple[bool, list[str]]:
        """Runs a turn while another agent exec holds the sandbox, and reports whether the turn waited and
        what ran."""
        scan = asyncio.create_task(sandbox.exec_in_sandbox(thread, "scan-exec", runs_as="agent:verify"))
        while not any(c == "scan-exec" for c, *_ in sandbox.calls):
            await asyncio.sleep(0)
        turn = asyncio.create_task(run_turn(sandbox, thread, "claude -p", "prompt", f"{_SCRATCH_DIR}/turn-{thread}", budget))
        for _ in range(50):
            await asyncio.sleep(0)
        late = asyncio.create_task(sandbox.exec_in_sandbox(thread, "late-exec", runs_as="agent"))
        for _ in range(50):
            await asyncio.sleep(0)
        returned_early = turn.done()
        sandbox.release.set()
        outcome = await asyncio.gather(turn, scan, late, *sweep_mod._DEFERRED, return_exceptions=True)  # noqa: SLF001
        assert not isinstance(outcome[1], BaseException) and not isinstance(outcome[2], BaseException), outcome
        return returned_early, [c for c, *_ in sandbox.calls]

    blocked = _TurnSandbox(done=False)
    returned_early, seen = asyncio.run(_with_exec_in_flight(blocked, "t-p14-timeout", 0))
    kill = sweep_mod.KILL_AGENT_PROCESSES
    assert not returned_early, "an unfinished turn must not return before its sweep"
    assert seen.index("scan-exec done") < seen.index(kill) < seen.index("late-exec"), seen
    deferring = _TurnSandbox(done=True)
    returned_early, seen = asyncio.run(_with_exec_in_flight(deferring, "t-p14-done", 60))
    assert returned_early and seen.index("scan-exec done") < seen.index(kill), seen

    # Ruling P16 -- a CANCELLED turn (Stop, agent shutdown) kills at once, with a background scan
    # registered that never ends and one of its agent execs in flight: no scan await, no drain, the
    # task ends promptly as cancelled, and a kill that fails is only logged -- never a RuntimeError.
    from unittest.mock import patch

    from . import repo_scan

    class _KillFails(_TurnSandbox):
        """A turn sandbox whose kill step fails (the sandbox is gone)."""
        async def exec_in_sandbox(self, thread_id: str, command: str, **kw: Any) -> ExecResult:
            """Records the kill and raises; any other exec behaves as the turn sandbox does."""
            if command == sweep_mod.KILL_AGENT_PROCESSES:
                self.calls.append((command, kw.get("runs_as"), None, None))
                raise RuntimeError("no active sandbox")
            return await super().exec_in_sandbox(thread_id, command, **kw)

    async def _cancel_mid_scan(sandbox: _TurnSandbox, thread: str) -> tuple[bool, float, list[str]]:
        """Cancels a turn while a background scan never finishes, and reports whether it ended promptly and
        what ran."""
        never = asyncio.get_running_loop().create_future()  # the background scan: never finishes
        with patch.dict(repo_scan._BACKGROUND_SCANS, {thread: never}):  # noqa: SLF001
            scan = asyncio.create_task(sandbox.exec_in_sandbox(thread, "scan-exec", runs_as="agent:verify"))
            turn = asyncio.create_task(run_turn(sandbox, thread, "claude -p", "prompt", f"{_SCRATCH_DIR}/turn-{thread}", 60))
            while not any(c.startswith("timeout ") for c, *_ in sandbox.calls):
                await asyncio.sleep(0)
            started = asyncio.get_running_loop().time()
            turn.cancel()
            await asyncio.wait({turn}, timeout=5)
            took = asyncio.get_running_loop().time() - started
            done_cancelled = turn.done() and turn.cancelled()
            seen = [c for c, *_ in sandbox.calls]
            sandbox.release.set()
            await scan
        never.cancel()
        return done_cancelled, took, seen

    for sandbox in (_TurnSandbox(done=False), _KillFails(done=False)):
        done_cancelled, took, seen = asyncio.run(_cancel_mid_scan(sandbox, f"t-p16-{type(sandbox).__name__}"))
        assert done_cancelled and took < 1.0, (type(sandbox).__name__, done_cancelled, took)
        assert kill in seen and "scan-exec done" not in seen[: seen.index(kill)], seen  # killed while the scan exec ran
        assert sweep_mod.GROUP_WRITE_PASS not in seen, seen
    return ExecResult, _TurnSandbox, patch, sandbox_command, sweep_mod


def _demo_watchdog(
    ExecResult: Any, _TurnSandbox: Any, patch: Any, sandbox_command: Any, sweep_mod: Any,
) -> None:
    # --- The turn watchdog (robustness batch, Task 1). The scan's selection on a fake /proc snapshot:
    # the script's own functions, defined without running it (its main runs only as __main__).
    """Self-check part 3: the turn watchdog's process selection on a fake /proc snapshot and its polling
    against a fake sandbox."""
    import sys

    scan_ns: dict[str, Any] = {"__name__": "aidw_watchdog"}
    exec(compile(_WATCHDOG_SCRIPT, "<watchdog>", "exec"), scan_ns)  # noqa: S102 -- the module's own constant
    select_over_age, find_roots = scan_ns["select_over_age"], scan_ns["find_roots"]
    assert scan_ns["SHELLS"] == frozenset({"bash", "sh", "dash", "ash", "zsh"}), scan_ns["SHELLS"]
    agent_uid = 2001
    turn_cmd = b"AIDW_STAGE=s AIDW_RUN_ID=r claude -p"
    turn_digest = hashlib.sha256(turn_cmd).hexdigest()

    def _sh(cmd: bytes) -> list[bytes]:
        """A /proc cmdline for `/bin/sh -c <cmd>` (NUL-split, ending in an empty part)."""
        return [b"/bin/sh", b"-c", cmd, b""]  # /proc/<pid>/cmdline split on NUL ends in an empty part

    # pid: (ppid, uid, state, start_s, comm, exe, argv), seen 1000 s after boot.
    snapshot = {
        10: (1, 0, "S", 0.0, "sudo", "", []),  # the launcher's sudo (root): every top-level agent process's parent
        11: (10, agent_uid, "S", 100.0, "sh", "dash", _sh(turn_cmd)),  # this turn's root
        12: (11, agent_uid, "S", 100.0, "claude", "claude.exe", [b"claude"]),  # the CLI: 900 s old, never selected
        13: (12, agent_uid, "S", 200.0, "bash", "bash", [b"/bin/bash"]),  # a tool shell, 800 s old: a shell, kept
        14: (13, agent_uid, "S", 210.0, "dotnet", "dotnet", [b"dotnet"]),  # its build, 790 s old
        15: (12, agent_uid, "S", 990.0, "bash", "bash", [b"/bin/bash"]),  # a tool shell 10 s old
        16: (13, agent_uid, "Z", 100.0, "sleep", "", []),  # a zombie: already dead
        17: (15, agent_uid, "S", 990.0, "node", "node", [b"node"]),  # 10 s old
        18: (12, agent_uid, "S", 300.0, "sh", "dash", [b"sh"]),  # a session shell, idle for the turn: kept
        20: (10, agent_uid, "S", 50.0, "sh", "dash", _sh(b"npm start")),  # the platform-booted app, its own top level
        21: (20, agent_uid, "S", 50.0, "npm", "node", [b"npm"]),
        22: (21, agent_uid, "S", 50.0, "node", "node", [b"node"]),  # 950 s old, outside the turn's tree
        23: (22, agent_uid, "S", 50.0, "sh", "dash", _sh(turn_cmd)),  # the turn's command under an agent parent: no root
        24: (23, agent_uid, "S", 50.0, "x", "x", []),
        25: (24, agent_uid, "S", 50.0, "y", "y", []),
        30: (10, agent_uid, "S", 60.0, "sh", "dash", _sh(turn_cmd + b" --resume x")),  # another turn, same AIDW_ prefix
        31: (30, agent_uid, "S", 60.0, "claude", "claude.exe", [b"claude"]),
        32: (31, agent_uid, "S", 60.0, "make", "make", [b"make"]),
    }
    picked = select_over_age(snapshot, agent_uid, turn_digest, 600, 1000.0)
    assert picked == [{"pid": 14, "comm": "dotnet", "age_s": 790}], f"the over-age bash kept, its build killed: {picked}"
    assert {p["pid"] for p in select_over_age(snapshot, agent_uid, turn_digest, 1, 1000.0)} == {14, 17}, (
        "never the root, the CLI, a shell, a zombie, the app, another turn's tree, or a root under an agent parent"
    )
    assert select_over_age(snapshot, agent_uid, turn_digest, 0, 1000.0) == [], "a cap of 0 selects nothing"
    assert select_over_age(snapshot, agent_uid, "0" * 64, 1, 1000.0) == [], "no root found: nothing selected"
    assert find_roots(snapshot, agent_uid, turn_digest) == [11] and find_roots(snapshot, agent_uid, "0" * 64) == []
    scan_cmd = watchdog_command(turn_cmd.decode(), 1200)
    assert scan_cmd == f"exec /usr/bin/python3 -I -c {shlex.quote(_WATCHDOG_SCRIPT)} {turn_digest} 1200", scan_cmd
    assert turn_cmd.decode() not in scan_cmd, "the turn's command (it may carry a value) never crosses; its digest does"
    assert sandbox_command(scan_cmd, runs_as="agent").startswith("/usr/bin/sudo -n /opt/aidw/bin/run-as-agent run -- ")
    assert _WATCHDOG_INTERVAL_SECONDS == 60

    # The loop runs the scan between polls, at most once a _WATCHDOG_INTERVAL_SECONDS (shrunk here),
    # as the agent inside the turn's held slot, and counts what it killed. A scan that fails -- its
    # exec raises, exits non-zero or times out, prints no report -- is logged and ignored.
    this = sys.modules[__name__]

    class _WatchdogSandbox(_TurnSandbox):
        """The completion wait reports PENDING `polls` times (20 ms each), then DONE; a scan answers
        `scan`, or raises it."""

        def __init__(self, polls: int, scan: ExecResult | Exception) -> None:
            """How many times the completion wait reports pending, and what the watchdog scan answers."""
            super().__init__(done=True)
            self.polls, self.scan, self.scans = polls, scan, []

        async def exec_in_sandbox(self, thread_id: str, command: str, **kw: Any) -> ExecResult:
            """Reports pending until the polls run out, answers or raises for the watchdog scan, and otherwise
            behaves as the turn sandbox does."""
            if command.startswith("timeout ") and self.polls:
                self.polls -= 1
                await asyncio.sleep(0.02)
                return ExecResult(0, "PENDING", "")
            if command.startswith("exec /usr/bin/python3 -I -c "):
                sandbox_command(command, runs_as=kw["runs_as"])
                self.scans.append((time.monotonic(), kw["runs_as"], sweep_mod._HELD.get()))  # noqa: SLF001
                if isinstance(self.scan, Exception):
                    raise self.scan
                return self.scan
            return await super().exec_in_sandbox(thread_id, command, **kw)

    def _blind(calls: Any) -> list[Any]:
        """The logged warnings saying the watchdog found no process for the turn."""
        return [c for c in calls if "found no process running this turn's command" in str(c.args[0])]

    report = json.dumps({"killed": [{"pid": 7, "comm": "dotnet", "age_s": 1300}], "roots": 1})
    with patch.object(this, "_WATCHDOG_INTERVAL_SECONDS", 0.1), patch.object(logger, "warning") as warned:
        sandbox = _WatchdogSandbox(20, ExecResult(0, f"noise\n{report}", ""))
        turn = asyncio.run(run_turn(
            sandbox, "t-wd", "AIDW_STAGE=s claude -p", "p", f"{_SCRATCH_DIR}/turn-wd", 60, classify_line=lambda _p: [],
        ))
    times = [t for t, *_ in sandbox.scans]
    assert 1 <= len(times) < 20, f"throttled: fewer scans than polls, got {len(times)}"
    assert all(b - a >= 0.09 for a, b in zip(times, times[1:])), times
    assert all(r == "agent" and held for _t, r, held in sandbox.scans), sandbox.scans
    assert turn.exit_code == 0 and turn.watchdog_kills == len(times), turn
    def _demo_watchdog_part2() -> None:
        """_demo_watchdog, continued: A scan that matched no root (a launcher or /bin/sh change would do it): one WARNING per turn; however many scans run."""
        nonlocal sandbox, turn, warned
        kills_logged = [c.args for c in warned.call_args_list if "dotnet" in c.args and 1300 in c.args]
        assert len(kills_logged) == len(times), warned.call_args_list
        assert not any("claude -p" in str(a) for c in warned.call_args_list for a in c.args), "no command text logged"
        assert not _blind(warned.call_args_list), warned.call_args_list
        for broken in (RuntimeError("no active sandbox"), ExecResult(1, "", "Traceback"), ExecResult(0, "not json", ""),
                       ExecResult(-1, "", "docker exec timed out after 30s"), ExecResult(0, '{"killed": []}', "")):
            with patch.object(this, "_WATCHDOG_INTERVAL_SECONDS", 0.05), patch.object(logger, "warning") as warned:
                sandbox = _WatchdogSandbox(5, broken)
                turn = asyncio.run(run_turn(sandbox, "t-wd-broken", "claude -p", "p", f"{_SCRATCH_DIR}/turn-wdb", 60))
            assert sandbox.scans and turn.exit_code == 0 and turn.watchdog_kills == 0, (broken, turn)
            assert any("watchdog" in str(c.args[0]) for c in warned.call_args_list), (broken, warned.call_args_list)
            assert not _blind(warned.call_args_list), "a failed scan is not a blind one"
        # A scan that matched no root (a launcher or /bin/sh change would do it): one WARNING per turn,
        # however many scans run.
        with patch.object(this, "_WATCHDOG_INTERVAL_SECONDS", 0.0), patch.object(logger, "warning") as warned:
            sandbox = _WatchdogSandbox(4, ExecResult(0, '{"killed": [], "roots": 0}', ""))
            turn = asyncio.run(run_turn(sandbox, "t-wd-blind", "claude -p", "p", f"{_SCRATCH_DIR}/turn-wdn", 60))
        assert len(sandbox.scans) >= 3 and len(_blind(warned.call_args_list)) == 1, (sandbox.scans, warned.call_args_list)
        assert turn.exit_code == 0 and turn.watchdog_kills == 0, turn
        # 0 (AIDW_AGENT_PROCESS_MAX_SECONDS, read live) turns it off: no scan runs at all.
        with patch.object(this, "_WATCHDOG_INTERVAL_SECONDS", 0.0), patch.object(config, "AGENT_PROCESS_MAX_SECONDS", 0):
            sandbox = _WatchdogSandbox(3, ExecResult(0, report, ""))
            turn = asyncio.run(run_turn(sandbox, "t-wd-off", "claude -p", "p", f"{_SCRATCH_DIR}/turn-wdo", 60))
        assert not sandbox.scans and turn.watchdog_kills == 0, sandbox.scans
    _demo_watchdog_part2()


def _demo_usage_and_session_cache() -> None:
    # merge_usage: numbers add, None never erases or zeroes a reported number, labels take newer.
    """Self-check part 4: usage merging, turn cost from cumulative totals, and the session cache's keys and
    eviction."""
    assert merge_usage(None, None) is None
    assert merge_usage(None, {"input_tokens": 3}) == {"input_tokens": 3}
    assert merge_usage({}, None) == {}
    summed = merge_usage(
        {"model": "a", "input_tokens": 3, "cost": 0.5, "cache_read_input_tokens": None},
        {"model": "b", "input_tokens": 4, "cost": None, "cache_read_input_tokens": 7},
    )
    assert summed == {"model": "b", "input_tokens": 7, "cost": 0.5, "cache_read_input_tokens": 7}, summed

    # SessionCache.unsent_suffix / record_sent: a retry into the SAME resumed session sends only what
    # it has not seen; anything unproven falls back to None (= the full prompt, today's behavior).
    from langchain_core.messages import HumanMessage
    cache = SessionCache("demo")
    key = "t:stage:role"
    base = [SystemMessage(content="BIG-SPEC"), HumanMessage(content="instruction")]
    retry = HumanMessage(content="rejected, try again")
    grown = [*base, AIMessage(content="bad"), retry]
    assert cache.unsent_suffix(key, "s1", grown) is None, "nothing recorded yet -> full"
    cache.record_sent(key, "s1", base, "bad")
    assert cache.unsent_suffix(key, "s1", grown) == [retry]
    assert cache.unsent_suffix(key, None, grown) is None, "no session id -> full"
    assert cache.unsent_suffix(key, "s2", grown) is None, "a different session never trims"
    assert cache.unsent_suffix(key, "s1", base) == [], "identical re-send -> caller sends a continue note"
    assert cache.unsent_suffix(key, "s1", [*base, AIMessage(content="bad")]) is None, "nothing new after the reply"
    assert cache.unsent_suffix(key, "s1", [*base, AIMessage(content="other"), retry]) is None, "reply text must match"
    changed = [SystemMessage(content="BIG-SPEC v2"), base[1], AIMessage(content="bad"), retry]
    assert cache.unsent_suffix(key, "s1", changed) is None, "a changed prefix never trims"
    base.append(HumanMessage(content="mutated after recording"))
    assert cache.unsent_suffix(key, "s1", grown) == [retry], "the fingerprint is immune to later list mutation"
    attached = [HumanMessage(content=[{"type": "text", "text": "see"}, {"type": "image", "source": {}}])]
    cache.record_sent(key, "s1", attached, "ok")
    assert cache.unsent_suffix(key, "s1", [*attached, AIMessage(content="ok"), retry]) is None, "never trims across an attachment"
    cache.record_sent(key, "s1", grown, None)  # a killed turn: prompt delivered, no reply
    assert cache.unsent_suffix(key, "s1", grown) == [], "an interrupted turn's identical retry -> continue note"
    assert cache.unsent_suffix(key, "s1", [*grown, AIMessage(content="x"), retry]) is None, "no recorded reply to extend"

    # Eviction covers the new per-session state too.
    cache.record_sent(key, "s1", grown, "r")
    cache.record_resume_state(key, "rejected")
    assert key not in cache.sent and cache.resume_states[key] == "rejected"
    cache.record_sent(key, "s1", grown, "r")
    cache.close_session("t", "stage", "role")
    assert key not in cache.sent
    cache.record_sent(key, "s1", grown, "r")
    cache.turn_cost(key, "s1", 0.01)
    cache.forget_thread_sessions("t")
    assert key not in cache.sent and key not in cache.cost_totals, "forget must sweep keys with no session id too"

    # turn_cost: the CLI's total_cost_usd is session-cumulative on --resume; a drop means the CLI
    # stopped reporting cumulatively -- counted raw, never clamped to zero.
    assert cache.turn_cost(key, "s1", 0.02) == 0.02
    assert abs(cache.turn_cost(key, "s1", 0.025) - 0.005) < 1e-12
    assert cache.turn_cost(key, "s2", 0.03) == 0.03, "a new session id starts its own total"
    assert cache.turn_cost(key, "s2", 0.01) == 0.01, "a decrease is counted raw"
    assert cache.turn_cost(key, None, 0.04) == 0.04 and cache.turn_cost(key, "s2", None) is None

    print("cli_agent_exec self-check: all assertions passed")


def _demo() -> None:
    """Self-check for the turn's exec classification, command strings and parsers.

    The actual exec/backgrounding path needs a live sandbox and cannot be unit-tested here --
    see copilot_chat_model.py's own demo for the same scoping pattern ("the pure half").
    """
    _demo_parsing_and_events()
    ExecResult, _TurnSandbox, patch, sandbox_command, sweep_mod = _demo_turn_sweep_and_slots()
    _demo_watchdog(ExecResult, _TurnSandbox, patch, sandbox_command, sweep_mod)
    _demo_usage_and_session_cache()


if __name__ == "__main__":
    # Re-dispatch through the PACKAGE name on purpose. `python -m src.cli_agent_exec` loads this
    # file as "__main__", so a direct `_demo()` call would import this module a second time as a
    # non-package import. Re-dispatching through `from src.cli_agent_exec import` ensures there is
    # only one copy of this module in sys.modules, matching how production imports it (graph.py ->
    # provider tasks -> this module). This convention is unconditional across this codebase.
    from src.cli_agent_exec import _demo as _packaged_demo

    _packaged_demo()
