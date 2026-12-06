"""Provider dispatch for chat models: Claude vs Copilot, chosen by whoever calls in, not once at
process start.

Until Task 3, PROVIDER was computed ONCE from AGENT_PROVIDER at module-import time, and every name
below (get_chat_model_for_thread, close_session, ...) was bound then too, directly to whichever
provider module happened to be active at that moment. That binding is permanent for the life of
the process -- and this codebase's real processes are long-lived: sessions_api.py's uvicorn server
handles many sessions over hours/days, run_headless.py's own run can span a full pipeline. Once an
org admin uses the Settings UI (org_settings.py/Task 1) to change the active provider in the DB, an
import-time-bound name -- including every OTHER module's own `from .chat_model import
get_chat_model_for_thread`, captured at ITS OWN import time -- would keep calling the OLD provider
forever, with no way to notice the change short of restarting every worker process. get_provider()
below is the fix for THAT bug: it re-resolves the org's saved setting on a short TTL rather than
once at import time.

Ruling 4 (docs/superpowers/plans/part-4-org-settings-tasks.md), added after Task 3's first pass
got this next part wrong: the 7 functions below that actually DO the dispatching
(get_chat_model_for_thread, close_session, close_thread_session, forget_thread_sessions,
get_session_id, read_skill_invocations, secret_env_names) do NOT call get_provider() themselves.
Each takes the provider to dispatch to as a **required,
keyword-only `provider` parameter** instead, with no default. The first version of this file had
each of these 7 resolve the live setting internally on every call -- which looked like the same
"per-call, not per-process" fix as get_provider() itself, but actually defeated the entire point of
GraphState.provider (Task 4): a run pins its provider ONCE, at intake, specifically so a live
setting change never splits one run across two providers' sessions/CLIs mid-flight. If these 7
functions each independently re-read the shared 30-second-TTL cache, then any one of them, called
more than ~30 seconds after the cache was last warmed (the ordinary case for a run spanning minutes
to hours), would resolve to whatever the org setting says RIGHT NOW rather than what the run is
pinned to -- silently undoing Task 4's pinning for the very call sites it exists to protect. Worse
for the session-lifecycle functions specifically (close_session, get_session_id,
forget_thread_sessions): a wrong-provider resolution doesn't just build the wrong model, it
operates on the WRONG PROVIDER'S own session-tracking dict for a thread actually running under the
other one -- the same resource-leak/wrong-dispatch shape Part 1's Tasks 10-11 already had to hunt
down once (there, a hardcoded value; here, a live-drifting one). So: the caller resolves the
provider exactly once (a graph node reads its own pinned `state["provider"]`; genuine
provisioning-time code with no state yet calls get_provider() itself) and hands it to whichever of
these 7 it needs -- nothing in this module quietly re-derives it on their behalf.

get_provider() itself is unaffected by Ruling 4 -- it still exists, still does the live,
TTL-cached DB read, and is still exactly what intake_node (GraphState.provider, once per run) and
genuine provisioning-time code (sessions_api.py, run_headless.py's startup, the sandbox
provisioning lazy imports) call to get that one live value in the first place. It just no longer
gets called from inside the other 7 -- those are told, not asked.

forget_thread_sessions_everywhere() below is a THIRD category, discovered chasing Ruling 4's own
"never live-resolve" logic to its actual conclusion at teardown: sandbox/registry.py's pop() and
the sandbox provision() reprovision branches (local_docker.py, azure_aci.py) all evict a dying
thread's cached session ids, and the first attempt at fixing them (per the required-provider
pattern above) had each resolve `provider` live and call plain forget_thread_sessions(thread_id,
provider=provider) -- which reintroduced Ruling 4's exact bug at a new location: pin a thread to
claude, flip the org setting to copilot, tear the thread down, and the live resolution evicts
COPILOT's (empty) dict while the thread's real claude session ids survive, later becoming dead
`--resume` tokens against a freshly recreated container. The actual fix is not "resolve the RIGHT
provider" -- at teardown there is no right provider left to resolve, since the sandbox is already
gone and neither provider's cached session is resumable either way. The answer is "evict from
both"; a thread only ever has real entries under the one provider it actually ran under, so
clearing the other one is a guaranteed no-op, never a correctness risk.

sandbox/factory.py's get_sandbox_provider() looks superficially similar (env var -> module
selection) but is solving a different problem: which SandboxProvider backend to run against (local
Docker vs Azure Container Instances) is an infra choice, fixed for a deployment's whole life, so
memoizing it forever in a module-level singleton after its first call is correct there. The point
of THIS module is the opposite -- an admin must be able to change the active provider without a
redeploy -- so a permanent memoized value would just be the same bug under a different name; only a
short TTL cache (re-resolved periodically, never forever) fits that requirement.

get_runtime_auth_token() below is a related but separate fix: sessions_api.py and run_headless.py
used to read ANTHROPIC_API_KEY/GITHUB_TOKEN from the process environment directly, by hand, via
their own `chat_model.PROVIDER == "claude"` ternary -- so an admin's Settings-UI-saved credential
(secret_store.py) would never reach a real sandboxed session. Defined here because
it is new chat_model.py surface, not a call-site conversion.

ainvoke_structured (from structured_output.py) is unaffected by any of this -- it was already
provider-agnostic before this task and stays a plain re-export.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
import types
from typing import Unpack

from langchain_core.language_models.chat_models import BaseChatModel
from pydantic import BaseModel

from . import config

# Both provider modules are imported unconditionally now (previously chat_model.py imported only
# whichever one PROVIDER named, at process start). Checked before this rewrite that this is safe:
# neither claude_chat_model.py nor copilot_chat_model.py does any I/O, network call, subprocess, or
# thread spawn at module scope -- each one's top level only builds a few plain dicts/sets and
# defines its own BaseChatModel subclass (a pydantic model class, no instances constructed at
# import time) -- and both already import the exact same internal dependencies (config, telemetry,
# cli_agent_exec, sandbox) regardless of which provider was previously active, so those imports are
# already-paid costs, not new ones. The only genuinely new cost from importing "the other" module
# is that one class/function-definition pass, the same cost any ordinary Python import pays.
from . import claude_chat_model, copilot_chat_model, org_settings, secret_store
from .cli_agent_exec import SessionCache
from .cli_chat_common import ChatModelOptions
from .sandbox import SandboxProvider
from .session_roles import lap_role, lap_role_keys, role_matches
from .structured_output import ainvoke_structured

# config.PROVIDER_CACHE_TTL_SECONDS, default 30 seconds. Every real caller below sits inside (or
# just before) a sandboxed CLI-exec turn that itself routinely takes many seconds to minutes
# (config.CLI_AGENT_TURN_TIMEOUT_SECONDS and this pipeline's other multi-second-to-minute stage
# timeouts) -- a 30s cache window is imperceptible against that latency, so it costs nothing in
# practice while still bounding org_settings.get_org_settings() to at most one DB round trip per
# cache-window wall-clock seconds no matter how many dispatch calls happen inside that window. It
# also satisfies the other half of the fallback-default requirement from the caller's side: an org
# admin who flips the Settings UI sees the whole fleet converge on the new provider within about
# that window -- "soon, not instantly" (this task's own brief), not "next deploy."

# (resolved provider value, time.monotonic() at fetch) -- a plain module-level tuple, not a
# decorator/cache library this codebase doesn't already depend on. None until the first resolution.
_provider_cache: tuple[str, float] | None = None

logger = logging.getLogger(__name__)


def _provider_module(provider: str) -> types.ModuleType:
    """The module implementing `provider`'s dispatch surface.

    The one validation choke-point every dispatching function below routes through, so an
    unrecognized value (a typo'd AGENT_PROVIDER, a corrupt org_settings row) fails loud here --
    the same fail-fast contract the old import-time if/elif/else enforced, just deferred from
    "at process start" to "at first actual dispatch."
    """
    if provider == "claude":
        return claude_chat_model
    if provider == "copilot":
        return copilot_chat_model
    raise ValueError(f"Unknown provider {provider!r}, expected 'copilot' or 'claude'")


def _sessions_for(provider: str) -> SessionCache:
    """`provider`'s own session-id + resume-state cache (each provider module keeps its own instance:
    evicting one provider's sessions must never touch the other's). The session-lifecycle functions
    below read and evict through it directly -- a pure dict operation, no I/O, either provider."""
    cache: SessionCache = _provider_module(provider)._session_cache
    return cache


def _cached_provider_if_fresh() -> str | None:
    """Sync, non-blocking read of the shared TTL cache -- None on a cold or expired cache.

    Split out of get_provider() (its only caller) so the cache-hit check itself stays trivially
    testable/readable on its own.
    """
    if _provider_cache is None:
        return None
    value, fetched_at = _provider_cache
    if time.monotonic() - fetched_at >= config.PROVIDER_CACHE_TTL_SECONDS:
        return None
    return value


def env_fallback_provider() -> str:
    """The env-var fallback provider ("claude" unless AGENT_PROVIDER overrides it) -- the single
    definition behind get_provider()'s DB-failure/no-row branches AND sessions_api's org-settings
    response, so the Settings page's "active provider" can never disagree with what a real session
    would actually run under. Default "claude", not "copilot": user decision 2026-08-24 -- Claude's
    skill gate is the live one (Copilot's headless CLI has no known invocation log, so its gate
    fail-opens permanently; Phase E audit M-3), making Claude the safer default posture.
    """
    return os.environ.get("AGENT_PROVIDER", "claude")


async def get_provider() -> str:
    """The org's active provider ("claude" or "copilot"), resolved fresh at most once per
    config.PROVIDER_CACHE_TTL_SECONDS.

    Reads org_settings.get_org_settings() on a cold/expired cache; falls back to
    os.environ.get("AGENT_PROVIDER", "claude") when that returns None (a fresh deployment whose
    admin hasn't visited the Settings UI yet -- org_settings.get_org_settings's own docstring notes
    this is exactly where that fallback belongs). This is the ONLY place in this module that ever
    hits the DB. Per Ruling 4, the 7 dispatch functions below no longer call this themselves --
    only intake_node (to populate GraphState.provider once per run) and genuine provisioning-time
    code with no state yet (sessions_api.py, run_headless.py's startup, sandbox provisioning) call
    this directly; everything else is handed the resolved value as an explicit `provider` argument.

    A DB read failure here (e.g. migration 0003 has not been applied on this deployment yet, or a
    transient outage) must NOT propagate -- found by the Part 4 whole-branch review: an uncaught
    exception here would silently convert what used to be an infallible os.environ read into a
    hard SQL dependency on the critical path of every session provision and every run's intake,
    directly contradicting this plan's own Global Constraint that AGENT_PROVIDER keeps working as
    the fallback. On failure: serve the existing cache even if its TTL just expired (better than
    nothing -- reflects the last known-good value), or fall back to the AGENT_PROVIDER env var if
    the cache has never been populated at all (e.g. this is the very first call since process
    start, before migration 0003 has run).
    """
    global _provider_cache
    cached = _cached_provider_if_fresh()
    if cached is not None:
        return cached

    try:
        settings = await org_settings.get_org_settings()
    except Exception:
        if _provider_cache is not None:
            logger.warning(
                "org_settings.get_org_settings() failed; serving the last-resolved provider %r "
                "past its TTL rather than failing the caller",
                _provider_cache[0],
                exc_info=True,
            )
            return _provider_cache[0]
        fallback = env_fallback_provider()
        logger.warning(
            "org_settings.get_org_settings() failed with no prior cached value; falling back to "
            "AGENT_PROVIDER=%r",
            fallback,
            exc_info=True,
        )
        _provider_module(fallback)  # same fail-fast validation the normal path already applies
        # just below -- a DB outage must not ALSO hide a genuinely misconfigured AGENT_PROVIDER;
        # that should still raise loudly here, not defer a confusing failure to wherever this
        # value is first dispatched. Warning logged first so there's a breadcrumb either way.
        return fallback

    value = settings.provider if settings is not None else env_fallback_provider()
    _provider_module(value)  # fail fast on an unrecognized value, before caching it
    _provider_cache = (value, time.monotonic())
    return value


async def get_runtime_auth_token(provider: str | None = None, *, github_id: str | None = None) -> str:
    """The credential a sandboxed turn needs to authenticate as the given provider's CLI (or, if
    `provider` is omitted, the CURRENTLY active one): for Claude, the Claude subscription token the
    person `github_id` saved on My settings, when there is one; else the org's saved
    credential if an admin has configured one, else the same provider-keyed env var get_provider()'s
    own fallback already implies (ANTHROPIC_API_KEY for claude, GITHUB_TOKEN for copilot).
    sandbox.provider.runtime_auth_env tells the two Claude shapes apart by prefix.

    `github_id`: the GitHub user id of the person who STARTED the session (dbo.sessions.github_id),
    never whoever happens to provision it now -- a session runs on its starter's plan throughout. A
    subscription token is never shared: it is used only for sessions its owner started.

    `provider` (Phase E audit I-3): optional override so a caller that already knows which
    provider it must fetch a credential FOR -- sessions_api.provision_session, reprovisioning a
    session already pinned to a stored provider -- can ask for that one explicitly instead of this
    function silently re-resolving the live org setting and fetching the wrong provider's
    credential. None (every call site before this fix, unchanged) keeps resolving live via
    get_provider(), same as always.

    Fixes a real gap: sessions_api.py and run_headless.py each hand-roll this exact
    `"claude" -> ANTHROPIC_API_KEY else GITHUB_TOKEN` choice today by reading chat_model.PROVIDER
    and the env directly, so an admin's UI-saved credential (secret_store.py) would
    never reach a real session even once those call sites stop reading the now-removed PROVIDER
    constant -- Task 5's job is to point them at this function instead of their own copy of the
    logic.


    Same DB-failure fallback as get_provider() (whole-branch review Critical finding): this
    function calls org_settings.get_org_settings() a SECOND time on its own (get_provider() above
    caches; this always reads fresh, deliberately -- see the module docstring's Important #2 note
    on why that asymmetry exists and is fixed at the cache-invalidation layer, not by caching this
    call too). A failure here falls through to the same env-var branch already used for "no row
    saved yet" -- there is no vault credential to fetch if the row can't even be read, so the
    env-var fallback is the correct (not merely convenient) answer, not a degraded one.
    """
    provider = provider or await get_provider()
    if provider == "claude" and github_id:
        personal = await secret_store.get(secret_store.CLAUDE_USER_SCOPE, github_id)
        if personal:
            return personal
    try:
        settings = await org_settings.get_org_settings()
    except Exception:
        logger.warning(
            "org_settings.get_org_settings() failed while resolving the runtime auth token; "
            "falling back to the %s env var",
            "ANTHROPIC_API_KEY" if provider == "claude" else "GITHUB_TOKEN",
            exc_info=True,
        )
        settings = None

    if settings is not None and settings.credential_secret_name is not None:
        return await secret_store.get_org_credential(settings.credential_secret_name)

    return os.environ.get("ANTHROPIC_API_KEY" if provider == "claude" else "GITHUB_TOKEN", "")


def get_chat_model_for_thread(
    thread_id: str,
    stage: str,
    role: str,
    *,
    provider: str,
    response_schema: type[BaseModel] | None = None,
    **options: Unpack[ChatModelOptions],
) -> BaseChatModel:
    """Build the chat model for one LangGraph thread's (stage, role) session, dispatching to
    whichever provider the caller says (module docstring, Ruling 4) rather than a name bound at
    import time OR resolved fresh in here.

    `provider` is required, keyword-only, no default (Ruling 4): a graph node passes its own
    pinned `state["provider"]`; nothing else legitimately calls this. This function used to resolve
    it itself internally -- removed, since a call late in a long-running graph run could then
    silently pick up a live setting change instead of the run's own pinned value, defeating
    GraphState.provider's whole purpose.

    response_schema is accepted by only ONE provider's real function (claude_chat_model -- see
    that module's own get_chat_model_for_thread docstring for why); it is simply not forwarded on
    the copilot branch. (The old SDK era's github_token kwarg is gone from this whole chain:
    nothing read it since the CLI-exec rewrite -- the sandbox's own COPILOT_GITHUB_TOKEN env var
    is what the copilot CLI actually authenticates from.)

    run_id (Task 3b, Part 2 Ruling 10): the graph's real per-run id, forwarded unchanged to both
    provider modules so their chat-model instances can carry a genuine `self.run_id` instead of
    Copilot's previous hardcoded "unknown" placeholder in its own RunEvent-building call site
    (copilot_chat_model.py's _agenerate_inner). Optional, defaulting to None -- graph.py's
    draft/audit/fix call sites (the ones with a real `state["run_id"]` on hand) pass it; older call
    sites elsewhere (e2e_nodes.py, metrics_nodes.py, preflight_nodes.py, rebuild.py,
    test_hardening_nodes.py) are unchanged by this task and simply keep not passing it, same as
    before -- a caller that omits it is not a regression, just not yet wired up.

    baseline_commit (Task 5, Part 4l): same shape/rationale as run_id above, forwarded unchanged to
    both provider modules so they can expose it to the sandboxed turn as AIDW_BASELINE_COMMIT.
    Optional, defaulting to None -- graph.py's draft/audit/fix call sites that already have a real
    `state["stages"][stage]["baseline_commit"]` on hand pass it; a caller with no such stage entry
    (e.g. the synthetic "targeted-fix" role) simply doesn't, same "not yet wired up, not a
    regression" convention as run_id.

    Every other option (cli_chat_common.ChatModelOptions) is forwarded unchanged to both providers.
    """
    if provider == "claude":
        return claude_chat_model.get_chat_model_for_thread(
            thread_id, stage, role, response_schema=response_schema, **options
        )
    if provider == "copilot":
        return copilot_chat_model.get_chat_model_for_thread(thread_id, stage, role, **options)
    raise ValueError(f"Unknown provider {provider!r}, expected 'copilot' or 'claude'")


async def close_thread_session(thread_id: str, *, provider: str) -> None:
    """Evict every cached session for a thread (call on graph run completion/error).

    `provider` is required, keyword-only, no default (Ruling 4) -- the caller's own pinned
    `state["provider"]`, not resolved in here; see chat_model.py's module docstring for why an
    internal live re-resolution would silently defeat GraphState.provider's per-run pinning.

    Async only for call-site parity with every caller here (run_headless.py, exit_nodes.py,
    graph.py) that already awaits it -- nothing is awaited: eviction is a pure dict pop
    (cli_agent_exec.SessionCache), not a network call that can fail or hang against an
    already-dead sandbox.
    """
    _sessions_for(provider).forget_thread_sessions(thread_id)


def forget_thread_sessions(thread_id: str, *, provider: str) -> None:
    """Drop cached session ids for a thread whose sandbox is already gone, for the ONE provider
    the caller names.

    `provider` is required, keyword-only, no default (Ruling 4) -- the caller's own pinned
    `state["provider"]`, not resolved in here. Sync in both providers (a pure dict-key-prefix pop,
    no I/O). NOT what teardown code should call -- see forget_thread_sessions_everywhere() just
    below for why a single dying-sandbox eviction has no correct single `provider` to resolve at
    all, live or otherwise.
    """
    _sessions_for(provider).forget_thread_sessions(thread_id)


def forget_thread_sessions_everywhere(thread_id: str) -> None:
    """Teardown eviction: drop this thread's cached session ids under BOTH providers.

    The only real callers are sandbox/registry.py's pop() and the sandbox provision() reprovision
    branches (local_docker.py, azure_aci.py) -- all three destroy the sandbox a cached session id
    would have pointed into, so nothing under EITHER provider is resumable afterward regardless of
    which one this thread actually ran under. There is no live setting to resolve here, unlike
    every other function in this module: `provider` (this module's usual required argument) names
    which provider a session should be built for or looked up under going forward, a question that
    only makes sense while the sandbox it would run in still exists. A first attempt at this
    function tried to resolve `provider` anyway (live, via get_provider(), following the same
    pattern as forget_thread_sessions above) -- reproduced empirically as a real bug: pin a thread
    to claude, flip the org setting to copilot, tear the thread down, and the live resolution
    evicts copilot's (empty) dict while the thread's real claude session ids survive, later
    becoming dead `--resume` tokens the moment the container is recreated with a fresh $HOME. That
    is Ruling 4's exact failure shape relocated to teardown, not a different bug -- the fix is not
    "resolve the right provider," it is recognizing there IS no single right provider to resolve at
    a moment when neither one's cached session is usable anyway. Evicting both is provably safe: a
    given thread can only ever have real entries in ONE provider's `_session_ids` dict within a
    single process (whichever one it actually dispatched to), so the other provider's call here is
    always a no-op pop-of-nothing.
    """
    for provider in ("claude", "copilot"):
        _sessions_for(provider).forget_thread_sessions(thread_id)


def invalidate_provider_cache() -> None:
    """Force the next get_provider() call to re-read org_settings rather than serve a cached
    value. Call this once, immediately after a successful org-settings save
    (sessions_api.py's put_org_settings_endpoint) -- it closes the window the whole-branch review
    found empirically: get_provider() is TTL-cached but get_runtime_auth_token() always reads
    settings fresh, so between a save and the cache's natural expiry, the OLD (cached) provider
    could get paired with the NEW credential value (e.g. a freshly-saved Anthropic key ending up
    read alongside a still-cached provider="copilot", meaning the next provision would write it
    into COPILOT_GITHUB_TOKEN instead of ANTHROPIC_API_KEY). This codebase runs the agent as a
    single process/replica, so clearing this process's own module-level cache closes the window
    completely -- a multi-replica deployment would need a shared invalidation signal instead, which
    does not exist here and is out of scope (no such deployment exists).
    """
    global _provider_cache
    _provider_cache = None


async def close_session(thread_id: str, stage: str, role: str, *, provider: str) -> None:
    """Drop one (thread, stage, role) session id so the next call starts fresh (omits --resume /
    --session-id) -- a fresh session, not a retry in the same one, is what actually recovers from a
    stage whose session history contains a fabricated claim. Also drops any cached
    resume-continuity classification for the same key (SessionCache.close_session's docstring
    covers why). Async only for close_thread_session's call-site-parity reason; nothing is awaited.

    `provider` is required, keyword-only, no default (Ruling 4) -- the caller's own pinned
    `state["provider"]`, not resolved in here. Dispatches to whichever provider the caller says --
    the actual fix for a caller that imported this name once, at process start (module docstring);
    resolving the provider inside this function instead of accepting it would have reintroduced a
    different staleness bug (Ruling 4), not fixed the original one.
    """
    _sessions_for(provider).close_session(thread_id, stage, role)


# Providers whose sessions leave a transcript read_skill_invocations/read_full_file_reads can
# actually read. Claude writes one per session; Copilot's counterparts are documented as
# "currently always None" -- a standing capability gap, not a per-run hiccup. Shared here (not
# duplicated per gate) so every transcript-verified check agrees on which providers can prove
# anything at all -- gates/skill_gate.py's own _provider_can_verify_transcripts now delegates to
# this rather than keeping an independent copy that could silently drift from it.
_TRANSCRIPT_VERIFIABLE_PROVIDERS = frozenset({"claude"})


def provider_can_verify_transcripts(chat_provider: str) -> bool:
    """Whether this provider's sessions leave a transcript the skill and full-read checks can read (only claude
    today)."""
    return (chat_provider or "").strip().lower() in _TRANSCRIPT_VERIFIABLE_PROVIDERS


def get_session_id(thread_id: str, stage: str, role: str, *, provider: str) -> str | None:
    """The session id backing one (thread, stage, role), or None if none was created yet -- lets a
    gate (gates/skill_gate.py) verify what a stage's session actually did, rather than trusting the
    model's self-report.

    `provider` is required, keyword-only, no default (Ruling 4) -- the specific thread's own pinned
    provider, threaded in from its caller. Sync in both providers (a dict lookup).
    """
    return _sessions_for(provider).get_session_id(thread_id, stage, role)


# lap_role/lap_role_keys/role_matches: imported (not defined) here, from session_roles.py -- a
# leaf module (stdlib only) specifically so claude_chat_model.py/copilot_chat_model.py can import
# `role_matches` directly, without the circular import that used to force `_required_skills_env_
# prefix` (and, historically, `_map_tool_names`) into two hand-duplicated copies. Every existing
# `chat_model.lap_role(...)`/`chat_model.lap_role_keys(...)` caller (graph.py, gates/skill_gate.py,
# gates/diagram_gate.py) is unaffected -- only where the implementation lives has moved. See
# session_roles.py's own module docstring for the three root-caused incidents this closes.


def get_lap_session_id(
    thread_id: str, stage: str, role: str, run_id: str, cycle: int, *, provider: str
) -> str | None:
    """`get_session_id` for a lap-keyed session -- the lookup counterpart of `lap_role`, so a
    caller that wants "this lap's audit session" never types the key shape itself. Same
    required-keyword `provider` contract as get_session_id (Ruling 4)."""
    return get_session_id(thread_id, stage, lap_role(role, run_id, cycle), provider=provider)


def transcript_unreadable_feedback(stage_key: str, role: str, session_id: str | None) -> str:
    """Feedback text for a deterministic_verify that needed a session's transcript to prove a
    full-file read but could not obtain one (no cached session id for `role`, or the transcript
    file itself was missing/unreadable) under a provider that CAN normally prove it. Shared by
    graph.py's specification verify and diagram_gate.py's plan verify so both report the same
    thing. Paired with report["infra_error"] at both call sites: this is a platform fault (spend
    config.VERIFY_INFRA_RETRY_CAP, log INFRA RETRY), never a content failure that should cost the
    stage its own verify laps or send the draft chasing a problem it cannot fix."""
    what = "no cached session id" if session_id is None else f"transcript for session {session_id!r} unreadable"
    return (
        f"Platform check could not run for stage {stage_key!r}: {what} for role {role!r}, so the "
        "full-file-read proof for the audit pass could not be evaluated. No change to the draft's "
        "content is implied by this message."
    )


def get_resume_state(thread_id: str, stage: str, role: str, *, provider: str) -> str | None:
    """The last-observed resume-continuity classification ("resumed"/"rejected"/"unknown") for one
    (thread, stage, role), or None if no --resume/--session-id has ever been attempted for this
    key yet (a fresh key, or one just cleared by close_session/forget_thread_sessions) -- see
    cli_agent_exec.classify_resume (Phase E audit C-2) for the tri-state rule and the real
    killed-turn experiment it is built from.

    An 8th function alongside the 7 Ruling-4 dispatchers above, same contract: `provider` is
    required, keyword-only, no default -- the caller's own pinned `state["provider"]`, not
    resolved in here, for the identical staleness reason the module docstring gives for the other
    7. graph.py's make_verify_node reads this right where it already resets a stalled/fabricating
    draft session, so a human/log reading that reset can see whether this session's continuity was
    already suspect before the reset happened.
    """
    return _sessions_for(provider).get_resume_state(thread_id, stage, role)


async def read_skill_invocations(
    provider: SandboxProvider, thread_id: str, session_id: str, *, active_provider: str
) -> list[str] | None:
    """Skill names a session actually invoked, read from its own transcript, or None if
    unverifiable -- see each provider module's own docstring for its fail-open contract (an
    infrastructure gap must never masquerade as "no skills were invoked").

    `provider` here is the pre-existing SandboxProvider connection-object parameter (the
    exec_in_sandbox target) -- kept under its original name so a keyword-calling caller
    (`read_skill_invocations(provider=...)`) is unaffected by this rewrite. It is unrelated to this
    module's own "claude"/"copilot" provider string, which is why THAT one is named
    `active_provider` here rather than colliding with the existing `provider` parameter -- required,
    keyword-only, no default (Ruling 4): the specific thread's own pinned provider, threaded in from
    its caller, not resolved in here.
    """
    return await _provider_module(active_provider).read_skill_invocations(provider, thread_id, session_id)


async def read_full_file_reads(
    provider: SandboxProvider,
    thread_id: str,
    session_id: str,
    file_path: str,
    total_lines: int,
    *,
    active_provider: str,
) -> bool | None:
    """Whether a session's own transcript proves it read `file_path` in full, or None if
    unverifiable -- see each provider module's own docstring for its fail-open contract, same
    dispatch shape as read_skill_invocations above (`provider` is the pre-existing SandboxProvider
    connection object; `active_provider` is this module's own "claude"/"copilot" string, required,
    keyword-only, no default -- Ruling 4).
    """
    return await _provider_module(active_provider).read_full_file_reads(
        provider, thread_id, session_id, file_path, total_lines
    )


def secret_env_names(*, provider: str) -> set[str]:
    """Provider-specific env var names -- see each provider module's own docstring, since despite
    the shared name this means two DIFFERENT things per provider (Claude: what the sandbox must
    already have set for the CLI to authenticate; Copilot: what to redact from a turn's own shell
    output). A reader who only ever looks at one provider's version should not assume the other
    works the same way; this dispatcher does not paper over that, it just forwards to whichever
    provider the caller says.

    `provider` is required, keyword-only, no default (Ruling 4) -- not resolved in here.
    """
    return _provider_module(provider).secret_env_names()


__all__ = [
    "env_fallback_provider",
    "get_provider",
    "get_runtime_auth_token",
    "invalidate_provider_cache",
    "get_chat_model_for_thread",
    "close_thread_session",
    "forget_thread_sessions",
    "forget_thread_sessions_everywhere",
    "close_session",
    "get_session_id",
    "get_resume_state",
    "read_skill_invocations",
    "read_full_file_reads",
    "provider_can_verify_transcripts",
    "secret_env_names",
    "ainvoke_structured",
]


def _demo() -> None:
    """Self-check: proves get_provider()'s TTL cache + env-var fallback (still forced/flipped via
    _force_provider() below, since those two are the only remaining live-resolution surface in
    this module), and proves each of the 7 Ruling-4 dispatch functions PLUS get_resume_state
    (Phase E audit C-2's own 8th, added later in the same required-provider shape) sends its call
    to the module its caller's explicit `provider` argument names -- passed directly per call now,
    not forced through the env var/cache the way it was pre-Ruling-4, since none of these reads
    that cache anymore. Section 2 got SIMPLER for exactly that reason: no _force_provider() dance,
    just two calls with two different literal `provider=` values and a check each landed on the right
    module. Section 2 also proves forget_thread_sessions_everywhere() clears both providers with
    no `provider` argument at all, and that the 7 functions' "required, no default" contract itself
    actually holds (a `TypeError` on the missing-argument call, not a silent fallback).

    Offline only, matching org_settings.py's and secret_store.py's own self-check
    limitation on this branch: org_settings.get_org_settings and
    secret_store.get_org_credential are monkeypatched throughout (no live DB/vault in this
    environment); _provider_cache is force-cleared between get_provider()/get_runtime_auth_token()
    flips as a stand-in for real TTL expiry, which is time-based and would otherwise make a
    same-process demo wait out the full 30 seconds between every assertion.
    """
    from datetime import datetime
    from unittest.mock import patch

    global _provider_cache

    def _force_provider(name: str) -> None:
        """Pin AGENT_PROVIDER and invalidate the shared cache -- stands in for TTL expiry so this
        demo can flip the active provider between calls without a real 30-second wait."""
        global _provider_cache
        os.environ["AGENT_PROVIDER"] = name
        _provider_cache = None

    thread_id, stage, role = "demo-thread", "demo-stage", "demo-role"
    key = f"{thread_id}:{stage}:{role}"

    # Save every piece of process-global state this self-check temporarily overrides.
    original_get_org_settings = org_settings.get_org_settings
    original_get_org_credential = secret_store.get_org_credential
    original_agent_provider_env = os.environ.get("AGENT_PROVIDER")
    original_anthropic_env = os.environ.get("ANTHROPIC_API_KEY")
    original_github_env = os.environ.get("GITHUB_TOKEN")

    try:
        # === 1. get_provider(): env-var fallback when org_settings has no row (fresh deployment),
        # and proof the TTL cache actually caches (does not re-fetch inside its own window). ===
        stub_calls = {"n": 0}

        async def _stub_no_settings():
            """Stand-in for get_org_settings with no org row; counts its calls to prove the cache holds."""
            stub_calls["n"] += 1
            return None

        org_settings.get_org_settings = _stub_no_settings
        _force_provider("claude")
        resolved = asyncio.run(get_provider())
        assert resolved == "claude", f"expected env-var fallback 'claude', got {resolved!r}"
        assert stub_calls["n"] == 1, "get_provider() should have consulted org_settings on a cold cache"

        resolved_again = asyncio.run(get_provider())
        assert resolved_again == "claude", f"cached call changed the resolved value: {resolved_again!r}"
        assert stub_calls["n"] == 1, "get_provider() re-fetched instead of serving the TTL cache"

        # === 2. Per-call dispatch proof for every one of the 7 functions that now take a
        # required, keyword-only `provider` argument (Ruling 4) -- passed directly below, no
        # _force_provider()/cache interaction, since none of these 7 reads the shared cache
        # anymore (that is precisely the point of Ruling 4's correction). ===

        # get_chat_model_for_thread (sync): each provider's model class reports a distinct
        # _llm_type ("claude-code" vs "github-copilot") -- a real signal already on the class, no
        # seeding required. Called with both literal values, then "claude" again, to rule out a
        # one-way fluke (e.g. a stale default only visible on the second call).
        assert get_chat_model_for_thread(thread_id, stage, role, provider="claude")._llm_type == "claude-code"
        assert get_chat_model_for_thread(thread_id, stage, role, provider="copilot")._llm_type == "github-copilot"
        assert get_chat_model_for_thread(thread_id, stage, role, provider="claude")._llm_type == "claude-code", "flip back to claude failed"

        # run_id (Task 3b, Part 2 Ruling 10): the dispatcher must thread a real run_id through to
        # the constructed instance for BOTH providers, not just build one that silently drops it --
        # the exact gap that left copilot_chat_model.py's RunEvents stuck on a hardcoded "unknown".
        # A caller that omits it (every call site this task doesn't touch) must still get None, not
        # a surprise default injected here that would mask a caller's own missing value.
        claude_model = get_chat_model_for_thread(thread_id, stage, role, provider="claude", run_id="run-real-456")
        assert claude_model.run_id == "run-real-456", f"claude instance did not carry the real run_id, got {claude_model.run_id!r}"
        copilot_model = get_chat_model_for_thread(thread_id, stage, role, provider="copilot", run_id="run-real-456")
        assert copilot_model.run_id == "run-real-456", f"copilot instance did not carry the real run_id, got {copilot_model.run_id!r}"
        assert get_chat_model_for_thread(thread_id, stage, role, provider="copilot").run_id is None, (
            "omitting run_id must leave the instance's run_id as None, not a silently-injected placeholder"
        )

        # baseline_commit (Task 5, Part 4l): same dispatcher-threading proof as run_id just above --
        # both providers must carry a real value through to the constructed instance, and omitting
        # it must leave None, not a silently-injected placeholder.
        claude_bc_model = get_chat_model_for_thread(
            thread_id, stage, role, provider="claude", baseline_commit="abc123def"
        )
        assert claude_bc_model.baseline_commit == "abc123def", (
            f"claude instance did not carry the real baseline_commit, got {claude_bc_model.baseline_commit!r}"
        )
        copilot_bc_model = get_chat_model_for_thread(
            thread_id, stage, role, provider="copilot", baseline_commit="abc123def"
        )
        assert copilot_bc_model.baseline_commit == "abc123def", (
            f"copilot instance did not carry the real baseline_commit, got {copilot_bc_model.baseline_commit!r}"
        )
        assert get_chat_model_for_thread(thread_id, stage, role, provider="copilot").baseline_commit is None, (
            "omitting baseline_commit must leave the instance's baseline_commit as None"
        )

        # get_session_id / forget_thread_sessions (sync): seed each provider's OWN _session_ids
        # dict with a distinguishing marker under the same key; confirm the right one comes back.
        claude_chat_model._session_ids[key] = "claude-marker"
        copilot_chat_model._session_ids[key] = "copilot-marker"
        assert get_session_id(thread_id, stage, role, provider="claude") == "claude-marker"
        assert get_session_id(thread_id, stage, role, provider="copilot") == "copilot-marker"

        # get_resume_state (Phase E audit C-2): the 8th dispatch function, same per-provider-dict
        # dispatch proof as get_session_id just above.
        claude_chat_model._resume_states[key] = "resumed"
        copilot_chat_model._resume_states[key] = "unknown"
        assert get_resume_state(thread_id, stage, role, provider="claude") == "resumed"
        assert get_resume_state(thread_id, stage, role, provider="copilot") == "unknown"
        assert get_resume_state(thread_id, stage, role, provider="claude") is not None
        claude_chat_model._resume_states.pop(key, None)
        copilot_chat_model._resume_states.pop(key, None)
        assert get_resume_state(thread_id, stage, role, provider="claude") is None, (
            "an unseen key must report None, not raise or invent a default"
        )

        forget_thread_sessions(thread_id, provider="claude")
        assert key not in claude_chat_model._session_ids, "forget_thread_sessions did not reach claude_chat_model"
        assert copilot_chat_model._session_ids.get(key) == "copilot-marker", "forget_thread_sessions touched the wrong provider"
        copilot_chat_model._session_ids.pop(key, None)

        # close_session / close_thread_session (async): same idea, dispatched through asyncio.run.
        claude_chat_model._session_ids[key] = "claude-marker"
        copilot_chat_model._session_ids[key] = "copilot-marker"
        asyncio.run(close_session(thread_id, stage, role, provider="claude"))
        assert key not in claude_chat_model._session_ids, "close_session did not reach claude_chat_model"
        assert copilot_chat_model._session_ids.get(key) == "copilot-marker", "close_session touched the wrong provider"
        asyncio.run(close_thread_session(thread_id, provider="copilot"))
        assert key not in copilot_chat_model._session_ids, "close_thread_session did not reach copilot_chat_model"

        # secret_env_names (sync): each provider returns a different literal set (see each
        # module's own docstring for why the shared name means two different things per provider).
        assert secret_env_names(provider="claude") == {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"}
        assert secret_env_names(provider="copilot") == {
            "COPILOT_SDK_AUTH_TOKEN",
            "COPILOT_CONNECTION_TOKEN",
            "COPILOT_GITHUB_TOKEN",
            "GITHUB_TOKEN",
        }

        # read_skill_invocations (async): Copilot's real implementation always returns None
        # unconditionally (per its own docstring); Claude's real implementation parses a fake
        # sandbox's transcript output and returns a real list. A minimal duck-typed fake stands in
        # for SandboxProvider -- read_skill_invocations only ever calls .exec_in_sandbox on it, so
        # nothing else needs implementing. `active_provider=` here is this module's own
        # "claude"/"copilot" dispatch argument -- not to be confused with the positional
        # `fake_provider` (the SandboxProvider connection-object stand-in), the exact collision
        # this function's own docstring explains it avoids by using two different names.
        class _FakeSandboxResult:
            """Fake exec result whose stdout is a Claude transcript with a bare Skill, a plugin-qualified Skill,
            a Task subagent and two plugin hook contexts."""
            ok = True
            # One line per detection branch: a bare Skill, a plugin-qualified Skill (command
            # unified into the Skill tool), and a Task subagent launch -- the three transcript
            # shapes claude_chat_model.read_skill_invocations now parses.
            stdout = (
                '{"type": "assistant", "message": {"content": ['
                '{"type": "tool_use", "name": "Skill", "input": {"skill": "ponytail"}}, '
                '{"type": "tool_use", "name": "Skill", "input": {"skill": "code-review:code-review"}}, '
                '{"type": "tool_use", "name": "Task", "input": {"subagent_type": "code-simplifier"}}'
                "]}}\n"
                # A vendored plugin hook's injected context (real transcript shape) -> "hook:<plugin>".
                '{"type": "attachment", "attachment": {"type": "hook_success", "hookEvent": "SessionStart", '
                '"content": "CAVEMAN MODE ACTIVE -- mode: caveman"}}\n'
                '{"type": "attachment", "attachment": {"type": "hook_additional_context", '
                '"content": ["PONYTAIL MODE ACTIVE -- level: ultra"]}}\n'
            )
            stderr = ""

        class _FakeSandboxProvider:
            """Stand-in for SandboxProvider that answers every exec with the skill transcript."""
            async def exec_in_sandbox(self, thread_id: str, command: str, **_kw: object):
                """Returns the skill transcript result for any command."""
                return _FakeSandboxResult()

        fake_provider = _FakeSandboxProvider()
        assert asyncio.run(read_skill_invocations(fake_provider, thread_id, "sess-1", active_provider="copilot")) is None
        assert asyncio.run(read_skill_invocations(fake_provider, thread_id, "sess-1", active_provider="claude")) == [
            "ponytail",
            "code-review",
            "agent:code-simplifier",
            "hook:caveman",
            "hook:ponytail",
        ], "claude_chat_model.read_skill_invocations should have parsed every invocation shape"

        # read_full_file_reads (async): same dispatch shape -- Copilot always None, Claude parses a
        # fake sandbox's transcript for real Read tool_use calls against the target file.
        class _FakeReadResult:
            """Fake exec result whose stdout is a Claude transcript with one whole-file Read of the draft
            specification."""
            ok = True
            stdout = (
                '{"type": "assistant", "message": {"content": ['
                '{"type": "tool_use", "name": "Read", '
                '"input": {"file_path": "/workspace/repo/.ai-dev-workflow/spec/draft-specification.json"}}'
                "]}}\n"
            )
            stderr = ""

        class _FakeReadProvider:
            """Stand-in for SandboxProvider that answers every exec with the Read transcript."""
            async def exec_in_sandbox(self, thread_id: str, command: str, **_kw: object):
                """Returns the Read transcript result for any command."""
                return _FakeReadResult()

        fake_read_provider = _FakeReadProvider()
        assert asyncio.run(
            read_full_file_reads(
                fake_read_provider, thread_id, "sess-1",
                ".ai-dev-workflow/spec/draft-specification.json", 500,
                active_provider="copilot",
            )
        ) is None
        assert asyncio.run(
            read_full_file_reads(
                fake_read_provider, thread_id, "sess-1",
                ".ai-dev-workflow/spec/draft-specification.json", 500,
                active_provider="claude",
            )
        ) is True, "a single unparameterized Read covering a 500-line file should register as fully read"

        # provider_can_verify_transcripts: the shared predicate gates/skill_gate.py's own
        # (formerly gate-local, now-delegating) copy and gates/diagram_gate.py both rely on.
        assert provider_can_verify_transcripts("claude") is True
        assert provider_can_verify_transcripts("copilot") is False
        assert provider_can_verify_transcripts("") is False

        # forget_thread_sessions_everywhere (sync): the teardown-only eighth function, deliberately
        # NOT one of the 7 that take a `provider` argument -- it has none, by design (module
        # docstring: there is no single right provider to resolve at teardown, so it evicts both).
        # Seeds both providers' _session_ids under the same key and confirms one call clears both.
        claude_chat_model._session_ids[key] = "claude-marker"
        copilot_chat_model._session_ids[key] = "copilot-marker"
        forget_thread_sessions_everywhere(thread_id)
        assert key not in claude_chat_model._session_ids, "forget_thread_sessions_everywhere missed claude_chat_model"
        assert key not in copilot_chat_model._session_ids, "forget_thread_sessions_everywhere missed copilot_chat_model"

        # Ruling 4's "required, no default" contract itself -- not just that the required-provider
        # dispatch functions perform correctly when given a provider, but that omitting it fails
        # loudly rather than silently. Locks this in against a later "just add provider=None for
        # convenience" edit quietly reopening the exact mid-run staleness bug Ruling 4 exists to
        # close. get_session_id stands in for all 8 (the 7 Ruling 4 named plus get_resume_state --
        # the contract, keyword-only no default, is identical across them; this is not testing
        # get_session_id's own logic again).
        try:
            get_session_id(thread_id, stage, role)  # type: ignore[call-arg]
        except TypeError:
            pass
        else:
            raise AssertionError(
                "get_session_id must require `provider` with no default -- a default would let a "
                "forgetful caller silently fall back to a live-resolved value, reopening Ruling 4's "
                "mid-run staleness bug"
            )

        # === 3. get_runtime_auth_token(): vault path + both env-var fallbacks. ===
        async def _stub_settings_with_secret():
            """Stand-in for get_org_settings: claude, with a vault credential name configured."""
            return org_settings.OrgSettings(
                provider="claude",
                credential_secret_name="org-provider-credential",
                updated_at=datetime(2026, 8, 21, 12, 0, 0),
                updated_by="admin",
            )

        async def _stub_get_org_credential(name: str) -> str:
            """Stand-in for secret_store.get_org_credential that returns a fixed credential for the expected
            name."""
            assert name == "org-provider-credential", name
            return "vault-secret-value"

        org_settings.get_org_settings = _stub_settings_with_secret
        secret_store.get_org_credential = _stub_get_org_credential
        _force_provider("claude")
        assert asyncio.run(get_provider()) == "claude"
        value = asyncio.run(get_runtime_auth_token())
        assert value == "vault-secret-value", f"expected the vault-fetched credential, got {value!r}"

        # The session starter's own subscription token wins for Claude; nobody else's is read, and a
        # Copilot session never looks at it.
        personal_reads: list[tuple[str, str]] = []

        async def _stub_personal_get(scope: str, name: str) -> str | None:
            """Stand-in for secret_store.get: person 42 saved a token, nobody else did."""
            personal_reads.append((scope, name))
            return "sk-ant-oat01-mine" if (scope, name) == (secret_store.CLAUDE_USER_SCOPE, "42") else None

        with patch.object(secret_store, "get", _stub_personal_get):
            assert asyncio.run(get_runtime_auth_token("claude", github_id="42")) == "sk-ant-oat01-mine"
            assert asyncio.run(get_runtime_auth_token("claude", github_id="43")) == "vault-secret-value"
            assert asyncio.run(get_runtime_auth_token("claude")) == "vault-secret-value"
            assert asyncio.run(get_runtime_auth_token("copilot", github_id="42")) == "vault-secret-value"
        assert personal_reads == [(secret_store.CLAUDE_USER_SCOPE, "42"), (secret_store.CLAUDE_USER_SCOPE, "43")], personal_reads

        # Claude + no configured secret: must fall back to ANTHROPIC_API_KEY, not the vault and
        # not the other provider's env var. A CLAUDE_CODE_OAUTH_TOKEN in the environment is never
        # read: a subscription token is personal, saved by its owner on My settings.
        async def _stub_settings_claude_no_secret():
            """Stand-in for get_org_settings: claude, with no vault credential configured."""
            return org_settings.OrgSettings(
                provider="claude",
                credential_secret_name=None,
                updated_at=datetime(2026, 8, 21, 12, 0, 0),
                updated_by="admin",
            )

        org_settings.get_org_settings = _stub_settings_claude_no_secret
        os.environ["ANTHROPIC_API_KEY"] = "anthropic-test-token"
        _force_provider("claude")
        value = asyncio.run(get_runtime_auth_token())
        assert value == "anthropic-test-token", f"expected ANTHROPIC_API_KEY fallback, got {value!r}"
        os.environ.pop("ANTHROPIC_API_KEY", None)
        with patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": "subscription-token"}):
            assert asyncio.run(get_runtime_auth_token()) == "", "an env subscription token must never be used"

        async def _stub_settings_no_secret():
            """Stand-in for get_org_settings: copilot, with no vault credential configured."""
            return org_settings.OrgSettings(
                provider="copilot",
                credential_secret_name=None,
                updated_at=datetime(2026, 8, 21, 12, 0, 0),
                updated_by="admin",
            )

        org_settings.get_org_settings = _stub_settings_no_secret
        os.environ["GITHUB_TOKEN"] = "gh-test-token"
        _force_provider("copilot")
        value = asyncio.run(get_runtime_auth_token())
        assert value == "gh-test-token", f"expected GITHUB_TOKEN fallback, got {value!r}"

        # === 4. Unknown provider value fails loud, same as the old import-time if/elif/else. ===
        try:
            _provider_module("bogus")
        except ValueError:
            pass
        else:
            raise AssertionError("_provider_module should reject an unrecognized provider value")

    finally:
        org_settings.get_org_settings = original_get_org_settings
        secret_store.get_org_credential = original_get_org_credential
        claude_chat_model._session_ids.pop(key, None)
        copilot_chat_model._session_ids.pop(key, None)
        claude_chat_model._resume_states.pop(key, None)
        copilot_chat_model._resume_states.pop(key, None)
        for name, original in (
            ("AGENT_PROVIDER", original_agent_provider_env),
            ("ANTHROPIC_API_KEY", original_anthropic_env),
            ("GITHUB_TOKEN", original_github_env),
        ):
            if original is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = original
        _provider_cache = None

    # lap_role_keys: the ONE per-lap session-key convention. Pins the exact string shape both the
    # ChatModel constructions (graph.py make_draft_node/make_audit_node via _lap_role_keys) and
    # every deterministic_verify / skill-gate lookup must agree on -- a bare "draft"/"audit" label
    # must never come out of it (the 2026-09-18 double incident; see the function's docstring).
    assert lap_role("fix", "5a2485e5", 2) == "fix-5a2485e5-2"
    assert lap_role_keys("5a2485e5", 0) == ("draft-5a2485e5-0", "audit-5a2485e5-0"), lap_role_keys("5a2485e5", 0)
    assert lap_role_keys("r", 3)[1] == "audit-r-3" and "audit" not in lap_role_keys("r", 3)[0]
    # role_matches: the read-side counterpart, re-exported the same way -- session_roles.py's own
    # self-check exhaustively covers its logic; this just proves the re-export is wired (the exact
    # gap that let claude_chat_model.py/copilot_chat_model.py hand-roll this check instead).
    assert role_matches("draft-5a2485e5-0", "draft") and not role_matches("audit-5a2485e5-0", "draft")
    # No call site may hand-build the per-lap key: a literal f"draft-{...}" / f"audit-{...}" /
    # f"fix-{...}" anywhere else in src/ is exactly the drift that produced both 2026-09-18
    # incidents (see lap_role's docstring). Static scan (plain substring check, not regex --
    # avoids fighting this file's own quoting), so the guard covers files this self-check never
    # imports.
    from pathlib import Path as _Path

    _src = _Path(__file__).resolve().parent
    _needles = [f'f"{r}-{{' for r in ("draft", "audit", "fix")] + [f"f'{r}-{{" for r in ("draft", "audit", "fix")]
    _offenders = sorted(
        str(p.relative_to(_src))
        for p in _src.rglob("*.py")
        if p.name != "chat_model.py" and "__pycache__" not in p.parts
        and any(n in p.read_text(encoding="utf-8", errors="replace") for n in _needles)
    )
    assert not _offenders, f"hand-built per-lap session keys -- use chat_model.lap_role: {_offenders}"
    # transcript_unreadable_feedback distinguishes the two infra shapes and names the role looked up.
    assert "no cached session id" in transcript_unreadable_feedback("specification", "audit-r-0", None)
    assert "'sess-1'" in transcript_unreadable_feedback("plan", "audit-r-1", "sess-1")
    assert "audit-r-1" in transcript_unreadable_feedback("plan", "audit-r-1", "sess-1")

    print(
        "chat_model dispatch self-check: all assertions passed (per-call dispatch proven for all "
        "8 required-provider functions, forget_thread_sessions_everywhere's both-provider evict, "
        "the required-argument contract itself, and lap_role_keys' key shape)"
    )


if __name__ == "__main__":
    # Re-dispatch through the PACKAGE name on purpose. `python -m src.chat_model` loads this file
    # as "__main__", so a direct _demo() call would import this module a second time as a
    # non-package import -- splitting this module's own module-level `_provider_cache` tuple across
    # two sys.modules entries and silently invalidating the cache-hit assertions in _demo() above.
    # Same convention as claude_chat_model.py, copilot_chat_model.py, org_settings.py.
    from src.chat_model import _demo as _packaged_demo

    _packaged_demo()
