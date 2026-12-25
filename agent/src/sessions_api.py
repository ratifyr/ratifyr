"""Sandbox session provisioning/teardown endpoints (architecture plan Section C.4).

Called by a Next.js SERVER action/route -- never the browser directly -- when a user opens or
closes a repo/branch session (plan Section A). Mounted onto the main FastAPI app in main.py.

Known gaps, flagged rather than glossed over:
- Caller identity: every route requires the `x-aidw-secret` header carrying AIDW_AGENT_SHARED_SECRET
  (agent_api_guard; fail-closed -- an unset secret is a 503, never an open door). Only the Next.js
  server holds it; the browser and the LLM-driven sandboxes never do.
- CORS: main.py's `CORSMiddleware(allow_origins=["*"])` is app-global (added once to the shared
  FastAPI `app`), so it also covers this router's side-effecting routes. Splitting it out cleanly
  would mean mounting this router as its own sub-application, which is more than this task's
  scope -- the shared secret above is the actual guard for an unwanted caller; CORS is a
  browser-enforced convention an arbitrary HTTP client (a sandbox's postCreateCommand included)
  never has to respect anyway.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from fastapi.sse import EventSourceResponse, ServerSentEvent
import httpx
from pydantic import BaseModel

from ratifyr_report import redaction

from . import (
    access_policy,
    agent_api_guard,
    app_config,
    app_discovery,
    branch_naming,
    chat_model,
    checkpoint,
    config,
    config_inventory,
    config_names,
    config_secrets,
    fake_idp,
    gate_view,
    git_ops,
    github_tokens,
    sandbox_env,
    metrics_report,
    metrics_report_store,
    preflight_nodes,
    review_view,
    repo_test_config,
    repo_design_settings,
    org_settings,
    repo_auth_settings,
    repo_governance,
    repo_scan_policy,
    repo_test_users,
    run_activity,
    run_event_store,
    run_event_summary,
    runtime_settings,
    license,
    seats,
    secret_store,
    session_store,
    settings_view,
    verify_check_store,
)
from .graph import graph
from .gates.checks import CODE_GEN_MODES, resolve_code_gen_mode
from .pipeline_layout import PIPELINE
from .run_events import RunEvent, RunEventType
from .schemas import presence_values
from .sandbox import get_sandbox_provider, registry

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/sessions", tags=["sessions"])
org_settings_router = APIRouter(prefix="/org-settings", tags=["org-settings"])
runtime_settings_router = APIRouter(prefix="/runtime-settings", tags=["runtime-settings"])
catalog_router = APIRouter(tags=["tech-stack"])
repo_auth_settings_router = APIRouter(prefix="/repo-auth-settings", tags=["repo-auth-settings"])
github_tokens_router = APIRouter(prefix="/github-tokens", tags=["github-tokens"])
repo_test_config_router = APIRouter(prefix="/repo-test-config", tags=["repo-test-config"])
repo_test_users_router = APIRouter(prefix="/repo-test-users", tags=["repo-test-users"])
repo_design_settings_router = APIRouter(prefix="/repo-design-settings", tags=["repo-design-settings"])
# Phase 1 (contract C6/C9): the one access-settings write, posture decisions, the Settings view.
repo_access_router = APIRouter(tags=["repo-access"])


async def sandbox_in_use_elsewhere(_request: Request, exc: Exception) -> JSONResponse:
    """409 with its message for run_activity.SandboxInUseElsewhere from any route (O4): another
    process owns the thread, so this one refused agent work or a container action -- never the
    generic failure path, which would tear down or fail that process's live run. main.py registers
    it on the app (an APIRouter can't hold an exception handler). The detail is plain user-facing
    text; the thread id goes to the log."""
    logger.info("409 on %s: thread %s is owned by another process", _request.url.path, getattr(exc, "session_id", None))
    return JSONResponse(status_code=409, content={"detail": str(exc)})


def _check_shared_secret(request: Request) -> None:
    """Per-endpoint twin of main.py's SharedSecretMiddleware (defense in depth: a router mounted
    on some other app still refuses unauthenticated callers). Fail-closed -- see agent_api_guard."""
    try:
        agent_api_guard.check(request.headers.get(agent_api_guard.SHARED_SECRET_HEADER))
    except agent_api_guard.GuardError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail) from None


class ProvisionRequest(BaseModel):
    """The frontend's request to provision or reprovision a session's sandbox: the thread, repo and branch,
    the signed-in user's GitHub identity and tokens, and the resume/reopen flags and code-gen mode."""
    thread_id: str
    owner: str
    repo: str
    # None = "use the repo's GitHub default branch" -- the New Ticket form's case, which has a repo
    # but no branch picker. Only consulted for a brand-new session: an existing row's own stored
    # source_branch always wins (see provision_session).
    branch: str | None = None
    github_token: str = ""
    # Advisory only (unverifiable agent-side) -- the GitHub login the Next.js provision route's
    # own session carried, forwarded here purely so session_store.py can label the session row
    # for the /select history UI.
    user_login: str = ""
    # The signed-in user's GitHub id and the rest of their token pair (D14/R2): with a refresh token
    # and expiry, github_tokens keeps the pair and the agent refreshes the push token itself before
    # it expires. A non-expiring token (classic OAuth App, the E2E PAT) sends neither.
    github_id: str = ""
    github_refresh_token: str = ""
    github_expires_at: int | None = None
    github_refresh_token_expires_at: int | None = None
    # True on a `?resume=1` re-entry into an existing session (graph.py's intake_node consumes
    # this exactly once via sandbox.registry.pop_meta_flag). thread_id is the exact historical
    # session_id being resumed in that case -- never recomputed, unlike a new session's thread_id
    # (a fresh UUID the frontend mints), since branch-per-session means there is no deterministic
    # (owner, repo, user) -> thread_id formula to recompute from anymore.
    resume: bool = False
    # Root-caused 2026-09-12 ("rescue mechanism" work): a finished-with-verdict session's own
    # recovery actions (rewind-to-stage, reverify-metrics-exit, targeted-fix) already set this
    # exact-named registry meta flag via POST /api/sessions/actions to satisfy intake_node's own
    # reopen guard (sessions_api.py:929-933, 958-960) -- but that flag never reached THIS endpoint's
    # separate `is_finished_with_verdict` 409 below, so nothing could actually re-provision a
    # sandbox for one of those sessions at all. Same name, same meaning, just threaded into the one
    # place it didn't reach yet -- never set true for an ordinary crash-recovery resume, where the
    # guard below doesn't fire anyway.
    confirm_reopen: bool = False
    # Task 1 (backend mode threading, plan Part 2): "yolo"/"draft_verify"/"mission_critical",
    # mirrors this class's own lack of a `provider` field -- like provider, this is resolved
    # stored-or-sent below, never required here. Optional/None because only a genuinely-new
    # session's frontend call (Task 3's popup, a later task) sends one at all; a resume or an
    # incidental reprovision of an already-created session omits it and gets this session's own
    # stored dbo.sessions.code_gen_mode instead (see provision_session below).
    # `Literal`, not `str` (final-review Fix Round 2, Item 8): an invalid value used to pass this
    # model and only fail later at the DB's own CHECK constraint (migration
    # 0020_add_sessions_code_gen_mode.sql: `CHECK (code_gen_mode IN ('yolo','draft_verify',
    # 'mission_critical'))`), surfacing as a raw 500 instead of a normal Pydantic 422 -- the same
    # trust-boundary validation this codebase applies everywhere else.
    code_gen_mode: Literal["yolo", "draft_verify", "mission_critical"] | None = None


class ProvisionResponse(BaseModel):
    """The provision outcome, with the branch the session actually runs against."""
    status: str
    # provision_session only: the branch this session actually runs against -- the caller's own
    # value echoed back, unless it sent none and the repo's default branch was resolved for it.
    # None from terminate_session, which reuses this model.
    branch: str | None = None


async def _reject_if_another_ticket_open(thread_id: str, owner: str, repo: str) -> None:
    """One open ticket per repo at a time (Task: Tickets View, Scope §3) -- 409s when a session
    OTHER than `thread_id` on this exact (owner, repo) still has `status == "in_progress"`.

    Broadened from the previous per-repo guard's question ("is any OTHER thread's sandbox
    container currently live for this repo?") to a different one ("is any OTHER session on this
    repo still open at all, live container or not?"). The narrower, container-only question left a
    real gap: a ticket idling at its own human gate has no live container (idle-reaped to free the
    slot), so a second ticket could still provision against the same repo while the first was still
    open and unmerged -- both then independently allocate spec_ledger.py ids from their own, mutually
    stale clones, colliding at PR-merge time (a real, previously undiagnosed data-integrity risk,
    not a hypothetical one). Checking `dbo.sessions.status` directly closes that gap: only a
    session that has actually reached a terminal status (completed/failed/rejected) frees the repo
    for a new ticket, regardless of container state. The session that already owns the open slot is
    excluded by `thread_id` so resuming/reattaching to it never blocks itself. The rule itself is
    session_store.other_open_ticket, shared with run_headless.
    """
    open_id = await session_store.other_open_ticket(thread_id, owner, repo)
    if open_id is not None:
        raise HTTPException(
            status_code=409,
            detail=f"ticket {open_id} is still open on {owner}/{repo} -- finish or close it before starting another",
        )


def _github_headers(token: str) -> dict[str, str]:
    """The REST headers every GitHub call here sends: the bearer token, GitHub's JSON media type and
    the pinned API version."""
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


async def _http_get(url: str, headers: dict[str, str], client: httpx.AsyncClient | None = None) -> httpx.Response:
    """GET `url` through the injected test `client`, else through a short-lived client bounded by
    GIT_OPS_HTTP_TIMEOUT_SECONDS (read live). Raises httpx.HTTPError for the caller to translate."""
    if client is None:
        async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as c:
            return await c.get(url, headers=headers)
    return await client.get(url, headers=headers)


async def _fetch_default_branch(
    owner: str, repo: str, token: str, *, client: httpx.AsyncClient | None = None
) -> str:
    """GitHub's own source of truth for a repo's default branch (GET /repos/{owner}/{repo} ->
    response body's `default_branch` field) -- same Bearer/Accept/API-Version headers git_ops.py's
    open_pull_request/delete_remote_branch already send. Unlike those best-effort calls (side
    effects after a session already succeeded), this one runs before the session row or container
    exists, so a lookup that fails is a hard stop (HTTPException), never a guessed "main". Called
    with the user's own token, so an unreadable repo fails here, before any container work.

    `client` is test-only dependency injection (see this module's own _demo) -- every real call
    site omits it.
    """
    try:
        resp = await _http_get(f"https://api.github.com/repos/{owner}/{repo}", _github_headers(token), client)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502, detail=f"could not reach GitHub to look up {owner}/{repo}: {exc}"
        ) from None

    if resp.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"GitHub rejected the repo lookup for {owner}/{repo}: {resp.status_code} {resp.text[:300]}",
        )
    default_branch = resp.json().get("default_branch")
    if not default_branch:
        # An empty repo (no commits yet) has no default branch to work from.
        raise HTTPException(status_code=502, detail=f"GitHub reports no default branch for {owner}/{repo}")
    return default_branch


async def _record_provision_failure(
    provider: Any, body: ProvisionRequest, existing: dict[str, Any] | None, owner: str, repo: str, branch: Any,
    work_branch: str, chat_provider: str, resolved_code_gen_mode: str | None, exc: Exception,
) -> None:
    """provision_session's failure path: tear the half-made container down, then give a new or
    in-progress session a real failed row (see the comments below)."""
    # Best-effort teardown of whatever half-created container the failure left behind --
    # without it, a partially-provisioned container holds the per-repo cap's slot until the
    # idle reaper notices, blocking every retry on this repo for up to the idle timeout.
    try:
        await provider.terminate(body.thread_id)
    except Exception:  # noqa: BLE001 -- cleanup must never mask the original provision error
        logger.warning("post-failure teardown itself failed for thread_id=%s", body.thread_id, exc_info=True)

    # A provisioning failure used to leave NO dbo.sessions row for a brand-new session --
    # create_session only ever ran after this whole try succeeded -- so GET /sessions/{id}
    # 404'd forever. AppShell's reconcile poll reads that 404 as "session deleted elsewhere"
    # and clobbers the "error" status SandboxSessionBoot already set with "terminated" on its
    # very next tick, silently swallowing the error banner. Create the row (skip if one
    # already exists) then close it the same way every other terminal failure in this
    # codebase does, so this session gets a real, visible "failed" status and a Resume path.
    # Guarded on existing being None/in_progress: a reprovision failure on an already-terminal
    # row (completed/failed/rejected) must not stomp that row's original status/failure detail.
    if existing is None or existing["status"] == "in_progress":
        if existing is None:
            try:
                await session_store.create_session(
                    body.thread_id,
                    owner=owner,
                    repo=repo,
                    user_login=body.user_login,
                    source_branch=branch,
                    work_branch=work_branch,
                    title="(untitled session)",
                    provider=chat_provider,
                    code_gen_mode=resolved_code_gen_mode,
                )
            except Exception:  # noqa: BLE001 -- best-effort; must not mask the original 502
                logger.warning(
                    "failed to create session row after provisioning failure thread_id=%s",
                    body.thread_id, exc_info=True,
                )
        await git_ops.record_run_failure(
            body.thread_id,
            {"stage": "provisioning", "type": "provisioning_failed", "feedback": f"{type(exc).__name__}: {exc}"},
        )


async def _personal_claude_token(provider_name: str | None, github_id: str) -> str | None:
    """The caller's own Claude subscription token (My settings), or None: none saved, not a Claude session, or
    no caller (a headless run)."""
    if provider_name != "claude" or not github_id:
        return None
    return await secret_store.get(secret_store.CLAUDE_USER_SCOPE, github_id)


async def _hand_claude_token(thread_id: str, token: str | None) -> None:
    """Points the session's next Claude turns at `token`, the acting person's own, or (None) back at the
    container's org key: rewrites cli.env, which run-as-agent reads on every turn. Every provision and every
    review action calls this with the signed-in caller's token, so a session always runs on the plan of the
    person who acted on it last (owner decision 2026-12-05). A failed write raises: cli.env may still hold the
    previous person's token."""
    if token:
        redaction.register_secrets(thread_id, token)
    await sandbox_env.write_env_file(
        get_sandbox_provider(), thread_id, {}, {"CLAUDE_CODE_OAUTH_TOKEN": token} if token else None,
        path=sandbox_env.CLI_ENV_PATH,
    )


@router.post("/provision", response_model=ProvisionResponse)
async def provision_session(body: ProvisionRequest, request: Request) -> ProvisionResponse:
    """POST /sessions/provision: resolves the session's provider and credential first (no side effect before
    the credential check), resolves the branch, records the session and starts its sandbox. Refuses a second
    open ticket on the repo and a sandbox another process owns."""
    _check_shared_secret(request)

    # Phase E audit I-3: read BEFORE the credential resolution below -- a plain SELECT, so this
    # doesn't disturb I-A's "no side effect before the credential check" ordering (that fix was
    # about the Key Vault fetch, a real side effect; a DB read has none). Needed here specifically
    # so the credential fetch below can ask for the RIGHT provider's credential on a reprovision.
    existing = await session_store.get_session(body.thread_id)

    # The in-flight guarantee's container/credential half (I-3): GraphState.provider is pinned
    # per-thread and never re-resolved once a run starts (graph.py:1516's own `state.get("provider")
    # or await chat_model.get_provider()`) -- but provisioning used to always read the LIVE org
    # setting, one layer down, with no memory of what a PRIOR provision for this exact session
    # actually used. A run pinned to "claude" whose container gets idle-reaped after an admin flips
    # the org setting to "copilot" would reprovision onto a copilot-flavored container/credential
    # while the checkpointed graph kept correctly dispatching to claude -- every turn then fails
    # auth. Fixed the same way graph.py:1516 fixed the same shape one layer up: prefer this
    # session's OWN stored provider (dbo.sessions.provider, written once at first provision by
    # session_store.create_session below) and only fall back to the live org setting when there is
    # genuinely no prior row -- a real brand-new session, for which "provisioning is the moment a
    # live setting change takes effect" is still exactly the right behavior.
    stored_provider = existing.get("provider") if existing is not None else None
    chat_provider = stored_provider or await chat_model.get_provider()

    # Task 1 (backend mode threading): same stored-or-sent shape as provider just above, minus a
    # live-org-setting fallback -- there is no such thing for code_gen_mode, only what THIS session
    # itself already has stored or what this exact request just sent. Both can genuinely be None
    # (a pre-Task-3 frontend build, a headless/CI run) -- that stays a real, meaningful NULL all
    # the way through create_session below; graph.py's _resolve_thread_code_gen_mode is what turns
    # a NULL row into the "mission_critical" default, never this function.
    stored_code_gen_mode = existing.get("code_gen_mode") if existing is not None else None
    resolved_code_gen_mode = stored_code_gen_mode or body.code_gen_mode

    # I-A fix round (Important, proved by execution): moved here, before ANY side effect --
    # get_runtime_auth_token() itself is side-effect-free, so there is no reason this has to wait
    # until immediately before provider.provision(). It used to sit after the Key Vault fetch, so a
    # credential-less org did real work before 409ing. Computed once, reused unchanged all the way
    # down to provider.provision() below -- calling
    # get_runtime_auth_token() a second time later would be pure waste (same TTL-cached provider,
    # same fresh-read credential) and could theoretically observe a different value if a save
    # landed in between, which would defeat the point of gating on the value checked here.
    #
    # provider=chat_provider (I-3): fetches the credential for the PINNED provider, not whatever
    # chat_model.get_provider() would say live -- the exact fix this finding calls for; without it,
    # a reprovision could still 200 with a real token, just the wrong provider's.
    #
    # personal_token: THIS caller's own Claude subscription token (My settings), handed to the sandbox
    # after it is up (_hand_claude_token): the turns that follow run on the signed-in person's plan,
    # else on the org key above. Either one is enough to provision.
    runtime_auth_token = await chat_model.get_runtime_auth_token(provider=chat_provider)
    personal_token = await _personal_claude_token(chat_provider, body.github_id)
    if not (runtime_auth_token or personal_token):
        # I-2(c), the real backstop (whole-branch review): a session with no usable credential
        # used to sail straight into provider.provision() -- minutes of container boot/clone/
        # bootstrap, then a confusing auth failure buried inside the first CLI turn. Mirrors
        # run_headless.py's own pre-existing gate (its "E2E_GITHUB_TOKEN and %s must both be set"
        # check) -- that entry point already fails fast on exactly this; the one real users hit
        # (this one) did not, until now. The Settings-UI banner (I-2 a/b) is the advisory version
        # of this same check; this 409 is what actually enforces it when the banner goes unread.
        raise HTTPException(status_code=409, detail=no_credential_detail(chat_provider))

    await _backfill_session_pins(
        body.thread_id, existing, stored_provider=stored_provider, chat_provider=chat_provider,
        stored_code_gen_mode=stored_code_gen_mode, resolved_code_gen_mode=resolved_code_gen_mode,
    )
    _reject_unresumable(body, existing)

    # One open ticket per repo at a time -- see _reject_if_another_ticket_open's own docstring.
    # Sits with the other pre-side-effect 409s above, before the vault fetch and long before
    # provider.provision(). Known race: two concurrent provisions can both pass before either
    # session row is created -- accepted (single agent process, minReplicas=maxReplicas=1; this is
    # the same accepted race the container-only check it replaces already carried).
    await _reject_if_another_ticket_open(body.thread_id, body.owner, body.repo)

    owner, repo = body.owner, body.repo
    # An existing session row already carries an authoritative source_branch -- reused instead of
    # trusting the request: root-caused 2026-09-13 ("container keeps dying" investigation), a caller
    # can resend a STALE branch value for a session that already exists (e.g. a workflow page's own
    # URL catch-all segment, snapshotted at the tab's first navigation and never updated after
    # provisioning actually happens). local_docker.py's provision() treats ANY branch value that
    # disagrees with the running container's checked-out branch as a genuine "PR target changed"
    # and stops + reprovisions -- fine for an actual PR-target change, destructive churn (and, live,
    # a run of container deaths) when the caller's value was simply stale. source_branch is set
    # once at create_session and never mutated after, so it can't itself go stale the way a
    # resent URL parameter can. A brand-new session with no branch (the New Ticket form) gets the
    # repo's GitHub default branch -- resolved here, before the vault fetch or any container work,
    # so an unreadable repo fails fast with GitHub's own detail.
    if existing is not None:
        branch = existing.get("source_branch")
    else:
        branch = body.branch or await _fetch_default_branch(owner, repo, body.github_token)

    # Seed this thread's application-auth posture ((owner, repo)-scoped, migration 0010) into the
    # per-thread store graph.load_app_auth reads beside the DB's own settings (the stricter mode wins,
    # R52/R118). A repo with no row gets the locked default ('required'); the run's posture comes from
    # it plus the DB-held detection and decision.
    repo_auth_settings.set_for_thread(body.thread_id, await repo_auth_settings.get_settings(owner, repo))
    repo_test_users.set_for_thread(body.thread_id, await repo_test_users.get_users(owner, repo))

    work_branch = branch_naming.work_branch_for(body.thread_id)
    provider = get_sandbox_provider()
    repo_clone_url = f"https://github.com/{owner}/{repo}.git"
    # runtime_auth_token: resolved (and empty-checked, I-2c/I-A) at the very top
    # of this function now, before any side effect -- see that block's own comment for why.
    # provider=chat_provider (I-3): the same pinned-or-live choice resolved above, so the container
    # this call bakes AGENT_PROVIDER/credentials into always matches the credential that was just
    # fetched for it -- see SandboxProvider.provision's own docstring for the full reasoning.
    try:
        session = await provider.provision(
            session_id=body.thread_id,
            repo_clone_url=repo_clone_url,
            branch=branch,
            work_branch=work_branch,
            git_user_token=body.github_token,
            runtime_auth_token=runtime_auth_token,
            provider=chat_provider,
        )
    except run_activity.SandboxInUseElsewhere:
        raise  # O4: a 409 (sandbox_in_use_elsewhere) -- no teardown, no row, no run failure here
    except Exception as exc:  # noqa: BLE001 -- surfaced to the caller as a plain 502, not swallowed
        logger.exception("sandbox provisioning failed for thread_id=%s", body.thread_id)
        await _record_provision_failure(provider, body, existing, owner, repo, branch, work_branch, chat_provider, resolved_code_gen_mode, exc)

        raise HTTPException(
            status_code=502, detail=f"sandbox provisioning failed: {type(exc).__name__}: {exc}"
        ) from None

    # The repo's config values into the fresh sandbox (app_config): its tmpfs starts empty -- a first
    # provision and a reconnect after an idle reap alike -- and the platform's test runs read
    # config.env before any app boot writes it. Best-effort: every boot writes the files again.
    try:
        await app_config.prepare_app_env(provider, body.thread_id, owner=owner, repo=repo, platform=None)
    except Exception:  # noqa: BLE001 -- see comment
        logger.warning("could not write the app env files for thread_id=%s", body.thread_id, exc_info=True)

    # The signed-in caller's own Claude token for the turns that follow, or back to the org key. Not
    # best-effort: on a failed write the session is not registered, since cli.env may still hold the
    # previous person's token.
    try:
        await _hand_claude_token(body.thread_id, personal_token)
    except Exception as exc:  # noqa: BLE001 -- the type only: the token must never reach a log line
        logger.warning("could not hand the Claude token to thread_id=%s (%s)", body.thread_id, type(exc).__name__)
        raise HTTPException(status_code=502, detail="could not hand your Claude token to the session's sandbox") from None

    registry.set(body.thread_id, session)
    # user_login/target_branch used to live here too -- they're durable session data now
    # (session_store.py, written once below), not process-local bookkeeping. Only the one-shot
    # `resume` signal stays here, consumed exactly once by graph.py's intake_node.
    registry.set_meta(body.thread_id, resume=body.resume)
    # Retained agent-memory-only for this session's own work-branch pushes (git_ops.push_head).
    # Never passed into the container environment -- the clone credential is destroyed after
    # clone by design (entrypoint.sh), and pushes re-inject it one-shot per push. An expiring user
    # token's pair goes to the secret store first, so git_ops can refresh it during a long run.
    git_ops.set_push_token(body.thread_id, body.github_token, github_id=await _store_github_tokens(body))

    if existing is None:
        # Idempotent creation: a reattach (same session_id provisioned again, non-resume) is a
        # no-op inside create_session. The real title arrives later, once scaffold_node has
        # requirements text to generate one from (session_store.touch_run).
        #
        # provider=chat_provider (I-3): only ever written here, on a session's first real
        # provision (existing is None) -- create_session's own IF NOT EXISTS guard means this
        # write can never happen twice for the same session_id, so this is genuinely a
        # write-once-pin, not just a default that a later call could overwrite.
        #
        # code_gen_mode=resolved_code_gen_mode (Task 1): existing is None here, so
        # resolved_code_gen_mode is exactly body.code_gen_mode -- whatever this genuinely-new
        # session's frontend call sent (possibly None, e.g. a pre-Task-3 frontend build).
        await session_store.create_session(
            body.thread_id,
            owner=owner,
            repo=repo,
            user_login=body.user_login,
            source_branch=branch,
            work_branch=work_branch,
            title="(untitled session)",
            provider=chat_provider,
            code_gen_mode=resolved_code_gen_mode,
        )

    # The caller's seat this month (design D6): every provision -- a page load, a resume's reconnect
    # (_ensure_sandbox) -- counts its GitHub user once per month. Never blocks: best-effort, logged.
    await seats.record_use(body.github_id)
    return ProvisionResponse(status="ready", branch=branch)


async def _backfill_session_pins(
    thread_id: str, existing: dict[str, Any] | None, *, stored_provider: Any, chat_provider: Any,
    stored_code_gen_mode: Any, resolved_code_gen_mode: Any,
) -> None:
    """provision_session: stamps an existing (legacy) session row whose provider or code_gen_mode is
    still NULL with the value this provision resolved -- each a no-op once stamped."""
    # Minor 3 (Phase E audit I-3 review): a session created before migration 0008 added the
    # provider column has provider=NULL forever -- create_session only ever writes it on a
    # session's first-ever provision, which already happened for this row. Left alone, that one
    # legacy row would keep resolving live on every single future reprovision, the exact gap I-3
    # exists to close, indefinitely. Backfilled here, now that chat_provider has been resolved
    # anyway for the credential fetch above -- set_session_provider's own `WHERE provider IS NULL`
    # makes this a no-op once stamped and safe to call unconditionally on every reprovision.
    if existing is not None and stored_provider is None:
        await session_store.set_session_provider(thread_id, chat_provider)

    # Task 1 (backend mode threading): identical backfill for code_gen_mode -- a session whose
    # first-ever provision omitted it has code_gen_mode=NULL forever (create_session's own IF NOT
    # EXISTS guard is a no-op on every later reprovision), so a LATER reprovision that finally does
    # resolve one (e.g. a newer frontend build sending it for the first time on this row) must not
    # have that value silently discarded. Guarded on resolved_code_gen_mode being non-None (unlike
    # chat_provider, which is never None): a reprovision that still has nothing new to say for a
    # legacy row must leave it NULL, not write a meaningless NULL-to-NULL update --
    # set_session_code_gen_mode's own `mode: str` contract is never called with None.
    if existing is not None and stored_code_gen_mode is None and resolved_code_gen_mode is not None:
        await session_store.set_session_code_gen_mode(thread_id, resolved_code_gen_mode)


def _reject_unresumable(body: ProvisionRequest, existing: dict[str, Any] | None) -> None:
    """provision_session: a resume needs a session to resume (404), and never one that finished the
    pipeline unless the caller confirmed reopening it (409)."""
    if not body.resume:
        return
    if existing is None:
        raise HTTPException(status_code=404, detail="no session found to resume")
    if session_store.is_finished_with_verdict(existing) and not body.confirm_reopen:
        # Server-enforced, not just a hidden Resume button: a session that finished the whole
        # pipeline -- whether merge_ready came back true or false -- can never be plain-Resumed,
        # regardless of what the frontend sends. Root-caused 2026-09-12: this used to check only
        # `status=="completed"`, which silently let a merge_ready=False (but fully finished) run
        # slip through as if it were an ordinary mid-pipeline crash. Continuing work against a
        # finished thread goes through Requirements' confirm-reopen flow, or one of Session
        # Overview's own recovery actions -- both already require the user to have explicitly
        # confirmed reopening it (see `confirm_reopen`'s own doc above) before this bypass ever
        # applies.
        raise HTTPException(
            status_code=409,
            detail="this session already finished -- reopen it from the Requirements tab instead of Resume",
        )


async def _store_github_tokens(body: ProvisionRequest) -> str:
    """Keeps the caller's token pair (github_tokens.store); the GitHub id when a refreshable pair is
    stored, else "". Best-effort: a store failure leaves the session on the token in hand."""
    try:
        stored = await github_tokens.store(
            body.github_id, access_token=body.github_token, refresh_token=body.github_refresh_token,
            expires_at=body.github_expires_at, refresh_token_expires_at=body.github_refresh_token_expires_at,
            login=body.user_login or None,
        )
    except secret_store.SecretStoreError as exc:
        logger.warning("could not store the GitHub tokens for thread_id=%s: %s", body.thread_id, exc)
        return ""
    return body.github_id if stored else ""


class SessionResponse(BaseModel):
    """The single schema-aware representation of a session row -- the frontend never queries SQL
    directly (decision: avoid a second client/language independently knowing this shape), it only
    ever sees this model's JSON via the two GET routes below."""

    session_id: str
    owner: str
    repo: str
    user_login: str
    title: str
    source_branch: str
    work_branch: str
    run_id: str | None = None
    current_stage: str | None = None
    status: str
    started_at: datetime
    ended_at: datetime | None = None
    merge_ready: bool | None = None
    pr_title: str | None = None
    pr_url: str | None = None
    failure_stage: str | None = None
    failure_type: str | None = None
    failure_message: str | None = None
    # Live, not persisted: whether this session's sandbox is CURRENTLY registered in this agent
    # process's memory right now (registry.py) -- independent of `status`, which only tracks the
    # workflow's own DB lifecycle. An agent restart drops this to false for every session until
    # each is reprovisioned, same as every other in-memory cache in this module.
    container_alive: bool = False
    # Part 3 Task 1 added this BIT column and the two write-side call sites that keep it current
    # (session_store.set_awaiting_gate / update_current_stage), but never declared it here -- so
    # every response silently dropped it via Pydantic v2's default `extra="ignore"` on
    # `SessionResponse(**row, ...)` below (confirmed in task-1-report.md's own "not a breaking
    # concern" note). The Board's (Task 9) pause marker reads this field directly, so it has to
    # actually leave this process now: True while `current_stage` is paused at its own human gate
    # awaiting approval, False/None otherwise.
    awaiting_gate: bool | None = None
    # Live, not persisted: this session's process-local run_activity refcount (run_activity.py)
    # is > 0 right now -- i.e. an AG-UI stream is actually attached and executing THIS instance,
    # as opposed to `status == "in_progress"`, which only ever means "not yet terminal" and
    # survives a crash/restart unchanged (Workflow Liveness Fix).
    run_active: bool = False
    # Derived, not a new DB status (no migration): `status == "in_progress"` but neither actively
    # running nor paused at a human gate -- the durable row says the workflow isn't finished, but
    # nothing is actually executing it. Computed server-side, once, here -- not left to the ~5
    # frontend surfaces that would otherwise each re-derive the same three-flag expression.
    interrupted: bool = False
    # Derived, not persisted (root-caused 2026-09-12): status=="failed" is durably ambiguous
    # between a genuine mid-pipeline crash and a run that finished the whole pipeline normally with
    # a real report but merge_ready=False -- see session_store.is_finished_with_verdict's own
    # docstring. Computed once here, same pattern as `interrupted` above, so the ~4 frontend
    # surfaces that need "is this thread actually done, whatever its status says" don't each
    # re-derive the same OR-condition.
    finished_with_verdict: bool = False
    # The mode this session's gates run under: the stored dbo.sessions.code_gen_mode, or the same
    # "mission_critical" fallback graph._resolve_thread_code_gen_mode applies when none is stored.
    code_gen_mode: Literal["yolo", "draft_verify", "mission_critical"] = "mission_critical"
    # Live, SSE row stream only (None elsewhere): the checkpoint's pending interrupt id -- the
    # workflow page refetches GET /sessions/{id}/review when it changes, so a gate opening or
    # closing reaches the page with no AG-UI stream attached (agent restart, reload, other tab).
    review_id: str | None = None
    # Derived: where a failed run stopped, ready to show (PIPELINE.stopped_at); None unless failed.
    stopped_at: str | None = None
    # Derived: the gate screen holding that failure's check and its recovery actions
    # (PIPELINE.failure_gate: {tab_id, button}); None when no gate row records it.
    failure_gate: dict[str, str] | None = None
    # Derived: the notice above every tab for a stopped run (gate_view.run_notice) -- text, tone
    # and the one action that gets it going; None while running, at a review, or done.
    notice: dict[str, Any] | None = None
    # Derived: the "workspace paused" notice (gate_view.workspace_notice) for an open session whose
    # container was stopped while idle -- text plus its Reconnect action; None otherwise.
    workspace_notice: dict[str, Any] | None = None


async def _verified_container_alive(session_id: str) -> bool:
    """Registry presence VERIFIED against the actual container -- in BOTH directions, not just
    the phantom-eviction one:

    - found live 2026-08-31: `docker kill` left a phantom registry entry, so the UI pill said
      Connected until the next exec failed. The docker-events watcher
      (local_docker._watch_docker_events) evicts phantoms in real time; this read-side check is
      the belt for events missed while that stream was down. A dead check evicts the phantom so
      execs, the per-repo cap, and /active all agree.
    - found live 2026-09-11, the mirror image: an agent restart wipes the in-memory registry
      (this process's own memory) even though the container is a separate Docker resource that
      outlives it -- the OLD short-circuit here (`if registry.get() is None: return False`)
      never even asked the provider, so a container that survived a restart read as Stopped until
      something (opening its workflow page) reprovisioned it. Always probes now when the provider
      supports it, registry entry or not -- `local_docker.is_session_alive`'s own fix makes that
      probe check Docker by the container's well-known name when the registry has nothing to
      check by container_id instead.

    Providers without is_session_alive (duck-typed optional), and a probe that raises, both fall
    back to the plain registry answer -- a docker hiccup must not flap the UI or evict a live
    sandbox, and must not fabricate "alive" for a session the registry never knew about either.
    """
    had_entry = registry.get(session_id) is not None
    probe = getattr(get_sandbox_provider(), "is_session_alive", None)
    if probe is None:
        return had_entry
    try:
        alive = bool(await probe(session_id))
    except Exception:  # noqa: BLE001
        return had_entry
    if not alive and had_entry:
        logger.warning("phantom sandbox evicted for session_id=%s (container not running)", session_id)
        registry.pop(session_id)
    return alive


async def _pending_interrupt_id(session_id: str) -> str | None:
    """The checkpoint's pending interrupt id (a fresh id per gate opening), or None. Fail-soft: a
    checkpoint read error just means "unknown" for this tick, never a broken row stream."""
    try:
        snapshot = await graph.aget_state({"configurable": {"thread_id": session_id}})
    except Exception:  # noqa: BLE001
        logger.warning("pending-interrupt read failed for session_id=%s", session_id, exc_info=True)
        return None
    return next((i.id for i in (snapshot.interrupts or ())), None)


async def _row_to_response(
    row: dict[str, Any], *, container_alive: bool | None = None, review_id: str | None = None,
) -> "SessionResponse":
    """`container_alive`: pass a recently-probed value to skip the live sandbox check below --
    used by stream_session_row's SSE loop, which calls this every few seconds and can't afford to
    hit the sandbox provider that often (see that function's own comment). `review_id`: the
    checkpoint's pending interrupt, when the caller read it (the SSE loop) -- an open gate is
    waiting on a human, not interrupted, even when dbo.sessions.awaiting_gate never got set (it is
    only written while a sandbox is registered)."""
    active = run_activity.is_active(row["session_id"])
    awaiting = bool(row.get("awaiting_gate")) or review_id is not None
    interrupted = row["status"] == "in_progress" and not active and not awaiting
    if container_alive is None:
        container_alive = await _verified_container_alive(row["session_id"])
    return SessionResponse(
        **{**row, "code_gen_mode": resolve_code_gen_mode(row.get("code_gen_mode"))},
        container_alive=container_alive,
        run_active=active,
        interrupted=interrupted,
        finished_with_verdict=session_store.is_finished_with_verdict(row),
        review_id=review_id,
        stopped_at=PIPELINE.stopped_at(row.get("failure_stage"), row.get("current_stage")) if row["status"] == "failed" else None,
        failure_gate=PIPELINE.failure_gate(row.get("failure_stage")) if row["status"] == "failed" else None,
        notice=gate_view.run_notice(
            status=row["status"], interrupted=interrupted, failure_stage=row.get("failure_stage"),
            current_stage=row.get("current_stage"),
        ),
        workspace_notice=gate_view.workspace_notice(
            status=row["status"], container_alive=container_alive, run_active=active, interrupted=interrupted,
        ),
    )


class SessionListResponse(BaseModel):
    """A list of sessions."""
    sessions: list[SessionResponse]


@router.get("", response_model=SessionListResponse)
async def list_sessions(
    request: Request,
    owner: str,
    repo: str,
    source_branch: str | None = None,
) -> SessionListResponse:
    """Backs /select's session-list panel and the provision route's existence checks -- the
    frontend calls this instead of reading `.ai-dev-workflow/sessions.json` off GitHub, since that
    file no longer exists."""
    _check_shared_secret(request)
    rows = await session_store.list_sessions(owner, repo, source_branch)
    return SessionListResponse(sessions=[await _row_to_response(row) for row in rows])


class ActiveSessionEntry(BaseModel):
    """One session that is currently running, by repo."""
    owner: str
    repo: str
    session_id: str


class ActiveSessionsResponse(BaseModel):
    """The sessions that are currently running."""
    active: list[ActiveSessionEntry]


# Registered BEFORE the /{session_id} route below on purpose: FastAPI matches in registration
# order, so declaring it later would swallow /active as session_id="active".
@router.get("/active", response_model=ActiveSessionsResponse)
async def list_active_sessions(request: Request) -> ActiveSessionsResponse:
    """Which repos have a live container right now -- one call for the whole /select repo list
    (the per-repo cap's UI badge). Joins the in-process registry (live truth, reaper-aware)
    against dbo.sessions for owner/repo; a registry entry with no DB row yet (mid-provision) is
    simply absent until its row lands, which the 15s poll picks up next round."""
    _check_shared_secret(request)
    rows = await session_store.sessions_by_ids(sorted(registry.live_ids()))
    return ActiveSessionsResponse(active=[ActiveSessionEntry(**row) for row in rows])


@router.get("/{session_id}", response_model=SessionResponse)
async def get_session_row(session_id: str, request: Request) -> SessionResponse:
    """Backs the workflow page's ownership check and the raw-proxy/report routes' work_branch
    lookup -- both need to resolve a session's stored facts without recomputing anything."""
    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    return await _row_to_response(row)


@router.get("/{session_id}/checkpoint-state")
async def get_checkpoint_state(session_id: str, request: Request) -> dict[str, Any]:
    """Read-only LangGraph checkpoint peek -- root-caused 2026-09-12 (user-reported: every tab past
    Tech Stack rendered as if the session had never run). `agent.state` on the frontend only ever
    gets populated by an actual AG-UI run (a live turn, or the blank-runAgent reattach trick that
    only fires for the three human-gated stages -- see main.py's _ReattachStateAgent). Post-pivot,
    nothing auto-fires a run anymore, so a session sitting idle (finished, failed, or simply not
    yet continued) never gets either of those -- durable dbo.sessions only carries
    current_stage/status, never the actual draft/approved content each tab renders.
    `graph.aget_state` is a pure checkpoint read (no node executes -- the same call
    `_reattach_snapshot_if_stale` already makes from inside an active run, just without needing one)
    -- exposing it here lets the frontend hydrate `agent.state` directly via `agent.setState(...)`,
    with no `runAgent` call at all.

    `messages` is stripped: it can be arbitrarily large chat history, and nothing on the frontend's
    WorkflowState type reads it (AG-UI's own messages channel is a separate, already-covered path).

    `notice` ({tone: "info", text} or None) sits beside the state: a session that ran (its row has a
    run_id) but has no checkpoint ran before the database upgrade, whose checkpoints were not moved,
    so its tabs would be empty; the notice says why. A session that never ran has none either way.
    """
    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    agent_state = await graph.aget_state({"configurable": {"thread_id": session_id}})
    values = agent_state.values or {}
    lost = agent_state.created_at is None and row.get("run_id") is not None
    notice = {"tone": "info", "text": gate_view.GATE_TEXT["notice_predates_upgrade"]} if lost else None
    return {**{k: v for k, v in values.items() if k != "messages"}, "notice": notice}


class RunEventResponse(BaseModel):
    """The single schema-aware representation of a dbo.run_events row -- mirrors SessionResponse's
    own convention above (the frontend never queries SQL directly). Field names/shape match
    run_events.RunEvent verbatim (and therefore also match run_event_stream.emit_live's live AG-UI
    CUSTOM event payload field-for-field -- both are the SAME event, just two different delivery
    paths), so the frontend can merge a live-streamed event and a fetched-from-history one by
    identical shape without a translation layer."""

    seq: int
    run_id: str
    session_id: str
    ts: datetime
    stage: str | None
    node: str | None
    type: str
    summary: str | None
    payload: dict[str, Any] | None
    token_usage: dict[str, Any] | None
    # Overview-tab redraft history (Workstream 3): sizes only, never the full text -- see
    # run_event_store._COLUMNS' own comment for why. `payload["cycle"]` (already present above for
    # draft/audit/fix events) is the lap number; there's no separate `cycle` field here since
    # payload already carries it and duplicating it would just be two representations of one value.
    input_size: int | None = None
    output_size: int | None = None


class SessionEventsResponse(BaseModel):
    """A session's run events."""
    events: list[RunEventResponse]


class RunEventIoResponse(BaseModel):
    """Overview-tab redraft history (Workstream 3): the on-demand, single-event counterpart to
    RunEventResponse above -- the full input/output text RunEventResponse deliberately omits.
    Text, not bytes: dbo.run_events stores UTF-8 VARBINARY (run_events.encode_io_text), decoded
    back to str here so the frontend never has to know about the storage encoding."""

    input_text: str | None
    output_text: str | None


def _event_to_response(e: RunEvent) -> RunEventResponse:
    """A RunEvent as its API response, field by field so the event type is its string value."""
    # Explicit field-by-field construction, NOT dataclasses.asdict(e) -- run_event_stream.py's own
    # _json_safe_payload docstring flags exactly this gotcha: asdict() leaves a dataclass's Enum
    # field as the enum MEMBER, not its string value, so `type=e.type.value` here mirrors that
    # same already-established fix rather than relying on RunEventType's StrEnum-is-a-str behavior
    # to happen to serialize correctly. Shared by get_session_events and stream_session_events so
    # the polled and pushed shapes can't drift apart.
    return RunEventResponse(
        seq=e.seq, run_id=e.run_id, session_id=e.session_id, ts=e.ts,
        stage=e.stage, node=e.node, type=e.type.value, summary=e.summary,
        payload=e.payload, token_usage=e.token_usage,
        input_size=e.input_size, output_size=e.output_size,
    )


@router.get("/{session_id}/events", response_model=SessionEventsResponse)
async def get_session_events(session_id: str, request: Request) -> SessionEventsResponse:
    """Backs Part 2 Task 8's EventLogView: the durable-history half of run visibility (Task 2's
    live AG-UI transport only delivers events during an ACTIVE run this browser tab is watching --
    nothing for a finished run, or a page load/reconnect that needs to see history-so-far).

    Keyed by session_id, not by first looking up the session's current run_id and calling
    run_event_store.list_events(run_id) -- deliberately: 0006_create_run_events.sql's own column
    comment says sessions.run_id "remints across resumes... not a stable target", confirmed in
    session_store.touch_run (a resume with a revised title mints a genuinely new run_id), so a
    session can accumulate more than one run_id over its lifetime and dbo.sessions only stores the
    current one. Keying on the current run_id alone would silently drop every event from a prior
    attempt on resume -- see run_event_store.list_events_by_session's own docstring for the full
    reasoning. 404 (not an empty list) for an unknown session_id, matching get_session_row just
    above, so a typo'd/foreign id can't be confused with "a real session that hasn't run yet."
    """
    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    events = await run_event_store.list_events_by_session(session_id)
    return SessionEventsResponse(events=[_event_to_response(e) for e in events])


class StageSummaryEntry(BaseModel):
    """One normalized stage/rebuild-placement key's duration+cost, computed server-side by
    run_event_summary.session_stage_summary -- see that module's own docstring for the
    normalization/latest-run_id rules. Overview-tab fix, 2026-09-22: replaces
    SessionOverview.tsx re-deriving these two numbers from the full client-held event array on
    every render."""

    key: str
    first_ts: datetime
    last_ts: datetime
    cost: float
    cost_known: bool


class SessionSummaryResponse(BaseModel):
    """The per-stage summary rows of a session's Overview tab."""
    stages: list[StageSummaryEntry]


@router.get("/{session_id}/events/summary", response_model=SessionSummaryResponse)
async def get_session_summary(session_id: str, request: Request) -> SessionSummaryResponse:
    """Overview-tab fix, 2026-09-22: the server-computed counterpart to get_session_events above
    -- same auth/lookup shape (_check_shared_secret, 404 on an unknown session), but returns the
    small per-key duration+cost summary run_event_summary.session_stage_summary computes from
    the same rows, instead of the full raw event list. SessionOverview.tsx polls this instead of
    re-scanning its own held event array for these two numbers.

    ponytail: re-fetches and re-reduces this session's ENTIRE event history on every call (no
    since_seq-style incremental narrowing, unlike stream_session_events above, which already
    supports one) -- acceptable today since the frontend only polls this while a run is active
    and at a coarse interval. If a session's total event count ever makes this poll itself too
    expensive, thread since_seq through and maintain incremental per-key running aggregates
    instead of reducing from scratch each call.
    """
    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    events = await run_event_store.list_events_by_session(session_id)
    summary = run_event_summary.session_stage_summary(events)
    return SessionSummaryResponse(stages=[
        StageSummaryEntry(key=s.key, first_ts=s.first_ts, last_ts=s.last_ts, cost=s.cost, cost_known=s.cost_known)
        for s in summary
    ])


class MetricsReportResponse(BaseModel):
    """The Report tab's view model: the latest run report as standalone HTML, or the notice (and old exit
    report link) when none is stored."""
    # The Report tab's view model: the session's latest run report as a standalone HTML document;
    # or, with none stored, None plus the notice the tab shows and, for a session that finished
    # before the Metrics Report existed, the link to its old EXIT-REPORT.md.
    html: str | None
    notice: str | None = None
    legacy_href: str | None = None


# Report-tab copy for a session with no dbo.metrics_reports row (AGENTS.md: user-visible copy comes
# from the server; the tab renders it as given).
_METRICS_REPORT_PENDING_NOTICE = "No Metrics Report yet: it is written when this run finishes its last stage."
_METRICS_REPORT_LEGACY_NOTICE = (
    "No Metrics Report is stored for this session (it finished before the current report format, "
    "or its report could not be stored). Open its exit report, EXIT-REPORT.md, on the work branch."
)


@router.get("/{session_id}/metrics-report", response_model=MetricsReportResponse)
async def get_metrics_report(session_id: str, request: Request) -> MetricsReportResponse:
    """The Report tab's content (spec §4.2): standalone_html of the session's latest run report,
    rendered from the DB copy only (dbo.metrics_reports, written at finalize) -- never from a repo
    file anyone can push to. JSON, not text/html: the app shows it only inside a sandboxed iframe,
    and nothing on the app's origin ever renders it as a page. With no stored report: a notice, and
    for a session that finished with a verdict (session_store.is_finished_with_verdict) the GitHub
    link to its old EXIT-REPORT.md -- spec §4.2 "Old data". Session access is the Next route's check
    (getAuthorizedSession); here, the shared secret, as on every endpoint."""
    from urllib.parse import quote

    from .exit_nodes import EXIT_REPORT_PATH  # local: keeps this module's import list as it was

    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    report = await metrics_report_store.get_run_report(session_id)
    if report is not None:
        # The Report tab's one live touch: a merge-ready verdict links to the session's current PR.
        # The stored model predates the PR, and the row's pr_url stays current (re-run, reopen).
        report = metrics_report.verdict_with_pr(report, row.get("pr_url"))
        return MetricsReportResponse(html=metrics_report.standalone_html(report))
    if not session_store.is_finished_with_verdict(row):
        return MetricsReportResponse(html=None, notice=_METRICS_REPORT_PENDING_NOTICE)
    owner, repo, branch = row.get("owner") or "", row.get("repo") or "", row.get("work_branch") or ""
    legacy_href = (
        f"https://github.com/{quote(owner, safe='')}/{quote(repo, safe='')}/blob/{quote(branch, safe='/')}/{EXIT_REPORT_PATH}"
        if owner and repo and branch else None
    )
    return MetricsReportResponse(html=None, notice=_METRICS_REPORT_LEGACY_NOTICE, legacy_href=legacy_href)


def _plan_wireframe_html(values: dict[str, Any], screen: str) -> str | None:
    """The HTML of the Plan's wireframe `screen`, from the draft under review, else the approved Plan -- the
    order the Plan tab shows them in (AuditedStageView). None when neither has that screen. Pure."""
    plan = (values.get("stages") or {}).get("plan") or {}
    for document in (plan.get("draft"), plan.get("approved_content")):
        for wireframe in presence_values((document or {}).get("wireframes")):
            if isinstance(wireframe, dict) and wireframe.get("screen") == screen and isinstance(wireframe.get("html_source"), str):
                return wireframe["html_source"]
    return None


class PlanWireframeResponse(BaseModel):
    """One wireframe's HTML, for the app's sealed wireframe page."""

    html: str


@router.get("/{session_id}/plan-wireframes/{screen}", response_model=PlanWireframeResponse)
async def get_plan_wireframe(session_id: str, screen: str, request: Request) -> PlanWireframeResponse:
    """One Plan wireframe's HTML, read from the checkpoint. The app serves it as a page of its own, under a policy
    that lets the wireframe's inline styles apply and nothing else run (src/lib/sealed-page.ts): inside the app's
    page it would take the app's stricter policy. JSON here, like the Metrics Report. Session access is the Next
    route's check; here, the shared secret."""
    _check_shared_secret(request)
    if await session_store.get_session(session_id) is None:
        raise HTTPException(status_code=404, detail="session not found")
    state = await graph.aget_state({"configurable": {"thread_id": session_id}})
    html = _plan_wireframe_html(state.values or {}, screen)
    if html is None:
        raise HTTPException(status_code=404, detail="wireframe not found")
    return PlanWireframeResponse(html=html)


@router.get("/{session_id}/events/{seq}/io", response_model=RunEventIoResponse)
async def get_session_event_io(session_id: str, seq: int, request: Request) -> RunEventIoResponse:
    """Overview-tab redraft history (Workstream 3): on-demand fetch of ONE event's full
    input/output text, fired only when a user actually hovers a redraft row's Input/Output cell --
    deliberately a separate endpoint from get_session_events above, which never carries this text
    (see RunEventResponse's own comment), so polling/streaming the Overview tab never has to
    download every lap's full prompt/response just to render size numbers.

    404 for a session that doesn't exist (matching get_session_events), and ALSO 404 -- not a
    different, more specific error -- for a seq that doesn't belong to this session_id:
    run_event_store.get_event_io scopes its lookup to (session_id, seq) together specifically so
    this can't be used to read another session's event text by guessing a seq number; from the
    caller's side, "wrong session" and "no such event" must look identical.
    """
    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    io_text = await run_event_store.get_event_io(session_id, seq)
    if io_text is None:
        raise HTTPException(status_code=404, detail="event not found")
    input_bytes, output_bytes = io_text
    return RunEventIoResponse(
        input_text=input_bytes.decode("utf-8") if input_bytes is not None else None,
        output_text=output_bytes.decode("utf-8") if output_bytes is not None else None,
    )


# 30 min: forces the client's EventSource to reconnect periodically. Not just cleanup insurance --
# the Next.js proxy only checks auth once, at connect, so this also bounds how long a stream can
# keep serving a since-revoked authorization decision, and caps a leaked generator's lifetime if
# client-disconnect propagation ever fails to fire through the Next.js proxy hop.
_SSE_MAX_CONNECTION_SECONDS = 1800
_SSE_EVENTS_POLL_SECONDS = 2
_SSE_SESSION_POLL_SECONDS = 3
# Ticks, not seconds -- every _SSE_CONTAINER_CHECK_EVERY-th session-row tick actually calls
# _verified_container_alive (a live sandbox probe), the rest reuse the last result. At
# _SSE_SESSION_POLL_SECONDS=3 this is ~12s, close to the old 10s client-poll cadence -- every
# connected tab hitting the sandbox provider every 3s instead would be several times more often
# than that poll ever did, for no benefit.
_SSE_CONTAINER_CHECK_EVERY = 4


async def _existing_session_for_stream(session_id: str, request: Request) -> dict[str, Any]:
    """Dependency, not inline generator code -- deliberately. Starlette's StreamingResponse sends
    the 200 status (stream_response's own `await send({"type": "http.response.start", ...})`)
    BEFORE ever pulling the generator's first item, so an HTTPException raised from inside a
    generator's body can never become a real error status -- by the time it fires, the client
    already got 200. A dependency's exceptions, by contrast, are handled by FastAPI's normal
    exception middleware before any of the SSE routing machinery is even constructed (same
    solve_dependencies() call every ordinary endpoint goes through) -- verified with a TestClient
    against a nonexistent session_id, not just reasoned about, given how easy this is to get wrong.
    """
    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    return row


@router.get("/{session_id}/events/stream", response_class=EventSourceResponse)
async def stream_session_events(session_id: str, _row: dict[str, Any] = Depends(_existing_session_for_stream)):
    """Server-Sent Events tail of get_session_events above -- same durable dbo.run_events rows
    (graph.py writes them from inside its own node functions regardless of which process drives
    the graph, so this reflects a run_headless.py-driven session exactly as well as a
    browser-driven one), pushed at a ~2s cadence instead of the frontend's previous 15s client
    poll. FastAPI's own SSE routing (fastapi/routing.py) already handles client-disconnect
    cancellation and idle keep-alive pings for a generator route -- neither is hand-rolled here.
    """
    started = time.monotonic()
    last_seq = 0
    while True:
        for event in await run_event_store.list_events_by_session(session_id, since_seq=last_seq):
            last_seq = max(last_seq, event.seq)
            yield ServerSentEvent(event="run_event", data=_event_to_response(event))

        current = await session_store.get_session(session_id)
        if current is None:
            yield ServerSentEvent(event="not_found", data={})
            return
        if current["status"] != "in_progress":
            yield ServerSentEvent(event="done", data={})
            return
        if time.monotonic() - started > _SSE_MAX_CONNECTION_SECONDS:
            # Distinct from 'done' above on purpose: this is a transport-lifecycle signal only
            # ("your connection's time is up, open a new one"), NOT "this session is finished" --
            # the session is still in_progress right here. A client that treated this the same as
            # 'done' (stop, don't reconnect) would silently go quiet on every still-running session
            # past _SSE_MAX_CONNECTION_SECONDS, exactly the bug this cap must not reintroduce.
            yield ServerSentEvent(event="reconnect", data={})
            return
        await asyncio.sleep(_SSE_EVENTS_POLL_SECONDS)


async def _gate_inputs(session_id: str, request: Request) -> tuple[dict[str, Any], dict[str, Any]]:
    """(session row, gate_view kwargs) shared by /tabs and /gates/{tab_id}. Same auth/404 shape as
    get_session_events. Graph state is the checkpoint peek get_checkpoint_state makes; pending
    interrupt payloads (tech-stack's reopened-gate verdict) come off the same snapshot; the running
    "verify" phase is the old frontend rule over dbo.run_events, gated on run_activity exactly as
    the frontend gated it on SessionResponse.run_active (skips the event query when idle)."""
    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    snapshot = await graph.aget_state({"configurable": {"thread_id": session_id}})
    values = snapshot.values or {}
    active = run_activity.is_active(session_id)
    running = gate_view.running_phases(await run_event_store.list_events_by_session(session_id), active) if active else {}
    return row, {
        "state": values,
        "code_gen_mode": values.get("code_gen_mode") or resolve_code_gen_mode(row.get("code_gen_mode")),
        "running": running,
        "interrupts": [i.value for i in (snapshot.interrupts or ())],
    }


@router.get("/{session_id}/tabs")
async def get_tab_strip(session_id: str, request: Request) -> dict[str, Any]:
    """The stage tab strip -- each tab's enabled flag, status tone and gate icon
    (gate_view.build_tab_strip). current_stage is the durable row's: it opens tabs during the
    mid-run reattach gap and after a run stops."""
    row, inputs = await _gate_inputs(session_id, request)
    return gate_view.build_tab_strip(**inputs, current_stage=row.get("current_stage"))


@router.get("/{session_id}/gates/{tab_id}")
async def get_gate_screen(session_id: str, tab_id: str, request: Request, attempt: str | None = None) -> dict[str, Any]:
    """One gate's ready-to-render screen (gate_view.build_gate_screen); `attempt` is an option id
    from a previous response. 404 for a tab that gates nothing."""
    if not any(t.id == tab_id for t in PIPELINE.tabs):
        raise HTTPException(status_code=404, detail="gate not found")
    row, inputs = await _gate_inputs(session_id, request)
    # History and insights are extras: a DB blip on either still renders the live gate.
    attempts, insights = await asyncio.gather(
        verify_check_store.list_attempts(session_id),
        verify_check_store.check_stats(row["owner"], row["repo"]),
        return_exceptions=True,
    )
    for failed in (x for x in (attempts, insights) if isinstance(x, Exception)):
        logger.warning("gate screen extras unavailable for session_id=%s: %r", session_id, failed)
    screen = gate_view.build_gate_screen(
        **inputs, tab_id=tab_id, attempt=attempt,
        attempts=[] if isinstance(attempts, Exception) else attempts,
        insights=None if isinstance(insights, Exception) else insights,
    )
    if screen is None:
        raise HTTPException(status_code=404, detail="gate not found")
    return screen


# Sessions whose POST /review is between its first check and start_resume -- which now spans a
# sandbox reconnect (seconds to minutes). Check-and-add has no `await` in between, so a double
# click or a second tab gets 409 instead of a second provision/resume; GET /review reads it as busy.
# ponytail: process-local, same single-instance caveat as run_activity/registry.
_REVIEW_RESOLVING: set[str] = set()


async def _refresh_tech_stack_posture(session_id: str, interrupts: Any) -> Any:
    """R40: an open Tech Stack review's posture block is re-read from the DB on every read, GET and
    POST alike (preflight_nodes.stored_posture_payload: the gate hook's own reader, with no scan --
    the hook scanned when the gate opened). A decision, acknowledgment or mode change made in
    Settings while the gate waits then shows on refresh, and POST validates against what the page
    now shows. Any other review, a gate paused before posture existed, or a greenfield preview of
    the lock its approval writes (R61: nothing is stored to re-read yet) is returned as is."""
    from langgraph.types import Interrupt

    first = interrupts[0] if interrupts else None
    value = first.value if first is not None and isinstance(first.value, dict) else None
    if value is None or value.get("stage") != review_view.TECH_STACK or not isinstance(value.get("posture"), dict):
        return interrupts
    if value["posture"].get("preview_lock"):
        return interrupts
    fresh = await preflight_nodes.stored_posture_payload(session_id, list(value["posture"].get("detected_roles") or []))
    return (Interrupt(value={**value, "posture": fresh}, id=first.id), *interrupts[1:])


async def _open_review(session_id: str, *, busy: bool) -> dict[str, Any]:
    """The checkpoint's pending interrupt as review_view's model. The checkpoint (not an AG-UI
    stream, not dbo.sessions.awaiting_gate) is the one place an open gate is durably true -- it
    survives agent restarts, reloads, other tabs and headless-driven runs alike."""
    snapshot = await graph.aget_state({"configurable": {"thread_id": session_id}})
    return review_view.build_review(
        await _refresh_tech_stack_posture(session_id, snapshot.interrupts or ()),
        sandbox_ready=registry.get(session_id) is not None, busy=busy,
    )


@router.get("/{session_id}/review")
async def get_review(session_id: str, request: Request) -> dict[str, Any]:
    """The open human review (review_view.build_review), or `{"open": false, ...}`. Same auth/404
    shape as /tabs. Read-only: an unregistered sandbox is only noted -- POST reconnects it."""
    _check_shared_secret(request)
    if await session_store.get_session(session_id) is None:
        raise HTTPException(status_code=404, detail="session not found")
    busy = run_activity.is_driving(session_id) or session_id.lower() in _REVIEW_RESOLVING
    return await _open_review(session_id, busy=busy)


class ReviewActionRequest(BaseModel):
    """One reviewer action on an open gate: the stage the reviewer saw, the action, optional text and
    detection fingerprint, and the reviewer's GitHub identity and tokens."""
    # The stage the reviewer saw -- a stale tab acting on a review that has since moved on gets a
    # 409 instead of resolving whatever gate happens to be open now.
    stage: str
    action_id: str
    # Reject feedback / tech-stack markdown / resubmitted requirements; ignored by approve/retry.
    text: str | None = None
    # R27: on a Tech Stack posture choice, the fingerprint of the detection the review SHOWED --
    # _decide_posture answers 409 when the stored detection has changed since.
    detected_fingerprint: str | None = None
    # The id of the review the reviewer SAW (review_view's "id", the pending interrupt's): a stale tab
    # acting on a review since replaced in the same stage (a redrafted Specification) gets the same
    # 409 as a stage mismatch. None (an older client) keeps the stage-only check.
    review_id: str | None = None
    # Exactly what the Next.js provision route forwards (ProvisionRequest's same-named fields),
    # used only when this session's sandbox must be reconnected first (_ensure_sandbox).
    github_token: str = ""
    user_login: str = ""
    github_id: str = ""
    github_refresh_token: str = ""
    github_expires_at: int | None = None
    github_refresh_token_expires_at: int | None = None


async def _ensure_sandbox(session_id: str, row: dict[str, Any], body: ReviewActionRequest, request: Request) -> None:
    """Registers this session's sandbox when this process has none (an agent restart wipes the
    registry): provision_session itself -- the call the page's SandboxSessionBoot makes -- for the
    row's own owner/repo/source_branch, so it reattaches a surviving container (else boots a fresh
    one on the persisted workspace volume) and reseeds the push token, vault secrets and
    repo auth/test-user settings exactly as a page load would. Any failure -> 503 with the reason.
    `session_id` is the caller's thread id, not row["session_id"] (lowercased on read): the
    registry and checkpoint key on the id exactly as the page sent it."""
    if registry.get(session_id) is not None:
        return
    req = ProvisionRequest(
        thread_id=session_id, owner=row["owner"], repo=row["repo"], branch=row["source_branch"],
        github_token=body.github_token, user_login=body.user_login, github_id=body.github_id,
        github_refresh_token=body.github_refresh_token, github_expires_at=body.github_expires_at,
        github_refresh_token_expires_at=body.github_refresh_token_expires_at,
    )
    try:
        await provision_session(req, request)
    except run_activity.SandboxInUseElsewhere:
        raise  # O4: a 409 with its message (sandbox_in_use_elsewhere), not "can't reconnect"
    except Exception as exc:  # noqa: BLE001 -- every failure is "can't resume", surfaced verbatim
        detail = exc.detail if isinstance(exc, HTTPException) else f"{type(exc).__name__}: {exc}"
        logger.warning("review: sandbox reconnect failed for session_id=%s: %s", session_id, detail)
        raise HTTPException(status_code=503, detail=review_view.REVIEW_TEXT["reconnect_failed"].format(detail=detail)) from None
    logger.info("review: reconnected sandbox for session_id=%s", session_id)


async def _use_actors_claude_token(session_id: str, row: dict[str, Any], github_id: str) -> None:
    """Hands the reviewer's own Claude token to the session before their act resumes it, so the turns that
    follow run on the plan of whoever acted last (or on the org key when they saved none). 409 when a Claude
    session would be left with no credential at all; 503 when the hand-off fails. Writes nothing the act
    records (R98)."""
    provider_name = row.get("provider")
    token = await _personal_claude_token(provider_name, github_id)
    if provider_name == "claude" and not token and not await chat_model.get_runtime_auth_token(provider="claude"):
        raise HTTPException(status_code=409, detail=no_credential_detail("claude"))
    try:
        await _hand_claude_token(session_id, token)
    except Exception as exc:  # noqa: BLE001 -- the type only: the token must never reach a log line
        logger.warning("review: could not hand the Claude token to session_id=%s (%s)", session_id, type(exc).__name__)
        raise HTTPException(
            status_code=503,
            detail=review_view.REVIEW_TEXT["reconnect_failed"].format(detail="could not hand your Claude token to the sandbox"),
        ) from None


async def _check_review_governance(row: dict[str, Any], body: ReviewActionRequest) -> str | None:
    """Who may take a governance review action (design spec 2026-10-04 §4, contract C8): verified
    against GitHub with the caller's OWN token (repo_governance -- never a login from the body).
    Writes nothing, and runs BEFORE the sandbox reconnect (R98), so a refused act never provisions.
    Returns the GitHub-verified login, or None for an action that is no governance act."""
    action = body.action_id
    governance = review_view.action_governance(action)
    if not governance:
        return None
    perms = await repo_governance.fetch_repo_permissions(row["owner"], row["repo"], body.github_token)
    repo_governance.require_write(
        perms, loosening=governance == "admin", what=review_view.REVIEW_TEXT["governance_what"][action],
        admin_detail=review_view.REVIEW_TEXT["governance_admin_detail"].get(action),
    )
    return perms.login


async def _apply_review_action(
    session_id: str, row: dict[str, Any], review: dict[str, Any], body: ReviewActionRequest, value: Any,
    login: str | None,
) -> Any:
    """The repository side of a review action (contract C8): what a governance act
    _check_review_governance verified records, written server-side after the sandbox reconnect
    succeeded and BEFORE the graph resumes (R98). The graph reads only what was recorded (DB,
    per-thread stores), never a claim in the resume value, which an AG-UI resume could forge.
    Returns the resume value to drive."""
    action, owner, repo = body.action_id, row["owner"], row["repo"]
    if action in ("posture_enforce", "posture_preserve"):
        posture = action.removeprefix("posture_")
        # Task 8's one decision write: 409 unless body.detected_fingerprint is the stored detection's (R27 --
        # the admin decides what this review showed; the gate recorded it when it opened, R12), 422 where
        # no decision applies (R11), and it records the one-time acknowledgment (R37) -- before any resume.
        await _decide_posture(
            owner, repo, posture=posture, reason=f"decided at the Tech Stack review (session {session_id})",
            decided_by=login, detected_fingerprint=body.detected_fingerprint,
        )
        value = {**value, "posture_decision": {"posture": posture, "decided_by": login}}  # logged only (R16)
    elif action == "acknowledge_posture":
        await _ack_posture(owner, repo, acknowledged_by=login)
    elif action == "acknowledge_auth_change":
        repo_auth_settings.set_auth_change_ack(
            session_id, {"acknowledged_by": login, "acknowledged_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        )
        logger.info("review: %s acknowledged a sign-in change for session_id=%s", login, session_id)
    elif action == "approve_access_loosening":
        # SPEC-01 / A27: the audit row first -- exactly the loosenings the admin saw -- and only then the
        # approval the Plan gate pops; a failed history write raises (5xx) with nothing approved.
        loosenings = (review.get("access_rules") or {}).get("loosenings") or []
        await repo_auth_settings.append_history(
            owner, repo, changed_by=login, section="access_loosening", before=None,
            after={"session_id": session_id, "loosenings": loosenings}, loosening=True,
        )
        repo_auth_settings.set_access_loosening_ack(session_id, {
            "acknowledged_by": login, "acknowledged_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "loosenings": loosenings,
        })
        logger.info("review: %s approved %d access loosening(s) for session_id=%s", login, len(loosenings), session_id)
    elif action == "keep_policy":
        kept = [item["key"] for item in (review.get("policy_conflicts") or {}).get("items") or []]
        logger.info("review: specification approved keeping the sign-in policy over %s (session_id=%s)", kept, session_id)
    if action == "update_setting":
        # graph.load_app_auth reads the repo's settings from the DB itself (R52); refreshing the
        # thread's stores (exactly as provision does) lets a loosening apply too -- the store's
        # headless override only ever wins when it is stricter -- and re-reads the personas.
        repo_auth_settings.set_for_thread(session_id, await repo_auth_settings.get_settings(owner, repo))
        repo_test_users.set_for_thread(session_id, await repo_test_users.get_users(owner, repo))
    return value


@router.post("/{session_id}/review", status_code=202)
async def post_review(session_id: str, body: ReviewActionRequest, request: Request) -> dict[str, Any]:
    """Resolves the open review: maps the action to the resume value graph.make_gate_node expects
    (review_view.resume_value), reconnects the session's sandbox if this process has none
    (_ensure_sandbox -- gate_node persists/signs with it, so never resume without one), and
    resumes the graph server-side (run_activity.start_resume, the same detached task an AG-UI run
    uses). 202: the run started -- attach to it to watch. 409: nothing open for that stage (or the
    open one isn't the review `body.review_id` names: a stale tab), or a run / another resolve
    already owns the thread (double click, second tab: never a second provision or resume). 400: an action this review doesn't offer or one missing its text. 503:
    the sandbox couldn't be reconnected -- nothing resumed, nothing recorded. 403: a governance action
    (review_view.action_governance) the caller's own GitHub permission doesn't allow -- checked before
    the reconnect, so nothing is provisioned or recorded either (R98)."""
    _check_shared_secret(request)
    row = await session_store.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    key = session_id.lower()
    if key in _REVIEW_RESOLVING:
        raise HTTPException(status_code=409, detail=review_view.REVIEW_TEXT["busy"])
    _REVIEW_RESOLVING.add(key)
    try:
        review = await _open_review(session_id, busy=run_activity.is_driving(session_id))
        # Before governance or any write: the act binds to the review it was taken on (its stage, and
        # its interrupt id when the client sent one), never to whatever review is open now.
        if not review["open"] or review["stage"] != body.stage or body.review_id not in (None, review["id"]):
            raise HTTPException(status_code=409, detail=f"no open review for stage {body.stage!r}")
        if review["blocked"]:
            raise HTTPException(status_code=409, detail=review["blocked"])
        try:
            value = review_view.resume_value(review, body.action_id, body.text)
        except review_view.ReviewActionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        # R98: who may act is checked before the reconnect; what the act records is written only
        # after it, so a 503 from _ensure_sandbox has applied nothing.
        login = await _check_review_governance(row, body)
        await _ensure_sandbox(session_id, row, body, request)
        await _use_actors_claude_token(session_id, row, body.github_id)
        value = await _apply_review_action(session_id, row, review, body, value, login)
        started = False
        try:
            started = run_activity.start_resume(session_id, value)
        finally:
            if not started and body.action_id == "acknowledge_auth_change":
                # R56: the acknowledgment belongs to THIS resume. One that never started (a run took
                # the thread during the reconnect) must not linger for a later approval of a draft
                # the admin never saw.
                repo_auth_settings.pop_auth_change_ack(session_id)
            elif not started and body.action_id == "approve_access_loosening":
                # R56, the Plan gate's admin approval alike; its history row stays (append-only).
                repo_auth_settings.pop_access_loosening_ack(session_id)
        if not started:
            raise HTTPException(status_code=409, detail=review_view.REVIEW_TEXT["busy"])
    finally:
        _REVIEW_RESOLVING.discard(key)
    logger.info("review resolved server-side: session_id=%s stage=%s action=%s", session_id, body.stage, body.action_id)
    return {"accepted": True, "stage": body.stage, "action_id": body.action_id}


@router.get("/{session_id}/stream", response_class=EventSourceResponse)
async def stream_session_row(session_id: str, _row: dict[str, Any] = Depends(_existing_session_for_stream)):
    """SSE tail of get_session_row above -- this is where run_activity.heartbeat's cross-process
    fix actually reaches the frontend fast: run_active/interrupted are recomputed every tick from
    the same _row_to_response logic the plain REST endpoint uses, just pushed instead of polled.
    """
    started = time.monotonic()
    last_payload: str | None = None
    container_alive = False
    tick = 0
    while True:
        row = await session_store.get_session(session_id)
        if row is None:
            yield ServerSentEvent(event="not_found", data={})
            return
        if tick % _SSE_CONTAINER_CHECK_EVERY == 0:
            container_alive = await _verified_container_alive(row["session_id"])
        # Skipped while a run is active: no gate is waiting on a human then, and a run's own
        # end flips run_active, which ships a fresh row (and review_id) on the next tick anyway.
        review_id = None if run_activity.is_active(row["session_id"]) else await _pending_interrupt_id(row["session_id"])
        response = await _row_to_response(row, container_alive=container_alive, review_id=review_id)
        payload = response.model_dump_json()
        if payload != last_payload:
            last_payload = payload
            yield ServerSentEvent(event="session", data=response)
        if row["status"] != "in_progress":
            yield ServerSentEvent(event="done", data={})
            return
        if time.monotonic() - started > _SSE_MAX_CONNECTION_SECONDS:
            # See stream_session_events' identical branch for why this is NOT 'done' -- the row
            # above is still in_progress; this only means the connection itself needs replacing.
            yield ServerSentEvent(event="reconnect", data={})
            return
        tick += 1
        await asyncio.sleep(_SSE_SESSION_POLL_SECONDS)


@router.delete("/{thread_id}")
async def terminate_session(thread_id: str, request: Request) -> ProvisionResponse:
    """Container-only teardown (WorkspaceHeader's "Stop container" button): the sandbox and its
    workspace volume are discarded, but the session's history row and its GitHub work branch are
    untouched -- resuming later just provisions a fresh sandbox onto the same branch. For "delete
    this session entirely," see delete_session_full below."""
    _check_shared_secret(request)
    # Stop the in-flight background graph task (run_activity.py's SSE disconnect fix) too, not
    # just the sandbox -- a pure-LLM node otherwise keeps running until its next tool call errors
    # against the now-gone container. False (nothing was running) is a normal outcome, not an error.
    run_activity.cancel_run(thread_id)
    provider = get_sandbox_provider()
    await provider.terminate(thread_id)
    # Explicit close discards the persistent workspace too (idle reaps deliberately keep it).
    await provider.discard_workspace(thread_id)
    registry.pop(thread_id)
    repo_auth_settings.pop_for_thread(thread_id)
    repo_test_users.pop_for_thread(thread_id)
    return ProvisionResponse(status="terminated")


class DeleteSessionRequest(BaseModel):
    """A session delete, with the caller's live GitHub token for deleting the remote branch (optional)."""
    # The CURRENT caller's live GitHub token, forwarded fresh per request -- git_ops._PUSH_TOKENS
    # is agent-restart-fragile by design and would silently no-op on exactly the old sessions a
    # user is most likely to be purging. Optional: an empty/absent token just skips the remote
    # branch delete (the session row is still removed -- this app's own bookkeeping shouldn't be
    # held hostage by a GitHub-side failure).
    github_token: str = ""


class DeleteSessionResponse(BaseModel):
    """The delete outcome and whether the remote branch was deleted."""
    status: str
    branch_deleted: bool


@router.post("/{thread_id}/delete", response_model=DeleteSessionResponse)
async def delete_session_full(thread_id: str, body: DeleteSessionRequest, request: Request) -> DeleteSessionResponse:
    """Full purge (SessionHistory's "Delete" button): stop the container if one is running,
    discard its workspace, delete the session's own GitHub work branch, and remove the history
    row so it no longer shows up in the list at all. Session-scoped teardown only -- never called
    for a session still in progress from the UI, but idempotent either way (every step here
    already tolerates an already-gone container/branch/row)."""
    _check_shared_secret(request)
    row = await session_store.get_session(thread_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")

    run_activity.cancel_run(thread_id)
    provider = get_sandbox_provider()
    await provider.terminate(thread_id)
    await provider.discard_workspace(thread_id)
    registry.pop(thread_id)
    repo_auth_settings.pop_for_thread(thread_id)
    repo_test_users.pop_for_thread(thread_id)

    branch_deleted = False
    if body.github_token:
        branch_deleted = await git_ops.delete_remote_branch(
            owner=row["owner"], repo=row["repo"], branch=row["work_branch"], token=body.github_token
        )

    # Part 2 Task 1 added dbo.run_events with a plain FK to dbo.sessions (no ON DELETE CASCADE) --
    # session_store.delete_session below 500s with a REFERENCE constraint violation for any
    # session that ever emitted a single real RunEvent (any sandboxed node run) without this,
    # found live via this exact endpoint during Task 14's end-to-end sweep. Must run before the
    # sessions row delete, same order run_event_store._demo()'s own cleanup already uses.
    await run_event_store.delete_events_by_session(thread_id)
    # Same FK story for dbo.verify_check_results (0022).
    await verify_check_store.delete_by_session(thread_id)
    # dbo.metrics_reports (0024) has no FK forcing this, but a purged session leaves no report behind.
    await metrics_report_store.delete_by_thread(thread_id)
    await session_store.delete_session(thread_id)
    # Durable checkpoints (src/checkpoint.py): drop this thread's rows so the checkpoint tables track
    # the session list instead of growing forever. Fail-soft inside, like every teardown step.
    await checkpoint.delete_thread_checkpoints(thread_id)
    return DeleteSessionResponse(status="deleted", branch_deleted=branch_deleted)


class SessionActionRequest(BaseModel):
    """Named actions only -- the frontend never sends shell. Adding an action = a new Literal
    member plus a handler branch below; anything else is rejected by validation before it runs."""

    action: Literal[
        "confirm-reopen", "rewind-to-stage", "targeted-fix", "reset-e2e", "recheck-tech-stack-boot",
    ]
    # "rewind-to-stage" only: the STAGES key to reset (and reset everything after) to, in pipeline
    # order. Ignored by every other action.
    stage_key: str | None = None


class SessionActionResponse(BaseModel):
    """The outcome of a session action; the tech-stack boot recheck also returns its fresh startable verdict."""
    ok: bool = True
    secret_count: int | None = None
    # Only "recheck-tech-stack-boot" reports these -- the B2 boot probe's fresh verdict, straight
    # back to the Tech Stack tab so it can update without waiting on a graph resume/live-state sync.
    startable: bool | None = None
    not_startable_reason: str | None = None


async def _rewind_to_stage(body: SessionActionRequest, thread_id: str) -> SessionActionResponse:
    """run_session_action's "rewind-to-stage" branch."""
    # "if and only if the workflow has failed or ready_to_merge is false" (user requirement,
    # root-caused 2026-09-12): a session's own durable current_stage/stages record proves
    # exactly which stages it actually reached; only those are ever valid rewind targets. Local
    # import: graph imports this module transitively (via main.py's wiring), so a module-level
    # import here risks a cycle -- same pattern this module already uses for session_store/
    # sandbox_registry access elsewhere in this file.
    from .graph import STAGES

    stage_keys = [s.key for s in STAGES]
    if body.stage_key not in stage_keys:
        raise HTTPException(status_code=422, detail="not a real pipeline stage")
    row = await session_store.get_session(thread_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    if row["status"] != "failed":
        raise HTTPException(
            status_code=409,
            detail="rewind is only available for a session that has failed or is not ready to merge",
        )
    current_stage = row.get("current_stage")
    target_reached = current_stage in stage_keys and stage_keys.index(body.stage_key) <= stage_keys.index(current_stage)
    if not target_reached:
        # Root-caused 2026-09-13 (user-reported: Minimal Code to Green showed "Approved" with
        # everything through Metrics & Exit also approved, yet rewinding to it 409'd): the
        # durable current_stage column can be STALER than what the run's own live checkpoint
        # already proves happened -- a later resume attempt that failed early (e.g. a rebuild
        # gate false-positive at r_ac_to_tests) can leave current_stage pointing at an EARLIER
        # stage than ones the run genuinely reached and approved before that resume. Same
        # "prefer live per-stage truth over the durable marker" principle this codebase already
        # applies elsewhere for this exact staleness class (SessionOverview.tsx's own boundary
        # computation) -- fall back to the live checkpoint's own per-stage status before
        # refusing outright.
        agent_state = await graph.aget_state({"configurable": {"thread_id": thread_id}})
        live_stages = (agent_state.values or {}).get("stages") or {}
        target_reached = (live_stages.get(body.stage_key) or {}).get("status") == "approved"
    if not target_reached:
        raise HTTPException(status_code=409, detail="this session never reached that stage")
    # confirm_reopen too: rewinding IS the explicit, informed confirmation (the user picked a
    # specific stage) -- without it, intake_node's own reopen guard would block this for a
    # finished-with-verdict thread (the primary case this feature exists for) exactly as it
    # blocks an un-confirmed plain reattach.
    registry.set_meta(thread_id, rewind_to_stage=body.stage_key, confirm_reopen=True)
    return SessionActionResponse(ok=True)


async def _arm_targeted_fix(thread_id: str) -> SessionActionResponse:
    """run_session_action's "targeted-fix" branch."""
    # Root-caused 2026-09-12 ("a way to remedy without starting over and wasting tokens"):
    # narrower than rewind-to-stage -- only ever valid for a session that finished the WHOLE
    # pipeline with a real, merge_ready=false verdict (never a genuine mid-pipeline crash,
    # which has no report verdict to seed a fix from at all). Purely additive on the
    # graph side (intake_node's own handling never resets anything but metrics-exit itself),
    # so this check is narrower than rewind-to-stage's, not looser.
    row = await session_store.get_session(thread_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    if row["status"] != "failed" or row.get("merge_ready") is not False:
        raise HTTPException(
            status_code=409,
            detail="targeted-fix is only available for a run that finished with a real, not-ready-to-merge verdict",
        )
    agent_state = await graph.aget_state({"configurable": {"thread_id": thread_id}})
    attempts = (agent_state.values or {}).get("targeted_fix_attempts", 0)
    if attempts >= config.TARGETED_FIX_MAX_ATTEMPTS:
        raise HTTPException(
            status_code=409,
            detail=f"targeted-fix has already been used {attempts}/{config.TARGETED_FIX_MAX_ATTEMPTS} times for this session",
        )
    # confirm_reopen: same reasoning as rewind-to-stage above -- without it intake_node's own
    # reopen guard blocks any resume of a finished-with-verdict thread.
    registry.set_meta(thread_id, targeted_fix=True, confirm_reopen=True)
    return SessionActionResponse(ok=True)


async def _arm_reset_e2e(thread_id: str) -> SessionActionResponse:
    """run_session_action's "reset-e2e" branch."""
    # Root-caused 2026-09-21 ("today the only lever to re-run e2e alone is
    # rewind-to-stage(remediation), which redoes 3 whole LLM-drafted stages"): narrower than
    # rewind-to-stage, purely a state reset (no LLM fix pass) that lets the graph's own
    # already-wired chain re-execute from remediation's rebuild placement onward. Validated
    # against is_finished_with_verdict rather than targeted-fix's narrower
    # `status == "failed"` check -- deliberately broader: a wrongly-*skipped* e2e can leave a
    # false merge_ready=true/completed row, and this lever needs to reach that case too. This
    # also means reset-e2e can be invoked against a run that completed for entirely legitimate
    # reasons; accepted as a known tradeoff (operator-invoked, not automatic, and the attempt
    # cap below bounds blast radius) rather than solved with extra heuristics here.
    row = await session_store.get_session(thread_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    if not session_store.is_finished_with_verdict(row):
        raise HTTPException(
            status_code=409,
            detail="reset-e2e is only available for a run that finished the pipeline (completed, or failed at exit)",
        )
    agent_state = await graph.aget_state({"configurable": {"thread_id": thread_id}})
    attempts = (agent_state.values or {}).get("e2e_reset_attempts", 0)
    if attempts >= config.AIDW_E2E_RESET_MAX_ATTEMPTS:
        raise HTTPException(
            status_code=409,
            detail=f"reset-e2e has already been used {attempts}/{config.AIDW_E2E_RESET_MAX_ATTEMPTS} times for this session",
        )
    # confirm_reopen: same reasoning as rewind-to-stage/targeted-fix above -- without it
    # intake_node's own reopen guard blocks any resume of a finished-with-verdict thread.
    registry.set_meta(thread_id, reset_e2e=True, confirm_reopen=True)
    return SessionActionResponse(ok=True)


@router.post("/{thread_id}/actions", response_model=SessionActionResponse)
async def run_session_action(thread_id: str, body: SessionActionRequest, request: Request) -> SessionActionResponse:
    """On-demand, frontend-initiated work against a live session.

    "confirm-reopen": the one-shot signal that graph.py's intake_node requires before it will let
    a fresh submission reopen an already-completed (merge_ready=true) thread -- set here, popped
    exactly once by intake_node (sandbox_registry.pop_meta_flag, same one-shot pattern as the
    existing `resume` flag). The frontend calls this immediately after the user explicitly
    confirms a "this session already merged, continue anyway?" prompt (RequirementsView.tsx), never
    automatically -- see graph.py's own `reopen_blocked` routing for why this must never fire from
    a stale tab's own reattach/resubmit logic."""
    _check_shared_secret(request)
    if body.action == "confirm-reopen":
        registry.set_meta(thread_id, confirm_reopen=True)
        return SessionActionResponse(ok=True)

    if body.action == "rewind-to-stage":
        return await _rewind_to_stage(body, thread_id)

    if body.action == "targeted-fix":
        return await _arm_targeted_fix(thread_id)

    if body.action == "reset-e2e":
        return await _arm_reset_e2e(thread_id)

    if body.action == "recheck-tech-stack-boot":
        # B2's caching-risk fix: a one-time startable verdict computed under a transient condition
        # (a missing secret not yet configured, a port collision on the sandbox at that moment, a
        # slow cold start past the timeout) would otherwise permanently disable e2e/App Health for
        # a repo that's actually fine, with no way back short of hand-editing the approved JSON.
        # Immediate, synchronous work against the live sandbox -- NOT like rewind-to-stage/targeted-fix/reset-e2e above: those set a meta flag for
        # the graph to act on at its own next resume because there's no other way to reach them,
        # but preflight_nodes.recheck_tech_stack_startability rewrites tech-stack.approved.json
        # directly, and draft_node's hydrate_from_repo_file (graph.py) re-reads that file fresh on
        # THIS thread's own next resume regardless -- see that function's own docstring -- so no
        # flag is needed to make the fix "stick" for a later run.
        # O3: it sweeps, boots and commits for minutes -- so it owns the thread while it does (its
        # own beat, which a run_headless started meanwhile is junior to), and it never does any of it
        # in a thread another process owns: beat first, then check (as O2 does), else a 409.
        async with run_activity.heartbeat(thread_id):
            if run_activity.driven_elsewhere(thread_id):
                raise run_activity.SandboxInUseElsewhere(thread_id)
            if registry.get(thread_id) is None:
                raise HTTPException(status_code=409, detail="no active sandbox for this session -- resume it first")
            updated = await preflight_nodes.recheck_tech_stack_startability(thread_id, get_sandbox_provider())
        if updated is None:
            raise HTTPException(status_code=404, detail="no tech-stack.approved.json recorded for this session yet")
        return SessionActionResponse(
            ok=True, startable=updated.get("startable"), not_startable_reason=updated.get("not_startable_reason")
        )


# --- per-repo application auth settings (settings page) ---------------------------------------


class RepoAuthSettingsResponse(BaseModel):
    """A repository's sign-in settings: auth mode and anonymous routes."""
    auth_mode: str
    anonymous_routes: list[str]


@repo_auth_settings_router.get("", response_model=RepoAuthSettingsResponse)
async def get_repo_auth_settings(request: Request, owner: str, repo: str) -> RepoAuthSettingsResponse:
    """GET a repository's sign-in settings."""
    _check_shared_secret(request)
    settings = await repo_auth_settings.get_settings(owner, repo)
    return RepoAuthSettingsResponse(**settings)


# --- the one repository access-settings write + posture decisions (contract C6) -----------------


def _role_rename_problems(stored: list[dict[str, str]], sent: list[Any]) -> list[str]:
    """R34: a saved role's `value` is fixed -- tokens and route guards use it. A save that drops a
    stored value and adds a new one under that role's display name is a rename, refused. The way to
    rename: add the new role, move its test users, then remove the old one (removing a role a test
    user still holds is role_problems' 422). An entry whose value isn't a string is role_problems'
    422, skipped here (R84). Pure."""
    stored_values = {r["value"] for r in stored}
    sent_roles = [r for r in sent if isinstance(r, dict) and isinstance(r.get("value"), str)]
    kept = {r["value"] for r in sent_roles}
    added = {
        str(r.get("display_name") or "").strip().lower(): r["value"]
        for r in sent_roles if r["value"] not in stored_values
    }
    return [
        f"role value {r['value']!r} can't be changed to {added[r['display_name'].strip().lower()]!r}: a saved "
        "role's value is fixed (tokens and route guards use it) -- add the new role, move its test users, "
        "then remove the old one"
        for r in stored if r["value"] not in kept and r["display_name"].strip().lower() in added
    ]


class RepoAccessSettingsPutRequest(BaseModel):
    """A save of a repository's access settings by a signed-in user: any of auth mode, anonymous routes,
    roles and test users (only the sections sent are written)."""
    owner: str
    repo: str
    # The signed-in user's GitHub token: repo_governance asks GitHub who they are and what they may
    # do. A body-supplied login is never identity.
    github_token: str
    # None = keep that section as stored (the tech-stack gate's "Add to catalog" sends roles only).
    auth_mode: str | None = None
    anonymous_routes: list[str] | None = None
    roles: list[dict[str, Any]] | None = None
    test_users: list[dict[str, Any]] | None = None


def _add_role_and_user_problems(
    before: dict[str, Any], body: RepoAccessSettingsPutRequest, users: Any, problems: list[str],
) -> list[str]:
    """put_repo_access_settings' role-catalog and test-user checks, appended to `problems`."""
    # The C4 rules (Task 1's role_problems: role values, display names, the description cap, test-user
    # roles drawn from the catalog). R42: a save that SENDS roles has the catalog it will store
    # checked, so a description over a since-lowered cap is this 422, never set_roles' ValueError (a
    # 500); a save without roles never writes the catalog, so its catalog lines don't count (G4-02).
    # Users: every one when this save sends users; on a roles-only save (the Tech Stack gate's "Add to
    # catalog") only those holding a role it REMOVES (R34) -- a stale Phase 0b role on a stored user
    # never blocks it (R41) or an auth-only save. Raw body roles: normalize_roles would drop a bad one
    # silently. A non-string value is never "kept" (R84: no unhashable crash; role_problems names it).
    raw_roles = before["roles"] if body.roles is None else body.roles
    if body.test_users is not None:
        checked_users = users
    else:
        removed = {r["value"] for r in before["roles"]} - {
            r["value"] for r in raw_roles if isinstance(r, dict) and isinstance(r.get("value"), str)
        }
        checked_users = [u for u in users if removed & set(u["roles"])]
    found = repo_auth_settings.role_problems(raw_roles, checked_users)
    # role_problems lists the catalog's own lines first, then the users' (settings_view slices the same way).
    problems += found if body.roles is not None else found[len(repo_auth_settings.role_problems(raw_roles)):]
    # R1 (Auth Phase 3b.1): the route-security prober's IdP accounts own the `aidw-probe` prefix, and
    # an IdP account's oid derives from its name -- a test user there would replace a prober account.
    if body.test_users is not None:
        problems += fake_idp.reserved_name_problems(users)
    if body.roles is not None:
        problems += _role_rename_problems(before["roles"], body.roles)
    return problems


def _sent_mode_and_routes(before: dict[str, Any], body: RepoAccessSettingsPutRequest) -> tuple[str, list[str]]:
    """put_repo_access_settings: the sign-in mode (422 unless one of AUTH_MODES) and the stripped,
    non-blank anonymous routes the save will hold -- each the stored one when the body didn't send it."""
    mode = before["auth_mode"] if body.auth_mode is None else body.auth_mode
    if mode not in repo_auth_settings.AUTH_MODES:
        raise HTTPException(status_code=422, detail=f"auth_mode must be one of {repo_auth_settings.AUTH_MODES}")
    routes = (
        before["anonymous_routes"] if body.anonymous_routes is None
        else [r.strip() for r in body.anonymous_routes if r.strip()]
    )
    return mode, routes


@repo_access_router.put("/repo-access-settings")
async def put_repo_access_settings(body: RepoAccessSettingsPutRequest, request: Request) -> dict[str, Any]:
    """Sign-in mode, anonymous-route allowlist, role catalog and test users in one validated write,
    in this order (R84, R54, R77):
    1. GitHub permissions -- a caller GitHub won't show the repo gets its 403 here, so the 422s
       below, which name stored test users and roles, only ever reach someone who can read the repo;
    2. read `before`, as late as possible (just before the checks and the writes);
    3. validate (422);
    4. push, plus admin when the change loosens (403);
    5. write ONLY the sections the body sent, each followed at once by its history row when it
       changed (changed_by = the GitHub login). A sent but unchanged section is still written: that
       persists a lazily derived role catalog and lazily assigned persona slugs.
    Answers with the Settings view model (settings_view) for the caller."""
    _check_shared_secret(request)
    owner, repo = body.owner, body.repo
    perms = await repo_governance.fetch_repo_permissions(owner, repo, body.github_token)
    # R54: evaluated left to right, so the mode/allowlist -- the section a push-only re-send could
    # use to undo an admin's concurrent tightening -- is read last, as close to the checks as possible.
    before: dict[str, Any] = {
        "roles": await repo_auth_settings.get_roles(owner, repo),
        "test_users": await repo_test_users.get_users(owner, repo),
        **await repo_auth_settings.get_settings(owner, repo),
    }
    mode, routes = _sent_mode_and_routes(before, body)
    # G4-04: patterns are checked only where they are kept. Under any other mode normalize() drops
    # them, so a pattern left in a textarea the page no longer shows never blocks the save.
    problems = [p for p in map(repo_auth_settings.pattern_problem, routes) if p] if mode == "anonymous_list" else []
    roles = before["roles"] if body.roles is None else repo_auth_settings.normalize_roles(body.roles)
    users = before["test_users"] if body.test_users is None else repo_test_users.normalize_users(body.test_users)
    problems = _add_role_and_user_problems(before, body, users, problems)
    if problems:
        raise HTTPException(status_code=422, detail="; ".join(problems))
    # R49 (G4-03): the one normaliser -- what is stored, diffed for history and returned is the same
    # route list (kept only under anonymous_list, de-duplicated). Never a hand clamp next to it.
    after: dict[str, Any] = {
        **repo_auth_settings.normalize({"auth_mode": mode, "anonymous_routes": routes}),
        "roles": roles, "test_users": users,
    }
    loosening = repo_auth_settings.loosens(before, after)
    repo_governance.require_write(perms, loosening=loosening, what="this repository's sign-in settings")

    async def history(*sections: str) -> None:
        """Appends one history row for each named section that changed; auth mode and anonymous routes carry the loosening flag."""
        for section in sections:
            if before[section] != after[section]:
                await repo_auth_settings.append_history(
                    owner, repo, changed_by=perms.login, section=section,
                    before=before[section], after=after[section],
                    loosening=loosening and section in ("auth_mode", "anonymous_routes"),
                )

    # ponytail: no compare-and-set. A save landing between this request's `before` read and its
    # writes is still overwritten in the sections THIS body sent -- that overwrite is checked for
    # loosening, and diffed for history, against the older `before`. Roles and test users it didn't
    # send are never touched; mode and allowlist are ONE upsert, so a body sending either re-saves
    # both (the unsent one from `before`). Each section is its own upsert, not one transaction: a
    # failure mid-way keeps the earlier sections and their history rows, and the 500 tells the caller
    # to re-save. A ROWVERSION compare-and-set (409) if it bites.
    if body.auth_mode is not None or body.anonymous_routes is not None:
        await repo_auth_settings.set_settings(owner, repo, after, updated_by=perms.login)
        await history("auth_mode", "anonymous_routes")
    if body.roles is not None:
        await repo_auth_settings.set_roles(owner, repo, roles)
        await history("roles")
    if body.test_users is not None:
        await repo_test_users.set_users(owner, repo, users, updated_by=perms.login)
        await history("test_users")
    return await settings_view.gather_settings_view(owner, repo, perms.login, perms=perms)


class RepoPostureDecisionRequest(BaseModel):
    """An admin's sign-in posture decision (enforce or preserve) for a repository."""
    owner: str
    repo: str
    github_token: str
    posture: Literal["enforce", "preserve"]
    reason: str = ""
    # R27: the fingerprint of the detection the admin was SHOWN (the Settings view / the Tech Stack
    # review carry it); a mismatch with what is stored now is a 409, never a decision about something else.
    detected_fingerprint: str


class RepoPostureDecisionResponse(BaseModel):
    """The stored posture decision."""
    posture_decision: dict[str, Any]


class RepoPostureAckRequest(BaseModel):
    """A push user's acknowledgment of a repository's sign-in posture rollout."""
    owner: str
    repo: str
    github_token: str


class RepoPostureAckResponse(BaseModel):
    """The stored acknowledgment."""
    posture_ack: dict[str, Any]


async def _ack_posture(owner: str, repo: str, *, acknowledged_by: str) -> dict[str, Any]:
    """THE one-time post-rollout posture acknowledgment write (spec §4/§12, R37), under the current
    access_policy.POLICY_VERSION, with its history row -- once: an acknowledgment already on record
    under this version is returned as is. Push-level: PUT /repo-posture-ack and the Tech Stack
    review's acknowledge_posture (Task 12) call it after their own check; _decide_posture calls it too
    (an admin's decision acknowledges)."""
    before = await repo_auth_settings.get_posture_ack(owner, repo)
    if (before or {}).get("policy_version") == access_policy.POLICY_VERSION:
        return before  # type: ignore[return-value] -- non-None here
    ack = await repo_auth_settings.set_posture_ack(
        owner, repo, acknowledged_by=acknowledged_by, policy_version=access_policy.POLICY_VERSION
    )
    await repo_auth_settings.append_history(
        owner, repo, changed_by=acknowledged_by, section="posture_ack", before=before, after=ack
    )
    return ack


async def _decide_posture(
    owner: str, repo: str, *, posture: str, reason: str, decided_by: str, detected_fingerprint: str | None,
) -> dict[str, Any]:
    """THE posture-decision write (contract C6's "same function"): PUT /repo-posture-decision and the
    Tech Stack review's admin actions (Task 12) both call it AFTER repo_governance verified the
    caller is a repo admin (ruling R5). 422 where no decision applies (R11): no detection yet, or one
    the table settles by itself (platform-scaffolded, no sign-in, single-tenant Entra, or mode none).
    409 unless `detected_fingerprint` -- what the admin was shown -- is the CURRENT stored detection's
    (R27). Bound to that fingerprint AND that detection's `seq` (R55), so it stops applying -- and is
    cleared (R26) -- once detection changes, for good: a detection that flips back gets a new seq.
    The write itself re-checks the seq in the same statement (set_posture_decision, R115), so a
    detection written after the read below is the same 409, with no history row and no
    acknowledgment. History row by the GitHub login; `loosening` when it relaxes what runs now.
    Deciding also records the one-time acknowledgment (_ack_posture, R37). The mode is the repo's DB
    setting, the same one graph.load_app_auth reads (R52), so this check and the Tech Stack review
    agree."""
    stale = (
        "the detected sign-in changed since this page was loaded -- reload to see what is detected now, "
        "then decide"
    )
    settings = await repo_auth_settings.get_settings(owner, repo)
    detected = await repo_auth_settings.get_detected_auth(owner, repo)
    if detected is None:
        raise HTTPException(status_code=422, detail=(
            "this repository's sign-in hasn't been detected yet -- the next run's Tech Stack step "
            "detects it, and an admin can decide then"
        ))
    if not access_policy.resolve_posture(settings["auth_mode"], detected, None)["decidable"]:
        raise HTTPException(status_code=422, detail=(
            "there is nothing to decide: this repository's sign-in setting and the detected sign-in "
            "already settle how sign-in is handled"
        ))
    fingerprint = config_inventory.detected_fingerprint(detected)
    if detected_fingerprint != fingerprint:
        raise HTTPException(status_code=409, detail=stale)
    before = await repo_auth_settings.get_posture_decision(owner, repo)
    current = access_policy.build_app_auth(settings, detected, before, [], False, access_policy.POLICY_VERSION)["posture"]
    decision = await repo_auth_settings.set_posture_decision(
        owner, repo, posture=posture, reason=reason, decided_by=decided_by, detected_fingerprint=fingerprint,
        detection_seq=detected.get("seq"),
    )
    if decision is None:  # R115: another detection landed between the read above and this write
        raise HTTPException(status_code=409, detail=stale)
    await repo_auth_settings.append_history(
        owner, repo, changed_by=decided_by, section="posture_decision", before=before, after=decision,
        loosening=access_policy.is_loosening_decision(current, posture),
    )
    await _ack_posture(owner, repo, acknowledged_by=decided_by)
    return decision


@repo_access_router.put("/repo-posture-decision", response_model=RepoPostureDecisionResponse)
async def put_repo_posture_decision(body: RepoPostureDecisionRequest, request: Request) -> RepoPostureDecisionResponse:
    """A repo admin's enforce/preserve decision for this repo's detected sign-in (contract C6).
    Ruling R5: an admin act whether it tightens or loosens (R17: its own 403 sentence)."""
    _check_shared_secret(request)
    perms = await repo_governance.fetch_repo_permissions(body.owner, body.repo, body.github_token)
    repo_governance.require_write(
        perms, loosening=True, what="the sign-in posture",
        admin_detail="Only a repository admin can decide whether this repository's sign-in is enforced or preserved",
    )
    decision = await _decide_posture(
        body.owner, body.repo, posture=body.posture, reason=body.reason, decided_by=perms.login,
        detected_fingerprint=body.detected_fingerprint,
    )
    return RepoPostureDecisionResponse(posture_decision=decision)


# The Next.js settings-view route forwards the caller's GitHub token in this header -- never in the URL,
# which access logs keep -- so the view can enable admin-only controls on GitHub's word.
GITHUB_TOKEN_HEADER = "x-aidw-github-token"


@repo_access_router.get("/repo-settings-view")
async def get_repo_settings_view(request: Request, owner: str, repo: str, user_login: str | None = None) -> dict[str, Any]:
    """The Settings page's whole view model (settings_view). `user_login` is accepted for older
    callers and ignored. With the caller's GitHub token (GITHUB_TOKEN_HEADER), GitHub says whether
    they are a repository admin; without it, or when GitHub can't say -- an error answer, GitHub
    down, or a malformed 200 -- the page still loads and the admin-only controls stay disabled
    (every save checks again anyway)."""
    _check_shared_secret(request)
    perms = None
    if token := request.headers.get(GITHUB_TOKEN_HEADER):
        try:
            perms = await repo_governance.fetch_repo_permissions(owner, repo, token)
        except Exception as exc:  # noqa: BLE001 -- any failure only means "not checked"; never a 500 for the page
            # The status or the exception's type only: never the token, nor a message that could quote it.
            logger.warning(
                "settings view for %s/%s: permission check failed (%s); admin-only controls stay disabled",
                owner, repo, getattr(exc, "status_code", None) or type(exc).__name__,
            )
    return await settings_view.gather_settings_view(owner, repo, user_login, perms=perms)


class RepoZapFiltersPutRequest(BaseModel):
    """A save of a repository's ZAP alert filters; untyped on purpose so the handler validates in its own words."""
    # Every field has a default and is untyped on purpose: FastAPI's own 422 echoes the request body.
    # The handler validates instead, in the server's own words.
    owner: Any = None
    repo: Any = None
    github_token: Any = None
    filters: Any = None


@repo_access_router.put("/repo-zap-filters")
async def put_repo_zap_filters(request: Request) -> dict[str, Any]:
    """A repo admin's security alert filters (ZAP design §6/§13): the whole list, `filters` =
    [{rule_id, path, reason}], in this order:
    1. GitHub permissions, then admin (403 with settings_view's sentence) -- adding or removing, a
       filter decides which security alerts block a merge;
    2. validate every row (422, repo_auth_settings.zap_filter_problems' sentences);
    3. read the stored list -- a corrupt one is a 500 with a sentence, never overwritten;
    4. store it (merge_zap_filters: unchanged rows keep who added them and when) with ONE
       `zap_filters` history row when it changed -- `loosening` when it filters an alert on a path it
       didn't before.
    Answers with the Settings view model for the caller."""
    _check_shared_secret(request)
    body = RepoZapFiltersPutRequest.model_validate(await _json_object(request))  # every field is Any: never fails
    _require_strings(body, "owner", "repo", "github_token")
    text = settings_view.SETTINGS_TEXT["zap_filters"]
    perms = await repo_governance.fetch_repo_permissions(body.owner, body.repo, body.github_token)
    repo_governance.require_write(perms, loosening=True, what="the security alert filters", admin_detail=text["admin_only"])
    problems = repo_auth_settings.zap_filter_problems(body.filters)
    if problems:
        raise HTTPException(status_code=422, detail="; ".join(problems))
    try:
        before = await repo_auth_settings.read_zap_filters(body.owner, body.repo)
    except repo_auth_settings.ZapFiltersUnreadable:
        raise HTTPException(status_code=500, detail=text["unreadable"]) from None
    after = repo_auth_settings.merge_zap_filters(
        before, body.filters, by=perms.login, at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    if after != before:
        # ponytail: no compare-and-set, as in put_repo_access_settings -- two admins saving at once, the later wins.
        await repo_auth_settings.set_zap_filters(body.owner, body.repo, after)
        filtered = {(r["rule_id"], r["path"]) for r in before}
        await repo_auth_settings.append_history(
            body.owner, body.repo, changed_by=perms.login, section="zap_filters", before=before, after=after,
            loosening=any((r["rule_id"], r["path"]) not in filtered for r in after),
        )
    return await settings_view.gather_settings_view(body.owner, body.repo, perms.login, perms=perms)


class RepoScanPolicyPutRequest(BaseModel):
    """A save of a repository's scan policy; untyped on purpose so the handler validates in its own words."""
    # Every field has a default and is untyped on purpose (as RepoZapFiltersPutRequest): the handler
    # validates in the server's own words.
    owner: Any = None
    repo: Any = None
    github_token: Any = None
    policy: Any = None


@repo_access_router.put("/repo-scan-policy")
async def put_repo_scan_policy(request: Request) -> dict[str, Any]:
    """A repo admin's scan policy (repo_scan_policy): the whole document `policy` = {version, scopes},
    in this order: GitHub permissions, then admin (403 with settings_view's sentence -- a scope removes
    findings from the health score); validate (422, repo_scan_policy.policy_problems' sentences,
    secrets and unknown tools refused); store the normalized document (an empty scopes list clears it).
    Answers with the Settings view model for the caller."""
    _check_shared_secret(request)
    body = RepoScanPolicyPutRequest.model_validate(await _json_object(request))  # every field is Any: never fails
    _require_strings(body, "owner", "repo", "github_token")
    text = settings_view.SETTINGS_TEXT["scan_policy"]
    perms = await repo_governance.fetch_repo_permissions(body.owner, body.repo, body.github_token)
    repo_governance.require_write(perms, loosening=True, what="the scan policy", admin_detail=text["admin_only"])
    problems = repo_scan_policy.policy_problems(body.policy)
    if problems:
        raise HTTPException(status_code=422, detail="; ".join(problems))
    # ponytail: no compare-and-set, as in put_repo_zap_filters -- two admins saving at once, the later wins.
    await repo_scan_policy.set_policy(body.owner, body.repo, body.policy, perms.login)
    return await settings_view.gather_settings_view(body.owner, body.repo, perms.login, perms=perms)


@repo_access_router.put("/repo-posture-ack", response_model=RepoPostureAckResponse)
async def put_repo_posture_ack(body: RepoPostureAckRequest, request: Request) -> RepoPostureAckResponse:
    """The one-time post-rollout acknowledgment from Repository Settings (R37): push-level, like the
    Tech Stack review's acknowledge_posture. Until it is given, a repo whose posture runs enforce or
    preserve holds its tech-stack approval (tech_stack.posture_decided) and headless exits 3."""
    _check_shared_secret(request)
    perms = await repo_governance.fetch_repo_permissions(body.owner, body.repo, body.github_token)
    repo_governance.require_write(perms, loosening=False, what="this repository's sign-in setting")
    return RepoPostureAckResponse(posture_ack=await _ack_posture(body.owner, body.repo, acknowledged_by=perms.login))


# --- per-user GitHub tokens (D14/R2) -------------------------------------------------------------


class GithubTokensRequest(BaseModel):
    """A user's GitHub access and refresh tokens with their expiry, stored for the agent's own refreshes."""
    github_id: str
    access_token: str
    refresh_token: str
    expires_at: int
    refresh_token_expires_at: int | None = None
    login: str | None = None


@github_tokens_router.post("", response_model=SessionActionResponse)
async def put_github_tokens(body: GithubTokensRequest, request: Request) -> SessionActionResponse:
    """The frontend forwards every pair it refreshes, so the agent's copy stays the live one (GitHub
    rotates the refresh token on each refresh). Write-only: tokens never come back out of the agent.
    A pair older than the stored one is ignored (github_tokens.store)."""
    _check_shared_secret(request)
    try:
        await github_tokens.store(
            body.github_id, access_token=body.access_token, refresh_token=body.refresh_token,
            expires_at=body.expires_at, refresh_token_expires_at=body.refresh_token_expires_at, login=body.login,
        )
    except secret_store.SecretStoreError as exc:
        raise HTTPException(status_code=502, detail=f"the secret store is not usable: {exc}") from None
    return SessionActionResponse()


# --- per-repo test config values (settings page) ----------------------------------------------


class RepoTestConfigResponse(BaseModel):
    """A repository's config entries (names and ordinary values; secret values never)."""
    entries: list[dict[str, Any]]


@repo_test_config_router.get("", response_model=RepoTestConfigResponse)
async def get_repo_test_config(request: Request, owner: str, repo: str) -> RepoTestConfigResponse:
    """GET a repository's config entries."""
    _check_shared_secret(request)
    return RepoTestConfigResponse(entries=await _stored_config(owner, repo))


class RepoTestConfigPutRequest(BaseModel):
    """A save of a repository's config list; untyped so FastAPI's 422 never echoes a secret value."""
    # Every field has a default and `entries` is untyped on purpose: FastAPI's own 422 echoes the
    # request body (a secret row's value included) in its error. The handler validates instead.
    owner: Any = None
    repo: Any = None
    github_token: Any = None
    entries: Any = None


async def _json_object(request: Request) -> dict[str, Any]:
    """The request's JSON body, which must be an object; otherwise a 422 in the server's own words
    (pydantic's would echo the body)."""
    try:
        raw = await request.json()
    except ValueError:
        raw = None
    if not isinstance(raw, dict):
        raise HTTPException(status_code=422, detail="send a JSON object")
    return raw


def _require_strings(body: BaseModel, *names: str) -> None:
    """Raises a 422 unless every named field of `body` is a non-empty string."""
    if not all(isinstance(getattr(body, n), str) and getattr(body, n) for n in names):
        raise HTTPException(status_code=422, detail=f"send {', '.join(names)} as non-empty strings")


async def _stored_config(owner: str, repo: str) -> list[dict[str, Any]]:
    """The saved list; a corrupt stored row is a 500 with a sentence, never an empty list that a save
    would then overwrite it with."""
    try:
        return await repo_test_config.get_config(owner, repo)
    except repo_test_config.ConfigUnreadable as exc:
        raise HTTPException(status_code=500, detail=f"{exc}: an operator needs to repair it before it can be read or changed") from None


def _reject_unsavable_config_keys(body: RepoTestConfigPutRequest) -> None:
    """put_repo_test_config's per-entry 422s: an unmappable, platform-managed, reserved or
    harness-set key, or a secret-like value typed into an ordinary field."""
    # Reject an un-mappable key loudly rather than let normalize_entries silently drop the user's
    # value later (the security boundary is the env name; the message names the offender).
    for entry in body.entries:
        key = str((entry or {}).get("key") or "").strip()
        if not key:
            continue
        env_name = sandbox_env.config_key_to_env(key)
        if not sandbox_env.ENV_NAME_RE.fullmatch(env_name):
            raise HTTPException(status_code=422, detail=f"config key {key!r} does not map to a valid env var name")
        value = str((entry or {}).get("value") or "").strip()
        _reject_platform_value(key, env_name, value)
        _reject_plain_secret(entry, key, env_name, value)


def _reject_platform_value(key: str, env_name: str, value: str) -> None:
    """_reject_unsavable_config_keys: a 422 for a value sent on a key the platform sets itself (a
    sign-in identity setting, a reserved name, a test-harness name). An empty row still saves."""
    # Ruling R3 (spec §2/§11): identity settings belong to the platform's simulated Entra sign-in.
    # A value is refused loudly; the empty row the tech-stack scan detects still saves.
    if sandbox_env.is_platform_identity_env(env_name) and value:
        raise HTTPException(
            status_code=422,
            detail=(
                f"config key {key!r} is managed by the platform's sign-in: Entra sign-in is simulated "
                "during tests, so the platform sets it -- leave its value empty"
            ),
        )
    # A reserved key the user actually tried to set is a loud 422; an empty, auto-detected row
    # (e.g. NODE_ENV the code scan found) is silently dropped by normalize_entries instead, so
    # an old detected row can never make the whole page unsaveable.
    if sandbox_env.is_reserved_env_name(env_name) and value:
        raise HTTPException(
            status_code=422,
            detail=(
                f"config key {key!r} is reserved: it would change how the app boots or which "
                "certificates it trusts, so the platform controls it"
            ),
        )
    # Likewise a name the platform's test harness sets for every e2e run (normalize_entries drops
    # an empty detected one).
    if config_names.is_platform_harness_env(env_name) and value:
        raise HTTPException(
            status_code=422,
            detail=f"config key {key!r} is set by the platform's test harness at every e2e run or app boot, so it is never stored here",
        )


def _reject_plain_secret(entry: Any, key: str, env_name: str, value: str) -> None:
    """_reject_unsavable_config_keys: a 422 for a secret-like key's value typed into an ordinary
    (non-secret) field."""
    # C4: a secret-like name is always a secret. Its value typed into an ordinary field is refused
    # (never stored, never echoed); a blank ordinary row just becomes a secret.
    if value and not (entry or {}).get("secret") and config_names.is_secret_like(env_name) \
            and not sandbox_env.is_platform_identity_env(env_name):
        raise HTTPException(
            status_code=422,
            detail=(
                f"config key {key!r} looks like a secret, so it is always stored as one: mark it "
                "secret, save, then set its value in the secret field"
            ),
        )


def _row_changes(row: dict[str, Any], edit: dict[str, Any], *, confirmed: bool) -> bool:
    """_merged_config: whether a sent row edits the stored `row`, or confirms its open AI proposal."""
    return bool(any(row[k] != v for k, v in edit.items()) or (confirmed and row["proposed"]))


def _merged_config(
    stored: list[dict[str, Any]], entries: list[dict[str, Any]], login: str,
) -> tuple[list[dict[str, Any]], list[str]]:
    """put_repo_test_config: (the stored list with the sent rows upserted, normalized; the env names
    of rows the save turns from secret to ordinary)."""
    index = {sandbox_env.config_key_to_env(e["key"]).lower(): i for i, e in enumerate(stored)}
    merged = [dict(e) for e in stored]
    no_longer_secret: list[str] = []
    # I1: a row sent with `confirm_proposed: true` is a person confirming the AI-proposed value as it
    # stands -- a person edit like any other (normalize_entries keeps no such field, so read it here).
    confirming = {
        sandbox_env.config_key_to_env(str(e.get("key") or "").strip()).lower()
        for e in entries if e.get("confirm_proposed") is True
    }
    # Upsert only: a row left out is kept -- removing one is DELETE /entry, with its confirmation (C3).
    # From the body only key, value, kind, required-at-startup and a confirm count; origin and the rest
    # are the server's. normalize_entries has already dropped any value sent on a secret row and applied C4.
    for sent in repo_test_config.normalize_entries(entries):
        env_name = sandbox_env.config_key_to_env(sent["key"])
        if sandbox_env.is_platform_identity_env(env_name):
            continue  # a sign-in row is the platform's (managed): a person neither adds nor edits one
        edit = {k: sent[k] for k in ("value", "secret", "required_at_startup")}
        i = index.get(env_name.lower())
        if i is None:
            merged.append({"key": sent["key"], **edit, "source": "user", "added_by": login, "updated_by": login})
        elif _row_changes(merged[i], edit, confirmed=env_name.lower() in confirming):
            if merged[i]["secret"] and not edit["secret"]:
                no_longer_secret.append(env_name)
            # A person's edit or confirm makes the entry theirs (C5) and ends any AI proposal.
            merged[i] = {**merged[i], **edit, "updated_by": login, "proposed": False}
    merged = repo_test_config.normalize_entries(merged)
    return merged, no_longer_secret


@repo_test_config_router.put("", response_model=RepoTestConfigResponse)
async def put_repo_test_config(request: Request) -> RepoTestConfigResponse:
    """PUT a repository's config list: validates every entry, ignores values sent on secret rows, writes
    only for a user with push access, and records a history row per change."""
    _check_shared_secret(request)
    body = RepoTestConfigPutRequest.model_validate(await _json_object(request))  # every field is Any: never fails
    _require_strings(body, "owner", "repo", "github_token")
    if body.entries is None:
        body.entries = []
    if not (isinstance(body.entries, list) and all(isinstance(e, dict) for e in body.entries)):
        raise HTTPException(status_code=422, detail="send entries as a list of objects")
    _reject_unsavable_config_keys(body)
    perms = await repo_governance.fetch_repo_permissions(body.owner, body.repo, body.github_token)
    repo_governance.require_write(perms, loosening=False, what="the app configuration")
    stored = await _stored_config(body.owner, body.repo)
    merged, no_longer_secret = _merged_config(stored, body.entries, perms.login)
    if merged != stored:
        # The stored value goes first: a failure after it leaves a secret row "not set", never an
        # ordinary row with a stale secret behind it.
        for env_name in no_longer_secret:
            await config_secrets.clear_secret(body.owner, body.repo, env_name, set_by=perms.login)
        await repo_test_config.set_config(body.owner, body.repo, merged, updated_by=perms.login)
        before, after = repo_test_config.history_summary(stored), repo_test_config.history_summary(merged)
        if before != after:
            await repo_auth_settings.append_history(
                body.owner, body.repo, changed_by=perms.login, section="config", before=before, after=after,
            )
    return RepoTestConfigResponse(entries=await _stored_config(body.owner, body.repo))


class RepoConfigSecretPutRequest(BaseModel):
    """A write of one secret config value; untyped so FastAPI's 422 never echoes the value."""
    # Every field has a default and `value` is untyped on purpose: FastAPI's own 422 would echo the
    # request body -- the secret value included -- back in its error. The handler validates instead.
    owner: Any = None
    repo: Any = None
    github_token: Any = None
    env_name: Any = None
    value: Any = None  # a string sets the secret; null clears it


class RepoConfigSecretResponse(BaseModel):
    """Whether the secret is set (the value is never returned)."""
    set: bool


@repo_test_config_router.put("/secret", response_model=RepoConfigSecretResponse)
async def put_repo_config_secret(request: Request) -> RepoConfigSecretResponse:
    """Set (a string) or clear (null) one secret's value. Write-only: the answer is whether it is now
    set, never the value. Only an entry already in the list as a secret takes one (ruling P5)."""
    _check_shared_secret(request)
    body = RepoConfigSecretPutRequest.model_validate(await _json_object(request))  # every field is Any: never fails
    _require_strings(body, "owner", "repo", "github_token", "env_name")
    perms = await repo_governance.fetch_repo_permissions(body.owner, body.repo, body.github_token)
    repo_governance.require_write(perms, loosening=False, what="the app configuration")
    if "value" not in body.model_fields_set or not (body.value is None or (isinstance(body.value, str) and body.value)):
        raise HTTPException(status_code=422, detail="send the secret's value as a non-empty string, or null to clear it")
    entries = await _stored_config(body.owner, body.repo)
    stored_entry = next(
        (e for e in entries if e["secret"] and sandbox_env.config_key_to_env(e["key"]).lower() == body.env_name.lower()), None,
    )  # names match case-insensitively; act on the stored spelling
    if stored_entry is None:
        raise HTTPException(
            status_code=422,
            detail=f"{body.env_name!r} is not a secret in the saved list: add it as a secret and save, then set its value",
        )
    stored_name = sandbox_env.config_key_to_env(stored_entry["key"])
    if body.value is None:
        await config_secrets.clear_secret(body.owner, body.repo, stored_name, set_by=perms.login)
        return RepoConfigSecretResponse(set=False)
    try:
        await config_secrets.set_secret(body.owner, body.repo, stored_name, body.value, set_by=perms.login)
    except config_secrets.ConfigSecretsUnavailable:
        raise HTTPException(
            status_code=503,
            detail=(
                "Secrets can't be stored right now: the platform's encryption key for config secrets is "
                "missing or invalid. Ask the platform's operator to configure it, then try again."
            ),
        ) from None
    return RepoConfigSecretResponse(set=True)


class RepoConfigEntryDeleteRequest(BaseModel):
    """A delete of one config entry, confirmed by its name."""
    owner: str
    repo: str
    github_token: str
    env_name: str
    confirm: str = ""


@repo_test_config_router.delete("/entry", response_model=RepoTestConfigResponse)
async def delete_repo_config_entry(body: RepoConfigEntryDeleteRequest, request: Request) -> RepoTestConfigResponse:
    """Remove one entry (C3): `confirm` must be exactly repo_test_config.delete_confirmation -- its name,
    or "delete NAME" for a secret, whose stored value is cleared too and can't be recovered."""
    _check_shared_secret(request)
    perms = await repo_governance.fetch_repo_permissions(body.owner, body.repo, body.github_token)
    repo_governance.require_write(perms, loosening=False, what="the app configuration")
    stored = await _stored_config(body.owner, body.repo)
    entry = next((e for e in stored if sandbox_env.config_key_to_env(e["key"]).lower() == body.env_name.lower()), None)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"{body.env_name!r} is not in this repository's app configuration")
    stored_name = sandbox_env.config_key_to_env(entry["key"])  # act on the stored spelling
    if sandbox_env.is_platform_identity_env(stored_name):
        raise HTTPException(
            status_code=422,
            detail=f"{stored_name!r} is a sign-in setting the platform manages, so it can't be removed",
        )
    expected = repo_test_config.delete_confirmation(stored_name, secret=entry["secret"])
    if body.confirm != expected:
        raise HTTPException(status_code=400, detail=f"to remove {stored_name!r}, type {expected!r} exactly")
    if entry["secret"]:
        await config_secrets.clear_secret(body.owner, body.repo, stored_name, set_by=perms.login)
    remaining = [e for e in stored if e is not entry]
    await repo_test_config.set_config(body.owner, body.repo, remaining, updated_by=perms.login)
    await repo_auth_settings.append_history(
        body.owner, body.repo, changed_by=perms.login, section="config",
        before=repo_test_config.history_summary(stored), after=repo_test_config.history_summary(remaining),
    )
    return RepoTestConfigResponse(entries=await _stored_config(body.owner, body.repo))


# --- per-repo DESIGN.md override (settings page) -----------------------------------------------


class RepoDesignSettingsResponse(BaseModel):
    """A repository's DESIGN.md override, what the scaffold will actually seed, and their previews."""
    # This repo's own override, or None if it has none (falls back to the org default).
    repo_design_md: str | None
    # What preflight_nodes.scaffold_finalize_node will actually seed into the repo: repo_design_md
    # if set, else the org-wide default, else None (today's per-repo reverse-engineered behavior).
    effective_design_md: str | None
    source: Literal["repo", "org_default", "none"]
    tokens_detected: bool
    # Server-built view model (repo_design_settings.design_preview), None when there is no design.
    preview: dict | None = None


def _design_preview(text: str | None) -> dict | None:
    """The preview of a DESIGN.md text, or None for empty text."""
    if not text or not text.strip():
        return None
    return repo_design_settings.design_preview(repo_design_settings.parse_design_md(text))


def _reject_design_errors(text: str | None) -> None:
    """422 {"detail": {"errors", "warnings"}} for a non-blank value that fails lint; blank clears."""
    if not text or not text.strip():
        return
    doc = repo_design_settings.parse_design_md(text)
    if doc.errors:
        raise HTTPException(status_code=422, detail={"errors": doc.errors, "warnings": doc.warnings})


@repo_design_settings_router.get("", response_model=RepoDesignSettingsResponse)
async def get_repo_design_settings(request: Request, owner: str, repo: str) -> RepoDesignSettingsResponse:
    """GET a repository's design settings: its override and the effective DESIGN.md."""
    _check_shared_secret(request)
    repo_value = await repo_design_settings.get_design_md(owner, repo)
    effective = await repo_design_settings.get_effective_design_md(owner, repo)
    return RepoDesignSettingsResponse(
        repo_design_md=repo_value,
        effective_design_md=effective.content,
        source=effective.source,
        tokens_detected=repo_design_settings.has_parseable_tokens(effective.content),
        preview=_design_preview(effective.content),
    )


class RepoDesignSettingsPutRequest(BaseModel):
    """A save of a repository's DESIGN.md override (None or blank clears it)."""
    owner: str
    repo: str
    github_token: str
    design_md: str | None = None  # None or blank clears the override, falling back to the org default


@repo_design_settings_router.put("", response_model=RepoDesignSettingsResponse)
async def put_repo_design_settings(body: RepoDesignSettingsPutRequest, request: Request) -> RepoDesignSettingsResponse:
    """PUT a repository's DESIGN.md override for a user with push access, rejecting a document with errors."""
    _check_shared_secret(request)
    perms = await repo_governance.fetch_repo_permissions(body.owner, body.repo, body.github_token)
    repo_governance.require_write(perms, loosening=False, what="the design system override")
    _reject_design_errors(body.design_md)
    await repo_design_settings.set_design_md(body.owner, body.repo, body.design_md, perms.login)
    repo_value = await repo_design_settings.get_design_md(body.owner, body.repo)
    effective = await repo_design_settings.get_effective_design_md(body.owner, body.repo)
    return RepoDesignSettingsResponse(
        repo_design_md=repo_value,
        effective_design_md=effective.content,
        source=effective.source,
        tokens_detected=repo_design_settings.has_parseable_tokens(effective.content),
        preview=_design_preview(effective.content),
    )


# --- per-repo test users (settings page) ------------------------------------------------------


class RepoTestUsersResponse(BaseModel):
    """A repository's test users."""
    users: list[dict[str, Any]]


@repo_test_users_router.get("", response_model=RepoTestUsersResponse)
async def get_repo_test_users(request: Request, owner: str, repo: str) -> RepoTestUsersResponse:
    """GET a repository's test users."""
    _check_shared_secret(request)
    return RepoTestUsersResponse(users=await repo_test_users.get_users(owner, repo))


# --- org-wide coding-agent provider settings (settings page, Part 4) --------------------------


class OrgSettingsResponse(BaseModel):
    """Never carries the credential value itself -- write-only once saved (Part 4 Spec's own
    explicit gap resolution), matching VaultConfigResponse's own convention above. The only signal
    the Settings UI gets about the credential is `credential_configured`."""

    provider: str
    credential_configured: bool
    session_ready: bool
    updated_at: datetime | None
    updated_by: str | None
    # Migration 0011: "owner/repo" of the TOOL's own support repo for failed-run issues. None =
    # not configured; the frontend's support-issue action refuses and points at this settings page.
    support_repo: str | None = None
    # Migration 0017: deployment-wide default DESIGN.md. None = no default set. A repo without its
    # own override (repo_design_settings_router below) falls back to this value.
    design_md: str | None = None
    # Server-built preview of design_md (design_preview), None when no default is set.
    preview: dict | None = None
    # Migration 0019: org-wide extra gitleaks allowlist entries (repo_scan.py's
    # org_gitleaks_allowlist/_build_gitleaks_command). None = no override, today's exact behavior.
    gitleaks_extra_stopwords: str | None = None
    gitleaks_extra_allow_paths: str | None = None
    # The "License and seats" section, a ready-to-paint view model (seats.license_view): rows of
    # {label, value, tone}, an optional notice, the seat export's formats.
    license: dict | None = None


# I-1 (lazy version, whole-branch review): re-probing a saved credential on every settings-page
# load or session provision would add real latency/cost to a hot path for a check that changes
# rarely -- an hour-old "still valid" answer is plenty fresh for a banner. Not a scheduler either
# (new machinery for a once-an-hour check) -- just a staleness gate in front of the SAME probe
# _probe_provider_credential already runs at save time, folded into the one place that already
# computes session_ready.
_VALIDATION_STALENESS = timedelta(hours=1)


async def _maybe_reprobe_credential(settings: org_settings.OrgSettings) -> bool | None:
    """I-1: re-run the save-time probe against the CURRENTLY saved credential when it's never been
    checked or the check is over an hour old, and persist the result -- so a credential that was
    valid at save time but got revoked/rotated later actually flips session_ready to False instead
    of staying silently green forever (Spec Verification 10).

    Returns None when there's nothing to (re)probe: no credential saved (env-var-only deployment --
    those were never probed at save time either, see put_org_settings_endpoint).
    Otherwise returns the freshly-observed (or still-fresh-enough cached) ok/not-ok.

    C-B fix round (whole-branch review Critical, proved by execution): a failure while re-probing
    is NOT uniformly "not ok". _probe_provider_credential distinguishes a DEFINITIVE rejection (the
    provider's own 403, or a refused subscription token's 422 -- both mean the credential is genuinely bad)
    from a transport-class failure (502 -- a network blip, or the vault being briefly unreachable,
    which proves nothing about the credential itself). Only the former persists ok=False; the
    latter logs and returns the PREVIOUS verdict unchanged, without writing a fresh timestamp --
    the old code's blanket `except Exception: ok = False` conflated the two, so one transient
    network hiccup could persist a perfectly good credential as invalid for a full hour (this
    function's own staleness window), with no way to force an earlier recheck since the timestamp
    it also stamped looked exactly as fresh as a real rejection would have.
    """
    if settings.credential_secret_name is None:
        return None
    if settings.last_validated_at is not None and (
        datetime.utcnow() - settings.last_validated_at < _VALIDATION_STALENESS
    ):
        return settings.last_validation_ok

    try:
        value = await secret_store.get_org_credential(settings.credential_secret_name)
        await _probe_provider_credential(settings.provider, value)
    except HTTPException as exc:
        if exc.status_code in (403, 422):
            # Definitive: the provider (or our own subscription-token refusal) actively rejected it.
            logger.warning("org credential re-validation: definitively rejected (I-1): %s", exc.detail)
            await org_settings.record_validation_result(False)
            return False
        # Transport-class (502, from _probe_provider_credential's own httpx.HTTPError catch) --
        # can't tell whether the credential is actually bad. Preserve the prior verdict/timestamp
        # rather than overwrite it, so the NEXT call retries immediately instead of waiting out a
        # falsely-fresh hour.
        logger.warning(
            "org credential re-validation: could not reach the provider (I-1) -- preserving the "
            "last known verdict rather than overwriting it: %s", exc.detail,
        )
        return settings.last_validation_ok
    except Exception:
        # Anything else (e.g. the vault fetch itself failing) is the same "can't tell" case as a
        # transport failure above, not a definitive rejection -- same treatment.
        logger.warning(
            "org credential re-validation: unexpected failure (I-1) -- preserving the last known "
            "verdict rather than overwriting it",
            exc_info=True,
        )
        return settings.last_validation_ok

    await org_settings.record_validation_result(True)
    return True


async def org_session_ready(settings: org_settings.OrgSettings | None) -> bool:
    """Whether a session would get a working ORG credential right now (no personal token counted): the
    same resolution provisioning uses, plus the periodic re-probe of a saved credential. Fails closed."""
    try:
        session_ready = bool(await chat_model.get_runtime_auth_token())
    except Exception:
        logger.warning("get_runtime_auth_token() failed while checking session readiness", exc_info=True)
        return False
    if session_ready and settings is not None and await _maybe_reprobe_credential(settings) is False:
        return False
    return session_ready


async def _org_settings_response() -> OrgSettingsResponse:
    """Shared GET/PUT response builder -- always a fresh, uncached DB read. The TTL cache lives
    one layer up (chat_model.get_provider(), config.PROVIDER_CACHE_TTL_SECONDS) for in-flight
    session dispatch, where up to 30s of staleness is fine; this settings-management surface must show a
    just-saved change back immediately, so it reads org_settings directly rather than going
    through that cache.

    session_ready (whole-branch review Important finding): whether a session provisioned right
    now would actually get a usable credential, computed by calling the SAME function real
    provisioning calls (chat_model.get_runtime_auth_token()) rather than re-deriving that logic
    here a second time. This is deliberately a DIFFERENT signal from credential_configured -- a
    fresh deployment with no vault credential saved but a valid ANTHROPIC_API_KEY/GITHUB_TOKEN env
    var is credential_configured=False but session_ready=True, and the settings-checks.ts banner
    (Task 8) should key off THIS field, not credential_configured, to avoid a permanent false
    alarm on every env-var-only deployment. A raised exception here (e.g. a configured vault
    credential whose vault is currently unreachable) means sessions genuinely cannot run right
    now -- fails closed to False, the same posture as this module's other credential checks.

    I-1: session_ready now also folds in _maybe_reprobe_credential's periodic re-validation, not
    just the plain non-emptiness check -- a revoked vault-stored api_key credential flips
    session_ready to False here even though get_runtime_auth_token() still happily returns its
    (stale, now-rejected) string value.
    """
    settings = await org_settings.get_org_settings()
    session_ready = await org_session_ready(settings)

    if settings is None:
        # Fresh deployment, nobody has saved a setting yet -- the exact same env-var fallback
        # chat_model.get_provider() itself falls back to, so this page's "active provider" can
        # never disagree with what a real session would actually run under.
        return OrgSettingsResponse(
            provider=chat_model.env_fallback_provider(),
            credential_configured=False,
            session_ready=session_ready,
            updated_at=None,
            updated_by=None,
            license=await seats.current_view(),
        )
    return OrgSettingsResponse(
        provider=settings.provider,
        credential_configured=settings.credential_secret_name is not None,
        session_ready=session_ready,
        updated_at=settings.updated_at,
        updated_by=settings.updated_by,
        support_repo=settings.support_repo,
        design_md=settings.design_md,
        preview=_design_preview(settings.design_md),
        gitleaks_extra_stopwords=settings.gitleaks_extra_stopwords,
        gitleaks_extra_allow_paths=settings.gitleaks_extra_allow_paths,
        license=await seats.current_view(),
    )


@org_settings_router.get("", response_model=OrgSettingsResponse)
async def get_org_settings_endpoint(request: Request) -> OrgSettingsResponse:
    """GET the organisation settings."""
    _check_shared_secret(request)
    return await _org_settings_response()


class LicenseStatusResponse(BaseModel):
    """What every page shows (the root layout): `banner` = the evaluation-mode text (None when
    licensed or a free use is declared), `footer` = "Licensed to <licensee>" or the declared free use
    (None in evaluation). Copy from license.py."""

    banner: str | None
    footer: str | None


@org_settings_router.get("/license-status", response_model=LicenseStatusResponse)
async def get_license_status_endpoint(request: Request) -> LicenseStatusResponse:
    """Not admin-only: every page paints it. No licensee data beyond the footer line itself."""
    _check_shared_secret(request)
    status = license.current_status()
    return LicenseStatusResponse(banner=status["banner"], footer=status["footer"])


@org_settings_router.get("/seat-export")
async def get_seat_export_endpoint(request: Request, format: str = "csv") -> Response:  # noqa: A002 -- the query name
    """Each month's seat count for the annual certification of the highest month (CSV or JSON). No
    user ids. Admin-only at the frontend route, like every org setting."""
    _check_shared_secret(request)
    try:
        media_type, body = seats.export(await seats.monthly_counts(), license.current_status(), format)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return Response(content=body, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="seat-usage.{format}"'})


# Deliberately loose (no GitHub-exact grammar): this is a pointer the issue-filing route hands to
# the GitHub API, which is the real validator -- the regex only blocks obvious junk and path tricks.
_SUPPORT_REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$")


class SupportRepoPutRequest(BaseModel):
    """A save of the support repository setting (None or blank clears it)."""
    support_repo: str | None = None  # None or blank clears the setting
    updated_by: str


@org_settings_router.put("/support-repo", response_model=OrgSettingsResponse)
async def put_support_repo_endpoint(body: SupportRepoPutRequest, request: Request) -> OrgSettingsResponse:
    """Own endpoint rather than a field on put_org_settings_endpoint: that PUT's contract is
    provider+credential (with probe side effects); the support repo is an unrelated pointer and
    must be savable without re-submitting or re-probing a credential."""
    _check_shared_secret(request)
    value = (body.support_repo or "").strip() or None
    if value is not None and not _SUPPORT_REPO_RE.match(value):
        raise HTTPException(status_code=400, detail='support_repo must be "owner/repo"')
    await org_settings.set_support_repo(value, body.updated_by, fallback_provider=chat_model.env_fallback_provider())
    return await _org_settings_response()


class OrgDesignMdPutRequest(BaseModel):
    """A save of the org-wide default DESIGN.md (None or blank clears it)."""
    design_md: str | None = None  # None or blank clears the org-wide default
    updated_by: str


class OrgDesignMdPutResponse(OrgSettingsResponse):
    """The org settings after a DESIGN.md save, plus whether the token gate has tokens to check against."""
    # Informational only -- never blocks the save. False means the deterministic token gate
    # (gates/design_tokens_gate.py) has nothing to check against yet: a prose-only brand doc or a
    # seed-mode placeholder still works for the two LLM-level enforcement layers.
    tokens_detected: bool


@org_settings_router.put("/design-md", response_model=OrgDesignMdPutResponse)
async def put_org_design_md_endpoint(body: OrgDesignMdPutRequest, request: Request) -> OrgDesignMdPutResponse:
    """Own endpoint, same reasoning as put_support_repo_endpoint: this is an unrelated pointer, not
    part of put_org_settings_endpoint's provider+credential contract."""
    _check_shared_secret(request)
    _reject_design_errors(body.design_md)
    await org_settings.set_design_md(body.design_md, body.updated_by, fallback_provider=chat_model.env_fallback_provider())
    base = await _org_settings_response()
    return OrgDesignMdPutResponse(
        **base.model_dump(), tokens_detected=repo_design_settings.has_parseable_tokens(body.design_md),
    )


class OrgGitleaksAllowlistPutRequest(BaseModel):
    """A save of the org-wide gitleaks allowlist additions (blank clears them)."""
    # Both None/blank clear the setting -- one field, one line per entry, same convention as
    # design_md's own blank-clears-it treatment.
    gitleaks_extra_stopwords: str | None = None
    gitleaks_extra_allow_paths: str | None = None
    updated_by: str


@org_settings_router.put("/gitleaks-allowlist", response_model=OrgSettingsResponse)
async def put_org_gitleaks_allowlist_endpoint(body: OrgGitleaksAllowlistPutRequest, request: Request) -> OrgSettingsResponse:
    """Own endpoint, same reasoning as put_support_repo_endpoint/put_org_design_md_endpoint: an
    unrelated pointer, not part of put_org_settings_endpoint's provider+credential contract."""
    _check_shared_secret(request)
    try:
        await org_settings.set_gitleaks_allowlist(
            body.gitleaks_extra_stopwords, body.gitleaks_extra_allow_paths, body.updated_by,
            fallback_provider=chat_model.env_fallback_provider(),
        )
    except org_settings.GitleaksAllowlistError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return await _org_settings_response()


class OrgSettingsPutRequest(BaseModel):
    """A save of the org's model provider and, when sent, a new credential to store and test."""
    provider: Literal["copilot", "claude"]
    # None/omitted means "keep whatever's already saved" (the masked-dots-plus-Update-button UI
    # pattern) -- only a non-None value here triggers the save-and-test-fetch below.
    credential: str | None = None
    # Who to attribute this save to. Not
    # derivable from anything this agent process itself knows -- there is no end-user session at
    # this layer, only the shared-secret check that authenticates "the Next.js server", not "which
    # admin clicked save" -- so the frontend BFF route (Part 4 Task 7) must supply it, the same way
    # it already supplies user_login for the per-repo settings saves above.
    updated_by: str


# The two real, lightweight, already-authenticated checks this task found: each is the SAME class
# of "does the identity service accept this credential at all" probe, not a full completion/CLI
# turn. Anthropic's Models list needs a valid x-api-key and cannot run for a session anyway;
# GitHub's authenticated-user lookup is this codebase's own established way to prove a PAT is live
# (git_ops.py already calls api.github.com with an identical Bearer header for PR/branch
# operations). Neither proves the deeper, provider-specific entitlement (a syntactically valid
# Anthropic key this org still can't call a model with; a GitHub PAT valid but lacking an actual
# Copilot seat) -- proving that needs a real sandboxed CLI turn, which is exactly the latency this
# endpoint must not wait on (see _probe_provider_credential's own docstring).
_ANTHROPIC_MODELS_URL = "https://api.anthropic.com/v1/models"
_ANTHROPIC_API_VERSION = "2023-06-01"
_GITHUB_USER_URL = "https://api.github.com/user"


# What `claude setup-token` prints starts with this: one person's Claude subscription token. Each
# person saves their own on My settings (personal_settings.py) and it drives the sessions they act on
# (_hand_claude_token). It is never the org credential, which for Claude is an API key, probed live.
SUBSCRIPTION_TOKEN_PREFIX = "sk-ant-oat"


def no_credential_detail(provider: str) -> str:
    """Why a session cannot get a coding-agent credential, and who fixes it: the provision 409's detail and
    the settings banner's copy (personal_settings.py)."""
    if provider == "claude":
        return (
            "No Claude credential: save your own Claude subscription token on My settings, "
            "or ask an admin to set the organization's Anthropic API key."
        )
    return "No GitHub Copilot credential is configured for this organization: an admin sets one under Settings > Organization."


async def _probe_provider_credential(
    provider: str, value: str, *, client: httpx.AsyncClient | None = None
) -> None:
    """Ruling 3's actual validation gate: one lightweight GET against the TARGET PROVIDER's own
    API -- deliberately not just a Key Vault round trip, which would only prove our own vault
    plumbing works, never that the admin didn't just paste a typo'd or already-revoked key. This
    is the smallest real check available without a full sandboxed CLI turn -- see the module
    constants just above for why these two specific endpoints were chosen. Raises HTTPException
    with the provider's own real response on any failure; the credential value itself never
    appears in the raised detail, only the provider's own response body/status.

    Raised status is a CLASSIFICATION, not just a passthrough of whatever the provider returned
    (second Minor fix round): 401/403 (and claude's 422) mean the provider itself is saying the
    credential is bad -- raised as a 403 here, which _maybe_reprobe_credential's caller treats as a
    definitive rejection worth persisting. A connection-level failure, a 429 rate limit, or any 5xx
    means the PROVIDER had a bad moment, not that the credential is bad -- all raised as a 502,
    which that same caller preserves the prior verdict for instead of overwriting it to False. An
    unrecognized status code is treated the same as the 502 case (logged, not raised as a
    rejection) -- misclassifying an unknown status as definitive is the harmful direction.

    `client` is test-only dependency injection (see this module's own _demo), same convention as
    _fetch_default_branch's own `client` param -- every real call site
    omits it, letting this build its own short-lived httpx.AsyncClient as before.

    A Claude value with the subscription-token prefix is refused with a 422 before any network call.
    """
    if provider == "claude" and value.startswith(SUBSCRIPTION_TOKEN_PREFIX):
        raise HTTPException(
            status_code=422,
            detail=(
                "That is a Claude subscription token, which is personal: save it on My settings. "
                "The organization's Claude credential must be an Anthropic API key."
            ),
        )

    if provider == "claude":
        url = _ANTHROPIC_MODELS_URL
        headers = {"x-api-key": value, "anthropic-version": _ANTHROPIC_API_VERSION}
    else:
        url = _GITHUB_USER_URL
        headers = _github_headers(value)

    try:
        resp = await _http_get(url, headers, client)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502, detail=f"could not reach {provider}'s API to validate the credential: {exc}"
        ) from None

    if resp.status_code == 200:
        return

    # Second Minor fix round (same shape as C-B, one layer up): a status code alone doesn't tell
    # you whether the CREDENTIAL is bad or the PROVIDER is having a bad day -- classify before
    # raising, since _maybe_reprobe_credential's caller-side fix only helps if what lands in its
    # hands is actually shaped right (a definitive-rejection 403 vs. a transport-class 502).
    if resp.status_code in (401, 403) or (provider == "claude" and resp.status_code == 422):
        # Definitive: the provider itself says this credential is bad.
        raise HTTPException(
            status_code=403,
            detail=f"{provider} rejected the credential: {resp.status_code} {resp.text[:300]}",
        )
    if resp.status_code == 429 or resp.status_code >= 500:
        # Transport-class: a rate limit or an upstream outage proves nothing about the credential
        # itself. Same 502 shape the connection-level failure above already raises, so
        # _maybe_reprobe_credential's existing preserve-the-prior-verdict branch handles this with
        # no changes on that side -- and, at save time, put_org_settings_endpoint surfaces this to
        # the admin as "try again", not "your brand-new credential was rejected", which is the
        # honest read of what actually happened.
        raise HTTPException(
            status_code=502,
            detail=f"could not validate the credential right now -- {provider} returned {resp.status_code} {resp.text[:300]}",
        )
    # Anything else unrecognized: lean transport-class (preserve the prior verdict on re-probe,
    # "try again" on save) rather than definitive -- misclassifying an unknown status as a
    # rejection is the harmful direction (it persists a possibly-good credential as invalid for an
    # hour, or tells an admin their working credential is bad). Logged so an actually-new
    # provider-side status code doesn't silently vanish into "try again" forever.
    logger.warning(
        "%s returned unexpected status %s while validating a credential -- treating as "
        "transport-class, not a definitive rejection", provider, resp.status_code,
    )
    raise HTTPException(
        status_code=502,
        detail=f"could not validate the credential right now -- {provider} returned an unexpected {resp.status_code} {resp.text[:300]}",
    )


@org_settings_router.put("", response_model=OrgSettingsResponse)
async def put_org_settings_endpoint(body: OrgSettingsPutRequest, request: Request) -> OrgSettingsResponse:
    """Save the org-wide active provider + credential -- but, per Ruling 3, only after proving a
    NEWLY provided credential actually works. Fix round 1 correctness note: the probe MUST run
    against the raw candidate BEFORE it ever touches the vault, never after writing it.
    secret_store's org credential name is one fixed, shared slot -- get_runtime_auth_token()
    (every real session's own credential fetch) always reads whatever is CURRENTLY in that slot,
    with no version pinning. Writing the candidate first and validating second would mean a
    REJECTED save still overwrites the live, previously-working credential for the window between
    this request and the next successful save -- wrong at the credential-value layer even though
    the org_settings DB row (checked at the previous line) stays untouched and correctly implies
    nothing changed. So: probe first; only a passing candidate ever reaches
    secret_store.set_org_credential. No separate read-back-from-vault check afterward --
    once the raw value has already passed the real provider's own probe, a subsequent write
    succeeding or not is a vault-plumbing question (set_org_credential's own SecretStoreError
    already covers that), not a credential-validity one.

    A `credential` of None carries the existing credential_secret_name forward untouched and
    unrevalidated -- but only when `provider` is not actually changing. The vault slot is
    provider-agnostic (one fixed name for either provider's credential), so carrying last time's
    secret into a genuinely DIFFERENT provider would silently mark the new, wrong-typed credential
    as `credential_configured: true` with nothing having ever proven it works for that provider --
    rejected outright below instead.
    """
    _check_shared_secret(request)
    existing = await org_settings.get_org_settings()
    secret_name = existing.credential_secret_name if existing is not None else None

    if body.credential is None:
        if existing is not None and secret_name is not None and body.provider != existing.provider:
            raise HTTPException(
                status_code=422,
                detail=(
                    "switching provider requires a new credential -- the currently saved credential "
                    "belongs to the current provider and cannot carry over"
                ),
            )
    else:
        credential = body.credential.strip()
        await _probe_provider_credential(body.provider, credential)
        try:
            secret_name = await secret_store.set_org_credential(credential, set_by=body.updated_by)
        except secret_store.SecretStoreError as exc:
            raise HTTPException(status_code=502, detail=f"the secret store cannot save the credential: {exc}") from None
        logger.info("org credential saved and validated for provider=%s", body.provider)
        # C-B fix round (whole-branch review Critical, proved by execution): a credential that
        # just passed the probe above is, by definition, valid RIGHT NOW -- record that instead of
        # leaving I-1's last_validation_ok/last_validated_at untouched. Without this, a stale
        # persisted False from an earlier failed check survived a successful save and kept
        # session_ready pinned False for up to an hour, deadlocking the exact admin recovery path
        # (banner -> paste a fresh working credential -> save) I-1 exists to unblock.
        await org_settings.record_validation_result(True)

    await org_settings.set_org_settings(body.provider, secret_name, body.updated_by)
    chat_model.invalidate_provider_cache()
    return await _org_settings_response()


def _jsonable(value: object) -> object:
    """frozenset/tuple aren't directly JSON-serializable the way a plain list is -- every parser
    that can produce one (frozenset_csv, csv, csv_int, csv_float) gets normalized to a list here,
    for both the current live value and the parsed default. Every other parser kind (int/float/
    str/bool) already returns a JSON-native type unchanged."""
    if isinstance(value, (frozenset, tuple)):
        return sorted(value) if isinstance(value, frozenset) else list(value)
    return value


class RuntimeSettingResponse(BaseModel):
    """One runtime setting as the Settings page shows it: metadata, default, current value and override."""
    name: str
    category: str
    purpose: str
    effect: str
    value_range: str | None
    parser: str
    env_var: str
    default_value: Any
    current_value: Any
    is_overridden: bool
    updated_by: str | None = None
    updated_at: str | None = None


class RuntimeSettingsListResponse(BaseModel):
    """Every listed runtime setting."""
    settings: list[RuntimeSettingResponse]


@runtime_settings_router.get("", response_model=RuntimeSettingsListResponse)
async def list_runtime_settings_endpoint(request: Request) -> RuntimeSettingsListResponse:
    """Every migrated setting's metadata + current resolved value + override status -- always a
    fresh, uncached DB read (runtime_settings.list_overrides(), not this request's own session
    snapshot, which doesn't exist here anyway: this is an HTTP request, never a pinned graph-run
    task), same "admin sees the live truth immediately" contract _org_settings_response() follows.
    """
    _check_shared_secret(request)
    overrides = await runtime_settings.list_overrides()
    return RuntimeSettingsListResponse(
        settings=[_setting_response(meta, overrides.get(meta["name"])) for meta in config.list_settings()]
    )


_ACCESS_SETTINGS = {
    "allowed_orgs": "ALLOWED_GITHUB_ORGS",
    "allowed_logins": "ALLOWED_GITHUB_LOGINS",
    "admin_logins": "ADMIN_GITHUB_LOGINS",
    "admin_org": "ADMIN_GITHUB_ORG",
}


class AccessSettingsResponse(BaseModel):
    """The sign-in and admin lists an admin saved in Settings; None = nothing saved (the frontend then
    uses its own .env value, which only the frontend process holds in compose and Azure)."""
    allowed_orgs: str | None
    allowed_logins: str | None
    admin_logins: str | None
    admin_org: str | None


@runtime_settings_router.get("/access", response_model=AccessSettingsResponse)
async def access_settings_endpoint(request: Request) -> AccessSettingsResponse:
    """The frontend's sign-in and admin checks read this (src/lib/access-settings.ts): a fresh DB read
    of the four saved values, so a change applies within the frontend's short cache."""
    _check_shared_secret(request)
    overrides = await runtime_settings.list_overrides()
    return AccessSettingsResponse(
        **{field: (overrides.get(name) or {}).get("value") for field, name in _ACCESS_SETTINGS.items()}
    )


class RuntimeSettingPutRequest(BaseModel):
    """A new value for one runtime setting, with who set it."""
    value: Any
    updated_by: str


@runtime_settings_router.put("/{name}", response_model=RuntimeSettingResponse)
async def put_runtime_setting_endpoint(name: str, body: RuntimeSettingPutRequest, request: Request) -> RuntimeSettingResponse:
    """Write-time validation (must-fix #2): format the incoming value with `name`'s own formatter,
    then parse-and-reformat it to prove the exact string persisted round-trips back to an
    equivalent value -- catches a malformed input (or a formatter/parser mismatch) as a 422 before
    it ever reaches the DB, rather than corrupting the next session that reads it.
    """
    _check_shared_secret(request)
    try:
        formatted = config.format_setting(name, body.value)
        round_tripped = config.parse_setting(name, formatted)
        reformatted = config.format_setting(name, round_tripped)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"unknown setting {name!r}") from None
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"invalid value for {name!r}: {exc}") from None
    if reformatted != formatted:
        raise HTTPException(status_code=422, detail=f"value for {name!r} failed to round-trip")
    await runtime_settings.set_value(name, formatted, body.updated_by)
    return await _runtime_setting_response(name)


@runtime_settings_router.delete("/{name}", response_model=RuntimeSettingResponse)
async def delete_runtime_setting_endpoint(name: str, updated_by: str, request: Request) -> RuntimeSettingResponse:
    """Resets `name` to config.py's env-var/default tier for the next session pinned."""
    _check_shared_secret(request)
    if name not in {s["name"] for s in config.list_settings()}:
        raise HTTPException(status_code=404, detail=f"unknown setting {name!r}")
    await runtime_settings.delete_value(name, updated_by)
    return await _runtime_setting_response(name)


async def _runtime_setting_response(name: str) -> RuntimeSettingResponse:
    """The response for setting `name`: its metadata, default, current value and override details."""
    overrides = await runtime_settings.list_overrides()
    meta = next(m for m in config.list_settings() if m["name"] == name)
    return _setting_response(meta, overrides.get(name))


def _setting_response(meta: dict[str, Any], override: dict[str, Any] | None) -> RuntimeSettingResponse:
    """One setting's response from its config.list_settings() metadata and its runtime_settings
    override row (None when unset): the default, the live current value and who overrode it, when.
    Current = the override, else the env var, else the default -- config.__getattr__'s own order."""
    name = meta["name"]
    default = config.default_value(name)
    env_raw = os.environ.get(meta["env_var"])
    if override:
        current = config.parse_setting(name, override["value"])
    else:
        try:
            current = config.parse_setting(name, env_raw) if env_raw is not None else default
        except Exception:  # a malformed env value: the page still lists every setting
            current = default
    return RuntimeSettingResponse(
        **meta,
        default_value=_jsonable(default),
        current_value=_jsonable(current),
        is_overridden=override is not None,
        updated_by=override["updated_by"] if override else None,
        updated_at=override["updated_at"] if override else None,
    )


class TechStackCatalogResponse(BaseModel):
    """The tech-stack catalog and the picker's server-provided copy."""
    stacks: list[dict[str, Any]]
    # The picker's copy, server-side like every other user-visible string (AGENTS.md).
    picker_label: str = "Or start from a stack in the catalog"
    picker_placeholder: str = "Choose a starting stack…"


@catalog_router.get("/tech-stack-catalog", response_model=TechStackCatalogResponse)
async def get_tech_stack_catalog(request: Request) -> TechStackCatalogResponse:
    """The catalog in the templates checkout's stacks.json -- the stacks the Tech Stack tab's
    dropdown offers (id, title, markdown, ui). Session-independent data
    (app_discovery.load_stack_catalog), so this is its own tiny router rather than living under
    /sessions."""
    _check_shared_secret(request)
    return TechStackCatalogResponse(stacks=app_discovery.load_stack_catalog())


@catalog_router.get("/pipeline")
async def get_pipeline(request: Request) -> dict[str, Any]:
    """Tabs, stages, gates (checks + all three modes' policies), run order and mode descriptions
    -- pipeline_layout.PIPELINE.describe(). Session-independent, so it lives beside
    /tech-stack-catalog; under /sessions it would collide with /{session_id}."""
    _check_shared_secret(request)
    return PIPELINE.describe()


@catalog_router.get("/repos/{owner}/{repo}/verify-insights")
async def get_verify_insights(
    owner: str, repo: str, request: Request, since: str | None = None, mode: str | None = None,
) -> dict[str, Any]:
    """Per-check fail rates + per-stage attempts-to-pass for one repo. On catalog_router (no
    prefix) so it can't collide with /sessions/{session_id}. `since`: ISO date/datetime (naive =
    UTC); `mode`: one of the code-gen modes."""
    _check_shared_secret(request)
    if mode is not None and mode not in CODE_GEN_MODES:
        raise HTTPException(status_code=422, detail=f"mode must be one of {', '.join(CODE_GEN_MODES)}")
    since_dt = None
    if since:
        try:
            since_dt = datetime.fromisoformat(since)
        except ValueError:
            raise HTTPException(status_code=422, detail="since must be an ISO date, e.g. 2026-09-01") from None
    return await verify_check_store.check_stats(owner, repo, since_dt, mode)


def _demo_guard_fail_closed_agent():
    """Self-check part 1: session rows keep awaiting_gate and code_gen_mode, one open ticket per repo, and the
    events stream setup (with the shared-secret guard set for the whole run)."""
    import asyncio

    # The guard is fail-closed (agent_api_guard): every direct route-handler call below passes a
    # _FakeRequest carrying the "demo-secret" header, so the ambient env var must match for the
    # whole function's duration. The TestClient-based blocks further down additionally save/set/
    # restore this around their own narrower scope; that's harmless layering, not a conflict.
    _demo_ambient_secret = os.environ.get("AIDW_AGENT_SHARED_SECRET")
    os.environ["AIDW_AGENT_SHARED_SECRET"] = "demo-secret"

    # A plain dict-in, model-out check that awaiting_gate survives SessionResponse(**row, ...) --
    # pinned here because it silently did NOT once (Pydantic v2's default extra="ignore" dropped it).
    fake_row = {
        "session_id": "11111111-1111-1111-1111-111111111111",
        "owner": "octocat", "repo": "demo", "user_login": "octocat", "title": "t",
        "source_branch": "main", "work_branch": "wb", "run_id": None,
        "current_stage": "plan", "status": "in_progress",
        "started_at": datetime(2026, 1, 1), "ended_at": None,
        "merge_ready": None, "pr_title": None, "pr_url": None,
        "failure_stage": None, "failure_type": None, "failure_message": None,
        "awaiting_gate": True,
    }
    resp = asyncio.run(_row_to_response(fake_row))
    assert resp.awaiting_gate is True, resp
    # code_gen_mode: absent/NULL resolves to mission_critical; a stored value passes through.
    assert resp.code_gen_mode == "mission_critical", resp.code_gen_mode
    assert asyncio.run(_row_to_response({**fake_row, "code_gen_mode": None})).code_gen_mode == "mission_critical"
    assert asyncio.run(_row_to_response({**fake_row, "code_gen_mode": "yolo"})).code_gen_mode == "yolo"

    # One open ticket per repo at a time (Task: Tickets View, Scope §3): _reject_if_another_ticket_
    # open must 409 when another session on the same (owner, repo) is still in_progress, must
    # exclude the caller's OWN thread_id (resuming/reattaching to the ticket that already owns the
    # slot never blocks itself), and must ignore a same-repo session that has already reached a
    # terminal status. This is the first test this guard has ever had (broadened from the earlier
    # live-container-only check, which had none either, per this session's own audit).
    async def _stub_open_ids_mixed(owner: str, repo: str) -> list[str]:
        """Stand-in for the open-ticket query: one other in-progress ticket on acme/widgets."""
        assert (owner, repo) == ("acme", "widgets")
        return ["other-ticket"]  # the query returns only in_progress rows; "old-ticket" completed

    original_open_ids = session_store._open_session_ids
    session_store._open_session_ids = _stub_open_ids_mixed  # type: ignore[assignment]
    try:
        try:
            asyncio.run(_reject_if_another_ticket_open("new-ticket", "acme", "widgets"))
            raise AssertionError("must 409 when another ticket is still open on this repo")
        except HTTPException as exc:
            assert exc.status_code == 409, exc.status_code
            assert "other-ticket" in exc.detail, exc.detail
            assert "old-ticket" not in exc.detail, "a completed session must never block a new ticket"

        # The session that already owns the open slot resuming/reattaching to itself must pass.
        asyncio.run(_reject_if_another_ticket_open("other-ticket", "acme", "widgets"))
    finally:
        session_store._open_session_ids = original_open_ids  # type: ignore[assignment]
    assert resp.container_alive is False, "no registry entry must read as not alive"

    # Workflow Liveness Fix: run_active/interrupted round-trip through _row_to_response. A gate
    # open (awaiting_gate=True, as fake_row already is) must never read as interrupted, whether or
    # not run_activity happens to have an entry for it.
    assert resp.run_active is False, "no run_activity entry must read as not active"
    assert resp.interrupted is False, "awaiting_gate=True must never read as interrupted"

    dead_row = dict(fake_row, awaiting_gate=False, session_id="33333333-3333-3333-3333-333333333333")
    dead_resp = asyncio.run(_row_to_response(dead_row))
    assert dead_resp.run_active is False and dead_resp.interrupted is True, dead_resp

    run_activity.incr(dead_row["session_id"])
    try:
        live_resp = asyncio.run(_row_to_response(dead_row))
        assert live_resp.run_active is True and live_resp.interrupted is False, live_resp
    finally:
        run_activity.decr(dead_row["session_id"])

    # SSE tail (Part B): stream_session_events must yield only events newer than the last seq it
    # already sent each tick, and end the generator once the session reaches a terminal status.
    # Monkeypatches session_store.get_session/run_event_store.list_events_by_session -- same
    # module-attribute-reassignment technique as the stubs above -- so this drives the REAL
    # generator function with no real DB. Poll interval dropped to near-zero for the duration so
    # the check stays instant. Called with no second argument -- _existing_session_for_stream's
    # existence/auth check is a FastAPI dependency now (see that function's own docstring for why),
    # so the generator itself no longer takes a request and has nothing left to fake here.
    sse_events_session_id = "44444444-4444-4444-4444-444444444444"
    sse_events = [
        RunEvent(run_id="r1", session_id=sse_events_session_id, type=RunEventType.NODE_STARTED,
                 stage="draft", node="draft", seq=1, ts=datetime(2026, 1, 1)),
        RunEvent(run_id="r1", session_id=sse_events_session_id, type=RunEventType.NODE_FINISHED,
                 stage="draft", node="draft", seq=2, ts=datetime(2026, 1, 1)),
    ]
    sse_events_get_calls = {"n": 0}

    async def fake_get_session_for_events(session_id: str) -> dict[str, Any] | None:
        """Stand-in for session_store.get_session: in progress for the first two status checks, then completed."""
        sse_events_get_calls["n"] += 1
        # The first two status re-checks (both happen inside the SAME __anext__ call, once all
        # seeded events are drained) stay in_progress; the third goes terminal.
        status = "in_progress" if sse_events_get_calls["n"] <= 2 else "completed"
        return {"session_id": session_id, "status": status}

    async def fake_list_events_by_session(session_id: str, since_seq: int = 0) -> list[RunEvent]:
        """Stand-in for run_event_store.list_events_by_session: the canned events after `since_seq`."""
        return [e for e in sse_events if e.seq > since_seq]

    original_get_session = session_store.get_session
    original_list_events_by_session = run_event_store.list_events_by_session
    session_store.get_session = fake_get_session_for_events  # type: ignore[assignment]
    run_event_store.list_events_by_session = fake_list_events_by_session  # type: ignore[assignment]
    return _demo_ambient_secret, sse_events_session_id, original_get_session, original_list_events_by_session


def _demo_sse_tail_part_b(original_get_session, original_list_events_by_session, sse_events_session_id):
    """Self-check part 2: the events SSE stream sends only new events and ends when the session finishes."""
    global _SSE_EVENTS_POLL_SECONDS
    import asyncio
    real_events_poll_seconds = _SSE_EVENTS_POLL_SECONDS
    _SSE_EVENTS_POLL_SECONDS = 0.01
    try:
        async def _drive_events_stream() -> None:
            """Pulls the events stream to completion and asserts each event is sent once and the stream ends."""
            gen = stream_session_events(sse_events_session_id)
            first = await gen.__anext__()
            assert first.event == "run_event" and first.data.seq == 1, first
            second = await gen.__anext__()
            assert second.event == "run_event" and second.data.seq == 2, second
            third = await gen.__anext__()
            assert third.event == "done", third
            try:
                await gen.__anext__()
                raise AssertionError("stream_session_events must stop iterating once it emits 'done'")
            except StopAsyncIteration:
                pass

        asyncio.run(_drive_events_stream())
    finally:
        session_store.get_session = original_get_session  # type: ignore[assignment]
        run_event_store.list_events_by_session = original_list_events_by_session  # type: ignore[assignment]
        _SSE_EVENTS_POLL_SECONDS = real_events_poll_seconds

    # SSE tail (Part B): stream_session_row must skip re-sending an unchanged payload, throttle
    # the live container-alive probe to every _SSE_CONTAINER_CHECK_EVERY-th tick (not every tick --
    # see that constant's own comment), and emit both a final 'session' update and 'done' on the
    # tick a session goes terminal.
    sse_row_session_id = "55555555-5555-5555-5555-555555555555"
    sse_row_get_calls = {"n": 0}

    def _fake_row(stage: str, status: str) -> dict[str, Any]:
        """A canned session row at this stage and status."""
        return {
            "session_id": sse_row_session_id, "owner": "octocat", "repo": "demo",
            "user_login": "octocat", "title": "t", "source_branch": "main", "work_branch": "wb",
            "run_id": None, "current_stage": stage, "status": status,
            "started_at": datetime(2026, 1, 1), "ended_at": None,
            "merge_ready": None, "pr_title": None, "pr_url": None,
            "failure_stage": None, "failure_type": None, "failure_message": None,
            "awaiting_gate": False,
        }

    async def fake_get_session_for_row(session_id: str) -> dict[str, Any] | None:
        """Stand-in for the row read: the same row for three ticks, then a new stage, completed."""
        sse_row_get_calls["n"] += 1
        n = sse_row_get_calls["n"]
        # The first 3 loop ticks read the SAME unchanged row; the 4th changes stage and goes terminal.
        return _fake_row("draft", "in_progress") if n <= 3 else _fake_row("audit", "completed")

    container_alive_calls = {"n": 0}

    async def fake_verified_container_alive(session_id: str) -> bool:
        """Stand-in liveness probe that counts its calls and reports the container gone."""
        container_alive_calls["n"] += 1
        return False

    original_get_session_row = session_store.get_session
    session_store.get_session = fake_get_session_for_row  # type: ignore[assignment]
    return sse_row_session_id, container_alive_calls, original_get_session_row, fake_verified_container_alive


def _demo_second_loop_tick_s(fake_verified_container_alive, original_get_session_row, sse_row_session_id, container_alive_calls):
    """Self-check part 3: the session-row SSE stream skips unchanged rows, throttles the liveness probe, and a
    missing session is a 404 before the stream starts."""
    global _SSE_SESSION_POLL_SECONDS, _verified_container_alive
    import asyncio
    original_verified_container_alive = _verified_container_alive
    _verified_container_alive = fake_verified_container_alive
    real_session_poll_seconds = _SSE_SESSION_POLL_SECONDS
    _SSE_SESSION_POLL_SECONDS = 0.01
    try:
        async def _drive_row_stream() -> None:
            """Pulls the row stream to completion and asserts no unchanged row is re-sent and the terminal tick ends it."""
            gen = stream_session_row(sse_row_session_id)
            first = await gen.__anext__()
            assert first.event == "session" and first.data.current_stage == "draft", first
            # The second loop tick's row is byte-for-byte identical to the first -- no re-send.
            second = await gen.__anext__()
            assert second.event == "session" and second.data.current_stage == "audit", (
                "an unchanged tick in between must have been skipped -- got", second
            )
            third = await gen.__anext__()
            assert third.event == "done", third
            try:
                await gen.__anext__()
                raise AssertionError("stream_session_row must stop iterating once it emits 'done'")
            except StopAsyncIteration:
                pass

        asyncio.run(_drive_row_stream())
        assert container_alive_calls["n"] == 1, (
            f"container-alive probe should fire once (tick 0 only) across 3 ticks, "
            f"got {container_alive_calls['n']} -- throttle regression"
        )
    finally:
        session_store.get_session = original_get_session_row  # type: ignore[assignment]
        _verified_container_alive = original_verified_container_alive
        _SSE_SESSION_POLL_SECONDS = real_session_poll_seconds

    # The bug the two direct-generator checks above CANNOT catch: Starlette's StreamingResponse
    # sends the 200 status (stream_response's own `await send({"type": "http.response.start",
    # ...})`) BEFORE ever pulling the generator's first item -- so an HTTPException raised from
    # inside a generator's body (the first, wrong version of this fix) can never become a real
    # error status; it just breaks the stream after the client already got 200. Calling the
    # generator function directly, as the two checks above do, never exercises this at all --
    # only a real ASGI round-trip (TestClient, against the actual FastAPI app) can prove
    # _existing_session_for_stream's dependency-based fix actually produces a real 404.
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    real_shared_secret_env = os.environ.get("AIDW_AGENT_SHARED_SECRET")
    os.environ["AIDW_AGENT_SHARED_SECRET"] = "demo-secret"  # the guard is fail-closed; use a known test secret
    test_app = FastAPI()
    test_app.include_router(router)
    test_client = TestClient(test_app, headers={"x-aidw-secret": "demo-secret"})

    async def fake_missing_session(session_id: str) -> dict[str, Any] | None:
        """Stand-in for the row read: no such session."""
        return None

    original_get_session_404 = session_store.get_session
    session_store.get_session = fake_missing_session  # type: ignore[assignment]
    try:
        row_resp = test_client.get("/sessions/nonexistent-id/stream")
        assert row_resp.status_code == 404, (row_resp.status_code, row_resp.text)
        events_resp = test_client.get("/sessions/nonexistent-id/events/stream")
        assert events_resp.status_code == 404, (events_resp.status_code, events_resp.text)
    finally:
        session_store.get_session = original_get_session_404  # type: ignore[assignment]
        if real_shared_secret_env is None:
            os.environ.pop("AIDW_AGENT_SHARED_SECRET", None)
        else:
            os.environ["AIDW_AGENT_SHARED_SECRET"] = real_shared_secret_env


def _demo_empty_repo_commits_has():
    """Self-check part 4: default-branch lookup (an empty repo is a hard stop), session events, event I/O
    and delete."""
    import asyncio
    def handle_ok(request: httpx.Request) -> httpx.Response:
        """Fake GitHub repo endpoint answering a default branch, checking the URL and token."""
        assert request.url == "https://api.github.com/repos/octocat/hello-world", str(request.url)
        assert request.headers.get("authorization") == "Bearer tok123", dict(request.headers)
        assert request.headers.get("x-github-api-version") == "2022-11-28", dict(request.headers)
        return httpx.Response(200, json={"default_branch": "develop", "name": "hello-world"})

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handle_ok))
    branch = asyncio.run(_fetch_default_branch("octocat", "hello-world", "tok123", client=mock_client))
    asyncio.run(mock_client.aclose())
    assert branch == "develop", branch

    def handle_404(request: httpx.Request) -> httpx.Response:
        """Fake GitHub endpoint answering 404."""
        return httpx.Response(404, json={"message": "Not Found"})

    mock_client_404 = httpx.AsyncClient(transport=httpx.MockTransport(handle_404))
    try:
        asyncio.run(_fetch_default_branch("octocat", "missing-repo", "tok123", client=mock_client_404))
        raise AssertionError("_fetch_default_branch must raise on a non-200 response")
    except HTTPException as exc:
        assert exc.status_code == 502 and "404" in exc.detail, exc.detail
    finally:
        asyncio.run(mock_client_404.aclose())

    # An empty repo (no commits) has no default branch -- a hard stop, never a guessed "main".
    def handle_no_default(request: httpx.Request) -> httpx.Response:
        """Fake GitHub repo endpoint for an empty repo: no default branch."""
        return httpx.Response(200, json={"default_branch": None, "name": "empty-repo"})

    mock_client_empty = httpx.AsyncClient(transport=httpx.MockTransport(handle_no_default))
    try:
        asyncio.run(_fetch_default_branch("octocat", "empty-repo", "tok123", client=mock_client_empty))
        raise AssertionError("_fetch_default_branch must raise when GitHub reports no default branch")
    except HTTPException as exc:
        assert exc.status_code == 502 and "no default branch" in exc.detail, exc.detail
    finally:
        asyncio.run(mock_client_empty.aclose())
    def _demo_empty_repo_commits_has_part2() -> None:
        """_demo_empty_repo_commits_has, continued: get_session_events (Part 2 Task 8): real RunEvent dataclass instances (not hand-written; JSON) in both of this task's real captured shapes -- Claude's...."""
        nonlocal exc

        class _FakeRequest:
            """Request stand-in carrying the shared-secret header."""
            headers: dict[str, str] = {"x-aidw-secret": "demo-secret"}

        # get_session_events (Part 2 Task 8): real RunEvent dataclass instances (not hand-written
        # JSON) in both of this task's real captured shapes -- Claude's correlated tool_use+result
        # (claude_chat_model._translate_intermediate_events) and a plain node-lifecycle event
        # (graph.py's draft_node) -- round-tripping through the route into RunEventResponse. Pins the
        # exact gotcha this route's own comment calls out: `type` must come back the plain string
        # "tool_call"/"node_finished", never the RunEventType member itself.
        fake_events = [
            RunEvent(
                run_id="r1", session_id="44444444-4444-4444-4444-444444444444", seq=1,
                ts=datetime(2026, 1, 1, 12, 0, 0), type=RunEventType.NODE_FINISHED,
                stage="specification", node="draft", summary="draft ready for review",
                payload={"readiness": True}, token_usage={"model": "m", "input_tokens": 1, "output_tokens": 1, "cost": 0.0},
            ),
            RunEvent(
                run_id="r2", session_id="44444444-4444-4444-4444-444444444444", seq=2,
                ts=datetime(2026, 1, 1, 12, 0, 5), type=RunEventType.TOOL_CALL,
                stage="plan", node="draft", summary="tool call: Bash",
                payload={"name": "Bash", "input": {"command": "ls"}, "result": "file.txt", "is_error": False},
                token_usage=None,
            ),
        ]

        async def fake_list_events_by_session(session_id: str) -> list[RunEvent]:
            """Stand-in for run_event_store.list_events_by_session: the canned real-shaped events."""
            assert session_id == "44444444-4444-4444-4444-444444444444", session_id
            return fake_events

        async def fake_get_session_found(session_id: str) -> dict[str, Any] | None:
            """Stand-in for session_store.get_session: a session exists."""
            return {"session_id": session_id}  # get_session_events only checks this is not None

        original_list_events_by_session = run_event_store.list_events_by_session
        original_get_session = session_store.get_session
        run_event_store.list_events_by_session = fake_list_events_by_session  # type: ignore[assignment]
        session_store.get_session = fake_get_session_found  # type: ignore[assignment]
        try:
            response = asyncio.run(get_session_events("44444444-4444-4444-4444-444444444444", _FakeRequest()))  # type: ignore[arg-type]
        finally:
            run_event_store.list_events_by_session = original_list_events_by_session  # type: ignore[assignment]
            session_store.get_session = original_get_session  # type: ignore[assignment]

        assert len(response.events) == 2, response.events
        assert response.events[0].type == "node_finished", response.events[0].type  # plain str, not the enum member
        assert response.events[1].type == "tool_call", response.events[1].type
        assert response.events[1].payload == {"name": "Bash", "input": {"command": "ls"}, "result": "file.txt", "is_error": False}, response.events[1]
        assert response.events[1].token_usage is None, response.events[1]
        assert response.events[0].seq == 1 and response.events[1].seq == 2, response.events

        # 404 for an unknown session_id -- matches get_session_row's own contract just above (never an
        # empty events list for "no such session," so a typo'd id can't be confused with "exists but
        # hasn't run yet").
        async def fake_get_session_missing(session_id: str) -> dict[str, Any] | None:
            """Stand-in for session_store.get_session: no such session."""
            return None

        session_store.get_session = fake_get_session_missing  # type: ignore[assignment]
        try:
            asyncio.run(get_session_events("does-not-exist", _FakeRequest()))  # type: ignore[arg-type]
            raise AssertionError("get_session_events must 404 for an unknown session_id")
        except HTTPException as exc:
            assert exc.status_code == 404, exc.status_code
        finally:
            session_store.get_session = original_get_session  # type: ignore[assignment]

        # get_session_event_io (Overview-tab redraft history, Workstream 3): the on-demand text
        # fetch, same monkeypatch style as get_session_events just above. Pins that the route decodes
        # the stored UTF-8 bytes back to str (not left as bytes, which FastAPI/Pydantic would reject
        # trying to serialize as JSON), and that a None from get_event_io (wrong session_id, or no
        # such seq) becomes a 404, not a 200 with null fields or an unhandled exception.
        async def fake_get_event_io_found(session_id: str, seq: int) -> tuple[bytes | None, bytes | None] | None:
            """Stand-in for the event I/O read: canned input and output for event 1."""
            assert session_id == "44444444-4444-4444-4444-444444444444", session_id
            assert seq == 1, seq
            return "SYSTEM:\nbe helpful".encode("utf-8"), "Added 3 test files.".encode("utf-8")

        original_get_event_io = run_event_store.get_event_io
        session_store.get_session = fake_get_session_found  # type: ignore[assignment]
        run_event_store.get_event_io = fake_get_event_io_found  # type: ignore[assignment]
        try:
            io_response = asyncio.run(get_session_event_io("44444444-4444-4444-4444-444444444444", 1, _FakeRequest()))  # type: ignore[arg-type]
        finally:
            run_event_store.get_event_io = original_get_event_io  # type: ignore[assignment]
            session_store.get_session = original_get_session  # type: ignore[assignment]

        assert io_response.input_text == "SYSTEM:\nbe helpful", io_response
        assert io_response.output_text == "Added 3 test files.", io_response

        async def fake_get_event_io_missing(session_id: str, seq: int) -> tuple[bytes | None, bytes | None] | None:
            """Stand-in for the event I/O read: nothing stored."""
            return None

        session_store.get_session = fake_get_session_found  # type: ignore[assignment]
        run_event_store.get_event_io = fake_get_event_io_missing  # type: ignore[assignment]
        try:
            asyncio.run(get_session_event_io("44444444-4444-4444-4444-444444444444", 999, _FakeRequest()))  # type: ignore[arg-type]
            raise AssertionError("get_session_event_io must 404 when get_event_io returns None")
        except HTTPException as exc:
            assert exc.status_code == 404, exc.status_code
        finally:
            run_event_store.get_event_io = original_get_event_io  # type: ignore[assignment]
            session_store.get_session = original_get_session  # type: ignore[assignment]

        session_store.get_session = fake_get_session_missing  # type: ignore[assignment]
        try:
            asyncio.run(get_session_event_io("does-not-exist", 1, _FakeRequest()))  # type: ignore[arg-type]
            raise AssertionError("get_session_event_io must 404 for an unknown session_id")
        except HTTPException as exc:
            assert exc.status_code == 404, exc.status_code
        finally:
            session_store.get_session = original_get_session  # type: ignore[assignment]

        # Part 2 Task 14 fix-round (coordinator review Minor): delete_session_full -- the actual code
        # path production traffic uses -- must succeed for a session that has emitted a real
        # RunEvent. 0006_create_run_events.sql's session_id FK (NOT NULL, no ON DELETE CASCADE) 500'd
        # this real endpoint for exactly that case until run_event_store.delete_events_by_session was
        # added and wired in ahead of session_store.delete_session (see both functions' own
        # docstrings; reproduced live against the real DB in task-14-report.md, not theoretical).
        # Real rows, real delete, real DB, one event loop throughout -- monkeypatching either delete
        # call would defeat the point: this must fail if delete_events_by_session is ever removed
        # from delete_session_full, or reordered to run after session_store.delete_session.
        import uuid

        async def _check_delete_survives_real_run_events() -> None:
            """Creates a real session with run events in the database, deletes it, and checks the delete succeeds
        and removes them."""
            session_id = str(uuid.uuid4())
            try:
                await session_store.create_session(
                    session_id, owner="octocat", repo="demo-repo-delete-selfcheck", user_login="octocat",
                    source_branch="main", work_branch=f"ai-dev-workflow/{session_id}", title="t",
                )
                await run_event_store.append_event(RunEvent(
                    run_id=uuid.uuid4().hex[:8], session_id=session_id, type=RunEventType.NODE_FINISHED,
                    stage="tech-stack", node="draft", summary="draft ready for review",
                ))
                # Same FK hazard for dbo.verify_check_results (0022) -- must be deleted first too.
                assert await verify_check_store.append_results(
                    session_id, uuid.uuid4().hex[:8], "tech-stack", 1, "after_submit", "yolo", "blocking", True,
                    [{"id": "tech_stack_ok", "status": "passed", "detail": None, "source": "selfcheck"}],
                ) == 1, "verify_check_results row must be written for this check to mean anything"
                await delete_session_full(session_id, DeleteSessionRequest(github_token=""), _FakeRequest())  # type: ignore[arg-type]
                assert await session_store.get_session(session_id) is None, "session row must be gone after delete_session_full"
                assert await run_event_store.list_events_by_session(session_id) == [], "run_events rows must be gone too"
                assert await verify_check_store.list_attempts(session_id) == [], "verify_check_results rows must be gone too"
            finally:
                # Defensive only, not the normal path: delete_session_full's own success path above
                # already removes the session row and its run_events -- this only fires anything if
                # that call raised (e.g. a mutation-tested regression) and left rows behind.
                await run_event_store.delete_events_by_session(session_id)
                await verify_check_store.delete_by_session(session_id)
                await session_store.delete_session(session_id)

        asyncio.run(_check_delete_survives_real_run_events())
        return _FakeRequest
    return _demo_empty_repo_commits_has_part2()


def _demo_probe_provider_credential_s(_FakeRequest):
    """Self-check part 5: credential probing -- subscription tokens refused, re-probe staleness, failures,
    and saving org settings."""
    global _probe_provider_credential
    import asyncio
    # A Claude subscription token is refused with a 422 before any network call (no client given:
    # reaching httpx here would need real network access, which this offline self-check lacks).
    try:
        asyncio.run(_probe_provider_credential("claude", "sk-ant-oat01-fake-for-selfcheck"))
        raise AssertionError("_probe_provider_credential must refuse a subscription token")
    except HTTPException as exc:
        assert exc.status_code == 422 and "subscription" in str(exc.detail), exc

    # _maybe_reprobe_credential (I-1): the staleness gate in front of the probe, on real inputs -- no OrgSettings row ever touches a DB.
    reprobe_calls: list[str] = []

    async def _tracking_get_org_credential(secret_name: str) -> str:
        """Stand-in credential read that records the call."""
        reprobe_calls.append("get_org_credential")
        return "fake-value"

    async def _tracking_record_validation_result(ok: bool) -> None:
        """Stand-in that records the validation result."""
        reprobe_calls.append(f"record_validation_result:{ok}")

    original_get_org_credential = secret_store.get_org_credential
    original_record_validation_result = org_settings.record_validation_result
    original_probe = _probe_provider_credential
    secret_store.get_org_credential = _tracking_get_org_credential  # type: ignore[assignment]
    org_settings.record_validation_result = _tracking_record_validation_result  # type: ignore[assignment]
    try:
        # No credential saved at all -- nothing to (re)probe.
        no_cred = org_settings.OrgSettings(
            provider="claude", credential_secret_name=None, updated_at=datetime(2026, 1, 1), updated_by="a",
        )
        assert asyncio.run(_maybe_reprobe_credential(no_cred)) is None
        assert reprobe_calls == [], f"nothing should have been probed for no_cred, got {reprobe_calls}"

        # Validated 5 minutes ago -- well inside the 1-hour staleness window, so the
        # cached last_validation_ok must come back WITHOUT a new probe.
        fresh_cred = org_settings.OrgSettings(
            provider="claude", credential_secret_name="secret-1",
            updated_at=datetime(2026, 1, 1), updated_by="a",
            last_validation_ok=True, last_validated_at=datetime.utcnow() - timedelta(minutes=5),
        )
        assert asyncio.run(_maybe_reprobe_credential(fresh_cred)) is True
        assert reprobe_calls == [], f"a fresh (<1h) validation must not re-probe, got {reprobe_calls}"

        # Validated 2 hours ago -- stale, must re-probe and write the result back.
        _probe_provider_credential = lambda provider, value: asyncio.sleep(0)  # noqa: E731 -- succeeds
        stale_cred = org_settings.OrgSettings(
            provider="claude", credential_secret_name="secret-1",
            updated_at=datetime(2026, 1, 1), updated_by="a",
            last_validation_ok=True, last_validated_at=datetime.utcnow() - timedelta(hours=2),
        )
        assert asyncio.run(_maybe_reprobe_credential(stale_cred)) is True
        assert reprobe_calls == ["get_org_credential", "record_validation_result:True"], reprobe_calls
        reprobe_calls.clear()

        # Same staleness, but the re-probe itself fails (revoked upstream, Spec Verification 10) --
        # must come back False and still write the (negative) result back, not raise past this
        # function or silently keep reporting the old True.
        async def _failing_probe(provider: str, value: str, *, kind: str | None = None) -> None:
            """Stand-in probe that rejects the credential (403)."""
            raise HTTPException(status_code=403, detail="revoked")

        _probe_provider_credential = _failing_probe
        assert asyncio.run(_maybe_reprobe_credential(stale_cred)) is False
        assert reprobe_calls == ["get_org_credential", "record_validation_result:False"], reprobe_calls
        reprobe_calls.clear()

        # C-B fix round (Critical, proved by execution): a TRANSPORT-class failure (502 -- a
        # network blip, or the vault being briefly unreachable) is NOT the same as a definitive
        # rejection. stale_cred still carries its ORIGINAL last_validation_ok=True (a frozen
        # dataclass -- unaffected by the two calls above) -- must come back True (the prior
        # verdict, preserved) and must NOT call record_validation_result at all, unlike the
        # definitive-403 case just above which explicitly records False.
        async def _transport_failing_probe(provider: str, value: str, *, kind: str | None = None) -> None:
            """Stand-in probe that cannot reach the provider (502)."""
            raise HTTPException(status_code=502, detail="could not reach claude's API")

        _probe_provider_credential = _transport_failing_probe
        assert asyncio.run(_maybe_reprobe_credential(stale_cred)) is True, (
            "a transport-class failure must preserve the prior verdict, not flip it to False"
        )
        assert reprobe_calls == ["get_org_credential"], (
            f"a transport-class failure must NOT call record_validation_result, got {reprobe_calls}"
        )
        reprobe_calls.clear()

        # Same "can't tell" treatment for a non-HTTPException failure (e.g. the vault fetch
        # itself blowing up) -- not just the transport-class HTTPException case above.
        async def _vault_failing_get_org_credential(secret_name: str) -> str:
            """Stand-in credential read that records the call and fails."""
            reprobe_calls.append("get_org_credential")
            raise RuntimeError("vault unreachable")

        secret_store.get_org_credential = _vault_failing_get_org_credential  # type: ignore[assignment]
        assert asyncio.run(_maybe_reprobe_credential(stale_cred)) is True, (
            "a non-HTTPException failure must also preserve the prior verdict"
        )
        assert reprobe_calls == ["get_org_credential"], reprobe_calls
        secret_store.get_org_credential = _tracking_get_org_credential  # type: ignore[assignment]
        reprobe_calls.clear()

        # Second Minor fix round: the REAL classification (not a hand-rolled fake exception shape
        # like the two cases above) -- an actual httpx.MockTransport response fed through the TRUE
        # _probe_provider_credential (original_probe, captured before any monkeypatching in this
        # block), proving the whole chain at once: the status-code classification itself, AND
        # _maybe_reprobe_credential's handling of whatever it produces.
        def _probe_returning_status(status: int):
            """A probe running the real credential check against a provider answering `status`."""
            async def _wrapped(provider: str, value: str) -> None:
                """Runs the real probe through a mock transport answering `status`."""
                client = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(status)))
                try:
                    await original_probe(provider, value, client=client)
                finally:
                    await client.aclose()
            return _wrapped

        # 401 -- the common revocation signal (re-review's own words) -- pinned explicitly:
        # definitive, must persist False.
        _probe_provider_credential = _probe_returning_status(401)
        assert asyncio.run(_maybe_reprobe_credential(stale_cred)) is False, "a 401 must persist False"
        assert reprobe_calls == ["get_org_credential", "record_validation_result:False"], reprobe_calls
        reprobe_calls.clear()

        # 429 rate-limit -- the exact gap the review found -- transport-class: must preserve the
        # prior verdict (True), not flip it to False.
        _probe_provider_credential = _probe_returning_status(429)
        assert asyncio.run(_maybe_reprobe_credential(stale_cred)) is True, (
            "a 429 rate-limit must preserve the prior verdict, not flip it to False"
        )
        assert reprobe_calls == ["get_org_credential"], (
            f"a 429 rate-limit must NOT call record_validation_result, got {reprobe_calls}"
        )
        reprobe_calls.clear()
    finally:
        secret_store.get_org_credential = original_get_org_credential  # type: ignore[assignment]
        org_settings.record_validation_result = original_record_validation_result  # type: ignore[assignment]
        _probe_provider_credential = original_probe

    # put_org_settings_endpoint's save path -- the real route function, with only its I/O
    # boundaries (DB read/write, vault write, live credential probe, chat_model's cache-invalidation
    # + runtime-token read) stubbed; the probe is a tracking no-op so a fake API key never reaches
    # api.anthropic.com.
    put_calls: list[tuple] = []
    probe_calls: list[tuple] = []

    async def _stub_set_org_settings(provider: str, secret_name: str | None, updated_by: str) -> None:
        """Stand-in that records the provider and secret name saved."""
        put_calls.append((provider, secret_name))

    async def _stub_set_org_credential(value: str, *, set_by: str | None = None) -> str:
        """Stand-in credential store returning the secret name."""
        return "org-credential-secret"

    async def _stub_get_runtime_auth_token() -> str:
        """Stand-in token read; its value does not matter here."""
        return "irrelevant-for-this-check"

    async def _tracking_probe_ok(provider: str, value: str) -> None:
        """Stand-in probe that accepts and records the credential."""
        probe_calls.append((provider, value))

    async def _stub_record_validation_result(ok: bool) -> None:
        """No-op stand-in for recording the validation result."""
        # No-op: this block's own assertions are about set_org_settings's arguments, not about record_validation_result (C-B's dedicated fake-row test below
        # exercises that properly, with real before/after state) -- mocked here purely so the
        # credential-accepted branch's new `await org_settings.record_validation_result(True)`
        # call doesn't reach the real DB from this block's otherwise fully-mocked I/O boundaries.
        pass

    def _existing_claude_api_key() -> org_settings.OrgSettings:
        """Saved org settings holding a just-validated Claude API key."""
        # last_validated_at deliberately "just now" -- keeps this stub inside _maybe_reprobe_
        # credential's 1-hour freshness window (I-1), so put_org_settings_endpoint's own trailing
        # `return await _org_settings_response()` takes the cached-answer branch and never reaches
        # a real vault fetch/network probe/DB write. Those paths already have their own dedicated,
        # explicitly-mocked coverage just above -- this block is only testing the save path, not
        # I-1's re-probe machinery a second time.
        return org_settings.OrgSettings(
            provider="claude", credential_secret_name="org-credential-secret",
            updated_at=datetime(2026, 1, 1), updated_by="admin",
            last_validation_ok=True, last_validated_at=datetime.utcnow(),
        )

    original_set_org_settings = org_settings.set_org_settings
    original_set_org_credential = secret_store.set_org_credential
    original_get_runtime_auth_token = chat_model.get_runtime_auth_token
    original_get_org_settings2 = org_settings.get_org_settings
    original_record_validation_result2 = org_settings.record_validation_result
    original_probe2 = _probe_provider_credential
    org_settings.set_org_settings = _stub_set_org_settings  # type: ignore[assignment]
    org_settings.record_validation_result = _stub_record_validation_result  # type: ignore[assignment]
    secret_store.set_org_credential = _stub_set_org_credential  # type: ignore[assignment]
    chat_model.get_runtime_auth_token = _stub_get_runtime_auth_token  # type: ignore[assignment]
    _probe_provider_credential = _tracking_probe_ok
    try:
        async def _get_existing():
            """Stand-in org settings read returning the saved Claude API key."""
            return _existing_claude_api_key()

        org_settings.get_org_settings = _get_existing  # type: ignore[assignment]
        # A brand-new API key: probed (stripped), stored, recorded.
        asyncio.run(put_org_settings_endpoint(
            OrgSettingsPutRequest(provider="claude", credential=" sk-ant-new-api-key ", updated_by="admin"),
            _FakeRequest(),  # type: ignore[arg-type]
        ))
        assert put_calls[-1] == ("claude", "org-credential-secret"), put_calls[-1]
        assert probe_calls[-1] == ("claude", "sk-ant-new-api-key"), probe_calls[-1]

        # Keep-existing PUT (credential=None) against an existing row carries the secret forward.
        asyncio.run(put_org_settings_endpoint(
            OrgSettingsPutRequest(provider="claude", updated_by="admin"),
            _FakeRequest(),  # type: ignore[arg-type]
        ))
        assert put_calls[-1] == ("claude", "org-credential-secret"), put_calls[-1]

        # Switching provider with NO new credential must 422 -- the saved one belongs to claude.
        try:
            asyncio.run(put_org_settings_endpoint(
                OrgSettingsPutRequest(provider="copilot", updated_by="admin"),
                _FakeRequest(),  # type: ignore[arg-type]
            ))
            raise AssertionError("switching provider with no new credential must 422")
        except HTTPException as exc:
            assert exc.status_code == 422, exc.status_code

        # A pasted subscription token is refused by the REAL probe, before anything is stored.
        _probe_provider_credential = original_probe2
        calls_before = len(put_calls)
        try:
            asyncio.run(put_org_settings_endpoint(
                OrgSettingsPutRequest(provider="claude", credential="sk-ant-oat01-pasted", updated_by="admin"),
                _FakeRequest(),  # type: ignore[arg-type]
            ))
            raise AssertionError("a subscription token must be refused")
        except HTTPException as exc:
            assert exc.status_code == 422, exc.status_code
        assert len(put_calls) == calls_before, "nothing may be stored for a refused token"
    finally:
        org_settings.set_org_settings = original_set_org_settings  # type: ignore[assignment]
        org_settings.record_validation_result = original_record_validation_result2  # type: ignore[assignment]
        secret_store.set_org_credential = original_set_org_credential  # type: ignore[assignment]
        chat_model.get_runtime_auth_token = original_get_runtime_auth_token  # type: ignore[assignment]
        org_settings.get_org_settings = original_get_org_settings2  # type: ignore[assignment]
        _probe_provider_credential = original_probe2

    # C-B fix round (Critical, proved by execution): the actual admin recovery path I-1 exists for
    # -- a persisted last_validation_ok=False (revoked credential, banner up) + the admin pastes a
    # NEW working credential + saves -- must flip session_ready True IMMEDIATELY, not leave it
    # falsely stuck for up to an hour. The static _get_existing() stub above (fixed
    # last_validation_ok=True) could never have caught this -- proving it needs a STATEFUL fake
    # row, since the bug is specifically about what put_org_settings_endpoint's own trailing
    # _org_settings_response() call reads back AFTER the save actually ran.
    class _FakeRow:
        """In-memory org settings row that the recovery stand-ins read and write."""
        def __init__(self) -> None:
            """A Claude row whose last validation failed a minute ago (inside the re-probe window)."""
            self.provider = "claude"
            self.credential_secret_name = "org-credential-secret"
            self.last_validation_ok = False  # the exact stuck state the review reproduced
            self.last_validated_at = datetime.utcnow() - timedelta(minutes=1)  # fresh -- inside the 1h window
            self.updated_at = datetime(2026, 1, 1)
            self.updated_by = "admin"

        def snapshot(self) -> org_settings.OrgSettings:
            """The row as an OrgSettings value."""
            return org_settings.OrgSettings(
                provider=self.provider, credential_secret_name=self.credential_secret_name,
                updated_at=self.updated_at, updated_by=self.updated_by,
                last_validation_ok=self.last_validation_ok, last_validated_at=self.last_validated_at,
            )

    fake_row = _FakeRow()

    async def _recovery_get_org_settings() -> org_settings.OrgSettings:
        """Stand-in org settings read from the fake row."""
        return fake_row.snapshot()

    async def _recovery_set_org_settings(provider: str, secret_name: str | None, updated_by: str) -> None:
        """Stand-in org settings write into the fake row."""
        fake_row.provider, fake_row.credential_secret_name, fake_row.updated_by = provider, secret_name, updated_by

    async def _recovery_record_validation_result(ok: bool) -> None:
        """Stand-in that records the validation result and time on the fake row."""
        fake_row.last_validation_ok = ok
        fake_row.last_validated_at = datetime.utcnow()

    async def _recovery_get_org_credential(secret_name: str) -> str:
        """Stand-in credential read; its value does not matter here."""
        return "irrelevant-for-this-check"

    async def _recovery_set_org_credential(value: str, *, set_by: str | None = None) -> str:
        """Stand-in credential store returning the secret name."""
        return "org-credential-secret"

    async def _recovery_get_runtime_auth_token() -> str:
        """Stand-in token read returning a working key."""
        return "fresh-good-key"

    recovery_original_get_org_settings = org_settings.get_org_settings
    recovery_original_set_org_settings = org_settings.set_org_settings
    recovery_original_record_validation_result = org_settings.record_validation_result
    recovery_original_get_org_credential = secret_store.get_org_credential
    recovery_original_set_org_credential = secret_store.set_org_credential
    recovery_original_get_runtime_auth_token = chat_model.get_runtime_auth_token
    recovery_original_probe = _probe_provider_credential
    org_settings.get_org_settings = _recovery_get_org_settings  # type: ignore[assignment]
    org_settings.set_org_settings = _recovery_set_org_settings  # type: ignore[assignment]
    org_settings.record_validation_result = _recovery_record_validation_result  # type: ignore[assignment]
    secret_store.get_org_credential = _recovery_get_org_credential  # type: ignore[assignment]
    secret_store.set_org_credential = _recovery_set_org_credential  # type: ignore[assignment]
    chat_model.get_runtime_auth_token = _recovery_get_runtime_auth_token  # type: ignore[assignment]
    _probe_provider_credential = _tracking_probe_ok
    try:
        # Premise check -- proves the setup genuinely reproduces the stuck state the review found
        # (not a vacuous test that would pass regardless): a plain re-read, no save, must already
        # report session_ready=False from the persisted False alone.
        stuck = asyncio.run(_org_settings_response())
        assert stuck.session_ready is False, f"premise check failed -- setup does not reproduce the stuck state: {stuck}"

        response = asyncio.run(put_org_settings_endpoint(
            OrgSettingsPutRequest(provider="claude", credential="sk-ant-fresh-good-key", updated_by="admin"),
            _FakeRequest(),  # type: ignore[arg-type]
        ))
        assert response.session_ready is True, (
            f"a successful save must flip session_ready True immediately, not leave a stale "
            f"persisted False stuck for up to an hour: {response}"
        )
        assert fake_row.last_validation_ok is True, "record_validation_result(True) was never called on a successful save"
    finally:
        org_settings.get_org_settings = recovery_original_get_org_settings  # type: ignore[assignment]
        org_settings.set_org_settings = recovery_original_set_org_settings  # type: ignore[assignment]
        org_settings.record_validation_result = recovery_original_record_validation_result  # type: ignore[assignment]
        secret_store.get_org_credential = recovery_original_get_org_credential  # type: ignore[assignment]
        secret_store.set_org_credential = recovery_original_set_org_credential  # type: ignore[assignment]
        chat_model.get_runtime_auth_token = recovery_original_get_runtime_auth_token  # type: ignore[assignment]
        _probe_provider_credential = recovery_original_probe
    return original_get_runtime_auth_token


def _demo_new_ticket_shaped_request(original_get_runtime_auth_token, _FakeRequest, _demo_ambient_secret):
    """Self-check part 6: provisioning -- an empty credential stops early, a stored provider is reused,
    container liveness, and runtime settings."""
    global _fetch_default_branch, get_sandbox_provider
    import asyncio

    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    class _ProvisionMustNotBeCalled:
        """Sandbox provider stand-in whose provision must never run."""
        async def provision(self, **kwargs: Any) -> Any:
            """Fails the check if reached."""
            raise AssertionError("provider.provision() must never be reached when the credential is empty")

    async def _stub_get_session_none(thread_id: str) -> dict[str, Any] | None:
        """Stand-in session read: never provisioned before."""
        return None  # "no prior row" -- this test's own session_id has never been provisioned

    async def _must_not_reach_fetch_default_branch(*args: Any, **kwargs: Any) -> str:
        """Fails the check if the default-branch lookup is reached."""
        raise AssertionError("_fetch_default_branch must never be reached when the credential is empty")

    async def _stub_get_provider_fixed() -> str:
        """Stand-in live provider read: claude."""
        return "claude"

    async def _stub_empty_runtime_auth_token(provider: str | None = None) -> str:
        """Stand-in token read returning no credential, asserting the provider was resolved first."""
        assert provider == "claude", (
            f"provision_session must resolve chat_provider (stored-or-live) BEFORE fetching the "
            f"credential, and pass that same value through -- got provider={provider!r}"
        )
        return ""

    original_get_session3 = session_store.get_session
    original_fetch_default_branch = _fetch_default_branch
    original_get_sandbox_provider = get_sandbox_provider
    original_get_provider = chat_model.get_provider
    session_store.get_session = _stub_get_session_none  # type: ignore[assignment]
    _fetch_default_branch = _must_not_reach_fetch_default_branch
    chat_model.get_runtime_auth_token = _stub_empty_runtime_auth_token  # type: ignore[assignment]
    chat_model.get_provider = _stub_get_provider_fixed  # type: ignore[assignment]
    get_sandbox_provider = lambda: _ProvisionMustNotBeCalled()  # noqa: E731
    try:
        asyncio.run(provision_session(
            # A New Ticket shaped request (no branch) -- if the 409 didn't actually fire first,
            # this would hit _must_not_reach_fetch_default_branch immediately.
            ProvisionRequest(thread_id="t-selfcheck", owner="octocat", repo="demo"),
            _FakeRequest(),  # type: ignore[arg-type]
        ))
        raise AssertionError("provision_session must 409 when no runtime auth credential is configured")
    except HTTPException as exc:
        assert exc.status_code == 409, exc.status_code
    finally:
        session_store.get_session = original_get_session3  # type: ignore[assignment]
        _fetch_default_branch = original_fetch_default_branch
        chat_model.get_runtime_auth_token = original_get_runtime_auth_token  # type: ignore[assignment]
        chat_model.get_provider = original_get_provider  # type: ignore[assignment]
        get_sandbox_provider = original_get_sandbox_provider

    # Phase E audit I-3, the actual fix (not just the fallback exercised above): a session that
    # already has a STORED provider must have that value reach both get_runtime_auth_token and
    # provider.provision -- never a live re-read, even when the live org setting has since
    # changed to something else. "copilot" below is deliberately the OPPOSITE of the stored
    # "claude" so a regression that fell back to live can't accidentally pass by coincidence, and
    # chat_model.get_provider is tracked too, proving it is never even CALLED (short-circuited by
    # `stored_provider or ...`), not merely overridden after the fact.
    from .sandbox.provider import SandboxSession

    i3_calls: list[tuple[str, str | None]] = []

    async def _i3_get_session_with_stored_provider(thread_id: str) -> dict[str, Any] | None:
        """Stand-in session read: an in-progress session with a stored provider."""
        return {
            "source_branch": "main", "status": "in_progress", "provider": "claude",
            "user_login": "i3-selfcheck-user",
        }

    async def _i3_get_provider_live_disagrees() -> str:
        """Stand-in live provider read that disagrees with the stored one, recording the call."""
        i3_calls.append(("get_provider", None))
        return "copilot"

    async def _i3_get_runtime_auth_token(provider: str | None = None) -> str:
        """Stand-in token read recording which provider it was asked for."""
        i3_calls.append(("get_runtime_auth_token", provider))
        return "fake-token-i3"

    async def _i3_personal(provider_name: str | None, github_id: str) -> str | None:
        """Stand-in personal-token read: the CALLER (99) saved one."""
        i3_calls.append(("personal", f"{provider_name}:{github_id}"))
        return "sk-ant-oat01-caller-99" if github_id == "99" else None

    async def _i3_hand(thread_id: str, token: str | None) -> None:
        """Stand-in for the cli.env write: records whose token the next turns get."""
        i3_calls.append(("hand", token))

    async def _i3_list_sessions_none_open(owner: str, repo: str) -> list[str]:
        """Stand-in open-ticket query: none."""
        return []  # this test's own thread is resuming, not competing with another open ticket

    async def _i3_get_repo_auth_settings(owner: str, repo: str) -> dict[str, Any]:
        """Stand-in repo sign-in settings: the defaults."""
        return dict(repo_auth_settings.DEFAULT_SETTINGS)  # real read shares session_store's pool -- stub it out

    async def _i3_get_repo_test_users(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in test users: none."""
        return []  # same reason: a real read here shares session_store's pool, cross-event-loop unsafe in _demo

    class _I3FakeSandboxProvider:
        """Sandbox provider stand-in that records which provider it was asked to provision."""
        async def provision(self, **kwargs: Any) -> SandboxSession:
            """Records the provider and returns a local session."""
            i3_calls.append(("provider.provision", kwargs.get("provider")))
            return SandboxSession(kwargs["session_id"], "localhost", 0, "")

    async def _i3_set_session_provider_must_not_be_called(thread_id: str, provider: str) -> None:
        """Fails the check if a stored provider is overwritten."""
        raise AssertionError(
            "set_session_provider must never be called when this session already has a stored "
            "provider -- Minor 3's backfill is for a NULL-provider legacy row only"
        )

    original_get_session_i3 = session_store.get_session
    original_get_provider_i3 = chat_model.get_provider
    original_get_runtime_auth_token_i3 = chat_model.get_runtime_auth_token
    original_get_sandbox_provider_i3 = get_sandbox_provider
    original_set_session_provider_i3 = session_store.set_session_provider
    original_list_sessions_i3 = session_store._open_session_ids
    original_get_repo_auth_settings_i3 = repo_auth_settings.get_settings
    original_get_repo_test_users_i3 = repo_test_users.get_users
    session_store.get_session = _i3_get_session_with_stored_provider  # type: ignore[assignment]
    chat_model.get_provider = _i3_get_provider_live_disagrees  # type: ignore[assignment]
    chat_model.get_runtime_auth_token = _i3_get_runtime_auth_token  # type: ignore[assignment]
    session_store.set_session_provider = _i3_set_session_provider_must_not_be_called  # type: ignore[assignment]
    session_store._open_session_ids = _i3_list_sessions_none_open  # type: ignore[assignment]
    repo_auth_settings.get_settings = _i3_get_repo_auth_settings  # type: ignore[assignment]
    repo_test_users.get_users = _i3_get_repo_test_users  # type: ignore[assignment]
    get_sandbox_provider = lambda: _I3FakeSandboxProvider()  # noqa: E731

    # The repo's config values reach the fresh sandbox right after provision (a new tmpfs is empty):
    # the env files and the names snapshot, with no platform values yet (each boot adds its own).
    async def _i3_prepare(provider: Any, thread_id: str, *, owner: str, repo: str, platform: Any) -> None:
        """Stand-in for preparing the app environment: records the call."""
        i3_calls.append(("prepare_app_env", f"{thread_id}:{owner}/{repo}:{platform}"))

    import sys
    from unittest.mock import patch as _i3_patch

    try:
        with _i3_patch.object(app_config, "prepare_app_env", _i3_prepare), \
                _i3_patch.object(sys.modules[__name__], "_personal_claude_token", _i3_personal), \
                _i3_patch.object(sys.modules[__name__], "_hand_claude_token", _i3_hand):
            response = asyncio.run(provision_session(
                ProvisionRequest(
                    thread_id="t-i3-selfcheck", owner="octocat", repo="already-connected-repo", branch="main",
                    github_id="99",  # whoever opens it now: THEIR token drives the turns that follow
                ),
                _FakeRequest(),  # type: ignore[arg-type]
            ))
        assert response.status == "ready", response
        assert response.branch == "main", "an existing session must echo its own stored source_branch"
    finally:
        session_store.get_session = original_get_session_i3  # type: ignore[assignment]
        chat_model.get_provider = original_get_provider_i3  # type: ignore[assignment]
        chat_model.get_runtime_auth_token = original_get_runtime_auth_token_i3  # type: ignore[assignment]
        session_store.set_session_provider = original_set_session_provider_i3  # type: ignore[assignment]
        session_store._open_session_ids = original_list_sessions_i3  # type: ignore[assignment]
        repo_auth_settings.get_settings = original_get_repo_auth_settings_i3  # type: ignore[assignment]
        repo_test_users.get_users = original_get_repo_test_users_i3  # type: ignore[assignment]
        get_sandbox_provider = original_get_sandbox_provider_i3
        registry.pop("t-i3-selfcheck")
        repo_auth_settings.pop_for_thread("t-i3-selfcheck")
        repo_test_users.pop_for_thread("t-i3-selfcheck")

    assert i3_calls[-1] == ("hand", "sk-ant-oat01-caller-99"), (
        f"the signed-in caller's (99) own token must drive the turns that follow, handed over last -- got {i3_calls}"
    )
    assert i3_calls[-2] == ("prepare_app_env", "t-i3-selfcheck:octocat/already-connected-repo:None"), i3_calls
    assert i3_calls[:-2] == [("get_runtime_auth_token", "claude"), ("personal", "claude:99"), ("provider.provision", "claude")], (
        f"the session's STORED provider ('claude') must reach every call, and live get_provider() "
        f"must never even be invoked (it would have returned the disagreeing 'copilot') -- got {i3_calls}"
    )

    # Minor 3 (Phase E audit I-3 review): a legacy pre-0008 row (existing, but provider=None) must
    # get backfilled via set_session_provider with whatever chat_provider resolved to (the live
    # setting, since there's no stored value to prefer) -- so it stops resolving live on every
    # future reprovision instead of just this one.
    m3_calls: list[tuple[str, str]] = []

    async def _m3_get_session_null_provider(thread_id: str) -> dict[str, Any] | None:
        """Stand-in session read: an in-progress session with no stored provider."""
        return {
            "source_branch": "main", "status": "in_progress", "provider": None,
            "user_login": "m3-selfcheck-user",
        }

    async def _m3_get_provider_live() -> str:
        """Stand-in live provider read: claude."""
        return "claude"

    async def _m3_get_runtime_auth_token(provider: str | None = None) -> str:
        """Stand-in token read."""
        return "fake-token-m3"

    async def _m3_set_session_provider(thread_id: str, provider: str) -> None:
        """Stand-in that records the provider stored for the session."""
        m3_calls.append((thread_id, provider))

    async def _m3_list_sessions_none_open(owner: str, repo: str) -> list[str]:
        """Stand-in open-ticket query: none."""
        return []

    async def _m3_get_repo_auth_settings(owner: str, repo: str) -> dict[str, Any]:
        """Stand-in repo sign-in settings: the defaults."""
        return dict(repo_auth_settings.DEFAULT_SETTINGS)

    async def _m3_get_repo_test_users(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in test users: none."""
        return []

    class _M3FakeSandboxProvider:
        """Sandbox provider stand-in that provisions a local session."""
        async def provision(self, **kwargs: Any) -> SandboxSession:
            """Returns a local session."""
            return SandboxSession(kwargs["session_id"], "localhost", 0, "")

    original_get_session_m3 = session_store.get_session
    original_get_provider_m3 = chat_model.get_provider
    original_get_runtime_auth_token_m3 = chat_model.get_runtime_auth_token
    original_set_session_provider_m3 = session_store.set_session_provider
    original_get_sandbox_provider_m3 = get_sandbox_provider
    original_list_sessions_m3 = session_store._open_session_ids
    original_get_repo_auth_settings_m3 = repo_auth_settings.get_settings
    original_get_repo_test_users_m3 = repo_test_users.get_users
    session_store.get_session = _m3_get_session_null_provider  # type: ignore[assignment]
    chat_model.get_provider = _m3_get_provider_live  # type: ignore[assignment]
    chat_model.get_runtime_auth_token = _m3_get_runtime_auth_token  # type: ignore[assignment]
    session_store.set_session_provider = _m3_set_session_provider  # type: ignore[assignment]
    session_store._open_session_ids = _m3_list_sessions_none_open  # type: ignore[assignment]
    repo_auth_settings.get_settings = _m3_get_repo_auth_settings  # type: ignore[assignment]
    repo_test_users.get_users = _m3_get_repo_test_users  # type: ignore[assignment]
    get_sandbox_provider = lambda: _M3FakeSandboxProvider()  # noqa: E731
    from unittest.mock import AsyncMock as _m3_AsyncMock
    from unittest.mock import patch as _m3_patch

    # A failed env-file write is only logged: every boot writes the files again.
    _m3_prepare = _m3_AsyncMock(side_effect=RuntimeError("failed to write /home/vscode/aidw-env/app.env"))
    try:
        with _m3_patch.object(app_config, "prepare_app_env", _m3_prepare), \
                _m3_patch.object(sys.modules[__name__], "_hand_claude_token", _m3_AsyncMock()):
            response_m3 = asyncio.run(provision_session(
                ProvisionRequest(
                    thread_id="t-m3-selfcheck", owner="octocat", repo="already-connected-repo", branch="main",
                ),
                _FakeRequest(),  # type: ignore[arg-type]
            ))
        assert response_m3.status == "ready" and _m3_prepare.await_count == 1, (response_m3, _m3_prepare)
    finally:
        session_store.get_session = original_get_session_m3  # type: ignore[assignment]
        chat_model.get_provider = original_get_provider_m3  # type: ignore[assignment]
        chat_model.get_runtime_auth_token = original_get_runtime_auth_token_m3  # type: ignore[assignment]
        session_store.set_session_provider = original_set_session_provider_m3  # type: ignore[assignment]
        session_store._open_session_ids = original_list_sessions_m3  # type: ignore[assignment]
        repo_auth_settings.get_settings = original_get_repo_auth_settings_m3  # type: ignore[assignment]
        repo_test_users.get_users = original_get_repo_test_users_m3  # type: ignore[assignment]
        get_sandbox_provider = original_get_sandbox_provider_m3
        registry.pop("t-m3-selfcheck")
        repo_auth_settings.pop_for_thread("t-m3-selfcheck")
        repo_test_users.pop_for_thread("t-m3-selfcheck")

    assert m3_calls == [("t-m3-selfcheck", "claude")], (
        f"a legacy NULL-provider row must be stamped with the live-resolved chat_provider on "
        f"reprovision, got {m3_calls}"
    )

    # _verified_container_alive (2026-09-11 fix): must probe even with NO registry entry -- an
    # agent restart wipes the registry but not the container -- not just verify a phantom that's
    # already there. Covers both new directions plus the two pre-existing ones (phantom eviction,
    # no-probe-capability fallback) so this one fix can't silently regress either.
    from .sandbox.provider import SandboxSession

    class _CAFakeProvider:
        """Sandbox provider stand-in with a fixed container liveness answer."""
        def __init__(self, alive: bool | None) -> None:
            """A provider answering `alive` (None: it has no liveness probe at all)."""
            self._alive = alive  # None means "no is_session_alive at all" (duck-typed optional)

        async def is_session_alive(self, session_id: str) -> bool:  # noqa: ARG002
            """The fixed liveness answer."""
            assert self._alive is not None, "must not be called on a provider without this method"
            return self._alive

    class _CANoProbeProvider:
        """Sandbox provider stand-in without a liveness probe."""
        pass  # deliberately no is_session_alive -- duck-typed optional

    original_get_sandbox_provider_ca = get_sandbox_provider
    try:
        # No registry entry, container genuinely still running: must probe and say True, not
        # short-circuit False the way the pre-fix version did.
        get_sandbox_provider = lambda: _CAFakeProvider(True)  # noqa: E731
        assert registry.get("t-ca-selfcheck") is None
        assert asyncio.run(_verified_container_alive("t-ca-selfcheck")) is True

        # No registry entry, container genuinely gone: still correctly False.
        get_sandbox_provider = lambda: _CAFakeProvider(False)  # noqa: E731
        assert asyncio.run(_verified_container_alive("t-ca-selfcheck")) is False

        # Registry entry present but the probe says dead (phantom, pre-existing 2026-08-31 case):
        # evicted, and reported False.
        registry.set("t-ca-selfcheck", SandboxSession("t-ca-selfcheck", "localhost", 0, ""))
        get_sandbox_provider = lambda: _CAFakeProvider(False)  # noqa: E731
        assert asyncio.run(_verified_container_alive("t-ca-selfcheck")) is False
        assert registry.get("t-ca-selfcheck") is None, "a dead-probe entry must be evicted"

        # No is_session_alive at all: falls back to the plain registry answer, both ways.
        get_sandbox_provider = lambda: _CANoProbeProvider()  # noqa: E731
        assert asyncio.run(_verified_container_alive("t-ca-selfcheck")) is False
        registry.set("t-ca-selfcheck", SandboxSession("t-ca-selfcheck", "localhost", 0, ""))
        assert asyncio.run(_verified_container_alive("t-ca-selfcheck")) is True
    finally:
        get_sandbox_provider = original_get_sandbox_provider_ca
        registry.pop("t-ca-selfcheck")

    # D1 (ACI disabled): a deployment still set to SANDBOX_PROVIDER=azure gets the stub provider. The
    # liveness probe the session list/detail use answers False (no raise), and provision's existing
    # 502 carries the stub's message for SandboxSessionBoot to render.
    import sys as _d1_sys
    from unittest.mock import AsyncMock
    from unittest.mock import patch as _d1_patch

    from .sandbox.factory import ACI_DISABLED_MESSAGE, DisabledSandboxProvider

    _d1_stub = DisabledSandboxProvider()
    _d1_this = _d1_sys.modules[__name__]
    with _d1_patch.object(_d1_this, "get_sandbox_provider", lambda: _d1_stub), \
            _d1_patch.object(session_store, "get_session", AsyncMock(return_value={
                "source_branch": "main", "status": "in_progress", "provider": "claude", "user_login": "d1-user"})), \
            _d1_patch.object(chat_model, "get_runtime_auth_token", AsyncMock(return_value="fake-token-d1")), \
            _d1_patch.object(session_store, "_open_session_ids", AsyncMock(return_value=[])), \
            _d1_patch.object(repo_auth_settings, "get_settings", AsyncMock(return_value=dict(repo_auth_settings.DEFAULT_SETTINGS))), \
            _d1_patch.object(repo_test_users, "get_users", AsyncMock(return_value=[])), \
            _d1_patch.object(git_ops, "record_run_failure", AsyncMock()):
        assert asyncio.run(_verified_container_alive("t-d1-selfcheck")) is False
        try:
            asyncio.run(provision_session(
                ProvisionRequest(thread_id="t-d1-selfcheck", owner="octocat", repo="demo", branch="main"),
                _FakeRequest(),  # type: ignore[arg-type]
            ))
            raise AssertionError("provisioning on the disabled ACI provider must fail")
        except HTTPException as exc:
            assert exc.status_code == 502 and ACI_DISABLED_MESSAGE in exc.detail, (exc.status_code, exc.detail)
    registry.pop("t-d1-selfcheck")
    repo_auth_settings.pop_for_thread("t-d1-selfcheck")
    repo_test_users.pop_for_thread("t-d1-selfcheck")

    # Final-review Fix Round 2, Item 8: ProvisionRequest.code_gen_mode is now a closed Literal, not
    # a bare `str` -- an invalid value must be rejected at the API boundary (422) instead of passing
    # here and only failing later at the DB's own CHECK constraint (a raw 500).
    from pydantic import ValidationError

    _provision_base = {"thread_id": "t-1", "owner": "octocat", "repo": "demo", "branch": "main"}
    for valid_mode in ("yolo", "draft_verify", "mission_critical", None):
        ProvisionRequest(**_provision_base, code_gen_mode=valid_mode)
    assert ProvisionRequest(**_provision_base).code_gen_mode is None, "omitted code_gen_mode must still default to None"
    try:
        ProvisionRequest(**_provision_base, code_gen_mode="some_garbage")
        raise AssertionError("an invalid code_gen_mode must raise ValidationError, not pass silently")
    except ValidationError:
        pass
    def _demo_new_ticket_shaped_request_part2() -> None:
        """_demo_new_ticket_shaped_request, continued: task 7: the runtime_settings_router endpoints, over a real ASGI round-trip (same TestClient; technique as the session-stream check above) with...."""

        # Task 7: the runtime_settings_router endpoints, over a real ASGI round-trip (same TestClient
        # technique as the session-stream check above) with runtime_settings.list_overrides/set_value/
        # delete_value monkeypatched -- no live DB in this environment.
        rt_real_shared_secret_env = os.environ.get("AIDW_AGENT_SHARED_SECRET")
        os.environ["AIDW_AGENT_SHARED_SECRET"] = "demo-secret"  # the guard is fail-closed; use a known test secret
        rt_test_app = FastAPI()
        rt_test_app.include_router(runtime_settings_router)
        rt_test_client = TestClient(rt_test_app, headers={"x-aidw-secret": "demo-secret"})

        _rt_store: dict[str, dict[str, str | None]] = {}

        async def fake_list_overrides() -> dict[str, dict[str, str | None]]:
            """Stand-in runtime_settings.list_overrides over the in-memory store."""
            return dict(_rt_store)

        async def fake_set_value(key: str, formatted_value: str, updated_by: str) -> None:
            """Stand-in runtime_settings.set_value into the in-memory store."""
            _rt_store[key] = {"value": formatted_value, "updated_by": updated_by, "updated_at": "2026-01-01T00:00:00"}

        async def fake_delete_value(key: str, updated_by: str) -> None:  # noqa: ARG001 -- signature symmetry, see runtime_settings.py
            """Stand-in runtime_settings.delete_value from the in-memory store."""
            _rt_store.pop(key, None)

        original_list_overrides = runtime_settings.list_overrides
        original_set_value = runtime_settings.set_value
        original_delete_value = runtime_settings.delete_value
        runtime_settings.list_overrides = fake_list_overrides  # type: ignore[assignment]
        runtime_settings.set_value = fake_set_value  # type: ignore[assignment]
        runtime_settings.delete_value = fake_delete_value  # type: ignore[assignment]
        try:
            list_resp = rt_test_client.get("/runtime-settings")
            assert list_resp.status_code == 200, list_resp.text
            by_name = {s["name"]: s for s in list_resp.json()["settings"]}
            assert len(by_name) > 100, len(by_name)
            assert by_name["SPEC_MAX_VERIFY_CYCLES"]["current_value"] == 5, by_name["SPEC_MAX_VERIFY_CYCLES"]
            assert by_name["SPEC_MAX_VERIFY_CYCLES"]["is_overridden"] is False

            put_resp = rt_test_client.put(
                "/runtime-settings/SPEC_MAX_VERIFY_CYCLES", json={"value": 9, "updated_by": "tester"}
            )
            assert put_resp.status_code == 200, put_resp.text
            put_body = put_resp.json()
            assert put_body["current_value"] == 9, put_body
            assert put_body["is_overridden"] is True and put_body["updated_by"] == "tester", put_body
            assert _rt_store["SPEC_MAX_VERIFY_CYCLES"]["value"] == "9", _rt_store

            # A CSV-typed setting must round-trip through the formatter/parser split (must-fix #1),
            # not just plain scalars.
            csv_resp = rt_test_client.put(
                "/runtime-settings/LIGHTHOUSE_BLOCKING_AUDITS",
                json={"value": ["image-alt", "color-contrast"], "updated_by": "tester"},
            )
            assert csv_resp.status_code == 200, csv_resp.text
            assert sorted(csv_resp.json()["current_value"]) == ["color-contrast", "image-alt"], csv_resp.json()

            # Unknown setting name: 404, never a 500/422.
            unknown_resp = rt_test_client.put("/runtime-settings/_no_such_setting_", json={"value": 1, "updated_by": "t"})
            assert unknown_resp.status_code == 404, unknown_resp.text

            # Malformed value for the setting's own parser: 422, and never reaches set_value (nothing
            # gets persisted).
            bad_resp = rt_test_client.put(
                "/runtime-settings/SPEC_MAX_VERIFY_CYCLES", json={"value": "not-an-int", "updated_by": "tester"}
            )
            assert bad_resp.status_code == 422, bad_resp.text
            assert _rt_store["SPEC_MAX_VERIFY_CYCLES"]["value"] == "9", "a rejected write must not overwrite the prior value"

            # Reset to default: is_overridden flips back to False and the value reverts.
            delete_resp = rt_test_client.delete("/runtime-settings/SPEC_MAX_VERIFY_CYCLES", params={"updated_by": "tester"})
            assert delete_resp.status_code == 200, delete_resp.text
            delete_body = delete_resp.json()
            assert delete_body["current_value"] == 5 and delete_body["is_overridden"] is False, delete_body
            assert "SPEC_MAX_VERIFY_CYCLES" not in _rt_store

            # The sign-in/admin lists: None until saved, then the saved text; the frontend owns the
            # .env fallback. The list shows the env tier when nothing is saved.
            assert rt_test_client.get("/runtime-settings/access").json() == {
                "allowed_orgs": None, "allowed_logins": None, "admin_logins": None, "admin_org": None
            }
            assert rt_test_client.put(
                "/runtime-settings/ALLOWED_GITHUB_LOGINS", json={"value": "id:42, octocat", "updated_by": "tester"}
            ).status_code == 200
            access = rt_test_client.get("/runtime-settings/access").json()
            assert access["allowed_logins"] == "id:42, octocat" and access["admin_org"] is None, access
            from unittest.mock import patch as _acc_patch
            with _acc_patch.dict(os.environ, {"AIDW_ADMIN_GITHUB_ORG": "acme"}):
                listed = {s["name"]: s for s in rt_test_client.get("/runtime-settings").json()["settings"]}
            assert listed["ADMIN_GITHUB_ORG"]["current_value"] == "acme", listed["ADMIN_GITHUB_ORG"]
            assert listed["ADMIN_GITHUB_ORG"]["is_overridden"] is False
        finally:
            runtime_settings.list_overrides = original_list_overrides  # type: ignore[assignment]
            runtime_settings.set_value = original_set_value  # type: ignore[assignment]
            runtime_settings.delete_value = original_delete_value  # type: ignore[assignment]
            if rt_real_shared_secret_env is None:
                os.environ.pop("AIDW_AGENT_SHARED_SECRET", None)
            else:
                os.environ["AIDW_AGENT_SHARED_SECRET"] = rt_real_shared_secret_env

        if _demo_ambient_secret is None:
            os.environ.pop("AIDW_AGENT_SHARED_SECRET", None)
        else:
            os.environ["AIDW_AGENT_SHARED_SECRET"] = _demo_ambient_secret

        # DESIGN.md lint-on-save: blank clears, a bad doc is a 422 with {errors, warnings}, a good one previews.
        _reject_design_errors("   ")
        assert _design_preview(None) is None and _design_preview("  ") is None
        try:
            _reject_design_errors("---\ncolors: [unclosed\n---\n")
            raise AssertionError("malformed frontmatter must be rejected")
        except HTTPException as design_exc:
            assert design_exc.status_code == 422 and set(design_exc.detail) == {"errors", "warnings"}, design_exc.detail
            assert design_exc.detail["errors"], design_exc.detail
        _good_design = "---\ncolors:\n  primary: \"#112233\"\n---\n# X\n"
        _reject_design_errors(_good_design)
        assert "preview" in OrgSettingsResponse.model_fields and "preview" in OrgDesignMdPutResponse.model_fields
        assert _design_preview(_good_design)["colors"] == [{"name": "primary", "value": "#112233"}]

        _demo_review_endpoints()
        _demo_metrics_report_endpoint()
        _demo_plan_wireframe_endpoint()
        _demo_sandbox_in_use_elsewhere()
    _demo_new_ticket_shaped_request_part2()


def _demo_fastapi():
    """A fresh FastAPI app for the governance self-checks."""
    from fastapi import FastAPI
    gov_app = FastAPI()
    return gov_app


def _demo_write_history_row_call(gov_app):
    """Self-check part 7: access-settings saves write only the sections sent, each followed by its history
    row. Returns the governance fakes the later parts share."""
    for gov_router in (repo_access_router, repo_test_config_router, repo_design_settings_router):
        gov_app.include_router(gov_router)
    gov_detected = {
        "status": "detected", "kind": "custom", "tenancy": None, "platform_scaffolded": False,
        "evidence": [{"file": "middleware.ts", "signature": "clerkMiddleware"}], "detected_at": "2026-10-06T00:00:00+00:00",
        "seq": 3,
    }
    gov: dict[str, Any] = {
        "settings": {"auth_mode": "required", "anonymous_routes": []},
        "roles": [{"value": "Admin", "display_name": "Administrator", "description": ""}],
        "users": [], "decision": None, "detected": gov_detected, "config": [], "ack": None,
    }
    gov_history: list[dict[str, Any]] = []
    # Every write and history row, in call order (R77: only the sections a request sent are written,
    # each followed at once by its history row).
    gov_log: list[str] = []

    async def gov_get_settings(owner: str, repo: str) -> dict[str, Any]:
        """Stand-in sign-in settings read."""
        return dict(gov["settings"])

    async def gov_set_settings(owner: str, repo: str, settings: dict[str, Any], updated_by: str | None) -> None:
        """Stand-in sign-in settings write that logs the section."""
        gov["settings"] = repo_auth_settings.normalize(settings)
        gov_log.append("settings")

    async def gov_get_roles(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in roles read."""
        return list(gov["roles"])

    async def gov_set_roles(owner: str, repo: str, roles: list[dict[str, Any]]) -> None:
        """Stand-in roles write that logs the section."""
        gov["roles"] = list(roles)
        gov_log.append("roles")

    async def gov_get_users(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in test users read."""
        return repo_test_users.normalize_users(gov["users"])

    async def gov_set_users(owner: str, repo: str, users: list[dict[str, Any]], updated_by: str | None) -> None:
        """Stand-in test users write that logs the section."""
        gov["users"] = repo_test_users.normalize_users(users)
        gov_log.append("test_users")

    async def gov_get_detected(owner: str, repo: str) -> dict[str, Any] | None:
        """Stand-in detected sign-in read."""
        return gov["detected"]

    async def gov_get_decision(owner: str, repo: str) -> dict[str, Any] | None:
        """Stand-in posture decision read."""
        return gov["decision"]

    async def gov_set_decision(
        owner: str, repo: str, *, posture: str, reason: str, decided_by: str, detected_fingerprint: str,
        detection_seq: int | None,
    ) -> dict[str, Any]:
        """Stand-in posture decision write that logs it."""
        gov["decision"] = {"posture": posture, "decided_by": decided_by, "decided_at": "2026-10-06T12:00:00+00:00",
                           "reason": reason.strip(), "detected_fingerprint": detected_fingerprint,
                           "detection_seq": detection_seq}
        return gov["decision"]

    async def gov_append_history(
        owner: str, repo: str, *, changed_by: str, section: str, before: Any, after: Any, loosening: bool = False,
    ) -> None:
        """Stand-in history append that records the row."""
        gov_history.append({"section": section, "changed_by": changed_by, "loosening": loosening})
        gov_log.append(f"history:{section}")

    async def gov_get_ack(owner: str, repo: str) -> dict[str, Any] | None:
        """Stand-in posture acknowledgment read."""
        return gov["ack"]

    async def gov_set_ack(owner: str, repo: str, *, acknowledged_by: str, policy_version: str) -> dict[str, Any]:
        """Stand-in posture acknowledgment write."""
        gov["ack"] = {"acknowledged_by": acknowledged_by, "acknowledged_at": "2026-10-06T12:00:00+00:00",
                      "policy_version": policy_version}
        return gov["ack"]

    async def gov_set_config(owner: str, repo: str, entries: list[dict[str, Any]], updated_by: str | None) -> None:
        """Stand-in config list write."""
        gov["config"] = repo_test_config.normalize_entries(entries)

    async def gov_get_config(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in config list read, returning copies so a handler must write to change it."""
        return [dict(e) for e in gov["config"]]  # copies: a handler that forgets set_config must not pass

    def gov_perms(push: bool, admin: bool) -> Any:
        """A stand-in GitHub permission lookup answering alice with these rights."""
        async def _fetch(owner: str, repo: str, github_token: str, *, client: Any = None) -> Any:
            """Checks the token and returns alice's permissions."""
            assert github_token == "tok", github_token
            return repo_governance.RepoPermissions(login="alice", push=push, admin=admin)
        return _fetch

    async def gov_no_access(owner: str, repo: str, github_token: str, *, client: Any = None) -> Any:
        """Stand-in permission lookup for a user who cannot see the repo (403)."""
        raise HTTPException(status_code=403, detail="You do not have access to this repository")

    gov_view_perms: list[Any] = []  # the perms each view was built for (None = not checked)

    async def gov_view(owner: str, repo: str, user_login: str | None = None, *, perms: Any = None) -> dict[str, Any]:
        """Stand-in Settings view builder that records the permissions it was built for."""
        gov_view_perms.append(perms)
        return {"view_for": user_login}
    return gov_detected, gov, gov_history, gov_log, gov_view_perms, gov_append_history, gov_get_ack, gov_get_config, gov_get_decision, gov_get_detected, gov_get_roles, gov_get_settings, gov_get_users, gov_no_access, gov_perms, gov_set_ack, gov_set_config, gov_set_decision, gov_set_roles, gov_set_settings, gov_set_users, gov_view


def _demo_r27_decision_carries_fingerprint(gov_app, gov_detected, gov_no_access, gov, gov_history, gov_log, gov_perms):
    """Self-check part 8: a posture decision carries the shown detection's fingerprint; GitHub is asked
    first; a read-only user changes nothing."""
    from unittest.mock import patch

    from fastapi.testclient import TestClient
    gov_client = TestClient(gov_app, headers={"x-aidw-secret": "demo-secret"})
    base = {"owner": "acme", "repo": "app", "github_token": "tok"}
    tighten = {**base, "auth_mode": "required", "anonymous_routes": []}
    loosen = {**base, "auth_mode": "none"}
    # R27: a decision carries the fingerprint of the detection the admin was shown.
    decide = {**base, "posture": "preserve", "reason": "Clerk app",
              "detected_fingerprint": config_inventory.detected_fingerprint(gov_detected)}

    with patch.object(repo_governance, "fetch_repo_permissions", gov_no_access):
        # R84: GitHub is asked FIRST. A caller who can't see the repo gets its 403 even for an
        # invalid body, so the 422s below -- which name stored test users and roles -- never reach them.
        gov["users"] = [{"name": "Old", "email": "", "roles": ["Viewer"]}]
        for body in ({**base, "auth_mode": "anonymous_list", "anonymous_routes": ["/**"]},
                     {**base, "test_users": gov["users"]}):
            resp = gov_client.put("/repo-access-settings", json=body)
            assert resp.status_code == 403 and "Old" not in resp.text and "/**" not in resp.text, resp.text
        gov["users"] = []
        assert not gov_history and not gov_log, (gov_history, gov_log)

    with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=False, admin=False)):
        # A read-only user can change nothing -- not even acknowledge.
        for path, body in (("/repo-access-settings", tighten), ("/repo-access-settings", {**base, "test_users": []}),
                           ("/repo-posture-ack", base),
                           ("/repo-test-config", {**base, "entries": []}),
                           ("/repo-design-settings", {**base, "design_md": None})):
            assert gov_client.put(path, json=body).status_code == 403, path
        # A caller GitHub shows the repo to gets validation before the push/admin check: even
        # read-only, a bad pattern is a 422 naming it (R84: perms -> validate -> require_write).
        resp = gov_client.put("/repo-access-settings", json={**base, "auth_mode": "anonymous_list", "anonymous_routes": ["/**"]})
        assert resp.status_code == 422 and "/**" in resp.json()["detail"], resp.text
        assert not gov_history and not gov_log, (gov_history, gov_log)
    return gov_client, base, tighten, loosen, decide


def _demo_push_only_loosening_even(loosen, base, gov_client, gov, decide, gov_log, gov_history, tighten):
    """Self-check part 9: a push-only user can never loosen sign-in, even mid-lookup, and takes no posture
    decision."""
    from unittest.mock import patch
    # Push-only: no loosening -- not even an empty allowlist (the mode itself moves toward none).
    for body in (loosen, {**base, "auth_mode": "anonymous_list", "anonymous_routes": []}):
        resp = gov_client.put("/repo-access-settings", json=body)
        assert resp.status_code == 403 and "admin" in resp.json()["detail"], resp.text
    # R54: `before` is read AFTER the GitHub lookup. An admin's tightening that lands during
    # it makes a push-only re-send of the old mode a loosening (403), never a silent revert.
    async def tightened_mid_lookup(owner: str, repo: str, github_token: str, *, client: Any = None) -> Any:
        """Permission lookup during which an admin tightens the settings; returns push-only permissions."""
        gov["settings"] = {"auth_mode": "required", "anonymous_routes": []}
        return repo_governance.RepoPermissions(login="alice", push=True, admin=False)

    gov["settings"] = {"auth_mode": "none", "anonymous_routes": []}
    with patch.object(repo_governance, "fetch_repo_permissions", tightened_mid_lookup):
        resp = gov_client.put("/repo-access-settings", json=loosen)
    assert resp.status_code == 403 and gov["settings"]["auth_mode"] == "required", (resp.text, gov)
    # ...and no posture decision, whichever way it goes (R5).
    for posture in ("preserve", "enforce"):
        resp = gov_client.put("/repo-posture-decision", json={**decide, "posture": posture})
        assert resp.status_code == 403 and "admin" in resp.json()["detail"], resp.text
    assert gov["decision"] is None
    # An invalid role value, and a test-user role outside the catalog, are 422s naming them.
    resp = gov_client.put("/repo-access-settings", json={**base, "roles": [{"value": "1bad role", "display_name": "Bad", "description": ""}]})
    assert resp.status_code == 422 and "1bad role" in resp.json()["detail"], resp.text
    resp = gov_client.put("/repo-access-settings", json={**base, "test_users": [{"name": "Ada", "email": "ada@x.test", "roles": ["Auditor"]}]})
    assert resp.status_code == 422 and "Auditor" in resp.json()["detail"], resp.text
    # R1: a test user in the prober's reserved `aidw-probe` namespace (name, slug or email) is a 422 naming it.
    for clash in ({"name": "aidw-probe-all"}, {"name": "Ada", "email": "AIDW-probe-role-x@example.test"}):
        resp = gov_client.put("/repo-access-settings", json={**base, "test_users": [{"email": "", "roles": [], **clash}]})
        detail = resp.json()["detail"]
        assert resp.status_code == 422 and repr(clash["name"]) in detail and "reserved" in detail, resp.text
    def _demo_push_only_loosening_even_part2() -> None:
        """_demo_push_only_loosening_even, continued: R84: a non-string role value is a 422 naming it, never an unhashable-type 500; R84: a crafted non-list test-user `roles` is never an unhandled TypeError (a 500)."""
        nonlocal resp
        # R84: a non-string role value is a 422 naming it, never an unhashable-type 500.
        resp = gov_client.put("/repo-access-settings", json={
            **base, "roles": [*gov["roles"], {"value": ["x"], "display_name": "x", "description": ""}]})
        assert resp.status_code == 422 and "['x']" in resp.json()["detail"], resp.text
        # R84: a crafted non-list test-user `roles` is never an unhandled TypeError (a 500).
        for crafted in (5, True, 1.5):
            resp = gov_client.put("/repo-access-settings", json={**base, "test_users": [{"name": "x", "roles": crafted}]})
            assert resp.status_code in (200, 422), (crafted, resp.status_code, resp.text)
        gov["users"] = []
        gov_log.clear()
        gov_history.clear()
        # R3: an identity setting WITH a value is refused at test-config save; the empty rows the
        # tech-stack scan detects still save. Reserved names behave as in Phase 0a.
        resp = gov_client.put("/repo-test-config", json={**base, "entries": [{"key": "AzureAd__ClientSecret", "value": "real-secret"}]})
        assert resp.status_code == 422 and "AzureAd__ClientSecret" in resp.json()["detail"], resp.text
        assert "sign-in" in resp.json()["detail"], resp.text
        for empty_row in ({"key": "AzureAd:ClientId", "value": "", "source": "detected"},
                          {"key": "NODE_ENV", "value": "", "source": "detected"}):
            assert gov_client.put("/repo-test-config", json={**base, "entries": [empty_row]}).status_code == 200, empty_row
        # Neither is written: a sign-in row is the platform's, a reserved one is dropped -- no history.
        assert not gov_log and gov["config"] == [], (gov_log, gov["config"])
        resp = gov_client.put("/repo-test-config", json={**base, "entries": [{"key": "NODE_OPTIONS", "value": "--require x"}]})
        assert resp.status_code == 422 and "NODE_OPTIONS" in resp.json()["detail"], resp.text
        resp = gov_client.put("/repo-test-config", json={**base, "entries": [{"key": "BASE_URL", "value": "http://x"}]})
        assert resp.status_code == 422 and "test harness" in resp.json()["detail"], resp.text
        assert not gov_log, gov_log
        # A stale Phase 0b role on a stored user never blocks an auth-only save, nor a roles-only
        # write such as the Tech Stack gate's "Add to catalog" (R41, Review Focus 4). R77: each
        # writes only the section(s) it sent -- never the users or the mode it merely read.
        gov["users"] = [{"name": "Old", "email": "", "roles": ["Content Editor"]}]
        assert gov_client.put("/repo-access-settings", json=tighten).status_code == 200
        assert gov_log == ["settings"], gov_log
        gov_log.clear()
        assert gov_client.put("/repo-access-settings", json={**base, "roles": gov["roles"]}).status_code == 200
        assert gov_log == ["roles"], gov_log
        assert not gov_history, gov_history
        catalog = list(gov["roles"])
        resp = gov_client.put("/repo-access-settings", json={
            **base, "roles": [*catalog, {"value": "Viewer", "display_name": "Viewer", "description": ""}]})
        assert resp.status_code == 200 and [h["section"] for h in gov_history] == ["roles"], (resp.text, gov_history)
        gov_history.clear()
        # R34: removing a role a stored test user holds is a 422 naming both...
        gov["users"] = [{"name": "Old", "email": "", "roles": ["Viewer"]}]
        resp = gov_client.put("/repo-access-settings", json={**base, "roles": catalog})
        return resp, catalog
    return _demo_push_only_loosening_even_part2()


def _demo_so_changing_saved_role(resp, gov, gov_client, base, catalog, gov_history, gov_log, tighten):
    """Self-check part 10: role changes and role catalog validation on save."""
    from unittest.mock import patch
    assert resp.status_code == 422 and "'Old'" in resp.json()["detail"] and "Viewer" in resp.json()["detail"], resp.text
    # ...and so is changing a saved role's value (dropped + re-added under its display name).
    gov["users"] = []
    resp = gov_client.put("/repo-access-settings", json={
        **base, "roles": [*catalog, {"value": "Viewers", "display_name": "Viewer", "description": ""}]})
    assert resp.status_code == 422 and "can't be changed" in resp.json()["detail"] and "'Viewer'" in resp.json()["detail"], resp.text
    # R42: a save that SENDS roles validates the catalog it will store -- a description over a
    # lowered cap is a 422 naming it, never set_roles' ValueError (a 500). G4-02: a save that
    # doesn't send roles never writes the catalog, so the stored catalog's own lines never block
    # it -- a tightening goes through.
    gov["roles"] = [{"value": "Admin", "display_name": "Administrator", "description": "Full access"}]
    with patch.object(config, "AIDW_ROLE_DESCRIPTION_MAX_CHARS", 5):
        resp = gov_client.put("/repo-access-settings", json={**base, "roles": gov["roles"]})
        assert resp.status_code == 422 and "at most 5 characters" in resp.json()["detail"], resp.text
        assert not gov_history, "a refused save writes no history"
        gov_log.clear()
        assert gov_client.put("/repo-access-settings", json=tighten).status_code == 200
        assert gov_log == ["settings"] and not gov_history, (gov_log, gov_history)
    gov["roles"] = catalog
    # A push-only catalog + test-user save goes through: one history row per changed section,
    # right after that section's own write, attributed to the GitHub login, never loosening; the
    # new user gets its stable slug.
    gov_log.clear()
    resp = gov_client.put("/repo-access-settings", json={
        **tighten,
        "roles": [*gov["roles"], {"value": "Auditor", "display_name": "Auditor", "description": ""}],
        "test_users": [{"name": "Ada", "email": "ada@x.test", "roles": ["Auditor"]}],
    })
    assert resp.status_code == 200, resp.text
    assert gov_history == [{"section": "roles", "changed_by": "alice", "loosening": False},
                           {"section": "test_users", "changed_by": "alice", "loosening": False}], gov_history
    assert gov_log == ["settings", "roles", "history:roles", "test_users", "history:test_users"], gov_log
    assert gov["users"][0]["slug"] == "ada-x-test", gov["users"]
    # An unchanged re-save writes every section it sent (persisting lazy values) but no history.
    gov_history.clear()
    gov_log.clear()
    resp = gov_client.put("/repo-access-settings", json={**tighten, "roles": gov["roles"], "test_users": gov["users"]})
    assert resp.status_code == 200 and gov_history == [], (resp.text, gov_history)
    assert gov_log == ["settings", "roles", "test_users"], gov_log
    # R37: the one-time rollout acknowledgment (Settings' Acknowledge) is push-level, and once.
    resp = gov_client.put("/repo-posture-ack", json=base)
    assert resp.status_code == 200 and gov["ack"]["acknowledged_by"] == "alice", resp.text
    assert gov["ack"]["policy_version"] == access_policy.POLICY_VERSION
    assert gov_history == [{"section": "posture_ack", "changed_by": "alice", "loosening": False}], gov_history
    assert gov_client.put("/repo-posture-ack", json=base).status_code == 200 and len(gov_history) == 1, "acknowledged once"
    gov["ack"] = None
    gov_history.clear()


def _demo_g4_r49_save_stores(gov, gov_history, gov_detected, gov_perms, gov_client, decide, base):
    """Self-check part 11: a save stores one normalised list, writes history only on change, and handles
    secret writes."""
    from unittest.mock import patch
    with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=True, admin=True)):
        resp = gov_client.put("/repo-access-settings", json={**base, "auth_mode": "anonymous_list", "anonymous_routes": ["/health", "/public/*"]})
        assert resp.status_code == 200, resp.text
        assert gov["settings"] == {"auth_mode": "anonymous_list", "anonymous_routes": ["/health", "/public/*"]}, gov
        assert [(h["section"], h["loosening"]) for h in gov_history] == [("auth_mode", True), ("anonymous_routes", True)], gov_history
        # G4-03 (R49): the save stores, diffs for history and returns ONE normalised list -- re-sending
        # the stored routes with a duplicate is no change, so no history row.
        gov_history.clear()
        resp = gov_client.put("/repo-access-settings", json={
            **base, "auth_mode": "anonymous_list", "anonymous_routes": ["/health", "/public/*", "/health"]})
        assert resp.status_code == 200 and gov_history == [], (resp.text, gov_history)
        assert gov["settings"]["anonymous_routes"] == ["/health", "/public/*"] and resp.json() == {"view_for": "alice"}, (resp.text, gov)
        # Only the allowlist mode keeps routes, whatever the body says...
        assert gov_client.put("/repo-access-settings", json={**base, "auth_mode": "required", "anonymous_routes": ["/health"]}).status_code == 200
        assert gov["settings"]["anonymous_routes"] == [], gov
        # ...so only it checks them (G4-04): a pattern left in a hidden textarea never blocks a save.
        assert gov_client.put("/repo-access-settings", json={**base, "auth_mode": "required", "anonymous_routes": ["/**"]}).status_code == 200
        # R27: a decision for a detection the admin wasn't shown (the page went stale) is a 409.
        resp = gov_client.put("/repo-posture-decision", json={**decide, "detected_fingerprint": "0" * 16})
        assert resp.status_code == 409 and "reload" in resp.json()["detail"] and gov["decision"] is None, resp.text
        # R115: a detection written between _decide_posture's check and its write (another session's
        # Tech Stack gate) misses set_posture_decision's seq check -- None -- and is the same 409,
        # with no history row and no acknowledgment.
        async def gov_lost_race(owner: str, repo: str, **_kw: Any) -> None:
            """Stand-in for set_posture_decision losing the race to a newer detection (returns None)."""
            return None

        rows_before = len(gov_history)
        with patch.object(repo_auth_settings, "set_posture_decision", gov_lost_race):
            resp = gov_client.put("/repo-posture-decision", json=decide)
        assert resp.status_code == 409 and "reload" in resp.json()["detail"], resp.text
        assert len(gov_history) == rows_before and gov["decision"] is None and gov["ack"] is None, (gov_history, gov)
        # The decider comes from GitHub, never the body; the decision is bound to this detection --
        # its fingerprint and its seq (R55: a detection that flips back gets a new seq).
        resp = gov_client.put("/repo-posture-decision", json={**decide, "decided_by": "mallory"})
        assert resp.status_code == 200, resp.text
        assert (gov["decision"]["decided_by"], gov["decision"]["posture"]) == ("alice", "preserve"), gov["decision"]
        assert gov["decision"]["detected_fingerprint"] == config_inventory.detected_fingerprint(gov_detected)
        assert gov["decision"]["detection_seq"] == 3, gov["decision"]
        # Undecided Clerk runs enforce by default (P31), so preserve relaxes what runs: a loosening row. Deciding
        # also gives the one-time acknowledgment (R37).
        assert gov_history[-2:] == [{"section": "posture_decision", "changed_by": "alice", "loosening": True},
                                    {"section": "posture_ack", "changed_by": "alice", "loosening": False}], gov_history
        assert gov["ack"]["acknowledged_by"] == "alice"
        assert gov_client.put("/repo-posture-decision", json={**decide, "posture": "off"}).status_code == 422
        # R11: no decision where none applies -- no detection yet, or one the table settles itself.
        gov["detected"] = None
        resp = gov_client.put("/repo-posture-decision", json=decide)
        assert resp.status_code == 422 and "Tech Stack" in resp.json()["detail"], resp.text
        gov["detected"] = {**gov_detected, "kind": "entra", "tenancy": "single", "evidence": []}
        resp = gov_client.put("/repo-posture-decision", json=decide)
        assert resp.status_code == 422 and "nothing to decide" in resp.json()["detail"], resp.text
        gov["detected"] = gov_detected

    # --- App configuration (repo config values): the list PUT never stores a secret's value,
    # secrets are write-only through /secret, and a removal needs its typed confirmation. ---

    cfg_secrets: dict[str, str] = {}
    cfg_history: list[tuple[str, str, Any, Any]] = []
    cfg_key_missing = {"on": False}

    async def cfg_set_secret(owner: str, repo: str, env_name: str, value: str, *, set_by: str) -> None:
        """Stand-in secret write, failing when the config key is missing."""
        if cfg_key_missing["on"]:
            raise config_secrets.ConfigSecretsUnavailable("the config secret key is not configured")
        cfg_secrets[env_name] = value

    async def cfg_clear_secret(owner: str, repo: str, env_name: str, *, set_by: str) -> None:
        """Stand-in secret clear."""
        cfg_secrets.pop(env_name, None)

    async def cfg_history_rec(
        owner: str, repo: str, *, changed_by: str, section: str, before: Any, after: Any, loosening: bool = False,
    ) -> None:
        """Stand-in history append for config changes."""
        cfg_history.append((section, changed_by, before, after))

    def cfg_row(key: str) -> dict[str, Any]:
        """The stored config entry named `key`."""
        return next(e for e in gov["config"] if e["key"] == key)

    def cfg_delete(env_name: str, confirm: str) -> Any:
        """DELETE one config entry through the test client, confirmed by `confirm`."""
        return gov_client.request("DELETE", "/repo-test-config/entry", json={**base, "env_name": env_name, "confirm": confirm})

    leak = "sk_live_LEAK_9f8e7d6c"
    return cfg_secrets, cfg_history, cfg_key_missing, leak, cfg_clear_secret, cfg_delete, cfg_history_rec, cfg_row, cfg_set_secret


def _demo_read_only_user_gets(gov, cfg_secrets, cfg_history, gov_perms, base, leak, gov_client):
    """Self-check part 12: a read-only user gets 403 on every config write and nothing is stored."""
    from unittest.mock import patch
    gov["config"] = repo_test_config.normalize_entries([
        {"key": "STRIPE_API_KEY", "secret": True, "source": "ai", "added_by": "run:r1"},
        {"key": "PAGE_SIZE", "value": "20", "source": "ai", "added_by": "run:r1", "proposed": True},
        {"key": "WEBHOOK_URL", "value": "http://hook.test", "source": "user", "added_by": "bob", "updated_by": "bob"},
    ])
    # A read-only user gets 403 on every write, and nothing is stored.
    with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=False, admin=False)):
        for method, path, body in (
            ("PUT", "/repo-test-config", {**base, "entries": [{"key": "NEW_FLAG", "value": "1"}]}),
            ("PUT", "/repo-test-config/secret", {**base, "env_name": "STRIPE_API_KEY", "value": leak}),
            ("DELETE", "/repo-test-config/entry", {**base, "env_name": "PAGE_SIZE", "confirm": "PAGE_SIZE"}),
        ):
            resp = gov_client.request(method, path, json=body)
            assert resp.status_code == 403 and leak not in resp.text, (path, resp.status_code, resp.text)
        assert not cfg_secrets and not cfg_history and len(gov["config"]) == 3, (cfg_secrets, cfg_history, gov["config"])


def _demo_test_list_put_ignores(gov_client, base, leak, gov, cfg_secrets, cfg_history, cfg_row, gov_perms):
    """Self-check part 13: values re-sent on secret rows are ignored and secret-like names never turn ordinary."""
    import json
    from unittest.mock import patch
    # test_list_put_ignores_secret_values: a value re-submitted on a secret row is ignored --
    # never stored, never echoed. Client-sent origin metadata is ignored too.
    resp = gov_client.put("/repo-test-config", json={**base, "entries": [
        {"key": "STRIPE_API_KEY", "value": leak, "secret": True},
        {"key": "PAGE_SIZE", "value": "20", "secret": False, "source": "user", "added_by": "mallory", "proposed": False},
        {"key": "WEBHOOK_URL", "value": "http://hook.test", "secret": False},
    ]})
    assert resp.status_code == 200 and leak not in resp.text, resp.text
    assert leak not in json.dumps(gov["config"]) and not cfg_secrets, gov["config"]
    assert not cfg_history, "nothing changed: no history row"
    page = cfg_row("PAGE_SIZE")
    assert (page["source"], page["added_by"], page["updated_by"], page["proposed"]) == ("ai", "run:r1", "", True), page
    # A secret-like name never turns ordinary (C4): sent with a value it is a 422 naming it (the
    # value never echoed); sent blank it simply stays a secret.
    resp = gov_client.put("/repo-test-config", json={**base, "entries": [
        {"key": "STRIPE_API_KEY", "value": leak, "secret": False}]})
    assert resp.status_code == 422 and "STRIPE_API_KEY" in resp.json()["detail"] and leak not in resp.text, resp.text
    assert gov_client.put("/repo-test-config", json={**base, "entries": [
        {"key": "STRIPE_API_KEY", "value": "", "secret": False}]}).status_code == 200
    assert cfg_row("STRIPE_API_KEY")["secret"] is True and not cfg_history, (gov["config"], cfg_history)
    # A person's edit stamps updated_by and ends the AI's proposal; a new row is the person's
    # whatever the body claims; a row left out is kept (removal is DELETE /entry, confirmed).
    edit = [{"key": "PAGE_SIZE", "value": "50", "secret": False},
            {"key": "SMTP_HOST", "value": "smtp.test", "secret": False, "source": "ai",
             "added_by": "run:forged", "proposed": True, "required_at_startup": True}]
    assert gov_client.put("/repo-test-config", json={**base, "entries": edit}).status_code == 200
    page, smtp = cfg_row("PAGE_SIZE"), cfg_row("SMTP_HOST")
    assert (page["value"], page["updated_by"], page["proposed"], page["source"]) == ("50", "alice", False, "ai"), page
    assert (smtp["source"], smtp["added_by"], smtp["updated_by"], smtp["proposed"], smtp["required_at_startup"]) == (
        "user", "alice", "alice", False, True), smtp
    assert [e["key"] for e in gov["config"]] == ["STRIPE_API_KEY", "PAGE_SIZE", "WEBHOOK_URL", "SMTP_HOST"], gov["config"]
    # One `config` history row: names, kinds and ordinary values, before and after.
    assert [h[:2] for h in cfg_history] == [("config", "alice")], cfg_history
    before, after = cfg_history[0][2:]
    assert {"name": "PAGE_SIZE", "kind": "value", "value": "20", "proposed": True} in before, before
    assert {"name": "PAGE_SIZE", "kind": "value", "value": "50"} in after, after
    assert {"name": "STRIPE_API_KEY", "kind": "secret"} in after and len(after) == 4, after
    cfg_history.clear()
    assert gov_client.put("/repo-test-config", json={**base, "entries": edit}).status_code == 200
    assert not cfg_history, "an unchanged re-save writes no history"

    # I1: a person confirms an AI-proposed value as it stands -- `confirm_proposed` on its row
    # is a person edit: no longer proposed, theirs (updated_by), one `config` history row, and
    # from then on config.env (the platform's own test runs, run mode) carries it. Push only.
    gov["config"] += repo_test_config.normalize_entries([
        {"key": "SEARCH_URL", "value": "http://search.test", "source": "ai", "added_by": "run:r2", "proposed": True}])
    assert "SEARCH_URL" not in app_config.confirmed_env(gov["config"]), "unconfirmed: never in config.env"
    confirm = [{"key": "SEARCH_URL", "value": "http://search.test", "secret": False, "confirm_proposed": True}]
    cfg_history.clear()
    with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=False, admin=False)):
        assert gov_client.put("/repo-test-config", json={**base, "entries": confirm}).status_code == 403
    assert cfg_row("SEARCH_URL")["proposed"] is True and not cfg_history, "read-only: nothing confirmed"
    assert gov_client.put("/repo-test-config", json={**base, "entries": confirm}).status_code == 200
    search = cfg_row("SEARCH_URL")
    assert (search["proposed"], search["updated_by"], search["value"], search["source"], search["added_by"]) == (
        False, "alice", "http://search.test", "ai", "run:r2"), search
    assert app_config.confirmed_env(gov["config"])["SEARCH_URL"] == "http://search.test"
    assert [h[:2] for h in cfg_history] == [("config", "alice")], cfg_history
    def _demo_test_list_put_ignores_part2() -> None:
        """_demo_test_list_put_ignores, continued: put_422_no_echo: a malformed list PUT is a 422 in the server's own words -- never FastAPI's; validation error, which echoes the request body (here a secret...."""
        nonlocal after, before, resp
        before, after = cfg_history[0][2:]
        assert {"name": "SEARCH_URL", "kind": "value", "value": "http://search.test", "proposed": True} in before, before
        assert {"name": "SEARCH_URL", "kind": "value", "value": "http://search.test"} in after, after
        cfg_history.clear()
        assert gov_client.put("/repo-test-config", json={**base, "entries": confirm}).status_code == 200
        assert not cfg_history, "nothing left to confirm: no change, no history"
        gov["config"] = [e for e in gov["config"] if e["key"] != "SEARCH_URL"]

        # put_422_no_echo: a malformed list PUT is a 422 in the server's own words -- never FastAPI's
        # validation error, which echoes the request body (here a secret row's value).
        for bad in ({"repo": "app", "github_token": "tok"}, {"owner": "acme", "github_token": "tok"},
                    {**base, "entries": leak}, {**base, "entries": [leak]}, {**base, "entries": [{"key": "A_B"}, 7]}):
            resp = gov_client.put("/repo-test-config", json={**bad, "entries": bad.get("entries", [
                {"key": "STRIPE_API_KEY", "value": leak, "secret": True}])})
            assert resp.status_code == 422 and leak not in resp.text, (bad, resp.status_code, resp.text)
            assert isinstance(resp.json()["detail"], str), resp.text
        # A wrong-typed field or a non-object body is a server-written 422 too, on the list PUT and /secret.
        wrongs = [gov_client.put(path, json=wrong) for path in ("/repo-test-config", "/repo-test-config/secret")
                  for wrong in ({**base, "owner": 5, "entries": [], "value": leak}, {**base, "github_token": [leak]},
                                {**base, "repo": {"x": leak}}, [leak], leak, 5)]
        wrongs.append(gov_client.put("/repo-test-config/secret", json={**base, "env_name": 7, "value": leak}))
        assert all(r.status_code == 422 and leak not in r.text and isinstance(r.json()["detail"], str)
                   for r in wrongs), [r.text for r in wrongs]
        # Names differing only by case are one entry (the secrets table compares them case-insensitively).
        cfg_history.clear()
        n_rows = len(gov["config"])
        assert gov_client.put("/repo-test-config", json={**base, "entries": [
            {"key": "page_size", "value": "50", "secret": False}]}).status_code == 200
        return n_rows
    return _demo_test_list_put_ignores_part2()


def _demo_history_completeness_flipping_required(cfg_history, n_rows, gov, gov_client, base, cfg_row, cfg_delete, leak, cfg_secrets, cfg_key_missing):
    """Self-check part 14: history completeness, corrupt stored lists, the write-only secret endpoint and
    entry deletes."""
    from unittest.mock import patch
    assert len(gov["config"]) == n_rows and not cfg_history, (gov["config"], cfg_history)  # the existing row, unchanged: no new row
    # History completeness: flipping required_at_startup alone is a `config` history row.
    assert gov_client.put("/repo-test-config", json={**base, "entries": [
        {"key": "WEBHOOK_URL", "value": "http://hook.test", "secret": False, "required_at_startup": True}]}).status_code == 200
    assert cfg_row("WEBHOOK_URL")["required_at_startup"] is True
    assert [h[:2] for h in cfg_history] == [("config", "alice")], cfg_history
    assert cfg_history[0][2] != cfg_history[0][3], cfg_history
    assert gov_client.put("/repo-test-config", json={**base, "entries": [
        {"key": "WEBHOOK_URL", "value": "http://hook.test", "secret": False, "required_at_startup": False}]}).status_code == 200
    cfg_history.clear()
    # A corrupt stored row is a 500 with a sentence on every route that reads the list, and a
    # save never overwrites it with an empty list.
    async def cfg_corrupt(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in config read that finds the stored list corrupt."""
        raise repo_test_config.ConfigUnreadable(f"the stored config list for {owner}/{repo} is corrupt")

    kept = [dict(e) for e in gov["config"]]
    corrupt = patch.object(repo_test_config, "get_config", cfg_corrupt)
    corrupt.start()
    corrupt_resps = [
        gov_client.get("/repo-test-config?owner=acme&repo=app"),
        gov_client.put("/repo-test-config", json={**base, "entries": [{"key": "NEW_FLAG", "value": "1"}]}),
        gov_client.put("/repo-test-config/secret", json={**base, "env_name": "STRIPE_API_KEY", "value": leak}),
        cfg_delete("PAGE_SIZE", "PAGE_SIZE"),
    ]
    corrupt.stop()
    assert all(r.status_code == 500 and "corrupt" in r.json()["detail"] and leak not in r.text
               for r in corrupt_resps), [r.text for r in corrupt_resps]
    assert gov["config"] == kept and not cfg_history, "a corrupt row is never overwritten"

    # PUT /secret: write-only -- {set: true}, never the value.
    resp = gov_client.put("/repo-test-config/secret", json={**base, "env_name": "STRIPE_API_KEY", "value": leak})
    assert resp.status_code == 200 and resp.json() == {"set": True} and leak not in resp.text, resp.text
    def _demo_history_completeness_flipping_required_part2() -> None:
        """_demo_history_completeness_flipping_required, continued: only a listed secret takes a value (P5): an ordinary row or an unlisted name is a 422; The encryption key unavailable: a 503 with the server's own words,...."""
        nonlocal resp
        assert cfg_secrets == {"STRIPE_API_KEY": leak}, cfg_secrets
        # Only a listed secret takes a value (P5): an ordinary row or an unlisted name is a 422.
        for name in ("PAGE_SIZE", "UNLISTED_TOKEN"):
            resp = gov_client.put("/repo-test-config/secret", json={**base, "env_name": name, "value": leak})
            assert resp.status_code == 422 and name in resp.json()["detail"] and leak not in resp.text, resp.text
        # The encryption key unavailable: a 503 with the server's own words, nothing stored.
        cfg_secrets.clear()
        cfg_key_missing["on"] = True
        resp = gov_client.put("/repo-test-config/secret", json={**base, "env_name": "STRIPE_API_KEY", "value": leak})
        cfg_key_missing["on"] = False
        assert resp.status_code == 503 and "encryption key" in resp.json()["detail"] and leak not in resp.text, resp.text
        assert not cfg_secrets, cfg_secrets
        # A null value clears it.
        gov_client.put("/repo-test-config/secret", json={**base, "env_name": "STRIPE_API_KEY", "value": leak})
        resp = gov_client.put("/repo-test-config/secret", json={**base, "env_name": "STRIPE_API_KEY", "value": None})
        assert resp.status_code == 200 and resp.json() == {"set": False} and not cfg_secrets, resp.text

        # DELETE /entry: the typed confirmation must match exactly; a secret's is "delete NAME".
        cfg_secrets["STRIPE_API_KEY"] = leak
        for env_name, confirm in (("PAGE_SIZE", "page_size"), ("PAGE_SIZE", ""),
                                  ("STRIPE_API_KEY", "STRIPE_API_KEY"), ("STRIPE_API_KEY", "delete stripe_api_key")):
            resp = cfg_delete(env_name, confirm)
            assert resp.status_code == 400, (env_name, confirm, resp.status_code, resp.text)
        assert len(gov["config"]) == 4 and cfg_secrets, "a refused removal changes nothing"
        assert cfg_delete("NOT_LISTED", "NOT_LISTED").status_code == 404
        cfg_history.clear()
        assert cfg_delete("PAGE_SIZE", "PAGE_SIZE").status_code == 200
        # Removing a secret also clears its stored value.
        resp = cfg_delete("STRIPE_API_KEY", "delete STRIPE_API_KEY")
        return resp
    return _demo_history_completeness_flipping_required_part2()


def _demo_sign_identity_row_stays(cfg_secrets, leak, resp, gov, cfg_history, gov_client, base, cfg_delete):
    """Self-check part 15: a sign-in identity row stays managed on every write path."""
    assert resp.status_code == 200 and leak not in resp.text and not cfg_secrets, (resp.text, cfg_secrets)
    assert [e["key"] for e in gov["config"]] == ["WEBHOOK_URL", "SMTP_HOST"], gov["config"]
    assert [h[:2] for h in cfg_history] == [("config", "alice")] * 2, cfg_history

    # A sign-in (identity) row stays managed at every write: the list PUT can't touch it,
    # /secret refuses it, and DELETE refuses it -- nothing written, no history.
    gov["config"] += repo_test_config.normalize_entries([{"key": "AzureAd:ClientId", "source": "detected"}])
    ident_before = [dict(e) for e in gov["config"]]
    cfg_history.clear()
    resp = gov_client.put("/repo-test-config", json={**base, "entries": [
        {"key": "AzureAd:ClientId", "value": "", "secret": True, "required_at_startup": True},
        {"key": "AzureAd__TenantId", "value": "", "required_at_startup": True}]})
    assert resp.status_code == 200 and gov["config"] == ident_before and not cfg_history, (gov["config"], cfg_history)
    resp = gov_client.put("/repo-test-config/secret", json={**base, "env_name": "AzureAd__ClientId", "value": leak})
    assert resp.status_code == 422 and leak not in resp.text and not cfg_secrets, resp.text
    for confirm in ("AzureAd__ClientId", "delete AzureAd__ClientId"):
        resp = cfg_delete("AzureAd__ClientId", confirm)
        assert resp.status_code == 422 and "platform manages" in resp.json()["detail"], resp.text
    assert gov["config"] == ident_before and not cfg_history, (gov["config"], cfg_history)


def _demo_history_row_ever_holds(cfg_history, leak):
    """Self-check part 16: no history row ever holds a secret's value."""
    import json
    # No history row ever holds a secret's value.
    assert leak not in json.dumps(cfg_history), cfg_history


def _demo_save_answers_settings_view(gov, gov_client, base, gov_perms, gov_no_access, gov_view_perms, tighten):
    """Self-check part 17: ZAP filter and scan policy saves, saves answering with the caller's Settings view,
    and a body-supplied login never counting as identity."""
    from unittest.mock import patch
    gov["config"] = []

    _demo_zap_filters(gov_client, base, gov_perms, gov_no_access, gov_view_perms)
    _demo_scan_policy(gov_client, base, gov_perms)

    # The save answers with the Settings view for the caller (the GitHub login); the page's GET
    # serves the same builder for the login Next forwards.
    with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=True, admin=False)):
        resp = gov_client.put("/repo-access-settings", json=tighten)
        assert resp.status_code == 200 and resp.json() == {"view_for": "alice"}, resp.text
        assert gov_view_perms[-1] == repo_governance.RepoPermissions("alice", True, False), "built for the caller's perms"
    resp = gov_client.get("/repo-settings-view", params={"owner": "acme", "repo": "app", "user_login": "bob"})
    assert resp.status_code == 200 and resp.json() == {"view_for": "bob"}, resp.text
    # A body-supplied login is never identity: without github_token the request is invalid.
    resp = gov_client.put("/repo-access-settings", json={"owner": "acme", "repo": "app", "user_login": "admin", "auth_mode": "none"})
    assert resp.status_code == 422, resp.text


def _demo_part19():
    """Last self-check step: reports success."""
    print("sessions_api self-check: all assertions passed")


def _demo() -> None:
    """`cd agent && uv run python -m src.sessions_api`. GitHub calls go through httpx.MockTransport
    (e.g. _fetch_default_branch's success/failure parsing) -- no live network call."""
    _demo_ambient_secret, sse_events_session_id, original_get_session, original_list_events_by_session = _demo_guard_fail_closed_agent()
    sse_row_session_id, container_alive_calls, original_get_session_row, fake_verified_container_alive = _demo_sse_tail_part_b(original_get_session, original_list_events_by_session, sse_events_session_id)
    _demo_second_loop_tick_s(fake_verified_container_alive, original_get_session_row, sse_row_session_id, container_alive_calls)


    _FakeRequest = _demo_empty_repo_commits_has()

    # === Phase E audit C-1/I-1/I-2: org-settings credential-kind + validation-staleness + the
    # provision 409 backstop. All against the REAL functions with only I/O boundaries (DB, vault,
    # network) monkeypatched -- same technique as the provision checks below -- since
    # dbo.org_settings is a real singleton row (id=1) on whatever DB this runs against, and this
    # self-check must not touch (let alone clobber) that one real row. ===

    original_get_runtime_auth_token = _demo_probe_provider_credential_s(_FakeRequest)

    # provision_session's 409 backstop (I-2c) + its ordering (I-A fix round, Important, proved by
    # execution): an empty runtime_auth_token must fail fast -- before the GitHub default-branch
    # lookup and the Key Vault fetch. Proven here by making EVERY one of those calls raise if
    # reached at all -- not just by catching the 409 itself, which a differently-broken function
    # could also raise, possibly after already doing real work.
    #
    # session_store.get_session is deliberately NOT in that must-not-reach set any more (Phase E
    # audit I-3): it now runs before the credential check on purpose, a pure read used to prefer
    # this session's own stored provider over a live re-resolve -- stubbed below to return None
    # (a genuinely new session, same as this test's real premise) rather than asserting it's
    # unreached. chat_model.get_provider is stubbed too, so this offline check never needs a real
    # org_settings row to resolve chat_provider deterministically.

    _demo_new_ticket_shaped_request(original_get_runtime_auth_token, _FakeRequest, _demo_ambient_secret)

    # --- Governance (spec T6 / Phase 0a, contract C6 / Phase 1): every settings write needs push;
    # loosening sign-in and deciding posture need admin; history records the GitHub login ---
    from unittest.mock import patch

    gov_app = _demo_fastapi()
    gov_detected, gov, gov_history, gov_log, gov_view_perms, gov_append_history, gov_get_ack, gov_get_config, gov_get_decision, gov_get_detected, gov_get_roles, gov_get_settings, gov_get_users, gov_no_access, gov_perms, gov_set_ack, gov_set_config, gov_set_decision, gov_set_roles, gov_set_settings, gov_set_users, gov_view = _demo_write_history_row_call(gov_app)

    with (
        patch.dict(os.environ, {"AIDW_AGENT_SHARED_SECRET": "demo-secret"}),
        patch.object(repo_auth_settings, "get_settings", gov_get_settings),
        patch.object(repo_auth_settings, "set_settings", gov_set_settings),
        patch.object(repo_auth_settings, "get_roles", gov_get_roles),
        patch.object(repo_auth_settings, "set_roles", gov_set_roles),
        patch.object(repo_auth_settings, "get_detected_auth", gov_get_detected),
        patch.object(repo_auth_settings, "get_posture_decision", gov_get_decision),
        patch.object(repo_auth_settings, "set_posture_decision", gov_set_decision),
        patch.object(repo_auth_settings, "get_posture_ack", gov_get_ack),
        patch.object(repo_auth_settings, "set_posture_ack", gov_set_ack),
        patch.object(repo_auth_settings, "append_history", gov_append_history),
        patch.object(repo_test_users, "get_users", gov_get_users),
        patch.object(repo_test_users, "set_users", gov_set_users),
        patch.object(repo_test_config, "set_config", gov_set_config),
        patch.object(repo_test_config, "get_config", gov_get_config),
        patch.object(settings_view, "gather_settings_view", gov_view),
    ):
        gov_client, base, tighten, loosen, decide = _demo_r27_decision_carries_fingerprint(gov_app, gov_detected, gov_no_access, gov, gov_history, gov_log, gov_perms)

        with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=True, admin=False)):
            resp, catalog = _demo_push_only_loosening_even(loosen, base, gov_client, gov, decide, gov_log, gov_history, tighten)
            _demo_so_changing_saved_role(resp, gov, gov_client, base, catalog, gov_history, gov_log, tighten)

        cfg_secrets, cfg_history, cfg_key_missing, leak, cfg_clear_secret, cfg_delete, cfg_history_rec, cfg_row, cfg_set_secret = _demo_g4_r49_save_stores(gov, gov_history, gov_detected, gov_perms, gov_client, decide, base)
        with (
            patch.object(config_secrets, "set_secret", cfg_set_secret),
            patch.object(config_secrets, "clear_secret", cfg_clear_secret),
            patch.object(repo_auth_settings, "append_history", cfg_history_rec),
        ):
            _demo_read_only_user_gets(gov, cfg_secrets, cfg_history, gov_perms, base, leak, gov_client)

            with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=True, admin=False)):
                n_rows = _demo_test_list_put_ignores(gov_client, base, leak, gov, cfg_secrets, cfg_history, cfg_row, gov_perms)
                resp = _demo_history_completeness_flipping_required(cfg_history, n_rows, gov, gov_client, base, cfg_row, cfg_delete, leak, cfg_secrets, cfg_key_missing)
                _demo_sign_identity_row_stays(cfg_secrets, leak, resp, gov, cfg_history, gov_client, base, cfg_delete)
            _demo_history_row_ever_holds(cfg_history, leak)
        _demo_save_answers_settings_view(gov, gov_client, base, gov_perms, gov_no_access, gov_view_perms, tighten)

    _demo_part19()


def _demo_scan_policy(gov_client: Any, base: dict[str, Any], gov_perms: Any) -> None:
    """PUT /repo-scan-policy over _demo's governance app: admin-only, validated in the server's words,
    the normalized document stored under the GitHub login. Its own function, as _demo_zap_filters."""
    from unittest.mock import patch

    store: dict[str, Any] = {"policy": None, "by": None}

    async def set_policy(owner: str, repo: str, policy: dict[str, Any] | None, updated_by: str | None) -> None:
        """Stand-in policy write with the real rule: no scopes clears the policy."""
        # The real set_policy's rule: no scopes stores NULL (clears the policy).
        stored = repo_scan_policy.normalize_policy(policy) if policy and policy.get("scopes") else None
        store["policy"], store["by"] = stored, updated_by

    scope = {"tool": "bandit", "rule_id": "B603", "paths": ["agent/"], "reason": "the agent runs other programs by design"}
    good = {"version": 1, "scopes": [scope]}
    admin_only = settings_view.SETTINGS_TEXT["scan_policy"]["admin_only"]
    with patch.object(repo_scan_policy, "set_policy", set_policy):
        for push in (False, True):
            with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=push, admin=False)):
                resp = gov_client.put("/repo-scan-policy", json={**base, "policy": good})
                assert resp.status_code == 403 and (not push or resp.json()["detail"] == admin_only), resp.text
        assert store["policy"] is None
        with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=True, admin=True)):
            for bad, needle in (
                ({**good, "scopes": [{**scope, "tool": "gitleaks"}]}, "never hides secrets"),
                ({**good, "scopes": [{**scope, "tool": "nope"}]}, "unknown tool"),
                ({**good, "scopes": [{**scope, "reason": ""}]}, "needs a reason"),
                ({**good, "version": 2}, "policy version"),
                ("x", "send the policy"),
            ):
                resp = gov_client.put("/repo-scan-policy", json={**base, "policy": bad})
                assert resp.status_code == 422 and needle in resp.json()["detail"], (bad, resp.text)
            assert store["policy"] is None, "nothing stored on a 422"
            resp = gov_client.put("/repo-scan-policy", json={**base, "policy": good, "updated_by": "mallory"})
            assert resp.status_code == 200 and resp.json() == {"view_for": "alice"}, resp.text
            assert store["policy"] == {"version": 1, "scopes": [{**scope, "paths": ["agent"]}]} and store["by"] == "alice", store
            resp = gov_client.put("/repo-scan-policy", json={**base, "policy": {"version": 1, "scopes": []}})
            assert resp.status_code == 200 and store["policy"] is None, "an empty list clears the policy"


def _demo_zap_filters(gov_client: Any, base: dict[str, Any], gov_perms: Any, gov_no_access: Any, gov_view_perms: list[Any]) -> None:
    """PUT /repo-zap-filters and the Settings GET's permission check, over _demo's governance app (its
    shared secret and fake view in place). Its own function: _demo is at Python's nesting limit."""
    from unittest.mock import patch

    # --- Security alert filters (ZAP, plan Task 5): an admin act either way, validated in the server's
    # words, one `zap_filters` history row per change with its before and after lists. ---
    zap: dict[str, Any] = {"filters": [], "corrupt": False}
    zap_history: list[tuple[str, str, Any, Any, bool]] = []

    async def zap_read(owner: str, repo: str) -> list[dict[str, str]]:
        """Stand-in ZAP filters read, failing when the stored list is marked corrupt."""
        if zap["corrupt"]:
            raise repo_auth_settings.ZapFiltersUnreadable(f"the stored ZAP alert filters for {owner}/{repo} are corrupt")
        return [dict(r) for r in zap["filters"]]  # copies: a handler that forgets set_zap_filters must not pass

    async def zap_set(owner: str, repo: str, filters: list[dict[str, str]]) -> None:
        """Stand-in ZAP filters write (only valid filters reach it)."""
        assert not repo_auth_settings.zap_filter_problems(filters), filters
        zap["filters"] = repo_auth_settings.normalize_zap_filters(filters)

    async def zap_history_rec(
        owner: str, repo: str, *, changed_by: str, section: str, before: Any, after: Any, loosening: bool = False,
    ) -> None:
        """Stand-in history append for filter changes."""
        zap_history.append((section, changed_by, before, after, loosening))

    def put_filters(filters: Any) -> Any:
        """PUT these filters through the test client."""
        return gov_client.put("/repo-zap-filters", json={**base, "filters": filters})

    zap_api = {"rule_id": "10038", "path": "/api/**", "reason": "The API answers JSON only"}
    zap_health = {"rule_id": "10020", "path": "/health", "reason": "A probe endpoint no browser loads"}
    admin_only = settings_view.SETTINGS_TEXT["zap_filters"]["admin_only"]
    def _demo_zap_filters_admin() -> None:
        """_demo_zap_filters, continued: an admin's PUT -- each bad row a 422 in the server's words, then the saves and their history."""
        nonlocal resp
        def _demo_zap_filters_admin_saves() -> None:
            """_demo_zap_filters, continued: an admin's valid PUTs -- what is stored, its history rows, and the Settings view of them."""
            nonlocal resp
            assert all(r["added_at"] for r in stored), stored
            assert zap_history == [("zap_filters", "alice", [], stored, True)], zap_history
            # The same list again: no change, no history.
            assert put_filters([zap_api, zap_health]).status_code == 200 and len(zap_history) == 1, zap_history
            # Removing one: one row, not a loosening; the kept filter keeps who added it and when.
            kept = dict(stored[1])
            assert put_filters([zap_health]).status_code == 200
            assert zap["filters"] == [kept] and zap_history[-1] == ("zap_filters", "alice", stored, [kept], False), zap_history
            # A new reason on the same rule and path is a change, never a loosening.
            assert put_filters([{**zap_health, "reason": "Health probe only"}]).status_code == 200
            assert zap_history[-1][4] is False and zap["filters"][0]["reason"] == "Health probe only", zap_history
            # A corrupt stored list: a 500 with the server's sentence, and it is never overwritten.
            zap["corrupt"] = True
            rows_before = len(zap_history)
            resp = put_filters([zap_api])
            zap["corrupt"] = False
            assert resp.status_code == 500 and resp.json()["detail"] == settings_view.SETTINGS_TEXT["zap_filters"]["unreadable"], resp.text
            assert len(zap_history) == rows_before and zap["filters"][0]["path"] == "/health", zap
            # Clearing every filter is an admin act like any other.
            assert put_filters([]).status_code == 200 and zap["filters"] == [] and zap_history[-1][3] == [], zap_history

        with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=True, admin=True)):
            # Each bad row is a 422 naming it in the server's words; nothing stored, no history.
            for bad, needle in (
                ({**zap_api, "path": "/"}, "every page of the app"), ({**zap_api, "path": "/**"}, "every page of the app"),
                ({**zap_api, "path": ""}, "needs a URL path"), ({**zap_api, "path": "/api/*"}, "trailing '/**'"),
                ({**zap_api, "path": "/a*b/**"}, "trailing '/**'"), ({**zap_api, "path": "api/**"}, "must start with '/'"),
                ({**zap_api, "path": "/api/../admin"}, "'.' or '..'"), ({**zap_api, "path": "/a%2Fb"}, "is not allowed"),
                ({**zap_api, "rule_id": "x1"}, "numeric rule id"), ({**zap_api, "rule_id": 10038}, "numeric rule id"),
                ({**zap_api, "reason": " "}, "needs a reason"), ({"rule_id": "1", "path": "/x"}, "needs a reason"),
            ):
                resp = put_filters([zap_health, bad])
                assert resp.status_code == 422 and needle in resp.json()["detail"], (bad, resp.text)
            # A malformed body is a 422 in the server's own words, never FastAPI's echo of it.
            for wrong in ({**base, "filters": "x"}, {**base}, {"owner": "acme", "repo": "app", "filters": []},
                          {**base, "owner": 5, "filters": []}, [zap_api], "x"):
                resp = gov_client.put("/repo-zap-filters", json=wrong)
                assert resp.status_code == 422 and isinstance(resp.json()["detail"], str), (wrong, resp.text)
            assert zap["filters"] == [] and not zap_history, (zap, zap_history)

            # An admin write: stored normalised (canonical rule id, the repeat dropped), stamped with the
            # GitHub login -- never the body's -- and one history row with before and after: a loosening.
            gov_view_perms.clear()
            resp = put_filters([{**zap_api, "rule_id": "010038", "added_by": "mallory"}, zap_api, zap_health])
            assert resp.status_code == 200 and resp.json() == {"view_for": "alice"}, resp.text
            assert gov_view_perms[-1].admin, "the answer's view enables the admin controls"
            stored = zap["filters"]
            assert [(r["rule_id"], r["path"], r["added_by"]) for r in stored] == [
                ("10038", "/api/**", "alice"), ("10020", "/health", "alice")], stored
            _demo_zap_filters_admin_saves()

    with (
        patch.object(repo_auth_settings, "read_zap_filters", zap_read),
        patch.object(repo_auth_settings, "set_zap_filters", zap_set),
        patch.object(repo_auth_settings, "append_history", zap_history_rec),
    ):
        # Push-only gets 403 with the server's sentence (read-only too): adding, removing, or a bad row.
        for push in (False, True):
            with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=push, admin=False)):
                for filters in ([zap_api], [], [{**zap_api, "path": "/**"}]):
                    resp = put_filters(filters)
                    assert resp.status_code == 403 and (not push or resp.json()["detail"] == admin_only), resp.text
        assert zap["filters"] == [] and not zap_history, (zap, zap_history)

        _demo_zap_filters_admin()
    def _demo_zap_filters_part2() -> None:
        """_demo_zap_filters, continued: the Settings GET asks GitHub for the caller's permissions with the token Next forwards in a header; (never the URL); without one, or when GitHub can't say,...."""
        nonlocal resp

        # The Settings GET asks GitHub for the caller's permissions with the token Next forwards in a header
        # (never the URL); without one, or when GitHub can't say, the page still loads as not-admin.
        view_query = {"owner": "acme", "repo": "app"}
        gov_view_perms.clear()
        with patch.object(repo_governance, "fetch_repo_permissions", gov_perms(push=True, admin=True)):
            assert gov_client.get("/repo-settings-view", params=view_query, headers={GITHUB_TOKEN_HEADER: "tok"}).status_code == 200
            assert gov_client.get("/repo-settings-view", params=view_query).status_code == 200
        with patch.object(repo_governance, "fetch_repo_permissions", gov_no_access):
            assert gov_client.get("/repo-settings-view", params=view_query, headers={GITHUB_TOKEN_HEADER: "tok"}).status_code == 200
        # A malformed 200 from GitHub (a body that isn't JSON, or JSON that isn't an object) is not a 500 for
        # the page either -- the real fetch_repo_permissions over a fake GitHub, logged without the token.
        real_fetch = repo_governance.fetch_repo_permissions
        for user_body, repo_body in ((b"<html>sso</html>", b"<html>sso</html>"), (b'["octocat"]', b'[{"permissions": 1}]'),
                                     (b'{"login": "octocat"}', b'"not an object"')):
            def github(req: httpx.Request, user_body: bytes = user_body, repo_body: bytes = repo_body) -> httpx.Response:
                """Fake GitHub answering /user and the repo with the given bodies."""
                return httpx.Response(200, content=user_body if req.url.path == "/user" else repo_body)

            async def malformed(owner: str, repo: str, github_token: str, *, client: Any = None) -> Any:
                """The real permission lookup against the fake GitHub."""
                async with httpx.AsyncClient(transport=httpx.MockTransport(github)) as fake_github:
                    return await real_fetch(owner, repo, github_token, client=fake_github)

            with patch.object(repo_governance, "fetch_repo_permissions", malformed), patch.object(logger, "warning") as warned:
                resp = gov_client.get("/repo-settings-view", params=view_query, headers={GITHUB_TOKEN_HEADER: "tok-SECRET-9"})
            assert resp.status_code == 200 and warned.called, (user_body, resp.status_code, resp.text)
            assert "tok-SECRET-9" not in repr(warned.call_args_list), warned.call_args_list
        assert [p and p.admin for p in gov_view_perms] == [True, None, None, None, None, None], gov_view_perms
    _demo_zap_filters_part2()


def _demo_plan_wireframe_endpoint() -> None:
    """GET /sessions/{id}/plan-wireframes/{screen}: the draft's wireframe before the approved Plan's, 404 for an
    unknown session or screen, and the shared secret enforced."""
    from types import SimpleNamespace
    from unittest.mock import patch

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    def wireframes(*pairs: tuple[str, str]) -> dict[str, Any]:
        """A Plan document holding the given (screen, html) wireframes."""
        return {"wireframes": {"status": "present", "values": [{"screen": s, "html_source": h} for s, h in pairs]}}

    values = {"stages": {"plan": {"draft": wireframes(("login", "<p>draft</p>")),
                                  "approved_content": wireframes(("login", "<p>old</p>"), ("home", "<p>home</p>"))}}}
    assert _plan_wireframe_html(values, "login") == "<p>draft</p>"
    assert _plan_wireframe_html(values, "home") == "<p>home</p>"
    assert _plan_wireframe_html(values, "missing") is None
    assert _plan_wireframe_html({}, "login") is None
    assert _plan_wireframe_html({"stages": {"plan": {"draft": {"wireframes": [{"screen": "x", "html_source": 1}]}}}}, "x") is None

    async def fake_get_session(session_id: str) -> dict[str, Any] | None:
        """Only session 's1' exists."""
        return {"session_id": "s1"} if session_id == "s1" else None

    async def fake_aget_state(_config: dict[str, Any]) -> Any:
        """The canned checkpoint."""
        return SimpleNamespace(values=values)

    real_secret = os.environ.get("AIDW_AGENT_SHARED_SECRET")
    os.environ["AIDW_AGENT_SHARED_SECRET"] = "demo-secret"
    app = FastAPI()
    app.include_router(router)
    try:
        with patch.object(session_store, "get_session", fake_get_session), patch.object(graph, "aget_state", fake_aget_state):
            client = TestClient(app, headers={"x-aidw-secret": "demo-secret"})
            ok = client.get("/sessions/s1/plan-wireframes/login")
            assert ok.status_code == 200 and ok.json() == {"html": "<p>draft</p>"}, ok.text
            assert client.get("/sessions/s1/plan-wireframes/nope").status_code == 404
            assert client.get("/sessions/s2/plan-wireframes/login").status_code == 404
            assert TestClient(app).get("/sessions/s1/plan-wireframes/login").status_code == 401, "shared secret required"
    finally:
        if real_secret is None:
            os.environ.pop("AIDW_AGENT_SHARED_SECRET", None)
        else:
            os.environ["AIDW_AGENT_SHARED_SECRET"] = real_secret


def _demo_metrics_report_endpoint() -> None:
    """GET /sessions/{id}/metrics-report over a real ASGI round-trip: 404 for an unknown session;
    standalone_html of the stored report -- as JSON, never text/html; with no stored report, the
    server's notice, plus the old EXIT-REPORT.md link only for a session that finished with a
    verdict (it predates the Metrics Report); and the shared secret enforced."""
    from unittest.mock import patch

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    stored = {"schema_version": 1, "verdict": {"merge_ready": True, "yolo": False}}
    rendered: list[dict[str, Any]] = []
    rows = {
        "s-with": {"session_id": "s-with", "status": "completed", "pr_url": "https://github.com/acme/widget/pull/7"},
        "s-running": {"session_id": "s-running", "status": "running"},
        "s-old": {"session_id": "s-old", "status": "failed", "failure_stage": "exit",
                  "owner": "acme", "repo": "widget", "work_branch": "ai-dev-workflow/s-old"},
    }

    async def fake_get_session(session_id: str) -> dict[str, Any] | None:
        """Stand-in session read from the canned rows."""
        return rows.get(session_id)

    async def fake_get_report(thread_id: str, run_id: str | None = None) -> dict[str, Any] | None:
        """Stand-in stored report read: only the session 's-with' has one."""
        return stored if thread_id == "s-with" else None

    def fake_standalone(report: dict[str, Any]) -> str:
        """Stand-in renderer that records the report and returns fixed HTML."""
        rendered.append(report)
        return "<!doctype html><title>Metrics Report</title>"

    real_secret = os.environ.get("AIDW_AGENT_SHARED_SECRET")
    os.environ["AIDW_AGENT_SHARED_SECRET"] = "demo-secret"  # the guard is fail-closed; use a known test secret
    app = FastAPI()
    app.include_router(router)
    try:
        with (
            patch.object(session_store, "get_session", fake_get_session),
            patch.object(metrics_report_store, "get_run_report", fake_get_report),
            patch.object(metrics_report, "standalone_html", fake_standalone),
        ):
            client = TestClient(app, headers={"x-aidw-secret": "demo-secret"})
            assert client.get("/sessions/missing/metrics-report").status_code == 404
            running = client.get("/sessions/s-running/metrics-report")
            assert running.status_code == 200 and running.json() == {
                "html": None, "notice": _METRICS_REPORT_PENDING_NOTICE, "legacy_href": None,
            }, running.text
            old = client.get("/sessions/s-old/metrics-report").json()
            assert old == {
                "html": None, "notice": _METRICS_REPORT_LEGACY_NOTICE,
                "legacy_href": "https://github.com/acme/widget/blob/ai-dev-workflow/s-old/.ai-dev-workflow/EXIT-REPORT.md",
            }, old
            full = client.get("/sessions/s-with/metrics-report")
            assert full.status_code == 200 and full.json() == {
                "html": "<!doctype html><title>Metrics Report</title>", "notice": None, "legacy_href": None,
            }, full.text
            assert full.headers["content-type"].startswith("application/json")
            # The merge-ready verdict carries the session row's live PR link into the rendered model.
            assert rendered[-1]["verdict"]["pr_url"] == "https://github.com/acme/widget/pull/7", rendered
            assert TestClient(app).get("/sessions/s-with/metrics-report").status_code == 401, "shared secret required"
    finally:
        if real_secret is None:
            os.environ.pop("AIDW_AGENT_SHARED_SECRET", None)
        else:
            os.environ["AIDW_AGENT_SHARED_SECRET"] = real_secret


def _demo_sandbox_in_use_elsewhere() -> None:
    """O3/O4 over a real ASGI round-trip, sandbox_in_use_elsewhere registered as main.py does: a
    provision refused because another process owns the thread (the provider raised
    run_activity.SandboxInUseElsewhere) is a 409 with its message -- no teardown, and the owner's
    in_progress row untouched (no create, no close, no run failure) -- and the recheck refuses up
    front, before any sweep, boot or commit, checking inside the beat it holds for its work."""
    import sys
    import tempfile
    from pathlib import Path
    from unittest.mock import AsyncMock, patch

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    terminated: list[str] = []

    class _OwnedElsewhere:
        """Sandbox provider stand-in whose sandbox another process owns."""
        async def provision(self, **kwargs: Any) -> Any:
            """Raises SandboxInUseElsewhere."""
            raise run_activity.SandboxInUseElsewhere(kwargs["session_id"])

        async def terminate(self, session_id: str) -> None:
            """Records the session it was asked to terminate."""
            terminated.append(session_id)

    row = {"session_id": "t-owned", "owner": "o", "repo": "r", "user_login": "u", "source_branch": "main",
           "status": "in_progress", "provider": "claude", "code_gen_mode": "yolo"}
    writes = AsyncMock(side_effect=AssertionError("the owner's row must stay untouched"))
    app = FastAPI()
    app.include_router(router)
    app.add_exception_handler(run_activity.SandboxInUseElsewhere, sandbox_in_use_elsewhere)
    client = TestClient(app, headers={"x-aidw-secret": "demo-secret"})
    real_secret = os.environ.get("AIDW_AGENT_SHARED_SECRET")
    os.environ["AIDW_AGENT_SHARED_SECRET"] = "demo-secret"
    try:
        with (
            patch.object(session_store, "get_session", AsyncMock(return_value=row)),
            patch.object(session_store, "_open_session_ids", AsyncMock(return_value=[])),
            patch.object(session_store, "create_session", writes),
            patch.object(session_store, "close_session", writes),
            patch.object(session_store, "set_session_provider", writes),
            patch.object(session_store, "set_session_code_gen_mode", writes),
            patch.object(git_ops, "record_run_failure", writes),
            patch.object(chat_model, "get_runtime_auth_token", AsyncMock(return_value="cred")),
            patch.object(repo_auth_settings, "get_settings", AsyncMock(return_value=dict(repo_auth_settings.DEFAULT_SETTINGS))),
            patch.object(repo_test_users, "get_users", AsyncMock(return_value=[])),
            patch.object(sys.modules[__name__], "get_sandbox_provider", _OwnedElsewhere),
        ):
            refused = client.post("/sessions/provision", json={"thread_id": "t-owned", "owner": "o", "repo": "r"})
            assert refused.status_code == 409, refused.text
            assert refused.json()["detail"] == str(run_activity.SandboxInUseElsewhere("t-owned")), refused.text
            assert not terminated and writes.await_count == 0 and registry.get("t-owned") is None, terminated
            # The recheck takes the thread's beat first and checks after it ("elsewhere" stands in only
            # once this process beats), then works under that beat -- a run_headless started meanwhile
            # is junior to it (C8).
            held_while_working: list[bool] = []

            async def _recheck(thread_id: str, _provider: Any) -> dict[str, Any]:
                """Stand-in boot recheck that records whether this process held the thread while working."""
                held_while_working.append(thread_id.lower() in run_activity._beating)
                return {"startable": True, "not_startable_reason": None}

            with tempfile.TemporaryDirectory() as beats, patch.object(run_activity, "_HEARTBEAT_DIR", Path(beats)):
                with (
                    patch.object(run_activity, "driven_elsewhere", lambda thread: thread.lower() in run_activity._beating),
                    patch.object(preflight_nodes, "recheck_tech_stack_startability", AsyncMock(side_effect=AssertionError("ran"))),
                ):
                    recheck = client.post("/sessions/t-owned/actions", json={"action": "recheck-tech-stack-boot"})
                assert recheck.status_code == 409 and "another process" in recheck.json()["detail"], recheck.text
                with (
                    patch.object(registry, "get", lambda _thread: object()),
                    patch.object(preflight_nodes, "recheck_tech_stack_startability", _recheck),
                ):
                    rechecked = client.post("/sessions/t-owned/actions", json={"action": "recheck-tech-stack-boot"})
                assert rechecked.status_code == 200 and rechecked.json()["startable"] is True, rechecked.text
                assert held_while_working == [True] and not run_activity._beating, held_while_working
    finally:
        repo_auth_settings.pop_for_thread("t-owned")
        repo_test_users.pop_for_thread("t-owned")
        if real_secret is None:
            os.environ.pop("AIDW_AGENT_SHARED_SECRET", None)
        else:
            os.environ["AIDW_AGENT_SHARED_SECRET"] = real_secret


def _demo_review_endpoints_part1():
    """Placeholder first step of the review-endpoint self-check."""
    pass


def _demo_review_endpoints_session_store_lowercases_ids():
    """Review self-check part 1: builds the review app and fakes; provisioning uses the caller's id even
    though session_store lowercases ids. Returns the shared fakes."""
    from types import SimpleNamespace

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    class _FakeTask:
        """Driver task stand-in that can be marked finished."""
        def __init__(self) -> None:
            """A task still running."""
            self.finished = False

        def done(self) -> bool:
            """Whether the task finished."""
            return self.finished

    pending: dict[str, tuple[Any, ...]] = {}
    sandboxes: set[str] = set()
    driven: list[tuple[str, Any]] = []
    tasks: list[_FakeTask] = []
    provisioned: list[ProvisionRequest] = []
    provision_fail: list[Exception] = []
    provision_hold: list[asyncio.Event] = []

    async def fake_get_session(session_id: str) -> dict[str, Any] | None:
        """Stand-in session read; 'missing' has no row."""
        if session_id == "missing":
            return None
        # session_store lowercases ids on read; the provision must still use the caller's id.
        return {"session_id": session_id.lower(), "status": "in_progress", "owner": "o", "repo": "r", "source_branch": "main"}

    async def fake_aget_state(config: dict[str, Any]) -> Any:
        """Stand-in graph state read returning the thread's pending interrupts."""
        return SimpleNamespace(interrupts=pending.get(config["configurable"]["thread_id"], ()), values={}, tasks=())

    def fake_driver(thread_id: str, value: Any) -> Any:
        """Stand-in run driver that records what it resumed with and returns a task."""
        driven.append((thread_id, value))
        tasks.append(_FakeTask())
        return tasks[-1]

    async def fake_provision(req: ProvisionRequest, request: Request) -> ProvisionResponse:
        """Stand-in provision that records the request and can be held or made to fail."""
        provisioned.append(req)
        if provision_hold:
            await provision_hold[0].wait()
        if provision_fail:
            raise provision_fail[0]
        sandboxes.add(req.thread_id)
        return ProvisionResponse(status="ready")

    real_secret = os.environ.get("AIDW_AGENT_SHARED_SECRET")
    os.environ["AIDW_AGENT_SHARED_SECRET"] = "demo-secret"  # the guard is fail-closed; use a known test secret
    app = FastAPI()
    app.include_router(router)
    app.add_exception_handler(run_activity.SandboxInUseElsewhere, sandbox_in_use_elsewhere)  # as main.py does
    client = TestClient(app, headers={"x-aidw-secret": "demo-secret"})
    real_driver = run_activity._resume_driver
    run_activity.install_resume_driver(fake_driver)
    return pending, sandboxes, driven, tasks, provisioned, provision_fail, provision_hold, real_secret, app, client, real_driver, fake_aget_state, fake_get_session, fake_provision


def _demo_review_endpoints_double_click_second_tab(client, driven, provisioned, pending, sandboxes, tasks, provision_fail):
    """Review self-check part 2: a second click or tab never drives the run twice, and each gate's actions
    carry their payloads."""
    from unittest.mock import patch

    from langgraph.types import Interrupt
    assert client.get("/sessions/missing/review").status_code == 404
    assert client.post("/sessions/missing/review", json={"stage": "specification", "action_id": "approve"}).status_code == 404

    closed = client.get("/sessions/rev-1/review").json()
    assert closed["open"] is False, closed
    nothing = client.post("/sessions/rev-1/review", json={"stage": "specification", "action_id": "approve"})
    assert nothing.status_code == 409 and not driven and not provisioned, nothing.text

    pending["rev-1"] = (Interrupt(value={"stage": "specification", "draft": {}}, id="int-1"),)
    sandboxes.add("rev-1")
    opened = client.get("/sessions/rev-1/review").json()
    assert opened["open"] and opened["id"] == "int-1" and opened["actions"][0]["enabled"], opened
    assert client.post("/sessions/rev-1/review", json={"stage": "plan", "action_id": "approve"}).status_code == 409
    assert client.post("/sessions/rev-1/review", json={"stage": "specification", "action_id": "reject", "text": "x"}).status_code == 400
    assert not driven

    ok = client.post("/sessions/rev-1/review", json={"stage": "specification", "action_id": "approve"})
    assert ok.status_code == 202 and ok.json()["accepted"] is True, ok.text
    assert driven == [("rev-1", {"decision": "approved"})], driven
    # Double click / second tab: the first resolve's run owns the thread -- no second drive.
    again = client.post("/sessions/rev-1/review", json={"stage": "specification", "action_id": "approve"})
    assert again.status_code == 409 and len(driven) == 1, again.text
    assert client.get("/sessions/rev-1/review").json()["blocked"] == review_view.REVIEW_TEXT["busy"]
    tasks[-1].finished = True
    run_activity.pop_task("rev-1")

    # Plan gate, resubmitted from the Requirements tab: the revised doc rides along.
    pending["rev-1"] = (Interrupt(value={"stage": "plan", "draft": {}}, id="int-2"),)
    resub = client.post("/sessions/rev-1/review", json={"stage": "plan", "action_id": "resubmit_requirements", "text": " new reqs "})
    assert resub.status_code == 202, resub.text
    assert driven[-1][1]["decision"] == "rejected" and driven[-1][1]["revised_requirements"] == "new reqs", driven[-1]
    run_activity.pop_task("rev-1")

    # Tech-stack submit carries the editor's markdown verbatim.
    pending["rev-1"] = (Interrupt(value={"stage": "tech-stack", "markdown": "m", "file_existed": True}, id="int-3"),)
    ts = client.post("/sessions/rev-1/review", json={"stage": "tech-stack", "action_id": "submit", "text": "# Stack\n"})
    assert ts.status_code == 202 and driven[-1] == ("rev-1", {"markdown": "# Stack\n"}), (ts.text, driven[-1])
    run_activity.pop_task("rev-1")
    # Contract C8: the Specification gate's policy actions. keep_policy / update_setting
    # never ask GitHub; acknowledge_auth_change is an admin act verified BEFORE the resume.
    def perms(push: bool, admin: bool) -> Any:
        """A stand-in GitHub permission lookup answering alice with these rights."""
        async def _fetch(owner: str, repo: str, github_token: str, *, client: Any = None) -> Any:
            """Checks the repo and token and returns alice's permissions."""
            assert (owner, repo, github_token) == ("o", "r", "tok"), (owner, repo, github_token)
            return repo_governance.RepoPermissions(login="alice", push=push, admin=admin)
        return _fetch

    async def must_not_ask(*_a: Any, **_k: Any) -> Any:
        """Fails the check if GitHub is asked."""
        raise AssertionError("this action must not ask GitHub")

    async def fake_settings(owner: str, repo: str) -> dict[str, Any]:
        """Stand-in sign-in settings with one anonymous route."""
        return {"auth_mode": "anonymous_list", "anonymous_routes": ["/pricing"]}

    async def fake_users(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in test users: one."""
        return [{"name": "Ada", "email": "ada@x.test", "roles": []}]

    conflicted = {"stage": "specification", "draft": {}, "auth_change_requested": False, "auth_change_ack_required": False,
                  "policy_conflicts": [{"id": "PCF-1", "requirement": "Pricing is public",
                                        "policy": "every route requires sign-in", "conflict": "/pricing would be public"}]}
    pending["rev-1"] = (Interrupt(value=conflicted, id="int-pc"),)
    with (
        patch.object(repo_governance, "fetch_repo_permissions", must_not_ask),
        patch.object(repo_auth_settings, "get_settings", fake_settings),
        patch.object(repo_test_users, "get_users", fake_users),
    ):
        keep = client.post("/sessions/rev-1/review", json={"stage": "specification", "action_id": "keep_policy"})
        assert keep.status_code == 202 and driven[-1] == ("rev-1", {"decision": "approved"}), keep.text
        run_activity.pop_task("rev-1")
        upd = client.post("/sessions/rev-1/review", json={"stage": "specification", "action_id": "update_setting"})
        assert upd.status_code == 202 and driven[-1][1]["decision"] == "rejected" and driven[-1][1]["reseed_app_auth"], upd.text
        run_activity.pop_task("rev-1")
    def _demo_review_endpoints_double_click_second_tab_part2() -> None:
        """_demo_review_endpoints_double_click_second_tab, continued: update_setting refreshed the per-thread stores from the DB, so a loosening applies too (the; store's headless override only ever wins when stricter, R52),...."""
        # update_setting refreshed the per-thread stores from the DB, so a loosening applies too (the
        # store's headless override only ever wins when stricter, R52), and the persona list.
        assert repo_auth_settings.get_for_thread("rev-1")["anonymous_routes"] == ["/pricing"]
        assert [u["name"] for u in repo_test_users.get_for_thread("rev-1")] == ["Ada"]
        needs_ack = {**conflicted, "policy_conflicts": [], "auth_change_requested": True, "auth_change_ack_required": True}
        pending["rev-1"] = (Interrupt(value=needs_ack, id="int-ack"),)
        ack_body = {"stage": "specification", "action_id": "acknowledge_auth_change", "github_token": "tok"}
        n_driven = len(driven)
        # R98: governance is checked BEFORE the sandbox reconnect and nothing is written until the
        # reconnect succeeded -- a refused act never provisions, and a 503 truly applied nothing.
        sandboxes.discard("rev-1")
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=False)):
            denied = client.post("/sessions/rev-1/review", json=ack_body)
        assert denied.status_code == 403 and len(driven) == n_driven and not provisioned, denied.text
        assert repo_auth_settings.pop_auth_change_ack("rev-1") is None, "a refused acknowledgment records nothing"
        provision_fail.append(RuntimeError("docker down"))
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=True)):
            down = client.post("/sessions/rev-1/review", json=ack_body)
        assert down.status_code == 503 and len(driven) == n_driven, down.text
        assert repo_auth_settings.pop_auth_change_ack("rev-1") is None, "a failed reconnect recorded nothing"
        provision_fail.clear()
        provisioned.clear()
        sandboxes.add("rev-1")
        assert client.post("/sessions/rev-1/review", json={"stage": "specification", "action_id": "approve"}).status_code == 400
        # Minor 9: an act is bound to the review it was taken on (its interrupt id). A stale tab's
        # acknowledgment of a Specification since redrafted is a 409 before governance or any
        # write: nothing resumed, nothing provisioned, no acknowledgment recorded.
        with patch.object(repo_governance, "fetch_repo_permissions", must_not_ask):
            stale_tab = client.post("/sessions/rev-1/review", json={**ack_body, "review_id": "int-pc"})
        assert stale_tab.status_code == 409 and len(driven) == n_driven and not provisioned, stale_tab.text
        assert stale_tab.json()["detail"] == "no open review for stage 'specification'", stale_tab.text
        assert repo_auth_settings.pop_auth_change_ack("rev-1") is None, "a stale tab recorded nothing"
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=True)):
            granted = client.post("/sessions/rev-1/review", json={**ack_body, "review_id": "int-ack"})
        assert granted.status_code == 202 and driven[-1] == ("rev-1", {"decision": "approved"}), granted.text
        assert repo_auth_settings.pop_auth_change_ack("rev-1")["acknowledged_by"] == "alice"
        run_activity.pop_task("rev-1")
        # R56: a resume that never starts (a run took the thread during the reconnect) drops the
        # acknowledgment it recorded -- it can't outlive this request for a draft the admin never saw.
        n_driven = _demo_post_while_resume_never_starts(client, perms, driven, ack_body)
        assert repo_auth_settings.pop_auth_change_ack("rev-1") is None, "R56: dropped with the resume that never started"
        assert not provisioned, "a registered sandbox must never be reprovisioned"
        # Auth Phase 2 (SPEC-01): approving a plan approves its access rules -- push. A plan whose
        # rules loosen the verified ones needs an admin, recorded (history row, then the per-thread
        # approval) after the reconnect and before the resume.
        ar2 = {"id": "AR-2", "origin": "ui", "method": "GET", "route": "/admin", "access": "signed_in", "roles": [],
               "resource_scoped": False, "story_ids": ["US-0002"]}
        calm_plan = {"stage": "plan", "draft": {}, "access_rules": [ar2], "access_loosenings": [],
                     "access_baseline": None, "no_route_story_ids": []}
        pending["rev-1"] = (Interrupt(value=calm_plan, id="int-plan"),)
        plan_body = {"stage": "plan", "action_id": "approve_plan", "github_token": "tok"}
        n_driven = len(driven)
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=False, admin=False)):
            no_push = client.post("/sessions/rev-1/review", json=plan_body)
        assert no_push.status_code == 403 and "write (push)" in no_push.json()["detail"], no_push.text
        assert len(driven) == n_driven
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=False)):
            pushed = client.post("/sessions/rev-1/review", json=plan_body)
        return must_not_ask, perms, calm_plan, plan_body, pushed
    return _demo_review_endpoints_double_click_second_tab_part2()


def _demo_post_while_resume_never_starts(client: Any, perms: Any, driven: list[Any], body: dict[str, Any]) -> int:
    """R56 in the review self-check: an admin posts `body` while the resume never starts (a run took
    the thread during the reconnect) -- the answer is a 409 and nothing is driven. Returns the driven
    count, unchanged, for the caller's later checks."""
    from unittest.mock import patch

    n_driven = len(driven)
    with (
        patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=True)),
        patch.object(run_activity, "start_resume", lambda *_a: False),
    ):
        raced = client.post("/sessions/rev-1/review", json=body)
    assert raced.status_code == 409 and len(driven) == n_driven, raced.text
    return n_driven


def _demo_review_endpoints_r56_resume_never_started(pushed, driven, pending, calm_plan, must_not_ask, perms, client, plan_body, app):
    """Review self-check part 3: a resume that never started drops the approval, a history failure blocks
    the act, and posture decisions go first."""
    from unittest.mock import patch

    from fastapi.testclient import TestClient
    from langgraph.types import Interrupt
    assert pushed.status_code == 202 and driven[-1] == ("rev-1", {"decision": "approved"}), pushed.text
    assert repo_auth_settings.pop_access_loosening_ack("rev-1") is None, "a plain approval records nothing"
    run_activity.pop_task("rev-1")
    loose = {"id": "AR-2", "key": ["ui", "GET", "/admin"], "kind": "signed_in", "baseline_id": "AR-2",
             "before": {"access": "roles", "roles": ["Admin"], "resource_scoped": False},
             "after": {"access": "signed_in", "roles": [], "resource_scoped": False}}
    pending["rev-1"] = (Interrupt(value={**calm_plan, "access_loosenings": [loose]}, id="int-plan-held"),)
    loose_body = {"stage": "plan", "action_id": "approve_access_loosening", "github_token": "tok"}
    plan_history: list[dict[str, Any]] = []

    async def record_history(owner: str, repo: str, **row: Any) -> None:
        """Stand-in plan history append that records the row."""
        plan_history.append({"owner": owner, "repo": repo, **row})

    with patch.object(repo_auth_settings, "append_history", record_history):
        with patch.object(repo_governance, "fetch_repo_permissions", must_not_ask):
            assert client.post("/sessions/rev-1/review", json=plan_body).status_code == 400
        n_driven = len(driven)
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=False)):
            pusher = client.post("/sessions/rev-1/review", json=loose_body)
        assert pusher.status_code == 403 and "Only a repository admin can approve a plan" in pusher.json()["detail"], pusher.text
        assert not plan_history and repo_auth_settings.pop_access_loosening_ack("rev-1") is None and len(driven) == n_driven
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=True)):
            admin_ok = client.post("/sessions/rev-1/review", json={**loose_body, "review_id": "int-plan-held"})
        assert admin_ok.status_code == 202 and driven[-1] == ("rev-1", {"decision": "approved"}), admin_ok.text
        assert plan_history == [{"owner": "o", "repo": "r", "changed_by": "alice", "section": "access_loosening",
                                 "before": None, "after": {"session_id": "rev-1", "loosenings": [loose]},
                                 "loosening": True}], plan_history
        stored = repo_auth_settings.pop_access_loosening_ack("rev-1")
        assert stored["acknowledged_by"] == "alice" and stored["loosenings"] == [loose] and stored["acknowledged_at"], stored
        run_activity.pop_task("rev-1")
        # R56: a resume that never started drops the approval; the history row stays (append-only).
        n_driven = _demo_post_while_resume_never_starts(client, perms, driven, loose_body)
        assert repo_auth_settings.pop_access_loosening_ack("rev-1") is None and len(plan_history) == 2

    # A27: a history row that can't be written fails the act -- nothing approved, nothing driven.
    history_tries: list[str] = []

    async def history_down(*_a: Any, **row: Any) -> None:
        """Stand-in history append that fails (database down)."""
        history_tries.append(row["section"])
        raise RuntimeError("db down")

    lenient = TestClient(app, headers={"x-aidw-secret": "demo-secret"}, raise_server_exceptions=False)
    with (
        patch.object(repo_auth_settings, "append_history", history_down),
        patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=True)),
    ):
        failed = lenient.post("/sessions/rev-1/review", json=loose_body)
    assert failed.status_code == 500 and len(driven) == n_driven and history_tries == ["access_loosening"], failed.text
    assert repo_auth_settings.pop_access_loosening_ack("rev-1") is None and not _REVIEW_RESOLVING
    # Contract C8 / R11 / R16: posture decisions (admin) and the rollout acknowledgment (push)
    # go through Task 8's _decide_posture and _ack_posture BEFORE the resume.
    decided: list[tuple[str, str, str, str]] = []
    acks: list[tuple[str, str, str]] = []
    history: list[str] = []
    stored_clerk = {"status": "detected", "kind": "custom", "tenancy": None, "evidence": [],
                    "platform_scaffolded": False, "detected_at": "2026-10-06T00:00:00+00:00"}

    async def fake_set_decision(owner: str, repo: str, *, posture: str, reason: str, decided_by: str,
                                detected_fingerprint: str, detection_seq: int | None) -> dict[str, Any]:
        """Stand-in posture decision write that records it."""
        decided.append((owner, repo, posture, decided_by))
        return {"posture": posture, "decided_by": decided_by, "reason": reason,
                "detected_fingerprint": detected_fingerprint, "detection_seq": detection_seq}

    async def fake_set_ack(owner: str, repo: str, *, acknowledged_by: str, policy_version: str) -> dict[str, Any]:
        """Stand-in posture acknowledgment write that records it."""
        acks.append((owner, repo, acknowledged_by))
        return {"acknowledged_by": acknowledged_by, "policy_version": policy_version}

    async def fake_history(owner: str, repo: str, *, section: str, **_row: Any) -> None:
        """Stand-in history append recording the section."""
        history.append(section)

    async def required_settings(owner: str, repo: str) -> dict[str, Any]:
        """Stand-in sign-in settings: required everywhere."""
        return {"auth_mode": "required", "anonymous_routes": []}

    async def detected_clerk(owner: str, repo: str) -> dict[str, Any]:
        """Stand-in detected sign-in: the stored Clerk detection."""
        return stored_clerk

    async def nothing(owner: str, repo: str) -> None:
        """Stand-in read that finds nothing."""
        return None

    async def no_users(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in test users: none."""
        return []

    async def as_shown(session_id: str, _code_roles: list[str]) -> dict[str, Any]:
        """Stand-in posture re-read: exactly what the pending gate showed."""
        # R40's DB re-read, stubbed: the posture exactly as the pending gate showed it.
        return pending[session_id][0].value["posture"]

    shown_fp = config_inventory.detected_fingerprint(stored_clerk)
    # P31: an undecided Clerk app runs enforce by default; an admin may still decide at the review.
    # Here the one-time acknowledgment is also owed, so plain Submit waits for it.
    held = {"stage": "tech-stack", "markdown": "m", "file_existed": True, "posture": {
        "posture": "enforce", "decidable": True, "reason": "custom sign-in; Entra added by default",
        "warn": None, "locked_entra": False, "ack_needed": True, "evidence": [], "detected_roles": [], "roles": [],
        "owner": "o", "repo": "r", "detected_fingerprint": shown_fp}}
    pending["rev-1"] = (Interrupt(value=held, id="int-pp"),)
    choose = {"stage": "tech-stack", "action_id": "posture_preserve", "text": "# S", "github_token": "tok",
              "detected_fingerprint": shown_fp}
    return decided, acks, history, held, choose, as_shown, detected_clerk, fake_history, fake_set_ack, fake_set_decision, no_users, nothing, required_settings


def _demo_review_endpoints_r27_admin_decides_detection(history, required_settings, detected_clerk, nothing, fake_set_decision, fake_set_ack, fake_history, no_users, as_shown, driven, decided, acks, held, pending, client, perms, choose, provisioned, provision_fail, sandboxes, provision_hold, app):
    """Review self-check part 4: an admin decides the detection the review showed (stale is 409), and the
    posture is re-read on every request."""
    from unittest.mock import patch

    from langgraph.types import Interrupt
    with (
        patch.object(repo_auth_settings, "get_settings", required_settings),
        patch.object(repo_auth_settings, "get_detected_auth", detected_clerk),
        patch.object(repo_auth_settings, "get_posture_decision", nothing),
        patch.object(repo_auth_settings, "get_posture_ack", nothing),
        patch.object(repo_auth_settings, "set_posture_decision", fake_set_decision),
        patch.object(repo_auth_settings, "set_posture_ack", fake_set_ack),
        patch.object(repo_auth_settings, "append_history", fake_history),
        patch.object(repo_test_users, "get_users", no_users),
        patch.object(preflight_nodes, "stored_posture_payload", as_shown),
    ):
        n_driven = len(driven)
        # The gate no longer offers the admin's enforce/keep choice (it lives in Repository Settings):
        # with the acknowledgment owed the one offered action is acknowledge_posture; plain Submit and
        # the old decision ids are not offered (400), nothing driven.
        for gone in ("posture_preserve", "submit"):
            with patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=True)):
                refused = client.post("/sessions/rev-1/review", json={**choose, "action_id": gone})
            assert refused.status_code == 400 and len(driven) == n_driven and not decided, refused.text
        owed = {**held, "posture": {**held["posture"], "decidable": False, "ack_needed": True}}
        pending["rev-1"] = (Interrupt(value=owed, id="int-ack2"),)
        ack_body = {"stage": "tech-stack", "action_id": "acknowledge_posture", "text": "# S", "github_token": "tok"}
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=False, admin=False)):
            assert client.post("/sessions/rev-1/review", json=ack_body).status_code == 403
        with patch.object(repo_governance, "fetch_repo_permissions", perms(push=True, admin=False)):
            acked = client.post("/sessions/rev-1/review", json=ack_body)
        assert acked.status_code == 202 and acks[-1] == ("o", "r", "alice") and driven[-1] == ("rev-1", {"markdown": "# S"})
        run_activity.pop_task("rev-1")
        # R40: the open review re-reads the posture from the DB on every GET/POST -- a decision
        # (which acknowledges too) taken in Settings while the gate waits shows, and enables plain
        # Submit, on the next read.
        pending["rev-1"] = (Interrupt(value=held, id="int-pp2"),)

        async def decided_in_settings(_sid: str, _code_roles: list[str]) -> dict[str, Any]:
            """Stand-in posture re-read after an admin decided preserve in Settings."""
            return {**held["posture"], "posture": "preserve", "ack_needed": False}

        with patch.object(preflight_nodes, "stored_posture_payload", decided_in_settings):
            fresh = client.get("/sessions/rev-1/review").json()
        assert [(a["id"], a["enabled"]) for a in fresh["actions"]] == [("submit", True)], fresh["actions"]
        assert fresh["tech_stack"]["posture"]["title"] == review_view.REVIEW_TEXT["posture"]["title"]["preserve"], fresh
        # R61: a greenfield preview of the lock has nothing stored to re-read yet -- kept as is.
        preview = {**held["posture"], "posture": "enforce", "decidable": False,
                   "ack_needed": False, "locked_entra": True, "preview_lock": True}
        pending["rev-1"] = (Interrupt(value={**held, "file_existed": False, "posture": preview}, id="int-gf"),)

        async def must_not_reread(_sid: str, _code_roles: list[str]) -> dict[str, Any]:
            """Fails the check if a greenfield preview's posture is re-read."""
            raise AssertionError("a greenfield preview is never re-read")

        with patch.object(preflight_nodes, "stored_posture_payload", must_not_reread):
            kept = client.get("/sessions/rev-1/review").json()
        assert [(a["id"], a["enabled"]) for a in kept["actions"]] == [("submit", True)], kept["actions"]
    def _demo_review_endpoints_r27_admin_decides_detection_part2() -> None:
        """_demo_review_endpoints_r27_admin_decides_detection, continued: agent restart: the gate is open but this process has no sandbox. GET stays read-only; and actionable (a note, not a blocker); validation still precedes any...."""

        # Agent restart: the gate is open but this process has no sandbox. GET stays read-only
        # and actionable (a note, not a blocker); validation still precedes any provisioning.
        n = len(driven)
        pending["Rev-2"] = (Interrupt(value={"stage": "specification", "draft": {}}, id="int-4"),)
        cold = client.get("/sessions/Rev-2/review").json()
        assert cold["blocked"] is None and cold["actions"][0]["enabled"], cold
        assert cold["note"] == review_view.REVIEW_TEXT["reconnect_note"] and not provisioned, cold
        assert client.post("/sessions/Rev-2/review", json={"stage": "specification", "action_id": "reject", "text": "x"}).status_code == 400
        assert not provisioned

        # Reconnect fails -> 503 with the provision path's reason, nothing resumed, slot released.
        creds = {"github_token": "gh-tok", "user_login": "octo", "github_id": "42", "github_refresh_token": "ghr-tok",
                 "github_expires_at": 1900000000, "github_refresh_token_expires_at": 1910000000}
        approve = {"stage": "specification", "action_id": "approve", **creds}
        provision_fail.append(HTTPException(status_code=502, detail="sandbox provisioning failed: RuntimeError: boom"))
        down = client.post("/sessions/Rev-2/review", json=approve)
        assert down.status_code == 503 and "boom" in down.json()["detail"], down.text
        assert down.json()["detail"].startswith("Couldn't reconnect") and len(driven) == n and len(provisioned) == 1
        assert "Rev-2" not in sandboxes and not _REVIEW_RESOLVING
        provision_fail[:] = [RuntimeError("docker down")]
        assert client.post("/sessions/Rev-2/review", json=approve).status_code == 503 and len(driven) == n
        # O4: a reconnect refused because another process owns the thread is a 409 with its
        # message, not "can't reconnect" -- and nothing resumed.
        provision_fail[:] = [run_activity.SandboxInUseElsewhere("Rev-2")]
        owned = client.post("/sessions/Rev-2/review", json=approve)
        assert owned.status_code == 409 and "another process" in owned.json()["detail"], owned.text
        assert len(driven) == n and not _REVIEW_RESOLVING
        provision_fail.clear()
        provisioned.clear()

        # Double click / two tabs while the reconnect is in flight: exactly one provision (with
        # the forwarded credentials, under the caller's id), one resume, the other 409; a GET
        # meanwhile reads busy.
        async def _double_post() -> tuple[httpx.Response, httpx.Response, dict[str, Any]]:
            """Sends an approval, then a second one while the first one's provision is held: (first response, second
        response, the review as read during the hold)."""
            provision_hold.append(asyncio.Event())
            try:
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="http://t", headers={"x-aidw-secret": "demo-secret"}
                ) as ac:
                    first = asyncio.create_task(ac.post("/sessions/Rev-2/review", json=approve))
                    for _ in range(500):
                        if provisioned:
                            break
                        await asyncio.sleep(0.01)
                    # Bounded: without the in-flight guard this second POST would queue behind
                    # the held provision instead of 409ing -- a hang must read as a failure.
                    second = await asyncio.wait_for(ac.post("/sessions/Rev-2/review", json=approve), 5)
                    during = (await ac.get("/sessions/Rev-2/review")).json()
                    provision_hold[0].set()
                    return await first, second, during
            finally:
                provision_hold.clear()

        first, second, during = asyncio.run(_double_post())
        assert first.status_code == 202 and second.status_code == 409, (first.text, second.text)
        return n, second, during
    return _demo_review_endpoints_r27_admin_decides_detection_part2()


def _demo_review_endpoints_credentials_reach_provision(during, second, driven, provisioned, n):
    """Review self-check part 5: the whole GitHub token pair reaches the reconnect's provision."""
    assert second.json()["detail"] == review_view.REVIEW_TEXT["busy"] and during["blocked"] == review_view.REVIEW_TEXT["busy"]
    assert len(provisioned) == 1 and len(driven) == n + 1 and driven[-1] == ("Rev-2", {"decision": "approved"}), driven
    p = provisioned[0]
    assert (p.thread_id, p.owner, p.repo, p.branch) == ("Rev-2", "o", "r", "main"), p
    assert (p.github_token, p.user_login, p.resume) == ("gh-tok", "octo", False), p
    # The whole token pair reaches the reconnect's provision (D14/R2), so the agent can refresh it.
    assert (p.github_id, p.github_refresh_token, p.github_expires_at, p.github_refresh_token_expires_at) == (
        "42", "ghr-tok", 1900000000, 1910000000), p
    assert "entra_assertion" not in ProvisionRequest.model_fields and "entra_assertion" not in ReviewActionRequest.model_fields
    assert not _REVIEW_RESOLVING
    run_activity.pop_task("Rev-2")


def _demo_review_endpoints_open_gate_db_flag():
    """Review self-check part 6: an open gate the DB flag missed still reads as waiting on a human."""
    # An open gate the DB flag missed (awaiting_gate is only written while a sandbox is registered)
    # is still "waiting on a human", never "interrupted", once the SSE loop read its review_id.
    row = {
        "session_id": "44444444-4444-4444-4444-444444444444", "owner": "o", "repo": "r", "user_login": "u",
        "title": "t", "source_branch": "main", "work_branch": "w", "status": "in_progress",
        "started_at": datetime(2026, 1, 1), "awaiting_gate": False,
    }
    assert asyncio.run(_row_to_response(row, container_alive=False)).interrupted is True
    gated = asyncio.run(_row_to_response(row, container_alive=False, review_id="int-9"))
    assert gated.interrupted is False and gated.review_id == "int-9", gated


def _demo_review_endpoints() -> None:
    """GET/POST /sessions/{id}/review over a real ASGI round-trip: checkpoint, session row, sandbox
    registry, provision_session and the graph driver stubbed (no DB, no graph run) -- asserts the
    404/409/400/202/503 contract, that the driver receives exactly the resume value make_gate_node
    expects, and that a missing sandbox is reconnected (once, with the forwarded credentials)
    before any resume."""
    import sys
    _demo_review_endpoints_part1()
    from unittest.mock import patch

    pending, sandboxes, driven, tasks, provisioned, provision_fail, provision_hold, real_secret, app, client, real_driver, fake_aget_state, fake_get_session, fake_provision = _demo_review_endpoints_session_store_lowercases_ids()
    handed: list[tuple[str, str | None]] = []

    async def fake_hand(thread_id: str, token: str | None) -> None:
        """Stand-in for the cli.env write every review action makes."""
        handed.append((thread_id, token))

    try:
        with (
            patch.object(session_store, "get_session", fake_get_session),
            patch.object(graph, "aget_state", fake_aget_state),
            patch.object(registry, "get", lambda sid: object() if sid in sandboxes else None),
            patch.object(sys.modules[__name__], "provision_session", fake_provision),
            patch.object(sys.modules[__name__], "_hand_claude_token", fake_hand),
        ):
            must_not_ask, perms, calm_plan, plan_body, pushed = _demo_review_endpoints_double_click_second_tab(client, driven, provisioned, pending, sandboxes, tasks, provision_fail)
            decided, acks, history, held, choose, as_shown, detected_clerk, fake_history, fake_set_ack, fake_set_decision, no_users, nothing, required_settings = _demo_review_endpoints_r56_resume_never_started(pushed, driven, pending, calm_plan, must_not_ask, perms, client, plan_body, app)
            n, second, during = _demo_review_endpoints_r27_admin_decides_detection(history, required_settings, detected_clerk, nothing, fake_set_decision, fake_set_ack, fake_history, no_users, as_shown, driven, decided, acks, held, pending, client, perms, choose, provisioned, provision_fail, sandboxes, provision_hold, app)
            _demo_review_endpoints_credentials_reach_provision(during, second, driven, provisioned, n)
        # Every act that resumed a run first pointed the session at the actor's token (None: no Claude row).
        assert len(handed) >= len(driven) and all(token is None for _, token in handed), (handed, driven)
    finally:
        run_activity._resume_driver = real_driver
        if real_secret is None:
            os.environ.pop("AIDW_AGENT_SHARED_SECRET", None)
        else:
            os.environ["AIDW_AGENT_SHARED_SECRET"] = real_secret

    _demo_actors_claude_token()
    _demo_review_endpoints_open_gate_db_flag()
    _demo_github_tokens_forwarding()


def _demo_actors_claude_token() -> None:
    """The review hand-off: the actor's own token drives the next turns; without one the org key does; with
    neither a Claude session refuses (409); a failed cli.env write is a 503 that names no token."""
    import sys
    from unittest.mock import AsyncMock, patch

    handed: list[str | None] = []

    async def hand(thread_id: str, token: str | None) -> None:
        """Records the token handed to the sandbox."""
        handed.append(token)

    async def personal(provider_name: str | None, github_id: str) -> str | None:
        """Person 5 saved a token; nobody else did."""
        return "sk-ant-oat01-five" if provider_name == "claude" and github_id == "5" else None

    this = sys.modules[__name__]
    claude_row = {"provider": "claude"}
    with patch.object(this, "_hand_claude_token", hand), patch.object(this, "_personal_claude_token", personal), \
            patch.object(chat_model, "get_runtime_auth_token", AsyncMock(return_value="sk-ant-api03-org")) as org:
        asyncio.run(_use_actors_claude_token("t", claude_row, "5"))
        asyncio.run(_use_actors_claude_token("t", claude_row, "6"))
        asyncio.run(_use_actors_claude_token("t", {"provider": "copilot"}, "5"))
        assert handed == ["sk-ant-oat01-five", None, None], handed
        org.return_value = ""
        try:
            asyncio.run(_use_actors_claude_token("t", claude_row, "6"))
            raise AssertionError("a Claude session with no credential at all must refuse")
        except HTTPException as exc:
            assert exc.status_code == 409 and "My settings" in str(exc.detail), exc.detail
        assert handed == ["sk-ant-oat01-five", None, None], "the refusal must hand nothing"
    with patch.object(this, "_personal_claude_token", personal), \
            patch.object(this, "_hand_claude_token", AsyncMock(side_effect=RuntimeError("failed to write"))):
        try:
            asyncio.run(_use_actors_claude_token("t", claude_row, "5"))
            raise AssertionError("a failed hand-off must refuse the act")
        except HTTPException as exc:
            assert exc.status_code == 503 and "sk-ant" not in str(exc.detail), exc.detail
    print("sessions_api actor Claude token self-check: ok")


def _demo_github_tokens_forwarding() -> None:
    """D14/R2: provision keeps a refreshable pair and hands git_ops the GitHub id; a pair without a
    refresh token, or a store failure, leaves the token in hand. POST /github-tokens stores a
    refreshed pair behind the shared secret and never returns a token."""
    from unittest.mock import AsyncMock, patch

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    body = ProvisionRequest(thread_id="t", owner="o", repo="r", github_token="ghu", user_login="octo", github_id="42",
                            github_refresh_token="ghr", github_expires_at=1900000000)
    with patch.object(github_tokens, "store", AsyncMock(return_value=True)) as store:
        assert asyncio.run(_store_github_tokens(body)) == "42"
        store.assert_awaited_once_with("42", access_token="ghu", refresh_token="ghr", expires_at=1900000000,
                                       refresh_token_expires_at=None, login="octo")
    with patch.object(github_tokens, "store", AsyncMock(return_value=False)):
        assert asyncio.run(_store_github_tokens(body)) == ""
    with patch.object(github_tokens, "store", AsyncMock(side_effect=secret_store.SecretStoreError("no key"))):
        assert asyncio.run(_store_github_tokens(body)) == ""

    app = FastAPI()
    app.include_router(github_tokens_router)
    pair = {"github_id": "42", "access_token": "ghu_new", "refresh_token": "ghr_new", "expires_at": 1900000000, "login": "octo"}
    with patch.dict(os.environ, {"AIDW_AGENT_SHARED_SECRET": "demo-secret"}), \
            patch.object(github_tokens, "store", AsyncMock(return_value=True)) as store:
        client = TestClient(app)
        assert client.post("/github-tokens", json=pair).status_code == 401 and not store.await_count
        ok = client.post("/github-tokens", json=pair, headers={"x-aidw-secret": "demo-secret"})
        assert ok.status_code == 200 and "ghu_new" not in ok.text and "ghr_new" not in ok.text, ok.text
        store.assert_awaited_once_with("42", access_token="ghu_new", refresh_token="ghr_new", expires_at=1900000000,
                                       refresh_token_expires_at=None, login="octo")
    print("sessions_api github-tokens self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.sessions_api
    from src.sessions_api import _demo as _packaged_demo  # re-dispatch via package name, see chat_model.py

    _packaged_demo()
