"""Headless full-graph runner: executes the entire pipeline for (owner, repo, branch) with no
frontend. Every gate auto-approves, including the Tech Stack tab: --greenfield-stack picks one of
the catalog stacks (stacks.json) for it (its interrupt is otherwise resumed with the detect-pass's own
draft, same as every other gate). There is no more hard-rejection path -- an empty repo without
--greenfield-stack simply proceeds with whatever the detect pass honestly found (a sparse draft).
Clarifying questions are disallowed via the AIDW_HEADLESS draft-prompt injection (graph.py
make_draft_node); an exhausted deterministic gate ENDs the run with `run_failure` set, which lands
in the report.

A gate only a person may settle is never auto-approved (review_view.headless_stop: the one-time
sign-in acknowledgment, a ticket's sign-in change where the platform enforces no sign-in, posture
preserve or off, or a plan whose access rules are broader than the repository's verified ones, or
couldn't be compared with them), and a run that ended on an unsettled or unacknowledged posture
(run_failure posture_needs_admin -- unreadable, or a tech stack left unapproved -- or
posture_needs_ack) is held the same way: both end the run with exit code 3. A posture never waits
for an admin's decision: with none, it enforces (P31, user directive 2026-10-16). So does a run
whose app can't start until a person gives a setting a value (config_needs_value: at the tech-stack
probe, through headless_stop; at the e2e boot, run_failure), naming the settings.

Exit codes (report_gate_nodes.headless_exit_code, R105): 0 merge-ready; 4 finished, not
merge-ready; 3 held for a person (the report's `error` names the hold); 1 anything else (a crash,
an escalation, an unfinished run); 2 a pre-flight refusal (bad arguments, missing tokens, settings
that can't be seeded, another run holding the thread, another ticket still open on the repo).
A run that ends with neither a verdict nor a hold closes its own session row as failed.

--auth-mode / --roles-file override this run's sign-in mode / role catalog only (the per-thread
stores graph.load_app_auth reads); they are logged and never saved to the database, and may only
tighten -- a loosening override exits 2 (it needs a repo admin in Settings).

Runs IN-PROCESS on purpose: the sandbox registry and push-token map are process-local, so
provisioning and the graph must share one process. Checkpoints are durable (src/checkpoint.py's
PostgreSQL saver, attached at the top of run()), so a crashed run's thread state survives into
the next process.

    cd agent && uv run python run_headless.py <owner> <repo> <branch> \
        --requirements-file req.md [--discard-sandbox] [--auth-mode MODE] [--roles-file roles.json] \
        [--my-claude-token]

Expectation: a full run is 25-40+ LLM calls -- hours of wall time and real Copilot spend.
Docker Desktop and both tokens must survive the whole window.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from src.env_bootstrap import bootstrap_env

bootstrap_env()  # repo-root .env (one level above agent/); the process environment wins
os.environ.setdefault("AIDW_HEADLESS", "1")
os.environ.setdefault("AIDW_SANDBOX_IDLE_TIMEOUT", "86400")  # belt-and-suspenders: _touch_sandbox() already keeps a silent turn's sandbox alive; this just widens the margin

logging.basicConfig(level=os.environ.get("AIDW_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("run_headless")

from langchain_core.messages import HumanMessage  # noqa: E402
from langgraph.types import Command  # noqa: E402

from ratifyr_report import redaction  # noqa: E402
from src import app_config, app_discovery, branch_naming, chat_model, config, config_secrets, git_ops, repo_auth_settings, repo_test_users, review_view, run_activity, runtime_settings, sandbox_env, seats, session_store  # noqa: E402
from src.graph import CONFIG_NEEDS_VALUE, POSTURE_NEEDS_ACK, POSTURE_NEEDS_ADMIN, graph  # noqa: E402
from src.report_gate_nodes import headless_exit_code, merge_ready_of  # noqa: E402
from src.sandbox import factory as sandbox_factory, get_sandbox_provider, registry  # noqa: E402

# run_failure types a run ends itself on that only a person settles: held, exit 3 (R105).
_HELD_RUN_FAILURES = (POSTURE_NEEDS_ADMIN, POSTURE_NEEDS_ACK, CONFIG_NEEDS_VALUE)


def _parse_args() -> argparse.Namespace:
    """The command line: owner, repo and source branch, the requirements file, a greenfield stack, the auth mode
    and roles file, and the run controls (resume a thread, fresh run, confirm a reopen, reset e2e, discard the
    sandbox)."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("owner")
    parser.add_argument("repo")
    parser.add_argument("branch")
    parser.add_argument("--requirements-file", required=True, help="markdown file with the requirements text")
    parser.add_argument("--discard-sandbox", action="store_true", help="terminate container + delete workspace volume at the end")
    parser.add_argument(
        "--thread",
        default=None,
        help="resume an earlier run's thread id: reattaches its sandbox/volume and skips every "
        "stage already APPROVED there (sets AIDW_RESUME=1). Stages mid-flight redraft.",
    )
    parser.add_argument(
        "--fresh-run",
        action="store_true",
        help="with --thread: reattach the earlier thread's sandbox/volume/work-branch but do NOT "
        "set AIDW_RESUME -- the new requirements submission runs the FULL pipeline again as a "
        "second-or-later ticket (ticket-mode delta against the existing spec/plan/ledger), "
        "instead of skipping stages the earlier run approved. A thread that finished with a verdict "
        "also needs --confirm-reopen, or intake refuses to reopen it.",
    )
    parser.add_argument(
        "--reset-e2e",
        action="store_true",
        help="with --thread, against a session that already finished with a verdict (completed or "
        "failed-at-exit): reset metrics-exit + adversarial-compliance in-process (same effect as "
        "sessions_api.py's POST .../actions {action:'reset-e2e'}) before resuming, so this one "
        "process both performs the reset and drives the re-run -- no live server/registry needed. "
        "Same is_finished_with_verdict + AIDW_E2E_RESET_MAX_ATTEMPTS guard as the API action.",
    )
    parser.add_argument(
        "--confirm-reopen",
        action="store_true",
        help="with --thread, against a session that already finished with a verdict (completed or "
        "failed-at-exit): pop the reopen-blocked gate WITHOUT resetting any stage's approved "
        "content (unlike --reset-e2e, which also wipes metrics-exit + adversarial-compliance back "
        "to redraft). For exactly the case a stale/incorrect final verdict needs re-judging on its "
        "OWN already-approved content -- e.g. verify_exit_readiness picking up facts that changed "
        "since the last time it ran -- not a case that needs the underlying stage's WORK redone. "
        "Same is_finished_with_verdict guard as --reset-e2e/the API action, no reset side effect.",
    )
    parser.add_argument(
        "--greenfield-stack",
        default=None,
        metavar="STACK_ID",
        help="when the run reaches the Tech Stack tab's gate, resume it with this catalog stack's "
        "markdown (a stack id from stacks.json in the templates checkout, AIDW_TEMPLATES_DIR, e.g. "
        "nextjs-fastapi) instead of whatever the detect pass drafted -- for repeatable testing "
        "against a blank repository. Without this flag, the gate just auto-approves the detect "
        "pass's own draft, same as every other gate.",
    )
    parser.add_argument(
        "--auth-mode", choices=repo_auth_settings.AUTH_MODES, default=None,
        help="tighten this repo's saved sign-in mode for THIS run only (never saved to the database); "
        "a looser mode exits 2 -- loosening needs a repo admin in Settings",
    )
    parser.add_argument(
        "--roles-file", default=None, metavar="JSON",
        help="JSON array of roles [{value, display_name, description}] replacing this repo's role "
        "catalog for THIS run only (never saved); dropping a role a test user holds exits 2",
    )
    parser.add_argument(
        "--my-claude-token", action="store_true",
        help="claude provider only: run this run's Claude turns on CLAUDE_CODE_OAUTH_TOKEN from the environment "
        "(your own `claude setup-token`), handed to the sandbox the way the app hands a signed-in person's token "
        "to their session; the turns count against that subscription's limits. Without it only the org key "
        "(the vault credential or ANTHROPIC_API_KEY) is used",
    )
    return parser.parse_args()


async def _ensure_session_row(thread_id: str, args: argparse.Namespace, provider: str) -> bool:
    """Create the dbo.sessions row that dbo.run_events FKs to, before anything can emit an event
    against thread_id.

    An API-driven session gets this from sessions_api.provision_session; this runner deliberately
    bypasses the API, so without it every run_event_store.append_event violates
    `run_events.session_id -> sessions.session_id` and a headless run persists ZERO events -- the
    swimlane and GET /sessions/{id}/events have nothing to replay once the sandbox is torn down.

    The row is load-bearing now: the sign-in posture is resolved from it (owner/repo for the DB-held
    detection, decision and roles -- graph._session_repo), so the caller aborts on False.
    create_session is idempotent, so a --thread resume re-runs this harmlessly.
    """
    try:
        await session_store.create_session(
            thread_id,
            owner=args.owner,
            repo=args.repo,
            user_login="run_headless",
            source_branch=args.branch,
            work_branch=branch_naming.work_branch_for(thread_id),
            title=f"headless {args.greenfield_stack or 'detected-stack'}: {Path(args.requirements_file).stem}",
            provider=provider,
        )
    except Exception:  # noqa: BLE001 -- reported to the caller, which aborts before any LLM work
        logger.warning("could not create the sessions row for thread %s", thread_id, exc_info=True)
        return False
    return True


async def _seed_repo_settings(
    thread_id: str, owner: str, repo: str, *, auth_mode: str | None = None, roles: list[dict] | None = None
) -> dict:
    """Seed this process's per-thread repo_auth_settings/repo_test_users stores from the DB --
    the exact same two calls sessions_api.py's provision_session makes at provisioning time
    (see its own comment there, lines ~365-366). This runner deliberately bypasses that API (same
    reason as _ensure_session_row), so without this every headless run -- fresh OR a --thread
    resume, since both stores are process-local and a resume is a brand-new process -- gets the
    stores' bare defaults (no run override and no test users), and the run would draft and
    verify without the test users this repo declares (graph.load_app_auth reads the settings
    themselves from the DB, R52/R118).

    Fails CLOSED, unlike _ensure_session_row's fail-soft: losing observability (that function's
    concern) is fine to shrug off, but silently losing a repo's auth settings would make a run
    report green while never having tested sign-in. The caller does not catch this -- a raise here
    must abort the process before any LLM-cost-incurring work starts.

    `auth_mode` / `roles` (--auth-mode / --roles-file) override THIS run's per-thread stores only -- never written to the DB (spec §12) -- and may only tighten (R32): a looser mode, or a catalog that drops a role a test user holds, raises ValueError before any store is touched (headless has no admin to approve a loosening). graph.load_app_auth takes the stricter of the store and the DB's settings (R52; an anonymous_list tie takes the intersection of the routes, R118), so a tightening override always applies; the store is normalize()d, so `required` drops the repo's public routes (R49). The caller turns every raise here into exit 2, before any LLM work.
    """
    settings = await repo_auth_settings.get_settings(owner, repo)
    users = await repo_test_users.get_users(owner, repo)
    modes = repo_auth_settings.AUTH_MODES  # ordered most- to least-protective
    if auth_mode is not None and modes.index(auth_mode) > modes.index(settings["auth_mode"]):
        raise ValueError(
            f"--auth-mode {auth_mode} is looser than this repository's saved {settings['auth_mode']}: "
            "loosening needs a repo admin in Settings"
        )
    if roles is not None:
        catalog = {r["value"] for r in await repo_auth_settings.get_roles(owner, repo)}
        held = {role for user in users for role in user.get("roles") or []}
        dropped = sorted((held & catalog) - {r["value"] for r in roles})
        if dropped:
            raise ValueError(
                f"--roles-file drops role(s) {', '.join(repr(v) for v in dropped)} that test users hold: "
                "loosening needs a repo admin in Settings"
            )
    if auth_mode is not None:
        settings = {**settings, "auth_mode": auth_mode}
    repo_auth_settings.set_for_thread(thread_id, settings)
    if roles is not None:
        repo_auth_settings.set_roles_for_thread(thread_id, roles)
    repo_test_users.set_for_thread(thread_id, users)
    return {
        "auth_settings": repo_auth_settings.get_for_thread(thread_id),
        "test_users": repo_test_users.get_for_thread(thread_id),
    }


def _load_roles_file(path: str) -> list[dict]:
    """--roles-file: a JSON array of {value, display_name, description}, validated by the same rules
    a Settings save uses (repo_auth_settings.role_problems -- value grammar, uniqueness, display
    names, the description cap). Raises ValueError with those sentences."""
    roles = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(roles, list):
        raise ValueError("must hold a JSON array of {value, display_name, description} objects")
    problems = repo_auth_settings.role_problems(roles)
    if problems:
        raise ValueError("; ".join(problems))
    return repo_auth_settings.normalize_roles(roles)


def _stage_statuses(values: dict) -> dict[str, str]:
    """Stage key -> status from the graph state's stages."""
    return {key: (stage or {}).get("status") for key, stage in (values.get("stages") or {}).items()}


async def run(args: argparse.Namespace) -> int:
    """Runs one headless pipeline run under this process's heartbeat with the durable checkpointer attached;
    returns the process exit code, 2 when another process already drives the thread."""
    # Full canonical uuid4 string, not a truncated .hex -- session_store's `sessions.session_id`
    # column is a `uuid`; a short hex-only string fails that conversion
    # (matches the format session_store.create_session mints for API-driven sessions). Lowercase,
    # as a uuid reads back from dbo.sessions: the server and the checkpoint orphan sweep find it.
    thread_id = (args.thread or str(uuid.uuid4())).lower()
    # Same durable checkpointing the server process gets (src/checkpoint.py) -- a crashed
    # headless run's thread can then be resumed instead of redrafting its gated stage. A saver
    # that can't reach its tables raises here: no run without it.
    from src import checkpoint
    from src.db import pool

    await checkpoint.attach_checkpointer(graph)
    # Closed at the end, a raised exception included (try/finally): the saver's pool and the app pool, so their
    # connections end with a clean logout rather than being dropped when the process exits.
    try:
        # One owner per sandbox (O1/O2): this process beats the thread's heartbeat for its whole run
        # -- the server's run_active badge reads it, and every other process refuses to drive the
        # thread or work in its sandbox while it's fresh. Beat first, then check: a thread another
        # process owns (the server driving it, its background scan) is refused before this run
        # touches its row or its sandbox. A run started there in the same instant is settled by
        # seniority (run_activity.driven_elsewhere): the earlier beat, then the lower pid, proceeds
        # and the other refuses. run_lock (__main__) still keeps two --thread runs of one thread apart.
        async with run_activity.heartbeat(thread_id):
            if run_activity.driven_elsewhere(thread_id):
                logger.error("thread %s is being run by another process -- finish or stop that run first", thread_id)
                return 2
            return await _run_pipeline(args, thread_id)
    finally:
        await checkpoint.close_checkpointer()
        await pool.reset()


def _abandoned(outcome: dict) -> bool:
    """A run that neither wrote a verdict nor was held for a person: Ctrl+C, a crash, a stop such as
    tech_stack_verification_failed, a clarification-cap end. Its row must not stay "in_progress",
    or the one-open-ticket rule blocks the repo forever (Phase 2 acceptance found seven). A HELD run
    stays open on purpose: it waits for an admin, and the server resumes it. A REFUSED one never
    ran (O4: another process owns the thread), and the row is that process's. Pure."""
    return not outcome.get("finished") and not outcome.get("held") and not outcome.get("refused")


async def _close_abandoned_row(thread_id: str, outcome: dict) -> None:
    """Closes this run's own session row as failed when it was abandoned (_abandoned) and the row
    is still in progress. A run that ended in a recorded run_failure was already closed by the graph
    (run_failure.record_run_failure_and_reset), so its row is skipped. Not reached on a hard kill
    (the process killed outright, the terminal closed): a known limitation."""
    if not _abandoned(outcome):
        return
    row = await session_store.get_session(thread_id)
    if row is None or row.get("status") != "in_progress":
        return
    error = str(outcome.get("error") or "interrupted")
    # A fixed type code: dbo.sessions.failure_type is NVARCHAR(100), and `error` can be a sentence.
    await session_store.close_session(
        thread_id, run_id=row.get("run_id"), status="failed",
        failure={"stage": row.get("current_stage"), "type": "headless_abandoned",
                 "feedback": f"the headless run ended without a verdict ({error}); its ticket is closed"},
    )
    logger.info("closed abandoned session row for thread %s (%s)", thread_id, error)


async def _preflight_inputs(
    args: argparse.Namespace, thread_id: str,
) -> tuple[str, str, str, str, str, str | None] | None:
    """The run's inputs, read before any row, sandbox or LLM work: (requirements, git_token,
    active_provider, runtime_auth_token, claude_token, greenfield_stack_markdown), or None
    when a pre-flight check refuses the run (exit 2)."""
    requirements = Path(args.requirements_file).read_text(encoding="utf-8")
    if not requirements.strip():
        logger.error("requirements file is empty")
        return None

    git_token = os.environ.get("E2E_GITHUB_TOKEN", "")
    # The active provider's own secret -- an org admin's Settings-UI-saved vault credential if one
    # is configured, else the same env-var fallback this used to compute by hand (see
    # sandbox/provider.py's provision() docstring for how the sandbox uses this). This headless
    # runner IS the provisioning moment (no server, no prior intake_node pinning it), so both
    # reads go through chat_model's live resolution rather than a state["provider"] this process
    # has not minted yet. Named `active_provider`, not `provider` -- this function later binds
    # `provider` to the SandboxProvider connection object (below), and chat_model.py's own
    # read_skill_invocations uses this exact same disambiguation for the identical collision.
    active_provider = await chat_model.get_provider()
    # This whole process IS one session (no separate task boundary the way agent/main.py's
    # per-request provisioning vs. per-session _drive_graph split has) -- pin once, right here,
    # alongside the provider resolution it conceptually belongs with.
    await runtime_settings.pin_for_session()
    # The running lock a config-key rotation checks, held for this process's life (config_secrets).
    await asyncio.to_thread(config_secrets.hold_running_lock)
    # provider=active_provider (Phase E audit I-3): reuse the SAME resolved value rather than a
    # second independent live read -- both are TTL-cached so they'd almost always agree anyway,
    # but there is no reason to leave even a rare cache-boundary disagreement on the table when the
    # value is already sitting right here.
    runtime_auth_token = await chat_model.get_runtime_auth_token(provider=active_provider)
    # --my-claude-token: the operator's own subscription token, read from the environment only when
    # asked (chat_model never reads it). _ready_sandbox hands it to the sandbox, as sessions_api does
    # for a signed-in person; either it or the org key is enough to run.
    claude_token = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "") if args.my_claude_token else ""
    if args.my_claude_token and (active_provider != "claude" or not claude_token):
        logger.error("--my-claude-token needs the claude provider and CLAUDE_CODE_OAUTH_TOKEN set (root .env)")
        return None
    if not git_token or not (runtime_auth_token or claude_token):
        token_env_var = "ANTHROPIC_API_KEY (or --my-claude-token)" if active_provider == "claude" else "GITHUB_TOKEN"
        logger.error("E2E_GITHUB_TOKEN and %s must both be set (root .env)", token_env_var)
        return None
    if git_token.startswith("github_pat_"):
        # Fine-grained PATs are often read-only; a pushless run silently loses all output.
        logger.warning("E2E_GITHUB_TOKEN looks fine-grained -- confirm it has PUSH (contents: write). A read-only token voids every stage-end push.")

    if args.reset_e2e and not args.thread:
        logger.error("--reset-e2e requires --thread <existing thread id>")
        return None

    if await _another_ticket_open(args, thread_id):
        return None
    _arm_resume(args, thread_id)
    known, greenfield_stack_markdown = _greenfield_stack(args)
    if not known:
        return None
    return requirements, git_token, active_provider, runtime_auth_token, claude_token, greenfield_stack_markdown


async def _another_ticket_open(args: argparse.Namespace, thread_id: str) -> bool:
    """Whether the run is refused because another ticket is open on the repo, or the check itself
    failed (both logged): one open ticket per repo, the rule the server's provision applies too."""
    # One open ticket per repo, the same rule the server's provision applies
    # (session_store.other_open_ticket). Pre-flight: refused before any row, sandbox or LLM work.
    try:
        open_id = await session_store.other_open_ticket(thread_id, args.owner, args.repo)
    except Exception:  # noqa: BLE001 -- pre-flight: a DB that can't answer refuses the run (exit 2)
        logger.error("could not check %s/%s for another open ticket -- aborting", args.owner, args.repo, exc_info=True)
        return True
    if open_id is not None:
        logger.error(
            "ticket %s is still open on %s/%s -- finish or close it before starting another",
            open_id, args.owner, args.repo,
        )
        return True
    return False


def _arm_resume(args: argparse.Namespace, thread_id: str) -> None:
    """Sets or clears AIDW_RESUME for --thread: a resume skips approved stages, --fresh-run re-runs all."""
    if args.thread and args.fresh_run:
        os.environ.pop("AIDW_RESUME", None)
        logger.info("fresh run on thread %s -- full pipeline re-runs as a delta ticket", thread_id)
    elif args.thread:
        os.environ["AIDW_RESUME"] = "1"
        logger.info("resuming thread %s -- approved stages will be skipped", thread_id)


def _greenfield_stack(args: argparse.Namespace) -> tuple[bool, str | None]:
    """(known, markdown) for --greenfield-stack: (True, None) when not given, (False, None) for an
    unknown stack id (logged with the valid ids)."""
    if not args.greenfield_stack:
        return True, None
    catalog = app_discovery.load_stack_catalog()
    match = next((entry for entry in catalog if entry["id"] == args.greenfield_stack), None)
    if match is None:
        valid = ", ".join(entry["id"] for entry in catalog)
        logger.error("--greenfield-stack %r is not a known stack id. Valid: %s", args.greenfield_stack, valid)
        return False, None
    logger.info("greenfield auto-select armed: stack_id=%s", args.greenfield_stack)
    return True, match["markdown"]


async def _seed_for_run(args: argparse.Namespace, thread_id: str) -> bool:
    """--roles-file, then the repo's sign-in settings and test users seeded for this thread. False
    when that refuses the run (exit 2)."""
    roles_override: list[dict] | None = None
    if args.roles_file:
        try:
            roles_override = _load_roles_file(args.roles_file)
        except (OSError, ValueError) as exc:
            logger.error("--roles-file %s: %s", args.roles_file, exc)
            return False

    # Fail CLOSED: a run that silently lost its test users or its override would draft and verify
    # sign-in that isn't this repo's. Must happen before any LLM work -- there is none yet at this
    # point in the pipeline. Every refusal here is pre-flight: exit 2, never headless_exit_code (R105).
    try:
        seeded = await _seed_repo_settings(thread_id, args.owner, args.repo, auth_mode=args.auth_mode, roles=roles_override)
    except ValueError as exc:  # R32: an override that would loosen this repo's sign-in
        logger.error("%s", exc)
        return False
    except Exception:  # noqa: BLE001 -- fail closed, see _seed_repo_settings' own docstring
        logger.error("could not seed repo auth settings/test users for thread %s -- aborting", thread_id, exc_info=True)
        return False
    logger.info(
        "seeded sign-in settings for thread %s: auth_mode=%s anonymous_routes=%d test_users=%d (%s)",
        thread_id,
        seeded["auth_settings"]["auth_mode"],
        len(seeded["auth_settings"]["anonymous_routes"]),
        len(seeded["test_users"]),
        ", ".join(u["name"] for u in seeded["test_users"]) or "none",
    )
    if args.auth_mode:
        logger.warning("THIS RUN ONLY, not saved: auth_mode=%s overrides the repo's saved setting", args.auth_mode)
    if roles_override is not None:
        logger.warning("THIS RUN ONLY, not saved: role catalog = %s", [r["value"] for r in roles_override])
    return True


async def _arm_reset_e2e(thread_id: str, cfg: dict, reopen_meta: dict[str, bool]) -> bool:
    """--reset-e2e's guards; arms reopen_meta. False when they refuse the run (exit 2)."""
    # Mirrors sessions_api.py's POST .../actions {action:"reset-e2e"} exactly (same guards,
    # same registry.set_meta pairing) -- see that handler's own docstring for the full
    # reasoning. Done here, in-process, because registry.set_meta only means anything to the
    # SAME process that later pops it inside intake_node (registry.py: "process-local"); a
    # separate call against a live server's registry is invisible to this one.
    row = await session_store.get_session(thread_id)
    if row is None:
        logger.error("--reset-e2e: no session row found for thread %s", thread_id)
        return False
    if not session_store.is_finished_with_verdict(row):
        logger.error("--reset-e2e: thread %s has not finished the pipeline (completed, or failed at exit)", thread_id)
        return False
    agent_state = await graph.aget_state(cfg)
    attempts = (agent_state.values or {}).get("e2e_reset_attempts", 0)
    if attempts >= config.AIDW_E2E_RESET_MAX_ATTEMPTS:
        logger.error(
            "--reset-e2e: already used %d/%d times for thread %s",
            attempts, config.AIDW_E2E_RESET_MAX_ATTEMPTS, thread_id,
        )
        return False
    reopen_meta.update(reset_e2e=True, confirm_reopen=True)
    logger.info("reset-e2e armed for thread %s -- metrics-exit + adversarial-compliance will reset on entry", thread_id)
    return True


async def _arm_confirm_reopen(thread_id: str, reopen_meta: dict[str, bool]) -> bool:
    """--confirm-reopen's guards; arms reopen_meta. False when they refuse the run (exit 2)."""
    # Same guard, no reset: pops intake_node's reopen-blocked gate so an already-verdicted
    # thread can resume and re-judge its OWN already-approved content fresh (e.g. metrics-exit's
    # verify_exit_readiness re-running against facts that changed since its last, stale pass) --
    # without wiping any stage's approved work back to redraft the way --reset-e2e does.
    row = await session_store.get_session(thread_id)
    if row is None:
        logger.error("--confirm-reopen: no session row found for thread %s", thread_id)
        return False
    if not session_store.is_finished_with_verdict(row):
        logger.error("--confirm-reopen: thread %s has not finished the pipeline (completed, or failed at exit)", thread_id)
        return False
    reopen_meta.update(confirm_reopen=True)
    logger.info("confirm-reopen armed for thread %s -- no stage reset, just re-judging current content", thread_id)
    return True


async def _record_final_outcome(thread_id: str, outcome: dict, values: dict) -> None:
    """The finished graph's stage statuses and verdict, onto outcome."""
    statuses = _stage_statuses(values)
    stuck = [k for k, s in statuses.items() if s == "needs_clarification"]
    outcome.update(
        stage_statuses=statuses,
        run_failure=values.get("run_failure"),
        needs_clarification=stuck,
        # "finished": the final stage approved with no terminal failure -- the run
        # wrote a verdict. "merge_ready" IS that verdict, read from the report
        # gate's state field (spec 2026-10-08 §6.2(9)); the model writes none.
        finished=statuses.get("metrics-exit") == "approved" and values.get("run_failure") is None,
        merge_ready=merge_ready_of(values),
    )
    # R156: exit finalize withdraws a verdict when the branch moved after the measured
    # commit; the closed session row carries what it decided.
    if outcome["merge_ready"]:
        row = await session_store.get_session(thread_id)
        outcome["merge_ready"] = bool(row and row.get("merge_ready"))
    outcome["ok"] = outcome["finished"] and outcome["merge_ready"]


async def _check_exit_report(provider: Any, thread_id: str, outcome: dict, run_id: Any) -> None:
    """A finished run must have written its own exit report this run (see the caller)."""
    if outcome["finished"] and run_id:
        try:
            probe = await provider.exec_in_sandbox(
                thread_id, f"ls .ai-dev-workflow/history/{run_id}-exit.md 2>/dev/null",
                runs_as="agent:verify",  # a work-tree read (R5)
            )
        except RuntimeError:
            # metrics-exit_gate's own node tears the sandbox down as its LAST action
            # once it finishes -- reaching this exact point (statuses already say
            # metrics-exit approved, no run_failure) with the sandbox already gone is
            # what a genuine fresh completion looks like, not the hydrated-shortcut
            # case this probe exists to catch: THAT case never tears the sandbox down
            # in the first place (nothing in it ran this invocation), so the probe
            # would find it still alive and simply report no matching file. A
            # RuntimeError here means the teardown already happened, which only
            # follows a real exit_finalize run -- there is nothing left to probe, and
            # treating a fresh success as a crash would be the wrong failure mode.
            probe = None
            outcome["exit_report_probe"] = "skipped: sandbox already torn down by a completed finalize"
        if probe is not None and not (probe.stdout or "").strip():
            outcome["ok"] = outcome["finished"] = False
            outcome["error"] = (
                f"exit_finalize did not run this run (no history/{run_id}-exit.md): the "
                "final stage was approved from hydrated state, so the exit report, "
                "manifest and screenshots on the branch are a previous run's."
            )


def _next_stream_input(
    snap: Any, outcome: dict, thread_id: str, args: argparse.Namespace, greenfield_stack_markdown: str | None,
) -> object | None:
    """The paused graph's next input (a gate resume), or None when the run ends here."""
    interrupts = snap.interrupts or tuple(i for task in snap.tasks for i in task.interrupts)
    if not interrupts:
        logger.error("graph paused with no interrupt -- aborting")
        outcome.update(stage_statuses=_stage_statuses(snap.values), error="paused_without_interrupt")
        return None
    payload = interrupts[0].value if isinstance(interrupts[0].value, dict) else {}
    _note_posture(payload, outcome)
    # C7 (R15): a gate only a person (an admin) may settle ends a headless run -- never
    # resumed. Held, so headless_exit_code returns 3 (R105).
    stop = review_view.headless_stop(payload, thread_id=thread_id)
    if stop is not None:
        error, message = stop
        logger.error("%s -- ending run", message)
        outcome.update(stage_statuses=_stage_statuses(snap.values), error=error, held=True, gate=payload.get("stage"))
        return None
    _keep_policy_conflicts(payload, outcome)
    # A re-opened tech-stack gate after a failed submit ("reverify"): re-sending the same
    # canned answer would fail the same checks forever, so end the run instead.
    # attempts == 0 is a hydrated sidecar that failed -- one fresh submit is still worth it.
    verification = payload.get("verification") if payload.get("stage") == "tech-stack" else None
    if verification and verification.get("attempts", 0) >= 1:
        logger.error("tech-stack submission failed verification -- ending run:\n%s", verification.get("feedback"))
        outcome.update(
            stage_statuses=_stage_statuses(snap.values), error="tech_stack_verification_failed",
            tech_stack_verification=verification,
        )
        return None
    return _gate_resume(payload, args, greenfield_stack_markdown)


def _note_posture(payload: dict, outcome: dict) -> None:
    """At the tech-stack gate, logs the sign-in posture and keeps its summary in the outcome."""
    if payload.get("stage") == "tech-stack" and isinstance(payload.get("posture"), dict):
        p = payload["posture"]
        logger.info("tech-stack sign-in posture: %s", json.dumps(
            {k: p.get(k) for k in ("posture", "reason", "warn", "decidable", "evidence", "error")},
            default=str))
        outcome["posture"] = {k: p.get(k) for k in ("posture", "reason", "decidable", "evidence")}


def _keep_policy_conflicts(payload: dict, outcome: dict) -> None:
    """At the specification gate, keeps the repository's policy over every recorded conflict and says so."""
    if payload.get("stage") == "specification" and payload.get("policy_conflicts"):
        # Headless keeps the repository's policy over every recorded conflict, and says so.
        logger.warning(
            "specification: keeping the repository's sign-in policy over %d recorded conflict(s): %s",
            len(payload["policy_conflicts"]),
            "; ".join(f"{c.get('id')}: {c.get('conflict')}" for c in payload["policy_conflicts"]),
        )
        outcome.setdefault("policy_conflicts_kept", []).extend(payload["policy_conflicts"])


def _gate_resume(payload: dict, args: argparse.Namespace, greenfield_stack_markdown: str | None) -> object:
    """The resume for a gate the run passes: the chosen catalog stack at tech-stack, else an approval."""
    # Every gate auto-approves. The Tech Stack tab's gate is the one exception: with
    # --greenfield-stack set, resume it with that catalog stack's markdown (matching
    # preflight_nodes.resolve_tech_stack_submission's expected {"markdown": ...} shape) --
    # without it, a bare resume=True falls through to the detect pass's own draft, same as
    # every other gate. There is no more hard-rejection path to guard against here.
    if payload.get("stage") == "tech-stack" and greenfield_stack_markdown is not None:
        logger.info("resuming tech-stack gate with catalog stack %s", args.greenfield_stack)
        return Command(resume={"markdown": greenfield_stack_markdown})
    else:
        logger.info("auto-approving gate: %s", payload.get("stage"))
        return Command(resume=True)


def _hold_run(outcome: dict, values: dict, held_type: str) -> None:
    """A run held for a person (see the caller): its error and held flag; a config hold logs its feedback."""
    outcome.update(error=held_type, held=True)
    if held_type == CONFIG_NEEDS_VALUE:
        logger.error("%s -- ending run", (values.get("run_failure") or {}).get("feedback"))


async def _discard_sandbox(provider: Any, thread_id: str, args: argparse.Namespace, outcome: dict) -> None:
    """--discard-sandbox, after the teardowns drain."""
    if args.discard_sandbox and not outcome.get("refused"):  # a refused run's sandbox is the owner's
        await provider.terminate(thread_id)
        await provider.discard_workspace(thread_id)


async def _run_pipeline(args: argparse.Namespace, thread_id: str) -> int:
    """Prepares the run's inputs and sandbox, drives the graph through every gate, writes the outcome to
    agent-work/headless-<thread>.json and returns the exit code (2 when the run could not start)."""
    pre = await _preflight_inputs(args, thread_id)
    if pre is None:
        return 2
    requirements, git_token, active_provider, runtime_auth_token, claude_token, greenfield_stack_markdown = pre
    # Same generous ceiling as main.py's AG-UI endpoint (see its own comment): LangGraph's default
    # recursion_limit=25 is far below what this pipeline's per-stage retry loops need across a
    # full run, and this call site builds its own config independent of that one.
    cfg = {"configurable": {"thread_id": thread_id}, "recursion_limit": 1000}
    started = time.monotonic()

    if not await _seed_for_run(args, thread_id):
        return 2

    # --reset-e2e / --confirm-reopen refusals are pre-flight: checked before this process opens a
    # row or a sandbox, so a refused run leaves neither behind. Their registry flags are set once
    # the sandbox is up (provision may reap an old container, and that clears the thread's meta).
    reopen_meta: dict[str, bool] = {}
    if args.reset_e2e:
        armed = await _arm_reset_e2e(thread_id, cfg, reopen_meta)
        if not armed:
            return 2

    if args.confirm_reopen and not args.reset_e2e and not await _arm_confirm_reopen(thread_id, reopen_meta):
        return 2

    if not await _ensure_session_row(thread_id, args, active_provider):
        logger.error("no sessions row for thread %s -- the sign-in posture is resolved from it; aborting", thread_id)
        return 2

    provider = get_sandbox_provider()
    outcome: dict = {"thread_id": thread_id, "ok": False}
    try:
        # Provisioning is inside this try: a failed provision, or a Ctrl+C during it, must still
        # close the row _ensure_session_row just opened (_close_abandoned_row, in the finally).
        logger.info("provisioning sandbox for %s/%s@%s (thread %s)", args.owner, args.repo, args.branch, thread_id)
        try:
            session = await provider.provision(
                session_id=thread_id,
                repo_clone_url=f"https://github.com/{args.owner}/{args.repo}.git",
                branch=args.branch,
                work_branch=branch_naming.work_branch_for(thread_id),
                git_user_token=git_token,
                runtime_auth_token=runtime_auth_token,
                provider=active_provider,
            )
        except run_activity.SandboxInUseElsewhere as exc:
            # O4: another process owns the thread after run()'s check after all (a beat senior to
            # this one, e.g. an old-code run's): a pre-flight refusal -- that process's row and
            # sandbox are left alone.
            logger.error("thread %s: %s", exc.session_id, exc)
            outcome.update(error="sandbox_in_use_elsewhere", refused=True)
            return 2
        await _ready_sandbox(provider, thread_id, session, git_token, args, reopen_meta, claude_token)
        await _drive_gates(provider, thread_id, cfg, outcome, requirements, args, greenfield_stack_markdown)
    except BaseException as exc:
        # What _close_abandoned_row records when the run dies without a verdict (a failed
        # provision, a crash, Ctrl+C) -- a stop the loop already named keeps its own name.
        outcome.setdefault("error", type(exc).__name__)
        raise
    finally:
        try:
            await chat_model.close_thread_session(thread_id, provider=active_provider)
        except Exception:  # noqa: BLE001 -- teardown must not mask the run outcome
            logger.warning("close_thread_session failed", exc_info=True)
        try:
            await _close_abandoned_row(thread_id, outcome)
        except Exception:  # noqa: BLE001 -- teardown must not mask the run outcome
            logger.warning("could not close the abandoned session row for thread %s", thread_id, exc_info=True)
        # R2: still inside the heartbeat, and before asyncio.run's end would cancel a `docker stop`
        # midway. Before --discard-sandbox too: its terminate is awaited inline, and its rm -f never
        # races a scheduled stop.
        await sandbox_factory.drain_teardowns()
        await _discard_sandbox(provider, thread_id, args, outcome)

    outcome["wall_seconds"] = round(time.monotonic() - started, 1)
    report_dir = Path(__file__).parent / "agent-work"
    report_dir.mkdir(exist_ok=True)
    report_path = report_dir / f"headless-{thread_id}.json"
    report_path.write_text(json.dumps(outcome, indent=2, default=str), encoding="utf-8")
    print(json.dumps(outcome, indent=2, default=str))
    logger.info("report written to %s", report_path)
    return headless_exit_code(
        finished=bool(outcome.get("finished")), merge_ready=bool(outcome.get("merge_ready")), held=bool(outcome.get("held")),
    )


async def _ready_sandbox(
    provider: Any, thread_id: str, session: Any, git_token: str, args: argparse.Namespace, reopen_meta: dict[str, bool],
    claude_token: str = "",
) -> None:
    """Registers the provisioned sandbox and its push token, records the seat, writes the repo's config
    values into it (best-effort), hands it the operator's own Claude token (--my-claude-token) and sets
    the reopen flags."""
    registry.set(thread_id, session)
    git_ops.set_push_token(thread_id, git_token)
    # A headless run's seat is its token's GitHub user (design D6). Best-effort, never blocks.
    await seats.record_token_user(git_token)
    # The repo's config values into the fresh sandbox (app_config): its tmpfs starts empty, and
    # the platform's test runs read config.env before any app boot writes it. Best-effort, as at
    # the server's provision: every boot writes the files again.
    try:
        await app_config.prepare_app_env(provider, thread_id, owner=args.owner, repo=args.repo, platform=None)
    except Exception:  # noqa: BLE001 -- see comment
        logger.warning("could not write the app env files for thread %s", thread_id, exc_info=True)
    # The turns that follow run on the operator's own plan (--my-claude-token) or the org key: cli.env,
    # which run-as-agent reads on every turn, rewritten every time as sessions_api._hand_claude_token
    # does -- a reattached sandbox (--thread) may still hold an earlier person's token. Not best-effort:
    # a failed write ends the run. The token rides on stdin, never in a command line.
    if claude_token:
        redaction.register_secrets(thread_id, claude_token)
    await sandbox_env.write_env_file(
        provider, thread_id, {}, {"CLAUDE_CODE_OAUTH_TOKEN": claude_token} if claude_token else None,
        path=sandbox_env.CLI_ENV_PATH,
    )
    if reopen_meta:
        registry.set_meta(thread_id, **reopen_meta)


async def _drive_gates(
    provider: Any, thread_id: str, cfg: dict, outcome: dict, requirements: str, args: argparse.Namespace,
    greenfield_stack_markdown: str | None,
) -> None:
    """Streams the graph from the requirements, resuming each gate it pauses at, until it finishes (its
    outcome recorded and its exit report checked) or a gate ends the run."""
    stream_input: object = {"messages": [HumanMessage(content=requirements)]}
    while True:
        async for chunk in graph.astream(stream_input, config=cfg, stream_mode="updates"):
            for node_name in chunk:
                if node_name != "__interrupt__":
                    logger.info("node done: %s", node_name)

        snap = await graph.aget_state(cfg)
        if not snap.next:
            await _finish_outcome(provider, thread_id, outcome, snap.values)
            return

        next_input = _next_stream_input(snap, outcome, thread_id, args, greenfield_stack_markdown)
        if next_input is None:
            return
        stream_input = next_input


async def _finish_outcome(provider: Any, thread_id: str, outcome: dict, values: dict) -> None:
    """The finished graph's outcome: its verdict, a hold only a person can settle, and whether THIS run
    wrote its own exit report."""
    await _record_final_outcome(thread_id, outcome, values)
    # R35/R57/R105: a run held on its sign-in posture ended itself (graph._posture_hold:
    # unreadable or never settled, or the one-time acknowledgment still owed --
    # tech-stack's clarification-cap auto-approve, or the branch after tech-stack). Only
    # a person can settle either, as at headless_stop's gates, so the same exit code:
    # held, which headless_exit_code turns into 3.
    # Spec 2026-10-21 Goal 8: likewise a run held on a setting the app can't start
    # without (graph._config_hold) -- its feedback names the settings.
    held_type = (values.get("run_failure") or {}).get("type")
    if held_type in _HELD_RUN_FAILURES:
        _hold_run(outcome, values, held_type)
    # A stage status can be APPROVED purely from hydration -- restored from a previous
    # run's metrics-exit.approved.json in the repo. When that happens the stage
    # short-circuits, exit_finalize never runs, and the exit report left on the branch
    # belongs to an earlier run: observed live, a run that had just re-run e2e and
    # metrics reported ok=true while the committed report still read "no e2e
    # screenshots were captured" from 40 minutes earlier. Proof of THIS run finishing is
    # its own exit report, which only exit_finalize writes.
    run_id = values.get("run_id")
    outcome["run_id"] = run_id
    await _check_exit_report(provider, thread_id, outcome, run_id)


@contextlib.contextmanager
def _demo_run_start_stubs(get_session: Any) -> Iterator[None]:
    """Self-check helper: what a run reaches before it provisions, stubbed until the block exits -- a
    GitHub token in the env, the claude provider and its credential, a no-op session close and settings
    pin, no other open ticket, `get_session` for the session row, a required-sign-in repo with no test
    users, and a session row that already exists."""
    from unittest.mock import AsyncMock, patch

    module = sys.modules[__name__]
    with patch.dict(os.environ, {"E2E_GITHUB_TOKEN": "gh-tok"}), \
            patch.object(chat_model, "get_provider", AsyncMock(return_value="claude")), \
            patch.object(chat_model, "get_runtime_auth_token", AsyncMock(return_value="cred")), \
            patch.object(chat_model, "close_thread_session", AsyncMock()), \
            patch.object(runtime_settings, "pin_for_session", AsyncMock()), \
            patch.object(session_store, "other_open_ticket", AsyncMock(return_value=None)), \
            patch.object(session_store, "get_session", get_session), \
            patch.object(module, "_seed_repo_settings", AsyncMock(return_value={
                "auth_settings": {"auth_mode": "required", "anonymous_routes": []}, "test_users": []})), \
            patch.object(module, "_ensure_session_row", AsyncMock(return_value=True)):
        yield


def _demo_my_claude_token(args: argparse.Namespace, get_session: Any) -> None:
    """Self-check, last part of _demo: --my-claude-token reads the operator's subscription token from the env
    only when asked, and _ready_sandbox writes it to cli.env on stdin (emptying cli.env without it). `get_session`
    serves the session rows."""
    import tempfile
    from unittest.mock import AsyncMock, patch

    from src.sandbox import SandboxSession
    from src.sandbox.provider import ExecResult

    # --my-claude-token: the operator's subscription token is read from the env only when asked, is
    # enough without an org key, needs the claude provider, and reaches cli.env on stdin after provision.
    sub = "sk-ant-oat01-demo-subscription"
    args.thread = None
    with tempfile.TemporaryDirectory() as tmp, _demo_run_start_stubs(get_session), \
            patch.object(chat_model, "get_runtime_auth_token", AsyncMock(return_value="")), \
            patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": sub}):
        args.requirements_file = str(Path(tmp) / "req.md")
        Path(args.requirements_file).write_text("add a search box", encoding="utf-8")
        args.my_claude_token = False
        assert asyncio.run(_preflight_inputs(args, "t-sub")) is None, "an env subscription token is never used unasked"
        args.my_claude_token = True
        pre = asyncio.run(_preflight_inputs(args, "t-sub"))
        assert pre is not None and pre[3:5] == ("", sub), pre
        with patch.object(chat_model, "get_provider", AsyncMock(return_value="copilot")):
            assert asyncio.run(_preflight_inputs(args, "t-sub")) is None, "claude provider only"

    sent: list[tuple[str, bytes | None]] = []

    class _Rec:
        """Stand-in provider recording every sandbox exec."""
        async def exec_in_sandbox(self, _thread: str, command: str, *, stdin: bytes | None = None, **_kw: object) -> ExecResult:
            """Records the command and its stdin; succeeds."""
            sent.append((command, stdin))
            return ExecResult(0, "", "")

    with patch.object(seats, "record_token_user", AsyncMock()), patch.object(app_config, "prepare_app_env", AsyncMock()):
        asyncio.run(_ready_sandbox(_Rec(), "t-sub", SandboxSession("t-sub", "localhost", 0, ""), "gh-tok", args, {}))
        asyncio.run(_ready_sandbox(_Rec(), "t-sub", SandboxSession("t-sub", "localhost", 0, ""), "gh-tok", args, {}, sub))
    ((cleared, no_token), (command, stdin)) = sent
    cli_write = sandbox_env._env_write_command(sandbox_env.CLI_ENV_PATH)
    assert cleared == cli_write and no_token == b"", "without the switch cli.env is emptied: no earlier token survives a reattach"
    assert command == cli_write and sub not in command, command
    assert stdin == f"CLAUDE_CODE_OAUTH_TOKEN={sub}\0".encode(), "the token rides on stdin"
    assert sub in redaction.secrets_for("t-sub"), "masked in every sink"
    registry.pop("t-sub")
    redaction.forget_secrets("t-sub")


def _demo() -> None:
    """Pure-helper self-check (imports the graph, touches no DB):
    `cd agent && uv run python -c "import run_headless; run_headless._demo()"`.
    Importing this module runs bootstrap_env() first (module top): it loads the repo-root .env, so
    the check needs the same machine setup as a headless run."""
    import tempfile
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as tmp:
        good, obj, bad = Path(tmp) / "roles.json", Path(tmp) / "obj.json", Path(tmp) / "bad.json"
        good.write_text(json.dumps([{"value": "Admin", "display_name": "Administrator", "description": ""}]), encoding="utf-8")
        obj.write_text('{"value": "Admin"}', encoding="utf-8")
        bad.write_text(json.dumps([{"value": "Billing Admin", "display_name": "Billing"}]), encoding="utf-8")
        assert [r["value"] for r in _load_roles_file(str(good))] == ["Admin"]
        for refused in (obj, bad):
            try:
                _load_roles_file(str(refused))
                raise AssertionError(f"{refused.name} must be refused")
            except ValueError:
                pass

    # The overrides reach THIS thread's stores only; nothing is written to the DB.
    async def _settings(_owner: str, _repo: str) -> dict:
        """Stub for the repo's auth settings: anonymous list with /health open."""
        return {"auth_mode": "anonymous_list", "anonymous_routes": ["/health"]}

    async def _users(_owner: str, _repo: str) -> list:
        """Stub for the repo's test users: one admin."""
        return [{"name": "Ada", "email": "ada@x.test", "roles": ["Admin"]}]

    async def _catalog(_owner: str, _repo: str) -> list:
        """Stub for the repo's role catalog: Admin."""
        return [{"value": "Admin", "display_name": "Administrator", "description": ""}]

    async def _no_write(*_a: object, **_k: object) -> None:
        """Stub that fails the self-check if headless writes repo settings."""
        raise AssertionError("headless never writes repo settings to the DB")

    def _refused(**overrides: object) -> str:
        """Seeds repo settings with the overrides and returns the refusal message; fails the self-check if they
        are accepted."""
        try:
            asyncio.run(_seed_repo_settings("t-refused", "o", "r", **overrides))  # type: ignore[arg-type]
        except ValueError as exc:
            return str(exc)
        raise AssertionError(f"{overrides} must be refused")

    roles = [{"value": "Admin", "display_name": "Administrator", "description": ""},
             {"value": "Auditor", "display_name": "Auditor", "description": ""}]
    with (
        patch.object(repo_auth_settings, "get_settings", _settings),
        patch.object(repo_auth_settings, "get_roles", _catalog),
        patch.object(repo_test_users, "get_users", _users),
        patch.object(repo_auth_settings, "set_settings", _no_write),
        patch.object(repo_auth_settings, "set_roles", _no_write),
        patch.object(repo_test_users, "set_users", _no_write),
    ):
        # Tightening is this run's business (R32): anonymous_list -> required, a wider catalog.
        seeded = asyncio.run(_seed_repo_settings("t-demo", "o", "r", auth_mode="required", roles=roles))
        assert seeded["auth_settings"] == {"auth_mode": "required", "anonymous_routes": []}, (
            "R49: required has no public routes -- the override drops the repo's /health", seeded)
        assert repo_auth_settings.get_roles_for_thread("t-demo") == roles
        asyncio.run(_seed_repo_settings("t-demo2", "o", "r"))
        assert repo_auth_settings.get_for_thread("t-demo2") == {"auth_mode": "anonymous_list", "anonymous_routes": ["/health"]}
        assert repo_auth_settings.get_roles_for_thread("t-demo2") is None, "no --roles-file: the DB catalog is read"
        # ...loosening is an admin's (R32): a looser mode, or a catalog without a role a test user
        # holds, exits 2 -- and nothing reaches the thread's stores (no entry = no run override, R118).
        assert "loosening needs a repo admin in Settings" in _refused(auth_mode="none")
        assert "'Admin'" in _refused(roles=[{"value": "Auditor", "display_name": "Auditor", "description": ""}])
        assert repo_auth_settings.get_roles_for_thread("t-refused") is None
        assert repo_auth_settings.peek_for_thread("t-refused") is None
        assert repo_test_users.get_for_thread("t-refused") == []
    for thread in ("t-demo", "t-demo2", "t-refused"):
        repo_auth_settings.pop_for_thread(thread)
        repo_test_users.pop_for_thread(thread)
    # Spec Goal 8: a run held on a setting it can't start without (graph._config_hold, at the e2e
    # boot) is held like a posture hold -- exit 3, the hold's feedback naming the settings. At the
    # tech-stack probe the hold is the re-opened gate's failed startup-settings check, which
    # headless_stop turns into the same error.
    import inspect

    from src.preflight_nodes import TS_CONFIG_STARTUP
    from src.report_gate_nodes import EXIT_CODE_NEEDS_PERSON, headless_exit_code

    assert {POSTURE_NEEDS_ADMIN, POSTURE_NEEDS_ACK} <= set(_HELD_RUN_FAILURES)
    assert headless_exit_code(finished=False, merge_ready=False, held=CONFIG_NEEDS_VALUE in _HELD_RUN_FAILURES) == EXIT_CODE_NEEDS_PERSON == 3
    # The run loop's own branch keys on the same tuple (the loop: _run_pipeline -> _drive_gates ->
    # _finish_outcome).
    assert "_drive_gates(" in inspect.getsource(_run_pipeline)
    assert "_finish_outcome(" in inspect.getsource(_drive_gates)
    assert "if held_type in _HELD_RUN_FAILURES:" in inspect.getsource(_finish_outcome)
    ts_payload = {"stage": "tech-stack", "verification": {"passed": False, "attempts": 1, "checks": [
        {"id": TS_CONFIG_STARTUP.id, "status": "failed", "detail": "The app can't start until these settings have values: MAIL_HOST."},
    ]}}
    stop = review_view.headless_stop(ts_payload)
    assert stop is not None and stop[0] == CONFIG_NEEDS_VALUE and "MAIL_HOST" in stop[1], stop

    # One open ticket per repo (session_store.other_open_ticket, shared with the server): another
    # in-progress session blocks, its own thread and terminal rows never do.
    async def _open_ids(_owner: str, _repo: str) -> list[str]:
        """Stub: the repo has one in-progress session."""
        return ["held-1"]  # the query returns in_progress rows only

    with patch.object(session_store, "_open_session_ids", _open_ids):
        assert asyncio.run(session_store.other_open_ticket("new-1", "o", "r")) == "held-1"
        assert asyncio.run(session_store.other_open_ticket("held-1", "o", "r")) is None

    # An abandoned run closes its own still-open row as failed; a held run, a finished run and a row
    # the graph already closed are left alone.
    assert _abandoned({}) and _abandoned({"error": "tech_stack_verification_failed"})
    assert not _abandoned({"held": True}) and not _abandoned({"finished": True})
    closed: list[tuple[str, str, dict]] = []
    rows = {"t-open": {"status": "in_progress", "run_id": "r1", "current_stage": "plan"},
            "t-failed": {"status": "failed", "run_id": "r2", "current_stage": "e2e"}}

    async def _get(thread: str) -> dict | None:
        """Stub for session_store.get_session: the canned row."""
        return rows.get(thread)

    async def _close(thread: str, **kw: object) -> None:
        """Stub for close_session: records the thread, status and failure."""
        closed.append((thread, str(kw["status"]), dict(kw["failure"])))  # type: ignore[arg-type]

    with patch.object(session_store, "get_session", _get), patch.object(session_store, "close_session", _close):
        asyncio.run(_close_abandoned_row("t-open", {"error": "tech_stack_verification_failed"}))
        asyncio.run(_close_abandoned_row("t-open", {"held": True, "error": "access_loosening_needs_admin"}))
        asyncio.run(_close_abandoned_row("t-failed", {}))
        asyncio.run(_close_abandoned_row("t-missing", {}))
    assert closed == [("t-open", "failed", {
        "stage": "plan", "type": "headless_abandoned",
        "feedback": "the headless run ended without a verdict (tech_stack_verification_failed); its ticket is closed",
    })], closed
    # I3: the row this run opens is closed on every way out -- provisioning sits inside the
    # try/finally that runs _close_abandoned_row -- and the reopen refusals come before the row.
    import inspect

    src = inspect.getsource(_run_pipeline)
    assert src.index("if args.reset_e2e:") < src.index("_ensure_session_row(") \
        < src.index("provider.provision(") < src.index("_close_abandoned_row(thread_id, outcome)"), "row-closing order"
    # The repo's config values reach the fresh sandbox (an empty tmpfs) right after provision, before
    # the graph runs a single test -- with the run's own owner/repo and no platform values yet.
    # (_ready_sandbox writes them; _drive_gates streams the graph.)
    assert src.index("provider.provision(") < src.index("_ready_sandbox(") < src.index("_drive_gates("), \
        "config values right after provision"
    assert "app_config.prepare_app_env(provider, thread_id, owner=args.owner, repo=args.repo, platform=None)" \
        in inspect.getsource(_ready_sandbox), "config values right after provision"
    assert "graph.astream(" in inspect.getsource(_drive_gates), "config values right after provision"

    # O2: a thread another process owns exits 2 before this run touches its row or its sandbox --
    # _run_pipeline (the row, the provision) is never reached. Beat first, then check: "elsewhere"
    # stands in only once this process beats the thread (a scratch beat dir), and the beat ends with it.
    from unittest.mock import AsyncMock

    from src import checkpoint

    args = argparse.Namespace(
        owner="o", repo="r", branch="main", requirements_file="", discard_sandbox=True, thread="t-owned",
        fresh_run=False, reset_e2e=False, confirm_reopen=False, greenfield_stack=None, auth_mode=None, roles_file=None,
        my_claude_token=False,
    )
    module = sys.modules[__name__]
    with tempfile.TemporaryDirectory() as beats, patch.object(run_activity, "_HEARTBEAT_DIR", Path(beats)), \
            patch.object(checkpoint, "attach_checkpointer", AsyncMock()), \
            patch.object(checkpoint, "close_checkpointer", AsyncMock()), \
            patch.object(run_activity, "driven_elsewhere", lambda thread: thread in run_activity._beating), \
            patch.object(module, "_run_pipeline", AsyncMock(side_effect=AssertionError("no row, no provision"))):
        assert asyncio.run(run(args)) == 2
        assert not run_activity._beating and not list(Path(beats).iterdir())

    # O4: SandboxInUseElsewhere from provision (another process took the thread past that check)
    # exits 2 the same way: the owner's in_progress row isn't closed, and --discard-sandbox discards
    # nothing of the owner's.
    class _OwnedElsewhere:
        """Stand-in provider whose provision finds the sandbox owned by another process."""
        def __init__(self) -> None:
            """Starts with nothing discarded."""
            self.discarded: list[str] = []

        async def provision(self, *, session_id: str, **_kw: object) -> None:
            """Raises SandboxInUseElsewhere, as provisioning another process's sandbox does."""
            raise run_activity.SandboxInUseElsewhere(session_id)

        async def terminate(self, session_id: str) -> None:
            """Records the discard."""
            self.discarded.append(session_id)

        discard_workspace = terminate

    owned = _OwnedElsewhere()
    closed.clear()
    rows["t-owned"] = {"status": "in_progress", "run_id": "r9", "current_stage": "plan"}
    with tempfile.TemporaryDirectory() as tmp:
        args.requirements_file = str(Path(tmp) / "req.md")
        Path(args.requirements_file).write_text("add a search box", encoding="utf-8")
        with _demo_run_start_stubs(_get), patch.object(session_store, "close_session", _close), \
                patch.object(module, "get_sandbox_provider", lambda: owned):
            assert asyncio.run(_run_pipeline(args, "t-owned")) == 2
    assert not closed and not owned.discarded and registry.get("t-owned") is None, (closed, owned.discarded)

    # R2: an abandoned run (here a failed provision) closes its row through the real close_session
    # (a fake pool), and the teardown that schedules is drained before the beat ends, then the
    # checkpointer and the app pool close.
    import contextlib

    from src.db import pool as db_pool
    from src.metrics_report_store import _FakeDb

    order: list[str] = []
    real_schedule, real_drain = sandbox_factory.schedule_teardown, sandbox_factory.drain_teardowns

    def _schedule(thread: str) -> asyncio.Task[None]:
        """Records the teardown being scheduled, then schedules it."""
        order.append("schedule")
        return real_schedule(thread)

    async def _drain() -> int:
        """Records the drain, then drains."""
        order.append("drain")
        return await real_drain()

    @contextlib.asynccontextmanager
    async def _beat(_thread: str):  # noqa: ANN202
        """Stand-in heartbeat context: records when it exits."""
        try:
            yield
        finally:
            order.append("heartbeat exit")

    class _ProvisionFails:
        """Stand-in provider whose provision fails and whose stop takes a moment."""
        async def provision(self, **_kw: object) -> None:
            """Fails as a docker create error would."""
            raise RuntimeError("docker create failed")

        async def terminate(self, session_id: str) -> None:  # a 50 ms stop asyncio.run's end would cancel
            """Stops the sandbox after a short delay and records it."""
            registry.pop(session_id)
            await asyncio.sleep(0.05)
            order.append("stopped")

    from src.sandbox import SandboxSession

    failing = _ProvisionFails()
    args.thread, args.discard_sandbox = "t-abandoned", False
    rows["t-abandoned"] = {"status": "in_progress", "run_id": "r10", "current_stage": "plan"}
    registry.set("t-abandoned", SandboxSession("t-abandoned", "localhost", 0, ""))  # a container to tear down
    with tempfile.TemporaryDirectory() as tmp, _demo_run_start_stubs(_get), \
            patch.object(run_activity, "heartbeat", _beat), patch.object(run_activity, "driven_elsewhere", lambda _t: False), \
            patch.object(checkpoint, "attach_checkpointer", AsyncMock()), \
            patch.object(checkpoint, "close_checkpointer", AsyncMock(side_effect=lambda: order.append("close_checkpointer"))), \
            _FakeDb().patched(), patch.object(db_pool, "reset", AsyncMock(side_effect=lambda: order.append("pool reset"))), \
            patch.object(sandbox_factory, "schedule_teardown", _schedule), patch.object(sandbox_factory, "drain_teardowns", _drain), \
            patch.object(module, "get_sandbox_provider", lambda: failing), patch.object(sandbox_factory, "_provider", failing):
        args.requirements_file = str(Path(tmp) / "req.md")
        Path(args.requirements_file).write_text("add a search box", encoding="utf-8")
        try:
            asyncio.run(run(args))
            raise AssertionError("the failed provision propagates")
        except RuntimeError as exc:
            assert str(exc) == "docker create failed", exc
    # The stop finished inside the beat: drained, not cancelled by asyncio.run's end.
    assert order == ["schedule", "drain", "stopped", "heartbeat exit", "close_checkpointer", "pool reset"], order
    assert registry.get("t-abandoned") is None

    _demo_my_claude_token(args, _get)
    print("run_headless self-check: ok")


if __name__ == "__main__":
    _args = _parse_args()
    if _args.thread:
        # A fresh run (no --thread) mints its own brand-new uuid4 inside run() and can never
        # collide with anything, so only a --thread resume needs the lock: that is the one case
        # where a second invocation can reattach the SAME sandbox/checkpoint/branch another live
        # process already owns (observed live, 2026-09-07: two resumes of one thread interleaved
        # their output byte-for-byte against the same Docker container).
        from src.run_lock import RunAlreadyActive, acquire_run_lock

        try:
            with acquire_run_lock(_args.thread):
                sys.exit(asyncio.run(run(_args)))
        except RunAlreadyActive as exc:
            logger.error(str(exc))
            sys.exit(2)
    else:
        sys.exit(asyncio.run(run(_args)))
