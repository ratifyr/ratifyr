"""brownfield-baseline plain (non-LLM) nodes: scaffold_node (the true entry point of a fresh run) and the
tech-stack stage's idempotency short-circuit / post-audit hook.

Kept as a separate module from graph.py (not just more functions in it) since these are a
self-contained unit with their own imports (repo_files, template_loader, git_ops) -- matches the
existing file-size-hygiene convention of one concern per module (workflow_persistence.py,
git_ops.py, model_config.py are all similarly scoped).
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.runnables import RunnableConfig
from pydantic import BaseModel, ValidationError

from . import config as workflow_config
from . import access_policy, app_config, config_inventory, git_ops, model_config, repo_auth_settings, repo_design_settings, repo_files, repo_scan, repo_test_config, scratch, session_store, tech_stack_detect, tech_stack_signals, template_loader, workflow_persistence
from .chat_model import ainvoke_structured, get_chat_model_for_thread
from .gates.checks import Check, CheckLog
from .gates.exit_readiness_checks import tech_stack_resolves_test_command
from .markdown_render import render_tech_stack_markdown
from .prompt_loader import load_prompt, load_prompt_pair, render_prompt
from .schemas import TECH_STACK_EXTRACT_EXAMPLE, DotnetStatus, PresenceList, TechStack, legacy_tech_stack
from .schemas_app_discovery import DiscoveredApp
from .sandbox import registry as sandbox_registry
from .sandbox.factory import get_sandbox_provider
from .sandbox.provider import PLATFORM_TMP, SandboxProvider

if TYPE_CHECKING:
    from .graph import GraphState, VerificationResult

logger = logging.getLogger(__name__)

MANIFEST_PATH = ".ai-dev-workflow/manifest.json"


class ManifestAppCheck(BaseModel, extra="allow"):
    """app_discovery.app_check_record_node's block, plus exit's greenfield re-record."""

    checked_at: str | None = None
    run_id: str | None = None
    suitable: bool | None = None
    evidence_fingerprint: str | None = None
    apps: list[DiscoveredApp] = []


class Manifest(BaseModel, extra="allow"):
    """The one schema every manifest.json writer is validated against, greenfield and brownfield
    alike. extra='allow' + all-optional keys: this is a shape guard (a wrong-typed app_check or
    apps list fails loudly in the logs), not a presence gate -- presence of the fields a merge
    actually needs (apps, test_command, coverage_commands) is enforced by exit's deterministic
    verify, the only point where the complete picture exists."""

    onboarded: bool | None = None
    run_id: str | None = None
    timestamp: str | None = None
    toolchain: dict[str, Any] | None = None
    app_check: ManifestAppCheck | None = None
    test_command: str | None = None
    coverage_commands: list[dict[str, Any]] | None = None
    requirements_content_hash: str | None = None
    approval_hashes: dict[str, Any] | None = None
    metrics_summary: dict[str, Any] | None = None
    merge_readiness: dict[str, Any] | None = None

def _guidance_sentinel(key: str) -> str:
    """One idempotency marker per ecosystem's AGENTS.md paragraph.

    Byte-identical to the original hardcoded dotnet sentinel for key="dotnet" -- deliberately, so
    a repo onboarded before this was generalized doesn't get a second .NET paragraph appended.
    """
    return f"<!-- ai-dev-workflow:{key}-guidance -->"


def _session_title(raw_requirements_text: str, run_id: str) -> str:
    """First non-empty line of the run's requirements text, truncated to 80 chars -- what shows
    up as the row's title in /select's session history. Falls back to a run-id-stamped
    placeholder for the (rare) case a run reaches scaffold with no requirements text at all."""
    for line in raw_requirements_text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:80]
    return f"(untitled run {run_id})"


class SessionTitleResponse(BaseModel):
    """A short title for the session, generated from its requirements."""
    title: str


async def _generate_session_title(thread_id: str, raw_requirements_text: str, run_id: str, provider: str) -> str:
    """LLM-generated session title, shown in the session-list UI -- same get_chat_model_for_thread
    / ainvoke_structured mechanism every draft node already uses (GitHub Copilot-backed), no
    separate LLM integration. Falls back to _session_title's first-line heuristic on empty input
    or any failure -- title generation must never block scaffold.

    `provider` is threaded in from scaffold_node's own `state["provider"]` (this thread's pinned
    org provider) rather than read here, since this helper has no `state` of its own -- same
    per-run pinning every other model_config.get_model_name call site relies on (Ruling 2)."""
    text = (raw_requirements_text or "").strip()
    if not text:
        return _session_title(raw_requirements_text, run_id)
    try:
        system, human_template = load_prompt_pair("session_title")
        human = render_prompt(human_template, requirements_text=text[:4000])
        model = get_chat_model_for_thread(
            thread_id,
            "session-title",
            "draft",
            provider=provider,
            # Task 3b (Part 2 Ruling 10) fix-round-3: `run_id` is already this function's own
            # parameter (used above for the fallback title) -- just wasn't forwarded here.
            run_id=run_id,
            model_name=model_config.get_model_name("session-title", "draft", provider),
            sandbox=sandbox_registry.get(thread_id),
        )
        response = await ainvoke_structured(
            model, [SystemMessage(content=system), HumanMessage(content=human)], SessionTitleResponse
        )
        title = response.title.strip()
        return title[:80] if title else _session_title(raw_requirements_text, run_id)
    except Exception:
        logger.warning(
            "session title generation failed for thread_id=%s; using heuristic fallback", thread_id, exc_info=True
        )
        return _session_title(raw_requirements_text, run_id)


_TECH_STACK_SENTINEL = _guidance_sentinel("tech-stack")

_TECH_STACK_PARAGRAPH = f"""
{_TECH_STACK_SENTINEL}
## Before generating, modifying, or reviewing any code

Read `.ai-dev-workflow/tech-stack.md` first and follow the technology stack, architecture, and
repository layout documented there -- including for a from-scratch (greenfield) repository, where
this file describes the stack and layout to scaffold the application into.
"""

_MEMORY_SENTINEL = _guidance_sentinel("repo-memory")

_MEMORY_PARAGRAPH = f"""
{_MEMORY_SENTINEL}
## Repo memory

`.ai-dev-workflow/memory.md` is this repository's durable memory: build quirks, commands that
work, config traps -- lessons previous agent runs paid for. Read it before starting work; append
a dated bullet when you learn something durable and repo-specific the code itself doesn't say.
Never write secrets or task narration into it.
"""

_TOOLCHAIN_SENTINEL = _guidance_sentinel("toolchain-available")

_TOOLCHAIN_PARAGRAPH = f"""
{_TOOLCHAIN_SENTINEL}
## Before invoking a package manager or runtime you did not just install yourself

`.ai-dev-workflow/manifest.json`'s `toolchain.available` map is a deterministic `command -v` probe
of this sandbox (python3, pip3, pip, uv, poetry, pipenv, node, npm, npx, pnpm, yarn, dotnet, git),
taken independently of what this repo declares. Check it before writing any command that starts,
builds, or tests a part of this app -- a webServer entry, a CI script, a README instruction --
especially one in a different language/runtime than the file you are editing. Do not assume a
modern convention (uv, pnpm, poetry) is installed just because it is common elsewhere; a `false`
entry means it genuinely is not on PATH here, and a wrong package manager silently breaks whatever
consumes that command.
"""

TECH_STACK_MD_PATH = ".ai-dev-workflow/tech-stack.md"
# One truth, derived from the stage-file numbering -- see workflow_persistence.
TECH_STACK_APPROVED_JSON_PATH = workflow_persistence.TECH_STACK_APPROVED_PATH


async def update_manifest(
    provider: SandboxProvider, thread_id: str, updates: dict[str, Any]
) -> dict[str, Any]:
    """Read-modify-write of manifest.json -- the only sanctioned way to touch it.

    Every writer goes through here (brownfield_write_manifest_node, app_discovery.app_check_record_node,
    exit_nodes.exit_finalize_node, intake_node) because the file is co-owned: brownfield-baseline owns
    `onboarded`, app discovery owns `app_check`, exit owns the run/approval/metrics summary, intake_node
    owns `code_gen_mode`. A wholesale overwrite by any one of them silently deletes the others' keys --
    which is exactly the bug exit_finalize_node had, dropping `onboarded` at the end of every run and
    re-triggering brownfield onboarding on the next one.

    A malformed manifest is replaced rather than raised on, matching
    hydrate_tech_stack_from_repo_file's same tolerance: this runs mid-pipeline, and a hand-edited
    file should not take a run down.
    """
    raw = await repo_files.read_repo_file(provider, thread_id, MANIFEST_PATH)
    try:
        manifest = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        logger.warning("manifest.json is not valid JSON for thread_id=%s; rewriting it", thread_id)
        manifest = {}
    if not isinstance(manifest, dict):
        manifest = {}
    # app_check is itself co-owned (app discovery writes suitable/evidence_fingerprint, exit's
    # greenfield re-record writes apps) -- deep-merge that one key so a partial update can't
    # clobber the fingerprint that next-run hydration depends on. Everything else is scalar-owned.
    if isinstance(updates.get("app_check"), dict) and isinstance(manifest.get("app_check"), dict):
        updates = {**updates, "app_check": {**manifest["app_check"], **updates["app_check"]}}
    manifest.update(updates)
    try:
        Manifest.model_validate(manifest)
    except ValidationError:
        # Shape guard only: log loudly, still write -- this runs mid-pipeline and a malformed
        # value must not take the run down (same tolerance as the JSON-decode path above).
        logger.warning("manifest.json failed schema validation for thread_id=%s", thread_id, exc_info=True)
    await repo_files.write_repo_file(provider, thread_id, MANIFEST_PATH, json.dumps(manifest, indent=2) + "\n")
    return manifest


async def read_toolchain_value(provider: SandboxProvider, thread_id: str, key: str) -> Any | None:
    """One key from manifest.json's shared `toolchain` section (record_toolchain's own
    tools/available/security_tools/playwright_version/... -- see its docstring), or None when the
    manifest, the section, or the key itself is absent/unreadable.

    Task 6 (toolchain-command reuse): rebuild.py's build command and e2e_nodes.py's proven start
    command are persisted into this same section (via `persist_toolchain_value` below) so a later
    rebuild placement / a fresh e2e attempt can read a previously-proven value instead of
    independently re-asking the model every time.
    """
    raw = await repo_files.read_repo_file(provider, thread_id, MANIFEST_PATH)
    if not raw:
        return None
    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError:
        return None
    toolchain = manifest.get("toolchain") if isinstance(manifest, dict) else None
    return toolchain.get(key) if isinstance(toolchain, dict) else None


async def persist_toolchain_value(provider: SandboxProvider, thread_id: str, key: str, value: Any) -> None:
    """Read-modify-write ONE key into manifest.json's shared `toolchain` section without
    disturbing its other co-owned fields (record_toolchain's tools/available/security_tools/...).

    `update_manifest`'s own merge is shallow beyond `app_check` (see its docstring) -- a bare
    `update_manifest(provider, thread_id, {"toolchain": {key: value}})` call would silently wipe
    every sibling field record_toolchain already wrote (or a sibling key THIS function itself wrote
    for a different key), so this reads the section fresh and merges in Python first. `value=None`
    forgets a previously-persisted value (e.g. a proven command that just failed to boot again --
    see e2e_nodes.py's own call site) rather than leaving a stale entry that would keep being read
    back as though it were still good.
    """
    raw = await repo_files.read_repo_file(provider, thread_id, MANIFEST_PATH)
    try:
        manifest = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        manifest = {}
    if not isinstance(manifest, dict):
        manifest = {}
    existing = manifest.get("toolchain") if isinstance(manifest.get("toolchain"), dict) else {}
    if existing.get(key) == value:
        return  # unchanged -- no commit-only-narration write
    await update_manifest(provider, thread_id, {"toolchain": {**existing, key: value}})


def run_baseline(state: dict[str, Any], head: str | None) -> dict[str, Any]:
    """scaffold's run_baseline_commit -- the run's start point, which the report's Change numbers,
    hours saved and report_fix's pre-run-test freeze count from -- captured once per run_id
    (run_baseline_run_id beside it). Every resume and the UI's targeted fix keep the run_id and come
    back through scaffold: they keep the original. A new run, or one whose capture failed, takes
    `head`. Pure."""
    run_id = state.get("run_id", "unknown")
    if state.get("run_baseline_run_id") == run_id and state.get("run_baseline_commit"):
        return {"run_baseline_commit": state["run_baseline_commit"], "run_baseline_run_id": run_id}
    return {"run_baseline_commit": head, "run_baseline_run_id": run_id}


async def scaffold_node(state: "GraphState", config: RunnableConfig) -> dict[str, Any]:
    """The true entry point of a from-scratch run (graph.py's module docstring definition of a
    "run"), deliberately kept read-mostly: it resets the workflow action ledger (fresh per
    session, per the user's explicit choice), records the pre-run HEAD, and reports whether this
    repo has been onboarded before.

    The repo-visible writes (AGENTS.md, .github/copilot-instructions.md) live in
    scaffold_finalize_node instead, which runs only after app discovery has confirmed the
    workflow actually applies here -- committing onboarding files into a repository we are about
    to reject would be rude, and undoing them afterwards is worse than never writing them.

    A no-op when no sandbox is registered for this thread yet -- mirrors _persist_if_sandboxed's
    same tolerance in graph.py, since scaffold_node runs unconditionally on every fresh intake,
    including threads that predate sandboxing.
    """
    thread_id = config["configurable"]["thread_id"]
    if sandbox_registry.get(thread_id) is None:
        return {}

    provider = get_sandbox_provider()
    await repo_files.reset_ledger(provider, thread_id)
    # Same from-scratch-run-only lifecycle as reset_ledger immediately above: without this, a
    # resumed thread's sandbox filesystem would carry a PRIOR run's Stop-hook fail-opens into this
    # run's exit report (see repo_files.reset_hook_fail_opens's own docstring).
    await repo_files.reset_hook_fail_opens(provider, thread_id)
    await repo_files.append_ledger_entry(provider, thread_id, {"stage": "scaffold", "node": "scaffold", "action": "ran"})

    # Session row lives in SQL now (session_store.py) -- owner/repo/user_login/source_branch/
    # work_branch were already written once at provision time (sessions_api.provision_session);
    # this just refreshes the live run_id/title/status, independent of the git baseline capture
    # below (no more commit-ordering constraint against app_discovery's reject-path reset).
    run_id = state.get("run_id", "unknown")
    raw_requirements_text = state.get("raw_requirements_text") or ""
    await session_store.touch_run(
        thread_id,
        run_id=run_id,
        title=await _generate_session_title(thread_id, raw_requirements_text, run_id, state["provider"]),
    )

    # Origin is the source of truth at the start of every run: a REATTACHED sandbox never re-runs
    # the entrypoint's fetch, so commits someone else pushed to this branch since the last run (a
    # reviewer's fix on the PR) are brought in here, before the run commits or force-pushes
    # anything (git_ops.sync_from_origin). Before the baseline below, so the run starts from them.
    await git_ops.sync_from_origin(provider, thread_id)

    # Captured before anything else is written, so app_discovery's reject path can put the tree
    # back exactly as it arrived. Same reference-point technique as StageSpec.capture_baseline_commit.
    # Trusted (git_ops.head_commit): the report's Change numbers and the pre-run-test freeze count
    # from it.
    head = await git_ops.head_commit(provider, thread_id)

    # manifest.json absence is the canonical "never onboarded before" signal -- gates whether
    # build_graph()'s conditional edge routes into brownfield-baseline's brownfield sub-flow. Read once, here, and
    # routed on from state later: app discovery writes to this file mid-run, so a fresh read at
    # the branch point would always report "onboarded".
    manifest_exists = await repo_files.read_repo_file(provider, thread_id, MANIFEST_PATH) is not None
    return {
        "manifest_exists": manifest_exists,
        **run_baseline(state, head),  # type: ignore[arg-type]
        # scaffold runs exactly and only on the proceed path (a blank reattach ping ENDs at
        # intake), so this is where a previous run's terminal failure record gets cleared --
        # keeping the failure pill visible across reloads but not across a real re-run.
        "run_failure": None,
        # Live cost restarts with the run (the sandbox ledger it sums from is reset just above).
        "token_usage_running": None,
    }


async def scaffold_finalize_node(state: "GraphState", config: RunnableConfig) -> dict[str, Any]:
    """The write half of scaffolding, deferred until app discovery has accepted the repository:
    writes AGENTS.md and a thin copilot-instructions.md pointer if missing (never overwriting a
    human-authored one), takes the run's DESIGN.md snapshot (state["design"], None when there is no
    DESIGN.md) and writes DESIGN.md from it, and commits them."""
    thread_id = config["configurable"]["thread_id"]
    if sandbox_registry.get(thread_id) is None:
        return {}

    provider = get_sandbox_provider()
    written_paths: list[str] = []

    agents_md = await repo_files.read_repo_file(provider, thread_id, "AGENTS.md")
    if agents_md is None:
        await repo_files.write_repo_file(
            provider, thread_id, "AGENTS.md", template_loader.load_template("agents-md/AGENTS.md")
        )
        written_paths.append("AGENTS.md")
    else:
        # A human-authored AGENTS.md is never overwritten -- but leaving it entirely alone means
        # the repo's own agents never learn about the pipeline's pointer files. Append each
        # missing paragraph only, guarded by its own sentinel (and by a plain substring check, so
        # a hand-written reference to the same path also counts as "already covered").
        appended = _with_pointer_paragraphs(agents_md)
        if appended != agents_md:
            await repo_files.write_repo_file(provider, thread_id, "AGENTS.md", appended)
            written_paths.append("AGENTS.md")

    # DESIGN.md: the run's snapshot (state["design"]), taken once per run_id -- every resume and
    # targeted fix comes back through here and keeps it, so a settings edit mid-run never reaches a
    # running run, and every consumer (gates, UI probe, prompts) reads the snapshot, never the live
    # DB or file. The repo's DESIGN.md is written FROM the snapshot -- operator-owned content,
    # overwritten rather than never-clobber, on an actual diff only -- so a resume restores it too.
    # Best-effort: a sandbox hiccup here must not fail scaffolding.
    design_update: dict[str, Any] = {}
    if repo_design_settings.design_snapshot_current(state):
        # This run's own snapshot -- or none at all for a run under way before snapshots shipped:
        # intake (graph._design_run_update) stamped it current with no `design`, which stays absent
        # (feature off), since a mid-run snapshot would land past code-draft, never materialized.
        design = state.get("design")
    else:
        design = await _take_design_snapshot(provider, thread_id)
        design_update = {"design": design, "design_run_id": state.get("run_id", "unknown")}
    if design is not None:
        await _write_design_md(provider, thread_id, design, written_paths)

    copilot_instructions = await repo_files.read_repo_file(provider, thread_id, ".github/copilot-instructions.md")
    if copilot_instructions is None:
        await repo_files.write_repo_file(
            provider,
            thread_id,
            ".github/copilot-instructions.md",
            template_loader.load_template("github/copilot-instructions.md"),
        )
        written_paths.append(".github/copilot-instructions.md")

    if await record_toolchain(provider, thread_id):
        written_paths.append(MANIFEST_PATH)

    if written_paths:
        await git_ops.commit_paths(
            provider, thread_id, [*written_paths, ".ai-dev-workflow"], "ai-dev-workflow: scaffold"
        )

    # Kick the ~100s baseline repo scan in the background so it overlaps the tech-stack ->
    # brownfield LLM chain instead of serializing behind it (repo_scan_baseline_node awaits it).
    # Guarded on baseline absence -- a returning thread must never be re-measured.
    if await repo_files.read_repo_file(provider, thread_id, repo_scan.BASELINE_PATH) is None:
        repo_scan.start_background_scan(
            thread_id, provider, chat_provider=state["provider"], run_id=state.get("run_id", "unknown")
        )
    return design_update


def _with_pointer_paragraphs(agents_md: str) -> str:
    """A human-authored AGENTS.md with each missing pointer paragraph (tech stack, memory, toolchain)
    appended -- one is missing unless its sentinel or its path already appears."""
    appended = agents_md
    if _TECH_STACK_SENTINEL not in appended and ".ai-dev-workflow/tech-stack.md" not in appended:
        appended = appended.rstrip() + "\n" + _TECH_STACK_PARAGRAPH
    if _MEMORY_SENTINEL not in appended and ".ai-dev-workflow/memory.md" not in appended:
        appended = appended.rstrip() + "\n" + _MEMORY_PARAGRAPH
    if _TOOLCHAIN_SENTINEL not in appended and "toolchain.available" not in appended:
        appended = appended.rstrip() + "\n" + _TOOLCHAIN_PARAGRAPH
    return appended


async def _write_design_md(provider: SandboxProvider, thread_id: str, design: dict[str, Any], written_paths: list[str]) -> None:
    """Writes DESIGN.md from the run's snapshot on an actual diff (best-effort, the path added to
    `written_paths`) and logs the snapshot's lint notices."""
    try:
        if await repo_files.read_repo_file(provider, thread_id, "DESIGN.md") != design["content"]:
            await repo_files.write_repo_file(provider, thread_id, "DESIGN.md", design["content"])
            written_paths.append("DESIGN.md")
    except Exception:  # noqa: BLE001
        logger.warning("could not write DESIGN.md for thread_id=%s", thread_id, exc_info=True)
    # Lint errors don't stop the run: its design checks skip, and the Metrics Report lists them
    # as risks (report_inputs.code_risks -> repo_design_settings.design_notices).
    for notice in repo_design_settings.design_notices(design):
        logger.warning("%s (thread_id=%s)", notice, thread_id)


async def _take_design_snapshot(provider: SandboxProvider, thread_id: str) -> dict[str, Any] | None:
    """The DESIGN.md this run uses (repo_design_settings.select_design_source): the repo's setting,
    else the org default, else the repo's own file as it stands now, before any model turn this run.
    An unreadable setting (DB hiccup) falls back to the file -- what the last run wrote from it."""
    setting = None
    try:
        sess = await session_store.get_session(thread_id)
        if sess is not None:
            setting = await repo_design_settings.get_effective_design_md(sess["owner"], sess["repo"])
    except Exception:  # noqa: BLE001
        logger.warning("could not read the DESIGN.md setting for thread_id=%s; using the repo's file", thread_id, exc_info=True)
    repo_file = None
    if setting is None or not setting.content:
        repo_file = await repo_files.read_repo_file(provider, thread_id, "DESIGN.md")
    picked = repo_design_settings.select_design_source(setting, repo_file)
    return repo_design_settings.design_snapshot(*picked) if picked else None


TOOLCHAIN_REPORT_PATH = "agent-work/toolchain-bootstrap.json"


def _toolchain_log_path() -> Path:
    """Host-side sink for toolchain findings, and the only durable one that exists today.

    The manifest copy lives inside the target repo's clone, and this pipeline never pushes
    (git_ops.commit_paths is local-only) while sandboxes are --rm and idle-reaped -- so a record
    written *only* into the repo dies with the container. This file is what actually accumulates
    "which repos needed a toolchain the image doesn't ship", which is the question that decides
    what the next image should include.
    """
    return Path(os.environ.get("AIDW_TOOLCHAIN_LOG") or (Path(__file__).parent.parent / "agent-work" / "toolchain.jsonl"))


def _append_toolchain_log(thread_id: str, report: dict[str, Any]) -> None:
    """Appends the toolchain report to the host-side JSONL (best-effort)."""
    try:
        log_path = _toolchain_log_path()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"thread_id": thread_id, **report}) + "\n")
    except OSError:
        logger.warning("could not append to the host-side toolchain log", exc_info=True)


async def _manifest_toolchain(provider: SandboxProvider, thread_id: str) -> Any:
    """manifest.json's recorded toolchain entry, or None when there is none or the file is not valid JSON."""
    existing_raw = await repo_files.read_repo_file(provider, thread_id, MANIFEST_PATH)
    try:
        return json.loads(existing_raw).get("toolchain") if existing_raw else None
    except json.JSONDecodeError:
        return None


async def record_toolchain(provider: SandboxProvider, thread_id: str) -> bool:
    """Folds bootstrap.sh's report into its two sinks. Returns True when manifest.json changed.

    Split by write pattern, deliberately:
      - durable facts (which tools this repo needed and whether the image had them, plus a fixed
        baseline probe of what's on PATH regardless of what the repo declares) -> manifest.json,
        rewritten only when that set actually changes, so a re-run produces no commit churn;
      - per-run metrics (that this session installed them at all) -> ledger.jsonl, which is fresh
        per session and already aggregated by metrics-report;
      - everything, appended -> the host-side JSONL above, which outlives the container.

    Best-effort throughout: telemetry must never be the reason a run fails.
    """
    raw = await repo_files.read_repo_file(provider, thread_id, TOOLCHAIN_REPORT_PATH)
    if not raw:
        return False
    try:
        report = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("toolchain report is not valid JSON for thread_id=%s -- ignoring", thread_id)
        return False

    tools = report.get("tools") or {}
    # Deterministic `command -v` probe of a fixed binary list (bootstrap.sh section 2c) -- ground
    # truth for "is X even on PATH in this sandbox", independent of what this repo itself declares.
    # Consulted by MINIMAL_CODE_TO_GREEN_QUALITY_GUIDANCE so a drafting session checks this instead
    # of assuming a package manager is installed just because it is common elsewhere.
    available = report.get("available") or {}
    # Build-time-baked path+version for every security/quality analyzer (Dockerfile's manifest.json
    # step), cross-checked live against the CURRENT container (bootstrap.sh section 2e) -- unlike
    # `available` above (bare presence for a fixed generic-toolchain list), this carries the
    # deterministic build-time path/version alongside a `present_now` liveness bit per tool, so a
    # tool that built fine but broke later in this specific container's life (run f0fef8ba:
    # semgrep/interrogate) is visible in manifest.json minutes into a run, not only at the final scan.
    security_tools = report.get("security_tools") or {}
    # The image's baked-in Playwright build (bootstrap.sh section 2d), queried directly from the
    # installed binary rather than trusted from a build-time literal -- a target repo's own
    # `@playwright/test` in package.json must match this exact version or e2e fails at RUN time.
    # Consulted by the ac-to-tests/minimal-code-to-green prompts instead of the version string
    # they used to hardcode (kept in sync by hand across four files before this existed).
    playwright_version = report.get("playwright_version") or ""
    playwright_browsers_path = report.get("playwright_browsers_path") or ""
    _append_toolchain_log(thread_id, report)

    await repo_files.append_ledger_entry(
        provider, thread_id, {"stage": "scaffold", "node": "toolchain", "tools": tools, "security_tools": security_tools}
    )

    if not tools and not available and not security_tools and not playwright_version:
        return False

    existing = await _manifest_toolchain(provider, thread_id)
    entry = {
        "image": report.get("image", "unknown"),
        "tools": tools,
        "available": available,
        "security_tools": security_tools,
        "playwright_version": playwright_version,
        "playwright_browsers_path": playwright_browsers_path,
    }
    if existing == entry:
        # Same tools, same image, same outcomes -- rewriting would produce a commit whose only
        # content is "we ran again".
        return False
    await update_manifest(provider, thread_id, {"toolchain": entry})
    return True


_MIGRATION_GLOBS = "*.sql,*.prisma,migrations/*,Migrations/*,schema.rb,*.dbml"
_ROUTE_HINT_GLOBS = "routes.*,*Controller.cs,*.routes.ts,urls.py,routes/*"


async def brownfield_baseline_context_node(state: "GraphState", config: RunnableConfig) -> dict[str, Any]:
    """Deterministic pre-scan for brownfield-baseline's brownfield draft: greps for schema/migration/route files
    and hands their content as grounding context, rather than trusting the model to explore
    unaided (reduces ER-diagram hallucination risk)."""
    thread_id = config["configurable"]["thread_id"]
    if sandbox_registry.get(thread_id) is None:
        return {"brownfield_context": ""}
    provider = get_sandbox_provider()
    find_cmd = " -o ".join(f"-iname {shlex.quote(g)}" for g in (_MIGRATION_GLOBS + "," + _ROUTE_HINT_GLOBS).split(","))
    # agent:verify: a scan of the agent-written tree (R5), on a root-owned PATH.
    result = await provider.exec_in_sandbox(
        thread_id, f"find . \\( {find_cmd} \\) -not -path '*/node_modules/*' 2>/dev/null | head -50", runs_as="agent:verify",
    )
    paths = [p.strip() for p in (result.stdout or "").splitlines() if p.strip()]
    chunks: list[str] = []
    for path in paths[:20]:
        content = await repo_files.read_repo_file(provider, thread_id, path.lstrip("./"))
        if content:
            chunks.append(f"--- {path} ---\n{content[:2000]}")
    return {"brownfield_context": "\n\n".join(chunks)[:20000] or "(no schema/migration/route files found)"}


async def brownfield_write_manifest_node(state: "GraphState", config: RunnableConfig) -> dict[str, Any]:
    """Ratification approval is what flips manifest.json from absent to present -- the literal
    mechanism, per the plan's own design. Deterministic, runs right after brownfield-baseline brownfield's gate."""
    thread_id = config["configurable"]["thread_id"]
    if sandbox_registry.get(thread_id) is None:
        return {"manifest_exists": True}
    provider = get_sandbox_provider()
    await update_manifest(provider, thread_id, {"onboarded": True, "run_id": state.get("run_id", "unknown")})
    await git_ops.commit_paths(provider, thread_id, [MANIFEST_PATH], "ai-dev-workflow: ratify brownfield baseline")
    return {"manifest_exists": True}


def _merge_config_signals(
    tech_stack: dict[str, Any], detected: dict[str, Any], scanned_keys: list[str]
) -> tuple[dict[str, Any], bool]:
    """Shared core of every settle and hydration: stamps the server-held detection's kind onto an
    already-produced TechStack dict's auth_kind, and unions a config_inventory scan's keys into its
    config_inventory field. _settle_tech_stack and hydrate_tech_stack_from_repo_file both route
    through here, so no path ships a TechStack without both.

    auth_kind is DISPLAY ONLY (design spec 2026-10-04, T1): it is overwritten from
    repo_auth_settings.detected_auth -- whatever the LLM extraction, an earlier sidecar, or a human
    edit of tech-stack.md said -- and posture is never decided from it (graph.auth_kind's legacy
    fallback is its one reader). The old "a non-'none' value sticks forever" merge was exactly how an
    agent-writable file could pin a repo's sign-in kind. Only a `detected` or `no_auth` record is
    stamped: an `unknown` one's kind reads "none", and stamping it would make a failed scan look
    like an app with no sign-in, so the stack's own value stays (G2-09).

    `config_inventory` is PresenceList-shaped, not a bare list -- unwrapped to its plain
    `values` via tech_stack_signals.presence_values, then rewrapped following PresenceList's own
    validation rules (non-empty values -> status="present"; empty -> status="absent" with a reason).
    Returns (possibly-unchanged tech_stack, changed) so hydrate can skip rewriting an unchanged sidecar.
    """
    if detected.get("status") in ("detected", "no_auth"):
        auth_kind = str(detected.get("kind") or "none")
    else:
        auth_kind = str(tech_stack.get("auth_kind") or "none")
    existing_keys = tech_stack_signals.presence_values(tech_stack, "config_inventory")
    keys = list(dict.fromkeys([*existing_keys, *scanned_keys]))  # union, existing order first
    if tech_stack.get("auth_kind") == auth_kind and keys == existing_keys:
        return tech_stack, False
    merged = dict(tech_stack)
    merged["auth_kind"] = auth_kind
    merged["config_inventory"] = (
        {"status": "present", "values": keys, "reason": ""}
        if keys
        else {"status": "absent", "values": [], "reason": "no config keys detected"}
    )
    return merged, True


def _unknown_detection() -> dict[str, Any]:
    """DetectedAuth for a scan that raised outright: "unknown", enforced unless a repo admin opts out
    (spec §1, P31) -- a failed look is never "this app has no sign-in"."""
    return config_inventory.detect_auth({}, complete=False, app_found=True)


async def record_detected_auth(thread_id: str, scanned: dict[str, Any], *, lock: bool) -> dict[str, Any]:
    """T1: records this repo's sign-in detection server-side (repo_auth_settings.detected_auth) plus a
    "platform" history row when it changed, and returns the record now in force. Later tickets read
    THIS, never the agent-writable 02-tech-stack.approved.json or the editable tech-stack.md. The ONLY
    caller of set_detected_auth. What gets stored is access_policy.next_detected_auth's (the seq, R55;
    the lock only for a repo with no detection ever recorded, R114).

    R115: the write is a compare-and-swap on the seq this writer read. Sessions on other branches, the
    gate hook and an approval can overlap (R12); a lost race re-reads, recomputes and retries ONCE, and
    a second loss keeps the other writer's record (returned, no history row) -- so no two writes ever
    carry the same seq for different detections.

    R26: a stored posture decision that no longer matches the new record (access_policy.decision_matches:
    fingerprint and seq) is CLEARED here, with a "platform" history row, so Settings never shows it as
    current. Since R55 the safety doesn't rest on this clear: the seq in the new record already keeps
    the old decision from applying if the clear is lost. DB errors propagate: a run must not go on with
    a posture resolved from a record it failed to update."""
    sess = await session_store.get_session(thread_id)
    if sess is None:
        logger.warning("no session row for thread_id=%s: detected auth not recorded", thread_id)
        # No repo to check for a detection on record, so never the lock (R114 fails closed).
        return access_policy.next_detected_auth(None, scanned, lock=False) or scanned
    owner, repo = sess["owner"], sess["repo"]
    prior = await repo_auth_settings.get_detected_auth(owner, repo)
    for _attempt in range(2):  # R115: the first try, plus one retry from a re-read after a lost race
        nxt = access_policy.next_detected_auth(prior, scanned, lock=lock)
        if nxt is None:
            return prior  # type: ignore[return-value] -- None only when a prior record exists
        if await repo_auth_settings.set_detected_auth(owner, repo, nxt, expected_seq=(prior or {}).get("seq")):
            break
        prior = await repo_auth_settings.get_detected_auth(owner, repo)
    else:
        logger.warning("detected_auth for %s/%s kept changing under this write; keeping the stored record", owner, repo)
        return prior if prior is not None else _unknown_detection()
    await repo_auth_settings.append_history(
        owner, repo, changed_by="platform", section="detected_auth", before=prior, after=nxt,
    )
    decision = await repo_auth_settings.get_posture_decision(owner, repo)
    if decision is not None and not access_policy.decision_matches(decision, nxt):
        await repo_auth_settings.clear_posture_decision(owner, repo)
        await repo_auth_settings.append_history(
            owner, repo, changed_by="platform", section="posture_decision", before=decision, after=None,
        )
    return nxt


async def _detect_and_record(
    provider: SandboxProvider, thread_id: str, *, greenfield: bool, lock: bool = False
) -> tuple[dict[str, Any], list[str]]:
    """Scan (config_inventory.scan) + record_detected_auth. Returns (the detection now in force,
    this scan's config keys). `greenfield` = app discovery found no app, so nothing can prove the
    repo has no sign-in (app_found=False). `lock` (R28, R61) = this is a tech-stack APPROVAL:
    _settle_tech_stack always passes it, and so does graph's clarification-cap auto-approve (R75).
    The locked platform-scaffolded record is written only when the repo holds no source at all
    (config_inventory.repo_has_source, fail closed: only known non-source files) AND no detection was
    ever recorded for it (access_policy.next_detected_auth, R114) -- an empty branch of a repo with a
    history is scanned like any other. The scan still runs for the config keys. A scan that raises is
    recorded as "unknown", never "no auth". Hydration and Task 12's gate hook call this with no
    `lock` (R12)."""
    try:
        scanned, keys = await config_inventory.scan(provider, thread_id, app_found=not greenfield)
    except Exception:  # noqa: BLE001 -- a failed scan is an "unknown" detection, never a lost approval
        logger.warning("config inventory scan failed for thread_id=%s", thread_id, exc_info=True)
        scanned, keys = _unknown_detection(), []
    lock = lock and not await config_inventory.repo_has_source(provider, thread_id)
    return await record_detected_auth(thread_id, scanned, lock=lock), keys


_EXTRACTION_FAILURE_REASONS = frozenset({"extraction failed", "legacy sidecar, pre-typed-absence"})


def _looks_like_extraction_failure(tech_stack: dict[str, Any]) -> bool:
    """Task 5 fix #4's pure predicate: does this (already tech_stack_signals.load_tech_stack-
    normalized) TechStack dict carry the signature _extraction_failed_tech_stack's output leaves
    behind -- `summary` is raw (possibly truncated) markdown rather than an LLM-written sentence,
    AND every LLM-derived field sits at its bare absent/not-detected default with a generic reason
    (this fix's own "extraction failed" marker, or a genuinely ancient pre-typed-absence sidecar
    that coerces to the same shape).

    Deliberately distinguishes that from a genuinely EMPTY repo an LLM looked at and correctly
    reported nothing for: a real "nothing found" verdict carries its own specific reason text
    (e.g. "no framework found in package.json"), never the generic sentinel every field shares in
    a failed extraction. Also deliberately does not look at auth_kind/config_inventory -- those
    are populated by the deterministic config_inventory scan (fix #1), not the LLM, and
    legitimately vary independent of whether extraction itself succeeded.
    """
    summary = str(tech_stack.get("summary") or "")
    if not (summary.startswith("#") or len(summary) == 500):
        return False
    for field in ("languages", "frameworks", "package_managers", "testing_frameworks", "conventions"):
        entry = tech_stack.get(field) or {}
        if entry.get("status") != "absent" or entry.get("reason") not in _EXTRACTION_FAILURE_REASONS:
            return False
    dotnet = tech_stack.get("dotnet") or {}
    if dotnet.get("status") != "not_detected" or dotnet.get("reason") not in _EXTRACTION_FAILURE_REASONS:
        return False
    if tech_stack.get("convention_roots") or tech_stack.get("conventions_applied"):
        return False
    return True


async def _auto_detected_tech_stack(
    thread_id: str, state: "GraphState", provider: SandboxProvider, detected: dict[str, Any], scanned_keys: list[str]
) -> dict[str, Any] | None:
    """First contact with an existing (non-empty) repo that has no approved sidecar: detect its stack from
    manifests and lockfiles (tech_stack_detect, no model call), verify it exactly as a submit would, and write
    the approved sidecar -- no draft, no review wait. None (the human gate opens, see
    prefill_tech_stack_from_repo_file) when detection is off or finds no language, or when verify fails: a
    failed stack never leaves an approved sidecar behind (_settle_tech_stack's rule). The boot probe is not
    run here: it ran before any dependency was installed and misread working apps (e2e_nodes._rechecked_tech_stack),
    and e2e boots the app itself, so `startable` stays absent (every reader defaults it to True)."""
    if not workflow_config.AIDW_TECH_STACK_AUTO_DETECT:
        return None
    if await repo_files.read_repo_file(provider, thread_id, TECH_STACK_MD_PATH) is not None:
        return None  # a human-authored tech-stack.md is shown for review (prefill), never overwritten
    stack = await tech_stack_detect.scan(provider, thread_id)
    if stack is None:
        return None
    merged, _changed = _merge_config_signals(stack, detected, scanned_keys)
    verdict = await verify_tech_stack(thread_id, merged, state, provider)
    if not verdict.passed:
        logger.info("auto-detected tech stack failed verification for thread_id=%s; opening the gate:\n%s", thread_id, verdict.feedback)
        return None
    await repo_files.write_repo_file(provider, thread_id, TECH_STACK_APPROVED_JSON_PATH, json.dumps(merged, indent=2) + "\n")
    await repo_files.write_repo_file(provider, thread_id, TECH_STACK_MD_PATH, render_tech_stack_markdown(merged))
    await git_ops.commit_paths(
        provider, thread_id, [TECH_STACK_APPROVED_JSON_PATH, TECH_STACK_MD_PATH], "ai-dev-workflow: tech stack detected"
    )
    return merged


async def hydrate_tech_stack_from_repo_file(
    thread_id: str, state: "GraphState", provider: SandboxProvider
) -> dict[str, Any] | None:
    """StageSpec.hydrate_from_repo_file for the tech-stack stage: skip Copilot CLI drafting
    entirely and hydrate as pre-approved when tech-stack.approved.json already exists.

    Requires the .json sidecar specifically, not just tech-stack.md (the rendered .md isn't
    reliably round-trippable back into TechStack's typed fields) -- a bare .md with no .json
    (e.g. from a version of this tool predating the sidecar, or manual repo setup) is treated as
    "needs a fresh run," not "already done."

    Sign-in detection (design spec 2026-10-04, T1) runs here too, recorded server-side by
    _detect_and_record -- on every entry except a greenfield repo's before its first approval
    (nothing to detect yet; only an approval can write the locked record, R28/R61/R114). With no
    sidecar yet that is what lets the tech-stack gate show the posture and its evidence before
    anyone submits; on a later ticket this hydration IS that ticket's tech-stack approval, so it
    re-detects. The sidecar's own auth_kind is display only: overwritten from the server-held
    record, never read back.
    """
    greenfield = tech_stack_signals.is_greenfield_repo(state)
    raw = await repo_files.read_repo_file(provider, thread_id, TECH_STACK_APPROVED_JSON_PATH)
    if raw is None and greenfield:
        return None
    detected, scanned_keys = await _detect_and_record(provider, thread_id, greenfield=greenfield)
    if raw is None:
        return await _auto_detected_tech_stack(thread_id, state, provider, detected, scanned_keys)
    try:
        approved = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning(
            "tech-stack.approved.json exists but isn't valid JSON for thread_id=%s -- treating as "
            "needing a fresh run rather than failing hard (unlike HydrationError's contract "
            "elsewhere, this file isn't the sole source of truth for GraphState itself).",
            thread_id,
        )
        return None
    if not isinstance(approved, dict):
        return approved

    # Fix #4 (Task 5): repair a sidecar carrying the extraction-failure signature (fix #2's
    # typed-absence fallback, or an ancient sidecar that coerces the same way) by retrying
    # extraction once against tech-stack.md, which is still on disk. Self-limiting -- a renewed
    # failure (the retry itself raising) just leaves the existing sidecar as-is rather than
    # looping; no separate migration script for dead threads that will never hydrate again.
    if _looks_like_extraction_failure(tech_stack_signals.load_tech_stack(approved)):
        try:
            markdown = await repo_files.read_repo_file(provider, thread_id, TECH_STACK_MD_PATH)
            if markdown:
                repaired = await _extract_tech_stack(
                    thread_id, markdown, provider, state["provider"], state.get("run_id", "unknown")
                )
                approved = _with_catalog_stack(repaired, markdown)
                await repo_files.write_repo_file(
                    provider, thread_id, TECH_STACK_APPROVED_JSON_PATH, json.dumps(approved, indent=2) + "\n",
                )
        except Exception:  # noqa: BLE001 -- one retry only; a renewed failure just keeps the old sidecar
            logger.warning(
                "tech-stack sidecar repair retry failed for thread_id=%s; leaving existing sidecar as-is",
                thread_id, exc_info=True,
            )

    # Display copy of the server-held detection + config-key union, rescanned on every hydration
    # now (the listing plus one batched read, G2-10). Best-effort write: a failed rewrite only
    # leaves the sidecar's display fields stale -- the DB record already landed above.
    merged, changed = _merge_config_signals(approved, detected, scanned_keys)
    if changed:
        approved = merged
        try:
            await repo_files.write_repo_file(
                provider, thread_id, TECH_STACK_APPROVED_JSON_PATH, json.dumps(approved, indent=2),
            )
        except Exception:  # noqa: BLE001
            logger.warning("tech-stack sidecar display refresh failed for thread_id=%s", thread_id, exc_info=True)
    return approved


async def prefill_tech_stack_from_repo_file(
    thread_id: str, state: "GraphState", provider: SandboxProvider
) -> dict[str, Any] | None:
    """StageSpec.prefill_from_repo_file for the tech-stack stage: tech-stack.md exists but
    approved.json doesn't (else hydrate_tech_stack_from_repo_file already short-circuited to
    approved above) -- show the file's own content in the Tech Stack tab, zero LLM calls, zero
    repo exploration. Unlike hydrate, the result becomes an UNAPPROVED draft that still passes
    through the human gate (make_draft_node), since the file's content was never reviewed through
    this tool before. Same just_rejected guard as every other prefill_from_repo_file caller
    (make_draft_node) -- a human's gate rejection always redrafts for real, never re-serves this
    same prefill.
    """
    raw = await repo_files.read_repo_file(provider, thread_id, TECH_STACK_MD_PATH)
    if raw is not None:
        return {"markdown": raw}
    # Greenfield short-circuit (2026-08-31): the deterministic app_discovery_pre scan already
    # proved there is no application code, so the LLM explore-and-draft pass has nothing to
    # discover -- its live output on an empty repo was literally "No application code found
    # yet" after ~60s of haiku. Serve that stub directly: the gate opens as soon as the sandbox
    # is ready. `greenfield_stub` keeps the canned-stack dropdown visible
    # (graph._build_tech_stack_interrupt_extra reads it -- a plain {"markdown": ...} draft would
    # otherwise read as "file existed, hide the dropdown").
    if tech_stack_signals.is_greenfield_repo(state):
        return {
            "markdown": (
                "# Tech Stack\n\n"
                "No application code found yet -- this is a greenfield repository.\n\n"
                "Pick a starting stack from the dropdown above, or describe your own stack here, "
                "then submit.\n"
            ),
            "greenfield_stub": True,
        }
    # Existing repo whose auto-detected stack needs a person (sign-in acknowledgment owed, no test command
    # resolves): the gate opens on the detected stack at once -- no model draft -- and an unedited Submit
    # settles that same stack (resolve_tech_stack_submission). None (model draft) only when nothing detects.
    if workflow_config.AIDW_TECH_STACK_AUTO_DETECT:
        stack = await tech_stack_detect.scan(provider, thread_id)
        if stack is not None:
            return {"markdown": render_tech_stack_markdown(stack), "auto_detected": stack}
    return None


_TECH_STACK_EXTRACT_PROMPT = load_prompt("tech_stack_extract")


# Content-hash cache for _extract_tech_stack results, one json file in the agent host's scratch
# folder (src/scratch.py: disposable run plumbing -- losing it just costs one LLM call per distinct
# markdown). Validated through TechStack on read so a stale/corrupt row can never feed downstream
# gates a wrong shape.
_EXTRACT_CACHE_PATH = Path(
    os.environ.get("AIDW_TECH_STACK_EXTRACT_CACHE") or scratch.scratch_dir() / "tech_stack_extract_cache.json"
)


def _extract_cache_key(markdown: str) -> str:
    """The cache key for a tech-stack markdown: the sha256 of its stripped text."""
    import hashlib

    return hashlib.sha256(markdown.strip().encode("utf-8")).hexdigest()


def _extract_cache_get(markdown: str) -> dict[str, Any] | None:
    """The cached extraction for this markdown, validated through TechStack, or None; best-effort, so any
    failure reading or validating the cache is a miss."""
    try:
        rows = json.loads(_EXTRACT_CACHE_PATH.read_text(encoding="utf-8"))
        raw = rows.get(_extract_cache_key(markdown))
        return None if raw is None else TechStack.model_validate(raw).model_dump(mode="json")
    except Exception:  # noqa: BLE001 -- cache is best-effort; any failure means "miss"
        return None


def _extract_cache_put(markdown: str, tech_stack: dict[str, Any]) -> None:
    """Stores the extraction for this markdown in the cache file; best-effort, a failed write is only
    logged and never breaks an approval."""
    try:
        rows: dict[str, Any] = {}
        if _EXTRACT_CACHE_PATH.exists():
            rows = json.loads(_EXTRACT_CACHE_PATH.read_text(encoding="utf-8"))
        rows[_extract_cache_key(markdown)] = tech_stack
        _EXTRACT_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        _EXTRACT_CACHE_PATH.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    except Exception:  # noqa: BLE001 -- never let cache bookkeeping break an approval
        logger.warning("tech-stack extract cache write failed", exc_info=True)


async def _extract_tech_stack(
    thread_id: str, markdown: str, provider: SandboxProvider, chat_provider: str, run_id: str
) -> dict[str, Any]:
    """One-shot structured extraction of the TechStack schema from already-human-approved
    markdown -- no repo exploration, no clarification loop, distinct "extract" role so this never
    shares (and clobbers) the draft session's own cached conversation (get_chat_model_for_thread's
    session cache is keyed by (thread_id, stage, role)).

    `chat_provider` (this thread's pinned org provider, "claude"/"copilot") is threaded in from
    resolve_tech_stack_submission's own `state["provider"]` -- named distinctly from `provider`
    (the pre-existing SandboxProvider connection object this function already took) to avoid
    colliding with it, same disambiguation chat_model.read_skill_invocations uses. `run_id`
    (Task 3b, Part 2 Ruling 10 fix-round-3) is threaded in the same way, from the same caller's
    `state["run_id"]` -- this function has no `state` of its own, same reason `chat_provider`
    isn't just read here directly."""
    model = get_chat_model_for_thread(
        thread_id,
        "tech-stack",
        "extract",
        provider=chat_provider,
        run_id=run_id,
        model_name=model_config.get_model_name("tech-stack", "extract", chat_provider),
        sandbox=sandbox_registry.get(thread_id),
        available_tools=workflow_config.READ_ONLY_AVAILABLE_TOOLS,
    )
    response = await ainvoke_structured(
        model, [SystemMessage(content=_TECH_STACK_EXTRACT_PROMPT), HumanMessage(content=markdown)], TechStack,
        # Task 5 fix #2: cheap insurance against a transient failure taking this one-shot, no-retry-
        # loop extraction all the way down to the typed-absent fallback -- bumped from
        # ainvoke_structured's own default of 3, both for the normal extraction call and for
        # hydrate_tech_stack_from_repo_file's fix #4 repair retry (this is their only shared call).
        max_attempts=5,
        # Task 7: a worked example of the current TechStack shape (dotnet as one object,
        # convention_roots as a list, auth_kind/config_inventory included) -- this call has no
        # StageSpec of its own to carry draft_example, so the example is passed directly.
        example=TECH_STACK_EXTRACT_EXAMPLE,
    )
    return response.model_dump(mode="json")


def _extraction_failed_tech_stack(markdown: str) -> dict[str, Any]:
    """Task 5 fix #2: the extract-except fallback, factored out of resolve_tech_stack_submission so
    every LLM-derived field becomes an explicit typed-absence marker (Task 2's PresenceList/
    DotnetStatus shape) instead of the old bare `TechStack(summary=...)` -- which, now that those
    fields are required with no default, would itself raise ValidationError right here in the
    except block instead of degrading gracefully.

    Constructed via the actual TechStack class (not a hand-built dict) so Pydantic's own validators
    catch a shape mistake immediately, matching _extract_tech_stack's own model_dump(mode="json")
    pattern. auth_kind has no "extraction failed" option in its Literal -- "none" is the safe,
    conservative default, and fix #1's merge (which runs unconditionally afterward on every settle
    path, see _settle_tech_stack) still correctly overrides it with the deterministically-scanned
    value, so nothing is actually lost here beyond the LLM-only fields this function truly cannot
    know.
    """
    absent = PresenceList(status="absent", reason="extraction failed")
    return TechStack(
        summary=markdown.strip()[:500] or "(not extracted)",
        languages=absent,
        frameworks=absent,
        package_managers=absent,
        testing_frameworks=absent,
        conventions=absent,
        dotnet=DotnetStatus(status="not_detected", reason="extraction failed"),
        convention_roots=[],
        conventions_applied=[],
        auth_kind="none",
        config_inventory=absent,
    ).model_dump(mode="json")


def _bootable_candidates(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The candidates with a start command, deduplicated by path (first wins) and sorted by path."""
    seen_paths: set[str] = set()
    unique: list[dict[str, Any]] = []
    for candidate in candidates:
        if not str(candidate.get("start_command") or "").strip():
            continue
        path = str(candidate.get("path") or ".")
        if path in seen_paths:
            continue
        seen_paths.add(path)
        unique.append(candidate)
    unique.sort(key=lambda c: str(c.get("path") or ""))
    return unique


async def _session_owner_repo(thread_id: str) -> tuple[str, str]:
    """The session row's owner and repo, or ("", "") when it can't be read (best-effort)."""
    owner = repo = ""
    try:
        sess_row = await session_store.get_session(thread_id)
        if sess_row is not None:
            owner, repo = sess_row["owner"], sess_row["repo"]
    except Exception:  # noqa: BLE001 -- best-effort; a lookup failure must not sink the probe
        logger.warning("could not load the session row for %s", thread_id, exc_info=True)
    return owner, repo


async def _boot_candidates(
    provider: SandboxProvider, thread_id: str, unique: list[dict[str, Any]], owner: str, repo: str,
    platform_env: dict[str, str],
) -> tuple[list[dict[str, Any]], str | None]:
    """Boots each candidate in turn (e2e_nodes.probe_candidate_boot): every candidate's evidence, and
    the first failure's reason (None when every one started)."""
    from . import e2e_nodes

    boot_evidence: list[dict[str, Any]] = []
    first_failure_reason: str | None = None
    for candidate in unique:
        started, reason, launch_command, port = await e2e_nodes.probe_candidate_boot(
            provider, thread_id, candidate,
            timeout_seconds=workflow_config.AIDW_TECH_STACK_BOOT_PROBE_TIMEOUT_SECONDS,
            owner=owner, repo=repo, platform_env=platform_env,
        )
        boot_evidence.append({
            "candidate": str(candidate.get("name") or candidate.get("path") or "app"),
            "path": candidate.get("path"),
            "started": started,
            "reason": reason,
            # Task 6 synergy: the exact, already port-bound command this probe just proved boots --
            # e2e_nodes.py reads this (start_command + port together; the command has a specific
            # port baked in via _with_port_env, so the two are read together, never separately) as
            # its own first choice, ahead of its manifest-persisted proven-launch cache, since this
            # is independently boot-proven by an earlier stage. None when this candidate did not
            # start -- discovered separately for a future placement, never a stale guess.
            "start_command": launch_command,
            "port": port,
        })
        if not started and first_failure_reason is None:
            first_failure_reason = reason
    return boot_evidence, first_failure_reason


async def probe_tech_stack_startability(
    provider: SandboxProvider, thread_id: str, candidates: list[dict[str, Any]], *, store_held: str | None = None,
) -> dict[str, Any]:
    """B2 (tech-stack startability pivot): a bounded, real boot attempt for each app_discovery
    candidate this repo has, reusing e2e_nodes' own boot/readiness/kill mechanism
    (e2e_nodes.probe_candidate_boot) instead of a second "start a process and poll a port"
    implementation. A candidate's `start_command` is only ever a static file-marker guess
    (app_discovery.py's own docstring: "nothing here launches an app") -- e2e's own gate used to be
    the first thing that ever actually tried to boot it, so a repo whose start script is simply
    broken sailed through tech-stack approval looking fine and only failed much later, deep into
    the pipeline.

    Same candidate dedup-by-path and "no start_command -> not part of what gets booted" filter
    e2e_run_node itself applies before booting (see its own comment there) -- a supporting
    library/CLI candidate with no start_command is skipped, not counted as a boot failure. Sorted
    by path before probing so "the FIRST candidate's failure" is deterministic given the same
    candidate set, rather than depending on app_discovery's own scan/dict-iteration order.

    Returns {"startable": bool, "not_startable_reason": str | None, "boot_evidence": [...]} -- the
    exact keys _settle_tech_stack/recheck_tech_stack_startability persist onto the approved
    tech-stack sidecar. `not_startable_reason` is the FIRST candidate's failure only (good enough
    for a human headline; every candidate's own result is still in `boot_evidence`). Or, held for a
    person, {"config_hold": reason} -- plus "store_hold" (the stored config's fingerprint) for a
    config-store hold, which the next submit passes back as `store_held` (I5, below).

    Local import (e2e_nodes): e2e_nodes.py imports FROM this module (MANIFEST_PATH) at load time, so
    a top-level import back here would be circular.
    """
    from . import fake_idp

    unique = _bootable_candidates(candidates)

    if not unique:
        return {
            "startable": False,
            "not_startable_reason": "no start command could be inferred for any discovered application",
            "boot_evidence": [],
        }

    # The same repo config a real e2e boot gets: probe_candidate_boot writes the env files from the
    # repo's list (app_config.prepare_app_env) before each candidate -- many apps need a config value
    # or secret (a connection string, an API key) just to bind their port, not only to serve
    # authenticated requests later. No fake IdP here ('does it boot' only). A platform-owned identity
    # name (AzureAd*, AUTH_MICROSOFT_ENTRA_ID_*, AZURE_* identity) never comes from the list, exactly
    # as for e2e -- so placeholder Entra values ride the platform half instead: a brownfield Entra app
    # that reads its auth config at startup must still bind its port (no IdP needed for that).
    owner, repo = await _session_owner_repo(thread_id)
    platform_env = {k: v for k, v in fake_idp.env_overrides(0, fake_idp.build_config([])).items() if k.startswith("AzureAd__")}

    # Spec 2026-10-21 Goal 8, the hold before the probe: a setting the app needs to start, still blank
    # after the probe's platform values, boots nothing and records no startability -- only the hold,
    # which grade_tech_stack's TS_CONFIG_STARTUP fails on, so no approved sidecar ever says "not
    # startable" for want of a value. A person fills it in, then submits again.
    app_env = await app_config.prepare_app_env(provider, thread_id, owner=owner, repo=repo, platform=platform_env)
    hold = app_config.startup_blocker(app_env, store_signature=False, boot_failed=False)
    if hold:
        return {"config_hold": hold}

    boot_evidence, first_failure_reason = await _boot_candidates(provider, thread_id, unique, owner, repo, platform_env)

    # Spec Brownfield, I5: an app that fetches its config from its own store (a static SDK signature)
    # and didn't start holds the FIRST submit -- the store is unreachable in the sandbox -- handing back
    # the repo's stored config (`store_hold`, app_config.config_fingerprint) for the failed submit's
    # draft. A re-submit with that state unchanged (`store_held`) goes on: the app is recorded not
    # startable for the store's reason (e2e then skips it). Only ever a brownfield app: this probe runs
    # at a brownfield repo's first approval (_settle_tech_stack) or a recheck of one recorded not startable.
    if first_failure_reason is not None and await config_inventory.repo_uses_config_store(provider, thread_id):
        store_reason = app_config.startup_blocker(app_env, store_signature=True, boot_failed=True)
        fingerprint = await app_config.config_fingerprint(owner, repo)
        if not (fingerprint and fingerprint == store_held):
            return {"config_hold": store_reason, "store_hold": fingerprint}
        first_failure_reason = store_reason
    return {
        "startable": first_failure_reason is None,
        "not_startable_reason": first_failure_reason,
        "boot_evidence": boot_evidence,
    }


async def recheck_tech_stack_startability(thread_id: str, provider: SandboxProvider) -> dict[str, Any] | None:
    """sessions_api.py's "recheck-tech-stack-boot" action: re-runs ONLY the B2 boot probe above
    against a FRESH app_discovery scan, and updates just the startable/not_startable_reason/
    boot_evidence keys on the already-approved tech-stack.approved.json in place -- no tech-stack
    redraft, no repo reset.

    Exists because a one-time verdict computed under a transient condition (a missing secret not
    yet configured, a port collision on the sandbox at that moment, a slow cold start past the
    timeout) would otherwise permanently disable e2e/App Health for a repo that's actually fine,
    with no way back short of hand-editing the approved JSON -- the exact caching risk B2 calls
    out. Mirrors sessions_api.py's "recheck-tech-stack-boot" action, not "reset-e2e"/"targeted-fix"/
    "rewind-to-stage": this is immediate, synchronous work against the live sandbox (never a meta
    flag for the graph to act on next resume), because the file it rewrites is re-read fresh from
    disk by hydrate_tech_stack_from_repo_file/draft_node on this thread's very next resume
    regardless -- see that function's own docstring -- so there is nothing else to signal.

    Returns the updated approved dict, or None when this repo has no tech-stack.approved.json yet
    (recheck is only ever offered once one exists with startable=False)."""
    raw = await repo_files.read_repo_file(provider, thread_id, TECH_STACK_APPROVED_JSON_PATH)
    if raw is None:
        return None
    try:
        approved = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("recheck_tech_stack_startability: tech-stack.approved.json isn't valid JSON for thread_id=%s", thread_id)
        return None
    if not isinstance(approved, dict):
        return None

    from . import app_discovery

    scan = await app_discovery.collect_evidence(provider, thread_id)
    probe = await probe_tech_stack_startability(provider, thread_id, scan["candidates"])
    if probe.get("config_hold"):
        # Spec Goal 8: held for a setting's value -- shown, never persisted as "not startable": the
        # person fills it in and rechecks.
        return {**approved, "startable": False, "not_startable_reason": probe["config_hold"]}
    approved.update(probe)
    await repo_files.write_repo_file(
        provider, thread_id, TECH_STACK_APPROVED_JSON_PATH, json.dumps(approved, indent=2) + "\n"
    )
    await git_ops.commit_paths(
        provider, thread_id, [TECH_STACK_APPROVED_JSON_PATH], "ai-dev-workflow: tech stack startability rechecked"
    )
    return approved


TS_SCHEMA = Check("tech_stack.schema", "Valid tech stack", "The extracted tech stack validates against the TechStack schema.", "blocking")
TS_LANGUAGES = Check("tech_stack.languages", "Languages detected", "At least one programming language is recorded.", "blocking")
TS_PACKAGE_MANAGERS = Check("tech_stack.package_managers", "Package managers detected", "At least one package manager is recorded.", "blocking")
TS_TEST_COMMAND = Check("tech_stack.test_command", "Test command resolves", "The stack maps to a test command the coverage gates can run.", "blocking")
TS_EXTRACTION = Check("tech_stack.extraction", "Extraction succeeded", "Structured extraction of the submitted markdown did not fall back to all-absent.", "blocking")
TS_TOOLCHAIN = Check("tech_stack.toolchain", "Toolchain recorded", "The sandbox recorded its image and the tools available in it (manifest.json toolchain). Platform telemetry: a gap here never needs action from you.", "advisory")
TS_TESTING_FRAMEWORKS = Check("tech_stack.testing_frameworks", "Testing frameworks detected", "At least one testing framework is recorded.", "advisory")
TS_STARTABILITY = Check("tech_stack.startability", "Startability evaluated", "The boot probe recorded startable plus evidence or a reason.", "advisory", condition="only for an existing codebase")
# Spec 2026-10-21 Goal 8: the hold before the boot probe. review_view.headless_stop keys on this id.
TS_CONFIG_STARTUP = Check(
    "tech_stack.config_startup", "Startup settings have values",
    "Every setting the app needs in order to start has a value, and the app could reach its own configuration, so "
    "the boot probe could run. One still blank holds the stack here: a person gives it a value in Repository "
    "Settings, then submits again. An app that can't reach its own config store holds once: submitted again "
    "with no change to its settings, it goes on recorded not startable, so its end-to-end tests are skipped.",
    "blocking", condition="only for an existing codebase",
)
TS_CONVENTION_ROOTS = Check("tech_stack.convention_roots", "Convention roots safe", "Every declared ecosystem root is a safe repo-relative path.", "advisory")
TS_POSTURE = Check(
    "tech_stack.posture_decided", "Sign-in handling decided",
    "This repository's sign-in handling could be read: its setting over the detected sign-in (Microsoft Entra ID "
    "sign-in is enforced unless a repository administrator chose to keep the app's own), and the one-time "
    "acknowledgment of the sign-in setting has been given. Read from what the platform stored, never from the "
    "editable tech stack text.",
    "blocking",
)
TECH_STACK_CHECKS: tuple[Check, ...] = (
    TS_SCHEMA, TS_LANGUAGES, TS_PACKAGE_MANAGERS, TS_TEST_COMMAND, TS_EXTRACTION,
    TS_TOOLCHAIN, TS_TESTING_FRAMEWORKS, TS_STARTABILITY, TS_CONFIG_STARTUP, TS_CONVENTION_ROOTS, TS_POSTURE,
)
_TOOLCHAIN_KEYS = ("image", "tools", "available")


def _unsafe_convention_roots(tech_stack: dict[str, Any]) -> list[str]:
    """`ecosystem=root` for each present convention root the path allowlist rejects. Needed because
    tech_stack_signals.ecosystem_root_prefix returns "" for missing AND unsafe alike."""
    unsafe = []
    for entry in tech_stack_signals.load_tech_stack(tech_stack).get("convention_roots") or []:
        root = entry.get("root")
        if entry.get("status") != "present" or not root:
            continue
        try:
            repo_files.validate_repo_relative_path(root)
        except ValueError:
            unsafe.append(f"{entry.get('ecosystem')}={root!r}")
    return unsafe


def _log_stack_checks(
    toolchain: dict[str, Any], log: CheckLog, normalized: Any, brownfield: bool, tech_stack: dict[str, Any],
    posture: dict[str, Any] | None,
) -> None:
    """grade_tech_stack: the toolchain, testing-framework, startability, config, convention-root and
    sign-in posture checks, into `log`."""
    # `tools` only lists what THIS repo asked mise/dotnet to install (bootstrap.sh section 2), so
    # it is empty on a new repo by design -- only image + available say the sandbox was recorded.
    missing = [k for k in _TOOLCHAIN_KEYS if k != "tools" and not toolchain.get(k)]
    if missing:
        log.advisory(TS_TOOLCHAIN, f"sandbox toolchain report has no {' or '.join(missing)} (platform telemetry; nothing for you to fix)")
    else:
        log.passed(TS_TOOLCHAIN)
    if tech_stack_signals.presence_values(normalized, "testing_frameworks"):
        log.passed(TS_TESTING_FRAMEWORKS)
    else:
        log.advisory(TS_TESTING_FRAMEWORKS, "no testing frameworks recorded")
    _log_boot_checks(log, brownfield, tech_stack)
    unsafe = _unsafe_convention_roots(tech_stack)
    if unsafe:
        log.advisory(TS_CONVENTION_ROOTS, f"unsafe: {', '.join(unsafe)}")
    else:
        log.passed(TS_CONVENTION_ROOTS)
    _log_posture_check(log, posture)


def _log_boot_checks(log: CheckLog, brownfield: bool, tech_stack: dict[str, Any]) -> None:
    """grade_tech_stack: the startability and startup-settings checks, into `log`."""
    if not brownfield:
        log.skipped(TS_STARTABILITY, "greenfield repo: nothing to boot")
    elif isinstance(tech_stack.get("startable"), bool) and (tech_stack.get("boot_evidence") or tech_stack.get("not_startable_reason")):
        log.passed(TS_STARTABILITY, None if tech_stack["startable"] else tech_stack.get("not_startable_reason"))
    else:
        log.advisory(TS_STARTABILITY, "startability was not evaluated")
    if tech_stack.get("config_hold"):  # the probe held (probe_tech_stack_startability): a person acts
        log.failed(TS_CONFIG_STARTUP, str(tech_stack["config_hold"]))
    elif not brownfield:
        log.skipped(TS_CONFIG_STARTUP, "greenfield repo: nothing to boot")
    else:
        log.passed(TS_CONFIG_STARTUP)


def _log_posture_check(log: CheckLog, posture: dict[str, Any] | None) -> None:
    """grade_tech_stack: the sign-in posture check, into `log`."""
    if posture is None:
        log.skipped(TS_POSTURE, "not evaluated")
    elif posture.get("error"):
        # R96: the platform couldn't read what it stored (no session row, DB down) -- an infra verdict
        # (make_route_after_gate escalates it as a resumable infra failure), never a failed check
        # that uses up the human's submit attempts.
        log.infra(TS_POSTURE, f"this repository's sign-in settings could not be read ({posture['error']})")
    elif posture.get("ack_needed"):
        # R37: the one-time rollout acknowledgment holds approval too, so a later ticket's hydration
        # re-opens the gate once instead of starting enforcement silently.
        log.failed(TS_POSTURE, "this repository's sign-in setting now governs every run -- acknowledge it once (at "
                               "this review, or in Repository Settings) before the stack can be approved")
    else:
        log.passed(TS_POSTURE, posture.get("posture_reason"))


def grade_tech_stack(
    tech_stack: dict[str, Any], toolchain: dict[str, Any], brownfield: bool, posture: dict[str, Any] | None = None,
) -> VerificationResult:
    """Pure grading behind verify_tech_stack. passed = no blocking failure and no infra verdict;
    report["infra_error"] is set when extraction fell back to all-absent (escalate, don't bounce
    the human). `posture`: the app_auth the run would seed plus `ack_needed`, or {"error"} when it
    couldn't be read (_stored_posture); None skips the posture check."""
    from .graph import VerificationResult

    log = CheckLog("tech-stack_verify", TECH_STACK_CHECKS)
    try:
        TechStack.model_validate(tech_stack)
        log.passed(TS_SCHEMA)
    except ValidationError as exc:
        log.failed(TS_SCHEMA, f"{exc.error_count()} schema error(s): {exc.errors()[0].get('msg')}")
    normalized = tech_stack_signals.load_tech_stack(tech_stack)
    for check, field_name in ((TS_LANGUAGES, "languages"), (TS_PACKAGE_MANAGERS, "package_managers")):
        if tech_stack_signals.presence_values(normalized, field_name):
            log.passed(check)
        else:
            log.failed(check, f"no {field_name.replace('_', ' ')} recorded")
    if tech_stack_resolves_test_command(tech_stack):
        log.passed(TS_TEST_COMMAND)
    else:
        log.failed(TS_TEST_COMMAND, "no test command resolves for this stack (needs .NET, TypeScript/JavaScript or Python)")
    if normalized and _looks_like_extraction_failure(normalized):
        log.infra(TS_EXTRACTION, "structured extraction failed; every field fell back to absent")
    else:
        log.passed(TS_EXTRACTION)

    _log_stack_checks(toolchain, log, normalized, brownfield, tech_stack, posture)

    rows = log.results()
    labels = {c.id: c.label for c in TECH_STACK_CHECKS}
    problems = [r for r in rows if r.status in ("failed", "infra")]
    infra = next((r.detail for r in rows if r.status == "infra"), None)
    report: dict[str, Any] = {"checks": [r.to_dict() for r in rows]}
    if infra:
        report["infra_error"] = infra
    feedback = "\n".join(f"- {labels.get(r.id, r.id)}: {r.detail}" for r in problems)
    return VerificationResult(passed=not problems, feedback=feedback, report=report)


async def verify_tech_stack(
    thread_id: str, tech_stack: dict[str, Any], state: GraphState, provider: SandboxProvider
) -> VerificationResult:
    """tech-stack's after_submit Gate.verify: run on the merged TechStack before the approved
    sidecar is written (_settle_tech_stack), and on a loaded sidecar at hydrate (graph.py). Also the
    server-side hold on the sign-in posture (contract C8, R13): while the posture the run would seed
    still owes the one-time acknowledgment (R37) -- no posture waits for an admin any more (P31: with
    no decision it enforces) -- a blocking check fails here, so a hydrated sidecar
    re-opens the gate and a submit -- however it arrived, a forged AG-UI resume or headless included
    -- can never approve past it; a posture that can't be read is an infra verdict (R96). Both
    callers record this stage's detection first (Task 4)."""
    toolchain = {k: await read_toolchain_value(provider, thread_id, k) for k in _TOOLCHAIN_KEYS}
    return grade_tech_stack(
        tech_stack, toolchain, brownfield=not tech_stack_signals.is_greenfield_repo(state),
        posture=await _stored_posture(thread_id),
    )


async def _stored_inputs(thread_id: str) -> tuple[str, str, dict[str, Any], dict[str, Any] | None]:
    """(owner, repo, the app_auth this run would seed, the posture acknowledgment) from what is
    STORED (graph.load_app_auth: the repo's settings from the DB -- a stricter headless override wins,
    R52 -- plus the stored detection, decision and roles; T1, never tech-stack.md or the sidecar).
    Raises when unreadable; each caller fails closed."""
    from .graph import _session_repo, load_app_auth  # lazy: graph imports this module

    owner, repo = await _session_repo(thread_id)
    app_auth = await load_app_auth(thread_id, owner, repo, policy_version=access_policy.POLICY_VERSION)
    return owner, repo, app_auth, await repo_auth_settings.get_posture_ack(owner, repo)


async def _stored_posture(thread_id: str) -> dict[str, Any]:
    """verify_tech_stack's hold input: the app_auth this run would seed plus `ack_needed` (R37).
    Unreadable (no session row, DB down) -> {"error"}: grade_tech_stack records an infra verdict
    (R96) -- fail closed without using up the human's submit attempts."""
    try:
        _owner, _repo, app_auth, ack = await _stored_inputs(thread_id)
    except Exception as exc:  # noqa: BLE001 -- any failure is the same verdict: the platform couldn't read it
        logger.warning("stored sign-in posture unreadable for thread_id=%s", thread_id, exc_info=True)
        return {"error": f"{type(exc).__name__}: {exc}"}
    return {**app_auth, "ack_needed": access_policy.ack_needed(app_auth, ack)}


def posture_payload(
    app_auth: dict[str, Any], ack: dict[str, Any] | None, code_roles: list[str], *, owner: str, repo: str,
) -> dict[str, Any]:
    """The Tech Stack review's posture object (contract C8), from the app_auth this run would seed
    (graph.load_app_auth). Pure. `posture` is what runs (enforce by default, P31) and `decidable`
    whether a repo admin may decide here (spec §1's other-provider, multi-tenant and unknown rows);
    then the evidence behind it and its fingerprint
    (R27: the admin's choice sends it back, and a changed detection is a 409), the roles checked in
    the code that the catalog lacks (legal role values only), and whether the one-time rollout
    acknowledgment is owed (access_policy.ack_needed, R37 -- an admin's decision acknowledges too).
    Headless never acknowledges: review_view.headless_stop ends the run."""
    known = {str(r.get("value") or "").lower() for r in app_auth.get("roles") or []}
    new_roles = [
        v for v in code_roles
        if repo_auth_settings.ROLE_VALUE_RE.fullmatch(v) and len(v) <= repo_auth_settings.ROLE_VALUE_MAX_CHARS
        and v.lower() not in known
    ]
    return {
        "posture": app_auth["posture"],
        "reason": app_auth["posture_reason"],
        "warn": app_auth["posture_warn"],
        "decidable": app_auth["decidable"],
        "locked_entra": app_auth["locked_entra"],
        "evidence": list((app_auth.get("detected") or {}).get("evidence") or []),
        "detected_fingerprint": config_inventory.detected_fingerprint(app_auth.get("detected")),
        "detected_roles": new_roles,
        "ack_needed": access_policy.ack_needed(app_auth, ack),
        "roles": list(app_auth.get("roles") or []),
        "owner": owner,
        "repo": repo,
    }


async def stored_posture_payload(thread_id: str, code_roles: list[str], *, preview_lock: bool = False) -> dict[str, Any]:
    """The Tech Stack review's posture object from what is STORED right now, with no scan. Callers:
    the gate hook below, and sessions_api._open_review on every GET/POST of an open review (R40), so
    a decision, acknowledgment or mode change made in Settings while the gate waits shows on the next
    read and is what POST validates against. Unreadable -> {"error"}: the panel says so and Submit
    retries through verify_tech_stack's hold (fail closed). `preview_lock` (R61, the gate hook only,
    on a greenfield repo with no source and no detection on record, R114): the posture this approval
    WILL seed -- build_app_auth over the platform's locked Entra record instead of the stored
    detection, with this run's own settings, roles and secrets (load_app_auth's, R52) -- marked
    "preview_lock" so the R40 refresh keeps it."""
    try:
        owner, repo, app_auth, ack = await _stored_inputs(thread_id)
    except Exception as exc:  # noqa: BLE001 -- shown, never a crashed gate
        logger.warning("tech-stack sign-in posture unavailable for thread_id=%s", thread_id, exc_info=True)
        return {"error": f"{type(exc).__name__}: {exc}"}
    if preview_lock:
        locked = access_policy.build_app_auth(
            {"auth_mode": app_auth["auth_mode"], "anonymous_routes": app_auth["anonymous_routes"]},
            config_inventory.platform_scaffolded_auth(), None, app_auth["roles"], app_auth["secrets_present"],
            access_policy.POLICY_VERSION,
        )
        return {**posture_payload(locked, ack, [], owner=owner, repo=repo), "preview_lock": True}
    return posture_payload(app_auth, ack, code_roles, owner=owner, repo=repo)


async def _no_detection_on_record(thread_id: str) -> bool:
    """R114: True only when this repository has never had a sign-in detection recorded -- one of the
    two conditions under which its first approval writes the platform's locked Entra record (Task 4:
    no detection on record AND no source). Unreadable (no session row, DB down) -> False: it counts as
    "has a detection", so the gate scans as usual and never previews a lock the approval would not
    write (fail closed)."""
    from .graph import _session_repo  # lazy: graph imports this module

    try:
        owner, repo = await _session_repo(thread_id)
        return await repo_auth_settings.get_detected_auth(owner, repo) is None
    except Exception:  # noqa: BLE001 -- any failure is the same answer: scan, never preview the lock
        logger.warning("stored sign-in detection unreadable for thread_id=%s -- scanning", thread_id, exc_info=True)
        return False


async def tech_stack_posture_extra(thread_id: str, state: "GraphState", provider: SandboxProvider) -> dict[str, Any]:
    """StageSpec.gather_interrupt_extra for tech-stack (contract C8), awaited once per genuine pause
    of the gate (never on the resumed replay, R90). Re-detects the sign-in in the code NOW and
    records it when it changed (R12, through _detect_and_record: a "platform" history row, and a
    decision made for another detection cleared, R26 -- never the greenfield lock, R28), so an
    admin's decision -- at this review or in Settings while the run waits -- fingerprints exactly
    what this review shows. Then the stored posture plus the acknowledgment (stored_posture_payload).
    R61/R114: a greenfield repo with no source at all and no detection ever recorded has nothing to
    detect, and its approval writes the platform's locked Entra record (_settle_tech_stack) -- so
    record nothing and preview that posture. Those are exactly the lock's two conditions: an empty or
    docs-only branch of a repository that already has a detection is scanned as usual (its approval
    never writes the lock -- a lock never overwrites an established detection -- so it records
    unknown, enforced unless an admin opts out, P31), and so is a repo whose source the scanner
    can't classify (Go, Java)."""
    greenfield = tech_stack_signals.is_greenfield_repo(state)
    if (
        greenfield and not await config_inventory.repo_has_source(provider, thread_id)
        and await _no_detection_on_record(thread_id)
    ):
        return {"posture": await stored_posture_payload(thread_id, [], preview_lock=True)}
    try:
        await _detect_and_record(provider, thread_id, greenfield=greenfield)
    except Exception as exc:  # noqa: BLE001 -- shown, never a crashed gate
        logger.warning("tech-stack sign-in detection failed for thread_id=%s", thread_id, exc_info=True)
        return {"posture": {"error": f"{type(exc).__name__}: {exc}"}}
    try:
        code_roles = await config_inventory.detect_roles(provider, thread_id)
    except Exception:  # noqa: BLE001 -- suggestions only
        logger.warning("role detection failed for thread_id=%s", thread_id, exc_info=True)
        code_roles = []
    return {"posture": await stored_posture_payload(thread_id, code_roles)}


@dataclass(frozen=True)
class SubmitVerifyFailed:
    """resolve_tech_stack_submission's return when the submitted stack fails verification: the
    gate node re-opens the gate with `draft` (the human's own text) and records `verification`."""

    verification: VerificationResult
    draft: dict[str, Any]


@dataclass(frozen=True)
class SubmitVerified:
    """resolve_tech_stack_submission's return when the submitted stack passed verification:
    `content` is the approved TechStack (already written), `verification` its passing check rows."""

    content: dict[str, Any]
    verification: VerificationResult


def _with_catalog_stack(tech_stack: dict[str, Any], markdown: str) -> dict[str, Any]:
    """`tech_stack` stamped with the picked catalog stack's id (`catalog_stack`), when `markdown` is
    one by its heading (app_discovery.catalog_stack_id). Submit sends only markdown, so this is how a
    greenfield pick reaches tech_stack_has_ui_framework before any UI code exists. Pure."""
    from .app_discovery import catalog_stack_id  # local: app_discovery imports this module

    stack = catalog_stack_id(markdown)
    return {**tech_stack, "catalog_stack": stack} if stack else tech_stack


async def _settle_tech_stack(
    thread_id: str, tech_stack: dict[str, Any], provider: SandboxProvider, state: "GraphState", markdown: str,
    *, probe: bool = True,
) -> SubmitVerified | SubmitVerifyFailed:
    """Task 5 fix #1's shared merge-then-persist tail for resolve_tech_stack_submission's TWO
    settle-and-persist points (a cache hit, and fresh-extraction/extraction-failure-fallback):
    scans this repo deterministically, records the sign-in detection server-side (_detect_and_record,
    T1; an approval on a new repo with no source and no detection on record writes the locked Entra
    record, R28/R61/R114) and stamps it plus the config keys onto `tech_stack` (via
    _merge_config_signals) BEFORE either path writes tech-stack.approved.json.

    Putting this merge in only one of the two callers would leave the cache-hit path -- precisely
    the "unedited canned catalog pick" case the extraction cache exists for -- silently shipping
    without the auth/config union, reintroducing the exact bug this fix targets on that path; both
    of resolve_tech_stack_submission's return statements now go through this one function instead.
    """
    # T1: record this repo's sign-in detection server-side BEFORE verify -- a failed verify re-opens
    # the gate, which must still show the posture -- and stamp its kind + config keys on the stack.
    # R28/R61/R114: this is an approval, so lock=True -- the platform's locked Entra record is
    # written only when the repo holds no source at all and has no detection on record.
    detected, scanned_keys = await _detect_and_record(
        provider, thread_id, greenfield=tech_stack_signals.is_greenfield_repo(state), lock=True
    )
    merged, _changed = _merge_config_signals(tech_stack, detected, scanned_keys)
    merged = _with_catalog_stack(merged, markdown)
    prior = state["stages"]["tech-stack"].get("draft")
    prior = prior if isinstance(prior, dict) else {}
    # I5: the stored config at an earlier submit's config-store hold, kept in that failed submit's draft.
    store_hold = prior.get("store_hold")
    # B2 (tech-stack startability pivot): brownfield only, and only ever runs once per repo -- this
    # function only runs on the FIRST-ever approval (hydrate_tech_stack_from_repo_file
    # short-circuits every later resume straight to the already-approved sidecar, per its own
    # docstring), and a greenfield repo has no application code yet to boot
    # (tech_stack_signals.is_greenfield_repo is exactly "app_discovery's scan found nothing").
    if probe and not tech_stack_signals.is_greenfield_repo(state):
        probe_result = await probe_tech_stack_startability(
            provider, thread_id, (state.get("app_scan") or {}).get("candidates") or [], store_held=store_hold,
        )
        store_hold = probe_result.pop("store_hold", None) or store_hold  # never into the approved sidecar
        merged.update(probe_result)
    # Verify BEFORE writing: a failed submission must never leave an approved sidecar behind for
    # hydrate_tech_stack_from_repo_file to short-circuit the next run on.
    verdict = await verify_tech_stack(thread_id, merged, state, provider)
    if not verdict.passed:
        greenfield_stub = bool(prior.get("greenfield_stub"))
        return SubmitVerifyFailed(verdict, {
            "markdown": markdown, "greenfield_stub": greenfield_stub, **({"store_hold": store_hold} if store_hold else {}),
            **({"auto_detected": prior["auto_detected"]} if prior.get("auto_detected") else {}),
        })
    await repo_files.write_repo_file(
        provider, thread_id, TECH_STACK_APPROVED_JSON_PATH, json.dumps(merged, indent=2) + "\n"
    )
    await git_ops.commit_paths(
        provider, thread_id, [TECH_STACK_APPROVED_JSON_PATH], "ai-dev-workflow: tech stack extracted"
    )
    return SubmitVerified(merged, verdict)


def _select_tech_stack_markdown(resume_value: Any, draft: dict[str, Any] | None) -> str:
    """Pure decision behind resolve_tech_stack_submission: what text actually gets saved.

    The tab's Submit resolves with `{"markdown": edited_text}` in the normal case; a bare
    `resume_value` (e.g. headless auto-approve, `Command(resume=True)`) falls back to whatever
    the stage already had as its draft -- which itself is one of two shapes depending on how the
    draft was produced: `{"markdown": ...}` from prefill_tech_stack_from_repo_file (file already
    existed), or a raw TechStack-shaped dict from the LLM draft path (needs rendering to text)."""
    draft = draft or {}
    if isinstance(draft, dict) and "markdown" in draft:
        fallback = draft.get("markdown")
    else:
        fallback = render_tech_stack_markdown(draft)
    markdown = (resume_value.get("markdown") if isinstance(resume_value, dict) else "") or fallback or ""
    return markdown


async def resolve_tech_stack_submission(
    thread_id: str, resume_value: Any, state: "GraphState", provider: SandboxProvider
) -> SubmitVerified | SubmitVerifyFailed | None:
    """StageSpec.resolve_from_interrupt for the tech-stack stage: the Tech Stack tab's Submit
    button resolves with `{"markdown": <edited text>}` -- this is what actually gets that edited
    text saved and turned into the structured TechStack every downstream gate reads, since
    make_gate_node's default behavior (approve stage["draft"] verbatim) has no way to see it.
    Returns SubmitVerifyFailed (no approved sidecar written) when verify_tech_stack fails, else
    SubmitVerified (the approved TechStack plus its passing check rows).
    """
    stage = state["stages"]["tech-stack"]
    markdown = _select_tech_stack_markdown(resume_value, stage.get("draft"))
    # posture_decision in the resume value is informational (contract C8): post_review already
    # verified the admin and recorded the decision in the DB, which is what verify_tech_stack's hold
    # and the run's seeding read. A resume value is never trusted for it -- an AG-UI resume could forge one.
    if isinstance(resume_value, dict) and isinstance(resume_value.get("posture_decision"), dict):
        logger.info("tech-stack submitted with sign-in posture decision %s for thread_id=%s", resume_value["posture_decision"], thread_id)

    # Written FIRST, unconditionally: the human's approved text must never be lost even if the
    # extraction pass below fails outright -- ainvoke_structured raises after exhausting its own
    # retries, and an uncaught exception here would otherwise crash the whole graph run through
    # make_gate_node, losing this write along with it.
    await repo_files.write_repo_file(provider, thread_id, TECH_STACK_MD_PATH, markdown)
    await git_ops.commit_paths(provider, thread_id, [TECH_STACK_MD_PATH], "ai-dev-workflow: tech stack saved")

    # Extraction cache (backlog item 1, 2026-08-31): an UNEDITED canned catalog pick is the same
    # markdown bytes every session, and its structured extraction is deterministic -- one agent-host
    # json file keyed by content hash skips the LLM call for every repeat. Edited text misses and
    # extracts normally; every cache failure falls through to the real call. Note the cache stores
    # the PURE extraction result only (before _settle_tech_stack's config_inventory union below) --
    # it's shared across every thread that produces this same markdown, so a merge keyed to one
    # thread's own repo scan must never be written back into it.
    # An unedited auto-detected draft (prefill_tech_stack_from_repo_file) already IS the structured stack:
    # no extraction call, and no boot probe (see _auto_detected_tech_stack). An edited one extracts as usual.
    draft = stage.get("draft")
    auto_detected = draft.get("auto_detected") if isinstance(draft, dict) else None
    if auto_detected and markdown == draft.get("markdown"):
        return await _settle_tech_stack(thread_id, auto_detected, provider, state, markdown, probe=False)

    cached = _extract_cache_get(markdown)
    if cached is not None:
        logger.info("tech-stack extraction served from cache for thread_id=%s", thread_id)
        return await _settle_tech_stack(thread_id, cached, provider, state, markdown)

    try:
        tech_stack = await _extract_tech_stack(
            thread_id, markdown, provider, state["provider"], state.get("run_id", "unknown")
        )
        _extract_cache_put(markdown, tech_stack)
    except Exception:
        logger.exception(
            "tech-stack extraction failed for thread_id=%s; approving with typed-absent LLM fields "
            "instead of failing the run -- a human already reviewed and approved the markdown, "
            "which is what matters; a failed best-effort JSON extraction is a quality loss, not a "
            "reason to crash. Every downstream consumer tolerates a sparse TechStack.",
            thread_id,
        )
        try:
            await repo_files.append_ledger_entry(
                provider, thread_id,
                {
                    "stage": "tech-stack", "node": "extract",
                    "error": "extraction failed; approved with typed-absent fallback",
                },
            )
        except Exception:  # noqa: BLE001 -- ledger bookkeeping must never break the approval either
            logger.warning(
                "failed to append tech-stack extraction-failure ledger entry for thread_id=%s",
                thread_id, exc_info=True,
            )
        tech_stack = _extraction_failed_tech_stack(markdown)

    return await _settle_tech_stack(thread_id, tech_stack, provider, state, markdown)


# ── Ecosystem convention table ────────────────────────────────────────────────────────────────
#
# The one idea this table encodes: an LLM writes better code when a *deterministic* tool tells it
# it is wrong. .NET has had that since the beginning (analyzers + TreatWarningsAsErrors => a
# violation is a compile error). Every entry below is the same trick for another ecosystem, and
# agent/src/rebuild.py is where each one is actually made fatal.

# Every template this module writes carries this line in its header. It, not a checksum list, is
# how an existing file is recognised as *ours* and therefore safe to replace on a version bump --
# a human-authored config never contains it, so a repo's own file is never clobbered.
_TEMPLATE_SENTINEL = "DO NOT MODIFY THIS FILE DURING FEATURE WORK"
_STAMP_RE = re.compile(r"aidw-template-version:\s*(\d+)")

@dataclass(frozen=True)
class _Ecosystem:
    """An ecosystem the platform stamps conventions for: its key, the template files it writes into the
    ecosystem's root, and its AGENTS.md guidance paragraph from the templates checkout."""
    key: str
    files: tuple[tuple[str, str], ...]
    """(template path in the templates checkout, destination filename relative to this ecosystem's root)."""

    @property
    def guidance(self) -> str:
        """AGENTS.md paragraph body, appended once and guarded by _guidance_sentinel(key): the
        templates checkout's `<key>/guidance.md`, read at point of use (a fork owns the text)."""
        return template_loader.load_template(f"{self.key}/guidance.md")

    @property
    def previous_guidance(self) -> tuple[str, ...]:
        """Every earlier `guidance` text, verbatim (`<key>/previous-guidance/*.md`): under the
        sentinel, one of these is replaced in place by the current text (see _with_guidance);
        anything else there is a human's and kept."""
        folder = template_loader.templates_dir() / self.key / "previous-guidance"
        return tuple(path.read_text(encoding="utf-8") for path in sorted(folder.glob("*.md")))


_DOTNET = _Ecosystem(key="dotnet", files=(("dotnet/Directory.Build.props", "Directory.Build.props"),))

# Node writes NOTHING into the target repo. The lint toolchain is baked into the sandbox image
# (codescan's, at /opt/ratifyr/codescan/lint: config + its own node_modules) and the scans run it from there --
# installing lint devDependencies into a repo once re-resolved a pnpm workspace's peer graph,
# forked drizzle-orm into two incompatible instances, and broke the repo's own build. A repo
# with its own ESLint setup keeps its own lint contract (the gate defers, see rebuild.py).
_NODE = _Ecosystem(key="node", files=())

_PYTHON = _Ecosystem(key="python", files=(("python/ruff.toml", "ruff.toml"), ("python/mypy.ini", "mypy.ini")))

# Not an ecosystem, but the same sentinel-guarded AGENTS.md paragraph (_with_guidance): appended by
# materialize_design once design/ exists.
_DESIGN = _Ecosystem(key="design", files=())


def _template_version(text: str) -> int:
    """Version stamped into a template's header, or 0 for one of ours that predates stamping."""
    match = _STAMP_RE.search(text)
    return int(match.group(1)) if match else 0


def _is_ours(text: str) -> bool:
    """Whether a file is one of the platform's templates, recognised by the template sentinel line."""
    return _TEMPLATE_SENTINEL in text


def _with_guidance(agents_md: str, ecosystem: _Ecosystem) -> str:
    """AGENTS.md carrying this ecosystem's current paragraph. Pure but for the template reads.
    Appended under its sentinel when the sentinel is absent; when present, an earlier version of
    OUR paragraph that still follows it verbatim is replaced in place, so a template change reaches
    repos onboarded before it. Whatever else sits under the sentinel -- a human's edit -- is left alone."""
    sentinel = _guidance_sentinel(ecosystem.key)
    current = ecosystem.guidance
    if sentinel not in agents_md:
        return f"{agents_md.rstrip()}\n\n{sentinel}\n{current}"
    for old in ecosystem.previous_guidance:
        agents_md = agents_md.replace(f"{sentinel}\n{old.rstrip()}", f"{sentinel}\n{current.rstrip()}")
    return agents_md


def _join_root(root: str, name: str) -> str:
    """Root "" means the repo root itself. Kept as an explicit branch because
    repo_files.validate_repo_relative_path rejects both "" and a leading "/"."""
    return f"{root}/{name}" if root else name


def _root_is_safe(root: str) -> bool:
    """A root is model-reported, and repo_files' path allowlist rejects traversal, absolute paths and
    shell metacharacters (spaces ARE allowed -- see repo_files._SAFE_PATH_RE for why). An unusable
    root is skipped with a recorded reason rather than raised on -- a ValueError here would otherwise
    propagate out of the hook and take the whole run down."""
    if root == "":
        return True
    try:
        repo_files.validate_repo_relative_path(root)
    except ValueError:
        return False
    return True


def _applicable_ecosystems(tech_stack: dict[str, Any]) -> list[tuple[_Ecosystem, str]]:
    """(ecosystem, repo-relative root) for every ecosystem this repo should get conventions for.

    Pure function on the audited TechStack dict, which is what makes it the one thing in this
    module with a runnable self-check (see __main__ at the bottom). Roots come from the model's
    `convention_roots` list where an ecosystem entry is status="present", falling back to the repo
    root -- except .NET, which keeps its own top-level `dotnet` field because eight other modules
    read it.
    """
    languages = [str(item).lower() for item in tech_stack_signals.presence_values(tech_stack, "languages")]
    applicable: list[tuple[_Ecosystem, str]] = []

    if tech_stack_signals.dotnet_detected(tech_stack):
        solution_root = tech_stack_signals.dotnet_solution_root(tech_stack)
        # None means the detector had low confidence. Skipping beats guessing: MSBuild discovers
        # props by walking *up* from each project, so a wrongly-placed file silently misses
        # projects or pulls in unrelated directories.
        if solution_root is not None:
            applicable.append((_DOTNET, str(solution_root)))

    if any(language in languages for language in ("typescript", "javascript")):
        applicable.append((_NODE, str(tech_stack_signals.convention_root(tech_stack, "node") or "")))

    if "python" in languages:
        applicable.append((_PYTHON, str(tech_stack_signals.convention_root(tech_stack, "python") or "")))

    return [(eco, root) for eco, root in applicable if _root_is_safe(root)]


async def _write_if_outdated(
    provider: SandboxProvider, thread_id: str, path: str, template_path: str
) -> str | None:
    """Writes a bundled template to `path` when it is absent or an older version of our own file.
    Returns the path when written, None when nothing needed doing.

    A file that exists and does not carry _TEMPLATE_SENTINEL is treated as human-authored and left
    strictly alone -- that check, not the stamp, is what makes overwriting safe.
    """
    content = template_loader.load_template(template_path)
    existing = await repo_files.read_repo_file(provider, thread_id, path)
    if existing is not None:
        if not _is_ours(existing):
            return None
        if _template_version(existing) >= _template_version(content):
            return None
    await repo_files.write_repo_file(provider, thread_id, path, content)
    return path


async def _seed_detected_config(thread_id: str, tech_stack: dict[str, Any]) -> None:
    """Seeds the repo's config table with the tech stack's detected keys (value-empty rows; never
    clobbers a user value). Best-effort."""
    detected_keys = tech_stack_signals.presence_values(tech_stack, "config_inventory")
    if detected_keys:
        try:
            sess = await session_store.get_session(thread_id)
            if sess is not None:
                await repo_test_config.merge_detected(sess["owner"], sess["repo"], list(detected_keys))
        except Exception:  # noqa: BLE001
            logger.warning("could not seed repo_test_config for thread_id=%s", thread_id, exc_info=True)


async def _persist_conventions_applied(provider: SandboxProvider, thread_id: str, applied: list[str]) -> None:
    """Records `applied` as conventions_applied in the on-disk approved tech-stack sidecar when it
    differs. Best-effort."""
    try:
        current_raw = await repo_files.read_repo_file(provider, thread_id, TECH_STACK_APPROVED_JSON_PATH)
        if current_raw is not None:
            current = json.loads(current_raw)
            if isinstance(current, dict) and current.get("conventions_applied") != applied:
                current["conventions_applied"] = applied
                await repo_files.write_repo_file(
                    provider, thread_id, TECH_STACK_APPROVED_JSON_PATH, json.dumps(current, indent=2) + "\n",
                )
    except Exception:  # noqa: BLE001 -- best-effort bookkeeping, never a reason to skip the ledger/commit below
        logger.warning("failed to persist conventions_applied for thread_id=%s", thread_id, exc_info=True)


async def apply_stack_conventions(
    thread_id: str, tech_stack: dict[str, Any], _state: "GraphState", provider: SandboxProvider
) -> None:
    """StageSpec.post_approve_hook for the tech-stack stage: writes each detected ecosystem's
    build-blocking convention files and appends one idempotent AGENTS.md paragraph per ecosystem.

    Deterministic throughout -- driven by the approved TechStack object's own fields, never by the
    skill, which is read-only by contract and never writes a file itself.

    Runs on the *approved* path rather than post-audit specifically so it still fires for a repo
    that hydrates its tech stack from disk and skips drafting entirely (see StageSpec's own
    post_approve_hook docstring); it must therefore be a no-op when everything is already current.

    Every ecosystem is applied inside its own try/except: one bad root or one npm failure must not
    cost the others their conventions, and must never take down the run.
    """
    # Seed the settings-page config table with this run's detected keys (value-empty rows the user
    # fills in). Additive-only + idempotent -- merge_detected never clobbers a user value -- so it
    # is safe on every run, including hydration-skipped ones. Best-effort: config seeding must never
    # fail the conventions hook.
    await _seed_detected_config(thread_id, tech_stack)

    written_paths: list[str] = []
    outcomes: dict[str, Any] = {}

    for ecosystem, root in _applicable_ecosystems(tech_stack):
        try:
            # Config-file templates only (dotnet/python; node's files tuple is empty -- its lint
            # toolchain ships in the sandbox image and never touches the repo). No ecosystem
            # installs packages into the target repo anymore.
            paths = []
            for template_path, filename in ecosystem.files:
                written = await _write_if_outdated(
                    provider, thread_id, _join_root(root, filename), template_path
                )
                if written:
                    paths.append(written)
            outcome = {"wrote": paths} if paths else {"skipped": "already current"}
            written_paths.extend(paths)
            outcomes[ecosystem.key] = outcome

            agents_md = await repo_files.read_repo_file(provider, thread_id, "AGENTS.md")
            updated = _with_guidance(agents_md, ecosystem) if agents_md is not None else None
            if updated is not None and updated != agents_md:
                await repo_files.write_repo_file(provider, thread_id, "AGENTS.md", updated)
                written_paths.append("AGENTS.md")
        except Exception as exc:  # noqa: BLE001 -- one ecosystem's failure is not the run's failure
            logger.warning(
                "Failed to apply %s conventions for thread_id=%s", ecosystem.key, thread_id, exc_info=True
            )
            outcomes[ecosystem.key] = {"error": str(exc)[:500]}

    # Task 5 fix #3: persist which ecosystems' conventions actually applied. This hook already
    # fires on every hydration short-circuit AND on the resume path (graph.py's two
    # `_run_post_approve_hook` call sites for an "already approved" tech-stack stage), so this
    # self-heals every already-onboarded repo's permanently-`[]` conventions_applied the next time
    # its pipeline runs -- no separate migration script needed. Read-modify-write against the
    # sidecar ON DISK (not the `tech_stack` argument this hook was handed), same pattern
    # hydrate_tech_stack_from_repo_file's own backfill uses -- `tech_stack` can be a checkpointed
    # value from a prior lap on the resume path, so writing through it directly would risk
    # persisting stale content over whatever's actually on disk.
    applied = sorted(key for key, outcome in outcomes.items() if "error" not in outcome)
    await _persist_conventions_applied(provider, thread_id, applied)

    if not written_paths:
        # Recorded even when nothing was written: "we looked and everything was current" is a
        # different fact from "this hook never ran," and only the ledger can tell them apart.
        await repo_files.append_ledger_entry(
            provider, thread_id, {"stage": "tech-stack", "node": "post_approve_hook", "outcomes": outcomes}
        )
        return

    deduped = list(dict.fromkeys(written_paths))
    await repo_files.append_ledger_entry(
        provider,
        thread_id,
        {"stage": "tech-stack", "node": "post_approve_hook", "wrote": deduped, "outcomes": outcomes},
    )
    await git_ops.commit_paths(
        provider, thread_id, deduped, f"ai-dev-workflow: apply {'/'.join(sorted(outcomes))} conventions"
    )


# The brand-asset fetch's exec waits curl's own --max-time plus this (reading up to
# DESIGN_ASSET_MAX_BYTES back as base64 over docker exec). The scratch file is in the platform's own
# dir, which the agent can neither read nor pre-create into.
_DESIGN_FETCH_EXEC_MARGIN_SECONDS = 30
_DESIGN_FETCH_SCRATCH = f"{PLATFORM_TMP}/aidw-design-asset"


def _design_fetch_command() -> str:
    """One brand asset fetched INSIDE the sandbox -- its network rule blocks private ranges, and the
    host never fetches a user URL -- then printed base64 on stdout. The URL rides stdin (one line),
    never this string: no user text reaches the platform command (its refusal tripwire, its quoting),
    and -g stops curl globbing a URL's [] and {}. -q stays curl's FIRST argument, so no .curlrc can
    override --proto or -o (provider.platform_command's contract). Pure."""
    f = _DESIGN_FETCH_SCRATCH
    return (
        f'IFS= read -r u && rm -f {f} && curl -q -g -fsSL --proto =https --proto-redir =https --max-redirs 3 '
        f"--max-filesize {repo_design_settings.DESIGN_ASSET_MAX_BYTES} "
        f'--max-time {workflow_config.GIT_OPS_HTTP_TIMEOUT_SECONDS:g} -o {f} --url "$u" '
        f"&& base64 -w0 {f}; rc=$?; rm -f {f}; exit $rc"
    )


async def _fetch_design_asset(provider: SandboxProvider, thread_id: str, url: str) -> bytes | str:
    """The asset's bytes, or why it couldn't be fetched. Never raises: a dead link is a notice."""
    try:
        result = await provider.exec_in_sandbox(
            thread_id, _design_fetch_command(), runs_as="platform", stdin=f"{url}\n".encode("utf-8"),
            timeout_seconds=workflow_config.GIT_OPS_HTTP_TIMEOUT_SECONDS + _DESIGN_FETCH_EXEC_MARGIN_SECONDS,
        )
        if not result.ok:
            lines = (result.stderr or "").strip().splitlines()
            return f"fetch failed: {lines[-1] if lines else f'exit {result.returncode}'}"
        return base64.b64decode(result.stdout.strip(), validate=True)
    except Exception as exc:  # noqa: BLE001 -- one asset's failure is a notice, never the run's
        return f"fetch failed: {exc}"


async def materialize_design(thread_id: str, state: "GraphState", provider: SandboxProvider) -> dict[str, Any]:
    """StageSpec.pre_draft_hook for minimal-code-to-green: before its first draft turn, write the
    snapshot's brand assets to design/assets/<key>.<ext> and design/tokens.css (only files whose bytes
    differ), add the AGENTS.md design paragraph, and commit them.

    Runs only for a UI stack whose snapshot has content and no lint errors, once per run_id
    (repo_design_settings.materialization_due) -- here, not at scaffold, because a greenfield stack is
    only known after the tech-stack pick. Returns the WHOLE updated `design` (LangGraph does not
    persist a nested mutation), or {} when not due. A failed or invalid asset is a notice and
    {"skipped": text, "reason": word}; any other failure is logged and retried at the next draft lap."""
    if not repo_design_settings.materialization_due(state, ui=tech_stack_signals.tech_stack_has_ui_framework(state)):
        return {}
    design = state["design"]
    doc = repo_design_settings.parse_design_md(design["content"])
    try:
        fetched = {a.key: await _fetch_design_asset(provider, thread_id, a.url) for a in doc.assets}
        listing = await provider.exec_in_sandbox(
            thread_id,
            f"sha256sum -- {repo_design_settings.TOKENS_CSS_PATH} {repo_design_settings.ASSETS_DIR}/* 2>/dev/null; true",
            runs_as="agent:verify",
        )
        existing = {path: sha for sha, _, path in (line.partition("  ") for line in (listing.stdout or "").splitlines())}
        record, writes = repo_design_settings.plan_materialization(doc, fetched, existing)
        for path, data in writes.items():
            await repo_files.write_repo_file(provider, thread_id, path, data)
        paths = list(writes)
        agents_md = await repo_files.read_repo_file(provider, thread_id, "AGENTS.md")
        if agents_md is not None and (updated := _with_guidance(agents_md, _DESIGN)) != agents_md:
            await repo_files.write_repo_file(provider, thread_id, "AGENTS.md", updated)
            paths.append("AGENTS.md")
        await git_ops.commit_paths(provider, thread_id, paths, "ai-dev-workflow: design assets")
    except Exception:  # noqa: BLE001 -- materialization must never fail the draft
        logger.warning("design materialization failed for thread_id=%s; retrying at the next draft", thread_id, exc_info=True)
        return {}
    materialized = {**design, "materialized": record}
    for notice in repo_design_settings.design_notices(materialized):
        logger.warning("%s (thread_id=%s)", notice, thread_id)
    return {"design": materialized}


def _demo_runnable_check_module_earns():
    # The one runnable check this module earns: _applicable_ecosystems is the only non-trivial
    # pure logic here, and every failure mode it has is a real bug (a wrong path silently misses
    # projects; an unsafe root used to be able to kill the run).
    """Self-check of _applicable_ecosystems' root rules, the templates and guidance paragraphs, the
    manifest schema, candidates_to_apps, _select_tech_stack_markdown, _with_guidance, the config-signal
    merge and extraction-failure detection, and scenario A (a cache hit still merges the scan); returns
    the fixtures and in-memory fakes the later checks reuse."""
    def _langs(*values: str) -> dict[str, Any]:
        """A languages entry listing values, or an absent one when there are none."""
        return {"status": "present", "values": list(values)} if values else {"status": "absent", "reason": "test fixture"}

    def _dotnet(solution_root: str | None) -> dict[str, Any]:
        # solution_root=None is the "detected, low confidence" case; "" is a legitimate
        # repo-root-itself value. DotnetStatus requires a reason whenever root is blank.
        """A detected .NET entry with the given solution root (None is low confidence, "" the repo root)."""
        return {"status": "detected", "solution_root": solution_root, "reason": "" if solution_root else "test fixture"}

    def _roots(**by_ecosystem: str) -> list[dict[str, Any]]:
        """Present convention roots, one per ecosystem keyword."""
        return [{"ecosystem": eco, "status": "present", "root": root, "reason": ""} for eco, root in by_ecosystem.items()]

    # _applicable_ecosystems reads through tech_stack_signals, which validates the WHOLE TechStack: a full
    # fixture (tech_stack_signals.demo_tech_stack), never a hand-picked subset.
    _full = tech_stack_signals.demo_tech_stack

    assert _applicable_ecosystems({}) == []
    assert _applicable_ecosystems(_full(languages=_langs("Rust"))) == []

    dotnet_only = _applicable_ecosystems(_full(dotnet=_dotnet("src")))
    assert [(e.key, r) for e, r in dotnet_only] == [("dotnet", "src")], dotnet_only
    assert _join_root("src", "Directory.Build.props") == "src/Directory.Build.props"

    # Repo root: "" is a legal solution root but an illegal repo-relative path -- the join, not
    # the validator, is what has to special-case it.
    root_level = _applicable_ecosystems(_full(dotnet=_dotnet("")))
    assert [(e.key, r) for e, r in root_level] == [("dotnet", "")], root_level
    assert _join_root("", "Directory.Build.props") == "Directory.Build.props"

    # Low confidence (None) is not the same as the repo root ("").
    assert _applicable_ecosystems(_full(dotnet=_dotnet(None))) == []

    # A root the path allowlist rejects is dropped, not raised on. Traversal, absolute paths and
    # shell metacharacters are all rejected -- the cases that actually matter, since these roots are
    # model-reported and end up inside container shell commands.
    def _py_roots(root: str) -> list[tuple[str, str]]:
        """The (ecosystem, resolved root) pairs _applicable_ecosystems gives for a Python stack rooted at
        root."""
        applicable = _applicable_ecosystems(_full(languages=_langs("Python"), convention_roots=_roots(python=root)))
        return [(eco.key, resolved) for eco, resolved in applicable]

    assert _py_roots("../etc") == []
    assert _py_roots("/etc") == []
    assert _py_roots("src; rm -rf /") == []
    assert _py_roots("a`whoami`") == []
    # Spaces are NOT rejected, deliberately -- repo_files._SAFE_PATH_RE was widened for a real
    # generated Next.js chunk path, and shlex.quote (not the character class) is what makes these
    # shell-safe. This assertion exists so nobody "fixes" the class back and breaks that stage.
    assert _py_roots("My App") == [("python", "My App")]

    polyglot = _applicable_ecosystems(
        _full(
            languages=_langs("TypeScript", "Python", "C#"),
            dotnet=_dotnet("src"),
            convention_roots=_roots(node="web", python="api"),
        )
    )
    assert [(e.key, r) for e, r in polyglot] == [("dotnet", "src"), ("node", "web"), ("python", "api")], polyglot

    # An ecosystem recorded status="absent" must fall back to the repo root, same as no entry at
    # all -- a real repo whose convention_roots audit found no node.js work still needs "" (root
    # level) if the languages heuristic alone flags it (defensive: the two should agree in practice).
    absent_only = _applicable_ecosystems(
        _full(
            languages=_langs("TypeScript"),
            convention_roots=[{"ecosystem": "node", "status": "absent", "root": "", "reason": "no package.json"}],
        )
    )
    assert [(e.key, r) for e, r in absent_only] == [("node", "")], absent_only

    # Genuinely LEGACY on-disk shape (old dotnet_detected/dotnet_solution_root pair, dict-shaped
    # convention_roots) -- what every already-onboarded repo's tech-stack.approved.json actually
    # contains until the migration ships. Must normalize via load_tech_stack, not silently drop
    # the ecosystems this repo actually has.
    legacy = {
        "summary": "legacy sidecar",
        "languages": ["TypeScript", "Python"],
        "frameworks": [],
        "package_managers": [],
        "testing_frameworks": [],
        "conventions": [],
        "dotnet_detected": False,
        "dotnet_solution_root": None,
        "convention_roots": {"node": "web", "python": "api"},
        "conventions_applied": [],
        "auth_kind": "none",
        "config_inventory": [],
    }
    legacy_applicable = _applicable_ecosystems(legacy)
    assert [(e.key, r) for e, r in legacy_applicable] == [("node", "web"), ("python", "api")], legacy_applicable

    # Node writes nothing into the repo: no template files, only the AGENTS.md paragraph.
    assert _NODE.files == ()
    # templates_check (stdlib, no import of this module) requires exactly what these read: every
    # ecosystem's guidance paragraph, and every stamped file they write.
    from . import templates_check

    ecosystems = (_DOTNET, _NODE, _PYTHON, _DESIGN)
    assert tuple(e.key for e in ecosystems) == templates_check.GUIDANCE_KEYS
    assert tuple(path for e in ecosystems for path, _ in e.files) == templates_check.STAMPED_FILES
    # The paragraphs are the templates checkout's files, read at point of use: a fork owns the text.
    import tempfile
    from unittest.mock import patch as _patch

    with tempfile.TemporaryDirectory() as fork:
        (Path(fork) / "dotnet" / "previous-guidance").mkdir(parents=True)
        (Path(fork) / "dotnet" / "guidance.md").write_text("## Acme .NET\n", encoding="utf-8")
        (Path(fork) / "dotnet" / "previous-guidance" / "v1.md").write_text("## Old\n", encoding="utf-8")
        with _patch.object(workflow_config, "TEMPLATES_DIR", fork):
            assert (_DOTNET.guidance, _DOTNET.previous_guidance) == ("## Acme .NET\n", ("## Old\n",))
            sentinel = _guidance_sentinel("dotnet")
            assert _with_guidance(f"# R\n\n{sentinel}\n## Old\n", _DOTNET) == f"# R\n\n{sentinel}\n## Acme .NET\n"

    assert _session_title("  \nAdd login\nsecond line", "abc123") == "Add login"
    assert _session_title("", "abc123") == "(untitled run abc123)"

    # Manifest schema: a full manifest round-trips, unknown extra keys survive (extra="allow"),
    # a wrong-typed app_check fails validation (the log-and-write-anyway is update_manifest's job).
    good = {
        "onboarded": True, "run_id": "r1", "toolchain": {"image": "x"}, "future_key": {"kept": True},
        "app_check": {"suitable": True, "evidence_fingerprint": "sha256:x", "apps": [
            {"path": ".", "name": "app", "app_class": "web", "runtime": "node22", "start_command": "npm run dev"}
        ]},
        "test_command": "npx vitest run", "coverage_commands": [{"command": "x", "artifact": "y", "format": "istanbul"}],
    }
    validated = Manifest.model_validate(good)
    assert validated.app_check is not None and validated.app_check.apps[0].name == "app"
    assert validated.model_extra.get("future_key") == {"kept": True}
    try:
        Manifest.model_validate({"app_check": {"apps": "not-a-list"}})
        raise AssertionError("wrong-typed app_check must fail validation")
    except ValidationError:
        pass

    def _demo_runnable_check_module_earns_rest():
        """candidates_to_apps: pre-LLM candidates map to valid DiscoveredApp dicts, one per path."""
        # app_discovery's own self-check proves the mapping on these candidates; here, what it maps
        # validates as the manifest's app list.
        from .app_discovery import _DEMO_CANDIDATES, candidates_to_apps
        apps = candidates_to_apps(_DEMO_CANDIDATES)
        assert ManifestAppCheck.model_validate({"apps": apps}).apps[0].port == 5001

        assert _session_title("x" * 100, "abc123") == "x" * 80

        # _select_tech_stack_markdown: the tab's edited text wins; a bare (non-dict) resume value
        # falls back to whatever the stage already had, rendering a raw TechStack draft to markdown
        # but using a prefilled {"markdown": ...} draft's text verbatim.
        assert _select_tech_stack_markdown({"markdown": "edited"}, {"markdown": "prefilled"}) == "edited"
        assert _select_tech_stack_markdown(True, {"markdown": "prefilled"}) == "prefilled"
        assert _select_tech_stack_markdown(True, {"summary": "S"}) == render_tech_stack_markdown({"summary": "S"})
        assert _select_tech_stack_markdown(True, None) == render_tech_stack_markdown({})

        assert _template_version("aidw-template-version: 7") == 7
        assert _template_version("no stamp here") == 0
        assert _is_ours("... DO NOT MODIFY THIS FILE DURING FEATURE WORK ...")
        assert not _is_ours("# someone's own eslint config")

        # Every MSBuild template is well-formed XML: MSBuild refuses to load a file with `--` inside a
        # comment (MSB4024), and v4 shipped with exactly that, breaking every .NET project under it.
        import defusedxml.ElementTree as ET

        for template_path, _name in _DOTNET.files:
            ET.fromstring(template_loader.load_template(template_path))

        # _with_guidance: appended once; an earlier paragraph of ours is replaced in place, wherever it
        # sits; a human-edited one under the sentinel is kept; a current one is a no-op.
        dotnet_sentinel = _guidance_sentinel("dotnet")
        appended = _with_guidance("# Repo\n", _DOTNET)
        assert appended == f"# Repo\n\n{dotnet_sentinel}\n{_DOTNET.guidance}" and _with_guidance(appended, _DOTNET) == appended
        old = _DOTNET.previous_guidance[0]
        onboarded = f"# Repo\n\n{dotnet_sentinel}\n{old}\n<!-- ai-dev-workflow:node-guidance -->\n## Node\n"
        assert _with_guidance(onboarded, _DOTNET) == onboarded.replace(old, _DOTNET.guidance)
        assert _with_guidance(f"# Repo\n\n{dotnet_sentinel}\n{old.rstrip()}", _DOTNET).endswith(_DOTNET.guidance.rstrip())
        human = f"# Repo\n\n{dotnet_sentinel}\n## .NET\n\nWe build with warnings as errors everywhere.\n"
        assert _with_guidance(human, _DOTNET) == human

        # --- Task 5 fixes -------------------------------------------------------------------------
        # _merge_config_signals / _extraction_failed_tech_stack / _looks_like_extraction_failure are
        # pure and checked directly; resolve_tech_stack_submission / hydrate_tech_stack_from_repo_file
        # / apply_stack_conventions are exercised for real against a minimal in-memory fake
        # SandboxProvider (config_inventory.scan and _extract_tech_stack -- the two genuinely
        # I/O-bound/LLM-bound calls -- are monkeypatched around their own real work, same convention
        # graph.py's own self-check uses for _persist_if_sandboxed/_run_post_approve_hook).
        import asyncio

        def _det(kind: str, status: str = "detected", tenancy: str | None = None,
                 evidence: list[dict[str, str]] | None = None) -> dict[str, Any]:
            """A sign-in detection record of kind, with the given status, tenancy and evidence."""
            return {"status": status, "kind": kind, "tenancy": tenancy, "evidence": evidence or [],
                    "platform_scaffolded": False, "detected_at": "2026-10-06T00:00:00+00:00"}

        unchanged, changed = _merge_config_signals(
            _full(auth_kind="entra", config_inventory={"status": "present", "values": ["AzureAd:TenantId"], "reason": ""}),
            _det("entra", tenancy="single"), ["AzureAd:TenantId"],
        )
        assert changed is False and unchanged["auth_kind"] == "entra"
        merged, changed = _merge_config_signals(
            _full(auth_kind="none", config_inventory={"status": "absent", "values": [], "reason": "test fixture"}),
            _det("google"), ["GOOG_CLIENT_ID"],
        )
        assert changed is True and merged["auth_kind"] == "google"
        assert merged["config_inventory"] == {"status": "present", "values": ["GOOG_CLIENT_ID"], "reason": ""}
        # T1: the server-held detection OVERWRITES the sidecar/LLM value (display only) -- it never "sticks";
        # keys still union, existing order first.
        kept, changed = _merge_config_signals(
            _full(auth_kind="custom", config_inventory={"status": "present", "values": ["A"], "reason": ""}),
            _det("google"), ["A", "B"],
        )
        assert kept["auth_kind"] == "google" and kept["config_inventory"]["values"] == ["A", "B"] and changed is True
        # G2-09: no_auth stamps "none"; an unknown keeps what the stack said -- a failed scan never writes
        # a fresh "none" that reads like "this app has no sign-in".
        assert _merge_config_signals(_full(auth_kind="custom"), _det("none", status="no_auth"), [])[0]["auth_kind"] == "none"
        assert _merge_config_signals(_full(auth_kind="custom"), _det("none", status="unknown"), []) == (
            _full(auth_kind="custom"), False)

        # _extraction_failed_tech_stack (fix #2): must itself be schema-valid -- Task 2's typed fields
        # are all required, so the OLD bare `TechStack(summary=...)` fallback would now raise
        # ValidationError right here instead of degrading gracefully.
        failed = _extraction_failed_tech_stack("# Tech Stack\n\nSome markdown that never got extracted.")
        TechStack.model_validate(failed)
        assert failed["auth_kind"] == "none"
        assert failed["languages"] == {"status": "absent", "values": [], "reason": "extraction failed"}
        assert failed["dotnet"] == {"status": "not_detected", "solution_root": None, "reason": "extraction failed"}
        assert failed["convention_roots"] == [] and failed["conventions_applied"] == []

        # _looks_like_extraction_failure (fix #4): the fallback's own signature is caught...
        assert _looks_like_extraction_failure(tech_stack_signals.load_tech_stack(failed)) is True
        # ...a genuine LLM verdict of "empty repo" -- same all-absent shape, but its OWN specific
        # reasons, not the generic sentinel -- must NOT be flagged for repair.
        genuinely_empty = _full(
            summary="An empty repository with no application code yet.",
            languages={"status": "absent", "values": [], "reason": "no source files found in the repository"},
            frameworks={"status": "absent", "values": [], "reason": "no source files found in the repository"},
            package_managers={"status": "absent", "values": [], "reason": "no source files found in the repository"},
            testing_frameworks={"status": "absent", "values": [], "reason": "no source files found in the repository"},
            conventions={"status": "absent", "values": [], "reason": "no source files found in the repository"},
            dotnet={"status": "not_detected", "reason": "no .csproj or .sln files found"},
        )
        assert _looks_like_extraction_failure(tech_stack_signals.load_tech_stack(genuinely_empty)) is False
        # A well-formed summary alone must not be flagged, even if fields happen to share the generic
        # reason text -- the summary check is the primary signal.
        well_formed_summary = {**failed, "summary": "A small Node/Express API with no auth."}
        assert _looks_like_extraction_failure(tech_stack_signals.load_tech_stack(well_formed_summary)) is False
        # A genuinely ancient pre-typed-absence sidecar coerces to the same reason text via
        # PresenceList/DotnetStatus's own legacy coercion -- also caught.
        legacy_failure_shape = legacy_tech_stack(summary="#" * 500)
        assert _looks_like_extraction_failure(tech_stack_signals.load_tech_stack(legacy_failure_shape)) is True

        class _FakeExecResult:
            """Stand-in for an exec result: its exit code, stdout and stderr."""
            def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = ""):
                """Keeps the exit code, stdout and stderr."""
                self.returncode = returncode
                self.stdout = stdout
                self.stderr = stderr

            @property
            def ok(self) -> bool:
                """Whether the exit code is 0."""
                return self.returncode == 0

        class _FakeSandboxProvider:
            """Minimal in-memory SandboxProvider stand-in, self-check only: implements just enough of
        exec_in_sandbox's shell surface for repo_files.read/write_repo_file and
        append_ledger_entry to run against a dict instead of a real container (same duck-typing
        convention chat_model.py's own self-check _FakeSandboxProvider uses). Anything else
        (git add/commit, mkdir) is accepted as a no-op success -- only reads/writes are tracked."""

            def __init__(self, files: dict[str, str] | None = None):
                """Starts with the given path-to-content files."""
                self.files: dict[str, str] = dict(files or {})

            async def exec_in_sandbox(self, thread_id: str, command: str, *, stdin: bytes | None = None, **_kw: object):  # noqa: ARG002
                # Writes carry their content on stdin (Auth Phase 3a): tree-write replaces a file,
                # the ledger append (`cat >> path`, as the agent) extends one.
                """Answers a tree-write (replaces the file with stdin), a `cat >>` append (extends it), or a
            `cat` read (its content, else a "No such file" failure); anything else succeeds as a no-op."""
                text = (stdin or b"").decode("utf-8")
                tree_write = re.fullmatch(r"/opt/aidw/bin/tree-write (\S+)", command)
                if tree_write:
                    self.files[tree_write.group(1).strip("'")] = text
                    return _FakeExecResult(0)
                append = re.search(r"cat >> (\S+)$", command)
                if append:
                    self.files[append.group(1)] = self.files.get(append.group(1), "") + text
                    return _FakeExecResult(0)
                # `2>/dev/null` is now optional: repo_files.read_repo_file stopped appending it
                # 2026-09-17 (it was discarding stderr before ExecResult's own stderr field could ever
                # see it, hiding a genuinely unexpected read failure behind the same "file missing"
                # shape) -- match either form so this fixture doesn't silently stop matching real cat
                # commands the moment that redirect is removed.
                cat_match = re.search(r"cat (\S+)", command)
                if cat_match:
                    path = cat_match.group(1)
                    if path in self.files:
                        return _FakeExecResult(0, self.files[path])
                    return _FakeExecResult(1, "", f"cat: {path}: No such file or directory")
                return _FakeExecResult(0)

        # Phase 1 (T1): every settle and hydration records the sign-in detection server-side. In-memory
        # stand-ins for the DB half from here through the hydration checks after scenario E (restored
        # before scenario F; scenario G stubs its own session lookup, R128).
        _db: dict[str, Any] = {"detected": None, "history": [], "decision": None}

        async def _fake_get_session(_thread_id):  # noqa: ANN001, ANN202
            """Stand-in for get_session: a row naming the repository o/r."""
            return {"owner": "o", "repo": "r"}

        async def _fake_get_detected(_owner, _repo):  # noqa: ANN001, ANN202
            """Stand-in for get_detected_auth reading the in-memory detection."""
            return _db["detected"]

        async def _fake_set_detected(_owner, _repo, detected, *, expected_seq):  # noqa: ANN001, ANN202
            # R115: a compare-and-swap, like Task 1's statement -- it writes only while the stored record's
            # seq is expected_seq (None: nothing stored, or a record without a seq).
            """Stand-in for set_detected_auth: a compare-and-swap that writes only while the stored seq is
        expected_seq, returning whether it wrote."""
            if (_db["detected"] or {}).get("seq") != expected_seq:
                return False
            _db["detected"] = detected
            return True

        async def _fake_append_history(_owner, _repo, **row):  # noqa: ANN001, ANN003, ANN202
            """Stand-in for append_history adding the row to the in-memory history."""
            _db["history"].append(row)

        async def _fake_get_decision(_owner, _repo):  # noqa: ANN001, ANN202
            """Stand-in for get_posture_decision reading the in-memory decision."""
            return _db["decision"]

        async def _fake_clear_decision(_owner, _repo):  # noqa: ANN001, ANN202
            """Stand-in for clear_posture_decision clearing the in-memory decision."""
            _db["decision"] = None

        _real_db = (session_store.get_session, repo_auth_settings.get_detected_auth,
                    repo_auth_settings.set_detected_auth, repo_auth_settings.append_history,
                    repo_auth_settings.get_posture_decision, repo_auth_settings.clear_posture_decision)
        (session_store.get_session, repo_auth_settings.get_detected_auth,
         repo_auth_settings.set_detected_auth, repo_auth_settings.append_history,
         repo_auth_settings.get_posture_decision, repo_auth_settings.clear_posture_decision) = (
            _fake_get_session, _fake_get_detected, _fake_set_detected, _fake_append_history,
            _fake_get_decision, _fake_clear_decision)
        # verify_tech_stack's posture hold (Task 12) reads the DB through graph.load_app_auth; scenarios
        # A-E pin the tech-stack merge, not the posture, so they see a settled one.
        _real_stored_posture = globals()["_stored_posture"]

        async def _settled_posture(_thread_id):  # noqa: ANN001, ANN202
            """Stand-in for _stored_posture that always reports a settled, enforced posture."""
            return {"posture": "enforce", "posture_reason": "stub: settled"}

        globals()["_stored_posture"] = _settled_posture

        # resolve_tech_stack_submission, scenario A: the CACHE-HIT path must ALSO merge (fix #1) --
        # this is exactly the "unedited canned catalog pick" case the extraction cache exists for, and
        # the bug this fix targets was this path silently shipping without the auth/config union.
        cached_stack = _full(
            summary="A small Node/Express API.",
            languages={"status": "present", "values": ["TypeScript"], "reason": ""},
            package_managers={"status": "present", "values": ["npm"], "reason": ""},
            auth_kind="none",
            config_inventory={"status": "absent", "values": [], "reason": "test fixture"},
        )
        real_extract_cache_get = _extract_cache_get
        real_inventory = config_inventory.scan

        async def _fake_inventory_entra(provider, thread_id, *, app_found):  # noqa: ANN001, ARG001
            """Stand-in for config_inventory.scan finding single-tenant Entra sign-in and its tenant id key."""
            return _det("entra", tenancy="single"), ["AzureAd:TenantId"]

        globals()["_extract_cache_get"] = lambda markdown: dict(cached_stack)
        config_inventory.scan = _fake_inventory_entra
        try:
            fake_provider_a = _FakeSandboxProvider()
            result_a = asyncio.run(
                resolve_tech_stack_submission(
                    "demo-thread-a", {"markdown": "# Tech Stack\n\nUnedited canned catalog pick."},
                    {"stages": {"tech-stack": {"draft": {}}}, "provider": "claude", "run_id": "demo-run-a"},
                    fake_provider_a,
                )
            )
        finally:
            globals()["_extract_cache_get"] = real_extract_cache_get
            config_inventory.scan = real_inventory

        assert isinstance(result_a, SubmitVerified) and result_a.verification.passed, result_a
        result_a = result_a.content
        assert result_a["auth_kind"] == "entra", "cache-hit path must merge the deterministic scan (fix #1)"
        assert result_a["config_inventory"] == {"status": "present", "values": ["AzureAd:TenantId"], "reason": ""}
        assert json.loads(fake_provider_a.files[TECH_STACK_APPROVED_JSON_PATH]) == result_a
        assert _db["detected"]["platform_scaffolded"] and _db["detected"]["kind"] == "entra", (
            "an approval on a repo with no source and no detection on record writes the locked Entra record (R28, R61, R114)"
        )
        assert _db["detected"]["seq"] == 1, "the first write is seq 1 (R55)"
        return _full, _langs, _roots, _det, genuinely_empty, _FakeExecResult, _db, _real_db, _fake_set_detected, _fake_clear_decision, _real_stored_posture, _FakeSandboxProvider
    return _demo_runnable_check_module_earns_rest()


def _demo_resolve_tech_stack_submission(_db, _full, _det, _FakeSandboxProvider, genuinely_empty, _fake_clear_decision, _fake_set_detected):
    """Self-check of resolve_tech_stack_submission's fresh extraction (merged, with the pure result
    cached) and total extraction failure (typed-absent fallback, failing verify as infra), the
    hydration repair and its empty-repo exception, and record_detected_auth's writes, decision clears
    and compare-and-swap retries; returns the sign-in fixtures and the clerk scan the next check
    reuses."""
    import asyncio
    assert _db["history"][0]["section"] == "detected_auth" and _db["history"][0]["changed_by"] == "platform"

    # resolve_tech_stack_submission, scenario B: the fresh-extraction path also merges, AND the
    # extraction cache stores the PURE extraction result (before the scan is unioned in) --
    # otherwise a later cache hit for a DIFFERENT repo/thread would ship THIS repo's own scan.
    fresh_extracted = _full(
        summary="A small Python service.",
        languages={"status": "present", "values": ["Python"], "reason": ""},
        package_managers={"status": "present", "values": ["pip"], "reason": ""},
        auth_kind="none",
        config_inventory={"status": "present", "values": ["FOO_KEY"], "reason": ""},
    )
    cache_put_calls: list[tuple[str, dict[str, Any]]] = []
    real_extract_cache_get = _extract_cache_get
    real_extract_cache_put = _extract_cache_put
    real_extract_tech_stack = globals()["_extract_tech_stack"]
    real_inventory = config_inventory.scan

    async def _fake_extract_b(thread_id, markdown, provider, chat_provider, run_id):  # noqa: ANN001, ARG001
        """Stand-in for _extract_tech_stack returning the scenario's fresh extraction."""
        return dict(fresh_extracted)

    async def _fake_inventory_custom(provider, thread_id, *, app_found):  # noqa: ANN001, ARG001
        """Stand-in for config_inventory.scan finding custom sign-in with one key."""
        return _det("custom"), ["BAR_KEY"]

    globals()["_extract_cache_get"] = lambda markdown: None
    globals()["_extract_cache_put"] = lambda markdown, tech_stack: cache_put_calls.append((markdown, dict(tech_stack)))
    globals()["_extract_tech_stack"] = _fake_extract_b
    config_inventory.scan = _fake_inventory_custom
    try:
        fake_provider_b = _FakeSandboxProvider()
        result_b = asyncio.run(
            resolve_tech_stack_submission(
                "demo-thread-b", {"markdown": "# Tech Stack\n\nFreshly typed description."},
                {"stages": {"tech-stack": {"draft": {}}}, "provider": "claude", "run_id": "demo-run-b"},
                fake_provider_b,
            )
        )
    finally:
        globals()["_extract_cache_get"] = real_extract_cache_get
        globals()["_extract_cache_put"] = real_extract_cache_put
        globals()["_extract_tech_stack"] = real_extract_tech_stack
        config_inventory.scan = real_inventory

    assert isinstance(result_b, SubmitVerified) and result_b.verification.passed, result_b
    result_b = result_b.content
    assert result_b["auth_kind"] == "entra", (
        "greenfield: the locked record scenario A wrote wins over this scan (display follows the server record)"
    )
    assert result_b["config_inventory"]["values"] == ["FOO_KEY", "BAR_KEY"], "union, existing keys first"
    assert len(cache_put_calls) == 1 and cache_put_calls[0][1] == fresh_extracted, (
        "the cache must store the PURE extraction, not the per-thread merged result"
    )

    # resolve_tech_stack_submission, scenario C: total extraction failure -> typed-absent fallback
    # (fix #2) still merges (fix #1) and records a ledger entry, and the human's approved markdown
    # is never lost.
    real_extract_cache_get = _extract_cache_get
    real_extract_tech_stack = globals()["_extract_tech_stack"]
    real_inventory = config_inventory.scan

    async def _raising_extract(thread_id, markdown, provider, chat_provider, run_id):  # noqa: ANN001, ARG001
        """Stand-in for _extract_tech_stack that always fails."""
        raise RuntimeError("simulated extraction failure")

    async def _fake_inventory_google(provider, thread_id, *, app_found):  # noqa: ANN001, ARG001
        """Stand-in for config_inventory.scan finding Google sign-in with one key."""
        return _det("google"), ["GOOG_KEY"]

    globals()["_extract_cache_get"] = lambda markdown: None
    globals()["_extract_tech_stack"] = _raising_extract
    config_inventory.scan = _fake_inventory_google
    try:
        fake_provider_c = _FakeSandboxProvider()
        markdown_c = "# Tech Stack\n\nWill fail to extract."
        result_c = asyncio.run(
            resolve_tech_stack_submission(
                "demo-thread-c", {"markdown": markdown_c},
                {"stages": {"tech-stack": {"draft": {}}}, "provider": "claude", "run_id": "demo-run-c"},
                fake_provider_c,
            )
        )
    finally:
        globals()["_extract_cache_get"] = real_extract_cache_get
        globals()["_extract_tech_stack"] = real_extract_tech_stack
        config_inventory.scan = real_inventory

    assert fake_provider_c.files[TECH_STACK_MD_PATH] == markdown_c, "the human's approved text must never be lost"
    # The typed-absent fallback now fails verify as infra: the gate escalates instead of approving,
    # and no approved sidecar is written for the next run to hydrate.
    assert isinstance(result_c, SubmitVerifyFailed), result_c
    assert result_c.verification.report.get("infra_error"), result_c.verification.report
    assert result_c.draft == {"markdown": markdown_c, "greenfield_stub": False}
    assert TECH_STACK_APPROVED_JSON_PATH not in fake_provider_c.files
    assert "extraction failed" in fake_provider_c.files.get(repo_files.LEDGER_PATH, ""), (
        "the extraction failure must be recorded in the ledger (fix #2)"
    )

    # hydrate_tech_stack_from_repo_file, scenario D: a sidecar carrying the extraction-failure
    # signature gets repaired via one retry against the markdown still on disk (fix #4), and the
    # repair result is itself persisted.
    markdown_d = "# Tech Stack\n\nOriginal human-approved markdown."
    bad_sidecar = _extraction_failed_tech_stack(markdown_d)
    repaired_stack = _full(
        summary="A Go microservice with no auth.",
        languages={"status": "present", "values": ["Go"], "reason": ""},
    )
    real_extract_tech_stack = globals()["_extract_tech_stack"]
    real_inventory = config_inventory.scan

    async def _fake_extract_repair(thread_id, markdown, provider, chat_provider, run_id):  # noqa: ANN001, ARG001
        """Stand-in for _extract_tech_stack used by the repair retry: asserts it reads the current
        markdown and returns the repaired stack."""
        assert markdown == markdown_d, "the repair retry must read the CURRENT tech-stack.md"
        return dict(repaired_stack)

    async def _fake_inventory_none(provider, thread_id, *, app_found):  # noqa: ANN001, ARG001
        """Stand-in for config_inventory.scan finding no sign-in and no keys."""
        return _det("none", status="no_auth"), []

    globals()["_extract_tech_stack"] = _fake_extract_repair
    config_inventory.scan = _fake_inventory_none
    try:
        fake_provider_d = _FakeSandboxProvider(files={
            TECH_STACK_APPROVED_JSON_PATH: json.dumps(bad_sidecar),
            TECH_STACK_MD_PATH: markdown_d,
        })
        hydrated_d = asyncio.run(
            hydrate_tech_stack_from_repo_file(
                "demo-thread-d", {"provider": "claude", "run_id": "demo-run-d"}, fake_provider_d
            )
        )
    finally:
        globals()["_extract_tech_stack"] = real_extract_tech_stack
        config_inventory.scan = real_inventory

    assert hydrated_d is not None and hydrated_d["summary"] == repaired_stack["summary"]
    assert json.loads(fake_provider_d.files[TECH_STACK_APPROVED_JSON_PATH])["summary"] == repaired_stack["summary"]

    # hydrate_tech_stack_from_repo_file, scenario E: a genuinely empty repo's sidecar must NOT be
    # repaired -- too loose a signature would fire a needless retry and could silently overwrite a
    # real "nothing found" verdict with a fabricated one.
    real_extract_tech_stack = globals()["_extract_tech_stack"]
    real_inventory = config_inventory.scan

    async def _fail_if_called(thread_id, markdown, provider, chat_provider, run_id):  # noqa: ANN001, ARG001
        """Stand-in for _extract_tech_stack that fails the self-check if hydration retries extraction."""
        raise AssertionError("hydrate must not retry extraction for a genuinely empty repo")

    async def _fake_inventory_none2(provider, thread_id, *, app_found):  # noqa: ANN001, ARG001
        """Stand-in for config_inventory.scan finding no sign-in and no keys."""
        return _det("none", status="no_auth"), []

    globals()["_extract_tech_stack"] = _fail_if_called
    config_inventory.scan = _fake_inventory_none2
    try:
        fake_provider_e = _FakeSandboxProvider(files={
            TECH_STACK_APPROVED_JSON_PATH: json.dumps(genuinely_empty),
            TECH_STACK_MD_PATH: "# Tech Stack\n\n(never read -- no repair should trigger)",
        })
        hydrated_e = asyncio.run(
            hydrate_tech_stack_from_repo_file(
                "demo-thread-e", {"provider": "claude", "run_id": "demo-run-e"}, fake_provider_e
            )
        )
    finally:
        globals()["_extract_tech_stack"] = real_extract_tech_stack
        config_inventory.scan = real_inventory

    assert hydrated_e is not None and hydrated_e["summary"] == genuinely_empty["summary"]

    # record_detected_auth: what a tech-stack approval writes (T1), through the in-memory DB. The
    # record's pure rules (seq, the lock, "same answer, no write") are access_policy.next_detected_auth's,
    # pinned in access_policy._demo (G2-08); these are the writes, history rows and clears around them.
    _clerk = _det("custom", evidence=[{"file": "middleware.ts", "signature": "clerkMiddleware"}])
    _moved = {**_clerk, "evidence": [{"file": "src/middleware.ts", "signature": "clerkMiddleware"}]}
    _entra = _det("entra", tenancy="single")
    _google = _det("google")

    _db.update(detected=None, history=[], decision=None)
    _clerk1 = {**_clerk, "seq": 1}
    assert asyncio.run(record_detected_auth("t-rec", _clerk, lock=False)) == _clerk1 == _db["detected"]
    assert _db["history"] == [{"changed_by": "platform", "section": "detected_auth", "before": None, "after": _clerk1}]
    assert asyncio.run(record_detected_auth("t-rec", {**_clerk, "detected_at": "later"}, lock=False)) == _clerk1
    assert len(_db["history"]) == 1, "an unchanged detection writes no history row"

    # R26: a decision belongs to the detection it was made for. Preserve was decided on one unknown;
    # a DIFFERENT unknown (a decoy, a failed read) clears it -- a "platform" history row -- and the
    # run is back to the default, enforce (P31).
    from . import access_policy as _ap

    _req = {"auth_mode": "required", "anonymous_routes": []}
    _unknown_a = {**_det("none", status="unknown", evidence=[{"file": "Program.cs", "signature": "AddCookie"}]), "seq": 2}
    _decided = {"posture": "preserve", "decided_by": "ada",
                "detected_fingerprint": config_inventory.detected_fingerprint(_unknown_a), "detection_seq": 2}
    _db.update(detected=_unknown_a, history=[], decision=_decided)
    asyncio.run(record_detected_auth("t-flap", _det("none", status="unknown"), lock=False))
    assert _db["detected"]["seq"] == 3 and _db["decision"] is None, "a decision never outlives the detection it was made for"
    def _demo_resolve_tech_stack_submission_rest():
        """Checks the detection history a posture reset writes, and that a moved file keeps a decision made for it."""
        assert [h["section"] for h in _db["history"]] == ["detected_auth", "posture_decision"], _db["history"]
        assert _db["history"][1] == {"changed_by": "platform", "section": "posture_decision", "before": _decided, "after": None}
        assert _ap.build_app_auth(_req, _db["detected"], _db["decision"], [], False, _ap.POLICY_VERSION)["posture"] == "enforce"
        # ...while a moved file (same signatures, same fingerprint, same seq) keeps a decision made for it.
        _clerk_decided = {"posture": "preserve", "decided_by": "ada",
                          "detected_fingerprint": config_inventory.detected_fingerprint(_clerk), "detection_seq": 5}
        _db.update(detected={**_clerk, "seq": 5}, history=[], decision=_clerk_decided)
        asyncio.run(record_detected_auth("t-moved", _moved, lock=False))
        assert _db["detected"] == {**_moved, "seq": 5}, _db["detected"]
        assert _db["decision"] == _clerk_decided and [h["section"] for h in _db["history"]] == ["detected_auth"]
        assert _ap.build_app_auth(_req, _db["detected"], _db["decision"], [], False, _ap.POLICY_VERSION)["posture"] == "preserve"

        # R55: X -> Y -> X with the clear lost both times (a failed statement, or an admin's decision
        # write racing in). The decision made for the first X is still in the row when detection flips
        # back -- same fingerprint as X -- and still doesn't apply: the X it was made for was write 5,
        # and this X is write 7.
        async def _clear_lost(_owner, _repo):  # noqa: ANN001, ANN202
            """Stand-in for clear_posture_decision whose clear is lost: it leaves the decision in place."""
            return None

        _db.update(detected={**_clerk, "seq": 5}, history=[], decision=_clerk_decided)
        repo_auth_settings.clear_posture_decision = _clear_lost
        try:
            asyncio.run(record_detected_auth("t-xyx", _entra, lock=False))   # X -> Y: write 6
            asyncio.run(record_detected_auth("t-xyx", _clerk, lock=False))   # Y -> X: write 7
        finally:
            repo_auth_settings.clear_posture_decision = _fake_clear_decision
        assert _db["detected"]["seq"] == 7 and _db["decision"] == _clerk_decided, "the stale decision is still stored"
        assert config_inventory.detected_fingerprint(_db["detected"]) == _clerk_decided["detected_fingerprint"]
        assert _ap.build_app_auth(_req, _db["detected"], _db["decision"], [], False, _ap.POLICY_VERSION)["posture"] == "enforce", (
            "a decision made for an earlier X never applies to a later X: back to the default")
        _db.update(decision=None)

        # R115: the seq write is a compare-and-swap. Another session's write landing between this one's
        # read and its write makes this write lose; it re-reads and recomputes once, so the seq stays
        # monotonic -- the other writer's Y is write 6 and this scan's Google is write 7, never a second
        # "write 6" that a decision made for the first one could match.
        _expected: list[int | None] = []

        async def _raced_once(_owner, _repo, detected, *, expected_seq):  # noqa: ANN001, ANN202
            """Stand-in for set_detected_auth whose first write races a concurrent writer that lands first;
        records each expected seq."""
            _expected.append(expected_seq)
            if len(_expected) == 1:
                _db["detected"] = {**_entra, "seq": 6}  # the concurrent writer lands first
            return await _fake_set_detected(_owner, _repo, detected, expected_seq=expected_seq)

        _db.update(detected={**_clerk, "seq": 5}, history=[], decision=None)
        repo_auth_settings.set_detected_auth = _raced_once
        try:
            _won = asyncio.run(record_detected_auth("t-race", _google, lock=False))
        finally:
            repo_auth_settings.set_detected_auth = _fake_set_detected
        assert _expected == [5, 6] and _won == {**_google, "seq": 7} == _db["detected"], (_expected, _won)
        assert _db["history"] == [{"changed_by": "platform", "section": "detected_auth",
                                   "before": {**_entra, "seq": 6}, "after": _won}], _db["history"]

        # ...and a writer that loses twice keeps the other writer's record: no write, no history row.
        async def _always_raced(_owner, _repo, detected, *, expected_seq):  # noqa: ANN001, ANN202, ARG001
            """Stand-in for set_detected_auth that loses every write to a concurrent writer."""
            _db["detected"] = {**_entra, "seq": int(_db["detected"]["seq"]) + 1}
            return False

        _db.update(detected={**_clerk, "seq": 5}, history=[], decision=None)
        repo_auth_settings.set_detected_auth = _always_raced
        try:
            _lost = asyncio.run(record_detected_auth("t-lost", _google, lock=False))
        finally:
            repo_auth_settings.set_detected_auth = _fake_set_detected
        assert _lost == {**_entra, "seq": 7} == _db["detected"] and _db["history"] == [], (_lost, _db["history"])

        # hydrate: a brownfield repo's FIRST tech-stack entry (no sidecar yet) records the detection, so the
        # gate shows posture + evidence before anyone submits; a greenfield one records nothing before approval.
        async def _fake_inventory_clerk(provider, thread_id, *, app_found):  # noqa: ANN001, ARG001
            """Stand-in for config_inventory.scan finding the clerk detection and no keys."""
            return _clerk, []

        real_scan = config_inventory.scan
        config_inventory.scan = _fake_inventory_clerk
        return _clerk, _clerk1, _req, _ap, _clerk_decided, real_scan, _fake_inventory_clerk
    return _demo_resolve_tech_stack_submission_rest()


def _demo_later_ticket_hydration_approval(real_scan, _real_db, _real_stored_posture, _clerk1, _full, _FakeSandboxProvider, _fake_inventory_clerk, _db, _req, _langs, _clerk_decided, _ap, _det, _clerk, _roots):
    """Self-check that a later ticket's hydration re-detects sign-in as its approval, of when an approval
    writes the lock (never on an empty or orphan branch of a repo with a detection), that a failed scan
    records unknown, of apply_stack_conventions' self-heal, and of the startability probe's setup;
    returns the probe fakes and saved originals the next check reuses."""
    import asyncio
    try:
        _brown = {"app_scan": {"candidates": [{"path": "web", "likely_class": "web"}]}, "provider": "claude", "run_id": "r"}
        _db.update(detected=None, history=[])
        assert asyncio.run(hydrate_tech_stack_from_repo_file("t-h1", {"provider": "claude", "run_id": "r"}, _FakeSandboxProvider())) is None
        assert _db["detected"] is None, "greenfield: nothing to detect before its first approval"
        assert asyncio.run(hydrate_tech_stack_from_repo_file("t-h2", _brown, _FakeSandboxProvider())) is None
        assert _db["detected"] == _clerk1, "brownfield first sight: recorded before the gate opens"
        # A later ticket: the hydration IS the approval -- re-detected, and the sidecar's own
        # (agent-writable) auth_kind is overwritten from the server record, never read back.
        _sidecar = _full(summary="A Next.js app.", auth_kind="entra", languages=_langs("TypeScript"))
        _fp = _FakeSandboxProvider(files={TECH_STACK_APPROVED_JSON_PATH: json.dumps(_sidecar)})
        _hydrated = asyncio.run(hydrate_tech_stack_from_repo_file("t-h3", _brown, _fp))
        assert _hydrated["auth_kind"] == "custom", _hydrated
        assert json.loads(_fp.files[TECH_STACK_APPROVED_JSON_PATH])["auth_kind"] == "custom"

        # R28/R61/R114: an approval (lock=True) locks only a repo with no source AND no detection
        # ever recorded. Unrecognised source -- app discovery's "no app" -- is detected like any repo,
        # an empty branch of a repo with a detection on record is scanned (never locked), and an
        # opening gate (no lock) never writes the lock.
        async def _source(_provider, _thread_id):  # noqa: ANN001, ANN202
            """Stand-in for repo_has_source: the repository has source."""
            return True

        async def _no_source(_provider, _thread_id):  # noqa: ANN001, ANN202
            """Stand-in for repo_has_source: the repository has no source."""
            return False

        real_has_source = config_inventory.repo_has_source
        try:
            config_inventory.repo_has_source = _source
            _db.update(detected=None, history=[])
            assert asyncio.run(_detect_and_record(_FakeSandboxProvider(), "t-go", greenfield=True, lock=True))[0] == _clerk1
            assert not _db["detected"]["platform_scaffolded"], "a repo with source is never locked"
            config_inventory.repo_has_source = _no_source
            _db.update(detected=None, history=[])
            _locked, _locked_keys = asyncio.run(_detect_and_record(_FakeSandboxProvider(), "t-empty", greenfield=True, lock=True))
            assert _locked["platform_scaffolded"] and _locked["seq"] == 1 and _locked_keys == [] and _db["detected"] == _locked
            # G6-02: an admin decided preserve for main's Clerk app; a session approves a stack on an
            # empty or orphan branch, whose scan says unknown. The branch's scan is recorded, never the
            # lock: the decision is voided like for any new detection (R26) and the run enforces by
            # default (P31: it is never held for an admin) -- nothing irreversible, nothing loosened.
            async def _empty_branch(provider, thread_id, *, app_found):  # noqa: ANN001, ARG001
                """Stand-in for config_inventory.scan on an empty branch: sign-in unknown, no keys."""
                return _det("none", status="unknown"), []

            _db.update(detected={**_clerk, "seq": 5}, history=[], decision=_clerk_decided)
            config_inventory.scan = _empty_branch
            _orphan, _ = asyncio.run(_detect_and_record(_FakeSandboxProvider(), "t-orphan", greenfield=True, lock=True))
            config_inventory.scan = _fake_inventory_clerk
            assert (_orphan["status"], _orphan["platform_scaffolded"], _orphan["seq"]) == ("unknown", False, 6), _orphan
            assert _db["decision"] is None and [h["section"] for h in _db["history"]] == ["detected_auth", "posture_decision"]
            _orphan_auth = _ap.build_app_auth(_req, _orphan, None, [], False, _ap.POLICY_VERSION)
            assert (_orphan_auth["posture"], _orphan_auth["locked_entra"], _orphan_auth["decidable"]) == (
                "enforce", False, True), ("R114: a lock never overwrites an established detection", _orphan_auth)
            _db.update(detected=None, history=[], decision=None)
            assert not asyncio.run(_detect_and_record(_FakeSandboxProvider(), "t-gate", greenfield=True))[0]["platform_scaffolded"]
        finally:
            config_inventory.repo_has_source = real_has_source

        # A scan that raises is recorded as unknown (enforced unless an admin opts out), never as "no sign-in".
        async def _scan_fails(provider, thread_id, *, app_found):  # noqa: ANN001, ARG001
            """Stand-in for config_inventory.scan that fails as a lost sandbox would."""
            raise RuntimeError("sandbox gone")

        config_inventory.scan = _scan_fails
        _db.update(detected=None, history=[])
        _failed, _failed_keys = asyncio.run(_detect_and_record(_FakeSandboxProvider(), "t-fail", greenfield=False))
        assert _failed["status"] == "unknown" and _failed_keys == [] and _db["detected"] == _failed, _failed
    finally:
        config_inventory.scan = real_scan
        (session_store.get_session, repo_auth_settings.get_detected_auth,
         repo_auth_settings.set_detected_auth, repo_auth_settings.append_history,
         repo_auth_settings.get_posture_decision, repo_auth_settings.clear_posture_decision) = _real_db
        globals()["_stored_posture"] = _real_stored_posture

    # apply_stack_conventions, scenario F: conventions_applied self-heals on every run (fix #3),
    # including a hydration/resume short-circuit that hands this hook a checkpointed `tech_stack`
    # -- the fix reads/writes TECH_STACK_APPROVED_JSON_PATH on disk, not that argument, precisely
    # so it can't persist stale content over whatever's actually there.
    tech_stack_f = _full(languages=_langs("Python"), convention_roots=_roots(python=""))
    fake_provider_f = _FakeSandboxProvider(files={TECH_STACK_APPROVED_JSON_PATH: json.dumps(tech_stack_f)})
    asyncio.run(apply_stack_conventions("demo-thread-f", tech_stack_f, {}, fake_provider_f))
    on_disk_f = json.loads(fake_provider_f.files[TECH_STACK_APPROVED_JSON_PATH])
    assert on_disk_f["conventions_applied"] == ["python"], "fix #3: conventions_applied must self-heal"
    assert "ruff.toml" in fake_provider_f.files and "mypy.ini" in fake_provider_f.files

    # probe_tech_stack_startability, scenario G (B2 -- tech-stack startability pivot): dedups
    # candidates by path, skips any with no start_command entirely (never counted as a boot
    # failure -- same filter e2e_run_node itself applies before booting), and reports the FIRST
    # failing candidate's reason while still recording every probed candidate's own result.
    # Local import: e2e_nodes.py imports FROM this module at load time (see
    # probe_tech_stack_startability's own docstring), same reason that function imports it lazily.
    from . import e2e_nodes as _e2e_nodes_g

    real_probe_candidate_boot = _e2e_nodes_g.probe_candidate_boot
    boot_calls: list[str] = []
    platform_envs: list[dict[str, str] | None] = []
    repos: list[tuple[str, str]] = []

    async def _fake_probe_candidate_boot(  # noqa: ANN001, ARG001
        provider, thread_id, candidate, *, timeout_seconds, owner, repo, platform_env=None,
    ):
        """Stand-in for probe_candidate_boot recording each probed path and platform env: apps/api fails
        to boot, any other candidate boots with its start command on port 4000."""
        path = candidate.get("path")
        boot_calls.append(path)
        platform_envs.append(platform_env)
        repos.append((owner, repo))
        if path == "apps/api":
            return False, f"{path} never answered", None, None
        return True, None, f"cd {path} && {candidate.get('start_command')}", 4000

    # R128: CI runs this self-check with no database -- the probe's best-effort session/config
    # lookup finds no session row instead of opening a real database pool.
    async def _no_session(_thread_id):  # noqa: ANN001, ANN202
        """Stand-in for get_session finding no session row."""
        return None

    real_get_session = session_store.get_session
    _e2e_nodes_g.probe_candidate_boot, session_store.get_session = _fake_probe_candidate_boot, _no_session
    from unittest.mock import AsyncMock as _AsyncMock
    from unittest.mock import patch as _patch_g

    from . import app_config as _app_config_g
    from . import config_inventory as _config_inventory_g

    # The startup hold's inputs (spec Goal 8): this repo's env as the probe's boot gets it, and the
    # static config-store signature -- nothing required blank, no store, unless a scenario says so.
    _env_patch = _patch_g.object(_app_config_g, "prepare_app_env", _AsyncMock(return_value=_app_config_g.AppEnv({}, {}, set(), set())))
    _store_patch = _patch_g.object(_config_inventory_g, "repo_uses_config_store", _AsyncMock(return_value=False))
    _env_patch.start()
    _store_patch.start()
    return real_probe_candidate_boot, boot_calls, platform_envs, repos, real_get_session, _env_patch, _store_patch


def _demo_candidate_has_start_command(platform_envs, repos, boot_calls, real_probe_candidate_boot, real_get_session, _env_patch, _store_patch, _full, _langs, _roots):
    """Self-check of probe_tech_stack_startability (no start command, dedup and order, the proven command
    and port, the startup config hold and the config-store hold) and of grade_tech_stack's blocking,
    advisory and infra split; returns the stack fixtures and grades the next check reuses."""
    import asyncio
    from unittest.mock import AsyncMock as _AsyncMock
    from unittest.mock import patch as _patch_g

    from . import app_config as _app_config_g
    from . import config_inventory as _config_inventory_g
    from . import e2e_nodes as _e2e_nodes_g
    try:
        # No candidate has a start_command at all -> not startable, nothing probed.
        result_none = asyncio.run(probe_tech_stack_startability(None, "demo-thread-g", [
            {"path": "apps/lib", "likely_class": "library"},
        ]))
        assert result_none == {
            "startable": False,
            "not_startable_reason": "no start command could be inferred for any discovered application",
            "boot_evidence": [],
        }
        assert boot_calls == []

        # Two marker-file duplicates for apps/web (dedup by path), apps/api (fails), apps/lib with
        # no start_command (skipped, never probed, never counted as a failure).
        candidates_g = [
            {"path": "apps/web", "start_command": "npm run dev", "likely_class": "web"},
            {"path": "apps/web", "start_command": "npm run dev", "likely_class": "web"},
            {"path": "apps/api", "start_command": "dotnet run", "likely_class": "api"},
            {"path": "apps/lib", "likely_class": "library"},
        ]
        result_g = asyncio.run(probe_tech_stack_startability(None, "demo-thread-g", candidates_g))
        # Sorted by path before probing (deterministic "first failure" regardless of scan order):
        # "apps/api" precedes "apps/web" alphabetically.
        assert boot_calls == ["apps/api", "apps/web"], "must dedup by path, sort, and skip no-start_command candidates"
        assert result_g["startable"] is False
        assert result_g["not_startable_reason"] == "apps/api never answered"
        assert [e["path"] for e in result_g["boot_evidence"]] == ["apps/api", "apps/web"]
        assert result_g["boot_evidence"][0]["started"] is False and result_g["boot_evidence"][1]["started"] is True
        def _demo_candidate_has_start_command_rest():
            """Task 6 synergy: a failed candidate's start_command/port must be None (nothing was proven to
            work), while a started one carries the exact, already port-bound command/port that
            probe_candidate_boot just proved boots -- not the candidate's bare, unrunnable guess."""
            # Task 6 synergy: a failed candidate's start_command/port must be None (nothing was proven
            # to work), while a started one carries the exact, already port-bound command/port that
            # probe_candidate_boot just proved boots -- not the candidate's bare, unrunnable guess.
            assert result_g["boot_evidence"][0]["start_command"] is None and result_g["boot_evidence"][0]["port"] is None
            assert result_g["boot_evidence"][1]["start_command"] == "cd apps/web && npm run dev"
            assert result_g["boot_evidence"][1]["port"] == 4000
            # Placeholder Entra identity values ride the platform half (user AzureAd* values are stripped
            # at write_env_file), so a brownfield Entra app that reads them at startup still boots.
            assert platform_envs and all(
                set(p or {}) == {"AzureAd__Instance", "AzureAd__TenantId", "AzureAd__ClientId", "AzureAd__ClientSecret", "AzureAd__Audience"}
                for p in platform_envs
            ), platform_envs
            # No session row (here, no DB): no repo to read a config list for -- the boot gets the
            # platform's values only (app_config.prepare_app_env, inside probe_candidate_boot).
            assert repos == [("", ""), ("", "")], repos

            # Every candidate boots -> startable, no reason. The session's repo names the config list
            # every candidate's boot gets.
            boot_calls.clear()
            repos.clear()

            async def _session(_thread_id):  # noqa: ANN001, ANN202
                """Stand-in for get_session: a row naming the repository acme/shop."""
                return {"owner": "acme", "repo": "shop"}

            session_store.get_session = _session
            result_g2 = asyncio.run(probe_tech_stack_startability(
                None, "demo-thread-g2", [{"path": "apps/web", "start_command": "npm run dev"}]
            ))
            assert repos == [("acme", "shop")], repos
            assert result_g2 == {
                "startable": True, "not_startable_reason": None,
                "boot_evidence": [{
                    "candidate": "apps/web", "path": "apps/web", "started": True, "reason": None,
                    "start_command": "cd apps/web && npm run dev", "port": 4000,
                }],
            }

            # Spec Goal 8, the hold before the tech-stack probe: a required-at-startup setting still blank
            # after the probe's platform values boots nothing and records no startability -- only the hold
            # (grade_tech_stack's blocking check below), so the person fills it in and submits again.
            boot_calls.clear()
            with _patch_g.object(_app_config_g, "prepare_app_env",
                                 _AsyncMock(return_value=_app_config_g.AppEnv({}, {}, {"MAIL_HOST"}, {"MAIL_HOST"}))):
                held_g = asyncio.run(probe_tech_stack_startability(None, "demo-thread-g3", candidates_g))
            assert boot_calls == [] and set(held_g) == {"config_hold"} and "MAIL_HOST" in held_g["config_hold"], held_g
            # I5: a boot that failed in an app carrying a config-store signature holds at the FIRST submit,
            # naming the store, and hands back the list's stored state (store_hold); a re-submit with no
            # config change since that hold goes on, the app recorded not startable for the store's reason;
            # a changed list -- or one whose state can't be read ("") -- holds again. Never error text.
            store_reason = "config store is unreachable in the sandbox"
            with _patch_g.object(_config_inventory_g, "repo_uses_config_store", _AsyncMock(return_value=True)), \
                    _patch_g.object(_app_config_g, "config_fingerprint", _AsyncMock(return_value="fp1")):
                store_g = asyncio.run(probe_tech_stack_startability(None, "demo-thread-g4", candidates_g))
                again_g = asyncio.run(probe_tech_stack_startability(None, "demo-thread-g4", candidates_g, store_held="fp1"))
                changed_g = asyncio.run(probe_tech_stack_startability(None, "demo-thread-g4", candidates_g, store_held="fp0"))
                all_up = asyncio.run(probe_tech_stack_startability(None, "demo-thread-g5", [candidates_g[0]], store_held="fp0"))
            assert set(store_g) == {"config_hold", "store_hold"} and store_g["store_hold"] == "fp1", store_g
            assert store_reason in store_g["config_hold"], store_g
            assert (again_g["startable"], set(again_g)) == (False, {"startable", "not_startable_reason", "boot_evidence"}), again_g
            assert store_reason in again_g["not_startable_reason"] and [e["path"] for e in again_g["boot_evidence"]] == ["apps/api", "apps/web"]
            assert set(changed_g) == {"config_hold", "store_hold"}, changed_g
            assert all_up["startable"] is True and "config_hold" not in all_up, "a store app that booted holds nothing"
            with _patch_g.object(_config_inventory_g, "repo_uses_config_store", _AsyncMock(return_value=True)), \
                    _patch_g.object(_app_config_g, "config_fingerprint", _AsyncMock(return_value="")):
                unread_g = asyncio.run(probe_tech_stack_startability(None, "demo-thread-g4", candidates_g, store_held=""))
            assert "config_hold" in unread_g, "an unreadable list state never reads as unchanged"
        _demo_candidate_has_start_command_rest()
    finally:
        _env_patch.stop()
        _store_patch.stop()
        _e2e_nodes_g.probe_candidate_boot, session_store.get_session = real_probe_candidate_boot, real_get_session

    # I5 through the submit: the first submit's store hold keeps the list's stored state in the failed
    # submit's draft; the next submit hands it back to the probe, which then goes on (not startable).
    import sys as _sys_s
    from types import SimpleNamespace as _NS

    _me = _sys_s.modules[__name__]
    store_probes: list[str | None] = []

    async def _store_probe(_p, _t, _c, *, store_held=None):  # noqa: ANN001, ANN202
        """Stand-in for the config-store probe recording the stored state it is handed: none holds with
        the store's state, a handed-back one records the app not startable."""
        store_probes.append(store_held)
        if store_held is None:
            return {"config_hold": "The app's own config store is unreachable in the sandbox.", "store_hold": "fp1"}
        return {"startable": False, "not_startable_reason": "The app's own config store is unreachable in the sandbox.",
                "boot_evidence": []}

    verdicts_s = iter([_NS(passed=False), _NS(passed=True)])
    with _patch_g.object(_me, "_detect_and_record", _AsyncMock(return_value=(None, []))), \
            _patch_g.object(_me, "_merge_config_signals", lambda ts, _d, _k: (dict(ts), False)), \
            _patch_g.object(_me, "probe_tech_stack_startability", _store_probe), \
            _patch_g.object(_me, "verify_tech_stack", _AsyncMock(side_effect=lambda *_a, **_k: next(verdicts_s))), \
            _patch_g.object(tech_stack_signals, "is_greenfield_repo", lambda _s: False), \
            _patch_g.object(repo_files, "write_repo_file", _AsyncMock()), _patch_g.object(git_ops, "commit_paths", _AsyncMock()):
        state_s = {"stages": {"tech-stack": {"draft": {"markdown": "# m", "greenfield_stub": False}}}}
        first_s = asyncio.run(_settle_tech_stack("t-store", {}, None, state_s, "# m"))
        assert isinstance(first_s, SubmitVerifyFailed), first_s
        assert first_s.draft == {"markdown": "# m", "greenfield_stub": False, "store_hold": "fp1"}, first_s.draft
        state_s["stages"]["tech-stack"]["draft"] = first_s.draft
        second_s = asyncio.run(_settle_tech_stack("t-store", {}, None, state_s, "# m"))
    assert isinstance(second_s, SubmitVerified) and second_s.content["startable"] is False, second_s
    assert "store_hold" not in second_s.content and store_probes == [None, "fp1"], (second_s.content, store_probes)

    # grade_tech_stack (tech-stack after_submit gate): blocking vs advisory vs infra split.
    full_toolchain = {"image": "img", "tools": {"node": "ok"}, "available": {"npm": True}}
    valid_stack = _full(
        languages=_langs("TypeScript"), package_managers=_langs("npm"), testing_frameworks=_langs("vitest"),
        convention_roots=_roots(node="apps/web"),
    )
    graded = grade_tech_stack(valid_stack, full_toolchain, brownfield=False)
    statuses = {r["id"]: r["status"] for r in graded.report["checks"]}
    assert graded.passed and graded.feedback == "" and "infra_error" not in graded.report, graded
    assert set(statuses) == {c.id for c in TECH_STACK_CHECKS}, statuses
    assert statuses["tech_stack.startability"] == "skipped"
    assert not any(r.get("uncatalogued") for r in graded.report["checks"])
    # A new repo has declared no tools yet: empty `tools` is normal, not a heads-up.
    fresh = grade_tech_stack(valid_stack, {**full_toolchain, "tools": {}}, brownfield=False)
    return full_toolchain, valid_stack, graded, fresh


def _demo_probe_s_config_hold(fresh, full_toolchain, valid_stack, _langs, _roots, _full, graded):
    """Self-check of grade_tech_stack's language check, the probe's config hold blocking a submit, the
    run's start point captured once per run_id, and the posture checks (an undecided unknown enforces,
    the rollout acknowledgment holds approval); returns the owed-acknowledgment grade the next check
    reuses."""
    assert {r["id"]: r["status"] for r in fresh.report["checks"]}["tech_stack.toolchain"] == "passed"

    no_langs = grade_tech_stack({**valid_stack, "languages": _langs()}, full_toolchain, brownfield=False)
    no_langs_status = {r["id"]: r["status"] for r in no_langs.report["checks"]}
    assert not no_langs.passed and no_langs_status["tech_stack.languages"] == "failed"
    assert "Languages detected" in no_langs.feedback and "infra_error" not in no_langs.report

    advisory_only = grade_tech_stack(
        {**valid_stack, "testing_frameworks": _langs(), "convention_roots": _roots(node="../x")}, {}, brownfield=True,
    )
    adv_status = {r["id"]: r["status"] for r in advisory_only.report["checks"]}
    assert advisory_only.passed, advisory_only.feedback
    assert adv_status["tech_stack.testing_frameworks"] == "advisory"
    assert adv_status["tech_stack.toolchain"] == "advisory" and adv_status["tech_stack.startability"] == "advisory"
    assert adv_status["tech_stack.convention_roots"] == "advisory"
    assert _unsafe_convention_roots(_full(convention_roots=[])) == []  # missing is not unsafe

    booted = grade_tech_stack({**valid_stack, "startable": False, "not_startable_reason": "port closed"}, full_toolchain, brownfield=True)
    assert {r["id"]: r["status"] for r in booted.report["checks"]}["tech_stack.startability"] == "passed"
    assert {r["id"]: r["status"] for r in booted.report["checks"]}[TS_CONFIG_STARTUP.id] == "passed"
    # The probe's config hold blocks the submit (no approved sidecar is written), naming the settings.
    held_stack = grade_tech_stack({**valid_stack, "config_hold": "The app can't start until these settings have values: MAIL_HOST."},
                                  full_toolchain, brownfield=True)
    held_row = next(r for r in held_stack.report["checks"] if r["id"] == TS_CONFIG_STARTUP.id)
    def _demo_probe_s_config_hold_rest():
        """Checks a config hold fails the stack check for a person (never infra), then the extraction-failure and schema cases."""
        assert not held_stack.passed and held_row["status"] == "failed" and "MAIL_HOST" in held_row["detail"], held_row
        assert "infra_error" not in held_stack.report, "a person fills it in -- never an infra escalation"

        infra = grade_tech_stack(_extraction_failed_tech_stack("# Tech Stack\n\nx"), full_toolchain, brownfield=False)
        infra_status = {r["id"]: r["status"] for r in infra.report["checks"]}
        assert not infra.passed and infra.report.get("infra_error") and infra_status["tech_stack.extraction"] == "infra"

        assert not grade_tech_stack({"summary": 1}, full_toolchain, brownfield=False).passed  # schema + blocking fails

        # The run's start point is captured once per run_id: a resume or a UI targeted fix (same run_id,
        # back through scaffold) keeps it, so Change, hours saved and report_fix's pre-run freeze count
        # from the run's real start; a new run captures HEAD again, and so does a run whose capture failed.
        first = run_baseline({"run_id": "r1"}, "start0")
        assert first == {"run_baseline_commit": "start0", "run_baseline_run_id": "r1"}, first
        assert run_baseline({"run_id": "r1", **first}, "after1") == first, "a resume keeps the run's start"
        assert run_baseline({"run_id": "r2", **first}, "after1") == {"run_baseline_commit": "after1", "run_baseline_run_id": "r2"}
        assert run_baseline({"run_id": "r1", **first, "run_baseline_commit": None}, "after1")["run_baseline_commit"] == "after1"
        assert run_baseline({"run_id": "r1", "run_baseline_commit": "old0"}, "after1")["run_baseline_commit"] == "after1", (
            "a value with no run stamp predates stamping: captured again, as before")

        # tech_stack.posture_decided (R13): P31 -- a sign-in the scan couldn't tell, with no admin decision,
        # enforces by default and never holds the stack for an admin.
        undecided = grade_tech_stack(valid_stack, full_toolchain, brownfield=True, posture={
            "posture": "enforce", "decidable": True, "posture_reason": "The platform couldn't tell how this app signs users in"})
        assert undecided.passed and {r["id"]: r["status"] for r in undecided.report["checks"]}["tech_stack.posture_decided"] == "passed"
        ok_rows = {r["id"]: r["status"] for r in grade_tech_stack(
            valid_stack, full_toolchain, brownfield=False, posture={"posture": "enforce", "decidable": False, "posture_reason": "r"}
        ).report["checks"]}
        assert ok_rows["tech_stack.posture_decided"] == "passed"
        assert {r["id"]: r["status"] for r in graded.report["checks"]}["tech_stack.posture_decided"] == "skipped"
        # R37: the one-time rollout acknowledgment holds approval -- so a later ticket's hydration
        # re-opens the gate once instead of starting enforcement silently.
        owed = grade_tech_stack(valid_stack, full_toolchain, brownfield=True,
                                posture={"posture": "enforce", "posture_reason": "r", "ack_needed": True})
        owed_rows = {r["id"]: r for r in owed.report["checks"]}
        return owed, owed_rows
    return _demo_probe_s_config_hold_rest()


def _demo_r96_posture_couldn_t(owed_rows, owed, valid_stack, full_toolchain, _FakeExecResult):
    """Self-check that an unreadable posture is an infra verdict, of posture_payload, _stored_posture and
    stored_posture_payload, that the gate never scans or records a greenfield repo with no source and
    no detection, that the brownfield pre-scan runs as agent:verify, and that a greenfield catalog pick
    lands in the approved stack by its heading."""
    import asyncio
    assert owed_rows["tech_stack.posture_decided"]["status"] == "failed" and "infra_error" not in owed.report, owed_rows
    assert not owed.passed and "acknowledge" in owed.feedback, owed.feedback
    # R96: a posture that couldn't be read is an infra verdict (make_route_after_gate escalates it as a
    # resumable infra failure) -- never a failed check that uses up the human's submit attempts.
    unread = grade_tech_stack(valid_stack, full_toolchain, brownfield=True, posture={"error": "LookupError: db down"})
    unread_rows = {r["id"]: r for r in unread.report["checks"]}
    assert not unread.passed and unread_rows["tech_stack.posture_decided"]["status"] == "infra", unread_rows
    assert "db down" in unread.report["infra_error"], unread.report

    # posture_payload (contract C8): what the run would seed (P31: enforce until an admin opts out),
    # whether an admin may decide, its evidence, roles in code the catalog lacks, and the one-time
    # acknowledgment.
    from . import access_policy as _ap

    clerk = {"status": "detected", "kind": "custom", "tenancy": None, "platform_scaffolded": False,
             "evidence": [{"file": "middleware.ts", "signature": "clerkMiddleware"}], "detected_at": "2026-10-06T00:00:00Z"}
    no_auth = {**clerk, "status": "no_auth", "kind": "none", "evidence": []}
    catalog = [{"value": "admin", "display_name": "Admin", "description": ""}]

    def _app_auth(detected, decision=None, roles=catalog):  # noqa: ANN001, ANN202
        """The app_auth record built from a detection and decision under required sign-in and the current
        policy version."""
        return _ap.build_app_auth({"auth_mode": "required", "anonymous_routes": []}, detected, decision, roles,
                                  False, _ap.POLICY_VERSION)

    first_sight = posture_payload(_app_auth(clerk), None, ["Admin", "viewer", "not a role!"], owner="o", repo="r")
    assert (first_sight["posture"], first_sight["decidable"]) == ("enforce", True), first_sight
    assert "needs_admin" not in first_sight and "proposed_posture" not in first_sight, first_sight
    assert first_sight["ack_needed"], "P31: it runs enforce, so the one-time acknowledgment is owed like any run"
    assert posture_payload(_app_auth(clerk, {"posture": "preserve", "decided_by": "ada", "detection_seq": None,
                                             "detected_fingerprint": config_inventory.detected_fingerprint(clerk)}),
                           None, [], owner="o", repo="r")["posture"] == "preserve", "an admin's opt-out"
    assert first_sight["evidence"] == clerk["evidence"] and first_sight["detected_roles"] == ["viewer"], first_sight
    assert (first_sight["owner"], first_sight["repo"], first_sight["roles"]) == ("o", "r", catalog)
    assert first_sight["detected_fingerprint"] == config_inventory.detected_fingerprint(clerk), "R27: what the admin decides"
    plain = posture_payload(_app_auth(no_auth, roles=[]), None, [], owner="o", repo="r")
    assert plain["posture"] == "enforce" and not plain["decidable"] and plain["ack_needed"], plain
    def _demo_r96_posture_couldn_t_rest():
        """Checks the posture payload's acknowledgement rules and the scaffolded lock, then _stored_posture's resolution."""
        current_ack = {"acknowledged_by": "a", "acknowledged_at": "t", "policy_version": _ap.POLICY_VERSION}
        assert not posture_payload(_app_auth(no_auth), current_ack, [], owner="o", repo="r")["ack_needed"]
        assert posture_payload(_app_auth(no_auth), {**current_ack, "policy_version": "0"}, [], owner="o", repo="r")["ack_needed"], (
            "a new policy version asks again")
        scaffolded = posture_payload(_app_auth(config_inventory.platform_scaffolded_auth()), None, [], owner="o", repo="r")
        assert scaffolded["locked_entra"] and not scaffolded["ack_needed"] and not scaffolded["decidable"]

        # _stored_posture: what graph.load_app_auth resolves from what is STORED (T1), plus whether the
        # one-time acknowledgment is owed (R37); unreadable -> {"error"} (an infra verdict, R96).
        # stored_posture_payload: the review's posture object from the same reads, no scan (R40).
        from unittest.mock import patch

        from . import graph as _graph

        async def _repo(_tid):  # noqa: ANN001, ANN202
            """Stand-in for _session_repo: the repository o/r."""
            return "o", "r"

        async def _load(_tid, _owner, _repo_name, *, policy_version, snapshot=None):  # noqa: ANN001, ANN202
            """Stand-in for load_app_auth: the clerk detection."""
            return _app_auth(clerk)

        async def _load_plain(_tid, _owner, _repo_name, *, policy_version, snapshot=None):  # noqa: ANN001, ANN202
            """Stand-in for load_app_auth: no sign-in and no roles."""
            return _app_auth(no_auth, roles=[])

        async def _no_ack(_owner, _repo_name):  # noqa: ANN001, ANN202
            """Stand-in for get_posture_ack: no acknowledgment recorded."""
            return None

        async def _no_row(_tid):  # noqa: ANN001, ANN202
            """Stand-in for get_session that finds no session row (raises LookupError)."""
            raise LookupError("no session row for thread t")

        with (
            patch.object(_graph, "_session_repo", _repo), patch.object(_graph, "load_app_auth", _load),
            patch.object(repo_auth_settings, "get_posture_ack", _no_ack),
        ):
            undecided_clerk = asyncio.run(_stored_posture("t"))
            assert (undecided_clerk["posture"], undecided_clerk["decidable"]) == ("enforce", True), (
                "P31: an undecided Clerk app enforces by default; only the acknowledgment holds the gate", undecided_clerk)
            assert asyncio.run(stored_posture_payload("t", ["viewer"]))["detected_roles"] == ["viewer"]
        with (
            patch.object(_graph, "_session_repo", _repo), patch.object(_graph, "load_app_auth", _load_plain),
            patch.object(repo_auth_settings, "get_posture_ack", _no_ack),
        ):
            stored = asyncio.run(_stored_posture("t"))
            assert stored["posture"] == "enforce" and stored["ack_needed"], "R37: an unacknowledged repo holds the gate once"
        with patch.object(_graph, "_session_repo", _no_row), patch.object(logger, "disabled", True):  # expected warnings
            down = asyncio.run(_stored_posture("t"))
            assert "no session row" in down["error"] and "posture" not in down, down
            assert "no session row" in asyncio.run(stored_posture_payload("t", []))["error"]

        # R61/R114: a greenfield repo with no source AND no detection ever recorded is never scanned or
        # recorded at the gate; the review previews what its approval writes (the platform's locked
        # Entra) -- no admin, no acknowledgment. Those are exactly the lock's two conditions (Task 4), so
        # an empty branch of a repository that already has a detection -- or one whose detection can't
        # be read (fail closed) -- is scanned like any other: its approval never writes the lock.
        class _EmptyRepo:
            """Sandbox stand-in for a repository with no source: every exec records its command and prints
        nothing."""
            def __init__(self) -> None:
                """Starts with no recorded commands."""
                self.commands: list[str] = []

            async def exec_in_sandbox(self, _thread_id: str, command: str, *, timeout_seconds: float | None = None,
                                      trusted: bool = False, **_kw: object) -> Any:
                """Records the command and succeeds with no output."""
                self.commands.append(command)
                return _FakeExecResult(0)  # the source find (and the role grep) print nothing: no source at all

        scans: list[str] = []

        async def _record_scan(_provider, thread_id, *, greenfield, lock=False):  # noqa: ANN001, ANN202
            """Stand-in for _detect_and_record that records the scanned thread; asserts the gate scans as
        greenfield and never writes the lock."""
            assert greenfield and not lock, "R28: the gate never writes the lock"
            scans.append(thread_id)
            return {}, []

        async def _load_unknown(_tid, _owner, _repo_name, *, policy_version, snapshot=None):  # noqa: ANN001, ANN202
            """Stand-in for load_app_auth: an unknown detection with no evidence."""
            return _app_auth({**clerk, "status": "unknown", "kind": "none", "evidence": []})

        async def _detection_on_record(_owner, _repo_name):  # noqa: ANN001, ANN202
            """Stand-in for get_detected_auth: the clerk detection is on record."""
            return clerk

        async def _detection_unreadable(_owner, _repo_name):  # noqa: ANN001, ANN202
            """Stand-in for get_detected_auth that fails as an unavailable database would."""
            raise RuntimeError("db down")

        empty_repo = _EmptyRepo()
        greenfield_gate = {"stages": {"tech-stack": {"draft": {"markdown": "# stub", "greenfield_stub": True}}}}
        _real_detect = globals()["_detect_and_record"]
        globals()["_detect_and_record"] = _record_scan
        try:
            with (
                patch.object(_graph, "_session_repo", _repo), patch.object(_graph, "load_app_auth", _load_unknown),
                patch.object(repo_auth_settings, "get_posture_ack", _no_ack),
            ):
                with patch.object(repo_auth_settings, "get_detected_auth", _no_ack):  # nothing on record
                    preview = asyncio.run(tech_stack_posture_extra("t", greenfield_gate, empty_repo))["posture"]
                assert scans == [] and empty_repo.commands == [config_inventory._source_command()], (
                    "only the source check ran: no scan, no role grep", scans, empty_repo.commands)
                for stored_read in (_detection_on_record, _detection_unreadable):
                    branch_repo = _EmptyRepo()
                    with patch.object(repo_auth_settings, "get_detected_auth", stored_read), patch.object(logger, "disabled", True):
                        scanned =asyncio.run(tech_stack_posture_extra("t", greenfield_gate, branch_repo))["posture"]
                    assert "preview_lock" not in scanned and (scanned["posture"], scanned["decidable"], scanned["locked_entra"]) == (
                        "enforce", True, False), (stored_read.__name__, scanned)
                    assert branch_repo.commands == [config_inventory._source_command(), config_inventory._role_grep_command()], (
                        stored_read.__name__, branch_repo.commands)
                assert scans == ["t", "t"], "R114: an existing repo's empty branch is scanned, never previewed as the lock"
        finally:
            globals()["_detect_and_record"] = _real_detect
        assert (preview["posture"], preview["decidable"], preview["ack_needed"]) == ("enforce", False, False), preview
        assert preview["locked_entra"] and preview["preview_lock"] and preview["detected_roles"] == [], preview

        # Auth Phase 3a (R5): the brownfield pre-scan's find and its file reads run as agent:verify.
        class _ScanRecorder:
            """Sandbox stand-in recording each command's first word and runs_as, answering a find with one
        schema file and any read with its SQL."""
            def __init__(self) -> None:
                """Starts with no recorded commands."""
                self.seen: list[tuple[str, Any]] = []

            async def exec_in_sandbox(self, _thread_id: str, command: str, **kw: object) -> Any:
                """Records the command's first word and runs_as, then answers the find or the read."""
                self.seen.append((command.split(" ", 1)[0], kw.get("runs_as")))
                return _FakeExecResult(0, "./db/schema.sql" if command.startswith("find ") else "CREATE TABLE t (id int);")

        scan_rec = _ScanRecorder()
        with patch.object(sandbox_registry, "get", lambda _t: object()), patch(f"{__name__}.get_sandbox_provider", lambda: scan_rec):
            context = asyncio.run(brownfield_baseline_context_node({}, {"configurable": {"thread_id": "t"}}))  # type: ignore[arg-type]
        assert scan_rec.seen == [("find", "agent:verify"), ("cat", "agent:verify")], scan_rec.seen
        assert "CREATE TABLE" in context["brownfield_context"], context

        # A greenfield catalog pick lands in the approved tech stack by its heading (the UI signal's input).
        from .app_discovery import load_stack_catalog

        _pick = load_stack_catalog()[0]
        assert _with_catalog_stack({"summary": "s"}, _pick["markdown"]) == {"summary": "s", "catalog_stack": _pick["id"]}
        assert _with_catalog_stack({"summary": "s"}, "# My own stack\n") == {"summary": "s"}

        _demo_materialize_design(_FakeExecResult)

        print("preflight_nodes self-check: ok")
    _demo_r96_posture_couldn_t_rest()


def _demo() -> None:
    """`cd agent && uv run python -m src.preflight_nodes`. CI's demo loop runs it (R128): every
    sandbox and database call below goes through an in-memory fake."""
    _full, _langs, _roots, _det, genuinely_empty, _FakeExecResult, _db, _real_db, _fake_set_detected, _fake_clear_decision, _real_stored_posture, _FakeSandboxProvider = _demo_runnable_check_module_earns()
    _clerk, _clerk1, _req, _ap, _clerk_decided, real_scan, _fake_inventory_clerk = _demo_resolve_tech_stack_submission(_db, _full, _det, _FakeSandboxProvider, genuinely_empty, _fake_clear_decision, _fake_set_detected)
    real_probe_candidate_boot, boot_calls, platform_envs, repos, real_get_session, _env_patch, _store_patch = _demo_later_ticket_hydration_approval(real_scan, _real_db, _real_stored_posture, _clerk1, _full, _FakeSandboxProvider, _fake_inventory_clerk, _db, _req, _langs, _clerk_decided, _ap, _det, _clerk, _roots)
    full_toolchain, valid_stack, graded, fresh = _demo_candidate_has_start_command(platform_envs, repos, boot_calls, real_probe_candidate_boot, real_get_session, _env_patch, _store_patch, _full, _langs, _roots)
    owed, owed_rows = _demo_probe_s_config_hold(fresh, full_toolchain, valid_stack, _langs, _roots, _full, graded)
    _demo_r96_posture_couldn_t(owed_rows, owed, valid_stack, full_toolchain, _FakeExecResult)


def _demo_materialize_design(exec_result: Any) -> None:
    """materialize_design: fetched in the sandbox as the platform, written only where bytes differ,
    the AGENTS.md design paragraph added once, one commit; a dead link is a notice, never a raise."""
    import asyncio
    import hashlib
    from unittest.mock import patch

    from .sandbox.provider import TREE_WRITE, platform_command

    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>'

    class _Sandbox:
        """Sandbox stand-in holding the repository's files: answers design fetches (curl, a 404 for
        dead.example), the design/ checksums, tree-writes and reads; any other command fails the
        self-check."""
        def __init__(self) -> None:
            """Starts with an AGENTS.md and no recorded fetches."""
            self.files: dict[str, bytes] = {"AGENTS.md": b"# Repo\n"}
            self.fetches: list[tuple[str, Any]] = []

        async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str, stdin: bytes | None = None, **_kw: Any) -> Any:
            """Records a curl fetch (failing with 404 for dead.example, else answering the SVG in base64),
            lists the design/ checksums, stores a tree-write from stdin, or reads a file; any other
            command fails the self-check."""
            if " curl " in command:
                self.fetches.append((command, runs_as, stdin))
                if b"dead.example" in (stdin or b""):
                    return exec_result(22, "", "curl: (22) The requested URL returned error: 404\n")
                return exec_result(0, base64.b64encode(svg).decode() + "\n")
            if command.startswith("sha256sum "):
                return exec_result(0, "".join(f"{hashlib.sha256(v).hexdigest()}  {p}\n" for p, v in self.files.items() if p.startswith("design/")))
            if command.startswith(f"{TREE_WRITE} "):
                self.files[shlex.split(command)[1]] = stdin or b""
                return exec_result(0)
            if command.startswith("cat "):
                data = self.files.get(shlex.split(command)[1])
                return exec_result(0, data.decode()) if data is not None else exec_result(1, "", "No such file or directory")
            raise AssertionError(command)

    content = (
        "---\ncolors: {primary: red}\n---\n## Brand Assets\n"
        "![logo](https://cdn.example/logo.svg)\n![favicon](https://dead.example/f.png)\n"
    )
    state: dict[str, Any] = {"run_id": "r1", "design": repo_design_settings.design_snapshot(content, "org_default")}
    with patch.object(tech_stack_signals, "tech_stack_has_ui_framework", lambda _s: True):  # a UI stack
        assert asyncio.run(materialize_design("t", {**state, "design": None}, _Sandbox())) == {}  # type: ignore[arg-type]
        sandbox, commits = _Sandbox(), []

        async def _commit(_p: Any, _t: str, paths: list[str], message: str) -> None:
            """Stand-in for commit_paths recording the sorted paths and message."""
            commits.append((sorted(paths), message))

        with patch.object(git_ops, "commit_paths", _commit), patch.object(logger, "disabled", True):
            update = asyncio.run(materialize_design("t", state, sandbox))  # type: ignore[arg-type]
            record = update["design"]["materialized"]
            assert {k: v for k, v in update["design"].items() if k != "materialized"} == state["design"], "whole design back"
            assert record["assets"]["logo"] == {"file": "logo.svg", "sha256": hashlib.sha256(svg).hexdigest()}, record
            assert record["assets"]["favicon"] == {"skipped": "fetch failed: curl: (22) The requested URL returned error: 404", "reason": "fetch_failed"}
            assert all(runs_as == "platform" and "--max-filesize 5000000 --max-time 30 " in cmd for cmd, runs_as, _ in sandbox.fetches)
            assert [stdin for _, _, stdin in sandbox.fetches] == [b"https://cdn.example/logo.svg\n", b"https://dead.example/f.png\n"]
            assert sandbox.files["design/assets/logo.svg"] == svg
            assert sandbox.files[repo_design_settings.TOKENS_CSS_PATH].decode() == repo_design_settings.render_tokens_css(
                repo_design_settings.parse_design_md(content), {"logo": "logo.svg"})
            assert _guidance_sentinel("design") in sandbox.files["AGENTS.md"].decode()
            assert commits == [(["AGENTS.md", "design/assets/logo.svg", "design/tokens.css"], "ai-dev-workflow: design assets")], commits
            # once per run_id; and a fresh snapshot over an unchanged tree rewrites nothing
            assert asyncio.run(materialize_design("t", {**state, **update}, sandbox)) == {}  # type: ignore[arg-type]
            again = asyncio.run(materialize_design("t", state, sandbox))  # type: ignore[arg-type]
            assert again["design"]["materialized"] == record and commits[-1] == ([], "ai-dev-workflow: design assets"), commits

    # The fetch command (review fixes 1 and 3): -q is curl's FIRST argument (provider.platform_command's
    # contract: no .curlrc overrides --proto/-o), -g stops [] / {} globbing, and the URL rides stdin --
    # no user text in the command, so a URL naming npx or python3 never trips the platform's refusals.
    command = _design_fetch_command()
    assert command.split("curl ", 1)[1].startswith("-q "), command
    assert " -g " in command and '--url "$u"' in command and command.startswith("IFS= read -r u && "), command
    platform_command(command)  # raises on a refused shape
    for url in ("https://cdn.example/npx/logo.svg", "https://cdn.example/python3/l.png?a[]=1&b={2}"):
        recorder = _Sandbox()
        assert asyncio.run(_fetch_design_asset(recorder, "t", url)) == svg  # type: ignore[arg-type]
        (sent, _, stdin), = recorder.fetches
        assert sent == command and stdin == f"{url}\n".encode() and "cdn.example" not in sent, sent


if __name__ == "__main__":  # pragma: no cover
    _demo()
