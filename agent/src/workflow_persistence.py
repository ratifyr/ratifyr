"""File-based persistence for LangGraph GraphState.stages inside a repo's .ai-dev-workflow/
folder (architecture plan Section B).

Reads/writes run against a provisioned sandbox's own clone via SandboxProvider.exec_in_sandbox --
there is no local working tree on the agent's own host. Deliberately decoupled from graph.py's
StageSpec/STAGES (plain dicts and an injected render_markdown mapping instead of importing them
directly) since graph.py is this module's only caller and importing back would cycle.

Not implemented here, an explicit known gap: `attachments/` from the file layout this plan
describes -- requirements_attachments are still ephemeral, per-run-only, same as before this
module existed.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable

from . import repo_files
from .sandbox.provider import SandboxProvider

logger = logging.getLogger(__name__)

# v2: stage keys renamed to stable IDs (p0-brownfield -> brownfield-baseline, p15-exit -> exit,
# etc.). v1 state.json fails loud (HydrationError) rather than silently dropping approved stages.
SCHEMA_VERSION = 2
WORKFLOW_DIR = ".ai-dev-workflow"

# No README is written into WORKFLOW_DIR. It explained that the folder is tool-managed and
# hand-edits get overwritten, but it is one more generated file in every delivered branch for a
# reader who can see that from the numbered artifacts themselves.

class HydrationError(Exception):
    """`.ai-dev-workflow/` exists but can't be safely hydrated.

    Per the architecture plan's hydration failure contract: never silently fall back to defaults
    on a bad read (unknown schema_version, missing referenced file, malformed JSON) -- that could
    silently discard an already-approved spec/plan. Callers should let this propagate as a loud,
    specific error rather than catching and defaulting.
    """


# Pipeline order, used ONLY to prefix artifact filenames so a directory listing reads in execution
# order (`01-tech-stack.draft.json`, `02-specification.draft.json`, ...). Stage KEYS are untouched --
# nothing keys off these numbers.
#
# Duplicated here rather than imported from graph.py because graph imports THIS module; the
# self-check at the bottom asserts the two lists agree, so adding a stage to graph without adding it
# here fails loudly instead of silently dropping a stage's number.
#
# raw-requirements sorts first: it is the human's input, recorded before tech-stack drafts anything.
# brownfield-spec/brownfield-plan sit at the end because they only run on the brownfield
# entrypoint. File-based-editing plan, Part 6 (true convergence): the one-time baseline pass is
# now two real passes reusing specification/plan's own machinery -- replaces the old single
# "brownfield-baseline" key. Neither ever gets a render_markdown (both StageSpecs leave it unset),
# so _stage_file's numbering here only governs their internal .draft.json/.approved.json scratch
# snapshots, never a rendered .md -- their real deliverable documents are written directly to
# SPECIFICATION_APPROVED_PATH/PLAN_APPROVED_PATH by their own bespoke post-approve hooks (graph.py),
# so no `1N-brownfield-*` file is ever produced, exactly the convergence this plan directs.
_STAGE_ORDER: tuple[str, ...] = (
    "raw-requirements",
    "tech-stack",
    "specification",
    "plan",
    "ac-to-tests",
    "minimal-code-to-green",
    "remediation",
    "adversarial-compliance",
    "metrics-exit",
    "brownfield-spec",
    "brownfield-plan",
    # Appended last on purpose: inserting it mid-tuple would renumber every later NN- file and
    # break hydration of already-onboarded repos. Its deliverable is REQUIREMENTS_PRD_PATH below.
    "requirements-prd",
)


def _stage_file(stage_key: str, kind: str) -> str:
    """`01-tech-stack.draft.json`. Unknown keys fall back to the unnumbered name rather than
    guessing a position -- a stage this module has never heard of should still persist."""
    try:
        index = _STAGE_ORDER.index(stage_key) + 1
    except ValueError:
        return f"{stage_key}.{kind}"
    return f"{index:02d}-{stage_key}.{kind}"


# Canonical paths for the tech-stack artifacts, DERIVED from _stage_file so they can never drift
# from the numbering. They exist as constants because five other modules read them off disk -- four
# gates and exit's verify -- and each had the unnumbered literal hardcoded. When numbering landed,
# those readers kept looking for `tech-stack.approved.json` while persistence wrote
# `02-tech-stack.approved.json`, and preflight's own writer kept the old name alive, so every branch
# carried BOTH files.
#
# `tech-stack.md` is deliberately NOT here: it holds the human's own edited markdown (written by
# preflight at gate-approval time, which is why no `02-tech-stack.md` render exists), and its name is
# a contract with the target repo -- templates/agents-md/AGENTS.md tells that repo's own agents to
# read `.ai-dev-workflow/tech-stack.md`. Renaming it would break a promise made outside this codebase.
TECH_STACK_APPROVED_PATH = f"{WORKFLOW_DIR}/{_stage_file('tech-stack', 'approved.json')}"
TECH_STACK_DRAFT_PATH = f"{WORKFLOW_DIR}/{_stage_file('tech-stack', 'draft.json')}"

# Same derived-path reasoning. rebuild.stage_started reads this to answer "has the stage after a
# rebuild placement ever produced a draft in this workspace?" (the TDD-red gate's precondition, and
# whether a passed placement may be skipped on a resume). Stage bookkeeping cannot answer that on
# a resume (intake's hydration reset returns every unapproved stage to "not_started"), and this
# artifact can: it is written only by a real draft, committed to the branch, and carried on the
# workspace volume across container swaps.
def stage_draft_path(stage_key: str) -> str:
    """Repo-relative path of a stage's draft.json under the workflow directory."""
    return f"{WORKFLOW_DIR}/{_stage_file(stage_key, 'draft.json')}"

# Same "one truth, derived from the numbering" reasoning -- metrics_nodes.py's traceability-matrix
# file-attribution collection reads this to recover the coding stage's own self-reported
# changed_files/related_ac_ids after approval, rather than re-deriving file->AC attribution from
# scratch.
MINIMAL_CODE_TO_GREEN_APPROVED_PATH = f"{WORKFLOW_DIR}/{_stage_file('minimal-code-to-green', 'approved.json')}"

# Traceability-matrix plan: e2e-fix is a free-form agentic turn (model.ainvoke, no structured
# response schema like mctg's ChangedFile) -- there is no field to add related_ac_ids to. Instead,
# e2e_nodes.e2e_fix_node attributes each lap's changed files to whichever AC(s) that lap's own
# failing tests named (test_results.attributed_ac_ids), appending one JSON line per lap here.
# metrics_nodes.py reads it to fold e2e-fix's contribution into the ledger's per-AC `files` history
# alongside mctg's. Lives here (not e2e_nodes.py) so metrics_nodes.py can read the path without
# importing e2e_nodes.py, which would cycle back through e2e_nodes -> exit_nodes -> metrics_nodes.
E2E_FIX_FILE_ATTRIBUTION_PATH = f"{WORKFLOW_DIR}/e2e-fix-file-attribution.jsonl"

# Same "one truth, derived from the numbering" reasoning as the tech-stack constants above --
# graph.py's plan-stage ticket-mode hydrate hook (Task 7a) reads this to detect an earlier ticket's
# approved Implementation Plan for this same project, independent of whatever this run's own
# in-memory stages["plan"] happens to hold.
PLAN_APPROVED_PATH = f"{WORKFLOW_DIR}/{_stage_file('plan', 'approved.json')}"
# The approved test plan (test_files[].path) -- the TDD-red gate's list of files that must all run.
AC_TO_TESTS_APPROVED_PATH = f"{WORKFLOW_DIR}/{_stage_file('ac-to-tests', 'approved.json')}"

# Same reasoning again -- agent/src/gates/ac_coverage_gate.py's check_ac_coverage (Ruling 7) reads
# this to scope its own AC-coverage check down to THIS ticket's own ACs, since that gate has only
# thread_id/provider (no GraphState) and so cannot read state["stages"]["specification"]
# ["approved_content"] the way spec_ledger.hydrate_ac_to_tests_ticket_mode_context does for the
# identical "this ticket's own AC ids" question.
SPECIFICATION_APPROVED_PATH = f"{WORKFLOW_DIR}/{_stage_file('specification', 'approved.json')}"

# File-based-editing plan, Part 6 sect. 8: graph.py's brownfield-spec/brownfield-plan bespoke
# post-approve hooks write these directly (not through the generic per-stage-key persist_state
# path, since their own stage keys -- "brownfield-spec"/"brownfield-plan" -- would derive the
# wrong filename) -- true convergence means the SAME numbered .md a real ticket's approval renders,
# not a bespoke brownfield one.
SPECIFICATION_MD_PATH = f"{WORKFLOW_DIR}/{_stage_file('specification', 'md')}"
PLAN_MD_PATH = f"{WORKFLOW_DIR}/{_stage_file('plan', 'md')}"

# Same reasoning again -- graph.py's hydrate_remediation_ticket_mode_context (Task 7b) reads this
# to detect an earlier ticket's own approved remediation report for this same project, so a later
# ticket's draft can carry that ticket's accepted `known_gaps` reasoning forward instead of
# re-investigating an unrelated, still-open finding from scratch on every single ticket.
REMEDIATION_APPROVED_PATH = f"{WORKFLOW_DIR}/{_stage_file('remediation', 'approved.json')}"

# Same reasoning again -- exit_finalize_node hashes this into manifest.json's
# requirements_content_hash. It read the UNNUMBERED literal for as long as the numbering existed,
# so the hash was silently None on every run (the file it looked for was never written).
RAW_REQUIREMENTS_APPROVED_PATH = f"{WORKFLOW_DIR}/{_stage_file('raw-requirements', 'approved.json')}"

# The canonical PRD, merged each round by the requirements-prd stage (requirements_prd.py) and
# written by its post-approve hook. Deliberately NOT derived from _stage_file/_STAGE_ORDER: that
# stage's key is appended last there (12-requirements-prd.* scratch snapshots), but this deliverable
# keeps the name the Requirements tab and every onboarded repo already know, sorted next to
# 01-raw-requirements.approved.json.
REQUIREMENTS_PRD_PATH = f"{WORKFLOW_DIR}/01-requirements-prd.md"
# The approved round's declared changes (PC-n ids, kind, basis, prior/new text) and its diff -- the
# record the Specification's prd_change_ids cite.
REQUIREMENTS_PRD_CHANGES_PATH = f"{WORKFLOW_DIR}/01-requirements-prd.changes.json"

# The FULL exit report (health table, findings dispositions, scanner tools). Written ONLY by
# exit_nodes.exit_finalize_node -- metrics-exit's StageSpec sets render_markdown=None so the
# generic per-stage .md render above never touches it (it would revert the full report to the
# 4-section merge-readiness stub on the next run's first persist).
METRICS_EXIT_MD_PATH = f"{WORKFLOW_DIR}/{_stage_file('metrics-exit', 'md')}"


async def _read_file(provider: SandboxProvider, thread_id: str, relative_path: str) -> str | None:
    """Reads a file under the workflow directory from the sandbox; None when it is absent."""
    return await repo_files.read_repo_file(provider, thread_id, f"{WORKFLOW_DIR}/{relative_path}")


async def _write_file(provider: SandboxProvider, thread_id: str, relative_path: str, content: str) -> None:
    """Writes a file under the workflow directory in the sandbox."""
    await repo_files.write_repo_file(provider, thread_id, f"{WORKFLOW_DIR}/{relative_path}", content)


async def read_tech_stack_json(provider: SandboxProvider, thread_id: str) -> dict[str, Any]:
    """The approved TechStack dict (TECH_STACK_APPROVED_PATH), or {} when absent/unparseable --
    the same tolerant read every caller that needs a raw `tech_stack` dict for a resolver/signal
    function already hand-writes (test_coverage_gate.measure_coverage, exit_nodes.
    verify_exit_readiness's own `_parse` helper). Pulled here once so Task 6's toolchain-command
    reuse (rebuild.py, test_hardening_nodes.py, ac_coverage_gate.py) doesn't triplicate it -- note
    `TECH_STACK_APPROVED_PATH` is already the FULL repo-relative path (WORKFLOW_DIR included), so
    this reads via `repo_files.read_repo_file` directly rather than `_read_file` above, which would
    double-prefix it."""
    raw = await repo_files.read_repo_file(provider, thread_id, TECH_STACK_APPROVED_PATH)
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


# A9: the access authority keys are never restored from .ai-dev-workflow/, which the agent can write --
# only checkpointed state carries them (T1). A plan restored without them writes no matrix row and the
# next ticket's plan re-resolves against the DB; a spec restored without its touched list falls back
# to every live story (fail closed). A48: so are the spec's change stamps (below): a restored stamp
# would re-fire a reset under a new run id, and a forged one could empty the touched set.
_HYDRATE_DROPPED_KEYS: dict[str, tuple[str, ...]] = {
    "plan": ("access_rules", "access_loosenings", "access_baseline", "access_loosening_ack", "access_changes"),
    "specification": ("touched_story_ids",),
}
_STORY_STAMPS = ("change", "access_changed")
_CRITERION_STAMPS = ("change", "reworded")


def _drop_restored_authority(stage_key: str, approved_content: dict[str, Any]) -> list[str]:
    """Removes, in place, what hydration never restores (A9, A48); returns what it removed, for the
    log. A `user_stories` or `acceptance_criteria` that isn't a list is left as it is, and so is any
    item in one that isn't a dict (the file is agent-writable: never a crash on it)."""
    dropped = [key for key in _HYDRATE_DROPPED_KEYS.get(stage_key, ()) if key in approved_content]
    for key in dropped:
        del approved_content[key]
    if stage_key != "specification":
        return dropped
    stamps = 0

    def _strip(items: Any, names: tuple[str, ...]) -> list[dict[str, Any]]:
        """Keeps the dict items of `items` (anything else dropped) and deletes the named stamp keys from each,
        counting every deletion."""
        nonlocal stamps
        out = [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []
        for item in out:
            for name in names:
                if name in item:
                    del item[name]
                    stamps += 1
        return out

    for story in _strip(approved_content.get("user_stories"), _STORY_STAMPS):
        _strip(story.get("acceptance_criteria"), _CRITERION_STAMPS)
    return dropped + ([f"{stamps} change stamp(s)"] if stamps else [])


async def hydrate_state(
    provider: SandboxProvider, thread_id: str, stage_keys: list[str]
) -> dict[str, dict[str, Any]] | None:
    """Returns the hydrated `stages` dict (GraphState["stages"] shape), or None if
    `.ai-dev-workflow/` doesn't exist yet (greenfield -- caller falls back to
    default_stage_state() per stage, same as before this module existed).
    """
    raw_state_json = await _read_file(provider, thread_id, "state.json")
    if raw_state_json is None:
        return None
    stored_stages = _stored_stages(raw_state_json)

    stages: dict[str, dict[str, Any]] = {}
    for stage_key in stage_keys:
        stored = stored_stages.get(stage_key)
        if stored is None:
            continue

        draft = await _stage_artifact(provider, thread_id, stage_key, stored, "has_draft", "draft.json", "a draft")
        approved_content = await _stage_artifact(
            provider, thread_id, stage_key, stored, "has_approved_content", "approved.json", "approved content",
        )
        draft, approved_content, superseded = _drop_superseded(stage_key, draft, approved_content)

        # A9/A48: approved content only -- plan checks read the approved spec alone (A18), and a
        # draft's stamps are recomputed by the spec's verify.
        if isinstance(approved_content, dict):
            dropped = _drop_restored_authority(stage_key, approved_content)
            if dropped:
                logger.info("stage %s: not restored from %s (checkpointed state only): %s", stage_key, WORKFLOW_DIR, ", ".join(dropped))

        stages[stage_key] = _hydrated_stage(stored, draft, approved_content, superseded)

    logger.info("Hydrated workflow state for thread_id=%s from %s", thread_id, WORKFLOW_DIR)
    return stages


def _stored_stages(raw_state_json: str) -> dict[str, Any]:
    """The `stages` object of a committed state.json; HydrationError when the file is not JSON, has
    another schema_version, or has no `stages` object."""
    try:
        state_doc = json.loads(raw_state_json)
    except json.JSONDecodeError as exc:
        raise HydrationError(f"{WORKFLOW_DIR}/state.json is not valid JSON: {exc}") from exc

    schema_version = state_doc.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise HydrationError(
            f"{WORKFLOW_DIR}/state.json has schema_version={schema_version!r}, "
            f"this build only supports {SCHEMA_VERSION}"
        )

    stored_stages = state_doc.get("stages")
    if not isinstance(stored_stages, dict):
        raise HydrationError(f"{WORKFLOW_DIR}/state.json is missing a valid 'stages' object")
    return stored_stages


async def _stage_artifact(
    provider: SandboxProvider, thread_id: str, stage_key: str, stored: dict[str, Any], flag: str, filename: str, what: str,
) -> Any:
    """A stage's persisted artifact (`filename`) when state.json says it has one (`flag`), else None.
    HydrationError when the referenced file is missing or not valid JSON; `what` names it."""
    if not stored.get(flag):
        return None
    path = _stage_file(stage_key, filename)
    raw = await _read_file(provider, thread_id, path)
    if raw is None:
        raise HydrationError(f"state.json references {what} for stage {stage_key!r} but {path} is missing")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HydrationError(f"{path} is not valid JSON: {exc}") from exc


def _drop_superseded(stage_key: str, draft: Any, approved_content: Any) -> tuple[Any, Any, list[str]]:
    """(draft, approved, superseded): an artifact that is not a JSON object is from a superseded
    schema and is dropped, so the stage re-runs under the current one."""
    # A stage artifact that is not a JSON object is from a superseded schema and cannot be fed
    # to this build's renderers or gates (which index it by key). Observed: remediation was
    # persisted as a bare summary STRING, because its content_field named one str field of the
    # response. Dropping it re-runs the stage under the current schema, which is the only
    # outcome that yields a usable artifact -- keeping it crashes persistence on every write.
    superseded = [
        name
        for name, value in (("draft", draft), ("approved", approved_content))
        if value is not None and not isinstance(value, dict)
    ]
    if superseded:
        logger.warning(
            "stage %s: discarding non-object %s artifact(s) from a superseded schema -- the "
            "stage will re-run",
            stage_key,
            "/".join(superseded),
        )
        draft = draft if isinstance(draft, dict) else None
        approved_content = approved_content if isinstance(approved_content, dict) else None
    return draft, approved_content, superseded


def _hydrated_stage(stored: dict[str, Any], draft: Any, approved_content: Any, superseded: list[str]) -> dict[str, Any]:
    """One stage's GraphState entry from its state.json record and artifacts; a superseded artifact
    resets the status to not_started so the stage re-runs."""
    return {
        "status": "not_started" if superseded else stored.get("status", "not_started"),
        "draft": draft,
        "clarifying_questions": stored.get("clarifying_questions", []),
        "readiness": stored.get("readiness", False),
        "cycle_count": stored.get("cycle_count", 0),
        "approved_content": approved_content,
        "ever_ready_for_review": stored.get("ever_ready_for_review", False),
        "used_ids": stored.get("used_ids", []),
        "audit_findings": stored.get("audit_findings", []),
        "skills": stored.get("skills"),
        # Added after this module's initial version -- .get() with graph.py's
        # default_stage_state() defaults so an older state.json (predating these fields)
        # hydrates cleanly instead of producing a stage dict missing keys later code expects.
        "verify_cycle_count": stored.get("verify_cycle_count", 0),
        "last_verification": stored.get("last_verification"),
        "baseline_commit": stored.get("baseline_commit"),
    }


async def persist_state(
    provider: SandboxProvider,
    thread_id: str,
    *,
    stages: dict[str, dict[str, Any]],
    render_markdown: dict[str, Callable[[dict[str, Any]], str] | None],
) -> None:
    """Writes the given stages into `.ai-dev-workflow/`.

    Does not commit -- writing files and committing are separate steps (git_ops.py) so a commit
    failure never leaves the caller unsure whether the files themselves were actually written.

    raw-requirements.md/.draft.json/.approved.json are owned exclusively by the raw-requirements
    StageSpec entry below (via the generic per-stage render below) -- there is deliberately no
    separate hardcoded write of the raw requirements text here anymore. Before the raw-requirements
    stage existed, this function unconditionally overwrote raw-requirements.md with
    state["raw_requirements_text"] on every single persist call, including Specification/Plan
    revision cycles whose chat text had nothing to do with the requirements document -- a real
    write collision, resolved by giving raw-requirements.md exactly one writer.
    """
    stored_stages: dict[str, dict[str, Any]] = {}
    for stage_key, stage in stages.items():
        draft = stage.get("draft")
        approved_content = stage.get("approved_content")

        if draft is not None:
            await _write_file(provider, thread_id, _stage_file(stage_key, "draft.json"), json.dumps(draft, indent=2))
        if approved_content is not None:
            await _write_file(
                provider, thread_id, _stage_file(stage_key, "approved.json"), json.dumps(approved_content, indent=2)
            )

        # Human-reviewable rendering of whichever is current: approved content once approved,
        # otherwise the latest draft -- this is the file meant to be readable in a PR diff.
        content_to_render = approved_content if approved_content is not None else draft
        if content_to_render is not None:
            renderer = render_markdown.get(stage_key)
            if renderer is not None:
                await _write_file(provider, thread_id, _stage_file(stage_key, "md"), renderer(content_to_render))

        stored_stages[stage_key] = {
            "status": stage.get("status", "not_started"),
            "has_draft": draft is not None,
            "has_approved_content": approved_content is not None,
            "clarifying_questions": stage.get("clarifying_questions", []),
            "readiness": stage.get("readiness", False),
            "cycle_count": stage.get("cycle_count", 0),
            "ever_ready_for_review": stage.get("ever_ready_for_review", False),
            "used_ids": stage.get("used_ids", []),
            "audit_findings": stage.get("audit_findings", []),
            # Which skills this stage's sessions actually invoked, from their own skill.invoked
            # events -- see gates/skill_gate.skills_record. Lives in state.json rather than inside
            # the draft/approved JSON because those hold MODEL output, and pipeline metadata mixed
            # into content that gets re-validated on hydration is asking for trouble.
            "skills": stage.get("skills"),
            "verify_cycle_count": stage.get("verify_cycle_count", 0),
            "last_verification": stage.get("last_verification"),
            "baseline_commit": stage.get("baseline_commit"),
        }

    state_doc = {"schema_version": SCHEMA_VERSION, "stages": stored_stages}
    await _write_file(provider, thread_id, "state.json", json.dumps(state_doc, indent=2))


def _demo() -> None:
    """Self-check for the pure half: `cd agent && uv run python -m src.workflow_persistence`."""
    # Numbered, zero-padded, execution-ordered.
    assert _stage_file("tech-stack", "draft.json") == "02-tech-stack.draft.json"
    assert _stage_file("raw-requirements", "md") == "01-raw-requirements.md"
    assert _stage_file("metrics-exit", "approved.json") == "09-metrics-exit.approved.json"
    # A key this module does not know still persists, unnumbered, rather than crashing or guessing.
    assert _stage_file("some-future-stage", "draft.json") == "some-future-stage.draft.json"

    # The tech-stack constants must track the numbering, not a stale literal -- five modules read
    # them off disk, and when numbering landed those readers were still looking for the unnumbered
    # name while persistence wrote the numbered one, so branches carried BOTH files.
    assert TECH_STACK_APPROVED_PATH == f"{WORKFLOW_DIR}/02-tech-stack.approved.json"
    assert TECH_STACK_DRAFT_PATH == f"{WORKFLOW_DIR}/02-tech-stack.draft.json"
    assert stage_draft_path("minimal-code-to-green") == f"{WORKFLOW_DIR}/06-minimal-code-to-green.draft.json"
    assert PLAN_APPROVED_PATH == f"{WORKFLOW_DIR}/04-plan.approved.json"
    assert AC_TO_TESTS_APPROVED_PATH == f"{WORKFLOW_DIR}/05-ac-to-tests.approved.json"
    assert SPECIFICATION_APPROVED_PATH == f"{WORKFLOW_DIR}/03-specification.approved.json"
    assert SPECIFICATION_MD_PATH == f"{WORKFLOW_DIR}/03-specification.md"
    assert PLAN_MD_PATH == f"{WORKFLOW_DIR}/04-plan.md"
    assert REMEDIATION_APPROVED_PATH == f"{WORKFLOW_DIR}/07-remediation.approved.json"
    assert RAW_REQUIREMENTS_APPROVED_PATH == f"{WORKFLOW_DIR}/01-raw-requirements.approved.json"

    # Padding must keep lexical order == execution order; a bare str(n) breaks at 10 stages.
    names = [_stage_file(k, "md") for k in _STAGE_ORDER]
    assert names == sorted(names), names

    # Drift guard: graph owns the stage list, this module owns their numbering. Imported lazily --
    # graph imports this module, so a top-level import here would be circular.
    from .graph import _STAGE_KEYS

    assert set(_STAGE_ORDER) == set(_STAGE_KEYS), (
        f"stage list drift: only in _STAGE_ORDER={set(_STAGE_ORDER) - set(_STAGE_KEYS)}, "
        f"only in graph._STAGE_KEYS={set(_STAGE_KEYS) - set(_STAGE_ORDER)}"
    )

    # A9/A48: hydration from the agent-writable repo files never restores the access authority keys
    # or the spec's change stamps; every other field (status included) is restored as stored.
    import asyncio
    import sys
    from unittest.mock import patch

    def _hydrate(approved: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Runs hydrate_state over canned state.json and approved files for the given stages and returns the
        restored stages."""
        stored = {key: {"status": "approved", "has_approved_content": True} for key in approved}
        files = {"state.json": json.dumps({"schema_version": SCHEMA_VERSION, "stages": stored}),
                 **{_stage_file(key, "approved.json"): json.dumps(content) for key, content in approved.items()}}

        async def _read(_p: Any, _t: str, path: str) -> str | None:
            """Stub for _read_file: serves the canned files."""
            return files.get(path)

        with patch.object(sys.modules[__name__], "_read_file", _read):
            return asyncio.run(hydrate_state(None, "t1", list(approved)))  # type: ignore[arg-type]

    access_keys = ("access_rules", "access_loosenings", "access_baseline", "access_loosening_ack", "access_changes")
    criterion = {"id": "US-0001.1", "description": "d", "change": "modified", "reworded": True}
    story = {"id": "US-0001", "title": "t", "change": "unchanged", "access_changed": True, "acceptance_criteria": [criterion]}
    hydrated = _hydrate({
        "plan": {"steps": [{"id": "S1"}], **dict.fromkeys(access_keys, [])},
        "specification": {"user_stories": [story], "touched_story_ids": [], "approved_run_id": "r1"},
        "tech-stack": {"frameworks": [], "access_rules": ["kept"]},
    })
    plan = hydrated["plan"]
    assert not set(access_keys) & set(plan["approved_content"]), sorted(plan["approved_content"])
    assert plan["approved_content"] == {"steps": [{"id": "S1"}]} and plan["status"] == "approved", plan
    spec = hydrated["specification"]["approved_content"]
    assert spec == {"user_stories": [{"id": "US-0001", "title": "t", "acceptance_criteria": [{"id": "US-0001.1", "description": "d"}]}],
                    "approved_run_id": "r1"}, spec  # approved_run_id is the reset hook's key, not a stamp
    assert hydrated["tech-stack"]["approved_content"] == {"frameworks": [], "access_rules": ["kept"]}, "only the named stages"
    odd = _hydrate({"specification": {"user_stories": "x"}})["specification"]["approved_content"]
    assert odd == {"user_stories": "x"}, odd

    print("workflow_persistence self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
