"""P2's stable ID registry (US-####/AC-####.#), persisted at .ai-dev-workflow/spec/ledger.json --
distinct from .ai-dev-workflow/ledger.jsonl (repo_files.py's workflow ACTION log). This one is
cumulative across the repo's entire lifetime of using this tool: ids are never reused, even after
a story is retired, and a story/AC's *meaning* stays associated with its id across every revision
so P4's test names, test-hardening's flake tickets, and metrics-report's traceability matrix can all cite it forever.

Deliberately independent of graph.py (no VerificationResult import, no SandboxProvider I/O
coupling beyond the two thin load/save helpers below) so sync_ledger's actual allocation/
validation logic -- the part that matters -- is a plain, easily-testable function of two lists in,
one result out. graph.py's own _verify_specification_ledger wraps this as a deterministic_verify.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Literal

from . import repo_files
from .gates.checks import Check
from .gates.ledger_sync_checks import (
    check_bug_affected_ac_id,
    check_existing_ac_id_citation,
    check_existing_us_id_citation,
    check_fully_reviewed_completeness,
    check_retired_ac_id,
    check_retired_us_id,
    duplicate_ac_reason,
    duplicate_story_reason,
    find_duplicate_by_text,
    story_access,
    story_access_differs,
)
from .gates.narrative_format_checks import check_narrative_format as check_narrative_format  # graph.py calls spec_ledger.check_narrative_format
from .gates.wireframe_linkage_checks import (
    check_plan_step_id_guard,
    check_retired_step_ids,
    eligible_ac_ids,
    own_ac_ids_from_specification,
)
from .sandbox.provider import SandboxProvider
from .schemas import STORY_ACCESS

if TYPE_CHECKING:
    from .graph import GraphState

# Under .ai-dev-workflow/ on purpose: the pipeline never writes outside its own directory in a
# target repo (a top-level spec/ folder appearing in someone's repo was reported as a bug). The
# spec/ subdirectory keeps this ID registry visually apart from ledger.jsonl, the action log.
LEDGER_PATH = ".ai-dev-workflow/spec/ledger.json"
SCHEMA_VERSION = 1

# File-based-editing plan, Part 1 sect. 1: the model's own sketchpad -- edited directly with real
# file tools across draft/audit laps, read back and validated by _verify_specification_ledger
# before anything downstream ever sees it. Sibling to LEDGER_PATH, never touched by
# workflow_persistence.persist_state (that keeps writing 03-specification.draft/approved.json as
# today, from the ledger-resolved content, not from this file directly).
DRAFT_SPEC_PATH = ".ai-dev-workflow/spec/draft-specification.json"

# Which round DRAFT_SPEC_PATH was last seeded for ({"message_id": ..., "approved_sha": ...}). The
# sketchpad is committed and survives across tickets, so without this a new ticket's draft started
# from the previous ticket's delta (and, now, its story_decisions). See
# hydrate_specification_ticket_context for what a round is.
SEED_SIDECAR_PATH = ".ai-dev-workflow/spec/draft-seed.json"

# This round's PRD changes ({"changes": [{id: "PC-n", kind, basis, prior_text, ...}]}), copied from
# the requirements-prd stage's approved content at EVERY specification draft start, so the verify
# (which has no GraphState) and the in-turn hook both read the same, always-current list. An empty
# list when there are none, so a committed stale file never leaks into the next round.
PRD_CHANGES_SCRATCH_PATH = ".ai-dev-workflow/spec/prd-changes.json"

# The approved specification as it stood when this ticket's round began, snapshotted when a new
# round seeds DRAFT_SPEC_PATH (see hydrate_specification_ticket_context). Story decisions, change
# badges and no-new-work are judged against it, not against an approval made mid-round.
ROUND_BASE_SPEC_PATH = ".ai-dev-workflow/spec/round-base-specification.json"

EntryStatus = Literal["active", "retired", "revised", "deferred"]
# "plan_step" added for the file-based-editing plan's Part 2: one shared ledger, not a second
# implementation -- sync_plan_ledger below reuses load_ledger/save_ledger/_find/allocate_next_id's
# sibling logic unchanged, just a simpler single-level sync (no parent/child, no deferred cascade,
# no placeholder/citation indirection -- PlanStep.id is trusted directly as the real id).
EntryKind = Literal["user_story", "acceptance_criterion", "plan_step"]

# Per-AC execution provenance, written by exactly three pipeline-owned sites (never the model):
# apply_tracking_resets_hook (spec approval -- clears them when the requirement really changed),
# stamp_plan_links_hook (plan approval -- plan_step_ids), and metrics_nodes.metrics_compute_node
# (healthy runs only -- coded_*/tested_*/test_ids). Absent fields mean "never coded/tested";
# schema_version stays 1 because every reader tolerates missing keys.
TRACKING_FIELDS = ("plan_step_ids", "coded_run_id", "coded_at", "tested_run_id", "tested_at", "test_ids")

# Legacy reset marker (A40): sync_ledger used to stamp it on a reworded or bug-reopened AC for
# apply_tracking_resets_hook to act on, which failed across runs of one round and on revert laps.
# Resets are now derived at approval from the approved content (approval_reset_ids). Nothing
# writes or reads this key any more; sync_ledger only pops it from ledgers saved before.
PENDING_RESET_FIELD = "pending_reset_run_id"

# "Resolved" provenance: a FOURTH tracking site, kept separate from TRACKING_FIELDS above because
# it fires on a different trigger (merge_ready going true in exit_nodes.exit_finalize_node) than
# TRACKING_FIELDS's "regression-clean run" -- folding it into that tuple would make the sites-list
# in TRACKING_FIELDS's own comment wrong. Written only by stamp_resolution() below. Cleared by
# apply_tracking_resets_hook on the same genuine-reword signal that clears TRACKING_FIELDS: once a
# requirement's wording really changed, its old "resolved" fact is no longer evidence of anything.
RESOLUTION_FIELDS = ("resolved_at", "resolved_run_id")


# The specification stage's verify checks (specification_verify / brownfield-spec_verify, run by
# graph.make_verify_specification_ledger). Declared here, not in graph.py, because sync_ledger
# below tags each of its reasons with one of these ids so the gate can split "ledger sync" into
# rows a reader can act on.
SPEC_DRAFT_FILE_EXISTS = Check(
    "spec.draft_file_exists", "Draft specification file exists",
    "Checks the model actually wrote its specification to .ai-dev-workflow/spec/draft-specification.json. "
    "Every later check reads the stories and criteria from this file.",
    "blocking",
)
SPEC_DRAFT_FILE_PARSES = Check(
    "spec.draft_file_parses", "Draft file matches the specification shape",
    "Checks the draft file is valid JSON and has the specification's structure: title, summary, user "
    "stories with their acceptance criteria, assumptions and so on.",
    "blocking", "always",
)
SPEC_DRAFT_NOT_EMPTY = Check(
    "spec.draft_not_empty", "Draft proposes something",
    "Checks the draft adds, changes, retires or reopens at least one story or criterion. A completely "
    "empty draft means the model said it was done without writing anything.",
    "blocking", "always",
)
SPEC_AUDIT_FULL_READ = Check(
    "spec.audit_full_read", "Audit read the whole specification",
    "Checks the audit session's own transcript proves it read the entire draft file, so a review can't "
    "approve stories it never looked at. Once one lap of a run proves a full read, later laps of the "
    "same run don't have to repeat it.",
    "blocking",
    "only when the audit runs",
    needs_audit=True,
)
SPEC_NO_OPEN_QUESTIONS = Check(
    "spec.no_open_questions", "No open clarifying questions",
    "Checks every clarifying question is either answered by the requirements or settled by an explicit "
    "assumption. An open question must never reach the human reviewer disguised as a finished spec.",
    "blocking", "always",
)
SPEC_STORY_NARRATIVE = Check(
    "spec.story_narrative", "Stories follow the narrative template",
    "Checks every user story reads 'As a <role>, I want <capability>, so that <benefit>', with a real "
    "person or organisation as the role, never the system itself.",
    "blocking", "always",
)
SPEC_LEDGER_CITATIONS = Check(
    "spec.ledger_citations", "Revised stories cite real ids",
    "Checks a story or criterion that says it revises an existing one points at an id that exists, "
    "isn't retired, sits under the right parent story and isn't being renumbered. Ids are permanent, so "
    "later stages can always trace work back to its requirement.",
    "collected", "always",
)
SPEC_LEDGER_DUPLICATES = Check(
    "spec.ledger_duplicates", "No duplicate stories or criteria",
    "Checks a new story or criterion doesn't repeat the wording of one already in the ledger. That one "
    "should be cited and revised instead, so the same requirement isn't tracked twice.",
    "collected", "only when earlier tickets recorded stories or criteria",
)
SPEC_LEDGER_RETIREMENTS = Check(
    "spec.ledger_retirements", "Retirements name real, live ids",
    "Checks every story or criterion the draft retires exists, is the right kind and isn't also being "
    "revised in the same draft. Retiring is permanent, so a typo here must not silently drop scope.",
    "collected", "always",
)
SPEC_LEDGER_BUG_AFFECTED = Check(
    "spec.ledger_bug_affected", "Bug-affected criteria are real",
    "Checks every criterion a bug ticket reopens exists, is live and isn't being retired in the same "
    "draft, so the fix is traced to the requirement it actually breaks.",
    "collected", "always",
)
SPEC_STORY_DECISIONS = Check(
    "spec.story_decisions", "Every existing story has a decision",
    "Checks the draft says, for every story in the last approved specification, whether this ticket "
    "leaves it unchanged, modifies it or retires it, with a reason, and that each decision matches "
    "what the draft actually does. A new requirement can contradict or change an existing story "
    "without naming it; this makes sure none is silently kept.",
    "blocking", "only when an earlier ticket's specification was approved",
)
SPEC_PRD_CHANGES_ADDRESSED = Check(
    "spec.prd_changes_addressed", "Every PRD change is accounted for",
    "Checks every requirement this round's PRD merge removed or changed (explicitly, or implied by a new "
    "requirement that contradicts it) is tied to a story the draft modifies or retires, or explained as "
    "affecting no story. The PRD merge is a separate check on the same requirements; this keeps the two "
    "from disagreeing silently.",
    "blocking", "only when this round's PRD merge declared changes",
)
# Story access (Auth Phase 2, P17): judged by story_access_problems, recorded by graph's
# _record_story_access_rows on `specification` only, against app_auth in the run's state (P11).
_STORY_ACCESS_CONDITION = "only for stories this ticket changes, when sign-in is enforced or preserved"
SPEC_ACCESS_TAGGED = Check(
    "spec.access_tagged", "Changed stories say who may use them",
    "Checks every story this ticket adds or changes has exactly one access tag (anonymous, signed_in, "
    "roles or no_route), and lists roles only with the roles tag, at least one there. Stories the "
    "ticket leaves alone keep their access and are never re-judged.",
    "blocking", _STORY_ACCESS_CONDITION,
)
SPEC_ROLES_IN_CATALOG = Check(
    "spec.roles_in_catalog", "Story roles come from the role catalog",
    "Checks every role a changed story names is exactly a value in this repository's role catalog. "
    "Only a repository admin can add a role, so an invented or renamed one would guard a screen "
    "nobody can be given access to.",
    "blocking", _STORY_ACCESS_CONDITION,
)
SPEC_ANONYMOUS_PERMITTED = Check(
    "spec.anonymous_permitted", "Anonymous stories are allowed",
    "Checks a changed story is tagged anonymous only when the repository's sign-in setting allows "
    "anonymous routes or the run preserves the app's own sign-in. Under required sign-in, public use "
    "is a policy conflict for an admin, not a tag.",
    "blocking", _STORY_ACCESS_CONDITION,
)
SPEC_ROLE_MENTIONS = Check(
    "spec.role_mentions", "Roles a story's narrative names",
    "Lists changed stories whose narrative names a catalog role the story's roles don't include, so "
    "the reviewer can see whether the story should be limited to that role (a no_route story's guard "
    "lives on another story's route). Never blocks.",
    "advisory", _STORY_ACCESS_CONDITION,
)
VERIFY_CHECKS: tuple[Check, ...] = (
    SPEC_DRAFT_FILE_EXISTS, SPEC_DRAFT_FILE_PARSES, SPEC_DRAFT_NOT_EMPTY, SPEC_AUDIT_FULL_READ,
    SPEC_NO_OPEN_QUESTIONS, SPEC_STORY_NARRATIVE, SPEC_LEDGER_CITATIONS, SPEC_LEDGER_DUPLICATES,
    SPEC_LEDGER_RETIREMENTS, SPEC_LEDGER_BUG_AFFECTED, SPEC_STORY_DECISIONS, SPEC_PRD_CHANGES_ADDRESSED,
    SPEC_ACCESS_TAGGED, SPEC_ROLES_IN_CATALOG, SPEC_ANONYMOUS_PERMITTED, SPEC_ROLE_MENTIONS,
)
# The sub-checks sync_ledger tags its reasons with (its completeness sweep is the audit-read check).
LEDGER_SYNC_CHECKS: tuple[Check, ...] = (
    SPEC_LEDGER_CITATIONS, SPEC_LEDGER_DUPLICATES, SPEC_LEDGER_RETIREMENTS, SPEC_LEDGER_BUG_AFFECTED,
)


@dataclass(frozen=True)
class LedgerSyncResult:
    """The outcome of syncing a draft into the ledger: whether it passed, the reasons it failed, the
    updated entries, and each reason tagged with its check id."""
    passed: bool
    reasons: list[str]
    updated_entries: list[dict[str, Any]]
    # (check id, reason) per reason, same order as `reasons` -- set by sync_ledger only.
    tagged: list[tuple[str, str]] = field(default_factory=list)


async def load_ledger(provider: SandboxProvider, thread_id: str) -> list[dict[str, Any]]:
    """The ledger's entries from the repository; [] when the file is missing, not JSON or has no entries
    list."""
    raw = await repo_files.read_repo_file(provider, thread_id, LEDGER_PATH)
    if raw is None:
        return []
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return []
    entries = doc.get("entries")
    return entries if isinstance(entries, list) else []


async def save_ledger(provider: SandboxProvider, thread_id: str, entries: list[dict[str, Any]]) -> None:
    """Writes the entries to the repository's ledger file under the current schema version."""
    doc = {"schema_version": SCHEMA_VERSION, "entries": entries}
    await repo_files.write_repo_file(provider, thread_id, LEDGER_PATH, json.dumps(doc, indent=2) + "\n")


async def hydrate_ticket_mode_context(
    thread_id: str, state: "GraphState", provider: SandboxProvider
) -> dict[str, Any] | None:
    """StageSpec.draft_prompt_context_from_repo_file for the specification stage.

    Signals ticket-mode framing when LEDGER_PATH already has entries -- a second-or-later ticket
    running against a project that already has an approved baseline, as opposed to a from-scratch
    first pass. UNLIKE preflight_nodes.hydrate_tech_stack_from_repo_file (StageSpec.
    hydrate_from_repo_file's only user today), a non-None return here never short-circuits the
    stage to "approved" -- see draft_prompt_context_from_repo_file's own docstring in graph.py.
    make_draft_node merges the returned dict into a prompt-only copy of this stage's StageState so
    _build_specification_prompt can append one extra instruction segment; a real draft, a real
    (differently-configured) audit, and the human gate all still run in full either way (Global
    Constraint, docs/superpowers/plans/part-3-tickets-tasks.md: "hydrate checks decide how much a
    stage's draft has to do, never whether audit or the human gate run").

    Returns None (no extra segment -- ordinary from-scratch framing) when the ledger is empty or
    absent. Re-reads the file on every draft call rather than caching the result on GraphState --
    it's one cheap read, and unlike StageSpec.capture_baseline_commit this signal has no "must
    stay stable across this run's retry cycles" requirement to protect.

    File-based-editing plan, Part 1 sect. 7 (migration bootstrap, folded into this existing hook
    rather than a new one): also seeds DRAFT_SPEC_PATH the first time this hook runs against a
    project that doesn't have it yet -- from the in-flight stage["draft"] if it's already
    full-shaped (an old-code run resuming post-upgrade), else from the last-approved specification
    (a new ticket in an existing project), else an empty Specification.

    Requirements-delta pivot: a new ticket's seed carries forward only the last-approved
    specification's small, cheap-to-restate scalar fields (title/summary/work_kind/assumptions/
    out_of_scope) -- NOT `user_stories`, which starts empty. The model's own draft file is now the
    ticket's delta sketchpad, not a copy of the whole prior document to edit in place; everything
    still-live from earlier tickets stays exactly as it is in the ledger and gets reassembled by
    `render_live_user_stories` once this ticket's own sync_ledger call resolves its own new/touched
    items. `questions`/`attachment_notes`/`retired_*_ids`/`bug_affected_ac_ids` are always
    per-ticket (schemas.py documents `questions` as "every question ever raised across all drafts
    of THIS ticket"), so they reset empty regardless. Pure best-effort: seeding failure here never
    blocks drafting -- the model's own `create` on first view is the fallback this bootstrap merely
    tries to make unnecessary.
    """
    entries = await load_ledger(provider, thread_id)
    if await repo_files.read_repo_file(provider, thread_id, DRAFT_SPEC_PATH) is None:
        in_flight = ((state.get("stages") or {}).get("specification") or {}).get("draft")
        if isinstance(in_flight, dict) and in_flight.get("user_stories") is not None:
            seed: dict[str, Any] = in_flight
        else:
            seed = _ticket_seed(await _read_approved_specification(provider, thread_id))
        await repo_files.write_repo_file(provider, thread_id, DRAFT_SPEC_PATH, json.dumps(seed, indent=2))
    return {"ticket_mode_baseline": True} if entries else None


async def _read_approved_specification(provider: SandboxProvider, thread_id: str) -> dict[str, Any]:
    """The last-approved specification (SPECIFICATION_APPROVED_PATH), or {} when absent/unreadable."""
    from . import workflow_persistence

    raw = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.SPECIFICATION_APPROVED_PATH)
    try:
        approved = json.loads(raw) if raw is not None else None
    except json.JSONDecodeError:
        approved = None
    return approved if isinstance(approved, dict) else {}


def _ticket_seed(approved: dict[str, Any]) -> dict[str, Any]:
    """A new ticket's sketchpad: the approved specification's small scalar fields carried forward,
    every per-ticket list empty (see hydrate_ticket_mode_context's docstring). Pure."""
    return {
        "title": approved.get("title", ""),
        "summary": approved.get("summary", ""),
        "work_kind": approved.get("work_kind", "feature"),
        "user_stories": [],
        "assumptions": approved.get("assumptions", {"status": "absent", "values": [], "reason": "Not yet drafted."}),
        "out_of_scope": approved.get("out_of_scope", {"status": "absent", "values": [], "reason": "Not yet drafted."}),
        "questions": [], "attachment_notes": [], "retired_ac_ids": [], "retired_us_ids": [],
        "bug_affected_ac_ids": [],
    }


async def read_round_base_specification(provider: SandboxProvider, thread_id: str) -> dict[str, Any]:
    """The approved specification as it stood when this ticket's round began (ROUND_BASE_SPEC_PATH)
    -- what story decisions, change badges and no-new-work are judged against. Falls back to the
    approved specification when no snapshot exists (a round seeded before snapshots existed)."""
    raw = await repo_files.read_repo_file(provider, thread_id, ROUND_BASE_SPEC_PATH)
    try:
        base = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        base = None
    return base if isinstance(base, dict) and base else await _read_approved_specification(provider, thread_id)


async def hydrate_specification_ticket_context(
    thread_id: str, state: "GraphState", provider: SandboxProvider
) -> dict[str, Any] | None:
    """StageSpec.draft_prompt_context_from_repo_file for the real specification stage only
    (brownfield-spec keeps the plain hydrate_ticket_mode_context: it builds the baseline, it never
    classifies one).

    Additions on top of hydrate_ticket_mode_context:

    - A round (one ticket) lasts until a Specification is approved. A new submission starts a new
      round only when the approved specification has changed since this round was seeded --
      SEED_SIDECAR_PATH records `{message_id, approved_sha}`. A clarification answer (a new
      submission, nothing approved since) and a correction at the Specification or Plan gate (the
      same submission) stay in the round and keep the model's edits. With no message id to key on,
      nothing is re-seeded.
    - A new round re-seeds DRAFT_SPEC_PATH (it is committed and used to carry ticket N's delta into
      ticket N+1), with one `{us_id, decision: None, reason: ""}` story_decisions row per live
      story, and snapshots the approved specification to ROUND_BASE_SPEC_PATH. Within the round
      everything is judged against that snapshot -- after a Plan-gate correction the approved
      specification is this ticket's own, which would make the ticket's own changes invisible.
    - Writes PRD_CHANGES_SCRATCH_PATH from the requirements-prd stage's approved content, every
      call (see that constant).
    - Returns the compact `live_stories` list (id/title/deferred) the draft prompt shows -- so the
      model works through every existing story instead of discovering the ids on its own.
    """
    prd_content = ((state.get("stages") or {}).get("requirements-prd") or {}).get("approved_content") or {}
    await repo_files.write_repo_file(
        provider, thread_id, PRD_CHANGES_SCRATCH_PATH,
        json.dumps({"changes": prd_content.get("changes") or [], "added": prd_content.get("added") or []}, indent=2),
    )
    from . import workflow_persistence

    approved_raw = await repo_files.read_repo_file(
        provider, thread_id, workflow_persistence.SPECIFICATION_APPROVED_PATH
    ) or ""
    approved_sha = hashlib.sha256(approved_raw.encode("utf-8")).hexdigest()
    message_id = state.get("consumed_message_id")
    if message_id:
        await _reseed_if_new_round(provider, thread_id, message_id, approved_raw, approved_sha)
    live = [s for s in (await read_round_base_specification(provider, thread_id)).get("user_stories") or [] if s.get("id")]
    context = await hydrate_ticket_mode_context(thread_id, state, provider)
    if context is None:
        return None
    return {
        **context,
        "live_stories": [
            {"id": s["id"], "title": s.get("title", ""), "deferred": bool(s.get("deferred"))} for s in live
        ],
    }


async def _reseed_if_new_round(
    provider: SandboxProvider, thread_id: str, message_id: str, approved_raw: str, approved_sha: str,
) -> None:
    """hydrate_specification_ticket_context's round rule: unless SEED_SIDECAR_PATH shows this round was
    seeded for `message_id` or for the approved specification hashing to `approved_sha`, starts a new
    round -- re-seeds DRAFT_SPEC_PATH (one unclassified story_decisions row per live story), snapshots
    the approved specification to ROUND_BASE_SPEC_PATH and records the new sidecar. An unreadable or
    non-object sidecar counts as no round."""
    raw_sidecar = await repo_files.read_repo_file(provider, thread_id, SEED_SIDECAR_PATH)
    try:
        sidecar = json.loads(raw_sidecar) if raw_sidecar else {}
    except json.JSONDecodeError:
        sidecar = {}
    sidecar = sidecar if isinstance(sidecar, dict) else {}
    same_round = bool(sidecar) and (
        sidecar.get("message_id") == message_id or sidecar.get("approved_sha") == approved_sha
    )
    if not same_round:
        approved = await _read_approved_specification(provider, thread_id)
        seed = _ticket_seed(approved)
        seed["story_decisions"] = [
            {"us_id": s["id"], "decision": None, "reason": ""}
            for s in approved.get("user_stories") or [] if s.get("id")
        ]
        await repo_files.write_repo_file(provider, thread_id, DRAFT_SPEC_PATH, json.dumps(seed, indent=2))
        await repo_files.write_repo_file(provider, thread_id, ROUND_BASE_SPEC_PATH, approved_raw or "{}")
        await repo_files.write_repo_file(
            provider, thread_id, SEED_SIDECAR_PATH, json.dumps({"message_id": message_id, "approved_sha": approved_sha})
        )


_DECISION_ROW_STYLE = {
    # decision -> (label, tone, sort order). Unclassified first: it is what a reviewer must act on.
    None: ("Not classified", "missing", 0),
    "retired": ("Retired", "retired", 1),
    "modified": ("Modified", "modified", 2),
    "unchanged": ("Unchanged", "unchanged", 3),
}


def build_story_decision_rows(
    approved_specification: dict[str, Any], story_decisions: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The Specification review screen's story-decision table, one row per story of the last
    approved specification: `{us_id, title, decision_label, tone, reason}`, sorted so what needs a
    reviewer's eye comes first (unclassified, retired, modified, then unchanged). A story with no
    valid row still gets one ("Not classified") -- in YOLO a failed spec.story_decisions check is
    advisory and still reaches the human. Server-built view model; the frontend only maps tone to a
    class. Pure."""
    declared = {
        row.get("us_id"): row for row in story_decisions if isinstance(row, dict) and row.get("us_id")
    }
    rows = []
    for story in approved_specification.get("user_stories") or []:
        us_id = story.get("id")
        if not us_id:
            continue
        row = declared.get(us_id) or {}
        decision = row.get("decision") if row.get("decision") in _DECISION_ROW_STYLE else None
        label, tone, order = _DECISION_ROW_STYLE[decision]
        rows.append((order, {
            "us_id": us_id, "title": story.get("title", ""), "decision_label": label, "tone": tone,
            "reason": str(row.get("reason") or ""), "prd_change_ids": list(row.get("prd_change_ids") or []),
        }))
    return [row for _order, row in sorted(rows, key=lambda pair: pair[0])]


def _story_citations_by_change(story_decisions: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Each PRD change id -> the `US-n (decision)` labels of the modified/retired story decisions that
    cite it in prd_change_ids, in decision order. Pure."""
    by_change: dict[str, list[str]] = {}
    for row in story_decisions:
        if isinstance(row, dict) and row.get("decision") in ("modified", "retired"):
            for change_id in row.get("prd_change_ids") or []:
                by_change.setdefault(change_id, []).append(f"{row.get('us_id')} ({row.get('decision')})")
    return by_change


def build_prd_change_rows(
    changes: list[dict[str, Any]], story_decisions: list[dict[str, Any]], without_story: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The Specification review screen's PRD-change table, one row per `PC-n` change this round's
    PRD merge declared: `{id, label, tone, prior_text, new_text, delta_quote, addressed_by}`, the
    unaccounted ones first. "Accounted for" is the same rule spec.prd_changes_addressed enforces: a
    modified/retired story decision citing it, or a prd_changes_without_story reason. Pure."""
    by_change = _story_citations_by_change(story_decisions)
    reasons = {
        r.get("change_id"): str(r.get("reason") or "").strip() for r in without_story if isinstance(r, dict)
    }
    rows = []
    for change in changes:
        change_id = change.get("id")
        if by_change.get(change_id):
            addressed_by = ", ".join(by_change[change_id])
        elif reasons.get(change_id):
            addressed_by = f"No spec impact: {reasons[change_id]}"
        else:
            addressed_by = ""
        kind = "Modified" if change.get("kind") == "modified" else "Removed"
        rows.append((0 if not addressed_by else 1, {
            "id": change_id,
            "label": kind + (" (implied)" if change.get("basis") == "implied" else ""),
            "tone": ("modified" if kind == "Modified" else "removed") if addressed_by else "missing",
            "prior_text": change.get("prior_text", ""), "new_text": change.get("new_text", ""),
            "delta_quote": change.get("delta_quote", ""), "addressed_by": addressed_by or "Not accounted for",
        }))
    return [row for _order, row in sorted(rows, key=lambda pair: pair[0])]


# own_ac_ids_from_specification moved to gates/wireframe_linkage_checks.py (2026-09-30, Task 12,
# imported above unchanged) -- check_plan_step_coverage_and_rework needs it and that module cannot
# import spec_ledger.py (see its own header). Re-exported under this exact name so every existing
# `spec_ledger.own_ac_ids_from_specification(...)` caller (hydrate_ac_to_tests_ticket_mode_context
# below, ac_coverage_gate.py, exit_nodes.py, rebuild.py, metrics_nodes.py, write_scope_gate.py) is
# unaffected -- a straight code move, not a fork.


async def hydrate_ac_to_tests_ticket_mode_context(
    thread_id: str, state: "GraphState", provider: SandboxProvider
) -> dict[str, Any] | None:
    """StageSpec.draft_prompt_context_from_repo_file for the ac-to-tests stage.

    hydrate_ticket_mode_context's own sibling, but a coarser "the ledger has entries" check is
    wrong here: by the time ac-to-tests drafts, THIS ticket's own specification stage has already
    run sync_ledger and populated the ledger with its own ACs, so "entries exist" is trivially true
    even on a project's very first ticket. What actually matters is whether the ledger holds any
    ACTIVE Acceptance Criterion this ticket's own approved Specification doesn't itself list --
    i.e. a genuine multi-ticket project, not a first pass.

    Returns None (no extra segment) when every active ledger AC belongs to this ticket's own
    Specification. Never short-circuits drafting -- see draft_prompt_context_from_repo_file's own
    docstring on StageSpec; ac-to-tests still writes real tests for its own ACs either way, this
    only tells it not to also chase every other ticket's."""
    entries = await load_ledger(provider, thread_id)
    ledger_ac_ids = {
        e["id"] for e in entries if e.get("kind") == "acceptance_criterion" and e.get("status") in ("active", "revised")
    }
    specification = (state.get("stages") or {}).get("specification", {}).get("approved_content") or {}
    own_ac_ids = own_ac_ids_from_specification(specification)
    return {"ticket_mode_baseline": True} if (ledger_ac_ids - own_ac_ids) else None


def _next_us_number(entries: list[dict[str, Any]]) -> int:
    """The next user-story number: one past the highest ever allocated, retired stories included."""
    numbers = [int(e["id"].split("-")[1]) for e in entries if e.get("kind") == "user_story"]
    return (max(numbers) + 1) if numbers else 1


def _next_ac_number(entries: list[dict[str, Any]], parent_us_id: str) -> int:
    """The next criterion number under parent_us_id: one past the highest ever allocated there, retired
    ones included."""
    numbers = [
        int(e["id"].rsplit(".", 1)[-1])
        for e in entries
        if e.get("kind") == "acceptance_criterion" and e.get("parent_us_id") == parent_us_id
    ]
    return (max(numbers) + 1) if numbers else 1


def allocate_next_id(entries: list[dict[str, Any]], kind: EntryKind, parent_us_id: str | None = None) -> str:
    """Monotonic per kind, never reused even after retirement -- derived by scanning every entry
    ever recorded (retired ones are never physically removed from the list), not a separate
    counter field, so this is correct by construction rather than by keeping two things in sync.
    """
    if kind == "user_story":
        return f"US-{_next_us_number(entries):04d}"
    if parent_us_id is None:
        raise ValueError("acceptance_criterion allocation requires parent_us_id")
    return f"{parent_us_id}.{_next_ac_number(entries, parent_us_id)}"


def _find(entries: list[dict[str, Any]], entry_id: str) -> dict[str, Any] | None:
    """The entry with entry_id, or None."""
    for entry in entries:
        if entry.get("id") == entry_id:
            return entry
    return None


# _normalize_text/_find_duplicate_by_text (the exact-text citation-drop dedup check) used to be
# defined here; extracted 2026-09-29 (Task 11) into gates/ledger_sync_checks.py (imported above,
# as `find_duplicate_by_text` -- no leading underscore, now that it's a shared export) alongside
# sync_ledger's own existing_us_id/existing_ac_id/retired_us_ids/retired_ac_ids/bug_affected_ac_ids
# citation-validity checks, so the sandbox's own same-turn Stop hook (check-ledger-sync-stop.mjs)
# can shell out to the REAL implementation instead of a hand-ported, unguarded JS twin. See that
# module's own docstring for the full rule inventory.

# check_narrative_format (and its _NARRATIVE_RE/_NON_STAKEHOLDER_ROLE_WORDS backing) used to be
# defined here; extracted 2026-09-29 into gates/narrative_format_checks.py (imported above) so the
# sandbox's own same-turn Stop hook (check-narrative-format-stop.mjs) can shell out to the REAL
# implementation instead of a hand-ported, unguarded JS twin. See that module's own docstring.


def _revise_story_entry(updated: list[dict[str, Any]], existing_us_id: str, story: dict[str, Any], run_id: str) -> bool:
    """sync_ledger: apply a re-cited story to its ledger entry; returns whether the draft defers it."""
    entry = _find(updated, existing_us_id)
    # Deferred scope (user requirement 2026-08-31): a story marked deferred in the draft is
    # specified but parked -- not in the work queue, not crossed out. Citing a deferred
    # entry WITHOUT the flag promotes it back to live ("activated"), the delta flow that
    # builds just that slice.
    was_deferred = entry.get("status") == "deferred"
    story_deferred = bool(story.get("deferred"))
    entry["status"] = "deferred" if story_deferred else "revised"
    # last_revised_run_id bumps ONLY on a real title change: an identical re-cite is not a
    # revision, and stamping it polluted _diff_ledger/CHANGELOG with phantom "Revised"
    # rows and would misreport change_status as "modified".
    new_title = story.get("title", entry.get("title", ""))
    new_narrative = story.get("narrative", entry.get("narrative", ""))
    if new_title != entry.get("title") or new_narrative != entry.get("narrative", ""):
        entry["title"] = new_title
        entry["narrative"] = new_narrative
        entry["last_revised_run_id"] = run_id
    if story_deferred != was_deferred:
        entry["last_revised_run_id"] = run_id
        if was_deferred:
            entry["activated_run_id"] = run_id
    # Access (P16): a re-cite without it keeps the stored tag. A given tag is always
    # written, but only a real access change is a revision -- tagging a legacy story
    # signed_in is what it already read as (story_access_differs, A40).
    if story.get("access") is not None:
        if story_access_differs(story, entry):
            entry["last_revised_run_id"] = run_id
        entry["access"], entry["roles"] = story_access(story)
    return story_deferred


def _append_new_story(
    story: dict[str, Any], updated: list[dict[str, Any]], run_id: str, source_ticket_id: str | None,
) -> tuple[bool, str]:
    """sync_ledger: allocate and append a new story entry; returns (deferred, its new id)."""
    story_deferred = bool(story.get("deferred"))
    resolved_us_id = allocate_next_id(updated, "user_story")
    new_entry = {
        "id": resolved_us_id,
        "kind": "user_story",
        "status": "deferred" if story_deferred else "active",
        "title": story.get("title", ""),
        "narrative": story.get("narrative", ""),
        "first_seen_run_id": run_id,
        "last_revised_run_id": run_id,
    }
    if source_ticket_id is not None:
        new_entry["source_ticket_id"] = source_ticket_id
    if story.get("access") is not None:
        new_entry["access"], new_entry["roles"] = story_access(story)
    updated.append(new_entry)
    return story_deferred, resolved_us_id


def _sync_story_criteria(
    story_deferred: bool, story: dict[str, Any], resolved_us_id: str, updated: list[dict[str, Any]], run_id: str,
    ledger_was_empty: bool, source_ticket_id: str | None, touched_ids: set[str], fail: Any,
) -> None:
    """sync_ledger: resolve one story's acceptance criteria against the ledger (cite or allocate)."""
    for ac in story.get("acceptance_criteria") or []:
        # A deferred story defers all of its criteria; an individual AC may also defer alone.
        ac_deferred = bool(ac.get("deferred")) or story_deferred
        existing_ac_id = ac.get("existing_ac_id")
        if existing_ac_id is not None:
            problem = check_existing_ac_id_citation(existing_ac_id, ac.get("id"), resolved_us_id, updated)
            if problem:
                fail(SPEC_LEDGER_CITATIONS, problem)
                continue
            ac_entry = _find(updated, existing_ac_id)
            ac_was_deferred = ac_entry.get("status") == "deferred"
            ac_entry["status"] = "deferred" if ac_deferred else "revised"
            if ac_deferred != ac_was_deferred:
                ac_entry["last_revised_run_id"] = run_id
                if ac_was_deferred:
                    ac_entry["activated_run_id"] = run_id
            new_description = ac.get("description", ac_entry.get("description", ""))
            if new_description != ac_entry.get("description"):
                # The requirement genuinely changed: bump last_revised only for real changes
                # (see the matching user-story comment above). Its delivered code/tests are
                # redone from the approval's `reworded` stamp, never a sync marker (A40).
                ac_entry["description"] = new_description
                ac_entry["last_revised_run_id"] = run_id
            # Metadata, not a requirement-wording change -- synced independently of the
            # description above, never bumps last_revised_run_id.
            ac_entry["ui_related"] = ac.get("ui_related", ac_entry.get("ui_related", False))
            resolved_ac_id = existing_ac_id
        else:
            ac_dup = None if ledger_was_empty else find_duplicate_by_text(
                updated, "acceptance_criterion", ac.get("description", ""), touched_ids
            )
            if ac_dup is not None:
                fail(SPEC_LEDGER_DUPLICATES, duplicate_ac_reason(ac, ac_dup))
                continue
            resolved_ac_id = allocate_next_id(updated, "acceptance_criterion", resolved_us_id)
            new_ac_entry = {
                "id": resolved_ac_id,
                "kind": "acceptance_criterion",
                "parent_us_id": resolved_us_id,
                "status": "deferred" if ac_deferred else "active",
                "description": ac.get("description", ""),
                "ui_related": ac.get("ui_related", False),
                "first_seen_run_id": run_id,
                "last_revised_run_id": run_id,
            }
            if source_ticket_id is not None:
                new_ac_entry["source_ticket_id"] = source_ticket_id
            updated.append(new_ac_entry)

        ac["id"] = resolved_ac_id
        touched_ids.add(resolved_ac_id)


def _retire_stories(
    updated: list[dict[str, Any]], run_id: str, retired_us_ids: list[str] | None, touched_ids: set[str], fail: Any,
) -> None:
    """sync_ledger: the explicit story retirements -- a bad citation fails the sync
    (check_retired_us_id); a live story named in retired_us_ids is retired along with its own
    live criteria."""
    for us_id in retired_us_ids or []:
        problem = check_retired_us_id(us_id, updated, touched_ids)
        if problem:
            fail(SPEC_LEDGER_RETIREMENTS, problem)
            continue
        entry = _find(updated, us_id)
        if entry.get("status") in ("active", "revised", "deferred"):
            entry["status"] = "retired"
            entry["last_revised_run_id"] = run_id
            # Cascade: see sync_ledger's own docstring -- ac_coverage_gate only looks at an
            # AC's own status, never its parent's, so an orphaned "active" AC under a retired
            # story would still be treated as required coverage.
            #
            # Safe by construction, not just in practice (Task 10 sweep item #5 -- recording the
            # proof here so a future reader doesn't have to re-derive it): this loop only runs for
            # a us_id that is NOT in touched_ids (the `if us_id in touched_ids: ... continue` guard
            # above already ruled out "revised AND retired in the same draft" for the story
            # itself). Revising one of THIS story's own ACs via existing_ac_id requires nesting
            # that AC inside a draft story block whose own existing_us_id resolves to this same
            # us_id -- which would add us_id to touched_ids and hit that same guard. So a story
            # reaching this cascade can never have one of its children simultaneously revised by
            # this same draft; any child already sitting in "revised" got there from an earlier
            # run, and flipping it to "retired" now is exactly the cascade sync_ledger's
            # docstring documents, not a live contradiction.
            for child in updated:
                if (
                    child.get("kind") == "acceptance_criterion"
                    and child.get("parent_us_id") == us_id
                    and child.get("status") in ("active", "revised", "deferred")
                ):
                    child["status"] = "retired"
                    child["last_revised_run_id"] = run_id


def _cascade_deferrals_and_retirements(
    updated: list[dict[str, Any]], run_id: str, deferred_story_ids: set[str], retired_us_ids: list[str] | None,
    touched_ids: set[str], fail: Any, retired_ac_ids: list[str] | None,
) -> None:
    """sync_ledger: park a deferred story's children, then apply the explicit retirements."""
    # Deferral cascades like retirement (same structural invariant: ac_coverage_gate/eligible_ac_ids
    # filter by an AC's OWN status): a deferred story's still-live children not re-emitted in this
    # draft park along with it, or the completeness/coverage machinery would keep demanding them.
    for child in updated:
        if (
            child.get("kind") == "acceptance_criterion"
            and child.get("parent_us_id") in deferred_story_ids
            and child.get("status") in ("active", "revised")
        ):
            child["status"] = "deferred"
            child["last_revised_run_id"] = run_id

    _retire_stories(updated, run_id, retired_us_ids, touched_ids, fail)

    for ac_id in retired_ac_ids or []:
        problem = check_retired_ac_id(ac_id, updated, touched_ids)
        if problem:
            fail(SPEC_LEDGER_RETIREMENTS, problem)
            continue
        entry = _find(updated, ac_id)
        if entry.get("status") in ("active", "revised", "deferred"):
            entry["status"] = "retired"
            entry["last_revised_run_id"] = run_id


def sync_ledger(
    entries: list[dict[str, Any]],
    draft_user_stories: list[dict[str, Any]],
    run_id: str,
    retired_ac_ids: list[str] | None = None,
    retired_us_ids: list[str] | None = None,
    source_ticket_id: str | None = None,
    bug_affected_ac_ids: list[str] | None = None,
    fully_reviewed: bool | None = None,
    now_iso: str | None = None,
) -> LedgerSyncResult:
    """The deterministic core of P2's ledger-sync gate.

    `now_iso` (traceability-matrix plan): real-date twin of `first_seen_run_id`/
    `last_revised_run_id` -- a run id alone can't render a human-readable "changed on" date. Rather
    than scatter a timestamp assignment next to every one of this function's own `_run_id` writes
    (this function has many), it is stamped once at the bottom, on every entry whose `_run_id`
    field this SAME call just set to `run_id` -- provably equivalent since nothing else in this
    function ever writes `run_id` into those fields. Defaults to "now" so existing callers that
    don't pass it keep working unchanged.

    Every user story/AC in `draft_user_stories` (schemas.Specification.user_stories, already
    .model_dump()'d) must either cite an existing, non-retired id it's revising via its own
    `existing_us_id`/`existing_ac_id` field, or be new (that field is None). Never trusts the
    model's own free-text `id` field as authoritative -- on success, every story/AC's `id` is
    overwritten in place with the ledger-resolved id, so what actually gets shown to the human and
    persisted as the eventual approved content always carries real, ledger-backed ids.

    Fails (passed=False) the whole sync -- not a partial commit -- on any of: a cited id that
    doesn't exist in the ledger, a cited id that belongs to a retired entry (ids are never
    reused), an AC cited under the wrong parent user story, or the draft's own `id` field
    disagreeing with what it cited as `existing_*_id` (an attempted renumbering).

    Deferred scope (user requirement 2026-08-31): a draft story/AC carrying `deferred: true`
    (schemas.UserStory/AcceptanceCriterion) is fully specified but parked -- ledger status
    "deferred", excluded from eligible_ac_ids and every live-status gate filter, NOT crossed out.
    A story-level flag defers all of its criteria (including still-live children not re-emitted in
    this draft -- same cascade rationale as retirement). Re-citing a deferred entry without the
    flag promotes it back to "revised" and stamps `activated_run_id`, which change_status reports
    as "activated". Deferral is reversible parking; retirement stays the only terminal state.

    `retired_ac_ids`/`retired_us_ids` (schemas.Specification's own fields of the same name) name
    ledger entries this draft explicitly declares no longer belong -- the ONLY way an entry's
    status ever becomes `"retired"`. There is deliberately no "anything not re-cited this round
    gets retired" fallback (Ruling 3, docs/superpowers/plans/part-3-tickets-tasks.md). That
    unconditional auto-retire step used to run here, and it was safe only by accident: the
    greenfield-leniency branch below already made it a no-op whenever the ledger started empty,
    which was the only project state this function had ever actually run against in production
    (one draft in flight per repo, ever, before multi-ticket-per-project existed). The instant a
    second ticket's Specification stage ran against a project whose ledger already held a first
    ticket's stories, that same loop retired every one of them the moment this ticket's own
    (correctly narrower) draft failed to re-cite them -- a real, confirmed data-corruption bug,
    not a hypothetical one. Explicit-only retirement fixes this for every project state (empty or
    not) with no mode/flag to get wrong: a story silently absent from this ticket's draft, because
    it belongs to unrelated work, now simply keeps whatever status it already had.

    Retirement validation is fail-closed, the same posture as every existing_us_id/existing_ac_id
    citation above: a named id that doesn't exist in the ledger, that exists but is the wrong kind
    (a `US-####` id inside `retired_ac_ids` or vice versa -- almost certainly the two fields
    swapped), or that's named here AND cited as existing_us_id/existing_ac_id in this same
    response (revise and retire are contradictory instructions) all fail the whole sync and land
    in `reasons` -- silently ignoring a malformed retirement citation would hide exactly the kind
    of model mistake this ledger exists to catch. A named id that's already `"retired"` is a
    harmless no-op (still guarded to only flip `"active"`/`"revised"` entries): re-naming an
    already-gone id is not a mistake worth failing the sync over.

    Retiring a `user_story` entry also retires its own still-`"active"`/`"revised"`
    `acceptance_criterion` children, even ones not separately named in `retired_ac_ids`:
    `agent/src/gates/ac_coverage_gate.py`'s `check_ac_coverage` filters required coverage purely
    by each AC's OWN status and never looks at its parent story's status, so a retired story with
    orphaned still-`"active"` ACs would keep demanding coverage for criteria whose story is gone.
    This is a plain structural invariant (retiring a container retires its contents), not the
    supersession-lineage machinery Ruling 3 explicitly defers.

    `source_ticket_id` (Tickets-view requirements-SOT work): stamped only onto entries CREATED by
    this call, so the elevated ledger doc can show which ticket introduced each requirement. Never
    backfilled onto a pre-existing entry revised/retired by a later ticket -- attribution names the
    entry's origin, not its most recent editor. None (the default) leaves new entries unstamped,
    same as every entry created before this field existed.

    `bug_affected_ac_ids` (file-based-editing plan, Part 5): the model's explicit declaration that
    a bug report is about these existing, LIVE acceptance criteria even though their wording is
    unchanged -- Specification.bug_affected_ac_ids, same category as retired_ac_ids, always
    validated the same fail-closed way: every id must already exist as a "acceptance_criterion"
    entry whose status is active/revised/deferred (a made-up, retired, or wrong-kind id fails the
    whole sync, same posture as a bad existing_ac_id/retired_ac_ids citation), and an id may not
    appear in BOTH bug_affected_ac_ids and retired_ac_ids in the same draft -- "this bug affects
    it" and "remove it" are contradictory claims, the same "revise or retire, never both" rule
    existing_ac_id/retired_ac_ids already enforce. Nothing is stamped here (A40): the approved
    specification's own bug_affected_ac_ids is what apply_tracking_resets_hook reads to clear the
    delivery stamps, reopening each id in eligible_ac_ids. None/empty is the ordinary case (most
    drafts are not bug reports); never force-populate
    it just because a ticket is classified work_kind="bug" -- a genuinely no-op bug ticket (already
    fixed, duplicate) must be able to leave this empty too.

    `fully_reviewed` (file-based-editing plan, Part 3's review-depth safety net): `None` means "do
    not enforce this lap" (no audit role for the calling stage, or the calling provider cannot
    verify transcripts -- see claude_chat_model.read_full_file_reads' own fail-open contract) --
    entries are neither stamped nor checked. `True` means the caller has transcript evidence the
    audit session read the WHOLE draft file this lap: every entry (kind="user_story" or
    "acceptance_criterion") whose status is active/revised/deferred gets `last_reviewed_run_id`
    stamped to `run_id`, not just the ones this draft actually touched -- a single mechanical
    action over the whole live set. `False` means the caller expected evidence but the file was
    only partially read (or not read at all) this lap -- no stamping happens, but any entry
    already stamped `last_reviewed_run_id == run_id` from an EARLIER lap of this same run_id stays
    stamped (stamps persist across every lap of one ticket's stage, not per-lap). Either way (True
    or False), a completeness sweep then runs: any live entry whose `last_reviewed_run_id != run_id`
    fails the whole sync, same shape as the existing_ac_id/retired_ac_ids validation above -- so a
    ticket's first lap without a genuine full read can never pass, but once one lap proves the
    whole file was read, later same-run_id laps stay passing without re-demanding it.
    """
    updated = [dict(e) for e in entries]
    reasons: list[str] = []
    tagged: list[tuple[str, str]] = []

    def fail(check: Check, problem: str) -> None:
        """Records a failure reason and tags it with the check it belongs to."""
        reasons.append(problem)
        tagged.append((check.id, problem))

    touched_ids: set[str] = set()
    deferred_story_ids: set[str] = set()

    # Pop the legacy reset marker (A40) wherever a ledger saved before still holds one -- nothing
    # reads it any more; resets are derived at approval (approval_reset_ids).
    for entry in updated:
        entry.pop(PENDING_RESET_FIELD, None)

    # Greenfield leniency: on an EMPTY ledger there is nothing an id citation could protect, and
    # models reliably hallucinate `existing_us_id: "US-1"` on a first run (observed live: three
    # verify cycles burned re-citing ids that never existed). Treat every citation as "new" then
    # instead of deadlocking the gate. A non-empty ledger keeps the strict fail-closed behavior.
    ledger_was_empty = not entries
    for story in draft_user_stories:
        existing_us_id = None if ledger_was_empty else story.get("existing_us_id")
        if ledger_was_empty:
            _drop_citations(story)
        if existing_us_id is not None:
            problem = check_existing_us_id_citation(existing_us_id, story.get("id"), updated)
            if problem:
                fail(SPEC_LEDGER_CITATIONS, problem)
                continue
            story_deferred = _revise_story_entry(updated, existing_us_id, story, run_id)
            resolved_us_id = existing_us_id
        else:
            dup = None if ledger_was_empty else find_duplicate_by_text(
                updated, "user_story", story.get("title", ""), touched_ids
            )
            if dup is not None:
                fail(SPEC_LEDGER_DUPLICATES, duplicate_story_reason(story, dup))
                continue
            story_deferred, resolved_us_id = _append_new_story(story, updated, run_id, source_ticket_id)

        story["id"] = resolved_us_id
        touched_ids.add(resolved_us_id)
        if story_deferred:
            deferred_story_ids.add(resolved_us_id)

        _sync_story_criteria(story_deferred, story, resolved_us_id, updated, run_id, ledger_was_empty, source_ticket_id, touched_ids, fail)

    _cascade_deferrals_and_retirements(updated, run_id, deferred_story_ids, retired_us_ids, touched_ids, fail, retired_ac_ids)

    _check_bug_affected_ids(bug_affected_ac_ids, retired_ac_ids, updated, fail)

    if reasons:
        return LedgerSyncResult(passed=False, reasons=reasons, updated_entries=entries, tagged=tagged)

    unread = _full_read_failure(updated, entries, run_id, fully_reviewed)
    if unread is not None:
        return unread

    _stamp_change_dates(updated, run_id, now_iso)
    return LedgerSyncResult(passed=True, reasons=[], updated_entries=updated)


def _drop_citations(story: dict[str, Any]) -> None:
    """sync_ledger's greenfield leniency: an empty ledger has nothing to cite, so the story and every
    one of its criteria is treated as new -- their existing_us_id/existing_ac_id cleared."""
    story["existing_us_id"] = None
    for ac in story.get("acceptance_criteria") or []:
        ac["existing_ac_id"] = None


def _check_bug_affected_ids(
    bug_affected_ac_ids: list[str] | None, retired_ac_ids: list[str] | None, updated: list[dict[str, Any]], fail: Any,
) -> None:
    """sync_ledger: fails the sync once per bug_affected_ac_ids entry that is not a live criterion in
    `updated` or is also named in retired_ac_ids (check_bug_affected_ac_id)."""
    retired_ac_id_set = set(retired_ac_ids or [])
    for bug_ac_id in bug_affected_ac_ids or []:
        problem = check_bug_affected_ac_id(bug_ac_id, updated, retired_ac_id_set)
        if problem:
            fail(SPEC_LEDGER_BUG_AFFECTED, problem)


def _full_read_failure(
    updated: list[dict[str, Any]], entries: list[dict[str, Any]], run_id: str, fully_reviewed: bool | None,
) -> LedgerSyncResult | None:
    """sync_ledger's review-depth safety net. `fully_reviewed` None: nothing stamped or checked (None).
    True: every live story/AC in `updated` is stamped last_reviewed_run_id=run_id first. Either way,
    the failed result (original `entries` kept) when a live entry was never fully reviewed under this
    run_id, else None."""
    if fully_reviewed is None:
        return None
    if fully_reviewed:
        for entry in updated:
            if entry.get("kind") in ("user_story", "acceptance_criterion") and entry.get("status") in (
                "active", "revised", "deferred",
            ):
                entry["last_reviewed_run_id"] = run_id
    # Count, not the id list: a first ticket's ids here are freshly allocated in `updated` and
    # never saved (this sync fails), so naming them sent the next draft chasing "ledger ids"
    # that did not exist -- observed 2026-09-18 (session 6244ef47, lap 2 rewrote the whole file
    # to "re-cite" them). The actionable fact is WHO must act: the AUDIT pass, by viewing the
    # whole file; the draft's content is not in question. Moved verbatim (2026-09-29, Task 11)
    # into gates/ledger_sync_checks.check_fully_reviewed_completeness -- called AFTER the
    # stamping loop above, so a lap that just proved a full read already has its stamps in
    # `updated` by the time this runs.
    completeness_problem = check_fully_reviewed_completeness(updated, run_id)
    if completeness_problem is not None:
        return LedgerSyncResult(
            passed=False, reasons=[completeness_problem], updated_entries=entries,
            tagged=[(SPEC_AUDIT_FULL_READ.id, completeness_problem)],
        )
    return None


def _stamp_change_dates(entries: list[dict[str, Any]], run_id: str, now_iso: str | None) -> None:
    """Real-date twin of first_seen_run_id/last_revised_run_id, stamped once per sync call rather
    than at each of the caller's many individual `_run_id` writes -- see sync_ledger's/
    sync_plan_ledger's own `now_iso` docstring. `first_seen_at` is set once and never overwritten
    (a later revision must not erase the original creation date); `last_revised_at` is refreshed on
    every call that actually bumped `last_revised_run_id` to this run_id."""
    stamp = now_iso or datetime.now(timezone.utc).isoformat(timespec="seconds")
    for entry in entries:
        if entry.get("first_seen_run_id") == run_id and "first_seen_at" not in entry:
            entry["first_seen_at"] = stamp
        if entry.get("last_revised_run_id") == run_id:
            entry["last_revised_at"] = stamp


def plan_step_tests(step: Mapping[str, Any]) -> list[dict[str, str]]:
    """A plan step's `tests` (schemas.PlanTest) as the ledger stores them: `{file, covers}` dicts,
    sorted so a reorder is not a revision. [] for a step, ledger entry or approved plan written
    before `tests` was carried. Pure."""
    tests = [t for t in step.get("tests") or [] if isinstance(t, Mapping)]
    return sorted(
        ({"file": str(t.get("file", "")), "covers": str(t.get("covers", ""))} for t in tests),
        key=lambda t: (t["file"], t["covers"]),
    )


def plan_step_from_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """A plan_step ledger entry back in schemas.PlanStep shape -- the inverse of sync_plan_ledger's
    mapping (`step_kind` -> `kind`). `tests` is always present ([] when none): diagram_gate writes
    these back as the next ticket's steps.json seed. Pure."""
    return {
        "id": entry["id"],
        "description": entry.get("description", ""),
        "ac_ids": entry.get("ac_ids") or [],
        "kind": entry.get("step_kind", "feature"),
        "ui_related": entry.get("ui_related", False),
        "removes_ids": entry.get("removes_ids") or [],
        "tests": plan_step_tests(entry),
    }


def _revise_plan_step(
    entry: dict[str, Any], new_description: str, new_ac_ids: list[str], new_step_kind: str, new_removes_ids: list[str],
    new_tests: Any, new_ui_related: bool, run_id: str,
) -> None:
    """sync_plan_ledger: write a re-sent step onto its existing entry; bump only on a real change."""
    entry["status"] = "revised"
    # tests are content, not metadata: a changed test obligation is a revised step.
    changed = (
        new_description != entry.get("description")
        or new_ac_ids != sorted(entry.get("ac_ids") or [])
        or new_step_kind != entry.get("step_kind", "feature")
        or new_removes_ids != sorted(entry.get("removes_ids") or [])
        or new_tests != plan_step_tests(entry)
    )
    entry["description"] = new_description
    entry["ac_ids"] = new_ac_ids
    entry["step_kind"] = new_step_kind
    # Metadata, not content -- synced independently, never bumps last_revised_run_id (same
    # "ui_related is metadata" discipline sync_ledger already applies to AC.ui_related).
    entry["ui_related"] = new_ui_related
    entry["removes_ids"] = new_removes_ids
    entry["tests"] = new_tests
    if changed:
        entry["last_revised_run_id"] = run_id


def _retire_plan_steps(
    retired_step_ids: list[str] | None, reasons: list[str], updated: list[dict[str, Any]], touched_ids: set[str], run_id: str,
) -> None:
    """sync_plan_ledger: validate (into `reasons`) and apply the explicit step retirements."""
    # Validity (existence/kind/revise-or-retire contradiction) moved to
    # gates/wireframe_linkage_checks.check_retired_step_ids (2026-09-29, Task 9) -- same messages,
    # so check-plan-citations-stop.mjs can shell out to the REAL implementation instead of its own
    # hand-ported copy. The mutation itself (flipping a validly-retired step's status) stays here:
    # this function is the authoritative, stateful ledger writer that pure module has no business
    # duplicating.
    retired_ids = retired_step_ids or []
    reasons.extend(check_retired_step_ids(retired_ids, updated, touched_ids))
    for step_id in retired_ids:
        entry = _find(updated, step_id)
        if (
            entry is not None
            and entry.get("kind") == "plan_step"
            and step_id not in touched_ids
            and entry.get("status") in ("active", "revised")
        ):
            entry["status"] = "retired"
            entry["last_revised_run_id"] = run_id


def sync_plan_ledger(
    entries: list[dict[str, Any]],
    draft_plan_steps: list[dict[str, Any]],
    run_id: str,
    retired_step_ids: list[str] | None = None,
    fully_reviewed: bool | None = None,
    now_iso: str | None = None,
) -> LedgerSyncResult:
    """`now_iso`: see sync_ledger's own docstring -- same _stamp_change_dates convention, applied
    to plan_step entries' first_seen_run_id/last_revised_run_id here too.

    File-based-editing plan, Part 2 sect. 5: plan's completeness gate, sharing sync_ledger's
    same ledger FILE (EntryKind="plan_step") rather than a second, independently-evolving
    implementation -- reuses load_ledger/save_ledger/_find unchanged.

    Deliberately simpler than sync_ledger's two-tier US/AC scheme: single-level (no parent/child,
    no deferred cascade -- plan steps have no deferred concept) and identity-direct.
    schemas.PlanStep.id (e.g. "PS-1") is trusted as the real ledger id directly -- there is no
    placeholder/citation indirection the way UserStory/AcceptanceCriterion need
    (existing_us_id/existing_ac_id vs. a same-response-scoped `id` placeholder); the model assigns
    a stable id itself and keeps citing that same id on every later revision, so "found by this
    id" IS "cites this existing entry."

    Every entry in `draft_plan_steps` (schemas.PlanStep, .model_dump()'d) is either a revision of
    an existing ledger entry sharing its own `id` (status flips to "revised"; `last_revised_run_id`
    bumps only when `description`/`ac_ids`/`kind`/`removes_ids`/`tests` actually changed -- never
    `ui_related` -- same "real change only" discipline as
    sync_ledger's title/description bump) or a brand-new one (status "active"). A step id that
    collides with a non-plan-step entry, or refers to an already-retired step (ids are never
    reused), fails the whole sync -- same fail-closed posture as sync_ledger's own citation checks.

    `retired_step_ids` names ids no longer in the plan -- the ONLY way a step's status becomes
    "retired" (explicit-only retirement, same Ruling 3 reasoning sync_ledger's own docstring
    explains: a step silently absent from this draft simply keeps its current status).

    `fully_reviewed`: identical contract to sync_ledger's own parameter -- see its docstring --
    scoped to kind="plan_step" entries here instead of user_story/acceptance_criterion.

    Deliberately does NOT compute the "missing_live" completeness sweep (which still-live steps
    from the LAST-APPROVED plan are absent from this draft) -- that lives at the call site
    (gates/diagram_gate.py's verify_plan_diagrams), mirroring exactly how graph.py's
    _verify_specification_ledger computes its own missing_live sweep around sync_ledger rather than
    inside it. This function only validates citation/retirement mechanics, same division of labor
    as sync_ledger.
    """
    updated = [dict(e) for e in entries]
    reasons: list[str] = []
    touched_ids: set[str] = set()

    for step in draft_plan_steps:
        step_id = step.get("id")
        # Id-missing/id-collision guard: moved to gates/wireframe_linkage_checks.py (2026-09-30,
        # Task 12) so check-plan-citations-stop.mjs can shell out to the REAL implementation
        # instead of a second, independently-drifting copy (same pattern as check_retired_step_ids
        # below). `entry` is looked up against `updated` -- THIS function's own incrementally-
        # mutated snapshot -- so a within-draft duplicate id is still checked exactly the way it
        # always was; check_plan_step_id_guard itself is the single-step guard, its own docstring
        # explains why (a Stop hook has no such incremental snapshot, and uses the batch wrapper
        # check_plan_step_ids against a static ledger instead).
        entry = _find(updated, step_id) if step_id else None
        guard_problem = check_plan_step_id_guard(step_id, entry)
        if guard_problem:
            reasons.append(guard_problem)
            continue
        new_description = step.get("description", "")
        new_ac_ids = sorted(step.get("ac_ids") or [])
        # "step_kind" (feature/infrastructure), not "kind" -- this ledger entry's own `kind` field
        # already means EntryKind ("plan_step"); PlanStep.kind is a different axis entirely and
        # would silently collide/overwrite it if stored under the same key.
        new_step_kind = step.get("kind", "feature")
        new_ui_related = bool(step.get("ui_related", False))
        new_removes_ids = sorted(step.get("removes_ids") or [])
        new_tests = plan_step_tests(step)
        if entry is None:
            updated.append({
                "id": step_id,
                "kind": "plan_step",
                "status": "active",
                "description": new_description,
                "ac_ids": new_ac_ids,
                "step_kind": new_step_kind,
                "ui_related": new_ui_related,
                "removes_ids": new_removes_ids,
                "tests": new_tests,
                "first_seen_run_id": run_id,
                "last_revised_run_id": run_id,
            })
        else:
            _revise_plan_step(entry, new_description, new_ac_ids, new_step_kind, new_removes_ids, new_tests, new_ui_related, run_id)
        touched_ids.add(step_id)

    _retire_plan_steps(retired_step_ids, reasons, updated, touched_ids, run_id)

    if reasons:
        return LedgerSyncResult(passed=False, reasons=reasons, updated_entries=entries)

    unread = _plan_full_read_failure(updated, entries, run_id, fully_reviewed)
    if unread is not None:
        return unread

    _stamp_change_dates(updated, run_id, now_iso)
    return LedgerSyncResult(passed=True, reasons=[], updated_entries=updated)


def _plan_full_read_failure(
    updated: list[dict[str, Any]], entries: list[dict[str, Any]], run_id: str, fully_reviewed: bool | None,
) -> LedgerSyncResult | None:
    """sync_plan_ledger's review-depth safety net, sync_ledger's _full_read_failure for plan steps:
    `fully_reviewed` None checks nothing (None); True stamps every live step in `updated` first;
    either way, the failed result (original `entries` kept) when a live step was never fully
    reviewed under this run_id, else None."""
    if fully_reviewed is None:
        return None
    if fully_reviewed:
        for entry in updated:
            if entry.get("kind") == "plan_step" and entry.get("status") in ("active", "revised"):
                entry["last_reviewed_run_id"] = run_id
    not_reviewed = [
        e["id"]
        for e in updated
        if e.get("kind") == "plan_step"
        and e.get("status") in ("active", "revised")
        and e.get("last_reviewed_run_id") != run_id
    ]
    if not_reviewed:
        # Count, not the id list -- same reasoning as sync_ledger's message (_full_read_failure).
        return LedgerSyncResult(
            passed=False,
            reasons=[
                "the AUDIT session did not prove it read the ENTIRE steps.json file this lap "
                f"({len(not_reviewed)} still-live steps unconfirmed). The audit pass must view the "
                "whole file -- one full Read, or offset/limit reads that together cover every "
                "line -- before resubmitting. No content change is implied."
            ],
            updated_entries=entries,
        )
    return None


def upsert_questions(
    entries: list[dict[str, Any]], questions: list[dict[str, Any]], run_id: str
) -> list[dict[str, Any]]:
    """Durable question provenance (user requirement 2026-08-31): merge the draft's FULL question
    ledger (schemas.SpecQuestion rows, .model_dump()'d) into the entries list as
    kind="clarifying_question" rows keyed by the model's stable question id. The draft's latest
    word wins on question text/status/answer; rows are never deleted -- answered and assumed
    history alongside the US/AC ids is exactly what lets every resolution trace back to the
    requirements document. Pure; mutates and returns `entries` for save_ledger."""
    by_id = {e.get("id"): e for e in entries if e.get("kind") == "clarifying_question"}
    for q in questions:
        if not isinstance(q, dict):
            continue
        qid = str(q.get("id") or "").strip()
        if not qid:
            continue
        row = by_id.get(qid)
        if row is None:
            row = {"kind": "clarifying_question", "id": qid, "raised_run_id": run_id}
            entries.append(row)
            by_id[qid] = row
        if q.get("question"):
            row["question"] = str(q["question"])
        row["status"] = q.get("status") or row.get("status") or "open"
        if q.get("answer"):
            row["answer"] = str(q["answer"])
        row["updated_run_id"] = run_id
    return entries


def render_live_user_stories(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Assembles the full `user_stories` list (schemas.Specification shape) from the ledger's own
    live-status bookkeeping instead of trusting the model to have re-emitted everything.
    Requirements-delta pivot: the draft/audit model's `DRAFT_SPEC_PATH` submission is now
    delta-only -- new stories/ACs plus anything it explicitly touched via existing_us_id/
    existing_ac_id or listed in retired_us_ids/retired_ac_ids -- validated and merged into
    `entries` by `sync_ledger` above; THIS function is what turns that merged ledger back into the
    complete list written to SPECIFICATION_APPROVED_PATH and shown at the human gate. That is the
    same guarantee the old "every draft must be the WHOLE specification" completeness gate existed
    to provide (2026-08-31, two live incidents), but it now comes from reading the ledger's own
    status/text bookkeeping rather than trusting model re-emission fidelity -- a story/AC can no
    longer be silently dropped just because a redraft didn't happen to repeat it.

    Every still-live (active/revised/deferred) user_story entry becomes a UserStory, nesting every
    still-live acceptance_criterion entry whose parent_us_id matches. Every OTHER top-level
    Specification field (title/summary/work_kind/assumptions/out_of_scope/questions/
    attachment_notes/retired_ac_ids/retired_us_ids/bug_affected_ac_ids) is untouched here -- those
    stay small and cheap for the model to resubmit each round, so the caller assigns only
    `content_dict["user_stories"] = render_live_user_stories(entries)` in place, preserving
    `content_dict`'s own object identity (the established `stage["draft"]` contract -- see
    `_verify_specification_ledger`'s docstring). Pure; does not mutate its input.
    """
    live_statuses = ("active", "revised", "deferred")
    acs_by_parent: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        if entry.get("kind") == "acceptance_criterion" and entry.get("status") in live_statuses:
            acs_by_parent.setdefault(entry.get("parent_us_id"), []).append(entry)

    user_stories: list[dict[str, Any]] = []
    for entry in entries:
        if entry.get("kind") != "user_story" or entry.get("status") not in live_statuses:
            continue
        # access None = never tagged (reads signed_in); a stored unknown value renders roles [] (A29).
        access, roles = story_access(entry) if entry.get("access") is not None else (None, [])
        user_stories.append(
            {
                "id": entry["id"],
                "existing_us_id": entry["id"],
                "title": entry.get("title", ""),
                "narrative": entry.get("narrative", ""),
                "deferred": entry.get("status") == "deferred",
                "access": access,
                "roles": roles,
                "acceptance_criteria": [
                    {
                        "id": ac["id"],
                        "existing_ac_id": ac["id"],
                        "description": ac.get("description", ""),
                        "deferred": ac.get("status") == "deferred",
                        "ui_related": bool(ac.get("ui_related", False)),
                    }
                    for ac in acs_by_parent.get(entry["id"], [])
                ],
            }
        )

    return user_stories


def change_status(
    entry: dict[str, Any], run_id: str
) -> Literal["new", "modified", "deleted", "unchanged", "deferred", "activated"]:
    """Derived per-run change classification -- deliberately computed, never stored: sync_ledger
    already stamps first_seen/last_revised (and retire/defer paths stamp last_revised), so a stored
    copy could only ever drift from these. "deleted" wins over "new" for an entry created and
    retired inside the same run's draft laps; "deferred" likewise wins for one created straight
    into the parked state, and "activated" (a deferred entry promoted back to live this run) wins
    over plain "modified".
    """
    if entry.get("status") == "retired" and entry.get("last_revised_run_id") == run_id:
        return "deleted"
    if entry.get("status") == "deferred" and entry.get("last_revised_run_id") == run_id:
        return "deferred"
    if entry.get("activated_run_id") == run_id:
        return "activated"
    if entry.get("first_seen_run_id") == run_id:
        return "new"
    if entry.get("last_revised_run_id") == run_id:
        return "modified"
    return "unchanged"


def gate_change_status(
    old: dict[str, Any] | None, new: dict[str, Any], *, reopened: bool = False
) -> Literal["new", "modified", "unchanged", "deferred", "activated", "reopened"]:
    """Per-GATE change classification for the review UI: what changed versus the specification
    the human last actually APPROVED -- not the ledger's own rolling pre-sync state, and not
    change_status's per-RUN classification (both wrong here, for different reasons):

    - change_status (above) is per-RUN: every gate-rejection redraft shares one run_id, so an
      in-session rewording badged "new" forever (observed live 2026-08-31, S3 soft-delete
      revision).
    - An EARLIER version of this function compared against the ledger's pre-sync state instead,
      reasoning that the ledger only persists on a passing verify and a passing verify is what
      reaches the gate. That reasoning breaks across a reject-and-redraft cycle that happens
      BEFORE the human ever approves anything: sync_ledger (and the ledger save) already ran
      during the FIRST draft's verify, so the ledger enters the SECOND draft's verify already
      populated -- a story re-cited unchanged from that never-approved first draft then compared
      "unchanged" against it, even though the human had never seen it as anything but a fresh
      "new" story (observed live 2026-08-31: a 6-story spec redrafted once before approval badged
      only the ONE genuinely-added story "new" and silently dropped the badge from the other
      five).

    The specification a human last approved is the only content guaranteed NOT to change across
    any number of reject-before-approval redraft cycles (nothing is written there until a real
    approval), so it is the correct, stable baseline. `old`/`new` are `{"text": str, "deferred":
    bool}` shapes lifted straight from Specification content (previously-approved vs current
    draft) -- never ledger entries, which have no comparable "was this deferred before" signal of
    their own beyond the ledger's independent bookkeeping. A story's shape may also carry
    `access`/`roles`: an access change (story_access_differs) is "modified" too; a shape without
    them (a criterion, a pre-Phase-2 approved story) reads signed_in on both sides. Pure.

    old=None means this id did not exist in the previously-approved specification at all (a
    genuinely new ticket, or a first-ever approval where nothing has been approved yet).

    `reopened` (file-based-editing plan, Part 5): True when the caller has determined this id is
    named in this run's `bug_affected_ac_ids` -- a bug report about a criterion whose wording was
    always correct. Checked only for a textually-UNCHANGED id; a real wording change still reports
    "modified" even if also bug-reopened (the wording delta is the more informative signal). Without
    this, a bug-affected AC would badge "unchanged" -- the exact opposite of what a human reviewer
    or a downstream prompt scanning this one field for "what's new" needs to see."""
    if old is None:
        return "new"
    old_deferred, new_deferred = bool(old.get("deferred")), bool(new.get("deferred"))
    if old_deferred and not new_deferred:
        return "activated"
    if new_deferred:
        return "deferred"
    if old.get("text") != new.get("text") or story_access_differs(old, new):
        return "modified"
    return "reopened" if reopened else "unchanged"


def _add_role_mention_problems(
    story: dict[str, Any], by_value: dict[str, Any], roles: list[str], access: str,
    problems: dict[str, list[str]], label: str,
) -> None:
    """story_access_problems: spec.role_mentions -- a catalog role the narrative names but the story omits."""
    narrative = str(story.get("narrative") or "")
    for value, role in by_value.items():
        if value in roles:
            continue
        term = next((
            t for t in (value, role.get("display_name"))
            if isinstance(t, str) and t and re.search(rf"(?<!\w){re.escape(t)}(?!\w)", narrative, re.IGNORECASE)
        ), None)
        if term is not None:
            owed = (
                "its guard lives on another story's route -- make sure that story requires it"
                if access == "no_route" else "tag the story roles with it unless anyone may do this"
            )
            problems[SPEC_ROLE_MENTIONS.id].append(
                f"{label} narrative names '{term}', but the story's roles don't include `{value}` -- {owed}"
            )


def _access_tag_problem(label: str, access: str, roles: list[str]) -> str | None:
    """spec.access_tagged's tag/roles consistency for one tagged story: a `roles` tag needs at least
    one role, and only a `roles` tag may list any; None when they agree."""
    if access == "roles" and not roles:
        return f"{label} is tagged roles but lists no role -- list at least one catalog role, or choose another tag"
    if access != "roles" and roles:
        return (
            f"{label} is tagged {access} but lists roles ({', '.join(roles)}) -- roles apply only with "
            "access: roles; tag it roles or drop the roles"
        )
    return None


def story_access_problems(
    stories: list[dict[str, Any]], touched_ids: Iterable[str], *, catalog: list[dict[str, Any]], auth_mode: str,
    posture: str,
) -> dict[str, list[str]]:
    """The four story-access checks' problems, keyed by their ids in VERIFY_CHECKS order. Only the
    stories in `touched_ids` are judged (P17), so a legacy backlog is never re-tagged. An untagged
    story fails spec.access_tagged and skips the rest. A role must equal a catalog value exactly,
    under preserve too (P18). Anonymous is allowed only under the anonymous_list setting or the
    preserve posture; blocked is judged as enforce (A34). spec.role_mentions (advisory) names a
    catalog role the story doesn't list whose value or display name its narrative says as a whole
    word, ignoring case -- escaped (A44: display names are free text, values may hold `.`), and for
    a no_route story too (A6). Pure."""
    touched = set(touched_ids)
    by_value = {r["value"]: r for r in catalog if isinstance(r, dict) and isinstance(r.get("value"), str)}
    catalog_text = ", ".join(sorted(by_value)) or "the catalog is empty"
    problems: dict[str, list[str]] = {
        c.id: [] for c in (SPEC_ACCESS_TAGGED, SPEC_ROLES_IN_CATALOG, SPEC_ANONYMOUS_PERMITTED, SPEC_ROLE_MENTIONS)
    }
    for story in stories:
        if story.get("id") not in touched:
            continue
        label = f"{story.get('id')} '{story.get('title', '')}'"
        if story.get("access") not in STORY_ACCESS:
            problems[SPEC_ACCESS_TAGGED.id].append(
                f"{label} has no access tag -- set `access` to one of {', '.join(STORY_ACCESS)}"
            )
            continue
        access, roles = story_access(story)
        tag_problem = _access_tag_problem(label, access, roles)
        if tag_problem:
            problems[SPEC_ACCESS_TAGGED.id].append(tag_problem)
        problems[SPEC_ROLES_IN_CATALOG.id] += [
            f"{label} names role '{role}', which is not in the repository's role catalog ({catalog_text}) -- use "
            "a catalog value exactly; only a repository admin can add a role"
            for role in roles if role not in by_value
        ]
        if access == "anonymous" and auth_mode != "anonymous_list" and posture != "preserve":
            problems[SPEC_ANONYMOUS_PERMITTED.id].append(
                f"{label} is tagged anonymous, but this repository requires sign-in (setting `{auth_mode}`, "
                f"posture `{posture}`) -- tag it signed_in or roles; public use is a policy conflict for a "
                "repository admin, not a tag"
            )
        _add_role_mention_problems(story, by_value, roles, access, problems, label)
    return problems


def touched_story_ids(spec: Mapping[str, Any]) -> list[str]:
    """The stories an approved specification's ticket touched (A41) -- the one reader, with the
    pre-Phase-2 fallback (A28): the stamped `touched_story_ids` when it is a list (even []); else, in
    spec order, every story whose `change` stamp is present and not "unchanged"
    (graph._stamp_gate_change_and_check_delta stamps every live story); else, when no story carries
    a stamp, every story that isn't deferred (fail closed). Pure."""
    touched = spec.get("touched_story_ids")
    if isinstance(touched, list):
        return list(touched)
    stories = [s for s in spec.get("user_stories") or [] if isinstance(s, dict)]
    if any("change" in s for s in stories):
        return [s.get("id") for s in stories if s.get("change", "unchanged") != "unchanged"]
    return [s.get("id") for s in stories if not s.get("deferred")]


# eligible_ac_ids moved to gates/wireframe_linkage_checks.py (2026-09-30, Task 12, imported above
# unchanged) -- same reasoning/re-export contract as own_ac_ids_from_specification above; every
# existing `spec_ledger.eligible_ac_ids(...)` caller (diagram_gate.py, write_scope_gate.py) is
# unaffected.


def stamp_delivery(
    entries: list[dict[str, Any]],
    own_ac_ids: set[str],
    ac_execution: dict[str, Any] | None,
    run_id: str,
    now_iso: str,
) -> bool:
    """Mutates `entries` with delivery stamps; returns whether anything changed. Pure.

    Called ONLY from metrics_compute_node on a regression-clean run -- a failed run stamps
    nothing, so its work stays in the queue (stamping at minimal-code-to-green approval put a
    failed run's criteria beyond rework: empty work queue + still-failing tests, an infinite
    failure loop).

    `coded_*` stamps every eligible own-spec criterion (stamp-if-empty: the whole suite was green
    and gate-verified RED tests preceded it -- transitive, spec-scoped evidence). `tested_*`
    stamps per-criterion from the MEASURED eval (`per_ac[id].status == "pass"`; pass already
    implies not-flaky). `test_ids` is always refreshed on a pass -- freezing it would fossilize
    the first run's names and permanently trip the completed-AC protection after any legitimate
    rename.
    """
    per_ac = (ac_execution or {}).get("per_ac") or {}
    changed = False
    for entry in entries:
        if entry.get("kind") != "acceptance_criterion" or entry.get("status") not in ("active", "revised"):
            continue
        ac_id = entry.get("id")
        if ac_id not in own_ac_ids:
            continue
        if not entry.get("coded_run_id"):
            entry["coded_run_id"] = run_id
            entry["coded_at"] = now_iso
            changed = True
        row = per_ac.get(ac_id) or {}
        if row.get("status") == "pass":
            if not entry.get("tested_run_id"):
                entry["tested_run_id"] = run_id
                entry["tested_at"] = now_iso
                changed = True
            names = row.get("test_names") or []
            if names and entry.get("test_ids") != names:
                entry["test_ids"] = names
                changed = True
    return changed


def stamp_resolution(entries: list[dict[str, Any]], run_id: str, now_iso: str) -> bool:
    """Mutates `entries` with resolution stamps; returns whether anything changed. Pure.

    Called ONLY from exit_nodes.exit_finalize_node, guarded on `merge_ready` -- delivery
    (stamp_delivery, above) fires on a merely regression-clean run, but verify_exit_readiness can
    still force merge_ready=False afterward (missing screenshots, no test command, unverified
    auth). "Resolved" must lag "coded/tested" by that one more gate, or a run that never actually
    reaches a mergeable state would still claim its criteria resolved.

    Unlike stamp_delivery, deliberately NOT scoped to the calling ticket's own AC ids: an AC
    delivered by an earlier run in the same lineage must still resolve here, once merge-readiness
    is finally reached by whichever run gets there -- "resolved" is a whole-ledger fact, not a
    per-ticket one. Do not "fix" this back to scoped.

    AC pass first, then a story bubble-up pass in the same call so a story whose last child is
    resolved by THIS call's AC pass resolves in the same run rather than lagging one run behind.
    """
    changed = False
    for entry in entries:
        if (
            entry.get("kind") == "acceptance_criterion"
            and entry.get("status") in ("active", "revised")
            and entry.get("coded_run_id")
            and entry.get("tested_run_id")
            and not entry.get("resolved_at")
        ):
            entry["resolved_at"] = now_iso
            entry["resolved_run_id"] = run_id
            changed = True
    if _resolve_stories(entries, run_id, now_iso):
        changed = True
    return changed


def _resolve_stories(entries: list[dict[str, Any]], run_id: str, now_iso: str) -> bool:
    """stamp_resolution's story bubble-up pass: stamps every unresolved live story whose live
    criteria are all resolved (a story with none stays open); returns whether any story changed."""
    changed = False
    for story in entries:
        if story.get("kind") != "user_story" or story.get("status") not in ("active", "revised") or story.get("resolved_at"):
            continue
        live_children = [
            e for e in entries
            if e.get("kind") == "acceptance_criterion"
            and e.get("parent_us_id") == story.get("id")
            and e.get("status") in ("active", "revised")
        ]
        if live_children and all(child.get("resolved_at") for child in live_children):
            story["resolved_at"] = now_iso
            story["resolved_run_id"] = run_id
            changed = True
    return changed


def approval_reset_ids(content: Mapping[str, Any]) -> list[str]:
    """The criteria a Specification approval re-opens (A40), sorted and deduplicated, derived from
    the approved content's own change stamps (graph._stamp_gate_change_and_check_delta, judged
    against the round base) -- never from per-run sync markers:

    - a criterion `reworded` (a rewording a deferral flip badges `deferred`/`activated` included)
      or stamped `change == "modified"` (an approval of a spec verified before the `reworded`
      stamp existed);
    - every criterion, deferred ones included, of a story whose `access_changed` (R2-10);
    - every id in the approved `bug_affected_ac_ids`.

    Pure."""
    ids = set(content.get("bug_affected_ac_ids") or [])
    for story in content.get("user_stories") or []:
        for ac in story.get("acceptance_criteria") or []:
            if story.get("access_changed") or ac.get("reworded") or ac.get("change") == "modified":
                ids.add(ac.get("id"))
    return sorted(i for i in ids if i)


def _apply_tracking_resets(entries: list[dict[str, Any]], reset_ids: Iterable[str], run_id: str) -> bool:
    """Clears TRACKING_FIELDS and RESOLUTION_FIELDS on every acceptance_criterion entry in
    `reset_ids` (approval_reset_ids) not already reset by this run, and cascades the
    RESOLUTION_FIELDS clear to its parent story (a resolved story's "all live children resolved"
    fact no longer holds once one of them is un-resolved). Stamps `tracking_reset_run_id = run_id`
    even on an entry with nothing to clear, so a re-fire of the same approval (a resume, or a crash
    re-executing the gate) keeps delivery stamps metrics wrote since. Ids with no criterion entry
    are ignored; a reset deferred criterion stays deferred (out of eligible_ac_ids until
    activated). Returns whether anything changed. Pure."""
    wanted = set(reset_ids)
    changed = False
    for entry in entries:
        if (
            entry.get("kind") != "acceptance_criterion"
            or entry.get("id") not in wanted
            or entry.get("tracking_reset_run_id") == run_id
        ):
            continue
        for field in (*TRACKING_FIELDS, *RESOLUTION_FIELDS):
            entry.pop(field, None)
        parent = _find(entries, entry.get("parent_us_id")) if entry.get("parent_us_id") else None
        if parent is not None:
            for field in RESOLUTION_FIELDS:
                parent.pop(field, None)
        entry["tracking_reset_run_id"] = run_id
        changed = True
    return changed


async def apply_tracking_resets_hook(
    thread_id: str, content: dict[str, Any], state: "GraphState", provider: SandboxProvider
) -> None:
    """StageSpec.post_approve_hook for the specification stage: resets the criteria the approved
    content names (approval_reset_ids) on the persisted ledger, once per approval (A40).

    The once-only key is the run that APPROVED this content (`approved_run_id`, stamped by graph's
    gate_node), not the current run: an approved Specification stays approved across runs, and
    every later run that walks it through should_skip_draft (a resume, a rewind, a targeted fix,
    reset-e2e, a bare reattach -- each mints a new run_id except the resume) re-fires this hook
    with the same content. Keyed on the current run, each such re-fire cleared the delivery stamps
    again with no re-approval and no re-test. A genuine re-approval re-stamps `approved_run_id`, so
    it still resets. Content approved before the stamp existed falls back to the current run.

    ponytail: fires through _run_post_approve_hook, so a sandbox evicted at the gate or a raised
    save skips/loses the reset silently (logged) -- pre-existing hook ceiling; a resume re-fires
    it, and tracking_reset_run_id keeps that re-fire idempotent.
    """
    run_id = content.get("approved_run_id") or state.get("run_id", "unknown")
    entries = await load_ledger(provider, thread_id)
    changed = _apply_tracking_resets(entries, approval_reset_ids(content), run_id)
    if changed:
        await save_ledger(provider, thread_id, entries)
        from . import git_ops

        await git_ops.commit_paths(
            provider, thread_id, [LEDGER_PATH], "ai-dev-workflow: spec approval -- tracking resets applied"
        )


async def stamp_plan_links_hook(
    thread_id: str, content: dict[str, Any], state: "GraphState", provider: SandboxProvider
) -> None:
    """StageSpec.post_approve_hook for the plan stage: records US/AC -> plan-step provenance
    (`plan_step_ids`) on live AC entries from the approved plan's own step citations. Overwrite
    semantics, so it is idempotent under resume re-fires; retired entries keep whatever historical
    links they had.
    """
    del state
    steps = content.get("plan_steps") or []
    links: dict[str, list[str]] = {}
    for step in steps:
        for ac_id in step.get("ac_ids") or []:
            links.setdefault(ac_id, []).append(step.get("id") or "?")
    entries = await load_ledger(provider, thread_id)
    changed = False
    for entry in entries:
        if entry.get("kind") != "acceptance_criterion" or entry.get("status") not in ("active", "revised"):
            continue
        new_links = sorted(set(links.get(entry["id"], [])))
        if new_links and entry.get("plan_step_ids") != new_links:
            entry["plan_step_ids"] = new_links
            changed = True
        elif not new_links and "plan_step_ids" in entry:
            entry.pop("plan_step_ids", None)
            changed = True
    if changed:
        await save_ledger(provider, thread_id, entries)
        from . import git_ops

        await git_ops.commit_paths(
            provider, thread_id, [LEDGER_PATH], "ai-dev-workflow: plan approval -- plan-step links recorded"
        )


def append_files(
    entries: list[dict[str, Any]], changes_by_ac_id: dict[str, list[dict[str, str]]], run_id: str, date: str
) -> bool:
    """Mutates `entries` with append-only per-AC file-change history (`files` field); returns
    whether anything changed. Pure.

    Called from exit_nodes.exit_finalize_node, right before stamp_resolution, over every
    ChangedFile.related_ac_ids collected from this run's coding-stage approved content and this
    run's e2e-fix lap diffs. `files` is append-only across RUNS (unlike TRACKING_FIELDS, which
    stamp-once) because a ticket's traceability matrix must show every file ever touched for an AC,
    across however many runs/resumes it took -- but idempotent WITHIN one run_id: any existing rows
    already tagged with THIS run_id are dropped before the fresh ones are appended, so re-running
    the same interrupted run's collection (a resume re-walks the same approved-content files) never
    duplicates that run's own contribution. A genuinely new attempt mints a fresh run_id (graph.py),
    so its rows never collide with an earlier attempt's history.
    """
    changed = False
    for ac_id, changes in changes_by_ac_id.items():
        entry = _find(entries, ac_id)
        if entry is None or entry.get("kind") != "acceptance_criterion":
            continue
        existing = [f for f in (entry.get("files") or []) if f.get("run_id") != run_id]
        fresh = [
            {"path": c["path"], "change_kind": c.get("change_kind", "modified"), "run_id": run_id, "date": date}
            for c in changes
            if c.get("path")
        ]
        new_files = existing + fresh
        if new_files != (entry.get("files") or []):
            entry["files"] = new_files
            changed = True
    return changed


def _per_test_kind(content: dict[str, Any]) -> dict[str, str]:
    """stamp_test_plan_hook: each generated test name -> its file's `kind`, from `test_files` (a file
    with no kind contributes nothing; a later file wins a repeated name)."""
    per_test_kind: dict[str, str] = {}
    for f in content.get("test_files") or []:
        kind = f.get("kind")
        for name in f.get("test_names") or []:
            if kind:
                per_test_kind[name] = kind
    return per_test_kind


def _coverage_plan_by_ac(content: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """stamp_test_plan_hook: each `coverage_plan` row's ui_relevant/categories/rationale by its AC id
    (rows without one skipped; a later row wins a repeated id)."""
    by_ac: dict[str, dict[str, Any]] = {}
    for plan_entry in content.get("coverage_plan") or []:
        ac_id = plan_entry.get("ac_id")
        if not ac_id:
            continue
        by_ac[ac_id] = {
            "ui_relevant": bool(plan_entry.get("ui_relevant")),
            "categories": list(plan_entry.get("categories") or []),
            "rationale": plan_entry.get("rationale") or "",
        }
    return by_ac


async def stamp_test_plan_hook(
    thread_id: str, content: dict[str, Any], state: "GraphState", provider: SandboxProvider
) -> None:
    """StageSpec.post_approve_hook for the ac-to-tests stage: records each live AC's test-plan
    metadata (`ui_relevant`/`categories`/`rationale` from `coverage_plan`, plus a per-test-name kind
    map from `test_files`) so the traceability matrix can label each of an AC's tests without
    guessing. `content` is `AcceptanceCriteriaTestSuite.model_dump()` (content_field="test_suite").

    `per_test_kind` is built from `test_files[].kind`/`test_names`, NOT `coverage_plan[].test_kind`
    -- one AC can legitimately need both unit and e2e tests, so a single AC-level kind would
    mislabel whichever test wasn't that kind. `test_files` is per-GENERATED-FILE, so this is the
    accurate join. Overwrite semantics (like stamp_plan_links_hook), idempotent under resume.
    """
    del state
    per_test_kind = _per_test_kind(content)
    by_ac = _coverage_plan_by_ac(content)
    entries = await load_ledger(provider, thread_id)
    changed = False
    for entry in entries:
        if entry.get("kind") != "acceptance_criterion" or entry.get("status") not in ("active", "revised"):
            continue
        plan = by_ac.get(entry["id"])
        if plan is None:
            continue
        relevant_kinds = {name: kind for name, kind in per_test_kind.items() if name in (entry.get("test_ids") or [])}
        new_test_plan = {**plan, "per_test_kind": relevant_kinds}
        if entry.get("test_plan") != new_test_plan:
            entry["test_plan"] = new_test_plan
            changed = True
    if changed:
        await save_ledger(provider, thread_id, entries)
        from . import git_ops

        await git_ops.commit_paths(
            provider, thread_id, [LEDGER_PATH], "ai-dev-workflow: ac-to-tests approval -- test plan recorded"
        )


def _deferral_counts(acs: list[dict[str, Any]]) -> tuple[int, int]:
    """compute_ac_resolution's two deferral counts among `acs`: (deferred after coding started -- still
    counted unresolved, deferred never attempted -- left out of the denominator)."""
    deferred_after_coding = sum(1 for e in acs if e.get("status") == "deferred" and e.get("coded_run_id"))
    deferred_excluded = sum(1 for e in acs if e.get("status") == "deferred" and not e.get("coded_run_id"))
    return deferred_after_coding, deferred_excluded


def compute_ac_resolution(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Traceability-matrix plan §4: 'AI Dev Workflow Framework Effectiveness' AC Resolution score.
    Pure, read-only -- called from metrics_nodes.metrics_compute_node with whatever `load_ledger`
    returns.

    resolved / total * 100, where the denominator excludes a `status == "deferred"` AC (ledger
    status, not a boolean field -- sync_ledger writes "deferred" as the entry's own `status`, same
    as "active"/"revised"/"retired") ONLY when it was never actually attempted (no `coded_run_id`).
    Anti-gaming fix: an AC that already has real coding work attached (stamped while it was still
    active/revised) and gets deferred afterward keeps that `coded_run_id` (deferral doesn't clear
    TRACKING_FIELDS -- only a genuine reword does, via apply_tracking_resets_hook), so it still
    counts as unresolved here; flipping status to "deferred" late can't make a struggling AC
    disappear from the score for free. `deferred_after_coding` surfaces that suspicious-timing count
    for the exit report's score-explanation section even though it's already counted as unresolved
    (never silently enforced).
    """
    acs = [e for e in entries if e.get("kind") == "acceptance_criterion" and e.get("status") != "retired"]
    is_deferred = lambda e: e.get("status") == "deferred"  # noqa: E731
    deferred_after_coding, deferred_excluded = _deferral_counts(acs)
    counted = [e for e in acs if not (is_deferred(e) and not e.get("coded_run_id"))]
    resolved = sum(1 for e in counted if e.get("resolved_at"))
    total = len(counted)
    score = round(100.0 * resolved / total, 1) if total else 0.0
    return {
        "resolved": resolved,
        "total": total,
        "deferred_excluded": deferred_excluded,
        "deferred_after_coding": deferred_after_coding,
        "score": score,
    }


def _demo_bug_unrelated_ticket_s():
    """Self-check of the original bug (an unrelated ticket's draft must leave entries it neither cites nor
    retires untouched), ticket provenance, and citation-drop detection; returns the seed and a result
    the next check reuses."""
    seed = [
        {
            "id": "US-0001",
            "kind": "user_story",
            "status": "active",
            "title": "Sign in",
            "first_seen_run_id": "run-1",
            "last_revised_run_id": "run-1",
        },
        {
            "id": "US-0001.1",
            "kind": "acceptance_criterion",
            "parent_us_id": "US-0001",
            "status": "active",
            "description": "Shows an error on a wrong password.",
            "first_seen_run_id": "run-1",
            "last_revised_run_id": "run-1",
        },
    ]

    # THE BUG: an unrelated ticket's draft that cites neither existing id and names neither in
    # retired_ac_ids/retired_us_ids must leave both exactly as they were -- the old unconditional
    # auto-retire loop would have flipped both to "retired" here.
    other_ticket_draft = [
        {
            "id": "draft-1",
            "existing_us_id": None,
            "title": "Export CSV",
            "acceptance_criteria": [{"id": "draft-1.1", "existing_ac_id": None, "description": "Produces a .csv file.", "ui_related": True}],
        }
    ]
    result = sync_ledger([dict(e) for e in seed], other_ticket_draft, "run-2")
    assert result.passed, result.reasons
    us1 = next(e for e in result.updated_entries if e["id"] == "US-0001")
    ac1 = next(e for e in result.updated_entries if e["id"] == "US-0001.1")
    assert us1["status"] == "active", "an untouched, unnamed story must not be silently retired"
    assert ac1["status"] == "active", "an untouched, unnamed AC must not be silently retired"
    ac_new = next(e for e in result.updated_entries if e.get("description") == "Produces a .csv file.")
    assert ac_new["ui_related"] is True, "ui_related from the draft must persist on a new AC entry"

    return _demo_ticket_provenance(seed)


def _demo_ticket_provenance(seed):
    """Self-check, continued from _demo_bug_unrelated_ticket_s: Provenance (Tickets-view requirements SOT work)."""
    # Provenance (Tickets-view requirements SOT work): a NEW entry stamps which ticket introduced
    # it; a later ticket revising a PRE-EXISTING entry must not steal or backfill its attribution.
    prov_draft = [
        {
            "id": "draft-2",
            "existing_us_id": None,
            "title": "Reset password",
            "acceptance_criteria": [{"id": "draft-2.1", "existing_ac_id": None, "description": "Emails a reset link."}],
        }
    ]
    prov_result = sync_ledger([dict(e) for e in seed], prov_draft, "run-11", source_ticket_id="ticket-A")
    assert prov_result.passed, prov_result.reasons
    new_us = next(e for e in prov_result.updated_entries if e.get("title") == "Reset password")
    new_ac = next(e for e in prov_result.updated_entries if e.get("description") == "Emails a reset link.")
    assert new_us["source_ticket_id"] == "ticket-A", "a new entry must be stamped with the ticket that introduced it"
    assert new_ac["source_ticket_id"] == "ticket-A"
    revise_draft = [
        {"id": "US-0001", "existing_us_id": "US-0001", "title": "Sign in (updated)", "acceptance_criteria": []}
    ]
    revised = sync_ledger([dict(e) for e in seed], revise_draft, "run-12", source_ticket_id="ticket-B")
    assert revised.passed, revised.reasons
    us_after_revise = next(e for e in revised.updated_entries if e["id"] == "US-0001")
    assert "source_ticket_id" not in us_after_revise, "revising a pre-existing entry must not backfill attribution"

    # Citation-drop detection (root-caused 2026-09-17, income-investor run d2392db9): a draft that
    # re-emits an already-tracked story/AC word-for-word but with existing_us_id/existing_ac_id
    # left null must be REJECTED, not silently minted as a duplicate.
    dropped_us_draft = [
        {"id": "draft-3", "existing_us_id": None, "title": "Sign in", "acceptance_criteria": []},
    ]
    dropped_us_result = sync_ledger([dict(e) for e in seed], dropped_us_draft, "run-13")
    assert not dropped_us_result.passed, "an identical-title story with a null citation must be rejected"
    assert [t for t, _ in dropped_us_result.tagged] == [SPEC_LEDGER_DUPLICATES.id], dropped_us_result.tagged
    assert any("US-0001" in r and "identical" in r for r in dropped_us_result.reasons), dropped_us_result.reasons

    dropped_ac_draft = [
        {
            "id": "US-0001", "existing_us_id": "US-0001", "title": "Sign in",
            "acceptance_criteria": [
                {"id": "draft-3.1", "existing_ac_id": None, "description": "Shows an error on a wrong password."}
            ],
        },
    ]
    dropped_ac_result = sync_ledger([dict(e) for e in seed], dropped_ac_draft, "run-14")
    assert not dropped_ac_result.passed, "an identical-description AC with a null citation must be rejected"
    return seed, dropped_ac_result


def _demo_case_whitespace_only_difference(dropped_ac_result, seed):
    """Self-check that a case- or whitespace-only re-word is still caught, and of the citation and
    retirement branches (unknown, wrong-parent, retired reuse, renumbering, wrong kind,
    revise-and-retire); returns what the next check reuses."""
    assert any("US-0001.1" in r and "identical" in r for r in dropped_ac_result.reasons), dropped_ac_result.reasons

    # A case-/whitespace-only difference is still caught (normalized comparison, not exact bytes) --
    # but genuinely different text (the "Export CSV"/"Reset password" cases above) is NOT flagged,
    # already proven passing above.
    dropped_us_ws_draft = [
        {"id": "draft-4", "existing_us_id": None, "title": "  sign   IN  ", "acceptance_criteria": []},
    ]
    dropped_us_ws_result = sync_ledger([dict(e) for e in seed], dropped_us_ws_draft, "run-15")
    assert not dropped_us_ws_result.passed, "whitespace/case differences must not evade the duplicate check"

    # --- Task 11 extraction: previously-untested sync_ledger citation/retirement branches --
    # unknown/wrong-parent/retired-reuse/renumbering for existing_us_id/existing_ac_id,
    # wrong-kind for retired_us_ids/retired_ac_ids, and the revise-and-retire contradiction at
    # both levels. None of these had a direct assertion before this extraction moved their logic
    # into gates/ledger_sync_checks.py -- added here to actually PIN the behavior the extraction
    # has to preserve, not just trust it by inspection.
    rules_seed = [
        {"id": "US-0001", "kind": "user_story", "status": "active", "title": "Sign in",
         "first_seen_run_id": "run-1", "last_revised_run_id": "run-1"},
        {"id": "US-0001.1", "kind": "acceptance_criterion", "parent_us_id": "US-0001", "status": "active",
         "description": "Shows an error.", "first_seen_run_id": "run-1", "last_revised_run_id": "run-1"},
        {"id": "US-0002", "kind": "user_story", "status": "active", "title": "Reset password",
         "first_seen_run_id": "run-1", "last_revised_run_id": "run-1"},
        {"id": "US-0002.1", "kind": "acceptance_criterion", "parent_us_id": "US-0002", "status": "retired",
         "description": "Old criterion.", "first_seen_run_id": "run-1", "last_revised_run_id": "run-1"},
        {"id": "US-0003", "kind": "user_story", "status": "retired", "title": "Old feature",
         "first_seen_run_id": "run-1", "last_revised_run_id": "run-1"},
    ]

    # existing_us_id: unknown id.
    unknown_us_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": None, "existing_us_id": "US-9999", "title": "x", "acceptance_criteria": []}],
        "run-30",
    )
    assert not unknown_us_result.passed
    assert [t for t, _ in unknown_us_result.tagged] == [SPEC_LEDGER_CITATIONS.id], unknown_us_result.tagged
    assert "US-9999" in unknown_us_result.reasons[0] and "does not exist" in unknown_us_result.reasons[0]

    # existing_us_id: retired-reuse.
    retired_reuse_us_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": None, "existing_us_id": "US-0003", "title": "x", "acceptance_criteria": []}],
        "run-30",
    )
    assert not retired_reuse_us_result.passed
    assert "never reused" in retired_reuse_us_result.reasons[0]

    # existing_us_id: renumbering guard -- a REAL-shaped draft id that disagrees with its citation.
    renumber_us_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": "US-0002", "existing_us_id": "US-0001", "title": "x", "acceptance_criteria": []}],
        "run-30",
    )
    assert not renumber_us_result.passed
    assert "renumber" in renumber_us_result.reasons[0]

    # existing_ac_id: unknown id.
    unknown_ac_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": "US-0001", "existing_us_id": "US-0001", "title": "Sign in", "acceptance_criteria": [
            {"id": None, "existing_ac_id": "US-9999.9", "description": "x"}
        ]}],
        "run-30",
    )
    assert not unknown_ac_result.passed
    assert "US-9999.9" in unknown_ac_result.reasons[0] and "does not exist" in unknown_ac_result.reasons[0]

    return _demo_existing_ac_id_wrong_parent(rules_seed)


def _demo_existing_ac_id_wrong_parent(rules_seed):
    """Self-check, continued from _demo_case_whitespace_only_difference: existing_ac_id: wrong parent -- US-0001.1 really belongs to US-0001, cited here under US-0002."""
    # existing_ac_id: wrong parent -- US-0001.1 really belongs to US-0001, cited here under US-0002.
    wrong_parent_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": "US-0002", "existing_us_id": "US-0002", "title": "Reset password", "acceptance_criteria": [
            {"id": None, "existing_ac_id": "US-0001.1", "description": "x"}
        ]}],
        "run-30",
    )
    assert not wrong_parent_result.passed
    assert "different user story" in wrong_parent_result.reasons[0]

    # existing_ac_id: retired-reuse (the AC itself retired, its still-active parent story revised).
    retired_reuse_ac_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": "US-0002", "existing_us_id": "US-0002", "title": "Reset password", "acceptance_criteria": [
            {"id": None, "existing_ac_id": "US-0002.1", "description": "x"}
        ]}],
        "run-30",
    )
    assert not retired_reuse_ac_result.passed
    assert "never reused" in retired_reuse_ac_result.reasons[0]

    # existing_ac_id: renumbering guard.
    renumber_ac_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": "US-0001", "existing_us_id": "US-0001", "title": "Sign in", "acceptance_criteria": [
            {"id": "US-0002.1", "existing_ac_id": "US-0001.1", "description": "x"}
        ]}],
        "run-30",
    )
    assert not renumber_ac_result.passed
    assert "renumber" in renumber_ac_result.reasons[0]

    # retired_us_ids: unknown id, and wrong kind (an AC id, not a user story id).
    assert not sync_ledger([dict(e) for e in rules_seed], [], "run-30", retired_us_ids=["US-9999"]).passed
    wrong_kind_us_result = sync_ledger([dict(e) for e in rules_seed], [], "run-30", retired_us_ids=["US-0001.1"])
    assert not wrong_kind_us_result.passed
    assert [t for t, _ in wrong_kind_us_result.tagged] == [SPEC_LEDGER_RETIREMENTS.id], wrong_kind_us_result.tagged
    assert "not a user story id" in wrong_kind_us_result.reasons[0]

    # retired_ac_ids: wrong kind (a user story id, not an AC id -- almost always the two fields swapped).
    wrong_kind_ac_result = sync_ledger([dict(e) for e in rules_seed], [], "run-30", retired_ac_ids=["US-0001"])
    assert not wrong_kind_ac_result.passed
    assert "not an acceptance criterion id" in wrong_kind_ac_result.reasons[0]

    # revise-and-retire contradiction, story level: cited via existing_us_id AND named in
    # retired_us_ids in the same draft.
    revise_retire_us_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": "US-0001", "existing_us_id": "US-0001", "title": "Sign in", "acceptance_criteria": []}],
        "run-30",
        retired_us_ids=["US-0001"],
    )
    assert not revise_retire_us_result.passed
    assert "cannot be both revised and retired" in revise_retire_us_result.reasons[0]

    # Same contradiction, AC level.
    revise_retire_ac_result = sync_ledger(
        [dict(e) for e in rules_seed],
        [{"id": "US-0001", "existing_us_id": "US-0001", "title": "Sign in", "acceptance_criteria": [
            {"id": "US-0001.1", "existing_ac_id": "US-0001.1", "description": "Shows an error."}
        ]}],
        "run-30",
        retired_ac_ids=["US-0001.1"],
    )
    assert not revise_retire_ac_result.passed
    assert "cannot be both revised and retired" in revise_retire_ac_result.reasons[0]

    # bug_affected_ac_ids: all 4 sub-checks, through this SAME rules_seed and the real sync_ledger()
    # entry point (task review follow-up: these 4 branches already had coverage elsewhere in this
    # file via an older, differently-shaped seed -- added here too for parity with the other 4 rule
    # families just above, all exercised through one consistent seed/pattern).
    unknown_bug_result = sync_ledger([dict(e) for e in rules_seed], [], "run-30", bug_affected_ac_ids=["US-9999.9"])
    assert not unknown_bug_result.passed
    return rules_seed, unknown_bug_result


def _demo_retired_ac_ids_own(unknown_bug_result, rules_seed, seed):
    """Self-check of bug_affected_ac_ids against retired, wrong-kind and contradictory ids, and of loading
    the ledger through a fake sandbox; returns what the next check reuses."""
    assert [t for t, _ in unknown_bug_result.tagged] == [SPEC_LEDGER_BUG_AFFECTED.id], unknown_bug_result.tagged
    assert "US-9999.9" in unknown_bug_result.reasons[0] and "does not exist" in unknown_bug_result.reasons[0]

    wrong_kind_bug_result = sync_ledger([dict(e) for e in rules_seed], [], "run-30", bug_affected_ac_ids=["US-0001"])
    assert not wrong_kind_bug_result.passed
    assert "not an acceptance criterion id" in wrong_kind_bug_result.reasons[0]

    not_live_bug_result = sync_ledger([dict(e) for e in rules_seed], [], "run-30", bug_affected_ac_ids=["US-0002.1"])
    assert not not_live_bug_result.passed
    assert "not a live criterion" in not_live_bug_result.reasons[0]

    contradiction_bug_result = sync_ledger(
        [dict(e) for e in rules_seed], [], "run-30",
        retired_ac_ids=["US-0001.1"], bug_affected_ac_ids=["US-0001.1"],
    )
    assert not contradiction_bug_result.passed
    # retired_ac_ids' own loop runs FIRST in sync_ledger and (successfully) flips this AC to
    # "retired" before bug_affected_ac_ids ever evaluates it, so for this simple same-id-in-both-
    # lists case the surfaced reason is "not a live criterion" (it's no longer live once retired),
    # not check_bug_affected_ac_id's own dedicated "both reopened...removed" contradiction message
    # -- that one only fires when the retired_ac_ids citation is ITSELF independently invalid (e.g.
    # a simultaneous revise-and-retire contradiction) and so never mutates the entry, leaving it
    # live when bug_affected_ac_ids evaluates the same id. Either way the sync correctly fails; this
    # only pins WHICH reason surfaces for this straightforward case.
    assert "not a live criterion" in contradiction_bug_result.reasons[0]

    # THE FIX: naming a story in retired_us_ids DOES retire it, and cascades to its own AC.
    result2 = sync_ledger([dict(e) for e in seed], [], "run-3", retired_us_ids=["US-0001"])
    assert result2.passed, result2.reasons
    us1_after = next(e for e in result2.updated_entries if e["id"] == "US-0001")
    ac1_after = next(e for e in result2.updated_entries if e["id"] == "US-0001.1")
    assert us1_after["status"] == "retired"
    assert ac1_after["status"] == "retired", "retiring a story must cascade to its own ACs"

    # Fail-closed: a retirement citation that doesn't resolve is a validation failure, not a
    # silently-ignored no-op (this function's own documented choice -- see sync_ledger's docstring).
    result3 = sync_ledger([dict(e) for e in seed], [], "run-4", retired_ac_ids=["US-9999.9"])
    assert not result3.passed
    assert "US-9999.9" in result3.reasons[0]

    return _demo_hydrate_ac_to_tests_ticket_mode(seed, result2)


def _demo_hydrate_ac_to_tests_ticket_mode(seed, result2):
    """Self-check, continued from _demo_retired_ac_ids_own: hydrate_ac_to_tests_ticket_mode_context (Task 7a)."""
    # hydrate_ac_to_tests_ticket_mode_context (Task 7a): cache hit vs. cache miss actually changes
    # its answer, not just that it runs. A minimal duck-typed fake stands in for SandboxProvider --
    # load_ledger only ever calls .exec_in_sandbox on it (via repo_files.read_repo_file).
    import asyncio

    class _FakeReadResult:
        """Stand-in for an exec result: whether the read succeeded, its stdout, and on failure the shape
        of a plain missing file."""
        def __init__(self, ok: bool, stdout: str = "") -> None:
            """Keeps ok and stdout, with the exit code and stderr of a successful read or of a plain
            missing file."""
            self.ok = ok
            self.stdout = stdout
            # repo_files.read_repo_file's own 2026-09-17 fix reads these on the not-ok path
            # (is_expected_missing_file) -- every fake "not found" result here really does model a
            # plain missing file, never an unexpected failure, so match that real shape exactly.
            self.returncode = 0 if ok else 1
            self.stderr = "" if ok else "cat: file: No such file or directory"

    class _FakeProvider:
        """Sandbox stand-in that answers a read of any of its files with that file's content, else not
        found."""
        def __init__(self, files: dict[str, str]) -> None:
            """Keeps the path-to-content map it reads from."""
            self._files = files

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object):  # noqa: ANN201
            """The content of the first file whose path appears in the command, else a not-found result."""
            for path, content in self._files.items():
                if path in command:
                    return _FakeReadResult(True, content)
            return _FakeReadResult(False)

    own_spec = {"user_stories": [{"acceptance_criteria": [{"id": "US-0002.1"}]}]}
    ticket_state = {"stages": {"specification": {"approved_content": own_spec}}}

    # MISS: every active ledger AC belongs to this ticket's own Specification (a first-ever
    # ticket, or a solo project) -- no reframe needed.
    ledger_only_own = json.dumps({"entries": [{"id": "US-0002.1", "kind": "acceptance_criterion", "status": "active"}]})
    assert asyncio.run(
        hydrate_ac_to_tests_ticket_mode_context("t", ticket_state, _FakeProvider({LEDGER_PATH: ledger_only_own}))
    ) is None

    # HIT: the ledger has an earlier ticket's AC too -- a genuine multi-ticket project.
    ledger_with_other_ticket = json.dumps(
        {
            "entries": [
                {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active"},
                {"id": "US-0002.1", "kind": "acceptance_criterion", "status": "active"},
            ]
        }
    )
    assert asyncio.run(
        hydrate_ac_to_tests_ticket_mode_context(
            "t", ticket_state, _FakeProvider({LEDGER_PATH: ledger_with_other_ticket})
        )
    ) == {"ticket_mode_baseline": True}

    # --- Tracking-field lifecycle (provenance work) ---
    coded_seed = [
        dict(seed[0]),
        {
            **seed[1],
            "coded_run_id": "run-1",
            "coded_at": "t1",
            "tested_run_id": "run-1",
            "tested_at": "t1",
            "test_ids": ["[US-0001.1] shows error"],
            "plan_step_ids": ["PS-2"],
        },
    ]
    recite_changed = [
        {
            "id": "US-0001",
            "existing_us_id": "US-0001",
            "title": "Sign in",
            "acceptance_criteria": [
                {"id": "US-0001.1", "existing_ac_id": "US-0001.1", "description": "Locks the account after 5 wrong passwords.", "ui_related": True}
            ],
        }
    ]
    r = sync_ledger([dict(e) for e in coded_seed], [dict(s) for s in recite_changed], "run-5")
    assert r.passed, r.reasons
    ac = next(e for e in r.updated_entries if e["id"] == "US-0001.1")
    # Sync never marks a reset (A40): approval derives it from the approved content's stamps.
    assert PENDING_RESET_FIELD not in ac, "sync never marks a reset (A40)"
    assert ac["coded_run_id"] == "run-1", "stamps must survive until spec approval"
    assert ac["last_revised_run_id"] == "run-5"
    assert ac["ui_related"] is True, "ui_related syncs onto an existing AC entry independently of description tracking"
    us = next(e for e in r.updated_entries if e["id"] == "US-0001")
    assert us["last_revised_run_id"] == "run-1", "identical title re-cite must not bump last_revised"

    # Identical re-cite: no marker, no bump -- completed work is never re-queued.
    recite_same = [
        {
            "id": "US-0001",
            "existing_us_id": "US-0001",
            "title": "Sign in",
            "acceptance_criteria": [
                {"id": "US-0001.1", "existing_ac_id": "US-0001.1", "description": "Shows an error on a wrong password."}
            ],
        }
    ]
    r2 = sync_ledger([dict(e) for e in coded_seed], [dict(s) for s in recite_same], "run-5")
    assert r2.passed, r2.reasons
    return result2, _FakeReadResult, asyncio, coded_seed, r2


def _demo_legacy_marker_ledger_saved(r2, coded_seed, result2):
    """Self-check that a legacy reset marker is dropped without clearing stamps, the change_status matrix
    (with the sandbox leaf's copy kept equal), retirement stamping and eligible_ac_ids; returns what
    the next check reuses."""
    ac2 = next(e for e in r2.updated_entries if e["id"] == "US-0001.1")
    assert PENDING_RESET_FIELD not in ac2 and ac2["coded_run_id"] == "run-1"
    assert ac2["last_revised_run_id"] == "run-1", "identical re-cite must not bump last_revised"

    # A legacy marker (a ledger saved before A40) is dropped by the next sync without clearing
    # stamps -- one from another run, and this run's own alike.
    stale = [dict(coded_seed[0]), {**coded_seed[1], PENDING_RESET_FIELD: "run-dead"}]
    r3 = sync_ledger([dict(e) for e in stale], [], "run-6")
    assert r3.passed
    ac3 = next(e for e in r3.updated_entries if e["id"] == "US-0001.1")
    assert PENDING_RESET_FIELD not in ac3 and ac3["coded_run_id"] == "run-1"
    own_marker = [dict(coded_seed[0]), {**coded_seed[1], PENDING_RESET_FIELD: "run-6"}]
    r3_own = sync_ledger([dict(e) for e in own_marker], [], "run-6")
    assert r3_own.passed
    ac3_own = next(e for e in r3_own.updated_entries if e["id"] == "US-0001.1")
    assert PENDING_RESET_FIELD not in ac3_own and ac3_own["coded_run_id"] == "run-1"

    return _demo_change_status_matrix(result2)


def _demo_change_status_matrix(result2):
    """Self-check, continued from _demo_legacy_marker_ledger_saved: change_status: full matrix, deleted wins over new for same-run create+retire."""
    # change_status: full matrix, deleted wins over new for same-run create+retire.
    assert change_status({"status": "retired", "first_seen_run_id": "r", "last_revised_run_id": "r"}, "r") == "deleted"
    assert change_status({"status": "active", "first_seen_run_id": "r", "last_revised_run_id": "r"}, "r") == "new"
    assert change_status({"status": "revised", "first_seen_run_id": "r0", "last_revised_run_id": "r"}, "r") == "modified"
    assert change_status({"status": "active", "first_seen_run_id": "r0", "last_revised_run_id": "r0"}, "r") == "unchanged"
    assert change_status({"status": "retired", "first_seen_run_id": "r0", "last_revised_run_id": "r0"}, "r") == "unchanged"
    # ac_residue_checks.modified_ac_ids is the sandbox leaf's copy of `change_status == "modified"`:
    # equal to it over every branch and every precedence collision, so the copy cannot drift.
    from .gates.ac_residue_checks import modified_ac_ids

    status_table = [
        {"status": status, **runs}
        for status in ("active", "revised", "retired", "deferred", None)
        for runs in (
            {}, {"first_seen_run_id": "r0", "last_revised_run_id": "r0"},
            {"first_seen_run_id": "r0", "last_revised_run_id": "r"},
            {"first_seen_run_id": "r", "last_revised_run_id": "r"},
            {"first_seen_run_id": "r", "last_revised_run_id": "r0"},
            {"activated_run_id": "r", "first_seen_run_id": "r0", "last_revised_run_id": "r"},
            {"activated_run_id": "r0", "first_seen_run_id": "r0", "last_revised_run_id": "r"},
        )
    ]
    leaf_entries = [{**e, "id": f"AC-{i}", "kind": "acceptance_criterion"} for i, e in enumerate(status_table)]
    statuses = {change_status(e, "r") for e in leaf_entries}
    assert statuses == {"new", "modified", "deleted", "unchanged", "deferred", "activated"}, statuses
    assert modified_ac_ids(leaf_entries, "r") == {e["id"] for e in leaf_entries if change_status(e, "r") == "modified"}
    assert modified_ac_ids([{**leaf_entries[2], "kind": "user_story"}], "r") == set(), "criteria only"
    # Retire paths stamp last_revised (pre-existing behavior "deleted" depends on -- pin it).
    retired_now = next(e for e in result2.updated_entries if e["id"] == "US-0001.1")
    assert change_status(retired_now, "run-3") == "deleted"

    # eligible_ac_ids: excludes coded, retired, and other-ticket ids.
    pool = [
        {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active", "coded_run_id": "r1"},
        {"id": "US-0001.2", "kind": "acceptance_criterion", "status": "revised"},
        {"id": "US-0001.3", "kind": "acceptance_criterion", "status": "retired"},
        {"id": "US-0002.1", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0001", "kind": "user_story", "status": "active"},
    ]
    assert eligible_ac_ids(pool, {"US-0001.1", "US-0001.2", "US-0001.3"}) == ["US-0001.2"]

    # stamp_delivery: coded for eligible own ACs, tested per measured pass, test_ids refreshed,
    # never stamps retired/foreign entries, stamp-if-empty for run ids.
    delivery_pool = [
        {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0001.2", "kind": "acceptance_criterion", "status": "revised",
         "coded_run_id": "r1", "coded_at": "t1", "tested_run_id": "r1", "tested_at": "t1",
         "test_ids": ["old name"]},
        {"id": "US-0001.3", "kind": "acceptance_criterion", "status": "retired"},
        {"id": "US-0009.1", "kind": "acceptance_criterion", "status": "active"},  # other ticket
    ]
    execution = {"per_ac": {
        "US-0001.1": {"status": "pass", "test_names": ["[US-0001.1] works"]},
        "US-0001.2": {"status": "pass", "test_names": ["new name"]},
        "US-0001.3": {"status": "pass", "test_names": ["zombie"]},
        "US-0009.1": {"status": "pass", "test_names": ["foreign"]},
    }}
    changed = stamp_delivery(delivery_pool, {"US-0001.1", "US-0001.2", "US-0001.3"}, execution, "r2", "t2")
    assert changed
    fresh = delivery_pool[0]
    return delivery_pool, execution, fresh


def _demo_resolution_lifecycle(fresh, delivery_pool, execution):
    """Self-check of the resolution lifecycle: an AC resolves only with both stamps, a story only once
    every live child has, retirement never clobbers a resolution, and a real re-word clears it up to
    the story; returns the re-worded pool."""
    assert fresh["coded_run_id"] == "r2" and fresh["tested_run_id"] == "r2" and fresh["test_ids"] == ["[US-0001.1] works"]
    already = delivery_pool[1]
    assert already["coded_run_id"] == "r1" and already["tested_run_id"] == "r1", "stamp-if-empty for run ids"
    assert already["test_ids"] == ["new name"], "test_ids always refreshed on a pass"
    assert "coded_run_id" not in delivery_pool[2], "retired entries never stamped"
    assert "coded_run_id" not in delivery_pool[3], "other tickets' entries never stamped"
    assert not stamp_delivery(delivery_pool, {"US-0001.1", "US-0001.2"}, execution, "r2", "t2"), "idempotent"

    # --- Resolution lifecycle ---
    # A live AC with both stamps set resolves; one missing a stamp does not; a retired AC never
    # resolves even fully delivered; a story only bubbles once EVERY live child is resolved.
    resolution_pool = [
        {"id": "US-0001", "kind": "user_story", "status": "active"},
        {"id": "US-0001.1", "kind": "acceptance_criterion", "parent_us_id": "US-0001", "status": "active",
         "coded_run_id": "r1", "tested_run_id": "r1"},
        {"id": "US-0001.2", "kind": "acceptance_criterion", "parent_us_id": "US-0001", "status": "active",
         "coded_run_id": "r1"},  # never tested -- must not resolve, and must block the story bubble
        {"id": "US-0002", "kind": "user_story", "status": "active"},
        {"id": "US-0002.1", "kind": "acceptance_criterion", "parent_us_id": "US-0002", "status": "retired",
         "coded_run_id": "r1", "tested_run_id": "r1"},  # retired -- must never resolve
    ]
    assert stamp_resolution(resolution_pool, "r2", "t2")
    ac_resolved = next(e for e in resolution_pool if e["id"] == "US-0001.1")
    ac_unresolved = next(e for e in resolution_pool if e["id"] == "US-0001.2")
    story_blocked = next(e for e in resolution_pool if e["id"] == "US-0001")
    ac_retired = next(e for e in resolution_pool if e["id"] == "US-0002.1")
    assert ac_resolved["resolved_at"] == "t2" and ac_resolved["resolved_run_id"] == "r2"
    assert "resolved_at" not in ac_unresolved, "coded without tested must not resolve"
    assert "resolved_at" not in story_blocked, "story must not bubble while a live child is unresolved"
    assert "resolved_at" not in ac_retired, "a retired AC never resolves, however fully delivered"
    assert not stamp_resolution(resolution_pool, "r2", "t2"), "idempotent"

    return _demo_story_resolution_bubbles_up(ac_unresolved, resolution_pool)


def _demo_story_resolution_bubbles_up(ac_unresolved, resolution_pool):
    """Self-check, continued from _demo_resolution_lifecycle: Once the last live child resolves, the story bubbles up in the SAME call."""
    # Once the last live child resolves, the story bubbles up in the SAME call.
    ac_unresolved["tested_run_id"] = "r1"
    assert stamp_resolution(resolution_pool, "r3", "t3")
    story_after = next(e for e in resolution_pool if e["id"] == "US-0001")
    assert story_after["resolved_at"] == "t3" and story_after["resolved_run_id"] == "r3"

    # Retirement never clobbers a prior resolution -- historical fact survives sync_ledger's own
    # retirement path (status/last_revised_run_id are the only fields it touches).
    resolved_then_retired = sync_ledger(
        [dict(e) for e in resolution_pool], [], "run-13", retired_us_ids=["US-0001"]
    )
    assert resolved_then_retired.passed, resolved_then_retired.reasons
    retired_ac = next(e for e in resolved_then_retired.updated_entries if e["id"] == "US-0001.1")
    assert retired_ac["status"] == "retired" and retired_ac["resolved_at"] == "t2", "resolved_at survives retirement"

    # A genuine re-word clears resolved_at on the AC AND cascades to clear it on the parent story.
    reworded_pool = [dict(e) for e in resolution_pool]
    assert _apply_tracking_resets(reworded_pool, ["US-0001.1"], "run-14")
    return reworded_pool


def _demo_deferred_scope_lifecycle(reworded_pool, seed):
    """Self-check of the deferred-scope lifecycle: a story deferred at birth or later parks its children,
    and re-citing it without the flag revives it as activated; returns what the next check reuses."""
    reworded_ac = next(e for e in reworded_pool if e["id"] == "US-0001.1")
    reworded_story = next(e for e in reworded_pool if e["id"] == "US-0001")
    assert "resolved_at" not in reworded_ac and "coded_run_id" not in reworded_ac
    assert "resolved_at" not in reworded_story, "un-resolving a child must cascade-clear the parent story"

    # --- Deferred scope lifecycle ---
    # New story emitted deferred: parked from birth, cascades to its own new AC, out of the queue.
    deferred_draft = [
        {
            "id": "d-1",
            "existing_us_id": None,
            "title": "Delete a task",
            "deferred": True,
            "acceptance_criteria": [{"id": "d-1.1", "existing_ac_id": None, "description": "Deletes."}],
        }
    ]
    rd = sync_ledger([dict(e) for e in seed], deferred_draft, "run-7")
    assert rd.passed, rd.reasons
    dus = next(e for e in rd.updated_entries if e["kind"] == "user_story" and e["title"] == "Delete a task")
    dac = next(e for e in rd.updated_entries if e.get("parent_us_id") == dus["id"])
    assert dus["status"] == "deferred" and dac["status"] == "deferred"
    assert change_status(dus, "run-7") == "deferred", "born-deferred reports 'deferred', not 'new'"
    assert eligible_ac_ids(rd.updated_entries, {dac["id"]}) == [], "deferred ACs never enter the work queue"

    return _demo_story_deferral_cascade(seed)


def _demo_story_deferral_cascade(seed):
    """Self-check, continued from _demo_deferred_scope_lifecycle: Deferring an existing live story parks its non-re-emitted live children too (cascade)."""
    # Deferring an existing live story parks its non-re-emitted live children too (cascade).
    rd2 = sync_ledger(
        [dict(e) for e in seed],
        [{"id": "US-0001", "existing_us_id": "US-0001", "title": "Sign in", "deferred": True,
          "acceptance_criteria": []}],
        "run-8",
    )
    assert rd2.passed, rd2.reasons
    assert next(e for e in rd2.updated_entries if e["id"] == "US-0001")["status"] == "deferred"
    assert next(e for e in rd2.updated_entries if e["id"] == "US-0001.1")["status"] == "deferred", "defer cascades"

    # Promotion: re-citing a deferred entry WITHOUT the flag revives it as 'activated'.
    parked = rd2.updated_entries
    rp = sync_ledger(
        [dict(e) for e in parked],
        [{"id": "US-0001", "existing_us_id": "US-0001", "title": "Sign in", "acceptance_criteria": [
            {"id": "US-0001.1", "existing_ac_id": "US-0001.1", "description": "Shows an error on a wrong password."}
        ]}],
        "run-9",
    )
    assert rp.passed, rp.reasons
    pus = next(e for e in rp.updated_entries if e["id"] == "US-0001")
    return parked, rp, pus


def _demo_deferred_entry_can_still(rp, pus, parked, coded_seed):
    """Self-check that a deferred entry can still be retired, and that gate_change_status compares against
    the last approved specification so a never-approved redraft stays new; returns what the next check
    reuses."""
    pac = next(e for e in rp.updated_entries if e["id"] == "US-0001.1")
    assert pus["status"] == "revised" and pac["status"] == "revised"
    assert change_status(pus, "run-9") == "activated" and change_status(pac, "run-9") == "activated"
    assert eligible_ac_ids(rp.updated_entries, {"US-0001.1"}) == ["US-0001.1"], "promotion re-enters the queue"

    # A deferred entry can still be retired outright (feature cancelled from the PRD).
    rr = sync_ledger([dict(e) for e in parked], [], "run-10", retired_us_ids=["US-0001"])
    assert rr.passed, rr.reasons
    assert next(e for e in rr.updated_entries if e["id"] == "US-0001")["status"] == "retired"
    assert next(e for e in rr.updated_entries if e["id"] == "US-0001.1")["status"] == "retired"

    return _demo_gate_change_status(coded_seed)


def _demo_gate_change_status(coded_seed):
    """Self-check, continued from _demo_deferred_entry_can_still: gate_change_status compares against the
    previously approved specification, never the ledger's rolling pre-sync state, so a story stays
    "new" across any number of reject-before-approval redrafts."""
    # gate_change_status: compares against the PREVIOUSLY APPROVED specification, never the
    # ledger's rolling pre-sync state -- the whole point is staying "new" across any number of
    # reject-before-approval redraft cycles, since nothing is written to the approved spec until
    # a real approval happens.
    old_story = {"text": "As a user, I want to delete a task.", "deferred": False}
    assert gate_change_status(None, {"text": "X", "deferred": False}) == "new"
    # Re-cited unchanged across a REJECTED, never-approved redraft: still "new", not "unchanged"
    # (the exact bug this rewrite fixes -- old_story stands in for "nothing has been approved
    # yet", so a second, third, Nth pre-approval redraft of the same never-approved content must
    # keep reporting "new" every time).
    assert gate_change_status(None, dict(old_story)) == "new"
    # Once something IS actually approved, re-citing it unchanged next time is "unchanged".
    assert gate_change_status(old_story, dict(old_story)) == "unchanged"
    assert gate_change_status(old_story, {**old_story, "text": "As a user, I want to soft-delete a task."}) == "modified"
    assert gate_change_status(old_story, {**old_story, "deferred": True}) == "deferred"
    assert gate_change_status({**old_story, "deferred": True}, {**old_story, "deferred": False}) == "activated"
    # Stays deferred both times: still reported "deferred" (the UI's own `deferred` prop already
    # forces the chip regardless, but the change classification should agree, not silently None).
    assert gate_change_status({**old_story, "deferred": True}, {**old_story, "deferred": True}) == "deferred"

    # Question ledger: upsert keeps history, latest draft wins, no deletes.
    q_entries: list[dict[str, Any]] = [{"kind": "user_story", "id": "US-0001", "status": "active"}]
    upsert_questions(q_entries, [{"id": "q-a", "question": "A?", "status": "open"}], "r1")
    assert any(e["kind"] == "clarifying_question" and e["id"] == "q-a" and e["status"] == "open" for e in q_entries)
    upsert_questions(
        q_entries,
        [{"id": "q-a", "question": "A?", "status": "answered", "answer": "per requirements: yes"},
         {"id": "q-b", "question": "B?", "status": "assumed", "answer": "assumed default"}],
        "r2",
    )
    q_rows = {e["id"]: e for e in q_entries if e["kind"] == "clarifying_question"}
    assert q_rows["q-a"]["status"] == "answered" and q_rows["q-a"]["answer"].startswith("per requirements")
    assert q_rows["q-a"]["raised_run_id"] == "r1" and q_rows["q-a"]["updated_run_id"] == "r2"
    assert q_rows["q-b"]["status"] == "assumed"
    assert len(q_rows) == 2 and any(e["kind"] == "user_story" for e in q_entries), "no deletes, other kinds intact"

    # --- bug_affected_ac_ids (Part 5) ---
    # A valid, live citation passes even with wording unchanged; sync marks nothing -- the approved
    # bug_affected_ac_ids drives the reset at approval (approval_reset_ids, A40).
    bug_seed = [dict(e) for e in coded_seed]  # US-0001.1 already has coded_run_id/tested_run_id
    bug_result = sync_ledger([dict(e) for e in bug_seed], [], "run-15", bug_affected_ac_ids=["US-0001.1"])
    assert bug_result.passed, bug_result.reasons
    return old_story, bug_result


def _demo_fail_closed_id_does(bug_result, seed, result2, old_story):
    """Self-check that bug-affected ids fail closed (unknown, wrong kind, retired, both reopened and
    retired), of the reopened change status, and of the full-review stamping contract; returns the plan
    fixtures the next check reuses."""
    bug_ac = next(e for e in bug_result.updated_entries if e["id"] == "US-0001.1")
    assert PENDING_RESET_FIELD not in bug_ac, "sync never marks a reset (A40)"
    assert bug_ac["coded_run_id"] == "run-1", "stamps survive until spec approval"

    # Fail-closed: an id that does not exist, or is not an acceptance_criterion, or is retired.
    assert not sync_ledger([dict(e) for e in seed], [], "run-16", bug_affected_ac_ids=["US-9999.9"]).passed
    assert not sync_ledger([dict(e) for e in seed], [], "run-16", bug_affected_ac_ids=["US-0001"]).passed
    retired_seed = [dict(e) for e in result2.updated_entries]  # US-0001.1 retired earlier in this demo
    assert not sync_ledger(retired_seed, [], "run-16", bug_affected_ac_ids=["US-0001.1"]).passed

    # An id cannot be both reopened and retired in the same draft.
    contradiction = sync_ledger(
        [dict(e) for e in seed], [], "run-17", retired_ac_ids=["US-0001.1"], bug_affected_ac_ids=["US-0001.1"]
    )
    assert not contradiction.passed, "reopening and retiring the same AC in one draft must be rejected"

    # gate_change_status: "reopened" only for a textually-unchanged id explicitly flagged; a real
    # wording change still reports "modified" even when also bug-reopened.
    assert gate_change_status(old_story, dict(old_story), reopened=True) == "reopened"
    assert gate_change_status(old_story, dict(old_story), reopened=False) == "unchanged"
    assert (
        gate_change_status(old_story, {**old_story, "text": "changed"}, reopened=True) == "modified"
    ), "a real wording change wins over reopened"
    assert gate_change_status(None, dict(old_story), reopened=True) == "new", "a brand-new id is never 'reopened'"

    # --- fully_reviewed / not_reviewed (Part 3's review-depth safety net) ---
    # None: no enforcement at all -- passes regardless of any stamps.
    none_result = sync_ledger([dict(e) for e in seed], [], "run-18", fully_reviewed=None)
    assert none_result.passed
    assert "last_reviewed_run_id" not in next(e for e in none_result.updated_entries if e["id"] == "US-0001")

    return _demo_fully_reviewed_stamps(seed)


def _demo_fully_reviewed_stamps(seed):
    """Self-check, continued from _demo_fail_closed_id_does: True: stamps every live US/AC (not just touched ones) to this run_id, then passes."""
    # True: stamps every live US/AC (not just touched ones) to this run_id, then passes.
    true_result = sync_ledger([dict(e) for e in seed], [], "run-19", fully_reviewed=True)
    assert true_result.passed, true_result.reasons
    for entry_id in ("US-0001", "US-0001.1"):
        stamped = next(e for e in true_result.updated_entries if e["id"] == entry_id)
        assert stamped["last_reviewed_run_id"] == "run-19", f"{entry_id} should be stamped by a full read"

    # False, first lap of a run_id with no prior stamp: rejected.
    false_result = sync_ledger([dict(e) for e in seed], [], "run-20", fully_reviewed=False)
    assert not false_result.passed, "a lap with incomplete evidence and no prior stamp must reject"

    # False, but an EARLIER lap of the SAME run_id already stamped everyone: still passes -- once
    # satisfied early in a ticket's redraft loop, later laps do not re-demand it.
    already_stamped_seed = [dict(e) for e in true_result.updated_entries]  # stamped run_id="run-19"
    later_lap = sync_ledger(already_stamped_seed, [], "run-19", fully_reviewed=False)
    assert later_lap.passed, "a stamp from an earlier lap of the same run_id must still satisfy later laps"

    # --- sync_plan_ledger (Part 2 sect. 5) ---
    plan_draft = [
        {"id": "PS-1", "description": "Build the login form.", "ac_ids": ["US-0001.1"], "kind": "feature"},
        {"id": "PS-2", "description": "Set up CI.", "ac_ids": [], "kind": "infrastructure"},
    ]
    plan_result = sync_plan_ledger([], plan_draft, "run-21")
    assert plan_result.passed, plan_result.reasons
    ps1 = next(e for e in plan_result.updated_entries if e["id"] == "PS-1")
    ps2 = next(e for e in plan_result.updated_entries if e["id"] == "PS-2")
    return plan_draft, plan_result, ps1, ps2


def _demo_planstep_kind_feature_infrastructure(ps1, ps2, plan_draft, plan_result):
    """Self-check of plan-step sync: the step kind round-trips under step_kind, identical re-cites do not
    bump last_revised, and a step's tests are stored and revised; returns what the next check reuses."""
    assert ps1["status"] == "active" and ps1["kind"] == "plan_step" and ps1["first_seen_run_id"] == "run-21"
    assert ps2["ac_ids"] == []
    # PlanStep.kind (feature/infrastructure) must round-trip under "step_kind" -- NOT "kind",
    # which this ledger entry's own EntryKind field already occupies ("plan_step").
    assert ps1["step_kind"] == "feature" and ps2["step_kind"] == "infrastructure"

    # Re-citing the SAME id and content: status flips to "revised", but last_revised_run_id does
    # NOT bump (identical content is not a real change) -- mirrors sync_ledger's own title/description discipline.
    unchanged_recite = sync_plan_ledger([dict(e) for e in plan_result.updated_entries], plan_draft, "run-22")
    assert unchanged_recite.passed, unchanged_recite.reasons
    ps1_recited = next(e for e in unchanged_recite.updated_entries if e["id"] == "PS-1")
    assert ps1_recited["status"] == "revised" and ps1_recited["last_revised_run_id"] == "run-21"

    # A genuine content change DOES bump last_revised_run_id.
    changed_draft = [{"id": "PS-1", "description": "Build the login form with SSO.", "ac_ids": ["US-0001.1"], "kind": "feature"}]
    changed_result = sync_plan_ledger([dict(e) for e in plan_result.updated_entries], changed_draft, "run-23")
    assert changed_result.passed, changed_result.reasons
    ps1_changed = next(e for e in changed_result.updated_entries if e["id"] == "PS-1")
    assert ps1_changed["last_revised_run_id"] == "run-23"

    return _demo_plan_step_tests(ps1, plan_draft, plan_result)


def _demo_plan_step_tests(ps1, plan_draft, plan_result):
    """Self-check, continued from _demo_planstep_kind_feature_infrastructure: PlanStep.tests: an entry with no `tests` (every ledger written before they were carried) reads as []."""
    # PlanStep.tests: an entry with no `tests` (every ledger written before they were carried) reads
    # as []; a new step stores them; a revised step's changed tests update them and bump the
    # revision; a mere reorder does not.
    assert ps1["tests"] == [] and plan_step_tests({"id": "PS-1"}) == []
    a_test = {"file": "tests/e2e/share.spec.ts", "covers": "unknown-id share link shows no date"}
    b_test = {"file": "src/share.test.ts", "covers": "unknown id returns 404"}
    legacy = [{k: v for k, v in e.items() if k != "tests"} for e in plan_result.updated_entries]
    new_tests = sync_plan_ledger(legacy, [{**plan_draft[0], "id": "PS-3", "tests": [a_test]}], "run-29")
    assert next(e for e in new_tests.updated_entries if e["id"] == "PS-3")["tests"] == [a_test]
    recite_legacy = sync_plan_ledger([dict(e) for e in legacy], [{**plan_draft[0], "tests": []}], "run-29")
    assert next(e for e in recite_legacy.updated_entries if e["id"] == "PS-1")["last_revised_run_id"] == "run-21", (
        "a legacy entry with no tests, re-cited with tests=[], is unchanged"
    )
    tests_revised = sync_plan_ledger([dict(e) for e in legacy], [{**plan_draft[0], "tests": [a_test, b_test]}], "run-30")
    return a_test, b_test, tests_revised


def _demo_explicit_only_retirement_step(tests_revised, b_test, a_test, plan_draft, plan_result, _FakeReadResult, asyncio):
    """Self-check of plan-step retirement (explicit only, fail-closed), the plan full-review contract, and
    hydrate_ticket_mode_context's draft-specification bootstrap cases; returns the bootstrap fixtures
    the next check reuses."""
    ps1_tests = next(e for e in tests_revised.updated_entries if e["id"] == "PS-1")
    assert ps1_tests["tests"] == [b_test, a_test] and ps1_tests["last_revised_run_id"] == "run-30", ps1_tests
    assert plan_step_from_entry(ps1_tests) == {
        "id": "PS-1", "description": "Build the login form.", "ac_ids": ["US-0001.1"], "kind": "feature",
        "ui_related": False, "removes_ids": [], "tests": [b_test, a_test],
    }, plan_step_from_entry(ps1_tests)
    reordered = sync_plan_ledger(tests_revised.updated_entries, [{**plan_draft[0], "tests": [b_test, a_test]}], "run-31")
    assert next(e for e in reordered.updated_entries if e["id"] == "PS-1")["last_revised_run_id"] == "run-30"

    # Explicit-only retirement: a step absent from the draft keeps its status; naming it retires it.
    retire_result = sync_plan_ledger([dict(e) for e in plan_result.updated_entries], [], "run-24", retired_step_ids=["PS-2"])
    assert retire_result.passed, retire_result.reasons
    assert next(e for e in retire_result.updated_entries if e["id"] == "PS-1")["status"] == "active", (
        "a step not named in this draft must keep its current status"
    )
    assert next(e for e in retire_result.updated_entries if e["id"] == "PS-2")["status"] == "retired"

    # Fail-closed: retiring a nonexistent id, or citing a retired id as if it were still live.
    assert not sync_plan_ledger([dict(e) for e in plan_result.updated_entries], [], "run-25", retired_step_ids=["PS-9999"]).passed
    assert not sync_plan_ledger(retire_result.updated_entries, [dict(plan_draft[1])], "run-26").passed, (
        "re-citing a retired plan step id must be rejected, not silently un-retire it"
    )

    return _demo_plan_steps_fully_reviewed(plan_result, _FakeReadResult, asyncio)


def _demo_plan_steps_fully_reviewed(plan_result, _FakeReadResult, asyncio):
    """Self-check, continued from _demo_explicit_only_retirement_step: fully_reviewed for plan steps."""
    # fully_reviewed for plan steps: same contract, scoped to kind="plan_step".
    plan_true = sync_plan_ledger([dict(e) for e in plan_result.updated_entries], [], "run-27", fully_reviewed=True)
    assert plan_true.passed
    assert all(
        e.get("last_reviewed_run_id") == "run-27"
        for e in plan_true.updated_entries
        if e.get("kind") == "plan_step" and e.get("status") in ("active", "revised")
    )
    plan_false = sync_plan_ledger([dict(e) for e in plan_result.updated_entries], [], "run-28", fully_reviewed=False)
    assert not plan_false.passed, "plan steps need the same full-read evidence before passing"

    # --- hydrate_ticket_mode_context's DRAFT_SPEC_PATH bootstrap (Part 1 sect. 7) ---
    import re as _re

    class _FakeBootstrapProvider:
        """Extends the read-only _FakeProvider pattern above with a minimal, real write-command
        simulation (write_repo_file's own tree-write shape, content on stdin) so the bootstrap's actual
        write can be asserted on, not just trusted to not-raise."""

        def __init__(self, files: dict[str, str]) -> None:
            """Keeps the files it serves and starts with no recorded writes."""
            self._files = dict(files)
            self.writes: dict[str, str] = {}

        async def exec_in_sandbox(self, _thread_id: str, command: str, *, stdin: bytes | None = None, **_kw: object):  # noqa: ANN201
            """Records a tree-write (content from stdin) or serves a read of one of its files, else not
            found."""
            m = _re.fullmatch(r"/opt/aidw/bin/tree-write (\S+)", command)  # repo_files.write_repo_file, content on stdin
            if m:
                target = m.group(1).strip("'\"")
                self.writes[target] = (stdin or b"").decode("utf-8")
                return _FakeReadResult(True, "")
            for path, content in self._files.items():
                if path in command:
                    return _FakeReadResult(True, content)
            return _FakeReadResult(False)

    # Case 1: DRAFT_SPEC_PATH absent, no in-flight draft, an approved spec exists -- seeds the
    # small scalar fields from it (title/summary/work_kind/assumptions/out_of_scope), but
    # `user_stories` starts EMPTY (requirements-delta pivot: the sketchpad is this ticket's delta,
    # not a copy of the whole prior document -- see this function's own docstring).
    approved_spec_json = json.dumps({"title": "Existing", "summary": "s", "user_stories": [{"id": "US-0001"}]})
    from . import workflow_persistence as _wp

    bootstrap_provider = _FakeBootstrapProvider({_wp.SPECIFICATION_APPROVED_PATH: approved_spec_json})
    ctx = asyncio.run(hydrate_ticket_mode_context("t", {"stages": {}}, bootstrap_provider))
    assert ctx is None, "empty ledger must not signal ticket-mode framing"
    assert DRAFT_SPEC_PATH in bootstrap_provider.writes, "should have seeded DRAFT_SPEC_PATH"
    seeded = json.loads(bootstrap_provider.writes[DRAFT_SPEC_PATH])
    assert seeded["title"] == "Existing" and seeded["summary"] == "s", (
        "should carry forward the last-approved specification's own small scalar fields"
    )
    assert seeded["user_stories"] == [], (
        "the sketchpad must start EMPTY of stories -- this ticket's delta, not the whole prior document"
    )

    # Case 2: an in-flight, full-shaped draft in state wins over the approved file.
    in_flight_draft = {"title": "In flight", "summary": "s", "user_stories": [{"id": "US-0001"}]}
    bootstrap_provider2 = _FakeBootstrapProvider({_wp.SPECIFICATION_APPROVED_PATH: approved_spec_json})
    asyncio.run(
        hydrate_ticket_mode_context(
            "t", {"stages": {"specification": {"draft": in_flight_draft}}}, bootstrap_provider2
        )
    )
    assert json.loads(bootstrap_provider2.writes[DRAFT_SPEC_PATH]) == in_flight_draft, (
        "an in-flight full-shaped draft must win over the approved file"
    )

    # Case 3: neither exists (brand-new ticket, brand-new project) -- seeds an empty Specification.
    bootstrap_provider3 = _FakeBootstrapProvider({})
    asyncio.run(hydrate_ticket_mode_context("t", {"stages": {}}, bootstrap_provider3))
    empty_seed = json.loads(bootstrap_provider3.writes[DRAFT_SPEC_PATH])
    assert empty_seed["user_stories"] == [] and empty_seed["title"] == ""

    # Case 4: DRAFT_SPEC_PATH already exists -- must NOT be overwritten (never clobber a live sketchpad).
    bootstrap_provider4 = _FakeBootstrapProvider(
        {DRAFT_SPEC_PATH: "already there", _wp.SPECIFICATION_APPROVED_PATH: approved_spec_json}
    )
    asyncio.run(hydrate_ticket_mode_context("t", {"stages": {}}, bootstrap_provider4))
    assert DRAFT_SPEC_PATH not in bootstrap_provider4.writes, "an existing sketchpad must never be overwritten"

    # --- hydrate_specification_ticket_context: per-ticket re-seed + story_decisions rows ---
    approved_two = json.dumps({
        "title": "Notes", "summary": "s", "work_kind": "feature",
        "user_stories": [
            {"id": "US-0001", "title": "Create a note", "deferred": False, "acceptance_criteria": []},
            {"id": "US-0002", "title": "Delete a note", "deferred": True, "acceptance_criteria": []},
        ],
    })
    ledger_two = json.dumps({"schema_version": 1, "entries": [
        {"id": "US-0001", "kind": "user_story", "status": "active", "title": "Create a note"},
        {"id": "US-0002", "kind": "user_story", "status": "deferred", "title": "Delete a note"},
    ]})
    stale_sketchpad = json.dumps({
        "title": "Notes", "summary": "s", "user_stories": [{"id": "US-0001", "existing_us_id": "US-0001"}],
        "retired_us_ids": ["US-0009"], "story_decisions": [{"us_id": "US-0001", "decision": "modified", "reason": "old"}],
    })
    ticket2 = {"stages": {}, "consumed_message_id": "msg-2"}

    # Case A: the committed sketchpad still holds the PREVIOUS ticket's delta (no sidecar, or one
    # naming another message) -- a new submission re-seeds it, with one undecided row per live story.
    reseed_provider = _FakeBootstrapProvider({
        _wp.SPECIFICATION_APPROVED_PATH: approved_two, LEDGER_PATH: ledger_two, DRAFT_SPEC_PATH: stale_sketchpad,
        SEED_SIDECAR_PATH: json.dumps({"message_id": "msg-1"}),
    })
    reseed_ctx = asyncio.run(hydrate_specification_ticket_context("t", ticket2, reseed_provider))
    assert DRAFT_SPEC_PATH in reseed_provider.writes, "a new submission must re-seed the previous ticket's sketchpad"
    reseeded = json.loads(reseed_provider.writes[DRAFT_SPEC_PATH])
    assert reseeded["user_stories"] == [] and reseeded["retired_us_ids"] == [], "per-ticket fields start empty"
    assert reseeded["title"] == "Notes", "the approved scalar fields still carry forward"
    assert reseeded["story_decisions"] == [
        {"us_id": "US-0001", "decision": None, "reason": ""},
        {"us_id": "US-0002", "decision": None, "reason": ""},
    ], "one undecided row per live approved story, the deferred one included"
    import hashlib as _hashlib

    approved_two_sha = _hashlib.sha256(approved_two.encode("utf-8")).hexdigest()
    assert json.loads(reseed_provider.writes[SEED_SIDECAR_PATH]) == {"message_id": "msg-2", "approved_sha": approved_two_sha}
    assert reseed_provider.writes[ROUND_BASE_SPEC_PATH] == approved_two, (
        "a new round snapshots the approved specification it is judged against"
    )
    assert reseed_ctx is not None and reseed_ctx["ticket_mode_baseline"] is True
    assert reseed_ctx["live_stories"] == [
        {"id": "US-0001", "title": "Create a note", "deferred": False},
        {"id": "US-0002", "title": "Delete a note", "deferred": True},
    ], "the compact live-story list the draft prompt shows"

    # Case B: same submission (a later lap, or a gate correction) -- the model's own edits survive.
    same_ticket_provider = _FakeBootstrapProvider({
        _wp.SPECIFICATION_APPROVED_PATH: approved_two, LEDGER_PATH: ledger_two, DRAFT_SPEC_PATH: stale_sketchpad,
        SEED_SIDECAR_PATH: json.dumps({"message_id": "msg-2"}),
    })
    asyncio.run(hydrate_specification_ticket_context("t", ticket2, same_ticket_provider))
    assert DRAFT_SPEC_PATH not in same_ticket_provider.writes, "the same ticket's sketchpad is never re-seeded"

    # Case D: a clarification answer is a new submission, but no Specification was approved since the
    # round began -- same round, the draft (and its decisions) survive.
    answer_provider = _FakeBootstrapProvider({
        _wp.SPECIFICATION_APPROVED_PATH: approved_two, LEDGER_PATH: ledger_two, DRAFT_SPEC_PATH: stale_sketchpad,
        SEED_SIDECAR_PATH: json.dumps({"message_id": "msg-1", "approved_sha": approved_two_sha}),
    })
    asyncio.run(hydrate_specification_ticket_context("t", ticket2, answer_provider))
    assert DRAFT_SPEC_PATH not in answer_provider.writes, "a clarification answer keeps the round's draft"

    # Case E: a correction at the Plan gate, after this ticket's own Specification approval -- same
    # round, still judged against the specification as it stood BEFORE the ticket.
    pre_ticket = json.dumps({"title": "Notes", "summary": "s", "user_stories": [
        {"id": "US-0001", "title": "Create a note", "deferred": False, "acceptance_criteria": []},
    ]})
    restart_provider = _FakeBootstrapProvider({
        _wp.SPECIFICATION_APPROVED_PATH: approved_two, LEDGER_PATH: ledger_two, DRAFT_SPEC_PATH: stale_sketchpad,
        ROUND_BASE_SPEC_PATH: pre_ticket,
        SEED_SIDECAR_PATH: json.dumps({"message_id": "msg-2", "approved_sha": "sha-before-this-ticket"}),
    })
    restart_ctx = asyncio.run(hydrate_specification_ticket_context("t", ticket2, restart_provider))
    return _FakeBootstrapProvider, approved_two, ledger_two, stale_sketchpad, ticket2, restart_provider, restart_ctx


def _demo_narrative_files_and_dates() -> None:
    """Self-check of check_narrative_format (stakeholder role, so-that connective, and its documented
    project-specific-role gap), append_files' replace-on-resume history and _stamp_change_dates'
    once-only creation date."""
    # check_narrative_format is the sandbox leaf's (gates/narrative_format_checks): its own self-check holds the
    # stakeholder-role, so-that and documented-gap cases -- run here, never restated.
    from .gates.narrative_format_checks import _demo as _narrative_format_demo

    _narrative_format_demo()

    # append_files: idempotent replace-on-resume, additive across distinct run_ids.
    ac_for_files = {"id": "US-0010.1", "kind": "acceptance_criterion", "status": "active"}
    files_entries = [dict(ac_for_files)]
    changed = append_files(files_entries, {"US-0010.1": [{"path": "a.py", "change_kind": "created"}]}, "run-1", "2026-01-01")
    assert changed and files_entries[0]["files"] == [
        {"path": "a.py", "change_kind": "created", "run_id": "run-1", "date": "2026-01-01"}
    ]
    # Same run_id re-collected (a resume) replaces, does not duplicate, its own contribution.
    changed_again = append_files(files_entries, {"US-0010.1": [{"path": "a.py", "change_kind": "modified"}]}, "run-1", "2026-01-02")
    assert changed_again and len(files_entries[0]["files"]) == 1 and files_entries[0]["files"][0]["change_kind"] == "modified"
    # A genuinely new run_id appends alongside, never overwrites, the earlier run's history.
    append_files(files_entries, {"US-0010.1": [{"path": "b.py", "change_kind": "created"}]}, "run-2", "2026-02-01")
    assert len(files_entries[0]["files"]) == 2, files_entries[0]["files"]

    # _stamp_change_dates: first_seen_at set once, last_revised_at refreshed on this run's own bump.
    dated_entries = [{"id": "US-0011", "kind": "user_story", "status": "active", "first_seen_run_id": "run-9", "last_revised_run_id": "run-9"}]
    _stamp_change_dates(dated_entries, "run-9", "2026-03-01")
    assert dated_entries[0]["first_seen_at"] == "2026-03-01" and dated_entries[0]["last_revised_at"] == "2026-03-01"
    dated_entries[0]["last_revised_run_id"] = "run-10"
    _stamp_change_dates(dated_entries, "run-10", "2026-04-01")
    assert dated_entries[0]["first_seen_at"] == "2026-03-01", "creation date must never be overwritten by a later revision"
    assert dated_entries[0]["last_revised_at"] == "2026-04-01"


def _demo_case_c_message_id(restart_provider, restart_ctx, asyncio, _FakeBootstrapProvider, approved_two, ledger_two, stale_sketchpad, ticket2):
    """Self-check of the bootstrap's last case (no message id: never clobber), the story-decision and
    PRD-change review rows, the narrative-format check and the test-plan stamping hook; returns what
    the next check reuses."""
    from . import workflow_persistence as _wp
    assert DRAFT_SPEC_PATH not in restart_provider.writes and ROUND_BASE_SPEC_PATH not in restart_provider.writes
    assert [s["id"] for s in restart_ctx["live_stories"]] == ["US-0001"], "the round base, not this ticket's approval"
    assert asyncio.run(read_round_base_specification(restart_provider, "t"))["user_stories"][0]["id"] == "US-0001"
    assert asyncio.run(read_round_base_specification(_FakeBootstrapProvider({
        _wp.SPECIFICATION_APPROVED_PATH: approved_two,
    }), "t"))["title"] == "Notes", "no snapshot yet (a round seeded before it existed): the approved spec"

    # Case C: no message id to key on -- fall back to the plain hook (never clobber).
    no_id_provider = _FakeBootstrapProvider({
        _wp.SPECIFICATION_APPROVED_PATH: approved_two, LEDGER_PATH: ledger_two, DRAFT_SPEC_PATH: stale_sketchpad,
    })
    asyncio.run(hydrate_specification_ticket_context("t", {"stages": {}}, no_id_provider))
    assert DRAFT_SPEC_PATH not in no_id_provider.writes and SEED_SIDECAR_PATH not in no_id_provider.writes, (
        "without a message id there is nothing to tell tickets apart by"
    )

    # --- the story-decisions gate row and its review rows ---
    assert SPEC_STORY_DECISIONS in VERIFY_CHECKS and SPEC_STORY_DECISIONS not in LEDGER_SYNC_CHECKS, (
        "its own row, evaluated after a successful sync -- never tagged inside sync_ledger"
    )
    rows = build_story_decision_rows(
        json.loads(approved_two) | {"user_stories": [
            {"id": "US-0001", "title": "Create a note"}, {"id": "US-0002", "title": "Delete a note"},
            {"id": "US-0003", "title": "Export"},
        ]},
        [
            {"us_id": "US-0001", "decision": "unchanged", "reason": "untouched"},
            {"us_id": "US-0002", "decision": "retired", "reason": "notes are permanent"},
        ],
    )
    assert [r["us_id"] for r in rows] == ["US-0003", "US-0002", "US-0001"], (
        "unclassified first, then retired, then modified, then unchanged"
    )
    assert rows[0]["decision_label"] == "Not classified" and rows[0]["tone"] == "missing"
    assert rows[1] == {
        "us_id": "US-0002", "title": "Delete a note", "decision_label": "Retired", "tone": "retired",
        "reason": "notes are permanent", "prd_change_ids": [],
    }
    assert rows[2]["decision_label"] == "Unchanged" and rows[2]["tone"] == "unchanged"
    assert build_story_decision_rows({}, []) == []

    # --- PRD changes (Phase 3): the scratch file the hook and gate read, and their review rows ---
    prd_changes = [
        {"id": "PC-1", "kind": "removed", "basis": "implied", "prior_text": "- Users can delete a note.",
         "new_text": "", "delta_quote": "Notes are permanent once saved"},
        {"id": "PC-2", "kind": "modified", "basis": "explicit", "prior_text": "- Users can create a note.",
         "new_text": "- Users can create a note of up to 500 characters.", "delta_quote": "capped at 500"},
        {"id": "PC-3", "kind": "removed", "basis": "explicit", "prior_text": "- Export to CSV.",
         "new_text": "", "delta_quote": "drop CSV export"},
    ]
    with_prd = {**ticket2, "stages": {"requirements-prd": {"approved_content": {
        "changes": prd_changes, "added": ["- Notes can be tagged."],
    }}}}
    scratch_provider = _FakeBootstrapProvider({
        _wp.SPECIFICATION_APPROVED_PATH: approved_two, LEDGER_PATH: ledger_two, DRAFT_SPEC_PATH: stale_sketchpad,
        SEED_SIDECAR_PATH: json.dumps({"message_id": "msg-2"}),
    })
    asyncio.run(hydrate_specification_ticket_context("t", with_prd, scratch_provider))
    assert json.loads(scratch_provider.writes[PRD_CHANGES_SCRATCH_PATH]) == {
        "changes": prd_changes, "added": ["- Notes can be tagged."],
    }, (
        "written on EVERY draft start, same ticket or not -- the hook and the gate read it"
    )
    no_prd_provider = _FakeBootstrapProvider({_wp.SPECIFICATION_APPROVED_PATH: approved_two, LEDGER_PATH: ledger_two})
    asyncio.run(hydrate_specification_ticket_context("t", ticket2, no_prd_provider))
    assert json.loads(no_prd_provider.writes[PRD_CHANGES_SCRATCH_PATH]) == {"changes": [], "added": []}, (
        "an empty list, so a committed stale file can never leak into the next round"
    )

    assert SPEC_PRD_CHANGES_ADDRESSED in VERIFY_CHECKS and SPEC_PRD_CHANGES_ADDRESSED not in LEDGER_SYNC_CHECKS
    linked_decisions = [
        {"us_id": "US-0001", "decision": "unchanged", "reason": "r", "prd_change_ids": []},
        {"us_id": "US-0002", "decision": "retired", "reason": "permanent", "prd_change_ids": ["PC-1"]},
    ]
    linked_rows = build_story_decision_rows(json.loads(approved_two), linked_decisions)
    assert linked_rows[0]["us_id"] == "US-0002" and linked_rows[0]["prd_change_ids"] == ["PC-1"]
    prd_rows = build_prd_change_rows(
        prd_changes, linked_decisions, [{"change_id": "PC-3", "reason": "the spec never had CSV export"}],
    )
    assert [r["id"] for r in prd_rows] == ["PC-2", "PC-1", "PC-3"], "unaccounted first"
    assert prd_rows[0]["addressed_by"] == "Not accounted for" and prd_rows[0]["tone"] == "missing"
    assert prd_rows[1] == {
        "id": "PC-1", "label": "Removed (implied)", "tone": "removed", "prior_text": "- Users can delete a note.",
        "new_text": "", "delta_quote": "Notes are permanent once saved", "addressed_by": "US-0002 (retired)",
    }
    assert prd_rows[2]["addressed_by"] == "No spec impact: the spec never had CSV export"
    assert build_prd_change_rows([], [], []) == []

    _demo_narrative_files_and_dates()

    # stamp_test_plan_hook's per_test_kind join: test_files[].kind is per-FILE, not coverage_plan's
    # AC-level scalar -- an AC with both a unit and an e2e test must label each row correctly.
    mixed_test_suite = {
        "coverage_plan": [{"ac_id": "US-0012.1", "us_id": "US-0012", "ui_relevant": True, "categories": ["happy_path"], "rationale": "r"}],
        "test_files": [
            {"path": "t1.py", "kind": "unit", "test_names": ["[US-0012.1] a"]},
            {"path": "t2.spec.ts", "kind": "e2e_playwright_skeleton", "test_names": ["[US-0012.1] b"]},
        ],
    }
    mixed_ac = {"id": "US-0012.1", "kind": "acceptance_criterion", "status": "active", "test_ids": ["[US-0012.1] a", "[US-0012.1] b"]}

    class _FakeProviderForTestPlan:
        """Sandbox stand-in for the test-plan stamping check; the ledger reads and writes are patched, so
        its exec must never run."""
        def __init__(self) -> None:
            """Holds the starting ledger document with one mixed acceptance criterion."""
            self._doc = json.dumps({"schema_version": 1, "entries": [mixed_ac]})

        async def exec_in_sandbox(self, *_a, **_k):  # pragma: no cover -- unused by load/save here
            """Fails the self-check: this path must not exec anything."""
            raise AssertionError("not expected")

    import asyncio

    async def _run_stamp_test_plan() -> list[dict[str, Any]]:
        """Runs stamp_test_plan_hook against an in-memory ledger (reads, writes and the commit patched)
        and returns the stamped entries."""
        provider = _FakeProviderForTestPlan()
        original_read = repo_files.read_repo_file
        original_write = repo_files.write_repo_file
        state_holder = {"raw": provider._doc}

        async def fake_read(_provider, _thread_id, path):
            """Returns the in-memory ledger for the ledger path, None for anything else."""
            return state_holder["raw"] if path == LEDGER_PATH else None

        async def fake_write(_provider, _thread_id, path, content):
            """Replaces the in-memory ledger when the ledger path is written."""
            if path == LEDGER_PATH:
                state_holder["raw"] = content

        async def fake_commit(*_a, **_k):
            """Stand-in for the commit that does nothing."""
            return None

        repo_files.read_repo_file = fake_read
        repo_files.write_repo_file = fake_write
        from . import git_ops as _git_ops

        original_commit = _git_ops.commit_paths
        _git_ops.commit_paths = fake_commit
        try:
            await stamp_test_plan_hook("thread-1", mixed_test_suite, {}, provider)
            return json.loads(state_holder["raw"])["entries"]
        finally:
            repo_files.read_repo_file = original_read
            repo_files.write_repo_file = original_write
            _git_ops.commit_paths = original_commit

    return _demo_test_plan_stamp_and_story_access(asyncio, _run_stamp_test_plan)


def _demo_test_plan_stamp_and_story_access(asyncio, _run_stamp_test_plan):
    """Self-check, continued from _demo_case_c_message_id: the test-plan stamping hook's per-test kind
    and coverage-plan fields, then the story-access sync (roles tag) whose seed the next check
    reuses."""
    stamped_entries = asyncio.run(_run_stamp_test_plan())
    stamped_ac = stamped_entries[0]
    assert stamped_ac["test_plan"]["per_test_kind"] == {"[US-0012.1] a": "unit", "[US-0012.1] b": "e2e_playwright_skeleton"}, stamped_ac
    assert stamped_ac["test_plan"]["ui_relevant"] is True and stamped_ac["test_plan"]["categories"] == ["happy_path"]

    # --- Story access (Auth Phase 2, P16) ---
    def access_story(title: str, ac_text: str, **tag: Any) -> dict[str, Any]:
        """A new story with one criterion and the given access tag fields."""
        return {"id": f"s-{title}", "existing_us_id": None, "title": title,
                "narrative": f"As an admin, I want {title.lower()}, so that I work", **tag,
                "acceptance_criteria": [{"id": f"a-{title}", "existing_ac_id": None, "description": ac_text}]}

    access_r1 = sync_ledger(
        [], [access_story("Export", "Exports a CSV.", access="roles", roles=["Admin", "Admin"]),
             access_story("Help", "Shows help.")], "run-1",
    )
    assert access_r1.passed, access_r1.reasons
    access_seed = access_r1.updated_entries
    for entry in access_seed:
        if entry["kind"] == "acceptance_criterion":
            entry["coded_run_id"] = "run-1"  # delivered
    return asyncio, access_seed


def _demo_approval_reset_ids_a40(access_seed, coded_seed, asyncio, old_story):
    """Self-check of approval_reset_ids and the once-per-approval tracking resets (deferred children stay
    parked, a withdrawn bug id resets nothing, re-firing the same approval resets nothing again) and of
    access tagging; returns the access fixtures the last check reuses."""
    export_us = next(e for e in access_seed if e.get("title") == "Export")
    help_us = next(e for e in access_seed if e.get("title") == "Help")
    assert export_us["id"] == "US-0001" and (export_us["access"], export_us["roles"]) == ("roles", ["Admin"])
    assert "access" not in help_us, "an untagged new story stays untagged"
    rendered_access = {s["title"]: s for s in render_live_user_stories(access_seed)}
    assert (rendered_access["Export"]["access"], rendered_access["Export"]["roles"]) == ("roles", ["Admin"])
    assert (rendered_access["Help"]["access"], rendered_access["Help"]["roles"]) == (None, [])
    assert story_access(rendered_access["Help"]) == ("signed_in", [])
    unknown_rendered = render_live_user_stories(
        [{"id": "US-0009", "kind": "user_story", "status": "active", "access": "admin", "roles": ["Admin"]}]
    )[0]
    assert (unknown_rendered["access"], unknown_rendered["roles"]) == ("roles", []), "unknown access fails closed (A29)"

    def recite_access(us: dict[str, Any], **tag: Any) -> dict[str, Any]:
        """The story and its first criterion re-cited unchanged, with the given access tag fields."""
        ac = next(e for e in access_seed if e.get("parent_us_id") == us["id"])
        return {"id": us["id"], "existing_us_id": us["id"], "title": us["title"], "narrative": us["narrative"],
                **tag, "acceptance_criteria": [{"id": ac["id"], "existing_ac_id": ac["id"],
                                                "description": ac["description"]}]}

    def resync(us: dict[str, Any], **tag: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        """Syncs a re-cite of the story with the given tag and returns the updated story and its first
        criterion; asserts the sync passed."""
        res = sync_ledger([dict(e) for e in access_seed], [recite_access(us, **tag)], "run-2")
        assert res.passed, res.reasons
        return _find(res.updated_entries, us["id"]), _find(res.updated_entries, f"{us['id']}.1")

    kept, _ = resync(export_us)
    assert (kept["access"], kept["roles"]) == ("roles", ["Admin"]) and kept["last_revised_run_id"] == "run-1", (
        "a re-cite with no tag keeps the stored tag and is no revision"
    )
    widened, widened_ac = resync(export_us, access="roles", roles=["Admin", "Auditor"])
    assert change_status(widened, "run-2") == "modified"
    assert PENDING_RESET_FIELD not in widened_ac and widened_ac["coded_run_id"] == "run-1", "sync marks nothing (A40)"
    help_signed, _ = resync(help_us, access="signed_in")
    assert help_signed["access"] == "signed_in" and change_status(help_signed, "run-2") == "unchanged"
    help_roles, _ = resync(help_us, access="signed_in", roles=["Admin"])
    assert change_status(help_roles, "run-2") == "unchanged", "roles count only under roles (A40)"
    help_anon, _ = resync(help_us, access="anonymous")
    assert change_status(help_anon, "run-2") == "modified"

    # --- approval_reset_ids (A40): what a Specification approval re-opens ---
    approval_content = {
        "user_stories": [
            {"id": "US-0001", "access_changed": False, "acceptance_criteria": [
                {"id": "US-0001.1", "change": "modified", "reworded": True},
                {"id": "US-0001.2", "change": "unchanged", "reworded": False},
                {"id": "US-0001.3", "deferred": True, "change": "deferred", "reworded": True},
            ]},
            {"id": "US-0002", "access_changed": True, "acceptance_criteria": [
                {"id": "US-0002.1", "change": "unchanged"},
                {"id": "US-0002.2", "deferred": True, "change": "deferred"},
            ]},
        ],
        "bug_affected_ac_ids": ["US-0003.1"],
    }
    assert approval_reset_ids(approval_content) == ["US-0001.1", "US-0001.3", "US-0002.1", "US-0002.2", "US-0003.1"], (
        "a rewording masked by deferred, and a re-tagged story's deferred child, reset too (R2-10)"
    )
    unstamped = json.loads(json.dumps(approval_content))
    for us in unstamped["user_stories"]:
        us.pop("access_changed")
        for ac in us["acceptance_criteria"]:
            ac.pop("reworded", None)
    assert approval_reset_ids(unstamped) == ["US-0001.1", "US-0003.1"], "a spec verified before A40's stamps"
    assert approval_reset_ids({"user_stories": [], "bug_affected_ac_ids": []}) == []
    assert approval_reset_ids({"user_stories": [], "bug_affected_ac_ids": ["US-0001.1"]}) == ["US-0001.1"]

    return _demo_apply_tracking_resets_a40(access_seed, coded_seed, asyncio, old_story)


def _demo_apply_tracking_resets_a40(access_seed, coded_seed, asyncio, old_story):
    """Self-check, continued from _demo_approval_reset_ids_a40: _apply_tracking_resets (A40) -- idempotent
    per run, deferred children stay parked, keyed on the approving run -- then gate_change_status's
    access count and the story-access checks for the stories this ticket touched."""
    # --- _apply_tracking_resets (A40): idempotent per run, deferred children stay parked ---
    reset_pool = [dict(e) for e in access_seed] + [
        {"id": "US-0001.2", "kind": "acceptance_criterion", "parent_us_id": "US-0001", "status": "deferred",
         "description": "Exports a PDF.", "coded_run_id": "run-1"},
    ]
    reset_ids = ["US-0001.1", "US-0001.2"]
    assert _apply_tracking_resets(reset_pool, reset_ids, "run-6")
    for ac_id in reset_ids:
        reset_ac = _find(reset_pool, ac_id)
        assert "coded_run_id" not in reset_ac and reset_ac["tracking_reset_run_id"] == "run-6", reset_ac
    assert _find(reset_pool, "US-0001.2")["status"] == "deferred"
    assert eligible_ac_ids(reset_pool, {"US-0001.1", "US-0001.2"}) == ["US-0001.1"]
    _find(reset_pool, "US-0001.1")["coded_run_id"] = "run-6"  # metrics, later in the same run
    assert not _apply_tracking_resets(reset_pool, reset_ids, "run-6"), "a resume re-fire is a no-op"
    assert _find(reset_pool, "US-0001.1")["coded_run_id"] == "run-6"
    assert _apply_tracking_resets(reset_pool, reset_ids, "run-7"), "a later approval resets again"
    assert "coded_run_id" not in _find(reset_pool, "US-0001.1")
    assert not _apply_tracking_resets(reset_pool, ["US-9999.9", "US-0001"], "run-8"), "unknown and story ids ignored"

    # A bug-affected id withdrawn before approval resets nothing; the approved list still naming it does.
    withdrawn_lap = sync_ledger([dict(e) for e in coded_seed], [], "run-15", bug_affected_ac_ids=["US-0001.1"])
    assert withdrawn_lap.passed, withdrawn_lap.reasons
    withdrawn = {"user_stories": [], "bug_affected_ac_ids": []}
    assert not _apply_tracking_resets(withdrawn_lap.updated_entries, approval_reset_ids(withdrawn), "run-15")
    assert _find(withdrawn_lap.updated_entries, "US-0001.1")["coded_run_id"] == "run-1"
    kept_bug = {**withdrawn, "bug_affected_ac_ids": ["US-0001.1"]}
    assert _apply_tracking_resets(withdrawn_lap.updated_entries, approval_reset_ids(kept_bug), "run-15")
    assert "coded_run_id" not in _find(withdrawn_lap.updated_entries, "US-0001.1")

    # apply_tracking_resets_hook keys its once-only reset on the run that APPROVED the content
    # (approved_run_id, stamped by graph's gate), not the current run: a later run re-firing the same
    # approval (rewind, targeted fix, reset-e2e, reattach) resets nothing again.
    hook_ledger = {"entries": [dict(e) for e in coded_seed]}

    async def _hook_load(_p, _t):  # noqa: ANN001, ANN202
        """Stand-in for load_ledger reading the in-memory hook ledger."""
        return hook_ledger["entries"]

    async def _hook_save(_p, _t, entries):  # noqa: ANN001, ANN202
        """Stand-in for save_ledger replacing the in-memory hook ledger."""
        hook_ledger["entries"] = entries

    async def _hook_commit(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        """Stand-in for the commit that does nothing."""
        return None

    from . import git_ops as _hook_git_ops

    real_hook_io = (globals()["load_ledger"], globals()["save_ledger"], _hook_git_ops.commit_paths)
    globals()["load_ledger"], globals()["save_ledger"], _hook_git_ops.commit_paths = _hook_load, _hook_save, _hook_commit

    def fire_hook(content: dict[str, Any], run_id: str) -> dict[str, Any]:
        """Fires apply_tracking_resets_hook for an approval of content in run_id and returns the criterion
        US-0001.1 afterwards."""
        asyncio.run(apply_tracking_resets_hook("t", content, {"run_id": run_id}, None))  # type: ignore[arg-type]
        return _find(hook_ledger["entries"], "US-0001.1")

    try:
        r1_approval = {"user_stories": [], "bug_affected_ac_ids": ["US-0001.1"], "approved_run_id": "r1"}
        assert "coded_run_id" not in fire_hook(r1_approval, "r1"), "the approving run resets"
        _find(hook_ledger["entries"], "US-0001.1")["coded_run_id"] = "r1"  # delivered after the reset
        assert fire_hook(r1_approval, "r2")["coded_run_id"] == "r1", (
            "the same approval re-fired in a later run resets nothing again"
        )
        assert "coded_run_id" not in fire_hook({**r1_approval, "approved_run_id": "r2"}, "r2"), "a re-approval in r2 resets"
        _find(hook_ledger["entries"], "US-0001.1")["coded_run_id"] = "r2"
        legacy_approval = {k: v for k, v in r1_approval.items() if k != "approved_run_id"}
        assert fire_hook(legacy_approval, "r2")["coded_run_id"] == "r2", "no approved_run_id: keyed on the state run"
        assert "coded_run_id" not in fire_hook(legacy_approval, "r3"), "...so a new run resets it (the old behaviour)"
    finally:
        globals()["load_ledger"], globals()["save_ledger"], _hook_git_ops.commit_paths = real_hook_io

    # gate_change_status counts access (roles only under roles, A40).
    assert gate_change_status(old_story, {**old_story, "access": "signed_in"}) == "unchanged"
    assert gate_change_status(old_story, {**old_story, "access": "signed_in", "roles": ["Admin"]}) == "unchanged"
    assert gate_change_status(old_story, {**old_story, "access": "anonymous"}) == "modified"
    assert gate_change_status(
        {**old_story, "access": "roles", "roles": ["Admin"]}, {**old_story, "access": "roles", "roles": ["Auditor", "Admin"]}
    ) == "modified"

    # --- story access checks (Auth Phase 2, Task 4): only the stories this ticket touched ---
    access_catalog = [
        {"value": "Admin", "display_name": "Administrator"}, {"value": "billing.reader", "display_name": "Billing reader"},
    ]
    plain = "As a shopper, I want to browse, so that I can buy"

    def access_story(n: int, access: str | None, roles: list[str] | None = None, narrative: str = plain) -> dict[str, Any]:
        """A ledger story with the given number, access tag, roles and narrative."""
        return {"id": f"US-000{n}", "title": f"us-000{n}", "narrative": narrative, "access": access, "roles": roles or []}

    access_stories = [
        access_story(1, None),
        access_story(2, None),
        access_story(3, "roles"),
        access_story(4, "signed_in", ["Admin"]),
        access_story(5, "roles", ["SuperAdmin"]),
        access_story(6, "anonymous"),
        access_story(7, "signed_in", narrative="As an administrator, I want to see every order, so that I can audit"),
        access_story(8, "roles", ["Admin"], narrative="As an Admin, I want to see every order, so that I can audit"),
        access_story(9, "no_route", narrative="As an Admin, I want a nightly email, so that I can audit"),
    ]
    touched_access = [f"US-000{n}" for n in range(2, 10)]

    def judged(touched: list[str] = touched_access, stories: list[dict[str, Any]] = access_stories, **kw: Any) -> dict[str, list[str]]:
        """The access problems found for the touched stories, with the fixture catalog under required
        sign-in and enforce posture unless overridden."""
        args: dict[str, Any] = {"catalog": access_catalog, "auth_mode": "required", "posture": "enforce", **kw}
        return story_access_problems(stories, touched, **args)

    def ids(found: list[str]) -> list[str]:
        """The story id leading each problem line."""
        return [p.split()[0] for p in found]

    access_problems = judged()
    return access_catalog, access_problems, judged, ids


def _demo_a44_catalog_terms_escaped(access_problems, ids, judged, access_catalog):
    """Self-check of the access checks: their order and modes, catalog terms escaped (no pattern or
    wildcard), untouched stories never judged, and touched_story_ids' stamped list winning."""
    assert list(access_problems) == [c.id for c in VERIFY_CHECKS[-4:]], list(access_problems)
    assert [c.mode for c in VERIFY_CHECKS[-4:]] == ["blocking", "blocking", "blocking", "advisory"]
    assert ids(access_problems[SPEC_ACCESS_TAGGED.id]) == ["US-0002", "US-0003", "US-0004"], access_problems
    assert "anonymous, signed_in, roles, no_route" in access_problems[SPEC_ACCESS_TAGGED.id][0]
    assert not any("US-0001" in p for found in access_problems.values() for p in found), "untouched: never judged"
    assert access_problems[SPEC_ROLES_IN_CATALOG.id] == [
        "US-0005 'us-0005' names role 'SuperAdmin', which is not in the repository's role catalog "
        "(Admin, billing.reader) -- use a catalog value exactly; only a repository admin can add a role"
    ], access_problems[SPEC_ROLES_IN_CATALOG.id]
    assert ids(access_problems[SPEC_ANONYMOUS_PERMITTED.id]) == ["US-0006"], access_problems
    assert ids(access_problems[SPEC_ROLE_MENTIONS.id]) == ["US-0007", "US-0009"], access_problems
    assert judged(auth_mode="anonymous_list")[SPEC_ANONYMOUS_PERMITTED.id] == []
    preserved = judged(posture="preserve")
    assert preserved[SPEC_ANONYMOUS_PERMITTED.id] == [] and preserved[SPEC_ROLES_IN_CATALOG.id], preserved
    assert "the catalog is empty" in judged(["US-0005"], catalog=[])[SPEC_ROLES_IN_CATALOG.id][0]
    assert all(found == [] for found in judged([]).values())
    # A44: catalog terms are escaped -- "C++" is not a pattern, "billing.reader" no wildcard.
    escaped = judged(
        ["US-0010"],
        [{"id": "US-0010", "title": "Reconcile", "access": "signed_in", "roles": [], "narrative": (
            "As a Finance (EU) clerk, I want C++ reports and the billingXreader feed, so that I can reconcile"
        )}],
        catalog=[*access_catalog, {"value": "finance_eu", "display_name": "Finance (EU)"},
                 {"value": "cpp", "display_name": "C++"}],
    )[SPEC_ROLE_MENTIONS.id]
    assert any("finance_eu" in p for p in escaped) and any("cpp" in p for p in escaped), escaped
    assert not any("billing.reader" in p for p in escaped), escaped

    # touched_story_ids (A28): the stamped list wins; a pre-Phase-2 spec falls back to its stamps.
    assert touched_story_ids({"touched_story_ids": ["US-0002"], "user_stories": [
        {"id": "US-0001", "change": "new"}, {"id": "US-0002", "change": "unchanged"},
    ]}) == ["US-0002"]
    assert touched_story_ids({"touched_story_ids": [], "user_stories": [{"id": "US-0001", "change": "new"}]}) == []
    assert touched_story_ids({"user_stories": [
        {"id": "US-0001", "change": "unchanged"}, {"id": "US-0002", "change": "modified"},
        {"id": "US-0003", "change": "new"}, {"id": "US-0004", "deferred": True, "change": "deferred"},
    ]}) == ["US-0002", "US-0003", "US-0004"]
    assert touched_story_ids({"user_stories": [
        {"id": "US-0001"}, {"id": "US-0002"}, {"id": "US-0003"}, {"id": "US-0004", "deferred": True},
    ]}) == ["US-0001", "US-0002", "US-0003"], "no stamps at all: every live story, fail closed"

    print("spec_ledger self-check: ok")


def _demo() -> None:
    """Proves the actual bug Ruling 3 fixes, with real assertions -- not just "it compiles."

    `cd agent && uv run python -m src.spec_ledger`
    """
    seed, dropped_ac_result = _demo_bug_unrelated_ticket_s()
    rules_seed, unknown_bug_result = _demo_case_whitespace_only_difference(dropped_ac_result, seed)
    result2, _FakeReadResult, asyncio, coded_seed, r2 = _demo_retired_ac_ids_own(unknown_bug_result, rules_seed, seed)
    delivery_pool, execution, fresh = _demo_legacy_marker_ledger_saved(r2, coded_seed, result2)
    reworded_pool = _demo_resolution_lifecycle(fresh, delivery_pool, execution)
    parked, rp, pus = _demo_deferred_scope_lifecycle(reworded_pool, seed)
    old_story, bug_result = _demo_deferred_entry_can_still(rp, pus, parked, coded_seed)
    plan_draft, plan_result, ps1, ps2 = _demo_fail_closed_id_does(bug_result, seed, result2, old_story)
    a_test, b_test, tests_revised = _demo_planstep_kind_feature_infrastructure(ps1, ps2, plan_draft, plan_result)
    _FakeBootstrapProvider, approved_two, ledger_two, stale_sketchpad, ticket2, restart_provider, restart_ctx = _demo_explicit_only_retirement_step(tests_revised, b_test, a_test, plan_draft, plan_result, _FakeReadResult, asyncio)
    asyncio, access_seed = _demo_case_c_message_id(restart_provider, restart_ctx, asyncio, _FakeBootstrapProvider, approved_two, ledger_two, stale_sketchpad, ticket2)
    access_catalog, access_problems, judged, ids = _demo_approval_reset_ids_a40(access_seed, coded_seed, asyncio, old_story)
    _demo_a44_catalog_terms_escaped(access_problems, ids, judged, access_catalog)


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.spec_ledger
    _demo()
