"""Domain model (SPECIFICATION.md Section 4) as Pydantic schemas.

These are used both as LangGraph state content and as the structured-output
target for the drafting nodes' model calls.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Annotated, Any, Literal, Self, get_args

from pydantic import BaseModel, BeforeValidator, Field, StringConstraints, ValidationError, model_validator


class StageReport(BaseModel):
    """Universal contract: EVERY stage reports through this before it can exit -- gate or no gate.

    LLM-backed stages report it by calling the `report_stage_output` tool that src/stack_runner.py
    registers (a schema-valid call ends the turn; an invalid one is rejected client-side with
    field-level Pydantic errors and the model retries in-session). Deterministic stages construct
    it in Python from what they measured. Either way stack_runner ledgers it before the stage
    returns, so a stage can FAIL but can never go silent -- the failure mode that made 25+ headless
    runs unreadable.

    Stage-specific schemas subclass this and add their own fields (build check: stdout_tail;
    coverage: entries; e2e: port/results_artifact; ...). Fields carry defaults so the legacy
    stage schemas (specification/plan/ac-to-tests, which already have their own proven response
    shapes) can be rebased onto this base without invalidating outputs their models produce today.
    """

    success: bool = Field(default=True, description="Did the work complete as instructed?")
    ready_for_next_stage: bool = Field(
        default=True,
        description="Your own claim that the pipeline can proceed. Telemetry only -- the "
        "deterministic gates, never this field, decide what actually happens next.",
    )
    error: str | None = Field(
        default=None, description="What went wrong. REQUIRED whenever success is false."
    )
    summary: str = Field(default="", description="Short plain account of what you actually did.")
    artifacts: list[str] = Field(
        default_factory=list, description="Repo-relative paths this stage produced or changed."
    )
    skills_invoked: list[str] = Field(
        default_factory=list,
        description=(
            "Every skill you invoked this turn, by name (e.g. 'test-driven-development'; a plugin "
            "slash command counts -- report its bare name), plus any subagents you launched, "
            "reported as 'agent:<name>'. Report what you ACTUALLY invoked, not what you were "
            "asked to -- this is cross-checked against the session's own skill-invocation log, "
            "and a mismatch is treated as a false report."
        ),
    )


class ClarifyingQuestion(BaseModel):
    """A question a drafting model asks the human instead of guessing, with optional suggested answers."""
    id: str = Field(description="Short identifier, stable within the turn that produced it.")
    question: str
    suggested_choices: list[str] = Field(
        default_factory=list,
        description="Optional suggested answers, offered as guidance only.",
    )


class SpecQuestion(BaseModel):
    """One entry in the Specification's durable question ledger (user requirement 2026-08-31:
    every question ever raised is tracked with its resolution, so provenance always traces back
    to the requirements document). The FULL history is re-emitted on every draft -- answered and
    assumed entries included, never dropped."""

    id: str = Field(
        description="Stable question id you assign once (e.g. 'q-empty-title') and copy "
        "character-for-character on every later draft -- never renumber or re-slug a question "
        "that already exists in the ledger."
    )
    question: str
    status: Literal["open", "answered", "assumed"] = Field(
        description="'open' = only the human can decide (forces the clarification pause); "
        "'answered' = the requirements document now answers it; 'assumed' = you chose an "
        "explicit assumption instead (also recorded in `assumptions`)."
    )
    answer: str = Field(
        default="",
        description="For 'answered': the answer, citing the requirements wording that settles "
        "it. For 'assumed': the assumption taken. Empty only while 'open'.",
    )
    suggested_choices: list[str] = Field(default_factory=list)


class AcceptanceCriterion(BaseModel):
    """One acceptance criterion in a specification draft: the model's placeholder id, the ledger id it revises
    (if any) and its text."""
    id: str = Field(
        description="Your own placeholder id for this AC in this response (e.g. 'ac-a') -- the "
        "real, stable id is assigned deterministically by the caller from existing_ac_id/None, "
        "never by you; this field is ignored when existing_ac_id is set. Never write a "
        "real-looking id here (US-####.#) unless it is copied from existing_ac_id -- a "
        "placeholder that merely LOOKS real is treated as an attempted renumbering and rejected."
    )
    description: str = Field(description="One specific, testable condition and its expected outcome.")
    existing_ac_id: str | None = Field(
        default=None,
        description="The stable id of the Acceptance Criterion this revises -- copied "
        "CHARACTER-FOR-CHARACTER from your immediately-prior draft or the approved Specification "
        "you were given, never reformatted, never re-derived. The real format is the parent "
        "story's own id plus '.' plus a number, e.g. 'US-0001.1' for the 1st criterion of story "
        "US-0001 -- ALWAYS a 'US-' prefix (never 'AC-'), always the parent story's full "
        "zero-padded number (never 'US-1.1' for 'US-0001.1'). Copy it, do not reconstruct it. "
        "None means this is a genuinely new Acceptance Criterion.",
    )
    deferred: bool = Field(
        default=False,
        description="True when the requirements mark this criterion for a LATER phase ('deferred', "
        "'later', 'do not build yet'): specified and reviewed now, but excluded from this ticket's "
        "build/test scope. Deferral is NOT retirement -- the item stays in the document, parked. "
        "A criterion inside a deferred story is deferred automatically.",
    )
    ui_related: bool = Field(
        default=False,
        description="True when satisfying this criterion involves something the user sees or "
        "interacts with (a screen, a component, layout, client-side behavior) -- False for pure "
        "backend/API/data logic with no visible surface. A deterministic Plan gate demands at "
        "least one wireframe (Wireframe.ac_ids) cite every live ui_related criterion -- set this "
        "honestly, not defensively; marking a backend-only criterion true forces an unneeded "
        "wireframe, and marking a real UI criterion false lets it slip through unreviewed.",
    )


# Who may use a story (Auth Phase 2, P16). None sits inside the Literal, not `| None`, so the
# exported hook schema is a plain `enum` the sandbox walker checks in-turn (Ruling B1).
StoryAccessTag = Literal["anonymous", "signed_in", "roles", "no_route", None]
STORY_ACCESS: tuple[str, ...] = tuple(tag for tag in get_args(StoryAccessTag) if tag is not None)


class UserStory(BaseModel):
    """One user story in a specification draft: the model's placeholder id, the ledger id it revises (if any),
    its narrative and its acceptance criteria."""
    id: str = Field(
        description="Your own placeholder id for this story in this response (e.g. 'story-a') -- "
        "the real, stable id is assigned deterministically by the caller from existing_us_id/None, "
        "never by you; this field is ignored when existing_us_id is set. Never write a "
        "real-looking id here (US-####) unless it is copied from existing_us_id -- a placeholder "
        "that merely LOOKS real is treated as an attempted renumbering and rejected."
    )
    title: str
    narrative: str = Field(description='"As a <role>, I want <capability>, so that <benefit>".')
    acceptance_criteria: list[AcceptanceCriterion] = Field(default_factory=list)
    existing_us_id: str | None = Field(
        default=None,
        description="The stable id of the User Story this revises -- copied CHARACTER-FOR-"
        "CHARACTER from your immediately-prior draft or the approved Specification you were "
        "given, never reformatted, never re-derived. The real format is always 4-digit "
        "zero-padded, e.g. 'US-0001' (never 'US-1'). Copy it, do not reconstruct it -- never "
        "invented, never a retired id. None means this is a genuinely new User Story. Citing a "
        "currently-DEFERRED story id is how you promote it when the requirements move it into "
        "the build-now scope.",
    )
    deferred: bool = Field(
        default=False,
        description="True when the requirements mark this story for a LATER phase ('deferred', "
        "'later', 'do not build yet', a 'Later' section): still fully specified -- title, "
        "narrative, acceptance criteria -- and shown to the reviewer, but parked: no tests or "
        "code are demanded for it in this ticket, and all of its criteria defer with it. "
        "Deferral is NOT retirement: never put a merely-deferred item in retired_us_ids. When a "
        "later revision moves it into the build-now scope, re-emit it citing its existing id "
        "with deferred=false.",
    )
    access: StoryAccessTag = Field(
        default=None,
        description="Who may use this story: 'anonymous' (no sign-in), 'signed_in' (any signed-in "
        "user), 'roles' (only users holding one of `roles`), or 'no_route' (the story has no page "
        "or API of its own). Exactly one per story you add or change. Re-citing a story without it "
        "keeps the access it already has; a story never tagged reads as signed_in.",
    )
    roles: list[str] = Field(
        default_factory=list,
        description="Only with access='roles': the role values (copied exactly from the "
        "repository's role catalog) that may use this story -- a user needs any one of them. "
        "Empty for every other access.",
    )


NonBlankStr = Annotated[str, StringConstraints(min_length=1, strip_whitespace=True)]
"""A str that Pydantic rejects if empty or all-whitespace after stripping. Use in place of a bare
`str` field anywhere blank is a silent way to mean "I have nothing to say" -- reasons, roots,
anything meant to be read by a human or another gate."""


class PresenceContract(BaseModel):
    """The typed-absence contract every `{status, values, reason}` wrapper shares (PresenceList,
    DiagramPresence, WireframePresence, schemas_audit.DivergenceFindingPresence). Only the element
    type of `values` differs, so each subclass declares its own three fields (keeping their order in
    the JSON schema) and inherits both validators from here."""

    if TYPE_CHECKING:
        status: Literal["present", "absent"]
        values: list[Any]
        reason: str

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_bare_list(cls, data: Any) -> Any:
        """Older sidecars/model output stored this as a bare list (or `None` for "nothing found").
        Coerce that shape into the typed one so existing producers aren't broken by the field going
        from a list to an object."""
        if isinstance(data, list):
            if data:
                return {"status": "present", "values": list(data)}
            return {"status": "absent", "reason": "legacy sidecar, pre-typed-absence"}
        if data is None:
            return {"status": "absent", "reason": "legacy sidecar, pre-typed-absence"}
        return data

    @model_validator(mode="after")
    def _validate_presence(self) -> Self:
        """Enforces the presence contract: `present` needs values, `absent` needs a reason and no values."""
        if self.status == "present":
            if not self.values:
                raise ValueError("status='present' requires a non-empty values list.")
        else:  # absent
            if self.values:
                raise ValueError("status='absent' requires an empty values list.")
            if not self.reason.strip():
                raise ValueError("status='absent' requires a non-blank reason.")
        return self


class PresenceList(PresenceContract):
    """Typed replacement for a bare `list[str]` field whenever an empty list is ambiguous: did the
    detector look and find nothing, or did it never look? `status` makes that explicit instead of
    forcing every reader to guess from an empty list alone.
    """

    status: Literal["present", "absent"]
    values: list[str] = Field(default_factory=list)
    reason: str = ""



ADVISORY_FINDINGS_DESCRIPTION = (
    "Optional and never blocking: suggestions that would make already-acceptable work stronger or "
    "more polished (a stronger assertion, an extra scenario, clearer wording). Recorded for the "
    "human reviewer, never sent back as a redraft. Anything that must change before this stage "
    "can proceed belongs in audit_findings instead. Omit it, or give absent+reason, when you have "
    "none."
)
"""Shared by every audit response schema's `advisory_findings` (this module and
schemas_codegen.py), so the one instruction about the non-blocking list lives in one place."""


def no_advisory_findings() -> PresenceList:
    """Default for an audit response's optional `advisory_findings` (model output without it)."""
    return PresenceList(status="absent", reason="none raised")


def _lenient_advisory_findings(value: Any) -> Any:
    """advisory_findings is optional and never blocks, so a malformed value must never fail the
    whole audit response (and with it the real audit_findings). A bare string is one suggestion;
    anything PresenceList still rejects (an empty/invalid dict, present with no values) is none."""
    if isinstance(value, str):
        value = [value] if value.strip() else []
    try:
        return PresenceList.model_validate(value)
    except ValidationError:
        return no_advisory_findings()


AdvisoryFindings = Annotated[PresenceList, BeforeValidator(_lenient_advisory_findings)]
"""The type of every audit response schema's `advisory_findings`."""


def presence_values(entry: Any) -> list[Any]:
    """The `values` list of a PresenceList-shaped dict (`{"status": ..., "values": [...],
    "reason": ...}`) -- also correct for the structurally-identical DiagramPresence/
    WireframePresence (schemas.py) and DivergenceFindingPresence (schemas_audit.py) wrappers,
    whose `values` hold objects rather than strings. Tolerates a legacy/degenerate bare list or a
    missing/None field the same way PresenceList's own `_coerce_legacy_bare_list` does for a
    freshly-validated model -- this is for the OTHER half of this codebase's readers, the ones
    holding a plain dict straight off the wire (`stage["draft"]`, a JSON sidecar, a gate's
    `content_dict`) that was never re-validated through the Pydantic wrapper after initial parse,
    so it has to read defensively rather than assume the typed shape.

    The single shared implementation behind what used to be six near-identical private copies:
    exit_nodes._presence_values, gates/remediation_gate._presence_values,
    gates/diagram_gate._presence_values, gates/adversarial_gate._findings_from,
    graph._remediation_presence_values, and metrics_nodes's cross-imported copy of
    remediation_gate's. markdown_render.py's renderers route through this too (same shape, same
    fix), rather than being a 7th one-off.
    """
    if isinstance(entry, dict):
        return list(entry.get("values") or [])
    if isinstance(entry, list):
        return list(entry)
    return []


class StoryDecision(BaseModel):
    """What this ticket does to one story of the last-approved specification -- see
    gates/ledger_sync_checks.check_story_decisions, which requires one row per approved story and
    checks the decision against what the draft actually does."""

    us_id: str = Field(description="The approved story's id, copied character-for-character (e.g. 'US-0003').")
    decision: Literal["unchanged", "modified", "retired"] | None = Field(
        default=None,
        description="'unchanged': this ticket's requirements leave the story as it is. 'modified': "
        "they change it -- you re-emit it citing existing_us_id with the new wording or criteria, add "
        "a criterion, retire one of its criteria, or reopen one via bug_affected_ac_ids (a bug fix "
        "changes what must be delivered even with the wording untouched). 'retired': they remove it -- you list it in "
        "retired_us_ids. A new requirement that contradicts, narrows or replaces the story changes it "
        "even when it never names it. Seeded null; never leave it null.",
    )
    reason: str = Field(
        default="",
        description="One line: why, weighed against this ticket's requirements (for a change, which "
        "requirement drives it).",
    )
    prd_change_ids: list[str] = Field(
        default_factory=list,
        description="This round's PRD changes (`PC-n`, from the requirements PRD merge) this decision "
        "accounts for -- only on a 'modified' or 'retired' decision. Copy the ids exactly.",
    )


class PrdChangeWithoutStory(BaseModel):
    """A PRD change this round no story covers -- see check_prd_changes_addressed."""

    change_id: str = Field(description="The PRD change id (`PC-n`), copied exactly.")
    reason: str = Field(default="", description="One line: why no story in the specification is affected.")


class Specification(BaseModel):
    """A specification draft: title, summary, the kind of work, the user stories and what the ticket retires
    or reopens."""
    title: NonBlankStr
    summary: NonBlankStr
    work_kind: Literal["bug", "feature"] = Field(
        default="feature",
        description="What this ticket's raw requirements actually ask for: 'bug' when the text "
        "reports something broken/regressed/failing in EXISTING behavior (error reports, 'X "
        "stopped working', wrong output); 'feature' for new or changed capability, including "
        "enhancements and chores. Classify from the requirements text itself -- downstream "
        "stages gate a reproduce-first debugging discipline on 'bug', so a misclassified "
        "feature costs a pointless debugging pass and a misclassified bug skips the discipline "
        "the fix depends on.",
    )
    user_stories: list[UserStory] = Field(default_factory=list)
    assumptions: PresenceList = Field(
        description="Explicit assumptions taken during drafting -- mirrors any question answered "
        "with status='assumed' (see SpecQuestion.status) -- or an explicit absent+reason when "
        "none were needed."
    )
    out_of_scope: PresenceList = Field(
        description="Things explicitly decided NOT to build for this ticket, or an explicit "
        "absent+reason when nothing was excluded."
    )
    questions: list[SpecQuestion] = Field(
        default_factory=list,
        description="The COMPLETE question ledger -- every question ever raised across all "
        "drafts of this ticket with its current status, answered and assumed entries included. "
        "Any 'open' entry routes the draft to the clarification pause instead of the human "
        "gate.",
    )
    attachment_notes: list[str] = Field(
        default_factory=list,
        description="Your own distillation of what each provided attachment (screenshot, "
        "document, etc.) actually showed and how it informed this specification -- one entry per "
        "attachment, in the order given. Empty when no attachments were provided; never invent an "
        "entry for a ticket that had none.",
    )
    retired_ac_ids: list[str] = Field(
        default_factory=list,
        description="Stable ids of Acceptance Criteria (from the ledger/approved Specification you "
        "were given -- copied CHARACTER-FOR-CHARACTER, e.g. 'US-0001.1', always a 'US-' prefix, "
        "never 'AC-') that no longer belong in this specification -- cut, descoped, or superseded. "
        "Name them here explicitly; simply leaving an old AC out of this draft does NOT retire it "
        "(a deterministic gate only ever retires an id you name). Never list an id you're also "
        "revising via existing_ac_id in this same response -- revise or retire, not both.",
    )
    retired_us_ids: list[str] = Field(
        default_factory=list,
        description="Same as retired_ac_ids, for stable User Story ids (e.g. 'US-0001', copied "
        "character-for-character). Retiring a story also retires its still-active acceptance "
        "criteria automatically -- you don't need to repeat them in retired_ac_ids too, though "
        "you may.",
    )
    bug_affected_ac_ids: list[str] = Field(
        default_factory=list,
        description="Stable ids of existing, LIVE Acceptance Criteria (copied CHARACTER-FOR-"
        "CHARACTER, e.g. 'US-0001.1') that a bug report in the raw requirements is actually about, "
        "even though their wording is unchanged -- the criterion was always correctly specified, "
        "the built code just doesn't implement it. Only meaningful when work_kind='bug'; leave "
        "empty when the ticket needs no action (duplicate, already-fixed, user error) or when a "
        "real wording fix already covers it via existing_ac_id -- do not force-populate this just "
        "because work_kind='bug'. Naming an id here reopens it for delivery (clears its coded/"
        "tested stamps on approval) without treating its wording as changed. Never name an id "
        "you're also retiring via retired_ac_ids in this same response -- reopening and removing "
        "are contradictory.",
    )
    story_decisions: list[StoryDecision] = Field(
        default_factory=list,
        description="Ticket mode only (the project already has an approved specification): exactly "
        "one row per story in that approved specification -- seeded for you, one undecided row each. "
        "Empty on a project's first ticket.",
    )
    prd_changes_without_story: list[PrdChangeWithoutStory] = Field(
        default_factory=list,
        description="This round's PRD changes (`PC-n`) that no story covers -- e.g. a requirement the "
        "specification never had -- each with a reason. Every PRD change is either cited by a modified/"
        "retired story decision or listed here.",
    )


class PlanTest(BaseModel):
    """A test file a plan step requires to exist, and what it must cover."""
    file: str = Field(
        description="Path, relative to the repository root and using the stack's own test file "
        "naming conventions, of a test file this step requires to exist (new or already present).",
    )
    covers: str = Field(
        description="One line naming the scenario(s) that file must contain.",
    )


class PlanStep(BaseModel):
    """One concrete step of an implementation plan, the acceptance criteria it fulfils and the tests it
    requires."""
    id: str = Field(description="Stable identifier (e.g. PS-1).")
    description: str = Field(description="One concrete action.")
    ac_ids: list[str] = Field(
        default_factory=list,
        description="The ledger Acceptance Criterion ids (US-####.#) this step fulfils, copied "
        "exactly from the approved Specification -- never invented, never a retired id. Empty is "
        "only valid when kind='infrastructure'. A deterministic gate enforces this in both "
        "directions: every step cites live criteria (or is infrastructure), and every criterion "
        "still awaiting delivery is cited by at least one step.",
    )
    kind: Literal["feature", "infrastructure"] = Field(
        default="feature",
        description="'infrastructure' marks scaffolding/tooling/config steps that fulfil no "
        "single criterion; every other step is 'feature' and must cite ac_ids.",
    )
    ui_related: bool = Field(
        default=False,
        description="True when this step changes what the user sees or interacts with (a screen, "
        "a component, layout, styling, client-side behavior) -- False for pure backend/API/data/"
        "infrastructure work with no visible surface. A deterministic Plan gate demands at least "
        "one wireframe (Wireframe.ac_ids) cite one of this step's ac_ids -- set this honestly, "
        "not defensively; marking a backend-only step true forces an unneeded wireframe, and "
        "marking a real UI step false lets it slip through unreviewed.",
    )
    removes_ids: list[str] = Field(
        default_factory=list,
        description="Stable ids of RETIRED stories/criteria (from the approved Specification's "
        "retired lists -- copied exactly, never invented, never a live id) whose already-delivered "
        "artifacts this step removes: implementation code, UI screens, navigation links, config. "
        "Only for features that were actually BUILT before being removed -- a feature retired "
        "before any code existed needs no removal step at all. A pure-removal step is "
        "kind='infrastructure' with empty ac_ids; a step may also both fulfil live criteria and "
        "remove retired ones. A deterministic gate rejects a live id here, and demands that every "
        "criterion delivered by an earlier run and retired this round is named by some step's "
        "removes_ids.",
    )

    tests: list[PlanTest] = Field(
        default_factory=list,
        description="Every test file this step requires (file + the scenario(s) it must cover), in "
        "addition to any prose in the description. The test-writing stage is checked, in-turn, "
        "against this list: a listed file that does not exist is flagged. Empty when the step "
        "requires no tests of its own.",
    )

    @model_validator(mode="after")
    def _validate_ac_ids(self) -> "PlanStep":
        """Enforces ac_ids' own docstring rule: empty is only valid for kind='infrastructure' --
        every other step must cite at least one criterion. Infrastructure steps MAY still cite
        ac_ids (this only permits empty for them, never requires it)."""
        if self.kind != "infrastructure" and not self.ac_ids:
            raise ValueError(
                "ac_ids must be non-empty unless kind='infrastructure' -- see ac_ids' own "
                "docstring."
            )
        return self


class PlanDiagram(BaseModel):
    """A diagram authored as Mermaid source text, not driven interactively -- a deterministic
    post-verify step (not this model) renders it to SVG via the mermaid CLI and validates the
    syntax in the process; a render failure routes back to this draft with the exact error."""

    name: str = Field(description="Short, filename-safe name (e.g. 'password-reset-er').")
    kind: str = Field(description="One of: er, architecture, user_flow.")
    ac_ids: list[str] = Field(
        default_factory=list,
        description="Only meaningful for kind='user_flow' (a flow diagram genuinely depicts one "
        "feature's flow, same as a wireframe): the ledger Acceptance Criterion ids (US-####.#) "
        "this diagram fulfils, copied exactly from the approved Specification -- same convention "
        "as Wireframe.ac_ids. Always empty for kind='er'/'architecture' -- those are whole-system, "
        "cumulative views with no natural per-AC citation.",
    )
    mermaid_source: str = Field(
        description="Complete, valid Mermaid diagram source, including its own type declaration "
        "line (e.g. 'erDiagram', 'flowchart TD'). Node/edge labels containing special characters "
        "(/ ( ) : [ ] { } < > & | , ; #) MUST be double-quoted, e.g. Node[\"/tickers route\"] and "
        "A -->|\"GET /api\"| B -- a bare [/...] is a trapezoid-shape lexical error. Mermaid has "
        "NO backslash escapes: never write \\\" inside a label; for a literal double quote use "
        "#quot; instead."
    )


class Wireframe(BaseModel):
    """A high-fidelity, fully self-contained HTML wireframe for one screen. A deterministic
    post-verify step (gates/diagram_gate.py) rejects external references, scripts, and oversize
    sources, then writes each one to .ai-dev-workflow/plan/wireframes/<screen>.html."""

    screen: str = Field(description="Short, filename-safe screen name (e.g. 'login', 'dashboard').")
    html_source: str = Field(
        description="One complete self-contained HTML page: inline CSS only, system font stack, "
        "CSS shapes/gradients for imagery. NO <script>, no external URLs (no CDN css/js, no web "
        "fonts, no remote images). Keep it under 30 KB."
    )
    ac_ids: list[str] = Field(
        default_factory=list,
        description="The ledger Acceptance Criterion ids (US-####.#) this screen fulfils, copied "
        "exactly from the approved Specification -- same convention as PlanStep.ac_ids, never "
        "invented, never a retired or deferred id. A reviewer must be able to tell which "
        "requirements this wireframe is evidence for at a glance.",
    )


class PlanDiagramRef(BaseModel):
    """Validates one entry of _draft/manifest.json's `diagrams` list -- NOT part of any model
    response schema (the model edits manifest.json directly with file tools). Reference-only: the
    real Mermaid source lives in the sidecar `_draft/diagrams/<name>.mmd` file, read separately by
    gates/diagram_gate.py -- mirrors PlanDiagram's identity fields without its bulk content."""

    name: str
    kind: str
    ac_ids: list[str] = Field(default_factory=list)


class PlanWireframeRef(BaseModel):
    """Validates one entry of _draft/manifest.json's `wireframes` list -- NOT part of any model
    response schema. Reference-only: the real HTML lives in the sidecar
    `_draft/wireframes/<screen>.html` file -- mirrors Wireframe's identity fields without its bulk
    content."""

    screen: str
    ac_ids: list[str] = Field(default_factory=list)


class ScaffoldProvidedCriterion(BaseModel):
    """One acceptance criterion the plan says the scaffold step itself delivers in full, so its
    tests may already pass before any feature code exists. The pre-coding TDD-red gate
    (rebuild._red_outcome_verdict) exempts only tests attributed to these ids; the plan verify
    rejects an id that is not a live criterion."""

    ac_id: str = Field(
        description="The criterion id (US-####.#), copied exactly from the approved Specification."
    )
    reason: NonBlankStr = Field(
        description="One line: which scaffold instruction of the approved tech stack delivers this "
        "criterion's ENTIRE behaviour."
    )


def scaffold_provided_ids(plan: Any) -> frozenset[str]:
    """The ac_ids of a plain plan dict's scaffold_provided_criteria (stages.plan.approved_content,
    or a parsed 04-plan.approved.json); empty for anything malformed. Pure."""
    entries = plan.get("scaffold_provided_criteria") if isinstance(plan, dict) else None
    if not isinstance(entries, list):
        return frozenset()
    return frozenset(e["ac_id"] for e in entries if isinstance(e, dict) and isinstance(e.get("ac_id"), str))


SCAFFOLD_PROVIDED_CRITERIA_DESCRIPTION = (
    "Criteria whose ENTIRE behaviour the scaffold step must deliver because the approved tech "
    "stack's scaffold instructions require it (sign-in/route-protection wiring is the usual "
    "example). A criterion that needs any feature code is not scaffold-provided; when unsure, "
    "leave it out. Their tests are the only ones allowed to pass before implementation. Usually "
    "empty."
)


class StepsFile(BaseModel):
    """The WHOLE shape of `.ai-dev-workflow/plan/_draft/steps.json` -- gates/diagram_gate.py's
    `_load_and_sync_plan_steps` already validates this same shape field-by-field (each entry
    against `PlanStep`, the two lists read directly); this model exists ONLY so that hand-written
    validation and a machine-readable JSON Schema can never independently drift apart. It composes
    `PlanStep` UNCHANGED (never redeclares its fields) specifically so the sandbox's same-turn
    schema-check Stop hook (sandbox-image/hooks/check-plan-schema-stop.mjs) validates against the
    real shape, not a hand-copied approximation of it -- see `export_hook_schemas` below, which is
    the ONLY place `.model_json_schema()` is called on this model. Never itself used to VALIDATE a
    real steps.json at verify time; `_load_and_sync_plan_steps` keeps doing that, unchanged, so a
    parse failure there still gets today's precise, PlanStep-scoped error message rather than this
    envelope's."""

    plan_steps: list[PlanStep] = Field(default_factory=list)
    retired_step_ids: list[str] = Field(default_factory=list)
    scaffold_provided_criteria: list[ScaffoldProvidedCriterion] = Field(
        default_factory=list, description=SCAFFOLD_PROVIDED_CRITERIA_DESCRIPTION
    )


class ManifestFile(BaseModel):
    """The WHOLE shape of `.ai-dev-workflow/plan/_draft/manifest.json` -- same reasoning and same
    "never used to validate, only to export" contract as `StepsFile` above, mirroring
    gates/diagram_gate.py's `_load_and_check_manifest` (each list entry already validated against
    `PlanWireframeRef`/`PlanDiagramRef` there, unchanged)."""

    wireframes: list[PlanWireframeRef] = Field(default_factory=list)
    diagrams: list[PlanDiagramRef] = Field(default_factory=list)
    retired_wireframe_screens: list[str] = Field(default_factory=list)
    retired_diagram_names: list[str] = Field(default_factory=list)


class AccessRuleDraft(BaseModel):
    """One access rule the plan writes (Auth Phase 2): who may use one route. Plan verify resolves
    these against the live rules (access_rules.resolve_rules); the values are checked there."""

    id: str | None = Field(
        default=None,
        description="The live rule this changes, e.g. 'AR-3', copied exactly from the live rules table. "
        "None for a new rule or for a rule restated on its own origin, method and route: the platform "
        "numbers new rules itself -- never invent an id.",
    )
    origin: Literal["ui", "api"] = Field(
        description="'ui' for a page a browser opens, 'api' for an endpoint code calls.",
    )
    method: str | None = Field(
        default=None,
        description="The HTTP method, e.g. 'GET' or 'POST', for an endpoint that differs by method; "
        "None or '*' for every method (a page is usually '*').",
    )
    route: str = Field(
        description="The route as the framework writes it (e.g. '/orders/[id]', '/api/orders/{id}', "
        "'/users/:id'), decoded, without a query string. The platform reads it in one canonical form.",
    )
    access: Literal["anonymous", "signed_in", "roles"] = Field(
        description="Who may use the route: 'anonymous' (anyone, signed out included -- the route must be "
        "on the anonymous allowlist), 'signed_in' (every signed-in user) or 'roles' (only users holding "
        "one of `roles`). Never broader than the stories it cites.",
    )
    roles: list[str] = Field(
        default_factory=list,
        description="For access 'roles' only: the role catalog values allowed in, spelled exactly as in "
        "the catalog. Empty for any other access.",
    )
    resource_scoped: bool = Field(
        default=False,
        description="True when a user may reach only their own records on this route (e.g. their own "
        "orders), not every record the route serves.",
    )
    story_ids: list[str] = Field(
        default_factory=list,
        description="The user stories (e.g. 'US-0001') whose screens or calls this route serves. At "
        "least one; a rule this ticket changes cites only this ticket's stories plus the ones its live "
        "version already cites.",
    )


class AccessRulesFile(BaseModel):
    """The WHOLE shape of `.ai-dev-workflow/plan/_draft/access-rules.json`: this ticket's access-rule
    changes only. Every live rule it doesn't mention is kept unchanged."""

    rules: list[AccessRuleDraft] = Field(
        default_factory=list,
        description="The rules this ticket adds or changes. Leave out every live rule it doesn't change.",
    )
    retired_rule_ids: list[str] = Field(
        default_factory=list,
        description="Ids of live rules this ticket removes, e.g. ['AR-4'], because their routes are gone.",
    )


# Checked-in schema files a same-turn sandbox Stop hook validates against (Node has no access to
# this module or to pydantic -- the sandbox never ships the orchestrator's own source). Keyed by
# the same stem `check-plan-schema-stop.mjs` loads; `export_hook_schemas` below is the ONLY writer
# and the ONLY reader of "what these files should currently contain" -- see that function's own
# docstring for the drift this two-step (export, then a self-check that re-runs it and diffs)
# exists to prevent.
HOOK_SCHEMAS_DIR = "sandbox-image/hooks/schemas"
# "specification" (2026-09-29, Task 11): Specification itself is the WHOLE shape of
# `.ai-dev-workflow/spec/draft-specification.json` already (unlike StepsFile/ManifestFile above,
# no envelope wrapper needed -- there is exactly one file, exactly one model). Exported so
# check-ledger-sync-stop.mjs can validate that file's shape via the same generic
# lib/json-schema-lite.mjs walker plan's schema hook uses, instead of a hand-typed field list.
# Known gap, not a bug: the walker has no `anyOf` support (see its own header), so
# `existing_us_id`/`existing_ac_id` (`str | None`) are not type-checked by the hook -- graph.py's
# own `Specification.model_validate` (unchanged, still the real gate) still catches those.
# `UserStory.access` puts None inside its Literal instead, so it exports as a plain `enum` the
# walker does check (an unknown tag fails in-turn).
HOOK_SCHEMAS: dict[str, type[BaseModel]] = {
    "plan_steps": StepsFile, "plan_manifest": ManifestFile, "specification": Specification,
}


def export_hook_schemas() -> dict[str, dict[str, Any]]:
    """{stem: JSON Schema dict} for every model in `HOOK_SCHEMAS` -- pure, so both the CLI export
    below and this module's own self-check (which calls this a second time and diffs against what
    is actually checked into `HOOK_SCHEMAS_DIR`) exercise the identical code path a real drift
    would go through, never two independently-written copies of "what the schema should be."
    """
    return {stem: model.model_json_schema() for stem, model in HOOK_SCHEMAS.items()}


def write_hook_schemas(root: str) -> list[str]:
    """Writes every `export_hook_schemas()` entry to `<root>/HOOK_SCHEMAS_DIR/<stem>.schema.json`,
    returning the paths written. `root` is the `agent/` directory (the caller's own cwd in every
    real invocation: `cd agent && python -m src.schemas --export-hook-schemas`); threaded as a
    parameter rather than hardcoded so this module's own self-check can point it at a scratch
    directory instead of overwriting the real checked-in files on every test run.
    """
    import os

    out_dir = os.path.join(root, HOOK_SCHEMAS_DIR)
    os.makedirs(out_dir, exist_ok=True)
    written: list[str] = []
    for stem, schema in export_hook_schemas().items():
        path = os.path.join(out_dir, f"{stem}.schema.json")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(schema, indent=2, sort_keys=True) + "\n")
        written.append(path)
    return written


class DiagramPresence(PresenceContract):
    """Typed-absence wrapper for `ImplementationPlan.diagrams`, same shape/rules as `PresenceList`
    (this module) but with `values: list[PlanDiagram]` -- PresenceList's own `values` is fixed to
    `list[str]` (Task 1 deliberately avoided a `Generic[T]` wrapper), and a diagram is a structured
    object, not a string. A trivial change with no diagrams states an explicit reason instead of an
    empty list that could equally mean "never considered"."""

    status: Literal["present", "absent"]
    values: list[PlanDiagram] = Field(default_factory=list)
    reason: str = ""


class WireframePresence(PresenceContract):
    """Typed-absence wrapper for `ImplementationPlan.wireframes` -- same rationale/shape as
    `DiagramPresence` above, `values: list[Wireframe]`."""

    status: Literal["present", "absent"]
    values: list[Wireframe] = Field(default_factory=list)
    reason: str = ""


class ImplementationPlan(BaseModel):
    """An implementation plan: overview, steps, risk notes, diagrams and wireframes."""
    overview: str
    plan_steps: list[PlanStep] = Field(default_factory=list)
    risk_notes: PresenceList = Field(
        description="Risks/tradeoffs called out during planning, or an explicit absent+reason "
        "when none apply."
    )
    diagrams: DiagramPresence = Field(
        description="ER/architecture/user-flow diagrams as needed to make the plan reviewable, "
        "or an explicit absent+reason for a trivial change where one wouldn't add value."
    )
    wireframes: WireframePresence = Field(
        description="One self-contained high-fidelity HTML wireframe per new or changed screen "
        "(no cap on how many), or an explicit absent+reason for a plan with no user-interface work."
    )
    retired_wireframe_screens: list[str] = Field(
        default_factory=list,
        description="Screen names of wireframes that no longer belong -- the deleted feature they "
        "depicted was retired, or every criterion they cited is now retired. The ONLY way a "
        "wireframe leaves the plan; simply omitting it from `wireframes` does NOT retire it.",
    )
    retired_diagram_names: list[str] = Field(
        default_factory=list,
        description="Names of diagrams that no longer belong -- same explicit-only retirement "
        "contract as retired_wireframe_screens, for `user_flow` diagrams whose feature was "
        "retired. `er`/`architecture` diagrams are cumulative system views and are not retired "
        "this way.",
    )
    scaffold_provided_criteria: list[ScaffoldProvidedCriterion] = Field(
        default_factory=list, description=SCAFFOLD_PROVIDED_CRITERIA_DESCRIPTION
    )


class PrdChangeDeclaration(BaseModel):
    """One prior requirement this round's delta removed or changed -- see
    requirements_prd.evaluate_round, which checks the declaration against the actual edit."""

    prior_lines: list[int] = Field(
        description="Line numbers in .ai-dev-workflow/prd/base.md (the PRD as this round began) of the "
        "requirement lines this change removes or rewrites -- read them off base.md, never guess."
    )
    basis: Literal["explicit", "implied"] = Field(
        description="'explicit': this round's requirements text says so outright ('drop note deletion'). "
        "'implied': a new requirement contradicts, narrows or replaces it without naming it ('notes are "
        "permanent once saved' removes 'users can delete a note')."
    )
    delta_quote: str = Field(
        description="The exact words of this round's requirements text that drive this change, copied verbatim."
    )
    note: str = Field(default="", description="Optional one line for the reviewer.")


class PrdPolicyConflict(BaseModel):
    """A requirement this round that the repository's sign-in policy keeps from being built as
    written (design spec 2026-10-04 §4). Recorded, never blocking: the Specification review shows
    it. Blank fields are allowed here and dropped by requirements_prd.evaluate_round, so a sloppy
    entry never costs a verify lap."""

    requirement: str = Field(default="", description="The requirement's exact words.")
    policy: str = Field(default="", description="The line of the sign-in policy it conflicts with.")
    conflict: str = Field(default="", description="One sentence: what cannot be built as asked.")


class PrdChangesFile(BaseModel):
    """`.ai-dev-workflow/prd/changes.json`, written by the requirements-prd stage's model."""

    summary: NonBlankStr = Field(description="One line: what changed in the requirements this round.")
    changes: list[PrdChangeDeclaration] = Field(default_factory=list)
    policy_conflicts: list[PrdPolicyConflict] = Field(
        default_factory=list,
        description="Requirements this round that conflict with the repository's sign-in policy -- recorded, never built as asked.",
    )
    auth_change_requested: bool = Field(
        default=False, description="True when this round's text asks to change how users sign in."
    )


class RequirementsPrdDraftResponse(BaseModel):
    """Structured output of the requirements-prd draft. Metadata only: the PRD itself is edited in
    .ai-dev-workflow/prd/draft-prd.md and the declared changes in .ai-dev-workflow/prd/changes.json
    (content_field=None, the same file-based pattern as the specification stage)."""

    readiness: bool = Field(description="True when draft-prd.md and changes.json are complete for this round.")
    clarifying_questions: list[ClarifyingQuestion] = Field(default_factory=list)
    summary: str = Field(default="", description="Short plain account of what you actually did this turn.")
    skills_invoked: list[str] = Field(
        default_factory=list,
        description="Exact names of skills you invoked this turn. Only what you ACTUALLY invoked; an "
        "empty list is a valid answer.",
    )


REQUIREMENTS_PRD_DRAFT_EXAMPLE = RequirementsPrdDraftResponse(
    readiness=True, clarifying_questions=[],
    summary="Merged this round: notes are now permanent; declared the removed deletion requirement as implied.",
    skills_invoked=[],
)


class SpecificationChangeTouchpoint(BaseModel):
    """Metadata ABOUT one change made in the draft-specification.json file -- mirrors
    schemas_codegen.ChangedFile's contract exactly (path/change_kind/summary there; ref/kind/
    change/summary here). The file itself is the source of truth for the actual content; this is
    a one-line pointer for the response, not a duplicate of it."""

    ref: str = Field(
        description="The id this touchpoint is about -- a real ledger id (e.g. 'US-0001', "
        "'US-0001.1') for a revision or retirement, or your own same-response placeholder (e.g. "
        "'story-a') for something genuinely new, matching the id you wrote in the file."
    )
    kind: Literal["user_story", "acceptance_criterion"]
    change: Literal["added", "revised", "retired"]
    summary: str = Field(description="One line -- the file is the source of truth for the actual content, not this field.")


class SpecificationDraftResponse(BaseModel):
    """Structured output contract for the Specification drafting node.

    Metadata-only (file-based-editing plan, Part 1 sect. 2): the actual Specification content
    lives in and is edited directly in .ai-dev-workflow/spec/draft-specification.json (real file
    tools, not this response) -- this response never carries the full document, only what changed.
    Reuses the "whole response is the artifact" branch of graph._stage_content (content_field=None
    on the specification StageSpec), the same mechanism `remediation` already relies on today.
    """

    readiness: bool = Field(
        description="True if the file is complete enough to present for human review."
    )
    clarifying_questions: list[ClarifyingQuestion] = Field(default_factory=list)
    summary: str = Field(default="", description="Short plain account of what you actually did this turn.")
    skills_invoked: list[str] = Field(
        default_factory=list,
        description="Exact names of skills you invoked with your `skill` tool this turn (a plugin "
        "slash command counts -- report its bare name, e.g. 'code-review'), plus any subagents you "
        "launched with your subagent (Agent/Task) tool, reported as 'agent:<name>'. Only what you ACTUALLY invoked. "
        "Cross-checked against the session's own recorded invocations -- a name you did not "
        "invoke shows up as an unsubstantiated claim. An empty list is a valid answer.",
    )


SPECIFICATION_FILE_EXAMPLE: Specification = Specification(
    title="Password reset via email",
    summary="Let a user who forgot their password request a time-limited emailed reset link "
    "and set a new password with it.",
    work_kind="feature",
    user_stories=[
        UserStory(
            id="story-a",
            title="Request a password reset",
            narrative="As a user who forgot my password, I want to request a reset email, "
            "so that I can regain access to my account.",
            existing_us_id="US-0001",
            deferred=False,
            acceptance_criteria=[
                AcceptanceCriterion(
                    id="ac-a",
                    description="Submitting a registered email sends a reset link that "
                    "expires after 1 hour.",
                    existing_ac_id="US-0001.1",
                    deferred=False,
                    ui_related=True,
                ),
                AcceptanceCriterion(
                    id="ac-b",
                    description="Submitting an unregistered email shows the same "
                    "confirmation message, without revealing whether the account exists.",
                    existing_ac_id="US-0001.2",
                    deferred=False,
                    ui_related=True,
                ),
            ],
        )
    ],
    assumptions=PresenceList(
        status="present", values=["Reset links expire after 1 hour, per the security policy."]
    ),
    out_of_scope=PresenceList(
        status="absent", reason="Nothing was explicitly excluded for this ticket."
    ),
    questions=[
        SpecQuestion(
            id="q-token-ttl",
            question="How long should the reset token remain valid?",
            status="answered",
            answer="1 hour, per the security policy doc referenced in the requirements.",
            suggested_choices=[],
        )
    ],
    attachment_notes=[],
    retired_ac_ids=[],
    retired_us_ids=[],
    bug_affected_ac_ids=[],
)
"""Fully-populated example of the FILE's shape (.ai-dev-workflow/spec/draft-specification.json) --
a worked example for prompt text, not wired through ainvoke_structured (the response no longer
carries this content directly)."""


SPECIFICATION_DRAFT_EXAMPLE: SpecificationDraftResponse = SpecificationDraftResponse(
    readiness=True,
    clarifying_questions=[],
    summary="Drafted password reset via email: one story, two criteria.",
    skills_invoked=["test-driven-development"],
)
"""Fully-populated example of the specification drafting node's structured output, echoed into
the draft prompt so the model sees a realistic instance of the current metadata-only shape."""


class PlanChangeTouchpoint(BaseModel):
    """Metadata ABOUT one plan step you added, revised, or retired in _draft/steps.json THIS
    turn -- mirrors SpecificationChangeTouchpoint's contract (itself mirroring
    schemas_codegen.ChangedFile). The file is the source of truth for the actual content."""

    ref: str = Field(
        description="The plan step id this touchpoint is about (e.g. 'PS-1') -- PlanStep.id is "
        "trusted directly as the real id, no placeholder indirection."
    )
    change: Literal["added", "revised", "retired"]
    summary: str = Field(description="One line -- the file is the source of truth for the actual content, not this field.")


class DiagramReviewRecord(BaseModel):
    """Evidence that ONE er/architecture/user_flow diagram was explicitly reviewed this audit lap
    -- file-based-editing plan, Part 2 sect. 6: mechanically enforced so a diagram can never be
    silently skipped when the specification (or, for user_flow, that diagram's own cited criteria)
    changed underneath it."""

    name: str = Field(description="The diagram's name, matching manifest.json's own entry.")
    action: Literal["revised", "confirmed_current"] = Field(
        description="'revised' means you actually changed the .mmd file this lap (mechanically "
        "verified against the last-approved version -- a false claim is caught, not trusted); "
        "'confirmed_current' means you reviewed it and it still accurately reflects the current "
        "spec/plan, unchanged."
    )
    reason: str = Field(description="One line: what changed, or why no change was needed.")


class WireframeReviewRecord(BaseModel):
    """Same contract as DiagramReviewRecord, for wireframes whose own cited criteria changed this
    run (file-based-editing plan, Part 2 sect. 6: full parity with diagrams -- no visual artifact
    may go stale silently)."""

    screen: str = Field(description="The wireframe's screen name, matching manifest.json's own entry.")
    action: Literal["revised", "confirmed_current"]
    reason: str = Field(description="One line: what changed, or why no change was needed.")


class PlanDraftResponse(BaseModel):
    """Structured output contract for the Plan drafting node.

    Metadata-only (file-based-editing plan, Part 2 sect. 2) for the BULK content specifically
    (plan_steps/wireframes/diagrams -- the list-shaped content with the copy-fidelity risk this
    whole plan exists to close): that lives in and is edited directly in
    .ai-dev-workflow/plan/_draft/ (steps.json, manifest.json, and one raw .mmd/.html file per
    diagram/wireframe), never in this response. `overview`/`risk_notes` stay HERE, on the response,
    same as today -- both are small free text with no per-item identity/list-copy risk (Part 2
    sect. 2's own reasoning: "no per-item identity to hang a completeness check off"), so keeping
    them on the response costs nothing and avoids inventing a file for content that was never the
    problem. Same content_field=None mechanism as specification's response (graph._stage_content).
    """

    readiness: bool = Field(
        description="True if the plan is complete enough to present for human review."
    )
    clarifying_questions: list[ClarifyingQuestion] = Field(default_factory=list)
    overview: str = Field(default="", description="A short account of the overall implementation approach.")
    risk_notes: PresenceList = Field(
        description="Risks/tradeoffs called out during planning, or an explicit absent+reason "
        "when none apply."
    )
    step_changes: list[PlanChangeTouchpoint] = Field(
        default_factory=list,
        description="One entry per plan step you added, revised, or retired in steps.json THIS "
        "turn -- not a restatement of the whole plan. Empty is valid (e.g. readiness=false while "
        "still investigating).",
    )
    summary: str = Field(default="", description="Short plain account of what you actually did this turn.")
    skills_invoked: list[str] = Field(
        default_factory=list,
        description="Exact names of skills you invoked with your `skill` tool this turn (a plugin "
        "slash command counts -- report its bare name, e.g. 'code-review'), plus any subagents you "
        "launched with your subagent (Agent/Task) tool, reported as 'agent:<name>'. Only what you ACTUALLY invoked. "
        "Cross-checked against the session's own recorded invocations -- a name you did not "
        "invoke shows up as an unsubstantiated claim. An empty list is a valid answer.",
    )


PLAN_FILE_EXAMPLE: ImplementationPlan = ImplementationPlan(
    overview="Implements password reset via a time-limited emailed token, reusing the "
    "existing auth module's email-sending and session conventions.",
    plan_steps=[
        PlanStep(
            id="PS-1",
            description="Add POST /auth/reset-request: looks up the email, issues a "
            "1-hour token, and sends the reset email.",
            ac_ids=["US-0001.1", "US-0001.2"],
            kind="feature",
            ui_related=True,
            removes_ids=[],
        ),
        PlanStep(
            id="PS-2",
            description="Add the reset-request page shown by the wireframe below.",
            ac_ids=["US-0001.1"],
            kind="feature",
            ui_related=True,
            removes_ids=[],
        ),
    ],
    risk_notes=PresenceList(
        status="present",
        values=["Email deliverability depends on the third-party SMTP provider's uptime."],
    ),
    diagrams=DiagramPresence(
        status="present",
        values=[
            PlanDiagram(
                name="password-reset-flow",
                kind="user_flow",
                ac_ids=["US-0001.1"],
                mermaid_source="flowchart TD\n"
                "  A[Request reset] --> B[Send email]\n"
                "  B --> C[User clicks link]\n"
                "  C --> D[Set new password]",
            )
        ],
    ),
    wireframes=WireframePresence(
        status="present",
        values=[
            Wireframe(
                screen="reset-request",
                html_source="<html><body><h1>Reset your password</h1>"
                '<input type="email" placeholder="you@example.com">'
                "<button>Send reset link</button></body></html>",
                ac_ids=["US-0001.1"],
            )
        ],
    ),
    retired_wireframe_screens=[],
    retired_diagram_names=[],
)
"""Fully-populated example of the FILE's shape (steps.json's plan_steps + manifest.json's
wireframe/diagram entries + their sidecar content, shown here as one combined ImplementationPlan
for prompt-text convenience) -- a worked example, not wired through ainvoke_structured."""


PLAN_DRAFT_EXAMPLE: PlanDraftResponse = PlanDraftResponse(
    readiness=True,
    clarifying_questions=[],
    overview="Implements password reset via a time-limited emailed token, reusing the existing "
    "auth module's email-sending and session conventions.",
    risk_notes=PresenceList(
        status="present",
        values=["Email deliverability depends on the third-party SMTP provider's uptime."],
    ),
    step_changes=[
        PlanChangeTouchpoint(ref="PS-1", change="added", summary="Added the reset-request endpoint step."),
        PlanChangeTouchpoint(ref="PS-2", change="added", summary="Added the reset-request page step."),
    ],
    summary="Drafted the password-reset-via-email plan: two steps, one wireframe, one user_flow diagram.",
    skills_invoked=["writing-plans"],
)
"""Fully-populated example of the plan drafting node's structured output, echoed into the draft
prompt so the model sees a realistic instance of the current metadata-only shape."""


class SpecificationAuditResponse(BaseModel):
    """Structured output contract for the Specification adversarial-audit node.

    Metadata-only (file-based-editing plan, Part 1 sect. 2): you may edit
    draft-specification.json directly when you find something to fix (preserves today's
    capability) -- this response reports what changed, never carries the content itself.
    """

    story_changes: list[SpecificationChangeTouchpoint] = Field(
        default_factory=list,
        description="One entry per User Story/Acceptance Criterion you added, revised, or "
        "retired in the file THIS audit pass -- not a restatement of the whole document.",
    )
    audit_findings: PresenceList = Field(
        description="Defects STILL OPEN after this pass (could not be fixed in the file; need the "
        "drafter or a human), or an explicit absent+reason when none remain. Gaps you found and "
        "fixed belong in story_changes, never here -- a non-empty list forces a full redraft. See "
        "specification_audit.md's own instruction."
    )
    advisory_findings: AdvisoryFindings = Field(
        default_factory=no_advisory_findings, description=ADVISORY_FINDINGS_DESCRIPTION
    )


SPECIFICATION_AUDIT_EXAMPLE: SpecificationAuditResponse = SpecificationAuditResponse(
    story_changes=[
        SpecificationChangeTouchpoint(
            ref="US-0001.2", kind="acceptance_criterion", change="added",
            summary="Added the 'unregistered email gives the same confirmation' criterion -- the "
            "draft only covered the happy path and would have leaked account existence.",
        ),
    ],
    audit_findings=PresenceList(
        status="absent",
        reason="The one gap found (US-0001.2) was fixed in the file this pass; nothing remains open.",
    ),
)
"""Fully-populated example of the specification adversarial-audit node's structured output --
the fixed gap is reported through story_changes, and audit_findings is empty because nothing is
still open (a non-empty list forces a redraft)."""


class PlanAuditResponse(BaseModel):
    """Structured output contract for the Plan adversarial-audit node.

    Metadata-only, same shape/reasoning as SpecificationAuditResponse -- you may edit
    _draft/steps.json, _draft/manifest.json, and the sidecar .mmd/.html files directly (preserves
    today's capability); this response reports what changed, never carries the content itself.
    `overview`/`risk_notes` stay on the response same as the draft's own (PlanDraftResponse's own
    docstring has the reasoning) -- carry the draft's forward unchanged unless you have reason to
    revise them.
    """

    overview: str = Field(default="", description="A short account of the overall implementation approach.")
    risk_notes: PresenceList = Field(
        description="Risks/tradeoffs called out during planning, or an explicit absent+reason "
        "when none apply."
    )
    step_changes: list[PlanChangeTouchpoint] = Field(
        default_factory=list,
        description="One entry per plan step you added, revised, or retired in steps.json THIS "
        "audit pass -- not a restatement of the whole plan.",
    )
    diagrams_reviewed: list[DiagramReviewRecord] = Field(
        default_factory=list,
        description="Every er/architecture diagram, if the specification changed anything this "
        "run (blanket trigger -- there are only ever a handful of these); every user_flow diagram "
        "whose own cited criteria changed this run (per-item trigger, since user_flow diagrams "
        "have ac_ids to scope by). See diagram_gate.py's verify_plan_diagrams for the exact rule.",
    )
    wireframes_reviewed: list[WireframeReviewRecord] = Field(
        default_factory=list,
        description="Every wireframe whose own cited criteria changed this run (same per-item "
        "trigger as user_flow diagrams above) -- full parity, no visual artifact may go stale "
        "silently.",
    )
    audit_findings: PresenceList = Field(
        description="Defects STILL OPEN after this pass (could not be fixed in the files; need the "
        "drafter or a human), or an explicit absent+reason when none remain. Gaps you found and "
        "fixed belong in step_changes/diagrams_reviewed/wireframes_reviewed, never here -- a "
        "non-empty list forces a full redraft."
    )
    advisory_findings: AdvisoryFindings = Field(
        default_factory=no_advisory_findings, description=ADVISORY_FINDINGS_DESCRIPTION
    )


PLAN_AUDIT_EXAMPLE: PlanAuditResponse = PlanAuditResponse(
    overview="Implements password reset via a time-limited emailed token, reusing the existing "
    "auth module's email-sending and session conventions.",
    risk_notes=PresenceList(
        status="present",
        values=["Email deliverability depends on the third-party SMTP provider's uptime."],
    ),
    step_changes=[],
    diagrams_reviewed=[
        DiagramReviewRecord(
            name="password-reset-flow", action="confirmed_current",
            reason="Spec unchanged this run; flow still matches the built screens.",
        ),
    ],
    wireframes_reviewed=[
        WireframeReviewRecord(
            screen="reset-request", action="confirmed_current",
            reason="US-0001.1 unchanged this run; wireframe still matches.",
        ),
    ],
    audit_findings=PresenceList(
        status="absent", reason="Plan steps and wireframes already cover every live criterion."
    ),
)
"""Fully-populated example of the plan adversarial-audit node's structured output."""


class DotnetStatus(BaseModel):
    """Typed replacement for the `dotnet_detected: bool` / `dotnet_solution_root: str | None` field
    pair. Folds in the low-confidence case `tech_stack_draft.md:9-11` already describes in prose --
    detected but the solution root couldn't be confidently located -- as a first-class state
    instead of an unexplained `None`.
    """

    status: Literal["detected", "not_detected"]
    solution_root: str | None = None
    reason: str = ""

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_dotnet_pair(cls, data: Any) -> Any:
        """Older sidecars/model output stored this as the separate `dotnet_detected` /
        `dotnet_solution_root` fields. Coerce that pair into the typed shape."""
        if isinstance(data, dict) and "dotnet_detected" in data and "status" not in data:
            if data.get("dotnet_detected"):
                root = data.get("dotnet_solution_root")
                return {
                    "status": "detected",
                    "solution_root": root,
                    # A blank root on old data IS the legacy low-confidence case
                    # (TechStack.dotnet_solution_root's own docstring: None means "not confidently
                    # determined") -- no reason was ever recorded for it, so synthesize the same
                    # legacy marker used everywhere else, rather than leaving reason="" and letting
                    # the after-validator reject data that used to load fine.
                    "reason": "" if (root or "").strip() else "legacy sidecar, pre-typed-absence",
                }
            return {
                "status": "not_detected",
                "solution_root": None,
                "reason": "legacy sidecar, pre-typed-absence",
            }
        return data

    @model_validator(mode="after")
    def _validate_dotnet_status(self) -> "DotnetStatus":
        """A detected .NET stack needs a solution root, or a reason why none could be located."""
        if self.status == "detected":
            if not (self.solution_root or "").strip() and not self.reason.strip():
                raise ValueError(
                    "status='detected' requires either a non-blank solution_root or a non-blank "
                    "reason explaining why the root couldn't be confidently located."
                )
        else:  # not_detected
            if not self.reason.strip():
                raise ValueError("status='not_detected' requires a non-blank reason.")
            if self.solution_root is not None:
                raise ValueError("status='not_detected' requires solution_root=None.")
        return self


class EcosystemRoot(BaseModel):
    """Typed replacement for one entry of the `convention_roots: dict[str, str]` map -- makes
    "this ecosystem isn't present" a first-class state instead of an omitted dict key that every
    reader has to know to check for.

    root="" is a legitimate `status="present"` value -- it means the repo root itself (same
    convention as the old dict shape and as `_join_root` in preflight_nodes.py, which special-
    cases a falsy root as "join nothing, just use the bare filename"). Unambiguous here in a way
    an omitted dict key never was: `status` itself already says "checked, found present" -- this
    is not "never checked" wearing a blank string.
    """

    ecosystem: Literal["node", "python"]
    status: Literal["present", "absent"]
    root: str = ""
    reason: str = ""

    @model_validator(mode="after")
    def _validate_ecosystem_root(self) -> "EcosystemRoot":
        """An absent ecosystem has a blank root and a reason; a detected one has a root."""
        if self.status == "absent":
            if self.root.strip():
                raise ValueError("status='absent' requires a blank root.")
            if not self.reason.strip():
                raise ValueError("status='absent' requires a non-blank reason.")
        return self


class TechStack(BaseModel):
    """brownfield-baseline tech-stack detection content model. Deliberately full and typed, never a thin summary --
    this is what render_tech_stack_markdown writes tech-stack.md from (the sole writer, exactly
    like specification.md/plan.md), and what the tech-stack-conventions skill's analysis (invoked
    by name from the draft prompt, itself never writing files) is reported into."""

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_shape(cls, data: Any) -> Any:
        """Older on-disk sidecars/model output predate this task's field changes and crash without
        this: `dotnet_detected`/`dotnet_solution_root` (no `dotnet` key existed at all) and
        `convention_roots` as a bare `dict[str, str]` (not `list[EcosystemRoot]`).

        Unlike the six `PresenceList` fields -- whose key NAME never changed, so `PresenceList`'s
        own before-validator fires automatically on old bare-list data under that same key --
        `dotnet` and `convention_roots` have a different key name/container shape in old data, so
        nothing bridges the gap on its own. Reshape here, before Pydantic construction, then let
        `DotnetStatus`'s own before-validator (below) do the actual legacy-pair coercion so the
        mapping isn't duplicated.
        """
        if not isinstance(data, dict):
            return data
        if "dotnet" not in data and (
            "dotnet_detected" in data or "dotnet_solution_root" in data
        ):
            data = {
                **data,
                "dotnet": {
                    "dotnet_detected": data.get("dotnet_detected", False),
                    "dotnet_solution_root": data.get("dotnet_solution_root"),
                },
            }
        roots = data.get("convention_roots")
        if isinstance(roots, dict):
            # Old dict shape never recorded an "absent" ecosystem at all -- it just omitted the
            # key -- so there's nothing to backfill an absent entry from. Only emit what's there.
            data = {
                **data,
                "convention_roots": [
                    {"ecosystem": eco, "status": "present", "root": root, "reason": ""}
                    for eco, root in roots.items()
                ],
            }
        elif roots is None and "convention_roots" in data:
            # An explicit None (not just an absent key, which default_factory=list already
            # handles) -- some legacy sidecar/model output recorded this field as null instead of
            # omitting it. list[EcosystemRoot] rejects None outright, so bridge it to [] here, same
            # "reshape before construction" spirit as the dotnet/dict-shaped cases above.
            data = {**data, "convention_roots": []}

        # Kept as a literal tuple, not a cross-reference to the `auth_kind` field's own Literal
        # below -- Pydantic's class body hasn't finished executing when this classmethod runs
        # (it fires during construction, not after), so there is no live Literal object to
        # introspect here yet.
        valid_auth_kinds = ("entra", "google", "generic-oidc", "custom", "none")
        auth_kind = data.get("auth_kind")
        if "auth_kind" in data and auth_kind not in valid_auth_kinds:
            # A legacy free-text value (e.g. "azure-ad", "oidc") or a blank string that predates
            # this field becoming a 5-member Literal -- whole-model validation would otherwise
            # reject the ENTIRE TechStack over this one field, and load_tech_stack's caller then
            # fail-opens to {} (nothing detected at all, not just no auth). Coercing to "none" is
            # safe: auth_kind is display only (T1), and nothing decides posture from it.
            data = {**data, "auth_kind": "none"}
        return data

    summary: str = Field(description="One or two sentences describing the stack at a glance.")
    languages: PresenceList = Field(description="Programming languages found evidence for.")
    frameworks: PresenceList = Field(description="Frameworks found evidence for.")
    package_managers: PresenceList = Field(description="Package managers found evidence for.")
    testing_frameworks: PresenceList = Field(description="Testing frameworks found evidence for.")
    conventions: PresenceList = Field(
        description="Observed conventions, each with a short reason."
    )
    dotnet: DotnetStatus = Field(
        description="Whether any .csproj/.sln files were found and, if so, the repo-relative "
        "solution root (where Directory.Build.props belongs), or a reason it couldn't be "
        "confidently determined."
    )
    convention_roots: list[EcosystemRoot] = Field(
        default_factory=list,
        description="One entry per non-.NET ecosystem actually checked -- 'node' (the workspace "
        "root holding package.json) and 'python' (the project root holding "
        "pyproject.toml/setup.cfg/requirements.txt). root is the repo-relative directory where "
        "that ecosystem's shared config file belongs (\"\" for the repository root itself) when "
        "status='present'; a reason when status='absent' (not present, or no single confident "
        "common root). .NET keeps its own top-level `dotnet` field rather than an entry here, "
        "because several pipeline stages already read that field by name.",
    )
    conventions_applied: list[str] = Field(
        default_factory=list,
        description="Which language-specific convention files were actually written this run "
        "(e.g. ['dotnet']) -- populated by the deterministic post_approve_hook after it runs, not "
        "by the model itself, since the model never writes files.",
    )
    auth_kind: Literal["entra", "google", "generic-oidc", "custom", "none"] = Field(
        default="none",
        description="How the app authenticates users: 'entra' (Microsoft Entra ID / "
        "Microsoft.Identity.Web / MSAL), 'google', 'generic-oidc' (any other OpenID Connect "
        "provider), 'custom' (the app checks credentials itself -- ASP.NET Identity, a login form "
        "issuing its own cookie/JWT, a Credentials provider), or 'none' (no sign-in). Display only: "
        "every tech-stack approval stamps the platform's own server-held sign-in detection here "
        "(an undetermined one leaves it as is), and posture is never decided from it (design spec "
        "2026-10-04, T1).",
    )
    config_inventory: PresenceList = Field(
        description="Config keys the app reads that a tester may need to supply values for -- "
        "appsettings section paths ('Section:Key') and code-read keys "
        "(Configuration[...], GetSection, process.env.X). Unioned with a deterministic scan; "
        "the human reviews them and supplies test values on the repo settings page.",
    )


class TechStackDraftResponse(BaseModel):
    """Structured output contract for the tech-stack drafting node."""

    readiness: bool = Field(
        description="True if this draft is complete enough to present for human review."
    )
    clarifying_questions: list[ClarifyingQuestion] = Field(default_factory=list)
    tech_stack: TechStack | None = Field(
        default=None, description="Present whenever a draft was produced, ready or not."
    )


TECH_STACK_DRAFT_EXAMPLE: TechStackDraftResponse = TechStackDraftResponse(
    readiness=True,
    clarifying_questions=[],
    tech_stack=TechStack(
        summary="Small Node/TypeScript API service using Express, tested with Jest; no .NET or "
        "Python components detected.",
        languages=PresenceList(status="present", values=["TypeScript", "JavaScript"]),
        frameworks=PresenceList(status="present", values=["Express"]),
        package_managers=PresenceList(status="present", values=["npm"]),
        testing_frameworks=PresenceList(status="present", values=["Jest"]),
        conventions=PresenceList(
            status="present",
            values=[
                "ESLint + Prettier enforced via a pre-commit hook",
                "Path aliases configured in tsconfig.json",
            ],
        ),
        dotnet=DotnetStatus(
            status="not_detected", reason="No .csproj or .sln files found in the repository."
        ),
        convention_roots=[
            EcosystemRoot(ecosystem="node", status="present", root=""),
            EcosystemRoot(
                ecosystem="python",
                status="absent",
                reason="No pyproject.toml, setup.cfg, or requirements.txt found.",
            ),
        ],
        conventions_applied=[],
        auth_kind="none",
        config_inventory=PresenceList(status="present", values=["PORT", "DATABASE_URL"]),
    ),
)
"""Fully-populated example of the tech-stack drafting node's structured output, echoed into the
draft prompt (Task 7) so the model sees a realistic instance of the current canonical shape."""


TECH_STACK_EXTRACT_EXAMPLE: TechStack = TechStack(
    summary="ASP.NET Core web API secured with Microsoft Entra ID, with a small set of Python "
    "data-migration scripts alongside the .NET solution.",
    languages=PresenceList(status="present", values=["C#", "Python"]),
    frameworks=PresenceList(status="present", values=["ASP.NET Core", "Entity Framework Core"]),
    package_managers=PresenceList(status="present", values=["NuGet", "pip"]),
    testing_frameworks=PresenceList(status="present", values=["xUnit"]),
    conventions=PresenceList(
        status="present",
        values=[
            "Repository pattern for data access",
            "Feature-folder organization under src/Api",
        ],
    ),
    dotnet=DotnetStatus(status="detected", solution_root="src"),
    convention_roots=[
        EcosystemRoot(
            ecosystem="node",
            status="absent",
            reason="No package.json found anywhere in the repository.",
        ),
        EcosystemRoot(ecosystem="python", status="present", root="scripts"),
    ],
    conventions_applied=[],
    auth_kind="entra",
    config_inventory=PresenceList(
        status="present",
        values=["AzureAd:TenantId", "AzureAd:ClientId", "ConnectionStrings:Db"],
    ),
)
"""Fully-populated example of the plain TechStack shape (no draft wrapper), for the
extraction-only prompt path that reads approved markdown back into this same schema."""


# Raw requirements have no schemas: the human's text is recorded verbatim by the deterministic
# record_raw_requirements_node in graph.py -- no draft, no audit, no structured output.


def legacy_tech_stack(**overrides: Any) -> dict[str, Any]:
    """A pre-typed-absence on-disk TechStack dict -- bare-list fields, the old
    dotnet_detected/dotnet_solution_root pair and a dict-shaped convention_roots -- with `overrides`
    applied. Self-check fixture (here and in ac_coverage_gate/preflight_nodes) proving
    `TechStack._coerce_legacy_shape` still loads the shape real cached sidecars carry."""
    base: dict[str, Any] = {
        "summary": "s",
        "languages": [], "frameworks": [], "package_managers": [],
        "testing_frameworks": [], "conventions": [],
        "dotnet_detected": False, "dotnet_solution_root": None,
        "convention_roots": {}, "conventions_applied": [],
        "auth_kind": "none", "config_inventory": [],
    }
    return {**base, **overrides}


def check_advisory_findings_contract(audit_schema: type[BaseModel], base: dict[str, Any]) -> None:
    """Self-check (here and in schemas_codegen) that an audit response schema's `advisory_findings` is
    optional and non-blocking: output without it validates and defaults to absent; the typed shape and a
    legacy bare list both parse; it is never required; and a malformed value never sinks the response
    or its real audit_findings. `base` is a minimal valid response with an empty `audit_findings`."""
    without: Any = audit_schema.model_validate(base)
    assert without.advisory_findings.status == "absent" and without.advisory_findings.values == []
    typed: Any = audit_schema.model_validate({**base, "advisory_findings": {"status": "present", "values": ["x"]}})
    assert typed.advisory_findings.values == ["x"] and typed.audit_findings.values == []
    legacy: Any = audit_schema.model_validate({**base, "advisory_findings": ["y"]})
    assert legacy.advisory_findings.values == ["y"]
    assert "advisory_findings" not in audit_schema.model_json_schema().get("required", [])
    blocker = {**base, "audit_findings": ["real blocker"]}
    for bad, expected in (
        ("consider X", ["consider X"]), ("  ", []), ({}, []), ({"status": "bogus"}, []),
        ({"status": "present", "values": []}, []), ({"status": "absent"}, []), ([{"title": "x"}], []),
    ):
        parsed: Any = audit_schema.model_validate({**blocker, "advisory_findings": bad})
        assert parsed.advisory_findings.values == expected, (bad, parsed.advisory_findings)
        assert parsed.audit_findings.values == ["real blocker"], bad


if __name__ == "__main__":  # pragma: no cover -- `cd agent && python -m src.schemas`
    import sys

    # `cd agent && python -m src.schemas --export-hook-schemas`: (re)generates the checked-in
    # sandbox-image/hooks/schemas/*.schema.json files a same-turn Stop hook validates against
    # (check-plan-schema-stop.mjs) -- run this whenever PlanStep/PlanDiagramRef/PlanWireframeRef
    # (or StepsFile/ManifestFile themselves) change. The self-check below (no flag) FAILS if these
    # files are stale, so a change that needed this and skipped it is caught before merge, not
    # discovered live in a sandbox the way the "type" vs "kind" incident was (2026-09-19).
    if "--export-hook-schemas" in sys.argv:
        import os

        written = write_hook_schemas(os.path.dirname(os.path.dirname(__file__)))
        print(f"wrote {len(written)} hook schema file(s):")
        for path in written:
            print(f"  {path}")
        sys.exit(0)

    # PlanStep.tests: optional (an old plan without it loads unchanged) and round-trips.
    assert PlanStep.model_validate({"id": "PS-1", "description": "d", "ac_ids": ["US-0001.1"]}).tests == []
    _with_tests = PlanStep.model_validate(
        {"id": "PS-1", "description": "d", "ac_ids": ["US-0001.1"],
         "tests": [{"file": "apps/web/src/lib/api.test.ts", "covers": "bearer token is sent"}]}
    )
    assert PlanStep.model_validate(_with_tests.model_dump()).tests == _with_tests.tests
    assert _with_tests.tests[0].file == "apps/web/src/lib/api.test.ts"

    # NonBlankStr: rejects blank/whitespace-only, strips what it keeps.
    class _NonBlankStrProbe(BaseModel):
        """A one-field model for exercising NonBlankStr in the self-check."""
        value: NonBlankStr

    assert _NonBlankStrProbe(value="  hi  ").value == "hi"
    try:
        _NonBlankStrProbe(value="   ")
        raise AssertionError("expected ValidationError for a blank NonBlankStr")
    except ValidationError:
        pass

    # PresenceList: new shape round-trips as given.
    present = PresenceList(status="present", values=["a", "b"])
    assert present.model_dump() == {"status": "present", "values": ["a", "b"], "reason": ""}
    absent = PresenceList(status="absent", reason="checked, none found")
    assert absent.values == []

    # PresenceList: legacy bare-list/None coercion.
    assert PresenceList.model_validate(["x", "y"]).model_dump() == {
        "status": "present",
        "values": ["x", "y"],
        "reason": "",
    }
    for legacy_absent in ([], None):
        coerced = PresenceList.model_validate(legacy_absent)
        assert coerced.status == "absent"
        assert coerced.values == []
        assert coerced.reason == "legacy sidecar, pre-typed-absence"

    try:
        PresenceList(status="present", values=[])
        raise AssertionError("expected ValidationError for present with empty values")
    except ValidationError:
        pass
    try:
        PresenceList(status="absent", values=["x"])
        raise AssertionError("expected ValidationError for absent with non-empty values")
    except ValidationError:
        pass
    try:
        PresenceList(status="absent")
        raise AssertionError("expected ValidationError for absent with blank reason")
    except ValidationError:
        pass

    # DotnetStatus: legacy dotnet_detected/dotnet_solution_root pair coercion, both directions.
    legacy_not_detected = DotnetStatus.model_validate(
        {"dotnet_detected": False, "dotnet_solution_root": None}
    )
    assert legacy_not_detected.status == "not_detected"
    assert legacy_not_detected.solution_root is None
    assert legacy_not_detected.reason == "legacy sidecar, pre-typed-absence"

    legacy_detected = DotnetStatus.model_validate(
        {"dotnet_detected": True, "dotnet_solution_root": "src/Api"}
    )
    assert legacy_detected.status == "detected"
    assert legacy_detected.solution_root == "src/Api"
    assert legacy_detected.reason == ""

    # Real legacy shape: detected=True but root=None (TechStack.dotnet_solution_root's own
    # docstring says None means "not confidently determined") -- must coerce, not crash.
    legacy_detected_no_root = DotnetStatus.model_validate(
        {"dotnet_detected": True, "dotnet_solution_root": None}
    )
    assert legacy_detected_no_root.status == "detected"
    assert legacy_detected_no_root.solution_root is None
    assert legacy_detected_no_root.reason == "legacy sidecar, pre-typed-absence"

    # DotnetStatus: new shape covers the low-confidence case (detected, no root, but a reason).
    low_confidence = DotnetStatus(status="detected", reason="two unrelated .csproj roots found")
    assert low_confidence.solution_root is None

    try:
        DotnetStatus(status="detected")
        raise AssertionError("expected ValidationError for detected with no root and no reason")
    except ValidationError:
        pass
    try:
        DotnetStatus(status="not_detected")
        raise AssertionError("expected ValidationError for not_detected with a blank reason")
    except ValidationError:
        pass
    try:
        DotnetStatus(status="not_detected", solution_root="src", reason="stray root")
        raise AssertionError("expected ValidationError for not_detected with a solution_root")
    except ValidationError:
        pass

    # EcosystemRoot: same present/absent pattern, no legacy coercion (nothing to migrate yet).
    node_present = EcosystemRoot(ecosystem="node", status="present", root="apps/web")
    assert node_present.root == "apps/web"
    python_absent = EcosystemRoot(ecosystem="python", status="absent", reason="no pyproject.toml")
    assert python_absent.root == ""

    # present + root="" is the repo-root-itself case (same convention as the old dict shape and
    # _join_root in preflight_nodes.py) -- unambiguous once status itself says "checked, present",
    # so this must validate, not raise.
    root_level_present = EcosystemRoot(ecosystem="node", status="present", root="")
    assert root_level_present.root == ""
    root_level_present_with_reason = EcosystemRoot(
        ecosystem="node", status="present", root="", reason="workspace root is the repo root"
    )
    assert root_level_present_with_reason.root == ""

    try:
        EcosystemRoot(ecosystem="python", status="absent", root="apps/api")
        raise AssertionError("expected ValidationError for absent with a non-blank root")
    except ValidationError:
        pass
    try:
        EcosystemRoot(ecosystem="python", status="absent")
        raise AssertionError("expected ValidationError for absent with a blank reason")
    except ValidationError:
        pass

    # TechStack examples: validate, AND actually use the current canonical (typed) shape --
    # "validates" alone doesn't prove this, since PresenceList's own before-validator would
    # silently coerce a stale bare-list/dict example back into the typed shape.
    _presence_fields = (
        "languages",
        "frameworks",
        "package_managers",
        "testing_frameworks",
        "conventions",
        "config_inventory",
    )
    for _label, _stack in (
        ("TECH_STACK_DRAFT_EXAMPLE.tech_stack", TECH_STACK_DRAFT_EXAMPLE.tech_stack),
        ("TECH_STACK_EXTRACT_EXAMPLE", TECH_STACK_EXTRACT_EXAMPLE),
    ):
        assert _stack is not None, f"{_label} is missing a tech_stack"
        # Round-trip through JSON to prove the example is really a validated instance of the
        # CURRENT schema, not just a Python object built to look like one.
        _reloaded = TechStack.model_validate_json(_stack.model_dump_json())
        assert _reloaded == _stack, f"{_label} did not round-trip through model_validate_json"

        _dumped = json.loads(_stack.model_dump_json())
        for _field in _presence_fields:
            assert "status" in _dumped[_field], f"{_label}.{_field} missing 'status' key"
        assert "status" in _dumped["dotnet"], f"{_label}.dotnet missing 'status' key"
        assert _dumped["convention_roots"], f"{_label}.convention_roots is empty"
        for _root in _dumped["convention_roots"]:
            assert "status" in _root, f"{_label}.convention_roots entry missing 'status' key"

    assert TechStackDraftResponse.model_validate_json(
        TECH_STACK_DRAFT_EXAMPLE.model_dump_json()
    ) == TECH_STACK_DRAFT_EXAMPLE

    # Nested $defs/$refs: TechStack's schema now nests PresenceList/DotnetStatus/EcosystemRoot
    # instead of flat arrays -- confirm the schema actually reflects that (a regression guard,
    # not a live end-to-end check of the CLI/model consumers -- see task-2-report.md).
    _ts_schema = TechStack.model_json_schema()
    assert "$defs" in _ts_schema, "TechStack.model_json_schema() lost its nested $defs"
    assert json.dumps(_ts_schema), "TechStack.model_json_schema() failed to json.dumps"

    # Full legacy on-disk TechStack shape (both the old dotnet_detected/dotnet_solution_root pair
    # AND a dict-shaped convention_roots, together) must not crash -- preflight_nodes.py:595 loads
    # exactly this shape from real cached JSON today. The six PresenceList-wrapped fields already
    # coerce for free (key name unchanged), so only those two fields are exercised here.
    _legacy_stack = TechStack.model_validate(
        legacy_tech_stack(
            summary="legacy sidecar", languages=["Python"], package_managers=["pip"], convention_roots={"python": "src"}
        )
    )
    assert _legacy_stack.dotnet.status == "not_detected"
    assert _legacy_stack.dotnet.solution_root is None
    assert [r.model_dump() for r in _legacy_stack.convention_roots] == [
        {"ecosystem": "python", "status": "present", "root": "src", "reason": ""}
    ]

    _legacy_stack_dotnet_detected = TechStack.model_validate(
        legacy_tech_stack(summary="legacy sidecar, dotnet detected", dotnet_detected=True, dotnet_solution_root="src/Api")
    )
    assert _legacy_stack_dotnet_detected.dotnet.status == "detected"
    assert _legacy_stack_dotnet_detected.dotnet.solution_root == "src/Api"
    assert _legacy_stack_dotnet_detected.convention_roots == []

    # Final review fix wave: auth_kind tightened to a 5-member Literal (Task 2) means a legacy
    # sidecar's off-enum free-text value (or a blank string) would otherwise fail WHOLE-MODEL
    # validation -- _coerce_legacy_shape now bridges it to "none" instead, same spirit as the
    # dotnet/convention_roots bridging just above.
    _stack_kwargs = legacy_tech_stack

    assert TechStack.model_validate(_stack_kwargs(auth_kind="azure-ad")).auth_kind == "none", (
        "an off-enum legacy auth_kind must coerce to 'none', not fail whole-model validation"
    )
    assert TechStack.model_validate(_stack_kwargs(auth_kind="")).auth_kind == "none", (
        "a blank auth_kind must coerce to 'none'"
    )
    assert TechStack.model_validate(_stack_kwargs(auth_kind="entra")).auth_kind == "entra", (
        "a genuinely valid auth_kind must pass through unchanged"
    )

    # convention_roots explicitly None (not just an absent key) must coerce to [] rather than fail
    # list[EcosystemRoot] validation -- a real legacy shape data.get(...) previously let through
    # unhandled.
    assert TechStack.model_validate(_stack_kwargs(convention_roots=None)).convention_roots == [], (
        "convention_roots=None must coerce to [], not raise"
    )

    # presence_values: the shared reader now used by 6 former near-duplicates plus 3 markdown
    # renderers -- dict-shaped (typed), bare-list (legacy), and missing/None all tolerated.
    assert presence_values({"status": "present", "values": ["a", "b"], "reason": ""}) == ["a", "b"]
    assert presence_values({"status": "absent", "values": [], "reason": "none found"}) == []
    assert presence_values(["legacy", "bare", "list"]) == ["legacy", "bare", "list"]
    assert presence_values(None) == []
    assert presence_values({}) == []
    # Values may be dicts too (DiagramPresence/WireframePresence/DivergenceFindingPresence) --
    # confirm this isn't accidentally string-only.
    assert presence_values({"status": "present", "values": [{"screen": "x"}], "reason": ""}) == [{"screen": "x"}]

    # NonBlankStr on Specification.title/summary: rejects blank/whitespace-only.
    _ok_spec_kwargs: dict[str, Any] = dict(
        title="A title",
        summary="A summary",
        assumptions=PresenceList(status="absent", reason="no assumptions were needed"),
        out_of_scope=PresenceList(status="absent", reason="nothing was excluded"),
    )
    assert Specification(**_ok_spec_kwargs).title == "A title"
    for _blank_field in ("title", "summary"):
        try:
            Specification(**{**_ok_spec_kwargs, _blank_field: "   "})
            raise AssertionError(f"expected ValidationError for blank Specification.{_blank_field}")
        except ValidationError:
            pass

    # Specification.assumptions/out_of_scope: real PresenceList fields -- present/absent both
    # validate, and a bare list still coerces (legacy sidecars/model output).
    _spec_present = Specification(
        title="T", summary="S",
        assumptions=PresenceList(status="present", values=["assume X"]),
        out_of_scope=["Y is out of scope"],  # legacy bare-list coercion
    )
    assert _spec_present.assumptions.values == ["assume X"]
    assert _spec_present.out_of_scope.status == "present"
    assert _spec_present.out_of_scope.values == ["Y is out of scope"]
    try:
        Specification(title="T", summary="S", assumptions=[], out_of_scope=[])
        # A bare empty list legacy-coerces to status="absent" with a synthesized reason -- this
        # must NOT raise, unlike an explicit PresenceList(status="absent") with no reason.
    except ValidationError:
        raise AssertionError("expected a bare empty list to legacy-coerce, not raise")

    # PlanStep.ac_ids: the model_validator(mode="after") enforcing "empty only valid when
    # kind='infrastructure'" -- both branches.
    assert PlanStep(id="PS-1", description="wire CI", ac_ids=[], kind="infrastructure").ac_ids == []
    # infrastructure steps MAY still cite ac_ids (permitted, never required).
    assert PlanStep(id="PS-1", description="x", ac_ids=["US-0001.1"], kind="infrastructure").ac_ids == ["US-0001.1"]
    try:
        PlanStep(id="PS-1", description="build it", ac_ids=[], kind="feature")
        raise AssertionError("expected ValidationError for empty ac_ids on a non-infrastructure step")
    except ValidationError:
        pass
    # kind defaults to 'feature' -- the default-kind path must reject empty ac_ids too.
    try:
        PlanStep(id="PS-1", description="build it", ac_ids=[])
        raise AssertionError("expected ValidationError for empty ac_ids with default kind")
    except ValidationError:
        pass

    # DiagramPresence/WireframePresence: same present/absent/legacy-coercion contract as
    # PresenceList, but values are structured PlanDiagram/Wireframe objects.
    _diagram = PlanDiagram(name="core-er", kind="er", mermaid_source="erDiagram\n  A ||--o{ B : has")
    _wireframe = Wireframe(screen="login", html_source="<html><body><div>Login</div></body></html>")

    present_diagrams = DiagramPresence(status="present", values=[_diagram])
    assert present_diagrams.values == [_diagram]
    absent_diagrams = DiagramPresence(status="absent", reason="trivial change, no diagram needed")
    assert absent_diagrams.values == []

    coerced_diagrams = DiagramPresence.model_validate([_diagram.model_dump()])
    assert coerced_diagrams.status == "present" and coerced_diagrams.values == [_diagram]
    for _legacy_absent in ([], None):
        _coerced = DiagramPresence.model_validate(_legacy_absent)
        assert _coerced.status == "absent"
        assert _coerced.values == []
        assert _coerced.reason == "legacy sidecar, pre-typed-absence"
    try:
        DiagramPresence(status="present", values=[])
        raise AssertionError("expected ValidationError for present with empty values")
    except ValidationError:
        pass
    try:
        DiagramPresence(status="absent", values=[_diagram])
        raise AssertionError("expected ValidationError for absent with non-empty values")
    except ValidationError:
        pass
    try:
        DiagramPresence(status="absent")
        raise AssertionError("expected ValidationError for absent with blank reason")
    except ValidationError:
        pass

    present_wireframes = WireframePresence(status="present", values=[_wireframe])
    assert present_wireframes.values == [_wireframe]
    absent_wireframes = WireframePresence(status="absent", reason="no UI work in this plan")
    assert absent_wireframes.values == []

    coerced_wireframes = WireframePresence.model_validate([_wireframe.model_dump()])
    assert coerced_wireframes.status == "present" and coerced_wireframes.values == [_wireframe]
    for _legacy_absent in ([], None):
        _coerced = WireframePresence.model_validate(_legacy_absent)
        assert _coerced.status == "absent"
        assert _coerced.values == []
        assert _coerced.reason == "legacy sidecar, pre-typed-absence"
    try:
        WireframePresence(status="present", values=[])
        raise AssertionError("expected ValidationError for present with empty values")
    except ValidationError:
        pass
    try:
        WireframePresence(status="absent", values=[_wireframe])
        raise AssertionError("expected ValidationError for absent with non-empty values")
    except ValidationError:
        pass
    try:
        WireframePresence(status="absent")
        raise AssertionError("expected ValidationError for absent with blank reason")
    except ValidationError:
        pass

    # ImplementationPlan.risk_notes/diagrams/wireframes: a fully-populated, present-everywhere
    # instance round-trips, and an empty-everywhere (absent+reason) instance validates too.
    _plan_present = ImplementationPlan(
        overview="Add password reset.",
        plan_steps=[PlanStep(id="PS-1", description="build it", ac_ids=["US-0001.1"])],
        risk_notes=PresenceList(status="present", values=["email deliverability is unverified"]),
        diagrams=DiagramPresence(status="present", values=[_diagram]),
        wireframes=WireframePresence(status="present", values=[_wireframe]),
    )
    assert _plan_present.risk_notes.values == ["email deliverability is unverified"]
    assert _plan_present.diagrams.values == [_diagram]
    assert _plan_present.wireframes.values == [_wireframe]
    _reloaded_plan = ImplementationPlan.model_validate_json(_plan_present.model_dump_json())
    assert _reloaded_plan == _plan_present

    _plan_absent = ImplementationPlan(
        overview="Trivial copy fix.",
        plan_steps=[PlanStep(id="PS-1", description="fix copy", ac_ids=[], kind="infrastructure")],
        risk_notes=PresenceList(status="absent", reason="no risks identified"),
        diagrams=DiagramPresence(status="absent", reason="trivial change, no diagram needed"),
        wireframes=WireframePresence(status="absent", reason="no UI work in this plan"),
    )
    assert _plan_absent.diagrams.status == "absent"

    # scaffold_provided_criteria: optional on the plan and on steps.json. A plan without it (every
    # legacy plan) validates as empty; listed entries round-trip; a blank reason is rejected.
    assert _plan_present.scaffold_provided_criteria == [] and StepsFile().scaffold_provided_criteria == []
    _legacy_plan = ImplementationPlan.model_validate({
        "overview": "x", "plan_steps": [], "risk_notes": ["legacy bare list"], "diagrams": [], "wireframes": None,
    })
    assert _legacy_plan.scaffold_provided_criteria == [] and _legacy_plan.risk_notes.values == ["legacy bare list"]
    _with_provided = ImplementationPlan.model_validate({
        **_plan_absent.model_dump(),
        "scaffold_provided_criteria": [{"ac_id": "US-0004.3", "reason": "the stack's scaffold wires sign-in"}],
    })
    assert _with_provided.scaffold_provided_criteria[0].ac_id == "US-0004.3"
    assert ImplementationPlan.model_validate_json(_with_provided.model_dump_json()) == _with_provided
    assert StepsFile.model_validate(
        {"plan_steps": [], "scaffold_provided_criteria": [{"ac_id": "US-0004.3", "reason": "r"}]}
    ).scaffold_provided_criteria[0].reason == "r"
    try:
        ScaffoldProvidedCriterion(ac_id="US-0004.3", reason="  ")
        raise AssertionError("a scaffold-provided criterion must say why")
    except ValidationError:
        pass
    assert scaffold_provided_ids(_with_provided.model_dump()) == frozenset({"US-0004.3"})
    for _malformed in (None, [], {}, {"scaffold_provided_criteria": "US-0004.3"},
                       {"scaffold_provided_criteria": [7, {"ac_id": 3}, {"reason": "r"}]}):
        assert scaffold_provided_ids(_malformed) == frozenset(), _malformed

    # SpecificationAuditResponse/PlanAuditResponse.audit_findings: now a real PresenceList, not a
    # bare list[str] -- present/absent both validate. File-based-editing plan: both responses are
    # metadata-only now (story_changes/step_changes touchpoints, never the full content).
    spec_audit_clean = SpecificationAuditResponse(
        story_changes=[], audit_findings=PresenceList(status="absent", reason="no gaps found"),
    )
    assert spec_audit_clean.audit_findings.values == []
    spec_audit_findings = SpecificationAuditResponse(
        story_changes=[
            SpecificationChangeTouchpoint(
                ref="US-0001.1", kind="acceptance_criterion", change="revised", summary="tightened wording"
            )
        ],
        audit_findings=PresenceList(status="present", values=["AC US-0001.1 was untestable as written"]),
    )
    assert spec_audit_findings.audit_findings.status == "present"

    plan_audit_clean = PlanAuditResponse(
        overview="x", risk_notes=PresenceList(status="absent", reason="none"),
        step_changes=[], diagrams_reviewed=[], wireframes_reviewed=[],
        audit_findings=PresenceList(status="absent", reason="no gaps found"),
    )
    assert plan_audit_clean.audit_findings.values == []
    # Legacy bare-list audit_findings must still coerce (older sidecars/model output).
    plan_audit_legacy = PlanAuditResponse.model_validate(
        {
            "overview": "x", "risk_notes": {"status": "absent", "reason": "none"},
            "step_changes": [], "audit_findings": ["fixed a missing AC citation"],
        }
    )
    assert plan_audit_legacy.audit_findings.status == "present"
    assert plan_audit_legacy.audit_findings.values == ["fixed a missing AC citation"]

    # advisory_findings (audit convergence): optional and non-blocking on both audit schemas here
    # (schemas_codegen.py's self-check covers the other two) -- see check_advisory_findings_contract.
    check_advisory_findings_contract(SpecificationAuditResponse, {"story_changes": [], "audit_findings": []})
    check_advisory_findings_contract(
        PlanAuditResponse, {"overview": "x", "risk_notes": [], "step_changes": [], "audit_findings": []}
    )

    # Task 13a: SPECIFICATION_DRAFT_EXAMPLE/SPECIFICATION_AUDIT_EXAMPLE/PLAN_DRAFT_EXAMPLE/
    # PLAN_AUDIT_EXAMPLE -- same generic round-trip proof TECH_STACK_DRAFT_EXAMPLE already uses
    # above, via structured_output.assert_example_matches_schema (the reusable version Task 6
    # built for exactly this).
    from .structured_output import assert_example_matches_schema

    assert_example_matches_schema(SPECIFICATION_DRAFT_EXAMPLE, SpecificationDraftResponse)
    assert_example_matches_schema(SPECIFICATION_AUDIT_EXAMPLE, SpecificationAuditResponse)
    assert_example_matches_schema(PLAN_DRAFT_EXAMPLE, PlanDraftResponse)
    assert_example_matches_schema(PLAN_AUDIT_EXAMPLE, PlanAuditResponse)

    # "Validates" alone doesn't prove the CURRENT typed shape -- PresenceList's own before-
    # validator would silently coerce a stale bare-list example back into today's shape. Confirm
    # every PresenceList-wrapped field actually dumps a real "status" key, same proof already used
    # for TechStack above. File-based-editing plan: SPECIFICATION_FILE_EXAMPLE/PLAN_FILE_EXAMPLE
    # are the worked examples of the FILE's shape now -- the *_DRAFT_EXAMPLE responses no longer
    # carry this content at all (metadata-only), so these checks moved to the file examples.
    _spec_dumped = json.loads(SPECIFICATION_FILE_EXAMPLE.model_dump_json())
    assert "status" in _spec_dumped["assumptions"], "SPECIFICATION_FILE_EXAMPLE.assumptions missing 'status'"
    assert "status" in _spec_dumped["out_of_scope"], "SPECIFICATION_FILE_EXAMPLE.out_of_scope missing 'status'"
    _spec_audit_dumped = json.loads(SPECIFICATION_AUDIT_EXAMPLE.model_dump_json())
    assert "status" in _spec_audit_dumped["audit_findings"], "SPECIFICATION_AUDIT_EXAMPLE.audit_findings missing 'status'"

    _plan_dumped = json.loads(PLAN_FILE_EXAMPLE.model_dump_json())
    for _plan_field in ("risk_notes", "diagrams", "wireframes"):
        assert "status" in _plan_dumped[_plan_field], f"PLAN_FILE_EXAMPLE.{_plan_field} missing 'status'"
    _plan_audit_dumped = json.loads(PLAN_AUDIT_EXAMPLE.model_dump_json())
    assert "status" in _plan_audit_dumped["audit_findings"], "PLAN_AUDIT_EXAMPLE.audit_findings missing 'status'"

    # bug_affected_ac_ids (Part 5) + PlanDiagram.ac_ids/ImplementationPlan retired-lists (Part 2
    # sect. 6) round-trip through the FILE examples.
    assert SPECIFICATION_FILE_EXAMPLE.bug_affected_ac_ids == []
    # story_decisions (2026-10-02): the seeded, undecided rows must validate -- rejecting a null
    # decision is gates/ledger_sync_checks.check_story_decisions' job, not the schema's.
    _seeded = Specification.model_validate(
        {**_spec_dumped, "story_decisions": [{"us_id": "US-0001", "decision": None}]}
    )
    assert _seeded.story_decisions[0].decision is None and _seeded.story_decisions[0].reason == ""
    assert Specification.model_validate(_spec_dumped).story_decisions == [], "absent on a first ticket"
    # Phase 3: a decision may cite this round's PRD changes; changes no story covers are explained.
    _linked = Specification.model_validate({
        **_spec_dumped,
        "story_decisions": [{"us_id": "US-0001", "decision": "retired", "reason": "r", "prd_change_ids": ["PC-1"]}],
        "prd_changes_without_story": [{"change_id": "PC-2", "reason": "the spec never had it"}],
    })
    assert _linked.story_decisions[0].prd_change_ids == ["PC-1"]
    assert _linked.prd_changes_without_story[0].change_id == "PC-2"
    assert _seeded.story_decisions[0].prd_change_ids == [] and _seeded.prd_changes_without_story == []
    # A bug reopen leaves the wording alone but still modifies its story (story_delta) -- say so,
    # or every reopen-only bug ticket fails a lap declaring "unchanged".
    assert "bug_affected_ac_ids" in (StoryDecision.model_fields["decision"].description or "")
    assert "story_changes" not in SpecificationDraftResponse.model_fields, (
        "the draft's per-turn story_changes duplicated story_decisions in the file -- dropped"
    )
    assert "story_changes" in SpecificationAuditResponse.model_fields, (
        "kept on the audit: it is the audit's only place to report gaps it fixed"
    )
    assert PLAN_FILE_EXAMPLE.retired_wireframe_screens == [] and PLAN_FILE_EXAMPLE.retired_diagram_names == []
    _user_flow_diagram = PLAN_FILE_EXAMPLE.diagrams.values[0]
    assert _user_flow_diagram.kind == "user_flow" and _user_flow_diagram.ac_ids == ["US-0001.1"]

    # New metadata-only touchpoint/review-record types round-trip cleanly.
    assert_example_matches_schema(
        SpecificationChangeTouchpoint(ref="US-0001", kind="user_story", change="added", summary="x"),
        SpecificationChangeTouchpoint,
    )
    assert_example_matches_schema(PlanChangeTouchpoint(ref="PS-1", change="added", summary="x"), PlanChangeTouchpoint)
    assert_example_matches_schema(
        DiagramReviewRecord(name="d", action="confirmed_current", reason="x"), DiagramReviewRecord
    )
    assert_example_matches_schema(
        WireframeReviewRecord(screen="s", action="confirmed_current", reason="x"), WireframeReviewRecord
    )
    assert_example_matches_schema(PlanDiagramRef(name="d", kind="er"), PlanDiagramRef)
    assert_example_matches_schema(PlanWireframeRef(screen="s"), PlanWireframeRef)

    # Story access (Auth Phase 2, P16): optional, so every pre-Phase-2 specification still validates.
    _untagged = UserStory(id="s", title="t", narrative="n")
    assert (_untagged.access, _untagged.roles) == (None, [])
    _tagged = UserStory(id="s", title="t", narrative="n", access="roles", roles=["Admin"])
    assert (_tagged.access, _tagged.roles) == ("roles", ["Admin"])
    try:
        UserStory(id="s", title="t", narrative="n", access="admin")
        raise AssertionError("an access outside the four tags must be rejected")
    except ValidationError:
        pass
    assert STORY_ACCESS == ("anonymous", "signed_in", "roles", "no_route")
    # None inside the Literal (B1): a plain enum the sandbox walker checks, no anyOf it would skip.
    _access_prop = HOOK_SCHEMAS["specification"].model_json_schema()["$defs"]["UserStory"]["properties"]["access"]
    assert "anyOf" not in _access_prop and _access_prop["enum"] == [*STORY_ACCESS, None], _access_prop

    # export_hook_schemas/write_hook_schemas drift guard: the files actually checked into
    # sandbox-image/hooks/schemas/ (what check-plan-schema-stop.mjs validates a real sandbox
    # turn's steps.json/manifest.json against) must be byte-for-byte what StepsFile/ManifestFile
    # produce RIGHT NOW. A PlanStep/PlanDiagramRef/PlanWireframeRef field changing without
    # re-running `--export-hook-schemas` would otherwise silently leave the sandbox validating
    # against a stale shape -- exactly the "two independently-written copies of the same truth"
    # failure mode this whole module's docstring on HOOK_SCHEMAS warns against, just one level up
    # (checked-in file vs. live model, rather than JS field list vs. Python model).
    import os

    _repo_agent_dir = os.path.dirname(os.path.dirname(__file__))
    for _stem, _schema in export_hook_schemas().items():
        _checked_in_path = os.path.join(_repo_agent_dir, HOOK_SCHEMAS_DIR, f"{_stem}.schema.json")
        with open(_checked_in_path, encoding="utf-8") as _f:
            _checked_in = _f.read()
        _fresh = json.dumps(_schema, indent=2, sort_keys=True) + "\n"
        assert _checked_in == _fresh, (
            f"{_checked_in_path} is stale -- re-run `cd agent && python -m src.schemas "
            "--export-hook-schemas` and commit the result"
        )

    print("schemas self-check: all assertions passed")
