"""Deterministic enforcement that a stage actually invoked the skills its prompt requires.

Why this exists: naming a skill in a prompt is a request, not a guarantee. Several stages here are
built around a specific methodology (test-driven-development's RED-before-GREEN for ac-to-tests,
writing-plans for the plan another agent must execute, receiving-code-review for the audits), and
a stage that silently skips it produces work that looks plausible and isn't. That failure is
invisible in the output -- which is exactly the class of bug that made this pipeline's earlier
failures so expensive to find.

Evidence, not self-report: the model also reports `StageReport.skills_invoked`, but that field is
telemetry. A model that skipped a skill will cheerfully claim it used one. The authority here is
`invoked_skills()` below, which calls `get_session_id()` then `read_skill_invocations()` through
the `chat_model` provider dispatch -- and those mean different things per provider. Claude's
implementation reads that session's own real CLI transcript inside the sandbox
(~/.claude/projects/.../<session-id>.jsonl) and actually works. Copilot's implementation
unconditionally returns None: the old SDK-server session log this gate used to read
(~/.copilot/session-state/<session-id>/events.jsonl, written by a persistent `copilot --server`
process) was retired along with that process, and no CLI-exec equivalent exists yet -- so under
the Copilot provider this gate cannot verify anything today. That is the fail-open contract below
doing its job, not an oversight -- and it is WHY the deployment default flipped to Claude
(user decision 2026-08-24, Phase E audit M-3): the default posture should be the provider whose
gate actually enforces.

Fails OPEN when it cannot verify (no sandbox, no session id, unreadable log): an infrastructure
gap must not masquerade as a methodology violation. It only fails CLOSED on positive evidence that
a required skill is absent from a log it could actually read.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from .. import config as workflow_config
from ..chat_model import get_session_id, read_skill_invocations, role_matches
from ..claude_chat_model import normalize_skill_name, required_skills
from ..sandbox.provider import SandboxProvider

logger = logging.getLogger(__name__)


# Required-name prefixes beyond a plain Skill invocation. "agent:<name>" is a Task-tool subagent
# launch (see claude_chat_model.read_skill_invocations' naming scheme). Plugin slash commands need
# NO prefix: the CLI unifies commands into the Skill tool, so they arrive as plain skill names.
_KNOWN_PREFIXES = ("agent:",)

# A required name whose OWN SKILL.md body is nothing but a redirect to a second skill -- so
# invoking either one is genuine evidence the methodology ran. `grill-me`'s entire body (mattpocock
# pack) is the literal instruction "Call the Skill tool with 'grilling'"; a model that recognizes
# the redirect and calls `grilling` directly did the real interview, it just skipped the pointless
# first hop. Observed live 2026-09-15: specification stage REDRAFT 1/3 fired solely because
# `grilling` appeared in the transcript without the literal string `grill-me` -- punishing the
# model for reaching the substance without the ceremony. Same reasoning _requirement_phrase already
# applies to "agent:x" (bare vs. plugin-qualified) -- two spellings of one real action.
_SKILL_ALIASES: dict[str, frozenset[str]] = {
    "grill-me": frozenset({"grill-me", "grilling"}),
}


def _satisfies(required_name: str, invoked: list[str]) -> bool:
    """Whether the invoked names include the required one or one of its aliases."""
    return any(name in invoked for name in _SKILL_ALIASES.get(required_name, frozenset({required_name})))


def _requirement_phrase(name: str) -> str:
    """How to tell the model to satisfy one required entry, matched to its invocation kind."""
    if name.startswith("agent:"):
        bare = name.removeprefix("agent:")
        # Name BOTH spellings. A plugin-provided agent registers under a plugin-qualified
        # subagent_type ("code-simplifier:code-simplifier"), and the CLI rejects the bare name
        # outright: `Agent type 'code-simplifier' not found. Available agents: claude,
        # code-simplifier:code-simplifier, Explore, general-purpose, ...`. Telling the model to
        # launch the bare name sent it down a dead end -- observed live (run 026dee4f, remediation):
        # it tried `code-simplifier`, got not-found, fell back to `general-purpose`, and burned all
        # three laps failing the same requirement. Both spellings satisfy the gate, because
        # claude_chat_model.normalize_skill_name already rsplits the plugin prefix off the evidence.
        return (
            f"launch the `{bare}` agent with your Agent/Task (subagent) tool -- if that "
            f"subagent_type is reported as not found, it is plugin-provided and registers under "
            f"the qualified name `{bare}:{bare}`, so launch that instead (either spelling counts, "
            f"but a DIFFERENT agent such as general-purpose does not)"
        )
    return f"invoke `{name}` with your Skill tool"


@dataclass(frozen=True)
class SkillCheckOutcome:
    """The skill check's verdict for a turn: whether it passed, what was required, invoked and missing, and
    whether any log could be read."""
    passed: bool
    required: list[str]
    invoked: list[str]
    missing: list[str]
    verified: bool  # False when the log could not be read at all (fail-open path)


async def invoked_skills(
    provider: SandboxProvider | None, thread_id: str, stage: str, role: str = "draft", *, chat_provider: str
) -> list[str] | None:
    """Skill names this stage's own session invoked, or None if unverifiable.

    `provider` may be None (no sandbox registered for this thread) -- that is just another
    unverifiable case, same None as a missing session id, so skills_record can run on every path
    and still always emit a record (the provider-evidence requirement, 2026-08-24).

    `chat_provider` (required, keyword-only, no default -- Ruling 4,
    docs/superpowers/plans/part-4-org-settings-tasks.md) is this THREAD's own pinned
    "claude"/"copilot" provider, threaded in from the caller -- not resolved in here, and not to be
    confused with `provider` above (the pre-existing SandboxProvider connection object). Required
    because get_session_id/read_skill_invocations dispatch on it now: this function is not itself a
    graph node, but it operates on one specific thread's session, which has its own pinned
    provider, so it is not exempt from threading that value through just because it isn't a graph
    node (this was a real gap in this plan's own first draft, corrected as part of Ruling 4).

    Investigated 2026-09-18 (income-investor runs e865062d/c9c293ea) across two live occurrences
    before the actual root cause surfaced: a real draft turn's transcript had every required
    skill invoked correctly (confirmed by reading the raw JSONL directly out of the still-running
    container), yet the persisted `stage["skills"]` record came back with `invoked: []`, and
    check_required_skills' FAILED SHUT fired every single lap, unconditionally. The two warnings
    below were added while still narrowing it down (a `provider is None`/no-sandbox theory, then
    a "session id evicted mid-run" theory) -- both are harmless, correctly-scoped diagnostics that
    stayed in place, but neither was the actual cause. The real bug: `role` here was being called
    with the bare "draft"/"audit" labels (`_ROLES_CHECKED`), while `get_chat_model_for_thread`'s
    real callers (graph.py's make_draft_node/make_audit_node) construct their ChatModel with a
    per-lap-SUFFIXED role string (`draft-<run_id>-<cycle>`, chat_model.lap_role) specifically so `--resume` never
    replays a prior lap's whole transcript into the next one. `get_session_id`'s lookup key never
    matched the cache's write key -- not intermittently, unconditionally, on every stage with a
    draft/audit split, every lap, every run. Fixed at the caller: graph.py's `_lap_role_keys` is
    the one shared definition of this string now, threaded into every real call site
    (`_stage_skills_evidence`, verify_node's `check_required_skills` call, and the two ChatModel
    constructions themselves) so this can't drift apart again. Both warnings below are kept
    (cheap, still correctly scoped to genuine anomalies) even though neither one is what actually
    explained this incident.
    """
    if provider is None:
        logger.warning(
            "invoked_skills: no sandbox registered for thread_id=%s (stage=%s, role=%s) -- "
            "cannot verify %s skills; recorded as unreadable rather than not-invoked",
            thread_id, stage, role, chat_provider,
        )
        return None
    session_id = get_session_id(thread_id, stage, role, provider=chat_provider)
    if not session_id:
        # role="audit"/"audit-..." hitting this is ROUTINE and expected (skills_record checks
        # both roles unconditionally on every draft-node call, including the very first one,
        # before any audit session exists yet) -- only warn for the draft role, which should
        # always have JUST run by the time anything calls this. `role` is either the bare "draft"
        # (this module's own self-check fixtures) or a real "draft-{run_id}-{cycle}" key (every
        # production call, post-fix) -- role_matches recognizes both (2026-09-19: this file's own
        # hand-written `role == "draft" or role.startswith("draft-")` was the ORIGINAL copy of
        # this check; claude_chat_model.py's/copilot_chat_model.py's _required_skills_env_prefix
        # each independently re-wrote it slightly wrong -- routed through the shared recognizer now
        # so a fourth hand-written copy can't drift the same way).
        if role_matches(role, "draft"):
            logger.warning(
                "invoked_skills: no cached session id for thread_id=%s (stage=%s, role=%s) -- "
                "a draft session should exist by now; cannot verify %s skills",
                thread_id, stage, role, chat_provider,
            )
        return None
    return await read_skill_invocations(provider, thread_id, session_id, active_provider=chat_provider)


# Roles whose sessions count towards a stage's required skills. A stage runs a DRAFT session and,
# where it has an audit pass, a separate AUDIT session -- and several required skills belong to the
# audit by nature: `requesting-code-review` and `verification-before-completion` are what a review
# pass invokes, not what a first draft does. Checking only the draft therefore reported a skill
# missing that had genuinely been used in the other session. Observed live: minimal-code-to-green's
# draft invoked seven skills while `verification-before-completion` was reported missing, and real
# runs do create `plan:audit` and `minimal-code-to-green:audit` sessions.
_ROLES_CHECKED = ("draft", "audit")


# The distinction (Claude readable, Copilot not) is what lets an unreadable log fail SHUT where a
# log was expected, without making every Copilot run unpassable. Delegates to chat_model.py's
# shared predicate (file-based-editing plan follow-up: gates/diagram_gate.py's own
# transcript-verified check -- read_full_file_reads -- needs the identical policy, so this used to
# be a gate-local copy that could silently drift from the one below; now there is exactly one).
def _provider_can_verify_transcripts(chat_provider: str) -> bool:
    """Whether this chat provider's transcripts can be read (delegates to chat_model)."""
    from ..chat_model import provider_can_verify_transcripts

    return provider_can_verify_transcripts(chat_provider)


async def check_required_skills(
    provider: SandboxProvider | None,
    thread_id: str,
    stage: str,
    roles: tuple[str, ...] = _ROLES_CHECKED,
    *,
    chat_provider: str,
    prior_invoked: list[str] | None = None,
) -> SkillCheckOutcome:
    """Union of every checked role's `skill.invoked` events for this stage.

    `roles` (default `_ROLES_CHECKED`, the bare "draft"/"audit" labels): real callers (graph.py's
    verify_node) MUST pass the actual per-lap session-cache keys instead -- see
    `graph._lap_role_keys`'s own docstring for the 2026-09-18 incident where relying on this
    default made every FAILED SHUT unconditional, on every lap, of every stage. The default
    exists only for this module's own self-check, which fakes sessions keyed by the bare labels.

    `chat_provider` (required, keyword-only, no default -- Ruling 4): this thread's own pinned
    provider, threaded straight through to invoked_skills -- see that function's own docstring.

    `prior_invoked` is the stage's previously PERSISTED invoked list (stage["skills"]["invoked"],
    passed in by make_verify_node). It exists because a failed skill check closes the draft
    session (make_verify_node's reset), and the fresh session's transcript no longer contains what
    lap 1 genuinely invoked -- without this union, one missed skill retroactively "un-invokes"
    every other requirement and the redraft must re-run all of them or fail again (2026-08-24 plan
    audit, session-reset amplification). The persisted list is itself transcript evidence from an
    earlier lap, never self-report, so unioning it keeps the "evidence, not self-report" contract.

    `verified` stays False only when NO role produced a readable log: one absent session (a stage
    with no audit pass) alongside one readable session is a complete answer, not an unverifiable one.
    """
    required = required_skills(stage, chat_provider)
    if not required:
        return SkillCheckOutcome(passed=True, required=[], invoked=[], missing=[], verified=True)

    invoked: list[str] = [s for s in (prior_invoked or []) if isinstance(s, str)]
    any_readable = await _union_invoked(provider, thread_id, stage, roles, chat_provider, invoked)

    if not any_readable:
        return _unreadable_outcome(stage, chat_provider, required, invoked)

    missing = [skill for skill in required if not _satisfies(skill, invoked)]
    if missing:
        logger.info("skill gate: stage=%s missing required skills %s (invoked across %s: %s)",
                    stage, missing, list(roles), invoked)
    return SkillCheckOutcome(passed=not missing, required=required, invoked=invoked, missing=missing, verified=True)


def _unreadable_outcome(stage: str, chat_provider: str, required: list[str], invoked: list[str]) -> SkillCheckOutcome:
    """The outcome when no role's session log could be read: fail shut on what is still unproven where
    the provider can produce a readable log, fail open (logged) where it never can."""
    # Was logger.info. Under the Copilot provider this fires for every
    # skill-checked stage, every run, permanently (read_skill_invocations() unconditionally
    # returns None there -- see its own docstring) -- a silent, PERMANENT non-enforcement, not
    # a transient hiccup, and info buried it. Nothing here distinguishes that from a
    # genuinely one-off "couldn't read this one session's log" case (e.g. Claude, if its
    # transcript-path assumption ever drifts against a real container) -- both land in this
    # same branch with identical information -- so the bump applies uniformly rather than
    # guessing which one happened.
    # invoked keeps whatever prior_invoked carried, on BOTH branches below: "cannot verify THIS
    # lap" never means "prior transcript evidence stopped existing" -- returning [] made the
    # verification report and feedback contradict the persisted record (2026-08-24 audit).
    #
    # FAIL SHUT where verification is actually possible (user directive, 2026-08-25: a required
    # agent "must always be launched"). On such a provider an unreadable log is a real anomaly,
    # and waving the stage through was indistinguishable from a clean run -- the only trace was
    # a `verified: false` in state.json that nothing surfaced. A stage that cannot prove it did
    # the work now gets rejected and redrafts, same as one that provably skipped it.
    if _provider_can_verify_transcripts(chat_provider):
        # Only what is still UNPROVEN fails. `invoked` already carries prior_invoked -- itself
        # transcript evidence from an earlier lap, kept because the session reset a miss
        # triggers wipes the live transcript. Discarding it would re-break the session-reset
        # amplification this union exists to prevent (2026-08-24 audit): one unreadable log
        # would retroactively "un-invoke" everything earlier laps genuinely proved. So a
        # requirement already substantiated stays substantiated; only the rest fails shut.
        unproven = [skill for skill in required if not _satisfies(skill, invoked)]
        if unproven:
            logger.error(
                "skill gate: stage=%s FAILED SHUT -- provider %r should produce a readable "
                "session log but none could be read, so %s cannot be proven; treating as "
                "not-invoked rather than waving the stage through",
                stage, chat_provider, unproven,
            )
            return SkillCheckOutcome(
                passed=False, required=required, invoked=invoked, missing=unproven, verified=False
            )
        logger.warning(
            "skill gate: stage=%s log unreadable, but every required skill %s is already "
            "substantiated by earlier-lap transcript evidence -- passing on that evidence",
            stage, required,
        )
        return SkillCheckOutcome(
            passed=True, required=required, invoked=invoked, missing=[], verified=False
        )
    # Copilot has NO transcript to read -- read_skill_invocations there is documented as
    # "currently always None", a capability gap rather than an anomaly. Failing shut would make
    # every skill-checked stage of every Copilot run unpassable, so that provider keeps the
    # documented fail-open. Logged at error (not warning) because it is permanent, silent
    # non-enforcement, and should read as a standing capability gap in any run that hits it.
    logger.error(
        "skill gate: stage=%s NOT ENFORCED -- provider %r cannot produce a readable session log "
        "at all, so required skills %s are unverifiable and the stage is passing unchecked",
        stage, chat_provider, required,
    )
    return SkillCheckOutcome(passed=True, required=required, invoked=invoked, missing=[], verified=False)


async def _union_invoked(
    provider: SandboxProvider | None, thread_id: str, stage: str, roles: tuple[str, ...], chat_provider: str,
    invoked: list[str],
) -> bool:
    """Appends each role's transcript-evidenced skills to `invoked` (once each, in order); whether any
    role's session log was readable."""
    any_readable = False
    for role in roles:
        role_skills = await invoked_skills(provider, thread_id, stage, role, chat_provider=chat_provider)
        if role_skills is None:
            continue
        any_readable = True
        for skill in role_skills:
            if skill not in invoked:
                invoked.append(skill)
    return any_readable


async def skills_record(
    provider: SandboxProvider | None,
    thread_id: str,
    stage: str,
    self_reported: list[str] | None = None,
    roles: tuple[str, ...] = _ROLES_CHECKED,
    *,
    chat_provider: str,
    prior_invoked: list[str] | None = None,
) -> dict[str, Any]:
    """The stage's skill evidence, for persistence into state.json -- on the PASS path too.

    `roles` (default `_ROLES_CHECKED`, the bare "draft"/"audit" labels): the session-cache role
    KEYS to actually look up. graph.py's real draft/audit ChatModel construction never uses those
    bare labels -- see `_lap_role_keys`'s own docstring for the 2026-09-18 incident this default
    would silently reproduce for any caller that forgets to pass the real per-lap keys.

    Previously only failures stored anything (the pass path returned early), so a healthy run left no
    trace that any skill had been used and `grep skill_gate` on a green log returned nothing. That is
    the whole reason "we force GHCP to report skills" looked unimplemented.

    `chat_provider` (required, keyword-only, no default -- Ruling 4): this thread's own pinned
    provider, threaded straight through to invoked_skills -- see that function's own docstring. It
    is ALSO persisted into the record itself (`provider` key, user requirement 2026-08-24): every
    stage's evidence must say which coding-agent provider produced it, not leave that to be
    reconstructed from run-level state later. `provider` (the SandboxProvider) may be None -- the
    record then persists as unverified but still carries the provider name.

    `prior_invoked` is the stage's PREVIOUS persisted record's `invoked` list, unioned in (and
    reflected in `missing`/`unsubstantiated`). Load-bearing, not telemetry polish (2026-08-24
    audit HIGH finding): a failed skill check closes the draft session, and the redraft's fresh
    transcript no longer contains lap 1's invocations -- without this union the draft node's own
    record overwrite destroys exactly the evidence make_verify_node's prior_invoked union was
    added to preserve, re-creating the lap-oscillation this whole mechanism exists to prevent.
    Prior entries are themselves transcript evidence from an earlier lap, never self-report.

    Self-reported names are normalized (claude_chat_model.normalize_skill_name) before comparison:
    a model that ran /code-review and honestly reports "/code-review" or
    "code-review:code-review" must not be flagged as fabricating just for the spelling. Claims
    that normalize to nothing (whitespace, a bare "/", a trailing-colon fragment) are dropped
    rather than kept as empty-string fabrication-signal noise.

    `unsubstantiated` is the interesting field: a skill the model CLAIMED but never invoked. The event
    log cannot be forged, so a non-empty list here is a fabrication signal of exactly the kind that
    has been this pipeline's most expensive failure mode. Recorded, not gated -- we should learn how
    often it fires before blocking on it.
    """
    required = required_skills(stage, chat_provider)
    invoked: list[str] = [s for s in (prior_invoked or []) if isinstance(s, str) and s]
    any_readable = await _union_invoked(provider, thread_id, stage, roles, chat_provider, invoked)
    claimed = [n for n in (normalize_skill_name(str(s)) for s in (self_reported or [])) if n]
    # An "agent:x" transcript entry substantiates a bare "x" claim too -- the self-report schemas
    # ask for skill names, not this gate's internal prefix vocabulary.
    invoked_bare = {name.split(":", 1)[-1] for name in invoked}
    return {
        "provider": chat_provider,
        "required": required,
        "invoked": invoked,
        "self_reported": claimed,
        "unsubstantiated": [s for s in claimed if s not in invoked and s not in invoked_bare],
        "missing": [s for s in required if not _satisfies(s, invoked)],
        # False means NO role produced a readable log. Kept distinct from `missing: []` on purpose:
        # "no evidence" must never read as "enforced".
        "verified": any_readable,
    }


def feedback_for(outcome: SkillCheckOutcome) -> str:
    """The redraft feedback for a failed skill check: what was not invoked, why it matters, how to invoke each
    missing one, and what was invoked."""
    actions = "; ".join(_requirement_phrase(name) for name in outcome.missing)
    return (
        f"You did not invoke {outcome.missing} this turn. This stage is built around "
        f"{'that methodology' if len(outcome.missing) == 1 else 'those methodologies'}, and the "
        "prompt requires it -- skipping it produces work that looks finished but skipped the "
        f"discipline it depends on. To satisfy the requirement: {actions}; follow what it says, "
        f"and redo this turn's work under it. (Actually invoked: {outcome.invoked or 'none'}.)"
    )


def _demo() -> None:
    """Self-check for the pure half; the log read itself needs a sandbox."""
    import asyncio

    ok = SkillCheckOutcome(passed=True, required=["a"], invoked=["a"], missing=[], verified=True)
    bad = SkillCheckOutcome(passed=False, required=["a", "b"], invoked=["a"], missing=["b"], verified=True)
    assert ok.passed and not bad.passed
    # grill-me's whole SKILL.md body is a redirect to grilling -- invoking grilling directly must
    # satisfy a grill-me requirement, not just a literal "grill-me" transcript entry.
    assert _satisfies("grill-me", ["grilling"])
    assert _satisfies("grill-me", ["grill-me"])
    assert not _satisfies("grill-me", ["brainstorming"])
    assert _satisfies("brainstorming", ["brainstorming"])  # unaliased names still require themselves
    assert "['b']" in feedback_for(bad)
    assert "a" in feedback_for(bad)  # names what WAS invoked, so the model can see the gap
    # Per-kind feedback wording: an agent requirement names the subagent tool, a skill the Skill tool.
    agent_bad = SkillCheckOutcome(
        passed=False, required=["agent:code-simplifier"], invoked=[], missing=["agent:code-simplifier"], verified=True
    )
    assert "subagent" in feedback_for(agent_bad)
    # The bare subagent_type is NOT launchable for a plugin-provided agent -- the CLI answers
    # "Agent type 'code-simplifier' not found. Available agents: ... code-simplifier:code-simplifier
    # ...". Feedback that names only the bare form walks the model into that dead end (observed
    # live: three laps burned, each falling back to general-purpose), so it must offer the
    # qualified spelling too. normalize_skill_name accepts either as evidence.
    # Fail-shut contract (user directive 2026-08-25): where a transcript is EXPECTED, an unreadable
    # one must reject the stage rather than wave it through -- an unverifiable run used to be
    # indistinguishable from a clean one. Copilot keeps the documented fail-open because its
    # read_skill_invocations is "currently always None": failing shut there would make every
    # skill-checked stage of every Copilot run permanently unpassable.
    _shut = asyncio.run(check_required_skills(None, "t", "remediation", chat_provider="claude"))
    assert not _shut.passed and _shut.missing and not _shut.verified, _shut
    _open = asyncio.run(check_required_skills(None, "t", "remediation", chat_provider="copilot"))
    assert _open.passed and not _open.verified, _open
    # Prior transcript evidence from an earlier lap must survive a fail-shut, never be erased.
    _prior = asyncio.run(
        check_required_skills(None, "t", "remediation", chat_provider="claude", prior_invoked=["security-review"])
    )
    assert "security-review" in _prior.invoked, _prior
    assert "code-simplifier:code-simplifier" in feedback_for(agent_bad), (
        "agent feedback must name the plugin-qualified subagent_type the CLI will actually accept"
    )
    assert "Skill tool" in feedback_for(bad)
    # Every stage that requires skills must name skills the vendored packs (or the CLI's own
    # bundled skills: code-review, security-review, simplify) actually ship. "agent:" entries name
    # subagents launched via the Task tool.
    known = {
        "brainstorming", "writing-plans", "test-driven-development", "executing-plans",
        "requesting-code-review", "receiving-code-review", "verification-before-completion",
        "finishing-a-development-branch", "systematic-debugging", "dispatching-parallel-agents",
        "subagent-driven-development", "ponytail", "code-review", "security-review", "simplify",
        "agent:code-simplifier", "frontend-design", "grill-me", "grill-with-docs",
    }
    for stage, skills in workflow_config.REQUIRED_SKILLS_BY_STAGE.items():
        for skill in skills:
            assert skill in known, f"{stage} requires unknown skill {skill!r}"
            if ":" in skill:
                assert skill.startswith(_KNOWN_PREFIXES), f"{stage} requires unknown prefix in {skill!r}"

    def _demo_rest() -> None:
        """skills_record must always carry the provider, even fully unverifiable (no sandbox at all) -- the
        always-present provider-evidence requirement (2026-08-24). The None provider short- circuits in
        invoked_skills, so no fake sandbox is needed here."""
        # skills_record must always carry the provider, even fully unverifiable (no sandbox at all) --
        # the always-present provider-evidence requirement (2026-08-24). The None provider short-
        # circuits in invoked_skills, so no fake sandbox is needed here.
        record = asyncio.run(skills_record(None, "thread-x", "plan", ["/writing-plans"], chat_provider="claude"))
        assert record["provider"] == "claude", f"provider missing from evidence record: {record}"
        assert record["verified"] is False and record["invoked"] == []
        assert record["self_reported"] == ["writing-plans"], f"self-report not normalized: {record}"

        # prior_invoked union: a lap-1 transcript's evidence survives the session reset a lap-2 miss
        # triggers -- required entries already substantiated must not come back as missing.
        outcome = asyncio.run(
            check_required_skills(None, "thread-x", "plan", chat_provider="claude", prior_invoked=["writing-plans"])
        )
        # No readable session (None provider) -- fail-open branch still wins over prior_invoked, and
        # the outcome keeps the prior evidence rather than reporting "invoked: none" against it.
        assert outcome.verified is False and outcome.passed is True
        assert outcome.invoked == ["writing-plans"], f"fail-open dropped prior evidence: {outcome}"
        # The same union inside skills_record: a redraft's fresh record must never shrink `invoked`
        # below what earlier laps proved (the 2026-08-24 audit's HIGH finding -- the draft node's
        # record overwrite used to destroy exactly the evidence the verify-node union depended on).
        record2 = asyncio.run(
            skills_record(None, "thread-x", "plan", chat_provider="claude", prior_invoked=["writing-plans"])
        )
        assert record2["invoked"] == ["writing-plans"] and record2["missing"] == [], f"prior union lost: {record2}"
        # A stage key that does not exist silently disables enforcement for it -- worse than a crash,
        # because everything still looks configured. Two stale keys ("exit", "adversarial-audit") got
        # in this way before this check existed.
        from ..graph import _STAGE_KEYS

        unknown_stages = [s for s in workflow_config.REQUIRED_SKILLS_BY_STAGE if s not in _STAGE_KEYS]
        assert not unknown_stages, f"REQUIRED_SKILLS_BY_STAGE names non-existent stages: {unknown_stages}"

        # This gate runs BEFORE deterministic_verify, so a stage with a required skill and no verify
        # laps turns one missed skill into an instant, unrecoverable run failure. metrics-exit was
        # exactly that: max_verify_cycles=0 (set when its deterministic_verify could only pass) plus a
        # required skill ended an otherwise-complete run on its last stage.
        from ..graph import _ALL_STAGE_SPECS

        caps = {spec.key: spec.max_verify_cycles() for spec in _ALL_STAGE_SPECS}
        no_retry = [
            stage
            for stage in workflow_config.REQUIRED_SKILLS_BY_STAGE
            if caps.get(stage, 0) < 1
        ]
        assert not no_retry, (
            f"stages require a skill but have no verify laps to correct a miss: {no_retry} "
            "-- give them max_verify_cycles >= 1 or drop the requirement"
        )
        print("skill_gate self-check: all assertions passed")
    _demo_rest()


if __name__ == "__main__":
    _demo()
