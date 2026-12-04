"""Adversarial-audit schemas, used by the adversarial-compliance stage.

The dedup-simplify and license-audit schemas that shared this module went with their node cluster:
duplication is now measured by repo_scan and gated by exit criterion 4 (exit_criteria.py), and licence
obligations surface as repo_scan `license` findings rather than a stage of their own.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, ValidationError

from .schemas import ClarifyingQuestion, NonBlankStr, PresenceContract, PresenceList

# --- adversarial-audit: adversarial audit -------------------------------------------------------------------


class DivergenceFinding(BaseModel):
    """One place the implementation diverges from the approved plan or an acceptance criterion, with severity,
    evidence and a proposed resolution."""
    id: str = Field(description="Your own placeholder id for this response (e.g. DIV-1).")
    severity: Literal["critical", "major", "minor", "informational"]
    plan_reference: str = Field(description="Which Plan Step or Acceptance Criterion this diverges from.")
    description: str
    evidence: list[str] = Field(default_factory=list, description="Concrete file/line/behavior evidence, not assertion.")
    proposed_resolution: str


class DivergenceFindingPresence(PresenceContract):
    """Typed-absence wrapper for `divergence_findings`, same shape/rules as `PresenceList`
    (schemas.py) but with `values: list[DivergenceFinding]` -- PresenceList's own `values` is fixed
    to `list[str]` (Task 1 deliberately avoided a `Generic[T]` wrapper), and a divergence finding
    is a structured object, not a string. A genuinely-clean audit states an explicit reason instead
    of an empty list that could equally mean "never checked".
    """

    status: Literal["present", "absent"]
    values: list[DivergenceFinding] = Field(default_factory=list)
    reason: str = ""


class AdversarialAuditReport(BaseModel):
    """The adversarial-compliance audit's report: a conformance summary, the divergence findings (or a reasoned
    absence) and the overall verdict."""
    plan_conformance_summary: NonBlankStr
    divergence_findings: DivergenceFindingPresence = Field(
        description="Divergences found, or an explicit absent+reason when the implementation "
        "conforms. Do NOT infer this from overall_verdict -- a 'conforms' verdict may still carry "
        "minor/informational findings; only wrap for typed-absence, never cross-validate against "
        "the verdict (see gates/adversarial_gate.py's own self-check, the `contradictory` case)."
    )
    unresolved_risk_notes: PresenceList = Field(
        description="Risks the audit flagged that remain open, or an explicit absent+reason when "
        "none -- a genuinely risk-free audit says so instead of returning an empty list."
    )
    overall_verdict: Literal["conforms", "minor_gaps", "major_gaps", "fails_to_conform"]


class AdversarialAuditDraftResponse(BaseModel):
    """The adversarial-audit turn's structured response: readiness, any clarifying questions, the report once
    ready, and the skills it invoked."""
    readiness: bool
    clarifying_questions: list[ClarifyingQuestion] = Field(default_factory=list)
    report: AdversarialAuditReport | None = Field(default=None)

    skills_invoked: list[str] = Field(
        default_factory=list,
        description="Exact names of skills you invoked with your `skill` tool this turn (a plugin "
        "slash command counts -- report its bare name, e.g. 'code-review'), plus any subagents you "
        "launched with your subagent (Agent/Task) tool, reported as 'agent:<name>'. Only what you ACTUALLY invoked. "
        "Cross-checked against the session's own recorded invocations -- a name you did not "
        "invoke shows up as an unsubstantiated claim. An empty list is a valid answer.",
    )


ADVERSARIAL_AUDIT_DRAFT_EXAMPLE: AdversarialAuditDraftResponse = AdversarialAuditDraftResponse(
    readiness=True,
    clarifying_questions=[],
    report=AdversarialAuditReport(
        plan_conformance_summary="Implementation matches Plan Steps PS-1 and PS-2; the "
        "reset-request and reset-confirm screens match their wireframes.",
        divergence_findings=DivergenceFindingPresence(
            status="present",
            values=[
                DivergenceFinding(
                    id="DIV-1",
                    severity="minor",
                    plan_reference="PS-2",
                    description="The reset-confirm screen omits the password-strength meter shown "
                    "in the wireframe.",
                    evidence=[
                        "src/auth/ResetConfirm.tsx:42 renders a plain <input> with no meter "
                        "component"
                    ],
                    proposed_resolution="Reuse the shared PasswordStrengthMeter component already "
                    "used by the signup flow.",
                )
            ],
        ),
        unresolved_risk_notes=PresenceList(
            status="absent", reason="No open risks beyond the noted minor divergence."
        ),
        overall_verdict="minor_gaps",
    ),
    skills_invoked=[],
)
"""Fully-populated example of the adversarial-compliance drafting node's structured output,
echoed into the draft prompt so the model sees a realistic instance of the current canonical
(typed-absence) shape. No separate audit pass for this stage -- it IS the audit leg for the
plan/code, and has no StageSpec.audit_response_schema of its own."""


if __name__ == "__main__":  # pragma: no cover -- `cd agent && uv run python -m src.schemas_audit`
    _finding = DivergenceFinding(
        id="DIV-1", severity="critical", plan_reference="US-0001.1",
        description="reset endpoint missing", proposed_resolution="add the route",
    )

    # DivergenceFindingPresence: present/absent round-trip.
    present = DivergenceFindingPresence(status="present", values=[_finding])
    assert present.values == [_finding]
    absent = DivergenceFindingPresence(status="absent", reason="no divergences found")
    assert absent.values == []

    # DivergenceFindingPresence: legacy bare-list/None coercion.
    coerced_present = DivergenceFindingPresence.model_validate([_finding.model_dump()])
    assert coerced_present.status == "present" and coerced_present.values == [_finding]
    for legacy_absent in ([], None):
        coerced = DivergenceFindingPresence.model_validate(legacy_absent)
        assert coerced.status == "absent"
        assert coerced.values == []
        assert coerced.reason == "legacy sidecar, pre-typed-absence"

    try:
        DivergenceFindingPresence(status="present", values=[])
        raise AssertionError("expected ValidationError for present with empty values")
    except ValidationError:
        pass
    try:
        DivergenceFindingPresence(status="absent", values=[_finding])
        raise AssertionError("expected ValidationError for absent with non-empty values")
    except ValidationError:
        pass
    try:
        DivergenceFindingPresence(status="absent")
        raise AssertionError("expected ValidationError for absent with blank reason")
    except ValidationError:
        pass

    # AdversarialAuditReport: the "conforms" + non-empty critical finding shape (adversarial_gate.py's
    # own `contradictory` self-check case) must validate -- severity/verdict coupling is the GATE's
    # job (evaluate_audit), never this schema's.
    contradictory = AdversarialAuditReport(
        plan_conformance_summary="Implementation mostly matches the Plan.",
        divergence_findings=DivergenceFindingPresence(status="present", values=[_finding]),
        unresolved_risk_notes=PresenceList(status="absent", reason="no open risks"),
        overall_verdict="conforms",
    )
    assert contradictory.overall_verdict == "conforms"
    assert contradictory.divergence_findings.values[0].severity == "critical"

    # NonBlankStr field: plan_conformance_summary rejects blank/whitespace-only.
    try:
        AdversarialAuditReport(
            plan_conformance_summary="   ",
            divergence_findings=DivergenceFindingPresence(status="absent", reason="none found"),
            unresolved_risk_notes=PresenceList(status="absent", reason="none found"),
            overall_verdict="conforms",
        )
        raise AssertionError("expected ValidationError for blank plan_conformance_summary")
    except ValidationError:
        pass

    # Task 13a: ADVERSARIAL_AUDIT_DRAFT_EXAMPLE -- same generic round-trip proof schemas.py's
    # TECH_STACK_DRAFT_EXAMPLE uses, via structured_output.assert_example_matches_schema.
    import json

    from .structured_output import assert_example_matches_schema

    assert_example_matches_schema(ADVERSARIAL_AUDIT_DRAFT_EXAMPLE, AdversarialAuditDraftResponse)
    _report_dumped = json.loads(ADVERSARIAL_AUDIT_DRAFT_EXAMPLE.report.model_dump_json())
    assert "status" in _report_dumped["divergence_findings"], "report.divergence_findings missing 'status'"
    assert "status" in _report_dumped["unresolved_risk_notes"], "report.unresolved_risk_notes missing 'status'"

    print("schemas_audit self-check: all assertions passed")