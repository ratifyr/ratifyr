"""Pydantic response models for the metrics-exit stage: the report text slots and the exit draft the model
returns."""

from __future__ import annotations

from pydantic import BaseModel, Field, ValidationError

from .schemas import ClarifyingQuestion, NonBlankStr


class MetricsExitSlots(BaseModel):
    """The metrics-exit model's whole contribution to the Metrics Report: four text slots (spec
    2026-10-08, section 7). The verdict, the blockers, the scores and every number are code's
    (exit_criteria, metrics_report).

    No numeric caps here on purpose: a Field(max_length=...) is frozen at import, and an over-long
    slot would be a ValidationError and a redraft lap. The prompt states the caps (rendered from
    metrics_report's constants) and metrics_report.build_report clips."""

    pr_title: NonBlankStr = Field(description="The pull request title: what this change does, in plain words.")
    change_summary: NonBlankStr = Field(
        description="What changed and why, in user-visible terms: the features or fixes and the areas of code touched."
    )
    needs_setup: list[str] = Field(
        default_factory=list,
        description="What a person must configure before this works (an app registration, a setting NAME, a "
        "migration) -- never a secret value. An empty list when nothing is needed.",
    )
    risk_notes: list[str] = Field(
        default_factory=list,
        description="Risks a reviewer should know that the report does not already list. An empty list is a valid answer.",
    )


class ExitDraftResponse(BaseModel):
    """The metrics-exit model's whole response: readiness, any clarifying questions, the report slots and the
    skills it invoked."""
    readiness: bool
    clarifying_questions: list[ClarifyingQuestion] = Field(default_factory=list)
    report: MetricsExitSlots | None = Field(default=None)
    skills_invoked: list[str] = Field(
        default_factory=list,
        description="Exact names of skills you invoked with your `skill` tool this turn (a plugin "
        "slash command counts -- report its bare name, e.g. 'code-review'), plus any subagents you "
        "launched with your subagent (Agent/Task) tool, reported as 'agent:<name>'. Only what you ACTUALLY invoked. "
        "Cross-checked against the session's own recorded invocations -- a name you did not "
        "invoke shows up as an unsubstantiated claim. An empty list is a valid answer.",
    )


EXIT_DRAFT_EXAMPLE: ExitDraftResponse = ExitDraftResponse(
    readiness=True,
    clarifying_questions=[],
    report=MetricsExitSlots(
        pr_title="Add password reset by email",
        change_summary=(
            "Adds password reset by emailed link: POST /auth/reset-request sends a single-use token and "
            "POST /auth/reset-confirm sets the new password. New ResetToken table and a Reset password page "
            "linked from sign-in."
        ),
        needs_setup=["Set SMTP_HOST, SMTP_USER and SMTP_PASSWORD so reset emails can be sent."],
        risk_notes=["A reset link stays valid for 24 hours, so a forwarded email lets someone else reset the password."],
    ),
    skills_invoked=[],
)
"""Fully-populated example of the metrics-exit drafting node's structured output, echoed into the
draft prompt so the model sees a realistic instance of the slots shape. No separate audit pass for
this stage -- draft-only, per StageSpec.audit_response_schema."""


def _demo() -> None:
    """`cd agent && uv run python -m src.schemas_exit`."""
    import json

    from .metrics_report import NEEDS_SETUP_CHARS, RISK_CHARS, SUMMARY_CHARS, TITLE_CHARS, ModelSlots, model_slots
    from .structured_output import assert_example_matches_schema

    # The example round-trips through the schema and becomes the builder's slots unchanged.
    assert_example_matches_schema(EXIT_DRAFT_EXAMPLE, ExitDraftResponse)
    dumped = json.loads(EXIT_DRAFT_EXAMPLE.report.model_dump_json())
    assert set(dumped) == {"pr_title", "change_summary", "needs_setup", "risk_notes"}, dumped
    assert model_slots(dumped) == ModelSlots(
        dumped["pr_title"], dumped["change_summary"], tuple(dumped["needs_setup"]), tuple(dumped["risk_notes"])
    )
    # The example obeys the caps the prompt states, so it never teaches an over-long slot.
    assert len(dumped["pr_title"]) <= TITLE_CHARS and len(dumped["change_summary"]) <= SUMMARY_CHARS
    assert all(len(s) <= NEEDS_SETUP_CHARS for s in dumped["needs_setup"])
    assert all(len(r) <= RISK_CHARS for r in dumped["risk_notes"])

    # No numeric caps in the schema: an over-long slot still parses (the builder clips it).
    long_ok = MetricsExitSlots(pr_title="t" * 500, change_summary="s" * 5000)
    assert long_ok.needs_setup == [] and long_ok.risk_notes == []

    # The model can no longer return a verdict or blocking reasons.
    schema_text = json.dumps(ExitDraftResponse.model_json_schema())
    for gone in ("merge_ready", "blocking_reasons", "pr_description_markdown", "suggested_reviewers_note"):
        assert gone not in schema_text, gone

    # NonBlankStr: a blank title or summary is rejected.
    for blank_field in ("pr_title", "change_summary"):
        kwargs = {"pr_title": "Add the thing", "change_summary": "Adds the thing."}
        kwargs[blank_field] = "   "
        try:
            MetricsExitSlots(**kwargs)
            raise AssertionError(f"expected ValidationError for blank {blank_field}")
        except ValidationError:
            pass

    # The targeted fix's model re-check is gone (spec §6.2(3): re-measure is the verification).
    assert "TargetedFixVerifyResponse" not in globals()

    print("schemas_exit self-check: all assertions passed")


if __name__ == "__main__":  # pragma: no cover -- `cd agent && uv run python -m src.schemas_exit`
    _demo()
