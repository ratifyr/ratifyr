"""The open human review -- a pending LangGraph interrupt -- as a ready-to-render view model, and
the mapping from a reviewer's action to the exact resume value graph.make_gate_node expects.

Why this exists (root-caused 2026-10-01): the review used to reach the UI ONLY as an AG-UI
interrupt event on a live run stream (CopilotKit useInterrupt). The interrupt itself is durable in
the checkpoint, but a reloaded page after an agent restart (or any dropped stream) never got it
back, so a session paused at its Specification gate lost its Approve button for good. The review
is server state now: sessions_api's GET /sessions/{id}/review reads the checkpoint's pending
interrupt and builds this model, POST resolves it server-side (run_activity.start_resume). The
frontend paints `title`/`body`/`actions` and posts an action id; it holds no copy and no rule.

Pure: the caller passes the snapshot's interrupts plus two live facts (sandbox registered, a run
driving the thread). `cd agent && uv run python -m src.review_view`.
"""

from __future__ import annotations

import json
from typing import Any, Sequence

from .pipeline_layout import PIPELINE
from .prompt_loader import load_prompt

TECH_STACK = "tech-stack"
# preflight_nodes.TS_CONFIG_STARTUP's id (run_headless's self-check pins the two): kept literal, this
# module imports nothing that heavy.
CONFIG_STARTUP_CHECK = "tech_stack.config_startup"
# Gates whose change requests belong in the requirements document (user ruling 2026-08-31): no
# Reject box -- the Requirements tab's Submit resolves the open gate with the revised document.
# Value: what this stage's content is derived from, for the card's copy.
SOURCE_OF_TRUTH_STAGES: dict[str, str] = {
    "specification": "this specification — and every plan, test, and line of code after it — is derived from that document alone",
    "plan": "this plan is derived from the approved Specification, which is itself derived from that document alone",
}
RESUBMIT_ACTION = "resubmit_requirements"

REVIEW_TEXT: dict[str, Any] = {
    "ready": "is ready for your review.",
    "source_of_truth": [
        " Your ", ("requirements are the single source of truth", True), ": {derivation}. Nothing you "
        "want will make it into the product unless it's written there. To change anything here, don't comment "
        "— describe the change on the Requirements tab and resubmit: it is merged into your requirements "
        "document (PRD), {redrafted} redrafted from it, and every question it answers is traced back to your "
        "wording.",
    ],
    "redrafted": {"specification": "the specification is", "plan": "the specification and this plan are"},
    "reject_placeholder": "What should change before this is approved? (required to reject)",
    "reject_hint": "Add feedback below to explain what should change",
    "tech_stack_subtitle": "Pick a starting stack or review what was detected — the text below is fully "
    "editable either way, and whatever you submit becomes the stack of record.",
    "verification_title": "Your last submission didn’t pass verification (attempt {attempts} of {max_attempts}). "
    "Edit the text below and submit again.",
    "check_status": {"failed": "Failed", "infra": "Couldn’t check", "advisory": "Advisory"},
    "requirements_note": {
        TECH_STACK: "Finish the Tech Stack tab first, then resubmit.",
        "specification": "The Specification is awaiting review — submitting here merges your change into the "
        "requirements document (PRD) and redrafts the Specification from it.",
        "plan": "The Plan is awaiting review — submitting here merges your change into the requirements "
        "document (PRD), then redrafts the Specification, then the Plan.",
        None: "A review is waiting — approve or reject it first, then edit and resubmit.",
    },
    "busy": "Applying a decision on this review…",
    # No sandbox registered in this process (an agent restart wipes the registry): not a blocker --
    # POST /sessions/{id}/review reconnects it (sessions_api._ensure_sandbox) before resuming.
    "reconnect_note": "This session's workspace reconnects when you continue — that can take a minute.",
    # POST's 503 when that reconnect fails; {detail} is the provision path's own reason.
    "reconnect_failed": "Couldn't reconnect this session's workspace, so nothing was applied — try again in a "
    "moment. ({detail})",
    "this_stage": "this stage",
    "policy_conflicts": {
        "heading": "Policy conflicts",
        "intro": "These requirements conflict with this repository's sign-in setting, so they were recorded and not "
        "built. Keep the setting and approve, or change it in Repository Settings and redraft.",
        # The same section when approval needs an admin's acknowledgment (Keep policy isn't offered).
        "intro_ack": "These requirements conflict with this repository's sign-in setting, so they were recorded and "
        "not built. Keep the setting and approve with a repository administrator's acknowledgment of the sign-in "
        "change, or change the setting in Repository Settings and redraft.",
        "labels": {"requirement": "Requirement", "policy": "Setting"},
        "auth_change": "This ticket asks to change how users sign in, and the platform enforces no sign-in on this "
        "repository (it keeps the app's own, or sign-in is off by repository setting). A repository administrator "
        "must acknowledge the change before this specification can be approved.",
    },
    "posture": {
        "title": {
            "enforce": "Sign-in: required, with Microsoft Entra ID",
            "preserve": "Sign-in: this app keeps its own",
            "off": "Sign-in: not enforced by this repository's setting",
        },
        "error_title": "Sign-in handling couldn't be checked",
        "error_note": "Submit to check again.",
        "evidence_heading": "Found in the code",
        "ack": "From now on this repository's sign-in setting governs every run. Acknowledge it once to continue.",
        "locked": "New repositories always sign in with Microsoft Entra ID.",
        "roles_heading": "Roles checked in the code that aren't in this repository's role catalog: {roles}",
        "add_roles": "Add them to the role catalog",
        "roles_added": "Added to the role catalog.",
    },
    "access_rules": {
        "heading": "Access rules",
        "intro": "Who may use each route this plan builds, compared with this repository's verified access rules "
        "({baseline}). Approving the plan approves these rules, so it needs write access to this repository.",
        "baseline": {"verified": "verified at {sha}", "none": "none verified yet", "unknown": "couldn't be determined"},
        "columns": ["Rule", "Where", "Method", "Route", "Who", "Roles", "Own records only", "Stories"],
        "origin": {"ui": "Page", "api": "API"},
        "any_method": "Any",
        "access": {"anonymous": "Anyone, signed out", "signed_in": "Any signed-in user", "roles": "Only these roles"},
        "own_records": "own records only",
        "no_rule": "no rule (any signed-in user)",
        "yes": "Yes",
        "none": "—",
        "notice": "This plan's access rules are broader than this repository's verified access rules, or couldn't be "
        "compared with them. A repository administrator must approve it, or reject it to have the plan redrafted.",
        "change": "{id} ({where}): {before} → {after}",
        "baseline_unknown": "This plan's access rules couldn't be compared with this repository's verified access "
        "rules, so a repository administrator must approve them. Approving lets the run continue, but nothing from "
        "this run is recorded as verified.",
        "no_route_label": "Stories this ticket changes that have no route of their own (no access rule needed):",
        "no_route": "{id} — no route",
    },
    "submit_held": {
        "ack": "Acknowledge the sign-in setting first.",
    },
    # require_write's `what`, per governed action (sessions_api._apply_review_action).
    "governance_what": {
        "acknowledge_auth_change": "a ticket's sign-in change",
        "posture_enforce": "how this repository's sign-in is handled",
        "posture_preserve": "how this repository's sign-in is handled",
        "acknowledge_posture": "this repository's sign-in setting",
        "approve_plan": "the access rules this plan approves",
        "approve_access_loosening": "the access rules this plan approves",
    },
    # require_write's `admin_detail` (R17): the 403 sentence for an admin act that isn't a sign-in
    # loosening (require_write's own sentence names one) -- a plan's access loosening included.
    "governance_admin_detail": {
        "acknowledge_auth_change": "Only a repository admin can acknowledge a ticket that changes this repository's sign-in",
        "posture_enforce": "Only a repository admin can decide whether this repository's sign-in is enforced or preserved",
        "posture_preserve": "Only a repository admin can decide whether this repository's sign-in is enforced or preserved",
        "approve_access_loosening": "Only a repository admin can approve a plan whose access rules are broader than "
        "this repository's verified access rules, or couldn't be compared with them",
    },
}

# Rows may carry `governance` ("admin" or "push"): post_review verifies it against GitHub before resuming.
_ACTIONS: dict[str, dict[str, Any]] = {
    "approve": {"label": "Approve", "style": "primary", "needs_text": False},
    "reject": {"label": "Reject", "style": "danger", "needs_text": True, "hint": REVIEW_TEXT["reject_hint"]},
    "submit": {"label": "Submit", "style": "primary", "needs_text": True},
    "retry": {"label": "Acknowledge & retry", "style": "primary", "needs_text": False},
    "keep_policy": {"label": "Keep policy & approve", "style": "primary", "needs_text": False},
    "update_setting": {"label": "Setting changed — redraft", "style": "secondary", "needs_text": False,
                       "hint": "Change the sign-in setting in Repository Settings first, then redraft against it."},
    "acknowledge_auth_change": {"label": "Acknowledge sign-in change & approve", "style": "primary",
                                "needs_text": False, "governance": "admin"},
    "posture_enforce": {"label": "Enforce Entra sign-in & submit", "style": "primary", "needs_text": True, "governance": "admin"},
    "posture_preserve": {"label": "Keep this app's sign-in & submit", "style": "secondary", "needs_text": True, "governance": "admin"},
    "acknowledge_posture": {"label": "Acknowledge & submit", "style": "primary", "needs_text": True, "governance": "push"},
    # The Plan gate's approvals (SPEC-01): approving a plan approves its access rules.
    "approve_plan": {"label": "Approve", "style": "primary", "needs_text": False, "governance": "push"},
    "approve_access_loosening": {"label": "Approve broader access (admin)", "style": "primary", "needs_text": False,
                                 "governance": "admin"},
}

CLOSED: dict[str, Any] = {"open": False, "id": None, "stage": None, "kind": None, "requirements": None}


class ReviewActionError(ValueError):
    """An action the open review does not offer, or one missing its required text -> HTTP 400."""


def _label(stage: str | None) -> str:
    """The pipeline label of stage, or the generic "this stage" copy when there is no such stage."""
    spec = PIPELINE.stage(stage) if stage else None
    return spec.label if spec else REVIEW_TEXT["this_stage"]


def _segments(parts: list[Any], **fill: str) -> list[dict[str, Any]]:
    """Review copy as render-ready segments: a tuple part is bold literal text, a string part is formatted
    with fill."""
    return [
        {"text": p[0], "bold": True} if isinstance(p, tuple) else {"text": p.format(**fill), "bold": False}
        for p in parts
    ]


def _action(action_id: str, enabled: bool, hint: str | None = None) -> dict[str, Any]:
    """One review action as the page paints it: id, label, style, whether it takes text, its hint and
    whether it is enabled."""
    a = _ACTIONS[action_id]
    return {"id": action_id, "label": a["label"], "style": a["style"], "needs_text": a["needs_text"],
            "hint": hint or a.get("hint"), "enabled": enabled}


def action_governance(action_id: str) -> str | None:
    """"admin" / "push" for an action that is a repository governance act (sessions_api verifies it
    with GitHub before resuming), else None."""
    return _ACTIONS.get(action_id, {}).get("governance")


def _verification(v: Any) -> dict[str, Any] | None:
    """Tech-stack's reopened gate: the after-submit verdict on the last submission
    (graph._build_tech_stack_interrupt_extra), as rows. None when there's nothing to report."""
    if not isinstance(v, dict) or v.get("passed"):
        return None
    spec = PIPELINE.stage(TECH_STACK)
    names = {c.id: c.label for c in (spec.gate.checks if spec and spec.gate else ())}
    words = REVIEW_TEXT["check_status"]
    items = [
        {"key": c.get("id"), "tone": "fail" if c.get("status") == "failed" else "warn",
         "label": f"{words[c['status']]}: {names.get(c.get('id'), c.get('id'))}", "detail": c.get("detail") or None}
        for c in (v.get("checks") or []) if isinstance(c, dict) and c.get("status") in words
    ]
    return {
        "title": REVIEW_TEXT["verification_title"].format(attempts=v.get("attempts", 0), max_attempts=v.get("max_attempts", 0)),
        "items": items,
        "feedback": None if items else (v.get("feedback") or None),
    }


def _posture_add_roles(raw: dict[str, Any], t: dict[str, Any]) -> dict[str, Any] | None:
    """The posture panel's offer to add the roles detection found to the repository's role catalog, or
    None when none were detected or the payload names no repository."""
    roles = [str(v) for v in raw.get("detected_roles") or []]
    if not (roles and raw.get("owner") and raw.get("repo")):
        return None
    catalog = [r for r in raw.get("roles") or [] if isinstance(r, dict)]
    # ponytail: the catalog as read when the gate opened -- a Settings edit in between is
    # overwritten (history keeps it). A server-side "add" on the PUT is the upgrade.
    return {
        "heading": t["roles_heading"].format(roles=", ".join(roles)), "label": t["add_roles"],
        "added_label": t["roles_added"],
        "request": {"owner": raw["owner"], "repo": raw["repo"],
                    "roles": [*catalog, *({"value": v, "display_name": v, "description": ""} for v in roles)]},
    }


def _posture_evidence(raw: dict[str, Any]) -> list[dict[str, str]]:
    """The posture panel's evidence rows (file and signature found), one per dict in the payload's evidence."""
    return [
        {"key": f"{e.get('file')}:{e.get('signature')}", "file": str(e.get("file") or ""), "signature": str(e.get("signature") or "")}
        for e in raw.get("evidence") or [] if isinstance(e, dict)
    ]


def _posture(raw: Any) -> dict[str, Any] | None:
    """The Tech Stack review's sign-in posture panel (contract C8) from the gate's payload
    (preflight_nodes.posture_payload), or None for a gate paused before posture existed."""
    if not isinstance(raw, dict):
        return None
    t = REVIEW_TEXT["posture"]
    if raw.get("error"):
        return {"title": t["error_title"], "tone": "error", "reason": str(raw["error"]), "warn": None,
                "evidence_heading": t["evidence_heading"], "evidence": [], "note": t["error_note"], "add_roles": None,
                "detected_fingerprint": None}
    posture = raw.get("posture")
    return {
        # A posture this panel can't name (a pre-P31 "blocked" payload) reads as unchecked, never as enforced.
        "title": t["title"].get(posture, t["error_title"]),
        "tone": "warn" if raw.get("warn") else "info" if posture in t["title"] else "error",
        "reason": raw.get("reason") or None,
        "warn": raw.get("warn") or None,
        "evidence_heading": t["evidence_heading"],
        "evidence": _posture_evidence(raw),
        "note": t["ack"] if raw.get("ack_needed") else t["locked"] if raw.get("locked_entra") else None,
        "add_roles": _posture_add_roles(raw, t),
        # R27: the page sends this back with an admin's choice; post_review answers 409 once it changed.
        "detected_fingerprint": raw.get("detected_fingerprint"),
    }


def _policy_conflicts(p: dict[str, Any]) -> dict[str, Any] | None:
    """The Specification review's Policy conflicts section (contract C8), pre-labelled rows, or None
    when the round recorded none and needs no acknowledgment."""
    raw = [c for c in p.get("policy_conflicts") or [] if isinstance(c, dict)]
    ack = p.get("auth_change_ack_required") is True
    if not raw and not ack:
        return None
    t = REVIEW_TEXT["policy_conflicts"]
    return {
        "heading": t["heading"],
        "intro": (t["intro_ack"] if ack else t["intro"]) if raw else None,
        "items": [
            {"key": str(c.get("id") or n), "title": str(c.get("conflict") or ""), "details": [
                {"label": t["labels"]["requirement"], "text": str(c.get("requirement") or "")},
                {"label": t["labels"]["policy"], "text": str(c.get("policy") or "")},
            ]}
            for n, c in enumerate(raw, start=1)
        ],
        "notice": t["auth_change"] if ack else None,
    }


def _list(value: Any) -> list[Any]:
    """value when it is a list, else an empty list."""
    return value if isinstance(value, list) else []


def _where(origin: Any, method: Any) -> tuple[str, str]:
    """A rule's origin and method in words: ui -> Page, api -> API; '*' or none -> Any."""
    t = REVIEW_TEXT["access_rules"]
    return t["origin"].get(origin, str(origin)), t["any_method"] if method in (None, "", "*") else str(method)


def _access_words(side: Any) -> str:
    """One side of a loosening (access, roles, resource_scoped) in words; no grant reads as no rule."""
    t = REVIEW_TEXT["access_rules"]
    if not isinstance(side, dict) or not side:
        return t["no_rule"]
    roles = [str(r) for r in _list(side.get("roles"))]
    return (t["access"].get(side.get("access"), str(side.get("access"))) + (f" ({', '.join(roles)})" if roles else "")
            + (f", {t['own_records']}" if side.get("resource_scoped") else ""))


def _loosening_line(item: dict[str, Any]) -> str:
    """One loosening in words, from its key (a retired item has no id: it reads as its baseline rule)."""
    t = REVIEW_TEXT["access_rules"]
    if item.get("baseline_unknown"):
        return t["baseline_unknown"]
    origin, method, route = (_list(item.get("key")) + [None, None, None])[:3]
    where = " ".join((*_where(origin, method), str(route)))
    return t["change"].format(id=item.get("id") or item.get("baseline_id"), where=where,
                              before=_access_words(item.get("before")), after=_access_words(item.get("after")))


def _baseline_text(b: Any, t: dict[str, Any]) -> str:
    """The Access rules intro's baseline phrase: the verified commit's short sha, "none" for a baseline with
    no verified commit, "unknown" when the payload carries no baseline."""
    if isinstance(b, dict) and b.get("verified_sha"):
        return t["baseline"]["verified"].format(sha=str(b["verified_sha"])[:7])
    return t["baseline"]["none"] if isinstance(b, dict) else t["baseline"]["unknown"]


def _joined(values: Any, none_text: str) -> str:
    """The values joined with commas, or `none_text` when there are none."""
    return ", ".join(str(v) for v in _list(values)) or none_text


def _access_rows(rules: list[dict[str, Any]], loosenings: list[Any], t: dict[str, Any]) -> list[dict[str, Any]]:
    """One table row per access rule (id, where, route, access, roles, resource-scoped, stories), warn-toned
    when a loosening names the rule."""
    warn = {i.get("id") for i in loosenings if isinstance(i, dict) and i.get("id")}
    return [
        {"key": str(r.get("id")), "tone": "warn" if r.get("id") in warn else None, "cells": [
            str(r.get("id")), *_where(r.get("origin"), r.get("method")), str(r.get("route")),
            t["access"].get(r.get("access"), str(r.get("access"))), _joined(r.get("roles"), t["none"]),
            t["yes"] if r.get("resource_scoped") else t["none"], _joined(r.get("story_ids"), t["none"]),
        ]}
        for r in rules
    ]


def _access_rules(p: dict[str, Any]) -> dict[str, Any] | None:
    """The Plan review's Access rules section (SPEC-01) from the gate's payload
    (graph._build_plan_interrupt_extra), pre-labelled; None when there is nothing to show (posture off,
    or a payload from before access rules existed)."""
    rules = [r for r in _list(p.get("access_rules")) if isinstance(r, dict)]
    loosenings = _list(p.get("access_loosenings"))
    no_route = [str(i) for i in _list(p.get("no_route_story_ids"))]
    if not rules and not loosenings and not no_route:
        return None
    t = REVIEW_TEXT["access_rules"]
    return {
        "heading": t["heading"],
        "intro": t["intro"].format(baseline=_baseline_text(p.get("access_baseline"), t)),
        "columns": list(t["columns"]),
        "rows": _access_rows(rules, loosenings, t),
        "notice": t["notice"] if loosenings else None,
        "changes": [_loosening_line(i) for i in loosenings if isinstance(i, dict)],
        "no_route": {"label": t["no_route_label"], "lines": [t["no_route"].format(id=i) for i in no_route]} if no_route else None,
        # Exactly what the reviewer saw: post_review records it with an admin's approval.
        "loosenings": loosenings,
    }


def _escalation_review(p: dict[str, Any], view: dict[str, Any], label: str, ok: bool) -> dict[str, Any]:
    """build_review: a legacy escalation interrupt, kept resolvable (Retry)."""
    # Escalation interrupt: none is raised today (escalations END the run with run_failure),
    # but a checkpoint from before that change may still hold one -- keep it resolvable.
    rest = {k: v for k, v in p.items() if k not in ("stage", "type", "draft", "feedback", "reason")}
    text = next((v for v in (p.get("feedback"), p.get("reason")) if isinstance(v, str) and v), None)
    return {**view, "kind": "escalation", "tone": "error",
            "title": f"{label}: {str(p['type']).replace('_', ' ')}",
            "body": [{"text": text, "bold": False}] if text else [],
            "details": json.dumps(rest, indent=2, default=str) if rest else None,
            "actions": [_action("retry", ok)]}


def _tech_stack_review(p: dict[str, Any], ok: bool, view: dict[str, Any]) -> dict[str, Any]:
    """build_review: the Tech Stack review the tab renders itself (an editor, not a card)."""
    # The Tech Stack tab renders this review itself (an editor, not a card). Nothing waits for an
    # admin (P31: with no decision the posture enforces), but where the table allows a decision an
    # admin may take one here (spec §1); while the one-time acknowledgment is owed, plain Submit waits.
    raw = p.get("posture") if isinstance(p.get("posture"), dict) else {}
    held = "ack" if raw.get("ack_needed") and not raw.get("error") else None
    decidable = bool(raw.get("decidable")) and not raw.get("error")
    actions = [_action("posture_enforce", ok), _action("posture_preserve", ok)] if decidable else []
    if held:
        actions.append(_action("acknowledge_posture", ok))
    actions.append(_action("submit", ok and held is None, hint=REVIEW_TEXT["submit_held"][held] if held else None))
    return {**view, "kind": "tech_stack", "card": False, "actions": actions,
            "requirements": {"resubmit_action": None, "note": REVIEW_TEXT["requirements_note"][TECH_STACK]},
            "tech_stack": {
                "subtitle": REVIEW_TEXT["tech_stack_subtitle"],
                "markdown": p.get("markdown") if isinstance(p.get("markdown"), str) else "",
                # The canned-stack picker only when no real tech-stack.md existed.
                "show_catalog": p.get("file_existed") is False,
                "verification": _verification(p.get("verification")),
                "posture": _posture(p.get("posture")),
            }}


def _source_of_truth_review(p: dict[str, Any], view: dict[str, Any], stage: str, body: list[dict[str, Any]], ok: bool) -> dict[str, Any]:
    """The Specification or Plan approval review: the source-of-truth note, the policy-conflict choice
    (specification), the access rules and an admin-only hold on a loosening (plan), and the resubmit action."""
    body = body + _segments(REVIEW_TEXT["source_of_truth"], derivation=SOURCE_OF_TRUTH_STAGES[stage],
                            redrafted=REVIEW_TEXT["redrafted"][stage])
    conflicts = _policy_conflicts(p) if stage == "specification" else None
    actions = [_action("approve", ok)]
    if conflicts is not None:
        first = "acknowledge_auth_change" if p.get("auth_change_ack_required") is True else "keep_policy"
        actions = [_action(first, ok), _action("update_setting", ok)]
    access = _access_rules(p) if stage == "plan" else None
    held = stage == "plan" and bool(_list(p.get("access_loosenings")))
    if stage == "plan":
        # SPEC-01: approving a plan approves its access rules (push); a loosening, or rules that
        # couldn't be compared with the verified ones, only an admin approves -- or it's rejected.
        actions = [_action("approve_access_loosening", ok), _action("reject", ok)] if held else [_action("approve_plan", ok)]
    return {**view, "kind": "approval", "body": body, "actions": actions, "policy_conflicts": conflicts,
            "access_rules": access, "input": {"placeholder": REVIEW_TEXT["reject_placeholder"]} if held else None,
            "requirements": {"resubmit_action": RESUBMIT_ACTION if ok else None,
                             "note": REVIEW_TEXT["requirements_note"][stage]}}


def build_review(interrupts: Sequence[Any], *, sandbox_ready: bool, busy: bool) -> dict[str, Any]:
    """The open review for the FIRST pending interrupt (one gate is open at a time), or CLOSED.

    `blocked` (actions disabled) only when a run is already driving the thread -- a resolve is
    being applied, or another tab got there first. A missing sandbox is NOT a blocker: gate_node
    needs one to persist/sign an approval (tech-stack to verify a submission), but the resolve
    endpoint reconnects it before resuming and refuses (503) when it can't -- `note` says so."""
    pending = next((i for i in interrupts if isinstance(getattr(i, "value", None), dict)), None)
    if pending is None:
        return dict(CLOSED)
    p: dict[str, Any] = pending.value
    stage = p.get("stage") if isinstance(p.get("stage"), str) else None
    label = _label(stage)
    ok = not busy
    view: dict[str, Any] = {
        "open": True, "id": getattr(pending, "id", None), "stage": stage, "stage_label": label,
        "card": True, "tone": "review", "title": None, "body": [], "details": None, "input": None,
        "blocked": None if ok else REVIEW_TEXT["busy"],
        "note": None if sandbox_ready or not ok else REVIEW_TEXT["reconnect_note"], "tech_stack": None,
        "policy_conflicts": None, "access_rules": None,
        "requirements": {"resubmit_action": None, "note": REVIEW_TEXT["requirements_note"][None]},
    }

    if p.get("type"):
        return _escalation_review(p, view, label, ok)

    if stage == TECH_STACK:
        return _tech_stack_review(p, ok, view)

    body = [{"text": "The ", "bold": False}, {"text": label, "bold": True}, {"text": f" {REVIEW_TEXT['ready']}", "bold": False}]
    if stage in SOURCE_OF_TRUTH_STAGES:
        return _source_of_truth_review(p, view, stage, body, ok)
    return {**view, "kind": "approval", "body": body, "actions": [_action("approve", ok), _action("reject", ok)],
            "input": {"placeholder": REVIEW_TEXT["reject_placeholder"]}}


def _require_offered(review: dict[str, Any], action_id: str, text: str) -> None:
    """Raises ReviewActionError unless the open review offers `action_id` (an enabled action, or its resubmit
    action) and, for an action that needs text, `text` is non-blank."""
    offered = {a["id"] for a in review.get("actions") or [] if a.get("enabled")}
    if (review.get("requirements") or {}).get("resubmit_action"):
        offered.add(review["requirements"]["resubmit_action"])
    if not review.get("open") or action_id not in offered:
        raise ReviewActionError(f"action {action_id!r} is not offered by this review (offered: {sorted(offered)})")
    if (action_id == RESUBMIT_ACTION or _ACTIONS.get(action_id, {}).get("needs_text")) and not text.strip():
        raise ReviewActionError(f"action {action_id!r} needs non-empty text")


def resume_value(review: dict[str, Any], action_id: str, text: str | None) -> Any:
    """The exact value the pre-2026-10-01 frontend resolved the interrupt with for this action --
    graph.make_gate_node discriminates on it (approved / rejected[+revised_requirements] /
    tech-stack {"markdown"}), so these shapes are a contract, not a choice."""
    text = text or ""
    _require_offered(review, action_id, text)
    if action_id in ("keep_policy", "acknowledge_auth_change"):
        return {"decision": "approved"}  # the policy stays; post_review logs / records the act
    if action_id == "update_setting":
        return {"decision": "rejected", "feedback": load_prompt("gate_policy_updated_segment"), "reseed_app_auth": True}
    if action_id in ("approve", "approve_plan", "approve_access_loosening"):
        # An admin's loosening approval counts only as post_review recorded it (graph._access_loosening_resolution).
        return {"decision": "approved"}
    if action_id == "reject":
        return {"decision": "rejected", "feedback": text.strip()}
    if action_id in ("submit", "acknowledge_posture"):
        return {"markdown": text}
    if action_id in ("posture_enforce", "posture_preserve"):
        # decided_by is filled in by post_review from GitHub, after the admin check.
        return {"markdown": text, "posture_decision": {"posture": action_id.removeprefix("posture_")}}
    if action_id == "retry":
        # Scalar on purpose: an empty dict is an empty resume MAP to LangGraph -- no value delivered.
        return "retry"
    # RESUBMIT_ACTION: Plan's restart-from-specification cascade is make_gate_node's own call
    # (it checks its stage key), so the same shape serves both gates.
    return {
        "decision": "rejected",
        "feedback": load_prompt(f"gate_resubmit_{review['stage']}_segment"),
        "revised_requirements": text.strip(),
    }


def headless_stop(payload: dict[str, Any], *, thread_id: str | None = None) -> tuple[str, str] | None:
    """C7: the gates a headless run (no person, no admin) must not resume past, as (outcome error,
    log line), else None. `thread_id` names where an admin settles a held plan (A26). Pure;
    run_headless.py checks every interrupt with it."""
    if payload.get("stage") == "plan" and _list(payload.get("access_loosenings")):
        tid = thread_id or "<thread id>"
        return ("access_loosening_needs_admin",
                "plan: these access rules are broader than this repository's verified access rules, or couldn't be "
                f"compared with them -- a repository administrator must approve them at thread {tid}'s Plan review: in "
                f"the UI, or POST /sessions/{tid}/review with an admin's GitHub token on an agent server that shares "
                "this run's checkpoint database. A re-run holds again.")
    # No posture waits for an admin (P31: with no decision it enforces), so only the acknowledgment holds.
    posture = payload.get("posture") if payload.get("stage") == TECH_STACK else None
    if isinstance(posture, dict) and posture.get("ack_needed") and not posture.get("error"):
        # R37: headless never gives the one-time acknowledgment.
        return ("posture_needs_ack",
                "tech-stack: this repository's sign-in setting now governs every run -- someone with write access "
                "must acknowledge it once (the Tech Stack review, or Repository Settings), then re-run")
    if payload.get("stage") == "specification" and payload.get("auth_change_ack_required"):
        return ("auth_change_needs_admin",
                "specification: this ticket changes sign-in on a repository whose sign-in the platform doesn't "
                "enforce (posture preserve or off) -- a repository administrator must acknowledge it at the "
                "Specification review")
    return _config_needs_value(payload)


def _config_needs_value(payload: dict[str, Any]) -> tuple[str, str] | None:
    """headless_stop's config hold: the tech-stack probe's failed startup-settings check, as (outcome error,
    log line), else None. Pure."""
    # Spec 2026-10-21 Goal 8: the tech-stack probe held on a setting the app can't start without (its
    # failed startup-settings check names them) -- only a person can give it a value. graph's
    # CONFIG_NEEDS_VALUE, the e2e boot's hold, is the same error.
    checks = ((payload.get("verification") or {}).get("checks") or []) if payload.get("stage") == TECH_STACK else []
    held = next((c for c in checks if c.get("id") == CONFIG_STARTUP_CHECK and c.get("status") == "failed"), None)
    if held is not None:
        return ("config_needs_value", f"tech-stack: {held.get('detail') or 'a setting the app needs to start has no value'}")
    return None


def _demo_specification_gate_stuck_session():
    """Self-check of the closed review and the specification gate (the stuck-session case: Approve only,
    and the Requirements tab may resubmit); returns the views the later checks reuse."""
    from langgraph.types import Interrupt

    assert build_review([], sandbox_ready=True, busy=False) == CLOSED

    # Specification gate (the stuck-session case): Approve only, source-of-truth copy, the
    # Requirements tab may resubmit.
    spec = build_review([Interrupt(value={"stage": "specification", "draft": {"x": 1}}, id="i-spec")], sandbox_ready=True, busy=False)
    assert spec["open"] and spec["id"] == "i-spec" and spec["kind"] == "approval" and spec["card"], spec
    assert [a["id"] for a in spec["actions"]] == ["approve"] and spec["actions"][0]["enabled"]
    assert spec["input"] is None and spec["blocked"] is None
    assert any(s["bold"] and "single source of truth" in s["text"] for s in spec["body"])
    assert "the specification is redrafted" in "".join(s["text"] for s in spec["body"])
    assert spec["requirements"]["resubmit_action"] == RESUBMIT_ACTION and "Specification" in spec["requirements"]["note"]
    assert '"x"' not in json.dumps(spec)  # the draft is the views' business, never the review's
    assert resume_value(spec, "approve", None) == {"decision": "approved"}
    plan = build_review([Interrupt(value={"stage": "plan", "draft": {}}, id="i-plan")], sandbox_ready=True, busy=False)
    rv = resume_value(plan, RESUBMIT_ACTION, "  revised doc  ")
    assert rv["decision"] == "rejected" and rv["revised_requirements"] == "revised doc" and "Plan" in rv["feedback"], rv
    assert "redraft the Specification" in resume_value(spec, RESUBMIT_ACTION, "x")["feedback"]
    for bad in (("reject", "why"), ("submit", "x"), (RESUBMIT_ACTION, "  ")):
        try:
            resume_value(spec, *bad)
            raise AssertionError(f"{bad} must be refused on a spec gate")
        except ReviewActionError:
            pass

    return spec, _demo_brownfield_and_tech_stack_gates()


def _demo_brownfield_and_tech_stack_gates():
    """Self-check of the brownfield baseline gate (generic Approve/Reject, Reject needs feedback, no
    resubmit); returns the tech-stack review re-opened after a failed after-submit verify."""
    from langgraph.types import Interrupt

    # Brownfield baseline gates: generic Approve/Reject, Reject needs feedback; no resubmit.
    bf = build_review([Interrupt(value={"stage": "brownfield-spec", "draft": {}}, id="i-bf")], sandbox_ready=True, busy=False)
    assert [a["id"] for a in bf["actions"]] == ["approve", "reject"] and bf["input"]["placeholder"]
    assert bf["actions"][1]["needs_text"] and bf["requirements"]["resubmit_action"] is None
    assert resume_value(bf, "reject", " too vague ") == {"decision": "rejected", "feedback": "too vague"}
    try:
        resume_value(bf, "reject", "")
        raise AssertionError("reject without feedback must be refused")
    except ReviewActionError:
        pass

    # Tech-stack gate re-opened after a failed after-submit verify: editor review, no card.
    iv = {"passed": False, "feedback": "f", "attempts": 1, "max_attempts": 3, "checks": [
        {"id": "nope-check", "status": "failed", "detail": "missing x"},
        {"id": "other", "status": "passed", "detail": None},
        {"id": "infra-check", "status": "infra", "detail": None},
    ]}
    ts = build_review([Interrupt(value={"stage": TECH_STACK, "draft": {}, "markdown": "# Stack", "file_existed": False,
                                        "verification": iv}, id="i-ts")], sandbox_ready=True, busy=False)
    return ts


def _demo_legacy_escalation_interrupt_error(ts, spec):
    """Self-check of the tech-stack review (its verification items and catalog flag) and of legacy
    escalation interrupts; returns what the later checks reuse."""
    from langgraph.types import Interrupt
    assert ts["kind"] == "tech_stack" and ts["card"] is False and [a["id"] for a in ts["actions"]] == ["submit"]
    t = ts["tech_stack"]
    assert t["markdown"] == "# Stack" and t["show_catalog"] is True and t["subtitle"]
    assert [i["tone"] for i in t["verification"]["items"]] == ["fail", "warn"], t["verification"]
    assert t["verification"]["items"][0]["label"] == "Failed: nope-check" and "attempt 1 of 3" in t["verification"]["title"]
    assert t["verification"]["feedback"] is None
    assert ts["requirements"] == {"resubmit_action": None, "note": REVIEW_TEXT["requirements_note"][TECH_STACK]}
    assert resume_value(ts, "submit", "# Stack\n") == {"markdown": "# Stack\n"}  # raw text, as the editor had it
    first = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "file_existed": True, "verification": None})],
                         sandbox_ready=True, busy=False)
    assert first["tech_stack"]["verification"] is None and first["tech_stack"]["show_catalog"] is False

    return first, _demo_escalation_and_blocked_reviews(spec)


def _demo_escalation_and_blocked_reviews(spec):
    """Self-check of the legacy escalation interrupt (error card, scalar "retry") and of a review blocked
    while a run drives the thread or open with no sandbox; returns the blocked review."""
    from langgraph.types import Interrupt

    # Legacy escalation interrupt: error card, scalar "retry".
    esc = build_review([Interrupt(value={"stage": "ac-to-tests", "type": "verification_cap_exceeded", "feedback": "3 failed",
                                         "report": {"n": 1}, "draft": "huge"}, id="i-esc")], sandbox_ready=True, busy=False)
    assert esc["kind"] == "escalation" and esc["tone"] == "error" and esc["title"].endswith("verification cap exceeded")
    assert esc["body"] == [{"text": "3 failed", "bold": False}] and '"report"' in esc["details"] and "huge" not in esc["details"]
    assert resume_value(esc, "retry", None) == "retry"

    # Blocked only while a run drives the thread -- actions disabled, resubmit withheld, reason given.
    b = build_review([Interrupt(value={"stage": "specification", "draft": {}}, id="i")], sandbox_ready=False, busy=True)
    assert b["open"] and b["blocked"] == REVIEW_TEXT["busy"] and not b["actions"][0]["enabled"]
    assert b["requirements"]["resubmit_action"] is None and b["note"] is None
    # No sandbox in this process (agent restart): still actionable -- the POST reconnects it -- plus a note.
    for st in ("specification", "brownfield-spec", TECH_STACK, "ac-to-tests"):
        extra = {"type": "verification_cap_exceeded"} if st == "ac-to-tests" else {}
        nb = build_review([Interrupt(value={"stage": st, "draft": {}, "markdown": "", **extra}, id="i")],
                          sandbox_ready=False, busy=False)
        assert nb["blocked"] is None and all(a["enabled"] for a in nb["actions"]), nb
        assert nb["note"] == REVIEW_TEXT["reconnect_note"], nb
    assert nb["kind"] == "escalation" and spec["note"] is None
    assert build_review([Interrupt(value={"stage": "specification", "draft": {}})], sandbox_ready=False,
                        busy=False)["requirements"]["resubmit_action"] == RESUBMIT_ACTION
    assert "{detail}" in REVIEW_TEXT["reconnect_failed"]
    return b


def _demo_closed_review_offers_nothing(spec, b):
    """Self-check that a closed review offers nothing and refuses every action; returns what the later
    checks reuse."""
    from langgraph.types import Interrupt
    # A closed review offers nothing.
    try:
        resume_value(CLOSED, "approve", None)
        raise AssertionError("closed review must refuse")
    except ReviewActionError:
        pass
    # Policy conflicts (contract C8): the section replaces Approve with Keep policy / Update setting.
    pc = [{"id": "PCF-1", "requirement": "Anyone can read the pricing page", "policy": "every route requires sign-in",
           "conflict": "/pricing would be public"}]
    sc = build_review([Interrupt(value={"stage": "specification", "draft": {}, "policy_conflicts": pc,
                                        "auth_change_requested": False, "auth_change_ack_required": False}, id="i-pc")],
                      sandbox_ready=True, busy=False)
    assert [a["id"] for a in sc["actions"]] == ["keep_policy", "update_setting"], sc["actions"]
    sec = sc["policy_conflicts"]
    assert sec["heading"] == REVIEW_TEXT["policy_conflicts"]["heading"] and sec["notice"] is None and sec["intro"]
    assert sec["items"] == [{"key": "PCF-1", "title": "/pricing would be public", "details": [
        {"label": "Requirement", "text": "Anyone can read the pricing page"},
        {"label": "Setting", "text": "every route requires sign-in"},
    ]}], sec["items"]
    assert resume_value(sc, "keep_policy", None) == {"decision": "approved"}
    upd = resume_value(sc, "update_setting", None)
    assert upd["decision"] == "rejected" and upd["reseed_app_auth"] is True and upd["feedback"].strip(), upd
    assert action_governance("keep_policy") is None and action_governance("update_setting") is None
    for offered_not in ("approve", "acknowledge_auth_change"):
        try:
            resume_value(sc, offered_not, None)
            raise AssertionError(offered_not)
        except ReviewActionError:
            pass
    # A sign-in change where the platform enforces no sign-in (posture preserve or off, R151):
    # approval only through an admin's acknowledgment.
    ack = build_review([Interrupt(value={"stage": "specification", "draft": {}, "policy_conflicts": [],
                                         "auth_change_requested": True, "auth_change_ack_required": True}, id="i-ack")],
                       sandbox_ready=True, busy=False)
    assert [a["id"] for a in ack["actions"]] == ["acknowledge_auth_change", "update_setting"], ack["actions"]
    assert ack["policy_conflicts"]["items"] == [] and ack["policy_conflicts"]["notice"] == REVIEW_TEXT["policy_conflicts"]["auth_change"]
    assert resume_value(ack, "acknowledge_auth_change", None) == {"decision": "approved"}
    assert action_governance("acknowledge_auth_change") == "admin"
    assert sec["intro"] == REVIEW_TEXT["policy_conflicts"]["intro"]
    _demo_conflicts_with_acknowledgment(pc, spec, b)
    return _demo_tech_stack_posture_admin()


def _demo_conflicts_with_acknowledgment(pc, spec, b):
    """Self-check of conflicts plus a required acknowledgment, the plain-Approve sign-in change, the
    server-side refusal of a disabled action, and the headless stop on an owed acknowledgment."""
    from langgraph.types import Interrupt

    # Conflicts plus a required acknowledgment: the intro names the action actually offered.
    both = build_review([Interrupt(value={"stage": "specification", "draft": {}, "policy_conflicts": pc,
                                          "auth_change_requested": True, "auth_change_ack_required": True}, id="i-both")],
                        sandbox_ready=True, busy=False)
    assert [a["id"] for a in both["actions"]] == ["acknowledge_auth_change", "update_setting"], both["actions"]
    bsec = both["policy_conflicts"]
    assert bsec["intro"] == REVIEW_TEXT["policy_conflicts"]["intro_ack"] and len(bsec["items"]) == 1, bsec
    assert bsec["notice"] == REVIEW_TEXT["policy_conflicts"]["auth_change"]
    # Enforce + a sign-in change request with nothing recorded: the policy simply wins -- plain Approve.
    plain = build_review([Interrupt(value={"stage": "specification", "draft": {}, "policy_conflicts": [],
                                           "auth_change_requested": True, "auth_change_ack_required": False}, id="i-p")],
                         sandbox_ready=True, busy=False)
    assert [a["id"] for a in plain["actions"]] == ["approve"] and plain["policy_conflicts"] is None
    assert spec["policy_conflicts"] is None, "a pre-Phase-1 spec interrupt renders exactly as before"
    # A disabled action is refused server-side: a crafted POST can't use what the screen greyed out.
    try:
        resume_value(b, "approve", None)
        raise AssertionError("a disabled action must be refused")
    except ReviewActionError:
        pass
    # Headless (C7): a sign-in change that needs the acknowledgment stops the run; recorded conflicts don't.
    assert headless_stop({"stage": "specification", "auth_change_ack_required": True})[0] == "auth_change_needs_admin"
    assert headless_stop({"stage": "specification", "policy_conflicts": pc}) is None
    assert headless_stop({"stage": "plan"}) is None


def _demo_tech_stack_posture_admin():
    """Self-check of the Tech Stack posture panel an admin may decide (enforce / preserve / plain Submit);
    returns the posture payload and the review of a posture the table settles itself."""
    from langgraph.types import Interrupt

    # Tech Stack posture (contract C8). P31 (user directive 2026-10-16): an undecided Clerk app is
    # enforced by default -- Submit stays enabled and headless runs on -- and an admin may still decide
    # here (spec §1): keep the app's own sign-in, or confirm Entra.
    pp = {"posture": "enforce", "reason": "this app signs in with its own provider; Entra is added by default",
          "warn": None, "decidable": True, "locked_entra": False, "ack_needed": False, "detected_roles": ["viewer"],
          "owner": "o", "repo": "r", "roles": [{"value": "admin", "display_name": "Admin", "description": ""}],
          "detected_fingerprint": "fp-1", "evidence": [{"file": "middleware.ts", "signature": "clerkMiddleware"}]}
    adm = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "file_existed": True, "posture": pp}, id="i-pp")],
                       sandbox_ready=True, busy=False)
    assert [(a["id"], a["enabled"]) for a in adm["actions"]] == [("posture_enforce", True), ("posture_preserve", True), ("submit", True)]
    assert adm["actions"][2]["hint"] is None
    panel = adm["tech_stack"]["posture"]
    assert panel["tone"] == "info" and panel["note"] is None and panel["reason"] == pp["reason"], panel
    assert panel["title"] == REVIEW_TEXT["posture"]["title"]["enforce"], "the review shows what runs"
    assert panel["evidence"] == [{"key": "middleware.ts:clerkMiddleware", "file": "middleware.ts", "signature": "clerkMiddleware"}]
    assert panel["detected_fingerprint"] == "fp-1", "R27: the page sends back what it showed"
    assert panel["add_roles"]["request"] == {"owner": "o", "repo": "r", "roles": [
        {"value": "admin", "display_name": "Admin", "description": ""}, {"value": "viewer", "display_name": "viewer", "description": ""}]}
    assert resume_value(adm, "posture_preserve", "# S") == {"markdown": "# S", "posture_decision": {"posture": "preserve"}}
    assert resume_value(adm, "posture_enforce", "# S")["posture_decision"] == {"posture": "enforce"}
    assert resume_value(adm, "submit", "# S") == {"markdown": "# S"}, "P31: plain Submit runs the default"
    assert action_governance("posture_enforce") == action_governance("posture_preserve") == "admin"
    try:
        resume_value(adm, "posture_preserve", "")
        raise AssertionError("a decision still needs the stack text")
    except ReviewActionError:
        pass
    assert headless_stop({"stage": TECH_STACK, "posture": pp}) is None, "P31: headless never holds for an admin"
    # A posture the table settles itself (no sign-in, single-tenant Entra, mode none): no decision offered.
    settled = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "posture": {
        **pp, "decidable": False, "detected_roles": []}}, id="i-s")], sandbox_ready=True, busy=False)
    return pp, settled


def _demo_time_rollout_acknowledgment_push(settled, pp, first):
    """Self-check of the one-time sign-in rollout acknowledgment at push level and the plan's access-rules
    review; returns what the last check reuses."""
    from langgraph.types import Interrupt
    assert [(a["id"], a["enabled"]) for a in settled["actions"]] == [("submit", True)], settled["actions"]
    # The one-time rollout acknowledgment (push level), then plain Submit -- beside the admin's choices
    # where the table allows one (deciding acknowledges too).
    owed = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "posture": {
        **pp, "decidable": False, "ack_needed": True, "detected_roles": []}}, id="i-ack")],
        sandbox_ready=True, busy=False)
    assert [(a["id"], a["enabled"]) for a in owed["actions"]] == [("acknowledge_posture", True), ("submit", False)]
    assert owed["actions"][1]["hint"] == REVIEW_TEXT["submit_held"]["ack"]
    assert owed["tech_stack"]["posture"]["tone"] == "info" and owed["tech_stack"]["posture"]["add_roles"] is None
    assert owed["tech_stack"]["posture"]["note"] == REVIEW_TEXT["posture"]["ack"]
    assert resume_value(owed, "acknowledge_posture", "# S") == {"markdown": "# S"} and action_governance("acknowledge_posture") == "push"
    try:
        resume_value(owed, "submit", "# S")
        raise AssertionError("Submit waits for the acknowledgment")
    except ReviewActionError:
        pass
    owed_decidable = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "posture": {
        **pp, "ack_needed": True}}, id="i-ack2")], sandbox_ready=True, busy=False)
    assert [(a["id"], a["enabled"]) for a in owed_decidable["actions"]] == [
        ("posture_enforce", True), ("posture_preserve", True), ("acknowledge_posture", True), ("submit", False)]
    assert headless_stop({"stage": TECH_STACK, "posture": {"posture": "enforce"}}) is None
    # R37: headless never acknowledges -- an owed acknowledgment stops the run (exit 3).
    assert headless_stop({"stage": TECH_STACK, "posture": {"posture": "enforce", "ack_needed": True}})[0] == "posture_needs_ack"
    # Spec Goal 8: the tech-stack probe held on a setting the app can't start without -- its failed
    # startup-settings check re-opened the gate. Headless stops (exit 3) naming the settings; only a
    # person can give them values. Any other failed check is the re-submit loop's business.
    needs = "The app can't start until these settings have values: MAIL_HOST."
    held_ts = {"stage": TECH_STACK, "verification": {"passed": False, "attempts": 1, "checks": [
        {"id": "tech_stack.languages", "status": "failed", "detail": "no languages recorded"},
        {"id": CONFIG_STARTUP_CHECK, "status": "failed", "detail": needs}]}}
    assert headless_stop(held_ts) == ("config_needs_value", f"tech-stack: {needs}"), headless_stop(held_ts)
    held_ts["verification"]["checks"][1]["status"] = "passed"
    assert headless_stop(held_ts) is None
    assert headless_stop({"stage": "plan", "verification": {"checks": [{"id": CONFIG_STARTUP_CHECK, "status": "failed"}]}}) is None
    _demo_posture_warn_error_preview(pp, first)
    return _demo_plan_access_rules()


def _demo_posture_warn_error_preview(pp, first):
    """Self-check of the posture panel's warn, unnamed and unreadable postures, and the greenfield preview
    of the platform's Entra lock."""
    from langgraph.types import Interrupt

    # Multi-tenant Entra: enforced by default, with its warning.
    warned = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "posture": {
        **pp, "warn": "multi-tenant"}}, id="i-w")], sandbox_ready=True, busy=False)
    assert warned["tech_stack"]["posture"]["tone"] == "warn" and warned["tech_stack"]["posture"]["warn"] == "multi-tenant"
    # A posture the panel can't name (a pre-P31 "blocked" payload) never reads as enforced.
    old = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "posture": {
        **pp, "posture": "blocked", "decidable": False}}, id="i-b")], sandbox_ready=True, busy=False)
    assert (old["tech_stack"]["posture"]["tone"], old["tech_stack"]["posture"]["title"]) == (
        "error", REVIEW_TEXT["posture"]["error_title"]), old["tech_stack"]["posture"]
    # The posture couldn't be read: shown, and Submit stays the retry (the verify hold decides; still
    # unreadable there is an infra verdict, R96).
    err = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "posture": {"error": "RuntimeError: db down"}}, id="i-e")],
                       sandbox_ready=True, busy=False)
    assert [a["id"] for a in err["actions"]] == ["submit"] and err["actions"][0]["enabled"]
    assert err["tech_stack"]["posture"]["tone"] == "error" and "db down" in err["tech_stack"]["posture"]["reason"]
    assert first["tech_stack"]["posture"] is None, "a gate paused before Phase 1 renders as before"
    # R61/R114: a greenfield repo with no source and no detection on record previews the platform's
    # Entra lock -- plain Submit, no admin, no acknowledgment, and headless runs on.
    preview = {**pp, "posture": "enforce", "decidable": False, "ack_needed": False,
               "locked_entra": True, "evidence": [], "detected_roles": [], "preview_lock": True}
    gf = build_review([Interrupt(value={"stage": TECH_STACK, "markdown": "m", "file_existed": False, "posture": preview}, id="i-gf")],
                      sandbox_ready=True, busy=False)
    assert [(a["id"], a["enabled"]) for a in gf["actions"]] == [("submit", True)], gf["actions"]
    gf_panel = gf["tech_stack"]["posture"]
    assert gf_panel["tone"] == "info" and gf_panel["note"] == REVIEW_TEXT["posture"]["locked"] and gf_panel["add_roles"] is None, gf_panel
    assert headless_stop({"stage": TECH_STACK, "posture": preview}) is None


def _demo_plan_access_rules():
    """Self-check of the Plan review's calm Access rules section (push-governed plain approval); returns
    what the last check reuses."""
    from langgraph.types import Interrupt

    # Auth Phase 2 (SPEC-01): the Plan review's Access rules section. Plain approval is push-governed;
    # a plan whose rules loosen the verified ones (or couldn't be compared with them) needs an admin.

    ar2 = {"id": "AR-2", "origin": "ui", "method": "GET", "route": "/admin", "access": "signed_in", "roles": [],
           "resource_scoped": False, "story_ids": ["US-0002"]}
    baseline = {"row_ids": [7], "prior_row_ids": [7], "newest_row_id": 7, "verified_sha": "abc1234" + "0" * 33}
    calm_payload = {"stage": "plan", "draft": {}, "access_rules": [ar2], "access_loosenings": [],
                    "access_baseline": baseline, "no_route_story_ids": []}

    def plan_review(**over: Any) -> dict[str, Any]:
        """The review built for a plan interrupt whose payload is the calm payload with the given
        overrides."""
        return build_review([Interrupt(value={**calm_payload, **over}, id="i-ar")], sandbox_ready=True, busy=False)

    def refused(review: dict[str, Any], *action_ids: str) -> None:
        """Asserts that resuming review with each named action raises ReviewActionError."""
        for action_id in action_ids:
            try:
                resume_value(review, action_id, "x")
                raise AssertionError(f"{action_id} must be refused")
            except ReviewActionError:
                pass

    calm = plan_review()
    assert [a["id"] for a in calm["actions"]] == ["approve_plan"] and calm["input"] is None, calm["actions"]
    at = REVIEW_TEXT["access_rules"]
    assert action_governance("approve_plan") == "push" and action_governance("approve") is None
    sec = calm["access_rules"]
    assert sec["columns"] == at["columns"] and len(sec["columns"]) == 8, sec["columns"]
    assert sec["rows"] == [{"key": "AR-2", "tone": None, "cells": [
        "AR-2", "Page", "GET", "/admin", "Any signed-in user", "—", "—", "US-0002"]}], sec["rows"]
    assert sec["heading"] == at["heading"] and sec["notice"] is None and sec["changes"] == [] and sec["no_route"] is None
    assert calm["requirements"]["resubmit_action"] == RESUBMIT_ACTION
    assert resume_value(calm, "approve_plan", None) == {"decision": "approved"}
    return ar2, baseline, calm_payload, calm, plan_review, at, sec, refused


def _demo_intro_names_verified_baseline(sec, plan_review, baseline, at, refused, calm, ar2, spec, calm_payload):
    """Self-check that the access-rules intro names the verified baseline, or says none is verified or
    that it could not be determined."""
    from langgraph.types import Interrupt

    from . import access_rules
    # The intro names the verified baseline (A25).
    assert "verified at abc1234" in sec["intro"] and "{baseline}" not in sec["intro"], sec["intro"]
    assert "none verified yet" in plan_review(access_baseline={**baseline, "verified_sha": None})["access_rules"]["intro"]
    assert "couldn't be determined" in plan_review(access_baseline=None)["access_rules"]["intro"]
    # A loosening: Admin-only and own-records-only -> any signed-in user.
    loose = {"id": "AR-2", "key": ["ui", "GET", "/admin"], "kind": "signed_in", "baseline_id": "AR-2",
             "before": {"access": "roles", "roles": ["Admin"], "resource_scoped": True},
             "after": {"access": "signed_in", "roles": [], "resource_scoped": False}}
    held = plan_review(access_loosenings=[loose])
    assert [a["id"] for a in held["actions"]] == ["approve_access_loosening", "reject"], held["actions"]
    assert held["input"] == {"placeholder": REVIEW_TEXT["reject_placeholder"]}
    hsec = held["access_rules"]
    assert hsec["rows"][0]["tone"] == "warn" and hsec["notice"] == at["notice"] and hsec["loosenings"] == [loose], hsec
    assert hsec["changes"] == ["AR-2 (Page GET /admin): Only these roles (Admin), own records only → Any signed-in user"], hsec
    assert resume_value(held, "approve_access_loosening", None) == {"decision": "approved"}
    assert resume_value(held, "reject", " keep it admin-only ") == {"decision": "rejected", "feedback": "keep it admin-only"}
    assert action_governance("approve_access_loosening") == "admin"
    refused(calm, "approve", "approve_access_loosening")
    refused(held, "approve_plan", "approve")
    # A retired rule: the item has no id (no rule governs it now), and reads as its baseline rule (A25).
    ar1 = {"id": "AR-1", "origin": "api", "method": "*", "route": "/api/reports", "access": "roles",
           "roles": ["Auditor"], "resource_scoped": False, "story_ids": ["US-0002"]}
    retired_items = access_rules.loosenings([ar1], [ar2])
    assert len(retired_items) == 1 and retired_items[0]["id"] is None and retired_items[0]["baseline_id"] == "AR-1", retired_items
    retired = plan_review(access_loosenings=retired_items)["access_rules"]
    assert retired["changes"] == ["AR-1 (API Any /api/reports): Only these roles (Auditor) → no rule (any signed-in user)"], retired
    assert retired["rows"][0]["tone"] is None
    # Rules that couldn't be compared with the verified ones (A1, A4).
    unknown = plan_review(access_loosenings=access_rules.loosenings(None, [ar2]))
    assert unknown["access_rules"]["changes"] == [at["baseline_unknown"]]
    assert "nothing from this run is recorded as verified" in at["baseline_unknown"]
    assert unknown["actions"][0]["id"] == "approve_access_loosening"
    # Touched stories with no route of their own (A6).
    nr = plan_review(access_rules=[], no_route_story_ids=["US-0003"])["access_rules"]
    assert nr is not None and nr["rows"] == [] and nr["no_route"] == {"label": at["no_route_label"], "lines": ["US-0003 — no route"]}, nr
    # Posture off's payload has nothing to show (A47); a pre-Phase-2 payload renders plain Approve.
    assert plan_review(access_rules=[], access_baseline=None)["access_rules"] is None
    legacy = build_review([Interrupt(value={"stage": "plan", "draft": {}}, id="i-old")], sandbox_ready=True, busy=False)
    assert legacy["access_rules"] is None and [a["id"] for a in legacy["actions"]] == ["approve_plan"], legacy["actions"]
    assert spec["access_rules"] is None
    # Headless (A26): a held plan stops the run with the way to settle it.
    stop = headless_stop({**calm_payload, "access_loosenings": [loose]}, thread_id="t-9")
    assert stop is not None and stop[0] == "access_loosening_needs_admin", stop
    assert "t-9's Plan review" in stop[1] and "POST /sessions/t-9/review" in stop[1] and "A re-run holds again" in stop[1], stop
    assert headless_stop({**calm_payload, "access_loosenings": access_rules.loosenings(None, [ar2])})[0] == "access_loosening_needs_admin"
    assert headless_stop(calm_payload) is None
    print("review_view self-check passed")


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.review_view`. Runs the review scenarios in order,
    each feeding the next."""
    spec, ts = _demo_specification_gate_stuck_session()
    first, b = _demo_legacy_escalation_interrupt_error(ts, spec)
    pp, settled = _demo_closed_review_offers_nothing(spec, b)
    ar2, baseline, calm_payload, calm, plan_review, at, sec, refused = _demo_time_rollout_acknowledgment_push(settled, pp, first)
    _demo_intro_names_verified_baseline(sec, plan_review, baseline, at, refused, calm, ar2, spec, calm_payload)


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.review_view
    _demo()
