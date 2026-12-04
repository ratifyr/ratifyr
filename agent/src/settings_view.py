"""The repository Settings page's view model, built server-side so the page only paints it
(AGENTS.md: the server decides, the frontend renders; agent/src/gate_view.py is the pattern).

Every user-visible string lives in SETTINGS_TEXT. `build_settings_view` is pure (the self-check
pins every section's shape), and `gather_settings_view` reads the DB and calls it. Sections:
- the sign-in posture banner;
- application authentication: modes, allowlist, role catalog, test users, and the effective
  personas tests sign in as;
- the app configuration list: origin, notes, `managed` flags, a secret's write-only state;
- the security alert filters (ZAP): who added each and when, admin-only add/remove;
- the last recorded change.

Not built: the allowlist preview against a route inventory (its source, Phase 3b, was set aside for
ZAP on 2026-10-24) and the Connect Entra panel (Phase 4).

`cd agent && uv run python -m src.settings_view` (pure; no DB, no network).
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from typing import TYPE_CHECKING, Any

from . import (
    access_policy,
    config,
    config_inventory,
    config_names,
    config_secrets,
    repo_auth_settings,
    repo_scan_policy,
    repo_test_config,
    repo_test_users,
    sandbox_env,
)

if TYPE_CHECKING:
    from .repo_governance import RepoPermissions

SETTINGS_TEXT: dict[str, Any] = {
    "title": "Settings — {owner}/{repo}",
    "subtitle": "These settings apply to your sessions on this repository.",
    "back": "← Back to repositories",
    # Posture banner (contract C3/C9).
    "posture_heading": "Sign-in",
    "posture_label": {
        "enforce": "Enforced",
        "preserve": "The app's own sign-in is preserved",
        "off": "Not enforced",
        "pending": "Not determined yet",
    },
    "posture_pending": "Determined at the next run's Tech Stack step, from the sign-in code it finds.",
    "evidence_heading": "Found in the code",
    "decision": "Admin decision: {posture}, by {who} on {when}.",
    "decision_reason": " Reason: {reason}",
    "decision_stale": " It was made for an earlier detection and no longer applies.",
    "action_enforce": "Enforce sign-in",
    "action_preserve": "Preserve the app's sign-in",
    "actions_hint": "Repository admins only. Recorded in the change history.",
    "reason_placeholder": "Reason (recorded with the decision)",
    "action_ack": "Acknowledge",
    "ack_hint": (
        "Sign-in is now set per repository and governs every run on it. Acknowledge it once (anyone "
        "with write access) -- you can do it now, before the next run. Until then, a run whose sign-in "
        "is enforced or preserved holds at the Tech Stack step, and a headless run exits with code 3."
    ),
    # Application authentication (one save: mode, allowlist, roles, test users).
    "access_heading": "Application authentication",
    "access_description": (
        "Repo-wide (shared with teammates). Which routes generated code must protect with sign-in, "
        "your app's roles, and who end-to-end tests sign in as."
    ),
    "modes": {
        "required": {"label": "Require authentication on all routes", "hint": "Default."},
        "anonymous_list": {"label": "Allow specific anonymous routes", "hint": None},
        "none": {
            "label": "No authentication enforcement",
            "hint": "For public apps, demos, or network-level auth. Switching to none doesn't remove auth code.",
        },
    },
    "routes_placeholder": "/\n/health\n/public/*",
    "routes_hint": (
        "One pattern per line, starting with /. Use an exact path like /health, or /public/* for "
        "everything under a path. A bare * is rejected -- choose \"No authentication enforcement\" instead."
    ),
    "roles_heading": "Roles",
    "roles_description": (
        "Your app's own role names. Test users may only hold roles listed here. A role's value can't "
        "be changed once saved."
    ),
    "roles_empty": "No roles yet.",
    "roles_add": "+ Add role",
    "role_placeholders": {"value": "Value (e.g. Admin)", "display_name": "Display name", "description": "Description (optional)"},
    "users_heading": "Test users",
    "users_description": (
        "Users the app is tested as. No passwords -- the test harness signs each one in through a "
        "local stand-in for Microsoft Entra ID."
    ),
    "users_empty": "No test users yet. Every role still gets an automatic test persona.",
    "users_add": "+ Add test user",
    "user_placeholders": {"name": "Name", "email": "email@test.local"},
    "personas_heading": "Who end-to-end tests sign in as",
    "personas_description": (
        "As last saved: your test users, an automatic persona for each role no test user holds, one "
        "persona holding every role (when there are two or more and no test user holds them all), and a "
        "signed-in user with no roles. Tag a test with a persona's tag to run it as that persona; "
        "untagged tests run as the user with no roles."
    ),
    "persona_auto_badge": "automatic",
    "no_roles": "(no roles)",
    "no_email": "(no email)",
    # App configuration (the repo's one config list; repo config values design).
    "config_heading": "App configuration",
    "config_description": (
        "The settings your app reads, shared by everyone on this repository and given to the app as "
        "environment variables whenever the platform starts it. Names use the app's own form -- "
        "Section:Key for .NET. Settings the AI declares or the code scan finds appear here on their own; "
        "fill in their values. Ordinary values are visible to anyone who can read the repository. "
        "Secrets are write-only: once set, a secret's value is never shown again. Values used inside "
        "the platform must be test or non-production credentials, never production ones. Sign-in "
        "settings are managed by the platform. Changing this list needs write (push) access."
    ),
    "config_unreadable": (
        "This repository's config list can't be read and needs repair. Ask a platform operator to fix "
        "the stored list; nothing here can be changed until then."
    ),
    "config_empty": "No settings yet. Add one, or they'll appear here once the AI declares them or the code scan finds them.",
    "config_add": "+ Add setting",
    "config_key_placeholder": "NAME or Section:Key",
    "config_value_placeholder": {"managed": "managed by the platform's sign-in", "secret": "new secret value", "plain": "value"},
    "config_managed_note": "Sign-in is simulated during tests, so the platform sets this.",
    "config_secret_label": "Secret",
    "config_secret_always": "A name like this is always a secret.",
    "config_required_label": "Required at startup",
    "config_secret_set": "Set",
    "config_secret_clear": "Clear",
    # Keyed by a row's secret_state.
    "config_secret_states": {"set": "set", "not set": "not set", "managed": "managed by the platform"},
    "config_origin": {
        "user": "Added by {who}", "user_unknown": "Added by a person",
        "ai": "Added by the AI (run {run})", "ai_unknown": "Added by the AI",
        "detected": "Found in existing code", "boot-error": "Found in a startup error",
    },
    "config_edited": "Last edited by {who}",
    "config_proposed_note": (
        "Proposed by the AI: the app already uses it, but unit and integration test runs get it only once a "
        "person confirms it. Review it, then Confirm it as it is or edit it -- either makes it yours."
    ),
    "config_confirm": "Confirm",
    "config_unread_note": "Not read by the code on {branch} as of run {run}; remove it if it's no longer needed.",
    "config_required_note": "Required at startup: while it is blank, runs stop and wait for a value.",
    "config_delete_confirm": {
        "value": 'Type "{confirm}" to remove this setting.',
        "secret": "Type \"{confirm}\" to remove this secret. Its value can't be recovered.",
    },
    # Security alert filters (ZAP design 2026-10-24 §6/§13): a repo admin's false positives, read at
    # every scan. `admin_only` is require_write's 403 sentence for the save; `unreadable` its 500.
    "zap_filters": {
        "heading": "Security alert filters",
        "description": (
            "Every end-to-end test run scans the app with OWASP ZAP, and its alerts block a merge until they "
            "are fixed. When an alert is a false positive on a path, a repository admin can filter it here: "
            "ZAP's rule id, the path (an exact path such as /api/health, or everything under a path such as "
            "/api/**), and why. A filter applies to every branch and session from the next scan, filtered "
            "alerts stay listed in the report, and every change is recorded in the change history."
        ),
        "empty": "No filters: every alert the scan finds counts.",
        "columns": {"rule_id": "Rule", "path": "Path", "reason": "Reason", "added": "Added"},
        "added": "{who}, {when}",
        "placeholders": {"rule_id": "Rule id (e.g. 10038)", "path": "/api/** or /api/health", "reason": "Why it is a false positive here"},
        # The add row's inputs' accessible names, and each row's ✕ (screen readers read these).
        "input_labels": {"rule_id": "ZAP rule id to filter", "path": "Path to filter it on", "reason": "Reason it is a false positive"},
        "remove_row": "Remove the filter for rule {rule_id} on {path}",
        "add": "Add filter",
        "remove": "Remove",
        "admin_hint": "Repository admins only.",
        "admin_only": (
            "Only a repository admin can change the security alert filters: a filter stops a security alert "
            "from blocking a merge"
        ),
        "unreadable": (
            "This repository's security alert filters can't be read and need repair: until a platform operator "
            "fixes the stored list, scans apply no filters and nothing here can be changed."
        ),
    },
    # Scan policy (repo_scan_policy): a repo admin's declared rule scopes the Code Health scan does not
    # count. `admin_only` is require_write's 403 sentence for the save; `unreadable` its 500.
    "scan_policy": {
        "heading": "Scan policy",
        "description": (
            "The Code Health scan counts every finding its tools report. When a whole rule class misfires on "
            "this repository's nature -- a tool that runs other programs by design, scripts that read files by "
            "name -- a repository admin can declare it out of scope here: the tool (as the Tools table names it), "
            "the rule id (exact, or a prefix ending in *), the paths it applies under (none = the whole "
            "repository) and why. Scoped findings leave the score but never the report: every scope is listed "
            "with the number it removed on every Metrics Report and in the Quality tab. Secrets and critical "
            "findings can never be scoped. The platform ignores tool config files in the repository on purpose; "
            "this is the one declared way."
        ),
        "empty": "No scopes: every finding the scan reports counts.",
        "columns": {"tool": "Tool", "rule_id": "Rule", "paths": "Under", "reason": "Reason"},
        "whole_repo": "whole repository",
        "editor_label": "Policy document (JSON)",
        "editor_hint": (
            '{"version": 1, "scopes": [{"tool": "bandit", "rule_id": "B603", "paths": ["agent"], '
            '"reason": "the agent runs other programs by design"}]} -- an empty scopes list clears the policy.'
        ),
        "save": "Save policy",
        "admin_hint": "Repository admins only.",
        "admin_only": (
            "Only a repository admin can change the scan policy: a scope removes findings from the health score"
        ),
        "unreadable": (
            "This repository's scan policy can't be read and needs repair: until a platform operator fixes the "
            "stored document, scans apply no scopes and nothing here can be changed."
        ),
    },
    # The ✕ buttons' tooltip (roles, test users, config rows).
    "remove": "Remove",
    # Last change (repo_auth_settings_history).
    "last_change": "Last change: {section}, by {who} on {when}.",
    "last_change_loosening": " It loosened sign-in.",
    # A section whose loosening isn't a sign-in change says what it did instead (M1).
    "last_change_loosening_by_section": {
        "access_loosening": " It approved access rules broader than the verified ones, or not compared with them.",
        "zap_filters": " It added a filter, so a security alert no longer blocks a merge on that path.",
    },
    "sections": {
        "auth_mode": "authentication mode", "anonymous_routes": "anonymous routes", "roles": "roles",
        "test_users": "test users", "posture_decision": "sign-in decision",
        "posture_ack": "sign-in acknowledgment", "detected_auth": "sign-in detection",
        "access_loosening": "access loosening approval", "config": "repo config values",
        "zap_filters": "security alert filters",
    },
}


def _when(value: Any) -> str:
    """'2026-10-06 14:03 UTC' from a naive-UTC DATETIME2 or an ISO string; '' when unknown."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    return value.strftime("%Y-%m-%d %H:%M UTC") if isinstance(value, datetime) else ""


def _posture(
    auth_mode: str, detected: dict[str, Any] | None, decision: dict[str, Any] | None, ack: dict[str, Any] | None,
) -> dict[str, Any]:
    """The sign-in posture section: the posture the run will use, whether detection is still pending, and
    which decisions and acknowledgments the admin can make here."""
    T = SETTINGS_TEXT
    resolved = access_policy.resolve_posture(auth_mode, detected, decision)
    # No detection yet: the next run's Tech Stack step detects it (enforced unless an admin opts out).
    pending = detected is None and auth_mode != "none"
    # Decisions matter only where the table allows one -- the same test PUT /repo-posture-decision
    # applies (R11): another provider, multi-tenant Entra, or a failed detection, once detected.
    decidable = detected is not None and resolved["decidable"]
    label = "pending" if pending else resolved["posture"]
    tone = "warn" if resolved["warn"] else "info"
    decision_text = _decision_text(decision, detected) if decision else None
    return {
        "heading": T["posture_heading"],
        "tone": tone,
        "label": T["posture_label"][label],
        # G4-01: before any detection the text is the pre-run line whatever the mode (spec §2) -- mode
        # none resolves "off" with a reason claiming the app has no sign-in, which nothing checked yet.
        "text": T["posture_pending"] if detected is None else resolved["reason"],
        "warn": resolved["warn"],
        "evidence_heading": T["evidence_heading"],
        "evidence": [f"{e.get('file')}: {e.get('signature')}" for e in (detected or {}).get("evidence") or []],
        "decision": decision_text,
        "actions": [{"posture": p, "label": T[f"action_{p}"]} for p in ("enforce", "preserve")] if decidable else [],
        "actions_hint": T["actions_hint"],
        "reason_placeholder": T["reason_placeholder"],
        # R27: the detection this banner shows -- PUT /repo-posture-decision answers 409 once it changed.
        "detected_fingerprint": None if detected is None else config_inventory.detected_fingerprint(detected),
        # R37/R68: the one-time rollout acknowledgment (push-level), offered whenever this repo has none
        # under the current POLICY_VERSION -- whatever the posture, before any detection too, so a repo
        # can be acknowledged before its first run -- except under the platform's own Entra lock.
        "ack": _ack_offer(resolved, ack),
    }


def _decision_text(decision: dict[str, Any], detected: dict[str, Any] | None) -> str:
    """The line describing an admin's posture decision: what was decided, by whom and when, the
    reason when one was given, and a stale note when the decision no longer matches the detection."""
    T = SETTINGS_TEXT
    text = T["decision"].format(
        posture=T["posture_label"].get(decision.get("posture"), decision.get("posture")),
        who=decision.get("decided_by") or "?", when=_when(decision.get("decided_at")),
    )
    if decision.get("reason"):
        text += T["decision_reason"].format(reason=decision["reason"])
    # The same match resolve_posture applies (R26, R55): access_policy.decision_matches, one helper.
    if detected is not None and not access_policy.decision_matches(decision, detected):
        text += T["decision_stale"]
    return text


def _ack_offer(resolved: dict[str, Any], ack: dict[str, Any] | None) -> dict[str, str] | None:
    """R37/R68: the one-time rollout acknowledgment (push-level) to offer, or None. Offered whenever
    this repo has none under the current POLICY_VERSION -- whatever the posture, before any
    detection too, so a repo can be acknowledged before its first run -- except under the
    platform's own Entra lock."""
    if resolved["locked_entra"] or (ack or {}).get("policy_version") == access_policy.POLICY_VERSION:
        return None
    T = SETTINGS_TEXT
    return {"label": T["action_ack"], "hint": T["ack_hint"]}


def _user_row(user: dict[str, Any], roles: list[dict[str, Any]], catalog_problems: list[str]) -> dict[str, Any]:
    """One test user as the page edits it, with what's wrong with it (R44): role_problems for this
    user alone (its sentences follow the catalog's own), and the roles the catalog doesn't list --
    the page paints them as removable chips, it never decides which they are."""
    values = {r.get("value") for r in roles}
    return {
        "slug": user["slug"], "name": user["name"], "email": user["email"], "roles": user["roles"],
        "problems": repo_auth_settings.role_problems(roles, [user])[len(catalog_problems):],
        "stray_roles": [r for r in user["roles"] if r not in values],
    }


def _access(settings: dict[str, Any], roles: list[dict[str, Any]], users: list[dict[str, Any]]) -> dict[str, Any]:
    """The access section: the sign-in modes with the selected one, the anonymous-route allowlist, and the
    role catalog and test users with their problems."""
    T = SETTINGS_TEXT
    mode = settings["auth_mode"]
    catalog_problems = repo_auth_settings.role_problems(roles)
    return {
        "heading": T["access_heading"],
        "description": T["access_description"],
        "modes": [
            {"value": m, "label": T["modes"][m]["label"], "hint": T["modes"][m]["hint"], "takes_routes": m == "anonymous_list"}
            for m in repo_auth_settings.AUTH_MODES
        ],
        "auth_mode": mode,
        "anonymous_routes": list(settings["anonymous_routes"]) if mode == "anonymous_list" else [],
        "routes_placeholder": T["routes_placeholder"],
        "routes_hint": T["routes_hint"],
        "roles": {
            "heading": T["roles_heading"], "description": T["roles_description"],
            "rows": [{**r, "locked": True} for r in roles],
            "empty": T["roles_empty"], "add": T["roles_add"], "placeholders": T["role_placeholders"],
            "description_max": config.AIDW_ROLE_DESCRIPTION_MAX_CHARS,
        },
        "users": {
            "heading": T["users_heading"], "description": T["users_description"],
            "rows": [_user_row(u, roles, catalog_problems) for u in users],
            "empty": T["users_empty"], "add": T["users_add"], "placeholders": T["user_placeholders"],
            "problems": repo_auth_settings.role_problems(roles, users),
        },
        "personas": {
            "heading": T["personas_heading"], "description": T["personas_description"],
            "rows": [
                {
                    "key": p["slug"], "name": p["name"], "email": p["email"] or T["no_email"],
                    "roles": ", ".join(p["roles"]) or T["no_roles"], "tag": f"@as:{p['slug']}",
                    "badge": T["persona_auto_badge"] if p["auto"] else None,
                }
                for p in repo_test_users.effective_personas(users, roles)
            ],
        },
    }


def _short_run(run_id: str) -> str:
    """The first four characters of a run id with an ellipsis, for display."""
    return f"{run_id[:4]}…"


def _origin_label(entry: dict[str, Any]) -> str:
    """Who added a config value, in words: a run (by its short id), a named user, or the origin's own
    label."""
    O = SETTINGS_TEXT["config_origin"]
    source, added_by = entry.get("source") or "user", str(entry.get("added_by") or "")
    if source == "ai":
        return O["ai"].format(run=_short_run(added_by[4:])) if added_by.startswith("run:") else O["ai_unknown"]
    if source == "user":
        return O["user"].format(who=added_by) if added_by else O["user_unknown"]
    return O[source]


# A secret row's state -> the tone the page paints it in (ok/warn/muted; the page maps a tone to a class).
_SECRET_STATE_TONE = {"set": "ok", "not set": "warn", "managed": "muted"}


def _config_row_notes(
    entry: dict[str, Any], *, T: dict[str, Any], env: str, managed: bool, secret: bool, saved: bool, updated_by: str,
    unread: Any, required: bool,
) -> dict[str, Any]:
    """_config_row's trailing keys: origin, edit/proposal/unread/required notes, Confirm, delete hint."""
    return {
        "origin_label": _origin_label(entry) if saved else None,
        "edited_note": T["config_edited"].format(who=updated_by) if updated_by and updated_by != entry.get("added_by") else None,
        "proposed_note": T["config_proposed_note"] if entry.get("proposed") and not secret else None,
        # I1: the row offers Confirm (the list PUT's `confirm_proposed`) while its value is the AI's.
        "confirmable": bool(entry.get("proposed")) and not secret and saved,
        "unread_note": (
            T["config_unread_note"].format(branch=unread["branch"], run=_short_run(unread["run_id"])) if unread else None
        ),
        "required_note": T["config_required_note"] if required else None,
        "delete_confirm_hint": (
            None if managed or not saved
            else T["config_delete_confirm"]["secret" if secret else "value"].format(
                confirm=repo_test_config.delete_confirmation(env, secret=secret))
        ),
    }


def _config_kind(
    entry: dict[str, Any], secret_names: set[str] | frozenset[str],
) -> tuple[str, bool, bool, str, str | None]:
    """A config row's classification: its env name ("" for a blank key), whether it is the
    platform's own sign-in identity (managed), whether it is a secret (never when managed), its kind
    ("managed" / "secret" / "plain") and, for a managed or secret row, its state ("managed", "set" when
    a stored secret by that env name exists, else "not set"; None for a plain row)."""
    env = sandbox_env.config_key_to_env(entry["key"]) if entry["key"] else ""
    managed = bool(env) and sandbox_env.is_platform_identity_env(env)
    secret = bool(entry.get("secret")) and not managed
    kind = "managed" if managed else "secret" if secret else "plain"
    secret_state = (
        "managed" if managed
        else ("set" if env.lower() in {n.lower() for n in secret_names} else "not set") if secret else None
    )
    return env, managed, secret, kind, secret_state


def _config_row(
    entry: dict[str, Any], secret_names: set[str] | frozenset[str] = frozenset(), *, saved: bool = True,
) -> dict[str, Any]:
    """One config-list row as the page paints it. A secret row carries its state ("set"/"not set"),
    never a value; `saved=False` is the blank row the page adds (editable key, nothing to confirm)."""
    T = SETTINGS_TEXT
    env, managed, secret, kind, secret_state = _config_kind(entry, secret_names)
    updated_by = str(entry.get("updated_by") or "")
    unread = entry.get("unread_on")
    required = bool(entry.get("required_at_startup"))
    return {
        "key": entry["key"],
        "value": "" if managed or secret else str(entry.get("value") or ""),
        "secret": secret,
        "source": entry.get("source") or "user",
        "env_name": env,
        "managed": managed,
        "value_placeholder": T["config_value_placeholder"][kind],
        "note": T["config_managed_note"] if managed else None,
        "purpose": str(entry.get("purpose") or ""),
        "required_at_startup": required,
        "key_editable": not saved,
        # C4: a secret-like name is always a secret; a sign-in row is the platform's.
        "kind_editable": not managed and not (env and config_names.is_secret_like(env)),
        "secret_state": secret_state,
        "secret_state_tone": _SECRET_STATE_TONE[secret_state] if secret_state else None,
        # A stored secret can be cleared; the page shows the button on this flag alone.
        "can_clear": secret_state == "set",
        **_config_row_notes(entry, T=T, env=env, managed=managed, secret=secret, saved=saved,
                            updated_by=updated_by, unread=unread, required=required),
    }


def _zap_filters(filters: list[dict[str, Any]], *, unreadable: bool, admin: bool) -> dict[str, Any]:
    """The security alert filters: each row with who added it and when, and the add/remove controls --
    enabled only for a repository admin (the save's own rule, require_write with loosening), and never
    while the stored list is unreadable."""
    Z = SETTINGS_TEXT["zap_filters"]
    editable = admin and not unreadable
    return {
        "heading": Z["heading"], "description": Z["description"],
        "notice": Z["unreadable"] if unreadable else None,
        "columns": Z["columns"],
        "rows": [
            {"rule_id": f["rule_id"], "path": f["path"], "reason": f["reason"],
             "added": Z["added"].format(who=f.get("added_by") or "?", when=_when(f.get("added_at"))),
             "remove_label": Z["remove_row"].format(rule_id=f["rule_id"], path=f["path"])}
            for f in filters
        ],
        "empty": Z["empty"], "placeholders": Z["placeholders"], "input_labels": Z["input_labels"],
        "reason_max": config.AIDW_ALERT_FILTER_REASON_MAX_CHARS,
        "add": {"label": Z["add"], "enabled": editable},
        "remove": {"label": Z["remove"], "enabled": editable},
        "hint": Z["admin_hint"],
    }


def _scan_policy(scopes: list[dict[str, Any]], *, unreadable: bool, admin: bool) -> dict[str, Any]:
    """The scan policy section: the stored scopes as rows, the document for the editor, and the save
    control -- enabled only for a repository admin (the save's own rule, require_write with loosening),
    and never while the stored document is unreadable."""
    P = SETTINGS_TEXT["scan_policy"]
    editable = admin and not unreadable
    return {
        "heading": P["heading"], "description": P["description"],
        "notice": P["unreadable"] if unreadable else None,
        "columns": P["columns"],
        "rows": [
            {"tool": s["tool"], "rule_id": s["rule_id"],
             "paths": ", ".join(s.get("paths") or []) or P["whole_repo"], "reason": s["reason"]}
            for s in scopes
        ],
        "empty": P["empty"],
        "document": json.dumps({"version": repo_scan_policy.POLICY_VERSION, "scopes": scopes}, indent=2),
        "editor_label": P["editor_label"], "editor_hint": P["editor_hint"],
        "save": {"label": P["save"], "enabled": editable},
        "hint": P["admin_hint"],
    }


def build_settings_view(
    *, owner: str, repo: str, settings: dict[str, Any], roles: list[dict[str, Any]], users: list[dict[str, Any]],
    detected: dict[str, Any] | None, decision: dict[str, Any] | None, config_entries: list[dict[str, Any]],
    last_change: dict[str, Any] | None, ack: dict[str, Any] | None = None,
    secret_names: set[str] | frozenset[str] = frozenset(), config_unreadable: bool = False,
    zap_filters: list[dict[str, Any]] | None = None, zap_filters_unreadable: bool = False, admin: bool = False,
    scan_policy: list[dict[str, Any]] | None = None, scan_policy_unreadable: bool = False,
) -> dict[str, Any]:
    """The whole Settings page. Pure; see the module docstring for the sections. `secret_names` are
    the secrets that have a stored value (config_secrets.secret_names_set) -- names only. `admin`: the
    caller is a repository admin, in GitHub's word (repo_governance)."""
    T = SETTINGS_TEXT
    users = repo_test_users.normalize_users(users)
    last = None
    if last_change:
        last = T["last_change"].format(
            section=T["sections"].get(last_change["section"], last_change["section"]),
            who=last_change.get("changed_by") or "?", when=_when(last_change.get("changed_at")),
        ) + (T["last_change_loosening_by_section"].get(last_change["section"], T["last_change_loosening"])
             if last_change.get("loosening") else "")
    return {
        "title": T["title"].format(owner=owner, repo=repo),
        "subtitle": T["subtitle"],
        "back": T["back"],
        "posture": _posture(settings["auth_mode"], detected, decision, ack),
        "access": _access(settings, roles, users),
        "test_config": {
            "heading": T["config_heading"], "description": T["config_description"],
            "notice": T["config_unreadable"] if config_unreadable else None,
            "rows": [_config_row(e, secret_names) for e in config_entries],
            "new_row": _config_row({"key": "", "value": "", "secret": False, "source": "user"}, saved=False),
            "empty": T["config_empty"], "add": T["config_add"], "key_placeholder": T["config_key_placeholder"],
            "secret_states": T["config_secret_states"],
            **{k: T[f"config_{k}"] for k in ("secret_label", "secret_always", "required_label", "secret_set", "secret_clear", "confirm")},
        },
        "zap_filters": _zap_filters(zap_filters or [], unreadable=zap_filters_unreadable, admin=admin),
        "scan_policy": _scan_policy(scan_policy or [], unreadable=scan_policy_unreadable, admin=admin),
        "last_change": last,
        "remove": T["remove"],
    }


async def gather_settings_view(
    owner: str, repo: str, user_login: str | None = None, *, perms: RepoPermissions | None = None,
) -> dict[str, Any]:
    """Read everything the page shows and build it. `user_login` is accepted and ignored. `perms` are
    the caller's, from GitHub (repo_governance.fetch_repo_permissions); None (not checked) = not an
    admin, so the admin-only controls stay disabled."""
    async def config_list() -> list[dict[str, Any]] | None:
        """The repository's test config values, or None when they are unreadable (only that section then
        says so)."""
        try:
            return await repo_test_config.get_config(owner, repo)
        except repo_test_config.ConfigUnreadable:
            return None  # the config section says so; every other section is still good

    async def zap_filters() -> list[dict[str, Any]] | None:
        """The repository's ZAP alert filters, or None when they are unreadable (only that section then
        says so)."""
        try:
            return await repo_auth_settings.read_zap_filters(owner, repo)
        except repo_auth_settings.ZapFiltersUnreadable:
            return None  # the same: only this section says so

    async def scan_policy() -> list[dict[str, Any]] | None:
        """The repository's scan-policy scopes, or None when the stored policy is unreadable (only that
        section then says so)."""
        try:
            return await repo_scan_policy.read_policy(owner, repo)
        except repo_scan_policy.ScanPolicyUnreadable:
            return None  # the same: only this section says so

    # Two concurrent groups, not one 11-argument gather: typeshed types asyncio.gather's results only
    # up to 10 awaitables, past that every result widens to the union of all of them.
    (settings, roles, users, detected, decision, ack, entries, last, secret_names, filters), scopes = await asyncio.gather(
        asyncio.gather(
            repo_auth_settings.get_settings(owner, repo),
            repo_auth_settings.get_roles(owner, repo),
            repo_test_users.get_users(owner, repo),
            repo_auth_settings.get_detected_auth(owner, repo),
            repo_auth_settings.get_posture_decision(owner, repo),
            repo_auth_settings.get_posture_ack(owner, repo),
            config_list(),
            repo_auth_settings.latest_history(owner, repo),
            config_secrets.secret_names_set(owner, repo),
            zap_filters(),
        ),
        scan_policy(),
    )
    return build_settings_view(
        owner=owner, repo=repo, settings=settings, roles=roles, users=users, detected=detected,
        decision=decision, config_entries=entries or [], last_change=last, ack=ack,
        secret_names=secret_names, config_unreadable=entries is None,
        zap_filters=filters, zap_filters_unreadable=filters is None, admin=bool(perms and perms.admin),
        scan_policy=scopes, scan_policy_unreadable=scopes is None,
    )


def _demo_posture_contract_c3_c9():
    """Self-check of the posture section and its contract cases; returns the fixtures and view builder the
    later checks reuse."""
    import json

    T = SETTINGS_TEXT
    req = {"auth_mode": "required", "anonymous_routes": []}
    catalog = [{"value": "Admin", "display_name": "Administrator", "description": "Full access"},
               {"value": "Auditor", "display_name": "Auditor", "description": ""}]
    users = [{"name": "Ada", "email": "ada@x.test", "roles": ["Admin"], "slug": "ada-x-test"}]
    entries = [{"key": "AzureAd:ClientId", "value": "", "secret": False, "source": "detected"},
               {"key": "Api:BaseUrl", "value": "http://x", "secret": False, "source": "user"},
               {"key": "Stripe:Key", "value": "", "secret": True, "source": "user"}]
    clerk = {"status": "detected", "kind": "custom", "tenancy": None, "platform_scaffolded": False,
             "evidence": [{"file": "middleware.ts", "signature": "clerkMiddleware"}],
             "detected_at": "2026-10-06T00:00:00+00:00"}

    def view(**overrides: Any) -> dict[str, Any]:
        """The settings view for the fixture repository with the given arguments overridden."""
        args: dict[str, Any] = {
            "owner": "acme", "repo": "app", "settings": req, "roles": catalog, "users": users,
            "detected": None, "decision": None, "config_entries": entries, "last_change": None,
            "ack": None,
        }
        return build_settings_view(**{**args, **overrides})

    v = view()
    json.dumps(v)  # the endpoint returns it as-is
    assert v["title"] == "Settings — acme/app", v["title"]

    # Posture (contract C3/C9). Before any detection: no verdict yet, nothing to decide -- but R68: the
    # one-time acknowledgment is offered whenever this repo has none under the current POLICY_VERSION,
    # whatever the posture, so it can be given before the first run (headless would exit 3 without it).
    owed = {"label": T["action_ack"], "hint": T["ack_hint"]}
    acked = {"policy_version": access_policy.POLICY_VERSION}
    p = v["posture"]
    assert (p["label"], p["text"], p["tone"]) == (T["posture_label"]["pending"], T["posture_pending"], "info"), p
    assert p["actions"] == [] and p["evidence"] == [] and p["decision"] is None, p
    assert p["detected_fingerprint"] is None and p["ack"] == owed, p
    assert view(ack=acked)["posture"]["ack"] is None
    assert view(ack={"policy_version": "0"})["posture"]["ack"] == owed, "an older version's ack is owed again"
    # A Clerk brownfield app: enforced by default (P31, user directive 2026-10-16), nothing held; an
    # admin may opt out (preserve) or confirm.
    p = view(detected=clerk)["posture"]
    assert p["tone"] == "info" and p["label"] == T["posture_label"]["enforce"], p
    assert "by default" in p["text"] and "keep the app's own sign-in" in p["text"], p
    assert [a["posture"] for a in p["actions"]] == ["enforce", "preserve"], p
    assert p["evidence"] == ["middleware.ts: clerkMiddleware"], p
    # R27: the decision PUT sends back exactly what this banner shows. R68: Acknowledge is offered here
    # too (an admin's decision would also acknowledge).
    assert p["detected_fingerprint"] == config_inventory.detected_fingerprint(clerk) and p["ack"] == owed, p
    return _demo_posture_decided_line(T, acked, catalog, clerk, owed, p, req, users, v, view)


def _demo_posture_decided_line(T, acked, catalog, clerk, owed, p, req, users, v, view):
    """Self-check, continued from _demo_posture_contract_c3_c9: ...decided: the line names who and when."""
    # ...decided: the line names who and when; an admin can still change it.
    decision = {"posture": "preserve", "decided_by": "alice", "decided_at": "2026-10-06T12:00:00+00:00",
                "reason": "Clerk app", "detected_fingerprint": config_inventory.detected_fingerprint(clerk)}
    p = view(detected=clerk, decision=decision)["posture"]
    assert p["label"] == T["posture_label"]["preserve"] and p["tone"] == "info" and p["actions"], p
    assert "alice" in p["decision"] and "2026-10-06 12:00 UTC" in p["decision"] and "Clerk app" in p["decision"], p
    assert T["decision_stale"] not in p["decision"], p
    # ...a different detection voids it: shown as stale, back to the default (enforce), still decidable.
    p = view(detected={**clerk, "kind": "google"}, decision=decision)["posture"]
    assert T["decision_stale"] in p["decision"] and p["label"] == T["posture_label"]["enforce"] and p["actions"], p
    # ...and so does a new detection with the same fingerprint (R55: it flipped back -- a new seq).
    p = view(detected={**clerk, "seq": 4}, decision={**decision, "detection_seq": 2})["posture"]
    assert T["decision_stale"] in p["decision"] and p["label"] == T["posture_label"]["enforce"], p
    # Detection failed: enforced by default, and an admin may still opt out.
    p = view(detected={**clerk, "status": "unknown", "kind": "none", "evidence": []})["posture"]
    assert p["label"] == T["posture_label"]["enforce"] and p["tone"] == "info" and p["actions"], p
    assert p["text"].startswith("The platform couldn't tell how this app signs users in"), p
    # Single-tenant Entra and platform-scaffolded: enforced, nothing to decide. Mode none: likewise.
    entra = {**clerk, "kind": "entra", "tenancy": "single"}
    p = view(detected=entra)["posture"]
    assert p["label"] == T["posture_label"]["enforce"] and not p["actions"], p
    # R37: a running enforce posture owes the one-time acknowledgment (push-level) until it is given
    # under this policy version; the platform's own lock never asks.
    assert p["ack"] == owed, p
    assert view(detected=entra, ack=acked)["posture"]["ack"] is None
    assert not view(detected={**entra, "platform_scaffolded": True})["posture"]["actions"]
    assert view(detected={**entra, "platform_scaffolded": True})["posture"]["ack"] is None
    none_mode = view(settings={"auth_mode": "none", "anonymous_routes": []}, detected=clerk)["posture"]
    assert not none_mode["actions"] and none_mode["ack"] == owed, "R68: whatever the posture"
    # G4-01: before any detection the text never claims what nothing has checked yet ("the app has no
    # sign-in of its own"): mode none still reads "Not enforced", but the line is the pre-run one.
    assert view(settings={"auth_mode": "none", "anonymous_routes": []})["posture"]["text"] == T["posture_pending"], "spec §2: before the first run"
    # R8: multi-tenant Entra is enforced by default too, with its warning; an admin may opt out.
    p = view(detected={**entra, "tenancy": "multi"})["posture"]
    return T, req, catalog, users, v, view, p


def _demo_access_modes_server_allowlist(p, T, view, v):
    """Self-check of the access modes, the anonymous-route allowlist and the test-config rows; returns
    what the next check reuses."""
    from unittest.mock import patch
    assert p["actions"] and p["warn"] and p["tone"] == "warn" and p["label"] == T["posture_label"]["enforce"], p

    # Access: modes from the server, the allowlist only under its own mode, the 'none' copy.
    a = view(settings={"auth_mode": "anonymous_list", "anonymous_routes": ["/health"]})["access"]
    assert [m["value"] for m in a["modes"]] == list(repo_auth_settings.AUTH_MODES), a["modes"]
    assert [m["takes_routes"] for m in a["modes"]] == [False, True, False], a["modes"]
    assert (a["auth_mode"], a["anonymous_routes"]) == ("anonymous_list", ["/health"]), a
    assert "doesn't remove auth code" in a["modes"][2]["hint"], a["modes"][2]
    assert view(settings={"auth_mode": "required", "anonymous_routes": ["/stale"]})["access"]["anonymous_routes"] == []
    # Roles: saved values are locked (immutable); the description cap is the live setting.
    assert all(r["locked"] for r in a["roles"]["rows"]) and len(a["roles"]["rows"]) == 2, a["roles"]
    with patch.object(config, "AIDW_ROLE_DESCRIPTION_MAX_CHARS", 120):
        assert view()["access"]["roles"]["description_max"] == 120
    # Personas: Ada (declared), an automatic Auditor, the automatic all-roles persona (two catalog
    # roles and Ada holds only Admin, R138), the no-role user -- each with its exact tag.
    rows = a["personas"]["rows"]
    assert [(r["tag"], r["badge"]) for r in rows] == [
        ("@as:ada-x-test", None), ("@as:role-auditor", T["persona_auto_badge"]),
        ("@as:all-roles", T["persona_auto_badge"]), ("@as:no-role", T["persona_auto_badge"]),
    ], rows
    assert rows[0]["roles"] == "Admin" and rows[2]["roles"] == "Admin, Auditor" and rows[3]["roles"] == T["no_roles"], rows
    return _demo_test_user_slugs(T, view, v, a, rows)


def _demo_test_user_slugs(T, view, v, a, rows):
    """Self-check, continued from _demo_access_modes_server_allowlist: Test users carry their stable slug back to the save."""
    # Test users carry their stable slug back to the save; a Phase 0b role outside the catalog is
    # flagged before the user hits Save -- per user (R44: the page only paints what it is given).
    assert a["users"]["rows"] == [{"slug": "ada-x-test", "name": "Ada", "email": "ada@x.test", "roles": ["Admin"],
                                   "problems": [], "stray_roles": []}], a["users"]
    bob_users = view(users=[{"name": "Bob", "roles": ["Content Editor", "Admin"]}])["access"]["users"]
    stray = bob_users["problems"]
    assert len(stray) == 1 and "Content Editor" in stray[0], stray
    assert bob_users["rows"][0]["problems"] == stray and bob_users["rows"][0]["stray_roles"] == ["Content Editor"], bob_users

    # Test config: identity rows are managed (value-less, read-only); secrets are write-only.
    rows = v["test_config"]["rows"]
    assert [(r["key"], r["managed"], r["env_name"]) for r in rows] == [
        ("AzureAd:ClientId", True, "AzureAd__ClientId"), ("Api:BaseUrl", False, "Api__BaseUrl"),
        ("Stripe:Key", False, "Stripe__Key"),
    ], rows
    assert [r["value_placeholder"] for r in rows] == [T["config_value_placeholder"][k] for k in ("managed", "plain", "secret")]
    assert rows[0]["note"] == T["config_managed_note"] and rows[1]["note"] is None
    assert v["test_config"]["new_row"]["managed"] is False and v["test_config"]["new_row"]["key"] == ""

    # App configuration (repo config values): every origin in words, a secret's write-only state,
    # the notes, and the typed confirmation each removal asks for -- all from SETTINGS_TEXT.
    cfg = view(config_entries=[
        {"key": "API_URL", "value": "http://x", "source": "user", "added_by": "alice"},
        {"key": "LEGACY", "value": "", "source": "user"},
        {"key": "PAGE_SIZE", "value": "20", "source": "ai", "added_by": "run:9ac8f00d", "proposed": True,
         "required_at_startup": True, "purpose": "Rows per page", "unread_on": {"branch": "feat/x", "run_id": "77aa0000"}},
        {"key": "STRIPE_API_KEY", "value": "", "secret": True, "source": "ai", "added_by": "run:9ac8f00d"},
        {"key": "SENDGRID_KEY", "value": "", "secret": True, "source": "detected"},
        {"key": "Mail:Host", "value": "", "source": "boot-error", "updated_by": "bob"},
        {"key": "AzureAd:ClientId", "value": "", "source": "detected"},
    ], secret_names={"STRIPE_API_KEY", "STALE_TOKEN"})["test_config"]
    rows = cfg["rows"]
    assert cfg["heading"] == "App configuration", cfg["heading"]
    assert "test or non-production credentials" in cfg["description"], "C2 restated in the intro"
    assert [r["origin_label"] for r in rows] == [
        "Added by alice", "Added by a person", "Added by the AI (run 9ac8…)", "Added by the AI (run 9ac8…)",
        "Found in existing code", "Found in a startup error", "Found in existing code"], rows
    assert [r["secret_state"] for r in rows] == [None, None, None, "set", "not set", None, "managed"], rows
    assert cfg["secret_states"] == T["config_secret_states"] and set(cfg["secret_states"]) == {"set", "not set", "managed"}
    return rows, cfg


def _demo_server_picks_state_s(rows, cfg, view, T, v, catalog, users, req):
    """Self-check that the server picks every secret state's tone and the clear action, and that an
    unreadable config degrades only its own section; returns what the last check reuses."""
    import json
    from unittest.mock import patch
    # The server picks each state's tone; the page only maps a tone to a class.
    assert [r["secret_state_tone"] for r in rows] == [None, None, None, "ok", "warn", None, "muted"], rows
    assert cfg["new_row"]["secret_state_tone"] is None and cfg["notice"] is None
    assert [r["can_clear"] for r in rows] == [False, False, False, True, False, False, False] and cfg["new_row"]["can_clear"] is False
    # A secret's stored name matches case-insensitively (the table's collation).
    assert view(config_entries=[{"key": "STRIPE_API_KEY", "secret": True}], secret_names={"stripe_api_key"})[
        "test_config"]["rows"][0]["secret_state"] == "set"
    assert [r["proposed_note"] is not None for r in rows] == [False, False, True, False, False, False, False], rows
    assert rows[2]["proposed_note"] == T["config_proposed_note"] and rows[2]["purpose"] == "Rows per page", rows[2]
    # I1: a proposed value offers Confirm (the page shows the button on this flag alone, its label from
    # the server); nothing else does -- a secret never holds a proposed value.
    assert [r["confirmable"] for r in rows] == [False, False, True, False, False, False, False], rows
    assert cfg["confirm"] == T["config_confirm"] and cfg["new_row"]["confirmable"] is False
    assert rows[2]["required_note"] == T["config_required_note"] and rows[2]["required_at_startup"] is True, rows[2]
    assert all(r["required_note"] is None for i, r in enumerate(rows) if i != 2), rows
    assert rows[2]["unread_note"] == T["config_unread_note"].format(branch="feat/x", run="77aa…"), rows[2]
    assert all(r["unread_note"] is None for i, r in enumerate(rows) if i != 2), rows
    assert rows[5]["edited_note"] == "Last edited by bob" and rows[0]["edited_note"] is None, rows
    assert rows[0]["delete_confirm_hint"] == T["config_delete_confirm"]["value"].format(confirm="API_URL"), rows[0]
    assert rows[3]["delete_confirm_hint"] == T["config_delete_confirm"]["secret"].format(confirm="delete STRIPE_API_KEY")
    assert rows[6]["delete_confirm_hint"] is None, "a managed row can't be removed"
    return _demo_secret_like_names(rows, cfg, view, T, v, catalog, users, req, json, patch)


def _demo_secret_like_names(rows, cfg, view, T, v, catalog, users, req, json, patch):
    """Self-check, continued from _demo_server_picks_state_s: A secret-like name is always a secret (C4) and a managed row is the platform's."""
    # A secret-like name is always a secret (C4) and a managed row is the platform's: neither flips kind.
    assert [r["kind_editable"] for r in rows] == [True, True, True, False, False, True, False], rows
    assert not any(r["key_editable"] for r in rows) and rows[3]["value"] == "" and rows[6]["value"] == ""
    new = cfg["new_row"]
    assert (new["key_editable"], new["kind_editable"], new["delete_confirm_hint"], new["origin_label"], new["secret_state"]) == (
        True, True, None, None, None), new
    for k in ("secret_label", "secret_always", "required_label", "secret_set", "secret_clear"):
        assert cfg[k] == T[f"config_{k}"], k

    assert v["remove"] == T["remove"] == "Remove", v["remove"]
    # The stale "enforcement needs Key Vault auth secrets" copy is gone from the whole page.
    assert "Key Vault above" not in json.dumps(v) and "ClientSecret" not in json.dumps(v)

    # Last change: the newest history row, in words.
    assert v["last_change"] is None
    last = view(last_change={"section": "test_users", "changed_by": "bob",
                             "changed_at": datetime(2026, 10, 6, 9, 30), "loosening": False})["last_change"]
    assert last == T["last_change"].format(section=T["sections"]["test_users"], who="bob", when="2026-10-06 09:30 UTC"), last
    loosened = view(last_change={"section": "auth_mode", "changed_by": "a", "changed_at": None, "loosening": True})
    assert loosened["last_change"].endswith(T["last_change_loosening"]), loosened["last_change"]
    # An admin's Plan-review approval of an access loosening (Auth Phase 2) reads in words, not as its key.
    plan_ack = view(last_change={"section": "access_loosening", "changed_by": "alice", "changed_at": None, "loosening": True})
    assert plan_ack["last_change"].startswith("Last change: access loosening approval, by alice"), plan_ack["last_change"]
    assert plan_ack["last_change"].endswith(
        " It approved access rules broader than the verified ones, or not compared with them."), plan_ack["last_change"]
    assert "sign-in" not in plan_ack["last_change"], plan_ack["last_change"]  # M1: not a sign-in change

    # A corrupt stored config list costs only the config section: the rest of the page is intact and the
    # config section says it needs repair (instead of a bare 500 for the whole page).
    from unittest.mock import AsyncMock

    async def corrupt(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in for get_config that raises ConfigUnreadable."""
        raise repo_test_config.ConfigUnreadable("corrupt")

    from contextlib import ExitStack

    from .repo_governance import RepoPermissions

    filters = [{"rule_id": "10038", "path": "/api/**", "reason": "JSON only", "added_by": "ada",
                "added_at": "2026-10-24T09:15:00+00:00"}]

    def gathered(get_config: Any, read_zap_filters: Any, perms: RepoPermissions | None = None) -> dict[str, Any]:
        """gather_settings_view over fake reads: these two as given, every other one a fixed answer."""
        with ExitStack() as stack:
            for target, name, value in (
                (repo_auth_settings, "get_settings", dict(req)), (repo_auth_settings, "get_roles", catalog),
                (repo_test_users, "get_users", users), (repo_auth_settings, "get_detected_auth", None),
                (repo_auth_settings, "get_posture_decision", None), (repo_auth_settings, "get_posture_ack", None),
                (repo_auth_settings, "latest_history", None), (config_secrets, "secret_names_set", set()),
            ):
                stack.enter_context(patch.object(target, name, AsyncMock(return_value=value)))
            stack.enter_context(patch.object(repo_test_config, "get_config", get_config))
            stack.enter_context(patch.object(repo_auth_settings, "read_zap_filters", read_zap_filters))
            stack.enter_context(patch.object(repo_scan_policy, "read_policy", AsyncMock(return_value=[
                {"tool": "bandit", "rule_id": "B603", "paths": ["agent"], "reason": "the agent runs other programs by design"},
            ])))
            return asyncio.run(gather_settings_view("o", "r", perms=perms))

    broken = gathered(corrupt, AsyncMock(return_value=filters))
    return filters, broken, gathered


def _demo_scan_policy_stored_scopes(broken, T, view, filters, gathered):
    """Self-check of the stored scan-policy scopes and of the ZAP filter section, including the unreadable
    case."""
    import json
    from unittest.mock import AsyncMock, patch

    from .repo_governance import RepoPermissions
    assert broken["test_config"]["notice"] == T["config_unreadable"] and broken["test_config"]["rows"] == [], broken["test_config"]
    assert [r["value"] for r in broken["access"]["roles"]["rows"]] == ["Admin", "Auditor"] and broken["access"]["users"]["rows"], broken["access"]
    assert broken["zap_filters"]["notice"] is None and len(broken["zap_filters"]["rows"]) == 1, broken["zap_filters"]
    # Scan policy: the stored scopes as rows (paths joined, "whole repository" when none), the document
    # the editor shows, every word from SETTINGS_TEXT; the save enabled only for a repository admin.
    P = T["scan_policy"]
    sp = broken["scan_policy"]
    assert sp["rows"] == [{"tool": "bandit", "rule_id": "B603", "paths": "agent", "reason": "the agent runs other programs by design"}], sp
    assert json.loads(sp["document"]) == {"version": 1, "scopes": [{"tool": "bandit", "rule_id": "B603", "paths": ["agent"], "reason": "the agent runs other programs by design"}]}
    assert (sp["heading"], sp["notice"], sp["save"]) == (P["heading"], None, {"label": P["save"], "enabled": False}), sp
    none_sp = _scan_policy([], unreadable=False, admin=True)
    assert none_sp["rows"] == [] and none_sp["empty"] == P["empty"] and none_sp["save"]["enabled"] is True, none_sp
    assert _scan_policy([{"tool": "lizard", "rule_id": "x", "paths": [], "reason": "r"}], unreadable=False, admin=True)["rows"][0]["paths"] == P["whole_repo"]
    bad_sp = _scan_policy([], unreadable=True, admin=True)
    assert bad_sp["notice"] == P["unreadable"] and bad_sp["save"]["enabled"] is False, "unreadable: say so, change nothing"

    # Security alert filters: every row with who and when, every word from SETTINGS_TEXT; the add/remove
    # controls enabled only for a repository admin (GitHub's word, never the page's).
    Z = T["zap_filters"]
    z = view()["zap_filters"]
    assert (z["heading"], z["rows"], z["empty"], z["notice"]) == (Z["heading"], [], Z["empty"], None), z
    assert z["add"] == {"label": Z["add"], "enabled": False} and z["remove"] == {"label": Z["remove"], "enabled": False}, z
    z = view(zap_filters=filters, admin=True)["zap_filters"]
    assert z["rows"] == [{"rule_id": "10038", "path": "/api/**", "reason": "JSON only", "added": "ada, 2026-10-24 09:15 UTC",
                          "remove_label": "Remove the filter for rule 10038 on /api/**"}], z
    _demo_accessible_names(T, view, filters, gathered, AsyncMock, RepoPermissions, Z, patch, z)


def _demo_accessible_names(T, view, filters, gathered, AsyncMock, RepoPermissions, Z, patch, z) -> None:
    """Self-check, continued from _demo_scan_policy_stored_scopes: Every input and every ✕ has an accessible name, from SETTINGS_TEXT (the page hardcodes none)."""
    # Every input and every ✕ has an accessible name, from SETTINGS_TEXT (the page hardcodes none).
    assert z["input_labels"] == Z["input_labels"] and set(Z["input_labels"]) == set(Z["placeholders"]), z["input_labels"]
    assert all(z["input_labels"].values()), z["input_labels"]
    assert z["add"]["enabled"] and z["remove"]["enabled"] and z["columns"] == Z["columns"] and z["hint"] == Z["admin_hint"], z
    assert z["reason_max"] == config.AIDW_ALERT_FILTER_REASON_MAX_CHARS
    with patch.object(config, "AIDW_ALERT_FILTER_REASON_MAX_CHARS", 9):
        assert view()["zap_filters"]["reason_max"] == 9
    assert not view(zap_filters=filters)["zap_filters"]["add"]["enabled"], "push-only: controls disabled"
    # The change history names the section in words, and an added filter says what it loosened.
    zap_last = view(last_change={"section": "zap_filters", "changed_by": "ada", "changed_at": None, "loosening": True})["last_change"]
    assert zap_last.startswith("Last change: security alert filters, by ada") and zap_last.endswith(
        T["last_change_loosening_by_section"]["zap_filters"]), zap_last
    assert set(T["sections"]) == set(repo_auth_settings.HISTORY_SECTIONS), "every history section has a label"
    # The admin bit comes from the caller's perms; none checked = not an admin. A corrupt stored list
    # costs only this section: its notice, no rows, controls disabled even for an admin.
    for perms, admin in ((None, False), (RepoPermissions("ada", True, False), False), (RepoPermissions("ada", True, True), True)):
        z = gathered(AsyncMock(return_value=[]), AsyncMock(return_value=filters), perms)["zap_filters"]
        assert z["add"]["enabled"] is admin and z["remove"]["enabled"] is admin and len(z["rows"]) == 1, (perms, z)

    async def unreadable(owner: str, repo: str) -> list[dict[str, Any]]:
        """Stand-in for read_zap_filters that raises ZapFiltersUnreadable."""
        raise repo_auth_settings.ZapFiltersUnreadable("corrupt")

    page = gathered(AsyncMock(return_value=[]), unreadable, RepoPermissions("ada", True, True))
    z = page["zap_filters"]
    assert z["notice"] == Z["unreadable"] and z["rows"] == [] and not z["add"]["enabled"] and not z["remove"]["enabled"], z
    assert page["access"]["roles"]["rows"] and page["test_config"]["notice"] is None, "only this section degrades"
    print("settings_view self-check: ok")


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.settings_view`. Runs the settings-view scenarios in
    order, each feeding the next."""
    T, req, catalog, users, v, view, p = _demo_posture_contract_c3_c9()
    rows, cfg = _demo_access_modes_server_allowlist(p, T, view, v)
    filters, broken, gathered = _demo_server_picks_state_s(rows, cfg, view, T, v, catalog, users, req)
    _demo_scan_policy_stored_scopes(broken, T, view, filters, gathered)


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.settings_view
    _demo()
