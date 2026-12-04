"""metrics-exit's pure input checks: the manifest and screenshot problems the exit criteria read,
the manifest-completion decision, and the tech-stack test-command probe preflight_nodes uses.
Stdlib only.

History: extracted from exit_nodes.verify_exit_readiness (2026-09-30, Task 14) so a same-turn Stop
hook could run it inside the sandbox. That hook (check-exit-readiness-stop.mjs), the byte-mirrored copy
of this file, the model-reason stale-blocker filter and the hand-ported app classifier the hook needed
were removed with the Metrics Report (spec 2026-10-08, section 10): the verdict is computed by code
from structured exit criteria and the model no longer writes merge_ready or blocking reasons, so there
is nothing stale left to filter and nothing to nudge in-turn.
"""

from __future__ import annotations

from typing import Any


def _presence_values(entry: Any) -> list[Any]:
    """The `values` list of a PresenceList-shaped dict, tolerating a legacy bare list or a
    missing/None field. A private copy of schemas.presence_values: this module stays stdlib-only."""
    if isinstance(entry, dict):
        return list(entry.get("values") or [])
    if isinstance(entry, list):
        return list(entry)
    return []


# Deterministic phrases, named once so each producer and its readers can't drift apart.
NO_SCREENSHOTS_REASON = "UI application but no e2e screenshots were captured"
TERMINAL_FAILURE_MARKER = "terminal pipeline failure recorded at"
# exit_nodes' wording for an attempt whose intake refused a targeted fix as stuck (graph state
# targeted_fix_refused, which only that attempt carries).
TARGETED_FIX_REFUSED_MARKER = "targeted fix refused as stuck"


# ---------------------------------------------------------------------------------------------
# Manifest completion.
# ---------------------------------------------------------------------------------------------


def combined_test_command_from_apps(apps: list[dict[str, Any]]) -> str | None:
    """One combined `cd <path> && <command>` per app, joined with ` && `, from manifest.json's
    own app_check.apps -- the fallback the manifest-completion step reaches for when
    `resolve_test_command(tech_stack)` returns None (tech-stack's own languages/package_managers
    are empty) AND a fixing agent has already added a per-app `test_command` directly to one or
    more app objects.

    A bare per-app command ("npm test") is not yet runnable from the repo root without first
    `cd`-ing into that app's own path, which this function supplies; a `runtime`-based guess
    (python -> pytest, node -> npm test) covers an app whose own test_command is still missing, so
    ONE app carrying it is enough to unblock the whole manifest rather than requiring every app to.

    Purely documentary output (nothing in this codebase executes manifest.json's test_command --
    unlike coverage_commands, which IS replayed and validated), so no path validation is applied
    here."""
    segments: list[str] = []
    for app in apps:
        path = app.get("path")
        if not path:
            continue
        command = app.get("test_command")
        if not command:
            runtime = app.get("runtime")
            command = {"python": "python3 -m pytest", "node": "npm test"}.get(str(runtime))
        if command:
            segments.append(f"cd {path} && {command}")
    return " && ".join(segments) or None


def resolve_manifest_updates(
    manifest: dict[str, Any],
    *,
    resolved_apps: list[dict[str, Any]] | None,
    scan_fingerprint: str | None,
    resolved_test_command: str | None,
    coverage_entries: list[Any] | None,
) -> dict[str, Any]:
    """The `updates` dict manifest completion persists into
    manifest.json, given already-computed candidate values -- callers only compute
    `resolved_apps`/`resolved_test_command`/`coverage_entries` when the corresponding manifest
    field is ALREADY missing (this function re-checks that too, so passing a value the manifest
    doesn't need is harmless), preserving the real gate's own conditional-computation cost profile
    (it only calls the expensive `app_discovery.collect_evidence` sandbox scan when apps are
    genuinely missing)."""
    updates: dict[str, Any] = {}
    app_check = manifest.get("app_check") or {}
    if not (app_check.get("apps") or []) and resolved_apps:
        updates["app_check"] = {"apps": resolved_apps, "evidence_fingerprint": scan_fingerprint}
    if not manifest.get("test_command") and resolved_test_command:
        updates["test_command"] = resolved_test_command
    if not manifest.get("coverage_commands") and coverage_entries:
        updates["coverage_commands"] = coverage_entries
    return updates


# ---------------------------------------------------------------------------------------------
# Presence and screenshot checks.
# ---------------------------------------------------------------------------------------------


def manifest_presence_problems(manifest: dict[str, Any]) -> list[str]:
    """What a merge actually needs recorded: a runnable app, a test_command, coverage_commands.
    Operates on the manifest AFTER completion (resolve_manifest_updates + update_manifest) --
    calling this on a raw, not-yet-completed manifest false-positives on every greenfield run."""
    problems: list[str] = []
    app_check = manifest.get("app_check") or {}
    if app_check.get("suitable") is not False and not (app_check.get("apps") or []):
        problems.append("manifest.json records no runnable app (app_check.apps is empty even after re-scan)")
    if not manifest.get("test_command"):
        problems.append("manifest.json has no test_command for this stack")
    if not manifest.get("coverage_commands"):
        problems.append("manifest.json has no coverage_commands -- coverage is not replayable")
    return problems


def tech_stack_resolves_test_command(tech_stack: dict[str, Any] | None) -> bool:
    """Whether `ac_coverage_gate.resolve_test_command` would find SOME test command for this tech
    stack: a boolean mirror of its outer branch structure (dotnet / TypeScript-or-JavaScript /
    Python), not of the command text. tech-stack's verify (preflight_nodes) rejects a stack no test
    command resolves for. Reads both the current `dotnet: {status: ...}` shape and the legacy
    `dotnet_detected: bool` one, and treats a missing or malformed tech stack as "nothing detected"."""
    tech_stack = tech_stack or {}
    dotnet = tech_stack.get("dotnet")
    if isinstance(dotnet, dict) and dotnet.get("status") == "detected":
        return True
    if tech_stack.get("dotnet_detected") is True:  # legacy pre-consolidation shape
        return True
    languages = {str(lang).lower() for lang in _presence_values(tech_stack.get("languages"))}
    return bool(languages & {"typescript", "javascript", "python"})


def screenshot_problems(is_ui: bool, screenshot_count: int) -> list[str]:
    """Mandatory visual evidence for UI apps, whatever path e2e took."""
    if is_ui and screenshot_count == 0:
        return [NO_SCREENSHOTS_REASON]
    return []


def _demo() -> None:
    """`cd agent && uv run python -m src.gates.exit_readiness_checks`."""
    assert _presence_values({"status": "present", "values": ["x"], "reason": ""}) == ["x"]
    assert _presence_values(["legacy", "bare", "list"]) == ["legacy", "bare", "list"]
    assert _presence_values(None) == []

    # combined_test_command_from_apps.
    per_app_commands = [
        {"path": "apps/api", "runtime": "python", "test_command": "python3 -m pytest"},
        {"path": "apps/web", "runtime": "node", "test_command": "npm test"},
    ]
    assert combined_test_command_from_apps(per_app_commands) == "cd apps/api && python3 -m pytest && cd apps/web && npm test"
    partial = [{"path": "apps/api", "runtime": "python"}, {"path": "apps/web", "runtime": "node", "test_command": "npm test"}]
    assert combined_test_command_from_apps(partial) == "cd apps/api && python3 -m pytest && cd apps/web && npm test"
    assert combined_test_command_from_apps([]) is None
    assert combined_test_command_from_apps([{"path": "apps/worker", "runtime": "rust"}]) is None

    # resolve_manifest_updates.
    empty_manifest = {"app_check": {"suitable": True, "apps": []}}
    updates = resolve_manifest_updates(
        empty_manifest, resolved_apps=[{"path": "."}], scan_fingerprint="sha256:abc",
        resolved_test_command="npm test", coverage_entries=[{"command": "x"}],
    )
    assert updates == {
        "app_check": {"apps": [{"path": "."}], "evidence_fingerprint": "sha256:abc"},
        "test_command": "npm test", "coverage_commands": [{"command": "x"}],
    }
    already_complete = {"app_check": {"apps": [{"path": "."}]}, "test_command": "x", "coverage_commands": [{"command": "y"}]}
    assert resolve_manifest_updates(
        already_complete, resolved_apps=[{"path": "ignored"}], scan_fingerprint="ignored",
        resolved_test_command="ignored", coverage_entries=[{"command": "ignored"}],
    ) == {}, "already-complete fields must never be overwritten"

    # manifest_presence_problems.
    assert manifest_presence_problems({}) == [
        "manifest.json records no runnable app (app_check.apps is empty even after re-scan)",
        "manifest.json has no test_command for this stack",
        "manifest.json has no coverage_commands -- coverage is not replayable",
    ]
    assert manifest_presence_problems({"app_check": {"suitable": False}, "test_command": "x", "coverage_commands": [{}]}) == [], (
        "suitable=False (repo explicitly marked unsuitable) must not demand a runnable app"
    )
    assert manifest_presence_problems(
        {"app_check": {"apps": [{"path": "."}]}, "test_command": "x", "coverage_commands": [{"command": "y"}]}
    ) == []

    # tech_stack_resolves_test_command.
    assert tech_stack_resolves_test_command({"dotnet": {"status": "detected", "solution_root": "src"}}) is True
    assert tech_stack_resolves_test_command({"dotnet": {"status": "not_detected"}}) is False
    assert tech_stack_resolves_test_command({"dotnet_detected": True}) is True, "legacy pre-consolidation shape"
    assert tech_stack_resolves_test_command(
        {"languages": {"status": "present", "values": ["TypeScript"], "reason": ""}}
    ) is True
    assert tech_stack_resolves_test_command({"languages": ["Python"]}) is True, "legacy bare-list shape"
    assert tech_stack_resolves_test_command({"languages": {"status": "present", "values": ["Rust"], "reason": ""}}) is False
    assert tech_stack_resolves_test_command({}) is False
    assert tech_stack_resolves_test_command(None) is False

    # screenshot_problems.
    assert screenshot_problems(True, 0) == [NO_SCREENSHOTS_REASON]
    assert screenshot_problems(True, 3) == []
    assert screenshot_problems(False, 0) == []

    # The hook-era surface is gone: no CLI, no stale filter, no app-classifier port, no file checks.
    for removed in ("evaluate_merge_readiness", "GATE_OWNED_REASON_MARKERS", "manifest_completeness_topic",
                    "classify_candidates", "_run_check_hook", "NOT_RECHECKED_REASON",
                    "metrics_problems", "auth_problems", "targeted_fix_unresolved_problems"):
        assert removed not in globals(), removed

    print("exit_readiness_checks self-check: all assertions passed")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.gates.exit_readiness_checks
    _demo()
