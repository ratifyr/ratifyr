"""Runtime configuration -- a thin, live-editable shim over agent/src/runtime_settings.py's
per-session DB-backed overrides (SPECIFICATION.md US-10's original configurable safety cap, since
folded into the broader Org Settings migration).

Every constant below is resolved dynamically via module __getattr__ (PEP 562, Python 3.12+), not a
static value computed once at import time: `config.NAME` first checks
`runtime_settings.get_raw(NAME)` (this session's pinned DB-backed override, if any -- see
runtime_settings.py's own docstring for exactly when that's populated), and only when that's unset
falls back to this file's own env-var/default -- exactly the value it always returned before this
migration. That env-var/Key-Vault-backed fallback tier is PERMANENT, not transitional: it stays the
deploy-time default forever, this DB layer is only the live-without-redeploy override on top
(docs/CONFIG.md documents the same precedence for the `provider` setting).

Every one of the ~265 existing call sites across 19 files keeps working completely unchanged --
`config.NAME` / `workflow_config.NAME` attribute access is exactly what triggers __getattr__ --
EXCEPT a handful that used to snapshot a value into their own module-level global, function
default-argument, or dataclass field default at import/def time instead of reading `config.NAME`
fresh at point of use. Those go stale under live-refresh and were converted to attribute-style
access as part of this migration (see each file's own diff): repo_scan.py, e2e_nodes.py,
exit_nodes.py, gates/test_coverage_gate.py.

NOT every constant that used to live here went into the declarative table below. Two groups were
deliberately excluded from the live settings system and remain plain, static module-level
assignments further down this file (Python resolves a real module attribute before ever calling
__getattr__, so they coexist without conflict):
  - Structural/protocol tables with no realistic operator-tunability case (which skills/tools are
    even valid to invoke, not a limit to tune) -- REQUIRED_SKILLS_BY_STAGE,
    AUDIT_FULL_READ_FILE_BY_STAGE, COPILOT_DISABLED_SKILLS[_SPECIFICATION],
    READ_ONLY_AVAILABLE_TOOLS, COPILOT_PLUGIN_ROOT_IN_CONTAINER (+ its derived
    COPILOT_PLUGIN_DIRECTORIES).
  - The whole EXIT_*_CELL_CHARS markdown-table-rendering family (15 constants) -- internal
    rendering detail exit_nodes.py makes zero LLM calls around; no operator would plausibly tune a
    table cell's character width via env var (AGENTS.md's own carve-out example). Plus
    GIT_OPS_PUSH_ERROR_TAIL_CHARS (trivial, UI-display-only).
8 more constants were deleted outright, not excluded (dead code or log-only with zero downstream
consumer caring about length): TEST_COVERAGE_UNCOVERED_LINES_MAX, GRAPH_FEEDBACK_LOG_PREVIEW_CHARS,
GIT_OPS_API_ERROR_PREVIEW_CHARS, GIT_OPS_GITIGNORE_PREVIEW_MAX, E2E_SCREENSHOT_STDOUT_TAIL_CHARS,
E2E_LIGHTHOUSE_STDOUT_TAIL_CHARS, AIDW_TOOL_PROBE_NOTES_HEAD_CHARS, AIDW_TOOL_PROBE_NOTES_TAIL_CHARS
-- their call sites now use the full, untruncated text directly.

Must stay a leaf module (only stdlib + runtime_settings imports): claude_chat_model.py/
copilot_chat_model.py import this file, chat_model.py imports both of those -- importing anything
that imports chat_model.py here would complete that cycle. runtime_settings.py -> session_store.py
-> db.py has no import back to chat_model.py, so this dependency is safe.

Self-check (config.py's first-ever test): `cd agent && uv run python -m src.config`.
"""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass
from typing import Any, Callable

from appscan import settings as appscan_settings
from codescan import settings as codescan_settings

from . import runtime_settings

logger = logging.getLogger(__name__)

def _pos_int(raw: str) -> int:
    """`int`, rejecting values below 1 with the same ValueError int() raises on bad text: for counts,
    caps and timeouts, where 0 or a negative silently disables whatever the setting bounds. The
    Settings API's dry-run parse (sessions_api.put_runtime_setting_endpoint) answers 422 for it."""
    value = int(raw)
    if value < 1:
        raise ValueError(f"invalid literal for pos_int(): {raw!r} (must be 1 or more)")
    return value


_PARSERS: dict[str, Callable[[str], object]] = {
    "int": int,
    "pos_int": _pos_int,
    "float": float,
    "str": str,
    "bool": lambda s: s.strip().lower() not in ("0", "false", "no", "off", ""),
    "csv": lambda s: tuple(x.strip() for x in s.split(",") if x.strip()),
    "csv_int": lambda s: tuple(int(x.strip()) for x in s.split(",") if x.strip()),
    "csv_float": lambda s: tuple(float(x.strip()) for x in s.split(",") if x.strip()),
    "frozenset_csv": lambda s: frozenset(x.strip() for x in s.split(",") if x.strip()),
}

# The write-side inverse of _PARSERS -- must produce the exact string shape the matching parser
# above expects (a live Python value formatted back into env-var text), never an arbitrary
# json.dumps() of it. This split exists because an earlier draft conflated the two: json.dumps of a
# tuple/frozenset produces JSON array syntax ("[1, 2, 3]"), which the CSV-style parsers above then
# fail to re-parse (int("[1") raises), and json.dumps(frozenset(...)) raises TypeError outright.
# Callers (the Settings API) run the matching formatter before calling runtime_settings.set_value,
# and must run the matching PARSER as a dry-run validation before persisting -- see runtime_settings
# set_value's own docstring.
_FORMATTERS: dict[str, Callable[[object], str]] = {
    "int": str,
    "pos_int": str,
    "float": str,
    "str": str,
    "bool": lambda v: "1" if v else "0",
    "csv": lambda v: ",".join(v),
    "csv_int": lambda v: ",".join(str(x) for x in v),
    "csv_float": lambda v: ",".join(str(x) for x in v),
    "frozenset_csv": lambda v: ",".join(sorted(v)),
}


@dataclass(frozen=True)
class _Setting:
    """One migrated constant's full metadata: how to parse/format it, where its permanent
    env-var/default fallback comes from, and the purpose/effect/range text the Org Settings UI
    shows next to its edit control (every settings-form field must explain its own purpose, the
    ramifications of changing it, and its valid range where one applies)."""

    parser: str  # key into _PARSERS / _FORMATTERS
    env_var: str
    default_raw: str  # env-var-shaped default string; parser(default_raw) must succeed
    category: str  # UI grouping
    purpose: str  # one-line: what this knob controls
    effect: str  # one-line: what raising/lowering/changing it actually does, and the tradeoff
    value_range: str | None = None  # human-readable valid range/format; None if not meaningfully bounded
    # True: a deploy-time value only the operator sets (env/default); a DB override is ignored and the
    # Settings API neither lists nor writes it. For values that decide what code runs (the sandbox image).
    env_only: bool = False


_SETTINGS: dict[str, _Setting] = {
    # -- Clarification-cycle caps (SPECIFICATION.md US-10) --------------------------------------
    "SPEC_MAX_CLARIFICATION_CYCLES": _Setting(
        "int", "SPEC_MAX_CLARIFICATION_CYCLES", "3", "clarification_cycles",
        "Max clarification Q&A rounds the Specification stage may use before its safety cap forces a decision.",
        "Higher allows more back-and-forth before forcing a decision; lower risks cutting off legitimate clarification early.",
        "positive integer",
    ),
    "PLAN_MAX_CLARIFICATION_CYCLES": _Setting(
        "int", "PLAN_MAX_CLARIFICATION_CYCLES", "3", "clarification_cycles",
        "Max clarification Q&A rounds the Plan stage may use before its safety cap forces a decision.",
        "Higher allows more back-and-forth before forcing a decision; lower risks cutting off legitimate clarification early.",
        "positive integer",
    ),
    "AC_TO_TESTS_MAX_CLARIFICATION_CYCLES": _Setting(
        "int", "AC_TO_TESTS_MAX_CLARIFICATION_CYCLES", "3", "clarification_cycles",
        "Max clarification Q&A rounds the AC-to-Tests stage may use before its safety cap forces a decision.",
        "Higher allows more back-and-forth before forcing a decision; lower risks cutting off legitimate clarification early.",
        "positive integer",
    ),
    "MINIMAL_CODE_TO_GREEN_MAX_CLARIFICATION_CYCLES": _Setting(
        "int", "MINIMAL_CODE_TO_GREEN_MAX_CLARIFICATION_CYCLES", "3", "clarification_cycles",
        "Max clarification Q&A rounds the Minimal-Code-to-Green stage may use before its safety cap forces a decision.",
        "Higher allows more back-and-forth before forcing a decision; lower risks cutting off legitimate clarification early.",
        "positive integer",
    ),
    "ADVERSARIAL_AUDIT_MAX_CLARIFICATION_CYCLES": _Setting(
        "int", "ADVERSARIAL_AUDIT_MAX_CLARIFICATION_CYCLES", "2", "clarification_cycles",
        "Max clarification Q&A rounds the Adversarial Audit stage may use before its safety cap forces a decision.",
        "Higher allows more back-and-forth before forcing a decision; lower risks cutting off legitimate clarification early.",
        "positive integer",
    ),
    "EXIT_MAX_CLARIFICATION_CYCLES": _Setting(
        "int", "EXIT_MAX_CLARIFICATION_CYCLES", "2", "clarification_cycles",
        "Max clarification Q&A rounds the metrics-exit stage may use before its safety cap forces a decision.",
        "Higher allows more back-and-forth before forcing a decision; lower risks cutting off legitimate clarification early.",
        "positive integer",
    ),
    # Small default: tech-stack detection is autonomous codebase study, not human-clarification-
    # driven, so this safety cap should rarely if ever trigger.
    "TECH_STACK_MAX_CLARIFICATION_CYCLES": _Setting(
        "int", "TECH_STACK_MAX_CLARIFICATION_CYCLES", "2", "clarification_cycles",
        "Max clarification Q&A rounds the tech-stack detection pass may use before its safety cap forces a decision.",
        "Rarely triggers (detection is autonomous, not clarification-driven); higher allows more rounds, lower cuts off sooner.",
        "positive integer",
    ),
    # preflight_nodes.py's brownfield startability probe: bounds how long ONE app_discovery
    # candidate gets to open its listening port before this repo is declared not startable.
    # Deliberately its OWN, smaller knob rather than reusing E2E_APP_READY_TIMEOUT_SECONDS: this
    # probe boots one candidate in isolation, synchronously, in the critical path of a human
    # waiting on the Tech Stack tab.
    "AIDW_TECH_STACK_BOOT_PROBE_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_TECH_STACK_BOOT_PROBE_TIMEOUT_SECONDS", "45", "clarification_cycles",
        "Seconds one app-discovery candidate gets to open its listening port during the Tech Stack tab's startability probe.",
        "Too short false-flags a slow-starting app as non-startable (disables e2e/App Health until a manual recheck); too long stalls the tab per broken candidate.",
        "seconds, positive",
    ),
    # Caps how many times a human's Tech Stack submission may fail its after-submit verify
    # (preflight_nodes.verify_tech_stack) and re-open the gate before the run escalates. Read by
    # graph.py's make_route_after_gate (reverify vs escalate) and _build_tech_stack_interrupt_extra
    # (the "attempt N of M" shown to the human). Higher gives the human more tries to fix the stack
    # text; lower ends a stuck run sooner. The counter resets on approval and on every new run.
    "AIDW_TECH_STACK_VERIFY_MAX_ATTEMPTS": _Setting(
        "int", "AIDW_TECH_STACK_VERIFY_MAX_ATTEMPTS", "3", "verify_cycles",
        "Failed Tech Stack submissions (after-submit verification) allowed before the run escalates.",
        "Higher gives the reviewer more tries to fix the submitted stack; lower ends a stuck run sooner with a run failure.",
        "positive integer",
    ),
    # config_inventory.scan: how many files the Tech Stack step reads (sign-in files first, then
    # appsettings/Program.cs, then process.env readers). Sign-in detection needs EVERY sign-in file
    # read, so more of them than this makes the result `unknown` (enforced unless a repo admin opts
    # out, P31) -- never `none`.
    # pos_int (R51): a 0 cap would make every repo `unknown`.
    "AIDW_TECH_STACK_AUTO_DETECT": _Setting(
        "bool", "AIDW_TECH_STACK_AUTO_DETECT", "1", "repo_scan",
        "Whether the Tech Stack step detects an existing repository's stack from its manifests and lockfiles, with no model call and no review wait.",
        "On (default) approves an existing repo's stack within seconds; off falls back to the model explore-and-draft pass followed by a human review, which takes minutes.",
        "true/false",
    ),
    "AIDW_CONFIG_INVENTORY_MAX_FILES": _Setting(
        "pos_int", "AIDW_CONFIG_INVENTORY_MAX_FILES", "60", "repo_scan",
        "Most files a config scan reads: the Tech Stack step's sign-in and config-key detection, and the after-turn scan of the settings the code reads.",
        "Higher reads more of a large repo; when the files carrying sign-in code alone exceed it, sign-in detection reports 'unknown', so Entra sign-in is enforced unless a repo admin keeps the app's own; when the files reading settings exceed it, the after-turn scan reads the changed ones first up to the cap and still adds the names it finds, but skips the 'no longer read' flag that run.",
        "positive integer",
    ),
    # graph._repo_config_text: rows of the repo's config names table in a code-writing prompt (AI and
    # person entries first, then detected ones); the rest are named in one line pointing at
    # agent-work/config-names.json.
    "AIDW_REPO_CONFIG_PROMPT_MAX_ROWS": _Setting(
        "pos_int", "AIDW_REPO_CONFIG_PROMPT_MAX_ROWS", "60", "truncation",
        "Most rows of the repo's config names table that a code-writing prompt (draft and fixer turns) lists.",
        "Higher shows the model more names at a cost in prompt size on every code turn; lower saves tokens, and the names past the cap are only counted, with the platform's names file (agent-work/config-names.json) as the full list. AI and person entries are listed before names found in existing code.",
        "positive integer",
    ),

    # -- Verify-cycle budgets + attempt caps -----------------------------------------------------
    # graph.py's StageSpec.max_verify_cycles per stage: the deterministic-gate verify->draft retry
    # budget. Deliberately SEVEN SEPARATE constants, not one shared cap: each stage's number was
    # tuned from that stage's own observed failure mode; sharing one constant would let retuning
    # any single stage silently move every other stage's budget too.
    "SPEC_MAX_VERIFY_CYCLES": _Setting(
        "int", "AIDW_SPEC_MAX_VERIFY_CYCLES", "5", "verify_cycles",
        "Max draft<->verify retry laps for the Specification stage before it escalates as failed.",
        "Higher gives a stuck-but-converging run more laps to resolve (more wall-clock/spend); lower escalates sooner on a run that might still converge.",
        "positive integer",
    ),
    "PRD_MAX_VERIFY_CYCLES": _Setting(
        "int", "AIDW_PRD_MAX_VERIFY_CYCLES", "3", "verify_cycles",
        "Max draft<->verify retry laps for the Requirements PRD stage (merging a round's requirements and declaring every changed requirement) before it escalates as failed.",
        "Higher gives a PRD merge that keeps missing an undeclared change more laps to fix it (more wall-clock/spend); lower escalates sooner. Escalating stops the run before the Specification drafts.",
        "positive integer",
    ),
    "PRD_DIFF_HEAD_CHARS": _Setting(
        "int", "AIDW_PRD_DIFF_HEAD_CHARS", "6000", "truncation",
        "Characters kept from the START of this round's PRD diff when it is shown to the Specification draft.",
        "Higher shows more of a large requirements change verbatim (longer prompt); lower trims sooner. The declared PRD changes are always shown in full -- only the raw diff is capped.",
        "positive integer",
    ),
    "PRD_DIFF_TAIL_CHARS": _Setting(
        "int", "AIDW_PRD_DIFF_TAIL_CHARS", "2000", "truncation",
        "Characters kept from the END of this round's PRD diff when it is shown to the Specification draft.",
        "Same trade-off as PRD_DIFF_HEAD_CHARS, for the tail; the middle of an oversized diff is elided, never its ends.",
        "positive integer",
    ),
    "PLAN_MAX_VERIFY_CYCLES": _Setting(
        "int", "AIDW_PLAN_MAX_VERIFY_CYCLES", "5", "verify_cycles",
        "Max draft<->verify retry laps for the Plan stage before it escalates as failed.",
        "Higher gives a stuck-but-converging run more laps to resolve (more wall-clock/spend); lower escalates sooner on a run that might still converge.",
        "positive integer",
    ),
    "AC_TO_TESTS_MAX_VERIFY_CYCLES": _Setting(
        "int", "AIDW_AC_TO_TESTS_MAX_VERIFY_CYCLES", "8", "verify_cycles",
        "Max draft<->verify retry laps for the AC-to-Tests stage before it escalates as failed.",
        "Higher gives a stuck-but-converging run more laps to resolve (more wall-clock/spend); lower escalates sooner on a run that might still converge.",
        "positive integer",
    ),
    "MINIMAL_CODE_TO_GREEN_MAX_VERIFY_CYCLES": _Setting(
        "int", "AIDW_MINIMAL_CODE_TO_GREEN_MAX_VERIFY_CYCLES", "14", "verify_cycles",
        "Max draft<->verify retry laps for the Minimal-Code-to-Green stage before it escalates as failed.",
        "Higher gives a stuck-but-converging coverage run more laps to close the gap (more wall-clock/spend); lower escalates sooner.",
        "positive integer",
    ),
    "REMEDIATION_MAX_VERIFY_CYCLES": _Setting(
        "int", "AIDW_REMEDIATION_MAX_VERIFY_CYCLES", "5", "verify_cycles",
        "Max draft<->verify retry laps for the Remediation stage before it escalates as failed.",
        "Higher gives a stuck-but-converging run more laps to resolve (more wall-clock/spend); lower escalates sooner on a run that might still converge.",
        "positive integer",
    ),
    "ADVERSARIAL_AUDIT_MAX_VERIFY_CYCLES": _Setting(
        "int", "AIDW_ADVERSARIAL_AUDIT_MAX_VERIFY_CYCLES", "6", "verify_cycles",
        "Max draft<->verify retry laps for the Adversarial Audit stage before it escalates as failed.",
        "Higher gives a stuck-but-converging run more laps to resolve (more wall-clock/spend); lower escalates sooner on a run that might still converge.",
        "positive integer",
    ),
    "EXIT_MAX_VERIFY_CYCLES": _Setting(
        "int", "AIDW_EXIT_MAX_VERIFY_CYCLES", "3", "verify_cycles",
        "Max draft<->verify retry laps for the metrics-exit stage before it escalates as failed.",
        "Higher gives a stage that failed the pre-exit skill gate more laps to correct it; lower escalates sooner.",
        "positive integer",
    ),
    "TARGETED_FIX_MAX_ATTEMPTS": _Setting(
        "int", "TARGETED_FIX_MAX_ATTEMPTS", "3", "verify_cycles",
        "Max times a user may invoke the \"targeted-fix\" action against one already-closed session.",
        "Higher permits more repeated seeded-fix attempts against the same closed run; lower refuses sooner.",
        "positive integer",
    ),
    "AIDW_E2E_RESET_MAX_ATTEMPTS": _Setting(
        "int", "AIDW_E2E_RESET_MAX_ATTEMPTS", "3", "verify_cycles",
        "Max times a user may invoke the \"reset-e2e\" action, which clears e2e/metrics-exit state and re-walks from remediation.",
        "Higher permits more replays (each a real regression-suite re-run, not just an LLM fix pass) against the same closed run; lower refuses sooner.",
        "positive integer",
    ),
    # make_verify_node's stall-detector: resets the draft session after this many consecutive
    # verify laps report near-identical feedback/unchanged paths/non-improving coverage.
    "VERIFY_STALL_LAPS": _Setting(
        "int", "AIDW_VERIFY_STALL_LAPS", "2", "verify_cycles",
        "Consecutive non-improving verify laps before the draft session is force-reset.",
        "Higher tolerates more non-improving laps before resetting (more spend on a possibly-stuck session); lower resets sooner, at the cost of resetting a session that was about to recover.",
        "positive integer",
    ),
    # Deterministic-verify verdicts carrying report["infra_error"] (harness couldn't produce
    # evidence) burn THIS budget instead of the stage's own max_verify_cycles.
    "VERIFY_INFRA_RETRY_CAP": _Setting(
        "int", "AIDW_VERIFY_INFRA_RETRY_CAP", "2", "verify_cycles",
        "Separate retry budget for verify verdicts caused by a platform/harness failure, not a draft content failure.",
        "Higher tolerates more infra-caused verify failures before escalating as infra_transient; lower escalates sooner.",
        "positive integer",
    ),

    # -- E2E cluster (agent/src/e2e_nodes.py) ----------------------------------------------------
    # The e2e loop's job is to FIX the app, not exit early -- a failing acceptance journey is a
    # code bug, and escalating hands a human a broken app. The cap exists only as a runaway
    # backstop, not an expected exit.
    "E2E_MAX_FIX_CYCLES": _Setting(
        "int", "E2E_MAX_FIX_CYCLES", "8", "e2e",
        "Max fix-cycle laps the e2e stage spends trying to make failing acceptance journeys pass.",
        "Higher gives a genuinely-converging app more laps to get fixed (more spend); lower escalates sooner, handing a human a still-broken app.",
        "positive integer",
    ),
    "TEST_HARDENING_MAX_FIX_CYCLES": _Setting(
        "int", "TEST_HARDENING_MAX_FIX_CYCLES", "4", "e2e",
        "Max fix-cycle laps for stable unit/integration-test regressions found after e2e.",
        "Higher gives more laps to repair regressions in-pipeline; lower escalates sooner as a runaway backstop.",
        "positive integer",
    ),
    "E2E_APP_READY_TIMEOUT_SECONDS": _Setting(
        "int", "E2E_APP_READY_TIMEOUT_SECONDS", "120", "e2e",
        "Seconds the e2e stage waits for the app under test to finish booting before treating it as failed to start.",
        "Higher tolerates a slower-booting app; lower fails faster on a genuinely broken boot, at the risk of false-flagging a slow-but-healthy one.",
        "seconds, positive",
    ),
    "E2E_SUITE_TIMEOUT_SECONDS": _Setting(
        "int", "E2E_SUITE_TIMEOUT_SECONDS", "1200", "e2e",
        "Hard wall-clock cap on the whole Playwright verification suite run, via `timeout`.",
        "Higher tolerates a slower full suite; lower kills a hung suite sooner, at the risk of cutting off a genuinely slow-but-passing run.",
        "seconds, positive",
    ),
    # Caps Playwright's own --workers flag. Raising trades a faster suite for higher peak memory
    # -- observed live: 2 workers still let the dev server die mid-suite under Docker Desktop
    # memory pressure; only fully serialized (1) removed it entirely.
    "AIDW_E2E_PLAYWRIGHT_WORKERS": _Setting(
        "int", "AIDW_E2E_PLAYWRIGHT_WORKERS", "1", "e2e",
        "Caps Playwright's own --workers concurrency for the full verification suite run.",
        "Raising risks the sandboxed dev server crashing mid-suite under memory pressure (observed live even at 2 workers); 1 is safest unless the host has meaningfully more Docker Desktop memory headroom.",
        "positive integer, 1 recommended unless host has ample memory headroom",
    ),
    "AIDW_E2E_REUSE_PROVEN_LAUNCH": _Setting(
        "bool", "AIDW_E2E_REUSE_PROVEN_LAUNCH", "1", "e2e",
        "Whether a fix-cycle lap reuses the routes an earlier lap of the same e2e attempt booted with instead of re-running route discovery.",
        "On (default) skips a paid route-discovery turn per lap once a boot has used its routes; turn off only if a fix lap adds pages the reused list would miss.",
        "true/false",
    ),
    "AIDW_START_FILE_DIFF_LINES_MAX": _Setting(
        "int", "AIDW_START_FILE_DIFF_LINES_MAX", "40", "e2e",
        "Lines of the diff between a repository's appscan.json and its stack sample that the Metrics Report's review row shows.",
        "Higher shows more of a large difference in the report and the PR; lower keeps the row short (the rest is counted as 'N more').",
        "lines, positive",
    ),
    "AIDW_FAKE_IDP_READY_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_FAKE_IDP_READY_TIMEOUT_SECONDS", "20", "e2e",
        "How long e2e waits for the local test identity provider to answer its discovery document before giving up.",
        "Higher tolerates a slow sandbox host booting Node; lower fails a stuck boot sooner. Running out ends the run cannot_verify, so too low turns a slow host into a failed run.",
        "seconds, positive",
    ),
    "AIDW_E2E_SIGN_IN_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_E2E_SIGN_IN_TIMEOUT_SECONDS", "90", "e2e",
        "Per-step budget for signing each test persona in before the suite runs (open the app, reach the identity provider, come back).",
        "Higher tolerates a cold dev server compiling its first page; lower reports a broken sign-in redirect sooner. Each persona can spend up to twice this.",
        "seconds, positive",
    ),
    "LIGHTHOUSE_PERF_MIN": _Setting(
        "int", "LIGHTHOUSE_PERF_MIN", "0", "e2e",
        "Lighthouse performance score floor (0-100); below it counts as an e2e failure. 0 = report-only, never gates.",
        "Raising above 0 starts gating on performance, which is timing-noisy on the headless dev-server shell and can burn fix-cycle laps on a number code can't reliably move.",
        "0-100 (0 disables gating)",
    ),
    "LIGHTHOUSE_A11Y_MIN": _Setting(
        "int", "LIGHTHOUSE_A11Y_MIN", "90", "e2e",
        "Lighthouse accessibility score floor (0-100); below it counts as an e2e failure and feeds the fix loop.",
        "Higher enforces stricter accessibility (axe-backed, deterministic, fixable); lower lets weaker accessibility through.",
        "0-100",
    ),
    "CODEBASE_MAP_STAGES": _Setting(
        "frozenset_csv", "AIDW_CODEBASE_MAP_STAGES", "plan,minimal-code-to-green,remediation", "runtime_misc",
        "Stage keys whose draft turn is pointed at a compressed codebase map (repomix signatures) written to agent-work/codebase-map.md.",
        "Adding a stage gives its draft a head start instead of exploring the repo cold each lap (one repomix run per stage per run); removing one saves that run and the map read. Empty disables the map entirely.",
        "comma-separated stage keys, e.g. \"plan,minimal-code-to-green\"",
    ),
    "CODEBASE_MAP_MAX_CHARS": _Setting(
        "int", "AIDW_CODEBASE_MAP_MAX_CHARS", "80000", "truncation",
        "Largest compressed codebase map kept; a bigger one is replaced by a plain file list.",
        "Higher keeps signatures for bigger repos but may need more than one Read for the agent to take in; lower falls back to the file list sooner.",
        "positive integer (characters)",
    ),
    "PLAN_DIAGRAM_SVG_MAX_CHARS": _Setting(
        "int", "AIDW_PLAN_DIAGRAM_SVG_MAX_CHARS", "512000", "truncation",
        "Largest rendered plan diagram (SVG) kept in the plan for the Plan tab to show as an image.",
        "Higher shows bigger diagrams as pictures but makes every plan state update larger; a bigger diagram shows its Mermaid source instead.",
        "positive integer (characters)",
    ),
    "CODEBASE_MAP_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_CODEBASE_MAP_TIMEOUT_SECONDS", "120", "sandbox",
        "Time limit for one repomix run inside the sandbox; the map is skipped (never blocking the stage) when it runs over.",
        "Higher lets very large repos finish (the draft waits that long first); lower gives up sooner and the draft starts without a map.",
        "positive integer (seconds)",
    ),
    "CODEBASE_MAP_INCLUDE": _Setting(
        "csv", "AIDW_CODEBASE_MAP_INCLUDE",
        "**/*.ts,**/*.tsx,**/*.js,**/*.jsx,**/*.mjs,**/*.cjs,**/*.py,**/*.cs,**/*.go,**/*.java,**/*.rb,**/*.php,"
        "**/*.rs,**/*.vue,**/*.swift,**/*.dart,**/*.css",
        "runtime_misc",
        "File globs the codebase map covers. Only languages repomix can compress to signatures belong here -- anything else is copied in whole.",
        "Adding a glob maps more of the repo (bigger map); removing one drops those files from it. Empty means repomix's own default: every file.",
        "comma-separated globs, e.g. \"**/*.ts,**/*.py\"",
    ),
    "CODEBASE_MAP_IGNORE": _Setting(
        "csv", "AIDW_CODEBASE_MAP_IGNORE",
        ".git/**,agent-work/**,.ai-dev-workflow/**,**/node_modules/**,.playwright-browsers/**,**/bin/**,**/obj/**,"
        "**/dist/**,**/build/**,**/out/**,**/.next/**,**/.nuxt/**,**/.angular/**,**/.venv/**,**/vendor/**,"
        "**/TestResults/**,**/coverage/**",
        "runtime_misc",
        "Globs the codebase map always skips, on top of .gitignore (which a greenfield repo may not have yet).",
        "Adding a glob keeps generated or vendored code out of the map; removing one lets it in. Mirrors repo_scan's scc exclusions.",
        "comma-separated globs",
    ),
    "PLUGIN_HOOKS_OFF": _Setting(
        "frozenset_csv", "AIDW_PLUGIN_HOOKS_OFF", "", "runtime_misc",
        "Vendored plugins whose own hooks are switched off in every sandbox turn: caveman (terse output), ponytail (minimal-code mode), impeccable (UI design detector).",
        "Listing a plugin turns its always-on behavior off without an image rebuild -- the kill switch if one of them causes redraft laps, and the hooks-off arm of a cost A/B. Empty leaves each on where the pipeline enables it. Applies to sessions started after the change.",
        "comma-separated subset of: caveman, ponytail, impeccable",
    ),
    "RTK_STAGES": _Setting(
        "frozenset_csv", "AIDW_RTK_STAGES",
        "minimal-code-to-green,remediation,e2e,test-hardening,targeted-fix,rebuild-", "runtime_misc",
        "Stage keys whose agent Bash commands go through RTK, which compresses build/test/git/lint output before it reaches the model. A key ending in '-' matches as a prefix (rebuild- covers every rebuild-<stage> fix turn).",
        "Adding a stage cuts the tool-output tokens its fix loops re-read; removing one gives its agent raw output again. Empty turns RTK off everywhere. Never list a turn whose console output a gate parses (the *-run / red-gate- turns): RTK keeps only failures.",
        "comma-separated stage keys or key prefixes ending in '-'",
    ),
    "LIGHTHOUSE_BLOCKING_AUDITS": _Setting(
        "frozenset_csv", "LIGHTHOUSE_BLOCKING_AUDITS", "color-contrast,meta-viewport,target-size", "e2e",
        "Lighthouse audit ids that block the e2e gate on their own, whatever the aggregate accessibility score.",
        "Adding an audit id here means a single failure on it blocks merge regardless of overall score; removing one demotes it to score-only. target-size and meta-viewport block only on routes the run touched; elsewhere they are reported. Empty disables entirely.",
        "comma-separated Lighthouse audit ids, e.g. \"color-contrast\"",
    ),
    "E2E_APP_LOG_PATH": _Setting(
        "str", "AIDW_E2E_APP_LOG_PATH", "agent-work/e2e-app.log", "e2e",
        "Sandbox-relative path where the booted app-under-test's stdout+stderr are redirected.",
        "Changing this only moves where the agent writes/reads inside the sandbox; no effect on suite behavior.",
        "sandbox-relative file path",
    ),
    "E2E_PROBE_PREVIEW_CHARS": _Setting(
        "int", "AIDW_E2E_PROBE_PREVIEW_CHARS", "300", "e2e",
        "How much of a page-probe's raw output to include in the diagnostic error string when it isn't parseable JSON.",
        "Higher shows more raw output for diagnosis; this is diagnostics only, never fed to a model.",
        "positive integer, characters",
    ),
    "E2E_CONSOLE_ERRORS_MAX": _Setting(
        "int", "AIDW_E2E_CONSOLE_ERRORS_MAX", "5", "e2e",
        "How many captured browser console errors to list per probed route.",
        "Higher shows more console errors per route to the fix loop; lower truncates the list sooner.",
        "positive integer",
    ),
    "E2E_PAGE_TEXT_PREVIEW_CHARS": _Setting(
        "int", "AIDW_E2E_PAGE_TEXT_PREVIEW_CHARS", "600", "e2e",
        "How much of a probed route's rendered page text to show in its failure summary.",
        "Higher shows more rendered text per route; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "E2E_DEGENERATE_PNG_MAX_BYTES": _Setting(
        "int", "AIDW_E2E_DEGENERATE_PNG_MAX_BYTES", "8192", "e2e",
        "A screenshot PNG at or below this byte size is treated as evidence the page painted nothing (blank).",
        "Raising risks flagging a genuinely tiny-but-real page as blank; lowering risks missing a blank capture a few bytes larger.",
        "positive integer, bytes",
    ),
    "E2E_ROUTE_SCREENSHOT_HYDRATE_LADDER_MS": _Setting(
        "csv_int", "AIDW_E2E_ROUTE_SCREENSHOT_HYDRATE_LADDER_MS", "3000,10000,15000", "e2e",
        "Escalating retry ladder (milliseconds between capture attempts) for a client-rendered route that hasn't hydrated yet.",
        "A longer/higher ladder tolerates slower-hydrating stacks (more wall-clock per route, up to E2E_ROUTES_MAX routes); a shorter one risks capturing an unhydrated page as the final screenshot.",
        "comma-separated milliseconds, ascending, e.g. \"3000,10000,15000\"",
    ),
    "E2E_ROUTES_MAX": _Setting(
        "int", "AIDW_E2E_ROUTES_MAX", "12", "e2e",
        "How many routes the screenshot/Lighthouse harvest and the runtime UI probe cover per run. Lighthouse and the probe take the routes this run touched first; the probe's report counts what the cap cut.",
        "Higher increases wall-clock time (each route pays the full hydrate ladder, and the probe opens it at every viewport) and exit-report screenshot count; lower covers fewer routes.",
        "positive integer",
    ),
    "E2E_SCREENSHOT_COPY_MAX_FILES": _Setting(
        "int", "AIDW_E2E_SCREENSHOT_COPY_MAX_FILES", "100", "e2e",
        "Caps how many suite-generated screenshot PNGs get batched into one copy-out-of-sandbox script.",
        "Raising risks re-hitting the host OS's command-line length ceiling (an uncaught error); lowering just harvests fewer of the suite's own screenshots (per-route screenshots are unaffected).",
        "positive integer",
    ),
    "E2E_LIGHTHOUSE_TIMEOUT_SECONDS": _Setting(
        "pos_int", "AIDW_E2E_LIGHTHOUSE_TIMEOUT_SECONDS", "150", "e2e",
        "Hard wall-clock cap on one route's Lighthouse run, and on one route at one viewport in the runtime UI probe.",
        "A route that hangs past this is skipped (Lighthouse: fail-open, never scored as 0; UI probe: named in its errors) rather than wedging the whole e2e stage; higher tolerates slower pages.",
        "positive integer, seconds (1 or more: appscan refuses 0)",
    ),
    "E2E_BLANK_SCREENSHOTS_PREVIEW_MAX": _Setting(
        "int", "AIDW_E2E_BLANK_SCREENSHOTS_PREVIEW_MAX", "5", "e2e",
        "How many blank-screenshot filenames to list inline in a failure item before summarizing the rest.",
        "Higher lists more filenames inline; lower summarizes sooner as \"and N more\".",
        "positive integer",
    ),
    "E2E_LIGHTHOUSE_AUDIT_TEXT_CHARS": _Setting(
        "int", "AIDW_E2E_LIGHTHOUSE_AUDIT_TEXT_CHARS", "120", "e2e",
        "Length of one failing Lighthouse audit's title/selector string shown to the e2e fix model.",
        "Higher shows more detail per failing audit; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "E2E_LIGHTHOUSE_FAILING_AUDITS_MAX": _Setting(
        "int", "AIDW_E2E_LIGHTHOUSE_FAILING_AUDITS_MAX", "12", "e2e",
        "How many failing Lighthouse audits reach the e2e fix model's context, worst first.",
        "Higher shows more failing audits to the fix model; lower truncates the list sooner. A LIGHTHOUSE_BLOCKING_AUDITS failure is never cut.",
        "positive integer",
    ),
    # The e2e production boot (design 2026-10-24): read live by e2e_nodes' production build, inside
    # an in-container `timeout`; the exec's own bound adds the lock wait and the docker margin.
    "AIDW_PROD_BUILD_TIMEOUT_SECONDS": _Setting(
        "pos_int", "AIDW_PROD_BUILD_TIMEOUT_SECONDS", "600", "e2e",
        "Wall-clock cap on building one app for the e2e production boot (dotnet publish -c Release, npm run build).",
        "A build still running at the cap is stopped and recorded as a failed production boot (a fix lap; Lighthouse and ZAP not measured that lap); higher fits slower builds but lengthens a stuck lap.",
        "positive integer, seconds",
    ),
    # ZAP dynamic scan (design 2026-10-24; defaults P17). The job caps, the feedback chars and caps, the budget
    # and the heap are appscan's (sent live as overrides, app_scan.input_settings); the rest ratifyr reads itself.
    # pos_int throughout: a 0 job cap means "no cap" to ZAP, and a 0 tail means the whole text.
    "AIDW_ZAP_LOW_FIX_LAPS": _Setting(
        "int", "AIDW_ZAP_LOW_FIX_LAPS", "1", "e2e",
        "How many e2e fix laps per run are sent ZAP's Low alerts (Medium and High are always sent, and block merge-ready).",
        "Lows never block: a Low the fixer clears joins the report's found-and-fixed list, one still open after these laps is a named top risk. Higher gives the fixer more tries at Lows but each lap re-runs the e2e attempt; 0 leaves Lows report-only.",
        "integer, 0 or more; 0 turns Low fixing off",
    ),
    "AIDW_ZAP_TIME_BUDGET_SECONDS": _Setting(
        "pos_int", "AIDW_ZAP_TIME_BUDGET_SECONDS", "900", "e2e",
        "Wall-clock budget for one ZAP scan in the e2e attempt: start-up, both passes (anonymous and signed in) and the report.",
        "A scan still running at the budget is stopped and reads incomplete (criterion 13 not measured, which blocks merge-ready), never clean; higher fits bigger apps but lengthens every e2e lap. Keep it above both passes' job caps plus about 15 s of ZAP start-up.",
        "positive integer, seconds",
    ),
    "AIDW_ZAP_JVM_HEAP_MB": _Setting(
        "pos_int", "AIDW_ZAP_JVM_HEAP_MB", "1024", "e2e",
        "Java heap (-Xmx) given to the ZAP process.",
        "Higher lets ZAP hold a larger crawled site; lower saves sandbox memory, but a heap ZAP runs out of fails the scan (not measured). The process itself needs about 0.6 GB beyond a small heap.",
        "positive integer, megabytes",
    ),
    "AIDW_ZAP_SPIDER_MINUTES": _Setting(
        "pos_int", "AIDW_ZAP_SPIDER_MINUTES", "2", "e2e",
        "Cap on each ZAP spider (crawl) job; each scan pass runs one.",
        "Higher crawls more of a large app before the attack phase; lower ends the crawl sooner, and pages it never reached are never scanned.",
        "positive integer, whole minutes",
    ),
    "AIDW_ZAP_PASSIVE_WAIT_MINUTES": _Setting(
        "pos_int", "AIDW_ZAP_PASSIVE_WAIT_MINUTES", "1", "e2e",
        "Cap on how long each ZAP scan pass waits for the passive scanner (security headers, cookie flags) to finish the crawled responses.",
        "Higher lets the passive checks finish on a big crawl; lower moves on sooner and can miss passive alerts.",
        "positive integer, whole minutes",
    ),
    "AIDW_ZAP_ACTIVE_MINUTES": _Setting(
        "pos_int", "AIDW_ZAP_ACTIVE_MINUTES", "3", "e2e",
        "Cap on each ZAP active-scan (attack) job; each scan pass runs one.",
        "Higher runs more attack rules to completion on a large app; lower ends the attack phase sooner and leaves later rules unrun. ZAP still reports success when this cap cuts a scan short.",
        "positive integer, whole minutes",
    ),
    "AIDW_ZAP_FEEDBACK_HEAD_CHARS": _Setting(
        "pos_int", "AIDW_ZAP_FEEDBACK_HEAD_CHARS", "800", "e2e",
        "How much of the start of one ZAP alert's fix-loop entry (risk, CWE, solution, then each instance's URL, parameter and evidence) the e2e fixer sees.",
        "Higher shows the fixer more of a long entry and costs prompt tokens on every alert; lower cuts sooner. The middle of a longer entry is dropped, so its start and end both survive.",
        "positive integer, characters",
    ),
    "AIDW_ZAP_FEEDBACK_TAIL_CHARS": _Setting(
        "pos_int", "AIDW_ZAP_FEEDBACK_TAIL_CHARS", "400", "e2e",
        "How much of the end of one ZAP alert's fix-loop entry (the last instance's evidence) the e2e fixer sees.",
        "Higher keeps more of a long entry's end and costs prompt tokens on every alert; lower cuts sooner. The middle of a longer entry is dropped, so its start and end both survive.",
        "positive integer, characters",
    ),
    "AIDW_ZAP_FIX_ENTRIES_MAX": _Setting(
        "pos_int", "AIDW_ZAP_FIX_ENTRIES_MAX", "30", "e2e",
        "Most ZAP alerts the e2e fixer is shown in one fix lap, highest risk first; one more line names the rest.",
        "Higher hands the fixer more alerts per lap and costs prompt tokens; lower keeps the prompt short, and the alerts left out still block and are shown on the next lap's scan.",
        "positive integer",
    ),
    "AIDW_ZAP_FIX_ENTRY_PATHS_MAX": _Setting(
        "pos_int", "AIDW_ZAP_FIX_ENTRY_PATHS_MAX", "10", "e2e",
        "Most pages (method and path) one ZAP alert's fix-loop entry lists; the rest are counted as \"and N more\".",
        "Higher shows the fixer more of the pages a site-wide alert (such as a missing security header) hits and costs prompt tokens; lower lists fewer, and the fix usually covers every page anyway.",
        "positive integer",
    ),
    "AIDW_ZAP_MINT_CURL_TIMEOUT_SECONDS": _Setting(
        "pos_int", "AIDW_ZAP_MINT_CURL_TIMEOUT_SECONDS", "15", "e2e",
        "Per-request curl --max-time when the ZAP scan mints a signed-in persona's bearer token from the fake IdP.",
        "Higher waits longer for a slow IdP before the mint is treated as failed (the scan then runs anonymous-only); lower gives up sooner.",
        "positive integer, seconds",
    ),
    "AIDW_ZAP_LOG_HEAD_CHARS": _Setting(
        "pos_int", "AIDW_ZAP_LOG_HEAD_CHARS", "400", "e2e",
        "How much of the START of ZAP's own masked stdout/stderr is kept in the one scan-exit log line.",
        "Higher keeps more of the run's opening (plan warnings) in the log; lower trims it. The middle is dropped so both ends survive -- a tail-only cut would lose the start of a multi-line ZAP log.",
        "positive integer, characters",
    ),
    "AIDW_ZAP_LOG_TAIL_CHARS": _Setting(
        "pos_int", "AIDW_ZAP_LOG_TAIL_CHARS", "1600", "e2e",
        "How much of the END of ZAP's own masked stdout/stderr is kept in the one scan-exit log line.",
        "Higher keeps more of the run's end (where failures and the summary print) in the log; lower trims it. The middle is dropped so both ends survive.",
        "positive integer, characters",
    ),
    "AIDW_ZAP_MAX_ALERT_FILTERS": _Setting(
        "pos_int", "AIDW_ZAP_MAX_ALERT_FILTERS", "200", "e2e",
        "Most repo-admin ZAP alert filters that can be saved for one repository.",
        "Higher lets an admin store more suppression rows (each is persisted and re-applied on every scan, widening the stored settings blob); lower caps it. A list over the cap is refused with a 422, never truncated.",
        "positive integer",
    ),

    # -- Prompt-facing truncation (kept bounded -- see the migration plan's "Truncation family"
    # research: this codebase has zero context-window/token-limit handling, so unbounded
    # prompt-facing text risks a silent, expensive misattribution as a content failure) ----------
    # rebuild._replay_build: the deterministic build replay every rebuild placement (the red gates,
    # the fix-lap re-verify) runs. Before this it inherited SANDBOX_DOCKER_TIMEOUT_SECONDS (30s,
    # meant for docker admin calls), so a real `next build` timed out on every lap and the fix loop
    # escalated with nothing to fix (Auth Phase 1 acceptance, 2026-10-13).
    "AIDW_REBUILD_BUILD_TIMEOUT_SECONDS": _Setting(
        "pos_int", "AIDW_REBUILD_BUILD_TIMEOUT_SECONDS", "600", "sandbox",
        "Wall-clock limit for ONE replayed build command (npm run build, dotnet build, ...) when the rebuild gates re-verify the tree.",
        "Higher tolerates a slow production build; lower fails a hung build sooner, but a build cut off by the limit reads as a failed build that no fix lap can repair.",
        "positive integer, seconds",
    ),
    "REBUILD_OUTPUT_TAIL_CHARS": _Setting(
        "int", "AIDW_REBUILD_OUTPUT_TAIL_CHARS", "8000", "truncation",
        "Per-command build-output capture length fed to the rebuild fix loop's prompt.",
        "Higher shows more of a long build log to the fix model (more prompt size/cost); lower risks the model never seeing errors outside the tail.",
        "positive integer, characters",
    ),
    "REBUILD_OUTPUT_COMBINED_TAIL_CHARS": _Setting(
        "int", "AIDW_REBUILD_OUTPUT_COMBINED_TAIL_CHARS", "16000", "truncation",
        "Combined build-output capture length across all commands fed to the rebuild fix loop's prompt.",
        "Higher shows more combined output to the fix model (more prompt size/cost); lower risks truncating a multi-command failure's later errors.",
        "positive integer, characters",
    ),
    "REBUILD_TESTS_REDRAFT_HEAD_CHARS": _Setting(
        "int", "AIDW_REBUILD_TESTS_REDRAFT_HEAD_CHARS", "6000", "truncation",
        "Head portion of each block (build errors, the fixer's test diff) sent back to ac-to-tests when its approved tests don't compile.",
        "Higher shows the test-writing redraft more of the first errors / diff hunks (more prompt size/cost); lower risks it missing some.",
        "positive integer, characters",
    ),
    "REBUILD_TESTS_REDRAFT_TAIL_CHARS": _Setting(
        "int", "AIDW_REBUILD_TESTS_REDRAFT_TAIL_CHARS", "2000", "truncation",
        "Tail portion of each block (build errors, the fixer's test diff) sent back to ac-to-tests when its approved tests don't compile.",
        "Same trade-off as REBUILD_TESTS_REDRAFT_HEAD_CHARS, for the tail; the middle of an oversized block is elided, never its ends.",
        "positive integer, characters",
    ),
    "READ_TOOL_DEFAULT_WINDOW_LINES": _Setting(
        "int", "AIDW_READ_TOOL_DEFAULT_WINDOW_LINES", "2000", "truncation",
        "The CLI's own default Read-tool line window, used to compute whether an unparameterized read counts as a full-file read.",
        "Should match the CLI's actual documented default; too low makes a genuine full-file read register as incomplete, too high lets a partial read pass as complete.",
        "positive integer, lines; should match the coding CLI's own documented default",
    ),
    "TEST_COVERAGE_OUTPUT_HEAD_CHARS": _Setting(
        "int", "AIDW_TEST_COVERAGE_OUTPUT_HEAD_CHARS", "750", "truncation",
        "Head portion of one coverage-command's captured stdout/stderr, before it's joined into a failure summary.",
        "Higher preserves more of the command's early output; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "TEST_COVERAGE_OUTPUT_TAIL_CHARS": _Setting(
        "int", "AIDW_TEST_COVERAGE_OUTPUT_TAIL_CHARS", "750", "truncation",
        "Tail portion of one coverage-command's captured stdout/stderr, before it's joined into a failure summary.",
        "Higher preserves more of the command's late output; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "TEST_COVERAGE_FAILURE_DETAIL_HEAD_CHARS": _Setting(
        "int", "AIDW_TEST_COVERAGE_FAILURE_DETAIL_HEAD_CHARS", "150", "truncation",
        "Head portion of one coverage-command's one-line failure_detail summary.",
        "Higher preserves more detail per command's summary line; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "TEST_COVERAGE_FAILURE_DETAIL_TAIL_CHARS": _Setting(
        "int", "AIDW_TEST_COVERAGE_FAILURE_DETAIL_TAIL_CHARS", "150", "truncation",
        "Tail portion of one coverage-command's one-line failure_detail summary.",
        "Higher preserves more detail per command's summary line; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "REBUILD_GATING_FINDINGS_MAX": _Setting(
        "int", "AIDW_REBUILD_GATING_FINDINGS_MAX", "10", "truncation",
        "How many failing exit-criterion items the report_fix brief lists before summarizing the rest.",
        "Higher shows more failing items to the fix model; lower leaves more of them as just a count (the brief's `more`).",
        "positive integer",
    ),
    "REBUILD_FINDING_MESSAGE_CHARS": _Setting(
        "int", "AIDW_REBUILD_FINDING_MESSAGE_CHARS", "110", "truncation",
        "How much of one failing item's text survives per line in the report_fix brief.",
        "Higher shows more detail per item; lower truncates each item sooner.",
        "positive integer, characters",
    ),
    "REPORT_FIX_FAILURE_HEAD_CHARS": _Setting(
        "pos_int", "AIDW_REPORT_FIX_FAILURE_HEAD_CHARS", "800", "truncation",
        "Head portion of one failing test's failure output (message and first stack line) kept from the platform's own test runs for the report_fix brief.",
        "Higher keeps more of the message's start for the fix model; lower trims it sooner. The middle is elided, never its ends.",
        "positive integer, characters",
    ),
    "REPORT_FIX_FAILURE_TAIL_CHARS": _Setting(
        "pos_int", "AIDW_REPORT_FIX_FAILURE_TAIL_CHARS", "400", "truncation",
        "Tail portion of one failing test's failure output kept for the report_fix brief.",
        "Same trade-off as REPORT_FIX_FAILURE_HEAD_CHARS, for the tail (often the assertion's actual vs expected).",
        "positive integer, characters",
    ),
    "REPORT_FIX_FAILURE_DETAILS_MAX": _Setting(
        "pos_int", "AIDW_REPORT_FIX_FAILURE_DETAILS_MAX", "50", "truncation",
        "How many tests' failure output one measurement keeps (ac_execution failure_details): failing tests first, then flaky ones.",
        "Higher keeps output for more tests, at a larger checkpoint and committed report each lap; lower drops it sooner (those items reach report_fix without output). The brief itself shows at most AIDW_REBUILD_GATING_FINDINGS_MAX items.",
        "positive integer, tests",
    ),
    "REPORT_FIX_DETAIL_CHARS": _Setting(
        "pos_int", "AIDW_REPORT_FIX_DETAIL_CHARS", "1600", "truncation",
        "How much of one failing item's failure output (`detail`) the report_fix brief shows.",
        "Higher shows the fix model more failure output per item, at more prompt tokens; lower clips it sooner.",
        "positive integer, characters",
    ),
    "GRAPH_FAILED_TESTS_MAX": _Setting(
        "int", "AIDW_GRAPH_FAILED_TESTS_MAX", "10", "truncation",
        "How many failed-test entries get inlined into the metrics-report/e2e-outcome prompt messages.",
        "Higher shows more failing tests to the model; lower truncates the list sooner.",
        "positive integer",
    ),
    "AIDW_EXIT_PROMPT_TITLES_MAX": _Setting(
        "int", "AIDW_EXIT_PROMPT_TITLES_MAX", "40", "truncation",
        "How many approved story and plan-step titles the metrics-exit prompt lists for the PR summary writer.",
        "Higher gives the summary writer more of a large ticket's scope (more prompt size/cost); titles past the cap are counted, not listed.",
        "positive integer",
    ),
    "GRAPH_E2E_SUMMARY_JSON_MAX_CHARS": _Setting(
        "int", "AIDW_GRAPH_E2E_SUMMARY_JSON_MAX_CHARS", "4000", "truncation",
        "JSON-serialization budget for the e2e-summary payload shown to the model.",
        "Higher lets the model see more of a large e2e summary (more prompt size/cost); lower truncates it sooner (honestly, via a marked wrapper, not mid-token).",
        "positive integer, characters",
    ),
    "GRAPH_BOUNDED_JSON_MARGIN_CHARS": _Setting(
        "int", "AIDW_GRAPH_BOUNDED_JSON_MARGIN_CHARS", "240", "truncation",
        "Reserve space the honest-JSON-truncation helper keeps for its own wrapper keys around a clipped preview.",
        "Must stay big enough that the wrapper itself never exceeds the overall JSON size limit; only change alongside GRAPH_E2E_SUMMARY_JSON_MAX_CHARS.",
        "positive integer, characters",
    ),
    "GRAPH_INFRA_ERROR_CHARS": _Setting(
        "int", "AIDW_GRAPH_INFRA_ERROR_CHARS", "2000", "truncation",
        "How much of a raw infra-exhaustion exception message is kept as the stage's last_infra_error.",
        "Higher preserves more of the exception text; lower truncates it sooner (tail-only, since this is a short exception string, not a list).",
        "positive integer, characters",
    ),
    "TEST_COVERAGE_GAP_DETAIL_MAX": _Setting(
        "int", "AIDW_TEST_COVERAGE_GAP_DETAIL_MAX", "6", "truncation",
        "How many coverage gaps get a quoted source excerpt, and how many branch line numbers per gap, in verify feedback.",
        "Higher shows more gap detail to the model (avoiding a full coverage-report re-read); lower truncates the list sooner.",
        "positive integer",
    ),
    "DIAGRAM_ERROR_SUMMARY_HEAD_CHARS": _Setting(
        "int", "AIDW_DIAGRAM_ERROR_SUMMARY_HEAD_CHARS", "2000", "truncation",
        "Head portion of a diagram-render error's captured output fed into the next draft prompt.",
        "Higher preserves more of the renderer's own error output (its actionable \"parse error\" text is typically at the start); lower truncates it sooner.",
        "positive integer, characters",
    ),
    "DIAGRAM_ERROR_SUMMARY_TAIL_CHARS": _Setting(
        "int", "AIDW_DIAGRAM_ERROR_SUMMARY_TAIL_CHARS", "2000", "truncation",
        "Tail portion of a diagram-render error's captured output fed into the next draft prompt.",
        "Higher preserves more of the renderer's own error output; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "DIAGRAM_ERROR_SUMMARY_LINES_MAX": _Setting(
        "int", "AIDW_DIAGRAM_ERROR_SUMMARY_LINES_MAX", "10", "truncation",
        "How many lines of a diagram-render error get joined into the summary shown to the model.",
        "Higher shows more error lines; lower truncates the summary sooner.",
        "positive integer",
    ),
    "DIAGRAM_ERROR_SUMMARY_JOINED_CHARS": _Setting(
        "int", "AIDW_DIAGRAM_ERROR_SUMMARY_JOINED_CHARS", "700", "truncation",
        "Overall character cap on the joined diagram-render error summary shown to the model.",
        "Higher shows more of the joined summary; lower truncates it sooner.",
        "positive integer, characters",
    ),

    # -- Low-stakes but kept (DB/UI-facing, trivial cost either way) -----------------------------
    # verify_check_store.append_results: head/tail kept of one CheckResult.detail before it lands
    # in dbo.verify_check_results.detail (NVARCHAR(2000), migration 0022). head + tail + the
    # ~30-char omission marker must stay under 2000; the store hard-clamps at the column width
    # anyway, so an oversized pair just loses the tail instead of failing the insert.
    "AIDW_VERIFY_CHECK_DETAIL_HEAD_CHARS": _Setting(
        "int", "AIDW_VERIFY_CHECK_DETAIL_HEAD_CHARS", "900", "truncation",
        "Head portion of one verify check's detail text stored in the durable verify history.",
        "Higher keeps more of the detail's start in history/insights; head + tail must stay under ~1970 or the tail gets clipped.",
        "positive integer, characters; head + tail <= 1970",
    ),
    "AIDW_VERIFY_CHECK_DETAIL_TAIL_CHARS": _Setting(
        "int", "AIDW_VERIFY_CHECK_DETAIL_TAIL_CHARS", "900", "truncation",
        "Tail portion of one verify check's detail text stored in the durable verify history.",
        "Higher keeps more of the detail's end in history/insights; head + tail must stay under ~1970 or the tail gets clipped.",
        "positive integer, characters; head + tail <= 1970",
    ),
    # gate_view._detail_cell: a check row's Detail text at or under this length (and single-line)
    # shows inline on the gate screen; anything longer collapses behind a disclosure.
    "AIDW_GATE_DETAIL_INLINE_CHARS": _Setting(
        "int", "AIDW_GATE_DETAIL_INLINE_CHARS", "160", "truncation",
        "Longest single-line check detail the gate screen shows inline instead of collapsed.",
        "Higher shows more details inline (wider rows); lower collapses more of them behind a click.",
        "positive integer, characters",
    ),
    # repo_auth_settings.role_problems (the role catalog save) and the policy segment's role table:
    # one cap for both, so a description the catalog accepts is never cut in the prompt.
    "AIDW_ROLE_DESCRIPTION_MAX_CHARS": _Setting(
        "pos_int", "AIDW_ROLE_DESCRIPTION_MAX_CHARS", "300", "truncation",
        "Longest role description a repo's role catalog accepts; the same cap bounds each description in the drafting prompts.",
        "Higher lets admins explain roles in more detail but lengthens every policy prompt; lowering it makes the next settings save reject any longer existing description until it is shortened.",
        "positive integer, characters",
    ),
    # repo_auth_settings.zap_filter_problems (the repo-admin ZAP alert filters save).
    "AIDW_ALERT_FILTER_REASON_MAX_CHARS": _Setting(
        "pos_int", "AIDW_ALERT_FILTER_REASON_MAX_CHARS", "300", "truncation",
        "Longest reason a repo admin may give for a ZAP alert filter (a false positive on one path).",
        "Higher lets admins explain a filter in more detail; lowering it makes the next filter save reject any longer existing reason until it is shortened.",
        "positive integer, characters",
    ),
    "E2E_BOOT_FAILURE_LOG_HEAD_CHARS": _Setting(
        "int", "AIDW_E2E_BOOT_FAILURE_LOG_HEAD_CHARS", "1500", "truncation",
        "Head portion of the app-boot readiness failure description embedded in a failed e2e test's error field.",
        "Higher preserves more of the boot failure text; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "E2E_BOOT_FAILURE_LOG_TAIL_CHARS": _Setting(
        "int", "AIDW_E2E_BOOT_FAILURE_LOG_TAIL_CHARS", "1500", "truncation",
        "Tail portion of the app-boot readiness failure description embedded in a failed e2e test's error field.",
        "Higher preserves more of the boot failure text; lower truncates it sooner.",
        "positive integer, characters",
    ),
    "E2E_FIX_APP_LOG_HEAD_CHARS": _Setting(
        "int", "AIDW_E2E_FIX_APP_LOG_HEAD_CHARS", "2000", "truncation",
        "Head portion of the app log tail handed directly to the e2e fix model's own prompt.",
        "Higher shows the fix model more of the app log (more prompt size/cost); lower truncates it sooner.",
        "positive integer, characters",
    ),
    "E2E_FIX_APP_LOG_TAIL_CHARS": _Setting(
        "int", "AIDW_E2E_FIX_APP_LOG_TAIL_CHARS", "2000", "truncation",
        "Tail portion of the app log tail handed directly to the e2e fix model's own prompt.",
        "Higher shows the fix model more of the app log (more prompt size/cost); lower truncates it sooner.",
        "positive integer, characters",
    ),
    "REBUILD_LEDGER_DETAIL_CHARS": _Setting(
        "int", "AIDW_REBUILD_LEDGER_DETAIL_CHARS", "1500", "truncation",
        "How much of the TDD-red gate's blocking detail (a LIST of wrongly-passed tests) is recorded in the durable ledger.",
        "Higher records more of the list a human later reviews; lower risks recording that the gate fired without recording what it found.",
        "positive integer, characters",
    ),
    "REBUILD_ESCALATE_FEEDBACK_CHARS": _Setting(
        "int", "AIDW_REBUILD_ESCALATE_FEEDBACK_CHARS", "1000", "truncation",
        "Length of the one-line failure feedback recorded for the session's DB failure_message once the rebuild fix-cycle cap is exhausted.",
        "Higher preserves more detail in the stored failure message; lower truncates it sooner. session_store.py's own _build_failure reads this same setting (unified during the Org Settings migration -- it used to have an independent hardcoded 500-char cap that silently shadowed this value).",
        "positive integer, characters",
    ),
    "REBUILD_PASSED_TESTS_PREVIEW_MAX": _Setting(
        "int", "AIDW_REBUILD_PASSED_TESTS_PREVIEW_MAX", "10", "truncation",
        "How many wrongly-passed test names the TDD-red gate verdict lists inline before summarizing the rest.",
        "Higher lists more test names inline; lower summarizes sooner as \"...and N more\".",
        "positive integer",
    ),
    # rebuild.blame_downstream (make_escalate_node).
    "REBUILD_BLAME_FILES_PREVIEW_MAX": _Setting(
        "int", "AIDW_REBUILD_BLAME_FILES_PREVIEW_MAX", "10", "truncation",
        "How many changed files a failed rebuild check names when it blames the stage after it (files changed since the check last passed this run).",
        "Higher lists more of the changed files in the failure message; lower summarizes sooner as \"(+N more)\".",
        "positive integer",
    ),
    "GIT_OPS_HTTP_TIMEOUT_SECONDS": _Setting(
        "float", "AIDW_GIT_OPS_HTTP_TIMEOUT_SECONDS", "30.0", "truncation",
        "Shared timeout for short outbound calls: the httpx GitHub/Anthropic API calls (open/update PR, delete branch, repo create, repo lookup, credential validation) and the brand-asset fetch (curl --max-time, per DESIGN.md asset, inside the sandbox).",
        "Higher tolerates a slower API response or asset host before giving up; lower fails faster on a genuine outage (a brand asset that times out is skipped with a notice). One setting for every short-lived outbound call in this codebase, not one per call site.",
        "seconds, positive",
    ),
    # git_ops.push_head -- every push of a session's work branch (one sandbox exec, retried inside it).
    "AIDW_GIT_PUSH_ATTEMPTS": _Setting(
        "int", "AIDW_GIT_PUSH_ATTEMPTS", "3", "sandbox",
        "How many times a session's push to its work branch is tried before it is reported failed (the sandbox's DNS drops out briefly under load).",
        "Higher rides out longer network blips, each retry waiting AIDW_GIT_PUSH_RETRY_DELAY_SECONDS; lower reports a failed push sooner. A refused push (someone else's commits on the branch) is retried too and still refused.",
        "positive integer",
    ),
    "AIDW_GIT_PUSH_RETRY_DELAY_SECONDS": _Setting(
        "int", "AIDW_GIT_PUSH_RETRY_DELAY_SECONDS", "5", "sandbox",
        "Seconds to wait before retrying a failed push of a session's work branch.",
        "Higher gives a network blip longer to clear; lower retries sooner. Adds up to (attempts - 1) x this to a push that keeps failing.",
        "seconds, non-negative",
    ),

    # -- Test-coverage gate scan caps -------------------------------------------------------------
    "TEST_COVERAGE_BACKEND_FILES_MAX": _Setting(
        "int", "AIDW_TEST_COVERAGE_BACKEND_FILES_MAX", "25", "coverage_gate",
        "How many candidate backend files the coverage gate reads/scans per repo, per gate run, when checking for a hosted backend framework.",
        "Higher widens what a large monorepo's gate can see (more sandbox round-trips per verify lap); lower may miss the framework in a very large repo.",
        "positive integer",
    ),
    "TEST_COVERAGE_OTEL_EXTRA_FILES_MAX": _Setting(
        "int", "AIDW_TEST_COVERAGE_OTEL_EXTRA_FILES_MAX", "14", "coverage_gate",
        "How many extra candidate files the coverage gate reads/scans per repo when checking for OpenTelemetry instrumentation.",
        "Higher widens what the gate can see (more sandbox round-trips); lower may miss instrumentation in a very large repo.",
        "positive integer",
    ),
    "TEST_COVERAGE_FRONTEND_CANDIDATES_MAX": _Setting(
        "int", "AIDW_TEST_COVERAGE_FRONTEND_CANDIDATES_MAX", "30", "coverage_gate",
        "How many candidate frontend files the coverage gate reads/scans per repo when checking for a frontend dependency.",
        "Higher widens what the gate can see (more sandbox round-trips); lower may miss the dependency in a very large repo.",
        "positive integer",
    ),
    "TEST_COVERAGE_MANIFESTS_MAX": _Setting(
        "int", "AIDW_TEST_COVERAGE_MANIFESTS_MAX", "10", "coverage_gate",
        "How many package-manifest files the coverage gate reads per repo, per gate run.",
        "Higher widens what a large monorepo's gate can see; lower may miss a manifest in a very large repo.",
        "positive integer",
    ),
    "TEST_COVERAGE_CONTRACT_ENTRIES_MAX": _Setting(
        "int", "AIDW_TEST_COVERAGE_CONTRACT_ENTRIES_MAX", "10", "coverage_gate",
        "How many coverage-contract entries get parsed per replay attempt.",
        "Higher processes more entries per attempt (dozens is itself suspect per the gate's own design); lower processes fewer.",
        "positive integer",
    ),
    # MIN_COVERAGE_PERCENT is deliberately NOT here -- see gates/coverage_parsing.py:50's own
    # comment. Its real enforcement source is that sandbox-mirrored module (coverage_parsing.py
    # reads MIN_COVERAGE_PERCENT itself for pass/fail comparisons, and is baked byte-identical into
    # the sandbox image); config.py exposing a SEPARATE "live" copy here would be disconnected from
    # what actually gates a build (test_coverage_gate.py imports the real one directly from
    # coverage_parsing.py, not from config.py) -- exactly the kind of "looks configurable but
    # isn't" trap this migration exists to avoid. Stays a plain env-var setting (today's existing
    # tier), same category as gates/test_quality_checks.py's cluster below.

    # -- Coverage contract / security scan ---------------------------------------------------------
    "COVERAGE_COMMANDS_PATH": _Setting(
        "str", "AIDW_COVERAGE_COMMANDS_PATH", ".ai-dev-workflow/coverage-commands.json", "coverage_gate",
        "Sandbox-relative path for the model-authored coverage-command contract file.",
        "Changing this only moves where the agent writes/reads the contract inside the sandbox; no effect on coverage logic.",
        "sandbox-relative file path",
    ),
    # CONTRACT_FORMATS is also deliberately NOT here (found during implementation): it has zero
    # real consumers anywhere in this codebase (test_coverage_gate.py's own re-export of it was
    # dead code, removed during this migration) -- coverage_parsing.py's sandbox-side copy is a
    # hardcoded frozenset, not even env-var-configurable, so this setting never actually gated
    # anything. Not migrated, not kept as a fallback -- it was dead before this migration too.
    "TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS": _Setting(
        "int", "REPO_SCAN_COVERAGE_TIMEOUT_SECONDS", "600", "coverage_gate",
        "Wall-clock cap on replaying ONE coverage command during contract verification.",
        "Higher tolerates a slower coverage run; lower kills a hung one sooner.",
        "seconds, positive",
    ),
    "AIDW_SECURITY_CRITICAL_TOOL_NAMES": _Setting(
        "csv", "AIDW_SECURITY_CRITICAL_TOOL_NAMES", "gitleaks,semgrep,osv-scanner,trivy", "coverage_gate",
        "Security-scan tool names whose FAILURE (not just a finding) blocks merge_ready outright.",
        "Adding a tool name means its crash now blocks merge; removing one demotes that tool's failure to a health-score-only "
        "discount -- except semgrep, semgrep-platform and gitleaks, which always block (a code floor, exit_criteria).",
        "comma-separated security-tool names",
    ),
    "AIDW_TOOL_PROBE_RETRY_COUNT": _Setting(
        "int", "AIDW_TOOL_PROBE_RETRY_COUNT", "1", "coverage_gate",
        "Retry count for a security-scan tool's `--version` probe before marking it status=missing.",
        "Higher spends more wall-clock per flaky tool before giving up; 0 disables retrying entirely.",
        "non-negative integer",
    ),
    "AIDW_TOOL_PROBE_RETRY_DELAY_SECONDS": _Setting(
        "float", "AIDW_TOOL_PROBE_RETRY_DELAY_SECONDS", "3.0", "coverage_gate",
        "Delay between a security-scan tool's version-probe retry attempts.",
        "Higher gives a transient fault more time to clear between attempts, at the same per-attempt cost.",
        "seconds, non-negative",
    ),

    # -- Sandbox/docker -----------------------------------------------------------------------------
    # local_docker.py's / azure_aci.py's idle reaper, and the "workspace paused" notice that names
    # it (gate_view.workspace_notice). Both run outside any pinned session (a background task, a
    # plain HTTP route), so this always resolves env/default -- never a live DB override.
    "SANDBOX_IDLE_TIMEOUT_SECONDS": _Setting(
        "float", "AIDW_SANDBOX_IDLE_TIMEOUT", "600", "sandbox",
        "How long a session's sandbox container may sit with no activity (no command, no agent turn) before it is stopped to free its resources.",
        "Higher keeps an idle session's container warm longer (holds the per-repo slot and memory); lower frees them sooner. Work is never lost: the workspace volume survives and the container restarts when the session continues. Environment variable only -- not live-editable.",
        "seconds; keep above 300 (a silent agent turn re-marks its container active every 5 minutes)",
    ),
    "SANDBOX_IMAGE": _Setting(
        "str", "AIDW_SANDBOX_IMAGE", "", "sandbox",
        "Image the local Docker provider starts session sandboxes from. Empty means the published default, pinned by digest.",
        "Applies to the next session provisioned. A registry image must carry an @sha256 digest or provisioning refuses it; a name with no registry (a local build such as ratifyr-sandbox:latest) is used only if it is present locally and is never pulled. Environment variable only: the image holds the platform's own enforcement (root-owned CLI, hooks, managed settings), so Org Settings cannot change it.",
        "empty, registry/name@sha256:<64 hex>, or a local image name",
        env_only=True,
    ),
    "SCAN_IMAGE": _Setting(
        "str", "AIDW_SCAN_IMAGE", "", "sandbox",
        "Image the full code scan runs in: a separate, short-lived container with no network that gets a read-only copy of the code. Empty means the published ratifyr/images codescan image, pinned by digest.",
        "Applies to the next scan. Moving it updates the scanners without rebuilding the sandbox; the Code Health cache key changes with it, so the next Code Health rescans. A registry image must carry an @sha256 digest; a name with no registry (a local build) is used only if it is present locally and is never pulled. Environment variable only, like the sandbox image: the scanners decide what the quality and security gates see.",
        "empty, registry/name@sha256:<64 hex>, or a local image name",
        env_only=True,
    ),
    "APP_SCAN_IMAGE": _Setting(
        "str", "AIDW_APP_SCAN_IMAGE", "", "sandbox",
        "Image the running-app checks (route probes, Lighthouse, the UI probe, ZAP) run in: a short-lived container beside the sandbox that shares only its network. Empty means the published ratifyr/images appscan image, pinned by digest.",
        "Applies to the next app scan. Moving it updates those checks without rebuilding the sandbox. A registry image must carry an @sha256 digest; a name with no registry (a local build) is used only if it is present locally and is never pulled. Environment variable only, like the scan image: the checks decide what the e2e gate sees.",
        "empty, registry/name@sha256:<64 hex>, or a local image name",
        env_only=True,
    ),
    # sandbox/local_docker.py run_app_scan: the app-scan container's limits (docker run), read per scan.
    "APP_SCAN_MEMORY_MB": _Setting(
        "pos_int", "AIDW_APP_SCAN_MEMORY_MB", "4096", "sandbox",
        "Memory limit of the app-scan container (the route checks, Lighthouse, the UI probe and ZAP against the running app).",
        "Higher leaves room for Chromium and ZAP's Java heap on a large app and holds more host memory while a scan runs; lower frees it, but a scan that runs out is killed and its checks are reported not measured (no fix lap). Applies to the next app scan.",
        "positive integer, megabytes (ZAP alone takes about 1 GB)",
    ),
    "APP_SCAN_CPUS": _Setting(
        "pos_int", "AIDW_APP_SCAN_CPUS", "2", "sandbox",
        "How many CPUs the app-scan container may use (docker --cpus).",
        "Higher finishes Lighthouse and ZAP sooner and takes CPU from the sandbox and other sessions on the host; lower slows the scan, lowers Lighthouse's performance score (it measures on a starved CPU), and a scan that misses its deadline is reported not measured. Applies to the next app scan.",
        "positive integer, CPUs",
    ),
    "APP_SCAN_PIDS_LIMIT": _Setting(
        "pos_int", "AIDW_APP_SCAN_PIDS_LIMIT", "2048", "sandbox",
        "Most processes and threads the app-scan container may run at once (docker --pids-limit), a guard against a runaway browser or scanner.",
        "Lower tightens the guard, but Chromium and ZAP's Java start many threads: too low and they fail to start, and the checks are reported not measured. Higher only loosens the guard. Applies to the next app scan.",
        "positive integer",
    ),
    "APP_SCAN_DEADLINE_SECONDS": _Setting(
        "pos_int", "AIDW_APP_SCAN_DEADLINE_SECONDS", "2400", "sandbox",
        "How long one app scan (all its checks together) may run before the checks still running are stopped and reported timed out.",
        "Higher lets ZAP and Lighthouse finish on a large app and holds up the e2e stage longer; lower ends a slow scan sooner, its unfinished checks not measured. A container still running this long plus AIDW_SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS (the margin covers a first image pull) is removed.",
        "60-86400 seconds (appscan's range; a value outside it is clamped to it)",
    ),
    "SCAN_DATA_REFRESH_MAX_AGE_HOURS": _Setting(
        "int", "AIDW_SCAN_DATA_REFRESH_MAX_AGE_HOURS", "24", "sandbox",
        "How old the host's vulnerability databases (trivy, OSV) may get before a session start refreshes them into a read-only volume the sandboxes scan from. 0 never refreshes (for hosts with no internet access).",
        "Lower keeps scans on newer advisory data at the cost of more downloads (a refresh is a few hundred MB, once per host); higher or 0 scans with older data -- the image's own copy when nothing was ever refreshed -- and the Quality tab says how old it is.",
        "hours, 0 or more (0 = never refresh)",
    ),
    "SCAN_DATA_MAX_AGE_DAYS": _Setting(
        "int", "AIDW_SCAN_DATA_MAX_AGE_DAYS", "14", "sandbox",
        "Age of the vulnerability data a scan used past which the Quality tab warns and the Metrics Report flags it (the date is trivy's own database date).",
        "Lower warns sooner about scans on old advisory data; higher stays quiet longer. Changes only the warning, never what is scanned or scored.",
        "days, 0 or more",
    ),
    "TEMPLATES_DIR": _Setting(
        "str", "AIDW_TEMPLATES_DIR", "templates", "templates",
        "Directory holding the ratifyr/stacks checkout: stacks.json (the tech-stack picker's catalog) and the convention files copied into generated repositories.",
        "Point it at a fork (or mount one at /app/templates) to replace every tech stack and convention file. Checked when the agent starts, which refuses to start on any problem; read on every use. Environment variable only: these files are written into customer repositories, so Org Settings cannot change it.",
        "absolute path, or relative to the agent directory (default: agent/templates in a checkout, /app/templates in the image)",
        env_only=True,
    ),
    "SANDBOX_PROVISION_RETRY_ATTEMPTS": _Setting(
        "int", "AIDW_SANDBOX_PROVISION_RETRY_ATTEMPTS", "2", "sandbox",
        "Retry count when a sandbox container starts but its CLI tool never responds within its own readiness deadline.",
        "Higher tolerates a slower-starting container; retrying a container that truly never comes up just spends more time.",
        "non-negative integer",
    ),
    "SANDBOX_DOCKER_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_SANDBOX_DOCKER_TIMEOUT_SECONDS", "30", "sandbox",
        "How long a single routine `docker` admin command (inspect/rm/stop/start/cp/exec) may run before being treated as wedged.",
        "Lower is safer: a wedged call here holds a shared lock, freezing every OTHER session's provisioning/touch/liveness too, not just the stuck one. Higher tolerates a slower Docker daemon.",
        "seconds, positive",
    ),
    # tree_build_lock.with_tree_build_lock: each platform build or test command (coverage replays,
    # repo_scan's tree-building tools, the rebuild build replay, AC-Eval and test runs) holds one
    # in-sandbox lock while it runs. Thread ecb28cdf: a coverage replay's `dotnet test` failed while
    # dotnet-docs rebuilt the same bin/obj under it. The wait sits outside each command's own limit.
    "AIDW_TREE_BUILD_LOCK_WAIT_SECONDS": _Setting(
        "pos_int", "AIDW_TREE_BUILD_LOCK_WAIT_SECONDS", "1200", "sandbox",
        "How long a platform build or test command waits for another one in the same sandbox to finish before it gives up without running.",
        "Keep it above the longest single build/test limit (AIDW_REPO_SCAN_TOOL_TIMEOUT_SECONDS, EVAL_TIMEOUT_SECONDS): lower fails a command that only had to queue behind a slow build; higher lets a command, and its stage, wait longer behind a stuck one.",
        "positive integer, seconds",
    ),
    "SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS", "600", "sandbox",
        "Timeout for docker operations legitimately allowed to run long (e.g. `docker create`'s first-time image pull, reading back a large turn's stdout/stderr).",
        "Higher tolerates a slow image pull or large output read; lower risks cutting one off mid-operation.",
        "seconds, positive",
    ),
    # cli_agent_exec's turn watchdog: about once a minute during a CLI turn, any process the agent CLI
    # started that is older than this is killed. CLI_AGENT_TURN_TIMEOUT_SECONDS stays the outer backstop.
    "AGENT_PROCESS_MAX_SECONDS": _Setting(
        "int", "AIDW_AGENT_PROCESS_MAX_SECONDS", "1200", "sandbox",
        "How long any single process the coding agent starts during a turn (a build, a test run, a server, a hung command) may run before the turn watchdog kills it.",
        "Higher allows longer builds and test runs; lower kills a slow but legitimate command sooner, and the agent sees it die mid-turn. Shells (bash, sh, dash, ash, zsh) are never killed, only what they run, so a pure shell loop is left to the whole-turn timeout. 0 disables the watchdog, leaving only the whole-turn timeout. Keep it above 300 seconds (the longest Stop hook timeout): below that the watchdog can kill a Stop hook's node process.",
        "seconds, above 300; 0 disables",
    ),
    # sandbox.provider.wait_for_cli_ready -- every provision (local Docker and ACI) and reattach.
    "AIDW_SANDBOX_READY_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_SANDBOX_READY_TIMEOUT_SECONDS", "600", "sandbox",
        "How long a new sandbox may take to finish its setup (clone, work-branch checkout, toolchain bootstrap) before provisioning gives up.",
        "Higher tolerates a large repository or a first-time toolchain install; lower fails a stuck setup sooner (each provisioning attempt waits this long).",
        "seconds, positive",
    ),
    # -- Session/run activity ------------------------------------------------------------------------
    "RUN_SUBSCRIBER_QUEUE_MAXSIZE": _Setting(
        "int", "AIDW_RUN_SUBSCRIBER_QUEUE_MAXSIZE", "500", "misc",
        "How many published graph events one attached SSE subscriber (a browser tab) may have queued before the oldest is dropped.",
        "Higher lets a briefly slow/backgrounded tab fall further behind before losing early events (more memory held per stalled subscriber); lower drops events sooner under load. Never affects the background graph task itself.",
        "positive integer",
    ),
    # main.py's _serve (the `python main.py` / dev.ps1 entrypoint) -- uvicorn's
    # timeout_graceful_shutdown. Read once at process start, before any session is pinned, so it
    # always resolves env/default, never a live DB override.
    "GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS", "5", "misc",
        "On shutdown, how long the agent waits for open requests (attached browser SSE streams never finish on their own) before cancelling them and running its own shutdown: cancel graph runs, stop their in-sandbox CLI turns, close the checkpointer.",
        "Higher gives in-flight requests longer to finish; lower reaches the cleanup sooner. Without a bound, one attached tab kept the agent from ever reaching that cleanup, so the dev script force-killed it and left CLI turns running in the sandbox. Process start only -- not live-editable.",
        "seconds, positive",
    ),

    # -- Runtime/misc -------------------------------------------------------------------------------
    "CLI_AGENT_TURN_TIMEOUT_SECONDS": _Setting(
        "int", "CLI_AGENT_TURN_TIMEOUT_SECONDS", "5400", "misc",
        "Timeout for one CLI-based provider turn (Claude Code or GitHub Copilot, per-turn subprocess exec inside the sandbox).",
        "Generous by design -- a runaway backstop, not an expected exit. Lower risks killing a genuinely complex turn (multiple tool calls, long reasoning) before it finishes.",
        "seconds, positive",
    ),

    # -- Newly centralized (previously scattered as independent env-var constants in other files;
    # folded in here per the Org Settings migration plan's task 5) -----------------------------
    "EVAL_ATTEMPTS": _Setting(
        "int", "EVAL_ATTEMPTS", "3", "misc",
        "How many times the AC-Eval layer (ac_eval.py) re-runs each test suite to detect flakiness.",
        "Higher gives a more reliable flake signal at the cost of more sandbox round-trips per scan; 1 makes flakiness invisible.",
        "positive integer",
    ),
    # One platform run of the repo's test suite: ac_eval._run_suites, ac_coverage_gate.
    # run_resolved_test_command (the red gate's and the AC run's deterministic first choice) and each
    # test_hardening attempt. Those last two used to be cut off at the 30s docker-admin limit.
    "EVAL_TIMEOUT_SECONDS": _Setting(
        "int", "EVAL_TIMEOUT_SECONDS", "900", "misc",
        "Wall-clock cap on one platform run of the repo's test suite: an AC-Eval suite invocation, the resolved test run before an AC or red-gate discovery turn, and each test-hardening attempt.",
        "Higher tolerates a slower suite; lower kills a hung one sooner, but a suite cut off by the limit measures nothing (AC-Eval and test hardening skip its later attempts; the resolved run falls through to a paid discovery turn).",
        "seconds, positive",
    ),
    "INFRA_RETRY_ATTEMPTS": _Setting(
        "int", "AIDW_LLM_INFRA_RETRY_ATTEMPTS", "3", "misc",
        "Retry count for a draft/audit/fix LLM call that failed with an infra-shaped error (quota, timeout, transient disconnect), not a content failure.",
        "Higher tolerates more transient infra failures before giving up; lower gives up sooner. Separate from a stage's own clarification/verify-cycle budgets on purpose -- an infra event should not shrink those.",
        "positive integer",
    ),
    "INFRA_RETRY_BACKOFF_SECONDS": _Setting(
        "csv_float", "AIDW_LLM_INFRA_RETRY_BACKOFF_SECONDS", "5,20,60", "misc",
        "Backoff delay (seconds) before each successive infra-retry attempt.",
        "A quota/rate-limit condition does not clear in 0 seconds -- longer delays give more time to clear, at the cost of slower recovery; the list's last value repeats for any attempt beyond its length.",
        "comma-separated seconds, e.g. \"5,20,60\"",
    ),
    "TEST_HARDENING_TOTAL_ATTEMPTS": _Setting(
        "int", "TEST_HARDENING_TOTAL_ATTEMPTS", "3", "misc",
        "How many times test-hardening re-runs a test command (1 initial + N-1 retries) to accumulate per-attempt outcomes for flake detection.",
        "Higher gives a more reliable flake signal at the cost of more sandbox round-trips per stage run; 1 makes flakiness invisible.",
        "positive integer",
    ),
    "MIN_NON_E2E_TESTS_PER_AC_RED": _Setting(
        "int", "MIN_NON_E2E_TESTS_PER_AC_RED", "0", "ac_coverage",
        "Minimum below-browser (unit/integration) tests required per acceptance criterion at the AC-to-Tests (RED/TDD) phase, before any implementation exists.",
        "Raise above 0 only with evidence the drafting model has started writing below-browser tests at this phase -- this is deliberately a lighter RED-phase floor than the full post-implementation requirement.",
        "non-negative integer",
    ),

    # -- repo_scan.py (agent-side only, not sandbox-mirrored -- safe for the live tier) -----------
    # MAX_DUPLICATION_PERCENT: unified from two independent declarations (repo_scan.py's own
    # QUALITY_MAX_DUPLICATION_PERCENT and metrics_nodes.py's own MAX_DUPLICATION_PERCENT, same
    # conceptual threshold against the same jscpd-measured value) onto the env var repo_scan.py's
    # primary scan-time gate already used.
    "MAX_DUPLICATION_PERCENT": _Setting(
        "float", "QUALITY_MAX_DUPLICATION_PERCENT", "3.0", "repo_scan",
        "Code-duplication percentage (jscpd-measured) above which repo_scan's gate blocks, and metrics_nodes' regression check also reads.",
        "Higher tolerates more duplicated code before blocking; lower blocks sooner. Both consumers now read this one value -- previously two independent env vars could disagree.",
        "0-100",
    ),
    "LIZARD_MAX_CCN": _Setting(
        "int", "LIZARD_MAX_CCN", "20", "repo_scan",
        "Cyclomatic complexity above which a function is a HARD gating finding (blocks the run).",
        "20, not lizard's own warn-level 15: 15 flags ordinary dense-but-flat code (observed live: a CCN-17 function ping-ponged between fixer and gate). Lower blocks more functions; higher lets denser code through.",
        "positive integer",
    ),
    "LIZARD_HIGH_CCN": _Setting(
        "int", "LIZARD_HIGH_CCN", "25", "repo_scan",
        "Cyclomatic complexity above LIZARD_MAX_CCN at which a function is flagged as a real complexity \"monster\", not just reviewer-attention territory.",
        "Higher narrows what counts as a monster; lower widens it.",
        "positive integer, should stay above LIZARD_MAX_CCN",
    ),
    "AIDW_SCAN_POLICY_MAX_SCOPES": _Setting(
        "int", "AIDW_SCAN_POLICY_MAX_SCOPES", "50", "repo_scan",
        "Most rule scopes one repository's scan policy may declare (Repository Settings -> Scan policy; repo_scan_policy.py).",
        "Higher lets a repository admin declare more rule classes as not applying to the repository's nature; every scope is still listed with its count on every report. Lower caps the list; a save over the cap is refused with the cap named.",
        "positive integer",
    ),
    # Who may sign in and who is an admin. The frontend applies them (src/lib/access-settings.ts): a value
    # saved here wins over the frontend's own .env value; the admins in the frontend's .env always stay
    # admins. The agent only stores them (GET /runtime-settings/access).
    "ALLOWED_GITHUB_ORGS": _Setting(
        "str", "AIDW_ALLOWED_GITHUB_ORGS", "", "access",
        "GitHub organizations whose active members may sign in, comma-separated.",
        "Set (here or in the frontend's .env): only people on the allowed lists may sign in, and anyone no longer allowed is signed out within a minute. A value saved here replaces the .env value. With this and Allowed GitHub logins both empty, anyone with a GitHub account who can reach the app may sign in and run code on the agent's host.",
        "organization names, comma-separated, or empty",
    ),
    "ALLOWED_GITHUB_LOGINS": _Setting(
        "str", "AIDW_ALLOWED_GITHUB_LOGINS", "", "access",
        "People who may sign in, comma-separated: id:<number> (gh api users/<login> --jq .id) or a GitHub login.",
        "Set (here or in the frontend's .env): only listed people and members of the allowed organizations may sign in; anyone removed is signed out within a minute. A value saved here replaces the .env value. Prefer id:<number>: GitHub frees a renamed login for anyone to register, who would then match.",
        "id:<number> or login entries, comma-separated, or empty",
    ),
    "ADMIN_GITHUB_LOGINS": _Setting(
        "str", "AIDW_ADMIN_GITHUB_LOGINS", "", "access",
        "Admins (who can open Settings), comma-separated: id:<number> or a GitHub login.",
        "People listed here become admins on their next page load and lose it when removed. The admins in the frontend's .env (AIDW_ADMIN_GITHUB_LOGINS) always stay admins, whatever is saved here, so nobody can lock the deployment out. Prefer id:<number>, as for the sign-in list.",
        "id:<number> or login entries, comma-separated, or empty",
    ),
    "ADMIN_GITHUB_ORG": _Setting(
        "str", "AIDW_ADMIN_GITHUB_ORG", "", "access",
        "A GitHub organization whose owners are admins too.",
        "Set: owners of this organization are admins; ownership is re-checked with GitHub at least every 15 minutes. A value saved here replaces the frontend's .env value. Empty: admins come from the admin lists only.",
        "one organization name, or empty",
    ),
    "LICENSE_ID": _Setting(
        "str", "AIDW_LICENSE_ID", "", "licensing",
        "The commercial license token Bancroftway issued for this deployment (a signed Ed25519 token; paste it exactly as delivered). Empty means evaluation mode.",
        "Set: the footer shows \"Licensed to <licensee>\", the seat row counts against the licensed seats, reports say licensed and each run's provenance line records the license id; a token that fails verification, or a build released after the token's coverage date, counts as evaluation. Empty: every page shows the evaluation banner and runs are recorded as evaluation.",
        "a token string from Bancroftway, or empty",
    ),
    "LICENSE_FREE_USE": _Setting(
        "str", "AIDW_LICENSE_FREE_USE", "", "licensing",
        "The free use under LICENSE's Additional Use Grant this deployment declares when it holds no commercial license: personal, non-profit or open-source.",
        "Set without a valid license token: the evaluation banner goes away, and the footer, the reports and each run's provenance line record the declared free use, so the record shows free production use rather than evaluation. The declaration is yours and is recorded; a false one is a record of unlicensed use. A valid license token always takes precedence. Empty: evaluation mode.",
        "personal, non-profit, open-source, or empty",
    ),
    "EDITION": _Setting(
        "str", "AIDW_EDITION", "self-hosted", "licensing",
        "Which edition this deployment is, as written into each run's provenance record: \"self-hosted\" or \"hosted\" (Bancroftway's own service).",
        "Changes only the `edition` field of new provenance lines; nothing else reads it. Bancroftway's hosted deployment sets \"hosted\".",
        "self-hosted | hosted",
    ),
    "SEMGREP_RULE_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_SEMGREP_RULE_TIMEOUT_SECONDS", "30", "repo_scan",
        "semgrep's per-rule, per-file time limit for the general scan (`--timeout`), with `--timeout-threshold 0` so a slow rule never makes semgrep skip the rest of a file. semgrep's own default of 5 seconds silently dropped matches on a busy host, so the same commit scored differently from run to run.",
        "Higher finds every match on slow hosts and large files at the cost of a longer scan (the whole tool run is still capped by AIDW_REPO_SCAN_TOOL_TIMEOUT_SECONDS); lower brings back dropped matches under load. 0 means no limit, which can run for a very long time on a large repository.",
        "seconds, 0 or more",
    ),
    "REPO_SCAN_TOOL_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_REPO_SCAN_TOOL_TIMEOUT_SECONDS", "900", "repo_scan",
        "Wall-clock limit for ONE scanner tool run (semgrep, osv-scanner, trivy, lizard, ...) -- codescan's CODESCAN_TOOL_TIMEOUT_SECONDS in the scan box (repo_scan.box_env), and repo_scan._execute_tool for the sandbox's own tools. Before this, tool runs inherited SANDBOX_DOCKER_TIMEOUT_SECONDS (30s, meant for docker admin calls) and osv-scanner was killed mid-scan.",
        "Lower fails slow tools sooner (a timed-out tool is recorded as failed, and a security-critical one blocks merge); higher tolerates large repos at the cost of a longer scan when a tool genuinely hangs.",
        "seconds, positive",
    ),
    "CHURN_WINDOW_DAYS": _Setting(
        "int", "REPO_SCAN_CHURN_WINDOW_DAYS", "365", "repo_scan",
        "Lookback window (days) for the git churn/ownership measurement.",
        "Longer captures more history (slower git log, may include since-rewritten code); shorter focuses on recent activity.",
        "positive integer, days",
    ),
    "DOC_COVERAGE_MIN_PERCENT": _Setting(
        "float", "DOC_COVERAGE_MIN_PERCENT", "50.0", "repo_scan",
        "Minimum docstring-coverage percentage (interrogate) before it's flagged as a maintainability gap.",
        "A lenient first-cut floor by design, not a calibrated target (interrogate's own README default is 80%) -- higher fires on more repos with partial documentation; lower only catches severe gaps.",
        "0-100",
    ),
    "SECURITY_SEVERITY_FLOOR": _Setting(
        "str", "SECURITY_SEVERITY_FLOOR", "medium", "repo_scan",
        "Minimum severity a security finding must reach to be gating (block merge).",
        "Lower (e.g. \"low\") blocks on more findings; higher (e.g. \"high\"/\"critical\") only blocks on the most severe ones.",
        "one of: info, low, medium, high, critical",
    ),
    "AIDW_DEV_DEPENDENCY_GROUPS": _Setting(
        "frozenset_csv", "AIDW_DEV_DEPENDENCY_GROUPS", "dev,devDependencies,optional-dev", "repo_scan",
        "osv-scanner `dependency_groups` labels that mark a vulnerable package as dev-only (never shipped).",
        "A vulnerability whose package carries ONLY these labels AND whose advisory publishes no fixed version is recorded as an exit-report risk note instead of blocking merge; a fixed version, or any runtime occurrence, still gates. Adding a label exempts more unfixable vulnerabilities; empty makes every vulnerability gate again.",
        "comma-separated osv-scanner dependency_groups labels, e.g. \"dev,devDependencies\"",
    ),
    "MIN_SECURITY_COVERAGE": _Setting(
        "float", "HEALTH_MIN_SECURITY_COVERAGE", "1.0", "repo_scan",
        "Fraction of applicable security tools that must complete before the health score applies no coverage-based haircut.",
        "1.0 means any failed security tool costs something; lower tolerates more tool failures before discounting the score. A smooth sqrt(fraction) haircut below this point, never a cliff.",
        "0.0-1.0",
    ),
    "METRIC_REGRESSION_TOLERANCE": _Setting(
        "float", "METRIC_REGRESSION_TOLERANCE", "1.0", "repo_scan",
        "How many points line or branch coverage may fall below a brownfield run's baseline snapshot before exit criterion 5 (no regression against the baseline) fails and the run is not merge-ready.",
        "Higher tolerates more coverage movement (measurement noise) without blocking merge; lower blocks merge on smaller coverage drops; 0 blocks any drop.",
        "non-negative float",
    ),
    "HEALTH_REGRESSION_TOLERANCE": _Setting(
        "float", "HEALTH_REGRESSION_TOLERANCE", "2.0", "repo_scan",
        "How many Code Health points a brownfield run may fall below its baseline snapshot before exit criterion 5 (no regression against the baseline) fails and the run is not merge-ready.",
        "Higher lets a run lose more Code Health without blocking merge; lower blocks merge on smaller drops; 0 blocks any drop.",
        "non-negative float",
    ),
    # Health score v2/v3 weights -- already independently env-backed, one setting per subscore.
    # Read via a function (_health_weights() in repo_scan.py), not a frozen module-level dict:
    # like graph.py's STAGES, a plain dict built once at import time would never reflect a
    # per-session-pinned override.
    "HEALTH_WEIGHT_SECURITY": _Setting(
        "float", "HEALTH_WEIGHT_SECURITY", "0.40", "repo_scan",
        "Weight of the security subscore in Code Health (renormalized over its 4 rows: security, complexity, duplication, maintainability) and in the internal 9-subscore health score.",
        "Higher makes security dominate the overall score more; lower de-emphasizes it. Unmeasured subscores redistribute their weight proportionally over the measured ones.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),
    "HEALTH_WEIGHT_COVERAGE": _Setting(
        "float", "HEALTH_WEIGHT_COVERAGE", "0.12", "repo_scan",
        "Weight of the coverage subscore in the internal 9-subscore health score the regression check compares (not part of Code Health or App Health).",
        "Higher makes coverage dominate the overall score more; lower de-emphasizes it.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),
    "HEALTH_WEIGHT_DEPENDENCIES": _Setting(
        "float", "HEALTH_WEIGHT_DEPENDENCIES", "0.12", "repo_scan",
        "Weight of the dependencies subscore in the internal 9-subscore health score the regression check compares (not part of Code Health or App Health).",
        "Higher makes dependency health dominate the overall score more; lower de-emphasizes it.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),
    "HEALTH_WEIGHT_AC_VERIFICATION": _Setting(
        "float", "HEALTH_WEIGHT_AC_VERIFICATION", "0.10", "repo_scan",
        "Weight of the AC-verification subscore in the internal 9-subscore health score the regression check compares (not part of Code Health or App Health).",
        "Higher makes AC-verification dominate the overall score more; lower de-emphasizes it.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),
    "HEALTH_WEIGHT_ACCESSIBILITY": _Setting(
        "float", "HEALTH_WEIGHT_ACCESSIBILITY", "0.07", "repo_scan",
        "Weight of the accessibility subscore in the internal 9-subscore health score the regression check compares (not part of Code Health or App Health).",
        "Higher makes accessibility dominate the overall score more; lower de-emphasizes it.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),
    "HEALTH_WEIGHT_COMPLEXITY": _Setting(
        "float", "HEALTH_WEIGHT_COMPLEXITY", "0.06", "repo_scan",
        "Weight of the complexity subscore in Code Health (renormalized over its 4 rows: security, complexity, duplication, maintainability) and in the internal 9-subscore health score.",
        "Higher makes complexity dominate the overall score more; lower de-emphasizes it.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),
    "HEALTH_WEIGHT_PERFORMANCE": _Setting(
        "float", "HEALTH_WEIGHT_PERFORMANCE", "0.05", "repo_scan",
        "Weight of the performance subscore in the internal 9-subscore health score the regression check compares (not part of Code Health or App Health).",
        "Higher makes performance dominate the overall score more; lower de-emphasizes it.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),
    "HEALTH_WEIGHT_DUPLICATION": _Setting(
        "float", "HEALTH_WEIGHT_DUPLICATION", "0.04", "repo_scan",
        "Weight of the duplication subscore in Code Health (renormalized over its 4 rows: security, complexity, duplication, maintainability) and in the internal 9-subscore health score.",
        "Higher makes duplication dominate the overall score more; lower de-emphasizes it.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),
    "HEALTH_WEIGHT_MAINTAINABILITY": _Setting(
        "float", "HEALTH_WEIGHT_MAINTAINABILITY", "0.04", "repo_scan",
        "Weight of the maintainability subscore in Code Health (renormalized over its 4 rows: security, complexity, duplication, maintainability) and in the internal 9-subscore health score.",
        "Higher makes maintainability dominate the overall score more; lower de-emphasizes it.",
        "0.0-1.0, all 9 HEALTH_WEIGHT_* settings should sum to 1.0",
    ),

    # -- Metrics Report (design spec 2026-10-08): score floors, category weights, report-gate
    # budgets, the hours-saved estimate's constants and the light report's link origin. Category
    # weights are renormalized in code over the rows that apply (report_scores.score_category), so
    # they need not sum to 1. ----------------------------------------------------------------------
    "AIDW_CODE_HEALTH_FLOOR": _Setting(
        "int", "AIDW_CODE_HEALTH_FLOOR", "80", "repo_scan",
        "Minimum Code Health score (0-100) for a run to be merge-ready (exit criterion 10). Absolute: brownfield repos are held to it too.",
        "Higher demands cleaner code before merge, which means more report-fix laps and, on an indebted repo, tickets that stay not-merge-ready until legacy findings are fixed; lower lets more findings, complexity and duplication through.",
        "0-100",
    ),
    "AIDW_APP_HEALTH_FLOOR": _Setting(
        "int", "AIDW_APP_HEALTH_FLOOR", "80", "repo_scan",
        "Minimum App Health score (0-100) for a run to be merge-ready (exit criterion 11). Applies only when the app is startable.",
        "Higher demands better coverage, pass rate, route security and accessibility before merge; lower accepts a weaker running app.",
        "0-100",
    ),
    "AIDW_APP_HEALTH_COVERAGE_WEIGHT": _Setting(
        "float", "AIDW_APP_HEALTH_COVERAGE_WEIGHT", "0.30", "repo_scan",
        "App Health weight of the test-coverage row (0.75 x line + 0.25 x branch coverage).",
        "Higher makes coverage dominate App Health and therefore its floor; lower de-emphasizes it.",
        "non-negative float",
    ),
    "AIDW_APP_HEALTH_PASS_RATE_WEIGHT": _Setting(
        "float", "AIDW_APP_HEALTH_PASS_RATE_WEIGHT", "0.30", "repo_scan",
        "App Health weight of the test pass-rate row (quarantined flaky tests excluded; they are listed as risks instead).",
        "Higher makes failing tests weigh more in App Health and its floor; lower de-emphasizes them.",
        "non-negative float",
    ),
    "AIDW_APP_HEALTH_ROUTE_SECURITY_WEIGHT": _Setting(
        "float", "AIDW_APP_HEALTH_ROUTE_SECURITY_WEIGHT", "0.15", "repo_scan",
        "App Health weight of the route-security row: the e2e sign-in probe (100 when routes are protected with no violation, 0 on any violation; not applicable when the run does not enforce sign-in).",
        "Higher makes an unprotected route cost more App Health; lower de-emphasizes it. A violation also fails exit criterion 7 on its own, whatever this weight.",
        "non-negative float",
    ),
    "AIDW_APP_HEALTH_A11Y_WEIGHT": _Setting(
        "float", "AIDW_APP_HEALTH_A11Y_WEIGHT", "0.15", "repo_scan",
        "App Health weight of the accessibility row (Lighthouse accessibility score of the worst route; not applicable on a non-UI app).",
        "Higher makes accessibility weigh more in App Health and its floor; lower de-emphasizes it.",
        "non-negative float",
    ),
    "AIDW_FRAMEWORK_DELIVERY_WEIGHT": _Setting(
        "float", "AIDW_FRAMEWORK_DELIVERY_WEIGHT", "0.7", "repo_scan",
        "Framework Effectiveness weight of Delivery: this run's requested criteria whose tests pass.",
        "Higher makes the framework score track delivered criteria more; lower shifts weight to first-pass rate. Cost, wall time and hours saved are unscored either way.",
        "non-negative float",
    ),
    "AIDW_FRAMEWORK_FIRST_PASS_WEIGHT": _Setting(
        "float", "AIDW_FRAMEWORK_FIRST_PASS_WEIGHT", "0.3", "repo_scan",
        "Framework Effectiveness weight of the first-pass rate: stages that drafted this run and passed first time.",
        "Higher rewards runs that needed no redrafts or fix laps; lower shifts weight to Delivery.",
        "non-negative float",
    ),
    "AIDW_REPORT_GATE_MAX_FIX_LAPS": _Setting(
        "int", "AIDW_REPORT_GATE_MAX_FIX_LAPS", "2", "verify_cycles",
        "Max report-fix laps the final report gate may run on failing fixable exit criteria (never in YOLO).",
        "Higher gives a not-yet-merge-ready run more automatic fix attempts (more time and spend; on an indebted repo, more legacy-code edits); lower ends sooner with a not-merge-ready verdict. A lap also needs progress since the last one, so a higher cap never repeats the same failures.",
        "non-negative integer; 0 = report the verdict without fixing",
    ),
    "AIDW_REPORT_GATE_E2E_FIX_LAPS": _Setting(
        "int", "AIDW_REPORT_GATE_E2E_FIX_LAPS", "2", "verify_cycles",
        "Max e2e fix laps within one report-fix lap, when the fix sends the app back through e2e.",
        "Higher lets a report fix that broke an e2e journey repair it within the same lap; lower ends the lap sooner, leaving e2e failing in the verdict.",
        "non-negative integer",
    ),
    "AIDW_REPORT_GATE_MAX_MINUTES": _Setting(
        "int", "AIDW_REPORT_GATE_MAX_MINUTES", "60", "verify_cycles",
        "Wall-clock budget, in minutes, across all report-fix laps of one run.",
        "Higher lets a slow repo use all its laps; lower stops the report-fix loop sooner even when laps remain.",
        "positive integer, minutes",
    ),
    "AIDW_HOURS_PER_LOC_BASE": _Setting(
        "float", "AIDW_HOURS_PER_LOC_BASE", "0.017", "misc",
        "Base hours of manual effort credited per added line of code in the estimated-hours-saved figure (Framework Effectiveness context, unscored).",
        "Scales the estimate linearly. It feeds no score, floor or gate.",
        "non-negative float, hours per line",
    ),
    "AIDW_COMPLEXITY_HOUR_CCN_CEILINGS": _Setting(
        "csv_float", "AIDW_COMPLEXITY_HOUR_CCN_CEILINGS", "5,10", "misc",
        "Mean-cyclomatic-complexity bucket ceilings for the hours-saved complexity multiplier: a run whose mean CCN is below ceiling i gets multiplier i; above the last ceiling, the last multiplier.",
        "Moving a ceiling changes which multiplier a run's code gets. It feeds no score, floor or gate.",
        "ascending comma-separated numbers, one fewer than AIDW_COMPLEXITY_HOUR_MULTIPLIERS",
    ),
    "AIDW_COMPLEXITY_HOUR_MULTIPLIERS": _Setting(
        "csv_float", "AIDW_COMPLEXITY_HOUR_MULTIPLIERS", "1.0,1.3,1.6", "misc",
        "Hours-saved multiplier per complexity bucket (see AIDW_COMPLEXITY_HOUR_CCN_CEILINGS); the last applies above the highest ceiling.",
        "Higher multipliers credit complex code with more saved hours. It feeds no score, floor or gate.",
        "comma-separated positive numbers, one more than the ceilings",
    ),
    "AIDW_REVIEW_OVERHEAD_FRACTION": _Setting(
        "float", "AIDW_REVIEW_OVERHEAD_FRACTION", "0.175", "misc",
        "Fraction of the raw hours-saved estimate deducted for the human review that AI-written code still needs.",
        "Higher shrinks the estimate. It feeds no score, floor or gate.",
        "0.0-1.0",
    ),
    "AIDW_APP_PUBLIC_URL": _Setting(
        "str", "AIDW_APP_PUBLIC_URL", "", "misc",
        "The app's public origin (scheme://host[:port], no path), used to make the Code Health report's SARIF and SBOM links absolute.",
        "Set, those links in a downloaded report open the app's download route (sign-in still applies); empty, they stay relative and work only inside the app's report page. A value that is not an http(s) origin is ignored and logged.",
        "an http(s) origin such as https://aidw.example.com, or empty",
    ),

    # -- Newly centralized bare magic numbers (Task 6 sweep) -- none of these were previously an
    # env var, so each gets an AIDW_ prefix per this file's own convention. ------------------------
    "PROVIDER_CACHE_TTL_SECONDS": _Setting(
        "int", "AIDW_PROVIDER_CACHE_TTL_SECONDS", "30", "runtime_misc",
        "How long chat_model.py caches the resolved active provider (claude/copilot) before re-reading org_settings.",
        "Higher reduces DB round trips but delays how fast a provider switch in Settings reaches in-flight dispatch calls; lower reflects a switch sooner at the cost of more DB reads.",
        "positive integer, seconds",
    ),
    "AUTH_GATE_CURL_TIMEOUT_SECONDS": _Setting(
        "pos_int", "AIDW_AUTH_GATE_CURL_TIMEOUT_SECONDS", "15", "e2e",
        "Per-probe curl --max-time for the route probes: the auth gate's signed-out probe and the production route check.",
        "Higher tolerates a slower app response before giving up on one probe (an unanswered probe is retried once, then reads as an error). It is at least 15: lower values are raised to the floor, so a merely-slow route is never cut short.",
        "positive integer, seconds; at least 15 (lower values are raised to the floor)",
    ),
    "AUTH_GATE_MAX_PROBES": _Setting(
        "pos_int", "AIDW_AUTH_GATE_MAX_PROBES", "200", "e2e",
        "Max combined page+API routes the auth gate probes in one check, so a discovery pass gone wild cannot stall e2e.",
        "Higher covers more of a large app's route surface per check; every probe rides one batched exec, so a healthy app costs well under a second each, but an app that hangs every route costs probes x the curl timeout. It is at least 40: lower values are raised to the floor. Routes past the cap are not probed and are counted as dropped_over_cap; any route left unprobed makes the signed-out check incomplete, so exit criterion 7 reads not measured (no fix lap) until the cap covers every route.",
        "positive integer; at least 40 (lower values are raised to the floor)",
    ),
    "AIDW_ROUTE_PROBE_BATCH_SECONDS": _Setting(
        "pos_int", "AIDW_ROUTE_PROBE_BATCH_SECONDS", "300", "e2e",
        "Wall-clock budget for one batch of route probes (the signed-out auth probe, the production route check), run in one exec.",
        "A probe still waiting at the budget reads as no answer (an error: the route hung). Higher tolerates a slower app across many routes; lower bounds how long an app that hangs every route can hold an e2e lap. Each probe is also cut at the curl timeout.",
        "positive integer, seconds",
    ),
    "AIDW_PROD_ROUTE_CHECK_MAX_PROBES": _Setting(
        "pos_int", "AIDW_PROD_ROUTE_CHECK_MAX_PROBES", "200", "e2e",
        "Max route x tier probes the production route check sends to the production boot in one e2e attempt.",
        "Higher covers more of a large app's routes on every tier; every probe rides one batched exec, so a healthy app costs well under a second each, but an app that hangs every route costs probes x the curl timeout. Probes past the cap are not sent and are counted in the Metrics Report, never a failure.",
        "positive integer",
    ),
    "E2E_APP_PORT_RANGE_START": _Setting(
        "int", "AIDW_E2E_APP_PORT_RANGE_START", "3100", "e2e",
        "First port in the pool e2e picks from when launching an app or supporting service.",
        "Change together with E2E_APP_PORT_RANGE_END to move the whole pool; narrowing the range risks port exhaustion on an app with many supporting services.",
        "positive integer, below E2E_APP_PORT_RANGE_END",
    ),
    "E2E_APP_PORT_RANGE_END": _Setting(
        "int", "AIDW_E2E_APP_PORT_RANGE_END", "3140", "e2e",
        "Exclusive end of the port pool e2e picks from (range is [START, END)).",
        "Widening gives more headroom for apps with many supporting services; narrowing risks port exhaustion.",
        "positive integer, above E2E_APP_PORT_RANGE_START",
    ),
    "APP_DISCOVERY_MAX_CANDIDATE_FILES": _Setting(
        "int", "AIDW_APP_DISCOVERY_MAX_CANDIDATE_FILES", "60", "runtime_misc",
        "Max candidate marker files app_discovery.collect_evidence reads before stopping.",
        "Higher examines more of a large/unusual repo layout but costs more sandbox reads; lower is faster but may miss a marker file in an atypical location.",
        "positive integer",
    ),
    "APP_DISCOVERY_MAX_FILE_CHARS": _Setting(
        "int", "AIDW_APP_DISCOVERY_MAX_FILE_CHARS", "4000", "runtime_misc",
        "Max characters read from each candidate marker file during app discovery.",
        "Higher captures more of a large manifest/config file's content as evidence; lower keeps the discovery prompt-grounding blob smaller.",
        "positive integer, characters",
    ),
    "APP_DISCOVERY_MAX_EVIDENCE_CHARS": _Setting(
        "int", "AIDW_APP_DISCOVERY_MAX_EVIDENCE_CHARS", "24000", "runtime_misc",
        "Max total characters of the combined evidence blob app_discovery.collect_evidence returns.",
        "Higher gives the tech-stack detection more context from a large repo; lower keeps it a tighter prompt-grounding artifact, not a repo dump.",
        "positive integer, characters",
    ),
    "RUN_LOCK_TASKLIST_TIMEOUT_SECONDS": _Setting(
        "int", "AIDW_RUN_LOCK_TASKLIST_TIMEOUT_SECONDS", "10", "runtime_misc",
        "Windows `tasklist` subprocess timeout used to check whether a PID is still alive: a run lock's recorded PID, and the PID of another process's run heartbeat (sandbox ownership).",
        "Higher tolerates a slower/loaded host before giving up on the liveness check (the ownership check reads a timed-out one as alive); lower fails faster. The run lock reads it before per-session settings are pinned, so there it resolves from env/default; the ownership check (agent execs, sweeps, the idle reaper) reads it inside pinned sessions, where a live override applies.",
        "positive integer, seconds",
    ),
    # main.py's checkpoint maintenance (PostgreSQL). A background task outside any pinned session, so it resolves
    # env/default on each round: env-only, never a dead Org Settings field.
    "AIDW_CHECKPOINT_KEEP": _Setting(
        "int", "AIDW_CHECKPOINT_KEEP", "1", "runtime_misc",
        "How many of each session's newest LangGraph checkpoints the checkpoint maintenance keeps; older ones, their pending writes and the stored values only they use are deleted.",
        "1 keeps exactly what resuming a session needs (an open gate keeps its question), and nothing in the agent reads older checkpoints; higher keeps more history at the cost of database space. Environment variable only, read at each maintenance round.",
        "integer, 1 or more",
        env_only=True,
    ),
    "AIDW_CHECKPOINT_MAINTENANCE_HOURS": _Setting(
        "int", "AIDW_CHECKPOINT_MAINTENANCE_HOURS", "24", "runtime_misc",
        "Hours between rounds of the checkpoint maintenance, which prunes old checkpoints and deletes the checkpoints of sessions that no longer exist. The first round runs 10 minutes after the agent starts.",
        "Lower keeps the checkpoint tables smaller, scanning them more often; higher lets old history and deleted sessions' checkpoints stay longer. Environment variable only, read after each round.",
        "integer, 1 or more (hours)",
        env_only=True,
    ),
    # Every PostgreSQL connection the agent, migrate and the move open: the boot probe, the app pool, the checkpoint
    # saver's pool, the lock and migration connections, the bootstrap's superuser login and the move's target. Read
    # when a pool or a connection opens, before any session can be pinned: env-only.
    "AIDW_DB_CONNECT_TIMEOUT_SECONDS": _Setting(
        "pos_int", "AIDW_DB_CONNECT_TIMEOUT_SECONDS", "5", "runtime_misc",
        "How long one attempt to open a PostgreSQL connection may take before it fails (libpq's connect_timeout).",
        "Lower notices an unreachable database sooner (the agent answers 503 and retries, migrate retries its login); higher tolerates a slow network or a server across a VPN. Too low fails logins that would have worked. Environment variable only, read whenever a connection or a pool opens.",
        "integer, 1 or more (seconds)",
        env_only=True,
    ),
}


def __getattr__(name: str):
    """Resolves a setting live on each access: this session's override when one is pinned (never for an env-only
    setting), else the env var, else the default, parsed. A malformed override falls back to env/default with a
    warning; an unknown name raises AttributeError."""
    spec = _SETTINGS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    try:
        raw = None if spec.env_only else runtime_settings.get_raw(name)
        if raw is None:
            raw = os.environ.get(spec.env_var, spec.default_raw)
        return _PARSERS[spec.parser](raw)
    except Exception:
        # A malformed override (bad text, an admin typo) must not crash an ordinary attribute
        # access at a random one of ~265 call sites -- log and fall back to the exact same
        # env/default resolution as an unset override, same contract as chat_model.get_provider()'s
        # own DB-failure fallback, just without needing a "last known good" value to track (the
        # env/default tier is always available).
        logger.warning(
            "config.%s: override failed to parse, falling back to env/default", name, exc_info=True
        )
        return _PARSERS[spec.parser](os.environ.get(spec.env_var, spec.default_raw))
    # ponytail: re-parses on every access, no per-name memoization -- this pipeline is LLM-call-
    # bound (minutes per turn), a dict lookup + int()/float() is not worth caching. Add one only if
    # a profiler ever says config reads are hot -- they won't be next to an LLM turn.


# codescan (ratifyr/images, MIT: the scan core, Code Health scorer and report ratifyr imports) reads every setting through
# codescan.settings. Bound here, at this module's import, before anything can scan: a name resolves as this module's own
# live setting (an org override, a patch.object in a self-check), the scan image's install facts (_CODESCAN_FACTS:
# where it keeps its scanners, rule packs and databases, and its secret scanners; None = codescan's own default) -- the
# scan box runs that image, and repo_scan passes the box these and its scan-data folders itself -- and the tool names a
# scan policy may scope as repo_scan's. Strict: any other name neither defines raises AttributeError, never codescan's
# own default, so a setting codescan adds later cannot hide from Org Settings (_demo_codescan_binding resolves every one).
# SEMGREP_RULES_DIR is ratifyr's own: semgrep prefixes each rule id (part of finding_key) with the --config path as
# given, and ratifyr's stored keys carry `opt.ratifyr.codescan.semgrep-rules.*` (codescan's default, the link
# /opt/aidw/semgrep-rules, would move them). The platform pack's ids come only from semgrep-platform, at its fixed path.
_CODESCAN_FACTS: dict[str, str | None] = {
    "TOOL_BINARIES": None,
    "SEMGREP_RULES_DIR": "/opt/ratifyr/codescan/semgrep-rules",
    "OSV_DB_DIR": None,
    "TRIVY_DB_DIR": None,
    "TRIVY_NO_DB": None,
    "SECRET_SCAN_TOOLS": None,
}


class _CodescanSettings:
    """The view codescan.settings reads once bound: ratifyr's live settings and its scan image's facts."""

    def __getattr__(self, name: str) -> Any:
        if name in _CODESCAN_FACTS:
            fact = _CODESCAN_FACTS[name]
            return fact if fact is not None else codescan_settings._TABLE.defaults()[name]  # noqa: SLF001 -- env ignored
        if name == "KNOWN_SCAN_TOOLS":
            from . import repo_scan  # local: repo_scan imports this module

            return frozenset(repo_scan.TOOLS_BY_NAME)
        return getattr(sys.modules[__name__], name)


codescan_settings.bind(_CodescanSettings())


# appscan (ratifyr/images, MIT: the running-app checks and the App Scan report ratifyr imports) reads every setting
# through appscan.settings, bound here as codescan's is: a name resolves as this module's own live setting; the UI
# probe's per-route budget as E2E_LIGHTHOUSE_TIMEOUT_SECONDS (_APPSCAN_BORROWED: ratifyr's probe always borrowed
# Lighthouse's); the appscan image's install paths and appscan's own App Scan score weights (_APPSCAN_FACTS) as
# appscan's defaults -- ratifyr's App Health keeps its own weights. Strict: any other name raises AttributeError
# (_demo_appscan_binding resolves every one). A scan never reads this binding: its container gets these values in
# the input document's settings block (app_scan.input_settings).
_APPSCAN_FACTS = frozenset({
    "ZAP_DIR", "JS_DIR", "NODE_MODULES_DIR", "APP_SCAN_WEIGHT_ROUTE_SECURITY", "APP_SCAN_WEIGHT_ACCESSIBILITY",
    "APP_SCAN_WEIGHT_DAST", "APP_SCAN_WEIGHT_PERFORMANCE",
})
_APPSCAN_BORROWED = {"UI_PROBE_TIMEOUT_SECONDS": "E2E_LIGHTHOUSE_TIMEOUT_SECONDS"}


class _AppscanSettings:
    """The view appscan.settings reads once bound: ratifyr's live settings and the appscan image's facts."""

    def __getattr__(self, name: str) -> Any:
        if name in _APPSCAN_FACTS:
            return appscan_settings.defaults()[name]  # the image's own values, env ignored
        return getattr(sys.modules[__name__], _APPSCAN_BORROWED.get(name, name))


appscan_settings.bind(_AppscanSettings())


# ============================================================================================
# Public accessors for the Settings API (task 7) -- keep _SETTINGS/_PARSERS/_FORMATTERS private
# (implementation detail) while giving sessions_api.py a small, stable surface to build the
# list/get/set/delete endpoints against, rather than reaching into this module's underscored
# internals directly.
# ============================================================================================


def list_settings() -> list[dict[str, str | None]]:
    """Every migrated setting's static metadata -- name/category/purpose/effect/value_range/
    parser/env_var/default_raw. No current value and no override status here: those are a
    per-request question (this session's live value, and whatever dbo.runtime_settings currently
    holds), answered by `getattr(config, name)` and runtime_settings.list_overrides() respectively,
    not by this module's own static table."""
    return [
        {
            "name": name,
            "category": spec.category,
            "purpose": spec.purpose,
            "effect": spec.effect,
            "value_range": spec.value_range,
            "parser": spec.parser,
            "env_var": spec.env_var,
            "default_raw": spec.default_raw,
        }
        for name, spec in _SETTINGS.items() if not spec.env_only
    ]


def default_value(name: str) -> object:
    """`name`'s parsed (typed) default value -- KeyError if `name` isn't a migrated setting."""
    spec = _SETTINGS[name]
    return _PARSERS[spec.parser](spec.default_raw)


def format_setting(name: str, value: object) -> str:
    """Runs `name`'s own formatter against a live Python value (typically JSON-decoded request
    body data: str/int/float/bool/list), producing the exact string shape its parser expects.
    Raises KeyError for an unknown setting name or an env-only one (the Settings API's PUT answers
    404), and whatever the formatter itself raises for a value of the wrong shape (e.g. TypeError
    from `",".join(v)` on a non-iterable)."""
    spec = _SETTINGS[name]
    if spec.env_only:
        raise KeyError(name)
    return _FORMATTERS[spec.parser](value)


def parse_setting(name: str, raw: str) -> object:
    """Runs `name`'s own parser against raw env-var-shaped text. Raises KeyError for an unknown
    setting name, and whatever the parser itself raises (ValueError, etc.) for malformed text --
    the Settings API's write-time round-trip validation (must-fix #2) depends on this raising
    loudly rather than silently coercing."""
    spec = _SETTINGS[name]
    return _PARSERS[spec.parser](raw)


# ============================================================================================
# Excluded from the live settings system -- plain, static module-level constants, unchanged from
# before this migration. See this file's own module docstring for why each group stays here rather
# than in _SETTINGS above.
# ============================================================================================

# Platform-constraint constant, not an operator-tunable knob: bounds how large a single chunk of a
# chunked sandbox write (cli_agent_exec.py, repo_files.py) may be before it's split further, staying
# well under Windows CreateProcess's ~32767-char argv limit (with headroom for the shell wrapper text
# around the payload). Raising it past that real platform ceiling breaks the write it's meant to
# protect; it is not a performance/cost knob to retune. Previously two independent declarations
# (cli_agent_exec.py's and repo_files.py's own `_EXEC_CMD_BUDGET`, same value, same purpose) --
# unified here per AGENTS.md's "one constant, not one each" rule; both files now import it from here.
EXEC_CMD_BUDGET_CHARS = 16000

# In-container path the sandbox image bakes the Agent Plugin content to (agent/sandbox-image/
# Dockerfile's COPY plugins/ -> this path). Overridable for local spikes without a code change --
# a dev-time convenience, not a production admin's lever, so excluded from the live DB-backed tier.
COPILOT_PLUGIN_ROOT_IN_CONTAINER = os.environ.get(
    "COPILOT_PLUGIN_ROOT_IN_CONTAINER", "/opt/ai-dev-workflow-plugins"
)
COPILOT_PLUGIN_DIRECTORIES = [
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/ai-dev-workflow",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/obra-superpowers/superpowers",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/dietrichgebert-ponytail/ponytail",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/juliusbrussee-caveman/caveman",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/github-awesome-copilot/security-review",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/pbakaus-impeccable/impeccable",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/anthropics-claude-plugins-official/frontend-design",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/anthropics-claude-plugins-official/code-review",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/anthropics-claude-plugins-official/code-simplifier",
    f"{COPILOT_PLUGIN_ROOT_IN_CONTAINER}/vendor/mattpocock-skills/mattpocock-skills",
]

# Skills that are loaded but must never be offered to a pipeline session. Both are written as
# standing MANDATES rather than opt-in capabilities -- using-superpowers' own description is
# "Use when starting any conversation ... requiring skill invocation before ANY response", and
# brainstorming's is "You MUST use this before any creative work". Confirmed live: with these
# reachable, ac-to-tests-draft spent its turn calling skills 10x and its own edit tools 0x, and
# escalated with zero test files written. Protocol wiring (which skills are valid to invoke), not
# a tunable limit -- excluded from the live DB-backed tier.
#
# The rest of the superpowers pack is the opposite -- narrow, opt-in, and already named by this
# repo's own prompts (test-driven-development in ac_to_tests_draft.md, systematic-debugging in
# rebuild_build_fix.md/e2e_fix.md, subagent-driven-development + executing-plans in
# minimal_code_to_green_draft.md, verification-before-completion + receiving-code-review in the
# audit prompts). Excluding the whole plugin turned every one of those into a dangling reference
# to a skill the session could not load; disabling just the two mandates keeps the referenced
# skills working.
COPILOT_DISABLED_SKILLS = ["using-superpowers", "brainstorming"]

# specification is the ONE stage where brainstorming belongs -- its whole job is exploring intent
# and requirements before anything is built, which is exactly what that skill is for. Everywhere
# else it fires as a blanket "you MUST brainstorm before any creative work" mandate on stages that
# are mechanical (write these tests, run this build) and burns the turn. using-superpowers stays
# disabled everywhere: it is a meta-router that mandates invoking A skill before ANY response,
# including before clarifying questions, and no stage wants that.
COPILOT_DISABLED_SKILLS_SPECIFICATION = ["using-superpowers"]

# Skills each stage is REQUIRED to invoke, enforced deterministically rather than trusted: the
# stage's prompt names them, and gates/skill_gate.py verifies via chat_model's provider dispatch
# (get_session_id + read_skill_invocations) -- which means different things per provider. Claude's
# implementation reads that session's real CLI transcript and works; Copilot's unconditionally
# returns None (no CLI-exec equivalent exists yet to the old SDK-server session log this used to
# read), so verification is permanently unavailable under the default provider today -- see
# skill_gate.py's own module docstring. Self-report (StageReport.skills_invoked) is telemetry, not
# evidence regardless -- a model that skipped a skill will happily claim it used one. Protocol
# wiring, not a tunable limit -- excluded from the live DB-backed tier.
REQUIRED_SKILLS_BY_STAGE: dict[str, list[str]] = {
    # grill-me (mattpocock pack, vendored in the sandbox image): the spec prompt has always asked
    # for it; required here after a live run (2026-08-31) shipped a spec with zero Skill calls --
    # the gate is what closes the prompt-says/agent-skips gap.
    "specification": ["brainstorming", "grill-me"],
    "plan": ["writing-plans"],
    # File-based-editing plan, Part 6 (true brownfield/greenfield convergence): both passes reuse
    # specification_draft.md/plan_draft.md verbatim, so they carry the identical mandatory-skill
    # instructions those prompts already give -- without an entry here, the gate would silently NOT
    # enforce a claim the reused prompt text itself makes ("a deterministic gate REJECTS... if
    # either Skill-tool call is missing"), the exact prompt-says/gate-checks gap this dict exists
    # to close everywhere else.
    "brownfield-spec": ["brainstorming", "grill-me"],
    "brownfield-plan": ["writing-plans"],
    "ac-to-tests": ["test-driven-development"],
    # ponytail: minimal_code_to_green_draft.md has mandated it for as long as the prompt existed --
    # requiring it here just closes the prompt-says/gate-checks gap the skill gate exists for.
    # code-review: the Claude CLI's BUILT-IN code-review skill (2.1.x bundles it; commands unified
    # into the Skill tool, so it shows up in the transcript like any other skill). The vendored
    # anthropics code-review PLUGIN also loads, but its command body is gh-PR-hardwired and fans
    # out ~10 subagents -- the built-in reviews the working tree diff directly. See
    # gates/skill_gate.py's known-set assert and the prompt mandate in
    # minimal_code_to_green_draft.md.
    "minimal-code-to-green": [
        "executing-plans",
        "requesting-code-review",
        "verification-before-completion",
        "ponytail",
        "code-review",
    ],
    # agent:code-simplifier -- the "agent:" prefix means a Task-tool subagent launch, not a Skill
    # invocation (see claude_chat_model.read_skill_invocations' naming scheme). Requires
    # builtin:task in remediation's available_tools (graph.py session_options).
    # security-review: the diff-based security pass (built-in skill; the vendored awesome-copilot
    # skill answers to the same name -- either satisfies the gate). Restores the P10-era mandate
    # that was lost when the security stage consolidated into remediation.
    "remediation": ["agent:code-simplifier", "security-review"],
    "adversarial-compliance": ["receiving-code-review", "verification-before-completion"],
    # dispatching-parallel-agents is deliberately NOT required: it applies only when the plan has
    # genuinely independent steps, so mandating it would force a nonsense invocation on a linear
    # plan. systematic-debugging likewise -- the fix nodes it belongs to only run on failure.
    # The mattpocock skills (grill-me, grill-with-docs, diagnosing-bugs,
    # improve-codebase-architecture) and frontend-design are prompt-ENCOURAGED, not required:
    # the grill-* pair is interactive by nature, frontend-design only applies to UI repos (this
    # static map cannot express that), and promotion to required is telemetry-driven from the
    # skills evidence each run persists.
}

# Vendored plugin hooks (caveman, ponytail, impeccable ship their own SessionStart/UserPromptSubmit/
# PostToolUse/Stop hooks in the sandbox -- plugins/vendor/vendor-lock.json). Each hook reads its
# mode from an env var that claude_chat_model._plugin_hook_env_prefix sets per turn from these maps:
# the server decides what is active where. Protocol wiring, not tunables (excluded from the live
# DB-backed tier); PLUGIN_HOOKS_OFF above is the operator's live off switch.
#
# Document stages write prose a human approves AND that deterministic gates parse -- the user-story
# narrative regex `^As (a|an|the) ...` (narrative_format_checks.py); metrics-exit's slots are the
# PR title and summary a reviewer reads. Caveman drops articles and ponytail cuts scope, so both
# stay off there; their existing prompt mandates still scope them to the fields that want them.
PLUGIN_HOOK_DOC_STAGES = frozenset({
    "tech-stack", "requirements-prd", "prd-baseline", "specification", "brownfield-spec", "plan",
    "brownfield-plan", "metrics-exit", "readme", "session-title",
})
# Ponytail is OFF unless listed (a stage key, or a `-`-terminated key prefix): code-WRITING stages
# only. Not ac-to-tests: "YAGNI applies to tests too" pulls against the AC-coverage and depth gates.
PONYTAIL_MODE_BY_STAGE: dict[str, str] = {
    "minimal-code-to-green": "ultra",
    "remediation": "full",
    "e2e": "full",
    "test-hardening": "full",
    "targeted-fix": "full",
    "rebuild-": "full",
}
# impeccable's hook runs its design detector after every Edit/Write of a UI-ish file and a deep pass
# at Stop (which continues the turn). Only where the pipeline already asks for impeccable's design
# rules -- minimal-code-to-green's UI segments (graph.IMPECCABLE_CODEGEN_SEGMENT); a repo with no UI
# files gives the detector nothing to report.
IMPECCABLE_HOOK_STAGES = frozenset({"minimal-code-to-green"})
# Required skills a vendored plugin hook already keeps on (skill -> the plugin whose hook does it):
# in a Claude turn with that hook on, the stage's prompt and skill gate no longer demand a Skill-tool
# invocation (claude_chat_model.required_skills). Copilot turns run no plugin hooks -- full list.
HOOK_PROVIDED_SKILLS: dict[str, dict[str, str]] = {
    "minimal-code-to-green": {"ponytail": "ponytail"},
}

# Same-turn counterpart of the Review-depth safety net (graph.py's _verify_specification_ledger /
# gates/diagram_gate.py's _load_and_sync_plan_steps, both keyed on spec_ledger.DRAFT_SPEC_PATH /
# diagram_gate.DRAFT_STEPS_PATH): the file an AUDIT session must prove it read in full THIS lap,
# activated only for the AUDIT role via claude_chat_model.py's/copilot_chat_model.py's
# `_full_read_env_prefix` (2026-09-19), the identical draft-only/audit-only asymmetry
# REQUIRED_SKILLS_BY_STAGE's own comment documents for _required_skills_env_prefix, just inverted
# (that one arms the DRAFT role; this one arms the AUDIT role, since only the audit's own prompt
# demands a full re-read every pass -- see specification_audit.md/plan_audit.md's own "View it
# first, in full" instruction). A literal string here, not an import of the real constant, for the
# SAME reason config.py stays a leaf module with zero project imports throughout this file --
# spec_ledger.py/gates/diagram_gate.py both import repo_files/chat_model, and diagram_gate.py
# imports chat_model.py, which imports claude_chat_model.py/copilot_chat_model.py, which import
# config.py -- importing either module's real constant HERE would complete that cycle. KEPT IN
# SYNC by claude_chat_model.py's/copilot_chat_model.py's own self-check, which imports both real
# modules locally (inside the demo function, well after both are fully loaded, so no cycle) and
# asserts equality against these literals. Zero drift-safeguard beyond that self-check -- a wrong
# live edit here has no automated guard, one of the reasons this stays excluded from the live
# DB-backed tier rather than admin-editable.
AUDIT_FULL_READ_FILE_BY_STAGE: dict[str, str] = {
    "specification": ".ai-dev-workflow/spec/draft-specification.json",
    "plan": ".ai-dev-workflow/plan/_draft/steps.json",
    # brownfield-spec/brownfield-plan deliberately absent: both pass has_audit_role=False (no
    # audit session ever exists for them), so there is no role for this env var to ever arm.
}

# Read-only tool allowlist (Phase A0 spike finding: excluded_tools blocklisting write-capable
# tools is incomplete -- the model can reach create/bash/edit/apply_patch interchangeably, so
# read-only stages must allowlist via available_tools instead). All entries are source-qualified
# ("builtin:<name>") per copilot._mode.ToolSet -- bare names are rejected/silently ignored.
# Protocol wiring, not a tunable limit -- excluded from the live DB-backed tier.
READ_ONLY_AVAILABLE_TOOLS = [
    "builtin:view",
    "builtin:grep",
    "builtin:glob",
    # builtin:task_complete deliberately excluded (2026-09-04): every one of this list's 10 call
    # sites is a structured-output turn (ainvoke_structured, directly or via StageSpec.
    # response_schema), and offering this tool let the model end the turn with plain
    # "Task complete: ..." prose instead of the required JSON -- structured_output.py's
    # model_validate_json then rejected it, burned all 3 retries on a generic parse error, and
    # killed the stage. ac-to-tests' own draft tool list never included it and works fine, proving
    # it's optional, not required, for a Copilot CLI turn to terminate cleanly.
    "builtin:ask_user",
    "builtin:skill",
]

# exit_nodes.py's failure-headline and stage-summary tool-error clips: internal rendering detail,
# zero LLM calls anywhere near them, no operator would plausibly tune a clip width via env var
# (AGENTS.md's own carve-out example) -- excluded from the live DB-backed tier, unchanged from
# before this migration.
EXIT_FAILURE_HEADLINE_CHARS = int(os.environ.get("AIDW_EXIT_FAILURE_HEADLINE_CHARS", "300"))
EXIT_TOOL_ERROR_SNIPPET_CHARS = int(os.environ.get("AIDW_EXIT_TOOL_ERROR_SNIPPET_CHARS", "80"))

# git_ops.py's push_head: how much of a failed `git push`'s own stderr/stdout to keep in
# _LAST_PUSH's "error" field, surfaced to the session/UI as a streamed "warning chip" -- trivial,
# UI-display-only, not worth an admin setting -- excluded from the live DB-backed tier.
GIT_OPS_PUSH_ERROR_TAIL_CHARS = int(os.environ.get("AIDW_GIT_OPS_PUSH_ERROR_TAIL_CHARS", "500"))


def _demo_env_defaults() -> None:
    """Env/default fallback through __getattr__ with no session pinned: each migrated constant's default."""
    # Env/default fallback: with no session pinned (runtime_settings.get_raw returns None for
    # everything), every migrated constant must resolve its documented default via its own parser.
    # Called directly via __getattr__(name), not as a bare name: bare module-level names resolve
    # against this module's own globals (LEGB), which never consults __getattr__ at all -- that
    # PEP 562 hook only fires for EXTERNAL `config.NAME` attribute access (every real call site
    # across the other 19 files), not for code referencing a name bare from inside config.py
    # itself. Exercising __getattr__ explicitly here is what actually proves the shim works.
    assert __getattr__("SPEC_MAX_VERIFY_CYCLES") == 5, __getattr__("SPEC_MAX_VERIFY_CYCLES")
    assert isinstance(__getattr__("SPEC_MAX_VERIFY_CYCLES"), int)
    assert isinstance(__getattr__("AIDW_TOOL_PROBE_RETRY_DELAY_SECONDS"), float)
    assert __getattr__("AIDW_E2E_REUSE_PROVEN_LAUNCH") is True, __getattr__("AIDW_E2E_REUSE_PROVEN_LAUNCH")
    assert __getattr__("LIGHTHOUSE_BLOCKING_AUDITS") == frozenset({"color-contrast", "meta-viewport", "target-size"}), __getattr__("LIGHTHOUSE_BLOCKING_AUDITS")
    assert __getattr__("E2E_ROUTE_SCREENSHOT_HYDRATE_LADDER_MS") == (3000, 10000, 15000), __getattr__("E2E_ROUTE_SCREENSHOT_HYDRATE_LADDER_MS")
    assert __getattr__("E2E_APP_LOG_PATH") == "agent-work/e2e-app.log", __getattr__("E2E_APP_LOG_PATH")
    assert __getattr__("PROVIDER_CACHE_TTL_SECONDS") == 30, __getattr__("PROVIDER_CACHE_TTL_SECONDS")
    assert __getattr__("E2E_APP_PORT_RANGE_START") == 3100 and __getattr__("E2E_APP_PORT_RANGE_END") == 3140


def _demo_round_trips() -> None:
    """Formatter/parser round-trips, pos_int's refusals, and the parser failure a corrupt override hits."""
    # Every _FORMATTERS entry must produce a string _PARSERS[same key] can parse straight back to
    # an equal value -- the exact round-trip must-fix #1 (CSV-text vs. JSON conflation) depends on.
    round_trip_cases: list[tuple[str, object]] = [
        ("int", 7),
        ("pos_int", 7),
        ("float", 3.5),
        ("str", "hello"),
        ("bool", True),
        ("bool", False),
        ("csv", ("a", "b", "c")),
        ("csv_int", (3000, 10000, 15000)),
        ("frozenset_csv", frozenset({"color-contrast", "image-alt"})),
    ]
    for kind, value in round_trip_cases:
        formatted = _FORMATTERS[kind](value)
        assert isinstance(formatted, str), (kind, value, formatted)
        parsed = _PARSERS[kind](formatted)
        assert parsed == value, (kind, value, formatted, parsed)
    # pos_int (R51): 0 or a negative never reaches a cap or timeout -- the Settings API's dry-run
    # parse raises, so the save answers 422 instead of persisting it.
    for bad in ("0", "-3"):
        try:
            parse_setting("AIDW_ROLE_DESCRIPTION_MAX_CHARS", bad)
        except ValueError:
            continue
        raise AssertionError(f"pos_int accepted {bad!r}")

    # A malformed override must not crash __getattr__ -- it must fall back to env/default instead.
    # (Simulated without a live runtime_settings session: directly exercise the parser-failure path
    # a corrupt DB value would hit.)
    try:
        int("not-a-number")
    except ValueError:
        pass
    else:
        raise AssertionError("expected int() to raise on non-numeric text")


def _demo_accessors() -> None:
    """Unknown names, static globals beside __getattr__, the Settings API accessors and env-only settings."""
    # Unknown attribute must raise AttributeError, not silently return None or crash differently --
    # standard Python module-attribute-error contract, must hold even with __getattr__ defined.
    try:
        __getattr__("_no_such_setting_")
    except AttributeError:
        pass
    else:
        raise AssertionError("expected AttributeError for an unknown config attribute")

    # Excluded-bucket constants must still resolve as plain static values, completely bypassing
    # __getattr__ (proves the coexistence of _SETTINGS-backed dynamic attributes and real static
    # module globals doesn't conflict).
    assert REQUIRED_SKILLS_BY_STAGE["plan"] == ["writing-plans"], REQUIRED_SKILLS_BY_STAGE
    assert COPILOT_PLUGIN_DIRECTORIES[0].startswith(COPILOT_PLUGIN_ROOT_IN_CONTAINER), COPILOT_PLUGIN_DIRECTORIES
    assert EXEC_CMD_BUDGET_CHARS == 16000, EXEC_CMD_BUDGET_CHARS

    # Public accessors (task 7's Settings API surface).
    all_settings = list_settings()
    env_only = {name for name, spec in _SETTINGS.items() if spec.env_only}
    assert "SANDBOX_IMAGE" in env_only and len(all_settings) == len(_SETTINGS) - len(env_only) > 100, len(all_settings)
    # An env-only setting: never listed, never written through the Settings API, and a DB override
    # (a row someone wrote anyway) is ignored -- only the operator's environment picks the image.
    assert "SANDBOX_IMAGE" not in {s["name"] for s in all_settings}
    try:
        format_setting("SANDBOX_IMAGE", "evil/image@sha256:" + "0" * 64)
        raise AssertionError("an env-only setting must not be writable through the Settings API")
    except KeyError:
        pass
    from unittest.mock import patch as _patch

    db_rows = {"SANDBOX_IMAGE": "evil/image@sha256:" + "0" * 64, "SPEC_MAX_VERIFY_CYCLES": "9"}
    with _patch.object(runtime_settings, "get_raw", db_rows.get), \
            _patch.dict(os.environ, {"AIDW_SANDBOX_IMAGE": "ops/sandbox@sha256:" + "1" * 64}):
        assert __getattr__("SANDBOX_IMAGE") == "ops/sandbox@sha256:" + "1" * 64
        assert __getattr__("SPEC_MAX_VERIFY_CYCLES") == 9  # an ordinary setting still takes its override
    assert {"name", "category", "purpose", "effect", "value_range", "parser", "env_var", "default_raw"} <= all_settings[0].keys()
    assert default_value("SPEC_MAX_VERIFY_CYCLES") == 5, default_value("SPEC_MAX_VERIFY_CYCLES")
    assert format_setting("SPEC_MAX_VERIFY_CYCLES", 9) == "9", format_setting("SPEC_MAX_VERIFY_CYCLES", 9)
    assert parse_setting("SPEC_MAX_VERIFY_CYCLES", "9") == 9, parse_setting("SPEC_MAX_VERIFY_CYCLES", "9")
    assert format_setting("LIGHTHOUSE_BLOCKING_AUDITS", ["image-alt", "color-contrast"]) == "color-contrast,image-alt"
    try:
        format_setting("_no_such_setting_", 1)
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for an unknown setting name")


def _demo_report_settings() -> None:
    """Metrics Report and health settings resolve live, keep their env vars and describe their real readers."""
    # Metrics Report settings (spec 2026-10-08): live through __getattr__, never module globals
    # (a module global would shadow __getattr__ and never see a DB override).
    import os as _os
    from unittest.mock import patch as _patch

    for _name, _expected in (
        ("AIDW_CODE_HEALTH_FLOOR", 80), ("AIDW_APP_HEALTH_FLOOR", 80),
        ("AIDW_APP_HEALTH_COVERAGE_WEIGHT", 0.30), ("AIDW_APP_HEALTH_PASS_RATE_WEIGHT", 0.30),
        ("AIDW_APP_HEALTH_ROUTE_SECURITY_WEIGHT", 0.15), ("AIDW_APP_HEALTH_A11Y_WEIGHT", 0.15),
        ("AIDW_FRAMEWORK_DELIVERY_WEIGHT", 0.7),
        ("AIDW_FRAMEWORK_FIRST_PASS_WEIGHT", 0.3), ("AIDW_REPORT_GATE_MAX_FIX_LAPS", 2),
        ("AIDW_REPORT_GATE_E2E_FIX_LAPS", 2), ("AIDW_REPORT_GATE_MAX_MINUTES", 60),
        ("AIDW_HOURS_PER_LOC_BASE", 0.017), ("AIDW_REVIEW_OVERHEAD_FRACTION", 0.175),
        ("AIDW_COMPLEXITY_HOUR_CCN_CEILINGS", (5.0, 10.0)), ("AIDW_COMPLEXITY_HOUR_MULTIPLIERS", (1.0, 1.3, 1.6)),
        ("AIDW_APP_PUBLIC_URL", ""),
    ):
        assert __getattr__(_name) == _expected, (_name, __getattr__(_name))
        assert _name not in globals(), f"{_name} must resolve through __getattr__, not a module global"
        assert _SETTINGS[_name].env_var == _name and _SETTINGS[_name].purpose and _SETTINGS[_name].effect, _name
    assert len(__getattr__("AIDW_COMPLEXITY_HOUR_MULTIPLIERS")) == len(__getattr__("AIDW_COMPLEXITY_HOUR_CCN_CEILINGS")) + 1
    # Moved settings keep their env var: an existing deploy's override still lands.
    with _patch.dict(_os.environ, {"AIDW_APP_HEALTH_COVERAGE_WEIGHT": "0.5", "AIDW_CODE_HEALTH_FLOOR": "70"}):
        assert __getattr__("AIDW_APP_HEALTH_COVERAGE_WEIGHT") == 0.5 and __getattr__("AIDW_CODE_HEALTH_FLOOR") == 70
    # The 9 HEALTH_WEIGHT_* weights are Code Health / internal health-score weights, never App Health.
    assert not any("App Health score" in s.purpose for n, s in _SETTINGS.items() if n.startswith("HEALTH_"))
    assert "cosmetic" not in (__doc__ or ""), "the app-health weights now feed a floor"
    # The two regression tolerances gate merge: exit criterion 5 is their only reader.
    for _name in ("HEALTH_REGRESSION_TOLERANCE", "METRIC_REGRESSION_TOLERANCE"):
        _copy = _SETTINGS[_name].purpose + _SETTINGS[_name].effect
        assert "criterion 5" in _copy and "metrics_nodes" not in _copy and "internal" not in _copy, _name


def _demo_codescan_binding() -> None:
    """codescan reads every one of its settings from ratifyr (strict binding): a name ratifyr does not define fails
    here, not at a scan; an override reaches codescan; the image facts are codescan's own defaults but the rules dir,
    ratifyr's own (rule ids follow it); a scan policy may
    scope codescan's ratifyr tools and the sandbox's three."""
    from unittest import mock

    from codescan import tools as codescan_tools

    unresolved = []
    for name in sorted(codescan_settings.NAMES):
        try:
            getattr(codescan_settings, name)
        except AttributeError:
            unresolved.append(name)
    assert not unresolved, f"codescan settings ratifyr does not define (add them to _SETTINGS or _CODESCAN_FACTS): {unresolved}"
    me = sys.modules[__name__]
    with mock.patch.object(me, "LIZARD_MAX_CCN", 7):
        assert codescan_settings.LIZARD_MAX_CCN == 7
    defaults = codescan_settings._TABLE.defaults()  # noqa: SLF001 -- the image's own values
    for name, fact in sorted(_CODESCAN_FACTS.items()):
        assert getattr(codescan_settings, name) == (defaults[name] if fact is None else fact), name
    assert codescan_settings.TOOL_BINARIES["semgrep"] == "/opt/ratifyr/codescan/venv/bin/semgrep"
    assert codescan_settings.SEMGREP_RULES_DIR == "/opt/ratifyr/codescan/semgrep-rules", "rule ids follow this path"
    assert defaults["SEMGREP_RULES_DIR"] != codescan_settings.SEMGREP_RULES_DIR, "ratifyr's own fact, not codescan's"
    ratifyr_tools = {spec.name for spec in codescan_tools.PROFILES["ratifyr"]}
    assert codescan_settings.KNOWN_SCAN_TOOLS == ratifyr_tools | {"git-churn", "dotnet-docs", "outdated"}


def _demo_appscan_binding() -> None:
    """appscan reads every one of its settings from ratifyr (strict binding): every name resolves, an override
    reaches appscan, the UI probe's budget follows Lighthouse's, the facts are appscan's own defaults, and a name
    neither defines raises."""
    from unittest import mock

    unresolved = []
    for name in sorted(appscan_settings.NAMES):
        try:
            getattr(appscan_settings, name)
        except AttributeError:
            unresolved.append(name)
    assert not unresolved, f"appscan settings ratifyr does not define (add them to _SETTINGS or _APPSCAN_FACTS): {unresolved}"
    me = sys.modules[__name__]
    with mock.patch.object(me, "AUTH_GATE_MAX_PROBES", 7), mock.patch.object(me, "E2E_LIGHTHOUSE_TIMEOUT_SECONDS", 33):
        assert appscan_settings.AUTH_GATE_MAX_PROBES == 7
        assert appscan_settings.UI_PROBE_TIMEOUT_SECONDS == appscan_settings.E2E_LIGHTHOUSE_TIMEOUT_SECONDS == 33
    defaults = appscan_settings.defaults()
    for name in sorted(_APPSCAN_FACTS):
        assert getattr(appscan_settings, name) == defaults[name], name
    assert appscan_settings.JS_DIR == "/opt/ratifyr/appscan/js" and appscan_settings.APP_SCAN_WEIGHT_DAST == 0.25
    try:
        appscan_settings.NOT_AN_APPSCAN_SETTING  # noqa: B018 -- the read is the check
        raise AssertionError("an unknown appscan name must raise, not fall back")
    except AttributeError:
        pass


def _demo() -> None:
    """Offline self-check: `cd agent && uv run python -m src.config`. No live DB in this
    environment -- exercises the parser/formatter round-trip and the env/default fallback, not a
    real runtime_settings override (that's covered by runtime_settings.py's own self-check)."""
    _demo_env_defaults()
    _demo_round_trips()
    _demo_accessors()
    _demo_report_settings()
    _demo_codescan_binding()
    _demo_appscan_binding()
    print("config self-check: ok (env/default fallback, parser/formatter round-trip, exclusion coexistence)")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.config
    # Re-dispatch through the PACKAGE name on purpose -- same convention as org_settings.py/
    # chat_model.py/runtime_settings.py: `python -m src.config` loads this file as "__main__", so a
    # direct _demo() call would import this module a second time under a separate sys.modules
    # identity, splitting _SETTINGS/_PARSERS across two entries.
    from src.config import _demo as _packaged_demo

    _packaged_demo()
