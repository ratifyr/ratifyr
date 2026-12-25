"""e2e -- playwright execution against the running app, screenshot harvest, and a fix loop.
Bespoke node cluster modeled on test_hardening_nodes.py, wired after test-hardening's exit check
and before metrics-report's compute node (see graph.py's `_wire_e2e`/`_wire_p13`).

Chain: e2e_gate_check (deterministic: UI-framework repo? playwright config/tests present? a
runner resolvable?) -> route("skip" -> metrics_compute | "run" -> e2e_run) -> e2e_run
(deterministic: boot the app, run the suite, harvest screenshots, parse results) ->
route("pass" -> metrics_compute | "fix" [attempt < E2E_MAX_FIX_CYCLES] -> e2e_fix -> e2e_run |
"escalate" -> e2e_escalate -> END).

Verification status, updated 2026-08-19 after a live spike against a real sandbox:

CONFIRMED. A `nohup`'d process started by one `exec_in_sandbox` survives that exec's exit and
answers on its port from a SEPARATE exec; its PID file lands correctly. This was the cluster's
headline unknown and the thing every screenshot depends on.

CONFIRMED. `playwright screenshot --full-page` works against the image's baked
chromium-headless-shell (no full chromium needed, no runtime `playwright install`), and
`screenshot: 'on'` yields images for PASSING tests, not only failures.

RESOLVED IN THE IMAGE. `@playwright/test` is now installed globally at the same pinned version as
`playwright`, so specs use the IDIOMATIC import. Node does not search global node_modules, so the
suite is invoked with NODE_PATH scoped to that prefix -- verified in the rebuilt image with no shim
and no local node_modules. This replaced a compatibility shim that wrote a fake @playwright/test into
the target repo, which had already once overwritten a real install. Importing `playwright/test`
directly also runs but breaks the moment a repo ships its own @playwright/test: the runner loads one
copy and the spec another, and playwright rejects it ("did not expect test.beforeEach() ... two
different versions"). Both failures were reproduced live.

CONFIRMED. `--reporter=json` writes the shape `_parse_playwright_json` expects: a live run parsed
`agent-work/e2e-report.json` into 12 expected / 1 unexpected with per-spec titles, and the failing
spec's title reached the fix node's feedback intact.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import posixpath
import re
import secrets
import shlex
import urllib.parse
from collections.abc import Iterable
from typing import Any, Literal, NamedTuple, TypedDict
from unittest.mock import patch

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.runnables import RunnableConfig
from pydantic import Field

from . import agent_sweep, app_config, app_discovery, config_harvest, prod_boot, start_file
from . import config as workflow_config
from . import access_rules, fake_idp, fixer_guard, git_ops, sandbox_env, model_config, repo_auth_settings, repo_design_settings, repo_files, repo_test_config, repo_test_users, route_model, run_failure, session_store, spec_ledger
from . import app_scan
from appscan import lighthouse as appscan_lighthouse, probe as appscan_probe, routes as appscan_routes, ui_probe as appscan_ui, zap_report
from ratifyr_report import redaction
from . import run_activity, workflow_persistence
from .chat_model import get_chat_model_for_thread, lap_role
from .cli_agent_exec import write_scratch_file
from .exit_nodes import HISTORY_DIR
from .preflight_nodes import MANIFEST_PATH, persist_toolchain_value, read_toolchain_value
from .prompt_loader import load_prompt_pair, render_prompt
from .schemas import presence_values
from .text_truncate import truncate_middle

logger = logging.getLogger(__name__)
from . import stack_runner, test_results
from .schemas import StageReport
from .sandbox import registry as sandbox_registry
from .sandbox.factory import get_sandbox_provider
from .sandbox.provider import PLATFORM_TMP
from .tech_stack_signals import demo_tech_stack, is_greenfield_repo, tech_stack_has_ui_framework
from .tree_build_lock import FLOCK, LOCK_WAIT_EXCEEDED_EXIT, TREE_BUILD_LOCK_PATH, with_tree_build_lock

E2E_REPORT_PATH = "agent-work/e2e-report.json"

E2E_FIX_SYSTEM_PROMPT, E2E_FIX_HUMAN_TEMPLATE = load_prompt_pair("e2e_fix")


class E2EState(TypedDict):
    """The e2e stage's state across laps: status, attempt, test counts and failures, screenshots and executed
    criteria, plus every measurement a lap records (auth probe, Lighthouse, UI probe, production boot,
    production routes, ZAP, config holds)."""
    status: Literal["running", "passed", "failed", "skipped"]
    attempt: int
    passed: int
    failed_tests: list[dict[str, str]]
    total: int
    cannot_verify: bool  # sandbox missing at run time -- the suite never ran, escalate not pass
    screenshots: list[str]  # repo-relative paths
    executed_ac_ids: list[str]  # AC ids embedded in any executed (non-skipped) test's title
    skipped_reason: str | None
    app_candidates: list[dict[str, Any]]  # gate_check's own fresh re-scan (see its own comment)
    suite: bool  # a playwright suite exists to run; False -> boot and screenshot only
    config_dir: str  # repo-relative directory holding playwright.config.* ("" = repo root)
    routes: list[str]  # routes actually screenshotted, parallel to `screenshots`
    degenerate_screenshots: list[str]  # captures too small to hold a rendered page
    same_size_screenshots: list[str]  # exact-byte-size matches: reported, never gated on
    screenshot_commit: str | None  # short sha the captures depict, for staleness detection
    page_state: str  # what the browser saw on failure: status, title, console errors, rendered text
    lighthouse: dict[str, Any] | None  # worst-of-routes perf/a11y scores + failing audits, or None
    # when lighthouse never produced a score (non-UI repo, tool/browser gap, a failed production
    # boot) -- fail-open, same contract as the skill gate: an infra gap must never read as a score of
    # zero. Its "boot" says which boot it scored: "production", or "development" (no recipe, P9).
    # This lap's production boot (_production_boot_checks): {status: booted|failed|held, tiers:
    # [{path, port, boot: production|development}], error, log (the tier log its failure points at),
    # failures_before (the dev checks' count, _fix_log_path)}, or None (the lap ended before it).
    prod_boot: dict[str, Any] | None
    zap: dict[str, Any] | None
    # This lap's production route check (appscan's routes check, _production_scans): {status, boot, rows:
    # [{origin, tier, path, source, status, final, verdict}], probed, over_cap, passed, unchecked_tiers, reason,
    # run_id, lap}, or None.
    prod_routes: dict[str, Any] | None
    # This lap's runtime UI probe (appscan's ui check, _store_ui_probe): {status: passed|failed|skipped|not_measured, reason,
    # blocking, advisory, viewports: [{viewport, status, measured, blocking, advisory}], screenshots:
    # [{route, viewport, path}], errors, routes_checked, over_cap, notices, run_id, lap}, or None (the lap ended
    # before it).
    ui_probe: dict[str, Any] | None
    service_urls: list[str]  # base urls of the supporting services this run booted (API probes)
    auth_check: dict[str, Any] | None  # appscan's signed-out probe record (_signed_out_probe), or None (not run)
    # This lap's suite outcomes {run_id, lap, commit, outcomes: {test title -> pass|fail}}, parsed from
    # E2E_REPORT_PATH right after the suite wrote it; the Eval layer's only browser evidence (spec
    # 2026-10-08 §6.1: never a find over the tree). None = no report this lap.
    browser_outcomes: dict[str, Any] | None
    # A start_command/port/routes/api_routes tuple a PREVIOUS lap this e2e stage attempt actually
    # booted and confirmed ready (see e2e_run_node's `ready` check) -- lets a retry lap skip the
    # paid GHCP launch-discovery turn and reboot straight from a known-good command. None/[] means
    # "nothing proven yet" (fresh stage entry, or a prior lap's cache-hit came back not-ready and
    # was cleared). Reset by e2e_gate_check_node on every fresh stage entry (see its own comment).
    proven_start_command: str | None
    proven_port: int | None
    proven_routes: list[str]
    proven_api_routes: list[str]
    # Task 6 fix-round (Bug B): tech-stack approval's boot_evidence (unlike proven_start_command
    # above) has no in-process self-invalidation -- it lives in tech-stack.approved.json, a document
    # this stage doesn't own, and _resolve_cold_start_hint unconditionally prefers it whenever it's
    # present. Without this flag, a boot_evidence-sourced command that fails to boot under e2e's own
    # stricter conditions (a missing secret, a different port, a slower cold start) would be
    # re-hydrated and re-tried IDENTICALLY on every subsequent lap of the same attempt, never
    # reaching real LLM discovery. Set True the moment a boot_evidence-sourced hydration fails its
    # boot proof this attempt; checked before even reading boot_evidence again. Reset only at a
    # genuine fresh stage entry (e2e_gate_check_node), same lifecycle as proven_start_command above.
    boot_evidence_exhausted: bool
    # The fake IdP THIS lap booted (None = it didn't run). Reset at the top of every lap: the previous
    # lap's IdP died in _finalize_run, and a stale port would make the auth gate read a redirect to it
    # as "protected".
    idp_port: int | None
    idp_url: str | None
    # The widest-access persona's saved session (relative to the repo root) once the suite's global
    # setup wrote it. Each audit's own session comes from the per-route choice (_route_storage_states);
    # this one is the production scans' default session (appscan's lighthouse_routes regime).
    storage_state: str | None
    # Spec 2026-10-21 Goal 8, this lap's: {failing test title: the settings it waits on} -- moved out
    # of failed_tests (never a fix lap) and marked "waiting" in browser_outcomes; the listed names
    # with no value at THIS boot (app_config.AppEnv.blank: the fix prompt names them); and the
    # startup hold's reason when the app can't start until a person gives a setting a value
    # (make_e2e_route_after_run routes it to END).
    config_waiting: dict[str, list[str]]
    config_blank: list[str]
    config_hold: str | None
    # Live fix 9, this lap's: {skipped test title: its [config-unset:NAME] settings, each with a value
    # at THIS boot} -- not applicable, moved out of failed_tests like a waiting one and marked
    # "not_applicable" in browser_outcomes.
    config_not_applicable: dict[str, list[str]]


class AppLaunchReport(StageReport):
    """What the app-launch discovery agent must report (prompts/e2e_run.md)."""

    start_command: str = ""
    port: int = 0
    routes: list[str] = Field(
        default_factory=list,
        description="Every user-facing route path the app serves, e.g. ['/', '/expenses']. Used to "
        "screenshot each screen; '/' alone is acceptable for a single-page app.",
    )
    api_routes: list[str] = Field(
        default_factory=list,
        description="HTTP API endpoint paths the app serves (e.g. ['/api/expenses']). Probed by "
        "the auth-enforcement gate; empty is acceptable for an app with no API surface.",
    )


def default_e2e_state() -> E2EState:
    """A fresh e2e state: skipped, no attempts, nothing measured."""
    return {
        "status": "skipped",
        "attempt": 0,
        "passed": 0,
        "failed_tests": [],
        "total": 0,
        "cannot_verify": False,
        "screenshots": [],
        "skipped_reason": None,
        "app_candidates": [],
        "suite": False,
        "config_dir": "",
        "routes": [],
        "degenerate_screenshots": [],
        "same_size_screenshots": [],
        "screenshot_commit": None,
        "page_state": "",
        "lighthouse": None,
        "prod_boot": None,
        "zap": None,
        "prod_routes": None,
        "ui_probe": None,
        # Found-but-fixed DAST record: every blocking alert fingerprint any scan this run raised ->
        # a short title. Accumulates across laps (survives the per-lap reset of "zap"); the report
        # subtracts the final scan's to tell what the run fixed.
        "dast_ever_blocking": {},
        # The fix laps this run sent ZAP's Low alerts (plan rev 4 D3, capped by AIDW_ZAP_LOW_FIX_LAPS).
        # Like dast_ever_blocking, it accumulates across laps.
        "zap_low_fix_laps": 0,
        "service_urls": [],
        "auth_check": None,
        "browser_outcomes": None,
        "proven_start_command": None,
        "proven_port": None,
        "proven_routes": [],
        "proven_api_routes": [],
        "boot_evidence_exhausted": False,
        "idp_port": None,
        "idp_url": None,
        # The config names this lap's boot got from the platform's sign-in setup (the fake IdP's settings and
        # AUTH_SECRET), names only: start_file_finish lists them in the start file as placeholder_ok, so CI's
        # boot, which has no fake IdP, still starts the app.
        "platform_config": [],
        "storage_state": None,
        "config_waiting": {},
        "config_blank": [],
        "config_hold": None,
        "config_not_applicable": {},
    }


# The globally-installed `playwright` package, which provides the CLI (including its `test`
# subcommand). Its presence is how `_playwright_runner_available` decides a repo without its own
# install can still run a suite. The image now installs `@playwright/test` beside it at the SAME
# pinned version, which is what lets specs use the idiomatic import.
GLOBAL_PLAYWRIGHT_PATH = "/usr/lib/node_modules/playwright"
# Global npm prefix. Used ONLY as a scoped NODE_PATH for playwright invocations, never exported
# image-wide -- see the comment at its use site for why that distinction matters.
GLOBAL_NODE_MODULES = "/usr/lib/node_modules"


async def _playwright_runner_available(provider: Any, thread_id: str, config_dir: str = "") -> str | None:
    """'local' (the repo's own @playwright/test resolves), 'global' (the image's pinned package is
    installed), or None (neither).

    Resolution is checked FROM THE CONFIG DIRECTORY, because that is where the suite runs and node
    walks node_modules UPWARD only. Checking from the repo root reported "global" for a repo whose
    package sat in apps/web/node_modules -- invisible from above -- and the caller then wrote its
    compatibility shim straight over a perfectly good install.
    """
    cd_prefix = f"cd {shlex.quote(config_dir)} && " if config_dir else ""
    check = await provider.exec_in_sandbox(
        thread_id,
        f"{cd_prefix}node -e \"require.resolve('@playwright/test')\" >/dev/null 2>&1 && echo LOCAL_OK; "
        f"test -d {shlex.quote(GLOBAL_PLAYWRIGHT_PATH)} && command -v playwright >/dev/null 2>&1 && echo GLOBAL_OK",
        runs_as="agent",  # the agent's own node resolving its own install: only picks which runner the suite uses
    )
    output = check.stdout or ""
    if "LOCAL_OK" in output:
        return "local"
    if "GLOBAL_OK" in output:
        return "global"
    return None


# A writable directory of aliases into the image's baked browsers. The image bakes exactly one
# chromium build (chromium_headless_shell-1237); a repo pinning its own playwright version wants a
# DIFFERENT revision -- observed live, `@playwright/test: ^1.55.0` resolved to 1.62.1, which demands
# revision 1234 and fails with "Executable doesn't exist at .../chromium_headless_shell-1234". The
# baked directory is root-owned so it cannot be aliased in place, hence redirecting
# PLAYWRIGHT_BROWSERS_PATH here. Still no runtime download: this only gives the baked binary the
# revision-numbered name the local runner is looking for. In the agent's own home (0700, agent-owned
# -- an image fact): every browser run is the agent's (Auth Phase 3a).
BROWSER_ALIAS_DIR = "/home/agent/pw-browsers"

# Platform-owned wrapper (agent/sandbox-image/playwright/, baked root-owned): loads the repo's own
# playwright.config.* and adds per-persona projects + the platform's sign-in global setup.
PLAYWRIGHT_WRAPPER_CONFIG = "/opt/aidw/playwright/aidw.config.mts"


async def _alias_browsers_for_local_runner(provider: Any, thread_id: str, config_dir: str) -> None:
    """Make the baked chromium answer to whatever revision the repo's own playwright expects.

    Reads the wanted revision from the repo's OWN playwright-core/browsers.json via Node's own
    require.resolve from config_dir -- the same reasoning _playwright_runner_available already
    documents (node walks node_modules upward only, so this is the exact file the actual runner
    would load) -- rather than a repo-wide `find . | head -5`, which used to cap out before
    reaching the right file in a monorepo whose node_modules holds several independently-nested
    playwright-core copies (transitive test-tooling deps pinning their own), silently leaving the
    real revision unaliased. A version-conflict-driven NESTED copy (e.g.
    node_modules/@playwright/test/node_modules/playwright-core/browsers.json, npm's own resolution
    when a dependency's pin conflicts with something hoisted above it) is exactly the shape
    require.resolve finds correctly and an ancestor-directory walk could not -- it isn't an
    ancestor of config_dir at all.
    """
    cd_prefix = f"cd {shlex.quote(config_dir)} && " if config_dir else ""
    await provider.exec_in_sandbox(
        thread_id,
        f"mkdir -p {shlex.quote(BROWSER_ALIAS_DIR)}; "
        f"baked=$(ls -d /opt/playwright-browsers/chromium_headless_shell-* 2>/dev/null | head -1); "
        f"[ -n \"$baked\" ] || exit 0; "
        # Mirror everything baked (chromium + ffmpeg) under the writable alias dir first.
        f"for d in /opt/playwright-browsers/*; do "
        f"  ln -sfnT \"$d\" {shlex.quote(BROWSER_ALIAS_DIR)}/$(basename \"$d\") 2>/dev/null; done; "
        # Then add the revision name the local playwright install ACTUALLY resolves to.
        f"bj=$({cd_prefix}node -e \"console.log(require.resolve('playwright-core/browsers.json'))\" 2>/dev/null); "
        f"[ -n \"$bj\" ] || exit 0; "
        f"rev=$(python3 -I -c \"import json,sys; d=json.load(open(sys.argv[1])); "
        f"print(next((b['revision'] for b in d['browsers'] if b['name']=='chromium-headless-shell'), ''))\" \"$bj\" 2>/dev/null); "
        f"[ -n \"$rev\" ] || exit 0; "
        f"ln -sfnT \"$baked\" {shlex.quote(BROWSER_ALIAS_DIR)}/chromium_headless_shell-$rev 2>/dev/null; "
        f"true",
        runs_as="agent",  # the agent's browser dir, read by the agent's own playwright runs
    )


async def _discover_playwright_layout(provider: Any, thread_id: str) -> tuple[str | None, bool]:
    """(config_dir, has_specs) found ANYWHERE in the repo, not just at its root.

    The previous probe ran `ls playwright.config.*` in the repo root and `find e2e tests-e2e`, so a
    generated monorepo -- which puts both under apps/web/ -- always read as "no playwright here" and
    skipped e2e entirely. config_dir matters as well as presence: playwright must be invoked from
    the directory holding its config, and the old code ran it from the repo root.
    """
    found = await provider.exec_in_sandbox(
        thread_id,
        "find . -maxdepth 4 -name 'playwright.config.*' -not -path '*/node_modules/*' "
        "-not -path './.git/*' | head -1",
        runs_as="agent:verify",
    )
    config_path = (found.stdout or "").strip().splitlines()
    config_dir: str | None = None
    if config_path:
        # "./apps/web/playwright.config.ts" -> "apps/web" ("" when it sits at the repo root)
        cleaned = config_path[0].removeprefix("./")
        config_dir = cleaned.rsplit("/", 1)[0] if "/" in cleaned else ""

    specs = await provider.exec_in_sandbox(
        thread_id,
        "find . -maxdepth 6 \\( -name '*.spec.ts' -o -name '*.spec.js' -o -name '*.e2e.ts' \\) "
        "-not -path '*/node_modules/*' -not -path './.git/*' | head -5",
        runs_as="agent:verify",
    )
    return config_dir, bool((specs.stdout or "").strip())


def _playwright_pin_correction(package_json: dict[str, Any], pin: str) -> str | None:
    """Given a parsed package.json and manifest.json's toolchain.playwright_version, the exact pin
    to install, or None if there's nothing to correct (pin unknown, @playwright/test not declared
    here at all -- never introduce a dependency the model chose not to declare -- or it already
    matches). Pure, self-checked below."""
    if not pin:
        return None
    for section in ("devDependencies", "dependencies"):
        deps = package_json.get(section)
        if isinstance(deps, dict) and "@playwright/test" in deps:
            return None if deps["@playwright/test"] == pin else pin
    return None


async def _pin_correction_target(provider: Any, thread_id: str, config_dir: str | None) -> tuple[str, str] | None:
    """(package.json path, the exact version to pin) when manifest.json's toolchain names a Playwright pin, a
    Playwright config was found, and that package.json's @playwright/test has drifted from the pin; else None.
    An unreadable or malformed file raises (its caller is best-effort)."""
    raw_manifest = await repo_files.read_repo_file(provider, thread_id, MANIFEST_PATH)
    if raw_manifest is None:
        return None
    pin = (json.loads(raw_manifest).get("toolchain") or {}).get("playwright_version") or ""
    if not pin or config_dir is None:
        return None
    package_json_path = f"{config_dir}/package.json" if config_dir else "package.json"
    raw_package = await repo_files.read_repo_file(provider, thread_id, package_json_path)
    if raw_package is None:
        return None
    package_json = json.loads(raw_package)
    corrected_pin = _playwright_pin_correction(package_json, pin)
    if corrected_pin is None:
        return None
    return package_json_path, corrected_pin


async def _correct_playwright_pin(provider: Any, thread_id: str, config_dir: str | None) -> None:
    """Self-heals a drifted @playwright/test pin against manifest.json's toolchain.playwright_version
    -- the deterministic enforcement of what minimal_code_to_green_draft.md:98-107 only asks the
    model to do by hand. Root-caused live (income-investor thread f0fef8ba, 2026-09-26): the
    generated app's package.json declared "@playwright/test": "^1.63.0" (a loose range), which npm
    resolved to the real published stable 1.63.0 -- a build wanting a browser revision the sandbox
    image does not bake (it bakes only the exact build named by toolchain.playwright_version; a loose
    range drifts to whatever release is newest, stable image or not).
    Every LLM-driven stage after minimal-code-to-green has full write access to package.json and
    none is reminded of this pin, so it can drift again at any later lap -- this makes the pin
    self-healing instead of advisory-only.

    Best-effort throughout, mirroring preflight_nodes.hydrate_tech_stack_from_repo_file's idiom:
    any failure just leaves the repo as-is; the alias fix above and (if that also fails) the
    "Executable doesn't exist" -> cannot_verify escalation in e2e_run_node are the safety nets that
    still apply -- this function never raises into its caller.

    config_dir is None when _discover_playwright_layout found no playwright.config.* anywhere --
    genuinely nothing to correct (a monorepo's root package.json typically only declares
    "workspaces", never the dependency itself, so guessing repo-root here would silently no-op in
    exactly the case discovery is already uncertain in). "" means a config WAS found, at repo root.
    """
    try:
        target = await _pin_correction_target(provider, thread_id, config_dir)
        if target is None:
            return
        package_json_path, corrected_pin = target
        cd_prefix = f"cd {shlex.quote(config_dir)} && " if config_dir else ""
        result = await provider.exec_in_sandbox(
            thread_id,
            f"{cd_prefix}npm install {shlex.quote('@playwright/test@' + corrected_pin)} --save-exact 2>&1",
            timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
            runs_as="agent",
        )
        if not result.ok:
            logger.warning(
                "playwright pin correction: npm install failed for thread_id=%s: %s",
                thread_id, (result.stdout or result.stderr or "")[-2000:],
            )
            return
        paths = [package_json_path]
        for lockfile_path in {f"{config_dir}/package-lock.json" if config_dir else None, "package-lock.json"} - {None}:
            if await repo_files.read_repo_file(provider, thread_id, lockfile_path) is not None:
                paths.append(lockfile_path)
        await git_ops.commit_paths(
            provider, thread_id, paths,
            "ai-dev-workflow: pin @playwright/test to the sandbox's baked version",
        )
        logger.info(
            "playwright pin correction: pinned @playwright/test to %s for thread_id=%s",
            corrected_pin, thread_id,
        )
    except Exception:  # noqa: BLE001 -- best-effort correction, never sink the run over it
        logger.warning("playwright pin correction errored for thread_id=%s", thread_id, exc_info=True)


# Root-caused 2026-09-12: matches a `.goto(...)` call's first quoted/templated argument (single,
# double, or backtick), e.g. `page.goto('/polls')` or `page.goto(\`${baseUrl}/polls/${id}\`)`.
_GOTO_CALL_RE = re.compile(r"\.goto\(\s*[`'\"]([^`'\"]*)[`'\"]")
# A dynamic path segment inside a template-literal goto call, e.g. the `${id}` in `/polls/${id}`.
_TEMPLATE_INTERPOLATION_RE = re.compile(r"\$\{[^}]*\}")


def _extract_route_from_goto(call_text: str) -> str | None:
    """One `.goto(...)` call's literal text -> a Lighthouse-usable path, or None if it isn't one.

    Strips a leading `${baseUrl}`-style prefix down to the first real `/` (Lighthouse wants a
    path, not a full origin) and replaces any remaining `${...}` interpolation -- a dynamic path
    segment like the `${id}` in `/polls/${id}` -- with a generic placeholder. Best-effort by
    design: Lighthouse only needs a real, renderable URL to audit static markup/contrast, not the
    exact runtime id: a placeholder that happens to 404 is dropped by appscan's per-route Lighthouse
    handling, no worse off than a route that was never in the list at all.
    """
    match = _GOTO_CALL_RE.search(call_text)
    if not match:
        return None
    raw = re.sub(r"^\$\{[^}]*\}", "", match.group(1))
    if not raw.startswith("/"):
        return None
    return _TEMPLATE_INTERPOLATION_RE.sub("1", raw) or None


async def _discover_routes_from_specs(provider: Any, thread_id: str) -> list[str]:
    """Best-effort additional routes for Lighthouse, mined from the e2e suite's OWN test source
    (root-caused 2026-09-12, user-reported: a real WCAG-contrast failure on the poll-detail screen
    went unnoticed because Lighthouse only ever scans `AppLaunchReport.routes` -- an LLM's
    pre-declared guess at launch time, confirmed to be the ONLY route list this pipeline has;
    there is no independent record anywhere of what the suite's browser session actually
    navigated to). Rather than building new runtime instrumentation (a real trace/network capture,
    a materially bigger change), grep the suite's own spec files for `.goto(...)` calls -- the
    suite's test source already names every page it was WRITTEN to visit, which is a direct,
    zero-new-infrastructure proxy for "a real page a user reaches", the same intent a live capture
    would be trying to recover. Fails soft to an empty list -- this only ever WIDENS route
    coverage; a scan that turns up nothing here leaves Lighthouse exactly as it was before.
    """
    try:
        result = await provider.exec_in_sandbox(
            thread_id,
            "find . -maxdepth 6 \\( -name '*.spec.ts' -o -name '*.spec.js' -o -name '*.e2e.ts' \\) "
            "-not -path '*/node_modules/*' -not -path './.git/*' "
            "-exec grep -oh '\\.goto([^)]*)' {} \\; 2>/dev/null | head -200",
            runs_as="agent:verify",
        )
    except Exception:  # noqa: BLE001 -- best-effort widening, never worth failing the run over
        logger.warning("e2e: route discovery from specs failed for thread %s", thread_id, exc_info=True)
        return []
    return _routes_from_goto_lines(result.stdout or "")


def _routes_from_goto_lines(lines: str) -> list[str]:
    """grep's `.goto(...)` matches -> each usable path once, in order. Pure."""
    return list(dict.fromkeys(route for line in lines.splitlines() if (route := _extract_route_from_goto(line))))


async def _rechecked_tech_stack(
    state: dict[str, Any], thread_id: str, tech_stack: dict[str, Any], extra: dict[str, Any],
) -> dict[str, Any]:
    """The approved tech stack, re-probed once, live, when it was recorded not startable and a sandbox now
    exists; the fresh verdict also goes back into state through `extra["stages"]`. A failed recheck keeps
    the recorded verdict."""
    if not tech_stack.get("startable", True) and sandbox_registry.get(thread_id) is not None:
        # That probe ran at the Tech Stack step, before any stage installed the app's dependencies:
        # a brownfield app whose dependencies aren't committed always read "not startable" there
        # (`next: not found`), and e2e then skipped for the whole run on a verdict about a tree
        # that no longer exists. Re-probe once, live, now that the code stages have run
        # (recheck_tech_stack_startability: a fresh app_discovery scan, the same boot probe, the
        # approved sidecar rewritten). The fresh verdict goes back into state too -- e2e_run's
        # proven-launch cache reads its boot_evidence. Skipped only if it still doesn't start.
        from . import preflight_nodes  # lazy: preflight_nodes imports this module

        try:
            fresh = await preflight_nodes.recheck_tech_stack_startability(thread_id, get_sandbox_provider())
        except Exception:  # noqa: BLE001 -- the recorded verdict below still applies
            logger.warning("e2e gate check: startability recheck failed for thread_id=%s", thread_id, exc_info=True)
            fresh = None
        if fresh is not None:
            tech_stack = {**tech_stack, **{k: fresh[k] for k in ("startable", "not_startable_reason", "boot_evidence") if k in fresh}}
            stages = dict(state.get("stages") or {})
            stages["tech-stack"] = {**(stages.get("tech-stack") or {}), "approved_content": tech_stack}
            extra["stages"] = stages
    return tech_stack


async def e2e_gate_check_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """Decides whether e2e runs: skipped when the app is recorded as not startable (rechecked once when a sandbox
    exists), or when an API-only repository has nothing that starts (no start file and nothing to draft one
    from); otherwise running, with the Playwright layout found and its pin corrected. An API-only app boots and is
    scanned like any other (appscan Step 5D): the signed-out route check, then the production routes and ZAP."""
    thread_id = config["configurable"]["thread_id"]
    e2e = dict(state.get("e2e") or default_e2e_state())

    # B3 (tech-stack startability pivot): preflight_nodes.probe_tech_stack_startability already
    # boot-tested this brownfield repo's candidates once, during tech-stack approval (or since, via
    # the Tech Stack tab's recheck action) -- a real boot attempt, not app_discovery's static
    # start_command guess. `startable` defaults True (greenfield repos, and any repo onboarded
    # before this field existed, never had this probe run and must not be skipped over it).
    tech_stack = (state.get("stages") or {}).get("tech-stack", {}).get("approved_content") or {}
    extra: dict[str, Any] = {}
    tech_stack = await _rechecked_tech_stack(state, thread_id, tech_stack, extra)
    if not tech_stack.get("startable", True):
        e2e.update(
            status="skipped",
            skipped_reason=tech_stack.get("not_startable_reason") or "tech-stack detection found this application does not start",
        )
        return {"e2e": e2e, **extra}

    if sandbox_registry.get(thread_id) is None:
        # Defer to e2e_run_node's own no-sandbox handling (cannot_verify -> escalate) instead of
        # silently skipping here -- same discipline every other deterministic gate in this
        # pipeline uses for missing infra (test_hardening, rebuild, security-remediation): it
        # escalates to a human, it never quietly waves the stage through. Explicitly "running"
        # (not left as whatever stale status a prior run's checkpoint carries) so the route below
        # takes the "run" edge regardless of what e2e.status happened to be last time.
        e2e["status"] = "running"
        return {"e2e": e2e}

    provider = get_sandbox_provider()
    config_dir, has_specs = await _discover_playwright_layout(provider, thread_id)
    # Self-heals a drifted @playwright/test pin against manifest.json's toolchain.playwright_version
    # BEFORE the runner check below, so a repo whose pin was corrected this call is checked against
    # its own newly-installed runner, not a stale one. Best-effort -- never raises, never blocks
    # gate-check on its own failure (see its own docstring).
    await _correct_playwright_pin(provider, thread_id, config_dir)

    # A UI app NEVER skips. Screenshots are the only visual evidence a human gets that the generated
    # app actually renders, and exit's own verify blocks the merge for a UI app with none -- so
    # skipping here just guaranteed that blocker instead of avoiding it. Absent specs now mean "boot
    # and screenshot", not "do nothing": e2e_run_node still starts the app and shoots every route.
    # A missing RUNNER is no longer pre-checked here at all -- e2e_run_node's own runner check
    # (further down this file) already exists and now escalates immediately (cannot_verify=True) the
    # instant it fires, so a second, separate check here duplicated the same decision through a
    # DIFFERENT router (make_e2e_route_after_gate_check) that has no escalate edge at all -- that
    # duplicate used to route straight past e2e_run/fix/escalate to metrics_compute, silently, never
    # recording a run_failure. Removed rather than fixed in place: one correctly-escalating check is
    # simpler than two that have to agree.
    e2e["suite"] = bool(has_specs and config_dir is not None)
    e2e["config_dir"] = config_dir or ""
    e2e["status"] = "running"
    # app_check_record ran pre-scaffold, so its recorded apps list reflects a possibly-empty (or
    # since-changed) repo -- always re-derive start_command/port fresh against the now-scaffolded
    # repo for e2e_run to use (exit_nodes.py's own verify_exit_readiness established this same
    # "re-scan now that the code exists" precedent). No longer greenfield-only: a brownfield repo
    # that had zero startable apps before scaffolding has the exact same staleness problem.
    scan = await app_discovery.collect_evidence(provider, thread_id)
    e2e["app_candidates"] = scan["candidates"]
    if not tech_stack_has_ui_framework(state) and not await _api_app_starts(provider, thread_id, tech_stack, scan["candidates"]):
        # Criterion 13 reads not applicable for exactly this case (exit_criteria._scan_applies).
        e2e.update(status="skipped", skipped_reason=API_NOTHING_STARTS)
        return {"e2e": e2e, **extra}
    # Fresh stage entry -- e2e_run_node's `dict(state.get("e2e") or default_e2e_state())` PRESERVES
    # the existing e2e dict, so without this explicit reset a second stage entry within the same run
    # (e.g. a remediation-triggered redo) could reuse a launch config proven against now-stale app
    # source. Explicit, not "start from default_e2e_state()" here: this function only re-derives
    # app_candidates fresh, same precedent -- everything else in `e2e` still carries forward.
    _clear_proven_launch(e2e)
    # Same fresh-entry lifecycle as proven_start_command just above, but a SEPARATE reset point
    # (not folded into _clear_proven_launch, which also fires on an ordinary same-attempt boot
    # failure below -- that path must NOT forgive boot_evidence, or it would be re-tried forever).
    e2e["boot_evidence_exhausted"] = False

    return {"e2e": e2e, **extra}


API_NOTHING_STARTS = (
    "this API-only repository has nothing that starts: no appscan.json, and no application with a start command "
    "to draft one from"
)


async def _api_app_starts(
    provider: Any, thread_id: str, tech_stack: dict[str, Any], candidates: list[dict[str, Any]],
) -> bool:
    """Whether an API-only repository has something e2e can boot: a start file (a broken one too: its boot fails
    "app startup", a fixable item, never a skip), or candidates a draft can be made from (start_file.draft)."""
    if await repo_files.read_repo_file(provider, thread_id, start_file.PATH) is not None:
        return True
    return start_file.draft(candidates, [], tech_stack.get("catalog_stack")) is not None


def make_e2e_route_after_gate_check():
    """skip / run -- a skip inside a report fix lap is "measure": back to metrics_compute, never a
    second compliance audit (spec 2026-10-08 §6.2(5))."""
    from .report_gate_nodes import report_lap_active  # local: report_gate_nodes' imports reach back here

    def route(state: dict[str, Any]) -> str:
        """After the gate check: skip e2e (or go straight to measuring in a report lap) when it was skipped,
        else run it."""
        e2e = state.get("e2e") or default_e2e_state()
        if e2e.get("status") == "skipped":
            return "measure" if report_lap_active(state) else "skip"
        return "run"

    return route


def _idp_stop_command(proc: str = "/proc", pid_file: str = fake_idp.PID_PATH) -> str:
    """The platform's TERM of the fake IdP by its own pid file, which it then deletes; a missing
    file is a no-op, so running it twice is harmless. Pure, self-checked.

    The IdP is vscode's process, so the agent sweep leaves it running and only the platform can stop
    it. Its pid file is vscode's own, in the 0700 secrets dir (R10), out of the agent's reach -- so
    the unlink never touches the agent's tree. The guard on its content stays anyway (ruling P17,
    defence in depth): a value that is empty, not a plain number, or <= 1 (`1` would make it
    `kill -1`, every vscode process) is ignored, and the pid is signalled only when its own argv
    starts `node <SERVER_JS>` -- exactly what fake_idp.start launches -- so no other vscode process
    can be named. The pid itself, never a negative process group. `proc` and `pid_file` are /proc
    and fake_idp.PID_PATH (the demo's fake ones otherwise)."""
    want = shlex.quote(f"node {fake_idp.SERVER_JS}")
    return (
        f"f={shlex.quote(pid_file)}; [ -f \"$f\" ] || exit 0; "
        'p=$(head -c 32 "$f" 2>/dev/null); rm -f "$f"; '
        'case $p in ""|*[!0-9]*) exit 0 ;; esac; [ "$p" -gt 1 ] 2>/dev/null || exit 0; '
        f"[ \"$(tr '\\0' ' ' < {proc}/$p/cmdline 2>/dev/null | cut -d' ' -f1-2)\" = {want} ] || exit 0; "
        'kill -TERM "$p" 2>/dev/null; true'
    )


async def _stop_fake_idp(provider: Any, thread_id: str) -> None:
    """Stop the fake IdP this lap booted (_idp_stop_command), as the platform."""
    await provider.exec_in_sandbox(thread_id, _idp_stop_command(), runs_as="platform")


async def _mask_collected_logs(provider: Any, thread_id: str) -> None:
    """C2, where an app-log collection ends (after the teardown sweep: nothing still writes them):
    app_config.mask_app_logs, so a passing attempt or a probe -- no fixer turn after either -- leaves
    no secret in a log for any later reader. A failure is logged, never the attempt's outcome: the
    fixer's own pass, before its turn, tries again."""
    try:
        await app_config.mask_app_logs(provider, thread_id)
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("could not mask the app logs for thread_id=%s", thread_id, exc_info=True)


async def _finalize_run(
    provider: Any, thread_id: str, e2e: E2EState, app_slot: contextlib.AsyncExitStack,
) -> dict[str, Any]:
    """App teardown, a ledger entry, then a commit of the WHOLE tree this attempt ran on, and
    e2e["commit"] stamped with that commit -- the one every exit path of an attempt goes through.
    `app_slot` holds the attempt's agent slot while its apps run (e2e_run_node); it is released
    first, since the sweep below would otherwise wait on its own count."""
    swept = False
    try:
        await app_slot.aclose()
        # The fake IdP is the platform's (vscode's) process: the agent sweep leaves it running, so it
        # goes by its own pid file. Every app and service this attempt booted is the agent's: the sweep
        # kills them all, and waits until they are gone, so nothing the attempt booted still holds a
        # port into the next fix cycle or writes the tree while it is committed below.
        await _stop_fake_idp(provider, thread_id)
        # A sweep that raised never crashes the node or changes the attempt's verdict: it is logged, the
        # tree is still committed (durability), but e2e keeps its start-of-attempt stamp -- an agent
        # process may still be writing the tree, so the verdict is not bound to that commit and the gate
        # reads it stale (fail closed), as after a failed commit below.
        try:
            await agent_sweep.sweep(provider, thread_id)
            swept = True
        except Exception:  # noqa: BLE001 -- see comment
            logger.warning("e2e: the teardown agent sweep failed for thread_id=%s -- e2e stays unstamped", thread_id, exc_info=True)
    finally:
        # Masked even when the slot release or the IdP stop raised (the exception still propagates).
        await _mask_collected_logs(provider, thread_id)
    await repo_files.append_ledger_entry(
        provider,
        thread_id,
        {
            "stage": "e2e",
            "node": "run",
            "status": e2e["status"],
            "attempt": e2e.get("attempt", 0),
            "passed": e2e.get("passed"),
            "total": e2e.get("total"),
        },
    )
    # e2e's verdict describes the tree the app ran on, including what the app's own processes wrote
    # into tracked files while running (a dev server regenerating a checked-in file). Commit all of it
    # (commit_all applies the managed ignore/generated-file handling), then stamp THAT commit: with the
    # start-of-attempt stamp, metrics_compute's commit of the same rewrite read as "the code changed
    # after e2e" (_e2e_current) on every run. A failed commit keeps the start stamp -- the gate then
    # reads e2e stale, fail closed.
    try:
        await git_ops.commit_all(provider, thread_id, f"ai-dev-workflow: e2e run ({e2e['status']})")
    except RuntimeError:
        logger.warning("e2e: could not commit the tree this attempt ran on for thread_id=%s", thread_id, exc_info=True)
        return {"e2e": e2e}
    if not swept:
        return {"e2e": e2e}
    commit = await git_ops.head_commit(provider, thread_id)
    if commit:
        e2e["commit"] = commit
        if e2e.get("browser_outcomes"):  # same stamp metrics_compute compares against e2e["commit"]
            e2e["browser_outcomes"] = {**e2e["browser_outcomes"], "commit": commit}
    return {"e2e": e2e}


def suite_screenshot_name(index: int, title: str) -> str:
    """`001-US-0005-1-suite.png` from the test's own JSON-reported title.

    This pipeline requires the AC id IN the test's own title (ac_to_tests_draft.md), so the id is
    sitting right there in `title` as Playwright's JSON reporter gives it -- exact and unmangled,
    unlike the auto-generated `test-results/<slug>/...` result directory name this used to regex
    against, which can lossily substitute/truncate characters. The harvest used to flatten
    everything to `001-suite.png`, throwing away the one thing that links visual evidence to an
    acceptance criterion. Falls back to plain `-suite` when no id is present.
    """
    match = re.search(r"(US[-_]\d{4}(?:[._-]\d+)?)", title, re.IGNORECASE)
    if not match:
        return f"{index:03d}-suite.png"
    ac_id = match.group(1).upper().replace("_", "-").replace(".", "-")
    return f"{index:03d}-{ac_id}-suite.png"


# The AC id a landed suite screenshot's OWN filename carries, once suite_screenshot_name has
# already embedded it (e.g. '001-US-0006-3-suite.png') -- the read-back half of that function.
_SUITE_SCREENSHOT_AC_RE = re.compile(r"^\d{3}-(US-\d{4}(?:-\d+)?)-suite\.png$", re.IGNORECASE)


def _normalize_ac_id(ac_id: str) -> str:
    """Same separator collapse suite_screenshot_name applies before embedding an AC id in a
    filename ('US-0006.3' -> 'US-0006-3') -- a wireframe's ac_ids come from the ledger in the
    dotted form, so both sides of the wireframe-coverage match (e2e_run_node) must go through this
    exact same normalization or a real match silently fails on the separator alone."""
    return ac_id.strip().upper().replace("_", "-").replace(".", "-")


def _uncovered_wireframes(wireframes: list[dict[str, Any]], covered: set[str]) -> list[dict[str, Any]]:
    """Each wireframe, as {screen, ac_ids}, none of whose cited criteria (normalised) is in `covered`. Pure."""
    return [
        {"screen": wf.get("screen"), "ac_ids": wf.get("ac_ids") or []}
        for wf in wireframes
        if not any(_normalize_ac_id(a) in covered for a in (wf.get("ac_ids") or []))
    ]


def match_wireframe_coverage(
    screenshots: list[str], wireframes: list[dict[str, Any]], executed_ac_ids: list[str],
    waiting_ac_ids: Iterable[str] = (),
) -> dict[str, Any]:
    """Pure matcher: reconciles a plan's wireframes against landed e2e screenshots AND executed
    tests, by AC id only -- no route/slug fallback (a wireframe's screen name never resembles a URL
    slug by construction, and two wireframes can legitimately share one route with different app
    state, e.g. a detail screen vs. its not-found variant; only their distinct ac_ids tell them
    apart).

    `missing` (screenshot evidence) and `missing_tests` (executed-test evidence) are independent,
    both-gate signals, NOT one merged condition (2026-09-24) -- a screenshot is a byproduct of an
    executed test, so in practice `missing_tests` rarely fires without `missing` also firing, but
    they diverge exactly in the case worth catching on its own: a test ran (proving `missing_tests`
    empty) but its screenshot attachment failed to land (an infra gap, not "no test exists" --
    telling a model to "add a test" when one already ran would be wrong advice). Kept as two
    separate keys instead of reshaping `missing` so every existing consumer of `missing`'s
    `{screen, ac_ids}` shape (the exit report renderer, this module's own self-check) is untouched.

    Returns `{"missing": [...], "missing_tests": [...], "unwireframed_ac_ids": [...], "total": N}`:
    `missing`/`missing_tests` are each a list of `{"screen", "ac_ids"}` (empty = fully covered,
    each independently gates the stage); `unwireframed_ac_ids` is every proven AC id no wireframe
    cites at all (advisory-only computation here -- the caller, check_wireframe_coverage, filters
    it to ui_related ids before deciding whether to gate on it); `total` is `len(wireframes)`, for
    the exit report's "X/Y verified" line.

    `waiting_ac_ids`: the criteria of tests waiting on config (spec Goal 8, live fix 6) -- each counts
    as proven on both checks, since no fixer can render or run its screen while the value is blank."""
    proven_ac_ids = {
        match.group(1).upper()
        for path in screenshots
        if (match := _SUITE_SCREENSHOT_AC_RE.match(path.rsplit("/", 1)[-1]))
    }
    waiting = {_normalize_ac_id(a) for a in waiting_ac_ids}
    shown = proven_ac_ids | waiting
    executed_ids_norm = {_normalize_ac_id(a) for a in executed_ac_ids} | waiting
    wireframed_ac_ids = {_normalize_ac_id(a) for wf in wireframes for a in (wf.get("ac_ids") or [])}
    return {
        "missing": _uncovered_wireframes(wireframes, shown),
        "missing_tests": _uncovered_wireframes(wireframes, executed_ids_norm),
        "unwireframed_ac_ids": sorted(proven_ac_ids - wireframed_ac_ids),
        "total": len(wireframes),
    }


def _ui_related_ac_ids(raw_spec: str | None) -> set[str]:
    """The approved Specification's ui_related criterion ids (normalised), deferred stories and criteria
    left out; empty when the Specification is missing or unreadable (fail-open). Pure."""
    ui_related_ac_ids: set[str] = set()
    if raw_spec:
        try:
            spec_doc = json.loads(raw_spec)
        except json.JSONDecodeError:
            spec_doc = None
        if spec_doc:
            ui_related_ac_ids = {
                _normalize_ac_id(ac.get("id"))
                for story in (spec_doc.get("user_stories") or [])
                if not story.get("deferred")
                for ac in (story.get("acceptance_criteria") or [])
                if ac.get("ui_related") and not ac.get("deferred") and ac.get("id")
            }
    return ui_related_ac_ids


async def check_wireframe_coverage(
    provider: Any, thread_id: str, screenshots: list[str], executed_ac_ids: list[str],
    waiting_ac_ids: Iterable[str] = (),
) -> dict[str, Any] | None:
    """Reads the approved plan and applies match_wireframe_coverage. Returns None when there's
    nothing to check: no approved wireframes (a plan with no UI work), or the plan file can't be
    read at all -- an infra gap must not manufacture a false gate failure, the same fail-open
    discipline diagram_gate.py's own prior-plan read uses.

    Also reads the approved Specification to filter the returned `unwireframed_ac_ids` down to
    `ui_related` ids only (2026-09-24, promoting that reverse direction from advisory to a gate):
    a non-ui_related AC's e2e test can legitimately screenshot something incidentally (confirming a
    backend side effect, say) without that AC ever needing -- or being required to have -- a
    wireframe; gating on every proven-but-unwireframed AC id regardless of ui_related would fail
    runs that did nothing wrong. Fail-open to an empty list if the Specification is unreadable,
    same discipline as the plan read above."""
    raw_plan = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.PLAN_APPROVED_PATH)
    if raw_plan is None:
        return None
    try:
        plan_doc = json.loads(raw_plan)
    except json.JSONDecodeError:
        return None
    wireframes = presence_values(plan_doc.get("wireframes"))
    if not wireframes:
        return None
    result = match_wireframe_coverage(screenshots, wireframes, executed_ac_ids, waiting_ac_ids)

    raw_spec = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.SPECIFICATION_APPROVED_PATH)
    ui_related_ac_ids = _ui_related_ac_ids(raw_spec)
    result["unwireframed_ac_ids"] = [
        a for a in result["unwireframed_ac_ids"] if _normalize_ac_id(a) in ui_related_ac_ids
    ]
    return result


def _route_slug(route: str) -> str:
    """'/expenses/new' -> 'expenses-new', '/' -> 'home'. Filename-safe by construction: routes come
    from a model's report, so anything outside [a-z0-9-] is dropped rather than escaped."""
    cleaned = re.sub(r"[^a-z0-9]+", "-", route.lower()).strip("-")
    return cleaned or "home"


def _candidate_class(candidate: dict[str, Any]) -> str:
    """The app class of a candidate, whichever shape it arrives in.

    e2e_gate_check_node stores app_discovery's RAW candidates, which carry `likely_class`;
    `candidates_to_apps` renames that to `app_class` for the manifest. Reading only `app_class` got
    None for every raw candidate, so "pick the web app to point playwright at" never matched and fell
    through to the first entry -- apps/api -- which made the actual UI app a mere "supporting
    service" and probed it on the wrong port.
    """
    return str(candidate.get("app_class") or candidate.get("likely_class") or "").lower()


def _app_port_range() -> range:
    """A dedicated range for e2e's dynamically-launched apps and supporting services, well clear
    of common framework defaults (3000, 5000, 8080, ...) so a boot here is never fighting some
    framework's own default port choice. Verified free before use regardless (_pick_free_port), so
    this range is a starting pool, not a guarantee. A function, not a module-level range built once
    at import time, so config.E2E_APP_PORT_RANGE_START/_END stay live-editable per session."""
    return range(workflow_config.E2E_APP_PORT_RANGE_START, workflow_config.E2E_APP_PORT_RANGE_END)


async def _listening_ports(provider: Any, thread_id: str) -> set[int]:
    """Ports currently in LISTEN state, read from /proc (no ss/netstat/lsof in this image)."""
    result = await provider.exec_in_sandbox(
        thread_id,
        "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$4==\"0A\" {split($2,a,\":\"); print a[2]}'",
        runs_as="platform",  # the kernel's socket table, nothing the agent wrote
    )
    ports: set[int] = set()
    for token in (result.stdout or "").split():
        try:
            ports.add(int(token, 16))
        except ValueError:
            continue
    return ports


async def _pick_free_port(
    provider: Any, thread_id: str, preferred: int = 0, reserved: set[int] | None = None
) -> int:
    """A port nothing is listening on AND nothing in this run has already claimed.

    `reserved` is what makes this safe to call more than once per run. Listening state alone is not
    enough: the primary app's port is chosen before the supporting services boot, and the primary
    does not bind until after them, so a service picking later still saw that port free and took it.
    Both processes then got 3101 and the web app died with `EADDRINUSE` while playwright drove the
    API instead -- every page 404'd and the specs failed on an app that was fine. Callers keep one
    `reserved` set per e2e_run invocation and add every port handed out.
    """
    app_port_range = _app_port_range()
    busy = await _listening_ports(provider, thread_id) | (reserved or set())
    if preferred and preferred not in busy:
        return preferred
    for candidate in app_port_range:
        if candidate not in busy:
            # Relocating a DECLARED port is a loud event, not routine bookkeeping. Every stack
            # template hardcodes the cross-process URL somewhere the harness cannot reach:
            # blazor-dotnet pins the API's CORS policy to http://localhost:5150, angular-dotnet
            # pins proxy.conf.json's target to http://localhost:5080 (and a .json proxy file cannot
            # read the env var this module injects). So moving a declared port silently breaks the
            # OTHER process's ability to talk to this one, and the symptom surfaces far away as
            # "Couldn't reach the counter service" on an app that is completely fine.
            #
            # Observed twice on blazor-dotnet (2/16 e2e both times) before the cause was found.
            # This log is what turns that into a one-line diagnosis instead of an afternoon.
            if preferred:
                logger.warning(
                    "e2e: declared port %d is busy -- relocating to %d. The stack's own hardcoded "
                    "cross-process URL (CORS origin / dev-server proxy target) still points at %d, "
                    "so expect the other process to be unreachable unless it reads its peer's URL "
                    "from the environment.",
                    preferred, candidate, preferred,
                )
            return candidate
    return app_port_range.start


# Environment variables an app might use to locate its backend. Discovered from the repo rather
# than assumed, because every stack spells it differently (API_BASE_URL, NEXT_PUBLIC_API_URL,
# VITE_API_URL, REACT_APP_API_BASE, ...).
# Captures ANY env name, then Python filters for the API-ish ones. Doing the API/BACKEND match
# inside the regex looked neater and was wrong: the leading [A-Z] consumed the "A" of API_BASE_URL,
# so the very name this exists to find never matched.
_ENV_NAME_RE = re.compile(r"(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]*)")
_API_ENV_HINTS = ("API", "BACKEND", "SERVER")
# Suffixes that mean "this env var holds a credential, not a base URL" even when the name also
# contains an _API_ENV_HINTS substring -- income-investor run f0fef8ba (2026-09-23): API_JWT_SECRET
# matches "API" and was getting the booted service's URL injected into it, so the frontend signed
# JWTs with a URL string as the HMAC key while the backend verified against its real, separately
# configured secret. Every authenticated request 401'd; the e2e suite just read as "everything
# behind a sign-in wall," 4 fix cycles spent editing app code that was never the problem.
_CREDENTIAL_ENV_SUFFIXES = ("_SECRET", "_KEY", "_TOKEN", "_PASSWORD")


def _is_api_url_env_name(name: str) -> bool:
    """Whether `name` plausibly wants the booted backend's URL, not a credential that merely has
    an API_ENV_HINTS substring in its own name too. Pure and separately self-checked (below) --
    this is the one part of _api_env_names actually worth testing without a sandbox."""
    return not name.endswith(_CREDENTIAL_ENV_SUFFIXES) and any(hint in name for hint in _API_ENV_HINTS)


def _service_name_tokens(candidate: dict[str, Any]) -> set[str]:
    """Identifying words for a service, from its name and the last segments of its path.

    `apps/orders-api` -> {"apps", "orders", "api", "orders-api"} minus the noise words below, so
    "orders" survives as the distinguishing token and "api"/"apps" do not. Pure, so the matching
    below is testable without a repo.
    """
    raw = f"{candidate.get('name') or ''} {candidate.get('path') or ''}"
    tokens = {t for t in re.split(r"[^A-Za-z0-9]+", raw.lower()) if len(t) > 2}
    # Words shared by every service in a monorepo carry no signal and would match everything.
    return tokens - {"apps", "app", "api", "src", "srv", "service", "services", "server", "backend", "web"}


def _url_for_env_name(env_name: str, services: list[tuple[dict[str, Any], str]], fallback: str) -> str:
    """The booted service this env var is asking for, or `fallback` when nothing distinguishes it.

    Every discovered env name used to receive service_urls[0] -- the FIRST booted service. With one
    API that is correct and this function returns the same answer. With two it silently wired the
    frontend to whichever sorted first and left the other unreachable: it booted, passed its
    readiness probe, and nothing ever told the app where it was.

    Matched on the service's own distinguishing tokens appearing in the variable name, which is how
    these are conventionally spelled (ORDERS_API_URL for apps/orders-api, AUTH_BASE_URL for
    apps/auth). No match means no evidence, and inventing one would be worse than the documented
    single-service behaviour -- so the fallback is preserved exactly.
    """
    lowered = env_name.lower()
    matches = [url for candidate, url in services if any(tok in lowered for tok in _service_name_tokens(candidate))]
    # Exactly one service claims this name -> unambiguous. Two or more -> the name does not actually
    # distinguish them, so guessing would be arbitrary; fall back rather than pick.
    return matches[0] if len(matches) == 1 else fallback


async def _api_env_names(provider: Any, thread_id: str) -> list[str]:
    """Env var names this repo reads to find its backend.

    The frontend and the API are started on ports chosen HERE, so an app whose base URL is baked in
    would call the wrong place: observed live, a Next.js rewrite proxying /api to
    `process.env.API_BASE_URL ?? "http://127.0.0.1:5080"` while the API had been given a free port,
    so every request 404'd, the page rendered its error state, and the e2e specs failed looking for
    an element that never mounted -- a green app reported as broken.
    """
    result = await provider.exec_in_sandbox(
        thread_id,
        "grep -rhoE '(process\\.env|import\\.meta\\.env)\\.[A-Z][A-Z0-9_]*' "
        "--include='*.ts' --include='*.tsx' --include='*.js' --include='*.mjs' --include='*.vue' "
        "--include='*.svelte' . 2>/dev/null "
        "| grep -vE '/(node_modules|\\.next|dist|build)/' | sort -u | head -40",
        runs_as="agent:verify",
    )
    names: list[str] = []
    for token in (result.stdout or "").split():
        match = _ENV_NAME_RE.search(token)
        if not match:
            continue
        name = match.group(1)
        if _is_api_url_env_name(name) and name not in names:
            names.append(name)
    return names


def _with_port_env(command: str, port: int, runtime: str) -> str:
    """Force an app onto `port` without knowing its framework's flag syntax.

    Env vars, not CLI flags: PORT is honoured by Next/Nuxt/Vite/Express/react-scripts, and
    ASPNETCORE_URLS by any ASP.NET Core host -- whereas the flag spelling differs per framework and
    guessing it wrong is the brittleness this pipeline keeps removing.
    """
    # `export VAR=..; cmd`, never a `VAR=.. cmd` prefix: proven/scanned commands routinely chain
    # (`cd apps/web && next dev`), and a prefix assignment scopes to the FIRST word only -- the
    # variable is gone after `&&`. Observed live (s04 run 18): API_BASE_URL was injected exactly
    # this way, evaporated at the `&&`, and the app fell back to a dead default port -- every SSR
    # render 500'd with {"code":"upstream-unavailable","message":"fetch failed"} while the API sat
    # healthy on the port nobody told the app about.
    if runtime == "dotnet":
        return f"export ASPNETCORE_URLS=http://127.0.0.1:{port}; {command}"
    return f"export PORT={port}; {command}"


# What the BROWSER saw, as text a model can read. A screenshot proved a real defect once -- a
# Next.js overlay reading "Missing <html> and <body> tags in the root layout" -- while the feedback
# reaching e2e_fix said only "element(s) not found", so the fix node worked blind for two cycles. The
# diagnosis was sitting in a PNG. This captures the same information as JSON.
#
# Deliberately a node script against the global playwright rather than the `screenshot` CLI: the CLI
# writes an image and reports nothing about console errors, page title, or rendered text.
_PAGE_PROBE_JS = r"""
const { chromium } = require("%(pw)s");
(async () => {
  const out = { status: null, url: "", title: "", errors: [], text: "" };
  let browser;
  try {
    browser = await chromium.launch();
    const context = await browser.newContext({ ignoreHTTPSErrors: true, ...(process.argv[3] ? { storageState: process.argv[3] } : {}) });
    const page = await context.newPage();
    page.on("console", m => { if (m.type() === "error") out.errors.push(m.text()); });
    page.on("pageerror", e => out.errors.push("pageerror: " + (e.stack || e.message || String(e))));
    const resp = await page.goto(process.argv[2], { waitUntil: "load", timeout: 15000 })
      .catch(e => { out.errors.push("navigation failed: " + e.message); return null; });
    if (resp) out.status = resp.status();
    out.url = page.url();
    out.title = await page.title().catch(() => "");
    out.text = (await page.innerText("body").catch(() => "")).slice(0, 2000);
  } catch (e) {
    out.errors.push("probe failed: " + e.message);
  } finally {
    if (browser) await browser.close().catch(() => {});
    console.log(JSON.stringify(out));
  }
})();
""" % {"pw": GLOBAL_PLAYWRIGHT_PATH}

_PAGE_PROBE_PATH = "agent-work/e2e-page-probe.js"


async def _capture_page_state(
    provider: Any, thread_id: str, port: int, route: str, storage_state: str | None
) -> dict[str, Any]:
    """HTTP status, title, console/page errors and rendered text for one route. Never raises: this
    is diagnostic colour on a failure path, and a broken probe must not mask the failure it explains.
    `storage_state` (repo-relative, the probe runs from the repo root) signs the page in when set.
    """
    await repo_files.write_repo_file(provider, thread_id, _PAGE_PROBE_PATH, _PAGE_PROBE_JS)
    result = await provider.exec_in_sandbox(
        thread_id,
        f"PLAYWRIGHT_BROWSERS_PATH={shlex.quote(BROWSER_ALIAS_DIR)} "
        f"node {shlex.quote(_PAGE_PROBE_PATH)} {shlex.quote(f'http://localhost:{port}{route}')} "
        f"{shlex.quote(storage_state or '')} 2>&1 | tail -1",
        runs_as="agent",  # a browser over the agent's app and session file; diagnostics for the fix loop only
    )
    raw = (result.stdout or "").strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {
            "status": None, "title": "",
            "errors": [f"page probe produced no JSON: {raw[:workflow_config.E2E_PROBE_PREVIEW_CHARS]}"],
            "text": "",
        }


_CONNECTIVITY_FAILURE_SIGNATURES = (
    "econnrefused", "failed to fetch", "network error", "err_connection",
    "upstream-unavailable", "connection refused",
)


def connectivity_preflight_error(route: str, port: int, state: dict[str, Any]) -> str | None:
    """None when the probed page looks reachable, else a failed_tests-ready error string.

    Pure (given an already-captured page state) so it's self-checkable without a sandbox. A
    broken frontend<->API wiring (proxy target or CORS pinned to a port this attempt didn't get --
    see _pick_free_port's own relocation-warning comment, and _api_env_names' Next.js incident)
    often still serves a 200 shell page while every data-fetch inside it fails, so Playwright's
    own pass/fail count alone won't name it -- the suite just reports "element never mounted" and
    the fix loop guesses blind. Checked against the specific fetch-failure signatures already
    observed live in this file's own history, not just a bare HTTP status.
    """
    haystack = (" ".join(str(e) for e in (state.get("errors") or [])) + " " + (state.get("text") or "")).lower()
    status = state.get("status")
    if status is not None and status < 400 and not any(sig in haystack for sig in _CONNECTIVITY_FAILURE_SIGNATURES):
        return None
    return (
        f"base route {route} on port {port}: {summarise_page_state(route, state)} -- likely cause: the "
        "frontend's own proxy/CORS target is pinned to a different port than this attempt's assigned port."
    )


def summarise_page_state(route: str, state: dict[str, Any]) -> str:
    """One human/model-readable line-set for a probed route. Pure, so it is self-checkable."""
    parts = [f"route {route} -> HTTP {state.get('status')}"]
    if state.get("title"):
        parts.append(f"title: {state['title']!r}")
    errors = state.get("errors") or []
    if errors:
        parts.append("browser errors: " + " | ".join(str(e) for e in errors[:workflow_config.E2E_CONSOLE_ERRORS_MAX]))
    text = (state.get("text") or "").strip()
    if text:
        # The rendered text IS the diagnosis when a framework paints its error overlay into the page.
        parts.append(f"rendered text: {text[:workflow_config.E2E_PAGE_TEXT_PREVIEW_CHARS]!r}")
    else:
        parts.append("rendered text: (empty -- the page painted nothing)")
    return "; ".join(parts)


# A screenshot of a page that rendered nothing is honest but carries no information, and five of them
# look like evidence. Observed live: a failed run produced five PNGs of IDENTICAL 4254 bytes. Flagged
# rather than deleted -- and never fatal, since two genuinely identical pages are possible.


# `playwright screenshot` shoots as soon as navigation resolves, which is BEFORE a client-rendered
# app has painted anything. Blazor WebAssembly is the worst case in scope: the browser must download
# and boot a multi-megabyte .NET runtime before the first element exists, so the capture caught an
# empty document while the suite's own screenshots -- taken mid-test, after assertions had waited on
# elements -- rendered perfectly.
#
# That mismatch was not cosmetic. degenerate_screenshots() gates on it ("a green suite whose
# screenshots are all blank is not evidence of a working UI"), so a 16/16-passing run was routed
# into the e2e fix loop over a capture artefact no code change could repair. Measured on the live
# blazor-dotnet app, same URL, app already serving: no wait -> 5,482 bytes (blank); 5s wait ->
# 14,322 bytes (fully rendered), matching the suite captures that were always fine.
#
# Waits rather than --wait-for-selector: there is no selector that generalises across every stack
# this pipeline builds, and waiting on the wrong one would hang the capture instead of producing a
# slightly-early one. Escalating rather than fixed, because hydration time is variable (see the
# capture loop's own comment): a fast stack pays only the first rung, a cold Blazor boot climbs.
# Total worst case per route is ~28s, bounded by the 12-route cap on captures.


def degenerate_screenshots(sizes: dict[str, int]) -> list[str]:
    """Screenshot paths that almost certainly show an EMPTY page: tiny files only.

    Size-identity is deliberately NOT part of this any more. It reads as a clever proxy for "the page
    never changed", and it is wrong: two ~96 KB captures of a counter reading 0 and the same counter
    reading 1 came out byte-identical in size, because PNG compression of a near-identical layout
    lands on the same length. Both were correct, fully-rendered pages -- and flagging them sent a
    5/5-passing e2e suite into the fix loop twice.

    `same_size_screenshots` below still reports that coincidence, because a genuinely stuck page does
    produce it. It is a note, never a gate: the file being 4 KB is evidence of nothing rendering; the
    file being the same length as its neighbour is evidence of nothing at all.
    """
    if not sizes:
        return []
    return sorted(path for path, size in sizes.items() if size <= workflow_config.E2E_DEGENERATE_PNG_MAX_BYTES)


def same_size_screenshots(sizes: dict[str, int]) -> list[str]:
    """Captures sharing an exact byte size -- reported for a human to glance at, never gated on."""
    by_size: dict[int, list[str]] = {}
    for path, size in sizes.items():
        by_size.setdefault(size, []).append(path)
    return sorted(path for paths in by_size.values() if len(paths) > 1 for path in paths)


def _build_output_clear_command(app_path: str) -> str | None:
    """One shell command deleting each git_ops.BUILD_OUTPUT_DIRS entry sitting directly under
    `app_path` that git tracks nothing inside (a source folder that happens to be named build/ or
    out/ is never touched), printing `aidw-cleared=<dir>` per removal. None for a path that could
    reach outside the repo."""
    root = posixpath.normpath(app_path or ".")
    if root.startswith("/") or root == ".." or root.startswith("../"):
        return None
    targets = " ".join(
        shlex.quote(posixpath.normpath(posixpath.join(root, name.rstrip("/")))) for name in git_ops.BUILD_OUTPUT_DIRS
    )
    return (
        f"rc=0; top=$(pwd -P); for d in {targets} ; do "
        '[ -d "$d" ] || continue; '
        # The text-only path guard above can't see a symlinked component: resolve it, and skip any
        # dir that physically lives anywhere but where its name says, inside this repo.
        '[ "$(cd -P -- "$d" && pwd)" = "$top/$d" ] || continue; '
        # Ask the repo root AND the repo that actually holds the dir: from the root, a submodule's or
        # nested repo's tracked build/ lists as nothing. Fail-safe: git failing reads as "tracked".
        # Run as the agent (_clear_build_output), so the nested repo is found the ordinary way, and
        # its agent-written config is only ever read by the agent's own git, never the platform's.
        't=$(git ls-files -- "$d") && u=$(git -C "$d" ls-files) || continue; [ -n "$t$u" ] && continue; '
        'if rm -rf -- "$d"; then echo "aidw-cleared=$d"; else rc=1; fi; '
        "done; exit $rc"
    )


async def _clear_build_output(provider: Any, thread_id: str, app_path: str) -> list[str]:
    """Delete the build output earlier dev-server sessions left under the app about to boot; returns
    what was removed. Best effort: a failure is logged and the boot goes ahead (the next lap tries
    again) -- a warm cache is a flake risk, a refused boot a certain failure."""
    command = _build_output_clear_command(app_path)
    if command is None:
        logger.warning("e2e: not clearing build output outside the repo (app path %r)", app_path)
        return []
    # Under the sandbox's tree-build lock (tree_build_lock): never deleting build output a platform
    # build is writing. Its limit is the one it always had in effect, the exec's docker-admin
    # default; a wait that runs out (exit 75) is one more logged failure, and the boot goes ahead.
    locked, exec_timeout = with_tree_build_lock(command, workflow_config.SANDBOX_DOCKER_TIMEOUT_SECONDS)
    try:
        # As the agent: its own build output, and the nested repo's git (R3) never runs as vscode.
        result = await provider.exec_in_sandbox(thread_id, locked, runs_as="agent", timeout_seconds=exec_timeout)
    except Exception:  # noqa: BLE001 -- clearing is best effort; it must never sink the boot
        logger.warning("e2e: could not clear build output under %s", app_path, exc_info=True)
        return []
    cleared = [line.split("=", 1)[1] for line in result.stdout.splitlines() if line.startswith("aidw-cleared=")]
    if not result.ok:
        logger.warning("e2e: clearing build output under %s failed (exit %s): %s", app_path, result.returncode, result.stderr)
    if cleared:
        logger.info("e2e: cleared build output before boot: %s", ", ".join(cleared))
    return cleared


def _scanned_launch_command(candidate: dict[str, Any]) -> str:
    """A scanned start_command made runnable from the repo root.

    app_discovery records what a marker file PROVES, not a runnable invocation: a package.json with a
    dev script yields the bare `npm run dev`, with no idea of its own directory. Executed from the
    repo root that dies with `ENOENT ... open '/workspace/repo/package.json'` -- observed live on a
    generated monorepo, where the app lives in apps/web. Only the PRIMARY app gets a GHCP-proven
    command (which includes its own cd); supporting services use this.

    Left alone when the command already changes directory or names its project explicitly (e.g.
    `dotnet run --project apps/api`), which is already root-relative.
    """
    command = str(candidate.get("start_command") or "").strip()
    path = str(candidate.get("path") or ".").strip()
    if not command or path in ("", "."):
        return command
    if command.startswith("cd ") or "--project" in command or "--prefix" in command:
        return command
    return f"cd {shlex.quote(path)} && {command}"


async def _boot_evidence_start_command(provider: Any, thread_id: str, target_path: str) -> tuple[str, int] | None:
    """(start_command, port) tech-stack approval's own boot probe (preflight_nodes.
    probe_tech_stack_startability, brownfield-only) already independently proved boots FOR THE
    CANDIDATE AT `target_path`, or None.

    `target_path` must match the SPECIFIC candidate e2e_run_node itself selected as `app` (its own
    "web class wins over API" selection, `_candidate_class(a) == "web"` above) -- `boot_evidence` is
    built in alphabetical-path order by probe_tech_stack_startability, entirely independent of that
    selection. Bug fix (Task 6 review): the first version of this function returned the first
    STARTED entry regardless of which candidate it was, so a brownfield full-stack repo where BOTH
    an API and a web candidate booted during tech-stack approval could hydrate the API's
    command/port into the slot meant for the web app -- the supporting-services loop then boots the
    API a second time on a different port while the real web app is never booted, and Playwright
    ends up pointed at the wrong service. Matching on path (falling back to `candidate`/name when a
    legacy boot_evidence entry has no path) ties the hydrated value to the exact candidate it was
    proven for.

    Task 6 synergy: that probe used to keep only the `started` bool per candidate and discard
    which command string (and port -- it is already baked into the command via `_with_port_env`)
    actually worked; it now records both in `boot_evidence`, read here as e2e_run_node's own FIRST
    choice on a cold attempt -- ahead of its manifest-persisted proven-launch cache (see that call
    site's own comment), since this is independently boot-proven by an earlier stage. Still
    re-proven by a real boot before e2e_run_node trusts it (never skipped) -- this only supplies
    the candidate value to try.
    """
    raw = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.TECH_STACK_APPROVED_PATH)
    if not raw:
        return None
    try:
        approved = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(approved, dict):
        return None
    target = str(target_path or ".").strip()
    for entry in approved.get("boot_evidence") or []:
        if not isinstance(entry, dict) or not entry.get("started"):
            continue
        entry_path = str(entry.get("path") or entry.get("candidate") or "").strip()
        if entry_path != target:
            continue
        command = str(entry.get("start_command") or "").strip()
        port = entry.get("port")
        if command and isinstance(port, int):
            return command, port
    return None


def _resolve_cold_start_hint(
    boot_evidence_hint: tuple[str, int] | None, persisted_command: Any, requested_port: int,
) -> tuple[str, int] | None:
    """Pure decision half of the cold-attempt hydration above: which (command, port) pair to try
    FIRST, before a real discovery turn -- boot_evidence_hint (already independently boot-proven,
    WITH the exact port it was proven against) wins over persisted_command (this stage's own
    manifest-persisted proven-launch cache, a bare command string with no port of its own, paired
    here with whatever port THIS attempt already picked). Neither is trusted without still being
    re-proven by a real boot (the caller's existing `ready` check, unchanged) -- this only decides
    which candidate earns that proof first. None when neither source has anything to offer.
    """
    if boot_evidence_hint is not None:
        return boot_evidence_hint
    if isinstance(persisted_command, str) and persisted_command.strip():
        return persisted_command, requested_port
    return None


def _report_path_for(config_dir: str) -> str:
    """The playwright JSON report path, expressed relative to the directory the suite RUNS in.

    E2E_REPORT_PATH is repo-relative ('agent-work/e2e-report.json'), but the suite is invoked with
    `cd <config_dir>` -- so passing it unchanged would write the report inside apps/web/agent-work
    and the repo-relative read afterwards would find nothing.
    """
    if not config_dir:
        return E2E_REPORT_PATH
    return "/".join([".."] * len(config_dir.split("/"))) + f"/{E2E_REPORT_PATH}"


def _login_path(routes: list[str], anonymous: list[str]) -> str:
    """Where persona sign-in starts: the first discovered route NOT on the anonymous allowlist or the
    platform's auth plumbing (an allowlisted public "/" never redirects to the identity provider),
    else "/". Pure."""
    from .route_model import AUTH_PLUMBING_ROUTES, matches_patterns  # lazy: keeps e2e_nodes' import light

    public = [*anonymous, *AUTH_PLUMBING_ROUTES]
    return next((r for r in routes if not matches_patterns(r, public)), "/")


def _idp_mode(posture: str | None, kind: str) -> str:
    """D3, keyed on the run's sign-in posture (graph.get_app_auth) and the server-held detected kind
    (graph.auth_kind -- never the repo's tech-stack sidecar, T1).
    "personas": posture enforce, whatever the detected kind -- an Entra app, one with no sign-in yet,
    or (R36) a Clerk/Google/OIDC app a repo admin chose to move to Entra: the enforce segment tells
    the model to build Entra sign-in, so boot the fake Entra IdP and sign every persona in.
    "values": a non-enforced (preserve/off) Entra app -- boot it only so the app gets fake values
    instead of real ones; no personas, its suite runs as before.
    "unsupported": a "blocked" posture (no detection and no admin decision on record) --
    cannot_verify, never a fixer told to rewrite their auth.
    "off": nothing to do. Pure."""
    if posture == "blocked":
        return "unsupported"
    if posture == "enforce":
        return "personas"
    return "values" if kind == "entra" else "off"


def _check_record(check: str, result: dict[str, Any] | None, why: str) -> tuple[str, dict[str, Any] | None]:
    """(appscan's status for `check`, the record to store). A scan that could not run (`result` None, `why`
    says why) is "failed" with app_scan.not_measured; a check that failed or timed out keeps the record appscan
    left (a partial ZAP scan's alerts still go to the fixer) unless that record still reads as measured (mask_result
    failed the check for a gate field outside its vocabulary), else not_measured with its reason; an ok one is
    appscan's record; not_applicable and skipped have none, for the caller to judge. Pure."""
    if result is None:
        return "failed", app_scan.not_measured(check, why)
    entry = (result.get("checks") or {}).get(check) or {}
    status = str(entry.get("status") or "failed")
    if status not in ("ok", "failed", "timed_out"):
        return status, None
    reason = str(entry.get("reason") or f"the app scan's {check} check came back {status} with no record")
    record = result.get(app_scan.RECORD_KEYS[check])
    if status != "ok" and record and app_scan.measured(check, record):
        record = None  # appscan failed the check: its record must not read as measured to a gate
    return status, record or app_scan.not_measured(check, reason)


async def _signed_out_probe(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], *,
    port: int, routes: list[str], launch: Any, anonymous: list[str], idp_overrides: dict[str, str],
) -> dict[str, Any]:
    """The signed-out probe of the development boot: appscan's routes_signed_out check (one app_scan.run with
    DEV_CHECKS: the app on localhost, each supporting service as api, no credential, the run's merged CA
    bundle), recorded as e2e["auth_check"] stamped with this run and report lap (R50: the report gate counts
    only a probe of THIS tree), and returned. A scan that could not run (a CA bundle that cannot be read, a
    refused document, a provider fault) or a check that failed or timed out is a probe that proved nothing
    (`probe_error`, criterion 7 not measured): never a crash of the e2e node and never an "authentication
    enforcement" item the fixer would chase. No route that needs sign-in (not_applicable) proves nothing
    either, but fails: authentication enforcement could not be verified (R51)."""
    from .report_gate_nodes import report_lap  # local: report_gate_nodes' imports reach back here

    check = app_scan.DEV_CHECKS[0]
    try:
        doc = app_scan.build_input(
            targets=app_scan.dev_targets(port, list(e2e.get("service_urls") or [])),
            routes=app_scan.input_routes(
                ui_routes=routes, launch_routes=list(launch.routes or []),
                api_routes=list(getattr(launch, "api_routes", None) or []), rules=[], touched=set(), personas_by_route={},
            ),
            anonymous=anonymous, idp_origin=e2e.get("idp_url"),
            ca_pem=await app_scan.read_ca(provider, thread_id, idp_overrides.get("SSL_CERT_FILE")),
            credentials=[], design=None, checks=app_scan.DEV_CHECKS,
            settings=app_scan.input_settings(filters=[], safe_methods_only=False),
        )
    except run_activity.SandboxInUseElsewhere:
        raise  # another process owns this sandbox: not this probe's failure
    except Exception as exc:  # noqa: BLE001 -- as before appscan: a probe that cannot be prepared proves nothing
        # (app_scan.read_ca: probing the IdP without its CA would read as errors), never a crash of the node
        result, why = None, _masked(thread_id, str(exc))
    else:
        result, why = await app_scan.run(provider, thread_id, doc)
    status, record = _check_record(check, result, why)
    if status == "not_applicable":  # R51: a pass needs a route proven protected, and none needs sign-in
        passed, feedback = appscan_probe._auth_feedback([], False)  # noqa: SLF001 -- appscan's own text
        record = {"spa_shell": False, "probed": 0, "dropped_over_cap": 0, "verdicts": [], "passed": passed,
                  "feedback": feedback}
    if status != "ok":  # not appscan's measured record: the allowlist is the caller's
        record = {**(record or app_scan.not_measured(check, why or f"the signed-out probe came back {status}")),
                  "anonymous_routes": list(anonymous)}
    if record.get("probe_error"):
        logger.warning("e2e auth gate: the signed-out probe could not run for thread_id=%s: %s", thread_id, record["feedback"])
    stored = app_scan.stamped(record, state.get("run_id"), report_lap(state)) or {}
    e2e["auth_check"] = stored
    return stored


def _auth_violation_blocks(state: dict[str, Any]) -> bool:
    """Whether an e2e auth-gate violation joins failed_tests -- and so e2e's fix loop. Not in YOLO
    (R39 as amended by R104, metrics spec D3): YOLO runs no auth fix laps. The probe stays on
    e2e.auth_check, and exit criterion 7 judges it exactly as in every other mode -- its blocker line
    is the PR body's access-control section. Pure."""
    return state.get("code_gen_mode") != "yolo"


def _widest_persona(personas: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The persona with the most roles (first on a tie): signed in as it, route screenshots and
    signed-in lighthouse reach the most real screens instead of "access denied" pages. Pure."""
    return max(personas, key=lambda p: len(p.get("roles") or []), default=None)


def _signed_in_storage_state(config_dir: str, personas: list[dict[str, Any]]) -> str | None:
    """Repo-root-relative storageState file of the widest-access persona, written by the suite's
    global setup. None without personas. Pure."""
    widest = _widest_persona(personas)
    return None if widest is None else _auth_file(config_dir, widest)


def _auth_file(config_dir: str, persona: dict[str, Any]) -> str:
    """Repo-root-relative storageState file the suite's global setup saves for `persona`. Pure."""
    return f"{config_dir + '/' if config_dir else ''}test-results/.auth/{persona['slug']}.json"


async def _saved_sessions(provider: Any, thread_id: str, files: list[str]) -> set[str]:
    """Which personas' sessions the suite's global setup saved (it throws on the first failing
    persona, so a later file can be missing): ONE exec, one path per output line. Untrusted like the
    test -f it replaces -- it only picks which saved session an audit loads, never an access verdict."""
    if not files:
        return set()
    listed = await provider.exec_in_sandbox(
        thread_id, " ".join(f"test -f {shlex.quote(f)} && echo {shlex.quote(f)};" for f in files),
        runs_as="agent:verify",
    )
    return set((listed.stdout or "").splitlines()) & set(files)


def _route_storage_states(
    routes: list[str], rules: list[dict[str, Any]], personas: list[dict[str, Any]], config_dir: str, saved: set[str],
) -> dict[str, tuple[str | None, dict[str, Any] | None]]:
    """Per route, the (saved session file, persona) its signed-in audits load. Signed out for an
    anonymous rule; the rule's persona when its file was saved; otherwise the widest persona's session
    (exactly Phase 1), else signed out. No personas: all signed out. Pure."""
    widest = _widest_persona(personas)
    fallback: tuple[str | None, dict[str, Any] | None] = (None, None)
    if widest is not None and _auth_file(config_dir, widest) in saved:
        fallback = (_auth_file(config_dir, widest), widest)
    out: dict[str, tuple[str | None, dict[str, Any] | None]] = {}
    for route in routes:
        if not personas:
            out[route] = (None, None)
            continue
        choice = access_rules.persona_for_route(rules, personas, route) if rules else None
        if choice == access_rules.SIGNED_OUT:
            out[route] = (None, None)
        elif isinstance(choice, dict) and _auth_file(config_dir, choice) in saved:
            out[route] = (_auth_file(config_dir, choice), choice)
        else:
            out[route] = fallback
        _log_unheld_roles(rules, route, out[route][1])
    return out


def _log_unheld_roles(rules: list[dict[str, Any]], route: str, persona: dict[str, Any] | None) -> None:
    """Logs a route whose access rule allows only roles that no test persona holds, naming who audits it."""
    rule = access_rules.rule_for(rules, "ui", "GET", route) if rules else None
    if rule and rule.get("access") == "roles" and not (set(rule.get("roles") or []) & set((persona or {}).get("roles") or [])):
        logger.info(
            "e2e screen audit: %s's rule %s allows roles %s, which no test persona holds -- audited as %s",
            route, rule.get("id"), ", ".join(rule.get("roles") or []), persona["name"] if persona else "signed out",
        )


def _audit_session(
    thread_id: str, audit: str, route: str, route_states: dict[str, tuple[str | None, dict[str, Any] | None]] | None,
) -> tuple[str | None, dict[str, Any] | None]:
    """The one place a signed-in audit ("screen" | "probe") picks its route's session, and the one line that says
    who opened it ("lighthouse" and "ui-probe": _log_scan_sessions, from the app scan's document). Task 11's
    acceptance greps these lines."""
    session = (route_states or {}).get(route, (None, None))
    logger.info(
        "e2e %s audit for %s: %s as %s, session %s",
        audit, thread_id, route, session[1]["name"] if session[1] else "signed out", session[0] or "none",
    )
    return session


def _log_scan_sessions(thread_id: str, doc: dict[str, Any]) -> None:
    """_audit_session's line for each page a browser check of `doc` (an app_scan document) opens: the route and
    the persona slug it opens as -- the route's own credential, else the ui default (the first ui credential),
    else signed out -- never a value. Logged before the call, one line per page and audit, as the Lighthouse and
    UI-probe audits logged before appscan (Task 11's acceptance greps these lines)."""
    audits = [audit for check, audit in (("lighthouse", "lighthouse"), ("ui", "ui-probe")) if check in doc["checks"]]
    default = next((c.get("name") for c in doc["credentials"] if c.get("tier") == "ui"), None)
    seen: set[str] = set()
    for route in doc["routes"]:
        if route["tier"] != "ui" or route["method"] != "GET" or route["path"] in seen:
            continue  # appscan opens ui GET routes only, and a page by its first route
        seen.add(route["path"])
        slug = route["credential"] if "credential" in route else default
        for audit in audits:
            logger.info("e2e %s audit for %s: %s as %s", audit, thread_id, route["path"], slug or "signed out")


def _signed_out_screens_error(not_measured: list[dict[str, Any]], route_states: dict[str, Any]) -> str:
    """D18: the screens a saved session could not open, each with who it was opened as. Pure."""
    parts = []
    for n in not_measured:
        persona = (route_states.get(n["route"]) or (None, None))[1] or {}
        roles = ", ".join(str(r) for r in persona.get("roles") or []) or "no roles"
        parts.append(f"{n['route']} as {persona.get('name') or 'signed out'} ({roles})")
    return (
        "these screens could not be opened signed in for the accessibility/performance audit -- the saved "
        "session was sent back to the sign-in page: " + "; ".join(parts)
        + ". Fix how the app keeps that session signed in across these screens; never change a guard's "
        "roles or a persona's roles to make this pass."
    )


# The setup-only run's own Playwright output dir (relative to the suite's config dir; managed-ignored by
# git_ops' `test-results*`). Playwright empties its output dir before the global setup runs, and the
# suite's own test-results/ still holds the failing tests' screenshots, error-context.md and traces the
# fixer is told to open. The persona sessions still land in test-results/.auth/ (the wrapper's path).
PROD_SIGN_IN_OUTPUT_DIR = "test-results-prod-signin"


def _playwright_suite_command(
    config_dir: str, runner: str, port: int, personas: list[dict[str, Any]], idp_url: str | None, login_path: str,
    config_set: Iterable[str] = (),
    setup_only: bool = False,
) -> str:
    """The suite exec string. Pure, self-checked. `setup_only`: the same run with a grep no test can
    match (`(?!)`), so only the global setups run -- the personas sign in again (the production boot,
    P3) -- and the line reporter's text, never a JSON report over the suite's own; its output dir is
    PROD_SIGN_IN_OUTPUT_DIR, never the suite's test-results/.

    NODE_PATH (global runner only): node never searches the global prefix, so the idiomatic
    `import { test } from '@playwright/test'` needs it -- scoped to this invocation, never image-wide,
    so a generated app can't resolve packages it never declared. The platform wrapper (--config) only
    when personas exist, i.e. the fake IdP is up this lap; every other run uses the repo's config as-is.
    Under the wrapper PLAYWRIGHT_JSON_OUTPUT_FILE, never _NAME: _NAME resolves against the CONFIG
    FILE's directory (/opt/aidw/playwright); _FILE against the working directory. Without the wrapper
    _NAME stays: identical there (the config is in the working directory) and older local Playwright
    pins predate _FILE."""
    cd_prefix = f"cd {shlex.quote(config_dir)} && " if config_dir else ""
    node_path_env = f"NODE_PATH={shlex.quote(GLOBAL_NODE_MODULES)} " if runner == "global" else ""
    run_cmd = "npx playwright test" if runner == "local" else "playwright test"
    # F2: names only (never a value) of the settings that have one for this boot, so a test can tell
    # "set" from "unset" without reading a secret's own env var (tests never receive secrets). Always
    # exported, empty when nothing has a value, so `process.env.E2E_CONFIG_SET.split(',')` never crashes.
    persona_env = f"E2E_CONFIG_SET={shlex.quote(','.join(sorted(config_set)))} "
    wrapper = ""
    report_var = "PLAYWRIGHT_JSON_OUTPUT_NAME"
    if personas:
        persona_env += (
            f"E2E_PERSONAS={shlex.quote(json.dumps(personas))} "
            f"E2E_IDP_URL={shlex.quote(idp_url or '')} "
            f"E2E_LOGIN_PATH={shlex.quote(login_path)} "
            f"E2E_SIGN_IN_TIMEOUT_MS={workflow_config.AIDW_E2E_SIGN_IN_TIMEOUT_SECONDS * 1000} "
        )
        wrapper = f" --config {PLAYWRIGHT_WRAPPER_CONFIG}"
        report_var = "PLAYWRIGHT_JSON_OUTPUT_FILE"
    reporter = (
        f"--grep {shlex.quote('(?!)')} --pass-with-no-tests --output {PROD_SIGN_IN_OUTPUT_DIR} --reporter=line"
        if setup_only else "--reporter=json"
    )
    return (
        f"{cd_prefix}{node_path_env}PLAYWRIGHT_BROWSERS_PATH={shlex.quote(BROWSER_ALIAS_DIR)} "
        f"{report_var}={shlex.quote(_report_path_for(config_dir))} "
        f"BASE_URL=http://localhost:{port} {persona_env}"
        f"timeout {workflow_config.E2E_SUITE_TIMEOUT_SECONDS} {run_cmd}{wrapper} {reporter} "
        f"--workers={workflow_config.AIDW_E2E_PLAYWRIGHT_WORKERS} 2>&1"
    )


# Every e2e boot runs in DEBUG shape so failures are legible to the fix loop (user directive
# 2026-08-21: the loop's job is to fix the app, and it cannot fix what it cannot read). Env-only on
# purpose -- rewriting build commands per framework is brittle; each variable is that framework's
# own documented switch and is inert where meaningless. ASP.NET's Development environment turns a
# bare 500 into a developer exception page with the real stack. NODE_ENV is deliberately absent:
# dev servers set their own, and forcing it corrupts a `next build`. The frontend half of
# legibility (unminified React errors) comes from the launch prompt preferring dev servers.
_DEBUG_BOOT_ENV = (
    "ASPNETCORE_ENVIRONMENT=Development DOTNET_ENVIRONMENT=Development "
    "ASPNETCORE_DETAILEDERRORS=true NEXT_TELEMETRY_DISABLED=1 FLASK_DEBUG=1 PYTHONUNBUFFERED=1"
)
# The production boot's (_production_boot_checks): the environment the app ships in, set last the
# same way, so an app.env value can't switch it back. None of the debug switches above: never
# Development, ASPNETCORE_DETAILEDERRORS or FLASK_DEBUG -- a scan of this boot sees what ships.
_PROD_BOOT_ENV = "ASPNETCORE_ENVIRONMENT=Production DOTNET_ENVIRONMENT=Production NEXT_TELEMETRY_DISABLED=1 PYTHONUNBUFFERED=1"


def _boot_command(launch_command: str, log_path: str, env: str = _DEBUG_BOOT_ENV) -> str:
    """What one booted process runs, as the agent (`agent:app`). Pure, self-checked. `env`: the
    boot's own switches (_DEBUG_BOOT_ENV, or _PROD_BOOT_ENV for a production boot).

    Every env assignment sits INSIDE it: sudo drops any placed in front of the launcher (R1). The
    log redirect is the agent shell's own, so the platform never opens a path in the agent's tree.

    No fleet credential can reach the started app, and nothing here strips one (ruling P21): the
    launcher's app mode builds the env with `env -i` from the image env plus the app env file, and
    forwards a CLI credential only in cli mode (P2; run-as-agent.test.sh pins it). A strip here
    would only delete the user's OWN app env values of the same names (a GITHUB_TOKEN the app
    reads). That file (sandbox_env.APP_ENV_PATH) -- secrets the user intends the app to have -- is
    never read here either: the launcher's app mode injects it (R10), from a file the agent can't
    read, so a value is never shell-parsed on the way."""
    return f"env {env} sh -c {shlex.quote(launch_command)} > {shlex.quote(log_path)} 2>&1"


async def _boot_process(
    provider: Any, thread_id: str, launch_command: str, log_path: str, name: str, env: str = _DEBUG_BOOT_ENV,
) -> None:
    """Start one detached process as the agent (Auth Phase 3a, R6): vscode's shell launches the
    `agent:app` launcher in the background (exec_in_sandbox's `detach`, its own files under
    PLATFORM_TMP/`name`) and the exec returns at once; the app keeps running after it, as a
    `nohup`'d process always did (verified live, spike 2026-08-19). No pid is recorded: it would be
    sudo's, which vscode can't signal -- the agent sweep stops the app, by uid. The caller holds an
    agent slot for the app's lifetime, so no end-of-turn sweep kills it mid-attempt. The app's env
    is whatever app_config.prepare_app_env last wrote -- the caller writes it, empty or not, first.

    No tree-build lock (tree_build_lock) here: every boot follows a blocking agent sweep, which
    waits for the background scan, cancels the display refresh and kills every agent process --
    and every lock holder is one -- and only commit_all kicks a new refresh, after the attempt's
    teardown sweep. So no platform build runs while a booted app does. Holding the lock for an
    app's life would instead make any build wait on an app a failed sweep left running."""
    prefix = f"{PLATFORM_TMP}/{name}"
    await write_scratch_file(provider, thread_id, prefix, b"")  # the launch reads its stdin from it
    await provider.exec_in_sandbox(
        thread_id, _boot_command(launch_command, log_path, env), runs_as="agent:app", detach=prefix,
    )


async def _boot_log_tail(provider: Any, thread_id: str, log_path: str, head_chars: int, tail_chars: int) -> str:
    """A booted process's log (agent-written, read as agent:verify by read_repo_file), with every
    secret registered for the thread masked out (R12) -- before the cut, so no half of a secret
    survives it -- then its head and tail. It feeds failure text, fix prompts and run events."""
    raw = await repo_files.read_repo_file(provider, thread_id, log_path) or ""
    return truncate_middle(redaction.mask_known(raw, redaction.secrets_for(thread_id)), head_chars, tail_chars)


# Boot-error signatures that name a missing config key in group 1. Bounded, conservative -- a
# false negative just means the key doesn't auto-appear on the settings page (the log tail still
# names it to the fix loop); a false positive adds a value-empty row a human can delete.
_BOOT_CONFIG_ERROR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""Configuration\s+key\s+['"]([^'"]+)['"]\s+.*(?:not found|missing|is not configured)""", re.IGNORECASE),
    re.compile(r"""['"]([^'"]+)['"]\s+is\s+not\s+configured""", re.IGNORECASE),
    re.compile(r"""Missing\s+(?:required\s+)?configuration(?:\s+value)?\s+(?:for\s+)?['"]([^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""No\s+connection\s+string\s+named\s+['"]([^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""ConnectionString\s+['"]?([A-Za-z0-9_:]+)['"]?\s+(?:not found|is null|was not found)""", re.IGNORECASE),
)


def _config_keys_from_boot_error(log_tail: str) -> list[str]:
    """Distinct config keys named by a boot failure, in first-seen order (pure, self-checked)."""
    found: list[str] = []
    have: set[str] = set()
    for pattern in _BOOT_CONFIG_ERROR_PATTERNS:
        for m in pattern.finditer(log_tail or ""):
            key = m.group(1).strip()
            # A bare connection-string name maps onto ConnectionStrings:<name> in .NET config.
            if pattern.pattern.startswith("No\\s+connection") or "ConnectionString" in pattern.pattern:
                key = key if ":" in key else f"ConnectionStrings:{key}"
            if key and key not in have:
                have.add(key)
                found.append(key)
    return found


async def _wait_ready(
    provider: Any, thread_id: str, port: int, timeout_seconds: int | None = None, ready: dict[str, Any] | None = None,
) -> bool:
    """True once the port SPEAKS HTTP -- any status code, not necessarily a successful one.

    Deliberately not `curl -sf`: -f makes curl exit non-zero on 4xx/5xx, so an API whose routes are
    all under /api and which correctly 404s on `/` read as "never answered" for the full 120s
    timeout while its own log said `Now listening on: http://localhost:5033`. Readiness here means
    the server is accepting connections; whether `/` is a route is the app's business.
    `%{http_code}` is 000 when the connection itself failed, which is the real not-up signal.

    `timeout_seconds` defaults to E2E_APP_READY_TIMEOUT_SECONDS (every existing e2e caller below is
    unaffected) -- probe_candidate_boot passes its own, smaller AIDW_TECH_STACK_BOOT_PROBE_TIMEOUT_
    SECONDS instead, since a tech-stack-stage startability check has a different (tighter, per-
    candidate, human-waiting-on-a-tab) budget than e2e's own multi-service boot.

    `ready`: a start-file step's readiness (appscan.launch: {url, status}). Its path is probed, on
    localhost as always (a dev server bound to localhost may not answer on 127.0.0.1), and a declared
    status must be the one answered; with none, any HTTP answer counts, as above.
    """
    limit = workflow_config.E2E_APP_READY_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    path = urllib.parse.urlsplit(str((ready or {}).get("url") or "")).path.rstrip("/")
    want = str((ready or {}).get("status") or "")
    for _ in range(max(1, limit // 3)):
        # A platform HTTP probe (R5): the platform's curl, -q first so no .curlrc is read.
        probe = await provider.exec_in_sandbox(
            thread_id,
            f"curl -q -s -o /dev/null -m 5 -w '%{{http_code}}' {shlex.quote(f'http://localhost:{port}{path}')} 2>/dev/null || true",
            runs_as="platform",
        )
        code = (probe.stdout or "").strip()
        if code == want if want else code not in ("", "000"):
            return True
        await asyncio.sleep(3)
    return False


async def probe_candidate_boot(
    provider: Any, thread_id: str, candidate: dict[str, Any], *, timeout_seconds: int,
    owner: str, repo: str, platform_env: dict[str, str] | None = None,
) -> tuple[bool, str | None]:
    """Bounded, ISOLATED real-boot probe for ONE app_discovery candidate: boot it alone, poll its
    own port for readiness, tear it down. Shares e2e_run_node's own boot/readiness/kill mechanism
    (_scanned_launch_command/_with_port_env/_boot_process/_wait_ready) rather than a second "start a
    process and poll a port" implementation; one blocking agent sweep before the boot and one as
    teardown (agent_sweep.sweep, which waits until every agent process is gone) so a `dotnet
    run`-style candidate can't leave a half-deleted output tree for the NEXT candidate/probe to race
    against, and the teardown always runs (try/finally) even if `_wait_ready` itself raises. The
    booted app's lifetime holds an agent slot, so no end-of-turn sweep kills it mid-probe.

    Used by preflight_nodes.probe_tech_stack_startability (the brownfield tech-stack stage's B2
    startability check, and its on-demand "recheck" action) -- imported lazily there, since
    e2e_nodes.py already imports FROM preflight_nodes at module load time (MANIFEST_PATH), so a
    top-level import back this way would be circular.

    `owner`/`repo` name the config list app_config.prepare_app_env writes into the env files before
    this boot (ordinary values and secrets; platform-owned identity names never from the list), and
    `platform_env` is the platform's own values, which win -- the caller's placeholder Entra config:
    many apps need a secret/config value (a connection string, an API key) just to bind their port,
    not only to serve authenticated requests later -- without
    this, a genuinely startable app whose boot path reads such a value would probe as permanently
    not-startable, and the "Recheck" action (whose own docstring names exactly this scenario) would
    re-probe with the same gap and never actually fix it. Deliberately still lighter than
    e2e_run_node's real boot otherwise: no GHCP launch-discovery turn, no cross-service env wiring
    (WEB_ORIGIN/API_BASE_URL), no fake IdP -- this only needs to answer "does this one
    candidate's OWN start_command bring up a process that opens its port," the static-vs-real gap
    app_discovery.py's own docstring names. Reuses E2E_APP_LOG_PATH and the app's launch files (not
    a separate set): this probe always runs and tears down well before e2e's own stage does, in the
    same one-container-per-session sandbox.

    Returns (started, reason, launch_command, port) -- reason is populated on failure only;
    launch_command/port are populated on SUCCESS only (Task 6 synergy: the caller, preflight_nodes.
    probe_tech_stack_startability, used to keep only the `started` bool and discard which exact,
    already port-bound command string actually worked -- this is that command, runnable as-is, and
    the port it was proven against, which e2e_nodes.py's own proven-launch cache needs alongside it
    since the command has a specific port baked in via `_with_port_env`).
    """
    name = str(candidate.get("name") or candidate.get("path") or "app")
    command = str(candidate.get("start_command") or "").strip()
    if not command:
        return False, f"no start command could be inferred for {name}", None, None

    # The same agent sweep e2e_run_node runs once per attempt -- cheap insurance against a PREVIOUS
    # probe attempt (this repo's first approval, or an earlier "recheck" click), or a dev server an
    # earlier turn left, holding this port if it was interrupted before its own teardown below ran.
    # A sweep that raised is this probe's failed attempt, never a crash of the stage that asked.
    try:
        await agent_sweep.sweep(provider, thread_id)
    except Exception as exc:  # noqa: BLE001 -- see comment
        logger.warning("startability probe: the agent sweep before booting %s failed for thread_id=%s", name, thread_id, exc_info=True)
        return False, f"{name} was not booted: the agent sweep before the boot failed ({exc})", None, None

    # Always written, empty or not: the launcher's app mode injects whatever the file holds, so an
    # earlier boot's env must never carry over into this one.
    await app_config.prepare_app_env(provider, thread_id, owner=owner, repo=repo, platform=platform_env)
    port = await _pick_free_port(provider, thread_id, int(candidate.get("port") or 0))
    launch_command = _with_port_env(_scanned_launch_command(candidate), port, str(candidate.get("runtime") or ""))
    try:
        async with agent_sweep.agent_slot(thread_id, "agent:app"):
            await _boot_process(provider, thread_id, launch_command, workflow_config.E2E_APP_LOG_PATH, "e2e-app")
            ready = await _wait_ready(provider, thread_id, port, timeout_seconds=timeout_seconds)
    finally:
        # ponytail: a same-thread double-click of "Recheck" (or a recheck racing tech-stack's own
        # first-time probe) can interleave two probes' shared launch/log path -- rare, human-paced,
        # and self-correcting on a re-click; a per-thread lock is more machinery than this edge case
        # warrants right now.
        # The teardown never masks _wait_ready's own exception or replaces the probe's answer: a
        # sweep that raised is logged (the next probe's own sweep, above, tries again).
        try:
            await agent_sweep.sweep(provider, thread_id)
        except Exception:  # noqa: BLE001 -- see comment
            logger.warning("startability probe: the teardown agent sweep failed for thread_id=%s", thread_id, exc_info=True)
        await _mask_collected_logs(provider, thread_id)
    if ready:
        return True, None, launch_command, port
    log_tail = await _boot_log_tail(
        provider, thread_id, workflow_config.E2E_APP_LOG_PATH,
        workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS,
    )
    return False, f"{name} never answered on port {port} within {timeout_seconds}s -- log tail:\n{log_tail}", None, None


async def e2e_run_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """One e2e attempt (_e2e_run_attempt), with the fake IdP's lifetime bounded by this frame
    (spec 2026-10-08 section 8). Every normal return already reaps the IdP in _finalize_run; this
    `finally` covers an exception anywhere between fake_idp.start and _finalize_run, which used to
    leave the IdP running into the next lap. On the normal path the pid file is already gone, so the
    extra exec is a no-op. `app_slot` is the attempt's agent slot for its booted apps: entered at
    the first boot, released by _finalize_run -- or here, on an exception."""
    thread_id = config["configurable"]["thread_id"]
    crashed = False
    try:
        async with contextlib.AsyncExitStack() as app_slot:
            return await _e2e_run_attempt(state, config, app_slot)
    except BaseException:
        crashed = True
        raise
    finally:
        if sandbox_registry.get(thread_id) is not None:
            provider = get_sandbox_provider()
            try:
                await _stop_fake_idp(provider, thread_id)
            except Exception:  # noqa: BLE001 -- never mask the attempt's own exception
                logger.warning("could not stop the fake IdP for %s", thread_id, exc_info=True)
            if crashed:
                # A mid-attempt exception skipped _finalize_run: the booted apps may still be
                # running (the slot is released by now, so the sweep isn't waiting on itself) and
                # their collected logs may still hold a secret.
                try:
                    await agent_sweep.sweep(provider, thread_id)
                except Exception:  # noqa: BLE001 -- never mask the attempt's own exception
                    logger.warning("e2e: the cleanup agent sweep failed for thread_id=%s", thread_id, exc_info=True)
                await _mask_collected_logs(provider, thread_id)


def _startable_candidates(candidates: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """(startable, app): the candidates with a start_command, one per directory, backend first; `app`
    is the one playwright drives (the UI candidate when there is one, else the single process)."""
    # Deduplicate by directory FIRST. app_discovery emits one candidate per marker file, so a single
    # Next.js app yields two records for apps/web (its package.json and its next.config.ts). Without
    # this, one copy became the primary app and its own duplicate was booted a second time as a
    # "supporting service", which then failed its readiness probe against the port the primary
    # already held -- reported as "the supporting app at apps/web never answered".
    startable: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for candidate in candidates:
        if not str(candidate.get("start_command") or "").strip():
            continue
        path = str(candidate.get("path") or ".")
        if path in seen_paths:
            continue
        seen_paths.add(path)
        startable.append(candidate)
    # BACKEND FIRST, then the UI app. A full-stack repo has two processes, and the previous code
    # booted only the first startable candidate -- for a generated monorepo that is the web app,
    # leaving the API down. Every screenshot then showed a UI whose fetch calls failed, which still
    # satisfied "screenshots exist" and shipped visual "evidence" of a working app that wasn't.
    # A dependency ordering, not a preference: the UI's first render may call the API.
    startable.sort(key=lambda a: 0 if _candidate_class(a) in ("api", "service", "azure_function") else 1)
    # The app to point playwright at is the UI one when there is one (that's what has routes to
    # screenshot); otherwise whatever single process exists.
    app = next((a for a in startable if _candidate_class(a) == "web"), None) or (
        startable[0] if startable else None
    )
    return startable, app


async def _hydrate_proven_launch(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], app: dict[str, Any], requested_port: int,
    *, from_file: bool = False,
) -> bool:
    """Task 6 (requirement 4): a FRESH e2e attempt (a rewind, a retry, a resumed run) starts the
    in-memory proven-launch cache cold every time, paying the discovery turn again even when the exact
    same command would still work -- hydrate it from a value proven OUTSIDE this attempt before
    falling through to a real discovery turn, same "prefer known, discover on miss" shape as
    requirement 1's test-command wiring. Two sources, most-proven first: tech-stack approval's
    own already-boot-proven candidate for THIS SPECIFIC selected `app` (brownfield only --
    probe_tech_stack_startability never runs for a greenfield repo -- and not if it already failed
    to boot earlier THIS attempt, see boot_evidence_exhausted), then this stage's own
    manifest-persisted proven-launch cache (an earlier e2e attempt THIS run, or a past run's, that
    got as far as `_cache_proven_launch`). Only when the in-memory cache is itself empty --
    a lap that already proved something THIS attempt always wins, unchanged.
    Returns whether the hydrated value came from boot evidence. Never with a start file (`from_file`): it
    names how every process starts, and a hydrated command would only stand in for the route report."""
    if from_file or not workflow_config.AIDW_E2E_REUSE_PROVEN_LAUNCH or e2e.get("proven_start_command"):
        return False
    boot_evidence_hint = (
        None if is_greenfield_repo(state) or e2e.get("boot_evidence_exhausted")
        else await _boot_evidence_start_command(provider, thread_id, str(app.get("path") or "."))
    )
    persisted_command = await read_toolchain_value(provider, thread_id, "start_command")
    hydrated = _resolve_cold_start_hint(boot_evidence_hint, persisted_command, requested_port)
    if hydrated is None:
        return False
    command, port = hydrated
    _cache_proven_launch(e2e, command, port, [], [])
    return boot_evidence_hint is not None and hydrated == boot_evidence_hint


async def _discover_launch(
    state: dict[str, Any], e2e: dict[str, Any], app: dict[str, Any], *, run_id: Any, thread_id: str, requested_port: int,
    from_file: bool = False,
) -> tuple[Any, int, str, bool]:
    """(launch, port, start_command, used_proven_launch). Skips the paid GHCP proving turn when a
    previous lap THIS stage attempt already proved a start_command/port pair boots and answers (see the
    cache write at `ready` in _e2e_run_attempt, and its clear on a stale-cache failure): retries then
    only re-pay the reboot, not the discovery. AIDW_E2E_REUSE_PROVEN_LAUNCH is the operator
    kill-switch; a falsy cached command (nothing proven yet this attempt, or e2e_gate_check_node's
    fresh-stage-entry reset just cleared it) always falls through to the real discovery turn,
    unchanged. A value hydrated from OUTSIDE this attempt takes the identical path from here on --
    boot it, curl it, and only trust it once that proof actually passes (`ready`); never skipped,
    same guarantee as a same-attempt cache hit."""
    used_proven_launch = _should_reuse_proven_launch(e2e)
    if used_proven_launch:
        launch = _synthesized_launch_from_cache(e2e, requested_port)
    else:
        # GHCP discovers AND proves the launch values (it actually starts the app, curls it, then
        # stops it) instead of Python trusting app_discovery's static guess -- the same wrong-root /
        # wrong-command failure family that broke every other stack-specific invocation. Python still
        # owns the launch itself: this app must outlive the GHCP turn, and a detached process started
        # inside a finished tool call has no defined lifetime.
        launch = await stack_runner.run_and_report(
            thread_id,
            stage_key="e2e-run",
            prompt_name="e2e_run",
            schema=AppLaunchReport,
            provider=state["provider"],
            run_id=run_id,
            # Session-poisoning fix: this node "re-runs against the SAME run_id" every e2e fix cycle
            # (see _e2e_run_attempt's own comment), so a static stage_key+role would
            # --resume the same growing session e2e_fix_node's own attempt-numbered key already avoids.
            # Same e2e["attempt"] counter, same reasoning.
            lap=e2e.get("attempt", 0),
            requested_port=str(requested_port),  # render_prompt substitutes strings only
            # Task 6 (requirement 5): app_discovery's deterministic scan already produced a static
            # start_command guess for this exact candidate -- a genuinely cold discovery turn (no
            # proven value at all yet, unlike the hydration branch above) used to omit it entirely
            # and tell the model to "work out how to start this repository's web app yourself" from
            # zero. Handed over as a labeled HINT, not a trusted answer -- e2e_run.md still requires
            # the model to prove it boots, same as always.
            scanned_start_command_hint=str(app.get("start_command") or "").strip() or "(none found)",
        )
    if launch.success and launch.start_command:
        port = int(launch.port or requested_port)
        start_command = launch.start_command
    else:
        # Fall back to the scan's own candidate rather than failing outright: a proven command is
        # better, but an unproven one is still better than not trying to boot at all.
        logger.warning("e2e: launch discovery failed (%s) -- falling back to scanned candidate", launch.error)
        port = requested_port
        # Same cd-injection the supporting services need: a scanned command is not root-runnable,
        # plus an explicit port so it cannot drift onto one the probe is not watching.
        start_command = _with_port_env(
            _scanned_launch_command(app), port, str(app.get("runtime") or "")
        )
    if from_file:
        # A start file boots every process: the turn's routes are what this attempt keeps, and the
        # primary process runs on the port chosen for it (the IdP's redirect URIs name it).
        port = requested_port
    return launch, port, start_command, used_proven_launch


async def _widened_routes(provider: Any, thread_id: str, launch: Any) -> list[str]:
    """The launch report's routes, widened with routes mined from the suite's own spec files."""
    routes = [r for r in (launch.routes or []) if str(r).startswith("/")] or ["/"]
    # Root-caused 2026-09-12: widen with routes mined from the suite's own spec files (see
    # _discover_routes_from_specs) -- AppLaunchReport.routes alone missed the poll-detail and
    # results pages in the real incident that motivated this, since the LLM launch-report step
    # never named them even though the suite's own tests visit both. Union, not replace: the
    # launch report can still name pages no spec happens to visit directly.
    for extra_route in await _discover_routes_from_specs(provider, thread_id):
        if extra_route not in routes:
            routes.append(extra_route)
    return routes


async def _start_test_idp(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], *, port: int, reserved_ports: set[int],
) -> tuple[dict[str, str], list[dict[str, Any]]] | None:
    """Fake Entra IdP (design spec 2026-10-04 §0), per _idp_mode on the run's posture and the
    server-held detected kind (T1): personas whenever the posture is enforce (an admin's enforce on
    a non-Entra app moves it to Entra, R36); fake values only for a non-enforced Entra app (which
    then never needs real Entra values -- sandbox_env.write_env_file keeps those out anyway);
    cannot_verify while no admin has decided an undecided posture. The platform's own process, so
    the agent sweep never stops it; booted BEFORE the env file (its overrides ride the same file
    the app + services source). No fallback: a run that cannot sign in cannot verify the app.
    Returns (idp_overrides, personas), or None when the attempt is over (`e2e` carries the failure)."""
    # lazy: graph imports this module
    from .graph import auth_kind as auth_kind_for_state
    from .graph import get_app_auth as _get_app_auth

    idp_overrides: dict[str, str] = {}
    personas: list[dict[str, Any]] = []
    kind = auth_kind_for_state(state)
    posture = _get_app_auth(state).get("posture")
    idp_mode = _idp_mode(posture, kind)
    if idp_mode == "unsupported":  # only a "blocked" posture (R36)
        error = (
            "this repository's sign-in posture is undecided -- no detection or repo-admin decision is on "
            "record -- so signed-in behaviour cannot be verified here. A repo admin decides it in "
            "Repository Settings; this is not something the e2e fixer should change."
        )
        e2e.update(
            status="failed", cannot_verify=True, total=0, passed=0, screenshots=[],
            failed_tests=[{"title": "identity provider", "error": error}],
        )
        return None
    if idp_mode in ("personas", "values"):
        # THE persona list (repo_test_users.effective_personas): the IdP's users and the wrapper's
        # E2E_PERSONAS are the same list, so a test tag can never name an account the IdP lacks. The
        # route-security prober's own accounts (R1) come from the role catalog alone, never from or
        # into this list: fake_idp adds them beside the personas.
        catalog_roles = list(_get_app_auth(state).get("roles") or [])
        effective = repo_test_users.effective_personas(list(state.get("test_users") or []), catalog_roles)
        idp_port = await _pick_free_port(provider, thread_id, reserved=reserved_ports)
        reserved_ports.add(idp_port)
        try:
            idp_overrides = await fake_idp.start(
                provider, thread_id, effective, idp_port, workflow_config.AIDW_FAKE_IDP_READY_TIMEOUT_SECONDS,
                roles=catalog_roles,
            )
        except Exception as exc:  # noqa: BLE001 -- any boot failure is the same verdict
            logger.warning("fake IdP boot failed for %s", thread_id, exc_info=True)
            e2e.update(
                status="failed", cannot_verify=True, total=0, passed=0, screenshots=[],
                failed_tests=[{
                    "title": "identity provider",
                    "error": "the local test identity provider did not start, so sign-in cannot be exercised "
                             "and this app cannot be verified -- a sandbox/platform fault the e2e fixer cannot "
                             "repair: " + truncate_middle(
                                 redaction.mask_known(str(exc), redaction.secrets_for(thread_id)),  # carries the IdP log
                                 workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS,
                                 workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS,
                             ),
                }],
            )
            return None  # _finalize_run's IdP pid-file kill reaps a half-started IdP
        e2e["idp_port"] = idp_port
        e2e["idp_url"] = idp_overrides.pop("E2E_IDP_URL")  # suite-only: never in the app's env file
        if idp_mode == "personas":
            personas = effective
        # Auth.js signs its own session cookie and must know its public origin -- platform values.
        auth_secret = secrets.token_urlsafe(32)
        redaction.register_secrets(thread_id, auth_secret)  # masked in every sink (R12)
        idp_overrides["AUTH_SECRET"] = auth_secret
        # Not the trust-store paths (reserved) nor AUTH_URL: the app's own origin is wiring ({origin:<process>}).
        e2e["platform_config"] = sorted(n for n in idp_overrides if not sandbox_env.is_reserved_env_name(n))
        idp_overrides["AUTH_URL"] = f"http://localhost:{port}"
    return idp_overrides, personas


async def _boot_supporting_services(
    provider: Any, thread_id: str, e2e: dict[str, Any], *,
    startable: list[dict[str, Any]], app: dict[str, Any], reserved_ports: set[int], requested_port: int,
) -> tuple[list[tuple[dict[str, Any], str]], list[tuple[dict[str, Any], int, str, str]]] | None:
    """Boot the SUPPORTING processes (an API/service the UI calls) before the app playwright drives.
    Their readiness is required, not best-effort: a UI screenshotted against a dead API renders
    error states or empty lists, and that image would still satisfy exit's "screenshots exist"
    check -- shipping visual evidence of an app that does not work. Failing here with the API's own
    log tail is strictly more useful than a green run with misleading pictures.
    Returns (booted_services, tiers) -- booted services in boot order as (candidate, url), so the env
    injection can match a discovered env-var name to the RIGHT service; and every process brought up,
    in the order each became ready, as (candidate, port, the exports in front of its command, the
    command it ran), which the production boot stops and boots again. None when a service never
    answered (`e2e` carries the failure)."""
    booted_services: list[tuple[dict[str, Any], str]] = []
    # Services that failed readiness on the first pass. NOT a failure yet: with no declared
    # dependency graph anywhere in app_discovery's candidates (they carry name/path/port/class and
    # nothing else), boot order among several APIs is arbitrary, so a service that needs a sibling
    # during startup can fail purely because that sibling had not been booted yet. Retried once
    # after every other service is up, which resolves any acyclic dependency chain without needing
    # to know the graph. Only a service still dead after that is a real failure.
    deferred: list[tuple[int, dict[str, Any], int, str]] = []
    tiers: list[tuple[dict[str, Any], int, str, str]] = []
    # The reverse of the api_env injection: tell the SERVICE where the UI is. Only the
    # forward direction existed, which is asymmetric in a way that bites -- a browser-side
    # framework needs the API's URL, but an API enforcing CORS needs the UI's ORIGIN, and
    # nothing supplied it. blazor-dotnet's template pins that origin to http://localhost:5150,
    # so the moment the web app landed on any other port every browser request was rejected by
    # CORS and the suite reported a working app as broken.
    #
    # A FIXED name, not discovery: `_api_env_names` greps JS/TS only, so it can never see what a
    # .cs file reads. `localhost`, not `127.0.0.1` -- a CORS origin is compared as a STRING
    # against the browser's Origin header, and the browser sends the host the page was loaded
    # from, which is what playwright navigates to.
    #
    # WEB_ORIGIN ONLY, deliberately. An earlier version also exported CORS_ALLOWED_ORIGINS, and
    # that is a common enough convention that a BROWNFIELD API may already read it -- plausibly
    # as a comma-separated list of several origins. Overwriting it with this single value would
    # silently break a working repo, which is a far worse failure than the greenfield problem
    # this exists to solve. WEB_ORIGIN is niche enough to be safe, and for the canned stacks
    # both ends are ours, so one name is sufficient.
    web_origin = f"http://localhost:{requested_port}"
    service_prefix = f"export WEB_ORIGIN={shlex.quote(web_origin)}; "
    for index, other in enumerate([a for a in startable if a is not app], start=1):
        other_log = f"agent-work/e2e-service-{index}.log"
        # An explicit, verified-free port for every service too -- otherwise a .NET API takes the
        # framework default (5000/5080) which may already be held, and drifts exactly as the web app
        # did. Probed unconditionally now: a supporting service we booted has an HTTP surface by
        # definition, since app_discovery only gives a start_command to something it can serve.
        other_port = await _pick_free_port(
            provider, thread_id, int(other.get("port") or 0), reserved_ports
        )
        reserved_ports.add(other_port)
        service_command = service_prefix + _with_port_env(
            _scanned_launch_command(other), other_port, str(other.get("runtime") or "")
        )
        await _boot_process(provider, thread_id, service_command, other_log, f"e2e-service-{index}")
        if await _wait_ready(provider, thread_id, other_port):
            booted_services.append((other, f"http://127.0.0.1:{other_port}"))
            tiers.append((other, other_port, service_prefix, service_command))
        else:
            logger.info(
                "e2e: service %s not ready yet on port %d -- deferring one retry until its siblings are up",
                other.get("name") or other.get("path"), other_port,
            )
            deferred.append((index, other, other_port, service_command))

    # Second pass for anything that lost the ordering race. Same command, same port -- the only
    # thing that changed is that every other service is now listening.
    for index, other, other_port, service_command in deferred:
        other_log = f"agent-work/e2e-service-{index}.log"
        await _boot_process(provider, thread_id, service_command, other_log, f"e2e-service-{index}")
        if await _wait_ready(provider, thread_id, other_port):
            logger.info(
                "e2e: service %s came up on the dependency-ordering retry",
                other.get("name") or other.get("path"),
            )
            booted_services.append((other, f"http://127.0.0.1:{other_port}"))
            tiers.append((other, other_port, service_prefix, service_command))
            continue
        log_tail = await _boot_log_tail(
            provider, thread_id, other_log,
            workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS,
        )
        e2e.update(
            status="failed", total=0, passed=0, screenshots=[],
            failed_tests=[{
                "title": f"{other.get('name') or other.get('path')} readiness", "kind": BOOT_FAILURE,
                "error": (
                    f"the {_candidate_class(other) or 'supporting'} app at {other.get('path')} never "
                    f"answered on port {other_port} within "
                    f"{workflow_config.E2E_APP_READY_TIMEOUT_SECONDS}s, even on a second attempt "
                    f"made after every other service was listening (so this is not a start-order "
                    f"problem), so the UI would be exercised against a dead backend -- log tail:\n{log_tail}"
                ),
            }],
        )
        return None
    return booted_services, tiers


def _api_env_prefix(
    api_env_names: list[str], booted_services: list[tuple[dict[str, Any], str]], service_urls: list[str],
) -> str:
    """The exports that point the UI at the API we actually started, or "". Without this the app keeps
    its baked-in default (a port nothing is listening on, since Python chose the API's port), every
    request fails, and the suite reports a healthy app as broken."""
    if not service_urls:
        return ""
    # export, not a prefix assignment -- see _with_port_env's comment: a `VAR=x cd .. && cmd`
    # prefix dies at the `&&` and the app never hears about the API's real port.
    api_env = "; ".join(
        f"export {name}={shlex.quote(_url_for_env_name(name, booted_services, service_urls[0]))}"
        for name in api_env_names
    )
    if not api_env:
        return ""
    logger.info("e2e: pointing app env at booted service: %s", api_env)
    return f"{api_env}; "


async def _record_app_boot_failure(
    provider: Any, thread_id: str, e2e: dict[str, Any], *,
    port: int, used_proven_launch: bool, hydrated_via_boot_evidence: bool, sess_row: dict[str, Any] | None,
) -> None:
    """The app never answered: clear a stale proven-launch cache (so the next lap re-discovers), read
    the boot log, surface a missing config key on the settings page, and record the failure."""
    cache_note = ""
    if used_proven_launch:
        # RULING: no same-lap retry against a fresh discovery turn -- port selection and the
        # supporting-services boot loop already baked in requested_port/WEB_ORIGIN
        # assumptions a same-lap swap would need to unwind. Instead, clear the stale cache so
        # the NEXT e2e_fix -> e2e_run lap redoes full discovery instead of retrying the same
        # bad command -- self-heals within one extra lap rather than looping forever.
        _clear_proven_launch(e2e)
        # Also forget the manifest-persisted value (Task 6): unlike the in-memory cache, that
        # key is not implicitly cold-started by a fresh attempt/lap, so a bad persisted command
        # would otherwise be re-hydrated and re-tried forever instead of self-healing here.
        # None on a value hydrated from boot_evidence too -- harmless (that key was never set
        # from this side), and a rare false failure here (a transient port/cold-start hiccup,
        # not a genuinely broken command) costs one extra discovery turn next time, the same
        # cost a same-attempt cache-clear already accepts.
        await persist_toolchain_value(provider, thread_id, "start_command", None)
        if hydrated_via_boot_evidence:
            # Bug fix (Task 6 review): boot_evidence itself has no self-invalidation -- it
            # lives in tech-stack.approved.json, a document this stage doesn't own, and
            # _resolve_cold_start_hint unconditionally prefers it whenever present. Without this
            # flag the NEXT lap's hydration would read the exact same (command, port) out of
            # boot_evidence again and retry it identically, up to E2E_MAX_FIX_CYCLES times,
            # never reaching real LLM discovery -- exactly the loop the brief's "only fall
            # through to discovery if the boot/curl check fails" line rules out.
            e2e["boot_evidence_exhausted"] = True
        # Told to the fix model below, not just logged: without this, "app never answered"
        # reads identically to a fresh-discovery boot failure and burns a real fix-cycle
        # (E2E_MAX_FIX_CYCLES is capped) diagnosing what may just be a stale cache that
        # self-corrects next lap via the fresh discovery the line above just triggered.
        cache_note = (
            " (this boot reused a cached launch command from an earlier lap; that cache has "
            "just been cleared, so the next attempt will re-discover the launch command fresh)"
        )
    log_tail = await _boot_log_tail(
        provider, thread_id, workflow_config.E2E_APP_LOG_PATH,
        workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS,
    )
    # Boot-error mop-up: a boot that died on a missing config value should surface that key on
    # the settings page, not just in the log. Best-effort; the failure text below still reaches
    # the fix loop either way.
    hint = ""
    # Never ask the user for a platform-owned identity value: write_env_file would throw it away.
    missing = [k for k in _config_keys_from_boot_error(log_tail)
               if not sandbox_env.is_platform_identity_env(sandbox_env.config_key_to_env(k))]
    if missing and sess_row is not None:
        try:
            await repo_test_config.merge_detected(sess_row["owner"], sess_row["repo"], missing, source="boot-error")
            hint = (f"\n\nMissing config detected: {', '.join(missing)} -- supply values at "
                    f"/settings/{sess_row['owner']}/{sess_row['repo']}, then retry.")
        except Exception:  # noqa: BLE001
            logger.warning("boot-error config mop-up failed for %s", thread_id, exc_info=True)
    # No config-store hold here (I5): the tech-stack probe holds a store-bound app at its first
    # approval, and an app recorded not startable never reaches this boot (e2e_gate_check skips it).
    e2e.update(
        status="failed", total=0, passed=0, screenshots=[],
        failed_tests=[{
            "title": "app readiness", "kind": BOOT_FAILURE,
            "error": f"app never answered on port {port} within {workflow_config.E2E_APP_READY_TIMEOUT_SECONDS}s{cache_note} -- log tail:\n{log_tail}{hint}",
        }],
    )


async def _run_suite(
    provider: Any, thread_id: str, e2e: dict[str, Any], *,
    config_dir: str, runner: str, port: int, personas: list[dict[str, Any]], routes: list[str],
    anonymous: list[str], config_set: Any,
) -> tuple[Any, set[str]]:
    """(suite_result, saved sessions): the repo's playwright suite, or (None, empty) when there is no
    suite -- the app is up and this stage's other job (visual evidence) is still owed, so the caller
    falls through to the screenshot pass with a zero-test result."""
    if not e2e.get("suite"):
        logger.info("e2e: no playwright suite found for thread_id=%s -- capturing screenshots only", thread_id)
        return None, set()
    command = _playwright_suite_command(config_dir, runner, port, personas, e2e.get("idp_url"), _login_path(routes, anonymous), config_set=config_set)
    # Without an explicit timeout_seconds this call inherits exec_in_sandbox's 30s
    # "fast-admin" default (SANDBOX_DOCKER_TIMEOUT_SECONDS) -- far shorter than this
    # suite's own in-container `timeout` above. Root-caused live (income-investor thread
    # f0fef8ba): when that 30s Python-side timeout fired, `docker exec` (no -i/-t) killed
    # only the local CLI client, not the process running inside the container -- the
    # suite kept running orphaned while this call returned early with returncode=-1 (never
    # 124, so the timeout-124 branch below never caught it either). The harvest that used
    # to follow then raced a suite that was often still genuinely writing screenshots,
    # which is what E2E_SCREENSHOT_HARVEST_SETTLE_SECONDS's sync+sleep band-aid was really
    # fighting -- and could never fully win, since the real remaining runtime was
    # unbounded relative to any fixed settle pause. Sized to comfortably clear the suite's
    # own timeout wrapper plus normal exec/spawn overhead. The idle reaper never stops the
    # sandbox under it: an exec in flight is activity for its whole run (local_docker).
    suite_result = await provider.exec_in_sandbox(
        thread_id, command,
        timeout_seconds=workflow_config.E2E_SUITE_TIMEOUT_SECONDS + workflow_config.SANDBOX_DOCKER_TIMEOUT_SECONDS,
        runs_as="agent",
    )
    saved = await _saved_sessions(provider, thread_id, [_auth_file(config_dir, p) for p in personas])
    return suite_result, saved


def _suite_infra_failure(e2e: dict[str, Any], suite_result: Any) -> bool:
    """True when the suite could not be judged (a missing browser binary escalates; a `timeout` kill
    is a fixable failure) and `e2e` now carries that verdict."""
    combined_output = ((suite_result.stdout or "") + (suite_result.stderr or "")) if suite_result else ""
    if "Executable doesn't exist" in combined_output:
        # Infra gap (browser binary missing -- almost always a @playwright/test version drift
        # between this repo's package.json and the sandbox's baked build; see
        # _alias_browsers_for_local_runner's own comment above). Not fixable by the LLM fixer, so
        # don't burn a fix cycle on it -- but per the no-sandbox (:1099) and app-secrets (:1237)
        # precedent, an unfixable infra gap must ESCALATE, never silently pass:
        # make_e2e_route_after_run() checks cannot_verify before failed_tests, so this always
        # reaches a human regardless of failed_tests' shape. This used to set status="skipped",
        # failed_tests=[] -- IDENTICAL, from the router's point of view, to a genuinely green run,
        # which is how a missing browser silently "passed" e2e. screenshots/skipped_reason are
        # explicitly cleared: this call runs after screens_dir was already wiped earlier in this
        # same invocation, and a same-run e2e redo otherwise carries the rest of `e2e` forward.
        e2e.update(
            status="failed",
            cannot_verify=True,
            failed_tests=[{
                "title": "e2e suite",
                "error": "playwright browser executable is missing in this environment -- almost "
                         "always means this repo's @playwright/test pin (package.json) no longer "
                         "matches the sandbox's baked build (manifest.json's "
                         "toolchain.playwright_version) -- this is an infra gap the e2e fixer "
                         "cannot repair; escalating instead of silently passing",
            }],
            screenshots=[],
            skipped_reason=None,
        )
        return True
    if suite_result and suite_result.returncode == 124:
        # `timeout` itself killed the suite -- a fixable failure (same class as an app that never
        # got ready), not something to parse a possibly-truncated report for.
        e2e.update(
            status="failed", total=0, passed=0, screenshots=[],
            failed_tests=[{"title": "e2e suite", "error": f"suite timed out after {workflow_config.E2E_SUITE_TIMEOUT_SECONDS}s"}],
        )
        return True
    return False


async def _parsed_report(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], *, app_env: Any, suite_result: Any,
) -> dict[str, Any]:
    """Read+parse the JSON report once: the screenshot harvest needs `parsed["screenshot_attachments"]`
    and `e2e.update(..., **parsed)` reuses the same dict instead of reading the file a second time."""
    raw_report = await repo_files.read_repo_file(provider, thread_id, E2E_REPORT_PATH)
    if raw_report:
        parsed = _parse_playwright_json(raw_report)
        # Spec Goal 8: a failing test whose every [config:NAME] is blank at THIS boot and read by the
        # app's code waits on config -- out of failed_tests (never a fix lap), listed by name.
        parsed["failed_tests"], e2e["config_waiting"] = await _waiting_failures(
            provider, thread_id, parsed["failed_tests"], app_env.blank,
        )
        # Live fix 9, the mirror image: a SKIPPED test whose every [config-unset:NAME] has a value at
        # THIS boot (what E2E_CONFIG_SET carried) and is read by the app's code is not applicable --
        # out of failed_tests too.
        parsed["failed_tests"], e2e["config_not_applicable"] = await _not_applicable_failures(
            provider, thread_id, parsed["failed_tests"], app_env.configured,
        )
        # Captured into state from the path this attempt wrote (cleared before the suite ran) and
        # stamped like the auth probe: the Eval layer's only browser evidence (spec 2026-10-08 §6.1).
        # A waiting test reads "waiting" there, a not-applicable one "not_applicable": ac_eval never
        # reclassifies a browser test.
        from .report_gate_nodes import report_lap  # local: report_gate_nodes' imports reach back here

        e2e["browser_outcomes"] = {
            "run_id": state.get("run_id"), "lap": report_lap(state), "commit": e2e.get("commit"),
            "outcomes": _classified_outcomes(test_results.playwright_outcomes(raw_report), e2e["config_waiting"], e2e["config_not_applicable"]),
        }
        return parsed
    if not e2e.get("suite"):
        # No suite existed to run; the boot+screenshot pass IS the whole stage here. Zero tests is
        # the truth, not a crash, and must not be reported as a failure.
        return {"passed": 0, "total": 0, "failed_tests": []}
    # The reporter never wrote a file at all (suite crashed before it could) -- NEVER read
    # this as "0 tests, all passed": that would let the very failures this stage exists to
    # catch skip straight past the fix/escalate loop.
    return {
        "passed": 0, "total": 0,
        "failed_tests": [{"title": "e2e report", "error": f"{E2E_REPORT_PATH} was not written (suite exit code {suite_result.returncode})"}],
    }


async def _flag_blank_screenshots(
    provider: Any, thread_id: str, e2e: dict[str, Any], screenshots: list[str], waiting_shots: set[str],
) -> None:
    """Sizes every capture and lands degenerate_screenshots (too small to show a rendered page; a test
    waiting on config never counts) and same_size_screenshots (informational) on `e2e`, logging each kind
    found."""
    # Size every capture, then flag the ones that show nothing. Kept (they are honest evidence of a
    # blank page) but labelled, so five identical blanks stop reading as five pieces of proof. A test
    # waiting on config (spec Goal 8) may have skipped before rendering: its capture never gates.
    sizes: dict[str, int] = {}
    for path in screenshots:
        stat = await provider.exec_in_sandbox(thread_id, f"stat -c %s {shlex.quote(path)} 2>/dev/null", runs_as="agent:verify")
        try:
            sizes[path] = int((stat.stdout or "0").strip())
        except ValueError:
            continue
    blank = degenerate_screenshots({p: n for p, n in sizes.items() if p not in waiting_shots})
    e2e["degenerate_screenshots"] = blank
    if blank:
        logger.warning(
            "e2e: %d/%d screenshots are too small to contain a rendered page for thread_id=%s",
            len(blank), len(screenshots), thread_id,
        )
    identical = same_size_screenshots(sizes)
    e2e["same_size_screenshots"] = identical
    if identical:
        # Informational only -- see degenerate_screenshots for why this must not gate.
        logger.info(
            "e2e: %d screenshots share an exact byte size for thread_id=%s (often coincidental "
            "PNG compression of a similar layout, not a stuck page)",
            len(identical), thread_id,
        )


async def _harvest_screenshots(
    provider: Any, thread_id: str, e2e: dict[str, Any], *,
    parsed: dict[str, Any], screens_dir: str, routes: list[str], port: int, runner: str,
    route_states: dict[str, tuple[str | None, dict[str, Any] | None]],
) -> dict[str, Any]:
    """Copy the suite's own screenshots, take one per route, size and label the blank ones; lands
    screenshots/routes/screenshot_commit/degenerate_screenshots/same_size_screenshots on `e2e`.
    Returns the tests excused from this lap's verdict (waiting on config, or not applicable)."""
    # Screenshot harvest. Filenames derive from repo-controlled test titles -- a real shell
    # metacharacter injection risk -- so paths are never re-interpolated into another sh -c
    # string; each is individually shlex-quoted from Python, and the mkdir + all cp commands are
    # sent as one batched multi-line script.
    #
    # Sourced from the JSON report's own attachment paths, not a `find` over test-results/: this
    # pipeline used to `find` the directory right after the suite exited, which non-deterministically
    # undercounted PNGs (root-caused live on income-investor thread f0fef8ba as the suite exec above
    # racing an orphaned, still-running suite process -- see that call's own comment; a `sync` +
    # settle-sleep band-aid here helped but could never fully close a gap whose real cause was "the
    # suite hadn't actually finished yet"). Every path in `screenshot_attachments` is authoritative
    # by construction: Playwright's JSON reporter only records an attachment after the `screenshot:
    # "on"` fixture's own write has been awaited, so there is nothing left to wait or settle for here.
    attachments = (parsed.pop("screenshot_attachments", None) or [])[:workflow_config.E2E_SCREENSHOT_COPY_MAX_FILES]
    found = [(a["title"], a["path"]) for a in attachments]
    script = _build_screenshot_copy_script(screens_dir, found)
    screenshots = [f"{screens_dir}/{suite_screenshot_name(i, title)}" for i, (title, _path) in enumerate(found, start=1)]
    # The tests excused from this lap's verdict: waiting on config, or not applicable while set (live fix 9).
    excused = {**e2e["config_waiting"], **e2e["config_not_applicable"]}
    waiting_shots = _waiting_shots(found, screenshots, excused)
    # As the agent: its own report's paths, copied inside its own tree (R5: never a platform write).
    await provider.exec_in_sandbox(thread_id, script, runs_as="agent")

    # Per-route screenshots, ALWAYS taken (not just as a fallback). Two reasons: playwright's
    # default screenshot config is only-on-failure, so a green suite harvests nothing; and a suite's
    # own images show whatever state its assertions left behind, whereas the human reviewing exit.md
    # wants a plain picture of each screen the app serves. Named after the route so the report can
    # label them, which is what makes "list of screens created" possible at all.
    shot_cmd = "npx playwright screenshot" if runner == "local" else "playwright screenshot"
    for index, route in enumerate(routes[:workflow_config.E2E_ROUTES_MAX], start=1):
        dest = f"{screens_dir}/{index:03d}-{_route_slug(route)}.png"
        if await _screenshot_route(
            provider, thread_id, shot_cmd=shot_cmd, port=port, route=route, dest=dest,
            session=_audit_session(thread_id, "screen", route, route_states),
        ):
            screenshots.append(dest)
    e2e["screenshots"] = screenshots
    e2e["routes"] = routes

    # Which commit these images actually depict. Stages that run AFTER e2e can still change UI source
    # -- the conformance audit's fix pass does exactly that -- and the screenshots are then evidence
    # of a tree that no longer exists. The audit caught this itself and filed it as a divergence
    # ("provided screenshot artifact still shows pre-fix UI"), so the exit report now says which
    # commit the visual evidence belongs to instead of implying it is current.
    head = await provider.exec_in_sandbox(thread_id, "git rev-parse --short HEAD 2>/dev/null || true", runs_as="platform")
    e2e["screenshot_commit"] = (head.stdout or "").strip() or None

    await _flag_blank_screenshots(provider, thread_id, e2e, screenshots, waiting_shots)
    return excused


def _append_failures(e2e: dict[str, Any], entries: list[dict[str, str]]) -> None:
    """Append fix items to e2e["failed_tests"] and mark the lap failed (no-op for an empty list)."""
    if not entries:
        return
    failures = list(e2e.get("failed_tests") or [])
    failures.extend(entries)
    e2e["failed_tests"] = failures
    e2e["status"] = "failed"


def _record_wireframe_coverage(e2e: dict[str, Any], coverage: dict[str, Any] | None) -> None:
    """Wireframe-coverage gate: every screen the approved plan wireframed must have at least one
    landed e2e screenshot proving it, AND at least one executed test proving it, matched by AC id
    (see match_wireframe_coverage's own docstring for why route/slug matching was tried and
    dropped, and why these are two independent checks). None means there was nothing to check (no
    wireframes, or the plan file was unreadable) -- fail-open, not a pass/fail signal of its own."""
    cov = coverage or {}
    missing_wireframes = cov.get("missing") or []
    _append_failures(e2e, [{
        "title": f"wireframe coverage: {wf['screen']}",
        "error": (
            f"The approved plan's {wf['screen']!r} wireframe cites "
            f"{', '.join(wf['ac_ids']) or '(no ac_ids)'}, but no landed e2e screenshot "
            "carries any of those AC ids -- this screen has zero visual proof it was built "
            "and exercised through the real running app (a unit/component test proves the "
            "component in isolation, never that it's reachable through actual routing). Add "
            "or extend a Playwright spec under tests/e2e/ that navigates to this screen and "
            f"asserts something visible on it, with one of {wf['ac_ids']} embedded in the "
            "test title in this pipeline's US-####.# convention -- screenshot: 'on' then "
            "captures it automatically, pass or fail."
        ),
    } for wf in missing_wireframes])

    # Independent of missing_wireframes above (2026-09-24): a landed screenshot alone doesn't prove
    # a real EXECUTED test claims this screen's AC id -- a screenshot's own AC id is scraped from
    # Playwright's result-dir naming, a weaker signal than the test report's own structured
    # title-attribution. This catches the case where a test ran and failed to attach a screenshot
    # (an infra gap, not "no test exists" -- a different fix than missing_wireframes' own message).
    missing_tests = cov.get("missing_tests") or []
    _append_failures(e2e, [{
        "title": f"wireframe test coverage: {wf['screen']}",
        "error": (
            f"The approved plan's {wf['screen']!r} wireframe cites "
            f"{', '.join(wf['ac_ids']) or '(no ac_ids)'}, but no EXECUTED e2e test's title "
            "embeds any of those AC ids -- a landed screenshot alone doesn't prove a real "
            "test exercised this screen. Add a Playwright test under tests/e2e/ whose title "
            f"embeds one of {wf['ac_ids']} in this pipeline's US-####.# convention."
        ),
    } for wf in missing_tests])

    # Reverse direction (2026-09-24, promoted from advisory to a gate, scoped to ui_related AC ids
    # only -- see check_wireframe_coverage's own docstring for why the unscoped version would be a
    # false-positive risk): a ui_related AC id a landed e2e screenshot proves, that no wireframe in
    # the approved plan cites at all.
    unwireframed_ac_ids = cov.get("unwireframed_ac_ids") or []
    if unwireframed_ac_ids:
        _append_failures(e2e, [{
            "title": "wireframe coverage: unwireframed AC id(s)",
            "error": (
                f"A landed e2e screenshot's title embeds {', '.join(unwireframed_ac_ids)}, marked "
                "ui_related in the approved Specification, but no wireframe in the approved plan "
                "cites any of them -- either the test title has the wrong AC id (fix the title to "
                "reference the correct, wireframed criterion), or this is genuine UI work the plan "
                "never documented. The plan is already approved and out of this stage's write "
                "scope, so if the title is correct this cannot be resolved here; after the fix "
                "budget is exhausted this run escalates to a human, the same fallback every other "
                "unresolvable e2e failure already uses."
            ),
        }])

    # None (not []) when there was nothing to check at all (no wireframes, or plan unreadable) --
    # the exit report needs to tell "6/6 verified" apart from "not applicable, no UI work planned".
    e2e["wireframe_coverage_missing"] = coverage.get("missing") if coverage is not None else None
    e2e["wireframe_test_coverage_missing"] = coverage.get("missing_tests") if coverage is not None else None
    e2e["wireframe_coverage_total"] = coverage.get("total") if coverage is not None else None
    e2e["unwireframed_screens"] = cov.get("unwireframed_ac_ids") or []


def _spec_violation_entries(violations: dict[str, list[str]], title: str, describe: Any) -> list[dict[str, str]]:
    """One fix item per spec file: `describe(count, named)` renders the error text."""
    entries = []
    for violation_path, snippets in sorted(violations.items()):
        named = "; ".join(snippets[:3]) + (f"; and {len(snippets) - 3} more" if len(snippets) > 3 else "")
        entries.append({"title": f"{title}: {violation_path}", "error": describe(len(snippets), named)})
    return entries


async def _record_spec_conventions(provider: Any, thread_id: str, e2e: dict[str, Any]) -> None:
    """The suite's own spec files, checked here too (e2e-fix edits these SAME files directly):
    data-testid-only locators and the waitForNavigation()/networkidle anti-pattern."""
    # data-testid-only locator convention (2026-09-21, income-investor run c1458b23): checked here
    # too, not just at ac-to-tests/minimal-code-to-green -- e2e-fix edits these SAME spec files
    # directly, and a violation introduced there (or left over from an earlier stage) would
    # otherwise never be caught until a human read the suite by hand. See
    # test_quality_checks.non_testid_locators' own docstring for the live incident this exists for
    # (a bare `input`/`getByRole` locator silently matching a Next.js Server Action's own hidden
    # field instead of the real one).
    from .gates.ac_coverage_gate import _TEST_FILE_LISTING
    from .gates.test_quality_checks import flaky_navigation_waits, non_testid_locators

    listing = await provider.exec_in_sandbox(thread_id, f"({_TEST_FILE_LISTING}) | head -60 || true", runs_as="platform")
    spec_paths =[line.strip() for line in (listing.stdout or "").splitlines() if line.strip()]
    spec_files: dict[str, str] = {}
    for spec_path in spec_paths:
        spec_contents = await repo_files.read_repo_file(provider, thread_id, spec_path)
        if spec_contents is not None:
            spec_files[spec_path] = spec_contents
    testid_violations = non_testid_locators(spec_files)
    _append_failures(e2e, _spec_violation_entries(testid_violations, "non-testid locator", lambda count, named: (
        f"{count} locator call(s) in this e2e spec query by role/text/label/tag "
        f"instead of data-testid: {named} -- a generic locator can silently match a "
        "framework-injected element instead of the real one (a Next.js Server Action's "
        "own hidden <input type=\"hidden\" name=\"$ACTION_ID_...\"> is the live incident "
        "this rule exists for). Add a data-testid to the real element and locate it "
        "with page.getByTestId('...') instead."
    )))
    e2e["testid_violations"] = testid_violations

    # waitForNavigation()/networkidle anti-pattern (2026-09-23, income-investor commit fd6c91a,
    # thread f0fef8ba): checked here too, same reasoning as the testid convention just above --
    # e2e-fix edits these SAME spec files directly, and this is exactly where the live incident
    # happened (a shared signIn() helper's race regressed the whole suite from 67/74 to 30/75
    # passing). See test_quality_checks.flaky_navigation_waits' own docstring.
    nav_wait_violations = flaky_navigation_waits(spec_files)
    _append_failures(e2e, _spec_violation_entries(nav_wait_violations, "flaky navigation wait", lambda count, named: (
        f"{count} wait(s) in this e2e spec use waitForNavigation() or a "
        f"networkidle wait condition: {named} -- waitForNavigation() can resolve on "
        "the wrong hop of a multi-hop redirect and networkidle is not guaranteed to "
        "ever fire (a shared signIn() helper racing an auth redirect this exact way "
        "regressed a whole e2e suite from 67/74 to 30/75 passing). Replace with a "
        "locator-based assertion, e.g. expect(page.getByTestId('...')).toBeVisible(), "
        "which auto-retries regardless of how many redirects happen first."
    )))
    e2e["nav_wait_violations"] = nav_wait_violations


def _exempt_protected_captures(e2e: dict[str, Any], routes: list[str], auth_check: dict[str, Any]) -> None:
    """Drops from degenerate_screenshots the captures of routes the probe (e2e["auth_check"]) verified
    protected, and of the auth plumbing, by exact file name: they legitimately show the IdP/login page. appscan
    names each probed page by its concrete path (a parameter filled, the query dropped), so a route and a verdict
    are compared on that same form (appscan.routes.concrete_paths), on both sides."""
    protected_routes = {
        page
        for v in auth_check.get("verdicts") or []
        if v.get("verdict") == "protected"
        for page in appscan_routes.concrete_paths(str(v.get("route")))
    }
    exempt_names = {
        f"{index:03d}-{_route_slug(route)}.png"
        for index, route in enumerate(routes[:workflow_config.E2E_ROUTES_MAX], start=1)
        if route_model.is_plumbing(route) or any(p in protected_routes for p in appscan_routes.concrete_paths(route))
    }
    if exempt_names and e2e.get("degenerate_screenshots"):
        e2e["degenerate_screenshots"] = [
            p for p in e2e["degenerate_screenshots"]
            if str(p).rsplit("/", 1)[-1] not in exempt_names
        ]


async def _run_auth_gate(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], *,
    port: int, routes: list[str], launch: Any, anonymous: list[str], idp_overrides: dict[str, str],
) -> None:
    """Authentication enforcement gate (appscan's signed-out probe, _signed_out_probe) -- while the app is
    still up, probing with no credential (tests sign in only through the IdP), trusting the run's merged CA
    bundle. Deliberately NOT fail-open: an unauthenticated 200 on a protected route is a verified defect that
    joins failed_tests and feeds the same fix loop (not in YOLO, which runs no auth fix laps: R104 --
    exit criterion 7 still judges the probe)."""
    auth_check = await _signed_out_probe(
        provider, thread_id, state, e2e, port=port, routes=routes, launch=launch, anonymous=anonymous,
        idp_overrides=idp_overrides,
    )
    if auth_check.get("probe_error"):  # it could not run -- recorded, criterion 7 not measured
        return
    # Routes VERIFIED protected legitimately screenshot as the IdP/login page -- often a tiny
    # PNG. Exempt exactly those captures from the blank-screenshot blocker (never from
    # reporting). Exact filenames, not slug substrings: a protected /new must not exempt
    # 002-expenses-new.png for an unprotected /expenses/new. The auth plumbing (/signin, ...) is
    # never probed (D12) but renders the IdP page by design, so its captures are exempt too.
    _exempt_protected_captures(e2e, routes, auth_check)
    if not auth_check.get("passed") and _auth_violation_blocks(state):
        _append_failures(e2e, [{"title": "authentication enforcement", "error": str(auth_check.get("feedback") or "")}])
    elif not auth_check.get("passed"):
        # R39/R104 (spec T4, metrics spec D3): YOLO runs no auth fix laps. The probe stays on
        # e2e.auth_check and exit criterion 7 judges it as in every mode. R60: "violations found"
        # only when a route answered signed out.
        violated = any(v.get("verdict") == "violation" for v in auth_check.get("verdicts") or [])
        logger.warning("e2e auth gate (YOLO, no fix laps): access control %s: %s",
                       "violations found" if violated else "not verified", auth_check.get("feedback"))
    else:
        logger.info("e2e auth gate: %s", auth_check.get("feedback"))


async def _record_failure_page_state(
    provider: Any, thread_id: str, e2e: dict[str, Any], *,
    port: int, routes: list[str], route_states: dict[str, tuple[str | None, dict[str, Any] | None]],
) -> None:
    """On failure, probe the app and attach what the BROWSER saw. Without this the fix node reads
    "element(s) not found" and starts guessing, while the page itself is displaying the cause --
    the live example being a Next.js overlay saying "Missing <html> and <body> tags in the root
    layout", visible in a screenshot and in no text anywhere. Also probed when the suite passed but
    every capture looks blank, which is the same blindness wearing a green hat."""
    state_line = summarise_page_state(
        routes[0], await _capture_page_state(
            provider, thread_id, port, routes[0], _audit_session(thread_id, "probe", routes[0], route_states)[0])
    )
    logger.info("e2e page state: %s", state_line)
    e2e["page_state"] = state_line
    failures = list(e2e.get("failed_tests") or [])
    failures.append({"title": "page state at failure", "error": state_line})
    # Name the blank captures as their own fixable item, on EVERY failing lap -- not only when
    # the suite otherwise passed. A suite-level failure used to hide them completely: the fix
    # node saw the failing assertions and the page state, and nothing telling it which tests
    # produced an empty photo, so it repaired the assertions lap after lap while the blank
    # screenshot that gates the stage stayed exactly as it was (observed live: US-0006.1 was
    # still byte-identical after a 32-minute fix lap took the suite from 8/16 to 15/16).
    #
    # A suite-captured screenshot is blank because THAT test never waited for anything to
    # render -- which usually means it only asserts absence, and would pass against a broken
    # app. So the guidance is the fix, not a description of the symptom.
    blank = e2e.get("degenerate_screenshots") or []
    if blank:
        named = ", ".join(
            str(p).rsplit("/", 1)[-1] for p in blank[:workflow_config.E2E_BLANK_SCREENSHOTS_PREVIEW_MAX]
        ) + (
            f", and {len(blank) - workflow_config.E2E_BLANK_SCREENSHOTS_PREVIEW_MAX} more"
            if len(blank) > workflow_config.E2E_BLANK_SCREENSHOTS_PREVIEW_MAX else ""
        )
        failures.append({
            "title": "blank screenshots",
            "error": (
                f"{len(blank)} screenshot(s) captured an unrendered page: {named}. A suite "
                "screenshot is named after the test that produced it. Such a test asserted "
                "nothing that required the page to render -- typically only absence checks "
                "(toHaveCount(0), .not.*), which pass just as well against a blank screen or a "
                "completely broken app. Fix the NAMED test by asserting something present "
                "first (e.g. `await expect(page.getByTestId('...')).toBeVisible()`) before any "
                "absence assertion, so the capture depicts the real UI. A test that only calls "
                "HTTP and shows no screen takes the `request` fixture instead of `page` (not "
                "`page.request`): then no page exists to capture. This gates the stage "
                "even when every test passes."
            ),
        })
    e2e["failed_tests"] = failures
    if e2e.get("degenerate_screenshots") and e2e["status"] != "failed":
        # A green suite whose screenshots are all blank is not evidence of a working UI.
        e2e["skipped_reason"] = (
            f"{len(e2e['degenerate_screenshots'])} screenshot(s) are too small to contain a "
            f"rendered page -- {state_line}"
        )


async def _boot_primary_app(
    provider: Any, thread_id: str, e2e: dict[str, Any], *,
    start_command: str, base_start_command: str, port: int, routes: list[str], launch: Any, used_proven_launch: bool,
) -> bool:
    """Boot the app playwright drives and wait for it; a fresh proof earns the proven-launch cache."""
    await _boot_process(provider, thread_id, start_command, workflow_config.E2E_APP_LOG_PATH, "e2e-app")
    ready = await _wait_ready(provider, thread_id, port)

    if ready and not used_proven_launch:
        # A live boot + readiness check just empirically proved this start_command/port pair
        # works -- whether it came from a fresh GHCP proving turn or the scanned-candidate
        # fallback, either way it earns the cache. `routes` is the widened list (spec-mined
        # routes unioned in), not the raw `launch.routes`, so a cache-hit lap restores the
        # same targeting a fresh discovery lap would have produced. `base_start_command`, NOT
        # `start_command`: the latter is decorated with THIS LAP's own api_env prefix by now,
        # and caching that would replay a stale service-url export ahead of a
        # future lap's freshly-prefixed one (see the comment where base_start_command is captured).
        _cache_proven_launch(e2e, base_start_command, port, routes, list(launch.api_routes or []))
        # Task 6 (requirement 4): persist into manifest.json's shared `toolchain` section the
        # moment the in-memory cache above fires, so a FUTURE cold attempt (this run's own next
        # e2e lap after a rewind, or a resumed run) can hydrate from it too, not just a later lap
        # of THIS same attempt (see _hydrate_proven_launch).
        await persist_toolchain_value(provider, thread_id, "start_command", base_start_command)
    return ready


async def _attempt_start_file(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any],
) -> tuple[dict[str, Any] | None, str]:
    """This attempt's start file (appscan Step 5): the repository's appscan.json, read fresh every attempt (a
    boot-failure fix lap may have changed it); else a draft (start_file.draft: the stack's sample, else the
    development commands app_discovery found with the production recipes), written once its boot proves it
    (_boot_from_start_file). Returns (file, ""); (None, why) when the repository's own file cannot be used, which
    is this attempt's "app startup" failure; (None, "") when nothing can start (the candidates path reports it)."""
    app_file, why = await start_file.read(provider, thread_id)
    e2e["start_file_drafted"] = False
    stack_id = ((state.get("stages") or {}).get("tech-stack", {}).get("approved_content") or {}).get("catalog_stack")
    if app_file is not None:
        # A file no person wrote (the agent's, a draft, an earlier run's) boots the way the app ships or not at all;
        # processes a person committed are theirs (start_file.person_authored, production_gap).
        if not await start_file.person_authored(provider, thread_id, app_file):
            why = start_file.production_gap(app_file, e2e.get("app_candidates") or [], stack_id)
        return (None, f"the start file {start_file.PATH} cannot be used: {why}") if why else (app_file, "")
    if why != "absent":
        return None, f"the start file {start_file.PATH} cannot be used: {why}"
    drafted = start_file.draft(e2e.get("app_candidates") or [], await _api_env_names(provider, thread_id), stack_id)
    e2e["start_file_drafted"] = drafted is not None
    return drafted, ""


def _attempt_apps(
    e2e: dict[str, Any], app_file: dict[str, Any] | None, file_error: str,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """(startable, app) for this attempt. With a start file: its primary process alone, as the app the suite drives
    (the file wires its own processes: no supporting-service discovery, no API env names). A file that cannot be
    used: none (the attempt fails "app startup"). Otherwise app_discovery's candidates (_startable_candidates)."""
    if file_error:
        return [], None
    if app_file is None:
        return _startable_candidates(e2e.get("app_candidates") or [])
    name = start_file.primary(app_file)
    process = app_file["processes"][name]
    app = {"name": name, "path": process["cwd"], "likely_class": "web" if process["tier"] == "ui" else "api"}
    return [app], app


async def _boot_development(
    provider: Any, thread_id: str, e2e: dict[str, Any], app_slot: contextlib.AsyncExitStack, *,
    app_file: dict[str, Any] | None, startable: list[dict[str, Any]], app: dict[str, Any], reserved_ports: set[int],
    requested_port: int, port: int, start_command: str, base_start_command: str, routes: list[str], launch: Any,
    used_proven_launch: bool, hydrated_via_boot_evidence: bool, sess_row: dict[str, Any] | None, api_env_names: list[str],
) -> list[dict[str, Any]] | None:
    """The development boot, every process up and answering: from the start file (_boot_from_start_file), else the
    discovered supporting services then the primary app. Returns the production boot's plan on the same ports, or
    None when a process never answered (`e2e` carries the failure)."""
    # From the first boot until _finalize_run, this attempt's apps are agent work in flight: the
    # slot keeps any end-of-turn sweep off them (it waits for the slot), and _finalize_run's own
    # sweep, after releasing it, is what stops them.
    await app_slot.enter_async_context(agent_sweep.agent_slot(thread_id, "agent:app"))
    if app_file is not None:
        plan = await _boot_from_start_file(
            provider, thread_id, e2e, app_file, port=port, reserved_ports=reserved_ports, sess_row=sess_row,
        )
        if plan is not None and not used_proven_launch:
            # The route report is what a later lap reuses; the file, not this marker, says how it starts.
            _cache_proven_launch(e2e, start_file.PATH, port, routes, list(launch.api_routes or []))
        return plan

    booted = await _boot_supporting_services(
        provider, thread_id, e2e, startable=startable, app=app, reserved_ports=reserved_ports, requested_port=requested_port,
    )
    if booted is None:
        return None
    booted_services, tiers = booted
    # Boot order is no longer meaningful after the retry pass, but url ORDER still is: service_urls
    # keeps the single-service fallback below pointing at the one service a repo actually has.
    service_urls = [url for _candidate, url in booted_services]
    # Persisted for the auth gate below (API probes go to the service that owns them -- a Blazor
    # UI port would 404 every /api/* probe, a false pass) and for the exit report.
    e2e["service_urls"] = service_urls

    api_prefix = _api_env_prefix(api_env_names, booted_services, service_urls)
    start_command = f"{api_prefix}{start_command}"
    ready = await _boot_primary_app(
        provider, thread_id, e2e, start_command=start_command, base_start_command=base_start_command, port=port,
        routes=routes, launch=launch, used_proven_launch=used_proven_launch,
    )
    if not ready:
        await _record_app_boot_failure(
            provider, thread_id, e2e, port=port, used_proven_launch=used_proven_launch,
            hydrated_via_boot_evidence=hydrated_via_boot_evidence, sess_row=sess_row,
        )
        return None
    tiers.append((app, port, api_prefix, start_command))
    return _production_plan(tiers)


async def _boot_from_start_file(
    provider: Any, thread_id: str, e2e: dict[str, Any], app_file: dict[str, Any], *,
    port: int, reserved_ports: set[int], sess_row: dict[str, Any] | None,
) -> list[dict[str, Any]] | None:
    """Every process of the start file booted for development in its dependency order (start_file.steps), each on
    a verified-free port -- the primary on `port`, the one AUTH_URL and the IdP's redirect URIs name -- with the
    development switches set last (start_file.dev_command), and waited for at its `ready` path and status. The
    file's own env wires the processes ({url:x}, {origin:x}). A drafted file is written once every process
    answered. Returns the production plan on the same ports (_start_file_plan), or None when a process never
    answered: the primary's failure is "app readiness" (_record_app_boot_failure), another's "<name> readiness"."""
    primary = start_file.primary(app_file)
    ports = {primary: port}
    for name in app_file["processes"]:
        if name != primary:
            ports[name] = await _pick_free_port(provider, thread_id, 0, reserved_ports)
            reserved_ports.add(ports[name])
    steps = start_file.steps(app_file, "dev", ports, PROD_OUT_ROOT)
    # For the auth gate (API probes go to the process that owns them) and the exit report.
    e2e["service_urls"] = [s["url"] for s in steps if s["name"] != primary]
    head, tail = workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS
    for index, step in enumerate(steps, start=1):
        is_primary = step["name"] == primary
        log = workflow_config.E2E_APP_LOG_PATH if is_primary else f"agent-work/e2e-service-{index}.log"
        await _boot_process(provider, thread_id, start_file.dev_command(step, _DEBUG_BOOT_ENV), log,
                            "e2e-app" if is_primary else f"e2e-service-{index}")
        if await _wait_ready(provider, thread_id, step["port"], ready=step["ready"]):
            continue
        if is_primary:
            await _record_app_boot_failure(provider, thread_id, e2e, port=step["port"], used_proven_launch=False,
                                           hydrated_via_boot_evidence=False, sess_row=sess_row)
            return None
        log_tail = await _boot_log_tail(provider, thread_id, log, head, tail)
        e2e.update(status="failed", total=0, passed=0, screenshots=[], failed_tests=[{
            "title": f"{step['name']} readiness", "kind": BOOT_FAILURE,
            "error": (f"the {step['tier']} process {step['name']} of {start_file.PATH} ({step['cwd']}) never answered "
                      f"at {step['ready']['url']} within {workflow_config.E2E_APP_READY_TIMEOUT_SECONDS}s, so the app "
                      f"would be exercised against a dead backend -- log tail:\n{log_tail}"),
        }])
        return None
    if e2e.get("start_file_drafted"):
        try:
            await start_file.write(provider, thread_id, app_file, "ai-dev-workflow: start file (drafted)")
        except Exception:  # noqa: BLE001 -- the boot stands; the next attempt drafts it again
            logger.warning("e2e: the drafted start file could not be written for thread_id=%s", thread_id, exc_info=True)
    return _start_file_plan(app_file, ports)


def _start_file_plan(app_file: dict[str, Any], ports: dict[str, int]) -> list[dict[str, Any]]:
    """The production boot of the start file on the development boot's ports, in its order: per process its build
    (its out dir cleared first) and start with the production switches set last (P21), its log, its readiness, its
    tier and whether it is the primary -- the shape _production_plan gives. A process with no production start of
    its own (start_file.development_only) boots its development command, labelled "development" (P9). A process
    another one serves in production (prod_via: no start of its own) boots nothing: its entry, on that server's port
    and log, is waited for and scanned there. Pure."""
    prod = start_file.steps(app_file, "prod", ports, PROD_OUT_ROOT)
    dev = {s["name"]: s for s in start_file.steps(app_file, "dev", ports, PROD_OUT_ROOT)}
    # NODE_ENV=production as prod_boot's Next recipe set it, on every process: the file names no framework, and the
    # switch is inert outside Node.
    switches = f"{_PROD_BOOT_ENV} NODE_ENV=production"
    primary = start_file.primary(app_file)
    plan: list[dict[str, Any]] = []
    for index, step in enumerate(prod, start=1):
        name = step["name"]
        entry = {"candidate": {"path": step["cwd"], "name": name}, "port": step["port"], "tier": step["tier"],
                 "primary": name == primary, "ready": step["ready"], "log": f"agent-work/e2e-prod-{index}.log",
                 "file_commands": _file_commands(app_file, name)}
        if step["start"] is None:  # prod_via: its server comes before it in the plan
            log = next((t["log"] for t in plan if t["candidate"]["name"] == step["via"]), entry["log"])
            plan.append({**entry, "boot": "production", "build": None, "env": switches, "start": None,
                         "via": step["via"], "log": log})
            continue
        if start_file.development_only(app_file, name):
            plan.append({**entry, "boot": "development", "build": None, "env": _DEBUG_BOOT_ENV,
                         "start": start_file.dev_command(dev[name], _DEBUG_BOOT_ENV)})
            continue
        built = start_file.build_command(step, switches)
        inner = f"rm -rf {shlex.quote(f'{PROD_OUT_ROOT}/{name}')} && ({built})" if built else ""
        plan.append({**entry, "boot": "production", "env": switches,
                     "build": f"env {switches} sh -c {shlex.quote(inner)} > {shlex.quote(entry['log'])} 2>&1" if built else None,
                     "start": start_file.boot_command(step, switches)})
    return plan


def _file_commands(app_file: dict[str, Any], name: str) -> str:
    """Process `name`'s production commands as the start file words them, for a production failure's fix item. Pure."""
    process = app_file["processes"][name]
    if process.get("prod_via"):
        return f"{name}: served by `{process['prod_via']}` in production (prod_via)"
    build = (process.get("build") or {}).get("prod")
    return f"{name}: start `{process['start']['prod']}`" + (f", build `{build}`" if build else "")


def _start_file_item(tiers: list[dict[str, Any]]) -> dict[str, Any]:
    """What a production sign-in or route failure adds when the start file booted the tiers: a note naming its
    commands, and the boot-failure kind, so the fix lap may change the file (a person's command that does not
    serve the app is fixable only there; the platform checks the changed file against how the app ships,
    start_file.production_gap). {} when the platform's recipes booted them. Pure."""
    commands = [str(t["file_commands"]) for t in tiers if t.get("file_commands")]
    if not commands:
        return {}
    return {"kind": BOOT_FAILURE, "note": (
        f"The production boot ran the start file {start_file.PATH}: {'; '.join(commands)}. If one of these does not "
        "build or start this app the way it ships, change the start file.")}


async def _prepare_suite_run(provider: Any, thread_id: str, e2e: dict[str, Any]) -> tuple[str, str] | None:
    """(runner, config_dir) once the browsers are aliased and the previous attempt's results are gone,
    or None when no playwright runner resolves (`e2e` carries the escalation)."""
    runner = await _playwright_runner_available(provider, thread_id, str(e2e.get("config_dir") or ""))
    if runner is None:
        # Neither the repo's own @playwright/test nor the image's global fallback resolves -- an
        # image-level defect (gate-check no longer pre-checks this at all; both call sites collapse
        # into this one, per this bug class's own root-cause writeup) or a fix commit that removed
        # the dependency mid-loop. Either way there is no realistic fix-cycle path: a missing global
        # fallback isn't repo-editable, and _correct_playwright_pin deliberately never re-introduces
        # a dependency the model chose not to declare. Escalate immediately (cannot_verify=True
        # bypasses the attempt-count check in make_e2e_route_after_run), never burn a fix cycle
        # hoping an LLM edit repairs something it structurally can't.
        e2e.update(
            status="failed",
            cannot_verify=True,
            failed_tests=[{
                "title": "e2e suite",
                "error": "@playwright/test is no longer resolvable and no global playwright "
                         "runner is installed -- an image-level or dependency-removal gap the "
                         "e2e fixer cannot repair; escalating instead of silently passing",
            }],
            screenshots=[],
            skipped_reason=None,
        )
        return None

    # No runtime `playwright install` -- PLAYWRIGHT_BROWSERS_PATH is baked into the image at
    # /opt/playwright-browsers (chromium-headless-shell, Dockerfile), never a per-owner cache
    # volume: concurrent sessions of the same owner previously raced to extract browser binaries
    # into that shared, non-content-addressed path, and on-the-fly installs are explicitly not
    # wanted regardless. Only the invocation binary differs between "local" (repo's own
    # @playwright/test via npx) and "global" (the image's pinned fallback CLI) runners.
    config_dir = str(e2e.get("config_dir") or "")
    # Always populated: the standalone `playwright screenshot` calls use it too, and a repo
    # with its own playwright may want a browser revision the image does not bake under that name.
    await _alias_browsers_for_local_runner(provider, thread_id, config_dir)

    # Paths that the suite's own working directory owns. Playwright must run from the directory
    # holding its config (previously it always ran from the repo root, which simply found no config
    # in a monorepo), so the report path and the harvest are relative to THAT directory.
    # NODE_PATH scoping for the global runner lives in _playwright_suite_command.
    results_root = f"{config_dir}/test-results" if config_dir else "test-results"

    # Stale results from a PREVIOUS attempt are deleted before the suite runs. Playwright does not
    # clear its own output directory, so a failed attempt's `test-failed-1.png` files survive a later
    # green run -- and they are read as current evidence: the conformance audit failed a run citing
    # "blank white screenshots indicate captured Playwright failures, not passing evidence", pointing
    # at PNGs from an attempt two cycles earlier. Evidence on disk must belong to the run being
    # judged. E2E_REPORT_PATH is cleared alongside it for the same reason: the timeout fix
    # means a suite that crashes/OOMs before its JSON reporter ever writes now has nothing stale
    # left over to be silently read as this attempt's result.
    await provider.exec_in_sandbox(
        thread_id, f"rm -rf {shlex.quote(results_root)} {shlex.quote(E2E_REPORT_PATH)}", runs_as="agent",
    )
    return runner, config_dir


def _audit_route_states(
    state: dict[str, Any], e2e: dict[str, Any], *,
    routes: list[str], personas: list[dict[str, Any]], config_dir: str, saved: set[str],
) -> tuple[list[dict[str, Any]], dict[str, tuple[str | None, dict[str, Any] | None]]]:
    """(rules, route_states). The widest persona's session stays e2e["storage_state"]; every route's
    own audit session is chosen once from the plan's checkpointed access rules (T1: never the repo copy)."""
    widest = _widest_persona(personas)
    if widest is not None and _auth_file(config_dir, widest) in saved:
        e2e["storage_state"] = _auth_file(config_dir, widest)
    plan_content = ((state.get("stages") or {}).get("plan") or {}).get("approved_content") or {}
    rules = plan_content.get("access_rules") if isinstance(plan_content.get("access_rules"), list) else []
    return rules, _route_storage_states(routes, rules, personas, config_dir, saved)


async def _development_checks(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], *,
    port: int, routes: list[str], route_states: dict[str, tuple[str | None, dict[str, Any] | None]],
    excused: dict[str, Any], launch: Any, anonymous: list[str], idp_overrides: dict[str, str], test_auth_enforced: bool,
    ui_app: bool = True,
) -> None:
    """The development boot's checks after the suite verdict: connectivity preflight, wireframe
    coverage, the spec conventions, the signed-out probe, and the page state at a failure. An API-only app
    (`ui_app` False, appscan 5D) has no page to open: the spec conventions and the signed-out probe only."""
    if ui_app:
        await _ui_development_checks(provider, thread_id, e2e, port=port, routes=routes, route_states=route_states, excused=excused)
    await _record_spec_conventions(provider, thread_id, e2e)

    # Runs only when graph.auth_enforced says the run's sign-in posture is enforce -- the same
    # predicate that injected the auth prompt segments, so the gate never demands what the prompts
    # never asked for.
    if test_auth_enforced:
        await _run_auth_gate(
            provider, thread_id, state, e2e, port=port, routes=routes, launch=launch, anonymous=anonymous,
            idp_overrides=idp_overrides,
        )

    if ui_app and (e2e["status"] == "failed" or e2e.get("degenerate_screenshots")):
        await _record_failure_page_state(provider, thread_id, e2e, port=port, routes=routes, route_states=route_states)


async def _ui_development_checks(
    provider: Any, thread_id: str, e2e: dict[str, Any], *, port: int, routes: list[str],
    route_states: dict[str, tuple[str | None, dict[str, Any] | None]], excused: dict[str, Any],
) -> None:
    """The browser half of the development checks: the connectivity preflight and the wireframe coverage."""
    # Connectivity preflight -- see connectivity_preflight_error's own docstring. Reuses the same
    # page-probe helper the reactive diagnostic below uses, just run unconditionally.
    probe_state = await _capture_page_state(
        provider, thread_id, port, routes[0], _audit_session(thread_id, "probe", routes[0], route_states)[0])
    preflight_error = connectivity_preflight_error(routes[0], port, probe_state)
    if preflight_error is not None:
        _append_failures(e2e, [{"title": "connectivity preflight", "error": preflight_error}])

    coverage = await check_wireframe_coverage(
        provider, thread_id, e2e.get("screenshots") or [], e2e.get("executed_ac_ids") or [],
        waiting_ac_ids=_waiting_ac_ids(excused),
    )
    _record_wireframe_coverage(e2e, coverage)


async def _prod_scan_sessions(
    provider: Any, thread_id: str, personas: list[dict[str, Any]], config_dir: str, saved: set[str],
) -> tuple[dict[str, dict[str, Any]], str]:
    """({persona slug: storage state}, ""): the sessions this boot's sign-in saved (`saved`), the widest persona
    first -- the ui tier's default, which the route check and ZAP send and which puts appscan's browser checks
    in their signed-in regime: exactly the widest session e2e["storage_state"] names. None of them when the
    widest one cannot be read, as before appscan (no cookie, the public pages only): a narrower persona must never
    pass for the default. ({}, why) when the reads themselves fail (a provider fault): every check then goes
    unmeasured, never a crash of the node."""
    ordered = sorted(personas, key=lambda p: len(p.get("roles") or []), reverse=True)  # stable: the first on a tie
    files = [_auth_file(config_dir, p) for p in ordered if _auth_file(config_dir, p) in saved]
    try:
        read = await app_scan.read_sessions(provider, thread_id, files) if files else {}
    except run_activity.SandboxInUseElsewhere:
        raise  # another process owns this sandbox: not this scan's failure
    except Exception as exc:  # noqa: BLE001 -- a read that fails is a measurement gap, never a crash
        logger.warning("production-boot checks: the saved sessions could not be read for thread_id=%s", thread_id, exc_info=True)
        return {}, f"the saved sessions could not be read: {_masked(thread_id, str(exc))}"
    widest = _widest_persona(personas)
    if widest is None or _auth_file(config_dir, widest) not in read:
        return {}, ""
    return {p["slug"]: read[_auth_file(config_dir, p)] for p in ordered if _auth_file(config_dir, p) in read}, ""


def _prod_scan_groups(
    rows: list[dict[str, Any]], primary_url: str, *, lighthouse: bool, ui: bool,
) -> list[tuple[list[dict[str, Any]], tuple[str, ...]]]:
    """(targets, checks) of each app_scan.run of the production boot, checks in PROD_CHECKS order. One run
    while the app the suite drives (`primary_url`, on localhost) is a production-booted ui target: every
    target, the primary first (appscan's browser checks open the first ui target). A primary that booted for
    development (no recipe, P9) gets the browser checks in a run of its own, first (the order Lighthouse and
    the UI probe always ran in), so the route check and ZAP never scan a development boot. Pure."""
    targets = sorted(app_scan.prod_targets(rows), key=lambda t: not (t["tier"] == "ui" and t["url"] == primary_url))
    browser = tuple(c for c, wanted in (("lighthouse", lighthouse), ("ui", ui)) if wanted)
    scans = ("routes", "zap") if rows else ()
    if not browser or any(t["tier"] == "ui" and t["url"] == primary_url for t in targets):
        together = tuple(c for c in app_scan.PROD_CHECKS if c in (*scans, *browser))
        return [(targets, together)] if together else []
    return [([{"url": primary_url, "tier": "ui"}], browser), *([(targets, scans)] if scans else [])]


async def _production_scans(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], *,
    launch: Any, routes: list[str], rules: list[dict[str, Any]], anonymous: list[str], idp_overrides: dict[str, str],
    personas: list[dict[str, Any]], config_dir: str, runner: str, saved: set[str], app_env: Any,
    sess_row: dict[str, Any] | None,
) -> None:
    """PRODUCTION-BOOT CHECKS, before teardown -- the apps e2e["prod_boot"] describes are still running here
    (or it says why not). appscan's checks of this boot, through app_scan.run: the route check and ZAP on
    every production-booted tier (_prod_scan_targets; appscan runs ZAP last, so its active scan disturbs
    nothing before it) and, on a UI stack, Lighthouse and the runtime UI probe on the app the suite drives.
    Every route the run knows goes in (the launch report's, the specs', the plan's access rules), each page
    with the session its audits load (_route_storage_states) and touched as this run's scope says
    (_touched_routes). A scan that could not run is not measured: no failed_tests entry, no fix lap. Then each
    record is stored as e2e kept it before appscan, and blocking results become their failed_tests entries:
    Lighthouse's, the UI probe's (_store_ui_probe), the route check's; ZAP's alerts route in
    make_e2e_route_after_run."""
    from .report_gate_nodes import report_lap  # local: report_gate_nodes' imports reach back here

    run_id, lap = state.get("run_id"), report_lap(state)
    unchecked = _unchecked_tiers(e2e)
    prod = e2e.get("prod_boot") or {}
    rows, target_error = await _prod_scan_targets(provider, thread_id, e2e, idp_overrides=idp_overrides, personas=personas)
    got: dict[str, tuple[str, dict[str, Any] | None]] = {}
    if not rows:
        got.update(routes=("failed", app_scan.not_measured("routes", target_error)),
                   zap=("failed", app_scan.not_measured("zap", target_error)))
    if prod.get("status") == "booted":
        primary = prod["tiers"][-1]  # the app the suite drives: booted last
        ui_app = tech_stack_has_ui_framework(state)
        scope = await _run_scope(provider, thread_id, state) if ui_app else _RunScope()
        states, unready = await _prod_scan_sessions(provider, thread_id, personas, config_dir, saved)
        readable = {_auth_file(config_dir, p) for p in personas if p.get("slug") in states}
        paths = _known_paths(routes, rules)
        route_states = _route_storage_states(paths, rules, personas, config_dir, readable)
        touched = _touched_routes(paths, scope)
        local_ui = _local_ui_record(thread_id, state, scope) if ui_app else None
        groups = _prod_scan_groups(rows, f"http://localhost:{primary['port']}", lighthouse=ui_app,
                                   ui=ui_app and local_ui is None)
        doc_routes, credentials, unready = _prod_scan_inputs(
            thread_id, launch, rows, states, unready, routes=routes, rules=rules, touched=touched, route_states=route_states)
        got.update(await _prod_scan_results(
            provider, thread_id, state, e2e, groups=groups, anonymous=anonymous, idp_overrides=idp_overrides,
            app_env=app_env, sess_row=sess_row, credentials=credentials, routes=doc_routes, unready=unready,
        ))
        if ui_app:
            await _store_prod_browser_records(
                provider, thread_id, state, e2e, got, primary=primary, route_states=route_states, touched=touched,
                routes=routes, anonymous=anonymous, signed_in=bool(states), local_ui=local_ui, scope=scope, runner=runner,
                stamp=(run_id, lap), sessions=lambda found: _route_storage_states(found, rules, personas, config_dir, readable),
            )
    await _store_prod_routes(provider, thread_id, e2e, got["routes"], rows=rows, unchecked=unchecked, stamp=(run_id, lap))
    zap = app_scan.stamped(got["zap"][1], run_id, lap) or {}
    e2e["zap"] = zap
    # Every alert the fixer is sent (Medium, High, Low; any status) enters the run's found-but-fixed ledger
    # (survives the next lap's reset of e2e["zap"]); the report diffs it against the final scan's.
    e2e["dast_ever_blocking"] = {**(e2e.get("dast_ever_blocking") or {}), **zap_report.fixable_fingerprints(zap)}



def _known_paths(routes: list[str], rules: list[dict[str, Any]]) -> list[str]:
    """Every route the run knows, once each: the launch report's and the specs' (`routes`), then each plan access
    rule's route as written."""
    rule_paths = [str(r.get("route_as_written") or r.get("route")) for r in rules
                  if isinstance(r, dict) and (r.get("route_as_written") or r.get("route"))]
    return list(dict.fromkeys([*routes, *rule_paths]))


def _local_ui_record(thread_id: str, state: dict[str, Any], scope: Any) -> dict[str, Any] | None:
    """The UI probe's record on a UI stack when appscan is not asked for it: skipped on a run that started before
    the probe existed, not measured when the run's scope could not be read; else None (appscan runs it)."""
    if "design" not in state:
        return {**(app_scan.not_measured("ui", "this run started before the runtime UI probe existed") or {}),
                "status": "skipped"}
    if scope.error:
        return app_scan.not_measured("ui", f"the UI probe could not run: {_masked(thread_id, scope.error)}")
    return None


def _prod_scan_inputs(
    thread_id: str, launch: Any, rows: list[dict[str, Any]], states: dict[str, dict[str, Any]], unready: str, *,
    routes: list[str], rules: list[dict[str, Any]], touched: set[str], route_states: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """(document routes, credentials, unready) for the production scan: the routes app_scan.input_routes builds and
    the ui sessions plus the api bearer app_scan.input_credentials does. One that cannot be built leaves both empty
    and `unready` naming why (unless it already did): a measurement gap, never a crash."""
    bearer = next((r["credential"]["header_value"] for r in rows if r["tier"] == "api" and r["credential"]), None)
    try:
        doc_routes = app_scan.input_routes(
            ui_routes=routes, launch_routes=list(launch.routes or []),
            api_routes=list(getattr(launch, "api_routes", None) or []), rules=rules, touched=touched,
            personas_by_route={path: (persona or {}).get("slug") for path, (_file, persona) in route_states.items()},
        )
        return doc_routes, app_scan.input_credentials(states, bearer), unready
    except Exception as exc:  # noqa: BLE001 -- a document that cannot be built is a measurement gap, never a crash
        logger.warning("production-boot checks: the app scan could not be prepared for thread_id=%s", thread_id, exc_info=True)
        return [], [], unready or f"the app scan could not be prepared: {_masked(thread_id, str(exc))}"


async def _store_prod_browser_records(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any],
    got: dict[str, tuple[str, dict[str, Any] | None]], *, primary: dict[str, Any], route_states: dict[str, Any],
    touched: set[str], routes: list[str], anonymous: list[str], signed_in: bool, local_ui: dict[str, Any] | None,
    scope: Any, runner: str, stamp: tuple[Any, Any], sessions: Any,
) -> None:
    """On a UI stack, stores the production boot's Lighthouse record (with its boot) and failures, and the UI
    probe's record (_store_ui_probe; `local_ui` when appscan was not asked for it)."""
    record = got.get("lighthouse", ("failed", None))[1]
    e2e["lighthouse"] = {**record, "boot": primary["boot"]} if record else None
    # appscan names each scored page by its concrete path (/notes/1 for /notes/{id}, no query), and marks
    # touched the concrete paths of the routes marked touched: compare on that same form, and find each
    # page's session the way appscan does (the first route that names the page).
    page_states: dict[str, tuple[str | None, dict[str, Any] | None]] = {}
    for path, seat in route_states.items():
        for page in appscan_routes.concrete_paths(path):
            page_states.setdefault(page, seat)
    _record_lighthouse_failures(e2e, page_states, {p for r in touched for p in appscan_routes.concrete_paths(r)})
    over_cap = max(0, len(appscan_lighthouse.lighthouse_routes(
        routes, anonymous, "saved" if signed_in else None, e2e.get("idp_url") or "")) - workflow_config.E2E_ROUTES_MAX)
    ui_status, ui_record = got.get("ui") or ("local", local_ui)
    await _store_ui_probe(
        provider, thread_id, state, e2e, status=ui_status, record=ui_record, scope=scope,
        port=primary["port"], runner=runner, over_cap=over_cap, stamp=stamp, sessions=sessions,
    )


# The checks that read the document's identity.ca_pem: appscan hands it only to curl (--cacert), in the signed-out
# probe and the route check. Its browsers trust a loopback app and IdP on their own (ignore_tls_errors) and ZAP
# never reads it, so a CA bundle that cannot be read leaves only these not measured.
_CA_CHECKS = frozenset({"routes_signed_out", "routes"})


async def _prod_scan_results(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], *,
    groups: list[tuple[list[dict[str, Any]], tuple[str, ...]]], routes: list[dict[str, Any]], anonymous: list[str],
    credentials: list[dict[str, Any]], idp_overrides: dict[str, str], app_env: Any, sess_row: dict[str, Any] | None,
    unready: str = "",
) -> dict[str, tuple[str, dict[str, Any] | None]]:
    """{check: (status, record)} (_check_record) from one app_scan.run per group (_prod_scan_groups). What the
    documents share is read once first, and only for the checks that read it: the run's CA bundle
    (_CA_CHECKS), the probe's design input (ui), the repo's ZAP filters (zap). One that cannot be read leaves
    just its own checks not measured, with the reason they always recorded; the others are still scanned, and
    a run left with no check is never started. The api credential goes only to a run with an api target.
    `unready` (the sessions or the routes could not be prepared) leaves every check not measured; so does a
    document that cannot be built, for its own run's checks."""
    checks = [c for _targets, group in groups for c in group]
    if unready:
        return {c: ("failed", app_scan.not_measured(c, unready)) for c in checks}
    got: dict[str, tuple[str, dict[str, Any] | None]] = {}

    def shared(keys: frozenset[str], read: Any, why: str, empty: Any) -> Any:
        """_shared_read for this scan's checks among `keys`."""
        return _shared_read(thread_id, got, [c for c in checks if c in keys], read, why, empty)

    ca_pem = await shared(_CA_CHECKS, lambda: app_scan.read_ca(
        provider, thread_id, idp_overrides.get("SSL_CERT_FILE")), "the route check could not run", "")
    design = await shared(frozenset({"ui"}), lambda: _ui_probe_design(
        provider, thread_id, state.get("design")), "the UI probe could not run", None)
    row = sess_row or {}
    filters = await shared(frozenset({"zap"}), lambda: repo_auth_settings.get_zap_filters(
        row.get("owner", ""), row.get("repo", "")), "the ZAP scan errored", [])
    safe_only = bool(getattr(app_env, "secrets", None))
    for targets, group in groups:
        asked = tuple(c for c in group if c not in got)
        if asked:  # else every check of this run could not be prepared: no scan
            got.update(await _prod_scan_group(
                provider, thread_id, e2e, targets, asked, routes=routes, anonymous=anonymous, ca_pem=ca_pem,
                credentials=credentials, design=design, filters=filters, safe_only=safe_only))
    return got


async def _shared_read(
    thread_id: str, got: dict[str, tuple[str, dict[str, Any] | None]], wanted: list[str], read: Any, why: str,
    empty: Any,
) -> Any:
    """`read()`'s value for `wanted`; `empty`, with each of `wanted` not measured in `got` (`why`, then the error),
    when it raises. Nothing is read when no check wants it."""
    if not wanted:
        return empty
    try:
        return await read()
    except run_activity.SandboxInUseElsewhere:
        raise  # another process owns this sandbox: not this scan's failure
    except Exception as exc:  # noqa: BLE001 -- a read that fails is a measurement gap of its own checks only
        logger.warning("production-boot checks: %s for thread_id=%s", why, thread_id, exc_info=True)
        got.update({c: ("failed", app_scan.not_measured(c, f"{why}: {_masked(thread_id, str(exc))}")) for c in wanted})
        return empty


async def _prod_scan_group(
    provider: Any, thread_id: str, e2e: dict[str, Any], targets: list[dict[str, Any]], asked: tuple[str, ...], *,
    routes: list[dict[str, Any]], anonymous: list[str], ca_pem: str, credentials: list[dict[str, Any]],
    design: Any, filters: list[dict[str, Any]], safe_only: bool,
) -> dict[str, tuple[str, dict[str, Any] | None]]:
    """{check: (status, record)} of one app_scan.run over `targets` for the `asked` checks; the api credential goes
    only to a run with an api target. A document that cannot be built leaves them not measured."""
    api = any(t["tier"] == "api" for t in targets)
    try:
        doc = app_scan.build_input(
            targets=targets, routes=routes, anonymous=anonymous, idp_origin=e2e.get("idp_url"), ca_pem=ca_pem,
            credentials=[c for c in credentials if c["tier"] == "ui" or api], design=design, checks=asked,
            # A set config secret may key a real external service: ZAP then sends only safe methods.
            settings=app_scan.input_settings(filters=filters, safe_methods_only=safe_only),
        )
    except Exception as exc:  # noqa: BLE001 -- a document that cannot be built is a measurement gap, never a crash
        logger.warning("production-boot checks: the app scan could not be prepared for thread_id=%s", thread_id, exc_info=True)
        why = f"the app scan could not be prepared: {_masked(thread_id, str(exc))}"
        return {check: ("failed", app_scan.not_measured(check, why)) for check in asked}
    _log_scan_sessions(thread_id, doc)
    result, why = await app_scan.run(provider, thread_id, doc)
    return {check: _check_record(check, result, why) for check in asked}


async def _store_prod_routes(
    provider: Any, thread_id: str, e2e: dict[str, Any], got: tuple[str, dict[str, Any] | None], *,
    rows: list[dict[str, Any]], unchecked: list[str], stamp: tuple[Any, Any],
) -> None:
    """e2e["prod_routes"] from appscan's routes check, stamped with this run+lap like auth_check. appscan
    checks only production-booted tiers and judges as if every tier were (no unchecked one): with a tier
    that booted for development (_unchecked_tiers), a route may live there, so the rows are judged again
    (appscan.probe.verdicts) and no route reads `missing`. Blocking rows become ONE failed_tests entry
    carrying each failing tier's log tail (_record_prod_route_failures). A check that could not run adds
    nothing to failed_tests -- the boot's own failure, or none, is what the fixer sees."""
    record = {**(got[1] or {}), "unchecked_tiers": unchecked}
    if record.get("status") == "complete":
        judged = appscan_probe.verdicts(list(record.get("rows") or []), judge_missing=not unchecked)
        record.update(rows=judged, passed=not any(r["verdict"] in appscan_probe.BLOCKING for r in judged))
    e2e["prod_routes"] = app_scan.stamped(record, *stamp)
    blocking = [r for r in record.get("rows") or [] if r.get("verdict") in appscan_probe.BLOCKING]
    if blocking:
        await _record_prod_route_failures(provider, thread_id, e2e, rows, blocking)


async def _boot_env_and_hold(
    provider: Any, thread_id: str, e2e: E2EState | dict[str, Any], *, sess_row: dict[str, Any] | None,
    idp_overrides: dict[str, str], api_env_names: list[str],
) -> tuple[Any, Any]:
    """Writes the env a boot gets -- the repo's config list (app_config: ordinary values and secrets,
    from the DB), the platform's values last, `api_env_names` supplied by the boot -- records its
    still-blank names on `e2e["config_blank"]`, and returns (app_env, hold). Spec Goal 8: `hold` is why
    a setting the app needs to start, still blank after this boot's platform values, holds the run for
    a person before anything boots -- no fix lap, no escalation (falsy when nothing holds)."""
    app_env = await app_config.prepare_app_env(
        provider, thread_id, owner=(sess_row or {}).get("owner", ""), repo=(sess_row or {}).get("repo", ""),
        platform=idp_overrides, supplied=api_env_names,
    )
    e2e["config_blank"] = sorted(app_env.blank)
    hold = app_config.startup_blocker(app_env, store_signature=False, boot_failed=False)
    return app_env, hold


async def _attempt_boot_env(
    provider: Any, thread_id: str, e2e: dict[str, Any], *, app: dict[str, Any], startable: list[dict[str, Any]],
    sess_row: dict[str, Any] | None, idp_overrides: dict[str, str], app_file: dict[str, Any] | None = None,
) -> tuple[list[str], Any, Any]:
    """This attempt's boot env: the names the app reads to find its backend (only when there is one), the
    repo's config list written with the platform's values last, and the hold a setting the app needs to start
    still blank puts on the run (falsy when nothing holds). Returns (api_env_names, app_env, hold)."""
    # The env names the app reads to find its backend, exported below once the supporting services are
    # up (only when there is one). Found now, before the env is written: this boot supplies them, so a
    # listed one is never blank for it (I3).
    # With a start file, the names its processes' env sets (the file's wiring supplies them).
    api_env_names = (start_file.env_names(app_file) if app_file is not None
                     else await _api_env_names(provider, thread_id) if any(a is not app for a in startable) else [])

    # A platform-owned identity name only ever comes from the platform. Always written, empty or not:
    # every boot below gets exactly this env, never an earlier lap's.
    app_env, hold = await _boot_env_and_hold(
        provider, thread_id, e2e, sess_row=sess_row, idp_overrides=idp_overrides, api_env_names=api_env_names,
    )
    return api_env_names, app_env, hold


async def _suite_and_development_checks(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: dict[str, Any], *,
    config_dir: str, runner: str, port: int, personas: list[dict[str, Any]], routes: list[str], app_env: Any,
    screens_dir: str, launch: Any, idp_overrides: dict[str, str], test_auth_enforced: bool,
) -> tuple[list[str], list[dict[str, Any]]] | None:
    """The suite and every development-boot check after it: runs the suite (personas signed in) and resolves
    each route's audit session; then, unless the suite hit an infra failure, parses its report, harvests the
    screenshots, lands the verdict on `e2e` and runs the development checks. Returns (the anonymous
    allowlist, the access rules) for the production boot, or None on the infra failure (the caller finalizes)."""
    from .graph import get_app_auth as _get_app_auth  # lazy: graph imports this module

    # The repo's anonymous allowlist: where persona sign-in starts (_login_path) and, with no suite
    # at all, still what the interim Lighthouse filter below keeps.
    anonymous = list(_get_app_auth(state).get("anonymous_routes") or [])
    suite_result, saved = await _run_suite(
        provider, thread_id, e2e, config_dir=config_dir, runner=runner, port=port, personas=personas,
        routes=routes, anonymous=anonymous, config_set=app_env.configured,
    )
    rules, route_states = _audit_route_states(
        state, e2e, routes=routes, personas=personas, config_dir=config_dir, saved=saved,
    )

    if _suite_infra_failure(e2e, suite_result):
        return None

    parsed = await _parsed_report(provider, thread_id, state, e2e, app_env=app_env, suite_result=suite_result)
    ui_app = tech_stack_has_ui_framework(state)
    if ui_app:
        excused = await _harvest_screenshots(
            provider, thread_id, e2e, parsed=parsed, screens_dir=screens_dir, routes=routes, port=port, runner=runner,
            route_states=route_states,
        )
    else:
        # API-only (appscan 5D): no screen to picture. The tests excused from the verdict, as the harvest finds them.
        parsed.pop("screenshot_attachments", None)
        excused = {**e2e["config_waiting"], **e2e["config_not_applicable"]}
        e2e.update(screenshots=[], routes=routes, degenerate_screenshots=[])

    # `parsed` was already read+computed above (needed there for the screenshot harvest); reused
    # here rather than reading+parsing E2E_REPORT_PATH a second time.
    e2e.update(status="passed" if not parsed["failed_tests"] else "failed", **parsed)

    await _development_checks(
        provider, thread_id, state, e2e, port=port, routes=routes, route_states=route_states, excused=excused,
        launch=launch, anonymous=anonymous, idp_overrides=idp_overrides, test_auth_enforced=test_auth_enforced,
        ui_app=ui_app,
    )
    return anonymous, rules


async def _e2e_run_attempt(
    state: dict[str, Any], config: RunnableConfig, app_slot: contextlib.AsyncExitStack,
) -> dict[str, Any]:
    """One e2e lap: resets this lap's measurements, boots the app and the fake IdP, runs the suite and every
    probe (auth, Lighthouse, UI, production boot and routes, ZAP), and returns the updated e2e state. No
    sandbox: failed and cannot_verify."""
    thread_id = config["configurable"]["thread_id"]
    e2e = dict(state.get("e2e") or default_e2e_state())
    run_id = state.get("run_id", "unknown")

    if sandbox_registry.get(thread_id) is None:
        # No sandbox means the suite could not run at all. Escalate rather than treat an unrun
        # suite as green (route reads cannot_verify) -- test_hardening's own convention.
        e2e["status"] = "failed"
        e2e["cannot_verify"] = True
        return {"e2e": e2e}

    provider = get_sandbox_provider()
    e2e["cannot_verify"] = False
    e2e["idp_port"] = None
    e2e["idp_url"] = None
    e2e["platform_config"] = []
    e2e["storage_state"] = None
    e2e["auth_check"] = None  # this lap's probe or none -- never an earlier lap's (R50)
    e2e["browser_outcomes"] = None  # likewise this lap's suite results or none
    e2e["config_waiting"], e2e["config_blank"], e2e["config_hold"] = {}, [], None  # likewise (spec Goal 8)
    e2e["config_not_applicable"] = {}  # likewise (live fix 9)
    e2e["lighthouse"], e2e["prod_boot"], e2e["zap"] = None, None, None  # likewise: a lap that ends early measured neither
    e2e["prod_routes"] = None  # likewise
    e2e["ui_probe"] = None  # likewise
    # The commit this attempt measures -- suite, screenshots, Lighthouse and auth probe alike. Stages
    # after e2e can still change code (the compliance audit's fix pass), so metrics_compute judges
    # this verdict current only when no work path changed since (spec 2026-10-08 §6.1). Only a
    # fallback: _finalize_run re-stamps it with the commit of the tree the app actually ran on.
    e2e["commit"] = await git_ops.head_commit(provider, thread_id)

    app_file, file_error = await _attempt_start_file(provider, thread_id, state, e2e)
    startable, app = _attempt_apps(e2e, app_file, file_error)

    # Tree housekeeping as the agent: the platform never writes through a path the agent can
    # redirect (R5), and the agent may change these anyway.
    await provider.exec_in_sandbox(thread_id, "mkdir -p agent-work", runs_as="agent")
    # Cleared unconditionally, every attempt: a fix cycle re-runs this node against the SAME
    # run_id, so a stale screenshot left from an earlier, more-broken attempt would otherwise
    # survive on disk (and get committed) even after the state's own "screenshots" list moves on --
    # exit_nodes.py's own report lists this directory straight off disk, not from this state.
    screens_dir = f"{HISTORY_DIR}/{run_id}-screens"
    await provider.exec_in_sandbox(thread_id, f"rm -rf {shlex.quote(screens_dir)}", runs_as="agent")

    if app is None:
        e2e.update(
            status="failed", total=0, passed=0, screenshots=[],
            failed_tests=[{"title": "app startup", "kind": BOOT_FAILURE,
                           "error": file_error or "no application with a start_command was found for e2e to exercise"}],
        )
        return await _finalize_run(provider, thread_id, e2e, app_slot)

    # The port is chosen HERE, before the agent runs, and handed to it -- rather than letting each
    # side guess: a dev server that finds its preferred port busy silently moves to another one,
    # which reads as a dead app to the readiness probe watching the port we asked for.
    # One set for the whole invocation: every port handed out below is added to it, so no two
    # processes can be given the same one regardless of which binds first (see _pick_free_port).
    # Sweep leftovers BEFORE choosing: a dev server an earlier session left running (a launch check,
    # a fixer's own `npm run dev`) still held the declared port here, so the app was relocated, and
    # the sweep before the boot then killed the squatter anyway -- too late. Run 135a66c8: the web
    # app moved 3000 -> 3100 and every e2e lap after the first reloaded `/` in a loop until each test
    # timed out; the same app on its declared port passed 19/19.
    # THE attempt's one blocking agent sweep (R6): every agent process, all listeners included, and
    # it waits until they are gone. Never one per service boot -- it would take the services already
    # up. The launch-discovery turn below ends in its own end-of-turn sweep, which stops whatever it
    # started (the boot-time sweep that used to follow it); the fake IdP is vscode's and survives.
    await agent_sweep.sweep(provider, thread_id)
    reserved_ports: set[int] = set()
    requested_port = await _pick_free_port(
        provider, thread_id, int(app.get("port") or 0), reserved_ports
    )
    reserved_ports.add(requested_port)
    hydrated_via_boot_evidence = await _hydrate_proven_launch(
        provider, thread_id, state, e2e, app, requested_port, from_file=app_file is not None,
    )
    launch, port, start_command, used_proven_launch = await _discover_launch(
        state, e2e, app, run_id=run_id, thread_id=thread_id, requested_port=requested_port, from_file=app_file is not None,
    )
    # `port` can differ from `requested_port` (a cache hit or a GHCP report naming a different one),
    # so it must join `reserved_ports` too -- otherwise a supporting service picked below could be
    # handed this exact port before the app binds it.
    reserved_ports.add(port)
    # Captured BEFORE the api_env prefix below mutates `start_command` further: that prefix embeds
    # THIS LAP's freshly-chosen service port, so caching the decorated string would replay a stale
    # `export API_URL=...` on a future cache-hit lap ahead of that lap's own freshly-prefixed one --
    # shell exports run left-to-right, so the stale value would silently win while the app still
    # boots "ready" against the wrong backend. The cache only ever needs the base, port-bound
    # command; every lap re-applies its own prefix on top.
    base_start_command = start_command

    # Hoisted from the screenshot section below (this is its only other consumer): needed earlier
    # now that the connectivity preflight probes the same base route before the suite runs.
    routes = await _widened_routes(provider, thread_id, launch)

    # lazy: graph imports this module
    from .graph import auth_enforced as _auth_enforced

    test_auth_enforced = _auth_enforced(state)
    # The session row names the repo whose config list app_config.prepare_app_env writes below.
    # SQL-backed, so a resumed run in a fresh process still gets it.
    sess_row = await session_store.get_session(thread_id)
    # A fix cycle re-enters this node, and the launch-discovery agent is asked to stop whatever it
    # starts but does not reliably do so -- a survivor holding the port makes a dev server silently
    # pick a DIFFERENT port ("Port 3000 is in use ... using 3002") while the readiness probe watches
    # the one we asked for, reporting a healthy app as never answering. The discovery turn's own
    # end-of-turn agent sweep stops it now (cli_agent_exec.run_turn), before this point.
    # Every boot starts from build state no earlier process left. Booting on the cache an earlier
    # dev-server session left in the app dir (a previous lap, the fixer's own dev run, launch
    # discovery above) sometimes came up broken: a warm Turbopack `.next/dev` full-reloaded `/` in a
    # loop ("HMR hash mismatch") in 3 of 7 boots, 0 of 10 cold. After the sweep, so nothing is still
    # writing it; only the browser-facing app's own path.
    await _clear_build_output(provider, thread_id, str(app.get("path") or "."))

    idp = await _start_test_idp(provider, thread_id, state, e2e, port=port, reserved_ports=reserved_ports)
    if idp is None:
        return await _finalize_run(provider, thread_id, e2e, app_slot)  # its IdP pid-file kill reaps a half-started IdP
    idp_overrides, personas = idp

    api_env_names, app_env, hold = await _attempt_boot_env(
        provider, thread_id, e2e, app=app, startable=startable, sess_row=sess_row, idp_overrides=idp_overrides,
        app_file=app_file,
    )
    if hold:
        return await _hold_for_config(provider, thread_id, state, e2e, app_slot, hold)

    plan = await _boot_development(
        provider, thread_id, e2e, app_slot, app_file=app_file, startable=startable, app=app,
        reserved_ports=reserved_ports, requested_port=requested_port, port=port, start_command=start_command,
        base_start_command=base_start_command, routes=routes, launch=launch, used_proven_launch=used_proven_launch,
        hydrated_via_boot_evidence=hydrated_via_boot_evidence, sess_row=sess_row, api_env_names=api_env_names,
    )
    if plan is None:
        return await _finalize_run(provider, thread_id, e2e, app_slot)

    prepared = await _prepare_suite_run(provider, thread_id, e2e)
    if prepared is None:
        return await _finalize_run(provider, thread_id, e2e, app_slot)
    runner, config_dir = prepared

    suite = await _suite_and_development_checks(
        provider, thread_id, state, e2e, config_dir=config_dir, runner=runner, port=port, personas=personas,
        routes=routes, app_env=app_env, screens_dir=screens_dir, launch=launch, idp_overrides=idp_overrides,
        test_auth_enforced=test_auth_enforced,
    )
    if suite is None:
        return await _finalize_run(provider, thread_id, e2e, app_slot)
    anonymous, rules = suite

    # Every development-boot check is done (screenshots, preflight, wireframe/testid/nav, the
    # signed-out probe, the page-state probe). The production boot (P2, P3, P9) replaces the dev app
    # on the same ports; the appscan checks measure it.
    hold, saved = await _production_boot_checks(
        provider, thread_id, state, e2e, app_slot, plan=plan, idp_overrides=idp_overrides,
        api_env_names=api_env_names, sess_row=sess_row, personas=personas, config_dir=config_dir,
        runner=runner, routes=routes, anonymous=anonymous,
    )
    if hold:
        return await _hold_for_config(provider, thread_id, state, e2e, app_slot, hold)

    await _production_scans(
        provider, thread_id, state, e2e, launch=launch, routes=routes, rules=rules, anonymous=anonymous,
        idp_overrides=idp_overrides, personas=personas, config_dir=config_dir, runner=runner, saved=saved,
        app_env=app_env, sess_row=sess_row,
    )

    return await _finalize_run(provider, thread_id, e2e, app_slot)


async def _screenshot_route(
    provider: Any, thread_id: str, *, shot_cmd: str, port: int, route: str, dest: str,
    session: tuple[str | None, dict[str, Any] | None], viewport: str = "",
) -> bool:
    """One route's screenshot, signed in as `session` (the CLI runs from the repo root, which the
    session file is relative to; HTTPS errors ignored for the fake IdP), at `viewport` ("WxH") when
    given. True when the PNG landed."""
    load_storage = f"--load-storage {shlex.quote(session[0])} " if session[0] else ""
    # The CLI takes "W,H" and exits with an error on "WxH" (measured, Playwright 1.64.1).
    viewport_size = f"--viewport-size={viewport.replace('x', ',')} " if viewport else ""
    # Escalating waits rather than one fixed pause: hydration time is genuinely variable, so no
    # single number is right. Measured on the SAME app minutes apart -- 3s produced a fully
    # rendered 14,322-byte capture once the server was warm, while 5s still caught 'Loading...'
    # on a cold start, because a Blazor WASM first paint waits on a multi-megabyte runtime
    # download that a warm second visit skips. A fixed wait long enough for the worst case would
    # also burn that wait on every route of every fast stack (up to 12 routes per run).
    #
    # The retry predicate is the SAME size threshold degenerate_screenshots() gates on, so this
    # loop cannot disagree with the gate it exists to satisfy: it stops as soon as the capture
    # would pass, and a genuinely blank page still exhausts the ladder and is still reported
    # blank. Never weakens the gate -- only stops handing it a photo taken too early.
    shot = None
    for attempt_ms in workflow_config.E2E_ROUTE_SCREENSHOT_HYDRATE_LADDER_MS:
        shot = await provider.exec_in_sandbox(
            thread_id,
            f"PLAYWRIGHT_BROWSERS_PATH={shlex.quote(BROWSER_ALIAS_DIR)} "
            f"{shot_cmd} --full-page --ignore-https-errors {viewport_size}{load_storage}--wait-for-timeout {attempt_ms} "
            f"{shlex.quote(f'http://localhost:{port}{route}')} "
            f"{shlex.quote(dest)} 2>&1",
            runs_as="agent",
        )
        sized = await provider.exec_in_sandbox(
            thread_id, f"stat -c%s {shlex.quote(dest)} 2>/dev/null || echo 0", runs_as="agent:verify",
        )
        try:
            captured_bytes = int((sized.stdout or "0").strip() or 0)
        except ValueError:
            captured_bytes = 0
        if captured_bytes > workflow_config.E2E_DEGENERATE_PNG_MAX_BYTES:
            break
        if captured_bytes:
            logger.info(
                "e2e route screenshot still blank at %dms for thread_id=%s route=%s (%d bytes)",
                attempt_ms, thread_id, route, captured_bytes,
            )
    landed = await provider.exec_in_sandbox(thread_id, f"ls {shlex.quote(dest)} 2>/dev/null", runs_as="agent:verify")
    if (landed.stdout or "").strip():
        return True
    # Best-effort per route: a browser/infra gap is not fixable by the e2e fix LLM, and
    # exit's own verify is what blocks a UI merge with zero screenshots. Same
    # "Executable doesn't exist" surface the suite path checks -- surfaced here too, since
    # only chromium-headless-shell is baked and a full-chromium code path fails on it.
    logger.warning(
        "e2e route screenshot failed for thread_id=%s route=%s: %s",
        thread_id, route, shot.stdout or "",
    )
    return False


def _record_lighthouse_failures(
    e2e: E2EState, route_states: dict[str, tuple[str | None, dict[str, Any] | None]], touched: set[str],
) -> None:
    """This lap's Lighthouse result (e2e["lighthouse"]) into failed_tests, by the rules below."""
    # Lighthouse thresholds gate the same fix loop the suite does: a measured score below the floor
    # is a fixable defect with named audits, exactly the shape e2e_fix consumes. Fail-open when
    # lighthouse produced no score at all (e2e["lighthouse"] is None) -- an infra gap is not a
    # failing app. A floor of 0 disables that metric's gate; scores are still reported.
    lighthouse = e2e.get("lighthouse")
    if lighthouse:
        below = appscan_lighthouse.lighthouse_below(lighthouse, touched)
        if below:
            audit_lines = "; ".join(
                f"[{a.get('route', '/')}] {a.get('id')}: {a.get('title')}"
                + (f" (e.g. {a['selector']})" if a.get("selector") else "")
                for a in lighthouse.get("failing_audits") or []
            )
            failures = list(e2e.get("failed_tests") or [])
            failures.append({
                "title": "lighthouse thresholds",
                "error": f"worst-of-routes scores below floor ({', '.join(below)}). Failing audits: {audit_lines or 'none reported'}",
            })
            e2e["failed_tests"] = failures
            e2e["status"] = "failed"

        # Signed-in lighthouse must actually run: a route the saved session couldn't open signed in
        # (sent back to the sign-in page) is a real app defect, never a silent "not measured". The
        # session is a persona the screen's rule allows (or the widest, which holds every catalog role,
        # R138), so the defect is in how the app keeps that session -- never in a guard's roles. The
        # failure names, per screen, who was signed in and with which roles (R123).
        if lighthouse.get("not_measured"):
            failures = list(e2e.get("failed_tests") or [])
            failures.append({
                "title": "lighthouse (signed in)",
                "error": _signed_out_screens_error(lighthouse["not_measured"], route_states),
            })
            e2e["failed_tests"] = failures
            e2e["status"] = "failed"


# --- Runtime UI probe: the responsive and brand gate, in a real browser ---------------------------
# appscan's ui check opens every page at every appscan.ui_probe.VIEWPORTS size on the production boot
# (_production_scans). A finding on a route this run touched blocks; anywhere else it is advisory (D3),
# so a run is never held for a screen it did not change -- and an advisory one in a file this run changed
# is reclassified blocking here (_reclassified). Beside it, the code gate's static checks over the lines
# this run changed (_add_static_findings): the one place they run in every mode, and after remediation.
UI_PROBE_FAILED = "UI probe: responsive/brand"
UI_PROBE_ADVISORY_CHECKS = frozenset({"color"})  # check 10: a note on any route, never a reason to block
_E2E_SPEC_SUFFIXES = (".spec.ts", ".spec.js", ".e2e.ts")  # the files _discover_routes_from_specs reads


def _plan_wireframe_routes(plan: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    """This run's wireframed routes. A wireframe names a screen and its criteria, never a route, so
    the route comes from the plan's ui access rules: every one citing a story this ticket touched
    (spec_ledger.touched_story_ids) that a wireframe's criteria belong to. Pure."""
    wireframed = {str(ac).split(".")[0] for wf in presence_values(plan.get("wireframes")) for ac in wf.get("ac_ids") or []}
    stories = wireframed & set(spec_ledger.touched_story_ids(spec))
    rules = plan.get("access_rules") if isinstance(plan.get("access_rules"), list) else []
    return [str(r.get("route")) for r in rules if r.get("origin") == "ui" and stories & set(r.get("story_ids") or [])]


class _RunScope(NamedTuple):
    """D3: what this run changed. `whole_app`: a greenfield run, or one with no baseline. `known`: the
    routes an added or changed e2e spec visits or this run's plan wireframes (a plan route may be a
    pattern, `/orders/{id}`). `error`: the diff failed, so none of this is known."""

    whole_app: bool = False
    changed: tuple[str, ...] = ()
    known: tuple[str, ...] = ()
    error: str = ""


async def _run_scope(provider: Any, thread_id: str, state: dict[str, Any]) -> _RunScope:
    """This run's scope, for Lighthouse and the UI probe alike. An empty diff touches nothing; a diff
    that failed (git_ops.moved_since raises) is not an empty one, so it comes back as `error`, for the
    probe to read not_measured."""
    baseline = state.get("run_baseline_commit")
    # The run's own answer, taken before it wrote any code: is_greenfield_repo re-reads a scan that a
    # re-entry repeats over this run's own app, so a resumed greenfield run would stop being one.
    greenfield = (state.get("baseline_snapshot") or {}).get("greenfield")
    if (is_greenfield_repo(state) if greenfield is None else greenfield) or not baseline:
        return _RunScope(whole_app=True)
    try:
        changed = await git_ops.moved_since(provider, thread_id, baseline)
        spec_files = [f for f in changed if f.endswith(_E2E_SPEC_SUFFIXES)]
        visits = await provider.exec_in_sandbox(
            thread_id, "grep -ohs '\\.goto([^)]*)' -- " + " ".join(map(shlex.quote, spec_files)), runs_as="agent:verify",
        ) if spec_files else None
    except run_activity.SandboxInUseElsewhere:
        raise  # another process owns this sandbox: not this run's scope failing
    except Exception as exc:  # noqa: BLE001 -- a measurement gap, never a crash or a fix item
        logger.warning("could not diff this run for thread_id=%s", thread_id, exc_info=True)
        return _RunScope(error=str(exc))
    if not changed:
        return _RunScope()
    return _RunScope(changed=tuple(changed), known=_scope_known_routes(state, visits))


def _scope_known_routes(state: dict[str, Any], visits: Any) -> tuple[str, ...]:
    """The routes this run's scope knows: each route a changed e2e spec visits (its .goto lines), then the
    approved plan's wireframe routes."""
    stages = state.get("stages") or {}
    plan_routes = _plan_wireframe_routes((stages.get("plan") or {}).get("approved_content") or {},
                                         (stages.get("specification") or {}).get("approved_content") or {})
    return (*_routes_from_goto_lines((visits.stdout or "") if visits else ""), *plan_routes)


def _touched_routes(routes: list[str], scope: _RunScope) -> set[str]:
    """D3: which of `routes` this run touched. Pure."""
    if scope.whole_app:
        return set(routes)
    return {route for route in routes if any(access_rules.route_matches(k, route) for k in scope.known)}


def _source_file(source_url: str | None, tracked: Iterable[str]) -> str | None:
    """The one tracked file a stylesheet URL's path names, by whole path segments; None unless
    exactly one does. Pure."""
    path = urllib.parse.unquote(urllib.parse.urlsplit(source_url or "").path).strip("/")
    hits = [f for f in tracked if f == path or f.endswith(f"/{path}")] if path else []
    return hits[0] if len(hits) == 1 else None


def _reclassified(findings: list[dict[str, Any]], changed: Iterable[str], tracked: list[str]) -> list[dict[str, Any]]:
    """After the probe (D3): an advisory finding is this run's own defect, so blocking, when its
    cause.sourceURL maps to one tracked file and this run changed that file. Best-effort: a bundled
    production stylesheet names no source file, and the finding stays advisory. Pure."""
    mine = set(changed)
    return [
        {**f, "severity": "blocking"}
        if f.get("severity") == "advisory" and f.get("check") not in UI_PROBE_ADVISORY_CHECKS
        and _source_file((f.get("cause") or {}).get("sourceURL"), tracked) in mine else f
        for f in findings
    ]


async def _ui_probe_design(provider: Any, thread_id: str, design: dict[str, Any] | None) -> dict[str, Any] | None:
    """The probe's `design`, or None, which turns its brand checks off: no DESIGN.md, one with lint
    errors, or a run that never reached the code-draft hook (no `materialized`)."""
    if not design or not design.get("content") or design.get("errors") or not design.get("materialized"):
        return None
    assets = design["materialized"].get("assets") or {}
    brand = repo_design_settings.probe_design(repo_design_settings.parse_design_md(design["content"]), assets)
    logo_file = str((assets.get("logo") or {}).get("file") or "")
    if brand["logo"] and logo_file.endswith(".svg"):
        svg = await repo_files.read_repo_file(provider, thread_id, f"{repo_design_settings.ASSETS_DIR}/{logo_file}")
        brand["logo"]["svgPathData"] = repo_design_settings.svg_path_data(svg) if svg else None
    return brand


def _ui_probe_error(blocking: list[dict[str, Any]], screenshots: list[dict[str, str]], errors: list[str]) -> str:
    """The one failed_tests entry's error: every blocking finding with its fix and, when the browser
    knows it, the CSS rule behind it, then the screenshots and whatever went unscanned. Pure, but for
    its live cap."""
    lines = [f"The UI checks on the production boot found {len(blocking)} problem(s), each named by its route and viewport or by its file and line:"]
    for f in blocking:
        cause = f.get("cause") or {}
        line = f":{cause['line']}" if cause.get("line") else ""  # an inline style has none
        source = f" Set by {cause.get('property')}: {cause.get('value')} in {cause['sourceURL']}{line}." if cause.get("sourceURL") else ""
        lines.append(f"- {f.get('route')} at {f.get('viewport')} [{f.get('check')}]: {f.get('message')}{source} Fix: {f.get('fix')}")
    lines += [f"Screenshot of {s['route']} at {s['viewport']}: {s['path']}" for s in screenshots]
    if errors:
        lines.append("Not scanned: " + "; ".join(errors))
    return truncate_middle("\n".join(lines), workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS)


async def _ui_probe_findings(
    provider: Any, thread_id: str, findings: list[dict[str, Any]], scope: _RunScope,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(blocking, advisory): the probe's findings, an advisory on this run's own files reclassified."""
    findings = [f for f in findings if isinstance(f, dict)]
    if scope.changed and any(f.get("severity") == "advisory" for f in findings):
        listed = await provider.exec_in_sandbox(thread_id, "git ls-files", runs_as="agent:verify")
        findings = _reclassified(findings, scope.changed, (listed.stdout or "").splitlines())
    blocking = [f for f in findings if f.get("severity") == "blocking"]
    advisory = [f for f in findings if f.get("severity") != "blocking"]
    return blocking, advisory


async def _ui_probe_screenshots(
    provider: Any, thread_id: str, state: dict[str, Any], *,
    blocking: list[dict[str, Any]], sessions: dict[str, tuple[str | None, dict[str, Any] | None]], port: int, runner: str,
) -> list[dict[str, str]]:
    """One screenshot per failing route and viewport, in that route's own session (_route_storage_states:
    the route a finding names is the path the probe opened, its landing for a signed-in route)."""
    shot_cmd = "npx playwright screenshot" if runner == "local" else "playwright screenshot"
    screenshots: list[dict[str, str]] = []
    for route, viewport in dict.fromkeys((str(f.get("route")), str(f.get("viewport"))) for f in blocking):
        dest = f"{HISTORY_DIR}/{state.get('run_id', 'unknown')}-screens/ui-probe-{_route_slug(route)}-{viewport}.png"
        if await _screenshot_route(provider, thread_id, shot_cmd=shot_cmd, port=port, route=route, dest=dest,
                                   session=sessions.get(route, (None, None)), viewport=viewport):
            screenshots.append({"route": route, "viewport": viewport, "path": dest})
    return screenshots


def _static_probe_findings(found: Iterable[tuple[str, list[dict[str, Any]]]], masked: Any) -> list[dict[str, Any]]:
    """(check id, its findings) as blocking probe findings, so the one failed_tests entry and criterion
    14 read them as they are: the file and line ride `route` and `viewport`. Pure, but for `masked`."""
    return [
        {"check": check, "route": f.get("path"), "viewport": f"line {f.get('line')}", "severity": "blocking", "selector": None,
         "rect": None, "message": masked(str(f.get("text"))), "fix": f.get("fix"), "cause": None}
        for check, findings in found for f in findings
    ]


async def _add_static_findings(provider: Any, thread_id: str, state: dict[str, Any], probe: dict[str, Any]) -> None:
    """D2: code.design_tokens and code.responsive_widths over the lines this run changed, through the
    code gate's own scan, in every mode: YOLO turns that gate off and nothing after remediation runs
    it, so a late literal would otherwise ship. Blocking findings join the probe's. A scan with no
    verdict goes in `errors`, shown with what the probe could not reach, and blocks nothing."""
    from .gates import design_tokens_gate
    from .gates.test_coverage_gate import CHECK_DESIGN_TOKENS, CHECK_RESPONSIVE_WIDTHS

    def masked(text: str) -> str:
        """`text` with this thread's known secrets masked."""
        return redaction.mask_known(text, redaction.secrets_for(thread_id))

    try:
        scan = await design_tokens_gate.scan_design_static(provider, thread_id, state)
    except run_activity.SandboxInUseElsewhere:
        raise  # another process owns this sandbox: not this scan's failure, as at the probe's own run
    except Exception as exc:  # noqa: BLE001 -- a scan fault is a measurement gap, never a crash or a fix item
        logger.warning("static design checks could not run for thread_id=%s", thread_id, exc_info=True)
        scan = design_tokens_gate.DesignScan(infra=str(exc))
    if scan.infra or scan.no_verdict:
        probe["errors"] = [*probe["errors"], f"the static design checks: {masked(scan.infra or scan.no_verdict)}"]
    cap = design_tokens_gate.FINDINGS_SHOWN
    found = _static_probe_findings(
        ((CHECK_DESIGN_TOKENS.id, list(scan.colors[:cap])), (CHECK_RESPONSIVE_WIDTHS.id, list(scan.widths[:cap]))), masked,
    )
    if found:
        probe["blocking"], probe["status"] = [*probe["blocking"], *found], "failed"


async def _store_ui_probe(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: E2EState, *, status: str, record: dict[str, Any] | None,
    scope: _RunScope, port: int, runner: str, sessions: Any, over_cap: int, stamp: tuple[Any, Any],
) -> None:
    """The UI gate on the production boot from appscan's ui check (`status`, `record`: _check_record; "local"
    for a record written here, the check never asked for), recorded as e2e["ui_probe"], stamped with this
    run+lap like prod_routes. A measured probe's advisory finding in a file this run changed is reclassified
    blocking (_ui_probe_findings) and its status and viewports recomputed (appscan.ui_probe's own rules); each
    blocking route and viewport gets a screenshot in its route's own session (`sessions`: routes -> their
    audit sessions). Then the design notices, then the static checks on this run's changed lines
    (_add_static_findings). Blocking findings of both become ONE failed_tests entry (UI_PROBE_FAILED), and the
    stage fails into the fix loop. A probe that measured nothing records why and adds nothing to failed_tests:
    the fixer cannot repair it, and criterion 14 fails on it instead."""
    if status == "not_applicable" or record is None:
        record = app_scan.not_measured("ui", "no route could be opened: none is public, and no test persona signed in")
    probe: dict[str, Any] = dict(record or {})
    if status == "ok":  # appscan measured it: passed or failed
        probe = await _ui_probe_measured(provider, thread_id, state, probe, scope=scope, port=port, runner=runner,
                                         sessions=sessions)
    if probe["status"] in ("not_measured", "skipped") and not probe["routes_checked"]:
        probe["over_cap"] = probe["over_cap"] or over_cap
    probe["notices"] = [_masked(thread_id, n) for n in repo_design_settings.design_notices(state.get("design"))]
    probe = app_scan.stamped(probe, *stamp) or {}
    e2e["ui_probe"] = probe
    await _add_static_findings(provider, thread_id, state, probe)
    if probe["blocking"]:
        entry = {"title": UI_PROBE_FAILED, "error": _ui_probe_error(probe["blocking"], probe["screenshots"], probe["errors"])}
        if probe["screenshots"]:
            entry["screenshot"] = probe["screenshots"][0]["path"]  # e2e_fix.md: the fixer views this one first
        e2e["failed_tests"], e2e["status"] = [*(e2e.get("failed_tests") or []), entry], "failed"



async def _ui_probe_measured(
    provider: Any, thread_id: str, state: dict[str, Any], probe: dict[str, Any], *, scope: _RunScope, port: int,
    runner: str, sessions: Any,
) -> dict[str, Any]:
    """_store_ui_probe's record of a probe appscan measured: its findings reclassified (_ui_probe_findings), status
    and viewports recomputed, and a screenshot of each blocking route and viewport; a fault here leaves the probe
    not measured."""
    try:
        blocking, advisory = await _ui_probe_findings(provider, thread_id, [*probe["blocking"], *probe["advisory"]], scope)
        verdict, reason = appscan_ui.probe_status({"routesChecked": probe["routes_checked"], "errors": probe["errors"]}, blocking)
        measured = {str(v.get("viewport")): int(v.get("measured") or 0) for v in probe["viewports"]}
        viewports = [{"width": w, "height": h, "mobile": m} for w, h, m in appscan_ui.VIEWPORTS]
        probe.update(status=verdict, reason=reason, blocking=blocking, advisory=advisory,
                     viewports=appscan_ui.probe_viewports(viewports, measured, blocking, advisory))
        probe["screenshots"] = await _ui_probe_screenshots(
            provider, thread_id, state, blocking=blocking, port=port, runner=runner,
            sessions=sessions(list(dict.fromkeys(str(f.get("route")) for f in blocking))),
        )
        return probe
    except run_activity.SandboxInUseElsewhere:
        raise  # another process owns this sandbox: not this probe's failure, as at the boot's own sweep
    except Exception as exc:  # noqa: BLE001 -- a probe fault is a measurement gap, never a crash or a fix item
        logger.warning("ui probe could not be recorded for thread_id=%s", thread_id, exc_info=True)
        return dict(app_scan.not_measured("ui", f"the UI probe could not run: {_masked(thread_id, str(exc))}") or {})


# Where the production builds publish: under the repo's gitignored out/ (git_ops.BUILD_OUTPUT_DIRS),
# absolute because prod_boot.recipe requires it. /workspace/repo is the sandbox's repo root, an image
# fact (sandbox/provider.py's GIT_WORK_TREE), not a tunable.
PROD_OUT_ROOT = "/workspace/repo/out/ratifyr-prod"
PROD_BOOT_FAILED = "production boot failed"


# The marker the platform's own boot-failure items carry ("app startup", "app readiness", "<process> readiness",
# PROD_BOOT_FAILED, and a production sign-in or route failure on the start file's boot: _start_file_item). Never a
# title match: a Playwright test may be named anything, and its parsed failure carries no "kind".
BOOT_FAILURE = "boot"


def boot_failure(failed_tests: list[dict[str, Any]] | None) -> bool:
    """Whether this lap's failures include one of the platform's boot failures (kind BOOT_FAILURE): the one case an
    e2e fix lap may change the start file (fixer_guard.START_FILE). Pure."""
    return any(f.get("kind") == BOOT_FAILURE for f in failed_tests or [])
PROD_SIGN_IN_FAILED = "production boot sign-in"


def _production_plan(tiers: list[tuple[dict[str, Any], int, str, str]]) -> list[dict[str, Any]]:
    """Per tier the development boot brought up (candidate, port, its exports, its command), in boot
    order: how the production boot builds and starts it -- on that same port (P2), with the same
    exports in front (WEB_ORIGIN, the API URLs; a build bakes some in, as Next inlines NEXT_PUBLIC_*),
    and its log (the build's output, then the boot's). A tier prod_boot.recipe has no recipe for boots
    its development command again, with the development switches, labelled "development" (P9).

    P21: a production tier's switches -- _PROD_BOOT_ENV plus the recipe's own (NODE_ENV=production,
    ASPNETCORE_URLS, ...) -- are its `env`, set last on the build and the boot alike (`env ... sh -c`,
    after the launcher loads app.env), so no app.env value can flip either into another mode. Each
    build clears its own out dir first. Pure."""
    plan: list[dict[str, Any]] = []
    for index, (candidate, port, prefix, dev_command) in enumerate(tiers, start=1):
        out_dir = f"{PROD_OUT_ROOT}/{index}"
        log = f"agent-work/e2e-prod-{index}.log"  # masked with the other app logs (app_config)
        recipe = prod_boot.recipe(candidate, port, out_dir)
        if recipe is None:
            plan.append({"candidate": candidate, "port": port, "boot": "development", "build": None,
                         "start": dev_command, "env": _DEBUG_BOOT_ENV, "log": log})
            continue
        env = " ".join([_PROD_BOOT_ENV, *(f"{name}={shlex.quote(value)}" for name, value in recipe["env"].items())])
        build = None
        if recipe["build"]:
            inner = f"{prefix}rm -rf {shlex.quote(out_dir)} && {recipe['build']}"
            build = f"env {env} sh -c {shlex.quote(inner)} > {shlex.quote(log)} 2>&1"
        plan.append({"candidate": candidate, "port": port, "boot": "production", "build": build,
                     "start": f"{prefix}{recipe['start']}", "env": env, "log": log})
    return plan


def _fix_log_path(e2e: dict[str, Any]) -> str:
    """The app log the fix prompt carries: the production boot's (the failing tier's, else the app's)
    when every failure this lap came from the production phase -- a build, a boot, the sign-in or
    Lighthouse -- else the development app's. Pure."""
    prod = e2e.get("prod_boot") or {}
    if prod.get("log") and prod.get("failures_before") == 0 and e2e.get("failed_tests"):
        return str(prod["log"])
    return workflow_config.E2E_APP_LOG_PATH


def _masked(thread_id: str, text: str) -> str:
    """`text` with every secret this run registered masked."""
    return redaction.mask_known(text, redaction.secrets_for(thread_id))


def _prod_boot_failed(e2e: E2EState, record: dict[str, Any], error: str, title: str = PROD_BOOT_FAILED) -> None:
    """One production-boot step failed: its fix item (a boot failure when it is PROD_BOOT_FAILED: the fixer may
    change the start file), no Lighthouse this lap, and the record says why."""
    _append_failures(e2e, [{"title": title, "error": error, **({"kind": BOOT_FAILURE} if title == PROD_BOOT_FAILED else {})}])
    e2e["lighthouse"] = None
    record["error"] = error


async def _stop_development_boot(
    provider: Any, thread_id: str, e2e: E2EState, record: dict[str, Any], app_slot: contextlib.AsyncExitStack,
    plan: list[dict[str, Any]],
) -> bool:
    """1. Stop the development boot: release the apps' slot (the blocking sweep would wait on it), then
    sweep -- every agent process, waiting until they are gone. The fake IdP is vscode's: it stays up.
    False when the stop failed (`e2e` and `record` say why)."""
    await app_slot.aclose()
    try:
        await agent_sweep.sweep(provider, thread_id)
    except run_activity.SandboxInUseElsewhere:
        raise  # another process owns this sandbox: not this boot's failure, as at the dev boot's sweep
    except Exception as exc:  # noqa: BLE001 -- a stop that failed is this boot's failure, never a crash
        _prod_boot_failed(e2e, record, f"the development boot could not be stopped for the production boot: {_masked(thread_id, str(exc))}")
        return False
    # Review Focus 1: every port free before it is bound again -- never a boot racing a listener the
    # stop left behind, and never a readiness wait that times out on the wrong process.
    bound = sorted({t["port"] for t in plan} & await _listening_ports(provider, thread_id))
    if bound:
        _prod_boot_failed(
            e2e, record,
            f"port(s) {', '.join(map(str, bound))} still had a listener after the development boot was "
            "stopped, so the production boot could not start on them",
        )
        return False
    return True


async def _build_production_tiers(
    provider: Any, thread_id: str, e2e: E2EState, record: dict[str, Any], plan: list[dict[str, Any]],
) -> bool:
    """3. Build with the boot's own env (P21: `agent:app`, the tier's switches set last), under the
    tree-build lock like every platform build, inside an in-container `timeout`; the exec's bound adds
    the lock wait and the docker margin. Its output goes to the tier's log. False when a build failed."""
    head, tail = workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS
    limit = workflow_config.AIDW_PROD_BUILD_TIMEOUT_SECONDS
    for t in plan:
        if not t["build"]:
            continue
        record["log"] = t["log"]
        locked, exec_timeout = with_tree_build_lock(t["build"], limit)
        built = await provider.exec_in_sandbox(thread_id, locked, runs_as="agent:app", timeout_seconds=exec_timeout)
        if built.ok:
            continue
        path = t["candidate"].get("path") or "."
        if built.returncode == LOCK_WAIT_EXCEEDED_EXIT:
            e2e["cannot_verify"] = True  # escalates, never a fix lap: nothing the app's code did
            _prod_boot_failed(
                e2e, record,
                f"the production build of {path} never ran: another platform build or test held the sandbox's "
                "build lock past AIDW_TREE_BUILD_LOCK_WAIT_SECONDS -- a platform fault the e2e fixer cannot "
                "repair, so this run escalates", title="production build (platform)",
            )
            return False
        # 124: `timeout`'s own limit; 137: still running at its kill grace (tree_build_lock).
        ran_out = f", still running at its {limit}s limit" if built.returncode in (124, 137) else ""
        log = await _boot_log_tail(provider, thread_id, t["log"], head, tail) or truncate_middle(
            _masked(thread_id, f"{built.stdout or ''}{built.stderr or ''}"), head, tail)
        _prod_boot_failed(
            e2e, record,
            f"the production build of {path} (`{_masked(thread_id, t['build'])}`) failed (exit {built.returncode}{ran_out}) "
            f"-- log:\n{log}",
        )
        return False
    return True


async def _boot_production_tiers(
    provider: Any, thread_id: str, e2e: E2EState, record: dict[str, Any], plan: list[dict[str, Any]],
) -> bool:
    """4. Boot each tier on its port, in the development boot's order (services first); a tier another one
    serves (prod_via, no start) is only waited for. False when one never answered."""
    head, tail = workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS
    for index, t in enumerate(plan, start=1):
        record["log"] = t["log"]
        if t["start"]:
            await _boot_process(provider, thread_id, t["start"], t["log"], f"e2e-prod-{index}", env=t["env"])
        if not await _wait_ready(provider, thread_id, t["port"], ready=t.get("ready")):
            log_tail = await _boot_log_tail(provider, thread_id, t["log"], head, tail)
            served = f" (served by {t['via']})" if t.get("via") else ""
            _prod_boot_failed(
                e2e, record,
                f"the {t['boot']} boot of {t['candidate'].get('path') or '.'}{served} never answered on port {t['port']} "
                f"within {workflow_config.E2E_APP_READY_TIMEOUT_SECONDS}s -- log tail:\n{log_tail}",
            )
            return False
    return True


async def _production_sign_in(
    provider: Any, thread_id: str, e2e: E2EState, *, primary: dict[str, Any], personas: list[dict[str, Any]],
    config_dir: str, runner: str, routes: list[str], anonymous: list[str], configured: Any,
) -> set[str]:
    """5. Sign the personas in again (P3), through the suite's own global setup and storage-state files.
    Its sessions exist only where a suite ran -- as on the development boot. Returns the saved sessions."""
    saved: set[str] = set()
    if not (e2e.get("suite") and personas):
        return saved
    head, tail = workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS
    files = [_auth_file(config_dir, p) for p in personas]
    # The development sessions go first: a file left from them must never pass for a fresh one.
    cleared = await provider.exec_in_sandbox(thread_id, "rm -f -- " + " ".join(shlex.quote(f) for f in files), runs_as="agent")
    if not cleared.ok:
        _append_failures(e2e, [{"title": PROD_SIGN_IN_FAILED, "error": (
            "the development boot's saved sessions could not be removed before the personas signed in to the "
            "app built for production, so no session could be trusted as fresh: "
            + truncate_middle(_masked(thread_id, f"{cleared.stdout or ''}{cleared.stderr or ''}"), head, tail)
        )}])
        return saved
    signed_in = await provider.exec_in_sandbox(
        thread_id,
        _playwright_suite_command(config_dir, runner, primary["port"], personas, e2e.get("idp_url"),
                                  _login_path(routes, anonymous), config_set=configured, setup_only=True),
        timeout_seconds=workflow_config.E2E_SUITE_TIMEOUT_SECONDS + workflow_config.SANDBOX_DOCKER_TIMEOUT_SECONDS,
        runs_as="agent",
    )
    saved = await _saved_sessions(provider, thread_id, files)
    missing = [p["name"] for p in personas if _auth_file(config_dir, p) not in saved]
    if missing:
        output = truncate_middle(_masked(thread_id, f"{signed_in.stdout or ''}{signed_in.stderr or ''}"), head, tail)
        item = _start_file_item(((e2e.get("prod_boot") or {}).get("tiers") or []))
        error = " ".join(filter(None, [
            f"these test personas could not sign in to the app built for production: {', '.join(missing)}. "
            "They signed in through the identity provider exactly as the suite's own setup does; fix how "
            "the production build signs a user in and keeps the session.", item.pop("note", ""), "Output:\n" + output,
        ]))
        _append_failures(e2e, [{"title": PROD_SIGN_IN_FAILED, "error": error, **item}])
    return saved


def _production_boot_record(plan: list[dict[str, Any]], e2e: E2EState) -> dict[str, Any]:
    """The production boot's record, failed until it boots: each tier's path, port, boot kind and log, and
    what _fix_log_path reads. Pure."""
    return {
        "status": "failed", "error": None,
        "tiers": [{"path": str(t["candidate"].get("path") or "."), "port": t["port"], "boot": t["boot"], "log": t["log"],
                   **({"tier": t["tier"]} if t.get("tier") else {}),
                   **({"file_commands": t["file_commands"]} if t.get("file_commands") else {})} for t in plan],
        # What _fix_log_path reads: this phase's log, and how many failures the dev checks left.
        "log": None, "failures_before": len(e2e.get("failed_tests") or []),
    }


async def _production_boot_checks(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: E2EState, app_slot: contextlib.AsyncExitStack, *,
    plan: list[dict[str, Any]], idp_overrides: dict[str, str], api_env_names: list[str],
    sess_row: dict[str, Any] | None, personas: list[dict[str, Any]], config_dir: str, runner: str,
    routes: list[str], anonymous: list[str],
) -> tuple[str | None, set[str]]:
    """The production boot (design 2026-10-24), after every development-boot check: stop the dev app,
    write the app env again and hold on a blank required value (P22: before the build, which reads it),
    build each tier (`plan`: _production_plan's, or _start_file_plan's), boot each on its development port (P2: AUTH_URL and the IdP's
    redirect URIs stay valid), and sign the personas in afresh (P3). Returns (the config hold's reason,
    else None -- the caller holds; the persona sessions saved on this boot, which _production_scans loads);
    everything else lands on `e2e`. The appscan checks of this boot (Lighthouse, the UI probe, the route
    check, ZAP) are _production_scans'.

    A step that fails is one failed_tests entry, PROD_BOOT_FAILED, carrying its masked log: this lap
    then measures no Lighthouse (None, never the development boot's score) and no UI probe, and
    e2e["prod_boot"] says why. A build whose lock wait ran out never ran -- a platform fault: cannot_verify, never a fix lap.
    The apps booted here run until _finalize_run, held by the attempt's app slot."""
    record = _production_boot_record(plan, e2e)
    for tier in record["tiers"]:  # a person's start command may carry a literal value the run registered as secret
        tier.update({"file_commands": _masked(thread_id, tier["file_commands"])} if "file_commands" in tier else {})
    e2e["prod_boot"] = record

    if not await _stop_development_boot(provider, thread_id, e2e, record, app_slot, plan):
        return None, set()

    # 2. The env every build and boot below gets (app.env, which the app mode loads), written again
    # (same platform values: the ports, so AUTH_URL, are unchanged), and the same hold as the
    # development boot's on a blank required value.
    app_env, hold = await _boot_env_and_hold(
        provider, thread_id, e2e, sess_row=sess_row, idp_overrides=idp_overrides, api_env_names=api_env_names,
    )
    if hold:
        record["status"] = "held"
        return hold, set()

    if not await _build_production_tiers(provider, thread_id, e2e, record, plan):
        return None, set()

    await app_slot.enter_async_context(agent_sweep.agent_slot(thread_id, "agent:app"))
    if not await _boot_production_tiers(provider, thread_id, e2e, record, plan):
        return None, set()
    record["status"] = "booted"
    primary = next((t for t in plan if t.get("primary")), plan[-1])  # the app the suite drives: marked, else booted last
    record["log"] = primary["log"]  # what a sign-in or Lighthouse failure points the fixer at

    saved = await _production_sign_in(
        provider, thread_id, e2e, primary=primary, personas=personas, config_dir=config_dir, runner=runner,
        routes=routes, anonymous=anonymous, configured=app_env.configured,
    )
    widest = _widest_persona(personas)
    e2e["storage_state"] = _auth_file(config_dir, widest) if widest is not None and _auth_file(config_dir, widest) in saved else None
    return None, saved


async def _hold_for_config(
    provider: Any, thread_id: str, state: dict[str, Any], e2e: E2EState, app_slot: contextlib.AsyncExitStack, reason: str,
) -> dict[str, Any]:
    """Spec Goal 8: this attempt ends held for a person (app_config.startup_blocker's `reason` names
    why) -- torn down like every exit (_finalize_run), recorded through graph._config_hold (exit 3),
    and routed to END by make_e2e_route_after_run: no fix lap, no escalation."""
    from .graph import _config_hold  # lazy: graph imports this module

    e2e.update(status="failed", total=0, passed=0, screenshots=[], failed_tests=[], config_hold=reason)
    result = await _finalize_run(provider, thread_id, e2e, app_slot)
    return {**result, "run_failure": await _config_hold(thread_id, state, reason, stage="e2e")}


async def _waiting_failures(
    provider: Any, thread_id: str, failed_tests: list[dict[str, Any]], blank: set[str],
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """(the real failures, {waiting test title: its settings}) for this boot's `blank` set
    (app_config.waiting_on_config). A synthetic failure (app readiness, lighthouse, ...) has no
    [config:] marker, so it never waits."""
    waiting = await app_config.waiting_on_config(
        provider, thread_id, [str(t.get("title") or "") for t in failed_tests], blank=blank,
    )
    return [t for t in failed_tests if t.get("title") not in waiting], waiting


async def _not_applicable_failures(
    provider: Any, thread_id: str, failed_tests: list[dict[str, Any]], configured: set[str],
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """(the real failures, {not-applicable test title: its settings}) for this boot's `configured`
    names (app_config.AppEnv.configured, what E2E_CONFIG_SET carried): app_config.not_applicable_on_config
    (every tagged name set AND read by the app's code) over the titles whose every entry SKIPPED
    (test_results flags it) -- one that failed in any project stays a failure, as does a synthetic
    failure (no tag)."""
    failed = {t.get("title") for t in failed_tests if not t.get("skipped")}
    skipped = {str(t.get("title") or "") for t in failed_tests if t.get("skipped")} - failed
    not_applicable = await app_config.not_applicable_on_config(provider, thread_id, sorted(skipped), configured=configured)
    return [t for t in failed_tests if t.get("title") not in not_applicable], not_applicable


def _classified_outcomes(outcomes: dict[str, str], waiting: Iterable[str], not_applicable: Iterable[str]) -> dict[str, str]:
    """browser_outcomes' map: a non-passing test waiting on config reads "waiting", a not-applicable
    one "not_applicable" (live fix 9); every other outcome as reported. Pure."""
    waiting, not_applicable = set(waiting), set(not_applicable)
    return {
        title: ("waiting" if title in waiting else "not_applicable" if title in not_applicable else outcome) if outcome == "fail" else outcome
        for title, outcome in outcomes.items()
    }


def _waiting_shots(found: list[tuple[str, str]], screenshots: list[str], waiting: Iterable[str]) -> set[str]:
    """The harvested captures (`screenshots`, named 1:1 from `found`'s (title, path)) of the tests
    excused from the verdict -- waiting on config, or not applicable while set (live fix 9): never
    counted by the blank-screenshot gate -- such a test failed or skipped itself on its setting's
    state, so it may never have rendered (live fix 6). Pure."""
    waiting = set(waiting)
    return {shot for shot, (title, _path) in zip(screenshots, found) if title in waiting}


def _waiting_ac_ids(waiting: Iterable[str]) -> list[str]:
    """The criteria the excused tests (waiting on config, or not applicable while set: live fix 9) name:
    such a test stands in for its criterion at the wireframe checks, as a waiting failure already does
    (live fix 6). Pure."""
    return sorted({ac_id for title in waiting for ac_id in test_results.attributed_ac_ids(title)[0]})


def _zap_fix_alerts(e2e: dict[str, Any], *, lows_allowed: bool) -> tuple[list[dict[str, Any]], bool]:
    """(the ZAP alerts this fix lap is sent, whether Lows are among them): every Medium/High of this
    lap's scan, whatever its status (a partial scan's findings are real), plus its Lows while the
    run's Low laps last (AIDW_ZAP_LOW_FIX_LAPS, counted by e2e_fix_node in e2e["zap_low_fix_laps"];
    plan rev 4 D3) and `lows_allowed` (False in YOLO: never sent there, even on a failing-test lap).
    Pure."""
    zap = e2e.get("zap")
    if not zap:
        return [], False
    lows = (zap_report.fixable(zap, zap_report.LOW_RISKS)
            if lows_allowed and int(e2e.get("zap_low_fix_laps") or 0) < workflow_config.AIDW_ZAP_LOW_FIX_LAPS else [])
    return zap_report.fixable(zap) + lows, bool(lows)


def _e2e_fix_prompt(e2e: dict[str, Any], log_tail: str, *, lows_allowed: bool = True) -> str:
    """The fix lap's human message: this lap's real failures (a waiting test is never among them) and
    the settings with no value at the boot, which a fix must not work around (spec Goal 8)."""
    alerts = zap_report.fix_entries(_zap_fix_alerts(e2e, lows_allowed=lows_allowed)[0])
    return render_prompt(
        E2E_FIX_HUMAN_TEMPLATE,
        failed_tests_json=json.dumps(e2e.get("failed_tests") or [], indent=2),
        security_alerts_json=json.dumps(alerts, indent=2),
        app_log_tail=log_tail or "(no app log captured)",
        blank_config=", ".join(e2e.get("config_blank") or []) or "(none)",
    )


async def _mint_persona_bearer(
    provider: Any, thread_id: str, e2e: dict[str, Any], idp_overrides: dict[str, str], persona: dict[str, Any],
) -> str | None:
    """A `valid` bearer token for one of the platform's test personas, minted by the platform's own
    fake IdP so the scan can reach that persona's pages. Returns `"Bearer <token>"` (registered for
    masking first), or None when the IdP can't mint one -- the scan then covers that tier signed out."""
    port, tenant = e2e.get("idp_port"), idp_overrides.get("AzureAd__TenantId")
    if not port or not tenant:
        return None
    try:
        secret = await fake_idp.mint_secret(provider, thread_id)
    except RuntimeError as exc:
        logger.warning("zap: no mint secret available; the API tier is scanned signed out (%s)", exc)
        return None
    body = json.dumps({"subject": fake_idp.deterministic_oid(str(persona.get("name") or "")), "variant": "valid"})
    # The mint secret rides on stdin only (never argv/env/log, R10); the IdP is HTTPS on loopback.
    minted = await provider.exec_in_sandbox(
        thread_id,
        f"curl -q -s --max-time {workflow_config.AIDW_ZAP_MINT_CURL_TIMEOUT_SECONDS} --cacert {shlex.quote(fake_idp.CA_PATH)} -H @- "
        f"-H 'Content-Type: application/json' -X POST {shlex.quote(fake_idp.mint_url(port, tenant))} "
        f"--data {shlex.quote(body)}",
        runs_as="platform", stdin=f"{fake_idp.MINT_HEADER}: {secret}".encode(),
    )
    try:
        token = str((json.loads(minted.stdout or "{}") or {}).get("token") or "")
    except ValueError:
        token = ""
    if not minted.ok or not token:
        logger.warning("zap: the fake IdP did not mint a scan token (exit %s); the API tier is scanned signed out", minted.returncode)
        return None
    header = f"Bearer {token}"
    redaction.register_secrets(thread_id, token)  # the bare token AND the whole header: evidence may show either
    redaction.register_secrets(thread_id, header)
    return header


# --- Production route check (plan 2026-11-02 rev 4, A) ------------------------------------------
# appscan's routes check requests every route the run knows on every production-booted tier, signed in
# as the widest test persona (the targets below): a 5xx, a hang, a redirect loop, or a declared route
# that 404s on every tier blocks -- ONE failed_tests entry, so the e2e fixer repairs the production
# build, in every mode (production-boot health is never advisory). The verdict rules are
# appscan.probe.verdicts; this section gathers the targets and records the result.
PROD_ROUTES_FAILED = "production boot routes"
_PROD_ROUTES_FEEDBACK_MAX = 12  # blocking routes named in the one failed_tests entry; the rest are counted


def _candidate_maps(e2e: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """(class by path, framework by path) over the run's app candidates, paths normalized (a start file's cwd may
    read "./apps/web"). The framework always comes from discovery, never from the agent-written start file: it
    scopes appscan's per-framework ZAP filters. A path's first named framework wins (one Next app is two records)."""
    class_by_path: dict[str, str] = {}
    fw_by_path: dict[str, str] = {}
    for c in e2e.get("app_candidates") or []:
        path = posixpath.normpath(str(c.get("path") or "."))
        class_by_path[path] = _candidate_class(c)
        if framework := str(c.get("framework") or "").strip().lower():
            fw_by_path.setdefault(path, framework)
    return class_by_path, fw_by_path


async def _prod_scan_credentials(
    provider: Any, thread_id: str, e2e: dict[str, Any], *, idp_overrides: dict[str, str], widest: dict[str, Any] | None,
) -> tuple[str, str | None]:
    """(cookie header, bearer) for the widest persona, every credential value registered for masking."""
    cookie_header = appscan_probe.cookie_header_for_app(await repo_files.read_repo_file(provider, thread_id, e2e["storage_state"]) or "") \
        if widest and e2e.get("storage_state") else ""
    if cookie_header:  # register the whole header AND each bare cookie value: ZAP evidence may show either
        redaction.register_secrets(thread_id, cookie_header)
        for pair in cookie_header.split("; "):
            _, _, value = pair.partition("=")
            if value:
                redaction.register_secrets(thread_id, value)
    bearer = await _mint_persona_bearer(provider, thread_id, e2e, idp_overrides, widest) if widest else None
    return cookie_header, bearer


def _prod_scan_target_rows(
    booted: list[dict[str, Any]], class_by_path: dict[str, str], fw_by_path: dict[str, str],
    cookie_header: str, bearer: str | None,
) -> list[dict[str, Any]]:
    """One target per production-booted tier: {base_url, tier: ui|api, credential, framework, log}."""
    targets: list[dict[str, Any]] = []
    for tier in booted:
        tier_path = posixpath.normpath(str(tier.get("path") or "."))
        # A start-file tier says what it is; a discovered one, its candidate's class.
        is_api = tier["tier"] == "api" if tier.get("tier") else class_by_path.get(tier_path) in ("api", "azure_function")
        credential = None
        if is_api and bearer:
            credential = {"kind": "bearer", "header_value": bearer}
        elif not is_api and cookie_header:
            credential = {"kind": "cookie", "header_value": cookie_header}
        # framework per booted tier (not all candidates): appscan's ZAP scopes its per-framework
        # default filters to THIS tier's origin only.
        targets.append({"base_url": f"http://127.0.0.1:{tier['port']}", "tier": "api" if is_api else "ui",
                        "credential": credential, "framework": fw_by_path.get(tier_path, ""), "log": tier.get("log")})
    return targets


async def _prod_scan_targets(
    provider: Any, thread_id: str, e2e: dict[str, Any], *, idp_overrides: dict[str, str], personas: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str]:
    """(targets, why there are none) for the production-boot checks -- the route check and ZAP share
    them (app_scan.prod_targets). One target per production-booted tier: {base_url, tier: ui|api,
    credential, framework, log}. The credential is the widest persona's: its session cookie for a UI
    tier, a bearer the fake IdP mints for an API tier (the scan's api credential); none when there is no
    persona (sign-in preserved/off, or no suite). Every credential value is registered for masking. Never
    raises: a mint or read error is the reason, and both checks record it as a check that could not run."""
    prod = e2e.get("prod_boot") or {}
    booted = [t for t in (prod.get("tiers") or []) if t.get("boot") == "production"]
    if prod.get("status") != "booted" or not booted:
        # The production boot didn't come up (or only a no-recipe development boot): nothing to check
        # here. The boot failure is already its own failed_tests entry.
        return [], f"no production boot to scan ({prod.get('status') or 'none'})"
    try:
        widest = _widest_persona(personas) if personas else None
        class_by_path, fw_by_path = _candidate_maps(e2e)
        cookie_header, bearer = await _prod_scan_credentials(
            provider, thread_id, e2e, idp_overrides=idp_overrides, widest=widest,
        )
    except Exception as exc:  # noqa: BLE001 -- a sign-in that can't be prepared is a measurement gap, never a crash
        logger.warning("production-boot checks: sign-in could not be prepared for thread_id=%s", thread_id, exc_info=True)
        return [], f"the production-boot sign-in could not be prepared: {redaction.mask_known(str(exc), redaction.secrets_for(thread_id))}"
    return _prod_scan_target_rows(booted, class_by_path, fw_by_path, cookie_header, bearer), ""


async def _record_prod_route_failures(
    provider: Any, thread_id: str, e2e: dict[str, Any], targets: list[dict[str, Any]], blocking: list[dict[str, Any]],
) -> None:
    """Blocking rows become ONE failed_tests entry carrying each failing tier's log tail. A row's origin
    is the scanned target's -- a ui tier on localhost (app_scan.prod_targets), its _prod_scan_targets row
    on 127.0.0.1 -- so the tier is found by port."""
    head, tail = workflow_config.E2E_BOOT_FAILURE_LOG_HEAD_CHARS, workflow_config.E2E_BOOT_FAILURE_LOG_TAIL_CHARS
    logs: list[str] = []
    for origin in dict.fromkeys(r["origin"] for r in blocking if r["verdict"] == "error"):
        port = urllib.parse.urlsplit(str(origin)).port
        log_path = next((t.get("log") for t in targets if urllib.parse.urlsplit(t["base_url"]).port == port), None)
        if log_path:
            logs.append(f"log of {origin}:\n{await _boot_log_tail(provider, thread_id, log_path, head, tail)}")
    item = _start_file_item(((e2e.get("prod_boot") or {}).get("tiers") or []))
    error = "\n".join(filter(None, [item.pop("note", ""), appscan_probe.feedback(blocking, _PROD_ROUTES_FEEDBACK_MAX, logs)]))
    _append_failures(e2e, [{"title": PROD_ROUTES_FAILED, "error": error, **item}])


def _unchecked_tiers(e2e: dict[str, Any]) -> list[str]:
    """The production boot's tiers that booted for development (no production recipe): the route check does
    not check them. Pure."""
    return [str(t.get("path") or ".") for t in ((e2e.get("prod_boot") or {}).get("tiers") or [])
            if t.get("boot") != "production"]


def make_e2e_route_after_run():
    """pass ("measure" inside a report fix lap) / fix / escalate / hold. A report lap has its own e2e
    fix budget, AIDW_REPORT_GATE_E2E_FIX_LAPS; report_fix reset the attempt counter (spec §6.2(5)).
    "hold": the app can't start until a person gives a setting a value (spec 2026-10-21 Goal 8) --
    END. A failure waiting on config is not in failed_tests, so it never routes to fix."""
    from .report_gate_nodes import report_lap_active  # local: report_gate_nodes' imports reach back here

    def route(state: dict[str, Any]) -> str:
        """After an e2e lap: hold for config, escalate without a sandbox, fix while failures or blocking ZAP
        alerts remain under the lap cap, else pass (or measure, in a report lap) or escalate."""
        e2e = state.get("e2e") or default_e2e_state()
        in_report_lap = report_lap_active(state)
        if e2e.get("config_hold"):
            return "hold"
        if e2e.get("cannot_verify"):
            return "escalate"  # no sandbox -- never loop or pass, a human must see it
        # Medium/High ZAP alerts from a production boot drive a fix lap, from a partial scan too (plan
        # rev 4 B: its findings are real) -- except in YOLO, which records them for criterion 13 but
        # runs no fix lap, exactly like the auth probe (P1). They never enter failed_tests, so
        # criterion 6b (tests pass) is untouched. Low alerts (D3) get a fix lap while the run's Low laps
        # last and never block: out of attempts with only Lows left, the run moves on.
        zap = e2e.get("zap")
        enforced = _auth_violation_blocks(state)
        zap_blocks = bool(zap) and bool(zap_report.fixable(zap)) and enforced
        cap = workflow_config.AIDW_REPORT_GATE_E2E_FIX_LAPS if in_report_lap else workflow_config.E2E_MAX_FIX_CYCLES
        # A Low-only lap needs headroom (final review M9): never the last attempt, which a Low fix that
        # regressed something would leave no lap to repair.
        low_lap = _zap_fix_alerts(e2e, lows_allowed=enforced)[1] and e2e.get("attempt", 0) + 1 < cap
        must_fix = bool(e2e.get("failed_tests")) or zap_blocks
        if not must_fix and not low_lap:
            return "measure" if in_report_lap else "pass"
        if e2e.get("attempt", 0) < cap:
            return "fix"
        if not must_fix:
            return "measure" if in_report_lap else "pass"
        return "escalate"

    return route


_NAME_STATUS_TO_KIND = {"A": "created", "D": "deleted"}


def _e2e_fix_related_ac_ids(failed_tests: list[dict[str, Any]] | None) -> list[str]:
    """Pure: the AC id(s) named by this lap's own failing tests -- see E2E_FIX_FILE_ATTRIBUTION_PATH's
    comment for why this (not an LLM self-report) is this stage's file-to-AC attribution signal."""
    return sorted({
        ac_id
        for test_name in {t.get("title", "") for t in (failed_tests or [])}
        for ac_id in test_results.attributed_ac_ids(test_name)[0]
    })


def _parse_name_status_diff(raw: str) -> list[dict[str, str]]:
    """Pure: `git diff --name-status` output -> [{path, change_kind}], change_kind in
    created/deleted/modified. A rename row is 3 tab-separated fields (`R100\told\tnew`), not 2 --
    splitting on the FIRST tab only would leave `old\tnew` glued together as one garbled path, so
    this splits on every tab and always takes the LAST field, which is the path git actually left on
    disk for both a normal 2-field row and a 3-field rename row alike. Falls through to 'modified'
    for a rename's 'R###'-prefixed status -- the file's CONTENT wasn't necessarily touched, but it
    is still real evidence something in this AC's area changed."""
    changed: list[dict[str, str]] = []
    for row in raw.splitlines():
        parts = row.split("\t")
        if len(parts) < 2 or not parts[-1].strip():
            continue
        changed.append({"path": parts[-1].strip(), "change_kind": _NAME_STATUS_TO_KIND.get(parts[0][:1], "modified")})
    return changed


async def _record_fix_attribution(
    provider: Any, thread_id: str, e2e: dict[str, Any], pre_fix_sha: str | None, timed_out: str,
) -> None:
    """Appends this fix lap's file-to-AC attribution (E2E_FIX_FILE_ATTRIBUTION_PATH): the files it changed
    since `pre_fix_sha` against the criteria its failing tests name -- only for a lap that ran from a known
    commit. Best-effort: a failure is logged, never raised."""
    if pre_fix_sha and not timed_out:
        try:
            related_ac_ids = _e2e_fix_related_ac_ids(e2e.get("failed_tests"))
            if related_ac_ids:
                status_result = await provider.exec_in_sandbox(
                    thread_id, f"git diff --name-status {pre_fix_sha} -- . ':!.ai-dev-workflow'", runs_as="platform",
                )
                changed_files = _parse_name_status_diff(status_result.stdout or "")
                if changed_files:
                    existing = await repo_files.read_repo_file(
                        provider, thread_id, workflow_persistence.E2E_FIX_FILE_ATTRIBUTION_PATH
                    ) or ""
                    new_line = json.dumps({"changed_files": changed_files, "related_ac_ids": related_ac_ids})
                    await repo_files.write_repo_file(
                        provider, thread_id, workflow_persistence.E2E_FIX_FILE_ATTRIBUTION_PATH, existing + new_line + "\n"
                    )
        except Exception:  # noqa: BLE001 -- degrade the traceability matrix's file list, never this fix lap
            logger.warning("e2e fix: file-to-AC attribution failed for thread_id=%s", thread_id, exc_info=True)


def fix_turn_model(thread_id: str, stage_key: str, fix_lap: int, state: dict[str, Any]) -> BaseChatModel:
    """The chat model for one e2e-style fix lap (e2e_fix_node's, and test_hardening_fix_node's, same
    shape): a FRESH `fix` session per lap (run_id + lap in the session key -- see e2e_fix_node's comment
    on the reused session that poisoned the loop), e2e's draft model else minimal-code-to-green's, in
    autopilot, in this thread's sandbox. Task 3b (Part 2 Ruling 10) fix-round-2: run_id goes to the model
    too, so the turn's tool-call RunEvents (copilot_chat_model._agenerate_inner, the same building as
    graph.py's draft/audit/fix sites) carry the real run instead of "unknown" -- the same sentinel
    fallback convention as graph.py."""
    return get_chat_model_for_thread(
        thread_id,
        stage_key,
        lap_role("fix", state.get("run_id", "run"), fix_lap),
        provider=state["provider"],
        run_id=state.get("run_id", "unknown"),
        model_name=model_config.get_model_name("e2e", "draft", state["provider"]) or model_config.get_model_name("minimal-code-to-green", "draft", state["provider"]),
        sandbox=sandbox_registry.get(thread_id),
        agent_mode="autopilot",
    )


async def e2e_fix_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """One e2e fix turn: builds the brief from the failures, the masked app log and the ZAP alerts, runs the
    fixer, counts the lap, records it in the ledger and commits the change; a no-op without a sandbox."""
    thread_id = config["configurable"]["thread_id"]
    e2e = dict(state.get("e2e") or default_e2e_state())
    if sandbox_registry.get(thread_id) is None:
        return {"e2e": e2e}

    provider = get_sandbox_provider()
    pre_fix_sha_result = await provider.exec_in_sandbox(thread_id, "git rev-parse HEAD 2>/dev/null || true", runs_as="platform")
    pre_fix_sha = (pre_fix_sha_result.stdout or "").strip() or None
    # C2: the app logs and Playwright's report on disk are masked before the turn can read them, and
    # so is everything the prompt carries from them (the log tail, the failing tests' errors).
    await app_config.mask_app_logs(provider, thread_id)
    # The production boot's log when only it failed this lap (_fix_log_path), else the dev app's.
    log_tail = await _boot_log_tail(
        provider, thread_id, _fix_log_path(e2e),
        workflow_config.E2E_FIX_APP_LOG_HEAD_CHARS, workflow_config.E2E_FIX_APP_LOG_TAIL_CHARS,
    )
    lows_allowed = _auth_violation_blocks(state)  # YOLO fix laps never send Lows (user decision, plan rev 4 D3)
    prompt = redaction.mask_known(_e2e_fix_prompt(e2e, log_tail, lows_allowed=lows_allowed), redaction.secrets_for(thread_id))
    if _zap_fix_alerts(e2e, lows_allowed=lows_allowed)[1]:  # this lap is sent the scan's Lows: one of the run's Low laps
        e2e["zap_low_fix_laps"] = int(e2e.get("zap_low_fix_laps") or 0) + 1

    # Own session key (e2e:fix), not minimal-code-to-green's -- sharing that key would return its
    # cached session and bleed this loop's conversation across stages. Same codegen-tier model
    # fallback reasoning as rebuild.py/security_nodes.py's own fix nodes.
    # FRESH session per lap (run_id + attempt in the key), never the cached thread:e2e:fix one.
    # Observed live (s04 runs 13-17 on one thread): the reused session's conversation grew across
    # every lap and resume until fix laps completed in ~30 seconds flat -- the model answering
    # "already addressed" into a history that said so, editing nothing, eight laps in a row. A fix
    # lap's context is its prompt: failing tests + app log; carrying prior laps' chatter provides
    # nothing and eventually poisons the loop.
    model = fix_turn_model(thread_id, "e2e", e2e.get("attempt", 0) + 1, state)
    # A hung Copilot session is a FAILED FIX LAP, not a dead run: unhandled, this timeout killed a
    # 50-minute otherwise-healthy run at its second-to-last stage (observed live, s04 run 11 --
    # "Copilot session silent for 300s (stage=e2e role=fix)"). The lap is still counted, so a
    # permanently-hung model walks to the cap and escalates with run_failure like any other
    # unfixable e2e failure; the next e2e_run simply re-tests whatever (possibly nothing) changed.
    # D14 + contract C10: a fix turn gets the sign-in policy the suite was written against
    # (graph.policy_segments: the auth contract, persona table and fixer guardrails under enforce;
    # the preserve rules under preserve). Without it a legacy repo's fix lap knows neither the
    # tagging contract nor the no-seam rule, and weakening a guard is the cheapest way to green.
    from .graph import (  # lazy: graph imports this module
        _e2e_execution_model_segment_message,
        design_segments,
        get_app_auth,
        policy_segments,
    )

    # The suite's real worker count, so a fix lap doesn't add retries against parallel specs that never run.
    extra = [_e2e_execution_model_segment_message(), *policy_segments(state, kind="fixer"), *design_segments(state)]
    # One suppression vocabulary for every fixer (fixer_guard.begin_turn / end_turn below).
    # The start file is the fixer's to change only when this lap failed to boot, or its production boot of the file
    # failed (start_file 5C, _start_file_item).
    guard = await fixer_guard.begin_turn(
        provider, thread_id, app_auth=get_app_auth(state), start_file=boot_failure(e2e.get("failed_tests")),
    )
    timed_out = ""
    try:
        await model.ainvoke([SystemMessage(content=E2E_FIX_SYSTEM_PROMPT), *extra, HumanMessage(content=prompt)])
    except (TimeoutError, RuntimeError) as exc:
        # RuntimeError too: a Copilot session error (stream hiccup, quota) must cost one lap, not
        # the whole run -- observed live (s04 run 22): an unhandled quota RuntimeError killed the
        # process before the outcome JSON was even written. A permanent error still walks to the
        # cap and escalates with a proper run_failure record.
        timed_out = str(exc)
        logger.warning("e2e fix lap lost to a Copilot session failure, counting the lap: %s", exc)
    await fixer_guard.end_turn(provider, thread_id, guard, stage="e2e")

    e2e["attempt"] = e2e.get("attempt", 0) + 1
    ledger_entry: dict[str, Any] = {"stage": "e2e", "node": "fix", "attempt": e2e["attempt"], "token_usage": model._last_usage}
    if timed_out:
        ledger_entry["timeout"] = timed_out
    await repo_files.append_ledger_entry(provider, thread_id, ledger_entry)

    # File-to-AC attribution (see E2E_FIX_FILE_ATTRIBUTION_PATH's own comment): best-effort, never
    # blocks the fix cycle -- a sandbox hiccup here must degrade the traceability matrix's file
    # list, not this lap's actual fix.
    await _record_fix_attribution(provider, thread_id, e2e, pre_fix_sha, timed_out)

    await git_ops.commit_all(provider, thread_id, "ai-dev-workflow: e2e fix cycle")
    # The after-turn config harvest (spec 2026-10-21, Goals 3-4), like a code stage's draft: the
    # fix's declarations and undeclared reads join the repo's list, and the next lap's prompt lists
    # them. "Changed" is measured from the run's start (else this lap's). Never fails the lap.
    update: dict[str, Any] = {"e2e": e2e}
    harvested = await config_harvest.harvest_session(
        provider, thread_id, run_id=state.get("run_id", "unknown"), baseline=state.get("run_baseline_commit") or pre_fix_sha,
    )
    if harvested.repo_config is not None:
        update["repo_config"] = harvested.repo_config
    return update


async def e2e_escalate_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """Ends e2e as a run failure (cannot_verify, or the fix-lap cap exceeded) with the failures as feedback,
    keeping the sandbox unless it is gone."""
    thread_id = config["configurable"]["thread_id"]
    e2e = dict(state.get("e2e") or default_e2e_state())
    payload = {
        "stage": "e2e",
        "type": "cannot_verify" if e2e.get("cannot_verify") else "e2e_cap_exceeded",
        "report": {"failed_tests": e2e.get("failed_tests"), "total": e2e.get("total"), "passed": e2e.get("passed")},
        "feedback": "; ".join(f"{t.get('title')}: {t.get('error')}" for t in (e2e.get("failed_tests") or [])) or None,
        "run_id": state.get("run_id"),
    }
    payload = await run_failure.record_run_failure_and_reset(
        thread_id, state.get("run_id"),
        payload=payload,
        detail_for_classification=payload["feedback"] or "",
        # e2e_escalate always routes on into metrics_compute, the final measurement, in this SAME
        # sandbox (graph.py _wire_e2e). cannot_verify is often set while it is alive (an unsupported
        # sign-in kind, a fake IdP that never booted): tear it down only when there is none.
        keep_sandbox=not e2e.get("cannot_verify") or sandbox_registry.get(thread_id) is not None,
    )
    e2e["attempt"] = 0
    e2e["cannot_verify"] = False
    e2e["status"] = "failed"
    return {"e2e": e2e, "run_failure": payload}


# --------------------------------------------------------------------------------------------
# Pure half -- no sandbox, no I/O, self-checked at the bottom of this module.
# --------------------------------------------------------------------------------------------


# Moved to test_results.py -- repo_scan's eval layer parses the same report. Aliased so the
# module docstring's CONFIRMED note above and every call site below stay accurate.
_iter_specs = test_results._iter_specs
_parse_playwright_json = test_results.parse_playwright_json


def _build_screenshot_copy_script(screens_dir: str, found: list[tuple[str, str]]) -> str:
    """Build a multi-line shell script for mkdir + all screenshot copies.

    Args:
        screens_dir: Destination directory (will be created).
        found: List of (test title, source screenshot path) pairs.

    Returns:
        Multi-line shell script with mkdir -p and cp commands, newline-separated,
        with per-path shlex.quote() to prevent shell injection.
    """
    script_lines = [f"mkdir -p {shlex.quote(screens_dir)}"]
    for index, (title, path) in enumerate(found, start=1):
        dest = f"{screens_dir}/{suite_screenshot_name(index, title)}"
        script_lines.append(f"cp -- {shlex.quote(path)} {shlex.quote(dest)}")
    return "\n".join(script_lines)


def _should_reuse_proven_launch(e2e: dict[str, Any]) -> bool:
    """True when a previous lap this e2e stage attempt already booted a start_command/port pair
    and confirmed it answers (see `_cache_proven_launch`'s call site), and the operator has not
    disabled reuse via AIDW_E2E_REUSE_PROVEN_LAUNCH. A falsy cached command -- nothing proven yet
    this attempt, or a fresh stage entry / stale-cache failure just cleared it -- always falls
    through to the real GHCP discovery turn."""
    return bool(workflow_config.AIDW_E2E_REUSE_PROVEN_LAUNCH and e2e.get("proven_start_command"))


def _synthesized_launch_from_cache(e2e: dict[str, Any], fallback_port: int) -> AppLaunchReport:
    """Build the AppLaunchReport a cache-hit lap uses in place of the GHCP proving turn.

    A REAL AppLaunchReport, not a duck-typed stand-in or a new downstream branch -- every line
    after the launch call (success/start_command/port/routes/api_routes) then works completely
    unchanged, cache-hit or not.
    """
    return AppLaunchReport(
        success=True,
        start_command=e2e.get("proven_start_command") or "",
        port=int(e2e.get("proven_port") or fallback_port),
        routes=list(e2e.get("proven_routes") or []),
        api_routes=list(e2e.get("proven_api_routes") or []),
    )


def _cache_proven_launch(
    e2e: dict[str, Any], start_command: str, port: int, routes: list[str], api_routes: list[str]
) -> None:
    """Record a start_command/port/routes/api_routes tuple a lap just booted and confirmed ready
    (mutates `e2e` in place), so the NEXT lap this e2e stage attempt can skip the GHCP proving
    turn via `_should_reuse_proven_launch`."""
    e2e["proven_start_command"] = start_command
    e2e["proven_port"] = port
    e2e["proven_routes"] = list(routes)
    e2e["proven_api_routes"] = list(api_routes)


def _clear_proven_launch(e2e: dict[str, Any]) -> None:
    """Reset the proven-launch cache in place. Called on a fresh e2e stage entry
    (e2e_gate_check_node) and when a cache-hit lap's cached command failed readiness
    (e2e_run_node) -- either way, a later lap must not reuse a config that's stale or was never
    actually proven."""
    e2e["proven_start_command"] = None
    e2e["proven_port"] = None
    e2e["proven_routes"] = []
    e2e["proven_api_routes"] = []


def _demo_clear_build_output() -> None:
    """_clear_build_output against REAL throwaway git repos through `sh -c`: the untracked cache
    goes; a build/ git tracks survives, in the repo itself or in a nested repo the parent holds as a
    gitlink; dependencies are never touched; nothing is deleted through a link out of the repo; and a
    non-repo clears nothing."""
    import asyncio as _asyncio
    import os
    import shutil
    import subprocess
    import tempfile

    from .sandbox.provider import ExecResult

    sh = shutil.which("sh")
    if sh is None or shutil.which("git") is None:
        print("e2e_nodes clear-build-output self-check: skipped (no sh/git on PATH)")
        return
    # Fixture commits must not depend on the host's git config (identity, forced signing).
    commit = "git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm init"

    class _ShellProvider:
        """Stand-in provider that runs each command with the host shell in a temporary folder, as the agent."""
        def __init__(self, cwd: str) -> None:
            """Runs commands in `cwd`, with git kept from searching above it."""
            self.cwd = cwd
            # git never searches above cwd's parent: a work tree enclosing the temp dir can't turn the
            # not-a-repo case into a repo.
            self.env = {**os.environ, "GIT_CEILING_DIRECTORIES": os.path.dirname(cwd)}

        async def exec_in_sandbox(self, _thread_id: str, command: str, *, stdin: bytes | None = None, **_kw: Any) -> ExecResult:
            """Checks the command runs as the agent, runs it with the host shell and returns its exit code and
            output."""
            # As the agent: its own build output, and a nested repo's git never runs as vscode (R3).
            assert _kw.get("runs_as") == "agent", _kw
            # Under the tree-build lock, its exec bounded by the lock's own sum; the host has no flock,
            # so the shell runs what follows the lock path (`timeout ... sh -c <clear>`).
            assert command.startswith(f"{FLOCK} ") and _kw.get("timeout_seconds") == with_tree_build_lock(
                "x", workflow_config.SANDBOX_DOCKER_TIMEOUT_SECONDS)[1], (command, _kw)
            command = command.split(f" {TREE_BUILD_LOCK_PATH} ", 1)[1]
            proc = subprocess.run([sh, "-c", command], cwd=self.cwd, env=self.env, input=stdin, capture_output=True)
            return ExecResult(proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"))

    def _git(cwd: str, command: str) -> None:
        """Runs a git command line in `cwd`; raises when it fails."""
        subprocess.run([sh, "-c", command], cwd=cwd, check=True, capture_output=True)

    def _touch(root: str, path: str) -> None:
        """Creates an empty file under `root`, making its folders."""
        os.makedirs(os.path.dirname(f"{root}/{path}"), exist_ok=True)
        with open(f"{root}/{path}", "w", encoding="utf-8") as handle:
            handle.write("x\n")

    def _dir_link(target: str, link: str) -> None:
        """Creates a directory symlink, or a junction on Windows hosts that do not allow symlinks."""
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError:  # Windows without the symlink privilege: a junction escapes the same way
            import _winapi

            _winapi.CreateJunction(target, link)

    with tempfile.TemporaryDirectory() as tmp:
        repo, outside = f"{tmp}/repo", f"{tmp}/outside"
        _touch(repo, "apps/web/build/generate.ts")  # source that happens to live in build/
        _touch(repo, "apps/nested/build/gen.ts")  # the same, inside a nested repo
        _git(f"{repo}/apps/nested", f"git init -q && git add -A && {commit}")
        _git(repo, f"git init -q && git add -A && {commit}")  # apps/nested becomes a gitlink
        _touch(outside, "README.md")
        _git(outside, f"git init -q && git add -A && {commit}")
        for path in (
            "apps/web/.next/dev/cache/x.meta", "apps/web/dist/a.js", "apps/web/node_modules/next/index.js",
            "apps/web/build/stale.js", ".next/root.js", "apps/nested/.next/x",
        ):
            _touch(repo, path)
        _touch(outside, "web/.next/x")  # untracked in ITS repo, reachable through a linked app path
        _dir_link(f"{outside}/web", f"{repo}/apps/link")

        def _clear(app_path: str, cwd: str = repo) -> list[str]:
            """Runs _clear_build_output for `app_path` in `cwd`; returns what it reports."""
            return _asyncio.run(_clear_build_output(_ShellProvider(cwd), "t", app_path))

        cleared = _clear("apps/web")
        assert sorted(cleared) == ["apps/web/.next", "apps/web/dist"], cleared
        assert not os.path.exists(f"{repo}/apps/web/.next") and not os.path.exists(f"{repo}/apps/web/dist")
        assert os.path.exists(f"{repo}/apps/web/build/generate.ts"), "a git-tracked build/ is source, never cleared"
        assert os.path.exists(f"{repo}/apps/web/node_modules/next/index.js"), "dependencies are never cleared"
        assert os.path.exists(f"{repo}/.next/root.js"), "only the app's own path is cleared"
        assert _clear("apps/web") == [], "idempotent"
        cleared = _clear("apps/nested")
        assert cleared == ["apps/nested/.next"], cleared
        assert os.path.exists(f"{repo}/apps/nested/build/gen.ts"), "a nested repo's tracked build/ is source too"
        assert _clear("apps/link") == [], "never delete through a link that leaves the repo"
        assert os.path.exists(f"{outside}/web/.next/x"), "never delete through a link that leaves the repo"

        # Not a repo, though it sits inside one: git must not find the enclosing work tree.
        plain = f"{outside}/plain"
        _touch(plain, "apps/web/.next/x")
        assert _clear("apps/web", plain) == []
        assert os.path.exists(f"{plain}/apps/web/.next/x"), "git failing reads as tracked, never as safe to delete"

    class _RaisingProvider:
        """Stand-in provider whose exec times out."""
        async def exec_in_sandbox(self, *_a: Any, **_kw: Any) -> Any:
            """Raises a sandbox exec timeout."""
            raise TimeoutError("sandbox exec timed out")

    assert _asyncio.run(_clear_build_output(_RaisingProvider(), "t", "apps/web")) == [], "a failed clear never fails the boot"
    print("e2e_nodes clear-build-output self-check: ok")


def _demo_gate_check_rechecks_startability() -> None:
    """e2e_gate_check re-probes a "not startable" verdict from the Tech Stack step once, live, before
    skipping e2e on it (that probe ran before any stage installed the app's dependencies)."""
    import asyncio
    from unittest.mock import AsyncMock, patch

    from . import preflight_nodes

    stale = {"startable": False, "not_startable_reason": "web never answered -- sh: 1: next: not found"}
    state = {"stages": {"tech-stack": {"approved_content": {"frameworks": ["Next.js"], **stale}}}}
    cfg = {"configurable": {"thread_id": "t-gate"}}

    def gate(recheck: AsyncMock) -> dict[str, Any]:
        """Runs the gate check with a UI framework and `recheck` standing in for the startability recheck;
        returns its update."""
        with (
            patch(f"{__name__}.tech_stack_has_ui_framework", lambda _s: True),
            patch.object(sandbox_registry, "get", lambda _t: object()),
            patch(f"{__name__}.get_sandbox_provider", lambda: object()),
            patch.object(preflight_nodes, "recheck_tech_stack_startability", recheck),
            patch(f"{__name__}._discover_playwright_layout", AsyncMock(return_value=("e2e", True))),
            patch(f"{__name__}._correct_playwright_pin", AsyncMock()),
            patch.object(app_discovery, "collect_evidence", AsyncMock(return_value={"candidates": [{"name": "web"}]})),
        ):
            return asyncio.run(e2e_gate_check_node(state, cfg))  # type: ignore[arg-type]

    started = gate(AsyncMock(return_value={"startable": True, "not_startable_reason": None, "boot_evidence": ["ok"]}))
    assert started["e2e"]["status"] == "running", started["e2e"]
    assert started["stages"]["tech-stack"]["approved_content"]["startable"] is True, started["stages"]
    still = gate(AsyncMock(return_value={"startable": False, "not_startable_reason": "fresh: port 3000 never opened"}))
    assert (still["e2e"]["status"], still["e2e"]["skipped_reason"]) == ("skipped", "fresh: port 3000 never opened"), still
    broken = gate(AsyncMock(side_effect=RuntimeError("sandbox gone")))
    assert broken["e2e"]["skipped_reason"] == stale["not_startable_reason"] and "stages" not in broken, broken


def _demo_gate_check_api_only() -> None:
    """appscan 5D: an API-only app runs e2e when it has a start file or something to draft one from; it skips only
    when nothing starts. Its development checks open no page (no screenshots, preflight, wireframes, page state)."""
    import asyncio
    import inspect
    from unittest.mock import AsyncMock, patch

    api = [{"name": "Api", "path": "apps/api", "likely_class": "api", "runtime": "dotnet", "framework": "aspnet",
            "source": "apps/api/Api.csproj", "start_command": "dotnet run"}]
    state = {"stages": {"tech-stack": {"approved_content": {"frameworks": ["ASP.NET Core"]}}}}

    def gate(file_text: str | None, candidates: list[dict[str, Any]]) -> dict[str, Any]:
        """The gate check of an API-only repository with `file_text` as its appscan.json and `candidates`."""
        with (
            patch(f"{__name__}.tech_stack_has_ui_framework", lambda _s: False),
            patch.object(sandbox_registry, "get", lambda _t: object()),
            patch(f"{__name__}.get_sandbox_provider", lambda: object()),
            patch(f"{__name__}._discover_playwright_layout", AsyncMock(return_value=("e2e", True))),
            patch(f"{__name__}._correct_playwright_pin", AsyncMock()),
            patch.object(app_discovery, "collect_evidence", AsyncMock(return_value={"candidates": candidates})),
            patch.object(repo_files, "read_repo_file", AsyncMock(return_value=file_text)),
        ):
            return asyncio.run(e2e_gate_check_node(state, {"configurable": {"thread_id": "t-api"}}))  # type: ignore[arg-type]

    assert gate("{}", [])["e2e"]["status"] == "running", "a start file, even a broken one: boot it (app startup)"
    assert gate(None, api)["e2e"]["status"] == "running", "a startable API: a draft boots it"
    skipped = gate(None, [{"name": "lib", "path": "lib", "likely_class": "library"}])["e2e"]
    assert (skipped["status"], skipped["skipped_reason"]) == ("skipped", API_NOTHING_STARTS), skipped
    checks = inspect.getsource(_suite_and_development_checks)
    assert checks.index("if ui_app:") < checks.index("_harvest_screenshots(") and "screenshots=[]" in checks, \
        "an API-only app harvests no screenshots"
    dev = inspect.getsource(_development_checks)
    assert dev.index("if ui_app:") < dev.index("_ui_development_checks(") and "if ui_app and (" in dev, \
        "nor runs the preflight, the wireframe coverage or the failure page state"


def _demo_per_persona_audits() -> None:
    """Task 10: each signed-in screen audit loads its own route's session (A31, A55/R3-9)."""
    import asyncio as _aio
    from unittest import TestCase

    from .repo_test_users import effective_personas

    catalog = [{"value": "Admin", "display_name": "Administrator"}, {"value": "Auditor", "display_name": "Auditor"}]
    eff = effective_personas([], catalog)
    assert [p["slug"] for p in eff] == ["role-admin", "role-auditor", "all-roles", "no-role"], eff
    by = {p["slug"]: p for p in eff}

    def rule(n, route, access, roles=()):
        """One UI access rule for `route` with the given access and roles."""
        return {"id": f"AR-{n}", "origin": "ui", "method": "*", "route": route, "access": access, "roles": list(roles)}

    rules = [rule(1, "/admin", "roles", ["Admin"]), rule(2, "/", "anonymous"), rule(3, "/notes/{}", "signed_in"),
             rule(4, "/ops", "roles", ["Ops"])]
    routes = ["/", "/admin", "/notes/42", "/ops", "/help"]
    saved = {_auth_file("apps/web", p) for p in eff}
    admin_f, all_f = _auth_file("apps/web", by["role-admin"]), _auth_file("apps/web", by["all-roles"])
    assert admin_f == "apps/web/test-results/.auth/role-admin.json"
    states = _route_storage_states(routes, rules, eff, "apps/web", saved)
    assert states["/"] == (None, None) and states["/admin"] == (admin_f, by["role-admin"]), states
    for r in ("/notes/42", "/ops", "/help"):
        assert states[r] == (all_f, by["all-roles"]), (r, states[r])
    no_admin = _route_storage_states(routes, rules, eff, "apps/web", saved - {admin_f})
    assert no_admin["/admin"] == (all_f, by["all-roles"])
    assert _route_storage_states(routes, rules, eff, "apps/web", set())["/admin"] == (None, None)
    assert all(v == (all_f, by["all-roles"]) for v in _route_storage_states(routes, [], eff, "apps/web", saved).values())
    assert all(v == (None, None) for v in _route_storage_states(routes, rules, [], "apps/web", saved).values())
    # M4: the listing is read line by line, so a config dir holding a space still finds its sessions.

    class Listing:
        """Stand-in provider that lists the first two spaced file names."""
        async def exec_in_sandbox(self, _tid, command, **_kw):
            """Answers any command with two listed file names."""
            from .sandbox.provider import ExecResult
            return ExecResult(0, "".join(f"{f}\n" for f in spaced[:2]), "")

    spaced = [_auth_file("apps/my web", p) for p in eff]
    assert _aio.run(_saved_sessions(Listing(), "t", spaced)) == set(spaced[:2]), spaced
    assert _aio.run(_saved_sessions(Listing(), "t", [])) == set()
    err = _signed_out_screens_error(
        [{"route": "/admin"}, {"route": "/notes/42"}], {"/admin": states["/admin"], "/notes/42": states["/notes/42"]})
    assert "sign-in page: /admin as Administrator (auto) (Admin); /notes/42 as All roles (auto) (Admin, Auditor)." in err, err
    assert "never change a guard's roles or a persona's roles" in err

    with TestCase().assertLogs(logger, "INFO") as cm:
        assert _audit_session("t", "probe", "/admin", states) == (admin_f, by["role-admin"])
        assert _audit_session("t", "probe", "/admin", None) == (None, None)
    assert cm.output[0].endswith(f"e2e probe audit for t: /admin as Administrator (auto), session {admin_f}"), cm.output
    assert cm.output[1].endswith("e2e probe audit for t: /admin as signed out, session none"), cm.output

    _demo_per_persona_shots(states, admin_f, all_f)


def _demo_per_persona_shots(
    states: dict[str, tuple[str | None, dict[str, Any] | None]], admin_f: str, all_f: str,
) -> None:
    """Each signed-in route screenshot loads its own route's session (or none), and logs who audited it.
    Lighthouse's sessions are appscan's (_demo_app_scan_production)."""
    import asyncio as _aio
    from unittest import TestCase

    class Fake:
        """Stand-in provider recording each command and who ran it, for the per-persona screenshot cases."""
        def __init__(self):
            """Starts with no commands recorded."""
            self.cmds: list[str] = []
            self.who: dict[str, set[str | None]] = {}

        async def exec_in_sandbox(self, _tid, command, **_kw):
            """Records the command and its runs_as and answers it as the screenshot step expects."""
            from .sandbox.provider import sandbox_command

            sandbox_command(command, runs_as=_kw.get("runs_as"))  # classified, and past R2's refusals
            self.cmds.append(command)
            browser = command.startswith(("PLAYWRIGHT_", "NODE_PATH=", "timeout "))
            self.who.setdefault("browser" if browser else command.split()[0], set()).add(_kw.get("runs_as"))
            out = ""
            if "stat -c%s" in command:
                out = str(workflow_config.E2E_DEGENERATE_PNG_MAX_BYTES + 1)
            elif command.startswith("ls "):
                out = command[3:].split(" ")[0]
            from .sandbox.provider import ExecResult
            return ExecResult(0, out, "")

    async def shot(route, dest):
        """Takes one route screenshot through Fake with logs captured; returns the result, the commands and the
        log lines."""
        fake = Fake()
        with TestCase().assertLogs(logger, "INFO") as lg:
            ok = await _screenshot_route(fake, "t", shot_cmd="playwright screenshot", port=3000, route=route, dest=dest,
                                         session=_audit_session("t", "screen", route, states))
        assert ok
        # The browser is the agent's; reading what it wrote is a platform read as agent:verify (R5).
        assert fake.who == {"browser": {"agent"}, "stat": {"agent:verify"}, "ls": {"agent:verify"}}, fake.who
        return [c for c in fake.cmds if "playwright screenshot" in c], [m for m in lg.output if "audit for" in m]

    cmds, logs = _aio.run(shot("/admin", "s/002-admin.png"))
    assert cmds and all(f"--load-storage {admin_f} " in c for c in cmds), cmds
    assert len(logs) == 1 and logs[0].endswith(f"e2e screen audit for t: /admin as Administrator (auto), session {admin_f}"), logs
    cmds, logs = _aio.run(shot("/help", "s/005-help.png"))
    assert all(f"--load-storage {all_f} " in c for c in cmds) and "as All roles (auto)" in logs[0], (cmds, logs)
    cmds, logs = _aio.run(shot("/", "s/001-root.png"))
    assert cmds and all("--load-storage" not in c for c in cmds) and logs[0].endswith("/ as signed out, session none"), (cmds, logs)


def _demo_idp_stop() -> None:
    """Ruling P17: _idp_stop_command signals only a pid whose own argv is the IdP's -- never `1`,
    garbage, or another vscode process. Its pid file is vscode's own now (R10), out of the tree;
    the guard stays. Run in a host shell against a fake /proc and a fake pid file, with the kill
    replaced by an echo: nothing is ever signalled."""
    import os
    import shutil
    import subprocess
    import tempfile

    real = _idp_stop_command()
    assert real.count('kill -TERM "$p"') == 1 and "kill -TERM -" not in real and " /proc/$p/cmdline" in real, real
    # The pid file and the unlink are vscode's own, never a path in the agent's tree.
    assert real.startswith(f"f={fake_idp.PID_PATH}; ") and fake_idp.PID_PATH == "/home/vscode/aidw/idp.pid", real
    assert "agent-work" not in real, real
    sh = shutil.which("sh")
    if sh is None:
        print("e2e_nodes idp-stop self-check: skipped (no sh on PATH)")
        return
    idp = b"node\0" + fake_idp.SERVER_JS.encode() + b"\0--port\0009400\0"
    procs = {"4242": idp, "777": b"/bin/sh\0-c\0for f in agent-work/x; do\0", "778": idp.replace(b".js\0", b".jsx\0")}
    with tempfile.TemporaryDirectory() as tmp:
        for pid, argv in procs.items():
            os.makedirs(f"{tmp}/proc/{pid}")
            with open(f"{tmp}/proc/{pid}/cmdline", "wb") as handle:
                handle.write(argv)
        pid_file = f"{tmp}/idp.pid"
        command = _idp_stop_command(proc="proc", pid_file="idp.pid").replace('kill -TERM "$p" 2>/dev/null', 'echo "SIGTERM $p"')
        assert "kill" not in command, command  # this check never sends a real signal

        def _run(planted: str | None) -> str:
            """Runs the IdP stop command, with `planted` written as the pid file when given; returns what it
            printed and checks the pid file is gone."""
            if planted is not None:
                with open(pid_file, "w", encoding="utf-8", newline="") as handle:
                    handle.write(planted)
            out = subprocess.run([sh, "-c", command], cwd=tmp, capture_output=True, text=True)
            assert out.returncode == 0 and not os.path.exists(pid_file), (planted, out)
            return out.stdout.strip()

        # `1` (kill -1: every vscode process), 0, a vscode process that isn't the IdP, a near-miss
        # argv, garbage, a negative, an empty file, no file: nothing is signalled.
        for planted in ("1", "0", "777", "778", "garbage", "12; id", "-1", "4242x", "", None):
            assert _run(planted) == "", planted
        assert _run("4242") == "SIGTERM 4242" and _run("4242\n") == "SIGTERM 4242"
    print("e2e_nodes idp-stop self-check: ok")


def _inlined_source(fn: Any, helpers: tuple[Any, ...]) -> str:
    """`fn`'s source with each helper's own source spliced in just above its first call, in order (a
    helper may be called from one spliced before it). The wiring self-checks of a function split into
    helpers read THIS: the steps it really runs, in the order they run -- never a whole-module scan,
    which would make an ordering or presence check vacuous."""
    import inspect

    src = inspect.getsource(fn)
    for helper in helpers:
        call = re.search(rf"(?<!def ){re.escape(helper.__name__)}\(", src)
        assert call is not None, f"{fn.__name__} no longer reaches {helper.__name__}: drop it from the list"
        line_start = src.rfind("\n", 0, call.start()) + 1
        src = src[:line_start] + inspect.getsource(helper) + src[line_start:]
    return src


def _run_attempt_source() -> str:
    """_e2e_run_attempt as the steps it runs, its helpers inlined where they are called."""
    return _inlined_source(_e2e_run_attempt, (
        _attempt_boot_env, _boot_env_and_hold, _suite_and_development_checks,
        _attempt_start_file, _attempt_apps, _startable_candidates, _hydrate_proven_launch, _discover_launch,
        _widened_routes, _start_test_idp, _boot_development, _boot_from_start_file,
        _boot_supporting_services, _api_env_prefix, _boot_primary_app, _record_app_boot_failure,
        _prepare_suite_run, _run_suite, _audit_route_states, _suite_infra_failure, _parsed_report,
        _harvest_screenshots, _flag_blank_screenshots, _development_checks, _ui_development_checks, _append_failures,
        _record_wireframe_coverage,
        _record_spec_conventions, _spec_violation_entries, _run_auth_gate, _exempt_protected_captures,
        _record_failure_page_state, _production_scans,
    ))


class _AgentBootRec:
    """Classifies every exec (sandbox_command: R2's refusals included) and holds an agent slot
    for an agent one, like the real providers. A readiness probe can end someone else's turn."""

    def __init__(self) -> None:
        """Starts with no calls and no in-flight counts recorded."""
        self.calls: list[tuple[str, str | None, str | None, bytes | None]] = []
        self.inflight_at_ready: list[int] = []

    async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str | None = None,
                              detach: str | None = None, stdin: bytes | None = None, **_kw: Any) -> Any:
        """Records each exec (command, runs_as, detach, stdin) and answers the boot probe's start, readiness and
        kill steps."""
        from .sandbox.provider import ExecResult, sandbox_command

        sandbox_command(command, runs_as=runs_as, detach=detach)
        async with agent_sweep.agent_slot(thread_id, runs_as):
            name = ("kill" if command == agent_sweep.KILL_AGENT_PROCESSES
                    else "perms" if command == agent_sweep.GROUP_WRITE_PASS else command)
            self.calls.append((name, runs_as, detach, stdin))
            if name == "kill":
                return ExecResult(0, "aidw-swept=0", "")
            if command.startswith("curl -q "):
                self.inflight_at_ready.append(agent_sweep._gate(thread_id).inflight)  # noqa: SLF001
                await agent_sweep.after_turn(self, thread_id)  # a concurrent turn ends mid-probe
                return ExecResult(0, "200", "")
            return ExecResult(0, "", "")


def _demo_agent_boot_command() -> None:
    """The boot command: debug switches set last, no `env -u`, nothing in front of sudo, no env file read."""
    from .sandbox.provider import sandbox_command

    boot = _boot_command("export PORT=3000; cd apps/web && npm run dev", "agent-work/e2e-app.log")
    assert boot.startswith(f"env {_DEBUG_BOOT_ENV} sh -c ") and boot.endswith(" > agent-work/e2e-app.log 2>&1"), boot
    # Ruling P21: no `env -u` -- the launcher's app mode never carries a fleet credential, so a strip
    # here would only delete the user's own app env value of that name (a GITHUB_TOKEN the app reads).
    assert " -u " not in boot, boot
    launched = sandbox_command(boot, runs_as="agent:app", detach=f"{PLATFORM_TMP}/e2e-app")
    # Nothing in front of sudo (it would drop it, R1): every assignment rides inside the one argument.
    prefix = "{ /usr/bin/setsid /usr/bin/nohup /bin/sh -c '/usr/bin/sudo -n /opt/aidw/bin/run-as-agent app -- "
    assert launched.startswith(prefix) and launched.index("ASPNETCORE_ENVIRONMENT") > len(prefix), launched
    # R10: the boot never reads the app env file (the agent can't); the launcher's app mode injects it.
    assert sandbox_env.APP_ENV_PATH not in boot and "set -a" not in boot, boot


def _demo_agent_boot_probe() -> None:
    """An app boot sits between two blocking agent sweeps and holds an agent slot for its lifetime."""
    import asyncio as _aio
    from unittest.mock import AsyncMock

    from .sandbox.provider import TREE_WRITE

    _Rec = _AgentBootRec

    async def _probe(rec: _AgentBootRec) -> tuple[Any, ...]:
        """Runs probe_candidate_boot for a web app on `rec` and waits for the deferred sweeps; returns its
        result."""
        out = await probe_candidate_boot(
            rec, "t-boot", {"name": "web", "path": "apps/web", "start_command": "npm run dev", "port": 3000},
            timeout_seconds=3, owner="o", repo="r",
        )
        await _aio.gather(*agent_sweep._DEFERRED)  # noqa: SLF001
        return out

    no_config = patch.object(repo_test_config, "get_config", AsyncMock(return_value=[]))  # an empty list, no DB
    rec = _Rec()
    with no_config:
        started, reason, command, port = _aio.run(_probe(rec))
    assert started and reason is None and port == 3000 and command == "export PORT=3000; cd apps/web && npm run dev"
    sweep = [("kill", "agent", None, None), ("perms", "agent:verify", None, None)]
    tail = [(c[0].split()[0], c[1], c[2], c[3]) for c in rec.calls[2:9]]
    assert rec.calls[:2] == sweep, rec.calls
    assert tail == [
        # app_config.prepare_app_env, every boot (R10): app.env, config.env, the names snapshot.
        ("umask", "platform", None, b""),
        ("umask", "platform", None, b""),
        (TREE_WRITE, "platform", None, b"[]"),
        ("cat", "platform", None, None),  # the port choice: the kernel's socket table
        ("mkdir", "platform", None, b""),  # the launch's stdin file, in vscode's own scratch
        ("env", "agent:app", f"{PLATFORM_TMP}/e2e-app", None),
        ("curl", "platform", None, None),  # a platform HTTP probe (R5)
    ], tail
    assert sandbox_env.APP_ENV_PATH in rec.calls[2][0] and sandbox_env.CONFIG_ENV_PATH in rec.calls[3][0], rec.calls[2:4]
    assert app_config.SNAPSHOT_PATH in rec.calls[4][0], rec.calls[4]
    assert rec.calls[6][0] == f"mkdir -p {PLATFORM_TMP} && cat > {PLATFORM_TMP}/e2e-app", rec.calls[6]
    assert rec.calls[8][0].startswith("curl -q "), rec.calls[8]
    assert rec.calls[7][0] == _boot_command(command, workflow_config.E2E_APP_LOG_PATH)
    # The app's slot was held while it ran: the mid-probe end-of-turn sweep waited for it. Both it
    # and the teardown sweep ran only after the slot was released; nothing is left in flight.
    assert rec.inflight_at_ready == [1] and rec.calls[9:] == sweep + sweep, rec.calls[9:]
    assert agent_sweep._gate("t-boot").inflight == 0 and not agent_sweep._gate("t-boot").sweeping  # noqa: SLF001


def _demo_agent_boot_failing_sweeps() -> None:
    """Final review, Minor 3: a sweep that raises never crashes the probe nor masks or replaces its
    outcome. The fake provider plays every exec (no host shell anywhere near the kill)."""
    import asyncio as _aio
    from unittest.mock import AsyncMock

    from .sandbox.provider import ExecResult

    _Rec = _AgentBootRec

    class _KillFails(_Rec):
        """Boot recorder whose agent kill fails, optionally from the start, and whose readiness check can raise."""
        def __init__(self, *, from_start: bool, ready_raises: bool) -> None:
            """Sets whether the kill fails and whether the readiness check raises."""
            super().__init__()
            self.kill_fails, self.ready_raises = from_start, ready_raises

        async def exec_in_sandbox(self, thread_id: str, command: str, **kw: Any) -> ExecResult:
            """Fails the agent kill when asked, otherwise answers as the base recorder."""
            if command == agent_sweep.KILL_AGENT_PROCESSES and self.kill_fails:
                self.calls.append(("kill", kw.get("runs_as"), None, None))
                return ExecResult(1, "", "sudo: boom")
            if kw.get("detach"):
                self.kill_fails = True  # booted: every later kill fails (the teardown sweep raises)
            if command.startswith("curl -q ") and self.ready_raises:
                raise RuntimeError("readiness exec lost the sandbox")
            return await super().exec_in_sandbox(thread_id, command, **kw)

    no_config = patch.object(repo_test_config, "get_config", AsyncMock(return_value=[]))  # an empty list, no DB
    cand = {"name": "web", "path": "apps/web", "start_command": "npm run dev", "port": 3000}
    with no_config:
        # The teardown sweep raises after _wait_ready raised: the readiness exception is what propagates.
        try:
            _aio.run(probe_candidate_boot(_KillFails(from_start=False, ready_raises=True), "t-boot", cand,
                                          timeout_seconds=3, owner="o", repo="r"))
            raise AssertionError("the readiness exception must propagate")
        except RuntimeError as exc:
            assert "readiness exec lost" in str(exc), exc
        # ...and after a ready app: still started, the failed teardown only logged.
        assert _aio.run(probe_candidate_boot(_KillFails(from_start=False, ready_raises=False), "t-boot", cand,
                                             timeout_seconds=3, owner="o", repo="r"))[:2] == (True, None)
        # The sweep before the boot raises: a failed attempt that says why, nothing booted.
        unswept = _KillFails(from_start=True, ready_raises=False)
        started, reason, _, _ = _aio.run(probe_candidate_boot(unswept, "t-boot", cand, timeout_seconds=3, owner="o", repo="r"))
    assert not started and "agent sweep before the boot failed" in str(reason), reason
    assert [c[0] for c in unswept.calls] == ["kill"], unswept.calls
    assert agent_sweep._gate("t-boot").inflight == 0 and not agent_sweep._gate("t-boot").sweeping  # noqa: SLF001


def _demo_agent_boot_secret() -> None:
    """R10 + R12: a repo secret rides stdin into app.env -- never a command, never config.env or the
    snapshot -- and a boot that dies printing it comes back with it masked in the failure text."""
    import asyncio as _aio
    from unittest.mock import AsyncMock

    from . import config_secrets
    from .sandbox.provider import ExecResult

    _Rec = _AgentBootRec
    planted = "pw;'$(v) 1\nx"

    class _Dies(_Rec):
        """The app prints the secret into its log and never answers; plays that log file."""

        log = f"boot: DB_PASSWORD={planted} refused\n"

        async def exec_in_sandbox(self, thread_id: str, command: str, **kw: Any) -> ExecResult:
            """Records the readiness curl and fails it (the app died); everything else as the base recorder."""
            if command.startswith("curl -q "):
                self.calls.append((command, kw.get("runs_as"), None, None))
                return ExecResult(0, "000", "")
            if command == f"cat {workflow_config.E2E_APP_LOG_PATH}":
                return ExecResult(0, self.log, "")
            if command == repo_files.tree_write_command(workflow_config.E2E_APP_LOG_PATH):
                self.log = (kw.get("stdin") or b"").decode("utf-8")
            return await super().exec_in_sandbox(thread_id, command, **kw)

    async def _load(_o: str, _r: str, *, thread_id: str) -> dict[str, str]:  # registers, as the real one does
        """Stub for loading the repo's config values: registers the planted secret and returns it as
        DB_PASSWORD."""
        redaction.register_secrets(thread_id, planted)
        return {"DB_PASSWORD": planted}

    dies = _Dies()
    try:
        with patch.object(repo_test_config, "get_config", AsyncMock(return_value=repo_test_config.normalize_entries(
                [{"key": "DB_PASSWORD", "secret": True}]))), patch.object(config_secrets, "load_secrets", _load):
            started, reason, _, _ = _aio.run(probe_candidate_boot(
                dies, "t-boot", {"name": "web", "path": "apps/web", "start_command": "npm run dev", "port": 3000},
                timeout_seconds=1, owner="o", repo="r",
            ))
    finally:
        redaction.forget_secrets("t-boot")
    assert not started and reason and "DB_PASSWORD=<redacted> refused" in reason and planted not in reason, reason
    # C2: the probe's collection ends masked on disk too (after its teardown sweep), not only in the
    # failure text -- no fixer turn follows a probe to do it.
    assert dies.log == "boot: DB_PASSWORD=<redacted> refused\n", dies.log
    env_write = next(c for c in dies.calls if sandbox_env.APP_ENV_PATH in c[0])
    assert env_write[3] == f"DB_PASSWORD={planted}\0".encode() and planted not in env_write[0], env_write
    assert not any(planted in c[0] for c in dies.calls), "the secret never rides a command"
    assert not any(planted.encode() in (c[3] or b"") for c in dies.calls if c is not env_write), "app.env alone carries it"


def _demo_agent_boot_user_token() -> None:
    """Ruling P21: a user's own app env value named like a fleet credential (GITHUB_TOKEN) reaches the
    app. The boot command runs in a host shell whose env holds it, as the launcher's app mode
    injects it, and the launched command still sees it (the old `env -u` left it empty)."""
    import os
    import shutil
    import subprocess
    import tempfile

    sh = shutil.which("sh")
    if sh:
        assert b"GITHUB_TOKEN=user-own-gh-token\0" in sandbox_env.render_env_file(sandbox_env.sandbox_env({"GITHUB_TOKEN": "user-own-gh-token"}))
        with tempfile.TemporaryDirectory() as tmp:
            boot = _boot_command('printf %s "$GITHUB_TOKEN"', "app.log")
            subprocess.run([sh, "-c", boot], cwd=tmp, env={**os.environ, "GITHUB_TOKEN": "user-own-gh-token"}, check=True)
            with open(f"{tmp}/app.log", encoding="utf-8") as handle:
                assert handle.read() == "user-own-gh-token", "the app gets the user's GITHUB_TOKEN"


def _demo_agent_boot() -> None:
    """Auth Phase 3a, 3b: an app boot is the agent's (`agent:app`, detached onto vscode's own launch
    files), sits between two blocking agent sweeps, and holds an agent slot for its lifetime -- an
    end-of-turn sweep that fires meanwhile waits for it instead of killing the app."""
    _demo_agent_boot_command()
    _demo_agent_boot_probe()
    _demo_agent_boot_failing_sweeps()
    _demo_agent_boot_secret()
    _demo_agent_boot_user_token()
    print("e2e_nodes agent-boot self-check: ok")


class _ProdBootFixture:
    """Shared fixtures of the production-boot self-checks: two tiers (an API and a web app), two
    personas, a secret that must never reach a fix item, and the event log every fake appends to."""

    def __init__(self) -> None:
        """Builds the production-boot scenario: two apps (API and web) with their ports, prefixes and dev
        commands, a planted secret, and an empty event log."""
        self.secret = "s3cr3t-prod-boot-value"
        self.tid = "t-prod"
        self.api = {"path": "apps/api", "likely_class": "api", "runtime": "dotnet", "framework": "aspnet",
                    "source": "apps/api/Api.csproj", "start_command": "dotnet run --project apps/api"}
        self.web = {"path": "apps/web", "likely_class": "web", "runtime": "node", "framework": "next", "start_command": "npm run dev"}
        self.express = {**self.web, "framework": "express"}
        self.api_prefix = "export WEB_ORIGIN='http://localhost:3100'; "
        self.web_prefix = "export API_BASE_URL='http://127.0.0.1:3101'; "
        self.api_dev = f"{self.api_prefix}export ASPNETCORE_URLS=http://127.0.0.1:3101; dotnet run --project apps/api"
        self.web_dev = f"{self.web_prefix}export PORT=3100; cd apps/web && npm run dev"
        self.personas = [{"name": "Ada", "email": "ada@x.test", "roles": ["Admin"], "slug": "ada"},
                         {"name": "Nora", "email": "", "roles": [], "slug": "nora"}]
        self.files = [_auth_file("apps/web", p) for p in self.personas]
        self.log_re = re.compile(r"agent-work/e2e-prod-\d+\.log")
        self.events: list[str] = []
        self.saved: set[str] = set()  # the sessions the last run's production boot returned
        self.dev_entry = {"title": "dev check", "error": "kept"}

    def tiers(self, primary: dict[str, Any] | None = None) -> list[tuple[dict[str, Any], int, str, str]]:
        """The boot tiers: the API, then `primary` (default the web app), each with its port, path prefix and
        dev command."""
        return [(self.api, 3101, self.api_prefix, self.api_dev), (primary or self.web, 3100, self.web_prefix, self.web_dev)]

    def sbx(self, **kw: Any) -> _ProdBootSbx:
        """A production-boot sandbox for this fixture with the given behaviour."""
        return _ProdBootSbx(self, **kw)

    async def sweep(self, _p: Any, thread: str) -> None:
        """Stub for agent_sweep.sweep: checks the dev app's slot was released first, and records it."""
        assert agent_sweep._gate(thread).inflight == 0, "the dev app's slot is released before the sweep"  # noqa: SLF001
        self.events.append("sweep")

    def env(self, required_blank: set[str]) -> Any:
        """A prepare_app_env stub reporting `required_blank` as blank required values."""
        async def _prepare(_p: Any, _t: str, **kw: Any) -> app_config.AppEnv:
            """Stub for app_config.prepare_app_env: checks the platform and supplied values and records it."""
            assert kw["platform"] == {"AUTH_URL": "http://localhost:3100"} and kw["supplied"] == ["API_BASE_URL"], kw
            self.events.append("env")
            return app_config.AppEnv({}, {}, {"MAIL_FROM", *required_blank}, set(required_blank), {"PAGE_SIZE"})
        return _prepare

    def run(self, sbx: _ProdBootSbx, primary: dict[str, Any] | None = None, required_blank: set[str] = frozenset(),
            dev_failed: bool = True, sweep: Any = None, file_commands: str = "") -> tuple[str | None, dict[str, Any], int]:
        """Runs the production boot step on `sbx` from a failed dev lap (unless told otherwise), the primary tier
        started by the start file's `file_commands` when given; returns the skip reason, the e2e state and the
        sandbox's call count."""
        import asyncio as _aio

        plan = _production_plan(self.tiers(primary))
        plan[-1].update({"file_commands": file_commands} if file_commands else {})

        self.events.clear()
        self.saved = set()
        e2e: dict[str, Any] = {**default_e2e_state(), "status": "failed", "suite": True, "idp_url": "https://localhost:3120/t/v2.0",
                               "failed_tests": [self.dev_entry] if dev_failed else [], "lighthouse": {"performance": 1}}

        async def _go() -> tuple[str | None, int]:
            """Holds the dev boot's app slot and runs the production boot inside it."""
            async with contextlib.AsyncExitStack() as slot:
                await slot.enter_async_context(agent_sweep.agent_slot(self.tid, "agent:app"))  # the dev boot's apps
                hold, self.saved = await _production_boot_checks(
                    sbx, self.tid, {"run_id": "r1"}, e2e, slot, plan=plan, idp_overrides={"AUTH_URL": "http://localhost:3100"},
                    api_env_names=["API_BASE_URL"], sess_row={"owner": "o", "repo": "r"}, personas=self.personas,
                    config_dir="apps/web", runner="global", routes=["/", "/admin"], anonymous=["/"],
                )
                return hold, agent_sweep._gate(self.tid).inflight  # noqa: SLF001

        redaction.register_secrets(self.tid, self.secret)
        try:
            with patch.object(agent_sweep, "sweep", sweep or self.sweep), patch.object(app_config, "prepare_app_env", self.env(set(required_blank))), \
                    patch.object(workflow_config, "AIDW_PROD_BUILD_TIMEOUT_SECONDS", 321):
                hold, inflight = _aio.run(_go())
        finally:
            redaction.forget_secrets(self.tid)
        assert agent_sweep._gate(self.tid).inflight == 0, "every exit releases the apps' slot"  # noqa: SLF001
        return hold, e2e, inflight

    def new_entries(self, e2e: dict[str, Any]) -> list[dict[str, str]]:
        """The failures the production boot added, after checking the dev lap's failure is still first."""
        assert e2e["failed_tests"][0] == self.dev_entry, "the dev checks' failures stay"
        return e2e["failed_tests"][1:]


class _ProdBootSbx:
    """Plays the sandbox: every exec classified (sandbox_command, R2's refusals included). A build or
    a boot writes its tier's log, as the real redirects do."""

    def __init__(self, fx: _ProdBootFixture, *, build_rc: int = 0, bound: Iterable[int] = (), saved: Iterable[str] | None = None,
                 boot_raises: bool = False, rm_rc: int = 0) -> None:
        """Sets the fixture, build exit code, bound ports, saved builds, whether boot raises and the rm exit
        code."""
        self.fx = fx
        self.build_rc, self.bound, self.boot_raises, self.rm_rc = build_rc, set(bound), boot_raises, rm_rc
        self.saved = list(fx.files if saved is None else saved)
        self.calls: list[tuple[str, str | None, Any, Any]] = []
        self.logs: dict[str, str] = {}

    async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str | None = None, detach: str | None = None,
                              timeout_seconds: int | None = None, **_kw: Any) -> Any:
        """Records each exec and answers the production boot's port listing, build, start, readiness, logs and
        cleanup steps, with the fixture's secret in the logs."""
        from .sandbox.provider import ExecResult, sandbox_command

        events, secret, log_re = self.fx.events, self.fx.secret, self.fx.log_re
        sandbox_command(command, runs_as=runs_as, detach=detach)
        self.calls.append((command, runs_as, detach, timeout_seconds))
        if command.startswith("cat /proc/net/tcp"):
            events.append("ports")
            return ExecResult(0, "".join(f"{p:04X}\n" for p in self.bound), "")
        if command.startswith(f"{FLOCK} "):
            events.append("build")
            if self.build_rc == LOCK_WAIT_EXCEEDED_EXIT:
                return ExecResult(self.build_rc, "", "aidw: another platform build or test held the sandbox tree lock")
            self.logs[log_re.search(command).group(0)] = f"error TS2322: token {secret} leaked\n"
            return ExecResult(self.build_rc, "", "")
        if detach:
            if self.boot_raises:
                raise RuntimeError("sandbox lost mid-boot")
            events.append("boot")
            self.logs[log_re.search(command).group(0)] = f"boot: crashed with {secret}\n"
        elif command.startswith("curl -q "):
            events.append(f"ready:{command.split('http://localhost:', 1)[1].split()[0]}")
            return ExecResult(0, "200", "")
        elif command.startswith("rm -f -- "):
            return ExecResult(self.rm_rc, "", f"rm: cannot remove: Permission denied {secret}" if self.rm_rc else "")
        elif "--pass-with-no-tests" in command:
            events.append("signin")
            return ExecResult(1, f"Error: signing in test persona \"Nora\": never reached the sign-in page {secret}", "")
        elif command.startswith("test -f "):
            return ExecResult(0, "".join(f"{f}\n" for f in self.saved), "")
        elif command.startswith("cat agent-work/e2e-prod-"):
            log = self.logs.get(command.split(" ", 1)[1])
            return ExecResult(0, log, "") if log is not None else ExecResult(1, "", "No such file or directory")
        return ExecResult(0, "", "")


def _demo_production_boot_plan(fx: _ProdBootFixture) -> None:
    """The plan (pure): each tier on its development port (P2), its exports in front of the build too,
    and (P21) its switches -- _PROD_BOOT_ENV plus the recipe's own -- set last on build and boot alike."""
    import os
    import shutil
    import subprocess

    tiers, api_prefix, web_prefix, web_dev, express = fx.tiers, fx.api_prefix, fx.web_prefix, fx.web_dev, fx.express
    plan = _production_plan(tiers())
    api_env = f"{_PROD_BOOT_ENV} ASPNETCORE_ENVIRONMENT=Production DOTNET_ENVIRONMENT=Production ASPNETCORE_URLS=http://127.0.0.1:3101"
    web_env = f"{_PROD_BOOT_ENV} NODE_ENV=production"
    assert [(t["port"], t["boot"], t["env"], t["log"]) for t in plan] == [
        (3101, "production", api_env, "agent-work/e2e-prod-1.log"), (3100, "production", web_env, "agent-work/e2e-prod-2.log")], plan
    api_inner = f"{api_prefix}rm -rf {PROD_OUT_ROOT}/1 && dotnet publish apps/api/Api.csproj -c Release -o {PROD_OUT_ROOT}/1"
    assert plan[0]["build"] == f"env {api_env} sh -c {shlex.quote(api_inner)} > agent-work/e2e-prod-1.log 2>&1", plan[0]
    assert plan[0]["start"] == f"{api_prefix}cd {PROD_OUT_ROOT}/1 && dotnet Api.dll", plan[0]
    assert plan[1]["build"].startswith(f"env {web_env} sh -c ") and "cd apps/web && npm run build" in plan[1]["build"], plan[1]
    _build_argv = shlex.split(plan[1]["build"])
    assert _build_argv[_build_argv.index("-c") + 1].startswith(f"{web_prefix}rm -rf "), "the tier's exports reach its build"
    assert _build_argv[-3:] == [">", "agent-work/e2e-prod-2.log", "2>&1"], "the build's output is the tier's log"
    assert plan[1]["start"] == f"{web_prefix}cd apps/web && npx next start -p 3100", plan[1]
    assert PROD_OUT_ROOT.startswith("/workspace/repo/out/"), "absolute, under the repo's gitignored out/"
    # No recipe (P9): its development command and switches again, labelled development.
    dev_plan = _production_plan(tiers(express))
    assert (dev_plan[1]["start"], dev_plan[1]["env"], dev_plan[1]["boot"], dev_plan[1]["build"]) == (
        web_dev, _DEBUG_BOOT_ENV, "development", None), dev_plan[1]
    # The production switches, set last like the debug ones -- never a debug switch among them -- and an
    # app.env value (the launcher loads it first) can't flip the build or the boot into another mode.
    assert "Production" in _PROD_BOOT_ENV and not any(
        bad in _PROD_BOOT_ENV for bad in ("Development", "DETAILEDERRORS", "FLASK_DEBUG")), _PROD_BOOT_ENV
    assert _boot_command("x", "l.log", web_env).startswith(f"env {web_env} sh -c "), "set last, as _DEBUG_BOOT_ENV"

    sh = shutil.which("sh")
    if sh:
        probe = f"env {web_env} sh -c 'printf %s \"$NODE_ENV,$ASPNETCORE_ENVIRONMENT\"'"
        flipped = {**os.environ, "NODE_ENV": "development", "ASPNETCORE_ENVIRONMENT": "Development"}
        assert subprocess.run([sh, "-c", probe], env=flipped, capture_output=True, text=True).stdout == "production,Production"


def _demo_production_boot_happy(fx: _ProdBootFixture) -> None:
    """The happy path, in order: stop -> env (+ hold) -> build -> boot (dev ports reused) -> sign-in; the
    appscan checks are _production_scans', after it."""
    from .tree_build_lock import TIMEOUT_KILL_GRACE_SECONDS

    _Sbx, run, events = fx.sbx, fx.run, fx.events
    plan = _production_plan(fx.tiers())
    sbx = _Sbx()
    hold, e2e, inflight = run(sbx)
    assert hold is None and inflight == 1, (hold, inflight)  # the production apps hold the slot until _finalize_run
    assert e2e["ui_probe"] is None and e2e["lighthouse"] == {"performance": 1}, "no appscan check runs in the boot itself"
    assert events == ["sweep", "ports", "env", "build", "build", "boot", "ready:3101", "boot", "ready:3100",
                      "signin"], events
    builds = [c for c in sbx.calls if c[0].startswith(f"{FLOCK} ")]
    # P21: the build runs with the boot's env (agent:app reads app.env), its switches set last.
    assert all(f" sh -c {shlex.quote(t['build'])} " in cmd for t, (cmd, *_r) in zip(plan, builds)), builds
    assert all(runs_as == "agent:app" and f" timeout -k {TIMEOUT_KILL_GRACE_SECONDS} 321 sh -c " in cmd for cmd, runs_as, _d, _t in builds), builds
    assert all(t == with_tree_build_lock("x", 321)[1] for *_x, t in builds), "the exec's bound: build + lock wait + docker margin"
    boots = [(c, r, d) for c, r, d, _t in sbx.calls if d]
    assert boots == [(_boot_command(plan[i]["start"], f"agent-work/e2e-prod-{i + 1}.log", plan[i]["env"]), "agent:app",
                      f"{PLATFORM_TMP}/e2e-prod-{i + 1}") for i in range(2)], boots
    _demo_production_boot_happy_sign_in(fx, sbx, e2e)


def _demo_production_boot_happy_sign_in(fx: _ProdBootFixture, sbx: _ProdBootSbx, e2e: dict[str, Any]) -> None:
    """The happy path's sign-in and record: fresh sessions, its own output dir, the dev log kept."""
    signin = next(c for c, *_r in sbx.calls if "--pass-with-no-tests" in c)
    assert signin.startswith("cd apps/web && ") and "BASE_URL=http://localhost:3100 " in signin and f"--config {PLAYWRIGHT_WRAPPER_CONFIG}" in signin, signin
    assert " E2E_CONFIG_SET=PAGE_SIZE " in signin and e2e["config_blank"] == ["MAIL_FROM"], "from the production boot's own env"
    _demo_production_boot_happy_record(fx, sbx, e2e, signin)


def _demo_production_boot_happy_record(fx: _ProdBootFixture, sbx: _ProdBootSbx, e2e: dict[str, Any], signin: str) -> None:
    """The happy path's sign-in output dir (its own, managed-ignored), the sessions cleared before it, the
    production boot record, the fresh sessions returned for the scans, and the dev log kept."""
    import fnmatch

    new_entries, files, personas = fx.new_entries, fx.files, fx.personas
    # The sign-in's Playwright output dir is its own, never the suite's test-results/ (whose failure
    # artifacts the fixer opens), and is managed-ignored.
    argv = shlex.split(signin)
    out_dir = argv[argv.index("--output") + 1]
    assert out_dir == PROD_SIGN_IN_OUTPUT_DIR and out_dir.rstrip("/") != "test-results" and not out_dir.startswith("test-results/"), out_dir
    assert "test-results*" in git_ops._GITIGNORE_ENTRIES and fnmatch.fnmatch(out_dir, "test-results*"), "managed-ignored"  # noqa: SLF001
    clear_at = next(i for i, c in enumerate(sbx.calls) if c[0].startswith("rm -f -- "))
    assert sbx.calls[clear_at][0] == "rm -f -- " + " ".join(files) and clear_at < sbx.calls.index(next(c for c in sbx.calls if c[0] == signin))
    assert e2e["prod_boot"] == {"status": "booted", "error": None, "log": "agent-work/e2e-prod-2.log", "failures_before": 1, "tiers": [
        {"path": "apps/api", "port": 3101, "boot": "production", "log": "agent-work/e2e-prod-1.log"},
        {"path": "apps/web", "port": 3100, "boot": "production", "log": "agent-work/e2e-prod-2.log"}]}, e2e["prod_boot"]
    assert fx.saved == set(files) and files[0] == _auth_file("apps/web", personas[0]), fx.saved  # the fresh sessions
    assert e2e["storage_state"] == files[0] and new_entries(e2e) == [], e2e
    # A dev failure this lap: the fix prompt keeps the development app's log.
    assert _fix_log_path(e2e) == workflow_config.E2E_APP_LOG_PATH


def _demo_production_boot_sign_in(fx: _ProdBootFixture) -> None:
    """Ruling P3: a persona that no longer signs in is a failed test carrying the masked output; with no
    dev failure, the fix prompt carries the production app's log."""
    _Sbx, run, new_entries, events, files, secret = fx.sbx, fx.run, fx.new_entries, fx.events, fx.files, fx.secret
    _, e2e, _ = run(_Sbx(saved=files[:1]), dev_failed=False)
    (entry,) = e2e["failed_tests"]
    assert entry["title"] == PROD_SIGN_IN_FAILED and "Nora" in entry["error"] and secret not in entry["error"], entry
    assert "<redacted>" in entry["error"] and events[-1] == "signin" and fx.saved == set(files[:1]), (entry, events)
    assert _fix_log_path(e2e) == "agent-work/e2e-prod-2.log", e2e["prod_boot"]
    assert "kind" not in entry and start_file.PATH not in entry["error"], "a recipe boot: the start file stays frozen"
    # The start file booted it: the item names the file's command, masked in the item and in the record alike.
    _, e2e, _ = run(_Sbx(saved=files[:1]), dev_failed=False, file_commands=f"web: start `serve --token {secret}`")
    (entry,) = e2e["failed_tests"]
    assert entry["kind"] == BOOT_FAILURE and "web: start `serve --token <redacted>`" in entry["error"], entry
    assert secret not in json.dumps(e2e["prod_boot"]) and "<redacted>" in e2e["prod_boot"]["tiers"][-1]["file_commands"], e2e
    # The dev sessions could not be removed: a sign-in failure, and no session passes for a fresh one.
    _, e2e, _ = run(_Sbx(rm_rc=1))
    (entry,) = new_entries(e2e)
    assert entry["title"] == PROD_SIGN_IN_FAILED and "could not be removed" in entry["error"] and secret not in entry["error"], entry
    assert "signin" not in events and fx.saved == set() and e2e["storage_state"] is None, (events, e2e["storage_state"])


def _demo_production_boot_build_failures(fx: _ProdBootFixture) -> None:
    """A build failure: ONE entry with the masked log, nothing after it runs, Lighthouse not measured --
    and the fix prompt carries that tier's log (the build's output) when it is the lap's only failure."""
    _Sbx, run, new_entries, events, secret = fx.sbx, fx.run, fx.new_entries, fx.events, fx.secret
    hold, e2e, _ = run(_Sbx(build_rc=2), dev_failed=False)
    (entry,) = e2e["failed_tests"]
    assert hold is None and entry["title"] == PROD_BOOT_FAILED and "(exit 2)" in entry["error"], entry
    assert "error TS2322: token <redacted> leaked" in entry["error"] and secret not in entry["error"], entry
    assert events == ["sweep", "ports", "env", "build"] and e2e["lighthouse"] is None and e2e["status"] == "failed", events
    assert e2e["ui_probe"] is None, "a failed boot probes nothing; criterion 14 reads not measured"
    assert e2e["prod_boot"]["status"] == "failed" and e2e["prod_boot"]["error"] == entry["error"], e2e["prod_boot"]
    assert _fix_log_path(e2e) == "agent-work/e2e-prod-1.log" and not e2e["cannot_verify"], e2e["prod_boot"]
    for ran_out in (124, 137):
        hold, e2e, _ = run(_Sbx(build_rc=ran_out))
        assert f"(exit {ran_out}, still running at its 321s limit)" in new_entries(e2e)[0]["error"], e2e["failed_tests"]
    # The lock wait ran out: the build never ran -- a platform fault, so cannot_verify (escalate), never a fix lap.
    hold, e2e, _ = run(_Sbx(build_rc=LOCK_WAIT_EXCEEDED_EXIT))
    (entry,) = new_entries(e2e)
    assert e2e["cannot_verify"] and "never ran" in entry["error"] and e2e["lighthouse"] is None, entry
    assert make_e2e_route_after_run()({"e2e": e2e}) == "escalate", "never a fix lap"


def _demo_production_boot_stops(fx: _ProdBootFixture) -> None:
    """A blank required value holds before anything builds or boots; a port the stopped dev app still
    holds fails the boot; another process owning the sandbox propagates."""
    _Sbx, run, new_entries, events = fx.sbx, fx.run, fx.new_entries, fx.events
    # A blank required value holds before anything builds or boots (the caller takes the config_needs_value hold).
    hold, e2e, _ = run(_Sbx(), required_blank={"DB_URL"})
    assert hold and "DB_URL" in hold and events == ["sweep", "ports", "env"], (hold, events)
    assert e2e["prod_boot"]["status"] == "held" and new_entries(e2e) == []

    # Review Focus 1: a port the stopped dev app still holds is a failed production boot, never a wait.
    hold, e2e, _ = run(_Sbx(bound={3100, 9999}))
    (entry,) = new_entries(e2e)
    assert entry["title"] == PROD_BOOT_FAILED and "port(s) 3100 still had a listener" in entry["error"], entry
    assert events == ["sweep", "ports"] and e2e["lighthouse"] is None, events
    # Another process owns the sandbox: re-raised, as at the dev boot's own sweep -- never this boot's failure.

    async def _elsewhere(_p: Any, thread: str) -> None:
        """Stub sweep that finds the sandbox owned by another process."""
        raise run_activity.SandboxInUseElsewhere(thread)

    try:
        run(_Sbx(), sweep=_elsewhere)
    except run_activity.SandboxInUseElsewhere:
        pass
    else:
        raise AssertionError("SandboxInUseElsewhere must propagate")


def _demo_production_boot_unready(fx: _ProdBootFixture) -> None:
    """A tier that never answers: the same entry, with its masked log, and that log in the fix prompt.
    P9: no recipe -> its development command again, labelled development (Lighthouse's boot then says so:
    _demo_app_scan_development_primary)."""
    import inspect
    import sys
    from unittest.mock import AsyncMock

    _Sbx, run, events, web_dev, express = fx.sbx, fx.run, fx.events, fx.web_dev, fx.express
    this = sys.modules[__name__]
    with patch.object(this, "_wait_ready", AsyncMock(return_value=False)):
        _, e2e, _ = run(_Sbx(), dev_failed=False)
    (entry,) = e2e["failed_tests"]
    assert entry["title"] == PROD_BOOT_FAILED and "never answered on port 3101" in entry["error"], entry
    assert "boot: crashed with <redacted>" in entry["error"] and events[-1] == "boot" and e2e["lighthouse"] is None, (entry, events)
    assert _fix_log_path(e2e) == "agent-work/e2e-prod-1.log"
    assert "_fix_log_path(e2e)" in inspect.getsource(e2e_fix_node), "the fix prompt's log comes from _fix_log_path"
    assert _fix_log_path({"prod_boot": e2e["prod_boot"], "failed_tests": []}) == workflow_config.E2E_APP_LOG_PATH

    # P9: no recipe -> its development command again, labelled development.
    sbx = _Sbx()
    _, e2e, _ = run(sbx, primary=express)
    web_boot = [c for c, _r, d, _t in sbx.calls if d][1]
    assert web_boot == _boot_command(web_dev, "agent-work/e2e-prod-2.log", _DEBUG_BOOT_ENV), web_boot
    assert e2e["prod_boot"]["tiers"][1]["boot"] == "development" and e2e["prod_boot"]["status"] == "booted", e2e
    assert events.count("build") == 1, "the API alone has a build"


def _demo_production_boot_wiring() -> None:
    """Wiring: the production boot follows every development-boot check, its hold is the config hold, and
    the appscan checks of that boot (_production_scans) sit after it, before teardown: Lighthouse and the UI
    probe on UI stacks only, then the route check; nothing after them rewrites failed_tests or the status."""
    import inspect

    run_src = _run_attempt_source()
    at = run_src.index("hold, saved = await _production_boot_checks(")
    for dev_check in ("_screenshot_route(", "connectivity_preflight_error(", "check_wireframe_coverage(",
                      "non_testid_locators(spec_files)", "flaky_navigation_waits(spec_files)", "_signed_out_probe(",
                      "summarise_page_state("):
        assert run_src.index(dev_check) < at, dev_check
    boot_src = inspect.getsource(_production_boot_checks)
    assert "app_scan." not in boot_src and "_record_lighthouse_failures(" not in boot_src, "the boot itself scans nothing"
    assert 'e2e["ui_probe"] = None' in run_src and 'e2e["prod_routes"] = None' in run_src, "this lap's records or none"
    scans_src = inspect.getsource(_production_scans)
    assert scans_src.index("ui_app = tech_stack_has_ui_framework(state)") < scans_src.index("if ui_app:") \
        < scans_src.index("await _store_prod_browser_records(") < scans_src.index("await _store_prod_routes("), scans_src
    browser_src = inspect.getsource(_store_prod_browser_records)
    assert browser_src.index("_record_lighthouse_failures(") < browser_src.index("await _store_ui_probe("), browser_src
    assert 'e2e["failed_tests"] =' not in run_src[at:] and "e2e.update(" not in run_src[at:], "no later step of this attempt resets it"
    assert at < run_src.rindex("return await _hold_for_config(provider, thread_id, state, e2e, app_slot, hold)") \
        < run_src.index("PRODUCTION-BOOT CHECKS") < run_src.index("await _prod_scan_results(") \
        < run_src.rindex("return await _finalize_run(provider, thread_id, e2e, app_slot)"), "the scans, before teardown"
    assert run_src.count("tiers.append(") == 3, "every booted tier is recorded: services (both passes) and the app"


def _demo_production_boot_crash(fx: _ProdBootFixture) -> None:
    """A crash mid-production-boot: e2e_run_node's cleanup still sweeps then masks, and the production
    boot's logs are among the masked app logs."""
    import asyncio as _aio
    import sys

    _Sbx, tiers, tid = fx.sbx, fx.tiers, fx.tid
    this = sys.modules[__name__]
    cleanup: list[str] = []

    async def _attempt(_s: dict[str, Any], _c: Any, slot: contextlib.AsyncExitStack) -> dict[str, Any]:
        """Stub e2e lap: takes the app slot, then fails the production boot as a crash would."""
        await slot.enter_async_context(agent_sweep.agent_slot(tid, "agent:app"))
        e2e = {**default_e2e_state(), "suite": False}
        await _production_boot_checks(
            crashing, tid, {}, e2e, slot, plan=_production_plan(tiers()), idp_overrides={"AUTH_URL": "http://localhost:3100"},
            api_env_names=["API_BASE_URL"], sess_row=None, personas=[], config_dir="", runner="global",
            routes=["/"], anonymous=[],
        )
        return {"e2e": e2e}

    async def _record_sweep(_p: Any, _t: str) -> None:
        """Stub for the agent sweep: records it."""
        cleanup.append("sweep")

    async def _record_mask(_p: Any, _t: str) -> None:
        """Stub for masking the app logs: records it."""
        cleanup.append("mask")

    crashing = _Sbx(boot_raises=True)
    with patch.object(this, "_e2e_run_attempt", _attempt), patch.object(this, "get_sandbox_provider", lambda: crashing), \
            patch.object(sandbox_registry, "get", lambda _t: object()), patch.object(agent_sweep, "sweep", _record_sweep), \
            patch.object(this, "_mask_collected_logs", _record_mask), patch.object(app_config, "prepare_app_env", fx.env(set())):
        try:
            _aio.run(e2e_run_node({}, {"configurable": {"thread_id": tid}}))
        except RuntimeError as exc:
            assert "sandbox lost mid-boot" in str(exc), exc
        else:
            raise AssertionError("the crash must propagate")
    assert cleanup == ["sweep", "sweep", "mask"], "the stop's sweep, then the crash path's sweep and mask"
    assert agent_sweep._gate(tid).inflight == 0, "the crash releases the production apps' slot"  # noqa: SLF001
    assert app_config._SERVICE_LOG_RE.fullmatch("e2e-prod-2.log"), "the production logs are masked app logs"  # noqa: SLF001


def _demo_production_boot() -> None:
    """Design 2026-10-24 (task 6): after every development-boot check the attempt stops the dev app,
    writes the env (holding on a blank required value), builds with the boot's env (P21/P22), boots
    each tier on its dev port and signs the personas in again, handing the saved sessions to the scans of
    that boot (_production_scans), then finalizes. A failed step is one PROD_BOOT_FAILED entry carrying its
    masked log, and Lighthouse is not measured; a lock wait that ran out is cannot_verify; a tier with no
    recipe boots its dev command again, labelled development; the fix prompt carries the production log
    when only this phase failed; and a crash mid-boot still sweeps and masks."""
    fx = _ProdBootFixture()
    _demo_production_boot_plan(fx)
    _demo_production_boot_happy(fx)
    _demo_production_boot_sign_in(fx)
    _demo_production_boot_build_failures(fx)
    _demo_production_boot_stops(fx)
    _demo_production_boot_unready(fx)
    _demo_production_boot_wiring()
    _demo_production_boot_crash(fx)
    print("e2e_nodes production-boot self-check: ok")


def _demo_ui_probe_tracked() -> list[str]:
    """The tracked files the UI-probe self-checks reclassify against."""
    return ["apps/web/public/css/site.css", "apps/web/src/a.css", "apps/web/src/b/a.css", "wwwroot/app.css"]


def _demo_ui_probe_finding(check: str, source: str | None = "http://localhost:3000/css/site.css", severity: str = "advisory", route: str = "/about") -> dict[str, Any]:
    """One probe finding as the probe script prints it."""
    return {"check": check, "route": route, "viewport": "320x640", "severity": severity, "selector": "main", "rect": None,
            "message": f"{check} here.", "fix": "Fix it.",
            "cause": {"sourceURL": source, "line": 4, "property": "width", "value": "900px"} if source else None}


def _demo_ui_probe_plan() -> dict[str, Any]:
    """Wireframes carry no route: a wireframe's story, if this ticket touched it, finds it in the ui rules."""
    return {
        "wireframes": {"status": "present", "values": [{"screen": "orders", "ac_ids": ["US-0002.1"]}, {"screen": "old", "ac_ids": ["US-0001.1"]}]},
        "access_rules": [{"origin": "ui", "route": "/orders/[id]", "story_ids": ["US-0002"]}, {"origin": "api", "route": "/api/orders", "story_ids": ["US-0002"]},
                         {"origin": "ui", "route": "/old", "story_ids": ["US-0001"]}, {"origin": "ui", "route": "/settings", "story_ids": ["US-0003"]}],
    }


def _demo_ui_probe_brand() -> tuple[str, dict[str, Any], str]:
    """(logo svg, design snapshot, rendered tokens.css) for the design-input self-checks."""
    logo = '<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/><path d="L1 1"/></svg>'
    doc = """---
colors: {primary: "#112233"}
typography: {body: {fontFamily: "'Inter', Arial, sans-serif"}}
---
## Brand Assets
![logo](https://x.example/l.svg)
![favicon](https://x.example/f.png)
"""
    assets = {"logo": {"file": "logo.svg", "sha256": "aa"}, "favicon": {"skipped": "fetch failed"}}
    snapshot = {"content": doc, "errors": [], "materialized": {"assets": assets, "tokens_css_sha256": "x"}}
    tokens_css = repo_design_settings.render_tokens_css(repo_design_settings.parse_design_md(doc), {"logo": "logo.svg"})
    return logo, snapshot, tokens_css


_DEMO_TID = "t"
_DEMO_CA = "/ca/bundle.pem"
_DEMO_COOKIE = "planted-session-aaaa"
_DEMO_TOKEN = "planted-scan-token-aaaa"
_DEMO_PERSONA = {"name": "a", "slug": "a", "roles": ["member"]}


def _demo_image(stdout: str | None = None, probe_raises: Exception | None = None, lands: dict[str, str] | None = None) -> Any:
    """appscan's own stand-in for its image (scan._App: curl, zap.sh, Lighthouse and the UI probe answer
    clean; its land mode lands each page in `lands`), the UI probe's scan printing `stdout` (or raising
    `probe_raises`) instead when given."""
    from appscan import scan as appscan_scan
    from appscan.probe import Ran

    class _Image(appscan_scan._App):  # noqa: SLF001 -- appscan's own self-check fixture
        """scan._App with this check's UI probe report."""

        def __call__(self, argv: Any, *, stdin: bytes | None = None, timeout: float | None = None, env: Any = None) -> Any:
            """Answers as scan._App does, but the UI probe's scan with `stdout` or `probe_raises`."""
            answer = super().__call__(argv, stdin=stdin, timeout=timeout, env=env)
            probe_scan = argv[0] == "node" and str(argv[1]).endswith("ui-probe.mjs") \
                and json.loads(stdin or b"{}").get("mode") != "land"
            if probe_scan and probe_raises is not None:
                raise probe_raises
            return Ran(0, stdout, "") if probe_scan and stdout is not None else answer

    return _Image(lands)


class _DemoUiProbeBox:
    """A sandbox for the appscan wiring self-checks. run_app_scan runs appscan's own scan.run over the document
    it is given (the real envelope and not-applicable rules) through `image` (_demo_image), each check in
    `records` ({check: Scan -> (status, record, reason)}) answered by that stand-in executor instead, unless
    `outcome` (an AppScanRun, or an exception to raise) replaces the whole scan; with `hang`, it waits to be
    cancelled once `entered` is set. Every exec the e2e side makes is answered: the diff, the listings, the
    static scan's reads, the logo, screenshots, `cat` of `reads` (the CA bundle, saved sessions, boot logs)
    and the fake IdP's mint."""

    def __init__(self, stdout: str | None = None, probe_raises: Exception | None = None, shots: bool = True,
                 diff: str = "apps/web/public/css/site.css\ne2e/polls.spec.ts\nREADME.md\n", diff_rc: int = 0,
                 files: dict[str, str] | None = None, listing: Any = None, *, records: dict[str, Any] | None = None,
                 outcome: Any = None, reads: dict[str, str] | None = None, lands: dict[str, str] | None = None,
                 hang: bool = False) -> None:
        """Sets the probe's output, failure, screenshots, git diff, files and listing (the brand tokens and logo
        in place), the scan's stand-in executors or outcome, and the files `cat` reads."""
        self.logo, _snapshot, tokens_css = _demo_ui_probe_brand()
        self.shots, self.diff, self.diff_rc = shots, diff, diff_rc
        self.files, self.listing = {"design/tokens.css": tokens_css, **(files or {})}, listing
        self.image = _demo_image(stdout, probe_raises, {"/": "/dashboard"} if lands is None else lands)
        self.records, self.outcome, self.hang = dict(records or {}), outcome, hang
        self.reads = {_DEMO_CA: "demo CA bundle", **(reads or {})}
        self.calls: list[tuple[str, str, float | None]] = []
        self.docs: list[dict[str, Any]] = []
        self.results: list[dict[str, Any]] = []
        self.known: list[frozenset[str]] = []  # the thread's registered secrets as each scan started
        self.entered: Any = None  # an asyncio.Event a hanging scan sets

    @property
    def payload(self) -> dict[str, Any]:
        """What the UI probe was last given on stdin -- its scan's input ({} when it never ran)."""
        return json.loads(self.image.stdin.get("ui-probe.mjs") or b"{}")

    async def run_app_scan(self, session_id: str, doc: dict[str, Any], *, deadline_seconds: int) -> Any:
        """Records the document, then scans it as the class says."""
        import asyncio as _aio

        from appscan import scan as appscan_scan
        from appscan import settings as appscan_settings

        from .sandbox.provider import AppScanRun

        self.docs.append(doc)
        self.known.append(frozenset(redaction.secrets_for(session_id)))
        if self.hang:
            self.entered.set()
            await _aio.Event().wait()
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        if self.outcome is not None:
            return self.outcome
        bound = appscan_settings._TABLE._bound  # noqa: SLF001 -- scan.run unbinds config's binding when it ends
        try:
            result = appscan_scan.run(doc, runner=self.image, executors={**appscan_scan.EXECUTORS, **self.records})
        finally:
            appscan_settings.bind(bound)
        self.results.append(result)
        return AppScanRun(result, (), "")

    async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str, timeout_seconds: float | None = None,
                              stdin: bytes | None = None, **_kw: Any) -> Any:
        """Records each exec and answers the diff, file, listing, screenshot, read and mint commands from the
        configured values."""
        from .sandbox.provider import ExecResult

        self.calls.append((command, runs_as, timeout_seconds))
        if "git diff --name-only" in command:
            return ExecResult(self.diff_rc, self.diff, "fatal: bad object base")
        answer = self._answer_read(command)
        return answer if answer is not None else ExecResult(0, "", "")

    def _answer_read(self, command: str) -> Any:
        """The answer to a listing, file read, grep, logo read, size, screenshot-dir, `cat` or mint command, or
        None for any other."""
        from .sandbox.provider import ExecResult

        if command == "git ls-files":
            return ExecResult(0, "\n".join(_demo_ui_probe_tracked()), "")
        if command.startswith("git ls-files && "):  # the static scan's listing: no hex start commit in this state
            return self.listing or ExecResult(0, "".join(f"{p}\n" for p in self.files), "")
        if "base64 -w0" in command:
            paths = shlex.split(command.split("for f in ", 1)[1].split("; do ", 1)[0])
            return ExecResult(0, "".join(":" + base64.b64encode(self.files[p].encode()).decode() + "\n" if p in self.files else ":!\n" for p in paths), "")
        if command.startswith("grep -ohs"):
            return ExecResult(0, "page.goto('/polls/1')\n", "")
        if command.startswith("cat design/assets/logo.svg"):
            return ExecResult(0, self.logo, "")
        if command.startswith("cat "):
            path = shlex.split(command)[1]
            return ExecResult(0, self.reads[path], "") if path in self.reads else ExecResult(1, "", f"cat: {path}: No such file or directory")
        return self._answer_tool(command)

    def _answer_tool(self, command: str) -> Any:
        """The answer to a mint, size or screenshot-dir command, or None for any other."""
        from .sandbox.provider import ExecResult

        if "python3 -I -c" in command:  # fake_idp.mint_secret reads the IdP config
            return ExecResult(0, "MINT-SECRET", "")
        if "aidw/mint" in command:
            return ExecResult(0, json.dumps({"token": _DEMO_TOKEN}), "")
        if command.startswith("stat -c%s"):
            return ExecResult(0, "90000\n", "")
        if command.startswith("ls "):
            return ExecResult(0, command.split()[1] if self.shots else "", "")
        return None


def _demo_session(cookie: str = _DEMO_COOKIE) -> str:
    """A saved Playwright session for the app on localhost, as the suite's global setup writes it."""
    return json.dumps({"cookies": [{"name": "session", "value": cookie, "domain": "localhost", "path": "/"}], "origins": []})


def _demo_prod_scan(
    sbx: _DemoUiProbeBox, state: dict[str, Any], e2e: dict[str, Any], *, routes: Any = ("/", "/about", "/polls/1"),
    rules: list[dict[str, Any]] | None = None, personas: list[dict[str, Any]] | None = None, api_routes: Any = (),
    ui_app: bool = True, zap_filters: Any = None,
) -> None:
    """_production_scans on `sbx` after a production boot that came up (e2e["prod_boot"]; default the app alone,
    on port 3000, booted for development: its browser checks only), with `personas` (default one) signed in
    afresh, the run's access rules (default: /about is public) and the repo's ZAP filters read by `zap_filters`
    (default: none)."""
    import asyncio as _aio
    import sys
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    personas = [_DEMO_PERSONA] if personas is None else personas
    if not e2e.get("prod_boot"):
        e2e["prod_boot"] = {"status": "booted", "error": None, "log": "agent-work/e2e-prod-1.log", "failures_before": 0,
                            "tiers": [{"path": ".", "port": 3000, "boot": "development", "log": "agent-work/e2e-prod-1.log"}]}
    saved = {_auth_file("", p) for p in personas}
    sbx.reads.update({f: _demo_session() for f in saved if f not in sbx.reads})
    rules = [{"id": "R1", "origin": "ui", "method": "GET", "route": "/about", "access": "anonymous", "roles": []}] \
        if rules is None else rules
    with patch.object(sys.modules[__name__], "tech_stack_has_ui_framework", lambda _s: ui_app), \
            patch.object(repo_auth_settings, "get_zap_filters", zap_filters or AsyncMock(return_value=[])):
        try:
            _aio.run(_production_scans(
                sbx, _DEMO_TID, state, e2e, launch=SimpleNamespace(routes=["/"], api_routes=list(api_routes)),
                routes=list(routes), rules=rules, anonymous=[], personas=personas, config_dir="", runner="global",
                idp_overrides={"SSL_CERT_FILE": _DEMO_CA, "AzureAd__TenantId": "tid-1"}, saved=saved,
                app_env=SimpleNamespace(secrets=set(), configured=set()), sess_row={"owner": "o", "repo": "r"},
            ))
        finally:
            redaction.forget_secrets(_DEMO_TID)


def _demo_ui_probe_full() -> dict[str, Any]:
    """The run state the whole-step self-checks start from."""
    _logo, snapshot, _tokens = _demo_ui_probe_brand()
    return {"run_id": "r1", "design": snapshot, "run_baseline_commit": "base", "app_scan": {"candidates": [{"path": ".", "app_class": "web"}]}}


def _demo_ui_probe_report() -> dict[str, Any]:
    """A probe report with one blocking finding, two advisory ones and one unscanned route."""
    finding = _demo_ui_probe_finding
    blocked = finding("overflow", None, "blocking", "/polls/1")
    return {"findings": [blocked, finding("overflow"), finding("color")], "routesChecked": 3, "errors": ["/x at 768x1024: HTTP 500"],
            "viewportsChecked": {"320x640": 3, "768x1024": 2, "1280x800": 3}}


def _demo_ui_probe_step(sbx: _DemoUiProbeBox, state: dict[str, Any] | None = None, routes: Any = ("/", "/about", "/polls/1"), **e2e_extra: Any) -> dict[str, Any]:
    """The UI gate on a fake sandbox: _production_scans over a development-booted app (appscan's browser checks
    only), `/` landing on /dashboard, /about public."""
    state = _demo_ui_probe_full() if state is None else state
    e2e: dict[str, Any] = {**default_e2e_state(), "status": "passed", "failed_tests": [], **e2e_extra}
    _demo_prod_scan(sbx, state, e2e, routes=routes)
    return e2e


def _demo_ui_probe_scope() -> None:
    """Touched routes (D3): the whole app, a changed spec's visits, or this run's plan wireframes."""
    routes = ["/", "/polls/1", "/orders/5", "/about"]
    assert _touched_routes(routes, _RunScope(whole_app=True)) == set(routes)
    assert _touched_routes(routes, _RunScope()) == set(), "an empty diff touches nothing"
    assert _touched_routes(routes, _RunScope(known=("/polls/1",))) == {"/polls/1"}
    assert _touched_routes(routes, _RunScope(known=("/orders/{id}",))) == {"/orders/5"}
    assert _touched_routes(routes, _RunScope(known=("/orders/[id]", "/"))) == {"/", "/orders/5"}
    goto = "page.goto('/polls/1')\npage.goto(`${baseUrl}/about`)\npage.goto('/polls/1')\npage.goto(baseUrl)\n"
    assert _routes_from_goto_lines(goto) == ["/polls/1", "/about"]

    # Wireframes carry no route: a wireframe's story, if this ticket touched it, finds it in the ui rules.
    plan = _demo_ui_probe_plan()
    assert _plan_wireframe_routes(plan, {"touched_story_ids": ["US-0002", "US-0003"]}) == ["/orders/[id]"], "no wireframe, no route"
    assert _plan_wireframe_routes({}, {"touched_story_ids": ["US-0002"]}) == []

    # Reclassification: only one tracked file, changed this run, and never `color`.
    tracked = _demo_ui_probe_tracked()
    finding = _demo_ui_probe_finding
    assert _source_file("http://localhost:3000/css/site.css", tracked) == "apps/web/public/css/site.css"
    assert _source_file("http://localhost:3000/a.css", tracked) is None, "two files fit: ambiguous"
    assert _source_file("http://localhost:3000/_next/static/css/9f3.css", tracked) is None, "a bundle names no source file"
    assert _source_file("http://localhost:3000/", tracked) is None and _source_file(None, tracked) is None
    assert _source_file("http://localhost:3000/pp.css", ["app.css"]) is None, "whole path segments only"
    changed = ["apps/web/public/css/site.css"]
    moved = _reclassified([finding("overflow"), finding("color"), finding("straddle", None), finding("text-clip", "http://x/app.css")], changed, tracked)
    assert [f["severity"] for f in moved] == ["blocking", "advisory", "advisory", "advisory"], moved


def _demo_ui_probe_error_text() -> None:
    """The one entry's text: finding, cause, fix, screenshot and what went unscanned; capped, both ends kept."""
    finding = _demo_ui_probe_finding
    text = _ui_probe_error([finding("overflow", severity="blocking")], [{"route": "/about", "viewport": "320x640", "path": "s.png"}], ["/x at 320x640: HTTP 500"])
    assert "- /about at 320x640 [overflow]: overflow here. Set by width: 900px in http://localhost:3000/css/site.css:4. Fix: Fix it." in text, text
    assert "Screenshot of /about at 320x640: s.png" in text and "Not scanned: /x at 320x640: HTTP 500" in text, text
    inline = {**finding("overflow", "http://localhost:3000/about"), "cause": {"sourceURL": "http://localhost:3000/about", "line": None, "property": "width", "value": "9px"}}
    assert "in http://localhost:3000/about. Fix:" in _ui_probe_error([inline], [], []), "no line, no `:None`"
    with patch.object(workflow_config, "E2E_BOOT_FAILURE_LOG_HEAD_CHARS", 40), patch.object(workflow_config, "E2E_BOOT_FAILURE_LOG_TAIL_CHARS", 20):
        cut = _ui_probe_error([finding("overflow", severity="blocking")] * 12, [], ["tail end"])
    assert len(cut) < 200 and cut.startswith("The UI checks on") and cut.endswith("tail end"), cut


def _demo_ui_probe_design() -> None:
    """The design input: brand checks off unless a clean snapshot was materialized; both family lists
    sent. A failing page's screenshot is taken at its own viewport."""
    import asyncio as _aio

    _Box = _DemoUiProbeBox
    _logo, snapshot, _tokens = _demo_ui_probe_brand()

    def design_for(snap: Any) -> Any:
        """_ui_probe_design for the given design snapshot."""
        return _aio.run(_ui_probe_design(_Box(), "t", snap))

    brand = design_for(snapshot)
    assert brand["leadFamilies"] == ["Inter"] and brand["families"] == ["Inter", "Arial", "sans-serif"], "rule (b) needs both, or a hole reopens"
    assert brand["tokens"]["--color-primary"] == "#112233" and brand["colors"] == ["#112233"], brand
    assert brand["logo"] == {"sha256": "aa", "svgPathData": "M0 0 L1 1"} and brand["favicon"] is None, "a skipped asset is left out"
    assert design_for({**snapshot, "materialized": {"assets": {"logo": {"file": "logo.png", "sha256": "bb"}}}})["logo"]["svgPathData"] is None
    for off in (None, {}, {**snapshot, "errors": ["bad color"]}, {k: v for k, v in snapshot.items() if k != "materialized"}):
        assert design_for(off) is None, off

    # A failing page's screenshot is taken at its own viewport, in the CLI's own "W,H" form.
    box = _Box()
    assert _aio.run(_screenshot_route(box, "t", shot_cmd="playwright screenshot", port=3000, route="/", dest="a.png", session=(None, None), viewport="320x640"))
    assert "--viewport-size=320,640 " in box.calls[0][0], box.calls[0][0]
    box = _Box()
    _aio.run(_screenshot_route(box, "t", shot_cmd="playwright screenshot", port=3000, route="/", dest="a.png", session=(None, None)))
    assert "--viewport-size" not in box.calls[0][0], "the plain per-route screenshot is unchanged"


def _demo_ui_probe_whole_step() -> None:
    """Case 7, the whole step: an advisory finding in a file this run changed (site.css) becomes blocking; the
    blocking findings reach the fix loop as ONE entry with their screenshots -- one per blocking route and
    viewport, none for an advisory one -- and the input appscan's probe got."""
    _Box, step = _DemoUiProbeBox, _demo_ui_probe_step
    dev_entry = {"title": "dev check", "error": "kept"}
    report = _demo_ui_probe_report()
    sbx = _Box(json.dumps(report))
    e2e = step(sbx, failed_tests=[dev_entry], status="failed")
    route_after_run = make_e2e_route_after_run()
    assert e2e["failed_tests"][0] == dev_entry and e2e["status"] == "failed", "the dev checks' failures stay"
    (entry,) = e2e["failed_tests"][1:]
    shot = f"{HISTORY_DIR}/r1-screens/ui-probe-polls-1-320x640.png"
    assert entry["title"] == UI_PROBE_FAILED == "UI probe: responsive/brand" and shot in entry["error"] and entry["screenshot"] == shot, entry
    assert route_after_run({"e2e": {**e2e, "attempt": 0}}) == "fix", "a blocking finding reaches the fix loop"
    probe = e2e["ui_probe"]
    assert (probe["status"], probe["run_id"], probe["lap"], probe["routes_checked"]) == ("failed", "r1", 0, 3), probe
    assert [f["route"] for f in probe["blocking"]] == ["/polls/1", "/about"], "site.css changed this run, so /about's overflow is this run's too"
    assert sbx.results[0]["ui_probe"]["advisory"][0]["route"] == "/about", "appscan itself reported it advisory"
    assert [f["check"] for f in probe["advisory"]] == ["color"] and probe["errors"] == report["errors"], probe
    assert probe["screenshots"] == [{"route": "/polls/1", "viewport": "320x640", "path": shot},
                                    {"route": "/about", "viewport": "320x640", "path": f"{HISTORY_DIR}/r1-screens/ui-probe-about-320x640.png"}], probe
    shots = [c[0] for c in sbx.calls if "playwright screenshot" in c[0]]
    assert len(shots) == 2 and all("--viewport-size=320,640 " in c for c in shots), "one screenshot per blocking route and viewport, none for the advisory"
    assert "--load-storage test-results/.auth/a.json " in shots[0] and "--load-storage" not in shots[1], "each in its route's own session"
    assert [(r["viewport"], r["status"], r["measured"]) for r in probe["viewports"]] == [
        ("320x640", "failed", 3), ("768x1024", "passed", 2), ("1280x800", "passed", 3)], probe
    assert probe["notices"] and probe["notices"][0].startswith("Brand asset 'favicon'"), probe["notices"]
    _demo_ui_probe_whole_step_input(sbx, e2e)


def _demo_ui_probe_whole_step_input(sbx: Any, e2e: dict[str, Any]) -> None:
    """Case 7, continued: the input appscan's probe got, and the development boot's Lighthouse record."""
    # What appscan's probe got: the changed spec's route first and touched, `/` under its landing, the public one signed out.
    assert [(r["path"], bool(r["storageState"]), r["touched"]) for r in sbx.payload["routes"]] == [
        ("/polls/1", True, True), ("/dashboard", True, False), ("/about", False, False)], sbx.payload["routes"]
    assert sbx.payload["design"]["leadFamilies"] == ["Inter"], sbx.payload
    (doc,) = sbx.docs
    assert doc["checks"] == ["lighthouse", "ui"] and doc["targets"] == [{"url": "http://localhost:3000", "tier": "ui"}], doc
    assert e2e["lighthouse"]["boot"] == "development", "a development-booted primary is scored, and says so"


def _demo_ui_probe_run_scopes() -> None:
    """A greenfield run: every route touched, nothing to diff. Advisory findings alone pass. The run's own
    greenfield answer outlives the re-scan. D2: production-boot health blocks in YOLO too."""
    _Box, step, full = _DemoUiProbeBox, _demo_ui_probe_step, _demo_ui_probe_full()
    finding = _demo_ui_probe_finding
    route_after_run = make_e2e_route_after_run()
    green = _Box(json.dumps({"findings": [], "routesChecked": 3, "errors": []}))
    assert step(green, {**full, "app_scan": {"candidates": []}})["ui_probe"]["status"] == "passed"
    assert all(r["touched"] for r in green.payload["routes"]) and not any("git diff" in c[0] for c in green.calls), green.payload
    no_base = _Box(json.dumps({"findings": [], "routesChecked": 1, "errors": []}))
    step(no_base, {k: v for k, v in full.items() if k != "run_baseline_commit"})
    assert all(r["touched"] for r in no_base.payload["routes"]), "no baseline: the whole app"
    advisory_only = step(_Box(json.dumps({"findings": [finding("color")], "routesChecked": 3, "errors": []})))
    assert advisory_only["ui_probe"]["status"] == "passed" and advisory_only["status"] == "passed" and not advisory_only["failed_tests"], advisory_only

    # The run's own greenfield answer outlives the re-scan: a resumed run with an app on disk stays whole_app.
    resumed = _Box(json.dumps({"findings": [], "routesChecked": 3, "errors": []}), diff="")
    step(resumed, {**full, "baseline_snapshot": {"greenfield": True}})
    assert all(r["touched"] for r in resumed.payload["routes"]) and not any("git diff" in c[0] for c in resumed.calls), resumed.payload
    brown = _Box(json.dumps({"findings": [], "routesChecked": 3, "errors": []}), diff="")
    step(brown, {**full, "app_scan": {"candidates": []}, "baseline_snapshot": {"greenfield": False}})
    assert not any(r["touched"] for r in brown.payload["routes"]), "a brownfield run stays one, whatever the scan says now"

    # D2: this is production-boot health, never advisory: YOLO fixes it too, as the route check's entry does.
    yolo = step(_Box(json.dumps(_demo_ui_probe_report())), {**full, "code_gen_mode": "yolo"})
    assert [t["title"] for t in yolo["failed_tests"]] == [UI_PROBE_FAILED] and yolo["status"] == "failed", yolo
    assert route_after_run({"e2e": {**yolo, "attempt": 0}, "code_gen_mode": "yolo"}) == "fix", "blocks in YOLO"


def _demo_ui_probe_static() -> None:
    """The static checks ride this step in every mode: a late literal blocks with the code gate off, in
    the one entry and criterion 14, beside the probe's own findings. Only what the scan names as changed."""
    from .exit_criteria import NOT_MET, responsive_criterion

    _Box, step, full = _DemoUiProbeBox, _demo_ui_probe_step, _demo_ui_probe_full()
    route_after_run = make_e2e_route_after_run()
    clean = json.dumps({"findings": [], "routesChecked": 3, "errors": [], "viewportsChecked": {"320x640": 3}})
    late = {"apps/web/src/late.css": ".a { color: red; }\n.b { width: 600px; }\n"}
    caught = step(_Box(clean, files=late), {**full, "code_gen_mode": "yolo"})
    (entry,) = caught["failed_tests"]
    assert entry["title"] == UI_PROBE_FAILED and caught["status"] == "failed", caught
    assert "apps/web/src/late.css at line 1 [code.design_tokens]: .a { color: red; }" in entry["error"], entry["error"]
    assert "apps/web/src/late.css at line 2 [code.responsive_widths]" in entry["error"] and "Fix: Replace red with a design token" in entry["error"], entry["error"]
    assert route_after_run({"e2e": {**caught, "attempt": 0}, "code_gen_mode": "yolo"}) == "fix", "a late literal blocks in YOLO"
    late_probe = caught["ui_probe"]
    assert late_probe["status"] == "failed" and [f["check"] for f in late_probe["blocking"]] == ["code.design_tokens", "code.responsive_widths"], late_probe
    assert not late_probe["screenshots"] and [r["blocking"] for r in late_probe["viewports"]] == [0, 0, 0], "a source line has no viewport"
    crit = responsive_criterion(True, late_probe, caught)
    assert crit.status == NOT_MET and [i.text for i in crit.items] == [
        "apps/web/src/late.css at line 1: code.design_tokens", "apps/web/src/late.css at line 2: code.responsive_widths"], crit
    both = step(_Box(json.dumps(_demo_ui_probe_report()), files=late))
    assert [t["title"] for t in both["failed_tests"]] == [UI_PROBE_FAILED], "one entry for both halves"
    assert {"overflow", "code.design_tokens"} <= {f["check"] for f in both["ui_probe"]["blocking"]}, both["ui_probe"]
    # A probe that measured nothing doesn't swallow the static verdict, and the secret in a source line stays masked.
    blind = step(_Box(json.dumps({"findings": [], "routesChecked": 0, "errors": ["/ at 320x640: HTTP 500"]}), files=late))
    assert blind["ui_probe"]["status"] == "failed" and blind["failed_tests"], blind["ui_probe"]
    with patch.object(redaction, "secrets_for", lambda _t: ["s3cret-long-enough-to-mask"]):
        hidden = step(_Box(clean, files={"apps/web/src/late.css": ".a { color: red; --x: s3cret-long-enough-to-mask; }\n"}))
    assert hidden["ui_probe"]["blocking"] and "s3cret" not in json.dumps(hidden["ui_probe"]["blocking"]), hidden["ui_probe"]
    assert "s3cret" not in hidden["failed_tests"][0]["error"], hidden["failed_tests"]
    # A DESIGN.md with lint errors, or none: colors are off, widths still bite.
    plain_late = step(_Box(clean, files=late), {**full, "design": None})
    assert [f["check"] for f in plain_late["ui_probe"]["blocking"]] == ["code.responsive_widths"], plain_late["ui_probe"]


def _demo_ui_probe_static_gaps() -> None:
    """A scan with no verdict is recorded and blocks nothing: killed at the timeout, a failed listing, a
    raise. Another owner's sandbox is not a gap in this scan."""
    from .exit_criteria import MET, responsive_criterion
    from .gates import design_tokens_gate as _tokens_gate
    from .sandbox.provider import ExecResult

    _Box, step = _DemoUiProbeBox, _demo_ui_probe_step
    clean = json.dumps({"findings": [], "routesChecked": 3, "errors": [], "viewportsChecked": {"320x640": 3}})
    late = {"apps/web/src/late.css": ".a { color: red; }\n.b { width: 600px; }\n"}

    def quiet(e2e_after: dict[str, Any], why: str) -> None:
        """Checks a probe that passed with nothing blocking and exactly one note in its errors, naming why."""
        assert e2e_after["ui_probe"]["status"] == "passed" and not e2e_after["failed_tests"] and e2e_after["status"] == "passed", e2e_after
        (note,) = e2e_after["ui_probe"]["errors"]
        assert note.startswith("the static design checks: ") and why in note, note
        assert responsive_criterion(True, e2e_after["ui_probe"], e2e_after).status == MET

    with patch.object(workflow_config, "REPO_SCAN_TOOL_TIMEOUT_SECONDS", 0):
        quiet(step(_Box(clean, files=late)), "did not finish within 0s")
    quiet(step(_Box(clean, listing=ExecResult(128, "", "fatal: bad object"))), "bad object")

    async def _boom(*_a: Any, **_k: Any) -> Any:
        """Stub that fails as a docker exec timeout."""
        raise RuntimeError("docker exec timed out")

    with patch.object(_tokens_gate, "scan_design_static", _boom):
        quiet(step(_Box(clean)), "docker exec timed out")

    async def _owned(*_a: Any, **_k: Any) -> Any:
        """Stub that finds the sandbox owned by another process."""
        raise run_activity.SandboxInUseElsewhere("t")

    with patch.object(_tokens_gate, "scan_design_static", _owned):
        try:
            step(_Box(clean))
            raise AssertionError("another owner's sandbox is not a gap in this scan")
        except run_activity.SandboxInUseElsewhere:
            pass


def _demo_ui_probe_limits() -> None:
    """An empty diff touches nothing; a failed diff measures nothing (appscan is never asked for the probe);
    `design: None` runs the responsive checks only."""
    _Box, step, full = _DemoUiProbeBox, _demo_ui_probe_step, _demo_ui_probe_full()
    finding = _demo_ui_probe_finding
    plan = _demo_ui_probe_plan()
    # An empty diff touches nothing, so a finding anywhere is advisory, a pass -- the plan's routes included.
    empty = _Box(json.dumps({"findings": [finding("overflow", None, "advisory", "/polls/1")], "routesChecked": 3, "errors": [],
                             "viewportsChecked": {"320x640": 3}}), diff="")
    untouched = step(empty, {**full, "stages": {"plan": {"approved_content": plan}, "specification": {"approved_content": {"touched_story_ids": ["US-0002"]}}}},
                     routes=("/", "/orders/5"))
    assert not any(r["touched"] for r in empty.payload["routes"]), empty.payload
    assert untouched["ui_probe"]["status"] == "passed" and not untouched["failed_tests"], untouched["ui_probe"]
    # A diff that failed is not an empty one: nothing is known, so nothing is measured -- no probe, no pass.
    broken = _Box(json.dumps({"findings": [], "routesChecked": 3, "errors": []}), diff_rc=128)
    gone = step(broken)
    assert gone["ui_probe"]["status"] == "not_measured" and "fatal: bad object base" in gone["ui_probe"]["reason"], gone["ui_probe"]
    assert not gone["failed_tests"] and [d["checks"] for d in broken.docs] == [["lighthouse"]], broken.docs

    # `design: None` on a UI stack: the responsive checks run, the brand ones don't.
    plain = _Box(json.dumps({"findings": [], "routesChecked": 3, "errors": []}))
    assert step(plain, {**full, "design": None})["ui_probe"]["status"] == "passed" and plain.payload["design"] is None, plain.payload


def _demo_ui_probe_not_measured() -> None:
    """Measured nothing: not_measured with a reason, no failed_tests entry, no fix lap -- appscan's reasons kept;
    no page to open (no saved session, an IdP, no public page) is appscan's not_applicable, recorded so."""
    _Box, step = _DemoUiProbeBox, _demo_ui_probe_step
    route_after_run = make_e2e_route_after_run()
    for sbx, why in ((_Box(json.dumps({"findings": [], "routesChecked": 0, "errors": ["/ at 320x640: HTTP 500"]})), "HTTP 500"),
                     (_Box(json.dumps({"findings": [], "routesChecked": 0, "errors": ["probe failed: browser closed"]})), "browser closed"),
                     (_Box(json.dumps({"findings": [], "routesChecked": 0, "errors": ["/ ended on https://idp/t, so it was not scanned"]})), "not scanned"),
                     (_Box("Killed"), "printed no report"), (_Box(probe_raises=TimeoutError("docker exec timed out")), "could not run")):
        e2e = step(sbx)
        assert e2e["ui_probe"]["status"] == "not_measured" and why in e2e["ui_probe"]["reason"], e2e["ui_probe"]
        assert e2e["status"] == "passed" and not e2e["failed_tests"], e2e
        assert route_after_run({"e2e": {**e2e, "attempt": 0}}) == "pass", "the fixer cannot repair it"
        assert all(r["status"] == "not_measured" for r in e2e["ui_probe"]["viewports"]), "no row claims a pass on a run that measured nothing"
    none_open: dict[str, Any] = {**default_e2e_state(), "status": "passed", "failed_tests": [], "idp_url": "https://localhost:3120/t/v2.0"}
    _demo_prod_scan(_Box(), _demo_ui_probe_full(), none_open, routes=("/orders",), rules=[], personas=[])
    assert none_open["ui_probe"]["status"] == "not_measured" and "no route" in none_open["ui_probe"]["reason"], none_open["ui_probe"]
    assert none_open["lighthouse"] is None and not none_open["failed_tests"], none_open


def _demo_ui_probe_ownership() -> None:
    """A run from before the probe: skipped, appscan never asked for it. Another process owns the sandbox:
    not this probe's failure, and no failed diff."""
    import asyncio as _aio

    _Box, step, full = _DemoUiProbeBox, _demo_ui_probe_step, _demo_ui_probe_full()
    old = _Box()
    assert step(old, {k: v for k, v in full.items() if k != "design"})["ui_probe"]["status"] == "skipped"
    assert all("ui" not in d["checks"] for d in old.docs), old.docs

    # Another process owns the sandbox: not this probe's failure.
    try:
        step(_Box(outcome=run_activity.SandboxInUseElsewhere("t")))
    except run_activity.SandboxInUseElsewhere:
        pass
    else:
        raise AssertionError("ownership loss must propagate")

    async def _owned_elsewhere(*_a: Any) -> list[str]:
        """Stub that finds the sandbox owned by another process."""
        raise run_activity.SandboxInUseElsewhere("t")

    with patch.object(git_ops, "moved_since", _owned_elsewhere):
        try:
            _aio.run(_run_scope(_Box(), "t", full))
        except run_activity.SandboxInUseElsewhere:
            pass
        else:
            raise AssertionError("ownership loss is no failed diff")


def _demo_lighthouse_failures() -> None:
    """D3 for Lighthouse (appscan.lighthouse's rules, recorded here): the two touched-only audits block on a
    touched route and are reported on any other; color-contrast keeps blocking everywhere; a page the saved
    session could not open signed in is its own entry, naming who was signed in."""
    audits = [{"id": "target-size", "score": 0, "route": "/polls/1", "title": "t"}, {"id": "target-size", "score": 0, "route": "/about", "title": "t"},
              {"id": "meta-viewport", "score": 0, "route": "/about", "title": "t"}, {"id": "color-contrast", "score": 0, "route": "/about", "title": "t"}]
    assert appscan_lighthouse.TOUCHED_ONLY_AUDITS <= workflow_config.LIGHTHOUSE_BLOCKING_AUDITS, "scoped, never turned off"
    legacy: dict[str, Any] = {"status": "passed", "failed_tests": [], "lighthouse": {"performance": 100, "accessibility": 100, "failing_audits": audits[1:3]}}
    _record_lighthouse_failures(legacy, {}, {"/polls/1"})  # type: ignore[arg-type]
    assert not legacy["failed_tests"] and legacy["status"] == "passed", "a legacy route holds nothing up"
    assert legacy["lighthouse"]["advisory_audits"] == ["target-size on /about", "meta-viewport on /about"], legacy["lighthouse"]
    mine: dict[str, Any] = {"status": "passed", "failed_tests": [], "lighthouse": {"performance": 100, "accessibility": 100, "failing_audits": audits}}
    _record_lighthouse_failures(mine, {}, {"/polls/1"})  # type: ignore[arg-type]
    assert "blocking audit(s) failed: target-size on /polls/1, color-contrast on /about" in mine["failed_tests"][0]["error"], mine
    assert mine["status"] == "failed" and mine["lighthouse"]["advisory_audits"] == ["target-size on /about", "meta-viewport on /about"], mine
    signed_out: dict[str, Any] = {"status": "passed", "failed_tests": [], "lighthouse": {
        "performance": 100, "accessibility": 100, "failing_audits": [], "not_measured": [{"route": "/admin", "reason": "sent to sign-in"}]}}
    _record_lighthouse_failures(signed_out, {"/admin": ("f.json", {"name": "Ada", "roles": ["Admin"]})}, set())  # type: ignore[arg-type]
    (entry,) = signed_out["failed_tests"]
    assert entry["title"] == "lighthouse (signed in)" and "/admin as Ada (Admin)" in entry["error"], entry


_DEMO_PROD_BOOT = {"status": "booted", "error": None, "log": "agent-work/e2e-prod-2.log", "failures_before": 0, "tiers": [
    {"path": "apps/api", "port": 3101, "boot": "production", "log": "agent-work/e2e-prod-1.log"},
    {"path": "apps/web", "port": 3100, "boot": "production", "log": "agent-work/e2e-prod-2.log"}]}
_DEMO_PERSONAS = [{"name": "Nar", "slug": "nar", "roles": ["Member"]}, {"name": "Wide", "slug": "wide", "roles": ["Admin", "Member"]}]
_DEMO_RULES = [{"id": "R1", "origin": "ui", "method": "GET", "route": "/about", "access": "anonymous", "roles": []},
               {"id": "R2", "origin": "ui", "method": "GET", "route": "/admin", "access": "roles", "roles": ["Admin"]},
               {"id": "R3", "origin": "api", "method": "POST", "route": "/api/orders", "access": "roles", "roles": ["Admin"]}]


def _demo_prod_e2e(tiers: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """A lap whose production boot came up: an API (aspnet, 3101) and the web app the suite drives (next, 3100),
    the widest persona's session saved, the fake IdP up."""
    import copy

    boot = copy.deepcopy(_DEMO_PROD_BOOT)
    if tiers is not None:
        boot["tiers"] = tiers
    return {**default_e2e_state(), "status": "passed", "failed_tests": [], "prod_boot": boot,
            "app_candidates": [{"path": "apps/api", "likely_class": "api", "framework": "aspnet"},
                               {"path": "apps/web", "likely_class": "web", "framework": "next"}],
            "storage_state": "test-results/.auth/wide.json", "idp_port": 4000, "idp_url": "https://localhost:3120/t/v2.0"}


def _demo_prod_run(sbx: _DemoUiProbeBox, e2e: dict[str, Any], **kw: Any) -> None:
    """_demo_prod_scan with the production personas and rules, a greenfield run with no DESIGN.md, and the
    static design checks clean."""
    from .gates import design_tokens_gate as _tokens_gate

    async def _clean(*_a: Any, **_k: Any) -> Any:
        """Stub for the static design checks: nothing found."""
        return _tokens_gate.DesignScan()

    state = {"run_id": "r1", "design": None, "app_scan": {"candidates": []}, **kw.pop("state", {})}
    with patch.object(_tokens_gate, "scan_design_static", _clean):
        _demo_prod_scan(sbx, state, e2e, routes=kw.pop("routes", ("/", "/notes")), rules=_DEMO_RULES,
                        personas=_DEMO_PERSONAS, api_routes=("POST /api/notes",), **kw)


def _demo_app_scan_development() -> None:
    """Cases 1, 2, 5 and 6 on the development boot: the document (routes_signed_out only, the app on localhost,
    each service as api, no credential, the CA bundle and the IdP's origin) and appscan's record stored as it
    is with run and lap; a route answering signed out fails; a scan that could not run, or a CA bundle that
    cannot be read, is probe_error and adds nothing; no route that needs sign-in fails authentication
    enforcement, outside YOLO only."""
    gate = _demo_auth_gate
    box = _DemoUiProbeBox()
    e2e = gate(box)
    (doc,) = box.docs
    assert doc["checks"] == ["routes_signed_out"] and doc["credentials"] == [] and doc["design"] is None, doc
    assert doc["targets"] == [{"url": "http://localhost:3000", "tier": "ui"}, {"url": "http://127.0.0.1:5000", "tier": "api"}], doc
    assert doc["identity"] == {"idp_origin": "https://localhost:3120", "ca_pem": "demo CA bundle"} and doc["anonymous"] == ["/"], doc
    assert [(r["path"], r["tier"], r["method"], r["source"]) for r in doc["routes"]] == [
        ("/", "ui", "GET", "launch"), ("/notes", "ui", "GET", "spec"), ("/api/notes", "api", "POST", "api")], doc["routes"]
    assert e2e["auth_check"] == {**box.results[0]["auth_check"], "run_id": "r1", "lap": 0}, "appscan's record, stamped"
    assert e2e["auth_check"]["passed"] and not e2e["failed_tests"], e2e
    violated = gate(_DemoUiProbeBox(), routes=("/", "/about"))  # the stand-in app answers /about signed out
    (entry,) = violated["failed_tests"]
    assert entry["title"] == "authentication enforcement" and "/about" in entry["error"], entry


def _demo_auth_gate(sbx: Any, *, routes: Any = ("/", "/notes"), api_routes: Any = ("POST /api/notes",),
                    mode: str = "mission-critical", ca: str = _DEMO_CA) -> dict[str, Any]:
    """_run_auth_gate on `sbx` (port 3000, one service, / public); returns the lap's e2e."""
    from types import SimpleNamespace

    e2e: dict[str, Any] = {**default_e2e_state(), "status": "passed", "failed_tests": [],
                           "service_urls": ["http://127.0.0.1:5000"], "idp_url": "https://localhost:3120/t/v2.0"}
    try:
        asyncio.run(_run_auth_gate(sbx, _DEMO_TID, {"run_id": "r1", "code_gen_mode": mode}, e2e, port=3000,
                                   routes=list(routes), launch=SimpleNamespace(routes=["/"], api_routes=list(api_routes)),
                                   anonymous=["/"], idp_overrides={"SSL_CERT_FILE": ca}))
    finally:
        redaction.forget_secrets(_DEMO_TID)
    return e2e


def _demo_app_scan_development_faults() -> None:
    """Case 5 on the development boot: a scan that could not run, a CA bundle that cannot be read, or a document
    that cannot be built is probe_error and adds nothing."""
    from .sandbox.provider import AppScanRun

    gate = _demo_auth_gate
    for outcome in (AppScanRun(None, (), "app scan: exit 2 and no result: boom"), RuntimeError("docker exec timed out")):
        dead = gate(_DemoUiProbeBox(outcome=outcome))
        check = dead["auth_check"]
        assert check["probe_error"] and not check["passed"] and check["run_id"] == "r1" and check["anonymous_routes"] == ["/"], check
        assert "could not run" in check["feedback"] and not dead["failed_tests"] and dead["status"] == "passed", dead
    no_ca = _DemoUiProbeBox()
    blind = gate(no_ca, ca="/ca/missing.pem")
    assert blind["auth_check"]["probe_error"] and "could not be read" in blind["auth_check"]["feedback"], blind["auth_check"]
    assert not no_ca.docs and not blind["failed_tests"], "no scan without the CA bundle"
    # Any fault preparing the document is a probe that proved nothing, as before appscan -- never a crash.
    unbuilt_box = _DemoUiProbeBox()
    with patch.object(app_scan, "build_input", side_effect=KeyError("targets")):
        unbuilt = gate(unbuilt_box)
    assert unbuilt["auth_check"]["probe_error"] and "'targets'" in unbuilt["auth_check"]["feedback"], unbuilt["auth_check"]
    assert not unbuilt_box.docs and not unbuilt["failed_tests"], unbuilt


def _demo_app_scan_development_exempt() -> None:
    """Case 6 on the development boot: a protected page exempts its capture whatever form its route was written in;
    no route that needs sign-in fails authentication enforcement, outside YOLO only."""
    gate = _demo_auth_gate
    # appscan names a probed page by its concrete path: a route written with a parameter or a query is still exempt.
    written = ["/notes/{id}", "/search?q=x", "/open"]
    names = [f"s/{i:03d}-{_route_slug(r)}.png" for i, r in enumerate(written, start=1)]
    captures: dict[str, Any] = {"degenerate_screenshots": list(names)}
    _exempt_protected_captures(captures, written, {"verdicts": [
        {"route": "/notes/1", "verdict": "protected"}, {"route": "/search", "verdict": "protected"}, {"route": "/open", "verdict": "violation"}]})
    assert captures["degenerate_screenshots"] == names[2:], captures

    for mode, entries in (("mission-critical", 1), ("yolo", 0)):
        unguarded = _DemoUiProbeBox()
        public = gate(unguarded, routes=("/",), api_routes=(), mode=mode)
        check = public["auth_check"]
        assert unguarded.results[0]["checks"]["routes_signed_out"]["status"] == "not_applicable", unguarded.results[0]["checks"]
        assert not check["passed"] and not check.get("probe_error") and check["verdicts"] == [] and check["run_id"] == "r1", check
        assert "could not be verified" in check["feedback"] and check["anonymous_routes"] == ["/"], check
        assert [t["title"] for t in public["failed_tests"]] == ["authentication enforcement"] * entries, (mode, public["failed_tests"])


def _demo_app_scan_production() -> None:
    """Cases 1 and 2 on the production boot: ONE scan with the four checks in order, the app the suite drives on
    localhost first, the API on 127.0.0.1 with its framework, the widest persona's session first and the API's
    bearer; each page with its rule's persona (signed out where the rule says anonymous). Every record is
    appscan's, stored as it is but for run and lap (Lighthouse: its boot), and no credential reaches a record."""
    from unittest import TestCase

    box = _DemoUiProbeBox(reads={"test-results/.auth/wide.json": _demo_session(), "test-results/.auth/nar.json": _demo_session("planted-session-bbbb")})
    e2e = _demo_prod_e2e()
    with TestCase().assertLogs(logger, "INFO") as logged:
        _demo_prod_run(box, e2e, routes=("/", "/notes"))
    (doc,) = box.docs
    (result,) = box.results
    # Who opened each page, one line per page and audit before the call: the route and the persona slug, no value.
    lines = [m.split("e2e ", 1)[1] for m in logged.output if f" audit for {_DEMO_TID}: " in m]
    assert lines == [f"{audit} audit for {_DEMO_TID}: {page} as {who}" for page, who in (
        ("/", "wide"), ("/notes", "wide"), ("/about", "signed out"), ("/admin", "wide")) for audit in ("lighthouse", "ui-probe")], lines
    assert not any(_DEMO_COOKIE in m or "planted-session-bbbb" in m for m in logged.output), "no session value logged"
    assert doc["checks"] == ["routes", "lighthouse", "ui", "zap"], doc["checks"]
    assert doc["targets"] == [{"url": "http://localhost:3100", "tier": "ui", "framework": "next"},
                              {"url": "http://127.0.0.1:3101", "tier": "api", "framework": "aspnet"}], doc["targets"]
    assert [(c.get("name"), c["tier"]) for c in doc["credentials"]] == [("wide", "ui"), ("nar", "ui"), (None, "api")], doc["credentials"]
    assert doc["credentials"][2]["bearer"] == f"Bearer {_DEMO_TOKEN}" and doc["identity"]["ca_pem"] == "demo CA bundle", doc
    seats = {(r["path"], r["source"]): r.get("credential", "default") for r in doc["routes"]}
    assert seats == {("/", "launch"): "wide", ("/notes", "spec"): "wide", ("/api/notes", "api"): "default",
                     ("/about", "rule"): None, ("/admin", "rule"): "wide", ("/api/orders", "rule_write"): "default"}, seats
    assert doc["settings"]["zap"] == {"safe_methods_only": False, "filters": []}, doc["settings"]["zap"]
    _demo_app_scan_production_records(box, e2e, result)


def _demo_app_scan_production_records(box: Any, e2e: dict[str, Any], result: dict[str, Any]) -> None:
    """Cases 1 and 2 on the production boot, continued: every record appscan's, stamped, and no credential in one."""
    stamp = {"run_id": "r1", "lap": 0}
    assert e2e["prod_routes"] == {**result["prod_routes"], **stamp} and e2e["prod_routes"]["passed"], e2e["prod_routes"]
    assert e2e["zap"] == {**result["zap"], **stamp} and e2e["zap"]["status"] == "complete", e2e["zap"]
    assert e2e["lighthouse"] == {**result["lighthouse"], "boot": "production"}, e2e["lighthouse"]
    assert e2e["ui_probe"] == {**result["ui_probe"], **stamp} and e2e["ui_probe"]["status"] == "passed", e2e["ui_probe"]
    assert not e2e["failed_tests"] and e2e["status"] == "passed" and e2e["dast_ever_blocking"] == {}, e2e
    assert {_DEMO_COOKIE, _DEMO_TOKEN} <= box.known[0], "every credential registered before the scan started"
    blob = json.dumps(e2e)
    assert _DEMO_COOKIE not in blob and _DEMO_TOKEN not in blob and "planted-session-bbbb" not in blob, "no credential in a record"
    assert make_e2e_route_after_run()({"e2e": e2e}) == "pass"


def _demo_app_scan_production_unread() -> None:
    """The production boot with a widest session that cannot be read."""
    # As before appscan, a widest session that cannot be read sends no ui session at all -- never a narrower one as
    # the default: the route check and ZAP request the web tier signed out (the API keeps its bearer), where a page
    # that needs sign-in answering 401 is no failure, and the browser checks open only the public pages.
    unread = _DemoUiProbeBox(reads={"test-results/.auth/wide.json": "not json",
                                    "test-results/.auth/nar.json": _demo_session("planted-session-bbbb")})
    signed_out = _demo_prod_e2e()
    _demo_prod_run(unread, signed_out, routes=("/", "/notes"))
    (bare,) = unread.docs
    assert [(c.get("name"), c["tier"]) for c in bare["credentials"]] == [(None, "api")], bare["credentials"]
    assert "planted-session-bbbb" not in json.dumps(unread.docs), "the narrower persona never stands in for the widest"
    notes = {(r["tier"], r["status"], r["verdict"]) for r in signed_out["prod_routes"]["rows"] if r["path"] == "/notes"}
    assert notes == {("ui", 401, "ok"), ("api", 200, "ok")}, signed_out["prod_routes"]["rows"]
    assert signed_out["prod_routes"]["passed"] and not signed_out["failed_tests"] and signed_out["status"] == "passed", signed_out
    assert [(r["path"], bool(r["storageState"])) for r in unread.payload["routes"]] == [("/about", False)], unread.payload["routes"]


def _demo_app_scan_pages() -> None:
    """appscan names each Lighthouse page by its concrete path (/notes/1 for /notes/{id}, the query dropped) and
    marks touched the concrete paths of the routes marked touched: a touched-only audit failing on a touched route
    written with a parameter still blocks (one entry, no advisory), and a page the saved session could not open
    still names who it was opened as."""
    def scored(_s: Any) -> tuple[str, Any, str]:
        """appscan's Lighthouse record: target-size fails on /notes/1, which the session could not open either."""
        return "ok", {"performance": 100, "accessibility": 100, "boot": "production", "advisory_audits": [],
                      "failing_audits": [{"id": "target-size", "score": 0, "route": "/notes/1", "title": "Tap targets"}],
                      "not_measured": [{"route": "/notes/1", "reason": "sent to sign-in"}]}, ""

    e2e = _demo_prod_e2e()
    _demo_prod_run(_DemoUiProbeBox(records={"lighthouse": scored}, reads={"test-results/.auth/wide.json": _demo_session()}),
                   e2e, routes=("/", "/notes/{id}"))
    below, signed_in = e2e["failed_tests"]
    assert below["title"] == "lighthouse thresholds" and "blocking audit(s) failed: target-size on /notes/1" in below["error"], below
    assert e2e["lighthouse"]["advisory_audits"] == [], "a touched page's touched-only audit is never advisory"
    assert signed_in["title"] == "lighthouse (signed in)" and "/notes/1 as Wide (Admin, Member)" in signed_in["error"], signed_in


def _demo_app_scan_development_primary() -> None:
    """Case 3, and a primary with no production recipe (P9): the route check and ZAP scan the production-booted
    API alone (no development boot is ever scanned), and Lighthouse and the UI probe score the primary in a
    scan of their own, first, without the API's bearer; Lighthouse says which boot it scored. With a tier
    unchecked, a rule route 404ing on every checked tier is `absent`, never `missing`: it blocks nothing and
    `passed` is recomputed."""
    def missing_admin(s: Any) -> tuple[str, Any, str]:
        """appscan's route check as appscan judges it (every tier counted): /admin 404s, so `missing`."""
        rows = appscan_probe.verdicts([{"origin": t["base_url"], "tier": t["tier"], "path": "/admin", "source": "rule", "status": 404,
                                        "final": f"{t['base_url']}/admin"} for t in s.targets])
        return "ok", {"status": "complete", "boot": "production", "rows": rows, "probed": len(rows), "over_cap": 0,
                      "passed": False, "unchecked_tiers": [], "reason": ""}, ""

    box = _DemoUiProbeBox(records={"routes": missing_admin}, reads={"test-results/.auth/wide.json": _demo_session()})
    e2e = _demo_prod_e2e(tiers=[{"path": "apps/api", "port": 3101, "boot": "production", "log": "agent-work/e2e-prod-1.log"},
                                {"path": "apps/web", "port": 3100, "boot": "development", "log": "agent-work/e2e-prod-2.log"}])
    _demo_prod_run(box, e2e)
    browser, scans = box.docs
    assert (browser["checks"], browser["targets"]) == (["lighthouse", "ui"], [{"url": "http://localhost:3100", "tier": "ui"}]), browser
    assert [(c["name"], c["tier"]) for c in browser["credentials"]] == [("wide", "ui"), ("nar", "ui")], "the API's bearer goes only where an API is scanned"
    assert (scans["checks"], [t["url"] for t in scans["targets"]]) == (["routes", "zap"], ["http://127.0.0.1:3101"]), scans
    assert box.results[1]["prod_routes"]["rows"][0]["verdict"] == "missing", "appscan judged every tier checked"
    pr = e2e["prod_routes"]
    assert [r["verdict"] for r in pr["rows"]] == ["absent"] and pr["passed"] and pr["unchecked_tiers"] == ["apps/web"], pr
    assert not e2e["failed_tests"] and e2e["lighthouse"]["boot"] == "development", e2e
    assert _prod_scan_groups([], "http://localhost:3000", lighthouse=False, ui=False) == [], "nothing to scan: no call"


def _demo_app_scan_blocking() -> None:
    """Case 4: a blocking production route is ONE failed_tests entry carrying its tier's log tail (the ui row on
    localhost found by port); a blocking ZAP alert is none, and make_e2e_route_after_run sends it to the fixer
    outside YOLO (only records it in YOLO) and enters the found-but-fixed ledger."""
    def broken_route(s: Any) -> tuple[str, Any, str]:
        """appscan's route check: /notes/abc answers 500 on the web tier."""
        rows = appscan_probe.verdicts([{"origin": t["base_url"], "tier": t["tier"], "path": "/notes/abc", "source": "spec",
                                        "status": 500 if t["tier"] == "ui" else 404, "final": f"{t['base_url']}/notes/abc"}
                                       for t in s.targets])
        return "ok", {"status": "complete", "boot": "production", "rows": rows, "probed": len(rows), "over_cap": 0,
                      "passed": False, "unchecked_tiers": [], "reason": ""}, ""

    def medium_alert(s: Any) -> tuple[str, Any, str]:
        """appscan's ZAP record with one Medium alert on the web tier."""
        alert = {"rule_id": "10038", "name": "CSP header not set", "risk": "Medium", "confidence": "Medium", "cwe": "CWE-693",
                 "solution": "Set a CSP header.", "instances": [{"method": "GET", "url": f"{s.base}/", "path": "/", "param": "",
                                                                 "attack": "", "evidence": ""}]}
        return "ok", {"status": "complete", "boot": "production", "passes": ["anonymous", "signed-in"], "alerts": [alert],
                      "filtered": [], "elapsed": 1, "reason": "", "targets": [], "seed_count": 1, "mapped": None, "unseen": None}, ""

    reads = {"test-results/.auth/wide.json": _demo_session(), "agent-work/e2e-prod-2.log": "LOG OF the web tier"}
    routed = _demo_prod_e2e()
    _demo_prod_run(_DemoUiProbeBox(records={"routes": broken_route}, reads=reads), routed, state={"code_gen_mode": "yolo"})
    (entry,) = routed["failed_tests"]
    assert entry["title"] == PROD_ROUTES_FAILED and routed["status"] == "failed", routed["failed_tests"]
    assert "/notes/abc on the ui tier (http://localhost:3100) answered 500" in entry["error"], entry["error"]
    assert "log of http://localhost:3100:\nLOG OF the web tier" in entry["error"], entry["error"]
    assert make_e2e_route_after_run()({"e2e": {**routed, "attempt": 0}, "code_gen_mode": "yolo"}) == "fix", "production-boot health blocks in YOLO too"

    alerted = _demo_prod_e2e()
    _demo_prod_run(_DemoUiProbeBox(records={"zap": medium_alert}, reads=reads), alerted)
    assert not alerted["failed_tests"] and alerted["status"] == "passed", "a ZAP alert never enters failed_tests (P1)"
    assert zap_report.blocking(alerted["zap"]) and alerted["dast_ever_blocking"] == zap_report.fixable_fingerprints(alerted["zap"]), alerted
    route = make_e2e_route_after_run()
    assert route({"e2e": alerted, "code_gen_mode": "mission-critical"}) == "fix" and route({"e2e": alerted, "code_gen_mode": "yolo"}) == "pass"


def _demo_app_scan_not_measured() -> None:
    """Case 5: a scan that could not run (an AppScanRun with no result, a provider error) writes every record as not
    measured -- the route check and ZAP failed with the reason, no Lighthouse, the UI probe not_measured, and the
    signed-out probe probe_error (_demo_app_scan_development) -- adds no failed_tests entry, and routes to pass, as
    a ZAP error always has. A shared input that cannot be read voids only the checks that read it, as before
    appscan: the CA bundle the route check (_CA_CHECKS), the design input the UI probe, the ZAP filters ZAP; the
    rest still reach the scan, and a scan left with no check never starts. No production boot: nothing is
    scanned and only the route check and ZAP say why. SandboxInUseElsewhere propagates."""
    from appscan import scan as appscan_scan

    # A failed check's record: a partial scan keeps its alerts for the fixer; a record mask_result failed (a gate
    # field outside its vocabulary) that still reads complete is not measured, never a met criterion 13.
    partial = {"status": "incomplete", "boot": "production", "alerts": [{"risk": "Medium"}], "reason": "deadline"}
    assert _check_record("zap", {"checks": {"zap": {"status": "failed", "reason": "deadline"}}, "zap": partial}, "") == ("failed", partial)
    odd = appscan_scan.mask_result({"summary": {"degraded": []}, "findings": [], "checks": {"zap": {"status": "ok"}},
                                    "zap": {"status": "complete", "boot": "production", "alerts": [{"risk": "Severe"}]}}, [])
    status, record = _check_record("zap", odd, "")
    assert status == "failed" and record == app_scan.not_measured("zap", odd["checks"]["zap"]["reason"]), record
    assert _check_record("lighthouse", {"checks": {"lighthouse": {"status": "failed"}}, "lighthouse": {"per_route": {}}}, "")[1] is None
    _demo_app_scan_not_measured_runs()
    _demo_app_scan_voided_inputs()
    _demo_app_scan_voided_runs()


def _demo_app_scan_not_measured_runs() -> None:
    """Case 5, the scans: see _demo_app_scan_not_measured."""
    from .sandbox.provider import AppScanRun

    reads = {"test-results/.auth/wide.json": _demo_session()}
    for box, why in ((_DemoUiProbeBox(outcome=AppScanRun(None, (), "app scan: exit 2 and no result: boom"), reads=reads), "exit 2 and no result"),
                     (_DemoUiProbeBox(outcome=RuntimeError("the container never started"), reads=reads), "could not run: the container never started")):
        e2e = _demo_prod_e2e()
        _demo_prod_run(box, e2e)
        assert e2e["prod_routes"]["status"] == "failed" and why in e2e["prod_routes"]["reason"] and e2e["prod_routes"]["run_id"] == "r1", e2e["prod_routes"]
        assert e2e["zap"]["status"] == "failed" and why in e2e["zap"]["reason"] and e2e["zap"]["alerts"] == [], e2e["zap"]
        assert e2e["lighthouse"] is None and e2e["ui_probe"]["status"] == "not_measured" and why in e2e["ui_probe"]["reason"], e2e
        assert not e2e["failed_tests"] and e2e["status"] == "passed", e2e["failed_tests"]
        assert make_e2e_route_after_run()({"e2e": e2e}) == "pass", "not measured: no fix lap"


def _demo_prepared(box: Any, **kw: Any) -> dict[str, Any]:
    """The production scans on `box`; checks that a voided input added no failed_tests entry."""
    e2e = _demo_prod_e2e()
    _demo_prod_run(box, e2e, **kw)
    assert not e2e["failed_tests"] and e2e["status"] == "passed", e2e["failed_tests"]
    return e2e


def _demo_app_scan_voided_inputs() -> None:
    """Case 5, a shared input that cannot be read: see _demo_app_scan_not_measured."""
    import sys
    from unittest.mock import AsyncMock

    prepared, reads = _demo_prepared, {"test-results/.auth/wide.json": _demo_session()}
    no_ca = _DemoUiProbeBox(reads={**reads, _DEMO_CA: ""})
    blind = prepared(no_ca)
    assert [d["checks"] for d in no_ca.docs] == [["lighthouse", "ui", "zap"]] and "ca_pem" not in no_ca.docs[0]["identity"], no_ca.docs
    assert blind["prod_routes"]["status"] == "failed" and blind["prod_routes"]["reason"].startswith(
        f"the route check could not run: the CA bundle {_DEMO_CA} could not be read"), blind["prod_routes"]
    assert blind["zap"]["status"] == "complete" and blind["lighthouse"] and blind["ui_probe"]["status"] == "passed", blind

    async def _no_design(*_a: Any) -> Any:
        """Stub for the probe's design input: the logo cannot be read."""
        raise OSError("design/assets/logo.svg unreadable")

    no_design = _DemoUiProbeBox(reads=reads)
    with patch.object(sys.modules[__name__], "_ui_probe_design", _no_design):
        undesigned = prepared(no_design)
    assert [d["checks"] for d in no_design.docs] == [["routes", "lighthouse", "zap"]], no_design.docs
    assert (undesigned["ui_probe"]["status"], undesigned["ui_probe"]["reason"]) == (
        "not_measured", "the UI probe could not run: design/assets/logo.svg unreadable"), undesigned["ui_probe"]
    assert undesigned["prod_routes"]["passed"] and undesigned["zap"]["status"] == "complete" and undesigned["lighthouse"], undesigned

    db_down = AsyncMock(side_effect=RuntimeError("the database is down"))
    no_filters = _DemoUiProbeBox(reads=reads)
    unfiltered = prepared(no_filters, zap_filters=db_down)
    assert [d["checks"] for d in no_filters.docs] == [["routes", "lighthouse", "ui"]], no_filters.docs
    assert (unfiltered["zap"]["status"], unfiltered["zap"]["reason"]) == ("failed", "the ZAP scan errored: the database is down"), unfiltered["zap"]
    assert unfiltered["prod_routes"]["passed"] and unfiltered["ui_probe"]["status"] == "passed" and unfiltered["lighthouse"], unfiltered
    assert make_e2e_route_after_run()({"e2e": unfiltered}) == "pass", "a ZAP scan that could not run is no fix lap"


def _demo_app_scan_voided_runs() -> None:
    """Case 5, a scan that never starts: see _demo_app_scan_not_measured."""
    from unittest.mock import AsyncMock

    prepared, reads = _demo_prepared, {"test-results/.auth/wide.json": _demo_session()}
    db_down = AsyncMock(side_effect=RuntimeError("the database is down"))

    async def _reads_fail(*_a: Any) -> Any:
        """Stub for the saved-session reads: the provider faults."""
        raise TimeoutError("docker exec timed out")

    unread_box = _DemoUiProbeBox(reads=reads)
    with patch.object(app_scan, "read_sessions", _reads_fail):
        unread = prepared(unread_box)
    assert not unread_box.docs and unread["lighthouse"] is None and unread["ui_probe"]["status"] == "not_measured", unread
    assert unread["prod_routes"]["reason"] == unread["zap"]["reason"] == "the saved sessions could not be read: docker exec timed out", unread
    unbuilt_box = _DemoUiProbeBox(reads=reads)
    with patch.object(app_scan, "build_input", side_effect=ValueError("bad route")):
        unbuilt = prepared(unbuilt_box)
    assert not unbuilt_box.docs and unbuilt["ui_probe"]["reason"] == unbuilt["zap"]["reason"] == "the app scan could not be prepared: bad route", unbuilt

    nothing_left = _DemoUiProbeBox(reads={**reads, _DEMO_CA: ""})
    voided = prepared(nothing_left, zap_filters=db_down, ui_app=False)
    assert not nothing_left.docs, "every check voided: appscan is never started"
    assert voided["prod_routes"]["status"] == voided["zap"]["status"] == "failed" and voided["ui_probe"] is None, voided
    unbooted = _DemoUiProbeBox()
    down = _demo_prod_e2e()
    down["prod_boot"] = {"status": "failed", "tiers": down["prod_boot"]["tiers"]}
    _demo_prod_run(unbooted, down)
    assert not unbooted.docs and down["lighthouse"] is None and down["ui_probe"] is None, "a failed boot is never scanned"
    assert down["prod_routes"]["reason"] == down["zap"]["reason"] == "no production boot to scan (failed)", down
    try:
        _demo_prod_run(_DemoUiProbeBox(outcome=run_activity.SandboxInUseElsewhere(_DEMO_TID), reads=reads), _demo_prod_e2e())
        raise AssertionError("SandboxInUseElsewhere must propagate")
    except run_activity.SandboxInUseElsewhere:
        pass


def _demo_app_scan_cancelled() -> None:
    """Case 8: cancelling the e2e node mid-scan propagates CancelledError, on either boot (the provider's
    container cleanup is its own: 4D)."""
    import asyncio as _aio
    from types import SimpleNamespace

    async def cancelled(boot: str) -> bool:
        """Starts a scan that hangs, cancels it once the scan is in flight; whether CancelledError came out."""
        box = _DemoUiProbeBox(hang=True, reads={"test-results/.auth/a.json": _demo_session()})
        box.entered = _aio.Event()
        e2e: dict[str, Any] = {**default_e2e_state(), "status": "passed", "failed_tests": []}
        if boot == "development":
            work = _signed_out_probe(box, _DEMO_TID, {"run_id": "r1"}, e2e, port=3000, routes=["/", "/notes"],
                                     launch=SimpleNamespace(routes=["/"], api_routes=[]), anonymous=["/"], idp_overrides={})
        else:
            e2e["prod_boot"] = {"status": "booted", "tiers": [{"path": ".", "port": 3000, "boot": "development", "log": "l"}]}
            work = _production_scans(
                box, _DEMO_TID, {"run_id": "r1", "design": None}, e2e, launch=SimpleNamespace(routes=["/"], api_routes=[]),
                routes=["/"], rules=[], anonymous=[], idp_overrides={}, personas=[_DEMO_PERSONA], config_dir="", runner="global",
                saved={"test-results/.auth/a.json"}, app_env=SimpleNamespace(secrets=set()), sess_row=None)
        task = _aio.ensure_future(work)
        await box.entered.wait()
        task.cancel()
        try:
            await task
        except _aio.CancelledError:
            return True
        return False

    import sys

    with patch.object(sys.modules[__name__], "tech_stack_has_ui_framework", lambda _s: True):
        try:
            assert _aio.run(cancelled("development")) and _aio.run(cancelled("production")), "CancelledError must propagate"
        finally:
            redaction.forget_secrets(_DEMO_TID)


def _demo_zap_routing() -> None:
    """ZAP's alerts on the route after a lap: a Medium blocks and goes to the fixer (never in YOLO), from a
    partial scan too; Lows get a fix lap only while the run's Low laps last (never in YOLO, never the last
    attempt) and never escalate; the fix lap counts them."""
    import inspect

    alert = {"rule_id": "10038", "name": "CSP header not set", "risk": "Medium", "confidence": "Medium", "cwe": "CWE-693",
             "solution": "Set a CSP header.", "instances": [{"method": "GET", "url": "http://localhost:3100/", "path": "/",
                                                             "param": "", "attack": "", "evidence": ""}]}
    z = {**(app_scan.not_measured("zap", "") or {}), "status": "complete", "passes": ["anonymous", "signed-in"], "alerts": [alert]}
    e2e = {**default_e2e_state(), "zap": z, "failed_tests": [], "attempt": 0}
    route = make_e2e_route_after_run()
    assert route({"e2e": e2e, "code_gen_mode": "mission-critical"}) == "fix" and route({"e2e": e2e, "code_gen_mode": "yolo"}) == "pass"
    partial = {**e2e, "zap": {**z, "status": "incomplete", "passes": ["anonymous"]}}
    assert route({"e2e": partial, "code_gen_mode": "mission-critical"}) == "fix" and zap_report.blocking(partial["zap"]) == [], "a partial scan's Medium is fixed"
    low = {**z, "alerts": [{**alert, "risk": "Low"}]}
    lows = {**e2e, "zap": low, "zap_low_fix_laps": 0}
    with patch.object(workflow_config, "AIDW_ZAP_LOW_FIX_LAPS", 1):
        assert route({"e2e": lows, "code_gen_mode": "mission-critical"}) == "fix", "a Low gets its fix lap"
        assert _zap_fix_alerts(lows, lows_allowed=True) == (low["alerts"], True), "the fixer is sent the Low"
        assert _zap_fix_alerts(lows, lows_allowed=False) == ([], False), "never in YOLO, even on a failing-test lap"
        assert route({"e2e": {**lows, "zap_low_fix_laps": 1}, "code_gen_mode": "mission-critical"}) == "pass", "laps used"
        last = {**lows, "attempt": workflow_config.E2E_MAX_FIX_CYCLES - 1}
        assert route({"e2e": last, "code_gen_mode": "mission-critical"}) == "pass", "no Low lap on the last attempt"
        assert route({"e2e": lows, "code_gen_mode": "yolo"}) == "pass", "YOLO never fixes Lows"
        spent = {**lows, "attempt": workflow_config.E2E_MAX_FIX_CYCLES}
        assert route({"e2e": spent, "code_gen_mode": "mission-critical"}) == "pass", "only Lows left: never escalate"
        failing = {**spent, "failed_tests": [{"title": "t", "error": "e"}]}
        assert route({"e2e": failing, "code_gen_mode": "mission-critical"}) == "escalate", "a real failure still escalates"
    with patch.object(workflow_config, "AIDW_ZAP_LOW_FIX_LAPS", 0):
        assert route({"e2e": lows, "code_gen_mode": "mission-critical"}) == "pass", "0 turns Low fixing off"
    fix_src = inspect.getsource(e2e_fix_node)
    assert "_zap_fix_alerts(e2e, lows_allowed=lows_allowed)" in fix_src and 'e2e["zap_low_fix_laps"]' in fix_src, "the Low lap is counted"
    assert "lows_allowed = _auth_violation_blocks(state)" in fix_src, "YOLO fix laps never send Lows"
    assert default_e2e_state()["zap_low_fix_laps"] == 0 and default_e2e_state()["prod_routes"] is None


def _demo_ui_probe() -> None:
    """The runtime UI probe: which routes block, the design input, the entry's text, and -- through
    _production_scans and appscan's own scan -- that blocking findings reach the fix loop while a probe that
    measured nothing never does."""
    _demo_ui_probe_scope()
    _demo_ui_probe_error_text()
    _demo_ui_probe_design()
    _demo_ui_probe_whole_step()
    _demo_ui_probe_run_scopes()
    _demo_ui_probe_static()
    _demo_ui_probe_static_gaps()
    _demo_ui_probe_limits()
    _demo_ui_probe_not_measured()
    _demo_ui_probe_ownership()
    _demo_lighthouse_failures()
    print("e2e_nodes ui-probe self-check: ok")


def _demo_app_scan() -> None:
    """appscan Step 4 (4F): the two app_scan.run calls of a lap -- the development boot's signed-out probe and
    the production boot's checks -- their documents, the records kept as appscan wrote them, the failed_tests
    entries and routes they lead to, a scan that could not run, and cancellation."""
    _demo_app_scan_development()
    _demo_app_scan_development_faults()
    _demo_app_scan_development_exempt()
    _demo_app_scan_production()
    _demo_app_scan_production_unread()
    _demo_app_scan_pages()
    _demo_app_scan_development_primary()
    _demo_app_scan_blocking()
    _demo_app_scan_not_measured()
    _demo_app_scan_cancelled()
    _demo_zap_routing()
    print("e2e_nodes app-scan self-check: ok")


def _demo_app_logs_masked() -> None:
    """C2: every registered secret is masked in the platform-collected app logs where collection
    ends -- an attempt's _finalize_run, pass or fail, after its teardown sweep -- and again before the
    fixer's turn, in the log on disk and in the turn's log input (the log tail and the failing tests
    the prompt carries). The probe boot's own case is in _demo_agent_boot."""
    import asyncio as _aio
    import sys
    from unittest.mock import AsyncMock

    from . import graph as _graph
    from .sandbox.provider import TREE_WRITE, ExecResult, sandbox_command

    planted = "sk_live_planted-in-app-log"
    files = {workflow_config.E2E_APP_LOG_PATH: f"boot ok\nStripe key={planted}\n"}

    class _Tree:
        """Stand-in sandbox holding the app log files, answering ls, cat and tree-write."""
        async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str, stdin: bytes | None = None, **_kw: Any) -> ExecResult:
            """Answers ls, cat and tree-write against the in-memory app logs."""
            sandbox_command(command, runs_as=runs_as)
            if command.startswith("ls "):
                return ExecResult(0, "e2e-app.log\n", "")
            if command.startswith(("cat ", f"{TREE_WRITE} ")):
                path = command.split(" ", 1)[1].strip("'")
                if stdin is not None:
                    files[path] = stdin.decode("utf-8")
                elif path not in files:
                    return ExecResult(1, "", "No such file or directory")
                return ExecResult(0, files[path], "")
            return ExecResult(0, "", "")

    seen: list[tuple[str, str]] = []

    class _Model:
        """Stand-in chat model that records what it was sent and the app log at that moment."""
        _last_usage = None

        async def ainvoke(self, messages: list[Any]) -> None:
            """Records the prompt text and the app log as it was when the model ran."""
            seen.append(("".join(str(m.content) for m in messages), files[workflow_config.E2E_APP_LOG_PATH]))

    this = sys.modules[__name__]

    # A passing attempt: no fixer turn follows, so _finalize_run is where the log must end masked --
    # after the teardown sweep (nothing still writing it).
    at_sweep: list[str] = []

    async def _sweep(_p: Any, _t: str) -> None:
        """Stub sweep: records the app log as it was at the sweep."""
        at_sweep.append(files[workflow_config.E2E_APP_LOG_PATH])

    async def _finalize_passed() -> dict[str, Any]:
        """Finalizes a passed lap on the fake tree inside an app slot."""
        async with contextlib.AsyncExitStack() as app_slot:
            return await _finalize_run(_Tree(), "t-fin-mask", {"status": "passed", "attempt": 1}, app_slot)  # type: ignore[arg-type]

    redaction.register_secrets("t-fin-mask", planted)
    try:
        with patch.object(this, "_stop_fake_idp", AsyncMock()), patch.object(agent_sweep, "sweep", _sweep), \
                patch.object(repo_files, "append_ledger_entry", AsyncMock()), patch.object(git_ops, "commit_all", AsyncMock()), \
                patch.object(git_ops, "head_commit", AsyncMock(return_value="c1")):
            assert _aio.run(_finalize_passed())["e2e"]["status"] == "passed"
    finally:
        redaction.forget_secrets("t-fin-mask")
    assert at_sweep == [f"boot ok\nStripe key={planted}\n"], at_sweep
    assert files[workflow_config.E2E_APP_LOG_PATH] == "boot ok\nStripe key=<redacted>\n", files

    # Rule 2: the log ends masked even when the IdP stop raises (try/finally) -- the exception still propagates.
    files[workflow_config.E2E_APP_LOG_PATH] = f"boot ok\nStripe key={planted}\n"
    redaction.register_secrets("t-fin-mask", planted)
    try:
        with patch.object(this, "_stop_fake_idp", AsyncMock(side_effect=RuntimeError("idp stop failed"))), \
                patch.object(agent_sweep, "sweep", _sweep):
            try:
                _aio.run(_finalize_passed())
            except RuntimeError as exc:
                assert "idp stop failed" in str(exc), exc
            else:
                raise AssertionError("the IdP stop's exception must propagate")
    finally:
        redaction.forget_secrets("t-fin-mask")
    assert files[workflow_config.E2E_APP_LOG_PATH] == "boot ok\nStripe key=<redacted>\n", files

    # The fixer's turn: the log on disk (written again since, unmasked) and the prompt's inputs.
    files[workflow_config.E2E_APP_LOG_PATH] = f"boot ok\nStripe key={planted}\n"
    state = {"run_id": "r1", "provider": "claude",
             "e2e": {"failed_tests": [{"title": "pay", "error": f"expected 200, page said {planted}"}]}}
    redaction.register_secrets("t-fix", planted)
    names = [{"key": "MAIL_API_URL", "secret": False, "purpose": "", "value": ""}]
    harvest = AsyncMock(return_value=config_harvest.HarvestResult(declared=["MAIL_API_URL"], repo_config=names))
    try:
        with patch.object(sandbox_registry, "get", lambda _t: object()), \
                patch.object(this, "get_sandbox_provider", lambda: _Tree()), \
                patch.object(this, "get_chat_model_for_thread", lambda *_a, **_k: _Model()), \
                patch.object(_graph, "policy_segments", lambda _s, kind: []), \
                patch.object(_graph, "get_app_auth", lambda _s: {}), \
                patch.object(fixer_guard, "begin_turn", AsyncMock()), patch.object(fixer_guard, "end_turn", AsyncMock()), \
                patch.object(repo_files, "append_ledger_entry", AsyncMock()), patch.object(git_ops, "commit_all", AsyncMock()), \
                patch.object(config_harvest, "harvest_session", harvest):
            fixed = _aio.run(e2e_fix_node({**state, "run_baseline_commit": "start0"}, {"configurable": {"thread_id": "t-fix"}}))
    finally:
        redaction.forget_secrets("t-fix")
    # The after-turn harvest: from the run's start, and its fresh names list rides the update.
    harvest.assert_awaited_once()
    assert harvest.await_args.kwargs == {"run_id": "r1", "baseline": "start0"} and fixed["repo_config"] == names, (harvest.await_args, fixed)
    ((prompt, log_at_turn),) = seen
    assert planted not in prompt and "Stripe key=<redacted>" in prompt and "page said <redacted>" in prompt, prompt
    assert log_at_turn == "boot ok\nStripe key=<redacted>\n", "masked on disk before the turn could read it"
    print("e2e_nodes app-log masking self-check: ok")


def _demo_waiting_on_config(route_after_run: Any) -> None:
    """Spec Goal 8 at e2e: a failing test whose every [config:NAME] is blank at THIS boot (after its
    platform overlay) and read by the app's code waits on config -- out of failed_tests, never a fix
    lap, its browser outcome "waiting"; a real failure beside it still gets a fix lap whose prompt
    carries only the real one, plus the boot's blank names. A required-at-startup blank holds the run
    before any boot -- no fix lap. (A store-bound app is held earlier, at the tech-stack probe, I5.)"""
    from unittest.mock import AsyncMock

    from . import config_inventory, config_names

    waits = "[US-0001.1][config:EMAIL_API_KEY] shows the sent banner"
    unread = "[US-0001.2][config:LEGACY_FLAG] excuses itself"
    real = "[US-0002.1] totals the order"
    failed = [{"title": waits, "error": "500"}, {"title": unread, "error": "x"}, {"title": real, "error": "y"}]
    with patch.object(config_inventory, "confirm_reads", AsyncMock(return_value={"EMAIL_API_KEY"})) as confirm:
        kept, waiting = asyncio.run(_waiting_failures(object(), "t", failed, {"EMAIL_API_KEY", "LEGACY_FLAG"}))
    assert waiting == {waits: ["EMAIL_API_KEY"]} and [t["title"] for t in kept] == [unread, real], (waiting, kept)
    assert confirm.await_args.args[2] == {"EMAIL_API_KEY", "LEGACY_FLAG"}, "only the boot's blank deps are looked up"
    # Every failure waiting: no fix lap. A mix: a fix lap, its prompt naming only the real failures.
    assert route_after_run({"e2e": {"failed_tests": [], "config_waiting": waiting, "attempt": 0}}) == "pass"
    mixed = {"failed_tests": [{"title": real, "error": "y"}], "config_waiting": waiting, "attempt": 0,
             "config_blank": ["EMAIL_API_KEY", "MAIL_FROM"]}
    assert route_after_run({"e2e": mixed}) == "fix"
    prompt = _e2e_fix_prompt(mixed, "log")
    assert real in prompt and waits not in prompt and "EMAIL_API_KEY, MAIL_FROM" in prompt, prompt
    assert "not yours to fix" in prompt, "the rule rides with the names"
    assert "(none)" in _e2e_fix_prompt({"failed_tests": []}, "log")
    # A hold (graph._config_hold recorded it) ends the run: never a fix lap, never an escalation.
    assert route_after_run({"e2e": {"config_hold": "x", "failed_tests": [], "cannot_verify": False}}) == "hold"
    # The holds' places in the attempt: the required one after this boot's env (its overlay) and
    # before any process boots; the store one only where a boot failed.
    run_src = _run_attempt_source()
    env_at = run_src.index("app_env = await app_config.prepare_app_env(")
    required_at = run_src.index("app_config.startup_blocker(app_env, store_signature=False, boot_failed=False)")
    assert env_at < required_at < run_src.index("_boot_process("), "required hold: after the env, before any boot"
    # I3: what this attempt's commands export is supplied, so never blank for it. The discovered API URL
    # names (listable: production needs them) are found before the env is written and passed to it --
    # the very list exported later; the fixed names (the port, WEB_ORIGIN, the debug switches) are the
    # harness's, never listed at all (config_names._PLATFORM_HARNESS_NAMES).
    names_at = run_src.index("else await _api_env_names(provider, thread_id) if any(a is not app for a in startable)")
    assert names_at < env_at and "supplied=api_env_names" in run_src[env_at:required_at], run_src[env_at:required_at]
    # The other call is the start-file draft's, which wires the same names to {url:<api>} in the file.
    assert run_src.count("_api_env_names(") == 2 and "for name in api_env_names" in run_src
    assert run_src.count("start_file.draft(e2e.get(\"app_candidates\") or [], await _api_env_names(provider, thread_id), stack_id)") == 1
    exported = [a.split("=", 1)[0] for a in _DEBUG_BOOT_ENV.split()] + ["WEB_ORIGIN"] + [
        _with_port_env("x", 1, rt).split()[1].split("=", 1)[0] for rt in ("node", "dotnet")]
    assert "export WEB_ORIGIN=" in run_src and set(exported) >= {"PORT", "ASPNETCORE_URLS"}, exported
    for name in exported:
        assert sandbox_env.is_reserved_env_name(name) or config_names.is_platform_harness_env(name), name
    # I5: no config-store hold at e2e -- the tech-stack probe holds a store-bound app at its first
    # approval, and e2e skips an app recorded not startable; a boot failing here is the normal path.
    # The required hold above is the attempt's only one.
    assert run_src.count("app_config.startup_blocker(") == 1 and "store_signature=True" not in run_src, run_src
    assert "_store_signature" not in globals() and "repo_uses_config_store" not in run_src
    assert 'parsed["failed_tests"], app_env.blank,' in run_src, "classified against THIS boot's blank set"
    assert "config_set=app_env.configured" in run_src, "F2: and the suite command carries it"


def _demo_skipped_waiting(route_after_run: Any) -> None:
    """Live fix 6 (T8 Ruling F6): a test that did not pass -- failed OR skipped -- waits on config under
    the same conditions: every [config:NAME] parses, is blank at this boot and is read by the app. A
    skipped waiting test is never a fix item, its capture never gates as blank, and it stands in for
    its criterion at the wireframe checks. Any other skip is handled as before."""
    from unittest.mock import AsyncMock

    from . import config_inventory

    waits = "[US-0004.1][config:LINK_SIGNING_SECRET] a valid link shows the text read-only"
    has_value = "[US-0004.2][config:MAIL_FROM] mails the owner"
    untagged = "[US-0004.3] skipped for no stated reason"
    malformed = "[US-0004.4][config:LINK_SIGNING_SECRET][config:bad-name] skips itself"

    def spec(title: str, status: str) -> dict[str, Any]:
        """One Playwright spec result with a screenshot attachment."""
        shot = f"/r/test-results/{len(title)}/test-finished-1.png"
        return {"title": title, "tests": [{"results": [{"status": status, "attachments": [{"name": "screenshot", "path": shot}]}]}]}

    report = json.dumps({"suites": [{"specs": [spec("[US-0002.1] lists notes", "passed"),
                                                *(spec(t, "skipped") for t in (waits, has_value, untagged, malformed))]}]})
    parsed = _parse_playwright_json(report)
    with patch.object(config_inventory, "confirm_reads", AsyncMock(return_value={"LINK_SIGNING_SECRET", "MAIL_FROM"})):
        kept, waiting = asyncio.run(_waiting_failures(object(), "t", parsed["failed_tests"], {"LINK_SIGNING_SECRET"}))
    assert waiting == {waits: ["LINK_SIGNING_SECRET"]}, waiting
    assert [t["title"] for t in kept] == [has_value, untagged, malformed], "every other skip: handled as before"
    # Every non-passing test waiting: pass with the waiting list, no fix lap.
    assert route_after_run({"e2e": {"failed_tests": [], "config_waiting": waiting, "attempt": 0}}) == "pass"

    # Its capture never counts toward the blank-screenshot gate; a non-waiting blank one still does.
    found = [(a["title"], a["path"]) for a in parsed["screenshot_attachments"]]
    shots = [f"/s/{suite_screenshot_name(i, title)}" for i, (title, _p) in enumerate(found, start=1)]
    excluded = _waiting_shots(found, shots, waiting)
    assert excluded == {shots[1]}, excluded
    sizes = {shot: 100 for shot in shots}
    assert degenerate_screenshots({p: n for p, n in sizes.items() if p not in excluded}) == sorted(set(shots) - {shots[1]})
    run_src = _run_attempt_source()
    assert "waiting_shots = _waiting_shots(found, screenshots, excused)" in run_src, run_src
    assert "degenerate_screenshots({p: n for p, n in sizes.items() if p not in waiting_shots})" in run_src

    # A waiting test stands in for its criterion at both wireframe checks (screenshot, executed test).
    frames = [{"screen": "Shared note", "ac_ids": ["US-0004.1"]}]
    unproven = match_wireframe_coverage([], frames, [])
    assert unproven["missing"] and unproven["missing_tests"], unproven
    proven = match_wireframe_coverage([], frames, [], waiting_ac_ids=["US-0004.1"])
    assert (proven["missing"], proven["missing_tests"], proven["unwireframed_ac_ids"]) == ([], [], []), proven
    assert "waiting_ac_ids=_waiting_ac_ids(excused)" in run_src, run_src


def _demo_not_applicable(route_after_run: Any) -> None:
    """Live fix 9: the mirror image of waiting. A SKIPPED test tagged `[config-unset:NAME]` whose every
    NAME has a value at THIS boot (AppEnv.configured: what E2E_CONFIG_SET carried) and is read by the
    app's code is not applicable -- out of failed_tests (no fix lap, no page-state line),
    "not_applicable" in browser_outcomes, its capture never gates as blank, and it stands in for its
    criterion at the wireframe checks. With NAME blank or never read it is a normal skip; a FAILED one
    is a normal failure; an untagged skip is unchanged."""
    from unittest.mock import AsyncMock

    from . import config_inventory

    na ="[US-0006.2][config-unset:LINK_SIGNING_SECRET] Share with the secret unset shows the notice"
    failed_unset = "[US-0006.3][config-unset:LINK_SIGNING_SECRET] fails for real"
    blank_unset = "[US-0006.4][config-unset:MAIL_FROM] skips while blank"
    untagged = "[US-0006.5] skipped for no stated reason"

    def spec(title: str, status: str) -> dict[str, Any]:
        """One Playwright spec result with a screenshot attachment."""
        shot = f"/r/test-results/{len(title)}/test-finished-1.png"
        result = {"status": status, "attachments": [{"name": "screenshot", "path": shot}]}
        return {"title": title, "tests": [{"results": [result | ({"error": {"message": "boom"}} if status == "failed" else {})]}]}

    report = json.dumps({"suites": [{"specs": [spec("[US-0002.1] lists notes", "passed"), spec(na, "skipped"),
                                                spec(failed_unset, "failed"), spec(blank_unset, "skipped"), spec(untagged, "skipped")]}]})
    parsed = _parse_playwright_json(report)

    def split(failed: list[dict[str, Any]], read: set[str]) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
        """Runs _not_applicable_failures over `failed` with `read` as the names the app reads; returns its split
        and the confirm stub."""
        with patch.object(config_inventory, "confirm_reads", AsyncMock(return_value=read)) as confirm:
            out = asyncio.run(_not_applicable_failures(object(), "t", failed, {"LINK_SIGNING_SECRET"}))
        assert not confirm.await_count or confirm.await_args.args[2] <= {"LINK_SIGNING_SECRET"}, "only set tagged names are looked up"
        return out

    kept, not_applicable = split(parsed["failed_tests"], {"LINK_SIGNING_SECRET"})
    assert not_applicable == {na: ["LINK_SIGNING_SECRET"]}, not_applicable
    assert [t["title"] for t in kept] == [failed_unset, blank_unset, untagged], kept
    # A title skipped in one project and failed in another is a failure, never not applicable.
    twice = [{"title": na, "error": "skipped", "skipped": True}, {"title": na, "error": "boom"}]
    assert split(twice, {"LINK_SIGNING_SECRET"}) == (twice, {}), "a failure anywhere stays one"
    # One name tagged both ways (config_names._double_tagged) is excused in neither state: skipped while
    # set, a normal skip; skipped while blank, never waiting.
    double = [{"title": "[US-0006.6][config:LINK_SIGNING_SECRET][config-unset:LINK_SIGNING_SECRET] x", "error": "skipped", "skipped": True}]
    assert split(double, {"LINK_SIGNING_SECRET"}) == (double, {}), "set: a normal skip"
    with patch.object(config_inventory, "confirm_reads", AsyncMock(return_value={"LINK_SIGNING_SECRET"})):
        assert asyncio.run(_waiting_failures(object(), "t", double, {"LINK_SIGNING_SECRET"})) == (double, {}), "blank: never waiting"
    # Amendment: its setting is set but the app's code never reads it -- a normal skip, nothing
    # excused, and its capture still gates as blank.
    unread_kept, unread_na = split(parsed["failed_tests"], set())
    assert unread_na == {} and [t["title"] for t in unread_kept] == [na, failed_unset, blank_unset, untagged], unread_kept
    # Every non-passing test not applicable: pass, no fix lap. A real failure beside it: a fix lap whose
    # prompt never names the not-applicable test.
    assert route_after_run({"e2e": {"failed_tests": [], "config_not_applicable": not_applicable, "attempt": 0}}) == "pass"
    mixed = {"failed_tests": kept, "config_not_applicable": not_applicable, "attempt": 0}
    assert route_after_run({"e2e": mixed}) == "fix" and na not in _e2e_fix_prompt(mixed, "log")
    # browser_outcomes: its own outcome value, apart from waiting; a pass is never reclassified.
    outcomes = _classified_outcomes(test_results.playwright_outcomes(report), {untagged: []}, not_applicable)
    assert (outcomes[na], outcomes[untagged], outcomes[failed_unset], outcomes["[US-0002.1] lists notes"]) == (
        "not_applicable", "waiting", "fail", "pass"), outcomes

    # Its capture never counts toward the blank-screenshot gate; every other blank one still does.
    found = [(a["title"], a["path"]) for a in parsed["screenshot_attachments"]]
    shots = [f"/s/{suite_screenshot_name(i, title)}" for i, (title, _p) in enumerate(found, start=1)]
    assert _waiting_shots(found, shots, not_applicable) == {shots[1]}
    assert _waiting_shots(found, shots, unread_na) == set(), "set but unread: its screenshot still gates"
    # It stands in for its criterion at both wireframe checks.
    proven = match_wireframe_coverage([], [{"screen": "Share", "ac_ids": ["US-0006.2"]}], [], waiting_ac_ids=_waiting_ac_ids(not_applicable))
    assert (proven["missing"], proven["missing_tests"]) == ([], []), proven

    # Wiring: split right after the waiting split, against THIS boot's configured set, before the
    # status (so the page-state line follows real failures only); both excused maps feed the screenshot
    # and wireframe exclusions; reset every lap.
    run_src = _run_attempt_source()
    split_at = run_src.index('parsed["failed_tests"], e2e["config_not_applicable"] = await _not_applicable_failures(\n'
                             '            provider, thread_id, parsed["failed_tests"], app_env.configured,')
    assert run_src.index("_waiting_failures(") < split_at < run_src.index('e2e.update(status="passed" if not parsed["failed_tests"]'), run_src
    assert '"outcomes": _classified_outcomes(test_results.playwright_outcomes(raw_report), e2e["config_waiting"], e2e["config_not_applicable"])' in run_src
    assert 'excused = {**e2e["config_waiting"], **e2e["config_not_applicable"]}' in run_src
    assert "waiting_shots = _waiting_shots(found, screenshots, excused)" in run_src
    assert 'e2e["config_not_applicable"] = {}' in run_src and default_e2e_state()["config_not_applicable"] == {}


def _demo_run_attempt_wiring() -> None:
    """R6: one blocking agent sweep per attempt, before the port choice; the isolated python3 in the
    browser-alias read; sweep, then clear build output, then the apps' slot, then the first boot."""
    # e2e_run_node sweeps leftover app processes BEFORE it picks the app's port (run 135a66c8).
    import inspect

    run_src = _run_attempt_source()
    # R6: ONE blocking agent sweep per attempt, before the port choice -- never one per service boot,
    # which would take the services already up -- and no name-pattern kill left anywhere in it.
    assert run_src.count("agent_sweep.sweep(") == 1 and "_kill_stale_app_processes" not in run_src, run_src
    assert run_src.index("agent_sweep.sweep(") < run_src.index("_pick_free_port("), "sweep before port choice"
    # The isolated python3 (-I) in the browser-alias revision read: a json.py the agent commits in
    # the app's folder (the cwd) is never imported first.
    alias_src = inspect.getsource(_alias_browsers_for_local_runner)
    assert "python3 -I -c" in alias_src and "python3 -c" not in alias_src, "isolated python3"
    # Every boot starts from build state no earlier process left: the clear runs after the sweep
    # (nothing still writing the cache), then the apps' slot is taken, then the first boot.
    assert (
        run_src.index("agent_sweep.sweep(")
        < run_src.index("_clear_build_output(")
        < run_src.index("app_slot.enter_async_context(agent_sweep.agent_slot(")
        < run_src.index("_boot_process(")
    ), "sweep, then clear build output, then hold the apps' slot, then boot"
    # Every exit of an attempt releases that slot through _finalize_run.
    _exits = run_src.count("_finalize_run(")
    assert _exits > 1 and _exits == run_src.count("_finalize_run(provider, thread_id, e2e, app_slot)"), run_src


def _demo_build_output_and_launch_prompt() -> None:
    """The build-output clear keeps dependencies and refuses a path outside the repo; the launch prompt
    forbids the skip flags."""
    _clear_cmd = _build_output_clear_command("apps/my web/")
    for _name in git_ops.BUILD_OUTPUT_DIRS:
        assert shlex.quote(f"apps/my web/{_name.rstrip('/')}") in _clear_cmd, (_name, _clear_cmd)
    for _keep in ("node_modules", "venv", "App_Data", "agent-work", ".ai-dev-workflow"):
        assert _keep not in _clear_cmd, (_keep, _clear_cmd)
    assert _build_output_clear_command(".") is not None and "'./" not in _build_output_clear_command(".")
    for _outside in ("../other", "/workspace", "apps/../../x"):
        assert _build_output_clear_command(_outside) is None, _outside
    _demo_clear_build_output()
    # The boot starts with bin/ and obj/ (.NET's restore output) gone: the proven command may skip neither.
    _launch_prompt = "".join(load_prompt_pair("e2e_run"))
    assert "--no-build" in _launch_prompt and "--no-restore" in _launch_prompt, "e2e_run.md must forbid skip flags"


def _demo_api_env_and_report_parsing() -> None:
    """API URL env names, and the playwright JSON report: a failing or malformed report is never green."""
    """Self-check for the pure half: `uv run python -m src.e2e_nodes`."""
    # A credential-shaped name must never be treated as "wants the booted service's URL", even
    # when it also contains an _API_ENV_HINTS substring (income-investor run f0fef8ba, 2026-09-23:
    # API_JWT_SECRET matched "API" and got a URL injected into it in place of its real signing key).
    assert not _is_api_url_env_name("API_JWT_SECRET")
    assert not _is_api_url_env_name("BACKEND_API_KEY")
    assert not _is_api_url_env_name("SERVER_AUTH_TOKEN")
    assert not _is_api_url_env_name("DB_PASSWORD")  # no API_ENV_HINTS substring either -- must stay excluded
    # Genuine "give me the base URL" names still match, unchanged from before this fix.
    assert _is_api_url_env_name("API_BASE_URL")
    assert _is_api_url_env_name("BACKEND_URL")
    assert _is_api_url_env_name("NEXT_PUBLIC_API_URL")

    sample = {
        "suites": [
            {
                "specs": [{"title": "[AC-0001.1] user can log in", "tests": [{"results": [{"status": "passed"}]}]}],
                "suites": [
                    {
                        "specs": [
                            {
                                "title": "[AC-0001.2] user sees error on bad password",
                                "tests": [{"results": [{"status": "failed", "error": {"message": "expected element to be visible"}}]}],
                            }
                        ]
                    }
                ],
            }
        ]
    }
    result = _parse_playwright_json(json.dumps(sample))
    assert result["total"] == 2, result
    assert result["passed"] == 1, result
    assert result["failed_tests"] == [
        {"title": "[AC-0001.2] user sees error on bad password", "error": "expected element to be visible"}
    ], result

    # A test that flaked-then-passed (retries) is judged on its LAST result only.
    retried = {"suites": [{"specs": [{"title": "flaky", "tests": [{"results": [{"status": "failed"}, {"status": "passed"}]}]}]}]}
    assert _parse_playwright_json(json.dumps(retried))["failed_tests"] == []

    # Malformed/missing/structurally-empty reports must NEVER read as "0 tests, all passed" --
    # that would let the very failures this stage exists to catch skip the fix/escalate loop.
    malformed = _parse_playwright_json("not json")
    assert malformed["total"] == 0 and malformed["failed_tests"], malformed
    empty_string = _parse_playwright_json("")
    assert empty_string["total"] == 0 and empty_string["failed_tests"], empty_string

    # Empty suites but a top-level setup error (globalSetup threw, config syntax error, ...) --
    # playwright's own `errors` array is the only place this ever surfaces.
    setup_failure = {"suites": [], "errors": [{"message": "Error: globalSetup failed"}]}
    result = _parse_playwright_json(json.dumps(setup_failure))
    assert result["total"] == 0, result
    assert result["failed_tests"] == [{"title": "e2e suite setup", "error": "Error: globalSetup failed"}], result

    # Structurally empty (no suites, no errors either) still classifies as a failure, not a pass.
    structurally_empty = _parse_playwright_json(json.dumps({"suites": []}))
    assert structurally_empty["total"] == 0 and structurally_empty["failed_tests"], structurally_empty


def _demo_screens_and_wireframes() -> None:
    """UI-stack detection, route slugs, screenshot sizing and names, AC ids, wireframe coverage, the
    report path and the playwright pin correction."""
    # tech_stack_has_ui_framework: same UI-framework-marker check graph.py's stage gates use --
    # this module's own self-check is a light re-confirmation, the real one lives in
    # tech_stack_signals.py now. approved_content must be a FULL TechStack dict -- presence_values
    # normalizes legacy shape by validating the WHOLE object, so a hand-picked partial dict fails
    # validation and silently reads as "no frameworks" instead of exercising the field under test.
    def _approved_content(frameworks: list[str]) -> dict[str, Any]:
        """An approved tech stack listing the given frameworks."""
        return demo_tech_stack(frameworks={"status": "present", "values": frameworks})

    assert tech_stack_has_ui_framework(
        {"stages": {"tech-stack": {"approved_content": _approved_content(["Next.js"])}}}
    )
    assert not tech_stack_has_ui_framework(
        {"stages": {"tech-stack": {"approved_content": _approved_content(["FastAPI"])}}}
    )
    assert not tech_stack_has_ui_framework({})

    # Route -> filename slug. These names are what let exit.md label each screenshot with the
    # screen it shows, and routes arrive from a model report, so anything unsafe is dropped.
    assert _route_slug("/") == "home"
    assert _route_slug("/expenses") == "expenses"
    assert _route_slug("/expenses/new") == "expenses-new"
    assert _route_slug("/a b;rm -rf/") == "a-b-rm-rf"  # no shell metacharacters survive

    # Screenshot triage. A tiny PNG means nothing rendered; equal byte sizes mean nothing at all.
    # These are the REAL sizes from a live 5/5-passing run whose captures were fully rendered pages
    # (a counter reading 0 and the same counter reading 1) -- the old size-identity rule flagged them
    # and drove the suite into the fix loop twice.
    real_sizes = {
        "001-US-0003-1-suite.png": 101935,
        "003-US-0002-1-suite.png": 96281,
        "005-US-0003-2-suite.png": 96281,
        "004-US-0001-1-suite.png": 94786,
    }
    assert degenerate_screenshots(real_sizes) == [], "fully-rendered pages must never be called blank"
    assert same_size_screenshots(real_sizes) == ["003-US-0002-1-suite.png", "005-US-0003-2-suite.png"], (
        "the coincidence is still reported -- just not gated on"
    )
    # A genuinely empty capture IS caught, which is the case the check exists for.
    assert degenerate_screenshots({"blank.png": 4254, "real.png": 96281}) == ["blank.png"]
    assert degenerate_screenshots({}) == []

    # Suite screenshots keep the AC id embedded in the test's own JSON-reported title -- the
    # harvest used to flatten it away, severing visual evidence from the criterion it proves.
    assert suite_screenshot_name(1, "US-0005.1 reload works") == "001-US-0005-1-suite.png"
    assert suite_screenshot_name(2, "US_0002_3 something") == "002-US-0002-3-suite.png"
    # No id in the title -> plain name, never a fabricated id.
    assert suite_screenshot_name(3, "smoke test, no id here") == "003-suite.png"

    # _normalize_ac_id: both separator styles a ledger/suite-filename might use collapse to the
    # same form, so the wireframe-coverage match below can't silently miss on punctuation alone.
    assert _normalize_ac_id("US-0006.3") == "US-0006-3"
    assert _normalize_ac_id("us_0006_3") == "US-0006-3"
    assert _normalize_ac_id("US-0006-3") == "US-0006-3"

    # match_wireframe_coverage: the exact shape of the bug this gate exists to catch -- a wireframe
    # whose AC has a landed, AC-tagged suite screenshot is covered; one with none is reported
    # missing (and its ac_ids come back verbatim, so the fix loop knows exactly what to add); an
    # extra suite screenshot proving an AC no wireframe cites is returned in unwireframed_ac_ids
    # (check_wireframe_coverage, not this pure matcher, decides whether that gates -- see its own
    # docstring). missing/missing_tests are independent (2026-09-24): this case deliberately gives
    # poll-not-found an executed test but no screenshot, proving missing and missing_tests can
    # disagree in either direction.
    wireframes = [
        {"screen": "poll-detail", "ac_ids": ["US-0002.6", "US-0004.1"]},
        {"screen": "poll-not-found", "ac_ids": ["US-0006.3"]},
    ]
    covered = match_wireframe_coverage(
        ["history/r1-screens/001-US-0004-1-suite.png"], wireframes, ["US-0004.1", "US-0006.3"],
    )
    assert covered["missing"] == [{"screen": "poll-not-found", "ac_ids": ["US-0006.3"]}]
    assert covered["missing_tests"] == [], "an executed test exists for US-0006.3 even though its screenshot never landed"
    assert covered["unwireframed_ac_ids"] == []
    # Dotted-vs-dashed AC id on either side must still match, for both screenshots and executed ids.
    both_covered = match_wireframe_coverage(
        ["history/r1-screens/001-US-0002-6-suite.png", "history/r1-screens/002-US-0006-3-suite.png"],
        wireframes, ["US-0002.6", "US-0006.3"],
    )
    assert both_covered["missing"] == []
    assert both_covered["missing_tests"] == []
    # A per-route screenshot (no AC id in its name at all) never counts as coverage -- only an
    # AC-tagged suite screenshot does, which is exactly the naive-route-slug bug this design
    # dropped in favour of AC-id-only matching. No executed_ac_ids either -> both dimensions flag.
    route_only = match_wireframe_coverage(["history/r1-screens/003-polls-new.png"], wireframes, [])
    assert len(route_only["missing"]) == 2
    assert len(route_only["missing_tests"]) == 2
    # An AC proven by e2e that no wireframe cites is returned in unwireframed_ac_ids, not "missing".
    extra = match_wireframe_coverage(
        ["history/r1-screens/001-US-0002-6-suite.png", "history/r1-screens/002-US-0004-1-suite.png",
         "history/r1-screens/003-US-0006-3-suite.png", "history/r1-screens/004-US-9999-9-suite.png"],
        wireframes, ["US-0002.6", "US-0004.1", "US-0006.3", "US-9999-9"],
    )
    assert extra["missing"] == []
    assert extra["missing_tests"] == []
    assert extra["unwireframed_ac_ids"] == ["US-9999-9"]
    # Executed tests exist for everything, but nothing screenshotted -> missing flags both, but
    # missing_tests stays empty -- the mirror-image divergence of `covered` above.
    no_shots = match_wireframe_coverage([], wireframes, ["US-0002.6", "US-0006.3"])
    assert len(no_shots["missing"]) == 2
    assert no_shots["missing_tests"] == []
    # No wireframes at all -> nothing to check, empty on every key.
    assert match_wireframe_coverage(["history/r1-screens/001-suite.png"], [], []) == {
        "missing": [], "missing_tests": [], "unwireframed_ac_ids": [], "total": 0,
    }
    assert covered["total"] == 2

    # The playwright JSON report path has to be rewritten relative to the directory the suite runs
    # in. Passing the repo-relative path unchanged wrote the report to apps/web/agent-work/... and
    # the repo-relative read afterwards found nothing -- a silently testless "0 tests" result.
    assert _report_path_for("") == E2E_REPORT_PATH
    assert _report_path_for("apps/web") == f"../../{E2E_REPORT_PATH}"
    assert _report_path_for("packages/a/b") == f"../../../{E2E_REPORT_PATH}"

    # _playwright_pin_correction: only ever corrects a pin that's actually declared AND wrong --
    # never introduces @playwright/test into a package.json that doesn't have it, never touches an
    # already-correct pin, never acts without a known manifest pin to correct against.
    assert _playwright_pin_correction(
        {"devDependencies": {"@playwright/test": "^1.63.0"}}, "1.63.0-alpha-2026-08-05"
    ) == "1.63.0-alpha-2026-08-05"
    assert _playwright_pin_correction(
        {"devDependencies": {"@playwright/test": "1.63.0-alpha-2026-08-05"}}, "1.63.0-alpha-2026-08-05"
    ) is None
    assert _playwright_pin_correction({"dependencies": {}}, "1.63.0-alpha-2026-08-05") is None
    assert _playwright_pin_correction({"devDependencies": {"@playwright/test": "^1.55.0"}}, "") is None


def _demo_routing() -> None:
    """The router after a run: escalate, fix, pass and hold."""
    # make_e2e_route_after_run: the actual regression surface for the browser-missing/runner-missing
    # bug (income-investor thread f0fef8ba, 2026-09-26) -- cannot_verify must escalate immediately,
    # regardless of failed_tests' shape, and must never be reachable via a "pass" that happens to
    # also carry an empty failed_tests list (that IS the bug: two call sites used to set
    # status="skipped", failed_tests=[] for an unfixable infra gap, which this router read as
    # indistinguishable from a genuinely green run). This router had NO self-check before this fix.
    route_after_run = make_e2e_route_after_run()
    assert route_after_run({"e2e": {"cannot_verify": True, "failed_tests": []}}) == "escalate"
    assert route_after_run(
        {"e2e": {"cannot_verify": True, "failed_tests": [{"title": "e2e suite", "error": "x"}]}}
    ) == "escalate"
    assert route_after_run({"e2e": {"cannot_verify": False, "failed_tests": []}}) == "pass"
    assert route_after_run(
        {"e2e": {"cannot_verify": False, "failed_tests": [{"title": "t", "error": "e"}], "attempt": 0}}
    ) == "fix"
    assert route_after_run(
        {"e2e": {"cannot_verify": False, "failed_tests": [{"title": "t", "error": "e"}],
                 "attempt": workflow_config.E2E_MAX_FIX_CYCLES}}
    ) == "escalate"
    _demo_waiting_on_config(route_after_run)
    _demo_skipped_waiting(route_after_run)
    _demo_not_applicable(route_after_run)


def _demo_launch_ports_and_preflight() -> None:
    """Scanned launch commands, candidate classes, port choice, backend-first ordering, config keys from
    a boot error, the connectivity preflight and goto route extraction."""
    # A scanned start_command must be runnable FROM THE REPO ROOT. app_discovery records `npm run
    # dev` with no directory, which died with ENOENT on /workspace/repo/package.json when the app
    # actually lived in apps/web.
    assert _scanned_launch_command({"path": "apps/web", "start_command": "npm run dev"}) == "cd apps/web && npm run dev"
    assert _scanned_launch_command({"path": ".", "start_command": "npm run dev"}) == "npm run dev"
    # Commands that already resolve their own location are left untouched -- no double cd.
    assert _scanned_launch_command(
        {"path": "apps/api", "start_command": "dotnet run --project apps/api"}
    ) == "dotnet run --project apps/api"
    assert _scanned_launch_command(
        {"path": "apps/web", "start_command": "cd apps/web && npm start"}
    ) == "cd apps/web && npm start"
    assert _scanned_launch_command({"path": "apps/web", "start_command": ""}) == ""

    # The app class must be read from EITHER shape. e2e stores app_discovery's raw candidates
    # (`likely_class`); only the manifest carries `app_class`. Reading one key alone made every raw
    # candidate classless, so playwright was pointed at apps/api and the UI app was demoted to a
    # "supporting service" probed on the wrong port.
    assert _candidate_class({"likely_class": "web"}) == "web"
    assert _candidate_class({"app_class": "web"}) == "web"
    assert _candidate_class({"likely_class": "API"}) == "api"
    assert _candidate_class({}) == ""

    # Port forcing is by ENV VAR, not a framework-specific flag -- PORT works across
    # Next/Nuxt/Vite/Express, ASPNETCORE_URLS across any ASP.NET Core host.
    assert _with_port_env("npm run dev", 3100, "node") == "export PORT=3100; npm run dev"
    assert _with_port_env("dotnet run --project apps/api", 3101, "dotnet") == (
        "export ASPNETCORE_URLS=http://127.0.0.1:3101; dotnet run --project apps/api"
    )
    # Port reservation: two picks in the same run must never collide, even though NOTHING is
    # listening yet at either call. This is the EADDRINUSE that made e2e pass or fail on timing.
    import asyncio as _asyncio

    class _NoListeners:
        """Stand-in provider where nothing listens on any port."""
        async def exec_in_sandbox(self, _thread_id, _command, **_kw):
            """Answers any command with an empty port listing."""
            class R:
                """The empty exec result."""
                ok, stdout, stderr, returncode = True, "", "", 0
            return R()

    async def _two_picks():
        """Case: two port picks in a row with a shared reservation never return the same port."""
        reserved: set[int] = set()
        first = await _pick_free_port(_NoListeners(), "t", 0, reserved)
        reserved.add(first)
        second = await _pick_free_port(_NoListeners(), "t", 0, reserved)
        return first, second

    _first, _second = _asyncio.run(_two_picks())
    assert _first != _second, (_first, _second)
    assert _first in _app_port_range() and _second in _app_port_range()

    async def _same_preferred_twice():
        """Case: two apps asking for the same preferred port still get different ports."""
        # The exact live shape: both apps ask for the same preferred port (app_discovery gave one
        # of them a port, or neither), nothing is bound, and they must still diverge.
        reserved: set[int] = set()
        a = await _pick_free_port(_NoListeners(), "t", 3105, reserved)
        reserved.add(a)
        b = await _pick_free_port(_NoListeners(), "t", 3105, reserved)
        return a, b

    _a, _b = _asyncio.run(_same_preferred_twice())
    assert _a == 3105 and _b != 3105, (_a, _b)

    # Primary selection over realistic raw candidates: the UI app is chosen, APIs boot first.
    _raw = [
        {"path": "apps/api", "likely_class": "api", "start_command": "dotnet run --project apps/api"},
        {"path": "apps/web", "likely_class": "web", "start_command": "npm run dev", "port": 3000},
    ]
    _sorted = sorted(_raw, key=lambda a: 0 if _candidate_class(a) in ("api", "service", "azure_function") else 1)
    assert _sorted[0]["path"] == "apps/api", _sorted
    _primary = next((a for a in _sorted if _candidate_class(a) == "web"), None)
    assert _primary is not None and _primary["path"] == "apps/web", _primary

    # boot-error config mop-up: named keys are extracted; connection-string names get the section.
    assert _config_keys_from_boot_error("'Stripe:Key' is not configured") == ["Stripe:Key"]
    assert _config_keys_from_boot_error("No connection string named 'Ledger' was found") == ["ConnectionStrings:Ledger"]
    assert _config_keys_from_boot_error("app started fine, port 3000") == []

    # connectivity_preflight_error: a healthy 200 page with no fetch-failure signature passes;
    # a broken proxy target (the exact live incident this check targets) is named specifically.
    healthy = {"status": 200, "title": "Home", "errors": [], "text": "Welcome"}
    assert connectivity_preflight_error("/", 5080, healthy) is None, healthy
    unreachable_api = {
        "status": 200, "title": "Home", "errors": ["fetch failed: ECONNREFUSED 127.0.0.1:5150"], "text": "",
    }
    err = connectivity_preflight_error("/", 5080, unreachable_api)
    assert err is not None and "/" in err and "5080" in err, err
    broken_shell = {"status": 404, "title": "", "errors": [], "text": ""}
    assert connectivity_preflight_error("/", 5080, broken_shell) is not None

    assert _extract_route_from_goto("page.goto('/polls')") == "/polls"
    assert _extract_route_from_goto('page.goto("/polls/new")') == "/polls/new"
    assert _extract_route_from_goto("page.goto(`${baseUrl}/polls/${id}`)") == "/polls/1"
    assert _extract_route_from_goto("page.goto(`/results/${pollId}/summary`)") == "/results/1/summary"
    assert _extract_route_from_goto("page.goto(baseUrl)") is None, "no quoted argument at all"
    assert _extract_route_from_goto("page.goto('https://example.com')") is None, "not a relative path"
    assert _extract_route_from_goto("locator.goto(1)") is None


def _demo_screenshot_copy_script() -> None:
    """The screenshot copy script quotes every path and is capped."""
    # Screenshot copy script batching: build one multi-line shell script (mkdir + all cp commands)
    # instead of many exec_in_sandbox calls. Paths are individually shlex-quoted to prevent
    # injection from repo-controlled test titles; the title itself only feeds suite_screenshot_name
    # (never the shell), so these placeholder titles don't need to be dangerous too.
    script = _build_screenshot_copy_script("/out/screens", [
        ("t1", "/results/spec US 0001/test-finished-1.png"),  # space in path
        ("t2", "/results/spec-$(evil)-0002/test-finished-1.png"),  # shell metacharacter
    ])
    lines = script.split("\n")
    assert lines[0] == "mkdir -p /out/screens", f"mkdir must be first, got: {lines[0]}"
    assert len(lines) == 3, f"should have mkdir + 2 cp commands, got {len(lines)} lines"
    # Each cp must quote both src and dest, and use -- to stop flag parsing.
    assert all("cp --" in line for line in lines[1:]), "all cp lines must have '--' separator"
    # Paths with spaces and metacharacters MUST be quoted to survive the shell.
    # If not quoted, 'spec US' would be a separate argument, and '$(...)'would execute.
    dangerous_quoted = shlex.quote("/results/spec US 0001/test-finished-1.png")
    evil_quoted = shlex.quote("/results/spec-$(evil)-0002/test-finished-1.png")
    assert dangerous_quoted in lines[1], f"space-in-path must be quoted: {lines[1]}"
    assert evil_quoted in lines[2], f"metacharacter must be quoted: {lines[2]}"
    # Empty input -> just mkdir, no cp commands.
    empty_script = _build_screenshot_copy_script("/out/screens", [])
    assert empty_script == "mkdir -p /out/screens", f"empty paths should yield just mkdir, got: {empty_script}"

    # Regression guard: e2e_run_node slices found (title, path) pairs to E2E_SCREENSHOT_COPY_MAX_FILES
    # BEFORE building the batched script, the same routes[:E2E_ROUTES_MAX] pattern used elsewhere in
    # this file, so an oversized suite can never fold an unbounded number of `cp` lines into one
    # script string (see that config constant's own comment for the CreateProcess argv limit this
    # avoids).
    oversized = [(f"t{i}", f"/results/spec-{i}/test-finished-1.png") for i in range(workflow_config.E2E_SCREENSHOT_COPY_MAX_FILES + 20)]
    capped = oversized[:workflow_config.E2E_SCREENSHOT_COPY_MAX_FILES]
    capped_script = _build_screenshot_copy_script("/out/screens", capped)
    assert len(capped_script.split("\n")) == workflow_config.E2E_SCREENSHOT_COPY_MAX_FILES + 1, (
        "capped input must yield exactly mkdir + E2E_SCREENSHOT_COPY_MAX_FILES cp lines"
    )


def _demo_proven_launch_cache() -> None:
    """The proven-launch cache, the cold-start hint and boot evidence, and its exhaustion flag."""
    import asyncio as _asyncio

    # Proven-launch cache (skip-decision logic for e2e_run_node's GHCP proving turn). Uses
    # patch.object, not a direct `workflow_config.AIDW_E2E_REUSE_PROVEN_LAUNCH = value` assignment:
    # config.py resolves this purely via module __getattr__ now (no real __dict__ entry), so a
    # plain assignment would create one and permanently defeat live-override for this key for the
    # rest of this process's life (must-fix #4 in the Org Settings migration plan) -- patch.object
    # correctly delattrs on exit instead, restoring dynamic resolution.
    with patch.object(workflow_config, "AIDW_E2E_REUSE_PROVEN_LAUNCH", True):
        fresh = default_e2e_state()
        assert not _should_reuse_proven_launch(fresh), "nothing proven yet -- must not reuse"

        cached = default_e2e_state()
        _cache_proven_launch(cached, "npm run dev", 3101, ["/", "/expenses"], ["/api/expenses"])
        assert _should_reuse_proven_launch(cached), "a proven command with reuse enabled must be used"
        launch = _synthesized_launch_from_cache(cached, fallback_port=9999)
        # A REAL AppLaunchReport (StageReport subclass): success/start_command/port/routes/
        # api_routes all read exactly the way a fresh GHCP-produced report would be read below.
        assert launch.success is True and launch.error is None
        assert launch.start_command == "npm run dev"
        assert launch.port == 3101, "must restore the cached port, not the fallback"
        assert launch.routes == ["/", "/expenses"]
        assert launch.api_routes == ["/api/expenses"]

        # Regression guard for the production bug this fix addresses: the cache must hold the
        # BASE (undecorated) start_command, never the api_env-prefixed string a lap
        # actually boots with -- caching the decorated form would let a stale, previous-lap service
        # URL survive under a future lap's own freshly-prefixed export (shell exports run
        # left-to-right, so the STALE one would silently win while the app still boots "ready").
        base_cmd = "cd apps/web && npm run dev"
        base_cache = default_e2e_state()
        _cache_proven_launch(base_cache, base_cmd, 3000, ["/"], [])
        assert base_cache["proven_start_command"] == base_cmd, "cache must hold the base command"
        assert "export" not in base_cache["proven_start_command"], (
            "a decorated command must never reach the cache"
        )
        # Two laps, two different freshly-chosen service ports, decorating the SAME restored base
        # command: each lap's own prefix wins outright, no earlier lap's export lingers underneath.
        restored = _synthesized_launch_from_cache(base_cache, fallback_port=3000).start_command
        assert restored == base_cmd, "a cache-hit lap must restore the base command, not a decorated one"
        lap1_decorated = f"export API_URL={shlex.quote('http://127.0.0.1:5150')}; {restored}"
        lap2_decorated = f"export API_URL={shlex.quote('http://127.0.0.1:5151')}; {restored}"
        assert lap1_decorated.count("export API_URL") == 1
        assert lap2_decorated.count("export API_URL") == 1
        assert lap1_decorated != lap2_decorated, "each lap's own service port must actually take effect"

        # Operator kill-switch: AIDW_E2E_REUSE_PROVEN_LAUNCH=0 disables reuse even with a cache hit.
        with patch.object(workflow_config, "AIDW_E2E_REUSE_PROVEN_LAUNCH", False):
            assert not _should_reuse_proven_launch(cached), "kill-switch off must force fresh discovery"

        # Cache miss/failure clears the cache: a stale-cache lap whose readiness probe failed (or a
        # fresh e2e_gate_check_node stage entry) must leave the next lap with nothing to reuse.
        _clear_proven_launch(cached)
        assert not _should_reuse_proven_launch(cached), "a cleared cache must not be reused"
        assert cached["proven_start_command"] is None
        assert cached["proven_port"] is None
        assert cached["proven_routes"] == []
        assert cached["proven_api_routes"] == []

    # Task 6 (requirement 4): cold-attempt hydration priority -- boot_evidence (already
    # independently boot-proven, WITH its own proven port) wins over the manifest-persisted bare
    # command (which carries no port of its own, so it's paired with whatever port this attempt
    # already picked); neither is used when the corresponding source has nothing to offer.
    assert _resolve_cold_start_hint(("cd apps/api && dotnet run", 4001), "npm run dev", 9999) == (
        "cd apps/api && dotnet run", 4001,
    ), "boot_evidence must win over the persisted command"
    assert _resolve_cold_start_hint(None, "npm run dev", 9999) == ("npm run dev", 9999), (
        "the persisted command is paired with THIS attempt's own requested_port"
    )
    assert _resolve_cold_start_hint(None, None, 9999) is None
    assert _resolve_cold_start_hint(None, "   ", 9999) is None, "a blank persisted command must not be used"

    # _boot_evidence_start_command: reads tech-stack.approved.json's own boot_evidence, MATCHING ON
    # target_path -- a failed candidate's leftover start_command/port (or one carrying no
    # start_command at all, or one for a DIFFERENT candidate) must never be returned.
    class _FakeReadOnlyProvider:
        """Stand-in provider that serves the given files to cat and nothing else."""
        def __init__(self, files: dict[str, str]) -> None:
            """Holds the files cat can read."""
            self.files = files

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object) -> Any:
            """Answers cat of a known file with its text, anything else as a failure."""
            class _Result:
                """The fake exec result: ok flag, stdout, stderr and exit code."""
                def __init__(self, ok: bool, stdout: str, stderr: str = "") -> None:
                    """Sets the result's fields; exit code 0 when ok, else 1."""
                    self.ok, self.stdout, self.stderr = ok, stdout, stderr
                    self.returncode = 0 if ok else 1

            for path, content in self.files.items():
                if command == f"cat {shlex.quote(path)}":
                    return _Result(True, content)
            return _Result(False, "", "No such file or directory")

    # Bug fix (Task 6 review, Bug A): a brownfield full-stack repo where BOTH the API and the web
    # candidate booted during tech-stack approval. e2e_run_node always selects the WEB candidate as
    # `app` when one exists (its own "web class wins" rule) -- the API's own started=True entry,
    # listed FIRST (boot_evidence is alphabetical by path, "apps/api" < "apps/web"), must never be
    # returned for a web-targeted lookup just because it happens to come first.
    approved_doc = json.dumps({
        "boot_evidence": [
            {"candidate": "apps/api", "path": "apps/api", "started": True, "reason": None, "start_command": "cd apps/api && dotnet run", "port": 4090},
            {"candidate": "apps/web", "path": "apps/web", "started": True, "reason": None, "start_command": "cd apps/web && npm run dev", "port": 4100},
        ],
    })
    boot_evidence_provider = _FakeReadOnlyProvider({workflow_persistence.TECH_STACK_APPROVED_PATH: approved_doc})
    web_hint = _asyncio.run(_boot_evidence_start_command(boot_evidence_provider, "t", "apps/web"))
    assert web_hint == ("cd apps/web && npm run dev", 4100), (
        f"a web-targeted lookup must return the WEB candidate's own proof, not the API's (got {web_hint})"
    )
    api_hint = _asyncio.run(_boot_evidence_start_command(boot_evidence_provider, "t", "apps/api"))
    assert api_hint == ("cd apps/api && dotnet run", 4090), api_hint

    # A candidate that failed to start (or one with no start_command at all) must never be
    # returned, even though it's a real entry AT the requested path.
    mixed_doc = json.dumps({
        "boot_evidence": [
            {"candidate": "apps/api", "path": "apps/api", "started": False, "reason": "boom", "start_command": None, "port": None},
            {"candidate": "apps/web", "path": "apps/web", "started": True, "reason": None, "start_command": "cd apps/web && npm run dev", "port": 4100},
        ],
    })
    mixed_provider = _FakeReadOnlyProvider({workflow_persistence.TECH_STACK_APPROVED_PATH: mixed_doc})
    assert _asyncio.run(_boot_evidence_start_command(mixed_provider, "t", "apps/api")) is None, (
        "this candidate never started -- must not be returned even though its path matches"
    )
    assert _asyncio.run(_boot_evidence_start_command(mixed_provider, "t", "apps/web")) == (
        "cd apps/web && npm run dev", 4100,
    )
    # No candidate at all for the requested path (e.g. a candidate app_discovery only found AFTER
    # tech-stack approval ran) -- must not fall back to some OTHER candidate's proof.
    assert _asyncio.run(_boot_evidence_start_command(mixed_provider, "t", "apps/mobile")) is None, (
        "no boot_evidence entry for this candidate at all -- must not substitute a different one's"
    )

    assert _asyncio.run(_boot_evidence_start_command(_FakeReadOnlyProvider({}), "t", "apps/web")) is None, (
        "no tech-stack.approved.json at all -- nothing to hydrate from"
    )
    all_failed_provider = _FakeReadOnlyProvider({
        workflow_persistence.TECH_STACK_APPROVED_PATH: json.dumps({
            "boot_evidence": [{"candidate": "apps/api", "path": "apps/api", "started": False, "reason": "boom"}],
        }),
    })
    assert _asyncio.run(_boot_evidence_start_command(all_failed_provider, "t", "apps/api")) is None, (
        "every candidate failed to start -- nothing proven to hydrate"
    )

    # Bug fix (Task 6 review, Bug B): boot_evidence_exhausted defaults False (a fresh attempt is
    # allowed to try boot_evidence) and is a genuinely separate flag from proven_start_command/
    # proven_port/... -- _clear_proven_launch (fired on every same-attempt boot failure, not just a
    # fresh stage entry) must NOT also clear it, or a failed boot_evidence hint would be re-offered
    # on the very next lap of the same attempt, defeating the whole point of the flag.
    assert default_e2e_state()["boot_evidence_exhausted"] is False
    exhausted_e2e = default_e2e_state()
    exhausted_e2e["boot_evidence_exhausted"] = True
    _clear_proven_launch(exhausted_e2e)
    assert exhausted_e2e["boot_evidence_exhausted"] is True, (
        "_clear_proven_launch must never reset boot_evidence_exhausted -- only a genuine fresh "
        "stage entry (e2e_gate_check_node) may, or a failed hint would be retried every lap"
    )

    # --- traceability-matrix plan: e2e-fix's mechanical file-to-AC attribution -------------------
    assert _e2e_fix_related_ac_ids([{"title": "US-0001.1 shows error"}, {"title": "smoke test"}]) == ["US-0001.1"]
    assert _e2e_fix_related_ac_ids([]) == []
    assert _e2e_fix_related_ac_ids(None) == []


def _demo_diff_and_suite_command() -> None:
    """Fix-related AC ids aside, the name-status diff parser and the playwright suite command."""
    diff = "M\tsrc/a.py\nA\tsrc/b.py\nD\tsrc/c.py\nR100\tsrc/old.py\tsrc/new.py\n"
    parsed = _parse_name_status_diff(diff)
    assert {"path": "src/a.py", "change_kind": "modified"} in parsed
    assert {"path": "src/b.py", "change_kind": "created"} in parsed
    assert {"path": "src/c.py", "change_kind": "deleted"} in parsed
    # A rename row's LAST tab-field is the path git actually left on disk -- the OLD path must never
    # appear, and the two paths must never get glued together into one garbled string.
    assert {"path": "src/new.py", "change_kind": "modified"} in parsed, parsed
    assert not any("old.py" in p["path"] for p in parsed), parsed

    _ps = repo_test_users.effective_personas([{"name": "Ada O'Admin", "email": "ada@test.local", "roles": ["Admin"]}], [])
    assert [p["slug"] for p in _ps] == ["ada-test-local", "no-role"], _ps
    _cmd = _playwright_suite_command("apps/web", "global", 3100, _ps, "https://localhost:9400/t/v2.0", "/expenses")
    assert _cmd.startswith("cd apps/web && NODE_PATH=/usr/lib/node_modules "), _cmd
    assert f" --config {PLAYWRIGHT_WRAPPER_CONFIG} --reporter=json" in _cmd and "AIDW_" not in _cmd, _cmd
    assert "PLAYWRIGHT_JSON_OUTPUT_FILE=" in _cmd and "OUTPUT_NAME" not in _cmd, _cmd
    _argv = shlex.split(_cmd)  # the apostrophe in the name must survive shell quoting
    assert json.loads(next(a for a in _argv if a.startswith("E2E_PERSONAS="))[len("E2E_PERSONAS="):]) == _ps
    assert "E2E_LOGIN_PATH=/expenses" in _argv and "BASE_URL=http://localhost:3100" in _argv
    assert "E2E_SIGN_IN_TIMEOUT_MS=" in _cmd, _cmd
    # setup_only (the production boot's fresh sign-in, P3): the same run, a grep no test matches, and
    # no JSON report over the suite's own.
    _setup = _playwright_suite_command("apps/web", "global", 3100, _ps, "https://localhost:9400/t/v2.0", "/expenses", setup_only=True)
    assert _setup.replace(f" --grep '(?!)' --pass-with-no-tests --output {PROD_SIGN_IN_OUTPUT_DIR} --reporter=line ",
                          " --reporter=json ") == _cmd, _setup
    _plain = _playwright_suite_command("", "local", 3000, [], None, "/")
    assert _plain.startswith("PLAYWRIGHT_BROWSERS_PATH=") and "npx playwright test --reporter=json" in _plain
    assert "--config" not in _plain and "NODE_PATH" not in _plain, _plain
    # E2E_CONFIG_SET is always exported -- empty when nothing has a value -- so a suite's
    # `process.env.E2E_CONFIG_SET.split(',')` never crashes; nothing else of the platform's E2E_*.
    assert " E2E_CONFIG_SET='' " in _plain and _plain.count("E2E_") == 1, _plain
    assert shlex.split(_plain.split(" && ", 1)[-1]).count("E2E_CONFIG_SET=") == 1, _plain
    # F2: the names with a value at this boot reach the suite as a sorted comma list -- names only.
    _set = _playwright_suite_command("", "local", 3000, [], None, "/", config_set={"STRIPE_API_KEY", "PAGE_SIZE", "API_BASE_URL"})
    assert "E2E_CONFIG_SET=API_BASE_URL,PAGE_SIZE,STRIPE_API_KEY " in _set, _set
    assert "sk_test" not in _set and "MAIL_HOST" not in _set, _set
    # Without the wrapper the old, older-Playwright-safe report variable stays (resolves the same
    # way there: the config IS in the working directory).
    assert "PLAYWRIGHT_JSON_OUTPUT_NAME=" in _plain and "OUTPUT_FILE" not in _plain, _plain
    _fresh = default_e2e_state()
    assert _fresh["idp_port"] is None and _fresh["idp_url"] is None and _fresh["storage_state"] is None
    assert _fresh["platform_config"] == []


def _demo_sign_in_rules() -> None:
    """The login path, the IdP mode, the auth-violation rule and the widest persona's storage state."""
    # Review Focus 1: sign-in starts on a protected route when "/" is allowlisted anonymous; the
    # platform's own auth plumbing is never a sign-in start.
    assert _login_path(["/", "/expenses", "/admin"], ["/"]) == "/expenses"
    assert _login_path(["/", "/public/a"], ["/", "/public/*"]) == "/"
    assert _login_path(["/signin", "/authentication/login", "/orders"], []) == "/orders"
    assert _login_path([], []) == "/"
    # R3: one regex matcher, case-blind on both sides (fnmatchcase let "/Public/a" past "/public/*").
    assert _login_path(["/Public/a", "/SignIn", "/orders"], ["/public/*"]) == "/orders"
    # D3, keyed on the run's posture (graph.get_app_auth) + the server-held detected kind (T1).
    assert _idp_mode("enforce", "entra") == _idp_mode("enforce", "none") == "personas"
    assert _idp_mode("preserve", "entra") == _idp_mode("off", "entra") == "values"
    # R36: enforce on a non-Entra app is an admin's choice to move it to Entra -- personas sign in.
    assert _idp_mode("enforce", "custom") == _idp_mode("enforce", "google") == _idp_mode("enforce", "generic-oidc") == "personas"
    assert _idp_mode("blocked", "none") == _idp_mode("blocked", "entra") == "unsupported", (
        "undecided posture: cannot_verify, never signed-in personas"
    )
    assert _idp_mode("preserve", "custom") == _idp_mode("off", "none") == "off"
    # R39/R104: YOLO runs no auth fix laps -- an auth-gate violation is never a failed test there.
    assert _auth_violation_blocks({}) and _auth_violation_blocks({"code_gen_mode": "mission_critical"})
    assert not _auth_violation_blocks({"code_gen_mode": "yolo"})
    # Route screenshots / page probe / signed-in lighthouse use the widest-access persona's session.
    _ps2 = [{"slug": "no-role", "roles": []}, {"slug": "ada", "roles": ["Admin"]},
            {"slug": "bo", "roles": ["Admin", "Auditor"]}, {"slug": "cy", "roles": ["Clerk", "Auditor"]}]
    assert _widest_persona(_ps2)["slug"] == "bo", "most roles wins; the first on a tie"
    assert _signed_in_storage_state("apps/web", _ps2) == "apps/web/test-results/.auth/bo.json"
    assert _signed_in_storage_state("", _ps2[:1]) == "test-results/.auth/no-role.json"
    assert _signed_in_storage_state("", []) is None and _widest_persona([]) is None


def _demo_run_node_cleanup() -> None:
    """e2e_run_node's cleanup on a crash or a missing sandbox, and _finalize_run's order of effects."""
    import asyncio as _asyncio

    # Spec 2026-10-08 section 8: an exception between fake_idp.start and _finalize_run still stops
    # the IdP (try/finally) -- the platform's own kill by its pid file, since the agent sweep leaves
    # vscode's IdP running -- and releases the attempt's agent slot.
    class _RecordingProvider:
        """Stand-in provider that records every command and who ran it, and succeeds."""
        def __init__(self) -> None:
            """Starts with no commands recorded."""
            self.commands: list[str] = []
            self.runs_as: list[Any] = []

        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> Any:
            """Records the command and its runs_as and succeeds."""
            self.commands.append(command)
            self.runs_as.append(_kw.get("runs_as"))

            class _R:
                """The successful exec result."""
                ok, stdout, stderr, returncode = True, "", "", 0
            return _R()

    async def _dies_after_idp_start(_state: dict[str, Any], _config: Any, app_slot: contextlib.AsyncExitStack) -> dict[str, Any]:
        """Stub lap that boots an app, then raises between the IdP start and finalize."""
        await app_slot.enter_async_context(agent_sweep.agent_slot("t", "agent:app"))  # an app was booted
        raise RuntimeError("boom between fake_idp.start and _finalize_run")

    import sys as _sys

    _this = _sys.modules[__name__]
    _rec = _RecordingProvider()
    _cleanup: list[str] = []

    async def _sweep_seen(_p: Any, _t: str) -> None:
        """Stub sweep: records it in the cleanup order."""
        _cleanup.append("sweep")

    async def _mask_seen(_p: Any, _t: str) -> None:
        """Stub log masking: records it in the cleanup order."""
        _cleanup.append("mask")

    with patch.object(_this, "_e2e_run_attempt", _dies_after_idp_start), \
            patch.object(_this, "get_sandbox_provider", lambda: _rec), \
            patch.object(agent_sweep, "sweep", _sweep_seen), patch.object(_this, "_mask_collected_logs", _mask_seen), \
            patch.object(sandbox_registry, "get", lambda _t: object()):
        try:
            _asyncio.run(e2e_run_node({}, {"configurable": {"thread_id": "t"}}))
        except RuntimeError as exc:
            assert "boom" in str(exc), exc  # the attempt's own exception propagates unchanged
        else:
            raise AssertionError("the attempt's exception must propagate")
    assert len(_rec.commands) == 1 and fake_idp.PID_PATH in _rec.commands[0], _rec.commands
    assert "kill -TERM" in _rec.commands[0] and _rec.runs_as == ["platform"], (_rec.commands, _rec.runs_as)
    assert agent_sweep._gate("t").inflight == 0, "an attempt's exception releases its apps' slot"  # noqa: SLF001
    assert _cleanup == ["sweep", "mask"], "rule 2: the exception path sweeps, then masks the collected logs"
    # No sandbox -> nothing to stop, and the attempt's result passes through.
    async def _no_sandbox_result(_state: dict[str, Any], _config: Any, _slot: Any) -> dict[str, Any]:
        """Stub lap that failed without a sandbox."""
        return {"e2e": {"status": "failed"}}

    _rec2 = _RecordingProvider()
    with patch.object(_this, "_e2e_run_attempt", _no_sandbox_result), \
            patch.object(_this, "get_sandbox_provider", lambda: _rec2), \
            patch.object(sandbox_registry, "get", lambda _t: None):
        assert _asyncio.run(e2e_run_node({}, {"configurable": {"thread_id": "t"}})) == {"e2e": {"status": "failed"}}
    assert _rec2.commands == []
    # ...and a normal return (not an exception) does not sweep/mask a second time.
    _cleanup.clear()
    _rec3 = _RecordingProvider()
    with patch.object(_this, "_e2e_run_attempt", _no_sandbox_result), \
            patch.object(_this, "get_sandbox_provider", lambda: _rec3), \
            patch.object(agent_sweep, "sweep", _sweep_seen), patch.object(_this, "_mask_collected_logs", _mask_seen), \
            patch.object(sandbox_registry, "get", lambda _t: object()):
        _asyncio.run(e2e_run_node({}, {"configurable": {"thread_id": "t"}}))
    assert _cleanup == [], _cleanup

    # _finalize_run: every app process stopped, THEN the whole tree committed -- including what the
    # app's own toolchain rewrote in a tracked file while it ran -- and only THEN e2e stamped with that
    # commit. The start-of-attempt HEAD made metrics_compute's commit of the same rewrite read as
    # "the code changed after e2e" on every run (_e2e_current).
    _steps: list[str] = []
    _git = {"head": "start0", "dirty": True}  # the app rewrote a tracked file mid-run

    async def _fin_kill_pids(_p: Any, _t: str) -> None:  # the IdP's alone: every agent process goes by the sweep
        """Stub IdP stop: records it."""
        _steps.append("kill-pids")

    async def _fin_sweep(_p: Any, thread: str) -> None:
        """Stub sweep: checks no agent slot is held, then records it."""
        # The apps' slot is released before the blocking sweep, which would otherwise wait on it.
        assert not agent_sweep._HELD.get() and agent_sweep._gate(thread).inflight == 0  # noqa: SLF001
        _steps.append("sweep")

    async def _fin_ledger(_p: Any, _t: str, _entry: dict[str, Any]) -> None:
        """Stub ledger append: records it."""
        _steps.append("ledger")

    async def _fin_commit_all(_p: Any, _t: str, message: str) -> None:
        """Stub commit: records the message and moves the head."""
        _steps.append(f"commit-all:{message}")
        _git.update(head="post1", dirty=False)

    async def _fin_commit_fails(_p: Any, _t: str, _message: str) -> None:
        """Stub commit that fails on a stale index lock."""
        raise RuntimeError("git commit -A failed: index.lock exists")

    async def _fin_head(_p: Any, _t: str) -> str:
        """Stub head read: records it and returns the current head."""
        _steps.append("head")
        return _git["head"]

    def _finalize(e2e_state: dict[str, Any], commit_all: Any, sweep: Any = _fin_sweep) -> dict[str, Any]:
        """Runs _finalize_run on `e2e_state` with the IdP stop, sweep, ledger and git stubbed, inside an app
        slot; returns the finalized e2e state."""
        async def _with_app_running() -> dict[str, Any]:
            """Holds an app slot and finalizes the run inside it."""
            async with contextlib.AsyncExitStack() as app_slot:
                await app_slot.enter_async_context(agent_sweep.agent_slot("t-fin", "agent:app"))
                return await _finalize_run(_RecordingProvider(), "t-fin", e2e_state, app_slot)  # type: ignore[arg-type]

        with patch.object(_this, "_stop_fake_idp", _fin_kill_pids), \
                patch.object(agent_sweep, "sweep", sweep), \
                patch.object(repo_files, "append_ledger_entry", _fin_ledger), \
                patch.object(git_ops, "commit_all", commit_all), patch.object(git_ops, "head_commit", _fin_head):
            return _asyncio.run(_with_app_running())["e2e"]

    def _ran() -> dict[str, Any]:
        """A passed lap's e2e state with its browser outcomes."""
        return {"status": "passed", "attempt": 1, "commit": "start0",
                "browser_outcomes": {"run_id": "r1", "lap": 0, "commit": "start0", "outcomes": {"[US-0001.1] a": "pass"}}}

    _fin = _finalize(_ran(), _fin_commit_all)
    assert _steps == ["kill-pids", "sweep", "ledger", "commit-all:ai-dev-workflow: e2e run (passed)", "head"], _steps
    assert not _git["dirty"] and _fin["commit"] == "post1", _fin
    assert _fin["browser_outcomes"]["commit"] == "post1", "the Eval layer's outcomes carry the same stamp metrics_compute compares"
    # A failed commit keeps the start stamp: the gate then reads e2e stale -- fail closed, never a crash.
    _steps.clear()
    _git.update(head="moved9", dirty=True)
    _closed = _finalize(_ran(), _fin_commit_fails)
    assert _closed["commit"] == "start0" and _closed["browser_outcomes"]["commit"] == "start0", (_closed, _steps)
    # Final review, Minor 3: a teardown sweep that raises never crashes the node or changes the
    # verdict. The tree is still committed (durability), but e2e keeps the start stamp: an agent
    # process may still be writing, so the gate reads it stale -- fail closed.
    async def _fin_sweep_raises(_p: Any, thread: str) -> None:
        """Stub sweep that records itself, then fails its kill step."""
        _steps.append("sweep")
        raise RuntimeError(f"agent sweep: the kill step failed for thread_id={thread} (exit 1: sudo: boom)")

    _steps.clear()
    _git.update(head="start0", dirty=True)
    _unswept = _finalize(_ran(), _fin_commit_all, sweep=_fin_sweep_raises)
    assert _steps == ["kill-pids", "sweep", "ledger", "commit-all:ai-dev-workflow: e2e run (passed)"], _steps
    assert _unswept["status"] == "passed" and _unswept["commit"] == "start0", _unswept
    assert _unswept["browser_outcomes"]["commit"] == "start0", _unswept


def _demo_failure_record() -> None:
    """A failed attempt is recorded only while the sandbox is alive and verifiable."""
    import asyncio as _asyncio

    # e2e_escalate always goes on into metrics_compute (the final measurement): it keeps a live
    # sandbox even for cannot_verify (an unsupported sign-in kind, a fake IdP that never booted) and
    # tears one down only when there is none.
    kept: list[bool] = []

    async def _record_failure(_t: str, _r: Any, *, payload: dict[str, Any], keep_sandbox: bool, **_k: Any) -> dict[str, Any]:
        """Stub for recording the run failure: records whether the sandbox is kept."""
        kept.append(keep_sandbox)
        return payload

    for alive, cannot_verify in ((True, True), (False, True), (True, False)):
        with patch.object(run_failure, "record_run_failure_and_reset", _record_failure), \
                patch.object(sandbox_registry, "get", lambda _t, alive=alive: object() if alive else None):
            out = _asyncio.run(e2e_escalate_node({"run_id": "r1", "e2e": {"cannot_verify": cannot_verify}}, {"configurable": {"thread_id": "t"}}))
        assert out["run_failure"]["type"] == ("cannot_verify" if cannot_verify else "e2e_cap_exceeded"), out
    assert kept == [True, False, True], kept


_DEMO_PAIR = [
    {"name": "web", "path": "apps/web", "likely_class": "web", "runtime": "node", "framework": "next", "start_command": "npm run dev"},
    {"name": "Api", "path": "apps/api", "likely_class": "api", "runtime": "dotnet", "framework": "aspnet",
     "source": "apps/api/Api.csproj", "start_command": "dotnet run"},
]


def _demo_start_file_attempt(drafted: dict[str, Any]) -> None:
    """The attempt's start file: the repository's; a draft when it has none; none (with why) when it cannot be
    used; and the app the suite drives in each case."""
    import asyncio
    from unittest.mock import AsyncMock, patch

    from appscan import app as appscan_app

    state = {"stages": {"tech-stack": {"approved_content": {"catalog_stack": "nextjs-dotnet"}}}}

    async def names(_p: Any, _t: str) -> list[str]:
        """The backend names the UI reads."""
        return ["API_BASE_URL"]

    cases = (((appscan_app._example(), ""), appscan_app._example(), ""), ((None, "absent"), drafted, ""),
             ((None, "appscan.json: processes.web: x"), None, "the start file appscan.json cannot be used: appscan.json: processes.web: x"))
    for read, want, why in cases:
        async def fake_read(_p: Any, _t: str, read: Any = read) -> Any:
            """The read this case gives."""
            return read
        e2e: dict[str, Any] = {"app_candidates": _DEMO_PAIR}
        with patch.object(start_file, "read", fake_read), patch(f"{__name__}._api_env_names", names), \
                patch.object(start_file, "sample", lambda stack: None), patch.object(start_file, "person_authored", AsyncMock(return_value=True)):
            got = asyncio.run(_attempt_start_file(None, "t", state, e2e))
        assert got == (want, why) and e2e["start_file_drafted"] == (read[1] == "absent"), (got, e2e)
    web = drafted["processes"]["web"]
    dev_only = {**drafted, "processes": {**drafted["processes"], "web": {**web, "build": {}, "start": {"dev": web["start"]["dev"], "prod": web["start"]["dev"]}}}}

    async def read_dev_only(_p: Any, _t: str) -> Any:
        """A repository file whose Next app boots its dev server for production."""
        return dev_only, ""
    with patch.object(start_file, "read", read_dev_only), patch.object(start_file, "person_authored", AsyncMock(return_value=False)):
        got = asyncio.run(_attempt_start_file(None, "t", state, {"app_candidates": _DEMO_PAIR}))
    assert got[0] is None and "web must start the way the app in apps/web ships" in got[1], got
    with patch.object(start_file, "read", read_dev_only), patch.object(start_file, "person_authored", AsyncMock(return_value=True)):
        got = asyncio.run(_attempt_start_file(None, "t", state, {"app_candidates": _DEMO_PAIR}))
    assert got == (dev_only, ""), "a file a person committed is theirs"
    assert _attempt_apps({"app_candidates": _DEMO_PAIR}, None, "bad") == ([], None), "a file that cannot be used starts nothing"
    assert _attempt_apps({"app_candidates": _DEMO_PAIR}, drafted, "")[1] == {"name": "web", "path": "apps/web", "likely_class": "web"}
    assert _attempt_apps({"app_candidates": _DEMO_PAIR}, None, "")[1]["path"] == "apps/web", "no file: the candidates"


def _demo_start_file_plan(drafted: dict[str, Any]) -> None:
    """The production plan from the start file: builds and starts with the production switches last, the
    primary and tiers marked, a static SPA booted as development; the record and the scan rows keep the tier."""
    plan = _start_file_plan(drafted, {"api": 3101, "web": 3100})
    api, web = plan
    assert (api["candidate"]["name"], web["candidate"]["name"]) == ("api", "web") and web["primary"] and not api["primary"]
    switches = f"{_PROD_BOOT_ENV} NODE_ENV=production"
    assert api["tier"] == "api" and web["tier"] == "ui" and api["boot"] == web["boot"] == "production" and api["env"] == switches
    assert api["build"].startswith(f"env {switches} sh -c ") and api["build"].endswith(" > agent-work/e2e-prod-1.log 2>&1")
    assert web["start"].index("export NODE_ENV=production") > web["start"].index("export API_BASE_URL="), "set last"
    inner = shlex.split(api["build"])[len(switches.split()) + 3]
    assert inner.startswith(f"rm -rf {PROD_OUT_ROOT}/api && (cd apps/api && export WEB_ORIGIN=http://localhost:3100"), inner
    assert inner.index("ASPNETCORE_URLS=http://127.0.0.1:3101") < inner.index("ASPNETCORE_ENVIRONMENT=Production") < inner.index("dotnet publish"), inner
    assert api["start"].endswith(f"&& cd {PROD_OUT_ROOT}/api && dotnet Api.dll") and "export DOTNET_ENVIRONMENT=Production" in api["start"]
    procs = drafted["processes"]
    assert web["file_commands"].startswith(f"web: start `{procs['web']['start']['prod']}`"), web["file_commands"]
    assert api["file_commands"] == f"api: start `{procs['api']['start']['prod']}`, build `{procs['api']['build']['prod']}`", api
    assert web["start"].endswith("&& npx next start -p 3100") and "export API_BASE_URL=http://127.0.0.1:3101" in web["start"]
    spa = start_file.draft([{"path": ".", "likely_class": "web", "framework": "angular", "start_command": "npm start"}], [])
    assert spa is not None
    (only,) = _start_file_plan(spa, {"web": 3100})
    assert only["boot"] == "development" and only["build"] is None and only["env"] == _DEBUG_BOOT_ENV, only
    assert only["start"].endswith("&& npm start") and "ASPNETCORE_ENVIRONMENT=Development" in only["start"], only
    _demo_start_file_served(drafted)
    _demo_start_file_targets(plan)


def _demo_start_file_served(drafted: dict[str, Any]) -> None:
    """prod_via: the API serves the built web app in production. The web's entry boots nothing, takes the API's port
    and log, stays the primary ui tier, and is only waited for; its fix item says who serves it."""
    import asyncio
    from unittest.mock import patch

    web = {k: v for k, v in drafted["processes"]["web"].items() if k != "build"}
    served = {**drafted, "processes": {**drafted["processes"], "web": {
        **web, "start": {"dev": web["start"]["dev"]}, "prod_via": "api"}}}
    api, page = _start_file_plan(served, {"api": 3101, "web": 3100})
    assert (page["start"], page["build"], page["via"], page["port"], page["log"], page["boot"], page["tier"]) == (
        None, None, "api", 3101, api["log"], "production", "ui") and page["primary"], page
    assert page["file_commands"] == "web: served by `api` in production (prod_via)", page
    booted: list[str] = []
    waited: list[int] = []

    async def boot(_p: Any, _t: str, start: str, *_a: Any, **_k: Any) -> None:
        booted.append(start)

    async def ready(_p: Any, _t: str, port: int, ready: Any = None) -> bool:
        waited.append(port)
        return True
    with patch(f"{__name__}._boot_process", boot), patch(f"{__name__}._wait_ready", ready):
        assert asyncio.run(_boot_production_tiers(None, "t", {}, {}, [api, page]))  # type: ignore[arg-type]
    assert booted == [api["start"]] and waited == [3101, 3101], "the served tier boots nothing; its server answers for it"


def _demo_start_file_targets(plan: list[dict[str, Any]]) -> None:
    """The start file's production boot record and scan targets: the file's tier wins, the framework is discovery's."""
    record = _production_boot_record(plan, {})
    assert [t["tier"] for t in record["tiers"]] == ["api", "ui"] and record["tiers"][1]["path"] == "apps/web"
    # A production sign-in or route failure on the file's boot names its commands and may change the file (5H check 3:
    # a person's stub start.prod was frozen, and two fix laps could only work around it).
    item = _start_file_item(record["tiers"])
    assert item["kind"] == BOOT_FAILURE and start_file.PATH in item["note"] and plan[1]["file_commands"] in item["note"], item
    assert _start_file_item([{"path": "apps/web", "port": 3100, "boot": "production", "log": "x"}]) == {}, "a recipe boot: nothing"
    stub = {"prod_boot": record, "failed_tests": []}
    missing = [{"origin": "http://127.0.0.1:3101", "tier": "api", "path": "/api/notes", "verdict": "missing", "status": 404}]
    asyncio.run(_record_prod_route_failures(None, "t", stub, [], missing))
    (entry,) = stub["failed_tests"]
    assert entry["kind"] == BOOT_FAILURE and entry["error"].startswith(item["note"] + "\n") and "/api/notes" in entry["error"], entry
    assert boot_failure(stub["failed_tests"]), "the fix lap may change the start file"
    rows = _prod_scan_target_rows([{"path": ".", "port": 1, "tier": "api"}], {".": "web"}, {}, "c=1", "b")
    assert rows[0]["tier"] == "api" and rows[0]["credential"] == {"kind": "bearer", "header_value": "b"}, "the file's tier wins"
    # The framework (appscan's Next.js ZAP filters) comes from discovery by path, even for a file's "./apps/web/".
    found = [{"path": "apps/web", "framework": ""}, {"path": "apps/web/", "framework": "next"}, {"path": "apps/api", "framework": "aspnet"}]
    classes, frameworks = _candidate_maps({"app_candidates": found})
    rows = _prod_scan_target_rows([{**t, "path": f"./{t['path']}/"} for t in record["tiers"]], classes, frameworks, "", None)
    assert [r["framework"] for r in rows] == ["aspnet", "next"], rows


class _DemoFileBoot:
    """The development boot from a start file with the processes on `dead` ports never answering: records each
    boot (command, log, name) and each start-file write."""

    def __init__(self, dead: set[int]) -> None:
        """No boots or writes yet; ports 3101, 3102, ... for the processes besides the primary."""
        self.dead, self.booted, self.written = dead, [], []
        self.ports = iter(range(3101, 3110))

    async def pick(self, _p: Any, _t: str, _want: int, _reserved: Any = None) -> int:
        """The next free port."""
        return next(self.ports)

    async def proc(self, _p: Any, _t: str, command: str, log: str, name: str, env: str = _DEBUG_BOOT_ENV) -> None:
        """A boot, recorded."""
        self.booted.append((command, log, name))

    async def ready(self, _p: Any, _t: str, port: int, timeout_seconds: Any = None, ready: Any = None) -> bool:
        """Readiness at the step's own URL: every port but a dead one answers."""
        assert ready["url"] == f"http://127.0.0.1:{port}/", ready
        return port not in self.dead

    async def failure(self, _p: Any, _t: str, e2e: dict[str, Any], **kw: Any) -> None:
        """The primary's readiness failure, as _record_app_boot_failure records it."""
        e2e["failed_tests"] = [{"title": "app readiness", "error": f"port {kw['port']}"}]

    async def write(self, _p: Any, _t: str, app: Any, message: str) -> None:
        """A start-file write, recorded."""
        self.written.append(message)

    def run(self, drafted: dict[str, Any], draft_flag: bool) -> tuple[Any, dict[str, Any]]:
        """(the plan or None, e2e) of one boot."""
        import asyncio
        from unittest.mock import patch

        async def tail(*_a: Any) -> str:
            """A log tail."""
            return "boom"

        e2e = {"start_file_drafted": draft_flag}
        with patch(f"{__name__}._pick_free_port", self.pick), patch(f"{__name__}._boot_process", self.proc), \
                patch(f"{__name__}._wait_ready", self.ready), patch(f"{__name__}._boot_log_tail", tail), \
                patch(f"{__name__}._record_app_boot_failure", self.failure), patch.object(start_file, "write", self.write):
            got = asyncio.run(_boot_from_start_file(None, "t", e2e, drafted, port=3100, reserved_ports=set(), sess_row=None))
        return got, e2e


def _demo_start_file_dev_boot(drafted: dict[str, Any]) -> None:
    """The development boot from the start file: the api on its own port before the web on the chosen one, each
    with the debug switches last; a draft written only once everything answered; a dead process named."""
    box = _DemoFileBoot(set())
    got, e2e = box.run(drafted, True)
    assert got == _start_file_plan(drafted, {"web": 3100, "api": 3101}) and e2e["service_urls"] == ["http://127.0.0.1:3101"], e2e
    assert [(log, name) for _c, log, name in box.booted] == [("agent-work/e2e-service-1.log", "e2e-service-1"),
                                                             (workflow_config.E2E_APP_LOG_PATH, "e2e-app")], box.booted
    switches = " && ".join(f"export {pair}" for pair in _DEBUG_BOOT_ENV.split())
    assert box.booted[0][0] == ("cd apps/api && export WEB_ORIGIN=http://localhost:3100 && export ASPNETCORE_URLS=http://127.0.0.1:3101 "
                                f"&& {switches} && dotnet run"), box.booted[0][0]
    assert box.written == ["ai-dev-workflow: start file (drafted)"], "a draft is written once everything answered"
    own = _DemoFileBoot(set())
    own.run(drafted, False)
    assert own.written == [], "the repository's own file is never rewritten"
    dead_api = _DemoFileBoot({3101})
    got, e2e = dead_api.run(drafted, True)
    assert got is None and len(dead_api.booted) == 1 and dead_api.written == [], "a dead api stops the boot before the web"
    assert e2e["failed_tests"][0]["title"] == "api readiness" and "boom" in e2e["failed_tests"][0]["error"], e2e
    dead_web = _DemoFileBoot({3100})
    got, e2e = dead_web.run(drafted, True)
    assert got is None and e2e["failed_tests"] == [{"title": "app readiness", "error": "port 3100"}] and dead_web.written == []


def _demo_wait_ready_path() -> None:
    """Readiness: any HTTP answer at the root with no declared readiness; the declared path and status otherwise,
    always on localhost."""
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import patch

    class _Curl:
        """Answers every readiness probe with `code`, recording the command."""

        def __init__(self, code: str) -> None:
            """No probes yet."""
            self.code, self.commands = code, []

        async def exec_in_sandbox(self, _t: str, command: str, **_kw: Any) -> Any:
            """The probe's answer."""
            self.commands.append(command)
            return SimpleNamespace(stdout=self.code)

    healthz = {"url": "http://127.0.0.1:3100/healthz", "status": 200}
    with patch.object(workflow_config, "E2E_APP_READY_TIMEOUT_SECONDS", 3):  # one probe each (one 3 s wait on a miss)
        probe = _Curl("404")
        assert asyncio.run(_wait_ready(probe, "t", 3100)) and "http://localhost:3100 " in probe.commands[0], "any answer, no path"
        probe = _Curl("404")
        assert not asyncio.run(_wait_ready(probe, "t", 3100, ready=healthz))
        assert "http://localhost:3100/healthz " in probe.commands[0], probe.commands
        assert asyncio.run(_wait_ready(_Curl("200"), "t", 3100, ready=healthz))


def _demo_start_file_boot() -> None:
    """appscan Step 5: the attempt's start file, the development boot and the production plan from it, and
    readiness by path and status."""
    drafted = start_file.draft(_DEMO_PAIR, ["API_BASE_URL"])
    assert drafted is not None
    _demo_start_file_attempt(drafted)
    _demo_start_file_plan(drafted)
    _demo_start_file_dev_boot(drafted)
    _demo_wait_ready_path()
    assert boot_failure([{"title": "suite > test"}, {"title": "api readiness", "kind": BOOT_FAILURE}])
    assert not boot_failure([{"title": "app readiness"}, {"title": "app startup"}]), "a test's title grants nothing"
    assert not boot_failure([{"title": "US-0001-1 signs in"}, {"title": PROD_ROUTES_FAILED}]) and not boot_failure(None)
    marked: dict[str, Any] = {}
    _prod_boot_failed(marked, {}, "e")  # type: ignore[arg-type]
    _prod_boot_failed(marked, {}, "e", title="production build (platform)")  # type: ignore[arg-type]
    assert [f.get("kind") for f in marked["failed_tests"]] == [BOOT_FAILURE, None], marked
    import inspect
    fix_src = inspect.getsource(e2e_fix_node)
    assert 'start_file=boot_failure(e2e.get("failed_tests"))' in fix_src, "the e2e fixer may change the start file only after a boot failure"
    print("e2e_nodes start-file boot self-check: ok")


def _demo() -> None:
    """Self-check of the e2e stage: runs every case group, from the gate check and the run attempt's wiring
    through the boots, probes and scans to the run node's cleanup and the failure record."""
    _demo_gate_check_rechecks_startability()
    _demo_gate_check_api_only()
    _demo_run_attempt_wiring()
    _demo_agent_boot()
    _demo_production_boot()
    _demo_start_file_boot()
    _demo_ui_probe()
    _demo_app_scan()
    _demo_app_logs_masked()
    _demo_idp_stop()
    _demo_build_output_and_launch_prompt()
    _demo_api_env_and_report_parsing()
    _demo_screens_and_wireframes()
    _demo_routing()
    _demo_launch_ports_and_preflight()
    _demo_screenshot_copy_script()
    _demo_proven_launch_cache()
    _demo_diff_and_suite_command()
    _demo_sign_in_rules()
    _demo_per_persona_audits()
    _demo_run_node_cleanup()
    _demo_failure_record()
    print("e2e_nodes self-check: ok")


if __name__ == "__main__":
    _demo()
