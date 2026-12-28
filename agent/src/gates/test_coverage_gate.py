"""P6's coverage gate: enforces a 95% line+branch coverage threshold purely in Python (not the
underlying tool's own pass/fail), so every stack produces identical semantics, and validates that
any coverage-exclusion config wasn't broadened to dodge the threshold (the anti-gaming check --
P6 has full write access, and coverage gates are notoriously gameable).

Two acquisition paths, one trust model:

1. CONTRACT REPLAY (preferred, polyglot-safe): the minimal-code-to-green draft -- which has the
   context to debug each stack's coverage plumbing -- records working command(s) in
   `.ai-dev-workflow/coverage-commands.json`, each naming the standard-format artifact it emits.
   This gate NEVER trusts the model's own run or any number it reports: it deletes each artifact,
   re-executes each recorded command itself, parses the regenerated artifacts (Cobertura XML or
   istanbul json-summary -- nothing else), and merges counts across entries line-weighted. The
   model owns the HOW; the number is always machine-derived from a replay. The contract counts
   only if EVERY entry exits 0 and leaves a fresh, parseable artifact at its declared path
   (coverage_parsing.judge_entry): one broken entry fails the measurement, naming it, and is never
   silently dropped from the merge or persisted.
2. Legacy single-stack fallback when no contract exists (dotnet coverlet / image-baked vitest).

Pragmatic simplification, stated honestly (same spirit as ac_coverage_gate.py): parses the
tools' own summary output rather than walking every uncovered line -- enough to enforce the
threshold and name the exclusion-gaming problem, not a full per-line coverage report.
"""

from __future__ import annotations

import dataclasses
import hashlib
import contextlib
import json
import logging
import math
import posixpath
import re
import shlex
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Any

from codescan.design_static_checks import MIN_VIEWPORT_PX
from pydantic import BaseModel, Field

from .. import ac_eval, app_config, config, config_inventory, repo_files, stack_runner, tech_stack_signals, workflow_persistence
from ..repo_files import validate_repo_relative_path
from ..sandbox.provider import ExecResult, SandboxProvider
from ..schemas import StageReport
from ..text_truncate import truncate_middle
from ..tree_build_lock import LOCK_WAIT_EXCEEDED_EXIT, NEVER_FINISHED_EXITS, with_tree_build_lock
from ..route_model import is_plumbing
from .checks import Check, CheckLog
from .coverage_parsing import (
    MIN_COVERAGE_PERCENT,
    CoverageContractEntry,
    CoverageGap,
    _Counts,
    _load_coverage_contract,
    _parse_cobertura_counts,
    _parse_istanbul_counts,
    fixable,
    judge_entry,
    merge_counts,
)
from .otel_signal_checks import frameworks_missing_otel, otel_signals
from .write_scope_checks import _is_application_source

if TYPE_CHECKING:
    from ..graph import VerificationResult

logger = logging.getLogger(__name__)

# The only strings `measure_coverage` may return as its "reason" -- this value ends up in
# repo_scan's `metrics.coverage.reason`, which IS hashed into ScanReport.content_hash (see
# repo_scan.py's determinism guarantee: "an unchanged repo hashes identically"). Raw subprocess
# stdout/stderr is NOT stable across runs (timestamps, temp paths, elapsed times) even when the
# repo itself hasn't changed -- it must never reach this variable. Verbose detail goes to the
# logger (and, for contract replay, the unhashed per-entry `entry_reports`) instead.
REASON_TIMEOUT = "timeout"
REASON_RUNNER_ERROR = "runner_error"
REASON_PARSE_ERROR = "parse_error"
REASON_CONTRACT_REPLAY_FAILED = "contract_replay_failed"
REASON_NO_TOOLING_MAPPING = "no_tooling_mapping"
# A contract command waited past AIDW_TREE_BUILD_LOCK_WAIT_SECONDS for another platform build and
# never ran: an infra failure, never the contract's (not `fixable`, never re-discovered around).
REASON_TREE_LOCK_WAIT = "tree_lock_wait"
STABLE_REASON_CODES = frozenset(
    {REASON_TIMEOUT, REASON_RUNNER_ERROR, REASON_PARSE_ERROR, REASON_CONTRACT_REPLAY_FAILED, REASON_NO_TOOLING_MAPPING,
     REASON_TREE_LOCK_WAIT}
)



def _entry_dict(entry: "CoverageEntry | CoverageContractEntry") -> dict[str, Any]:
    """`entries` is either pydantic `CoverageEntry` (from a fresh LLM discovery) or the plain
    dataclass `CoverageContractEntry` (from `_load_coverage_contract`, shared with the sandbox-side
    Stop hook) -- both shapes must serialize to the same dict for the persisted contract file and
    the ledger, so callers use this instead of `.model_dump()` directly."""
    return entry.model_dump() if isinstance(entry, BaseModel) else dataclasses.asdict(entry)


class CoverageEntry(BaseModel):
    """One test root that was actually run with coverage."""

    root: str = Field(default="", description='Repo-relative directory you ran in ("" for repo root).')
    command: str = Field(description="Exactly the command you ran there.")
    artifact: str = Field(description="Repo-relative path to the coverage report the run produced.")
    format: str = Field(description='Either "cobertura" or "istanbul-json-summary".')


class CoverageRunReport(StageReport):
    """What the coverage-run agent must report (prompts/coverage_run.md)."""

    entries: list[CoverageEntry] = Field(default_factory=list)


# _SOURCE_EXTENSIONS/_CONFIG_FILE_RE/_is_application_source moved to write_scope_checks.py
# (2026-10-14, imported above) so the wireframe-testid Stop hook counts application source with
# this gate's own rule.


# A declared UI framework's unmistakable source signature. Observed live (nextjs-dotnet): the run
# finished with ok=true and every stage approved, having built ONLY the .NET API -- apps/ held just
# api and api.Tests, and not one .ts/.tsx file was tracked. Coverage was 98.9% because the C# it
# did write was well tested, so no existing gate had any reason to object. Stack fidelity has to be
# checked on its own; a coverage number says nothing about whether the declared app was built.
_FRONTEND_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    # Checked longest-marker-first so "next"/"nuxt" win before a bare "react" also matches.
    ("blazor", (".razor",)),
    ("angular", (".component.ts",)),
    ("svelte", (".svelte",)),
    ("nuxt", (".vue",)),
    ("vue", (".vue",)),
    ("next", (".tsx", ".jsx")),
    ("react", (".tsx", ".jsx")),
    ("flutter", (".dart",)),
    ("swiftui", (".swift",)),
)


def missing_declared_frontend(frameworks: list[str], source_files: list[str]) -> str | None:
    """The declared UI framework whose source signature is absent from the tree, or None.

    Pure function of (declared frameworks, delivered files) so it is directly testable -- see this
    module's self-check.
    """
    lowered_paths = [path.lower() for path in source_files]
    for framework in frameworks:
        name = str(framework).lower()
        for marker, suffixes in _FRONTEND_SIGNATURES:
            if marker not in name:
                continue
            if not any(path.endswith(suffixes) for path in lowered_paths):
                return str(framework)
            break  # this framework is satisfied; don't let a later marker re-judge it
    return None


# The npm package a declared JS/TS framework must actually depend on. A source-file signature
# alone proved gameable: told to build a Next.js frontend, a run created apps/web/src/app/page.tsx
# plus a package.json whose every script was `node -e "console.log('web build placeholder')"` and
# no dependencies at all. That satisfies "a .tsx file exists" while installing no framework and
# building nothing, so the declared frontend still did not exist in any real sense.
_FRONTEND_NPM_PACKAGES: tuple[tuple[str, str], ...] = (
    ("angular", "@angular/core"),
    ("svelte", "svelte"),
    ("nuxt", "nuxt"),
    ("vue", "vue"),
    ("next", "next"),
    ("react", "react"),
)


# A declared backend framework and the evidence that it is a RUNNING SERVICE rather than a library.
# Observed live (nextjs-dotnet): the run declared "ASP.NET Core Web API", shipped apps/api as a plain
# `Microsoft.NET.Sdk` class library with no Program.cs and no endpoints, and passed every gate --
# 98.9% coverage on C# that the running app never called, next to a Next.js frontend keeping its
# state in localStorage. Two disconnected halves, neither of them the approved app.
_BACKEND_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("asp.net", ("Microsoft.NET.Sdk.Web", "Microsoft.AspNetCore.App", "WebApplication", "WebHost")),
    ("aspnet", ("Microsoft.NET.Sdk.Web", "Microsoft.AspNetCore.App", "WebApplication", "WebHost")),
    ("fastapi", ("FastAPI(",)),
    ("flask", ("Flask(",)),
    ("django", ("WSGI_APPLICATION", "ASGI_APPLICATION", "urlpatterns")),
    ("express", ("express(",)),
    ("nest", ("NestFactory",)),
)

# HTTP calls a frontend makes to reach its backend. localStorage-only persistence is the specific
# false-pass this exists to catch, so browser-storage APIs are deliberately NOT in this list.
_HTTP_CALL_MARKERS = ("fetch(", "axios", "httpclient", "$fetch", "xmlhttprequest", "useswr", "usequery(")

def missing_otel_instrumentation(frameworks: list[str], project_texts: dict[str, str]) -> str | None:
    """Every declared, actually-hosted framework (backend OR frontend) with no OpenTelemetry signal
    anywhere in its project/entry files, comma-joined, or None. All of them, not the first: a lap
    that fixes the one named must not learn of the next only on the following lap (observed live:
    "Next.js 16" on lap 1, then "React 19" on lap 2, and the stage's 2-lap budget was gone).

    Fails OPEN (returns None) when there is nothing to read -- only positive evidence of absence
    counts, same discipline as missing_hosted_backend. Deliberately permissive (one substring match
    anywhere in the sampled files passes): this checks that instrumentation was attempted at all,
    not that it is complete or correct -- a semantic/AST-level instrumentation-quality check is a
    different, heavier gate this is not trying to be.
    """
    return ", ".join(frameworks_missing_otel(frameworks, project_texts)) or None


def _host_marker_needles(frameworks: list[str]) -> list[str]:
    """The _BACKEND_MARKERS needles for each declared backend framework (first matching row, the
    same rule missing_hosted_backend applies). Pure."""
    needles: set[str] = set()
    for framework in frameworks:
        name = str(framework).lower()
        for marker, row_needles in _BACKEND_MARKERS:
            if marker in name:
                needles.update(row_needles)
                break
    return sorted(needles)


def missing_hosted_backend(frameworks: list[str], project_texts: dict[str, str]) -> str | None:
    """A declared backend framework with no evidence of an actual HTTP host, or None.

    `project_texts` maps a repo-relative path to its contents (project files and entry points).
    Fails OPEN when no backend framework is declared or nothing could be read: only positive
    evidence that the declared service is not hosted counts against the stage.
    """
    if not project_texts:
        return None
    blob = "\n".join(project_texts.values())
    for framework in frameworks:
        name = str(framework).lower()
        for marker, needles in _BACKEND_MARKERS:
            if marker not in name:
                continue
            if not any(needle.lower() in blob.lower() for needle in needles):
                return str(framework)
            break
    return None


def frontend_only_uses_local_storage(frontend_texts: dict[str, str]) -> bool:
    """True when the frontend persists state but never calls a backend over HTTP.

    Only meaningful when a backend was declared -- the caller checks that. A single-tier app that
    legitimately has no backend must never reach this.
    """
    if not frontend_texts:
        return False
    blob = "\n".join(frontend_texts.values()).lower()
    if any(marker in blob for marker in _HTTP_CALL_MARKERS):
        return False
    return "localstorage" in blob or "sessionstorage" in blob or "indexeddb" in blob


# An outbound call LEAVING this process: an absolute URL, or a base URL read from config/env. A
# same-origin relative path ("/api/counter") is deliberately NOT here -- that is the thing being
# detected, not evidence against it.
_OUTBOUND_CALL_MARKERS = (
    "http://",
    "https://",
    "process.env",
    "api_base",
    "apibase",
    "baseurl",
    "base_url",
    "backend",
    "upstream",
)


# A local import a route handler names: relative, or the `@/` / `~/` source alias.
_LOCAL_IMPORT = re.compile(r"""(?:\bfrom|\bimport|\brequire\()\s*\(?\s*["'](\.{1,2}/[^"']+|[@~]/[^"']+)["']""")
_MODULE_TAIL = re.compile(r"(?:/index)?\.(?:[cm]?[jt]sx?)$")


def _calls_out(text: str, *, needs_http_call: bool = False) -> bool:
    """`text` names an outbound target (_OUTBOUND_CALL_MARKERS); with needs_http_call, it also makes an HTTP
    call (a helper module that only reads `process.env` for a database is no proxy). Pure."""
    lowered = text.lower()
    return any(m in lowered for m in _OUTBOUND_CALL_MARKERS) and (
        not needs_http_call or any(m in lowered for m in _HTTP_CALL_MARKERS))


def _imported_texts(path: str, text: str, modules: dict[str, str]) -> list[str]:
    """The texts of the modules `path` imports by a relative or `@/`/`~/` specifier, found among `modules`.
    An alias resolves under the handler's package (the folder holding its app/ or pages/ tree), with or
    without src/. Pure."""
    by_stem = {_MODULE_TAIL.sub("", p): t for p, t in modules.items()}
    package = re.match(r"(.*?/)?(?:src/)?(?:app|pages)/", path)
    root = (package.group(1) or "") if package else ""
    found: list[str] = []
    for spec in _LOCAL_IMPORT.findall(text):
        stem = _MODULE_TAIL.sub("", spec)
        candidates = ([posixpath.normpath(posixpath.join(posixpath.dirname(path), stem))] if stem.startswith(".")
                      else [f"{root}src/{stem[2:]}", f"{root}{stem[2:]}"])
        found += [by_stem[c] for c in candidates if c in by_stem]
    return found


def frontend_reimplements_backend(route_handler_texts: dict[str, str], modules: dict[str, str] | None = None) -> list[str]:
    """Frontend-owned API routes that implement state themselves instead of calling the backend.

    Returns the offending paths (empty when fine). Only meaningful when a separate hosted backend
    was declared -- the caller checks that.

    This exists because `frontend_only_uses_local_storage` was evaded by a real run in a way that
    looks compliant from every angle it measured: the app declared a .NET API, actually built it
    (`apps/api/Program.cs`, `CounterStore.cs`), and the frontend really did make an HTTP call --
    `fetch('/api/counter')`. But that path is a Next.js route handler in the SAME project, backed by
    an in-process module store, so the .NET service was never contacted by anything. Every existing
    check passed: a backend framework was declared and hosted, the frontend had a real dependency,
    and an HTTP-call marker was present, so the localStorage rule short-circuited to "fine".

    The distinguishing signal is deliberately narrow, to keep a legitimate BFF/proxy layer passing:
    a route handler that forwards to the backend contains an OUTBOUND call (an absolute URL, or a
    base URL from `process.env`). One that contains no outbound call at all is not a proxy -- it is
    a second implementation of the same state. A handler that forwards through a helper it imports
    (`callApi` in `@/lib/api`, which fetches `${process.env.API_BASE_URL}${path}`) is a proxy too: a
    module among `modules` it imports that makes an HTTP call to an outbound target counts (one level;
    4I and 5H's ticket 2 failed a real proxy for want of it).
    """
    offenders: list[str] = []
    for path, contents in (route_handler_texts or {}).items():
        if _calls_out(contents):
            continue  # forwards somewhere -- a proxy/BFF, which is a legitimate design
        # ponytail: one import level; a helper behind a helper is not followed
        if any(_calls_out(t, needs_http_call=True) for t in _imported_texts(path, contents, modules or {})):
            continue
        offenders.append(path)
    return sorted(offenders)


def missing_frontend_dependency(frameworks: list[str], package_json: str | None) -> str | None:
    """A declared JS/TS framework absent from package.json's dependencies, or None.

    Fails OPEN (returns None) when there is no package.json to read: only positive evidence that
    the manifest omits the framework counts against the stage.
    """
    if package_json is None:
        return None
    try:
        manifest = json.loads(package_json)
    except json.JSONDecodeError:
        return None
    declared = {
        *(manifest.get("dependencies") or {}),
        *(manifest.get("devDependencies") or {}),
    }
    for framework in frameworks:
        name = str(framework).lower()
        for marker, package in _FRONTEND_NPM_PACKAGES:
            if marker not in name:
                continue
            if package not in declared:
                return str(framework)
            break
    return None


# Frameworks from the repo's own tech-stack record; empty when unreadable (fail open). A module global
# (not a direct tech_stack_signals call) so this module's self-check can patch it per fixture.
_declared_frameworks = tech_stack_signals.declared_frameworks


def _route_url(path: str) -> str:
    """The URL path a framework route-handler file serves (`apps/web/src/app/api/auth/[...nextauth]/
    route.ts` -> `/api/auth/[...nextauth]`, `pages/api/notes.ts` -> `/api/notes`). Pure."""
    match = re.search(r"(?:^|/)(?:src/)?(?:app|pages)(/.*)$", path)
    url = match.group(1) if match else "/" + path
    url = re.sub(r"/route\.[jt]sx?$", "", url)
    return re.sub(r"\.[jt]sx?$", "", url) or "/"


async def _read_backend_texts(
    provider: SandboxProvider, thread_id: str, source_files: list[str], frameworks: Any,
) -> dict[str, str]:
    """Project/entry files that would carry the evidence of a real HTTP host. A framework's host is
    often built OUTSIDE the entry-point-named file -- observed live 2026-10-05: an Express app made in
    apps/api/src/app.ts, only listen()ed in index.ts, so the marker was never read and a hosted backend
    was reported unhosted. Whichever of the app's own non-test source files carry a declared
    backend's host marker are read first, any name."""
    from ..repo_scan import is_non_application_path as _non_app

    backend_paths = [
        path for path in source_files
        if path.endswith((".csproj", "Program.cs", "Startup.cs", "main.py", "app.py", "server.js", "server.ts", "index.js", "index.ts", "main.ts"))
        and not _non_app(path)
    ]
    project_files = await provider.exec_in_sandbox(
        thread_id, "git ls-files '*.csproj' && git ls-files --others --exclude-standard '*.csproj'", runs_as="platform",
    )
    backend_paths += [line.strip() for line in (project_files.stdout or "").splitlines() if line.strip()]
    host_paths: list[str] = []
    needles = _host_marker_needles(frameworks)
    if needles:
        hits = await provider.exec_in_sandbox(
            thread_id, "git grep -l -I --untracked -F " + " ".join(f"-e {shlex.quote(n)}" for n in needles),
            runs_as="platform",  # platform git, pinned git dir: its matches are data, never followed
        )
        app_sources = set(source_files)
        host_paths = sorted(
            line.strip() for line in (hits.stdout or "").splitlines()
            if line.strip() in app_sources and not _non_app(line.strip())
        )
    texts: dict[str, str] = {}
    for path in list(dict.fromkeys(host_paths + sorted(set(backend_paths))))[:config.TEST_COVERAGE_BACKEND_FILES_MAX]:
        content = await repo_files.read_repo_file(provider, thread_id, path)
        if content is not None:
            texts[path] = content
    return texts


async def _read_otel_extra_texts(
    provider: SandboxProvider, thread_id: str, source_files: list[str], frameworks: Any,
) -> dict[str, str]:
    """The files holding an accepted OpenTelemetry signal for a declared framework, found the way
    check-otel-signal-stop.mjs finds them: `git grep` for the signals over the app's own non-test
    source files, any name, plus package.json and *.csproj (`source_files` rejects manifests). A
    list of file names missed real instrumentation every time an app put it elsewhere: a Node
    bootstrap file (tracing.js) before the name was listed, and a FastAPI app whose tracing sat in
    app/telemetry.py (run 4c08874d: an INFRA RETRY on an instrumented app, which the same-turn hook
    had passed)."""
    from ..repo_scan import is_non_application_path as _non_app

    needles = sorted({signal for framework in frameworks for signal in otel_signals(framework)})
    if not needles:
        return {}
    hits = await provider.exec_in_sandbox(
        thread_id, "git grep -l -I -i --untracked -F " + " ".join(f"-e {shlex.quote(n)}" for n in needles),
        runs_as="platform",  # platform git, pinned git dir: its matches are data, never followed
    )
    app_sources = set(source_files)
    otel_extra_paths = [
        path for line in (hits.stdout or "").splitlines()
        if (path := line.strip())
        and (path in app_sources or path.endswith((".csproj", "/package.json")) or path == "package.json")
        and not _non_app(path)
    ]
    otel_extra_texts: dict[str, str] = {}
    for path in sorted(set(otel_extra_paths))[:config.TEST_COVERAGE_OTEL_EXTRA_FILES_MAX]:
        content = await repo_files.read_repo_file(provider, thread_id, path)
        if content is not None:
            otel_extra_texts[path] = content
    return otel_extra_texts


def _unhosted_feedback(unhosted: str) -> str:
    """The redraft text for a declared-but-unhosted backend. Pure."""
    how = (
        "for ASP.NET Core that means Sdk=\"Microsoft.NET.Sdk.Web\" and a Program.cs that builds a "
        "WebApplication and maps the endpoints the Specification's ACs describe"
        if "asp" in unhosted.lower()
        else f"construct the {unhosted} application object in the app's own source, start it "
        "listening from its entry point, and route the endpoints the Specification's ACs describe"
    )
    return (
        f"The approved Tech Stack declares {unhosted} as this app's backend, but nothing in the "
        f"repository actually hosts it: no project file or source file that builds a running "
        f"HTTP service with mapped endpoints. What exists is a library -- code nothing invokes. "
        f"Its tests can reach any coverage number and still prove nothing about the running "
        f"product.\n\nBuild the real service: {how}, then have the frontend call it."
    )


def _otel_feedback(missing_otel: str, otel_missing: Any) -> str:
    """The redraft text for frameworks with no OpenTelemetry signal. Pure."""
    return (
        f"The approved Tech Stack declares {missing_otel} for this app, but no OpenTelemetry "
        f"SDK signal is present anywhere in its source files, package.json or project files. Every generated app "
        f"(frontend AND backend) must be instrumented regardless of the declared stack, so an "
        f"e2e failure traces to the handler or downstream call that actually broke instead "
        f"of only a symptom. Follow the tech-stack doc's Observability section. Backends -- "
        f"ASP.NET Core: OpenTelemetry.Extensions.Hosting + OpenTelemetry.Instrumentation.AspNetCore "
        f"and builder.Services.AddOpenTelemetry()...AddAspNetCoreInstrumentation() in Program.cs; "
        f"Express/Nest: @opentelemetry/api + @opentelemetry/sdk-node initialized before the "
        f"app's other imports; FastAPI/Flask/Django: opentelemetry-api + the matching "
        f"opentelemetry-instrumentation-* package at startup. Frontends -- Next.js: "
        f"instrumentation.ts register() guarded by process.env.NEXT_RUNTIME === 'nodejs' with a "
        f"dynamically-imported instrumentation.node.ts (NodeSDK crashes on edge runtime), or "
        f"@vercel/otel; React/Vue/Angular: @opentelemetry/sdk-trace-web with a "
        f"ConsoleSpanExporter. Console exporter by default; respect OTEL_EXPORTER_OTLP_ENDPOINT "
        f"/ OTEL_TRACES_EXPORTER=none if set (the same convention this pipeline's own "
        f"telemetry.py uses for itself).\n\nEach framework named above needs its own signal, "
        f"even when one framework runs inside another (a Next.js app that also lists React "
        f"needs both). The check looks for any one of these, anywhere in the app's own "
        f"non-test source files, package.json or *.csproj: "
        + "; ".join(f"{fw}: " + " or ".join(f"`{s}`" for s in otel_signals(fw)) for fw in otel_missing)
        + "."
    )


async def _read_frontend_texts(provider: SandboxProvider, thread_id: str, source_files: list[str]) -> dict[str, str]:
    """The frontend's own source. Build output is excluded explicitly: `.next/` chunks are .js and
    would otherwise be read as "frontend source", both wasting reads and (before the path validator
    was fixed) crashing the stage on a generated filename like `[externals]__05yr04l._.js`."""
    from ..repo_scan import is_non_application_path

    frontend_candidates = [
        p for p in source_files
        if p.lower().endswith((".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte"))
        and not is_non_application_path(p)
    ]
    frontend_texts: dict[str, str] = {}
    for path in frontend_candidates[:config.TEST_COVERAGE_FRONTEND_CANDIDATES_MAX]:
        content = await repo_files.read_repo_file(provider, thread_id, path)
        if content is not None:
            frontend_texts[path] = content
    return frontend_texts


def _frontend_route_handlers(frontend_texts: dict[str, str]) -> dict[str, str]:
    """The frontend's own framework route handlers, minus the auth library's sign-in plumbing. Pure."""
    return {
        path: text for path, text in frontend_texts.items()
        if (re.search(r"(^|/)(app|src/app|pages)/api/.*/route\.[jt]sx?$", path)
            or re.search(r"(^|/)pages/api/", path))
        and not is_plumbing(_route_url(path))
    }


async def _check_integration_fidelity(
    provider: SandboxProvider, thread_id: str, source_files: list[str], *, log: CheckLog
) -> str | None:
    """Feedback describing a declared-but-unbuilt backend or a frontend that never calls it, else None.

    This is the "is it actually one app" check. Coverage says nothing about it: a class library with
    no host can be tested to 99% while the running product never invokes a line of it.
    """
    frameworks = await _declared_frameworks(provider, thread_id)
    if not frameworks:
        for check in (CHECK_BACKEND_HOSTED, CHECK_OTEL, CHECK_FRONTEND_CALLS_BACKEND, CHECK_NO_DUPLICATE_BACKEND):
            log.skipped(check, "no readable tech-stack record declares frameworks")
        return None
    has_backend = any(marker in str(f).lower() for f in frameworks for marker, _ in _BACKEND_MARKERS)
    texts = await _read_backend_texts(provider, thread_id, source_files, frameworks)
    otel_extra_texts = await _read_otel_extra_texts(provider, thread_id, source_files, frameworks)

    # Every sub-check below runs and logs its own row regardless of whether an earlier one failed --
    # a draft with several structural problems must learn all of them in one lap, not one per lap
    # (observed live: a 2-lap infra-retry budget burned on "no OTel", then "frontend reimplements
    # the backend", because the old code returned on the first failing sub-check and never even
    # reached the second). `problems` collects every failing sub-check's feedback; only a check that
    # is genuinely meaningless without an earlier one's prerequisite is skipped instead of run.
    problems: list[str] = []

    unhosted = missing_hosted_backend(frameworks, texts)
    if unhosted:
        log.infra(CHECK_BACKEND_HOSTED, f"{unhosted} declared but no hosted HTTP service found{_INFRA_LABEL_NOTE}")
    elif not has_backend:
        log.skipped(CHECK_BACKEND_HOSTED, "no backend framework declared")
    else:
        log.passed(CHECK_BACKEND_HOSTED, None if texts else "no backend project/entry files readable (fails open)")
    if unhosted:
        problems.append(_unhosted_feedback(unhosted))
        # Genuinely dependent on the backend actually being hosted, not just an early-return for
        # noise reduction: OpenTelemetry signal, whether the frontend calls it, and whether its
        # route handlers proxy or duplicate it all presuppose a real running service to check
        # against. Record each as skipped naming the prerequisite instead of silently never logging
        # a row for them.
        log.skipped(CHECK_OTEL, f"{unhosted} is not actually hosted")
        log.skipped(CHECK_FRONTEND_CALLS_BACKEND, f"{unhosted} is not actually hosted")
        log.skipped(CHECK_NO_DUPLICATE_BACKEND, f"{unhosted} is not actually hosted")
        return "\n\n".join(problems)

    otel_missing = frameworks_missing_otel(frameworks, {**texts, **otel_extra_texts})
    missing_otel = ", ".join(otel_missing)
    if missing_otel:
        log.infra(CHECK_OTEL, f"no OpenTelemetry signal for {missing_otel}{_INFRA_LABEL_NOTE}")
    else:
        log.passed(CHECK_OTEL)
    if missing_otel:
        problems.append(_otel_feedback(missing_otel, otel_missing))

    # Only ask the "does the frontend call it" question when a backend was actually declared --
    # a legitimately single-tier app has nothing to call.
    if not has_backend:
        log.skipped(CHECK_FRONTEND_CALLS_BACKEND, "no backend framework declared")
        log.skipped(CHECK_NO_DUPLICATE_BACKEND, "no backend framework declared")
        return "\n\n".join(problems) if problems else None
    return await _frontend_calls_backend(provider, thread_id, source_files, problems, log=log)


async def _frontend_calls_backend(
    provider: SandboxProvider, thread_id: str, source_files: list[str], problems: list[str], *, log: CheckLog,
) -> str | None:
    """_check_integration_fidelity's frontend half, run once a declared backend is hosted: the frontend must call
    it over HTTP, and its own route handlers must not re-implement it. Adds each failure's feedback to
    `problems`; returns them joined, else None."""
    frontend_texts = await _read_frontend_texts(provider, thread_id, source_files)
    if frontend_only_uses_local_storage(frontend_texts):
        log.infra(CHECK_FRONTEND_CALLS_BACKEND, f"frontend only uses browser storage, no HTTP call{_INFRA_LABEL_NOTE}")
        problems.append(
            "The frontend persists its state in browser storage and never calls the backend over "
            "HTTP -- there is no fetch/axios/HttpClient call anywhere in it. The declared API is "
            "therefore dead code, and the two halves of this app are not connected, so what would "
            "ship is not the app that was approved.\n\nWire the frontend to the API: replace the "
            "browser-storage persistence with calls to the endpoints the backend exposes."
        )
        # Genuinely meaningless with no HTTP call to inspect in the first place -- there are no
        # route handlers to judge as proxying or duplicating.
        log.skipped(CHECK_NO_DUPLICATE_BACKEND, "frontend never calls the backend over HTTP")
        return "\n\n".join(problems)

    # The same rule, evaded differently: the frontend DOES make an HTTP call, but to its own
    # framework route handler backed by an in-process store, so the declared service is still never
    # contacted. See frontend_reimplements_backend for the observed case.
    # The auth library's own sign-in plumbing (route_model.AUTH_PLUMBING_ROUTES, the one list: an
    # Auth.js `app/api/auth/[...nextauth]/route.ts` is `export const { GET, POST } = handlers`) holds
    # no app state and is never the backend's job -- counting it as "re-implements the backend"
    # failed every Entra-enforced Next.js app whose real data calls DO reach the API (run 0252e287).
    route_handlers = _frontend_route_handlers(frontend_texts)
    log.passed(CHECK_FRONTEND_CALLS_BACKEND)
    self_implemented = frontend_reimplements_backend(route_handlers, frontend_texts)
    if self_implemented and len(self_implemented) == len(route_handlers):
        log.infra(
            CHECK_NO_DUPLICATE_BACKEND,
            f"{len(self_implemented)} route handler(s) re-implement the backend{_INFRA_LABEL_NOTE}",
        )
        problems.append(
            "The frontend calls its OWN framework route handlers, not the declared backend. These "
            f"handlers implement the state themselves and make no outbound call to any other "
            f"service: {', '.join(self_implemented)}.\n\n"
            "So there are now two implementations of the same behaviour -- one in the frontend's "
            "route handlers, one in the backend the Tech Stack declares -- and the running product "
            "uses only the first. The backend is dead code, and its tests prove nothing about what "
            "would ship. A same-origin `fetch('/api/...')` does NOT make the two halves connected "
            "when the thing serving that path is the frontend itself.\n\n"
            "Fix it one of two ways: either delete the frontend's duplicate handlers and call the "
            "backend's endpoints directly (with its base URL from configuration), or keep the "
            "handlers as a thin proxy that forwards every request to the backend and returns its "
            "response -- forwarding, never re-implementing. Do not satisfy this by deleting the "
            "backend: the Tech Stack that declares it is approved."
        )
    else:
        log.passed(CHECK_NO_DUPLICATE_BACKEND)
    return "\n\n".join(problems) if problems else None


async def _missing_declared_frontend(
    provider: SandboxProvider, thread_id: str, source_files: list[str], *, log: CheckLog
) -> str | None:
    """Same check against the repo's own approved tech-stack record. Returns None (fails OPEN) when
    that record can't be read -- an unreadable artifact is not evidence the frontend is missing."""
    missing = await _missing_declared_frontend_verdict(provider, thread_id, source_files)
    if missing is not None:
        log.infra(CHECK_FRONTEND_PRESENT, f"{missing} declared but not really built{_INFRA_LABEL_NOTE}")
        return missing
    frameworks = await _declared_frameworks(provider, thread_id)
    if not frameworks:
        log.skipped(CHECK_FRONTEND_PRESENT, "no readable tech-stack record declares frameworks")
    elif not any(marker in f.lower() for f in frameworks for marker, _ in _FRONTEND_SIGNATURES):
        log.skipped(CHECK_FRONTEND_PRESENT, "no frontend framework declared")
    else:
        log.passed(CHECK_FRONTEND_PRESENT)
    return None


async def _missing_declared_frontend_verdict(
    provider: SandboxProvider, thread_id: str, source_files: list[str]
) -> str | None:
    """The frontend framework the tech-stack record declares but the tree does not contain, or None. The first
    readable record with frameworks decides: a matching signature file settles it, and when the signature
    misses, any tracked package.json that depends on the framework still counts as present (generators drop
    filename conventions)."""
    names = await _declared_frameworks(provider, thread_id)
    if not names:
        return None
    by_signature = missing_declared_frontend(names, source_files)
    if by_signature is None:
        return None  # a real signature file settles it
    # The signature file didn't match -- before concluding the frontend is missing, fall back
    # to the repo's own manifests: a framework's schematics can drop the filename convention
    # _FRONTEND_SIGNATURES assumes (observed live, angular-dotnet: Angular's modern generator
    # no longer suffixes component files with ".component", e.g. `poll-list.ts` instead of
    # `poll-list.component.ts` -- a complete, real Angular app with 57 tracked files and a
    # genuine `@angular/core` dependency was reported as "does not actually contain that
    # frontend" and redrafted). Search the manifests the tree actually has rather than
    # assuming a location -- a monorepo keeps the web app's package.json under apps/web/, not
    # at the repo root.
    listing = await provider.exec_in_sandbox(
        thread_id,
        "git ls-files && git ls-files --others --exclude-standard",
        runs_as="platform",
    )
    manifests = [
        stripped
        for line in (listing.stdout or "").splitlines()
        if (stripped := line.strip()).endswith("package.json")
        and "node_modules/" not in stripped
    ]
    if not manifests:
        return by_signature  # nothing to check against; trust the signature verdict
    # Satisfied if ANY manifest actually depends on the framework -- which package.json owns
    # the frontend is the repo's own layout decision, not this gate's to dictate.
    for manifest_path in manifests[:config.TEST_COVERAGE_MANIFESTS_MAX]:
        raw_manifest = await repo_files.read_repo_file(provider, thread_id, manifest_path)
        if missing_frontend_dependency(names, raw_manifest) is None:
            return None
    return by_signature


# thread_id -> (tree-state key, last successful measurement). Process-local, same lifetime as the
# graph's own in-memory checkpointer; a fresh process just re-measures.
_COVERAGE_MEMO: dict[str, tuple[str, tuple[float | None, float | None, list["CoverageGap"], str, list[dict[str, Any]]]]] = {}

# Coverage-exclusion glob patterns considered legitimately generated/vendor code, never a
# hand-written escape hatch. Anything outside this allowlist that appears in a repo's own
# exclusion config is treated as gaming the gate, regardless of the raw coverage percentage.
_SAFE_EXCLUSION_PATTERNS = {
    "**/*.generated.*",
    "**/*.designer.cs",
    "**/migrations/**",
    "**/Migrations/**",
    "**/dist/**",
    "**/*.d.ts",
    "**/obj/**",
    "**/bin/**",
    "**/node_modules/**",
}



# Per-command ceiling for a deterministic contract replay (same knob repo_scan's own coverage
# leg honours; a hung `dotnet test` must not stall the gate forever).


async def _replay_coverage_contract(
    provider: SandboxProvider, thread_id: str, entries: "list[CoverageEntry | CoverageContractEntry]"
) -> list[dict[str, Any]]:
    """Deterministic acquisition: delete each entry's prior artifact, then run its command from its
    root. No model in the loop. Returns per-entry run summaries for the gate's feedback; the
    freshness/parse loop in _run_coverage_via_ghcp judges the artifacts exactly as it would after a
    model-driven run. Observed live (run d16959d3, mctg lap 3): the coverage-run session executed
    the commands on laps 1-2, then answered lap 3 from conversation memory with zero tool calls --
    "Replayed the contract exactly" over artifacts 25 minutes old. The gate's staleness check
    caught it, but the lap was already burned.

    Stops after a command whose lock wait ran out (LOCK_WAIT_EXCEEDED_EXIT, last in the list): it
    never ran, and every later entry would wait just as long."""
    runs: list[dict[str, Any]] = []
    for entry in entries:
        root = entry.root.strip() or "."
        locked, exec_timeout = with_tree_build_lock(entry.command, config.TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS)
        command = f"rm -f {shlex.quote(entry.artifact)}; cd {shlex.quote(root)} && {locked}"
        result = await provider.exec_in_sandbox(
            thread_id, command, runs_as="agent", timeout_seconds=exec_timeout,  # the repo's own tests
        )
        runs.append({
            "root": root, "command": entry.command, "exit_code": result.returncode,
            "stdout_tail": truncate_middle(
                result.stdout or "", config.TEST_COVERAGE_OUTPUT_HEAD_CHARS, config.TEST_COVERAGE_OUTPUT_TAIL_CHARS
            ),
            "stderr_tail": truncate_middle(
                result.stderr or "", config.TEST_COVERAGE_OUTPUT_HEAD_CHARS, config.TEST_COVERAGE_OUTPUT_TAIL_CHARS
            ),
        })
        if result.returncode == LOCK_WAIT_EXCEEDED_EXIT:
            break
    return runs


async def _excuse_waiting_exits(
    provider: SandboxProvider, thread_id: str, entries: "list[CoverageEntry | CoverageContractEntry]",
    runs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Spec 2026-10-21 Goal 8: `runs`, with each replayed entry whose non-zero exit came only from
    tests waiting on config (app_config.waiting_on_config, run mode) judged as exit 0 --
    `excused_exit_code` keeps the real one and `waiting_on_config` names the tests -- so a blank value
    never fails CHECK_COVERAGE_MEASURED or criterion 3, and never feeds a redraft. The proof is the
    entry's own suite run once more for per-test results (ac_eval._run_suites: the runners it knows):
    it must leave readable results and no note, and every test that failed must be waiting. Only
    when some file carries a `[config:` marker at all (config_inventory.has_config_markers) -- else no
    extra run. Anything else keeps the run as it was: a broken entry, exactly as before."""
    failed =[i for i, run in enumerate(runs) if run["exit_code"] not in (0, None, *NEVER_FINISHED_EXITS)]
    if not failed or not await config_inventory.has_config_markers(provider, thread_id):
        return runs
    out = list(runs)
    for i in failed:
        entry = {"root": entries[i].root.strip() or ".", "command": entries[i].command}
        per_attempt, notes = await ac_eval._run_suites(  # noqa: SLF001 -- the one suite runner
            provider, thread_id, [entry], 1, config_set=await app_config.run_mode_configured(thread_id))
        failing = sorted(name for name, outcome in (per_attempt[0] if per_attempt else {}).items() if outcome == "fail")
        if notes or not failing:
            continue
        if set(await app_config.waiting_on_config(provider, thread_id, failing)) == set(failing):
            out[i] = {**runs[i], "exit_code": 0, "excused_exit_code": runs[i]["exit_code"], "waiting_on_config": failing}
            logger.info("coverage contract entry %s: its failures all wait on config (%s) -- judged on its report", entry, failing)
    return out


async def _fresh_namesakes(
    provider: SandboxProvider, thread_id: str, entry: "CoverageEntry | CoverageContractEntry", epoch: int
) -> list[str]:
    """Files named like `entry.artifact` that this run (mtime >= `epoch`) wrote under the entry's
    root -- the fixer's pointer when a tool put its report somewhere other than the contract
    declares (live, angular-dotnet: coverlet resolves a relative CoverletOutput per test project).
    A plain name match, nothing tool-specific; a failed search is just no hint. The Stop hook runs
    the same `find` (check-coverage-stop.mjs's freshNamesakes)."""
    found = await provider.exec_in_sandbox(
        thread_id,
        f"find {shlex.quote(entry.root.strip() or '.')} \\( -name node_modules -o -name .git \\) -prune -o -type f "
        f"-name {shlex.quote(posixpath.basename(entry.artifact))} -newermt @{max(epoch - 1, 0)} -print 2>/dev/null",
        runs_as="agent:verify",  # lists the agent's tree
    )
    paths = (line.strip().removeprefix("./") for line in (found.stdout or "").splitlines())
    return [p for p in paths if p and p != entry.artifact]


async def _entry_facts(
    provider: SandboxProvider, thread_id: str, entry: "CoverageEntry | CoverageContractEntry", *, index: int,
    entry_dict: dict[str, Any], run: dict[str, Any] | None, epoch: int,
) -> dict[str, Any]:
    """The facts judge_entry rules on for one entry: its fields and replay exit code; an error when it is past
    the contract's entry cap or names an invalid artifact path; else the artifact's content when it is fresh,
    or for a missing or stale artifact any fresh same-named file this run wrote under the entry's root."""
    facts: dict[str, Any] = {**entry_dict, "exit_code": run["exit_code"] if run else None}
    cap = config.TEST_COVERAGE_CONTRACT_ENTRIES_MAX
    if index >= cap:
        facts["error"] = f"beyond the contract's {cap}-entry cap (TEST_COVERAGE_CONTRACT_ENTRIES_MAX), not measured"
    else:
        try:
            validate_repo_relative_path(entry.artifact)
        except ValueError as exc:
            facts["error"] = f"invalid artifact path: {exc}"
    if not facts.get("error"):
        stat = await provider.exec_in_sandbox(
            thread_id, f"stat -c %Y {shlex.quote(entry.artifact)} 2>/dev/null", runs_as="agent:verify",
        )
        try:
            mtime = int((stat.stdout or "0").strip())
        except ValueError:
            mtime = 0
        if mtime and mtime >= epoch:
            facts["content"] = await repo_files.read_repo_file(provider, thread_id, entry.artifact)
            if facts["content"] is None:
                facts["error"] = "the artifact exists but could not be read"
        else:
            facts["stale"] = bool(mtime)
            namesakes = await _fresh_namesakes(provider, thread_id, entry, epoch)
            facts["found_elsewhere"] = namesakes
            if len(namesakes) == 1:
                # The tool wrote its report to a run-varying path (dotnet's XPlat collector picks a
                # fresh TestResults/<guid>/ every run; coverlet a per-project dir), so the pinned
                # path is empty on replay. Judge on the one fresh same-named file instead, so the
                # contract replays deterministically with no model re-pinning a path that moves.
                facts["found_content"] = await repo_files.read_repo_file(provider, thread_id, namesakes[0])
    return facts


async def _judge_entries(
    provider: SandboxProvider, thread_id: str, entries: "list[CoverageEntry | CoverageContractEntry]", epoch: int,
    runs: list[dict[str, Any]] | None,
) -> tuple[list[_Counts], list[dict[str, Any]], list[str]]:
    """Every entry through `coverage_parsing.judge_entry`, the rule the Stop hook applies too, after
    gathering its facts from the sandbox: `runs[i]`'s exit code when the gate replayed the entry
    itself (None for a discovery run, whose commands the model or the resolver ran), freshness
    (mtime >= `epoch`, this measurement's start), the artifact's content, and for a missing or stale
    artifact any same-named file this run wrote under the entry's root. Returns (the clean entries'
    counts, one report per entry, one error per broken entry); callers compute a rate only when
    `errors` is empty. An entry past TEST_COVERAGE_CONTRACT_ENTRIES_MAX is broken too -- it used to
    be sliced off the measurement silently while the persisted contract kept it."""
    merged: list[_Counts] = []
    details: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, entry in enumerate(entries):
        detail: dict[str, Any] = {"entry": _entry_dict(entry)}
        details.append(detail)
        run = runs[index] if runs and index < len(runs) else None
        facts = await _entry_facts(
            provider, thread_id, entry, index=index, entry_dict=detail["entry"], run=run, epoch=epoch,
        )
        counts, error = judge_entry(facts)
        if counts is None:
            if run and run["exit_code"] != 0:
                output = truncate_middle(
                    " ".join((run["stderr_tail"] or run["stdout_tail"] or "").split()),
                    config.TEST_COVERAGE_FAILURE_DETAIL_HEAD_CHARS,
                    config.TEST_COVERAGE_FAILURE_DETAIL_TAIL_CHARS,
                )
                error += f"; its output: {output}" if output else ""
            detail["error"] = error
            detail["fixable"] = fixable(facts)
            errors.append(error)
            continue
        detail["lines"] = f"{counts.lines_covered}/{counts.lines_total}"
        detail["branches"] = f"{counts.branches_covered}/{counts.branches_total}"
        merged.append(counts)
    return merged, details, errors


def _narrowing(
    contract: "list[CoverageContractEntry]", discovered: "list[CoverageEntry | CoverageContractEntry]"
) -> str:
    """What a re-discovered set would drop from the contract it replaces ("" = nothing): for every
    artifact format, re-discovery must find at least as many entries as the contract declares --
    fewer means a stack would silently leave the measurement, the very defect this gate now
    refuses. Generic: a count per format, nothing about any one toolchain."""
    want = Counter(e.format for e in contract)
    have = Counter(e.format for e in discovered)
    short = [fmt for fmt in want if have[fmt] < want[fmt]]
    if not short:
        return ""
    declared = "; ".join(f"[{e.root or '.'}] `{e.command}`" for e in contract if e.format in short)
    counts = ", ".join(f"{want[fmt]} {fmt} (re-discovery found {have[fmt]})" for fmt in short)
    return (
        f"re-discovery would narrow {config.COVERAGE_COMMANDS_PATH}: it declares {counts}, so these "
        f"entries would go unmeasured: {declared}. Nothing was measured or persisted -- fix the "
        "contract's own entries named above"
    )


def resolve_coverage_command(tech_stack: dict[str, Any]) -> tuple[str, str] | None:
    """(ac_coverage_gate.resolve_test_command()'s resolved base command, coverage artifact format)
    for a stack shape this module can deterministically augment with a coverage flag and locate the
    resulting report -- `"cobertura"` (dotnet via coverlet) or `"istanbul-json-summary"`
    (vitest/jest's json-summary reporter), the only two formats `_parse_cobertura_counts`/
    `_parse_istanbul_counts` read -- else `None`.

    Final-review gap-closure (Task 6 requirement 1 named this file's coverage-run site as one of
    4 test-command call sites to wire; it was never actually done). Mirrors
    `ac_coverage_gate.resolve_test_report_format`'s own exclusions exactly and for the identical
    reasons: no detected stack, mocha (no coverage reporter this pipeline parses), python/pytest
    (coverage.py's own report format isn't one of the two names above either), and the ambiguous
    "vitest-or-jest" `||`-joined fallback (augmenting either half with a coverage flag would
    silently drop the other).
    """
    from .ac_coverage_gate import resolve_test_command  # local: avoids import at module load, same precedent as rebuild.py's own ac_coverage_gate import

    command = resolve_test_command(tech_stack)
    if not command or " || " in command:
        return None
    if "dotnet test" in command:
        return command, "cobertura"
    if "vitest run" in command or ("jest" in command and "vitest" not in command):
        return command, "istanbul-json-summary"
    return None


def with_coverage_reporter(command: str, fmt: str, output_dir: str) -> str:
    """`command` (`resolve_coverage_command()`'s base command) augmented with the SAME coverage
    flags `prompts/coverage_run.md` already instructs a discovery agent to use itself, writing into
    `output_dir` (repo-relative), regardless of any `cd` prefix baked into `command` by
    `dotnet_root_prefix`/`ecosystem_root_prefix` for a monorepo -- same `REPO_ROOT="$(pwd)"`
    anchoring trick as `ac_coverage_gate.with_test_reporter`, captured before any such `cd`.

    Does NOT pass a "skip the build" flag, per the prompt's own explicit instruction (a fresh build
    is what makes the coverage report describe the code that's actually on disk right now).

    REPLAYABLE (fix round 1): it clears `output_dir` first and leaves its report at the fixed path
    `resolved_coverage_artifact(fmt, output_dir)`, so the contract entry it is persisted into
    replays to the same file -- the resolver used to persist the BASE command (no coverage flags)
    and a run-specific path, which no replay could ever reproduce.
    """
    report = f'"$REPO_ROOT/{output_dir}"'
    collect = ""
    if fmt == "cobertura":
        # coverlet.collector (via dotnet test --collect) is the sandbox-supported route (see
        # coverage_run.md); --results-directory sets the PARENT dir and coverlet still nests a
        # run-specific GUID folder under it, so the report is copied up to the fixed path. More than
        # one report (a multi-test-project solution) makes that cp fail -- a shape this resolver
        # never guesses at -- and the run's own exit code is kept either way.
        flag = f"--collect:\"XPlat Code Coverage\" --results-directory {report}"
        collect = (
            f'; rc=$?; cp "$REPO_ROOT"/{output_dir}/*/coverage.cobertura.xml '
            f'"$REPO_ROOT/{resolved_coverage_artifact(fmt, output_dir)}" || rc=1; exit $rc'
        )
    elif "vitest run" in command:
        flag = f"--coverage --coverage.reporter=json-summary --coverage.reportsDirectory={report}"
    else:  # jest
        flag = f"--coverage --coverageReporters=json-summary --coverageDirectory={report}"
    return f'REPO_ROOT="$(pwd)"; rm -rf {report}; {command} {flag}{collect}'


def resolved_coverage_artifact(fmt: str, output_dir: str) -> str:
    """Where `with_coverage_reporter`'s command leaves its report: a fixed, repo-relative path."""
    return f"{output_dir}/{'coverage.cobertura.xml' if fmt == 'cobertura' else 'coverage-summary.json'}"


async def run_resolved_coverage_command(
    provider: SandboxProvider, thread_id: str, tech_stack: dict[str, Any], *, output_dir_base: str,
) -> "list[CoverageEntry] | None":
    """Deterministic SECOND choice, after contract replay and before any LLM discovery turn
    (final-review gap-closure): run `resolve_coverage_command()`'s answer directly and locate the
    resulting artifact, producing an entry shaped exactly like a real discovery turn's -- so the
    caller's freshness/parse loop runs completely unchanged regardless of which path produced it.
    Mirrors `ac_coverage_gate.run_resolved_test_command`'s contract exactly: returns `None` --
    never a fabricated entry -- for anything this resolver isn't confident about, and the caller
    MUST fall through to its existing LLM discovery turn in every such case.

    The entry it returns is REPLAYABLE: its command is exactly the one just run, and its artifact
    the fixed path that command writes (`with_coverage_reporter`) -- so once persisted, the gate's
    replay and the Stop hook's reproduce the same file. A run that leaves no report there (nothing
    produced, or coverlet's several reports in a multi-test-project solution) returns `None` rather
    than guessing -- the same "never decide zero-outcomes for the caller" contract as the mirrored
    function.
    """
    resolved = resolve_coverage_command(tech_stack)
    if resolved is None:
        return None
    base_command, fmt = resolved
    output_dir = f"{output_dir_base}-{'cobertura' if fmt == 'cobertura' else 'istanbul'}"
    command = with_coverage_reporter(base_command, fmt, output_dir)
    locked, exec_timeout = with_tree_build_lock(command, config.TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS)
    await provider.exec_in_sandbox(
        thread_id, locked, timeout_seconds=exec_timeout,
        runs_as="agent",  # the repo's own tests
    )
    artifact = resolved_coverage_artifact(fmt, output_dir)
    raw = await repo_files.read_repo_file(provider, thread_id, artifact)
    if not raw:
        return None
    return [CoverageEntry(root="", command=command, artifact=artifact, format=fmt)]


async def _discovered_entries(
    provider: SandboxProvider, thread_id: str, *, contract: list[CoverageContractEntry], epoch: int,
    output_dir_base: str, discover: Callable[[], Awaitable[list[CoverageEntry]]], entry_reports: list[dict[str, Any]],
) -> tuple[list[CoverageEntry | CoverageContractEntry], list[_Counts], list[dict[str, Any]], str | None]:
    """_run_coverage_via_ghcp's discovery: the resolver's command first, then `discover` (the paid model turn)
    when the resolver found nothing or would narrow the contract; the discovered set is judged all-or-nothing.
    Returns (entries, their clean counts, the entry reports, None), or on a failure (entries, [], the reports
    the measurement returns, its reason code)."""
    tech_stack = await workflow_persistence.read_tech_stack_json(provider, thread_id)
    entries: list[CoverageEntry | CoverageContractEntry] = []
    entries = await run_resolved_coverage_command(
        provider, thread_id, tech_stack, output_dir_base=output_dir_base,
    ) or []
    if contract and _narrowing(contract, entries):
        entries = []  # the resolver's one stack cannot stand in for this contract: the model's turn
    if not entries:
        entries = await discover()
    if not entries:
        return entries, [], [*entry_reports, {"error": "no coverage entries reported"}], REASON_RUNNER_ERROR
    if contract and (narrowed := _narrowing(contract, entries)):
        logger.warning("repo_scan coverage: %s", narrowed)
        return entries, [], [
            *entry_reports, {"rediscovered": [_entry_dict(e) for e in entries], "error": narrowed},
        ], REASON_CONTRACT_REPLAY_FAILED
    merged, details, errors = await _judge_entries(provider, thread_id, entries, epoch, None)
    entry_reports += details
    if errors:
        logger.warning("repo_scan coverage: discovered coverage entries are incomplete: %s", "; ".join(errors))
        return entries, [], entry_reports, REASON_RUNNER_ERROR
    return entries, merged, entry_reports, None


async def _run_coverage_via_ghcp(
    provider: SandboxProvider, thread_id: str, *, chat_provider: str, run_id: str = "unknown", lap: int = 0
) -> tuple[float | None, float | None, list[CoverageGap], str, list[dict[str, Any]]]:
    """Acquisition half: one GHCP session finds every test root, runs it with coverage, and
    reports where the report files landed; THIS function parses those files and does the math.

    `chat_provider` (this run's own pinned `state["provider"]`, Ruling 4) is required,
    keyword-only, no default -- threaded straight through to stack_runner.run_and_report below,
    which now requires it itself; not resolved in here. `run_id` (Phase E known-bugs fix) is
    threaded the same way, defaulting to "unknown".

    Replaces three deleted code paths that all guessed commands in Python (a canned `dotnet test`
    at the repo root -> MSB1003 on every greenfield monorepo; a canned image-baked vitest
    invocation -> swallowed Playwright specs and instrumented nothing; and a replay of a contract
    the drafting model was supposed to write but reliably didn't). The model decides HOW to
    produce coverage; the NUMBER is still machine-derived here from artifacts on disk, and the
    artifacts must be fresh (mtime >= the epoch captured before the session ran), so a
    pre-fabricated or stale report cannot pass.
    """
    epoch_result = await provider.exec_in_sandbox(thread_id, "date +%s", runs_as="platform")
    try:
        epoch = int((epoch_result.stdout or "0").strip())
    except ValueError:
        epoch = 0

    # Contract replay first: once a coverage-commands.json exists, every later measurement re-runs
    # THOSE commands here in Python, and the contract counts only if EVERY entry replays cleanly
    # (_judge_entries). Some entries clean and some not fails the measurement, naming each broken
    # entry: the fixer corrects the contract, and the gate neither measures the clean half alone
    # nor rewrites the contract (found live 2026-10-16, angular-dotnet: the root `dotnet test` entry
    # named an artifact coverlet never wrote there, the contract was kept because the vitest entry
    # parsed, and vitest's 95% stood as the stack's coverage since Phase 0b). Re-discovery never
    # narrows or auto-corrects a contract the fixer can fix (controller ruling, fix round 1): it runs
    # only when no entry is clean and none is `fixable` -- every command exited 0 and left nothing,
    # not even a same-named file elsewhere (a contract that no longer matches the tree's shape, the
    # one case re-discovery was built for) -- handed every entry's error, and a re-discovered set
    # narrower than the contract is itself a named failure (_narrowing).
    contract = _load_coverage_contract(await repo_files.read_repo_file(provider, thread_id, config.COVERAGE_COMMANDS_PATH))
    entries: list[CoverageEntry | CoverageContractEntry] = []
    merged: list[_Counts] = []
    entry_reports: list[dict[str, Any]] = []
    failure_detail = (
        "No prior automatic attempt: determine how to run this repository's tests with "
        "coverage from scratch."
    )
    output_dir_base = "agent-work/coverage-resolved"
    if contract:
        # Entries past the cap are not run, only reported as broken (_judge_entries).
        replay_runs = await _replay_coverage_contract(
            provider, thread_id, contract[:config.TEST_COVERAGE_CONTRACT_ENTRIES_MAX],
        )
        if replay_runs and replay_runs[-1]["exit_code"] == LOCK_WAIT_EXCEEDED_EXIT:
            # Another platform build held the tree-build lock past its wait, so this command never
            # ran: an infra failure, not a broken entry -- never judged (`fixable` would read the
            # exit as the contract's fault), never re-discovered around (a paid turn for nothing).
            logger.warning("repo_scan coverage: %s never ran -- the tree-build lock wait ran out", replay_runs[-1]["command"])
            return None, None, [], REASON_TREE_LOCK_WAIT, [{"replay": replay_runs}]
        replay_runs = await _excuse_waiting_exits(provider, thread_id, contract, replay_runs)
        merged, details, errors = await _judge_entries(provider, thread_id, contract, epoch, replay_runs)
        entry_reports = [{"replay": replay_runs}, *details]
        if not errors:
            entries = contract
        elif merged or any(d.get("fixable") for d in details):
            # A clean entry, or one whose failure says what to fix (non-zero exit, report written
            # elsewhere, unparseable report): the fixer's to correct, never re-discovered around.
            logger.warning("repo_scan coverage: contract replay incomplete: %s", "; ".join(errors))
            return None, None, [], REASON_CONTRACT_REPLAY_FAILED, entry_reports
        else:
            logger.warning("repo_scan coverage: contract replay produced no usable artifact -- re-discovering")
            failure_detail = f"Contract replay failed: {'; '.join(errors)}"
            output_dir_base = "agent-work/coverage-resolved-restale"

    async def _discover() -> list[CoverageEntry]:
        """Asks the model (the coverage-run stage) to find the coverage commands and returns the entries it
        reported."""
        report = await stack_runner.run_and_report(
            thread_id,
            stage_key="coverage-run",
            prompt_name="coverage_run",
            schema=CoverageRunReport,
            provider=chat_provider,
            run_id=run_id,
            lap=lap,
            failure_detail=failure_detail,
        )
        return list(report.entries)

    if not entries:
        # Discovery: no contract yet, or one that ran but left no usable artifact. Deterministic second
        # choice first (final-review gap-closure, Task 6 requirement 1) -- a resolved command that
        # produces nothing usable returns None, same "never decide zero-outcomes for the caller"
        # contract as ac_coverage_gate.run_resolved_test_command -- and _discover() is what actually
        # pays for an LLM turn after that. The discovered set is judged by the same all-or-nothing
        # rule: one broken entry and nothing is measured or persisted.
        entries, merged, entry_reports, reason = await _discovered_entries(
            provider, thread_id, contract=contract, epoch=epoch, output_dir_base=output_dir_base,
            discover=_discover, entry_reports=entry_reports,
        )
        if reason is not None:
            return None, None, [], reason, entry_reports

    # Persist the contract in its historical shape: exit_nodes.py reads it for the run manifest.
    # Written by US, only from a set whose every entry was judged clean, never begged out of the
    # drafting model.
    await repo_files.write_repo_file(
        provider,
        thread_id,
        config.COVERAGE_COMMANDS_PATH,
        json.dumps({"entries": [_entry_dict(e) for e in entries]}, indent=2) + "\n",
    )

    line_rate, branch_rate, gaps = merge_counts(merged)
    return line_rate, branch_rate, gaps, "", entry_reports



async def _check_exclusion_gaming(provider: SandboxProvider, thread_id: str) -> list[str]:
    """Reads whichever exclusion config exists and flags any pattern outside the known-safe
    allowlist -- catches the model broadening an exclude glob (e.g. to `src/**`) to dodge the
    threshold instead of actually writing tests."""
    violations: list[str] = []

    runsettings = await repo_files.read_repo_file(provider, thread_id, "coverage.runsettings")
    if runsettings is not None:
        for pattern in re.findall(r"<Exclude>\s*\[?([^<\]]+)\]?\s*</Exclude>", runsettings):
            if pattern.strip() not in _SAFE_EXCLUSION_PATTERNS:
                violations.append(f"coverage.runsettings excludes {pattern.strip()!r}, not on the known-safe allowlist")

    c8rc = await repo_files.read_repo_file(provider, thread_id, ".c8rc.json")
    if c8rc is not None:
        try:
            config = json.loads(c8rc)
            for pattern in config.get("exclude", []):
                if pattern not in _SAFE_EXCLUSION_PATTERNS:
                    violations.append(f".c8rc.json excludes {pattern!r}, not on the known-safe allowlist")
        except json.JSONDecodeError:
            pass

    return violations


async def measure_coverage(
    provider: SandboxProvider, thread_id: str, *, chat_provider: str, timeout_seconds: int | None = None,
    run_id: str = "unknown", lap: int = 0,
) -> tuple[float | None, float | None, list[CoverageGap], str, list[dict[str, Any]]]:
    """Acquisition half of `verify_coverage`: a GHCP session runs the tests with coverage and
    reports its artifacts, which THIS module parses (see `_run_coverage_via_ghcp`).

    `chat_provider` (this run's own pinned `state["provider"]`, Ruling 4) is required,
    keyword-only, no default -- threaded straight through to `_run_coverage_via_ghcp`; not
    resolved in here. `run_id` (Phase E known-bugs fix) is threaded the same way, defaulting to
    "unknown" -- reached from both `verify_coverage` (a real run_id already in scope there) and
    repo_scan.py's `_scan_with_coverage` (same).

    Returns (line_rate, branch_rate, gaps, reason, entry_reports) with line_rate=None on any
    failure -- NEVER a fabricated 0, the same rule the gate's callers already depend on. `reason`
    is only meaningful when line_rate is None, and is always one of `STABLE_REASON_CODES` -- this
    value flows into repo_scan's hashed `metrics.coverage.reason` (via the baseline path), so it
    can never carry volatile subprocess output. Verbose detail is logged instead.
    """
    # Cheap guard, kept from the old tech-stack dispatch: on a repo with no detected languages
    # (the blank-repo baseline scan, which runs before anything is scaffolded) there is nothing to
    # measure, so don't spend a GHCP session discovering that. BUT the tech-stack doc is written
    # once, early (often while the repo is still genuinely empty), and is never refreshed
    # afterward -- so "no languages detected" here only reliably means "nothing to measure" for
    # repo_scan's OWN blank-repo baseline call. By the time minimal-code-to-green's verify_coverage
    # calls this same function, the repo may already have a real, working coverage-commands.json
    # contract from an earlier lap; that deterministic replay needs no language detection at all,
    # so a contract already on disk must win over a stale "no languages" reading. Observed live
    # (session f0fef8ba): a fully-built Next.js+FastAPI app with 200+ passing tests and a valid
    # contract failed this guard purely because tech-stack's doc still said "greenfield, no code
    # yet", skipping the contract replay entirely and burning the stage's infra-retry budget on a
    # gate that would have passed immediately.
    raw_tech_stack = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.TECH_STACK_APPROVED_PATH)
    tech_stack = json.loads(raw_tech_stack) if raw_tech_stack else {}
    languages = [str(l).lower() for l in tech_stack_signals.presence_values(tech_stack, "languages")]
    if not languages and not tech_stack_signals.dotnet_detected(tech_stack):
        contract_exists = bool(
            _load_coverage_contract(await repo_files.read_repo_file(provider, thread_id, config.COVERAGE_COMMANDS_PATH))
        )
        if not contract_exists:
            logger.info("repo_scan coverage: no tooling mapping for detected languages %s", languages)
            return None, None, [], REASON_NO_TOOLING_MAPPING, []

    # Memoized on the exact tree state (HEAD + dirty-file digest): this gate re-fires on every
    # verify cycle and again from metrics-report, and re-running a full coverage suite for a tree
    # that has not changed is pure spend. Dirty-state is part of the key because during verify
    # cycles HEAD often stands still while the working tree moves.
    head = await provider.exec_in_sandbox(thread_id, "git rev-parse HEAD 2>/dev/null", runs_as="platform")
    dirty = await provider.exec_in_sandbox(thread_id, "git status --porcelain 2>/dev/null", runs_as="platform")
    memo_key = f"{(head.stdout or '').strip()}:{hashlib.sha256((dirty.stdout or '').encode()).hexdigest()}"
    cached = _COVERAGE_MEMO.get(thread_id)
    if cached and cached[0] == memo_key:
        logger.info("repo_scan coverage: reusing measurement for unchanged tree")
        return cached[1]

    result = await _run_coverage_via_ghcp(provider, thread_id, chat_provider=chat_provider, run_id=run_id, lap=lap)
    if result[0] is not None:
        _COVERAGE_MEMO[thread_id] = (memo_key, result)
    return result


# Human-readable expansion of each stable reason code, for the GATE's own `feedback` (read by the
# drafting LLM on retry) -- unlike `reason` itself, this text is never hashed into scan metrics, so
# it's free to be as actionable as it likes. A function, not a module-level dict literal: two
# entries interpolate config.COVERAGE_COMMANDS_PATH, which must be read fresh per call (config.py's
# __getattr__ shim resolves it live) rather than baked in once at this module's own import time.
def _reason_feedback(reason: str) -> dict[str, str]:
    """The actionable feedback text for a stable coverage reason code (the reason itself when unknown). Built
    per call so the coverage-contract path is read live from config."""
    return {
        REASON_TIMEOUT: "the coverage run did not finish within its timeout",
        REASON_RUNNER_ERROR: (
            "the coverage run did not produce a usable artifact for every entry it reported -- each "
            "entry that failed is named below (none named: it reported no entries at all, or crashed; "
            "see the server logs)"
        ),
        REASON_PARSE_ERROR: "the coverage artifact could not be parsed",
        REASON_CONTRACT_REPLAY_FAILED: (
            f"an entry in {config.COVERAGE_COMMANDS_PATH} did not replay cleanly. The contract counts only if "
            "EVERY entry's command exits 0 and leaves a fresh, parseable artifact at its declared path; "
            "coverage is never computed from the entries that did. Fix each entry named below (its "
            "command, or its artifact path to where the tool really writes)"
        ),
        REASON_NO_TOOLING_MAPPING: (
            "no coverage tooling mapping for this stack. Record working coverage command(s) in "
            f"{config.COVERAGE_COMMANDS_PATH} -- a JSON `entries` list where each entry has `command` (runs "
            "the suite with coverage), `artifact` (the file that command writes), `format` "
            "('cobertura' or 'istanbul-json-summary'), and `root` (the directory the command runs "
            "from; '' = repo root) -- one entry per app/test root, so the gate can replay them. The "
            "tech-stack doc's Testing section shows this stack's exact entries."
        ),
        REASON_TREE_LOCK_WAIT: (
            "another platform build or test held the sandbox's build lock longer than this measurement "
            f"waits for it (AIDW_TREE_BUILD_LOCK_WAIT_SECONDS), so {config.COVERAGE_COMMANDS_PATH}'s "
            "commands never ran. Nothing in the code or the contract caused this and nothing needs to "
            "change for it; the next verify measures again"
        ),
    }.get(reason, reason)


# check_ac_depth's own test-file filter, kept as it always was (case-sensitive, .NET's `TestResults`,
# no binary-extension filter) -- not ac_residue_checks._TEST_FILE_LISTING.
_AC_DEPTH_TEST_LISTING = (
    "git ls-files -co --exclude-standard | grep -iE '(test|spec)' "
    r"| grep -vE '(^|/)(node_modules|\.playwright-browsers|bin|obj|dist|build|\.next|\.venv|vendor|TestResults|coverage|\.ai-dev-workflow|agent-work)/'"
)


def _live_ac_ids(entries: list[dict[str, Any]]) -> list[str]:
    """Live criteria only: a RETIRED AC's tests are deliberately deleted (deletion propagation), so
    counting it would demand >=MIN tests for a criterion whose tests must not exist -- a
    deterministic deadlock on every ticket that removes a feature. Pure."""
    ac_ids = sorted(
        {
            str(e.get("id"))
            for e in entries
            if "." in str(e.get("id") or "") and e.get("status") in ("active", "revised")
        }
    )
    return ac_ids


async def _read_depth_test_files(provider: SandboxProvider, thread_id: str) -> tuple[dict[str, str], dict[str, str]]:
    """The first 60 test files plus every one naming an AC (R4), read; the per-AC count reads the
    whole union, the file-level lint checks only its first 60 (C7). Returns (test_files, lint_files)."""
    from .ac_coverage_gate import LINT_LISTING_CAP, per_ac_test_listing

    # The first 60 test files plus every one naming an AC (R4). As agent:verify: it greps the agent's files.
    listing = await provider.exec_in_sandbox(
        thread_id, per_ac_test_listing(_AC_DEPTH_TEST_LISTING), runs_as="agent:verify"
    )
    paths = list(dict.fromkeys(line.strip() for line in (listing.stdout or "").splitlines() if line.strip()))
    test_files: dict[str, str] = {}
    for path in paths:
        contents = await repo_files.read_repo_file(provider, thread_id, path)
        if contents is not None:
            test_files[path] = contents
    # The per-AC count reads the whole union; the file-level lint checks only its first 60 (C7).
    lint_files = {path: test_files[path] for path in paths[:LINT_LISTING_CAP] if path in test_files}
    return test_files, lint_files


def _ac_depth_failure(
    shortfalls: dict[str, list[str]], testid_violations: dict[str, list[str]], nav_wait_violations: dict[str, list[str]],
) -> tuple[str, dict[str, Any]]:
    """The GREEN-phase depth/convention feedback and report. Pure."""
    from .ac_coverage_gate import MIN_NON_E2E_TESTS_PER_AC

    detail = "; ".join(f"{ac}: {' and '.join(problems)}" for ac, problems in sorted(shortfalls.items()))
    testid_detail = "; ".join(
        f"{path}: {', '.join(snippets[:3])}" + (f" (+{len(snippets) - 3} more)" if len(snippets) > 3 else "")
        for path, snippets in sorted(testid_violations.items())
    )
    testid_paragraph = (
        f"\n\nThese e2e spec(s) locate elements by role/text/CSS instead of data-testid, which can "
        f"silently match a framework-injected element instead of the real one: {testid_detail} -- "
        f"use page.getByTestId(...) only."
        if testid_violations
        else ""
    )
    nav_wait_detail = "; ".join(
        f"{path}: {', '.join(snippets[:3])}" + (f" (+{len(snippets) - 3} more)" if len(snippets) > 3 else "")
        for path, snippets in sorted(nav_wait_violations.items())
    )
    nav_wait_paragraph = (
        f"\n\nThese e2e spec(s) use waitForNavigation() or a networkidle wait condition, which can "
        f"race a multi-hop redirect or never resolve: {nav_wait_detail} -- replace with a "
        f"locator-based assertion, e.g. expect(locator).toBeVisible()."
        if nav_wait_violations
        else ""
    )
    report = {"ac_depth_shortfalls": {ac: problems for ac, problems in sorted(shortfalls.items())}}
    if testid_violations:
        report["testid_violations"] = testid_violations
    if nav_wait_violations:
        report["nav_wait_violations"] = nav_wait_violations
    if not shortfalls:
        return (
            "Coverage meets the threshold, and per-AC test depth is fine, but the e2e spec "
            "convention(s) above are violated." + testid_paragraph + nav_wait_paragraph,
            report,
        )
    return (
        "Coverage meets the threshold, but these acceptance criteria are not tested deeply enough "
        f"-- each needs at least {MIN_NON_E2E_TESTS_PER_AC} test(s) BELOW the browser layer (unit "
        f"and/or integration), named with the criterion id so they can be attributed: {detail}\n\n"
        "A high coverage percentage does not mean each criterion is proven: one integration test "
        "through a small app can colour in every line while most criteria are only ever exercised "
        "through Playwright. Add the missing unit/integration tests -- do not weaken existing "
        "tests, and do not add browser tests to satisfy this." + testid_paragraph + nav_wait_paragraph,
        report,
    )


async def check_ac_depth(
    provider: SandboxProvider, thread_id: str, *, log: CheckLog | None = None
) -> tuple[str, dict[str, Any]] | None:
    """GREEN-phase per-AC depth: `(feedback, report)` when a criterion is under-tested, else None.

    Reuses ac_coverage_gate's counters so RED and GREEN measure identically -- only the threshold
    differs. `ui_relevant` is NOT consulted here: that flag lives in ac-to-tests' own coverage_plan,
    which this stage does not produce, so only the level-agnostic "tests below the browser layer"
    requirement is enforced at this phase.
    """
    log = log if log is not None else CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS)
    depth_checks = (CHECK_AC_DEPTH, CHECK_TESTID_LOCATORS, CHECK_NAV_WAITS)
    from .ac_coverage_gate import MIN_NON_E2E_TESTS_PER_AC, count_tests_per_ac, depth_shortfalls
    from .test_quality_checks import flaky_navigation_waits, non_testid_locators
    from ..spec_ledger import load_ledger

    entries = await load_ledger(provider, thread_id)
    # Live criteria only: a RETIRED AC's tests are deliberately deleted (deletion propagation), so
    # counting it here would demand >=MIN tests for a criterion whose tests must not exist --
    # a deterministic deadlock on every ticket that removes a feature.
    ac_ids = _live_ac_ids(entries)
    if not ac_ids:
        for check in depth_checks:
            log.skipped(check, "no live acceptance criteria in the spec ledger")
        return None  # no ledger, nothing to attribute -- never a fabricated failure

    test_files, lint_files = await _read_depth_test_files(provider, thread_id)
    if not test_files:
        for check in depth_checks:
            log.skipped(check, "no test files found")
        return None  # the coverage gate above already blocks a repo with no tests

    counts = count_tests_per_ac(ac_ids, test_files)
    shortfalls = depth_shortfalls(
        counts, ui_relevant=set(), min_non_e2e=MIN_NON_E2E_TESTS_PER_AC, test_files=test_files
    )
    # data-testid-only locator convention (2026-09-21): enforced here too, not just at
    # ac-to-tests -- minimal-code-to-green's own draft/audit can add or edit e2e specs (e.g. a
    # wireframe-coverage gap discovered mid-stage), so a violation introduced here would otherwise
    # go unchecked until e2e itself ran. See test_quality_checks.non_testid_locators' own docstring
    # for the live incident (a bare `input`/`getByRole` locator matching a Next.js Server Action's
    # own hidden field instead of the real one).
    testid_violations = non_testid_locators(lint_files)
    # waitForNavigation()/networkidle anti-pattern (2026-09-23): enforced here too, same reasoning
    # as the testid convention just above -- minimal-code-to-green can add/edit e2e specs, and a
    # violation introduced here is the same real defect as one introduced at ac-to-tests or
    # e2e-fix. See flaky_navigation_waits' own docstring for the live incident.
    nav_wait_violations = flaky_navigation_waits(lint_files)
    for check, found, what in (
        (CHECK_AC_DEPTH, shortfalls, "criterion(s) under-tested"),
        (CHECK_TESTID_LOCATORS, testid_violations, "spec file(s) use non-testid locators"),
        (CHECK_NAV_WAITS, nav_wait_violations, "spec file(s) use waitForNavigation/networkidle"),
    ):
        if found:
            log.failed(check, f"{len(found)} {what}: {', '.join(sorted(found)[:5])}")
        else:
            log.passed(check)
    if not shortfalls and not testid_violations and not nav_wait_violations:
        return None
    return _ac_depth_failure(shortfalls, testid_violations, nav_wait_violations)


# Task 13b (revised on review): one line per DISTINCT rejection reason inside verify_coverage
# below, including every reason folded into _missing_declared_frontend (2: signature absent,
# dependency absent) and _check_integration_fidelity (4: unhosted backend, missing OTel,
# frontend-local-storage-only, frontend-reimplements-its-own-backend) -- all defined in THIS
# file, so none of it is out-of-scope delegation. check_ac_depth calls
# ac_coverage_gate.depth_shortfalls with test_files populated (not just the two PURE counting
# helpers, count_tests_per_ac/MIN_NON_E2E_TESTS_PER_AC) -- depth_shortfalls is itself a real
# multi-branch decision function, same shape as check_plan_linkage/_check_integration_fidelity,
# and gets the same unfolding: with test_files set (and content_dict NOT passed -- check_ac_depth
# never passes it, so category_spread's happy-path-only branch never fires here) it activates 5
# independent reject conditions, not 1: the min-non-e2e threshold, fiat-stub-test detection,
# absence-only-test detection, distinct-assertion-target padding, and near-duplicate-test-body
# detection. (ui_relevant is passed as an empty set by check_ac_depth on purpose -- see its own
# docstring -- so depth_shortfalls' e2e/ui_relevant branch can never fire here and is correctly
# NOT one of the 5.)
MINIMAL_CODE_TO_GREEN_HARD_RULES: tuple[str, ...] = (
    "You must write real application code -- a repository containing only test files and "
    "pipeline artifacts, with no project manifest and no source files, is rejected outright.",
    "If the approved Tech Stack declares a frontend framework, its source-file signature must "
    "actually exist in the tree -- a framework with no matching source file is rejected.",
    "If the approved Tech Stack declares a frontend framework, some package.json in the repo "
    "must really depend on it -- a signature file with no matching manifest dependency is "
    "rejected.",
    "If the approved Tech Stack declares a backend framework, it must be a real hosted HTTP "
    "service (a web-SDK project plus an entry point that builds a running app and maps "
    "endpoints) -- a plain class library with no host is rejected.",
    "Every declared framework, frontend and backend alike, must show real OpenTelemetry "
    "instrumentation somewhere in its project or entry files -- total absence is rejected.",
    "If a backend is declared, the frontend must actually call it over HTTP -- persisting "
    "state only to localStorage/sessionStorage/IndexedDB with no backend call at all is "
    "rejected.",
    "If the frontend has its own API route handlers, they must forward (proxy) to the "
    "declared backend, not reimplement its state themselves with no outbound call -- a "
    "same-origin fetch to your own route handler does not count as calling the backend.",
    "You must actually produce a real, parseable coverage report (Cobertura XML or istanbul "
    "json-summary) from a real run using this stack's correct tooling -- an unreadable or "
    "missing artifact is treated as an infrastructure failure, not a coverage gap, and blocks "
    "just the same.",
    "The production code you add or change must never switch sign-in off: no token-validation flag set to "
    "false or custom signature validator, no PyJWT verify_*: False, no ignoreExpiration or \"none\" "
    "algorithm, no common/organizations tenant, no Auth.js Credentials provider, no password compared "
    "with a literal, no test or fake authentication handler outside a test project -- and when sign-in "
    "is enforced, every role your checks name that the code did not already check must be a role in "
    "the repository's catalog.",
    "Every data-testid in the approved wireframe of a screen this ticket changes "
    "(.ai-dev-workflow/plan/wireframes/<screen>.html) must appear in the application's source as a whole "
    "quoted string (data-testid=\"note-row\", never an id-suffixed `note-row-${id}`) -- an element of that "
    "wireframe the code never renders is rejected.",
    "Never broaden a coverage-exclusion config (coverage.runsettings, .c8rc.json, etc.) beyond "
    "the known-safe generated-code patterns to dodge the threshold -- that is gaming the gate, "
    "not legitimate exclusion.",
    "Coverage must meet the 95% threshold for BOTH line rate and branch rate.",
    "Once coverage clears the threshold, every eligible acceptance criterion still needs at "
    "least 2 real tests below the browser layer (unit and/or integration) -- a high aggregate "
    "percentage does not excuse a criterion proven only through Playwright.",
    "None of an acceptance criterion's tests below the browser layer may fail by fiat "
    "(Assert.True(false), Assert.Fail, expect(true).toBe(false), or similar placeholder "
    "bodies) -- write the real arrange-act-assert against the not-yet-existing API; a "
    "compile/module-resolution failure is the expected RED signal here, not a hardcoded "
    "failure.",
    "None of an acceptance criterion's tests may assert absence (toHaveCount(0), .not.*, "
    "resolves.toBeUndefined(), Assert.Null/False, and similar) before any assertion that "
    "something is present -- put a positive anchor first, or the test passes just as well "
    "against a blank screen or a function that does nothing.",
    "Once an acceptance criterion has enough asserting tests to be checked, they must cover "
    "at least 2 distinct assertion targets -- multiple tests that assert the same expression "
    "with only a different literal count as one test, not several.",
    "None of an acceptance criterion's tests may be a near-duplicate body of another test for "
    "the same criterion (very high body similarity) -- if the cases are the SAME SHAPE and "
    "differ only in inputs and expected values, fold them into ONE table-driven test instead "
    "(it.each/test.each/describe.each, xUnit [Theory]+[InlineData], NUnit [TestCase], pytest "
    "@pytest.mark.parametrize) rather than hand-writing near-duplicates, which still counts as "
    "only one test toward the depth minimum above; only when the cases are genuinely different "
    "behaviors must a near-duplicate differ in what it ASSERTS (a different observable, or the "
    "same behavior tested at a different layer), not just how it is arranged.",
)

# Advisory, not deterministic-check-backed -- unlike MINIMAL_CODE_TO_GREEN_HARD_RULES above, none
# of these has (or needs) a hard gate branch; they steer the model away from specific defect
# classes an adversarial audit already had to catch by hand. Distilled from four separate
# unresolved-audit-finding REDRAFTs on the same live run (session f0fef8ba, minimal-code-to-green
# cycles 2-5): a retracted-but-still-written claim and a citation to test files
# (test_optimizer_constraints.py/test_optimizer_run.py) that were named in an earlier planning doc
# but never actually implemented; an e2e test that restored a mutated setting as a plain sequential
# step instead of try/finally, corrupting the setting for a later test in the same file on any
# mid-test failure; a Playwright webServer command (`uv run uvicorn ...`) written for a FastAPI
# backend that only ever had a plain requirements.txt, never a pyproject.toml/uv.lock -- silently
# breaking e2e execution end-to-end; and (found by a human reviewing the actual screenshots the
# suite's own `screenshot: "on"` config captured, not by any gate or audit here) every signed-in
# screen -- Evaluator, Optimizer, Portfolios, Funds Universe, Admin Settings -- rendering as
# completely unstyled raw HTML across an entire 62-spec passing run, while the two pre-login
# screens (Home, Sign-in) rendered fully styled. Every text/value assertion in all 62 specs still
# passed, because none of them asserted on layout or styling at all -- a severe, 100%-reproducible
# visual defect that a full green e2e run, a clean coverage gate, and a zero-finding audit all
# missed simultaneously, simply because nothing in this pipeline ever looked at the pixels.
MINIMAL_CODE_TO_GREEN_QUALITY_GUIDANCE: tuple[str, ...] = (
    "Every comment, docstring, known_gaps or limitations entry, or memory-file note that names a specific file "
    "path must be verified to actually exist in the repository (Glob/Grep it) before you write "
    "it -- citing a path from an earlier stage's planning document as if it were implemented, "
    "when it was only ever planned, is a fabrication even when the underlying claim it supports "
    "is otherwise true.",
    "A test that mutates shared, persistent state as part of its own body (a database row, a "
    "config value, an app setting) -- not merely asserting on state a fixture already set up -- "
    "must restore that state in a try/finally or an afterEach hook, never as a plain sequential "
    "step at the end of the test body; a failed assertion between the mutation and the restore "
    "must not leave the mutated value in place for a later test in the same file.",
    "Before writing any command that starts, builds, or tests a DIFFERENT part of this app than "
    "the file you are currently editing (a Playwright webServer entry, a CI script, a README "
    "instruction) -- especially one in a different language/runtime -- check TWO things first: "
    "(1) `.ai-dev-workflow/manifest.json`'s `toolchain.available` map, a deterministic `command -v` "
    "probe of this sandbox, to confirm the tool you are about to invoke (uv, pnpm, poetry, ...) is "
    "even installed here -- a `false`/missing entry means it genuinely is not on PATH, full stop; "
    "(2) that target's own manifest (requirements.txt/pyproject.toml/uv.lock, package.json, etc.) "
    "to confirm it is the convention THIS SPECIFIC sub-project actually uses, since a tool being "
    "installed somewhere in the sandbox does not mean every app in this repo uses it. Do not "
    "assume a modern convention applies just because it is common elsewhere; a wrong manager "
    "silently breaks whatever consumes that command without ever showing up as a code review "
    "finding.",
    "After a Playwright e2e run passes, actually LOOK at a sample of the screenshots it captured "
    "(your Read tool renders images) across every distinct screen/persona your changes touch -- "
    "do not treat passing assertions as proof a page looks right. A test that only checks text "
    "content or a computed value passes exactly the same whether the page is fully styled or "
    "raw unstyled HTML with zero CSS applied; a full green e2e run, a clean coverage gate, and a "
    "zero-finding audit can all miss a page that renders completely unstyled simultaneously, "
    "because none of them look at the pixels. If a screenshot shows missing styling (no visible "
    "spacing/color/typography where the page clearly should have it), a misaligned layout, or a "
    "value in the wrong place, treat that as a real, reportable defect -- investigate and fix "
    "the actual cause, or disclose it in known_gaps; never assume the screenshot itself must be "
    "wrong without verifying against the running app. Screens behind sign-in only render signed "
    "in during the platform's e2e lap; a run you start yourself shows the sign-in page for them, "
    "so review those screens from the e2e lap's screenshots.",
)


# Per-sub-check rows for verify_coverage (gates/checks.py). The structural checks' failures are
# content problems that this gate nonetheless reports under report["infra_error"] (so graph.py
# routes them on the infra retry budget) -- they are recorded as `infra` to match that routing,
# with _INFRA_LABEL_NOTE in the detail so nobody reads them as platform faults.
_INFRA_LABEL_NOTE = " (a content problem, reported under infra_error by this gate)"
CHECK_APP_SOURCE = Check(
    "code.app_source", "Application source exists",
    "Checks the stage actually wrote application source files, not just tests and pipeline "
    "artifacts -- with no app there is nothing to build, measure, or ship.",
    "blocking",
)
CHECK_FRONTEND_PRESENT = Check(
    "code.frontend_present", "Declared frontend is really built",
    "Checks the frontend framework the Tech Stack approved has real source files or a real "
    "package.json dependency, so a backend-only delivery can't pass as the approved app.",
    "collected", "only when the tech stack has a frontend framework",
)
CHECK_BACKEND_HOSTED = Check(
    "code.backend_hosted", "Declared backend is a hosted service",
    "Checks the declared backend is a running HTTP service (web project plus an entry point that "
    "maps endpoints), not a class library nothing invokes -- a library can hit any coverage number "
    "while proving nothing about the product.",
    "collected", "only when the tech stack has a backend framework",
)
CHECK_OTEL = Check(
    "code.otel", "OpenTelemetry instrumentation present",
    "Checks every declared framework shows real OpenTelemetry setup, so a failure can be traced to "
    "the handler or call that actually broke instead of only a symptom.",
    "collected", "only when the tech stack declares frameworks",
)
CHECK_FRONTEND_CALLS_BACKEND = Check(
    "code.frontend_calls_backend", "Frontend calls the backend",
    "Checks the frontend talks to the backend over HTTP instead of keeping all its state in browser "
    "storage, which would leave the two halves of the app disconnected.",
    "collected", "only when the tech stack has a backend framework",
)
CHECK_NO_DUPLICATE_BACKEND = Check(
    "code.no_duplicate_backend", "Frontend API routes forward to the backend",
    "Checks the frontend's own API route handlers proxy to the declared backend rather than "
    "re-implementing its logic, which would make the real backend dead code.",
    "collected", "only when the tech stack has a backend framework",
)
CHECK_AUTH_STATIC = Check(
    "code.auth_static", "No sign-in bypass in this run's code",
    "Checks the lines this run added or changed don't switch sign-in off (token validation off, a fake "
    "or test sign-in outside a test project, a password compared with a literal) and, when sign-in is "
    "enforced, check only roles from the repository's catalog -- caught before the coverage run, not at exit.",
    "blocking", "only when the run's start commit is known",
)
CHECK_WIREFRAME_TESTIDS = Check(
    "code.wireframe_testids", "Changed screens render their wireframe's elements",
    "Checks every data-testid the approved wireframe of a screen this ticket changes declares appears in the "
    "application's source, so an element the code never built is caught here, not by the compliance audit.",
    "blocking", "only when an approved wireframe of a screen this ticket touches names its elements",
)
CHECK_COVERAGE_MEASURED = Check(
    "code.coverage_measured", "Coverage report produced",
    "Checks every coverage command really ran cleanly and produced a fresh, readable report at the "
    "path it declares; one missing report means there is no number to judge (never one from the "
    "rest), so it counts as an infrastructure failure.",
    "blocking", "always",
)
CHECK_EXCLUSION_GAMING = Check(
    "code.exclusion_gaming", "No coverage-exclusion gaming",
    "Checks coverage-exclusion config only skips known generated or vendor code, so the threshold "
    "can't be met by hiding real code from measurement.",
    "blocking", "always",
)
CHECK_COVERAGE_THRESHOLD = Check(
    "code.coverage_threshold", "Line and branch coverage meet threshold",
    f"Checks both line and branch coverage reach {MIN_COVERAGE_PERCENT}%, so untested paths -- "
    "especially error and edge-case branches -- don't ship unnoticed.",
    "blocking", "always",
)
_DEPTH_CONDITION = "only when there are live acceptance criteria and tests"
CHECK_AC_DEPTH = Check(
    "code.ac_depth", "Each criterion tested below the browser",
    "Checks every live acceptance criterion has enough real unit/integration tests (no fiat "
    "failures, absence-only, padded or near-duplicate tests) -- high coverage alone doesn't prove "
    "each criterion works.",
    "collected", _DEPTH_CONDITION,
)
CHECK_TESTID_LOCATORS = Check(
    "code.testid_locators", "E2E specs use data-testid locators",
    "Checks browser tests locate elements only by data-testid, since role/text/CSS locators can "
    "silently match a framework-injected element instead of the real one.",
    "collected", _DEPTH_CONDITION,
)
CHECK_NAV_WAITS = Check(
    "code.nav_waits", "No flaky navigation waits",
    "Checks browser tests avoid waitForNavigation() and networkidle waits, which race redirects or "
    "never resolve and make the suite flaky.",
    "collected", _DEPTH_CONDITION,
)
CHECK_DESIGN_TOKENS = Check(
    "code.design_tokens", "Colors follow the design tokens",
    "Checks the lines this run changed set colors through the DESIGN.md tokens in design/tokens.css, "
    "with no hex, named or rgb()/hsl()-style color written in a style, and that design/tokens.css "
    "itself is still what this run's DESIGN.md generates, so the app matches its approved look.",
    "blocking", "only for a UI stack whose DESIGN.md is free of lint errors and was written to the repository this run",
)
CHECK_RESPONSIVE_WIDTHS = Check(
    "code.responsive_widths", "Fixed widths fit a phone screen",
    f"Checks the lines this run changed set no width, min-width, grid columns or non-shrinking flex "
    f"basis wider than the {MIN_VIEWPORT_PX}px narrowest screen, unless a breakpoint at least that wide "
    "or a fluid max-width covers it, so no page scrolls sideways on a phone.",
    "blocking", "only for a UI stack, on a run started since this check shipped",
)
VERIFY_CHECKS: tuple[Check, ...] = (
    CHECK_APP_SOURCE, CHECK_FRONTEND_PRESENT, CHECK_BACKEND_HOSTED, CHECK_OTEL,
    CHECK_FRONTEND_CALLS_BACKEND, CHECK_NO_DUPLICATE_BACKEND, CHECK_AUTH_STATIC, CHECK_WIREFRAME_TESTIDS,
    CHECK_COVERAGE_MEASURED,
    CHECK_EXCLUSION_GAMING, CHECK_COVERAGE_THRESHOLD, CHECK_AC_DEPTH, CHECK_TESTID_LOCATORS,
    CHECK_NAV_WAITS, CHECK_DESIGN_TOKENS, CHECK_RESPONSIVE_WIDTHS,
)
VERIFY_GATE_ID = "minimal-code-to-green_verify"

# code.auth_static (Phase 2 P1): the no_auth_bypass pack over this run's own new lines.
_HUNK_RE = re.compile(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_BINARY_DIFF_RE = re.compile(r"Binary files (?:a/.+|/dev/null) and b/(.+) differ")
_COMMIT_ID_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")  # SHA-1 or SHA-256, as rev-parse prints it
_AUTH_STATIC_FIX = (
    "Keep token validation on, sign users in only through the configured identity provider, and check "
    "only roles from the repository's catalog. A relaxation only tests need belongs in a test file or "
    "test project, never in the app's code."
)


def added_lines(patch: str) -> dict[str, dict[int, str] | None]:
    """`git diff -U0` output -> {path: {new-side line number: added text}}, None = the whole file
    counts as added (a `Binary files ... differ` line: a -diff/binary attribute leaves no hunk, so fail
    closed, A19). A `+++ b/<path>` line is a file header only between `diff --git` and the first `@@`,
    so an added line reading `+++ b/x` can't re-point later hunks. Deleted files (`+++ /dev/null`,
    `... and /dev/null differ`) and C-quoted paths are left out. Pure."""
    out: dict[str, dict[int, str] | None] = {}
    current: dict[int, str] | None = None  # the file whose added lines are being collected
    in_header = False
    line_no = left = 0
    for raw in patch.split("\n"):  # never splitlines(): git prints content raw, and \f or \r is not a line
        if raw.startswith("diff --git "):
            in_header, current, left = True, None, 0
        elif in_header and raw.startswith("+++ "):
            target = raw[4:].removesuffix("\t")
            current = out.setdefault(target[2:], {}) if target.startswith("b/") else None
        elif in_header and (binary := _BINARY_DIFF_RE.fullmatch(raw)):
            out[binary.group(1)] = None
        elif hunk := _HUNK_RE.match(raw):
            in_header = False
            line_no, left = int(hunk.group(1)), int(hunk.group(2) or "1")
        elif not in_header and left and current is not None and raw.startswith("+"):
            current[line_no] = raw[1:]
            line_no, left = line_no + 1, left - 1
    return out


def _change_listing_command(base: str) -> str:
    """`git diff -U0` from `base` (a shell-quoted full commit id), a `#untracked` line, then the untracked
    files. The marker is shell-quoted: an unquoted `echo #untracked` is a comment. --attr-source and the
    emptied attributesFile keep a .gitattributes this run added (a clean filter, -diff) out of the
    listing (A55/R3-11); replace objects off, so the start commit is the start commit."""
    return (
        f"GIT_NO_REPLACE_OBJECTS=1 git --attr-source={base} "
        "-c core.attributesFile=/dev/null -c core.quotePath=false -c core.fsmonitor=false diff -U0 --no-color "
        f"--no-ext-diff --no-textconv --no-renames --src-prefix=a/ --dst-prefix=b/ {base} -- && "
        f"echo {shlex.quote('#untracked')} && "
        "git -c core.quotePath=false -c core.fsmonitor=false ls-files --others --exclude-standard"
    )


def _pack(paths: list[str], build: Callable[[list[str]], str]) -> list[list[str]]:
    """`paths` in order, in as few batches as keep each `build(batch)` within the live exec budget; a
    lone over-long path gets its own batch (config_inventory._read_files' rule)."""
    batches: list[list[str]] = []
    for path in paths:
        if batches and len(build([*batches[-1], path])) <= config.EXEC_CMD_BUDGET_CHARS:
            batches[-1].append(path)
        else:
            batches.append([path])
    return batches


def _line_roles(lines: list[str]) -> list[str]:
    """The role values role checks name, read ONE LINE AT A TIME, as the start commit's line-oriented
    `git grep -o` reads them, so both sides see the same checks (A52). Joined text let
    _ROLE_CHECK_RE's whitespace and argument patterns cross lines: a moved multi-line RequireRole list
    read as new roles, and an open `RequireRole(` paired with a quoted literal on the next line or in
    the next file. A role check spanning lines is seen by neither side (Known limitation). Distinct
    exact spellings, first seen first: each one is judged against the case-sensitive catalog."""
    from .. import config_inventory

    return list(dict.fromkeys(v for line in lines for v in config_inventory.extract_role_values(line)))


def _semgrep_command(files: list[str]) -> str:
    """The scan box's semgrep, by absolute path (codescan's tool facts), with the bypass pack alone (the scan
    image's own copy, at repo_scan.BYPASS_RULES_FILE), under a fresh HOME of its own (semgrep writes ~/.semgrep)."""
    from codescan import settings as codescan_settings

    from .. import repo_scan

    return (
        f'h=$(mktemp -d) && HOME="$h" SEMGREP_ENABLE_VERSION_CHECK=0 {codescan_settings.TOOL_BINARIES["semgrep"]} scan '
        f"--config {shlex.quote(repo_scan.BYPASS_RULES_FILE)} --metrics=off --disable-nosem "
        "--x-ignore-semgrepignore-files --max-target-bytes 0 --timeout 0 --json --quiet -- "
        + " ".join(shlex.quote(f) for f in files) + '; s=$?; rm -rf "$h"; exit $s'
    )


async def _auth_change_listing(exec_: Any, stderr: Any, q: str) -> tuple[dict[str, Any], str | None]:
    """The lines this run added or changed since the start commit (untracked files whole, as None).
    Returns (added, an infra detail or None)."""
    listing = await exec_(f"echo {shlex.quote('#rules')} && {_change_listing_command(q)}", "platform")
    out = (listing.stdout or "").split("\n")  # as in added_lines: a \f in an added line is not a line break
    if out[:1] != ["#rules"]:
        return {}, f"the change listing did not run (exit {listing.returncode}): {stderr(listing)}"
    if "#untracked" not in out or not listing.ok:
        return {}, f"the change listing failed (exit {listing.returncode}): {stderr(listing)}"
    cut = out.index("#untracked")
    added = added_lines("\n".join(out[1:cut]))
    added.update(dict.fromkeys((p for p in out[cut + 1:] if p and not p.startswith('"')), None))
    return added, None


def _bypass_scan_targets(added: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The pack's include globs and the changed files it reads (never a test file or a
    pipeline-owned path). Returns (globs, scanned). Pure."""
    from .. import repo_scan
    from .write_scope_checks import _is_pipeline_owned

    globs = sorted({g for includes in repo_scan.BYPASS_RULE_INCLUDES.values() for g in includes})
    scanned = sorted(
        p for p, lines in added.items()
        if (lines is None or lines)
        and any(fnmatchcase(p.rsplit("/", 1)[-1], g) for g in globs)
        and not _is_pipeline_owned(p) and not repo_scan.is_bypass_test_path(p)
    )
    return globs, scanned


async def _semgrep_bypass_problems(
    exec_: Any, stderr: Any, scanned: list[str], added: dict[str, Any],
) -> tuple[list[str], str | None]:
    """The no_auth_bypass pack's hits on the added/changed lines. Returns (problems, infra detail or None)."""
    problems: list[str] = []
    for batch in _pack(scanned, _semgrep_command):
        result = await exec_(_semgrep_command(batch), "agent:verify")
        try:
            hits = [
                (h["path"], int(h["start"]["line"]), int(h["end"]["line"]), " ".join(str(h["extra"]["message"]).split()))
                for h in json.loads(result.stdout or "")["results"]
            ] if result.ok else None
        except (ValueError, KeyError, TypeError):
            hits = None
        if hits is None:
            return problems, f"semgrep failed (exit {result.returncode}): {stderr(result) or 'no JSON results'}"
        for path, start, end, message in hits:
            if path not in added:  # path normalisation went wrong: never drop a hit silently
                return problems, f"semgrep reported a path it was not given: {path}"
            if (lines := added[path]) is None or any(n in lines for n in range(start, end + 1)):
                problems.append(f"{path}:{start}: {message}")
    return problems, None


async def _semgrep_in_box(
    provider: SandboxProvider, thread_id: str, stderr: Any, scanned: list[str], added: dict[str, Any],
) -> tuple[list[str], str | None]:
    """_semgrep_bypass_problems in one scan box on a snapshot of the live tree (sandbox/scan_box.py: the
    workspace ships no scanner). Nothing to scan opens no box; a box that cannot start is infra."""
    from ..sandbox import scan_box

    if not scanned:
        return [], None
    async with contextlib.AsyncExitStack() as stack:
        try:
            box = await stack.enter_async_context(scan_box.open_box(
                provider, thread_id, source="live",
                lifetime_seconds=int(config.REPO_SCAN_TOOL_TIMEOUT_SECONDS) * (len(_pack(scanned, _semgrep_command)) + 2),
            ))
        except Exception as exc:  # noqa: BLE001 -- infra, never a crash of the gate
            return [], f"the scan box did not start: {exc}"

        async def _exec(command: str, _runs_as: str) -> ExecResult:
            """Runs one command in the box under the live repo-scan timeout."""
            return await box.exec_in_sandbox(thread_id, command, runs_as="box", timeout_seconds=config.REPO_SCAN_TOOL_TIMEOUT_SECONDS)

        return await _semgrep_bypass_problems(_exec, stderr, scanned, added)


async def _changed_role_texts(
    exec_: Any, stderr: Any, *, scanned: list[str], added: dict[str, Any], ere: str,
) -> tuple[list[str], str | None]:
    """The changed lines the role check reads: each scanned file's added lines in hand, and the role grep's
    matches over every whole (untracked or binary-diffed) file, batched to the exec budget. Returns (texts,
    None), or ([], the failed grep's infra detail)."""
    texts = [t for p in scanned if (lines := added[p]) is not None for t in lines.values()]

    def _grep(files: list[str]) -> str:
        """The role grep over one batch of files: every role-check match, one per line, binary content read as
        text."""
        # -a: a NUL byte must not turn a match into `Binary file ... matches`.
        return f"grep -a -hoE -e {shlex.quote(ere)} -- " + " ".join(shlex.quote(f) for f in files)

    for batch in _pack([p for p in scanned if added[p] is None], _grep):
        result = await exec_(_grep(batch), "agent:verify")
        if result.returncode not in (0, 1):
            return [], f"the role grep failed (exit {result.returncode}): {stderr(result)}"
        texts += (result.stdout or "").split("\n")
    return texts, None


async def _role_catalog_problems(
    exec_: Any, stderr: Any, app_auth: dict[str, Any], *, scanned: list[str], added: dict[str, Any], q: str,
    globs: list[str],
) -> tuple[list[str], str, str | None]:
    """Under posture enforce/blocked (A34), every role a role check on the changed lines names must
    be a catalog value unless the start commit already checks it (A7, A52: such a role is only
    noted). Returns (problems, the roles note, infra detail or None)."""
    from .. import config_inventory

    if app_auth.get("posture") not in ("enforce", "blocked"):
        return [], "roles not checked (sign-in is not enforced)", None
    ere = config_inventory._ROLE_GREP_ERE
    texts, infra = await _changed_role_texts(exec_, stderr, scanned=scanned, added=added, ere=ere)
    if infra is not None:
        return [], "", infra
    result = await exec_(
        f"GIT_NO_REPLACE_OBJECTS=1 git -c core.fsmonitor=false grep -a -hoE -e {shlex.quote(ere)} {q} -- "
        + " ".join(shlex.quote(g) for g in globs),
        "platform",
    )
    if result.returncode not in (0, 1):
        return [], "", f"the start commit's role grep failed (exit {result.returncode}): {stderr(result)}"
    start_roles = _line_roles((result.stdout or "").split("\n"))
    problems, roles_note = _catalog_verdict(app_auth, texts, start_roles)
    return problems, roles_note, None


def _catalog_verdict(app_auth: dict[str, Any], texts: list[str], start_roles: list[str]) -> tuple[list[str], str]:
    """The role check's verdict: one problem per role the changed lines check that is neither in the catalog nor
    checked by the start commit (case-insensitive, A52), and the note naming the start commit's own roles
    outside the catalog (noted, never judged, A7). Pure."""
    known = {r.lower() for r in start_roles}
    catalog = {r.get("value") if isinstance(r, dict) else r for r in app_auth.get("roles") or []}
    problems = [
        f"role '{v}' is checked in the code but is not in this repository's role catalog -- add it in "
        "Repository Settings, or use a catalog role"
        for v in _line_roles(texts)
        if v.lower() not in known and v not in catalog
    ]
    outside = [v for v in start_roles if v not in catalog]
    roles_note = "roles within the catalog" + (
        f"; pre-existing role(s) outside the catalog, not judged: {', '.join(outside)} -- add them in "
        "Repository Settings" if outside else ""
    )
    return problems, roles_note


async def _check_auth_static(
    provider: SandboxProvider, thread_id: str, state: Mapping[str, Any] | None, *, log: CheckLog,
) -> tuple[str, dict[str, Any]] | None:
    """code.auth_static: the no_auth_bypass pack over the lines this run added or changed since
    `run_baseline_commit` (untracked and binary-diffed files whole), in every file the pack reads
    except test files and pipeline-owned paths; under posture enforce/blocked (A34), every role a
    role check on those lines names must be a catalog value unless the start commit already checks it
    (A7, A52: such a role is only noted). A pre-existing bypass line never blocks here; exit criterion
    1 grades it against the baseline. Every exec is bounded by the live repo-scan timeout (C-7) and
    never on the agent's PATH: platform git (the pinned git dir) lists the change and greps the start
    commit; the role grep reads the agent's files, so it runs as `agent:verify` (R5) -- a root-owned
    binary, and an agent-chosen file name never meets a platform refusal; semgrep reads a snapshot of
    them in a scan box (_semgrep_in_box). None = passed or skipped; else (feedback, report)."""
    from ..graph import get_app_auth

    base = (state or {}).get("run_baseline_commit")
    if state is None or not base:
        log.skipped(CHECK_AUTH_STATIC, "no run state with a start commit to diff against")
        return None

    async def _exec(command: str, runs_as: str) -> ExecResult:
        """Runs one command in the sandbox under the live repo-scan timeout, as the given user."""
        return await provider.exec_in_sandbox(
            thread_id, command, timeout_seconds=config.REPO_SCAN_TOOL_TIMEOUT_SECONDS, runs_as=runs_as,
        )

    def _stderr(result: ExecResult) -> str:
        """A command's stderr, trimmed to the verify-check detail budget (head and tail kept)."""
        return truncate_middle((result.stderr or "").strip(), config.AIDW_VERIFY_CHECK_DETAIL_HEAD_CHARS,
                               config.AIDW_VERIFY_CHECK_DETAIL_TAIL_CHARS)

    def _infra(detail: str) -> tuple[str, dict[str, Any]]:
        """Records the sign-in bypass check as an infrastructure failure and returns its (feedback, report)
        pair."""
        log.infra(CHECK_AUTH_STATIC, detail)
        return (
            f"The sign-in bypass check could not run -- an infrastructure failure, not a problem in your "
            f"code: {detail}",
            {"infra_error": "auth_static_unavailable"},
        )

    # Only a full commit id reaches a command (fail closed): every git call below takes the base as a
    # revision, and anything else (a ref name, an option, a short or upper-case id) is no start commit.
    if not isinstance(base, str) or not _COMMIT_ID_RE.fullmatch(base):
        return _infra("the run's start commit is not a full commit id (40 or 64 lowercase hex characters)")

    q = shlex.quote(base)
    added, infra_detail = await _auth_change_listing(_exec, _stderr, q)
    if infra_detail is not None:
        return _infra(infra_detail)
    globs, scanned = _bypass_scan_targets(added)

    problems, infra_detail = await _semgrep_in_box(provider, thread_id, _stderr, scanned, added)
    if infra_detail is not None:
        return _infra(infra_detail)

    role_problems, roles_note, infra_detail = await _role_catalog_problems(
        _exec, _stderr, get_app_auth(state), scanned=scanned, added=added, q=q, globs=globs,  # type: ignore[arg-type]
    )
    if infra_detail is not None:
        return _infra(infra_detail)
    problems += role_problems

    if problems:
        log.failed(CHECK_AUTH_STATIC, f"{len(problems)} problem(s), first: {problems[0]}")
        return (
            "Sign-in is switched off or widened in the code this run wrote:\n"
            + "".join(f"- {p}\n" for p in problems) + "\n" + _AUTH_STATIC_FIX,
            {"auth_static": problems},
        )
    paths = truncate_middle(", ".join(scanned) or "none", config.AIDW_VERIFY_CHECK_DETAIL_HEAD_CHARS,
                            config.AIDW_VERIFY_CHECK_DETAIL_TAIL_CHARS)
    log.passed(CHECK_AUTH_STATIC, f"{len(scanned)} changed file(s) clean: {paths}; {roles_note}")
    return None


async def _required_testids(
    provider: SandboxProvider, thread_id: str, run_id: str, stages: dict[str, Any],
) -> tuple[dict[str, Any], str | None]:
    """The data-testids each approved wireframe of a touched screen names, from checkpointed state
    (never the agent-writable repo copies) and the ledger. Returns (required, a skip detail or None)."""
    from ..schemas import presence_values
    from ..spec_ledger import load_ledger
    from .wireframe_testid_checks import required_testids, touched_ac_ids

    wireframes = presence_values(((stages.get("plan") or {}).get("approved_content") or {}).get("wireframes"))
    if not wireframes:
        return {}, "no approved wireframes in this run's plan"
    bug_affected = ((stages.get("specification") or {}).get("approved_content") or {}).get("bug_affected_ac_ids")
    touched = touched_ac_ids(await load_ledger(provider, thread_id), run_id, set(bug_affected or []))
    required = {screen: ids for screen, ids in required_testids(wireframes, touched).items() if ids}
    if not required:
        return required, "no approved wireframe of a screen this ticket touches names an element"
    return required, None


async def _testid_candidates(
    provider: SandboxProvider, thread_id: str, searched: list[str], grep: Callable[[list[str]], str],
) -> tuple[list[str], str | None]:
    """The searched files holding any required data-testid, by one fixed-string grep per exec-budget batch run
    as `agent:verify` (R5). Returns (candidates, None), or ([], the failed grep's infra detail)."""
    candidates: list[str] = []
    for batch in _pack(searched, grep):
        result = await provider.exec_in_sandbox(thread_id, grep(batch), runs_as="agent:verify")
        if result.returncode not in (0, 1):  # 1 = no file in the batch holds any of them
            return [], f"the source grep failed (exit {result.returncode}): {(result.stderr or '').strip()}"
        candidates += [p for p in (result.stdout or "").split("\n") if p.strip()]
    return candidates, None


async def _missing_wireframe_testids(
    provider: SandboxProvider, thread_id: str, required: dict[str, Any], source_files: list[str],
) -> tuple[dict[str, Any], list[str], str | None]:
    """One grep per batch finds the candidate files, which are then read -- both as `agent:verify`
    (R5). Returns (missing, unsearched paths, an infra detail or None)."""
    from .. import config_inventory
    from .wireframe_testid_checks import missing_testids

    patterns = " ".join(f"-e {shlex.quote(t)}" for t in sorted({t for ids in required.values() for t in ids}))

    def _grep(files: list[str]) -> str:
        """A fixed-string grep that lists which files in one batch contain any required data-testid."""
        return f"grep -a -l -F {patterns} -- " + " ".join(shlex.quote(f) for f in files)

    searched = [p for p in source_files if config_inventory._repo_path_ok(p)]
    unsearched = [p for p in source_files if not config_inventory._repo_path_ok(p)]
    candidates, failed = await _testid_candidates(provider, thread_id, searched, _grep)
    if failed is not None:
        return {}, unsearched, failed
    texts = await config_inventory._read_files(provider, thread_id, candidates)
    unread = [p for p, text in texts.items() if text is None]
    if unread:
        return {}, unsearched, f"could not read {', '.join(unread)}"
    return missing_testids(required, texts), unsearched, None  # type: ignore[arg-type]  # None ruled out above


def _wireframe_testids_failure(
    missing: dict[str, Any], unsearched: list[str],
) -> tuple[str, str, dict[str, Any]]:
    """The failed row's detail, the redraft feedback and the report. Pure."""
    lines = [f"- {screen} (.ai-dev-workflow/plan/wireframes/{screen}.html): {', '.join(ids)}" for screen, ids in missing.items()]
    unsearched_note = (
        f"Not searched (a file name the platform can't read safely -- non-ASCII, #, ~ or '): "
        f"{', '.join(unsearched)}. A value rendered only there counts as missing; rename the file."
        if unsearched else ""
    )
    detail = truncate_middle(
        "; ".join([*(line[2:] for line in lines), *([unsearched_note] if unsearched_note else [])]),
        config.AIDW_VERIFY_CHECK_DETAIL_HEAD_CHARS, config.AIDW_VERIFY_CHECK_DETAIL_TAIL_CHARS,
    )
    report: dict[str, Any] = {"wireframe_testids_missing": missing}
    if unsearched:
        report["wireframe_testids_unsearched"] = unsearched
    feedback = (
        "The approved wireframes of screens this ticket changes name elements your code never renders -- "
        "render each one with exactly this data-testid (any element, any framework; the value must appear "
        "in the application's source as a whole quoted string -- data-testid=\"note-row\", not an id-suffixed "
        "`note-row-${id}` -- and not only in a test):\n" + "\n".join(lines)
        + (f"\n\n{unsearched_note}" if unsearched_note else "")
    )
    return detail, feedback, report


async def _check_wireframe_testids(
    provider: SandboxProvider, thread_id: str, run_id: str, state: Mapping[str, Any] | None,
    source_files: list[str], *, log: CheckLog,
) -> tuple[str, dict[str, Any]] | None:
    """code.wireframe_testids: every data-testid of an approved wireframe citing a criterion this
    ticket touched (wireframe_testid_checks.touched_ac_ids, shared with the plan check and both Stop
    hooks) appears as a whole quoted string in an application source file. The wireframes and the
    bug-reopened ids come from checkpointed state, never the agent-writable repo copies; the ledger is
    the one check_ac_depth reads. One grep per batch finds the candidate files, which are then read --
    both as `agent:verify` (R5: never the agent's PATH). A source path the reader refuses
    (config_inventory._repo_path_ok: non-ASCII, `#`, `~`, `'`) can't be searched; when a value comes back missing those paths are named in the feedback
    rather than made an infra verdict, since a file name never heals on retry. None = passed or
    skipped; else (feedback, report)."""
    stages = (state or {}).get("stages") or {}
    required, skip = await _required_testids(provider, thread_id, run_id, stages)
    if skip is not None:
        log.skipped(CHECK_WIREFRAME_TESTIDS, skip)
        return None

    def _infra(detail: str) -> tuple[str, dict[str, Any]]:
        """Records the wireframe data-testid check as an infrastructure failure and returns its (feedback,
        report) pair."""
        detail = truncate_middle(detail, config.AIDW_VERIFY_CHECK_DETAIL_HEAD_CHARS, config.AIDW_VERIFY_CHECK_DETAIL_TAIL_CHARS)
        log.infra(CHECK_WIREFRAME_TESTIDS, detail)
        return (
            f"The wireframe data-testid check could not run -- an infrastructure failure, not a problem in "
            f"your code: {detail}",
            {"infra_error": "wireframe_testids_unavailable"},
        )

    missing, unsearched, infra_detail = await _missing_wireframe_testids(provider, thread_id, required, source_files)
    if infra_detail is not None:
        return _infra(infra_detail)
    if not missing:
        count = sum(len(ids) for ids in required.values())
        log.passed(CHECK_WIREFRAME_TESTIDS, f"{count} data-testid(s) of {len(required)} wireframe(s) rendered")
        return None
    detail, feedback, report = _wireframe_testids_failure(missing, unsearched)
    log.failed(CHECK_WIREFRAME_TESTIDS, detail)
    return feedback, report


async def _application_source_files(provider: SandboxProvider, thread_id: str) -> list[str]:
    """The app's own source files, tracked and untracked (code a stage just wrote is untracked
    until a later node commits it), minus pipeline-owned and test paths."""
    from .write_scope_gate import _is_pipeline_owned, _is_test_path  # lazy, like this module's other gate imports

    tracked = await provider.exec_in_sandbox(
        thread_id, "git ls-files && git ls-files --others --exclude-standard", runs_as="platform",
    )
    return [
        stripped for line in (tracked.stdout or "").splitlines()
        if (stripped := line.strip())
        and not _is_pipeline_owned(stripped)
        and not _is_test_path(stripped)
        and _is_application_source(stripped)
    ]


async def structural_preflight(thread_id: str, state: Any, provider: SandboxProvider) -> dict[str, Any] | None:
    """StageSpec.draft_prompt_context_from_repo_file for minimal-code-to-green: the integration
    checks verify_coverage runs (OpenTelemetry signal, a declared backend actually hosted and
    called), run against the app as it stands BEFORE the draft. On a later ticket the app already
    exists, and the draft works on the ticket alone: observed live, an app an earlier stage left
    without OpenTelemetry failed this gate after the draft, and the redraft spent half the stage's
    two-lap infra budget. None for a repo with no app source yet (the draft builds it all, under
    the same instructions) or when the check passes; best-effort, never fails the draft."""
    try:
        source_files = await _application_source_files(provider, thread_id)
        if not source_files:
            return None
        problem = await _check_integration_fidelity(
            provider, thread_id, source_files, log=CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS),
        )
    except Exception:  # noqa: BLE001 -- a prompt hint, never a reason to lose the draft
        logger.warning("structural preflight failed for thread_id=%s", thread_id, exc_info=True)
        return None
    return {"structural_preflight": problem} if problem else None


async def _structural_problems(
    provider: SandboxProvider, thread_id: str, source_files: list[str], *, log: CheckLog,
) -> tuple[list[str], list[str], dict[str, Any]]:
    """Both structural preconditions for a meaningful coverage measurement, aggregated: a declared
    frontend that was never really built, and integration fidelity. Returns (codes, reasons, report)."""
    structural_codes: list[str] = []
    structural_reasons: list[str] = []
    structural_report: dict[str, Any] = {}

    missing_ui = await _missing_declared_frontend(provider, thread_id, source_files, log=log)
    if missing_ui:
        structural_codes.append("declared_frontend_missing")
        structural_reasons.append(
            f"The approved Tech Stack declares {missing_ui} as this app's frontend, but the "
            "repository does not actually contain that frontend -- either it has no source "
            f"file for {missing_ui}, or its package.json never declares {missing_ui} as a "
            "dependency. Only the backend was really built, so the delivered app cannot be "
            "the app that was approved.\n\n"
            "Build the frontend described in the approved Plan: a package.json that really "
            "depends on the framework, real components/pages, and real build/test scripts, "
            "wired to the API you already wrote. A file that merely has the right extension, "
            "or a script that echoes a placeholder string, does not count -- that leaves the "
            "app non-functional while looking complete, which is the exact outcome every gate "
            "here exists to prevent."
        )
        structural_report["framework"] = missing_ui

    integration_problem = await _check_integration_fidelity(provider, thread_id, source_files, log=log)
    if integration_problem:
        structural_codes.append("integration_fidelity")
        structural_reasons.append(integration_problem)
    return structural_codes, structural_reasons, structural_report


def _coverage_run_detail(entry_reports: list[dict[str, Any]]) -> str:
    """What the coverage run actually reported, per broken entry, for the feedback. Pure."""
    entry_errors = [str(detail["error"]) for detail in entry_reports if detail.get("error")]
    detail_text = ""
    if entry_errors:
        detail_text = "\n\nWhat the coverage run actually reported:\n" + "\n".join(
            f"- {err}" for err in entry_errors
        ) + (
            "\n\nFix the cause it names. If it is a toolchain mismatch (a project targeting a "
            "runtime this sandbox does not have installed), retarget the project to the "
            "version that IS installed -- check `dotnet --list-runtimes` / the equivalent for "
            "this stack rather than assuming a version."
        )
    return detail_text


async def _gap_snippets(provider: SandboxProvider, thread_id: str, gaps: list[Any]) -> list[str]:
    """The SOURCE of every half-covered branch line (a bare line number sent the model re-reading
    coverage reports for laps; the line's own text shows immediately whether the miss is a testable
    other-side or a defensive half no input can reach)."""
    gap_snippets: list[str] = []
    for gap in gaps[:config.TEST_COVERAGE_GAP_DETAIL_MAX]:
        anno = re.match(r"(.+?) \(partially-covered branch lines: ([0-9, ]+)\)$", gap.file)
        if not anno:
            continue
        rel_name, nums = (
            anno.group(1),
            [n.strip() for n in anno.group(2).split(",") if n.strip()][:config.TEST_COVERAGE_GAP_DETAIL_MAX],
        )
        awk = (
            f"awk -v ns={shlex.quote(','.join(nums))} "
            "'BEGIN{split(ns,a,\",\"); for(i in a) want[a[i]]=1} (NR in want){printf \"    line %d: %s\\n\", NR, $0}'"
        )
        found = await provider.exec_in_sandbox(
            thread_id,
            "cd /workspace/repo && f=$(git ls-files -co --exclude-standard | grep -F "
            + shlex.quote(rel_name)
            + " | head -1) && [ -n \"$f\" ] && " + awk + " \"$f\"",
            runs_as="agent:verify",  # reads an agent file, named by an agent-written coverage report
        )
        if (found.stdout or "").strip():
            gap_snippets.append(f"  {rel_name}:\n{found.stdout.rstrip()}")
    return gap_snippets


async def verify_coverage(
    thread_id: str, content_dict: dict[str, Any], run_id: str, _baseline_commit: str | None, provider: SandboxProvider,
    chat_provider: str, lap: int = 0, _audit_ran_this_lap: bool = True, *, log: CheckLog | None = None,
    state: Mapping[str, Any] | None = None,
) -> "VerificationResult":
    """`chat_provider` (this run's own pinned `state["provider"]`, Ruling 4) is threaded straight
    through to measure_coverage below, which needs it for its own stack_runner.run_and_report
    call -- named distinctly from `provider` (the pre-existing SandboxProvider connection object)
    to avoid colliding with it. `run_id` (Phase E known-bugs fix) was previously accepted-and-
    ignored (`_run_id`, the same leading-underscore convention `_baseline_commit` below still
    uses) -- graph.py's deterministic_verify call site already passes a real one
    (`state.get("run_id", "unknown")`) positionally, it just wasn't threaded any further than this
    function's own signature. Now threaded through to measure_coverage the same way chat_provider
    is.

    `log` receives one row per VERIFY_CHECKS sub-check actually evaluated (None = a private one);
    every result carries those rows as `checks`. An early return leaves later coverage checks
    unrecorded, but never the design checks: `_result` runs them on every verify, whatever coverage
    decided, so a lap that fixes one problem isn't spent discovering the other.

    `lap` (session-poisoning fix): threaded through to _discover()'s own run_and_report call.
    Coverage-run mostly replays a validated contract deterministically (no LLM call) once one
    exists, but re-discovery (a fresh contract needed, or every replay attempt failed) can still
    fire on more than one verify lap, so it gets the same fresh-session-per-lap treatment as
    ac-test-run. Defaults to 0 -- repo_scan.py's own _scan_with_coverage caller is a one-shot
    background scan, not a redraft loop, and keeps working unchanged without passing one."""
    from ..graph import VerificationResult
    from .design_tokens_gate import check_design_static

    log = log if log is not None else CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS)

    async def _result(*, passed: bool, feedback: str, report: dict[str, Any]) -> VerificationResult:
        """The VerificationResult for this verify pass, with the design checks folded in: a design failure turns
        a pass into a failure and adds its feedback, and its infra verdict never relabels a real failure."""
        design = await check_design_static(provider, thread_id, state, log=log)
        if design is not None:
            extra = dict(design[1])
            if not passed:  # the design checks not running never relabels a real failure as infra
                extra.pop("infra_error", None)
            passed, feedback, report = False, f"{feedback}\n\n{design[0]}", {**extra, **report}
        return VerificationResult(
            passed=passed, feedback=feedback, report=report, checks=[row.to_dict() for row in log.results()],
        )

    # Did this stage write any APPLICATION code at all? Checked first, deterministically, because
    # the alternative is a confusing infra error several minutes later: with no app in the tree
    # there is no runnable project, so the coverage run correctly reports "nothing to measure" and
    # the drafting model gets feedback about coverage tooling when its actual mistake was writing
    # no code. Observed live: minimal-code-to-green "completed" in 18s having only answered in
    # JSON prose -- the same failure ac-to-tests already guards against with its own no-test-files
    # check, which is what makes that stage self-correct instead of looping blind.
    # Untracked files MUST be included, for the same reason write_scope_gate spells out: code this
    # stage just wrote is untracked until a later node commits it. A bare `git ls-files` sees none
    # of it -- observed live on nextjs-fastapi, where apps/api/main.py, apps/api/routers/ and
    # apps/web/ all existed on disk and this gate still reported "you wrote NO application code"
    # and killed the run.
    source_files = await _application_source_files(provider, thread_id)
    if not source_files:
        log.infra(CHECK_APP_SOURCE, f"no application source files{_INFRA_LABEL_NOTE}")
    else:
        log.passed(CHECK_APP_SOURCE, f"{len(source_files)} source file(s)")
    if not source_files:
        # No app at all makes every other structural check moot (nothing to check a frontend or
        # integration fidelity against) -- this one stays a lone precondition guard, same as
        # before. Once real app code exists, though, frontend-missing and integration-fidelity are
        # independent problems and get aggregated below instead of hiding one behind the other.
        return await _result(
            passed=False,
            feedback=(
                "You wrote NO application code -- the repository contains only test files and "
                "pipeline artifacts, with no project manifest (package.json/angular.json/.csproj/"
                "etc.) and no source files at all. Your structured response is metadata ABOUT work "
                "that must already exist on disk. Scaffold the application described in the "
                "approved Plan and implement it with your file tools NOW, before responding."
            ),
            report={"infra_error": "no_application_code", "source_files": 0},
        )

    # Both structural preconditions for a meaningful coverage measurement (2026-09-07 audit): each
    # already shared the same infra_error budget classification one-at-a-time, so union their
    # reasons into one verdict instead of reporting only whichever hit first -- a lap that fixes
    # only the one named would otherwise still burn a second lap discovering the other.
    structural_codes, structural_reasons, structural_report = await _structural_problems(
        provider, thread_id, source_files, log=log,
    )
    if structural_reasons:
        return await _result(
            passed=False,
            feedback="\n\n".join(structural_reasons),
            report={"infra_error": "+".join(structural_codes), **structural_report},
        )

    # Before the minutes-long coverage run, so a sign-in bypass this run wrote fails fast.
    auth_static = await _check_auth_static(provider, thread_id, state, log=log)
    if auth_static is not None:
        return await _result(passed=False, feedback=auth_static[0], report=auth_static[1])
    wireframe_testids = await _check_wireframe_testids(provider, thread_id, run_id, state, source_files, log=log)
    if wireframe_testids is not None:
        return await _result(passed=False, feedback=wireframe_testids[0], report=wireframe_testids[1])

    line_rate, branch_rate, gaps, reason, entry_reports = await measure_coverage(provider, thread_id, chat_provider=chat_provider, run_id=run_id, lap=lap)

    if line_rate is None:
        # Infra failure, not a coverage gap: at least one coverage entry did not produce a usable
        # artifact, so no rate exists (never one from a partial set). Each broken entry's error
        # names it, its command, its artifact and what went wrong.
        # The per-entry errors are the ONLY place the concrete blocker is named, and the model
        # reads `feedback`, not `report` -- leaving them out of the feedback meant handing over a
        # generic "see server logs" while the actual, fixable diagnosis sat one field away.
        # Observed live (nextjs-dotnet): the run agent reported exactly "apps/api.Tests targets
        # net8.0 ... the sandbox has Microsoft.NETCore.App 10.0.10 but not 8.0.0, so testhost.dll
        # could not start", and the model was told none of it and burned the stage's whole budget.
        detail_text = _coverage_run_detail(entry_reports)
        log.infra(CHECK_COVERAGE_MEASURED, f"coverage not measured: {reason}")
        return await _result(
            passed=False,
            feedback=(
                "Coverage could not be measured -- treat this as an infra failure, "
                f"not a coverage gap: {_reason_feedback(reason)}{detail_text}"
            ),
            report={"infra_error": reason, "contract_replay": entry_reports},
        )

    log.passed(CHECK_COVERAGE_MEASURED, f"line {line_rate:.1f}% / branch {branch_rate:.1f}%")
    gaming_violations = await _check_exclusion_gaming(provider, thread_id)
    if gaming_violations:
        log.failed(CHECK_EXCLUSION_GAMING, f"{len(gaming_violations)} non-allowlisted exclusion(s): {gaming_violations[0]}")
        return await _result(
            passed=False,
            feedback=(
                "Coverage-exclusion config was broadened outside known-safe generated-code patterns "
                f"-- this looks like gaming the coverage gate, not legitimate exclusion: {gaming_violations}"
            ),
            report={"gaming_violations": gaming_violations},
        )

    log.passed(CHECK_EXCLUSION_GAMING)
    passed = line_rate >= MIN_COVERAGE_PERCENT and branch_rate >= MIN_COVERAGE_PERCENT
    (log.passed if passed else log.failed)(
        CHECK_COVERAGE_THRESHOLD,
        f"line {line_rate:.1f}% / branch {branch_rate:.1f}% vs {MIN_COVERAGE_PERCENT}% threshold",
    )
    report = {
        "line_rate": line_rate,
        "branch_rate": branch_rate,
        "threshold": MIN_COVERAGE_PERCENT,
        "gaps": [{"file": g.file, "line_rate": g.line_rate, "branch_rate": g.branch_rate} for g in gaps],
    }
    if entry_reports:
        report["contract_replay"] = entry_reports
    if passed:
        # Per-AC depth, enforced HERE rather than at ac-to-tests. This is the GREEN phase: the
        # implementation exists, so "2 tests below the browser layer per criterion" is a thing that
        # can actually be written. At the RED phase there is no module to unit-test yet and the same
        # requirement escalated three consecutive runs (see MIN_NON_E2E_TESTS_PER_AC_RED). High
        # coverage does NOT imply per-criterion depth: one integration test through a small app can
        # colour in every line while leaving most criteria proven only in the browser.
        depth = await check_ac_depth(provider, thread_id, log=log)
        if depth is not None:
            return await _result(passed=False, feedback=depth[0], report={**report, **depth[1]})
        return await _result(passed=True, feedback=f"Coverage {line_rate:.1f}%/{branch_rate:.1f}% (line/branch) meets the {MIN_COVERAGE_PERCENT}% threshold.", report=report)

    return await _result(
        passed=False,
        feedback=await _below_threshold_feedback(provider, thread_id, line_rate, branch_rate, gaps, entry_reports, report),
        report=report,
    )


async def _below_threshold_feedback(
    provider: SandboxProvider, thread_id: str, line_rate: float, branch_rate: float, gaps: list[CoverageGap],
    entry_reports: list[dict[str, Any]], report: dict[str, Any],
) -> str:
    """verify_coverage's feedback for a measured rate below the threshold: the absolute deficit, the source
    of every half-covered branch line, and the only two legitimate ways to close a gap the public surface
    cannot reach."""
    # Absolute deficit, not just rates: "88.0% vs 95%" reads as far away, "+7 branch sides" reads
    # as one lap of work. Summed from the replay entries' own covered/total counts.
    def _deficit(key: str) -> int | None:
        """How many more covered units (lines or branches, by key) the threshold needs, summed over every replay
        entry's covered/total counts; None when any entry lacks the count."""
        covered = total = 0
        for detail in entry_reports or []:
            match = re.fullmatch(r"(\d+)/(\d+)", str(detail.get(key, "")))
            if not match:
                return None
            covered += int(match.group(1))
            total += int(match.group(2))
        return max(0, math.ceil(MIN_COVERAGE_PERCENT / 100 * total) - covered) if total else None

    line_deficit, branch_deficit = _deficit("lines"), _deficit("branches")

    # Quote the SOURCE of every half-covered branch line. A bare line number sent the model
    # re-reading coverage reports for laps; the line's own text shows immediately whether the miss
    # is a testable other-side (write the test) or a defensive half no input can reach (delete it
    # -- observed live: every branch stuck across 8 flat laps was a `??`/ternary fallback the
    # code could never produce).
    gap_snippets = await _gap_snippets(provider, thread_id, gaps)
    snippet_text = (
        "\n\nThe exact half-covered branch lines:\n" + "\n".join(gap_snippets) + "\n\n"
        "For each line above: write the test that makes the condition take its OTHER side -- or, "
        "if no input can (a `??`/ternary fallback for a state your own code never produces), the "
        "condition is dead: delete it."
        if gap_snippets
        else ""
    )
    deficit_text = (
        f" To reach {MIN_COVERAGE_PERCENT}%: {line_deficit} more covered line(s) and "
        f"{branch_deficit} more covered branch side(s)."
        if line_deficit is not None and branch_deficit is not None
        else ""
    )
    return (
        f"Coverage {line_rate:.1f}%/{branch_rate:.1f}% (line/branch) is below the "
        f"{MIN_COVERAGE_PERCENT}% threshold.{deficit_text} "
        f"Files below threshold: {report['gaps']}{snippet_text}\n\n"
        "These per-file rates say WHERE the gap is, not WHICH paths are missed -- do not guess "
        "at it. Run the coverage command yourself and read the detailed report (an lcov/HTML "
        "report, or the per-line hit counts in the cobertura XML / istanbul json), find the "
        "exact lines and branches with zero hits in the files above, and write tests that "
        "drive those specific paths. Branch coverage is usually the binding constraint: for "
        "each uncovered branch, ask which input makes the condition take its other side -- "
        "typically an error/rejection path, an empty or single-element collection, an exact "
        "boundary value, or a rounding remainder case. Never weaken a test or broaden an "
        "exclusion to close the gap.\n\n"
        # Observed live (vue-dotnet, 6 straight verify cycles): every remaining branch was
        # either a guard clause unreachable through the public API or Program.cs wiring. The
        # model kept inventing reflection/private-constructor tests to colour those lines in,
        # the audit rejected them as gaming, and it reverted -- churning without ever gaining
        # a branch. Naming the two legitimate exits is what breaks that loop.
        "If a branch cannot be reached through the code's real public surface, do NOT reach "
        "for reflection, internal-visibility hacks, or a test that invokes a private "
        "constructor purely to colour in a line -- that is gaming the gate and the audit will "
        "reject it. Exactly two resolutions are legitimate:\n"
        "1. DELETE the unreachable code. A defensive check no caller can trigger is dead code; "
        "removing it closes the gap AND shrinks the codebase. This is usually right for guard "
        "clauses duplicating validation already enforced upstream.\n"
        "2. TEST IT AT THE RIGHT LEVEL. An app's composition root and endpoint wiring (e.g. "
        "Program.cs) is not unit-testable by construction; it is covered by in-process "
        "integration tests that boot the real app and drive it over HTTP -- ASP.NET Core's "
        "WebApplicationFactory<T>/TestServer, or this stack's equivalent. If the gap is in "
        "wiring, add those tests rather than deleting it. The factory hook is "
        "`public partial class Program { }` with an EMPTY body -- a private constructor added "
        "to Program is itself permanently-uncoverable lines (observed live: a 3-line private "
        "ctor was the whole remaining Program.cs gap); if one exists, delete it.\n"
        "Pick per branch, say which you chose and why, then actually make the edit. Reporting "
        "that coverage is stuck without changing any source or test file is not a valid "
        "outcome for this stage."
    )


def _demo_artifact_parsers() -> None:  # pragma: no cover
    """Self-check of the two artifact parsers: cobertura and istanbul-summary counts, a class or file under
    the threshold surfacing as a gap, and no hollow rate from an unparseable or zero-line report."""
    counts, err = _parse_cobertura_counts(
        '<coverage lines-covered="80" lines-valid="100" branches-covered="18" branches-valid="20">'
        "<packages><package><classes>"
        '<class filename="a.py" line-rate="0.5" branch-rate="1.0"/>'
        "</classes></package></packages></coverage>"
    )
    assert counts is not None and err == ""
    assert counts.lines_covered == 80 and counts.lines_total == 100
    assert counts.gaps and counts.gaps[0].file == "a.py", "under-threshold class must surface as a gap"
    assert _parse_cobertura_counts("not xml")[0] is None
    assert _parse_cobertura_counts('<coverage lines-covered="0" lines-valid="0"/>')[0] is None, (
        "zero instrumented lines must not report a hollow rate"
    )

    summary = {
        "total": {"lines": {"total": 100, "covered": 96, "pct": 96}, "branches": {"total": 10, "covered": 10, "pct": 100}},
        "src/x.ts": {"lines": {"pct": 50}, "branches": {"pct": 100}},
    }
    counts, err = _parse_istanbul_counts(json.dumps(summary))
    assert counts is not None and counts.lines_covered == 96, err
    assert counts.gaps and counts.gaps[0].file == "src/x.ts"
    assert _parse_istanbul_counts(json.dumps({"total": {"lines": {"total": 0}}}))[0] is None


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.gates.test_coverage_gate`
    """Self-check for the pure parts. `measure_coverage` itself is all sandbox I/O (replay a
    command, read the artifact back); its two artifact parsers and the timeout-wrap helper are
    the pure logic worth pinning here."""

    _demo_auth_static()
    _demo_wireframe_testids()

    _demo_artifact_parsers()

    # Every reason `measure_coverage` can return is a short stable code (never raw subprocess
    # output) -- this is what keeps repo_scan's metrics.coverage.reason, and therefore
    # content_hash, deterministic across two runs of an unchanged repo. `_reason_feedback` must
    # cover every one of them so the gate's own feedback stays actionable despite the terse code.
    for code in STABLE_REASON_CODES:
        assert " " not in code, f"{code!r} looks like prose, not a stable code"
        assert _reason_feedback(code) != code, f"{code!r} has no human-readable gate feedback"

    # MIN_COVERAGE_PERCENT is a module-level env read -- pin that it parsed to a float and still
    # defaults to 95.0 when unset. Its MIN_COVERAGE_PERCENT_DEFAULT alias went with
    # gates/audit_gates.py, which was its only importer.
    assert isinstance(MIN_COVERAGE_PERCENT, float)
    assert MIN_COVERAGE_PERCENT == 95.0, "default must stay 95.0 when env var MIN_COVERAGE_PERCENT is unset"

    # The exact false-green tree observed live: manifests + a task store hidden in the test
    # helper, and no application at all -- must NOT count as application source.
    assert not _is_application_source("package.json")
    assert not _is_application_source("tsconfig.json")
    assert not _is_application_source("apps/Directory.Build.props")
    assert not _is_application_source("apps/web/vitest.config.ts")
    assert not _is_application_source("apps/web/karma.conf.cjs")
    # Real implementation files do count.
    assert _is_application_source("apps/web/src/app/task.service.ts")
    assert _is_application_source("apps/api/Program.cs")
    assert _is_application_source("apps/web/src/app/app.component.html")
    # Regression: coverlet's capital-T branch="True" must be recognised, and the gap must name
    # the specific half-covered line rather than an empty list.
    _dotnet = """<coverage lines-covered="257" lines-valid="261" branches-covered="74" branches-valid="84">
      <packages><package><classes>
      <class name="Api.Program" filename="Program.cs" line-rate="0.9555" branch-rate="0.8888"><lines>
      <line number="16" hits="30" branch="True" condition-coverage="50% (1/2)"/>
      <line number="25" hits="22" branch="True" condition-coverage="100% (2/2)"/>
      </lines></class></classes></package></packages></coverage>"""
    _counts, _err = _parse_cobertura_counts(_dotnet)
    assert _err == "" and _counts is not None, _err
    assert _counts.gaps, 'capital-T branch="True" was not recognised -- gaps came back empty'
    assert "16" in _counts.gaps[0].file and "25" not in _counts.gaps[0].file, _counts.gaps[0].file
    assert 74.0 < _counts.gaps[0].branch_rate < 76.0, _counts.gaps[0].branch_rate

    # Generated code is excluded from the aggregate AND the gap list: a source-generator's .g.cs
    # under obj/ (observed live holding branches at 88.9% while authored code stood higher) has its
    # per-line contribution subtracted from the root counters.
    _gen = """<coverage lines-covered="90" lines-valid="110" branches-covered="8" branches-valid="12">
      <packages><package><classes>
      <class name="Api.Isbn" filename="Services/IsbnValidator.cs" line-rate="1.0"><lines>
      <line number="5" hits="1" branch="True" condition-coverage="100% (2/2)"/>
      </lines></class>
      <class name="Regex_g" filename="obj/Debug/net10.0/System.Text.RegularExpressions.Generator/RegexGenerator.g.cs" line-rate="0.5"><lines>
      <line number="73" hits="1" branch="True" condition-coverage="50% (2/4)"/>
      <line number="74" hits="0"/>
      <line number="75" hits="1"/>
      </lines></class>
      </classes></package></packages></coverage>"""
    _gc, _gerr = _parse_cobertura_counts(_gen)
    assert _gerr == "" and _gc is not None, _gerr
    assert (_gc.lines_covered, _gc.lines_total) == (88, 107), (_gc.lines_covered, _gc.lines_total)
    assert (_gc.branches_covered, _gc.branches_total) == (6, 8), (_gc.branches_covered, _gc.branches_total)
    assert all("RegexGenerator" not in g.file for g in _gc.gaps), _gc.gaps

    # Stack fidelity. The live nextjs-dotnet miss: Next.js declared, only C# delivered.
    assert missing_declared_frontend(
        ["Next.js", "ASP.NET Core"], ["apps/api/Program.cs", "apps/api/AppState.cs"]
    ) == "Next.js"
    # Satisfied once real frontend sources exist.
    assert missing_declared_frontend(
        ["Next.js", "ASP.NET Core"], ["apps/api/Program.cs", "apps/web/app/page.tsx"]
    ) is None
    # Each framework family recognised by its own signature -- a Vue app is not satisfied by .tsx.
    assert missing_declared_frontend(["Vue"], ["apps/web/src/App.vue"]) is None
    assert missing_declared_frontend(["Vue"], ["apps/web/src/App.tsx"]) == "Vue"
    assert missing_declared_frontend(["Blazor"], ["apps/web/Pages/Index.razor"]) is None
    assert missing_declared_frontend(["Blazor"], ["apps/api/Program.cs"]) == "Blazor"
    assert missing_declared_frontend(["Angular"], ["apps/web/src/app/app.component.ts"]) is None
    # Cross-table invariant, not another fixture: verify_coverage filters source_files through
    # _is_application_source BEFORE missing_declared_frontend sees them, so a signature suffix the
    # extension allowlist rejects is dead code and the framework reads as "never built". The
    # assertions above pass a path list in directly, so they proved the pure function correct while
    # production was rejecting every .razor file -- which is exactly how the blazor-dotnet false
    # negative survived. Assert the two tables agree instead of trusting another hand-written path.
    for _marker, _suffixes in _FRONTEND_SIGNATURES:
        for _suffix in _suffixes:
            assert _is_application_source(f"apps/web/src/thing{_suffix}"), (
                f"_FRONTEND_SIGNATURES declares {_suffix!r} for {_marker!r} but "
                "_is_application_source rejects it -- that signature can never match"
            )
    # Backend-only stacks must never be flagged -- no UI framework is declared at all.
    assert missing_declared_frontend(["FastAPI", "ASP.NET Core"], ["apps/api/main.py"]) is None

    # Dependency half. The live placeholder manifest: scripts that echo, no dependencies at all.
    _placeholder = json.dumps({"name": "web", "scripts": {"build": "node -e \"console.log('x')\""}})
    assert missing_frontend_dependency(["Next.js"], _placeholder) == "Next.js"
    assert missing_frontend_dependency(["Next.js"], json.dumps({"dependencies": {"next": "15.0.0"}})) is None
    # devDependencies count -- test-only frameworks legitimately live there.
    assert missing_frontend_dependency(["Vue"], json.dumps({"devDependencies": {"vue": "3.4.0"}})) is None
    assert missing_frontend_dependency(["Angular"], json.dumps({"dependencies": {"@angular/core": "18.0.0"}})) is None
    assert missing_frontend_dependency(["Angular"], json.dumps({"dependencies": {"angular-cli": "1.0.0"}})) == "Angular"
    # Fails OPEN on no/unreadable manifest -- absence of evidence is not evidence of absence.
    assert missing_frontend_dependency(["Next.js"], None) is None
    assert missing_frontend_dependency(["Next.js"], "{not json") is None
    # Non-npm frontends are not judged by package.json at all.
    assert missing_frontend_dependency(["Blazor"], _placeholder) is None

    def _s_integration_fidelity() -> None:
        """Self-check: hosted-backend, duplicate-backend and frontend-integration checks on the live failure
        shapes (class library declared as a Web API, a split Express app, an aggregate repo), plus
        structural_preflight and the skipped-prerequisite rows."""
        # Integration fidelity. The live nextjs-dotnet failure: "ASP.NET Core Web API" declared, but
        # apps/api was a plain class library with no Program.cs, beside a localStorage-only frontend.
        _lib_only = {"apps/api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup/></Project>'}
        assert missing_hosted_backend(["ASP.NET Core Web API"], _lib_only) == "ASP.NET Core Web API"
        _hosted = {
            "apps/api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
            "apps/api/Program.cs": "var builder = WebApplication.CreateBuilder(args);",
        }
        assert missing_hosted_backend(["ASP.NET Core Web API"], _hosted) is None
        # A FrameworkReference-style host counts too -- plain Sdk is not by itself proof of a library.
        assert missing_hosted_backend(
            ["ASP.NET Core"], {"a/Program.cs": "WebApplication.CreateBuilder(args)"}
        ) is None
        assert missing_hosted_backend(["FastAPI"], {"api/main.py": "app = FastAPI()"}) is None
        assert missing_hosted_backend(["FastAPI"], {"api/main.py": "def add(a, b): return a + b"}) == "FastAPI"
        # Fails OPEN: nothing declared, or nothing readable.
        assert missing_hosted_backend(["Next.js", "xUnit"], _lib_only) is None
        assert missing_hosted_backend(["ASP.NET Core"], {}) is None
        assert _host_marker_needles(["Express", "React"]) == ["express("]
        assert _host_marker_needles(["Next.js"]) == []

        # The host built outside an entry-point-named file (observed live 2026-10-05): an Express app
        # made in app.ts and only listen()ed in index.ts is HOSTED -- the grep finds app.ts, any name.
        import asyncio as _asyncio
        from types import SimpleNamespace as _NS
        from unittest.mock import patch as _patch

        _split_repo = {
            "apps/api/src/app.ts": "import express from 'express';\nexport const app = express();\n",
            "apps/api/src/index.ts": "import { app } from './app';\napp.listen(4000);\n",
        }

        class _SplitHostSandbox:
            """Fake sandbox for the split Express app: git grep finds express() only in apps/api/src/app.ts."""
            async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object) -> Any:
                """Answers git grep with the one hosting file when the pattern is express(), else no match."""
                hit = "apps/api/src/app.ts\n" if command.startswith("git grep") and "express(" in command else ""
                return _NS(ok=bool(hit), stdout=hit, stderr="", returncode=0 if hit else 1)

        async def _split_read(_provider: Any, _thread_id: str, path: str) -> str | None:
            """Stub for repo_files.read_repo_file over the split-app fixture."""
            return _split_repo.get(path)

        async def _split_frameworks(_provider: Any, _thread_id: str) -> list[str]:
            """Stub for the declared frameworks: Express and React."""
            return ["Express", "React"]

        _split_log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS)
        with _patch.object(repo_files, "read_repo_file", _split_read), \
                _patch(f"{__name__}._declared_frameworks", _split_frameworks):
            _split_feedback = _asyncio.run(_check_integration_fidelity(
                _SplitHostSandbox(), "t-split-host", sorted(_split_repo), log=_split_log,
            ))
        _hosted_rows = [r for r in _split_log.results() if r.id == CHECK_BACKEND_HOSTED.id]
        assert _hosted_rows and _hosted_rows[0].status == "passed", _split_log.results()
        assert "actually hosts it" not in (_split_feedback or ""), _split_feedback

        # OTel evidence in a module of any name (run 4c08874d: FastAPI tracing in app/telemetry.py,
        # which no entry-file name list covered) is found by grepping for the signals themselves.
        _tel_repo = {
            "app/main.py": "from fastapi import FastAPI\nfrom app.telemetry import setup_tracing\napp = FastAPI()\nsetup_tracing(app)\n",
            "app/telemetry.py": "from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor\n",
        }

        class _TelemetrySandbox:
            """Fake sandbox: git grep finds the OTel signal only in app/telemetry.py."""
            async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object) -> Any:
                """Answers the OTel-signal git grep with app/telemetry.py, any other command with nothing."""
                hit = "app/telemetry.py\n" if command.startswith("git grep") and "opentelemetry" in command else ""
                return _NS(ok=bool(hit), stdout=hit, stderr="", returncode=0 if hit else 1)

        async def _tel_read(_provider: Any, _thread_id: str, path: str) -> str | None:
            """Stub for repo_files.read_repo_file over the telemetry-module fixture."""
            return _tel_repo.get(path)

        async def _tel_frameworks(_provider: Any, _thread_id: str) -> list[str]:
            """Stub for the declared frameworks: FastAPI."""
            return ["FastAPI"]

        _tel_log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS)
        with _patch.object(repo_files, "read_repo_file", _tel_read), \
                _patch(f"{__name__}._declared_frameworks", _tel_frameworks):
            _tel_feedback = _asyncio.run(_check_integration_fidelity(
                _TelemetrySandbox(), "t-telemetry", sorted(_tel_repo), log=_tel_log,
            ))
        _otel_rows = [r for r in _tel_log.results() if r.id == CHECK_OTEL.id]
        assert _otel_rows and _otel_rows[0].status == "passed", (_tel_log.results(), _tel_feedback)

        # OTel presence: any signal anywhere in the sampled backend files passes (deliberately
        # permissive -- see missing_otel_instrumentation's docstring); its total absence for a declared,
        # hosted backend does not.
        assert missing_otel_instrumentation(["ASP.NET Core Web API"], _hosted) == "ASP.NET Core Web API"
        _hosted_with_otel = {**_hosted, "apps/api/Api.csproj": _hosted["apps/api/Api.csproj"] + "<!-- OpenTelemetry.Extensions.Hosting -->"}
        assert missing_otel_instrumentation(["ASP.NET Core Web API"], _hosted_with_otel) is None
        assert missing_otel_instrumentation(["FastAPI"], {"api/main.py": "app = FastAPI()"}) == "FastAPI"
        assert missing_otel_instrumentation(
            ["FastAPI"], {"api/main.py": "from opentelemetry.sdk.trace import TracerProvider\napp = FastAPI()"}
        ) is None
        # The needles are ecosystem-specific: the frontend's @opentelemetry/sdk-trace-web import must
        # NOT satisfy the .NET backend's requirement (one flat evidence blob made exactly that exploit
        # possible -- W6's own templates guarantee the frontend string exists in every dual-stack repo).
        assert missing_otel_instrumentation(
            ["ASP.NET Core Web API", "Vue"],
            {**_hosted, "apps/web/src/main.ts": 'import { WebTracerProvider } from "@opentelemetry/sdk-trace-web"'},
        ) == "ASP.NET Core Web API"
        # ...and the backend's sdk-node must not satisfy an uninstrumented React frontend.
        assert missing_otel_instrumentation(
            ["React", "Express"],
            {"apps/api/src/tracing.ts": 'import { NodeSDK } from "@opentelemetry/sdk-node"'},
        ) == "React"
        # Frontends are checked too (W6): a Next.js app with readable files and no OTel signal fails;
        # either the scoped packages or Next's own @vercel/otel wrapper passes. A bare "hotel" string
        # must NOT pass (the needle is the scoped-package prefix, not "otel").
        assert missing_otel_instrumentation(["Next.js", "xUnit"], _lib_only) == "Next.js"
        assert missing_otel_instrumentation(["Next.js"], {"package.json": '"@vercel/otel": "^1.0"'}) is None
        assert missing_otel_instrumentation(["Next.js"], {"package.json": '"@opentelemetry/sdk-node": "^0.52"'}) is None
        assert missing_otel_instrumentation(["Next.js"], {"web/app.tsx": "const hotel = bookHotel()"}) == "Next.js"
        # Every missing framework at once, so one lap can fix them all: a Next.js app whose stack also
        # lists React needs both signals, and sdk-node alone covers only the first.
        _next_react = ["Next.js 16 (App Router)", "React 19"]
        assert missing_otel_instrumentation(_next_react, {"package.json": '"next": "16"'}) == "Next.js 16 (App Router), React 19"
        assert missing_otel_instrumentation(_next_react, {"package.json": '"@opentelemetry/sdk-node": "^0.2"'}) == "React 19"
        assert missing_otel_instrumentation(_next_react, {"package.json": '"@vercel/otel": "^2"'}) is None
        assert otel_signals("React 19") == ("@opentelemetry/sdk-trace-web", "@vercel/otel") and otel_signals("xUnit") == ()
        # Fails OPEN: nothing declared, or nothing readable -- same discipline as missing_hosted_backend.
        assert missing_otel_instrumentation(["ASP.NET Core"], {}) is None

        # Frontend that never calls the API is the other half of the same defect.
        assert frontend_only_uses_local_storage({"web/storage.ts": "localStorage.setItem('x', v)"})
        assert not frontend_only_uses_local_storage({"web/api.ts": "await fetch(`${base}/expenses`)"})
        # A cache in front of real HTTP calls is fine -- only storage with NO http call is the failure.
        assert not frontend_only_uses_local_storage(
            {"web/api.ts": "await fetch(u)", "web/cache.ts": "localStorage.setItem('c', v)"}
        )
        assert not frontend_only_uses_local_storage({})

        # The evasion that passed every check above, taken verbatim from a live run: a declared .NET API
        # that was really built, a frontend that really calls fetch -- at its OWN Next.js route handler,
        # backed by an in-process module store. The .NET service was never contacted by anything.
        self_implemented = {
            "apps/web/src/app/api/counter/route.ts": (
                "import { NextResponse } from 'next/server';\n"
                "import { getCounterStore } from '../../../lib/counter-store';\n"
                "export function GET() {\n"
                "  const store = getCounterStore();\n"
                "  return NextResponse.json({ value: store.get() });\n"
                "}\n"
            )
        }
        assert frontend_reimplements_backend(self_implemented) == [
            "apps/web/src/app/api/counter/route.ts"
        ], frontend_reimplements_backend(self_implemented)
        # Auth plumbing is not a backend duplicate (run 0252e287): its URL is in AUTH_PLUMBING_ROUTES.
        assert _route_url("apps/web/src/app/api/auth/[...nextauth]/route.ts") == "/api/auth/[...nextauth]"
        assert _route_url("apps/web/pages/api/notes.ts") == "/api/notes"
        assert is_plumbing(_route_url("apps/web/src/app/api/auth/[...nextauth]/route.ts"))
        assert not is_plumbing(_route_url("apps/web/src/app/api/counter/route.ts"))

        # A thin proxy must keep PASSING -- forwarding to the backend is a legitimate BFF design, and
        # this check must not push anyone away from it.
        proxy = {
            "apps/web/src/app/api/counter/route.ts": (
                "export async function GET() {\n"
                "  const res = await fetch(`${process.env.API_BASE_URL}/counter`);\n"
                "  return Response.json(await res.json());\n"
                "}\n"
            )
        }
        assert frontend_reimplements_backend(proxy) == [], frontend_reimplements_backend(proxy)
        absolute = {"r.ts": "await fetch('http://127.0.0.1:5080/counter')"}
        assert frontend_reimplements_backend(absolute) == []
        assert frontend_reimplements_backend({}) == []
        # A proxy through a helper it imports (4I's and 5H ticket 2's notes app): the handler names no
        # outbound target itself; `@/lib/api` fetches the API's base URL from process.env.
        via_helper = {"apps/web/src/app/api/notes/[id]/route.ts": (
            'import { callApi } from "@/lib/api";\n'
            "export async function DELETE(_r: Request, { params }: any) {\n"
            "  const res = await callApi(`/notes/${(await params).id}`, { method: 'DELETE' });\n"
            "  return new Response(res.body, { status: res.status });\n}\n")}
        helper = {"apps/web/src/lib/api.ts": (
            'export const API = process.env.API_BASE_URL || "http://localhost:5080";\n'
            "export async function callApi(p: string, init: RequestInit = {}) { return fetch(`${API}${p}`, init); }\n")}
        assert frontend_reimplements_backend(via_helper) == list(via_helper), "without the module it is unproven"
        assert frontend_reimplements_backend(via_helper, {**via_helper, **helper}) == []
        assert frontend_reimplements_backend(via_helper, {"apps/web/lib/api.ts": helper["apps/web/src/lib/api.ts"]}) == [], (
            "`@/` without a src/ folder")
        relative = {"apps/web/src/app/api/notes/route.ts": "import { callApi } from '../../../lib/api.ts';\nawait callApi('/notes');"}
        assert frontend_reimplements_backend(relative, helper) == []
        # A helper that reads process.env but makes no HTTP call (a database) is a second store, not a proxy;
        # neither is a same-named helper in another package, nor the counter store above.
        db_store = {"apps/web/src/lib/api.ts": "import Database from 'better-sqlite3';\nexport const db = new Database(process.env.DATABASE_URL);"}
        assert frontend_reimplements_backend(via_helper, db_store) == list(via_helper)
        assert frontend_reimplements_backend(via_helper, {"apps/admin/src/lib/api.ts": helper["apps/web/src/lib/api.ts"]}) == list(via_helper)
        assert frontend_reimplements_backend(self_implemented, {
            "apps/web/src/lib/counter-store.ts": "let n = 0; export const getCounterStore = () => ({ get: () => n });"}) == list(self_implemented)

        # Aggregation (the fix): a draft with TWO independent structural problems at once -- a really
        # hosted backend with no OpenTelemetry signal, AND a frontend that calls its own route handler
        # instead of that backend -- must surface BOTH in the one call, not just whichever the old
        # early-return control flow reached first (the live nextjs-dotnet bug this replaces: "no OTel"
        # burned lap 1, "frontend reimplements the backend" was only discovered in lap 2).
        _agg_repo = {
            "apps/api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
            "apps/api/Program.cs": (
                "var builder = WebApplication.CreateBuilder(args);\n"
                "var app = builder.Build();\n"
                "app.MapGet(\"/counter\", () => 0);\n"
                "app.Run();\n"
            ),
            "apps/web/src/app/api/counter/route.ts": self_implemented["apps/web/src/app/api/counter/route.ts"],
        }

        class _AggSandbox:
            """Fake sandbox whose every command succeeds with no output."""
            async def exec_in_sandbox(self, _thread_id: str, _command: str, **_kw: object) -> Any:
                """Succeeds with empty output for any command."""
                return _NS(ok=True, stdout="", stderr="", returncode=0)

        async def _agg_read(_provider: Any, _thread_id: str, path: str) -> str | None:
            """Stub for repo_files.read_repo_file over the aggregate-repo fixture."""
            return _agg_repo.get(path)

        async def _agg_frameworks(_provider: Any, _thread_id: str) -> list[str]:
            """Stub for the declared frameworks: ASP.NET Core Web API and Next.js."""
            return ["ASP.NET Core Web API", "Next.js"]

        _agg_log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS)
        with _patch.object(repo_files, "read_repo_file", _agg_read), \
                _patch(f"{__name__}._declared_frameworks", _agg_frameworks):
            _agg_feedback = _asyncio.run(_check_integration_fidelity(
                _AggSandbox(), "t-agg", sorted(_agg_repo), log=_agg_log,
            ))
        assert _agg_feedback is not None
        assert "no OpenTelemetry SDK signal is present" in _agg_feedback, _agg_feedback
        # The feedback names exactly what the check looks for, per missing framework.
        assert "ASP.NET Core Web API: `opentelemetry.extensions` or" in _agg_feedback, _agg_feedback
        assert "Next.js: `@vercel/otel` or `@opentelemetry/sdk-node`" in _agg_feedback, _agg_feedback
        assert "calls its OWN framework route handlers" in _agg_feedback, _agg_feedback
        _agg_statuses = {r.id: r.status for r in _agg_log.results()}
        assert _agg_statuses[CHECK_BACKEND_HOSTED.id] == "passed", _agg_statuses
        assert _agg_statuses[CHECK_OTEL.id] == "infra", _agg_statuses
        assert _agg_statuses[CHECK_FRONTEND_CALLS_BACKEND.id] == "passed", _agg_statuses
        assert _agg_statuses[CHECK_NO_DUPLICATE_BACKEND.id] == "infra", _agg_statuses

        # structural_preflight: the same problems, handed to minimal-code-to-green's draft before it
        # starts; nothing for a repo with no app source yet.
        class _ListingSandbox(_AggSandbox):
            """The aggregate fake sandbox, plus a git ls-files listing of the aggregate fixture."""
            async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: object) -> Any:
                """Lists the fixture's files for the git ls-files command, empty output otherwise."""
                listing = "\n".join(sorted(_agg_repo)) if command.startswith("git ls-files &&") else ""
                return _NS(ok=True, stdout=listing, stderr="", returncode=0)

        with _patch.object(repo_files, "read_repo_file", _agg_read), \
                _patch(f"{__name__}._declared_frameworks", _agg_frameworks):
            _pre = _asyncio.run(structural_preflight("t-pre", {}, _ListingSandbox()))
            assert _pre == {"structural_preflight": _agg_feedback}, _pre
            assert _asyncio.run(structural_preflight("t-pre", {}, _AggSandbox())) is None

        # Genuine dependency, not an early return for everything: an unhosted backend makes OTel and
        # the frontend-integration checks meaningless (nothing real to check them against), so they are
        # recorded as skipped naming the prerequisite -- never silently un-recorded.
        _unhosted_repo = {"apps/api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup/></Project>'}

        class _UnhostedSandbox:
            """Fake sandbox for the unhosted-backend case: every command succeeds with no output."""
            async def exec_in_sandbox(self, _thread_id: str, _command: str, **_kw: object) -> Any:
                """Succeeds with empty output for any command."""
                return _NS(ok=True, stdout="", stderr="", returncode=0)

        async def _unhosted_read(_provider: Any, _thread_id: str, path: str) -> str | None:
            """Stub for repo_files.read_repo_file over the class-library-only fixture."""
            return _unhosted_repo.get(path)

        async def _unhosted_frameworks(_provider: Any, _thread_id: str) -> list[str]:
            """Stub for the declared frameworks: ASP.NET Core Web API only."""
            return ["ASP.NET Core Web API"]

        _unhosted_log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS)
        with _patch.object(repo_files, "read_repo_file", _unhosted_read), \
                _patch(f"{__name__}._declared_frameworks", _unhosted_frameworks):
            _unhosted_feedback = _asyncio.run(_check_integration_fidelity(
                _UnhostedSandbox(), "t-unhosted", sorted(_unhosted_repo), log=_unhosted_log,
            ))
        assert "actually hosts it" in (_unhosted_feedback or ""), _unhosted_feedback
        _unhosted_statuses = {r.id: r.status for r in _unhosted_log.results()}
        assert _unhosted_statuses[CHECK_BACKEND_HOSTED.id] == "infra", _unhosted_statuses
        assert _unhosted_statuses[CHECK_OTEL.id] == "skipped", _unhosted_statuses
        assert _unhosted_statuses[CHECK_FRONTEND_CALLS_BACKEND.id] == "skipped", _unhosted_statuses
        assert _unhosted_statuses[CHECK_NO_DUPLICATE_BACKEND.id] == "skipped", _unhosted_statuses
    _s_integration_fidelity()

    def _s_coverage_contract() -> None:
        """Self-check: loading and validating coverage-commands.json, replaying it under the tree-build lock as
        the agent, and the resolver-first coverage path (resolve_coverage_command, with_coverage_reporter,
        run_resolved_coverage_command)."""
        # Contract replay: a validated coverage-commands.json is re-run by Python (delete artifact,
        # cd root, command under a timeout); a malformed contract yields [] so discovery runs instead.
        import asyncio

        good = json.dumps({"entries": [
            {"root": "", "command": "dotnet test /p:CollectCoverage=true", "artifact": "apps/api.Tests/TestResults/coverage.cobertura.xml", "format": "cobertura"},
            {"root": "apps/web", "command": "npx vitest run --coverage", "artifact": "apps/web/coverage/coverage-summary.json", "format": "istanbul-json-summary"},
        ]})
        loaded = _load_coverage_contract(good)
        assert len(loaded) == 2 and loaded[1].root == "apps/web", loaded
        assert _load_coverage_contract(None) == [] and _load_coverage_contract("not json") == []
        assert _load_coverage_contract(json.dumps({"entries": [{"root": "", "command": "", "artifact": "x.xml", "format": "cobertura"}]})) == []
        assert _load_coverage_contract(json.dumps({"entries": [{"root": "", "command": "x", "artifact": "../evil", "format": "cobertura"}]})) == []

        class _Res:
            """Fake exec result with a chosen exit code."""
            def __init__(self, rc: int) -> None:
                """Sets the exit code and canned output."""
                self.returncode, self.stdout, self.stderr = rc, "ran", ""

            @property
            def ok(self) -> bool:
                """Whether the fake command exited 0."""
                return self.returncode == 0

        class _Prov:
            """Fake provider that records each replayed command and its timeout, and asserts it runs as the
            agent."""
            def __init__(self) -> None:
                """Starts with no recorded commands or timeouts."""
                self.commands: list[str] = []
                self.limits: list[object] = []

            async def exec_in_sandbox(self, _t: str, command: str, **_kw: object) -> _Res:
                """Records the command and its timeout and reports success; asserts the agent user."""
                assert _kw.get("runs_as") == "agent", _kw  # the repo's own tests run as the agent
                self.commands.append(command)
                self.limits.append(_kw.get("timeout_seconds"))
                return _Res(0)

        prov = _Prov()
        runs = asyncio.run(_replay_coverage_contract(prov, "t", loaded))
        assert len(runs) == 2 and runs[0]["exit_code"] == 0, runs
        # Each replay holds the sandbox's tree-build lock (thread ecb28cdf: dotnet-docs rebuilt bin/obj
        # under it), with the lock wait outside the replay's own limit and inside the exec's.
        for entry, root, sent, limit in zip(loaded, (".", "apps/web"), prov.commands, prov.limits):
            locked, exec_timeout = with_tree_build_lock(entry.command, config.TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS)
            assert sent == f"rm -f {shlex.quote(entry.artifact)}; cd {root} && {locked}", sent
            assert limit == exec_timeout > config.TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS, limit
        _demo_contract_judging()

        # resolve_coverage_command/with_coverage_reporter/run_resolved_coverage_command (final-review
        # gap-closure, Task 6 requirement 1's 4th, previously-unwired test-command site): mirrors
        # ac_coverage_gate.py's own resolve_test_report_format/with_test_reporter/run_resolved_test_command
        # self-check shape exactly.
        _ts = tech_stack_signals.demo_tech_stack

        assert resolve_coverage_command(_ts()) is None, "no detected stack -- no answer"
        dotnet_ts = _ts(dotnet={"status": "detected", "reason": "test fixture"})
        dotnet_resolved = resolve_coverage_command(dotnet_ts)
        assert dotnet_resolved is not None and dotnet_resolved[1] == "cobertura", dotnet_resolved
        assert dotnet_resolved[0] == "dotnet test --logger 'console;verbosity=normal'", dotnet_resolved
        vitest_ts = _ts(
            languages={"status": "present", "values": ["TypeScript"]},
            testing_frameworks={"status": "present", "values": ["vitest"]},
        )
        vitest_resolved = resolve_coverage_command(vitest_ts)
        assert vitest_resolved is not None and vitest_resolved[1] == "istanbul-json-summary", vitest_resolved
        mocha_ts = _ts(
            languages={"status": "present", "values": ["JavaScript"]},
            testing_frameworks={"status": "present", "values": ["mocha"]},
        )
        assert resolve_coverage_command(mocha_ts) is None, "mocha has no coverage reporter this pipeline parses"
        ambiguous_ts = _ts(languages={"status": "present", "values": ["TypeScript"]})
        assert resolve_coverage_command(ambiguous_ts) is None, "ambiguous vitest-or-jest || fallback must not resolve"
        python_ts = _ts(languages={"status": "present", "values": ["Python"]})
        assert resolve_coverage_command(python_ts) is None, "coverage.py's own format isn't cobertura/istanbul"

        # The resolver's command is REPLAYABLE (fix round 1): it clears its output dir and leaves the
        # report at a fixed path -- coverlet's run-specific GUID folder copied up with the run's own exit
        # code kept, and more than one report (a multi-test-project solution) failing the cp rather than
        # picking one -- so the contract entry persisted from it replays to the same file.
        dotnet_augmented = with_coverage_reporter(*dotnet_resolved, "agent-work/x-cobertura")
        assert dotnet_augmented == (
            'REPO_ROOT="$(pwd)"; rm -rf "$REPO_ROOT/agent-work/x-cobertura"; '
            'dotnet test --logger \'console;verbosity=normal\' '
            '--collect:"XPlat Code Coverage" --results-directory "$REPO_ROOT/agent-work/x-cobertura"; rc=$?; '
            'cp "$REPO_ROOT"/agent-work/x-cobertura/*/coverage.cobertura.xml '
            '"$REPO_ROOT/agent-work/x-cobertura/coverage.cobertura.xml" || rc=1; exit $rc'
        ), dotnet_augmented
        assert resolved_coverage_artifact("cobertura", "agent-work/x-cobertura") == "agent-work/x-cobertura/coverage.cobertura.xml"
        vitest_augmented = with_coverage_reporter(*vitest_resolved, "agent-work/x-istanbul")
        assert vitest_augmented == (
            'REPO_ROOT="$(pwd)"; rm -rf "$REPO_ROOT/agent-work/x-istanbul"; npx --yes vitest run --reporter=verbose '
            '--coverage --coverage.reporter=json-summary --coverage.reportsDirectory="$REPO_ROOT/agent-work/x-istanbul"'
        ), vitest_augmented

        # ac_coverage_gate's stub sandbox: records every command, serves cat from seeded files.
        from .ac_coverage_gate import _DemoSandbox as _CovProvider

        # Resolver answer, run produces a real artifact -> a synthesized [CoverageEntry], no discovery,
        # whose command is exactly the one that ran and whose artifact is the fixed path it writes.
        istanbul_summary = json.dumps({"total": {"lines": {"pct": 96}, "branches": {"pct": 100}}})
        stub = _CovProvider(files={"agent-work/demo-cov-resolved-istanbul/coverage-summary.json": istanbul_summary})
        resolved_entries = asyncio.run(run_resolved_coverage_command(
            stub, "t", vitest_ts, output_dir_base="agent-work/demo-cov-resolved",
        ))
        assert resolved_entries is not None and len(resolved_entries) == 1
        assert resolved_entries[0].format == "istanbul-json-summary"
        assert resolved_entries[0].artifact == "agent-work/demo-cov-resolved-istanbul/coverage-summary.json"
        assert resolved_entries[0].command == with_coverage_reporter(*vitest_resolved, "agent-work/demo-cov-resolved-istanbul")
        # Under the tree-build lock, its exec bounded by the run's own limit plus the lock wait.
        assert (stub.commands[0], stub.limits[0]) == with_tree_build_lock(
            resolved_entries[0].command, config.TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS
        ), list(zip(stub.commands, stub.limits))
        # The run is the agent's; the artifact is read back as agent:verify (R5).
        assert stub.runs_as == ["agent", "agent:verify"], list(zip(stub.commands, stub.runs_as))

        # Dotnet: the report copied up to the fixed path is the entry's artifact.
        dotnet_stub = _CovProvider(files={"agent-work/demo-dn-cobertura/coverage.cobertura.xml": "<coverage/>"})
        dotnet_entries = asyncio.run(run_resolved_coverage_command(dotnet_stub, "t", dotnet_ts, output_dir_base="agent-work/demo-dn"))
        assert dotnet_entries is not None and dotnet_entries[0].artifact == "agent-work/demo-dn-cobertura/coverage.cobertura.xml"
        assert dotnet_entries[0].command == with_coverage_reporter(*dotnet_resolved, "agent-work/demo-dn-cobertura")

        # No resolver answer at all -> None, never a fabricated entry.
        assert asyncio.run(run_resolved_coverage_command(
            _CovProvider(), "t", _ts(), output_dir_base="x",
        )) is None

        # Dotnet resolver answer, but no report at the fixed path (the run produced nothing, or several
        # reports failed the cp) -> None, never guessed at -- the caller's _discover() fallback is what
        # actually enforces "zero outcomes must trigger fresh discovery", same critical guard as
        # ac_coverage_gate.run_resolved_test_command's own self-check documents.
        assert asyncio.run(run_resolved_coverage_command(
            _CovProvider(), "t", dotnet_ts, output_dir_base="agent-work/never-found",
        )) is None, "no report at the fixed path must not be treated as success"
    _s_coverage_contract()

    # Task 13b: MINIMAL_CODE_TO_GREEN_HARD_RULES -- one line per real rejection branch in
    # verify_coverage, with depth_shortfalls' 5 independently-triggered conditions unfolded (see
    # the constant's own comment for the full count breakdown).
    assert len(MINIMAL_CODE_TO_GREEN_HARD_RULES) == 17, len(MINIMAL_CODE_TO_GREEN_HARD_RULES)
    assert all(isinstance(r, str) and r.strip() for r in MINIMAL_CODE_TO_GREEN_HARD_RULES)
    assert len(MINIMAL_CODE_TO_GREEN_QUALITY_GUIDANCE) == 4, len(MINIMAL_CODE_TO_GREEN_QUALITY_GUIDANCE)
    assert all(isinstance(r, str) and r.strip() for r in MINIMAL_CODE_TO_GREEN_QUALITY_GUIDANCE)

    _demo_verify_checks()
    from .ac_coverage_gate import _demo_per_ac_listing

    _demo_per_ac_listing(_AC_DEPTH_TEST_LISTING)  # R4's union over check_ac_depth's own filter
    _demo_ac_depth_listing()
    print("test_coverage_gate self-check: all assertions passed")


def _demo_ac_depth_listing() -> None:  # pragma: no cover
    """check_ac_depth's wiring (R4, C7): it runs per_ac_test_listing over its own filter as
    agent:verify, counts an AC file listed 61st, and lints only the first 60 -- the AC spec listed
    62nd, with a waitForNavigation, is counted but never reported."""
    import asyncio

    from ..spec_ledger import LEDGER_PATH
    from .ac_coverage_gate import per_ac_test_listing

    unit, spec = "tests/unit/zz.test.ts", "tests/e2e/zz.spec.ts"
    files = {
        LEDGER_PATH: json.dumps({"entries": [{"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active"}]}),
        unit: "test('[US-0001.1] adds one', () => { expect(add(1)).toBe(2); });\n",
        spec: "test('[US-0001.1] adds in the page', async ({ page }) => {\n  await page.waitForNavigation();\n});\n",
    }
    first_60 = [f"tests/unit/f{i:02d}.test.ts" for i in range(60)]

    class _Prov:
        """Fake provider for check_ac_depth: answers the per-AC test listing and the file reads."""
        async def exec_in_sandbox(self, _t: str, command: str, **kw: object) -> ExecResult:
            """Answers the per-AC listing (asserting agent:verify) with the first 60 files plus the AC files,
            and reads the fixture files."""
            if command == per_ac_test_listing(_AC_DEPTH_TEST_LISTING):
                assert kw.get("runs_as") == "agent:verify", kw
                # The shell's output: the first 60, then each file naming an AC (a repeat included).
                return ExecResult(0, "\n".join(first_60 + [unit, spec, unit]), "")
            if command.startswith("cat "):
                return ExecResult(0, files.get(shlex.split(command)[1], ""), "")
            return ExecResult(0, "", "")

    result = asyncio.run(check_ac_depth(_Prov(), "t"))  # type: ignore[arg-type]
    assert result is not None, "the AC files past the 60th must be read"
    _feedback, report = result
    assert report["ac_depth_shortfalls"]["US-0001.1"][0].startswith("only 1 test(s) below the browser layer"), report
    assert "nav_wait_violations" not in report, report


def _demo_contract_judging() -> None:  # pragma: no cover
    """_run_coverage_via_ghcp end to end against a fake sandbox: a contract counts only if EVERY
    entry replays cleanly -- a broken entry fails the measurement naming it, is never merged around,
    and the contract is never persisted from a partial set (the live angular-dotnet contract)."""
    import asyncio
    from unittest.mock import patch

    from ..sandbox.provider import ExecResult

    epoch = 1000
    dotnet_cmd = "dotnet test /p:CollectCoverage=true /p:CoverletOutput=./TestResults/coverage.cobertura.xml"
    contract = {"entries": [
        {"root": "", "command": dotnet_cmd, "artifact": "TestResults/coverage.cobertura.xml", "format": "cobertura"},
        {"root": "apps/web", "command": "npx vitest run --coverage", "artifact": "apps/web/coverage/coverage-summary.json", "format": "istanbul-json-summary"},
    ]}
    cobertura = ('<coverage lines-covered="58" lines-valid="60" branches-covered="9" branches-valid="10"><packages>'
                 '<package><classes><class filename="Program.cs" line-rate="0.96"/></classes></package></packages></coverage>')
    istanbul = json.dumps({"total": {"lines": {"total": 40, "covered": 39}, "branches": {"total": 8, "covered": 8}}})
    fresh = {"TestResults/coverage.cobertura.xml": (epoch + 5, cobertura), "apps/web/coverage/coverage-summary.json": (epoch + 5, istanbul)}

    class _Sandbox:
        """Fake sandbox for contract judging: artifact mtimes and contents, replay exit codes, config-marker
        files and find namesakes."""
        def __init__(self, files: dict[str, tuple[int, str]], *, contract_json: Any = contract,
                     exits: dict[str, tuple[int, str]] | None = None, namesakes: str = "", marker_files: str = "") -> None:
            """Seeds the artifacts, the stored contract, replay exit codes, namesakes and config-marker files."""
            self.files = dict(files)
            if contract_json is not None:
                self.files[config.COVERAGE_COMMANDS_PATH] = (1, json.dumps(contract_json))
            self.exits, self.namesakes, self.marker_files = exits or {}, namesakes, marker_files
            self.replays: list[str] = []
            self.writes = 0

        async def exec_in_sandbox(self, _t: str, command: str, **_kw: object) -> ExecResult:
            """Simulates the commands contract judging runs: the clock, marker lookup, tree writes, stat and cat
            of artifacts, find for namesakes and the replays."""
            if command == "date +%s":
                return ExecResult(0, f"{epoch}\n", "")
            if "[config:" in command:  # config_inventory.has_config_markers' lookup
                return ExecResult(0, self.marker_files, "")
            if command.startswith(repo_files.TREE_WRITE):
                self.writes += 1
                return ExecResult(0, "", "")
            if command.startswith(("stat -c %Y ", "cat ")):
                path = shlex.split(command)[3 if command.startswith("stat") else 1]
                if path not in self.files:
                    return ExecResult(1, "", "No such file or directory")
                mtime, content = self.files[path]
                return ExecResult(0, f"{mtime}\n" if command.startswith("stat") else content, "")
            if command.startswith("find "):  # only the namesakes of the file it searches for
                words = shlex.split(command.split(" 2>")[0])
                name = words[words.index("-type") + 3]
                return ExecResult(0, "".join(f"{p}\n" for p in self.namesakes.split() if posixpath.basename(p) == name), "")
            if command.startswith("rm -f "):  # the replay: exit code by which entry it runs
                self.replays.append(command)
                code, out = next((v for k, v in self.exits.items() if k in command), (0, ""))
                return ExecResult(code, out, "")
            return ExecResult(0, "", "")

    async def _no_discovery(*_a: Any, **_k: Any) -> Any:
        """Stand-in for the resolver and discovery that fails if a contract with a clean entry is ever
        re-discovered."""
        raise AssertionError("a contract with a clean entry must never be re-discovered")

    def _measure(sandbox: _Sandbox, resolved: Any = _no_discovery, discovered: Any = _no_discovery) -> tuple:
        """Runs the whole coverage measurement against the fake sandbox with the given resolver and discovery
        stand-ins."""
        async def _tech_stack(*_a: Any) -> dict[str, Any]:
            """Stub for the tech-stack read: an empty record."""
            return {}

        with patch(f"{__name__}.run_resolved_coverage_command", resolved), \
                patch.object(stack_runner, "run_and_report", discovered), \
                patch.object(workflow_persistence, "read_tech_stack_json", _tech_stack):
            return asyncio.run(_run_coverage_via_ghcp(sandbox, "t", chat_provider="copilot"))  # type: ignore[arg-type]

    def _errors(reports: list[dict[str, Any]]) -> list[str]:
        """The error texts of the entry reports that carry one."""
        return [str(d["error"]) for d in reports if d.get("error")]

    def _s_angular_dotnet() -> None:
        """Self-check of the live angular-dotnet case: a dotnet report written under the test project with a
        clean vitest entry yields no rate and no persisted contract."""
        # The live angular-dotnet case: coverlet wrote the dotnet report under the test project, the
        # vitest entry is clean. Before: 97.5% from vitest alone, contract persisted. Now: no rate.
        sandbox = _Sandbox({"apps/web/coverage/coverage-summary.json": fresh["apps/web/coverage/coverage-summary.json"]},
                           namesakes="./apps/api.Tests/TestResults/coverage.cobertura.xml\n")
        line, branch, gaps, reason, reports = _measure(sandbox)
        assert (line, branch, gaps, reason) == (None, None, [], REASON_CONTRACT_REPLAY_FAILED), (line, reason)
        assert _errors(reports) == [
            f"coverage contract entry [.] `{dotnet_cmd}` (artifact TestResults/coverage.cobertura.xml): no artifact at "
            "its declared path; this run wrote a file with that name at apps/api.Tests/TestResults/coverage.cobertura.xml "
            "-- correct this entry's artifact path in the coverage contract"
        ], _errors(reports)
        assert sandbox.writes == 0, "a partial contract must never be persisted"
        assert REASON_CONTRACT_REPLAY_FAILED in STABLE_REASON_CODES

        # Stale, unparseable, and a non-zero exit each fail the set the same way, naming the entry.
        for files, exits, expected in (
            ({**fresh, "TestResults/coverage.cobertura.xml": (epoch - 60, cobertura)}, None, "stale artifact (written before this run)"),
            ({**fresh, "TestResults/coverage.cobertura.xml": (epoch + 5, "<not-xml")}, None, "unparseable artifact: artifact failed to parse as Cobertura XML"),
            (fresh, {"dotnet test": (1, "Api.csproj : error NU1903: Warning As Error\n  Build FAILED.")},
             "exited 1; its output: Api.csproj : error NU1903: Warning As Error Build FAILED."),
        ):
            sandbox = _Sandbox(files, exits=exits)
            line, _b, _g, reason, reports = _measure(sandbox)
            assert line is None and reason == REASON_CONTRACT_REPLAY_FAILED and sandbox.writes == 0, (expected, reason)
            assert len(_errors(reports)) == 1 and _errors(reports)[0].startswith(f"coverage contract entry [.] `{dotnet_cmd}`"), reports
            assert _errors(reports)[0].endswith(expected), _errors(reports)

        # Both clean: the line-weighted merge of BOTH, and the contract is (re)persisted once.
        sandbox = _Sandbox(fresh)
        line, branch, _g, reason, reports = _measure(sandbox)
        assert reason == "" and _errors(reports) == [] and sandbox.writes == 1, reports
        assert round(line, 2) == round(100.0 * (58 + 39) / (60 + 40), 2) and round(branch, 2) == round(100.0 * 17 / 18, 2), (line, branch)

        # An entry past the cap is reported broken (and not run), never silently left out.
        with patch.object(config, "TEST_COVERAGE_CONTRACT_ENTRIES_MAX", 1):
            sandbox = _Sandbox(fresh)
            line, _b, _g, reason, reports = _measure(sandbox)
        assert line is None and reason == REASON_CONTRACT_REPLAY_FAILED and len(sandbox.replays) == 1, (reason, sandbox.replays)
        assert _errors(reports)[0].endswith("beyond the contract's 1-entry cap (TEST_COVERAGE_CONTRACT_ENTRIES_MAX), not measured"), reports
    _s_angular_dotnet()

    def _s_config_waits() -> None:
        """Self-check (spec goal 8): an entry whose suite fails only on tests waiting on config values is judged
        on its fresh report, never as a broken entry."""
        # Spec Goal 8: an entry whose suite fails only on tests waiting on config (every [config:NAME]
        # blank in run mode and read by the app's code) is judged on its fresh report, never a broken
        # entry -- no "coverage not measured", no redraft. Its own suite's re-run (ac_eval) shows which
        # tests failed; a real failure beside a waiting one, a suite whose results can't be read, or a tree
        # with no [config:] marker at all (no re-run) keeps today's verdict.
        from unittest.mock import AsyncMock

        waits = "[US-0001.1][config:EMAIL_API_KEY] sends the receipt"

        def _excusal(outcomes: dict[str, str] | None, waiting: dict[str, list[str]], markers: str = "apps/api.Tests/MailTests.cs\n",
                     notes: list[str] | None = None) -> tuple[tuple, AsyncMock]:
            """Measures a contract whose dotnet suite exits 1, with the given suite outcomes, config waits and
            marker files."""
            sandbox = _Sandbox(fresh, exits={"dotnet test": (1, "Failed!  - Failed: 1, Passed: 9")}, marker_files=markers)
            suites = AsyncMock(return_value=([outcomes] if outcomes is not None else [], notes or []))
            with patch.object(ac_eval, "_run_suites", suites), \
                    patch.object(app_config, "waiting_on_config", AsyncMock(return_value=waiting)):
                return _measure(sandbox), suites

        (line, _b, _g, reason, reports), suites = _excusal({waits: "fail", "T.ok": "pass"}, {waits: ["EMAIL_API_KEY"]})
        assert reason == "" and line is not None and _errors(reports) == [], reports
        replayed = reports[0]["replay"][0]
        assert (replayed["exit_code"], replayed["excused_exit_code"], replayed["waiting_on_config"]) == (0, 1, [waits]), replayed
        assert suites.await_args.args[2] == [{"root": ".", "command": dotnet_cmd}] and suites.await_args.args[3] == 1, suites.await_args
        for outcomes, waiting, markers, notes in (
            ({waits: "fail", "T.real": "fail"}, {waits: ["EMAIL_API_KEY"]}, "x.cs\n", None),  # a real failure beside it
            ({waits: "fail"}, {}, "x.cs\n", None),  # not waiting (a dep set, or not read)
            (None, {}, "x.cs\n", ["attempt 1: no result artifact at TestResults/ac-eval.trx"]),  # no readable results
            ({"T.ok": "pass"}, {}, "x.cs\n", None),  # non-zero exit with nothing failing: not a test failure
        ):
            (line, _b, _g, reason, reports), _s = _excusal(outcomes, waiting, markers, notes)
            assert line is None and reason == REASON_CONTRACT_REPLAY_FAILED, (outcomes, reason)
            assert _errors(reports)[0].endswith("exited 1; its output: Failed! - Failed: 1, Passed: 9"), _errors(reports)
        (line, _b, _g, reason, _r), suites = _excusal({waits: "fail"}, {waits: ["EMAIL_API_KEY"]}, markers="")
        assert line is None and suites.await_count == 0, "no [config:] marker anywhere: no extra suite run"

        # Every command failed: each entry is named, and nothing is re-discovered around them.
        sandbox = _Sandbox(fresh, exits={"dotnet test": (1, "boom"), "vitest": (1, "boom")})
        line, _b, _g, reason, reports = _measure(sandbox)
        assert line is None and reason == REASON_CONTRACT_REPLAY_FAILED and len(_errors(reports)) == 2, reports

        # A command whose tree-build lock wait ran out never ran: infra (its own reason), not a broken
        # entry -- nothing judged or named for the fixer, no re-discovery (the patched resolver and
        # discovery raise if reached), no later entry left waiting, nothing written.
        sandbox = _Sandbox(fresh, exits={"dotnet test": (LOCK_WAIT_EXCEEDED_EXIT, "")})
        line, _b, _g, reason, reports = _measure(sandbox)
        assert (line, reason, sandbox.writes, len(sandbox.replays)) == (None, REASON_TREE_LOCK_WAIT, 0, 1), (reason, sandbox.replays)
        assert _errors(reports) == [] and reports[0]["replay"][0]["exit_code"] == LOCK_WAIT_EXCEEDED_EXIT, reports
        assert REASON_TREE_LOCK_WAIT in STABLE_REASON_CODES and "nothing needs to change" in _reason_feedback(REASON_TREE_LOCK_WAIT)
    _s_config_waits()

    def _s_fixable() -> None:
        """Self-check: with no clean entry but one that says what to fix, the contract fails naming it, is never
        re-discovered and nothing is written."""
        # No entry clean, but one entry's own facts say what to fix -- its report written elsewhere, or
        # present but unparseable: the contract fails naming it, never re-discovered around (the patched
        # resolver/discovery raise if reached), nothing written.
        for files, namesakes, expected in (
            ({}, "./apps/api.Tests/TestResults/coverage.cobertura.xml",
             "this run wrote a file with that name at apps/api.Tests/TestResults/coverage.cobertura.xml"),
            ({"TestResults/coverage.cobertura.xml": (epoch + 5, "<not-xml")}, "",
             "unparseable artifact: artifact failed to parse as Cobertura XML"),
        ):
            sandbox = _Sandbox(files, namesakes=namesakes)
            line, _b, _g, reason, reports = _measure(sandbox)
            assert line is None and reason == REASON_CONTRACT_REPLAY_FAILED and sandbox.writes == 0, (expected, reason)
            assert len(_errors(reports)) == 2 and expected in _errors(reports)[0], _errors(reports)
            assert "this run wrote" not in _errors(reports)[1], "the vitest entry has no namesake of its own"
    _s_fixable()

    def _s_rediscovery() -> None:
        """Self-check: re-discovery never narrows the contract; the resolver's partial answer falls through to
        the model, and the model's partial answer is a named failure."""
        # Re-discovery (no entry clean, none fixable) never narrows the contract: the resolver's one
        # stack falls through to the model's turn, and the model's one stack is a named failure.
        calls: list[str] = []

        async def _resolved_one(*_a: Any, **_k: Any) -> list[CoverageEntry]:
            """Resolver stand-in that returns only the dotnet entry and records that it ran."""
            calls.append("resolver")
            return [CoverageEntry(root="", command="dotnet test --collect", artifact="agent-work/r/coverage.cobertura.xml", format="cobertura")]

        async def _discovered_one(*_a: Any, **_k: Any) -> CoverageRunReport:
            """Discovery stand-in that returns only the vitest entry and records that it ran."""
            calls.append("model")
            return CoverageRunReport(success=True, summary="s", entries=[CoverageEntry(**contract["entries"][1])])

        sandbox = _Sandbox({})
        line, _b, _g, reason, reports = _measure(sandbox, resolved=_resolved_one, discovered=_discovered_one)
        assert line is None and reason == REASON_CONTRACT_REPLAY_FAILED and sandbox.writes == 0, reason
        assert calls == ["resolver", "model"], calls
        narrowed = _errors(reports)[-1]
        assert narrowed.startswith(
            f"re-discovery would narrow {config.COVERAGE_COMMANDS_PATH}: it declares 1 cobertura (re-discovery found 0)"
        ), narrowed
        assert f"[.] `{dotnet_cmd}`" in narrowed and "Nothing was measured or persisted" in narrowed, narrowed

        # Re-discovery that covers the whole contract is the recovery it exists for: measured, persisted.
        async def _resolved_whole(*_a: Any, **_k: Any) -> list[CoverageEntry]:
            """Resolver stand-in that writes fresh artifacts and returns the whole contract."""
            sandbox.files.update(fresh)
            return [CoverageEntry(**e) for e in contract["entries"]]

        sandbox = _Sandbox({})
        line, _b, _g, reason, reports = _measure(sandbox, resolved=_resolved_whole)
        assert reason == "" and line is not None and sandbox.writes == 1, (reason, reports)

        # Every command exited 0 but no entry left a usable artifact (the tree changed shape):
        # re-discovery, handed every entry's error -- and its own set is judged by the same rule: a
        # discovered set with a missing artifact is neither measured nor persisted.
        async def _resolved_partial(*_a: Any, **_k: Any) -> list[CoverageEntry]:
            """Resolver stand-in that returns both entries without writing any artifact."""
            return [CoverageEntry(root="", command="dotnet test", artifact="agent-work/a.xml", format="cobertura"),
                    CoverageEntry(root="apps/web", command="vitest", artifact="apps/web/coverage/coverage-summary.json", format="istanbul-json-summary")]

        sandbox = _Sandbox({"apps/web/coverage/coverage-summary.json": (epoch - 60, istanbul)})
        later = {"apps/web/coverage/coverage-summary.json": (epoch + 5, istanbul)}

        async def _resolved_after_run(*a: Any, **k: Any) -> list[CoverageEntry]:
            """Resolver stand-in whose own run writes the vitest report before returning both entries."""
            sandbox.files.update(later)  # the resolver's own run writes the vitest report
            return await _resolved_partial(*a, **k)

        line, _b, _g, reason, reports = _measure(sandbox, resolved=_resolved_after_run)
        assert line is None and reason == REASON_RUNNER_ERROR and sandbox.writes == 0, reason
        assert [e.partition("): ")[0] + ")" for e in _errors(reports)] == [
            f"coverage contract entry [.] `{dotnet_cmd}` (artifact TestResults/coverage.cobertura.xml)",
            "coverage contract entry [apps/web] `npx vitest run --coverage` (artifact apps/web/coverage/coverage-summary.json)",
            "coverage contract entry [.] `dotnet test` (artifact agent-work/a.xml)",
        ], _errors(reports)

        # No contract yet: a complete discovered set is measured and persisted.
        async def _discovered(*_a: Any, **_k: Any) -> CoverageRunReport:
            """Discovery stand-in that returns the whole contract."""
            return CoverageRunReport(success=True, summary="s", entries=[CoverageEntry(**e) for e in contract["entries"]])

        async def _nothing_resolved(*_a: Any, **_k: Any) -> None:
            """Resolver stand-in with no answer."""
            return None

        sandbox = _Sandbox(fresh, contract_json=None)
        line, _b, _g, reason, reports = _measure(sandbox, resolved=_nothing_resolved, discovered=_discovered)
        assert reason == "" and line is not None and sandbox.writes == 1 and sandbox.replays == [], (reason, reports)
    _s_rediscovery()


def _demo_verify_checks() -> None:  # pragma: no cover
    """verify_coverage's per-sub-check rows: pass path, two early-return paths, and a text scan that
    every declared Check is actually recorded somewhere."""
    import asyncio
    import inspect

    from ..sandbox.provider import ExecResult
    from . import design_tokens_gate

    class _VerifyProv:
        """Fake provider for verify_coverage: a fixed tracked-file listing, and every cat fails."""
        def __init__(self, tree: str) -> None:
            """Keeps the tree listing the fake returns."""
            self.tree = tree

        async def exec_in_sandbox(self, _t: str, command: str, **_kw: object) -> ExecResult:
            """Answers the tree listing, fails every cat, and succeeds with no output otherwise."""
            if command == "git ls-files && git ls-files --others --exclude-standard":
                return ExecResult(0, self.tree, "")
            if command.startswith("cat "):
                return ExecResult(1, "", "cat: x: No such file or directory")
            return ExecResult(0, "", "")

    g = globals()
    saved = g["measure_coverage"], design_tokens_gate.check_design_static

    def _run(tree: str, rates: tuple[float, float], state: Mapping[str, Any] | None = None) -> Any:
        """Runs verify_coverage over a tree with fixed coverage rates and returns the result and its check rows."""
        async def _measure(*_a: Any, **_k: Any) -> Any:
            """Stub for measure_coverage returning the fixed line and branch rates."""
            return rates[0], rates[1], [], "", []

        g["measure_coverage"] = _measure
        log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS, strict=True)
        result = asyncio.run(verify_coverage("t", {}, "run", None, _VerifyProv(tree), "copilot", log=log, state=state))  # type: ignore[arg-type]
        assert result.checks == [r.to_dict() for r in log.results()], result.checks
        return result, [(r.id, r.status) for r in log.results()]

    design_off = [("code.design_tokens", "skipped"), ("code.responsive_widths", "skipped")]  # no `design` key in _run's states
    try:
        def _s_pass_path() -> None:
            """Self-check: on the pass path every declared check gets exactly one row, in VERIFY_CHECKS order."""
            # Pass path: every declared check gets exactly one row, in VERIFY_CHECKS order.
            ok, rows = _run("src/app.py\n", (97.0, 96.0))
            assert ok.passed and ok.feedback.startswith("Coverage 97.0%/96.0%"), ok.feedback
            assert [cid for cid, _ in rows] == [c.id for c in VERIFY_CHECKS], rows
            statuses = dict(rows)
            assert statuses["code.app_source"] == "passed" and statuses["code.coverage_threshold"] == "passed"
            assert statuses["code.frontend_present"] == "skipped"  # no tech-stack record in the fake tree
            assert statuses["code.ac_depth"] == "skipped"  # no spec ledger
            assert statuses["code.design_tokens"] == statuses["code.responsive_widths"] == "skipped", rows  # no state
            assert statuses["code.auth_static"] == "skipped", rows  # _run passes no state
            assert statuses["code.wireframe_testids"] == "skipped", rows

            # A bug-reopened screen whose wireframe names an element no source renders: fails before
            # the coverage run (the fake grep finds nothing), so coverage is never measured.
            reopened = {"stages": {
                "plan": {"approved_content": {"wireframes": {"status": "present", "reason": "", "values": [
                    {"screen": "notes", "ac_ids": ["US-0001.1"], "html_source": '<div data-testid="note-list"></div>'}]}}},
                "specification": {"approved_content": {"bug_affected_ac_ids": ["US-0001.1"]}},
            }}
            missed, rows = _run("src/app.py\n", (97.0, 96.0), reopened)
            assert not missed.passed and rows[-3] == ("code.wireframe_testids", "failed"), rows
            assert missed.report == {"wireframe_testids_missing": {"notes": ["note-list"]}}, missed.report
        _s_pass_path()

        def _s_early_returns() -> None:
            """Self-check: the two early returns (no application source, no coverage rate) record one infra row
            and no later coverage check."""
            # Early return: no application source -> one infra row, no later coverage check recorded.
            empty, rows = _run("tests/test_app.py\n", (97.0, 96.0))
            assert not empty.passed and empty.report == {"infra_error": "no_application_code", "source_files": 0}
            assert rows == [("code.app_source", "infra"), *design_off], rows

            # Below threshold: the threshold row fails with the rates; depth never runs, the design checks do.
            low, rows = _run("src/app.py\n", (80.0, 70.0))
            assert not low.passed and rows[-3:] == [("code.coverage_threshold", "failed"), *design_off], rows
            assert "line 80.0% / branch 70.0% vs" in low.checks[-3]["detail"], low.checks[-3]
            assert "code.ac_depth" not in {cid for cid, _ in rows}, rows
        _s_early_returns()

        def _s_broken_entry() -> None:
            """Self-check: a broken contract entry gives no rate, an infra row and feedback naming the entry."""
            # A broken contract entry: no rate, an infra row, and the feedback names the entry itself.
            entry_error = "coverage contract entry [.] `dotnet test` (artifact TestResults/c.xml): exited 1"

            async def _broken(*_a: Any, **_k: Any) -> Any:
                """Stub for measure_coverage reporting a contract replay that failed on one named entry."""
                return None, None, [], REASON_CONTRACT_REPLAY_FAILED, [{"replay": []}, {"entry": {}, "error": entry_error}]

            g["measure_coverage"] = _broken
            broken_log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS, strict=True)
            broken = asyncio.run(verify_coverage("t", {}, "run", None, _VerifyProv("src/app.py\n"), "copilot", log=broken_log))  # type: ignore[arg-type]
            assert not broken.passed and broken.report["infra_error"] == REASON_CONTRACT_REPLAY_FAILED, broken.report
            assert f"- {entry_error}" in broken.feedback and "did not replay cleanly" in broken.feedback, broken.feedback
            assert "no parseable report" not in broken.feedback, broken.feedback
            assert broken.checks[-3]["status"] == "infra" and broken.checks[-3]["id"] == "code.coverage_measured", broken.checks
            assert [c["id"] for c in broken.checks[-2:]] == ["code.design_tokens", "code.responsive_widths"], broken.checks
        _s_broken_entry()

        def _s_design_rides() -> None:
            """Self-check: the design checks ride on every result -- a pass becomes a failure, a failure keeps
            its report and gains their feedback, and their infra verdict never relabels a real failure."""
            # The design checks ride on every result: a pass turns into a failure, a failure keeps its own
            # report and gets their feedback added, and their infra verdict never relabels a real failure.
            verdict: tuple[str, dict[str, Any]] = ("Colors are off.", {"design_token_violations": [{"path": "a.css"}]})

            async def _design(*_a: Any, log: CheckLog, **_k: Any) -> tuple[str, dict[str, Any]]:
                """Stub for check_design_static: fails both design checks and returns the canned verdict."""
                log.failed(CHECK_DESIGN_TOKENS, "x")
                log.failed(CHECK_RESPONSIVE_WIDTHS, "x")
                return verdict

            design_tokens_gate.check_design_static = _design  # type: ignore[assignment]
            ok, rows = _run("src/app.py\n", (97.0, 96.0))
            assert not ok.passed and ok.feedback.startswith("Coverage 97.0%/96.0%") and ok.feedback.endswith("Colors are off."), ok.feedback
            assert ok.report["line_rate"] == 97.0 and ok.report["design_token_violations"], ok.report
            assert rows[-2:] == [("code.design_tokens", "failed"), ("code.responsive_widths", "failed")], rows
            low, _ = _run("src/app.py\n", (80.0, 70.0))
            assert not low.passed and "below the" in low.feedback and low.feedback.endswith("Colors are off."), low.feedback
            assert low.report["threshold"] == MIN_COVERAGE_PERCENT and low.report["design_token_violations"], low.report
            empty, _ = _run("tests/test_app.py\n", (97.0, 96.0))
            assert empty.report["infra_error"] == "no_application_code" and empty.report["design_token_violations"], empty.report
            assert empty.feedback.startswith("You wrote NO application code") and empty.feedback.endswith("Colors are off.")
            verdict = ("Could not run.", {"infra_error": "design_static_unavailable"})
            ok, _ = _run("src/app.py\n", (97.0, 96.0))
            assert not ok.passed and ok.report["infra_error"] == "design_static_unavailable", ok.report
            low, _ = _run("src/app.py\n", (80.0, 70.0))
            assert "infra_error" not in low.report and low.feedback.endswith("Could not run."), low.report
            empty, _ = _run("tests/test_app.py\n", (97.0, 96.0))
            assert empty.report["infra_error"] == "no_application_code", empty.report
        _s_design_rides()
    finally:
        g["measure_coverage"], design_tokens_gate.check_design_static = saved

    # Text scan: each declared Check is handed to a log.* call in a recording function (directly,
    # or via a local tuple iterated into one).
    recording_src = "".join(inspect.getsource(fn) for fn in (
        verify_coverage, _missing_declared_frontend, _check_integration_fidelity, _frontend_calls_backend, check_ac_depth,
        _check_auth_static, _check_wireframe_testids, design_tokens_gate.check_design_static,
    ))
    assert "log." in recording_src
    for name, value in list(g.items()):
        if isinstance(value, Check) and name.startswith("CHECK_"):
            assert value in VERIFY_CHECKS, name
            assert name in recording_src, f"{name} is declared but never recorded"
    assert len({c.id for c in VERIFY_CHECKS}) == len(VERIFY_CHECKS)


def _demo_auth_static() -> None:  # pragma: no cover
    """code.auth_static (Phase 2 P1): added_lines, the scanned set, batching, the live timeout,
    roles against the catalog and the start commit (A7/A52), and the three infra outcomes."""
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import patch

    from .. import config_inventory, repo_scan
    from ..sandbox import scan_box
    from ..sandbox.provider import ExecResult, sandbox_command

    def _s_added_lines() -> None:
        """Self-check of added_lines: a +++ line inside a hunk cannot re-point it, deleted and C-quoted paths
        are left out, and a deletion-only hunk keeps its file with no added line."""
        # added_lines: an added "+++ b/..." line can't re-point the hunk; deleted and C-quoted paths are
        # left out; a deletion-only hunk keeps its file with no added line.
        patch_text = "\n".join([
            "diff --git a/apps/api/Program.cs b/apps/api/Program.cs", "index 1..2 100644",
            "--- a/apps/api/Program.cs", "+++ b/apps/api/Program.cs",
            "@@ -10,0 +11,2 @@ class P", "+o.RequireHttpsMetadata = false;", "+++ b/apps/api/Decoy.cs",
            "@@ -40 +42 @@", "-old", "+new line",
            "diff --git a/apps/api/Old.cs b/apps/api/Old.cs", "deleted file mode 100644",
            "--- a/apps/api/Old.cs", "+++ /dev/null", "@@ -1,2 +0,0 @@", "-a", "-b",
            "diff --git a/apps/api/Trim.cs b/apps/api/Trim.cs",
            "--- a/apps/api/Trim.cs", "+++ b/apps/api/Trim.cs", "@@ -5,2 +4,0 @@", "-x", "-y",
            'diff --git "a/apps/api/t\\tb.cs" "b/apps/api/t\\tb.cs"', "new file mode 100644",
            "--- /dev/null", '+++ "b/apps/api/t\\tb.cs"', "@@ -0,0 +1 @@", "+z",
        ])
        parsed = added_lines(patch_text)
        assert {p: None if v is None else set(v) for p, v in parsed.items()} == {
            "apps/api/Program.cs": {11, 12, 42}, "apps/api/Trim.cs": set(),
        }, parsed
        assert parsed["apps/api/Program.cs"] == {
            11: "o.RequireHttpsMetadata = false;", 12: "++ b/apps/api/Decoy.cs", 42: "new line",
        }, parsed
        spaced = "diff --git a/my page.ts b/my page.ts\n--- a/my page.ts\t\n+++ b/my page.ts\t\n@@ -1 +1 @@\n-a\n+b\n"
        assert added_lines(spaced) == {"my page.ts": {1: "b"}}, added_lines(spaced)
        assert added_lines(
            "diff --git a/apps/api/Gen.cs b/apps/api/Gen.cs\nindex 1..2 100644\n"
            "Binary files a/apps/api/Gen.cs and b/apps/api/Gen.cs differ\n"
        ) == {"apps/api/Gen.cs": None}
        assert added_lines(
            "diff --git a/apps/api/New.cs b/apps/api/New.cs\nnew file mode 100644\nindex 0..2\n"
            "Binary files /dev/null and b/apps/api/New.cs differ\n"
        ) == {"apps/api/New.cs": None}
        assert added_lines(
            "diff --git a/x.cs b/x.cs\ndeleted file mode 100644\nindex 1..0\nBinary files a/x.cs and /dev/null differ\n"
        ) == {}
        # git prints file content raw: a form feed, CR, \x1c or U+2028 inside an added line is not a line break,
        # so it can't fake a `diff --git` header or re-point the hunk (fix round 1).
        for sep in ("\x0c", "\r", "\x1c", "\u2028"):
            for fake in ("diff --git x", "@@ -1 +900,0 @@"):
                first = f"// note{sep}{fake}"
                probe = ("diff --git a/a.cs b/a.cs\n--- a/a.cs\n+++ b/a.cs\n@@ -0,0 +1,3 @@\n"
                         f"+{first}\n+p.ValidateIssuer = false;\n+u.RequireRole(\"Ghost\");\n")
                assert added_lines(probe) == {"a.cs": {
                    1: first, 2: "p.ValidateIssuer = false;", 3: 'u.RequireRole("Ghost");'}}, (sep, added_lines(probe))
    _s_added_lines()

    from codescan import settings as _codescan_settings

    _SEMGREP = _codescan_settings.TOOL_BINARIES["semgrep"]  # the image fact the commands below name
    msg = "Token validation is switched\n  off."
    flat = "Token validation is switched off."

    class _Prov:
        """Fake provider for the sign-in bypass check: the change listing, semgrep hits, the start commit's role
        grep and the touched-file grep, every command classified and recorded."""
        def __init__(self, listing: ExecResult, hits: tuple[tuple[str, int, int], ...] = (),
                     start: ExecResult = ExecResult(1, "", ""), semgrep: ExecResult | None = None,
                     touched: ExecResult = ExecResult(1, "", "")) -> None:
            """Seeds the listing, semgrep hits or answer, the start-commit grep and the touched-file grep."""
            self.listing, self.hits, self.start, self.semgrep, self.touched = listing, hits, start, semgrep, touched
            self.calls: list[tuple[str, Any, Any]] = []
            self.boxes: list[Any] = []  # the source of each scan box opened

        async def exec_in_sandbox(self, _t: str, command: str, *, timeout_seconds: Any = None,
                                  runs_as: Any = None, **_kw: object) -> ExecResult:
            """Classifies and records each command, then answers it from the seeded results by its shape; an
            unexpected command fails."""
            if runs_as != "box":
                sandbox_command(command, runs_as=runs_as)  # classified, and past R2's refusals
            self.calls.append((command, timeout_seconds, runs_as))
            if command.startswith("echo '#rules' && "):
                return self.listing
            if _SEMGREP in command:
                if self.semgrep is not None:
                    return self.semgrep
                files = shlex.split(command.split(" --quiet -- ", 1)[1].split("; s=$?", 1)[0])
                return ExecResult(0, json.dumps({"results": [
                    {"check_id": "aidw.auth-bypass-x", "path": p, "start": {"line": s}, "end": {"line": e},
                     "extra": {"message": msg}} for p, s, e in self.hits if p in files
                ]}), "")
            if command.startswith("GIT_NO_REPLACE_OBJECTS=1 git -c core.fsmonitor=false grep "):
                return self.start
            if command.startswith("grep "):
                return self.touched
            raise AssertionError(command)

        def semgrep_cmds(self) -> list[str]:
            """The semgrep commands run so far."""
            return [c for c, _, _ in self.calls if _SEMGREP in c]

        def grep_cmds(self) -> list[str]:
            """The plain grep commands run so far (not semgrep, not the listing probe)."""
            return [c for c, _, _ in self.calls if "grep " in c and "semgrep" not in c and not c.startswith("echo '#rules'")]

    @contextlib.asynccontextmanager
    async def _open_box(provider: Any, _thread_id: str, *, source: Any, lifetime_seconds: int) -> Any:
        """Stub for scan_box.open_box: records the box's source; its execs reach the fake as runs_as "box"."""
        assert lifetime_seconds > 0, lifetime_seconds
        provider.boxes.append(source)

        async def _exec(thread_id: str, command: str, **kw: Any) -> ExecResult:
            """The box's exec: the fake provider's, marked as the box's."""
            return await provider.exec_in_sandbox(thread_id, command, **{**kw, "runs_as": "box"})

        yield SimpleNamespace(exec_in_sandbox=_exec)

    base0 = "0123456789abcdef" * 2 + "01234567"  # a full commit id; anything else is infra (fix round 1)

    def _state(posture: str, catalog: list[Any], base: Any = base0) -> dict[str, Any]:
        """A run state with the start commit and the sign-in posture and role catalog."""
        return {"run_baseline_commit": base, "app_auth": {"posture": posture, "roles": catalog}}

    def _listing(diff: str, untracked: tuple[str, ...] = ()) -> ExecResult:
        """The marker-delimited change listing the check reads: the diff, then the untracked files."""
        return ExecResult(0, "#rules\n" + diff + "\n#untracked\n" + "".join(f"{u}\n" for u in untracked), "")

    def _diff(path: str, *added: str, removed: tuple[str, ...] = (), start: int = 11) -> str:
        """A one-hunk unified diff for one file with the given added and removed lines."""
        return "\n".join([
            f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}",
            f"@@ -{start - 1},{len(removed)} +{start},{len(added)} @@", *(f"-{r}" for r in removed),
            *(f"+{a}" for a in added),
        ])

    def _run(prov: _Prov, state: Mapping[str, Any] | None, box: Any = None) -> tuple[Any, str, str]:
        """Runs the sign-in bypass check (scan boxes from `box`, else _open_box) and returns its outcome, row
        status and detail."""
        log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS, strict=True)
        with patch.object(scan_box, "open_box", box or _open_box):
            out = asyncio.run(_check_auth_static(prov, "t", state, log=log))  # type: ignore[arg-type]
        rows = log.results()
        assert [r.id for r in rows] == ["code.auth_static"], rows
        for cmd, timeout, runs_as in prov.calls:
            # Platform git lists the change and greps the start commit; the role grep reads the agent's files
            # as agent:verify (R5), semgrep a snapshot of them in a scan box -- never the agent's PATH.
            want = "box" if _SEMGREP in cmd else "agent:verify" if cmd.startswith("grep ") else "platform"
            assert runs_as == want, (cmd, runs_as)
            assert timeout == config.REPO_SCAN_TOOL_TIMEOUT_SECONDS, (cmd, timeout)
        # One box per check, on the live tree, and only when there is something to scan.
        assert prov.boxes == (["live"] if prov.semgrep_cmds() else []), (prov.boxes, prov.calls)
        return out, rows[0].status, rows[0].detail or ""

    admin = [{"value": "Admin", "display_name": "Admin", "description": ""}]
    roles_diff = _diff("apps/api/Program.cs", 'o.RequireHttpsMetadata = false; u.IsInRole("Admin");',
                       'p.RequireRole("SuperAdmin");') + "\n" + _diff("apps/api/Trim.cs", removed=("x", "y"), start=5)
    untracked = ("apps/web/src/auth.ts", "apps/web/src/auth.spec.ts", ".ai-dev-workflow/plan/_draft/steps.json")
    hits = (("apps/api/Program.cs", 11, 11), ("apps/api/Program.cs", 3, 3), ("apps/web/src/auth.ts", 2, 2))

    def _role(value: str) -> str:
        """The expected feedback line for a role that is checked in the code but missing from the catalog."""
        return (f"role '{value}' is checked in the code but is not in this repository's role catalog -- "
                "add it in Repository Settings, or use a catalog role")

    superadmin, ghost = _role("SuperAdmin"), _role("Ghost")

    def _s_roles() -> None:
        """Self-check: under enforce a new bypass line and a new non-catalog role fail, while a pre-existing
        bypass line, a catalog role and the start commit's own roles do not."""
        # enforce: a new bypass line and a new non-catalog role fail; a pre-existing bypass line (Program.cs:3)
        # and a catalog role (Admin) don't, nor does the start commit's own Approver (A7).
        prov = _Prov(_listing(roles_diff, untracked), hits, start=ExecResult(0, 'IsInRole("Approver")\n', ""))
        out, status, detail = _run(prov, _state("enforce", admin))
        assert status == "failed" and out is not None, (status, detail)
        feedback, report = out
        assert report == {"auth_static": [
            f"apps/api/Program.cs:11: {flat}", f"apps/web/src/auth.ts:2: {flat}", superadmin,
        ]}, report
        assert detail == f"3 problem(s), first: apps/api/Program.cs:11: {flat}", detail
        assert "Program.cs:3" not in feedback and "'Admin' is" not in feedback and "'Approver' is" not in feedback
        assert feedback.startswith("Sign-in is switched off or widened in the code this run wrote:\n- "), feedback
        assert f"- {superadmin}" in feedback and "test file or test project" in feedback, feedback
        listing_cmd = prov.calls[0][0]
        assert listing_cmd.startswith(
            f"echo '#rules' && GIT_NO_REPLACE_OBJECTS=1 git --attr-source={base0} -c core.attributesFile=/dev/null "
        ), listing_cmd
        for part in (f" {base0} -- && echo '#untracked' && ", "--no-ext-diff", "--no-textconv", "-c core.fsmonitor=false",
                     "--src-prefix=a/ --dst-prefix=b/", "--no-renames", "ls-files --others --exclude-standard"):
            assert part in listing_cmd, (part, listing_cmd)
        (sg,) = prov.semgrep_cmds()
        assert sg.endswith('-- apps/api/Program.cs apps/web/src/auth.ts; s=$?; rm -rf "$h"; exit $s'), sg
        assert "--config /opt/aidw/semgrep-rules/aidw-platform/auth-bypass.yaml " in sg and "--disable-nosem" in sg, sg
        assert sg.startswith(f'h=$(mktemp -d) && HOME="$h" SEMGREP_ENABLE_VERSION_CHECK=0 {_SEMGREP} scan '), sg
        touched_grep, start_grep = prov.grep_cmds()
        assert touched_grep.endswith(" -- apps/web/src/auth.ts"), touched_grep  # only the whole-file (untracked) one
        assert touched_grep.startswith("grep -a -hoE -e "), touched_grep  # -a: a NUL byte can't hide a role
        globs = sorted({g for gs in repo_scan.BYPASS_RULE_INCLUDES.values() for g in gs})
        assert start_grep == (
            "GIT_NO_REPLACE_OBJECTS=1 git -c core.fsmonitor=false grep -a -hoE -e "
            f"{shlex.quote(config_inventory._ROLE_GREP_ERE)} {base0} -- " + " ".join(shlex.quote(g) for g in globs)
        ), start_grep
        assert all(f" {q} " in f"{start_grep} " for q in ("'*.cs'", "'*.razor'", "'*.vue'", "'*.py'")), start_grep

    _s_roles()

    def _s_roles_start_commit() -> None:
        """Self-check: the start commit's own roles outside the catalog are only noted, a role it already checks
        is never judged (moved, edited, any case), and a new non-catalog role still fails."""
        # enforce, empty catalog, no role on any added line: the start commit's Approver is only noted (A7).
        prov = _Prov(_listing(_diff("apps/api/Program.cs", "var a = 1;")), start=ExecResult(0, 'IsInRole("Approver")\n', ""))
        out, status, detail = _run(prov, _state("enforce", []))
        assert out is None and status == "passed", (out, detail)
        assert "pre-existing role(s) outside the catalog, not judged: Approver" in detail, detail

        # A52: a role the start commit already checks is never judged, wherever its line went.
        approver = ExecResult(0, 'Roles = "Approver"\n', "")
        edited = _diff("apps/api/AdminController.cs", '[Authorize(Roles = "Approver,Admin")]',
                       removed=('[Authorize(Roles = "Approver")]',))
        moved = "\n".join([
            "diff --git a/apps/api/Old.cs b/apps/api/Old.cs", "deleted file mode 100644", "--- a/apps/api/Old.cs",
            "+++ /dev/null", "@@ -1,2 +0,0 @@", '-[Authorize(Roles = "Approver")]', "-class C {}",
            "diff --git a/apps/api/New.cs b/apps/api/New.cs", "new file mode 100644", "--- /dev/null",
            "+++ b/apps/api/New.cs", "@@ -0,0 +1,2 @@", '+[Authorize(Roles = "Approver")]', "+class C {}",
        ])
        for diff in (edited, moved):
            out, status, detail = _run(_Prov(_listing(diff), start=approver), _state("enforce", admin))
            assert out is None and status == "passed", (diff, out, detail)
            assert "pre-existing role(s) outside the catalog, not judged: Approver" in detail, detail
        out, status, _ = _run(_Prov(_listing(_diff("a.cs", 'u.IsInRole("Approver");')),
                                   start=ExecResult(0, 'IsInRole("approver")\n', "")), _state("enforce", admin))
        assert out is None and status == "passed", out  # case-insensitive (A52)
        out, status, _ = _run(_Prov(_listing(_diff("a.cs", 'p.RequireRole("SuperAdmin");')), start=approver),
                              _state("enforce", admin))
        assert status == "failed" and out is not None and out[1] == {"auth_static": [superadmin]}, out
    _s_roles_start_commit()

    def _s_role_lines() -> None:
        """Self-check: role checks are read one line at a time on both sides, so a moved multi-line role list is
        never new and an open call never borrows a literal from the next line or file."""
        # Role checks are read one line at a time on both sides (fix round 1): the start commit's git grep is
        # line-oriented, so a multi-line RequireRole list this run moved is never judged new, and a call left
        # open on one added line never reads a quoted literal on the next line or in the next file as a role.
        multi = _diff("apps/api/New.cs", "p.RequireRole(", '    "Approver",', '    "Editor");')
        across = _diff("apps/api/A.cs", "var r = p.RequireRole(") + "\n" + _diff("apps/api/B.cs", 'Log("Ghost");')
        for diff in (multi, across):
            out, status, _ = _run(_Prov(_listing(diff)), _state("enforce", admin))
            assert out is None and status == "passed", (diff, out)
        # A role seen only in the whole-file grep's output (an untracked file) is judged like any other.
        prov = _Prov(_listing("", ("apps/web/src/b.ts",)), touched=ExecResult(0, 'RequireRole("Ghost")\n', ""))
        out, status, _ = _run(prov, _state("enforce", admin))
        assert status == "failed" and out is not None and out[1] == {"auth_static": [ghost]}, out
        # A form feed inside an added line can't fake a `diff --git` header in the listing (fix round 1).
        probe = _diff("apps/api/Program.cs", "// note\x0cdiff --git x", "p.ValidateIssuer = false;", 'u.RequireRole("Ghost");')
        out, status, _ = _run(_Prov(_listing(probe), (("apps/api/Program.cs", 12, 12),)), _state("enforce", admin))
        assert status == "failed" and out is not None and out[1] == {
            "auth_static": [f"apps/api/Program.cs:12: {flat}", ghost]}, out

        # The start commit's grep failing (bad object) is infra, never "no roles".
        out, status, detail = _run(_Prov(_listing(roles_diff), start=ExecResult(128, "", "fatal: bad object start0")),
                                   _state("enforce", admin))
        assert status == "infra" and out is not None and out[1] == {"infra_error": "auth_static_unavailable"}, out
        assert "fatal: bad object start0" in detail and "infrastructure failure" in out[0], (detail, out[0])

        # blocked is judged as enforce (A34); preserve and off read no role at all.
        prov = _Prov(_listing(_diff("a.cs", 'p.RequireRole("SuperAdmin");'), ("b.ts",)))
        out, status, _ = _run(prov, _state("blocked", admin))
        assert status == "failed" and out is not None and out[1] == {"auth_static": [superadmin]}, out
        assert len(prov.grep_cmds()) == 2, prov.calls
        for posture in ("preserve", "off"):
            prov = _Prov(_listing(_diff("a.cs", 'p.RequireRole("SuperAdmin");'), ("b.ts",)))
            out, status, detail = _run(prov, _state(posture, admin))
            assert out is None and status == "passed" and not prov.grep_cmds(), (posture, prov.calls)
            assert detail.endswith("; roles not checked (sign-in is not enforced)"), detail
    _s_role_lines()

    def _s_scanned_set() -> None:
        """Self-check: the scanned file set is exactly what exit criterion 1 grades."""
        # The scanned set (A19/A8): exactly what exit criterion 1 grades.
        kept = ("apps/web/auth.config.ts", "src/__tests__/x.ts", "playwright.config.ts", "appsettings.json",
                "app/api/e2e/login/route.ts")
        prov = _Prov(_listing("", (*kept, "apps/Api.Tests/T.cs", "README.md")))
        _run(prov, _state("preserve", []))
        (sg,) = prov.semgrep_cmds()
        assert all(f" {p}" in sg for p in kept), sg
        assert "Api.Tests" not in sg and "README.md" not in sg, sg

        # Batching to the live exec budget (A19/O-8): a hit in each batch is reported.
        one = _semgrep_command(["apps/api/Program.cs"])
        with patch.object(config, "EXEC_CMD_BUDGET_CHARS", len(one) + 5):
            prov = _Prov(_listing("", ("apps/api/Program.cs", "apps/web/src/auth.ts")),
                         (("apps/api/Program.cs", 1, 1), ("apps/web/src/auth.ts", 4, 4)))
            out, status, _ = _run(prov, _state("preserve", []))
            assert len(prov.semgrep_cmds()) == 2, prov.calls
            assert all(len(c) <= len(one) + 5 for c in prov.semgrep_cmds()), prov.semgrep_cmds()
        assert out is not None and out[1]["auth_static"] == [
            f"apps/api/Program.cs:1: {flat}", f"apps/web/src/auth.ts:4: {flat}"], out

        # The timeout is read live at each call (A19/C-7), both role greps included.
        with patch.object(config, "REPO_SCAN_TOOL_TIMEOUT_SECONDS", 77):
            prov = _Prov(_listing(roles_diff, ("apps/web/src/auth.ts",)))
            _run(prov, _state("enforce", admin))
            assert len(prov.calls) == 4 and all(t == 77 for _, t, _ in prov.calls), prov.calls

        # A binary-diffed file counts whole (A19/S-11); a multi-line match counts on any added line (A-15).
        binary = ("diff --git a/apps/api/Program.cs b/apps/api/Program.cs\nindex 1..2 100644\n"
                  "Binary files a/apps/api/Program.cs and b/apps/api/Program.cs differ")
        out, status, _ = _run(_Prov(_listing(binary), (("apps/api/Program.cs", 1, 1),)), _state("preserve", []))
        assert status == "failed" and out is not None and out[1] == {"auth_static": [f"apps/api/Program.cs:1: {flat}"]}, out
        out, status, _ = _run(_Prov(_listing(_diff("apps/api/Program.cs", "x", start=42)), (("apps/api/Program.cs", 40, 42),)),
                              _state("preserve", []))
        assert status == "failed" and out is not None and out[1] == {"auth_static": [f"apps/api/Program.cs:40: {flat}"]}, out

        # The pass detail names what was scanned (A19/A-5); a pre-existing hit (Program.cs:3) never blocks.
        prov = _Prov(_listing(roles_diff, ("apps/web/src/auth.ts",)), (("apps/api/Program.cs", 3, 3),))
        out, status, detail = _run(prov, _state("preserve", admin))
        assert out is None and status == "passed" and len(prov.calls) == 2, (out, prov.calls)
        assert detail == ("2 changed file(s) clean: apps/api/Program.cs, apps/web/src/auth.ts; "
                          "roles not checked (sign-in is not enforced)"), detail
    _s_scanned_set()

    def _s_infra_outcomes() -> None:
        """Self-check: the listing's infrastructure outcomes, told apart by its markers, none of which runs
        semgrep; a scan box that cannot start is infra too."""
        # The listing's infra outcomes, told apart by the markers (A19/O-12, A55); none runs semgrep.
        for listing, want in (
            (ExecResult(128, "#rules\n", "fatal: bad object start0\n"),
             "the change listing failed (exit 128): fatal: bad object start0"),
            (ExecResult(124, "", "timed out"), "the change listing did not run (exit 124): timed out"),
            (ExecResult(1, "", ""), "the change listing did not run (exit 1)"),
            # both markers, but ls-files failed after the second: the untracked list may be partial
            (ExecResult(1, "#rules\n#untracked\n", "fatal: ls-files"), "the change listing failed (exit 1): fatal: ls-files"),
        ):
            prov = _Prov(listing)
            out, status, detail = _run(prov, _state("enforce", admin))
            assert status == "infra" and out is not None and out[1] == {"infra_error": "auth_static_unavailable"}, out
            assert want in detail, (want, detail)
            assert len(prov.calls) == 1, prov.calls

        @contextlib.asynccontextmanager
        async def _no_box(*_a: Any, **_k: Any) -> Any:
            """Stub for scan_box.open_box on a host where the box cannot start."""
            raise RuntimeError("scan box: starting the scan box failed (exit 125): no such image")
            yield  # pragma: no cover -- an async generator, never reached

        prov = _Prov(_listing(roles_diff))
        out, status, detail = _run(prov, _state("enforce", admin), box=_no_box)
        assert status == "infra" and out is not None and out[1] == {"infra_error": "auth_static_unavailable"}, out
        assert "the scan box did not start: scan box: starting the scan box failed" in detail, detail
        assert not prov.semgrep_cmds() and not prov.grep_cmds(), prov.calls

        # No start commit to diff against: skipped, no exec.
        for state in (None, {"app_auth": {"posture": "enforce"}}):
            prov = _Prov(_listing(""))
            out, status, detail = _run(prov, state)
            assert out is None and status == "skipped" and not prov.calls, (out, status, prov.calls)
            assert detail == "no run state with a start commit to diff against", detail

    _s_infra_outcomes()

    def _s_infra_bad_commits_and_batches() -> None:
        """Self-check: a start commit that is not a full commit id is infra before any command, a C-quoted
        untracked name is left out, and a failed semgrep batch or touched-file role grep is infra."""
        # A start commit that isn't a full commit id is infra before any command sees it (fix round 1).
        for bad in ("start0", base0.upper(), base0[:-1], base0 + "0", "0" * 63, 123, f"{base0[:-1]};"):
            prov = _Prov(_listing(""))
            out, status, detail = _run(prov, _state("enforce", admin, bad))
            assert status == "infra" and out is not None and out[1] == {"infra_error": "auth_static_unavailable"}, (bad, out)
            assert "is not a full commit id" in detail and not prov.calls, (bad, detail, prov.calls)
        prov = _Prov(_listing(""))
        out, status, _ = _run(prov, _state("preserve", [], "a" * 64))  # a SHA-256 repository's id
        assert out is None and status == "passed" and f"--attr-source={'a' * 64} " in prov.calls[0][0], prov.calls

        # A C-quoted untracked name is left out, as on the diff side (deviation 4): nothing to scan here.
        prov = _Prov(_listing("", ('"apps/web/a\\"b.ts"',)))
        out, status, _ = _run(prov, _state("preserve", []))
        assert out is None and status == "passed" and not prov.semgrep_cmds(), prov.calls

        # A failed semgrep batch or touched-file role grep is infra, never a pass.
        for kwargs in ({"semgrep": ExecResult(7, "", "invalid config")}, {"semgrep": ExecResult(0, "not json", "")},
                       {"semgrep": ExecResult(0, '{"errors": []}', "")}, {"touched": ExecResult(2, "", "No such file")},
                       # a hit on a path it was never given (path normalisation went wrong) is never dropped
                       {"semgrep": ExecResult(0, json.dumps({"results": [{"path": "./apps/api/Program.cs",
                        "start": {"line": 11}, "end": {"line": 11}, "extra": {"message": msg}}]}), "")}):
            out, status, _ = _run(_Prov(_listing(roles_diff, ("apps/web/src/auth.ts",)), **kwargs), _state("enforce", admin))
            assert status == "infra" and out is not None and out[1] == {"infra_error": "auth_static_unavailable"}, (kwargs, out)

        print("auth_static self-check: ok")
    _s_infra_bad_commits_and_batches()


def _demo_wireframe_testids() -> None:  # pragma: no cover
    """code.wireframe_testids: the wireframes and bug-reopened ids from state, the trigger set from
    the ledger, candidates by a trusted grep, texts by a trusted read, the missing ones named."""
    import asyncio
    import base64
    from unittest.mock import patch

    from .. import spec_ledger
    from ..sandbox.provider import ExecResult, sandbox_command

    class _Prov:
        """Fake provider for the wireframe data-testid check: a grep answer and file reads, every command
        classified and recorded."""
        def __init__(self, files: dict[str, str], grep: ExecResult | None = None) -> None:
            """Seeds the repository files and an optional grep answer."""
            self.files, self.grep, self.calls = files, grep, []

        async def exec_in_sandbox(self, _t: str, command: str, *, timeout_seconds: Any = None,
                                  runs_as: Any = None, **_kw: object) -> ExecResult:
            """Classifies and records each command; answers the fixed-string grep (or the seeded grep result)
            and the base64 file reads from the seeded files, and fails on anything else."""
            sandbox_command(command, runs_as=runs_as)  # classified, and past R2's refusals
            self.calls.append((command, runs_as))
            if command.startswith("grep -a -l -F "):
                if self.grep is not None:
                    return self.grep
                argv = shlex.split(command)
                pats = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
                hits = [f for f in argv[argv.index("--") + 1:] if any(p in self.files.get(f, "") for p in pats)]
                return ExecResult(0 if hits else 1, "".join(f"{h}\n" for h in hits), "")
            if "base64 -w0" in command:
                paths = shlex.split(command.split("for f in ", 1)[1].split("; do", 1)[0])
                return ExecResult(0, "".join(
                    ":" + base64.b64encode(self.files[p].encode()).decode() + "\n" for p in paths
                ), "")
            raise AssertionError(command)

    html = '<ul data-testid="note-list"><li data-testid="note-row"></li></ul><b data-testid="note-badge"></b>'

    def _state(*wireframes: dict[str, Any], bug: tuple[str, ...] = ()) -> dict[str, Any]:
        """A run state with the given approved wireframes and bug-reopened AC ids."""
        return {"stages": {
            "plan": {"approved_content": {"wireframes": {"status": "present", "values": list(wireframes), "reason": ""}}},
            "specification": {"approved_content": {"bug_affected_ac_ids": list(bug)}},
        }}

    notes = {"screen": "notes", "ac_ids": ["US-0001.1"], "html_source": html}
    ledger = [{"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active", "first_seen_run_id": "r1"}]

    async def _ledger(*_a: Any) -> list[dict[str, Any]]:
        """Stub for spec_ledger.load_ledger returning the fixture ledger."""
        return ledger

    def _run(prov: _Prov, run_id: str, state: Mapping[str, Any] | None) -> tuple[Any, str, str]:
        """Runs the wireframe data-testid check and returns its outcome, row status and detail."""
        log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS, strict=True)
        with patch.object(spec_ledger, "load_ledger", _ledger):
            out = asyncio.run(_check_wireframe_testids(prov, "t", run_id, state, list(prov.files), log=log))  # type: ignore[arg-type]
        (row,) = log.results()
        # The agent's files are read as agent:verify (R5): the grep and config_inventory's reads alike.
        assert row.id == "code.wireframe_testids" and all(t == "agent:verify" for _, t in prov.calls), (row, prov.calls)
        return out, row.status, row.detail or ""

    app = {"apps/web/src/Notes.tsx": '<ul data-testid="note-list">{n.map(x => <li data-testid="note-row" />)}</ul>',
           "apps/web/src/Other.tsx": "<b>none</b>",
           # the same value only in a test file still counts as missing
           "apps/web/tests/e2e/notes.spec.ts": "page.getByTestId('note-badge')"}
    out, status, detail = _run(_Prov(app), "r1", _state(notes))
    assert status == "failed" and out is not None, (status, detail)
    assert out[1] == {"wireframe_testids_missing": {"notes": ["note-badge"]}}, out
    assert "- notes (.ai-dev-workflow/plan/wireframes/notes.html): note-badge" in out[0] and "exactly this data-testid" in out[0], out[0]
    # Rendered (a Razor view counts like any template): passes.
    out, status, detail = _run(_Prov({**app, "apps/web/Pages/Badge.cshtml": '<b data-testid="note-badge">'}), "r1", _state(notes))
    assert out is None and status == "passed" and "3 data-testid(s) of 1 wireframe(s)" in detail, (out, detail)
    # A criterion from an earlier run: skipped -- unless this ticket reopened it as a bug.
    out, status, detail = _run(_Prov(app), "r2", _state(notes))
    assert out is None and status == "skipped" and "touches" in detail, (out, detail)
    out, status, _ = _run(_Prov(app), "r2", _state(notes, bug=("US-0001.1",)))
    assert status == "failed", status
    # A brownfield first ticket: the baseline criterion was first seen this run but approved as
    # delivered (coded) -- its existing screen is not demanded, unless the ticket reopens it as a bug.
    ledger[0]["coded_run_id"] = "r1"
    out, status, detail = _run(_Prov(app), "r1", _state(notes))
    assert out is None and status == "skipped", (out, detail)
    out, status, _ = _run(_Prov(app), "r1", _state(notes, bug=("US-0001.1",)))
    assert status == "failed", status
    del ledger[0]["coded_run_id"]
    def _s_unsearched_and_skips() -> None:
        """Self-check: an id-suffixed template never satisfies the exact name, a file the trusted reader
        refuses is named as not searched, nothing is read when no touched wireframe names a data-testid, and
        a failed grep is infra."""
        # An id-suffixed template never satisfies the exact name; a value rendered only in a file the
        # trusted reader refuses is missing, and that file is named rather than silently dropped.
        odd = "apps/web/src/café.tsx"
        out, status, detail = _run(_Prov({**app, "apps/web/src/Badge.tsx": "<b data-testid={`note-badge-${id}`} />",
                                          odd: '<b data-testid="note-badge">'}), "r1", _state(notes))
        assert status == "failed" and out is not None, (status, detail)
        assert out[1] == {"wireframe_testids_missing": {"notes": ["note-badge"]}, "wireframe_testids_unsearched": [odd]}, out
        assert "Not searched (a file name the platform can't read safely" in out[0] and odd in out[0] and odd in detail, out[0]
        # No run state / no wireframes, or a touched wireframe naming nothing: skipped, nothing read.
        for state in (None, _state(), _state({**notes, "html_source": "<div>Notes</div>"})):
            prov = _Prov(app)
            out, status, _ = _run(prov, "r1", state)
            assert out is None and status == "skipped" and not prov.calls, (state, status, prov.calls)
        # A failed grep is infra, never a pass.
        out, status, _ = _run(_Prov(app, grep=ExecResult(2, "", "grep: boom")), "r1", _state(notes))
        assert status == "infra" and out is not None and out[1] == {"infra_error": "wireframe_testids_unavailable"}, out
    _s_unsearched_and_skips()
    print("wireframe_testids self-check: ok")


if __name__ == "__main__":
    _demo()
