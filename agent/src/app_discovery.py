"""Deterministic application-discovery scan.

No suitability verdict, no LLM classification, no hard rejection: the tech-stack StageSpec
(graph.py) is the one place a human reviews and approves what this repository is, for every
repository, empty or not (see the Tech Stack tab redesign). This module now does exactly one job
-- find candidate app marker files and turn them into DiscoveredApp records, purely by regex/JSON
inspection, no model involved. That output feeds:
  - app_check_record_node, which records it in manifest.json (read later by exit's re-record and
    by the Tech Stack tab's fresh-detection path);
  - e2e_nodes.py, which re-scans fresh at e2e time to know what to boot.

Deliberately static: nothing here launches an app. `start_command` is recorded from file evidence
and is not verified by execution.

Verification status: the pure half (classify_candidates/fingerprint) has an assert-based
self-check, runnable with `uv run python -m src.app_discovery`. The sandbox-I/O half (collect_evidence)
has NOT been exercised against a real container.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from langchain_core.runnables import RunnableConfig

from . import config, git_ops, repo_files, template_loader
from .preflight_nodes import update_manifest
from .sandbox import registry as sandbox_registry
from .sandbox.factory import get_sandbox_provider
from .sandbox.provider import SandboxProvider

if TYPE_CHECKING:
    from .graph import GraphState

_PRUNE_DIRS = ("node_modules", ".git", "bin", "obj", "dist", "build", ".venv", "vendor", "Pods")
_CANDIDATE_NAMES = (
    "*.csproj", "host.json", "launchSettings.json", "package.json", "Program.cs", "Startup.cs",
    "Dockerfile", "docker-compose*.yml", "docker-compose*.yaml", "Procfile", "main.py", "app.py",
    "wsgi.py", "asgi.py", "manage.py", "pyproject.toml", "requirements.txt", "next.config.*",
    "vite.config.*", "app.json", "capacitor.config.*", "ionic.config.json", "AndroidManifest.xml",
    "build.gradle", "build.gradle.kts", "pom.xml", "go.mod",
)


def _find_command() -> str:
    """The sandbox `find` command listing app marker files up to depth 6, skipping dependency and build
    directories, capped at 200 results."""
    prune = " -o ".join(f"-name {d}" for d in _PRUNE_DIRS)
    names = " -o ".join(f"-name '{n}'" for n in _CANDIDATE_NAMES)
    return (
        f"find . -maxdepth 6 \\( {prune} \\) -prune -o -type f \\( {names} \\) -print "
        f"2>/dev/null | head -200"
    )


# --------------------------------------------------------------------------------------------
# Pure half -- no sandbox, no I/O, self-checked at the bottom of this module.
# --------------------------------------------------------------------------------------------


def fingerprint(files: dict[str, str]) -> str:
    """Stable digest over both the candidate paths AND their contents.

    Content matters: adding a `"dev"` script to an existing package.json renames nothing, and a
    path-only digest would leave a repo that just became runnable classified as a library forever.
    """
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.encode("utf-8"))
        digest.update(hashlib.sha256(files[path].encode("utf-8")).digest())
    return f"sha256:{digest.hexdigest()}"


def _app_dir(path: str) -> str:
    """The app directory a marker file belongs to (a launchSettings.json's Properties/ parent counts as the app)."""
    parent = path.rsplit("/", 1)[0] if "/" in path else "."
    # A .NET project's launchSettings.json lives in <app>/Properties/, not <app>/.
    return parent[: -len("/Properties")] if parent.endswith("/Properties") else parent


def _csproj_signals(text: str) -> dict[str, Any] | None:
    """What a .csproj says about its project -- test project or library, web API host, Blazor WebAssembly,
    Azure Functions or console app -- as candidate signals; None when it names none."""
    # A test project is never a service to boot, whatever else it references -- checked first. The
    # .NET test SDK package (what makes `dotnet test` find it) or <IsTestProject> marks one. A test
    # project that needs ASP.NET types carries the same FrameworkReference a web host does, and was
    # booted as the API on its own port: it never answered, and e2e failed every lap.
    if re.search(r"""<PackageReference\b[^>]*\bInclude\s*=\s*["']Microsoft\.NET\.Test\.Sdk["']|<IsTestProject>\s*true\s*</IsTestProject>""", text, re.I):
        return {"likely_class": "library", "runtime": "dotnet", "marker": "test project (Microsoft.NET.Test.Sdk / IsTestProject) -- never booted"}
    # Checked BEFORE Sdk.Web: "Microsoft.NET.Sdk.BlazorWebAssembly" contains no "Microsoft.NET.Sdk.Web"
    # substring so the order is not load-bearing today, but a Blazor project is a UI and must never
    # fall through to the api/library branches below.
    #
    # Without this branch a Blazor WASM frontend was invisible to discovery entirely: its Sdk matches
    # neither `Microsoft.NET.Sdk.Web` nor the bare `Microsoft.NET.Sdk` (that regex's closing quote
    # excludes the longer name), so _csproj_signals returned None and apps/web produced no candidate
    # at all. Observed live (blazor-dotnet s01): `startable` held only apps/api, so nothing was left
    # to boot as a supporting service, the launch agent started the web app itself on the API's own
    # port, the API never ran, and all 19 e2e screenshots showed the UI stuck on "Loading current
    # count..." with every control disabled -- visual "evidence" of an app that did not work, which
    # is precisely what the supporting-service boot in e2e_nodes exists to prevent.
    #
    # Sdk.Razor is deliberately NOT here: that is a Razor Class Library (not startable). Blazor
    # SERVER projects use Sdk.Web and are already caught by the branch below.
    if re.search(r'Sdk\s*=\s*"Microsoft\.NET\.Sdk\.BlazorWebAssembly"', text):
        return {
            "likely_class": "web",
            "runtime": "dotnet",
            "marker": 'Sdk="Microsoft.NET.Sdk.BlazorWebAssembly"',
            "framework": "blazor-wasm",
        }
    if re.search(r'Sdk\s*=\s*"Microsoft\.NET\.Sdk\.Web"', text):
        return {"likely_class": "api", "runtime": "dotnet", "marker": 'Sdk="Microsoft.NET.Sdk.Web"', "framework": "aspnet"}
    # An ASP.NET FrameworkReference makes a plain-Sdk project a web host just as surely as Sdk.Web
    # does. Keying only on Sdk.Web classified such a project "library" with start_command=null, so
    # e2e had no API to boot and screenshotted a UI whose every request failed.
    if re.search(r'FrameworkReference\s+Include\s*=\s*"Microsoft\.AspNetCore\.App"', text):
        return {
            "likely_class": "api",
            "runtime": "dotnet",
            "marker": 'FrameworkReference Include="Microsoft.AspNetCore.App"',
            "framework": "aspnet",
        }
    if re.search(r"<AzureFunctionsVersion>|Microsoft\.NET\.Sdk\.Functions|Microsoft\.Azure\.Functions\.Worker", text):
        return {"likely_class": "azure_function", "runtime": "dotnet", "marker": "Azure Functions SDK reference"}
    if re.search(r"<OutputType>\s*Exe\s*</OutputType>", text):
        return {"likely_class": "cli", "runtime": "dotnet", "marker": "<OutputType>Exe</OutputType>"}
    if re.search(r'Sdk\s*=\s*"Microsoft\.NET\.Sdk"', text):
        return {"likely_class": "library", "runtime": "dotnet", "marker": 'Sdk="Microsoft.NET.Sdk" with no OutputType'}
    return None


_MOBILE_DEPS = ("react-native", "expo", "@capacitor/core", "@ionic/")
_WEB_DEPS = ("next", "express", "fastify", "koa", "@nestjs/core", "vite", "nuxt", "@remix-run/")
# `framework` by EXACT dependency name, first hit in this priority order wins (a package.json's key
# order is irrelevant). Only the scoped @remix-run/ family is a prefix match. `vitest`, `next-auth`,
# `express-session` etc. are not their namesake framework.
_NODE_FRAMEWORKS = (
    ("next", "next"), ("nuxt", "nuxt"), ("@remix-run/", "remix"), ("@nestjs/core", "nestjs"),
    ("express", "express"), ("fastify", "fastify"), ("koa", "koa"), ("vite", "vite"),
)


def _node_framework(deps: Any) -> str:
    """The first known Node framework among `deps` (a trailing '/' matches a package scope), else 'unknown'."""
    for dep, framework in _NODE_FRAMEWORKS:
        if any(d.startswith(dep) if dep.endswith("/") else d == dep for d in deps):
            return framework
    return "unknown"


def _node_web_signals(deps: dict[str, Any], start_script: str | None) -> dict[str, Any] | None:
    """A package.json web app: the first known web dependency plus a dev/start/serve script, with its
    `npm run` command and framework; None without both."""
    matched = next((d for d in deps if any(d.startswith(m) for m in _WEB_DEPS)), None)
    if matched is None or not start_script:
        return None
    return {
        "likely_class": "web",
        "runtime": "node",
        "marker": f"{matched} dependency with a '{start_script}' script",
        "start_command": f"npm run {start_script}",
        "framework": _node_framework(deps),
    }


def _package_json_signals(text: str) -> dict[str, Any] | None:
    """What a package.json says about its app -- mobile, Azure Functions, a web framework with its start
    script, an unknown runnable script, or a library; None for invalid JSON or nothing recognisable."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return None
    deps = {**(doc.get("dependencies") or {}), **(doc.get("devDependencies") or {})}
    scripts = doc.get("scripts") or {}
    start_script = next((s for s in ("dev", "start", "serve") if scripts.get(s)), None)

    if any(any(d.startswith(m) for m in _MOBILE_DEPS) for d in deps):
        return {"likely_class": "mobile", "runtime": "node", "marker": "react-native/expo/capacitor/ionic dependency"}
    if "@azure/functions" in deps:
        return {"likely_class": "azure_function", "runtime": "node", "marker": "@azure/functions dependency"}
    web = _node_web_signals(deps, start_script)
    if web:
        return web
    if start_script:
        return {"likely_class": "unknown", "runtime": "node", "marker": f"'{start_script}' script, no known web framework"}
    if doc.get("main") or doc.get("exports"):
        return {"likely_class": "library", "runtime": "node", "marker": "main/exports with no start, dev or serve script"}
    return None


_PY_WEB_RE = re.compile(r"fastapi|flask|django|uvicorn|gunicorn", re.IGNORECASE)


def _python_module(path: str, packages: frozenset[str]) -> tuple[str, str]:
    """(the folder a Python entry file is imported from, its dotted module name): up past every enclosing package
    (`packages`: folders holding an __init__.py), so app/main.py in package `app` is `app.main`, run from the
    repository root. Run from app/ as `main`, its own `from app.x import y` fails (run 4c08874d). Only a folder
    named as a Python identifier is a segment: the name lands in a shell command, and nothing else imports. Pure."""
    parts = [posixpath.basename(path).removesuffix(".py")]
    folder = posixpath.dirname(path) or "."
    while folder != "." and folder in packages and posixpath.basename(folder).isidentifier():
        parts.insert(0, posixpath.basename(folder))
        folder = posixpath.dirname(folder) or "."
    return folder, ".".join(parts)


def _add_python_entry(text: str, add: Any, path: str, name: str, packages: frozenset[str] = frozenset()) -> None:
    """classify_candidates: a FastAPI or Flask entry module (main.py, app.py, asgi.py, wsgi.py), imported from the
    folder above its packages (_python_module)."""
    folder, module = _python_module(path, packages)
    # Extended 2026-09-23 (income-investor run f0fef8ba): the FastAPI half of the old
    # "no deterministic start_command" gap WAS determinable from the marker alone -- the
    # instance variable name is right there in the same assignment. Left with no
    # start_command, this candidate never entered e2e_nodes.py's `startable` list (that
    # filters on a truthy start_command), so e2e booted the frontend only; every Server
    # Action calling the API got a dead connection, and 45/71 e2e specs failed on assertions
    # that had nothing to do with the actual defect -- 8 fix cycles spent editing app code
    # that was never the problem.
    fastapi_match = re.search(r"(\w+)\s*=\s*FastAPI\(", text)
    if fastapi_match:
        app_var = fastapi_match.group(1)
        add(path, {
            "path": folder,
            "likely_class": "api",
            "runtime": "python",
            "marker": f"{name} instantiates FastAPI() as `{app_var}`",
            # $PORT, not a literal number: the boot exports PORT first (the start file's port_env,
            # e2e_nodes._with_port_env for the tech-stack probe) before running this --
            # uvicorn has no PORT-env-var convention of its own (unlike Next/Express/Vite),
            # so the command reads the shell var itself instead of guessing a CLI flag name
            # that differs per framework. `_scanned_launch_command` prepends `cd {path} &&`
            # for any command that doesn't already handle its own directory, so `module` is
            # resolved relative to the app's own directory, not the repo root.
            "start_command": f"python3 -m uvicorn {module}:{app_var} --host 0.0.0.0 --port $PORT",
            "framework": "fastapi",
            "app_target": f"{module}:{app_var}",
        })
    elif re.search(r"Flask\(", text):
        signals: dict[str, Any] = {"path": folder, "likely_class": "api", "runtime": "python", "marker": f"{name} instantiates Flask()", "framework": "flask"}
        # An app factory is checked first: its `app = Flask(__name__)` is indented inside
        # create_app, and would otherwise be read as a module-level variable.
        flask_var = re.search(r"^(\w+)\s*=\s*Flask\(", text, re.MULTILINE)
        if re.search(r"^def create_app\(", text, re.MULTILINE):
            signals["app_target"], signals["app_factory"] = f"{module}:create_app", True
        elif flask_var:
            signals["app_target"] = f"{module}:{flask_var.group(1)}"
        if "app_target" in signals:
            # P8: the dev boot. Like uvicorn above, the shell's $PORT carries the port.
            signals["start_command"] = f"python3 -m flask --app {signals['app_target']} run --host 0.0.0.0 --port $PORT"
        add(path, signals)


def _attach_ports(candidates: list[dict[str, Any]], files: dict[str, str]) -> None:
    """classify_candidates: ports are corroborating evidence, attached to the app owning the directory: its folder,
    or its entry file's folder when it runs from the folder above (a Python package, _python_module)."""
    for path, text in sorted(files.items()):
        port = _extract_port(path, text)
        if port is None:
            continue
        owner = _app_dir(path)
        for candidate in candidates:
            if owner in (candidate["path"], _app_dir(candidate["source"])) and candidate.get("port") is None:
                candidate["port"] = port


def _csproj_candidate(path: str, text: str) -> dict[str, Any] | None:
    """classify_candidates: a .csproj's signals, an api/web host given `dotnet run --project <dir>` when
    it has no start command, plus its AssemblyName; None when the project proves nothing."""
    signals = _csproj_signals(text)
    if not signals:
        return None
    if signals["likely_class"] in ("api", "web") and "start_command" not in signals:
        signals["start_command"] = f"dotnet run --project {_app_dir(path)}"
    # Read here so start_file._prod_recipe stays pure: the published dll is named after it.
    assembly = re.search(r"<AssemblyName>\s*([^<\s]+)\s*</AssemblyName>", text)
    if assembly:
        signals["assembly"] = assembly.group(1)
    return signals


def _program_cs_signals(name: str, text: str) -> dict[str, Any] | None:
    """classify_candidates: a Program.cs/Startup.cs that builds a web host or a Functions host, else None."""
    if re.search(r"WebApplication\.CreateBuilder|CreateHostBuilder|MapGet|MapControllers", text):
        return {"likely_class": "api", "runtime": "dotnet", "marker": f"{name} builds a web host", "framework": "aspnet"}
    if "ConfigureFunctionsWorkerDefaults" in text or "FunctionsApplication.CreateBuilder" in text:
        return {"likely_class": "azure_function", "runtime": "dotnet", "marker": f"{name} builds a Functions host"}
    return None


def _marker_signals(name: str, text: str) -> dict[str, Any] | None:
    """classify_candidates: what one marker file (not a .csproj, not a Python entry module) proves --
    host.json, package.json, an Expo app.json, a mobile config, Program.cs/Startup.cs, Django's
    manage.py, a Python web dependency, a Procfile web process -- or None."""
    if name == "host.json":
        return {"likely_class": "azure_function", "runtime": "unknown", "marker": "host.json present"}
    if name == "package.json":
        return _package_json_signals(text)
    if name == "app.json" and '"expo"' in text:
        return {"likely_class": "mobile", "runtime": "node", "marker": 'app.json declares "expo"'}
    if name in ("capacitor.config.json", "capacitor.config.ts", "ionic.config.json", "AndroidManifest.xml"):
        return {"likely_class": "mobile", "runtime": "unknown", "marker": f"{name} present"}
    if name in ("Program.cs", "Startup.cs"):
        return _program_cs_signals(name, text)
    if name == "manage.py":
        return {"likely_class": "web", "runtime": "python", "marker": "Django manage.py", "start_command": "python manage.py runserver", "framework": "django"}
    if name in ("pyproject.toml", "requirements.txt") and _PY_WEB_RE.search(text):
        return {"likely_class": "api", "runtime": "python", "marker": f"{name} declares a Python web framework"}
    if name == "Procfile" and re.search(r"^web:", text, re.MULTILINE):
        return {"likely_class": "web", "runtime": "unknown", "marker": "Procfile web: process"}
    return None


def classify_candidates(files: dict[str, str], packages: frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    """Candidate marker files (path -> truncated content) -> candidate app records.

    Pure and deliberately conservative: it reports what a marker proves, nothing more. This is now
    the ONLY source of app records anywhere in the pipeline -- no LLM classification exists.
    `packages`: the folders holding an __init__.py (_python_module).
    """
    candidates: list[dict[str, Any]] = []

    def add(path: str, signals: dict[str, Any]) -> None:
        """Records one candidate for the marker file at `path`, with its app directory and signals."""
        candidates.append({"path": _app_dir(path), "source": path, "framework": "unknown", **signals})

    for path, text in sorted(files.items()):
        name = path.rsplit("/", 1)[-1]
        if name in ("main.py", "app.py", "asgi.py", "wsgi.py"):
            _add_python_entry(text, add, path, name, packages)
            continue
        signals = _csproj_candidate(path, text) if name.endswith(".csproj") else _marker_signals(name, text)
        if signals:
            add(path, signals)

    _attach_ports(candidates, files)
    return candidates


def _extract_port(path: str, text: str) -> int | None:
    """The port a launchSettings.json, Dockerfile EXPOSE or similar file states, or None; never guessed."""
    name = path.rsplit("/", 1)[-1]
    if name == "launchSettings.json":
        match = re.search(r"https?://[^\"',\s]*:(\d{2,5})", text)
        return int(match.group(1)) if match else None
    if name == "Dockerfile":
        match = re.search(r"^EXPOSE\s+(\d{2,5})", text, re.MULTILINE)
        return int(match.group(1)) if match else None
    if name == "package.json" and '"next"' in text:
        return 3000
    return None


def load_stack_catalog() -> list[dict[str, Any]]:
    """The catalog in the templates checkout's stacks.json (template_loader.templates_dir), in
    manifest order -- the stacks the Tech Stack tab's dropdown offers, DATA the user picks from and
    edits, not a prompt. id and ui = the manifest entry's, title = the stack file's first `# `
    heading, markdown = the full file text verbatim (what's shown/edited in the tab and, on Submit,
    written verbatim to .ai-dev-workflow/tech-stack.md if picked as-is, or after further
    hand-editing). Read on every call (no cache: a mounted fork takes effect without a restart);
    templates_check validated the checkout at startup."""
    root = template_loader.templates_dir()
    catalog: list[dict[str, Any]] = []
    for entry in _manifest_stacks():
        text = (root / entry["file"]).read_text(encoding="utf-8")
        catalog.append({"id": entry["id"], "title": _markdown_title(text), "markdown": text, "ui": bool(entry["ui"])})
    return catalog


def _manifest_stacks() -> list[dict[str, Any]]:
    """The `stacks` list of the templates checkout's stacks.json, read on every call."""
    stacks: list[dict[str, Any]] = json.loads(
        (template_loader.templates_dir() / "stacks.json").read_text(encoding="utf-8"))["stacks"]
    return stacks


def catalog_stack_is_ui(stack_id: str) -> bool | None:
    """Whether catalog stack `stack_id` is a UI stack (its stacks.json `ui`), or None when the
    current catalog has no such id -- a session stamped before a fork changed its manifest, whose
    caller falls back to its own heuristic. Reads only the manifest."""
    return next((bool(s["ui"]) for s in _manifest_stacks() if s["id"] == stack_id), None)


def _markdown_title(text: str) -> str:
    """The text of the first '# ' heading, or '' when there is none."""
    return next((line[2:].strip() for line in text.splitlines() if line.startswith("# ")), "")


def catalog_stack_id(markdown: str) -> str | None:
    """The catalog stack a submitted Tech Stack is: the one whose title is its first `# ` heading.

    The picker only fills the editor and Submit sends markdown, so nothing else of the pick reaches
    the approved tech stack -- _settle_tech_stack stamps this id there (`catalog_stack`), which is
    what tech_stack_has_ui_framework reads in a greenfield repo before any UI code exists. A pick
    edited down to a different heading is no longer that stack. Pure but for the catalog read."""
    title = _markdown_title(markdown)
    return next((s["id"] for s in load_stack_catalog() if title and s["title"] == title), None)


# --------------------------------------------------------------------------------------------
# Sandbox-I/O half and the graph nodes.
# --------------------------------------------------------------------------------------------


async def _python_packages(provider: SandboxProvider, thread_id: str, paths: list[str]) -> frozenset[str]:
    """The folders above each Python entry file (classify_candidates' main.py, app.py, asgi.py, wsgi.py) that hold an
    __init__.py: its packages (_python_module). One test per folder, as agent:verify like the scan itself."""
    folders: set[str] = set()
    for path in paths:
        if posixpath.basename(path) in ("main.py", "app.py", "asgi.py", "wsgi.py"):
            folder = posixpath.dirname(path)
            while folder:
                folders.add(folder)
                folder = posixpath.dirname(folder)
    if not folders:
        return frozenset()
    tests = "; ".join(f"[ -f {shlex.quote(f + '/__init__.py')} ] && echo {shlex.quote(f)}" for f in sorted(folders))
    result = await provider.exec_in_sandbox(thread_id, f"{tests}; true", runs_as="agent:verify")
    return frozenset(line.strip() for line in (result.stdout or "").splitlines() if line.strip() in folders)


async def collect_evidence(provider: SandboxProvider, thread_id: str) -> dict[str, Any]:
    """Bounded scan -> {"candidates": [...], "evidence": "...", "fingerprint": "..."}.

    Bounds mirror preflight_nodes.brownfield_baseline_context_node: a capped `find`, then a capped number
    of capped reads, then a capped blob -- a prompt-grounding artifact, not a repo dump.
    """
    # agent:verify: a scan of the agent-written tree (R5), on a root-owned PATH.
    listing = await provider.exec_in_sandbox(thread_id, _find_command(), runs_as="agent:verify")
    paths = [p.strip().lstrip("./") for p in (listing.stdout or "").splitlines() if p.strip()]

    files: dict[str, str] = {}
    for path in paths[: config.APP_DISCOVERY_MAX_CANDIDATE_FILES]:
        try:
            content = await repo_files.read_repo_file(provider, thread_id, path)
        except ValueError:
            # validate_repo_relative_path rejects spaces/unicode -- skip the file, never fail the run.
            continue
        if content is not None:
            files[path] = content[: config.APP_DISCOVERY_MAX_FILE_CHARS]

    sections = [f"--- {path} ---\n{text}" for path, text in sorted(files.items())]
    return {
        "candidates": classify_candidates(files, await _python_packages(provider, thread_id, list(files))),
        "evidence": "\n\n".join(sections)[: config.APP_DISCOVERY_MAX_EVIDENCE_CHARS],
        "fingerprint": fingerprint(files),
        "scanned_file_count": len(files),
    }


async def app_discovery_pre_node(state: "GraphState", config: RunnableConfig) -> dict[str, Any]:
    """Deterministic grounding scan. Always runs, even on the hydrated path -- it is a `find` plus
    a handful of reads, and its fingerprint is what tells the Tech Stack tab's fresh-detection
    path whether a recorded answer is still valid."""
    thread_id = config["configurable"]["thread_id"]
    if sandbox_registry.get(thread_id) is None:
        # Same tolerance as scaffold_node: no sandbox, no scan.
        return {"app_scan": {}}
    return {"app_scan": await collect_evidence(get_sandbox_provider(), thread_id)}


def candidates_to_apps(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Pre-LLM scan candidates -> DiscoveredApp-shaped dicts. Candidates carry likely_class/marker,
    not name/app_class, and would fail DiscoveredApp validation raw -- this is the explicit
    mapping. One app per path (first candidate wins; later ones for the same dir are corroborating
    markers), except a second import target there: two sibling packages run from the folder above
    them (_python_module) are two apps, the second named by its module."""
    from .schemas_app_discovery import DiscoveredApp

    valid_classes = {"web", "api", "azure_function", "mobile", "library", "cli", "unknown"}
    apps: list[dict[str, Any]] = []
    seen: dict[str, set[str]] = {}
    for c in candidates:
        path = str(c.get("path") or ".")
        target = str(c.get("app_target") or "")
        known = seen.setdefault(path, set())
        if known and (not target or target in known or "" in known):
            continue
        name = target.split(":")[0] if known else (path.rsplit("/", 1)[-1] if path not in (".", "") else "app")
        known.add(target)
        likely = str(c.get("likely_class") or "unknown")
        apps.append(DiscoveredApp(
            path=path,
            name=name,
            app_class=likely if likely in valid_classes else "unknown",
            runtime=str(c.get("runtime") or "unknown"),
            start_command=c.get("start_command"),
            port=c.get("port"),
            evidence=[f"{c.get('source', '?')}: {c.get('marker', '?')}"],
        ).model_dump())
    return apps


async def app_check_record_node(state: "GraphState", config: RunnableConfig) -> dict[str, Any]:
    """Records the deterministically-scanned apps in the manifest -- the sole source now, no LLM
    classification stage to defer to.

    Placed after the brownfield-baseline branch converges, never before it: scaffold_node treats
    the mere existence of manifest.json as "already onboarded", so creating the file earlier would
    let a run abandoned mid-brownfield-baseline skip brownfield ratification forever.
    """
    thread_id = config["configurable"]["thread_id"]
    if sandbox_registry.get(thread_id) is None:
        return {}

    scan = state.get("app_scan") or {}
    provider = get_sandbox_provider()

    await update_manifest(
        provider,
        thread_id,
        {
            "app_check": {
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "run_id": state.get("run_id", "unknown"),
                "suitable": True,
                "evidence_fingerprint": scan.get("fingerprint"),
                "apps": candidates_to_apps(scan.get("candidates") or []),
            }
        },
    )
    await git_ops.commit_ai_dev_workflow(provider, thread_id, "ai-dev-workflow: record runnable apps")
    return {}


def _demo_blazor_wasm_frontend_must():
    """Self-check part 1: .NET libraries, test projects, web hosts and a Blazor WebAssembly frontend classify
    correctly. Returns candidates the later parts reuse."""
    library = {
        "src/Foo/Foo.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>',
        "src/Foo/Calculator.cs": "public class Calculator {}",
    }
    apps = classify_candidates(library)
    assert [a["likely_class"] for a in apps] == ["library"], apps

    webapi = {
        "src/Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
        "src/Api/Program.cs": "var builder = WebApplication.CreateBuilder(args);",
        "src/Api/Properties/launchSettings.json": '{"profiles":{"http":{"applicationUrl":"http://localhost:5217"}}}',
    }
    apps = classify_candidates(webapi)
    api = next(a for a in apps if a["source"].endswith(".csproj"))
    assert api["likely_class"] == "api" and api["path"] == "src/Api", apps

    # A Blazor WASM frontend must classify as a startable "web" app, not vanish. Its Sdk matches
    # neither Sdk.Web nor the bare Sdk (whose regex ends at a closing quote), so before this was
    # handled _csproj_signals returned None and the whole app produced NO candidate -- e2e then had
    # only the API in `startable`, booted no supporting service, and every screenshot showed a UI
    # stuck loading against a backend that was never started (observed live, blazor-dotnet s01).
    blazor = {
        "apps/web/Web.csproj": '<Project Sdk="Microsoft.NET.Sdk.BlazorWebAssembly"></Project>',
        "apps/web/Properties/launchSettings.json": '{"profiles":{"http":{"applicationUrl":"http://localhost:5150"}}}',
        "apps/api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
        "apps/api/Properties/launchSettings.json": '{"profiles":{"http":{"applicationUrl":"http://localhost:5080"}}}',
    }
    _blazor_apps = classify_candidates(blazor)
    _web = next(a for a in _blazor_apps if a["path"] == "apps/web")
    assert _web["likely_class"] == "web", _blazor_apps
    assert _web["start_command"] == "dotnet run --project apps/web", _web
    assert _web["port"] == 5150, _web
    # Both halves startable == e2e boots the API as a supporting service before driving the UI.
    _startable = {a["path"] for a in _blazor_apps if (a.get("start_command") or "").strip()}
    assert _startable == {"apps/web", "apps/api"}, _startable

    _demo_csproj_web_or_test()
    assert api["port"] == 5217, apps

    functions = {
        "FuncApp/host.json": '{"version":"2.0"}',
        "FuncApp/FuncApp.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Microsoft.Azure.Functions.Worker" /></ItemGroup></Project>',
    }
    assert {a["likely_class"] for a in classify_candidates(functions)} == {"azure_function"}

    expo = {"app.json": '{"expo":{"name":"demo"}}', "package.json": '{"dependencies":{"react-native":"0.74","expo":"51"}}'}
    assert {a["likely_class"] for a in classify_candidates(expo)} == {"mobile"}

    nextjs = {"package.json": '{"dependencies":{"next":"15"},"scripts":{"dev":"next dev"}}'}
    web = classify_candidates(nextjs)[0]
    return api, _web, nextjs, web


def _demo_csproj_web_or_test():
    """Self-check part 1b: a plain-Sdk project with an ASP.NET FrameworkReference is an api, a test project
    never is (and gets no start command), and a genuine library stays a library."""
    # A plain-Sdk project with an ASP.NET FrameworkReference is a web host too. Classifying it
    # "library" left it with no start_command, so e2e booted only the frontend and screenshotted a
    # UI whose API calls all failed -- visual "evidence" of an app that did not work.
    _framework_ref = _csproj_signals(
        '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
        '<FrameworkReference Include="Microsoft.AspNetCore.App" /></ItemGroup></Project>'
    )
    assert _framework_ref is not None and _framework_ref["likely_class"] == "api", _framework_ref
    # ...but a TEST project is never a service to boot, whatever it references: an xUnit project with
    # the same FrameworkReference (it needs ASP.NET types for WebApplicationFactory) was booted as the
    # API on its own port, never answered, and failed e2e on every lap (T15, YOLO run 3714534d).
    for _test_csproj in (
        '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App" />'
        '<PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.12.0" /></ItemGroup></Project>',
        '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>',
        '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Version="17.12.0" Include="Microsoft.NET.Test.Sdk" /></ItemGroup></Project>',
        "<Project Sdk='Microsoft.NET.Sdk'><ItemGroup><PackageReference Include='Microsoft.NET.Test.Sdk' Version='17' /></ItemGroup></Project>",
    ):
        _test = _csproj_signals(_test_csproj)
        assert _test is not None and _test["likely_class"] == "library" and "test project" in _test["marker"], _test
    _tests_app = [a for a in classify_candidates({"apps/api.Tests/Api.Tests.csproj": _test_csproj}) if a["path"] == "apps/api.Tests"]
    assert _tests_app and not (_tests_app[0].get("start_command") or "").strip(), _tests_app
    # A genuine library is still a library -- this must not classify everything as an API.
    _plain = _csproj_signals('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup/></Project>')
    assert _plain is not None and _plain["likely_class"] == "library", _plain


def _demo_plain_requirements_txt_fastapi(web, api, _web, nextjs):
    """Self-check part 2: FastAPI and Flask start commands, framework detection, fingerprints and the
    candidate-to-app mapping. Returns the stack catalog checked by part 3."""
    assert web["likely_class"] == "web" and web["start_command"] == "npm run dev" and web["port"] == 3000, web

    # A plain-requirements.txt FastAPI app (income-investor run f0fef8ba, 2026-09-23) now gets a
    # real start_command instead of null -- the instance variable name is read straight off the
    # marker's own assignment, not assumed to be "app".
    fastapi_default_var = classify_candidates({"apps/api/main.py": "from fastapi import FastAPI\napp = FastAPI()\n"})
    fastapi_app = fastapi_default_var[0]
    assert fastapi_app["likely_class"] == "api" and fastapi_app["path"] == "apps/api", fastapi_app
    assert fastapi_app["start_command"] == "python3 -m uvicorn main:app --host 0.0.0.0 --port $PORT", fastapi_app

    fastapi_other_var = classify_candidates({"apps/api/app.py": "application = FastAPI()\n"})[0]
    assert fastapi_other_var["start_command"] == "python3 -m uvicorn app:application --host 0.0.0.0 --port $PORT", fastapi_other_var

    assert fastapi_app["framework"] == "fastapi" and fastapi_app["app_target"] == "main:app", fastapi_app
    # Inside a package (run 4c08874d: app/__init__.py, app/main.py importing app.telemetry): run from the folder
    # above the package chain as a dotted module, as `uvicorn app.main:app` from the repository root.
    packaged = classify_candidates({"app/main.py": "app = FastAPI()\n"}, frozenset({"app"}))[0]
    assert (packaged["path"], packaged["app_target"]) == (".", "app.main:app"), packaged
    assert packaged["start_command"] == "python3 -m uvicorn app.main:app --host 0.0.0.0 --port $PORT", packaged
    nested = classify_candidates({"src/svc/api/app.py": "app = Flask(__name__)\n"}, frozenset({"src/svc", "src/svc/api"}))[0]
    assert (nested["path"], nested["app_target"]) == ("src", "svc.api.app:app"), nested
    assert _python_module("apps/api/main.py", frozenset({"apps"})) == ("apps/api", "main"), "only an unbroken chain counts"
    assert _python_module("$(x)/main.py", frozenset({"$(x)"})) == ("$(x)", "main"), "a non-identifier never joins the module"
    # Two sibling packages share the folder they are imported from: the target, not the folder, tells them apart.
    twins = classify_candidates({"svc_a/main.py": "app = FastAPI()\n", "svc_b/main.py": "app = FastAPI()\n"},
                                frozenset({"svc_a", "svc_b"}))
    assert [(c["path"], c["app_target"]) for c in twins] == [(".", "svc_a.main:app"), (".", "svc_b.main:app")], twins
    assert [(a["path"], a["name"]) for a in candidates_to_apps(twins)] == [(".", "app"), (".", "svc_b.main")]
    assert len(candidates_to_apps([*twins, {**twins[0], "marker": "corroborating"}])) == 2, "a repeat target is one app"
    exposed = classify_candidates({"svc_a/main.py": "app = FastAPI()\n", "svc_a/Dockerfile": "EXPOSE 8001\n",
                                   "svc_b/main.py": "app = FastAPI()\n"}, frozenset({"svc_a", "svc_b"}))
    assert [c.get("port") for c in exposed if c["framework"] == "fastapi"] == [8001, None], "the package folder's port"

    _demo_flask_and_frameworks(web, api, _web)

    # Fingerprint: order-insensitive over paths, sensitive to content.
    assert fingerprint(nextjs) == fingerprint(dict(reversed(list(nextjs.items()))))
    assert fingerprint(nextjs) != fingerprint({"package.json": '{"dependencies":{"next":"15"},"scripts":{}}'})

    # candidates_to_apps: pre-LLM candidates map to valid DiscoveredApp dicts, one per path.
    mapped = candidates_to_apps(_DEMO_CANDIDATES)
    assert len(mapped) == 2 and mapped[0]["name"] == "Api" and mapped[0]["start_command"] == "dotnet run --project src/Api"
    assert mapped[1]["app_class"] == "unknown" and mapped[1]["name"] == "app"
    return _demo_stack_catalog()


# Self-check pre-LLM candidates (shared with preflight_nodes' self-check): two for one path (the
# .csproj with its command and port, then Program.cs) and one with an unknown class.
_DEMO_CANDIDATES: list[dict[str, Any]] = [
    {"path": "src/Api", "source": "src/Api/Api.csproj", "likely_class": "api", "runtime": "dotnet",
     "marker": "Sdk=Web", "start_command": "dotnet run --project src/Api", "port": 5001},
    {"path": "src/Api", "source": "src/Api/Program.cs", "likely_class": "api", "runtime": "dotnet", "marker": "web host"},
    {"path": ".", "likely_class": "not-a-class", "runtime": "node"},
]


def _demo_flask_and_frameworks(web, api, _web):
    """Self-check part 2b: Flask's module variable, app factory and bare use, then the framework read from
    each kind of marker (Node dependencies, Django, host.json) and a .csproj's AssemblyName."""
    # Flask (P8): module-level variable, app factory, and neither (classified, no command).
    flask_app = classify_candidates({"apps/api/app.py": "app = Flask(__name__)\n"})[0]
    assert flask_app["likely_class"] == "api" and flask_app["framework"] == "flask", flask_app
    assert flask_app["app_target"] == "app:app" and not flask_app.get("app_factory"), flask_app
    assert flask_app["start_command"] == "python3 -m flask --app app:app run --host 0.0.0.0 --port $PORT", flask_app
    flask_factory = classify_candidates({"apps/api/app.py": "def create_app():\n    app = Flask(__name__)\n    return app\n"})[0]
    assert flask_factory["app_target"] == "app:create_app" and flask_factory["app_factory"] is True, flask_factory
    assert flask_factory["start_command"] == "python3 -m flask --app app:create_app run --host 0.0.0.0 --port $PORT", flask_factory
    flask_bare = classify_candidates({"apps/api/main.py": "from x import Flask\nx = make(Flask(__name__))\n"})[0]
    assert flask_bare["framework"] == "flask" and not flask_bare.get("start_command"), flask_bare

    # framework: from the signals already read.
    assert web["framework"] == "next" and api["framework"] == "aspnet" and _web["framework"] == "blazor-wasm"
    _fw = lambda deps: classify_candidates({"package.json": json.dumps({"dependencies": deps, "scripts": {"start": "x"}})})[0]["framework"]
    assert _fw({"express": "4"}) == "express" and _fw({"@nestjs/core": "10"}) == "nestjs" and _fw({"@remix-run/node": "2"}) == "remix"
    assert _fw({"next": "15", "next-auth": "5"}) == "next" and _fw({"next-auth": "5", "next": "15"}) == "next"
    assert _fw({"vitest": "1"}) == "unknown" and _fw({"express": "4", "next": "15"}) == "next"
    assert _fw({"express-session": "1"}) == "unknown" and _fw({"vite": "5", "vitest": "1"}) == "vite"
    assert classify_candidates({"package.json": '{"devDependencies":{"vitest":"1"},"scripts":{"dev":"x"}}'})[0]["likely_class"] == "web"
    assert classify_candidates({"manage.py": ""})[0]["framework"] == "django"
    assert classify_candidates({"host.json": "{}"})[0]["framework"] == "unknown"
    assert classify_candidates({"A/A.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><AssemblyName>Acme.Api</AssemblyName></Project>'})[0]["assembly"] == "Acme.Api"


def _demo_stack_catalog():
    """Self-check part 3: the catalog round-trips stacks.json in order, and a one-stack fork mounted elsewhere is
    the whole picker. Returns the catalog."""
    # The tech-stack catalog is whatever the templates checkout's stacks.json lists, in its order:
    # every entry round-trips (id, ui and file from the manifest, a real title), ids are unique.
    catalog = load_stack_catalog()
    manifest = json.loads((template_loader.templates_dir() / "stacks.json").read_text(encoding="utf-8"))
    assert [(e["id"], e["ui"]) for e in catalog] == [(m["id"], m["ui"]) for m in manifest["stacks"]], catalog
    assert len({e["id"] for e in catalog}) == len(catalog) and all(e["title"] for e in catalog), catalog
    for entry, listed in zip(catalog, manifest["stacks"]):
        assert entry["markdown"] == (template_loader.templates_dir() / listed["file"]).read_text(encoding="utf-8")
        assert catalog_stack_is_ui(entry["id"]) is entry["ui"]
    assert catalog_stack_is_ui("no-such-stack") is None

    # A one-stack fork (its own id, mounted at another directory) is the whole picker: one entry,
    # its manifest's `ui`, and nothing of the default catalog.
    import tempfile
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as fork:
        (Path(fork) / "tech_stacks").mkdir()
        (Path(fork) / "tech_stacks" / "acme-portal.md").write_text("# Acme Portal\n\n## Stack facts\n", encoding="utf-8")
        (Path(fork) / "stacks.json").write_text(json.dumps({"schema_version": 1, "stacks": [
            {"id": "acme-portal", "file": "tech_stacks/acme-portal.md", "ui": True}]}), encoding="utf-8")
        with patch.object(config, "TEMPLATES_DIR", fork):
            assert [(e["id"], e["title"], e["ui"]) for e in load_stack_catalog()] == [("acme-portal", "Acme Portal", True)]
            assert catalog_stack_is_ui("acme-portal") is True and catalog_stack_is_ui(catalog[0]["id"]) is None
            assert catalog_stack_id("# Acme Portal\n\nedited\n") == "acme-portal"
    return catalog


def _demo_pick_lands_approved_tech(catalog):
    """Self-check part 4: a catalog pick maps back to its stack id, UI-ness comes from the manifest, and
    evidence collection runs as the agent:verify user."""
    assert all("## Stack facts" in entry["markdown"] for entry in catalog), [
        entry["id"] for entry in catalog if "## Stack facts" not in entry["markdown"]
    ]
    # The pick lands in the approved tech stack as its id (catalog_stack_id): exact pick, an edited
    # body under the same heading, and no match for a hand-written stack. Whether it is a UI stack
    # is its manifest's `ui` (catalog_stack_is_ui), never guessed from the id.
    for entry in catalog:
        assert catalog_stack_id(entry["markdown"]) == entry["id"], entry["id"]
    assert catalog_stack_id(f"# {catalog[0]['title']}\n\nedited body\n") == catalog[0]["id"]
    assert catalog_stack_id("# Go CLI\n\nA command-line tool.\n") is None and catalog_stack_id("") is None

    # Auth Phase 3a (R5): the scan and every file read run as agent:verify -- the tree is the
    # agent's, so the platform never opens its paths itself.
    import asyncio

    from .sandbox.provider import ExecResult

    seen: list[tuple[str, str | None]] = []

    class _Recorder:
        """Fake sandbox that records each command and the user it runs as."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, *, runs_as: str | None = None, **_kw: Any) -> ExecResult:
            """Records the command and answers a one-file find and a minimal package.json."""
            seen.append((command.split(" ", 1)[0], runs_as))
            return ExecResult(0, "./package.json" if command.startswith("find ") else '{"name": "x"}', "")

    scan = asyncio.run(collect_evidence(_Recorder(), "t"))  # type: ignore[arg-type]
    assert seen == [("find", "agent:verify"), ("cat", "agent:verify")] and scan["scanned_file_count"] == 1, (seen, scan)

    print("app_discovery self-check: all assertions passed")


def _demo() -> None:
    """Self-check for the pure half: `uv run python -m src.app_discovery`."""
    api, _web, nextjs, web = _demo_blazor_wasm_frontend_must()
    catalog = _demo_plain_requirements_txt_fastapi(web, api, _web, nextjs)
    _demo_pick_lands_approved_tech(catalog)


if __name__ == "__main__":
    _demo()
