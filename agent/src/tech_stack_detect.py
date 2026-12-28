"""Deterministic tech-stack detection for an existing (non-empty) repository.

The Tech Stack step used to run an LLM explore-and-draft pass, a human gate, then a second LLM
extraction -- minutes of waiting before the first real step. For a repo with code, the structured
fields every later stage reads (languages, package managers, frameworks, test tooling, the .NET
solution root, the node/python convention roots) are all readable from a handful of manifest and
lockfile names, so this module builds the same TechStack dict with no LLM.

Pure half: `build_tech_stack(paths, texts)`. Sandbox half: `scan(provider, thread_id)` -- one `find`
for the marker names and one batched read of the manifests (config_inventory._read_files).

Self-check: `cd agent && uv run python -m src.tech_stack_detect`.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import posixpath
import re
from typing import Any

from . import config_inventory
from .schemas import TechStack
from .sandbox.provider import SandboxProvider

logger = logging.getLogger(__name__)

_PRUNE_DIRS = ("node_modules", ".git", "bin", "obj", "dist", "build", ".venv", "venv", "vendor", "Pods", ".next", "__pycache__")
_MAX_DEPTH = 4  # a manifest deeper than this is a fixture/sample, not a project root
_MAX_LIST = 300  # `find` results kept
_MAX_READS = 40  # manifests read (package.json / python / .csproj), shallowest first
_MAX_TEXT_CHARS = 200_000
_LOCKFILES = {
    "pnpm-lock.yaml": "pnpm", "yarn.lock": "Yarn", "package-lock.json": "npm", "bun.lockb": "Bun", "bun.lock": "Bun",
    "uv.lock": "uv", "poetry.lock": "Poetry", "Pipfile": "Pipenv",
}
_MARKER_NAMES = (
    "package.json", "pyproject.toml", "setup.cfg", "requirements*.txt", "*.csproj", "*.sln", "go.mod", "Cargo.toml",
    "pom.xml", "build.gradle", "build.gradle.kts", "Gemfile", *_LOCKFILES,
)


def is_dependency_file(path: str) -> bool:
    """Whether `path` is where a project declares its packages: a manifest or lockfile among the marker names
    (the solution file aside). Pure."""
    name = posixpath.basename(path)
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in _MARKER_NAMES if pattern != "*.sln")


_NODE_FRAMEWORKS = (
    ("next", "Next.js"), ("nuxt", "Nuxt"), ("@remix-run/", "Remix"), ("@nestjs/core", "NestJS"), ("express", "Express"),
    ("fastify", "Fastify"), ("koa", "Koa"), ("react", "React"), ("vue", "Vue"), ("@angular/core", "Angular"),
    ("svelte", "Svelte"), ("vite", "Vite"),
)
_NODE_TESTS = (
    ("vitest", "Vitest"), ("jest", "Jest"), ("mocha", "Mocha"), ("@playwright/test", "Playwright"), ("cypress", "Cypress"),
)
_PY_FRAMEWORKS = (("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django"))
_PY_TESTS = (("pytest", "pytest"), ("unittest", "unittest"))
_DOTNET_TESTS = (("xunit", "xUnit"), ("nunit", "NUnit"), ("mstest", "MSTest"))


def find_command() -> str:
    """The sandbox `find` listing the marker names up to _MAX_DEPTH, skipping dependency/build dirs."""
    prune = " -o ".join(f"-name {d}" for d in _PRUNE_DIRS)
    names = " -o ".join(f"-name '{n}'" for n in _MARKER_NAMES)
    return f"find . -maxdepth {_MAX_DEPTH} \\( {prune} \\) -prune -o -type f \\( {names} \\) -print 2>/dev/null | head -{_MAX_LIST}"


def _dir(path: str) -> str:
    parent = posixpath.dirname(path)
    return "" if parent in ("", ".") else parent


def _name(path: str) -> str:
    return posixpath.basename(path)


def _is_python_manifest(name: str) -> bool:
    return name in ("pyproject.toml", "setup.cfg") or (name.startswith("requirements") and name.endswith(".txt"))


def _wanted_reads(paths: list[str]) -> list[str]:
    """The manifests worth reading (package.json, Python manifests, .csproj), shallowest first, capped."""
    wanted = [p for p in paths if _name(p) == "package.json" or _is_python_manifest(_name(p)) or p.endswith(".csproj")]
    return sorted(wanted, key=lambda p: (p.count("/"), p))[:_MAX_READS]


def _single_root(dirs: set[str], what: str) -> dict[str, str]:
    """convention_roots entry for one ecosystem: the repo root, else the only directory, else absent with a
    reason -- deterministic code writes real files at this path, so a wrong root is worse than none."""
    if "" in dirs:
        return {"status": "present", "root": ""}
    if len(dirs) == 1:
        return {"status": "present", "root": next(iter(dirs))}
    if not dirs:
        return {"status": "absent", "reason": f"No {what} found."}
    return {"status": "absent", "reason": f"Several unrelated {what} roots and none at the repository root."}


def _common_ancestor(dirs: list[str]) -> str:
    parts = [d.split("/") if d else [] for d in dirs]
    common: list[str] = []
    for column in zip(*parts):
        if len(set(column)) != 1:
            break
        common.append(column[0])
    return "/".join(common)


def _node_deps(texts: dict[str, str]) -> tuple[set[str], list[str]]:
    """(every dependency name across the package.json files, their `packageManager` fields)."""
    deps: set[str] = set()
    managers: list[str] = []
    for path, text in texts.items():
        if _name(path) != "package.json":
            continue
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(doc, dict):
            continue
        for key in ("dependencies", "devDependencies"):
            if isinstance(doc.get(key), dict):
                deps.update(doc[key])
        if isinstance(doc.get("packageManager"), str):
            managers.append(doc["packageManager"].split("@")[0])
    return deps, managers


def _first_match(table: tuple[tuple[str, str], ...], deps: set[str]) -> list[str]:
    """Labels of the table rows whose dependency name is in `deps` (a trailing '/' matches a package scope)."""
    return [
        label for needle, label in table
        if any(d.startswith(needle) if needle.endswith("/") else d == needle for d in deps)
    ]


def _presence(values: list[str], absent_reason: str) -> dict[str, Any]:
    values = list(dict.fromkeys(values))
    return {"status": "present", "values": values, "reason": ""} if values else {"status": "absent", "values": [], "reason": absent_reason}


def _languages(found: set[str], node_dirs: set[str], py_dirs: set[str], csproj: list[str], deps: set[str]) -> list[str]:
    """The languages the marker file names show, in the order the summary lists them."""
    languages: list[str] = []
    if csproj:
        languages.append("C#")
    if node_dirs:
        languages.append("TypeScript" if "typescript" in deps else "JavaScript")
    if py_dirs:
        languages.append("Python")
    languages += [label for marker, label in (("go.mod", "Go"), ("Cargo.toml", "Rust"), ("Gemfile", "Ruby")) if marker in found]
    if found & {"pom.xml", "build.gradle", "build.gradle.kts"}:
        languages.append("Java/Kotlin")
    return languages


_MARKER_MANAGERS = (("go.mod", "Go modules"), ("Cargo.toml", "Cargo"), ("Gemfile", "Bundler"), ("pom.xml", "Maven"))


def _locked(locks: list[str], ecosystem: tuple[str, ...], fallback: list[str]) -> list[str]:
    """The ecosystem's managers that left a lockfile, else `fallback`."""
    return [x for x in locks if x in ecosystem] or fallback


def _managers(names: list[str], node_dirs: set[str], py_dirs: set[str], csproj: list[str],
              declared: list[str], py_text: str) -> list[str]:
    """Package managers: a lockfile wins, then a declared `packageManager`, then the ecosystem's default."""
    locks = [label for n in names if (label := _LOCKFILES.get(n)) is not None]
    found = set(names)
    managers: list[str] = []
    if node_dirs:
        managers += _locked(locks, ("pnpm", "Yarn", "npm", "Bun"), declared or ["npm"])
    if py_dirs:
        managers += _locked(locks, ("uv", "Poetry", "Pipenv"), ["Poetry"] if "[tool.poetry]" in py_text else ["pip"])
    if csproj:
        managers.append("NuGet")
    managers += [label for marker, label in _MARKER_MANAGERS if marker in found]
    if any(n.startswith("build.gradle") for n in found):
        managers.append("Gradle")
    return managers


def _frameworks(deps: set[str], py_text: str, cs_text: str) -> list[str]:
    frameworks = _first_match(_NODE_FRAMEWORKS, deps)
    frameworks += [label for needle, label in _PY_FRAMEWORKS if re.search(rf"\b{needle}\b", py_text)]
    if re.search(r'Sdk\s*=\s*"Microsoft\.NET\.Sdk\.Web"|FrameworkReference\s+Include\s*=\s*"Microsoft\.AspNetCore\.App"', cs_text):
        frameworks.append("ASP.NET Core")
    if "BlazorWebAssembly" in cs_text:
        frameworks.append("Blazor")
    return frameworks


def _tests(deps: set[str], py_text: str, cs_text: str) -> list[str]:
    tests = _first_match(_NODE_TESTS, deps)
    tests += [label for needle, label in _PY_TESTS if re.search(rf"\b{needle}\b", py_text)]
    return tests + [label for needle, label in _DOTNET_TESTS if needle in cs_text.lower()]


def _dotnet(csproj: list[str]) -> dict[str, Any]:
    if not csproj:
        return {"status": "not_detected", "solution_root": None, "reason": "No .csproj files found in the repository."}
    root = _common_ancestor([_dir(p) for p in csproj])
    return {"status": "detected", "solution_root": root, "reason": "" if root else "solution at the repository root"}


def _summary(languages: list[str], frameworks: list[str]) -> str:
    """The one-line summary: the languages, then the frameworks in brackets."""
    named = f" ({', '.join(dict.fromkeys(frameworks))})" if frameworks else ""
    return f"Detected from the repository's manifests: {', '.join(dict.fromkeys(languages))}{named}."


def _convention_roots(node_dirs: set[str], py_dirs: set[str]) -> list[dict[str, Any]]:
    """The node and python EcosystemRoots: a present root keeps reason "", an absent one keeps its reason."""
    roots: list[dict[str, Any]] = [
        {"ecosystem": "node", "reason": "", **_single_root(node_dirs, "package.json")},
        {"ecosystem": "python", "reason": "", **_single_root(py_dirs, "pyproject.toml/setup.cfg/requirements.txt")},
    ]
    for entry in roots:
        if entry["status"] == "present":
            entry["reason"] = ""
    return roots


def build_tech_stack(paths: list[str], texts: dict[str, str]) -> dict[str, Any] | None:
    """A TechStack-valid dict from the marker `paths` and the manifest `texts` ({path: text}), or None when
    no language can be determined (the caller then falls back to the LLM draft). Pure."""
    names = [_name(p) for p in paths]
    node_dirs = {_dir(p) for p in paths if _name(p) == "package.json"}
    py_dirs = {_dir(p) for p in paths if _is_python_manifest(_name(p))}
    csproj = [p for p in paths if p.endswith(".csproj")]
    deps, declared_managers = _node_deps(texts)
    py_text = "\n".join(t.lower() for p, t in texts.items() if _is_python_manifest(_name(p)))
    cs_text = "\n".join(t for p, t in texts.items() if p.endswith(".csproj"))

    languages = _languages(set(names), node_dirs, py_dirs, csproj, deps)
    if not languages:
        return None
    frameworks = _frameworks(deps, py_text, cs_text)
    ts: dict[str, Any] = {
        "summary": _summary(languages, frameworks),
        "languages": _presence(languages, "none"),
        "frameworks": _presence(frameworks, "No known framework dependency found in the manifests."),
        "package_managers": _presence(_managers(names, node_dirs, py_dirs, csproj, declared_managers, py_text), "none"),
        "testing_frameworks": _presence(_tests(deps, py_text, cs_text), "No testing framework dependency found in the manifests."),
        "conventions": {"status": "absent", "values": [], "reason": "The repository's existing conventions are followed as found."},
        "dotnet": _dotnet(csproj),
        "convention_roots": _convention_roots(node_dirs, py_dirs),
        "conventions_applied": [],
        "auth_kind": "none",
        "config_inventory": {"status": "absent", "values": [], "reason": "no config keys detected"},
    }
    return TechStack.model_validate(ts).model_dump(mode="json")


async def scan(provider: SandboxProvider, thread_id: str) -> dict[str, Any] | None:
    """The detected TechStack dict for the sandbox's repo, or None when nothing could be determined or the
    sandbox failed (the caller falls back to the LLM draft). Two execs: the marker `find`, one batched read."""
    try:
        listing = await provider.exec_in_sandbox(thread_id, find_command(), runs_as="agent:verify")
        paths = sorted({p.strip().removeprefix("./") for p in (listing.stdout or "").splitlines() if p.strip()})
        read = await config_inventory._read_files(provider, thread_id, _wanted_reads(paths))
    except Exception:  # noqa: BLE001 -- detection is an optimisation; a failure just means the LLM path runs
        logger.warning("deterministic tech-stack scan failed for %s", thread_id, exc_info=True)
        return None
    texts = {p: t[:_MAX_TEXT_CHARS] for p, t in read.items() if t is not None}
    return build_tech_stack(paths, texts)


def _demo() -> None:
    assert all(map(is_dependency_file, ("requirements-dev.txt", "apps/web/package.json", "apps/api/Api.Tests.csproj", "uv.lock")))
    assert not any(map(is_dependency_file, ("app/main.py", "tests/test_notes.py", "App.sln", "apps/web/package.json.bak")))
    next_app = build_tech_stack(
        ["package.json", "pnpm-lock.yaml"],
        {"package.json": json.dumps({"dependencies": {"next": "1", "react": "1"}, "devDependencies": {"typescript": "5", "vitest": "1"}})},
    )
    assert next_app and next_app["languages"]["values"] == ["TypeScript"], next_app
    assert next_app["package_managers"]["values"] == ["pnpm"] and "Next.js" in next_app["frameworks"]["values"]
    assert next_app["testing_frameworks"]["values"] == ["Vitest"]
    assert next_app["convention_roots"][0] == {"ecosystem": "node", "status": "present", "root": "", "reason": ""}
    assert next_app["convention_roots"][1]["status"] == "absent"

    py = build_tech_stack(["api/pyproject.toml", "api/uv.lock"], {"api/pyproject.toml": 'dependencies = ["fastapi"]\n[dependency-groups]\ndev = ["pytest"]'})
    assert py and py["package_managers"]["values"] == ["uv"] and py["frameworks"]["values"] == ["FastAPI"]
    assert py["convention_roots"][1]["root"] == "api" and py["testing_frameworks"]["values"] == ["pytest"]

    cs = build_tech_stack(
        ["src/Api/Api.csproj", "src/Api.Tests/Api.Tests.csproj"],
        {"src/Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"/>', "src/Api.Tests/Api.Tests.csproj": '<PackageReference Include="xunit"/>'},
    )
    assert cs is not None
    assert cs["dotnet"] == {"status": "detected", "solution_root": "src", "reason": ""}, cs["dotnet"]
    assert cs["frameworks"]["values"] == ["ASP.NET Core"] and cs["testing_frameworks"]["values"] == ["xUnit"]
    root_cs = build_tech_stack(["A.csproj"], {"A.csproj": "<Project/>"})
    assert root_cs and root_cs["dotnet"]["solution_root"] == "" and root_cs["dotnet"]["reason"]

    # Truncation-proof: an unparsable package.json still yields a language and an npm default.
    broken = build_tech_stack(["package.json"], {"package.json": '{"dependencies": {"nex'})
    assert broken and broken["languages"]["values"] == ["JavaScript"] and broken["package_managers"]["values"] == ["npm"]

    # Monorepo: several package.json roots and none at the top is absent, never a guess.
    mono = build_tech_stack(["web/package.json", "admin/package.json"], {})
    assert mono and mono["convention_roots"][0]["status"] == "absent"

    assert build_tech_stack(["Dockerfile"], {}) is None and build_tech_stack([], {}) is None
    for stack in (next_app, py, cs, root_cs, broken, mono):
        TechStack.model_validate(stack)
    print("tech_stack_detect self-check ok")


if __name__ == "__main__":  # pragma: no cover
    _demo()
