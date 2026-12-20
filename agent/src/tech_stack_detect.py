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


def build_tech_stack(paths: list[str], texts: dict[str, str]) -> dict[str, Any] | None:
    """A TechStack-valid dict from the marker `paths` and the manifest `texts` ({path: text}), or None when
    no language can be determined (the caller then falls back to the LLM draft). Pure."""
    names = {p: _name(p) for p in paths}
    node_dirs = {_dir(p) for p, n in names.items() if n == "package.json"}
    py_dirs = {_dir(p) for p, n in names.items() if _is_python_manifest(n)}
    csproj = [p for p in paths if p.endswith(".csproj")]
    deps, declared_managers = _node_deps(texts)
    py_text = "\n".join(t.lower() for p, t in texts.items() if _is_python_manifest(_name(p)))
    cs_text = "\n".join(t for p, t in texts.items() if p.endswith(".csproj"))

    languages: list[str] = []
    if csproj:
        languages.append("C#")
    if node_dirs:
        languages.append("TypeScript" if "typescript" in deps else "JavaScript")
    if py_dirs:
        languages.append("Python")
    for marker, label in (("go.mod", "Go"), ("Cargo.toml", "Rust"), ("Gemfile", "Ruby")):
        if marker in names.values():
            languages.append(label)
    if any(n in ("pom.xml", "build.gradle", "build.gradle.kts") for n in names.values()):
        languages.append("Java/Kotlin")
    if not languages:
        return None

    managers: list[str] = []
    if node_dirs:
        locked = [label for p, n in names.items() if (label := _LOCKFILES.get(n)) in ("pnpm", "Yarn", "npm", "Bun")]
        managers += locked or declared_managers or ["npm"]
    if py_dirs:
        locked = [label for n in names.values() if (label := _LOCKFILES.get(n)) in ("uv", "Poetry", "Pipenv")]
        managers += locked or (["Poetry"] if "[tool.poetry]" in py_text else ["pip"])
    if csproj:
        managers.append("NuGet")
    for marker, label in (("go.mod", "Go modules"), ("Cargo.toml", "Cargo"), ("Gemfile", "Bundler"), ("pom.xml", "Maven")):
        if marker in names.values():
            managers.append(label)
    if any(n.startswith("build.gradle") for n in names.values()):
        managers.append("Gradle")

    frameworks = _first_match(_NODE_FRAMEWORKS, deps)
    frameworks += [label for needle, label in _PY_FRAMEWORKS if re.search(rf"\b{needle}\b", py_text)]
    if re.search(r'Sdk\s*=\s*"Microsoft\.NET\.Sdk\.Web"|FrameworkReference\s+Include\s*=\s*"Microsoft\.AspNetCore\.App"', cs_text):
        frameworks.append("ASP.NET Core")
    if "BlazorWebAssembly" in cs_text:
        frameworks.append("Blazor")

    tests = _first_match(_NODE_TESTS, deps)
    tests += [label for needle, label in _PY_TESTS if re.search(rf"\b{needle}\b", py_text)]
    tests += [label for needle, label in _DOTNET_TESTS if needle in cs_text.lower()]

    if csproj:
        root = _common_ancestor([_dir(p) for p in csproj])
        dotnet: dict[str, Any] = {"status": "detected", "solution_root": root, "reason": "" if root else "solution at the repository root"}
    else:
        dotnet = {"status": "not_detected", "solution_root": None, "reason": "No .csproj files found in the repository."}

    ts = {
        "summary": f"Detected from the repository's manifests: {', '.join(dict.fromkeys(languages))}"
        + (f" ({', '.join(dict.fromkeys(frameworks))})" if frameworks else "") + ".",
        "languages": _presence(languages, "none"),
        "frameworks": _presence(frameworks, "No known framework dependency found in the manifests."),
        "package_managers": _presence(managers, "none"),
        "testing_frameworks": _presence(tests, "No testing framework dependency found in the manifests."),
        "conventions": {"status": "absent", "values": [], "reason": "The repository's existing conventions are followed as found."},
        "dotnet": dotnet,
        "convention_roots": [
            {"ecosystem": "node", "reason": "", **_single_root(node_dirs, "package.json")},
            {"ecosystem": "python", "reason": "", **_single_root(py_dirs, "pyproject.toml/setup.cfg/requirements.txt")},
        ],
        "conventions_applied": [],
        "auth_kind": "none",
        "config_inventory": {"status": "absent", "values": [], "reason": "no config keys detected"},
    }
    for entry in ts["convention_roots"]:  # EcosystemRoot: a present root keeps reason "", an absent one keeps its reason
        if entry["status"] == "present":
            entry["reason"] = ""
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
    assert cs and cs["dotnet"] == {"status": "detected", "solution_root": "src", "reason": ""}, cs["dotnet"]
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
