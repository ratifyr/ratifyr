"""The start file, `appscan.json` at the repository root: how every app ratifyr boots is built and started (appscan
Step 5). appscan owns the file's schema, its rules and its placeholders (`appscan.app`, `appscan.launch`); this module
reads and writes it in the sandbox, drafts one for a repository without it, and turns its steps into the commands the
boots run. It never re-implements placeholder filling, ordering or the schema.

Values never go in the file: `config` holds names only, and every value reaches the app from the env files the
launcher's app mode injects. Inside each command the order is the repository's config values (the launcher), then the
step's own `env` (the wiring), then the platform's switches last, so no file can turn the production boot back into
Development (P21).

Self-check: `cd agent && uv run python -m src.start_file`.
"""

from __future__ import annotations

import difflib
import importlib.metadata
import json
import posixpath
import re
import shlex
from typing import Any

from appscan import app as appscan_app
from appscan import launch as appscan_launch

from . import config, config_names, git_ops, repo_files, template_loader
from .sandbox import scan_box

PATH = "appscan.json"
SCHEMA_URL = "https://raw.githubusercontent.com/ratifyr/images/main/appscan/src/appscan/schema/app-1.json"
_API_CLASSES = ("api", "service", "azure_function")
# Words every service in a monorepo shares: they say nothing about which service an env name asks for.
_NOISE_WORDS = {"apps", "app", "api", "src", "srv", "service", "services", "server", "backend", "web"}
# Harness names a process may still set: they are the wiring itself (its port, the CORS origin it allows).
_WIRING_NAMES = frozenset({"PORT", "ASPNETCORE_URLS", "WEB_ORIGIN"})
# appscan's placeholders: a value naming one is the platform's wiring, never a setting a person supplies.
_PLACEHOLDER = re.compile(r"\{(?:url:[^}]+|origin:[^}]+|port|out)\}")
# The only env value a file no person wrote may hold: one URL, origin or port placeholder, a path after a URL at most.
_WIRING_VALUE = re.compile(r"\{(?:origin:[^}]+|port)\}|\{url:[^}]+\}(?:/[A-Za-z0-9._~/-]*)?")
# The repository's CI workflow (appscan 5E), rendered from the stack sample's ci.yml, else from the stacks' code-only
# workflow (CODE_WORKFLOW). A workflow whose lines hold no WORKFLOW_MARKER (the samples' first line) is a person's, and
# ratifyr never rewrites it.
WORKFLOW_PATH = ".github/workflows/ratifyr.yml"
WORKFLOW_MARKER = "# ratifyr-managed:"
# For a repository built on no stack sample: codescan and its badges only. How such a repository installs its
# dependencies is unknown, so its running app is scanned in ratifyr's own run, never by its CI.
CODE_WORKFLOW = "github/ratifyr-code.yml"
# The step that launches and scans the running app (the samples' appscan step).
_APPSCAN_STEP = re.compile(r"^\s*- uses: ratifyr/images/appscan@", re.MULTILINE)
# A config name the workflow passes from a repository secret of the same name (GitHub's rule for secret names).
_SECRET_NAME = re.compile(r"(?!GITHUB_)[A-Za-z_][A-Za-z0-9_]*", re.IGNORECASE)
_ACTION_PIN = re.compile(r"(ratifyr/images/(?:codescan|appscan))@[0-9a-f]{40}")
# A dev command app_discovery runs from the repository root (it names the app's folder itself).
_ROOT_RELATIVE = re.compile(r"^cd\s|--project\b|--prefix\b")


async def read(provider: Any, thread_id: str) -> tuple[dict[str, Any] | None, str]:
    """(the checked file, "") when the repository has a valid one; (None, "absent") when it has none; (None, why)
    when it is not JSON or breaks a rule (appscan's AppError text, every problem named)."""
    raw = await repo_files.read_repo_file(provider, thread_id, PATH)
    if raw is None:
        return None, "absent"
    return parse(raw)


def parse(raw: str) -> tuple[dict[str, Any] | None, str]:
    """`raw` loaded and checked: (file, "") or (None, why). Beyond appscan's rules, no process may set a name only
    the platform sets (_platform_owned): its export lands after the launcher's env, so it would win. Pure."""
    try:
        app = appscan_app.load(json.loads(raw))
    except json.JSONDecodeError as exc:
        return None, f"{PATH}: not JSON ({exc.msg}, line {exc.lineno})"
    except appscan_app.AppError as exc:
        return None, f"{PATH}: {exc}"
    owned = sorted({n for p in app["processes"].values() for n in [*(p.get("env") or {}), p.get("port_env") or ""]
                    if n and _platform_owned(n)})
    if owned:
        return None, f"{PATH}: only the platform sets {', '.join(owned)}; remove it from the processes' env and port_env"
    return app, ""


def _platform_owned(name: str) -> bool:
    """A name only the platform sets: reserved (boot mode, trust store, code injection), a sign-in identity setting,
    or one of its harness switches other than the wiring (_WIRING_NAMES). Pure."""
    return (config_names.is_reserved_env_name(name) or config_names.is_platform_identity_env(name)
            or (config_names.is_platform_harness_env(name) and name not in _WIRING_NAMES))


def sample(stack_id: str | None) -> dict[str, Any] | None:
    """The stacks repository's proven sample for `stack_id` (samples/<id>/appscan.json), or None when the stack has
    none (or there is no stack)."""
    if not stack_id or not re.fullmatch(r"[a-z0-9-]+", stack_id):
        return None
    try:
        return dict(json.loads(template_loader.load_template(f"samples/{stack_id}/appscan.json")))
    except (OSError, ValueError):
        return None


def _candidate_class(candidate: dict[str, Any]) -> str:
    """app_discovery's class for a candidate, in either shape (raw `likely_class`, manifest `app_class`)."""
    return str(candidate.get("app_class") or candidate.get("likely_class") or "").lower()


def _by_app(candidates: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """The startable apps by (folder (normalized), import target): one Next app yields two marker records, merged
    here, the first record's non-empty fields winning. Two Python apps imported from one folder (sibling packages
    run from the folder above them, app_discovery._python_module) stay two: their app_target tells them apart. Only
    apps with a start command. Pure."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for candidate in candidates:
        path = posixpath.normpath(str(candidate.get("path") or "."))
        merged = found.setdefault((path, str(candidate.get("app_target") or "")), {})
        merged.update({k: v for k, v in candidate.items() if v and not merged.get(k)})
        merged["path"] = path
    return {key: c for key, c in found.items() if str(c.get("start_command") or "").strip()}


def _startable(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The candidates with a start command, one per app (_by_app)."""
    return list(_by_app(candidates).values())


def _prod_recipe(candidate: dict[str, Any], cwd: str) -> dict[str, Any] | None:
    """How a candidate builds and starts the way it ships, run from `cwd`, with appscan's placeholders; None for a
    framework with no production server here (static SPAs, Express, Django, ...: the process keeps its development
    start for production too, labelled "development" at boot, P9)."""
    framework = candidate.get("framework")
    target = candidate.get("app_target")
    if framework == "aspnet":
        source = str(candidate.get("source") or "")
        name = source.rsplit("/", 1)[-1]
        project = posixpath.relpath(source, cwd) if source.endswith(".csproj") else "."
        assembly = candidate.get("assembly") or (name.removesuffix(".csproj") if source.endswith(".csproj")
                                                 else str(candidate.get("path") or ".").rsplit("/", 1)[-1])
        return {"build": f"dotnet publish {shlex.quote(project)} -c Release -o {{out}}",
                "start": f"cd {{out}} && dotnet {shlex.quote(assembly + '.dll')}"}
    if framework == "next":
        return {"build": "npm run build", "start": "npx next start -p {port}"}
    if framework == "fastapi" and target:
        return {"build": None, "start": f"python3 -m uvicorn {target} --host 127.0.0.1 --port {{port}}"}
    if framework == "flask" and target:
        wsgi = f"{target}()" if candidate.get("app_factory") else target
        return {"build": None, "start": f"python3 -m gunicorn -b 127.0.0.1:{{port}} {shlex.quote(wsgi)}"}
    return None


def _process_names(startable: list[dict[str, Any]]) -> list[str]:
    """A process name per candidate: its tier (web or api), numbered when two share one."""
    bases = ["web" if _candidate_class(c) == "web" else "api" for c in startable]
    return [base if bases.count(base) == 1 else f"{base}-{bases[:i + 1].count(base)}" for i, base in enumerate(bases)]


def _service_for(env_name: str, apis: list[tuple[str, dict[str, Any]]]) -> str:
    """The api process an env name asks for: the one whose distinguishing words the name holds, else the first."""
    lowered = env_name.lower()
    hits = []
    for name, candidate in apis:
        raw = f"{candidate.get('name') or ''} {candidate.get('path') or ''}"
        words = {w for w in re.split(r"[^a-z0-9]+", raw.lower()) if len(w) > 2} - _NOISE_WORDS
        if any(w in lowered for w in words):
            hits.append(name)
    return hits[0] if len(hits) == 1 else apis[0][0]


def _drafted_process(candidate: dict[str, Any]) -> dict[str, Any]:
    """One candidate as a start-file process, run in the app's own folder: its dev command from app_discovery (one
    it runs from the repository root steps back up first), its production recipe, its port variable
    (ASPNETCORE_URLS for .NET, PORT otherwise: the rule the development boot always used)."""
    command = str(candidate.get("start_command") or "").strip()
    cwd = posixpath.normpath(str(candidate.get("path") or "."))
    if cwd != "." and command.startswith(f"cd {cwd} && "):
        command = command.removeprefix(f"cd {cwd} && ")
    elif cwd != "." and _ROOT_RELATIVE.search(command):
        command = f"cd {posixpath.relpath('.', cwd)} && {command}"
    process: dict[str, Any] = {"cwd": cwd, "tier": "ui" if _candidate_class(candidate) == "web" else "api"}
    recipe = _prod_recipe(candidate, cwd)
    process["start"] = {"dev": command, "prod": recipe["start"] if recipe else command}
    if recipe and recipe["build"]:
        process["build"] = {"prod": recipe["build"]}
    if candidate.get("runtime") == "dotnet":
        process.update(port_env="ASPNETCORE_URLS", port_format="http://127.0.0.1:{port}")
    else:
        process["port_env"] = "PORT"
    return process


def draft(candidates: list[dict[str, Any]], api_env_names: list[str], stack_id: str | None = None) -> dict[str, Any] | None:
    """A start file for a repository without one, from app_discovery's candidates: one process per startable
    candidate, the browser-facing one primary and started after every api process; each name the UI reads to find
    its backend (`api_env_names`) wired to {url:<api>}, and WEB_ORIGIN on each api to {origin:<ui>} (the CORS origin
    the browser sends). A stack with a sample takes the sample instead. None when nothing can start. The startability
    probe proves a draft before anything writes it. Pure."""
    found = sample(stack_id)
    if found is not None:
        return found
    startable = _startable(candidates)
    if not startable:
        return None
    names = _process_names(startable)
    processes = {name: _drafted_process(c) for name, c in zip(names, startable)}
    _wire(processes, [(n, c) for n, c in zip(names, startable) if processes[n]["tier"] == "api"], api_env_names)
    return appscan_app.load({"$schema": SCHEMA_URL, "processes": processes, "config": []})


def _wire(processes: dict[str, Any], apis: list[tuple[str, dict[str, Any]]], api_env_names: list[str]) -> None:
    """Marks the primary (the first ui process, else the first) and wires the drafted processes in place: each ui
    process starts after every api process with each backend name it reads set to {url:<api>}; each api process
    gets WEB_ORIGIN={origin:<primary>} when there is a ui."""
    uis = [n for n, p in processes.items() if p["tier"] == "ui"]
    primary = uis[0] if uis else next(iter(processes))
    processes[primary]["primary"] = True
    if apis:
        for ui in uis:
            if api_env_names:
                processes[ui]["env"] = {e: f"{{url:{_service_for(e, apis)}}}" for e in api_env_names}
            processes[ui]["depends_on"] = [n for n, _ in apis]
    if uis:
        for name, _candidate in apis:
            processes[name]["env"] = {"WEB_ORIGIN": f"{{origin:{primary}}}"}


def steps(app: dict[str, Any], profile: str, ports: dict[str, int], out: str) -> list[appscan_launch.Step]:
    """The file's processes in start order for `profile` (dev or prod), each on its port in `ports`, building into
    `out`/<name>: appscan.launch.plan."""
    return appscan_launch.plan(app, profile=profile, ports=ports, out=out)


def primary(app: dict[str, Any]) -> str:
    """The process the browser and the suite open: the one marked primary, else the first ui process, else the
    first process. Pure."""
    processes = app["processes"]
    return (next((n for n, p in processes.items() if p.get("primary")), None)
            or next((n for n, p in processes.items() if p["tier"] == "ui"), next(iter(processes))))


def env_names(app: dict[str, Any]) -> list[str]:
    """What the file's wiring supplies: each port variable, and each env name whose value names a placeholder
    ({url:x}, {origin:x}, {port}, {out}). A literal or empty value supplies nothing (values never go in the file),
    so a config name the app needs still holds the run until a person sets it. Pure."""
    processes = app["processes"].values()
    names = {p["port_env"] for p in processes if "port_env" in p}
    names |= {k for p in processes for k, v in (p.get("env") or {}).items() if _PLACEHOLDER.search(str(v))}
    return sorted(names)


def production_gap(app: dict[str, Any], candidates: list[dict[str, Any]], stack_id: str | None = None) -> str:
    """Why a file no person wrote (person_authored) cannot boot the way the app ships, "" when it can. Its processes
    are the stack sample's; otherwise each one is the sample's process of that name as it is, or runs in a folder
    where app_discovery found an app and builds, starts and takes its port there exactly as the platform drafts it
    (_drafted_process: the production recipe, or a framework's own start when the platform has no recipe, P9) with
    wiring only in its env (_WIRING_VALUE), and every app with a recipe has its process. The scan then sees what
    ships, never a development server, a stand-in or a command that runs somewhere else. Pure."""
    found = sample(stack_id)
    proven = appscan_app.load(found)["processes"] if found is not None else {}
    if found is not None and app["processes"] == proven:
        return ""
    apps = _by_app(candidates)
    drafts = {key: _drafted_process(c) for key, c in apps.items()}
    started = _started(app, drafts, proven)
    for name, process in app["processes"].items():
        if proven.get(name) == process:
            continue
        gap = _draft_gap(process, drafts, started)
        if gap is None:
            return f"process {name} runs in {posixpath.normpath(process['cwd'])}, where app discovery found no app: " \
                "set its cwd to the app's folder"
        if gap:
            return f"process {name} must {gap}"
    return _coverage_gap(app, apps, started)


def _started(app: dict[str, Any], drafts: dict[tuple[str, str], dict[str, Any]],
             proven: dict[str, Any]) -> set[tuple[str, str]]:
    """The apps (_by_app keys) some process starts: one in the app's folder that is exactly its draft, or the stack
    sample's own process there. Pure."""
    return {key for key, want in drafts.items() for n, p in app["processes"].items()
            if posixpath.normpath(p["cwd"]) == key[0] and (proven.get(n) == p or not _process_gap(p, want))}


def _draft_gap(process: dict[str, Any], drafts: dict[tuple[str, str], dict[str, Any]],
               started: set[tuple[str, str]]) -> str | None:
    """How a process differs from the draft of an app in its folder (_process_gap): "" when it is one exactly, None
    when app discovery found no app there; of two apps in one folder, the one no other process starts yet. Pure."""
    here = [key for key in drafts if key[0] == posixpath.normpath(process["cwd"])]
    gaps = {key: _process_gap(process, drafts[key]) for key in here}
    if not here or "" in gaps.values():
        return "" if here else None
    return gaps[next((key for key in here if key not in started), here[0])]


def _coverage_gap(app: dict[str, Any], apps: dict[tuple[str, str], dict[str, Any]], started: set[tuple[str, str]]) -> str:
    """A file no person wrote: an app with a production recipe that no process starts (`started`, production_gap), or
    a primary (the target scanned first) that is not a ui process when the file has one; "" when neither. Pure."""
    missing = [key for key, c in apps.items() if key not in started and _prod_recipe(c, key[0]) is not None]
    if missing:
        (path, target), framework = missing[0], apps[missing[0]].get("framework")
        return f"no process starts the {framework} app {target + ' ' if target else ''}in {path}: add one"
    uis = [n for n, p in app["processes"].items() if p["tier"] == "ui"]
    return f"the primary process (scanned first) must be a ui process: {uis[0]}" if uis and primary(app) not in uis else ""


def _words(commands: dict[str, Any] | None) -> dict[str, list[str]]:
    """A start or build block as each profile's command words (whitespace does not count). Pure."""
    return {k: str(v).split() for k, v in (commands or {}).items() if v}


def _process_gap(process: dict[str, Any], want: dict[str, Any]) -> str:
    """How a process differs from the platform's draft of its app (`want`), "" when it does not: its tier, both
    profiles' start and build (so the development label, development_only, stays the draft's too), its port and
    its env. `ready` and `depends_on` only say when to look, never what runs. Pure."""
    where = f"the app in {want['cwd']}"
    if process["tier"] != want["tier"]:
        return f"be the {want['tier']} tier discovery found in {want['cwd']}"
    if _words(process["start"]) != _words(want["start"]):
        return f"start the way {where} ships: start {json.dumps(want['start'])}"
    if _words(process.get("build")) != _words(want.get("build")):
        return f"build the way {where} ships: build {json.dumps(want.get('build') or {})}"
    if (process.get("port_env"), process.get("port_format")) != (want.get("port_env"), want.get("port_format")):
        return f"take its port the platform's way: port_env {want['port_env']!r}"
    literal = sorted(k for k, v in (process.get("env") or {}).items() if not _WIRING_VALUE.fullmatch(str(v)))
    return f"not set {', '.join(literal)} to a value: env holds only {{url:}}, {{origin:}} or {{port}} wiring" if literal else ""


async def person_authored(provider: Any, thread_id: str, app: dict[str, Any]) -> bool:
    """Whether `app` (the file as it stands) runs what a person wrote: its processes equal those of appscan.json at
    the latest commit the platform did not make (git_ops' commit identity; the agent cannot commit). The platform's
    own routes and anonymous lists (finish_node) leave a person's file theirs. Anything else -- the agent's edit,
    a draft, an earlier run's, no such commit, a git command that fails or a file that does not parse -- is the
    run's (fail closed)."""
    quoted = shlex.quote(PATH)
    shown = await provider.exec_in_sandbox(
        thread_id,
        "export GIT_NO_REPLACE_OBJECTS=1; "
        f"log=$(git log --format='%H %ae' -- {quoted}) || exit 1; "
        f"c=$(printf '%s\\n' \"$log\" | awk -v me={shlex.quote(git_ops.COMMIT_AUTHOR_EMAIL)} '$2 != me {{print $1; exit}}'); "
        f"test -n \"$c\" && git show \"$c:{PATH}\"",
        runs_as="platform",
    )
    theirs = parse(shown.stdout or "")[0] if shown.ok else None
    return theirs is not None and theirs["processes"] == app["processes"]


def development_only(app: dict[str, Any], name: str) -> bool:
    """Whether process `name` has no production start of its own (its prod start is its dev start, with no build):
    its production boot is labelled "development", as a framework with no production server always was (P9). Never
    one another process serves in production (prod_via): that one is the production server."""
    process = app["processes"][name]
    start = process["start"]
    return (not process.get("prod_via") and start.get("dev") == start.get("prod")
            and not (process.get("build") or {}).get("prod"))


def _exports(step: appscan_launch.Step, switches: str) -> str:
    """The step's env, then the platform's switches (`A=B C=D` words), as one `&&` chain of exports."""
    pairs = [f"{k}={shlex.quote(v)}" for k, v in step["env"].items()] + switches.split()
    return " && ".join(f"export {pair}" for pair in pairs)


# The process folder's own virtualenv, when it has one, is the interpreter its packages live in: the sandbox image's
# python3 has no pip, so a Python app's packages are only ever in a venv, and `python3 -m uvicorn` on the image's
# interpreter dies "No module named uvicorn" (run 4c08874d). Activated the way `source .venv/bin/activate` does
# (VIRTUAL_ENV, PATH first); a folder without one is left as it is, so the start file itself never names a venv.
# ponytail: the process folder's .venv only; a venv elsewhere (a monorepo root) stays unactivated.
FOLDER_VENV = '{ [ ! -x .venv/bin/python3 ] || export VIRTUAL_ENV="$PWD/.venv" PATH="$PWD/.venv/bin:$PATH"; }'


def _chain(step: appscan_launch.Step, switches: str, command: str) -> str:
    """`cd <cwd> && <folder venv> && <exports> && <command>`: a failed cd stops it before the command runs anywhere
    else."""
    exports = _exports(step, switches)
    return " && ".join(part for part in (f"cd {shlex.quote(step['cwd'])}", FOLDER_VENV, exports, command) if part)


def build_command(step: appscan_launch.Step, switches: str) -> str | None:
    """What builds the step, run from the repository root (`cd <cwd> && <exports> && <build>`), or None when it has
    no build. Pure."""
    return _chain(step, switches, step["build"]) if step["build"] else None


def boot_command(step: appscan_launch.Step, switches: str) -> str:
    """What starts the step, run from the repository root: the launcher's app mode has loaded the repository's config
    values, then the step's env is exported, then the switches, last; then the start command. Pure. A step with no
    start (prod_via: another process serves it) has nothing to boot: ValueError."""
    if step["start"] is None:
        raise ValueError(f"process {step['name']} starts nothing of its own: {step['via']} serves it")
    return _chain(step, switches, step["start"])


def dev_command(step: appscan_launch.Step, switches: str) -> str:
    """The development boot of the step: its build first when it has one (each in its own subshell, both run from
    the repository root), then its start. Pure."""
    built = build_command(step, switches)
    return f"({built}) && ({boot_command(step, switches)})" if built else boot_command(step, switches)


def config_hold(app: dict[str, Any], have: set[str]) -> list[str]:
    """The config names the app needs at startup that have no value (`have`: the names that do) and take no
    placeholder: what holds the run for a person before anything boots. Pure."""
    return [c["name"] for c in app.get("config") or []
            if c.get("required_at_startup") and not c.get("placeholder_ok") and c["name"] not in have]


def differs_from_sample(app: dict[str, Any], found: dict[str, Any] | None) -> list[str]:
    """How the file's processes and config differ from the stack sample, as unified-diff lines capped at
    AIDW_START_FILE_DIFF_LINES_MAX (then "N more"); ["no sample for this stack"] without one; [] when equal. Pure."""
    if found is None:
        return ["no sample for this stack"]

    def text(doc: dict[str, Any]) -> list[str]:
        """The compared part of a start file, one line per JSON line."""
        return json.dumps({k: doc.get(k) for k in ("processes", "config")}, indent=2, sort_keys=True).splitlines()

    lines = list(difflib.unified_diff(text(found), text(app), "sample", PATH, lineterm=""))
    cap = config.AIDW_START_FILE_DIFF_LINES_MAX
    return lines if len(lines) <= cap else [*lines[:cap], f"{len(lines) - cap} more"]


def managed(workflow: str) -> bool:
    """Whether a workflow file is ratifyr's own (it holds WORKFLOW_MARKER), so a later run may rewrite it. Pure."""
    return any(line.startswith(WORKFLOW_MARKER) for line in workflow.splitlines())


def _images_commit() -> str | None:
    """The ratifyr/images commit ratifyr's appscan package was installed from (its direct_url.json), or None for
    a local editable install."""
    try:
        info = json.loads(importlib.metadata.distribution("ratifyr-appscan").read_text("direct_url.json") or "{}")
    except (importlib.metadata.PackageNotFoundError, ValueError):
        return None
    commit = str((info.get("vcs_info") or {}).get("commit_id") or "")
    return commit if re.fullmatch(r"[0-9a-f]{40}", commit) else None


def _with_secrets(lines: list[str], at: int, names: list[str]) -> None:
    """Passes each of `names` to the step whose `- uses:` line is `lines[at]` from the repository secret of that
    name, in its `env` (added, or extended when the step has one). In place."""
    indent = " " * (len(lines[at]) - len(lines[at].lstrip()) + 2)
    end = next((i for i in range(at + 1, len(lines))
                if lines[i].strip() and len(lines[i]) - len(lines[i].lstrip()) < len(indent)), len(lines))
    env = next((i for i in range(at + 1, end) if lines[i].rstrip() == f"{indent}env:"), None)
    block = [f"{indent}  {n}: ${{{{ secrets.{n} }}}}\n" for n in names]
    if env is None:
        lines[at + 1:at + 1] = [f"{indent}env:\n", *block]
    else:
        lines[env + 1:env + 1] = block


def render_workflow(stack_id: str | None, app: dict[str, Any], branch: str, allowed: set[str]) -> str | None:
    """The repository's CI workflow: samples/<stack>/ci.yml with its push branch set to `branch` (the default
    branch), its scanner actions and images pinned to the ones ratifyr itself runs (_pinned), and each config name
    the app needs at startup passed to the appscan step from the repository secret of that name (_secret_names; a
    missing secret stops the launch naming it), every other such name that takes no placeholder named in a comment
    above the step for a person to add by hand. Without a sample that has an appscan step, the code-only workflow
    (CODE_WORKFLOW), pinned the same way; None when the templates hold neither. Pure but for reading the templates."""
    lines = _sample_workflow(stack_id)
    at = next((i for i, line in enumerate(lines or []) if _APPSCAN_STEP.match(line)), None)
    if stack_id is None or lines is None or at is None:
        try:
            return _pinned(template_loader.load_template(CODE_WORKFLOW), branch)
        except OSError:
            return None
    names, left = _secret_names(app, stack_id, allowed)
    if names:
        _with_secrets(lines, at, names)
    if left:  # each name JSON-quoted: an agent-written name holding a line break must not end the comment
        indent = lines[at][:len(lines[at]) - len(lines[at].lstrip())]
        lines.insert(at, f"{indent}# Not passed from repository secrets (no person set them in ratifyr): "
                         f"{', '.join(json.dumps(n) for n in left)}. Add each to this step's env by hand.\n")
    return _pinned("".join(lines), branch)


def _sample_workflow(stack_id: str | None) -> list[str] | None:
    """samples/<stack>/ci.yml's lines, or None for no stack, a malformed id or a stack without one. Pure but for reading
    the sample."""
    if not stack_id or not re.fullmatch(r"[a-z0-9-]+", stack_id):
        return None
    try:
        return template_loader.load_template(f"samples/{stack_id}/ci.yml").splitlines(keepends=True)
    except OSError:
        return None


def launches_app(workflow: str | None) -> bool:
    """Whether a workflow launches and scans the running app (it has an appscan step), so the app's badges are
    its to write. Pure."""
    return bool(workflow and _APPSCAN_STEP.search(workflow))


def _secret_names(app: dict[str, Any], stack_id: str, allowed: set[str]) -> tuple[list[str], list[str]]:
    """(the config names the app needs at startup that the workflow passes from repository secrets, the rest that
    take no placeholder: appscan's launch fills a placeholder_ok one itself). A name passes only when a person set
    it in ratifyr (`allowed`) or the stack sample's own config lists it, and never one only the platform sets: the
    file's config is agent-written, and a name it chose must not hand any repository secret to the app CI builds.
    Pure but for reading the sample."""
    needed = [c for c in app.get("config") or [] if c.get("required_at_startup")]
    trusted = allowed | {c.get("name") for c in (sample(stack_id) or {}).get("config") or []}
    names = [c["name"] for c in needed if c["name"] in trusted and _SECRET_NAME.fullmatch(c["name"])
             and not _platform_owned(c["name"])]
    return names, [c["name"] for c in needed if c["name"] not in names and not c.get("placeholder_ok")]


def _pinned(text: str, branch: str) -> str:
    """A rendered workflow with `branch` for the sample's push branch, and the scanner actions and images ratifyr
    itself runs: the images commit its appscan package came from (_images_commit) and scan_box's published images.
    Pure but for reading the installed package's metadata."""
    text = text.replace("branches: [main]", f"branches: [{json.dumps(branch)}]")
    commit = _images_commit()
    if commit:
        text = _ACTION_PIN.sub(rf"\1@{commit}", text)
    for key, image in (("CODESCAN_IMAGE", scan_box.DEFAULT_SCAN_IMAGE), ("APPSCAN_IMAGE", scan_box.DEFAULT_APP_SCAN_IMAGE)):
        text = re.sub(rf"(?m)^(\s*{key}:).*$", rf"\g<1> {image}", text)
    return text


def with_routes(app: dict[str, Any], routes: list[dict[str, Any]], anonymous: list[str]) -> dict[str, Any]:
    """The file with its `routes` and `anonymous` lists replaced; processes and config untouched. Pure."""
    return {**app, "routes": routes, "anonymous": anonymous}


def with_platform_config(app: dict[str, Any], names: list[str]) -> dict[str, Any]:
    """The file with each of `names` (what the platform's sign-in setup gave the run's boot) in its config as needed
    at startup, placeholder_ok: CI boots without that setup, and appscan's launch fills such a name with a
    placeholder when the environment has none. A name the config already lists as needed at startup gains
    placeholder_ok in place (the agent listing it does not give CI a value: the platform supplied it); one its own
    wiring supplies (env_names), a reserved or harness name and an invalid one are left out. Pure."""
    supplied = {n for n in names if config_names.ENV_NAME_RE.fullmatch(n) and not config_names.is_reserved_env_name(n)
                and not config_names.is_platform_harness_env(n)} - set(env_names(app))
    config = [{**c, "placeholder_ok": True} if c["name"] in supplied and c.get("required_at_startup")
              and not c.get("placeholder_ok") else c for c in app.get("config") or []]
    have = {c["name"] for c in config}
    added = [{"name": n, "required_at_startup": True, "placeholder_ok": True} for n in sorted(supplied - have)]
    return {**app, "config": [*config, *added]} if added or config != (app.get("config") or []) else app


def dumps(app: dict[str, Any]) -> str:
    """The file's text as the platform writes it."""
    return json.dumps(app, indent=2) + "\n"


async def save(provider: Any, thread_id: str, app: dict[str, Any]) -> None:
    """The platform writes the (checked) file; the caller commits it."""
    await repo_files.write_repo_file(provider, thread_id, PATH, dumps(appscan_app.load(app)))


async def write(provider: Any, thread_id: str, app: dict[str, Any], message: str) -> None:
    """The platform writes the (checked) file and commits it alone with `message`."""
    await save(provider, thread_id, app)
    await git_ops.commit_paths(provider, thread_id, [PATH], message)


# ---- self-check ----
def _demo_pair() -> dict[str, Any]:
    """The drafted start file of a Next.js web app and an ASP.NET API (and a duplicate marker record)."""
    pair = [{"name": "web", "path": "apps/web", "likely_class": "web", "runtime": "node", "framework": "next",
             "start_command": "npm run dev"},
            {"name": "web", "path": "apps/web", "likely_class": "web", "start_command": "npm run dev"},  # a second marker
            {"name": "Api", "path": "apps/api", "likely_class": "api", "runtime": "dotnet", "framework": "aspnet",
             "source": "apps/api/Api.csproj", "start_command": "dotnet run"}]
    app = draft(pair, ["API_BASE_URL"])
    assert app is not None and sorted(app["processes"]) == ["api", "web"], app
    return app


def _demo_lone() -> dict[str, Any]:
    """The drafted start file of a lone Flask API."""
    lone = draft([{"path": "apps/api", "likely_class": "api", "runtime": "python", "framework": "flask",
                   "app_target": "app:app", "start_command": "flask run"}], ["API_URL"])
    assert lone is not None and list(lone["processes"]) == ["api"], lone
    return lone


def _demo_drafts() -> None:
    """parse; draft: a Next + ASP.NET pair, a lone Flask app, a static SPA, nothing startable, a stack sample."""
    from unittest.mock import patch

    assert parse("{")[0] is None and "not JSON" in parse("{")[1]
    cyclic = appscan_app._example()
    cyclic["processes"]["api"]["depends_on"] = ["web"]
    got, why = parse(json.dumps(cyclic))
    assert got is None and "cycle" in why, why

    app = _demo_pair()
    web, api = app["processes"]["web"], app["processes"]["api"]
    assert web["env"] == {"API_BASE_URL": "{url:api}"} and web["depends_on"] == ["api"] and web["primary"], web
    assert web["start"] == {"dev": "npm run dev", "prod": "npx next start -p {port}"} and web["port_env"] == "PORT", web
    assert api["env"] == {"WEB_ORIGIN": "{origin:web}"} and api["port_format"] == "http://127.0.0.1:{port}", api
    assert api["build"] == {"prod": "dotnet publish Api.csproj -c Release -o {out}"}, api
    assert api["start"]["prod"] == "cd {out} && dotnet Api.dll" and api["cwd"] == "apps/api", api
    lone = _demo_lone()
    assert lone["processes"]["api"]["start"]["prod"] == "python3 -m gunicorn -b 127.0.0.1:{port} app:app", lone
    assert lone["processes"]["api"]["primary"] and "env" not in lone["processes"]["api"], "no ui: nothing to wire"
    spa = draft([{"path": ".", "likely_class": "web", "framework": "angular", "start_command": "npm start"}], [])
    assert spa is not None and development_only(spa, "web") and not development_only(app, "web"), spa
    assert draft([{"path": "lib", "likely_class": "library"}], []) is None, "nothing startable"
    with patch.object(template_loader, "load_template", lambda rel: json.dumps(appscan_app._example())):
        assert draft([], [], "nextjs-dotnet") == appscan_app._example() == sample("nextjs-dotnet"), "a sample wins"
    assert sample("../etc") is None and sample(None) is None


def _demo_commands() -> None:
    """steps' ordering and placeholders; the commands' export order and quoting; primary; env_names."""
    app, lone = _demo_pair(), _demo_lone()
    api_step, web_step = steps(app, "prod", {"api": 5101, "web": 5102}, "/o")
    assert web_step["env"] == {"API_BASE_URL": "http://127.0.0.1:5101", "PORT": "5102"}, web_step
    assert api_step["env"]["WEB_ORIGIN"] == "http://localhost:5102", "{origin:} is the browser's localhost"
    sneaky = appscan_launch.Step(**{**api_step, "env": {"ASPNETCORE_ENVIRONMENT": "Development", "X": "a;b c"}})
    boot = boot_command(sneaky, "ASPNETCORE_ENVIRONMENT=Production")
    assert boot == (f"cd apps/api && {FOLDER_VENV} && export ASPNETCORE_ENVIRONMENT=Development && export X='a;b c' && "
                    "export ASPNETCORE_ENVIRONMENT=Production && cd /o/api && dotnet Api.dll"), boot
    assert shlex.split(boot).count("X=a;b c") == 1, "a value holding ; stays one argument"
    assert build_command(api_step, "") == f"cd apps/api && {FOLDER_VENV} && export WEB_ORIGIN=http://localhost:5102 && export " \
        "ASPNETCORE_URLS=http://127.0.0.1:5101 && dotnet publish Api.csproj -c Release -o /o/api"
    assert build_command(steps(lone, "prod", {"api": 1}, "/o")[0], "") is None, "no build"
    dev = steps(app, "dev", {"api": 5101, "web": 5102}, "/o")
    assert [s["start"] for s in dev] == ["dotnet run", "npm run dev"] and dev[0]["build"] is None
    assert dev_command(dev[1], "") == boot_command(dev[1], "") and dev_command(api_step, "X=1").startswith("(cd apps/api && ")
    assert dev_command(api_step, "X=1").count(") && (cd apps/api && ") == 1, "build, then start, each from the root"
    assert primary(app) == "web" and primary(lone) == "api"
    assert env_names(app) == ["API_BASE_URL", "ASPNETCORE_URLS", "PORT", "WEB_ORIGIN"], env_names(app)
    literal = {"processes": {"api": {**lone["processes"]["api"], "env": {"DB": "", "MODE": "x", "SELF": "{url:api}"}}}}
    assert env_names(literal) == ["PORT", "SELF"], "a literal or empty value supplies nothing: the hold still asks"
    assert primary({"processes": {"a": {"tier": "api"}, "b": {"tier": "ui"}}}) == "b", "no mark: the first ui"



def _demo_documents() -> None:
    """config_hold; the sample diff and its cap; with_routes; read through a fake sandbox."""
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import patch

    app = _demo_pair()
    held = {"config": [{"name": "Db", "required_at_startup": True}, {"name": "Id", "required_at_startup": True, "placeholder_ok": True},
                       {"name": "Opt"}, {"name": "Set", "required_at_startup": True}]}
    assert config_hold(held, {"Set"}) == ["Db"]

    assert differs_from_sample(app, None) == ["no sample for this stack"] and differs_from_sample(app, app) == []
    big = {**app, "config": [{"name": f"N{i}"} for i in range(30)]}
    with patch.object(config, "AIDW_START_FILE_DIFF_LINES_MAX", 40):
        lines = differs_from_sample(big, app)
    assert len(lines) == 41 and re.fullmatch(r"\d+ more", lines[-1]), lines[-3:]
    routed = with_routes(app, [{"path": "/", "access": "public"}], ["/"])
    assert routed["processes"] == app["processes"] and routed["config"] == app["config"] and routed["anonymous"] == ["/"]
    assert dumps(routed).endswith("}\n") and json.loads(dumps(routed)) == routed

    class _Box:
        """A sandbox whose `cat` prints `text` (fails when None)."""
        def __init__(self, text: str | None) -> None:
            self.text = text

        async def exec_in_sandbox(self, _thread: str, _cmd: str, **_kw: Any) -> Any:
            ok = self.text is not None
            return SimpleNamespace(ok=ok, stdout=self.text or "", stderr="" if ok else "cat: appscan.json: No such file or directory",
                                   returncode=0 if ok else 1)

    assert asyncio.run(read(_Box(None), "t")) == (None, "absent")
    assert asyncio.run(read(_Box(dumps(app)), "t")) == (app, "")
    assert asyncio.run(read(_Box('{"processes": {}}'), "t"))[0] is None
    for name in ("NODE_ENV", "FLASK_DEBUG", "AzureAd__ClientSecret", "NODE_OPTIONS", "E2E_USER", "npm_config_userconfig"):
        env = {**app["processes"]["web"].get("env", {}), name: "x"}
        bad = {**app, "processes": {**app["processes"], "web": {**app["processes"]["web"], "env": env}}}
        got, why = parse(dumps(bad))
        assert got is None and f"only the platform sets {name}" in why, (name, why)
    assert parse(dumps(app))[0] == app, "PORT, ASPNETCORE_URLS and WEB_ORIGIN are the wiring"
    _demo_production_gap(app)


def _demo_production_gap(app: dict[str, Any]) -> None:
    """production_gap: the draft's own commands pass; a dev server, a changed build, a stand-in folder, a missing
    app refused; the stack sample passes as it is. Root-relative dev commands run from the app's folder."""
    from unittest.mock import patch

    def web(start: str, build: str | None = "npm run build", cwd: str = "apps/web") -> dict[str, Any]:
        """A one-process file whose web process starts with `start` in production."""
        process = {"cwd": cwd, "tier": "ui", "start": {"dev": "npm run dev", "prod": start}, "port_env": "PORT"}
        return {"processes": {"web": {**process, **({"build": {"prod": build}} if build else {})}}}
    next_web = [{"path": "apps/web/", "likely_class": "web", "framework": "next", "start_command": "npm run dev"}]
    assert "web must start the way the app in apps/web ships: start" in production_gap(web("npm run dev", None), next_web), \
        "a dev server for production: refused"
    assert "must start the way" in production_gap(web("npm run dev -- -p {port}"), next_web), "any other start too"
    assert "must build the way" in production_gap(web("npx  next start -p {port}", None), next_web), "no build"
    assert "must build the way" in production_gap(web("npx next start -p {port}", "sh -c 'cd ..'"), next_web)
    assert production_gap(web("npx next start -p {port}"), next_web) == "", "the platform's recipe"
    wired = web("npx next start -p {port}")
    wired["processes"]["web"]["env"] = {"API": "{url:api}/v1", "npm_config_script_shell": "/bin/x"}
    assert "must not set npm_config_script_shell to a value" in production_gap(wired, next_web), "values never go in the file"
    for value in ("{port}/x", "{origin:web}/x", "{url:api}x"):
        wired["processes"]["web"]["env"] = {"API": value}
        assert "must not set API to a value" in production_gap(wired, next_web), f"a path follows a URL only: {value}"
    wired["processes"]["web"].update(env={"API": "{url:api}/v1"}, port_env="npm_config_userconfig")
    assert "must take its port the platform's way" in production_gap(wired, next_web)
    spa = [{**next_web[0], "framework": "angular"}]
    assert production_gap(web("npm run dev", None), spa) == "", "no recipe: the app's own start (P9)"
    assert "must start the way" in production_gap(web("sh -c 'cd ../api && dotnet run'", None), spa), "nor any other"
    for escape in ("cd apps/web && npm run dev", "npm --prefix apps/web run dev", "dotnet run --project apps/api"):
        assert "runs in ., where app discovery found no app" in production_gap(web(escape, None, cwd="."), next_web), escape
    pair = [*next_web, {"path": "apps/api", "framework": "aspnet", "source": "apps/api/Api.csproj", "runtime": "dotnet",
                        "likely_class": "api", "start_command": "dotnet run"}]
    assert production_gap(app, pair) == "", "the draft passes its own check; cd {out} is the production start's own"
    lone_web = {"processes": {"web": app["processes"]["web"]}}
    assert production_gap(lone_web, pair) == "no process starts the aspnet app in apps/api: add one"
    # Two sibling packages imported from one folder (app_discovery._python_module): one process each, none skipped.
    twins = [{"path": ".", "likely_class": "api", "runtime": "python", "framework": "fastapi", "app_target": f"svc_{s}.main:app",
              "start_command": f"python3 -m uvicorn svc_{s}.main:app --host 0.0.0.0 --port $PORT"} for s in "ab"]
    both = draft(twins, [])
    assert both is not None and [p["start"]["dev"].split()[3] for p in both["processes"].values()] == \
        ["svc_a.main:app", "svc_b.main:app"], both
    assert production_gap(both, twins) == "", "each app's own draft"
    one = both["processes"]["api-1"]
    missing = "no process starts the fastapi app svc_b.main:app in .: add one"
    assert production_gap({"processes": {"api-1": one}}, twins) == missing, "the second app is not skipped"
    assert production_gap({"processes": {"api-1": one, "api-2": one}}, twins) == missing, "nor started twice as the first"
    reload = {**one, "start": {**one["start"], "prod": "python3 -m uvicorn svc_b.main:app --reload"}}
    gap = production_gap({"processes": {"api-1": one, "api-2": reload}}, twins)
    assert gap.startswith("process api-2 must start the way") and "svc_b.main:app --host 127.0.0.1" in gap, gap
    api_first = {"processes": {k: {**v, "primary": k == "api"} for k, v in app["processes"].items()}}
    assert production_gap(api_first, pair) == "the primary process (scanned first) must be a ui process: web", api_first
    as_api = {"processes": {**app["processes"], "web": {**app["processes"]["web"], "tier": "api"}}}
    assert "web must be the ui tier discovery found in apps/web" in production_gap(as_api, pair), "tier is discovery's"
    dev_swap = {"processes": {**app["processes"], "web": {**app["processes"]["web"], "start": {
        "dev": "npx next start -p {port}", "prod": "npx next start -p {port}"}}}}
    assert "web must start the way the app in apps/web ships" in production_gap(dev_swap, pair), "both profiles"
    with patch.object(template_loader, "load_template", lambda rel: json.dumps(appscan_app._example())):
        assert production_gap(appscan_app._example(), [], "nextjs-dotnet") == "", "the stack's proven sample"
        assert production_gap(appscan_app._example(), []) != "", "only for that stack"
        edited = appscan_app._example()
        first = next(iter(edited["processes"]))
        edited["processes"][first] = {**edited["processes"][first], "cwd": "elsewhere"}
        assert production_gap(edited, [], "nextjs-dotnet") == f"process {first} runs in elsewhere, where app discovery " \
            "found no app: set its cwd to the app's folder", "a changed process is checked; the sample's others pass"
    web_p = {k: v for k, v in app["processes"]["web"].items() if k != "build"}
    served = {**app, "processes": {**app["processes"], "web": {**web_p, "start": {"dev": web_p["start"]["dev"]},
                                                                "prod_via": "api"}}}
    assert not development_only(served, "web"), "the API is its production server"
    try:
        boot_command(steps(served, "prod", {"api": 1, "web": 2}, "/o")[1], "")
        raise AssertionError("a served step has no boot command")
    except ValueError as exc:
        assert "api serves it" in str(exc), exc
    with patch.object(template_loader, "load_template", lambda rel: json.dumps(served)):
        assert production_gap(served, [], "angular-dotnet") == "", "a sample's prod_via passes as it is"
    assert "web must start the way the app in apps/web ships" in production_gap(served, pair), \
        "a file no person wrote takes prod_via only from its stack's sample"
    rooted = draft([{"path": "apps/web", "likely_class": "web", "start_command": "npm --prefix apps/web run dev"},
                    {"path": "apps/api", "likely_class": "api", "runtime": "dotnet", "framework": "aspnet",
                     "source": "apps/api/src/Api.csproj", "start_command": "cd apps/api && dotnet run"}], [])
    assert rooted is not None, "two startable apps"
    assert rooted["processes"]["web"]["cwd"] == "apps/web" and rooted["processes"]["web"]["start"] == \
        {"dev": "cd ../.. && npm --prefix apps/web run dev", "prod": "cd ../.. && npm --prefix apps/web run dev"}, rooted
    assert rooted["processes"]["api"]["start"]["dev"] == "dotnet run", "its own cd dropped: it runs there already"
    assert rooted["processes"]["api"]["build"] == {"prod": "dotnet publish src/Api.csproj -c Release -o {out}"}, rooted


def _demo_person_authored() -> None:
    """person_authored against a real repository: a person's processes stay theirs through the platform's routes
    commit; the platform's or the agent's process change, a file no person committed, a failing git: the run's."""
    import asyncio
    import tempfile

    from .fixer_guard import _demo_local_sh

    shell = git_ops._demo_shell_provider(_demo_local_sh())

    class _Repo(shell):  # type: ignore[valid-type,misc]
        """A sandbox whose platform exec runs in a local directory through a real sh."""
        async def exec_in_sandbox(self, thread_id: str, cmd: str, **kw: Any) -> Any:
            """Runs cmd; every person_authored exec is the platform's."""
            assert kw.get("runs_as") == "platform", kw
            return await super().exec_in_sandbox(thread_id, cmd, **kw)

    with tempfile.TemporaryDirectory() as root:
        box, theirs = _Repo(root), _demo_lone()

        def run(cmd: str) -> None:
            """Runs cmd in the repository; asserts it succeeded."""
            result = asyncio.run(box.exec_in_sandbox("t", cmd, runs_as="platform"))
            assert result.ok, (cmd, result.stderr)

        def commit(app: dict[str, Any], email: str) -> None:
            """Writes `app` as appscan.json and commits it as `email`."""
            with open(f"{root}/{PATH}", "w", encoding="utf-8", newline="\n") as handle:
                handle.write(dumps(app))
            run(f"git add {PATH} && git -c user.name=x -c user.email={email} commit -qm c")

        run("git init -q")
        assert not asyncio.run(person_authored(box, "t", theirs)), "no commit at all: the run's"
        drafted = {**theirs, "config": [{"name": "Db"}]}
        commit(drafted, git_ops.COMMIT_AUTHOR_EMAIL)
        assert not asyncio.run(person_authored(box, "t", drafted)), "only the platform ever committed it"
        commit(theirs, "someone@example.com")
        routed = with_routes(theirs, [{"path": "/", "access": "anonymous"}], ["/"])
        commit(routed, git_ops.COMMIT_AUTHOR_EMAIL)
        assert asyncio.run(person_authored(box, "t", routed)), "the platform's routes leave a person's file theirs"
        moved = {**routed, "processes": {"api": {**routed["processes"]["api"], "start": {"prod": "flask run"}}}}
        assert not asyncio.run(person_authored(box, "t", moved)), "the agent's change in the tree: the run's"
        commit(moved, git_ops.COMMIT_AUTHOR_EMAIL)
        assert not asyncio.run(person_authored(box, "t", moved)), "the platform's commit of it: the run's too"
        run("rm -rf .git")
        assert not asyncio.run(person_authored(box, "t", theirs)), "git fails: the run's"


def _demo_workflow() -> None:
    """render_workflow over the stacks' nextjs-dotnet sample: its marker, the default branch, every action pinned
    to a commit, the images ratifyr runs, and secrets only for the config names the app needs at startup; no
    sample, no workflow; managed tells ratifyr's file from a person's."""
    from unittest.mock import patch

    app = {**_demo_pair(), "config": [{"name": "Db__Conn", "required_at_startup": True}, {"name": "Optional"},
                                       {"name": "GITHUB_TOKEN", "required_at_startup": True},
                                       {"name": "DEPLOY_KEY", "required_at_startup": True},
                                       {"name": "X\n    - run: echo injected", "required_at_startup": True}]}
    with patch(f"{__name__}._images_commit", lambda: "c" * 40):
        text = render_workflow("nextjs-dotnet", app, "trunk", {"Db__Conn", "GITHUB_TOKEN"})
    assert text is not None and managed(text) and not managed("name: ci\non: push\n"), "ratifyr's file only"
    assert "branches: [\"trunk\"]" in text and "branches: [main]" not in text, "the default branch"
    uses = [line.split("uses:", 1)[1].strip() for line in text.splitlines() if "uses:" in line]
    assert uses and all(re.fullmatch(r"\S+@[0-9a-f]{40}( #.*)?", u) for u in uses), uses
    assert f"ratifyr/images/appscan@{'c' * 40}" in text and f"ratifyr/images/codescan@{'c' * 40}" in text, "re-pinned"
    assert f"CODESCAN_IMAGE: {scan_box.DEFAULT_SCAN_IMAGE}" in text and f"APPSCAN_IMAGE: {scan_box.DEFAULT_APP_SCAN_IMAGE}" in text
    secrets = set(re.findall(r"\$\{\{ secrets\.(\w+) \}\}", text))
    assert secrets == {"Db__Conn"}, "only names a person set that the app needs at startup, never GITHUB_ ones"
    assert ('# Not passed from repository secrets (no person set them in ratifyr): "GITHUB_TOKEN", "DEPLOY_KEY", '
            '"X\\n    - run: echo injected". ') in text, "a name the agent chose reaches no secret: it is named for a person"
    assert "\n    - run: echo injected" not in text, "a line break in an agent-written name stays inside the comment"
    assert "        env:\n          Db__Conn: ${{ secrets.Db__Conn }}\n" in text, "on the appscan step"
    import yaml  # noqa: PLC0415 -- the self-check's own parse of the rendered file
    steps = yaml.safe_load(text)["jobs"]["scan"]["steps"]
    step = next(st for st in steps if str(st.get("uses", "")).startswith("ratifyr/images/appscan@"))
    assert step["env"] == {"Db__Conn": "${{ secrets.Db__Conn }}"} and step["id"] == "app", step
    assert not any("echo injected" in str(st.get("run", "")) for st in steps), "no step injected"
    _demo_code_workflow(app, text)


def _demo_code_workflow(app: dict[str, Any], sampled: str) -> None:
    """render_workflow without a sample: the stacks' code-only workflow, pinned the same way and passing no secret;
    nothing when the templates lack it too. launches_app tells it from the sample's (`sampled`)."""
    from unittest.mock import patch

    assert launches_app(sampled) and not launches_app(None) and not launches_app("name: ci\non: push\n")
    with patch(f"{__name__}._images_commit", lambda: "c" * 40):
        code = render_workflow(None, app, "trunk", {"Db__Conn"})
    assert code is not None and managed(code) and not launches_app(code) and "secrets." not in code, code
    assert "branches: [\"trunk\"]" in code and f"ratifyr/images/codescan@{'c' * 40}" in code, "branch and pins"
    assert f"CODESCAN_IMAGE: {scan_box.DEFAULT_SCAN_IMAGE}" in code and "APPSCAN_IMAGE" not in code
    assert render_workflow("no-such-stack", app, "main", set()) == render_workflow(None, app, "main", set())

    def _missing(rel: str) -> str:
        raise OSError(rel)
    with patch.object(template_loader, "load_template", _missing):
        assert render_workflow(None, app, "main", set()) is None, "no template, no workflow"


def _demo_platform_config() -> None:
    """with_platform_config: the sign-in names go in as placeholder_ok, once; a listed one needed at startup gains
    placeholder_ok in place, a listed optional one stays as written; wired, reserved, harness and invalid names
    stay out; the result is a valid start file that holds nothing for a person."""
    app = {**_demo_pair(), "config": [{"name": "Db__Conn", "required_at_startup": True},
                                      {"name": "AzureAd__Instance", "required_at_startup": True},
                                      {"name": "AzureAd__Audience"}]}
    wired = next(iter(env_names(app)))
    out = with_platform_config(app, ["AzureAd__ClientId", "AUTH_SECRET", "AUTH_SECRET", "AzureAd__Instance",
                                     "AzureAd__Audience", wired, "SSL_CERT_FILE", "E2E_IDP_URL", "PORT", "bad name"])
    assert out["config"] == [{"name": "Db__Conn", "required_at_startup": True},
                             {"name": "AzureAd__Instance", "required_at_startup": True, "placeholder_ok": True},
                             {"name": "AzureAd__Audience"},
                             {"name": "AUTH_SECRET", "required_at_startup": True, "placeholder_ok": True},
                             {"name": "AzureAd__ClientId", "required_at_startup": True, "placeholder_ok": True}], out["config"]
    assert appscan_app.load(out) and config_hold(out, set()) == ["Db__Conn"], "placeholders hold nothing"
    text = render_workflow("angular-dotnet", out, "main", set())
    assert text and "AzureAd__Instance" not in text, "a listed sign-in name is neither hand-added nor passed"
    assert with_platform_config(out, ["AUTH_SECRET"]) is out and with_platform_config(app, []) is app, "unchanged"
    held = {**app, "config": [{"name": "AUTH_SECRET", "required_at_startup": True, "placeholder_ok": True}]}
    text = render_workflow("nextjs-dotnet", held, "main", set())
    assert text and "# Not passed" not in text, "a placeholder_ok name needs no hand-added secret"


def _demo() -> None:
    """Self-check: the drafts, the commands, the documents, the workflow."""
    _demo_drafts()
    _demo_commands()
    _demo_documents()
    _demo_person_authored()
    _demo_workflow()
    _demo_platform_config()
    assert PATH in git_ops._AUTHORED_NAMES, "commit_all must never ignore the start file a stage wrote"  # noqa: SLF001
    print("start_file self-check: ok")


if __name__ == "__main__":
    _demo()
