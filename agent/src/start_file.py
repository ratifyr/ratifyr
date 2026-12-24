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
import json
import posixpath
import re
import shlex
from typing import Any

from appscan import app as appscan_app
from appscan import launch as appscan_launch

from . import config, config_names, git_ops, repo_files, template_loader

PATH = "appscan.json"
SCHEMA_URL = "https://raw.githubusercontent.com/ratifyr/images/main/appscan/src/appscan/schema/app-1.json"
_API_CLASSES = ("api", "service", "azure_function")
# Words every service in a monorepo shares: they say nothing about which service an env name asks for.
_NOISE_WORDS = {"apps", "app", "api", "src", "srv", "service", "services", "server", "backend", "web"}
# Harness names a process may still set: they are the wiring itself (its port, the CORS origin it allows).
_WIRING_NAMES = frozenset({"PORT", "ASPNETCORE_URLS", "WEB_ORIGIN"})
# appscan's placeholders: a value naming one is the platform's wiring, never a setting a person supplies.
_PLACEHOLDER = re.compile(r"\{(?:url:[^}]+|origin:[^}]+|port|out)\}")
# A production command that leaves the process's folder: a cd anywhere but {out}, or the --prefix / --project
# switches app_discovery itself reads as "runs from elsewhere" (_drafted_process). The folder is the cwd's to say.
_LEAVES_FOLDER = re.compile(r"(?:^|&&|;|\|\|)\s*cd\s+(?!\{out\}(?:\s|$))|--prefix\b|--project\b")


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


def _startable(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The candidates with a start command, one per directory (one Next app yields two marker records)."""
    seen: set[str] = set()
    found = []
    for candidate in candidates:
        path = str(candidate.get("path") or ".")
        if str(candidate.get("start_command") or "").strip() and path not in seen:
            seen.add(path)
            found.append(candidate)
    return found


def _prod_recipe(candidate: dict[str, Any], cwd: str) -> dict[str, Any] | None:
    """How a candidate builds and starts the way it ships, run from `cwd`, with appscan's placeholders; None for a
    framework with no production server here (static SPAs, Express, Django, ...: the process keeps its development
    start for production too, labelled "development" at boot, P9). The recipes prod_boot holds today, moved."""
    framework = candidate.get("framework")
    target = candidate.get("app_target")
    if framework == "aspnet":
        source = str(candidate.get("source") or "")
        name = source.rsplit("/", 1)[-1]
        project = (source if cwd == "." else name) if source.endswith(".csproj") else "."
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


def _drafted_process(candidate: dict[str, Any], name: str) -> dict[str, Any]:
    """One candidate as a start-file process: its dev command from app_discovery, its production recipe, its port
    variable (ASPNETCORE_URLS for .NET, PORT otherwise: the rule the development boot always used)."""
    command = str(candidate.get("start_command") or "").strip()
    path = str(candidate.get("path") or ".") or "."
    root_relative = command.startswith("cd ") or "--project" in command or "--prefix" in command
    cwd = "." if root_relative else path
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
    processes = {name: _drafted_process(c, name) for name, c in zip(names, startable)}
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


def production_gap(app: dict[str, Any], candidates: list[dict[str, Any]]) -> str:
    """Why a file this run wrote cannot boot the way the app ships, "" when it can: a production build or start that
    leaves its process's folder (_LEAVES_FOLDER), or a process in a folder where app_discovery found a framework the
    platform knows how to ship (_prod_recipe) that does not start the platform's way, or skips its build. The scan
    then sees what ships, never a development server. A framework with no recipe keeps its own commands (P9). Pure."""
    for name, process in app["processes"].items():
        start, build = process["start"]["prod"], (process.get("build") or {}).get("prod") or ""
        if _LEAVES_FOLDER.search(start) or _LEAVES_FOLDER.search(build):
            return f"process {name}'s production build or start leaves its folder (cd, --prefix, --project): set its cwd instead"
        cwd = posixpath.normpath(process["cwd"])
        found = next(((c, r) for c in candidates if posixpath.normpath(str(c.get("path") or ".")) == cwd
                      and (r := _prod_recipe(c, cwd)) is not None), None)
        if found is None:
            continue
        candidate, recipe = found
        if start.split() != recipe["start"].split():
            return (f"process {name} must start the way the {candidate.get('framework')} app in {cwd} ships: "
                    f"start.prod {recipe['start']!r}")
        if recipe["build"] and not build.strip():
            return f"process {name} must build before it starts: build.prod (for example {recipe['build']!r})"
    return ""


async def changed_since(provider: Any, thread_id: str, base: str | None) -> bool:
    """Whether appscan.json differs from commit `base` (the run's baseline): True when it is new or changed, and when
    `base` is unknown or unreadable (fail closed). A file a person committed before the run is theirs."""
    if not base:
        return True
    shown = await provider.exec_in_sandbox(
        thread_id, f"GIT_NO_REPLACE_OBJECTS=1 git show {shlex.quote(f'{base}:{PATH}')}", runs_as="platform",
    )
    if not shown.ok:
        return True
    return await repo_files.read_repo_file(provider, thread_id, PATH) != (shown.stdout or "")


def development_only(app: dict[str, Any], name: str) -> bool:
    """Whether process `name` has no production start of its own (its prod start is its dev start, with no build):
    its production boot is labelled "development", as a framework with no production server always was (P9)."""
    process = app["processes"][name]
    start = process["start"]
    return start.get("dev") == start["prod"] and not (process.get("build") or {}).get("prod")


def _exports(step: appscan_launch.Step, switches: str) -> str:
    """The step's env, then the platform's switches (`A=B C=D` words), as one `&&` chain of exports."""
    pairs = [f"{k}={shlex.quote(v)}" for k, v in step["env"].items()] + switches.split()
    return " && ".join(f"export {pair}" for pair in pairs)


def _chain(step: appscan_launch.Step, switches: str, command: str) -> str:
    """`cd <cwd> && <exports> && <command>`: a failed cd stops it before the command runs anywhere else."""
    exports = _exports(step, switches)
    return " && ".join(part for part in (f"cd {shlex.quote(step['cwd'])}", exports, command) if part)


def build_command(step: appscan_launch.Step, switches: str) -> str | None:
    """What builds the step, run from the repository root (`cd <cwd> && <exports> && <build>`), or None when it has
    no build. Pure."""
    return _chain(step, switches, step["build"]) if step["build"] else None


def boot_command(step: appscan_launch.Step, switches: str) -> str:
    """What starts the step, run from the repository root: the launcher's app mode has loaded the repository's config
    values, then the step's env is exported, then the switches, last; then the start command. Pure."""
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


def with_routes(app: dict[str, Any], routes: list[dict[str, Any]], anonymous: list[str]) -> dict[str, Any]:
    """The file with its `routes` and `anonymous` lists replaced; processes and config untouched. Pure."""
    return {**app, "routes": routes, "anonymous": anonymous}


def dumps(app: dict[str, Any]) -> str:
    """The file's text as the platform writes it."""
    return json.dumps(app, indent=2) + "\n"


async def write(provider: Any, thread_id: str, app: dict[str, Any], message: str) -> None:
    """The platform writes the (checked) file and commits it alone with `message`."""
    await repo_files.write_repo_file(provider, thread_id, PATH, dumps(appscan_app.load(app)))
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
    assert boot == ("cd apps/api && export ASPNETCORE_ENVIRONMENT=Development && export X='a;b c' && "
                    "export ASPNETCORE_ENVIRONMENT=Production && cd /o/api && dotnet Api.dll"), boot
    assert shlex.split(boot).count("X=a;b c") == 1, "a value holding ; stays one argument"
    assert build_command(api_step, "") == "cd apps/api && export WEB_ORIGIN=http://localhost:5102 && export " \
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
    for name in ("NODE_ENV", "FLASK_DEBUG", "AzureAd__ClientSecret", "NODE_OPTIONS", "E2E_USER"):
        env = {**app["processes"]["web"].get("env", {}), name: "x"}
        bad = {**app, "processes": {**app["processes"], "web": {**app["processes"]["web"], "env": env}}}
        got, why = parse(dumps(bad))
        assert got is None and f"only the platform sets {name}" in why, (name, why)
    assert parse(dumps(app))[0] == app, "PORT, ASPNETCORE_URLS and WEB_ORIGIN are the wiring"
    def web(start: str, build: str | None = "npm run build", cwd: str = "apps/web") -> dict[str, Any]:
        """A one-process file whose web process starts with `start` in production."""
        process = {"cwd": cwd, "tier": "ui", "start": {"dev": "npm run dev", "prod": start}}
        return {"processes": {"web": {**process, **({"build": {"prod": build}} if build else {})}}}
    next_web = [{"path": "apps/web/", "framework": "next", "start_command": "npm run dev"}]
    assert "web must start the way the next app in apps/web ships: start.prod 'npx next start -p {port}'" in \
        production_gap(web("npm run dev", None), next_web), "a dev server for production: refused"
    assert "must start the way" in production_gap(web("npm run dev -- -p {port}"), next_web), "any other start too"
    assert "must build before it starts" in production_gap(web("npx  next start -p {port}", None), next_web)
    assert production_gap(web("npx next start -p {port}"), next_web) == "", "the platform's recipe"
    assert production_gap(web("npm run dev", None), [{**next_web[0], "framework": "angular"}]) == "", "no recipe: P9"
    for escape in ("cd apps/web && npm run dev", "npm --prefix apps/web run dev", "dotnet run --project apps/api"):
        assert "leaves its folder" in production_gap(web(escape, None, cwd="."), next_web), escape
    assert production_gap(app, [*next_web, {"path": "apps/api", "framework": "aspnet", "source": "apps/api/Api.csproj"}]) == "", \
        "cd {out} is the production start's own"


def _demo() -> None:
    """Self-check: the drafts, the commands, the documents."""
    _demo_drafts()
    _demo_commands()
    _demo_documents()
    print("start_file self-check: ok")


if __name__ == "__main__":
    _demo()
