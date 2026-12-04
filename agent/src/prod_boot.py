"""Production build/start recipes for the apps app_discovery finds (pure, no I/O).

A scanner that sees only the development boot sees dev-only behaviour. `recipe` maps a discovery
candidate to the commands that build and start it the way it ships, or None when the framework has
no production server (Blazor WASM / Angular are static files; Express, Django, ... have no recipe
here): None means the caller keeps the development boot (P9).

The csproj `AssemblyName` is read by app_discovery at scan time (`candidate["assembly"]`), so this
module does no file reads.

`out_dir` must be absolute (ValueError otherwise). Every `build` and `start` command is run from the
repo root; node/python commands `cd` into the app's path themselves. Self-check: `uv run python -m src.prod_boot`.
"""

from __future__ import annotations

import shlex
from typing import Any, TypedDict


class ProdRecipe(TypedDict):
    """How to build and start one app in production mode: optional build command, start command and environment."""
    build: str | None
    start: str
    env: dict[str, str]


def _in(path: str, command: str) -> str:
    """The command prefixed with `cd <path> &&` unless the app is at the repo root."""
    return command if path in (".", "") else f"cd {shlex.quote(path)} && {command}"


def recipe(candidate: dict[str, Any], port: int, out_dir: str) -> ProdRecipe | None:
    """The production build/start recipe for a discovered app candidate on `port`, publishing into the absolute
    `out_dir`; None for a framework with no known recipe. Raises ValueError for a relative `out_dir`."""
    if not out_dir.startswith("/"):
        raise ValueError(f"out_dir must be absolute, got {out_dir!r}")
    framework = candidate.get("framework")
    path = str(candidate.get("path") or ".")
    target = candidate.get("app_target")

    if framework == "aspnet":
        source = str(candidate.get("source") or "")
        project = source if source.endswith(".csproj") else path
        stem = source.rsplit("/", 1)[-1].removesuffix(".csproj") if source.endswith(".csproj") else path.rsplit("/", 1)[-1]
        assembly = candidate.get("assembly") or stem
        # `dotnet <dll>` never reads launchSettings.json, so no profile can switch the environment.
        return {
            "build": f"dotnet publish {shlex.quote(project)} -c Release -o {shlex.quote(out_dir)}",
            "start": f"cd {shlex.quote(out_dir)} && dotnet {shlex.quote(assembly + '.dll')}",
            "env": {
                "ASPNETCORE_ENVIRONMENT": "Production",
                "DOTNET_ENVIRONMENT": "Production",
                "ASPNETCORE_URLS": f"http://127.0.0.1:{port}",
            },
        }
    if framework == "next":
        # npx runs as `agent` (run-as-agent); the exec refusal list covers runs_as="platform" only.
        return {
            "build": _in(path, "npm run build"),
            "start": _in(path, f"npx next start -p {port}"),
            "env": {"NODE_ENV": "production"},
        }
    if framework == "fastapi" and target:
        return {"build": None, "start": _in(path, f"python3 -m uvicorn {target} --host 127.0.0.1 --port {port}"), "env": {}}
    if framework == "flask" and target:
        gunicorn_target = f"{target}()" if candidate.get("app_factory") else target
        return {"build": None, "start": _in(path, f"python3 -m gunicorn -b 127.0.0.1:{port} {shlex.quote(gunicorn_target)}"), "env": {}}
    return None


def _demo() -> None:
    """Self-check: every supported framework's recipe, assembly-name handling, and the refusal of a relative out_dir."""
    out = "/work/repo/out/prod/api"
    r = recipe({"framework": "aspnet", "path": "apps/api", "source": "apps/api/Api.csproj"}, 5080, out)
    assert r is not None
    assert r["build"] == "dotnet publish apps/api/Api.csproj -c Release -o /work/repo/out/prod/api", r
    assert r["start"] == "cd /work/repo/out/prod/api && dotnet Api.dll", r  # file name when no AssemblyName
    assert r["env"] == {"ASPNETCORE_ENVIRONMENT": "Production", "DOTNET_ENVIRONMENT": "Production", "ASPNETCORE_URLS": "http://127.0.0.1:5080"}, r
    named = recipe({"framework": "aspnet", "path": "apps/api", "source": "apps/api/Api.csproj", "assembly": "Acme.Api"}, 1, out)
    assert named is not None and named["start"].endswith("dotnet Acme.Api.dll"), named
    host = recipe({"framework": "aspnet", "path": "src/Svc", "source": "src/Svc/Program.cs"}, 1, out)
    assert host is not None and "dotnet publish src/Svc " in host["build"] and host["start"].endswith("dotnet Svc.dll"), host

    nxt = recipe({"framework": "next", "path": "apps/web"}, 3000, out)
    assert nxt == {"build": "cd apps/web && npm run build", "start": "cd apps/web && npx next start -p 3000", "env": {"NODE_ENV": "production"}}, nxt
    root = recipe({"framework": "next", "path": "."}, 3000, out)
    assert root is not None and root["start"] == "npx next start -p 3000", root

    fast = recipe({"framework": "fastapi", "path": "apps/api", "app_target": "main:app"}, 8000, out)
    assert fast == {"build": None, "start": "cd apps/api && python3 -m uvicorn main:app --host 127.0.0.1 --port 8000", "env": {}}, fast
    flask = recipe({"framework": "flask", "path": "apps/api", "app_target": "app:app"}, 8000, out)
    assert flask is not None and flask["build"] is None and flask["start"] == "cd apps/api && python3 -m gunicorn -b 127.0.0.1:8000 app:app", flask
    factory = recipe({"framework": "flask", "path": "apps/api", "app_target": "app:create_app", "app_factory": True}, 8000, out)
    assert factory is not None and factory["start"].endswith("python3 -m gunicorn -b 127.0.0.1:8000 'app:create_app()'"), factory

    try:
        recipe({"framework": "next", "path": "."}, 1, "out/prod")
        raise AssertionError("relative out_dir accepted")
    except ValueError:
        pass

    # No recipe -> None (the development boot stays).
    for fw in ("blazor-wasm", "express", "django", "unknown", "vite", None):
        assert recipe({"framework": fw, "path": "x"}, 1, out) is None, fw
    assert recipe({"framework": "flask", "path": "x"}, 1, out) is None  # no detectable target

    for rec in (r, named, host, nxt, root, fast, flask, factory):
        text = " ".join([rec["build"] or "", rec["start"], *rec["env"].values()])
        assert not any(bad in text for bad in ("--reload", "Development", "FLASK_DEBUG", "--workers")), text
    print("prod_boot self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
