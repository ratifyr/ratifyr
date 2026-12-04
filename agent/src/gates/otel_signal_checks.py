"""Pure, dependency-free (stdlib only) OpenTelemetry-presence decision -- the ONE implementation
behind the code gate's `code.otel` (test_coverage_gate.py imports it) and its same-turn Stop hook
(check-otel-signal-stop.mjs), which shells out to `python3` on the byte-identical staged copy in
/opt/aidw-hooks/ (pipeline_layout asserts the two never drift).

CLI (`python3 otel_signal_checks.py --check-hook`), stdin JSON, both keys optional:
`{"frameworks": [...], "texts": {path: text}}`. stdout JSON: `{"missing": [framework, ...],
"signals": {framework: [signal, ...]}}` -- `signals` holds every declared framework the check has a
row for, so a caller can learn what to look for before it has any text to send.
"""

from __future__ import annotations

from typing import Any

try:  # package context (agent/src/gates)
    from .write_scope_checks import check_hook_cli
except ImportError:  # staged script context (/opt/aidw-hooks/): flat sibling import
    from write_scope_checks import check_hook_cli  # type: ignore[no-redef]

# Minimal OpenTelemetry-presence signal per ecosystem, checked against the backend project+entrypoint
# texts missing_hosted_backend already reads plus the instrumentation/entry files and package.json --
# no new I/O. Deliberately broad (a bare substring, not an exact package/import match): OpenTelemetry
# ships many co-installed packages per ecosystem (OpenTelemetry.Extensions.Hosting,
# OpenTelemetry.Instrumentation.AspNetCore for .NET; @opentelemetry/api, @opentelemetry/sdk-node,
# @opentelemetry/auto-instrumentations-node for Node; opentelemetry-api,
# opentelemetry-instrumentation-fastapi for Python) and this only needs to know SOME OTel signal is
# present, not which package. Same "verify, don't trust the model's own claim" discipline as the
# gate's other checks -- generated code must be instrumented regardless of the declared stack, so an
# e2e failure traces to the handler/downstream call that actually broke instead of only a frontend
# symptom (agent/src/telemetry.py sets up the identical thing for the orchestrator itself; this is
# the same pattern applied to what the pipeline generates).
# Needles are ECOSYSTEM-SPECIFIC on purpose: the evidence blob is one flat string across backend
# AND frontend texts, so a generic "opentelemetry" needle let the frontend's
# `@opentelemetry/sdk-trace-web` import satisfy the .NET backend's requirement (and vice versa) --
# W6's own templates guarantee that string exists in every dual-stack repo, which silently
# no-op'ed the backend half of this blocking gate. Each row's needles can only be produced by
# instrumenting THAT ecosystem.
_DOTNET_OTEL_NEEDLES = ("opentelemetry.extensions", "addopentelemetry", "opentelemetry.instrumentation.aspnetcore")
_PYTHON_OTEL_NEEDLES = ("opentelemetry-instrumentation", "opentelemetry.instrumentation", "opentelemetry-sdk", "opentelemetry.sdk")
_NODE_BACKEND_OTEL_NEEDLES = ("@opentelemetry/sdk-node", "@opentelemetry/auto-instrumentations")
_BROWSER_OTEL_NEEDLES = ("@opentelemetry/sdk-trace-web", "@vercel/otel")
_OTEL_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("asp.net", _DOTNET_OTEL_NEEDLES),
    ("aspnet", _DOTNET_OTEL_NEEDLES),
    ("blazor", _DOTNET_OTEL_NEEDLES),
    ("fastapi", _PYTHON_OTEL_NEEDLES),
    ("flask", _PYTHON_OTEL_NEEDLES),
    ("django", _PYTHON_OTEL_NEEDLES),
    ("express", _NODE_BACKEND_OTEL_NEEDLES),
    ("nest", _NODE_BACKEND_OTEL_NEEDLES),
    # Frontends (W6): the signal lives in package.json / instrumentation.ts / the app entry file,
    # all of which the gate's otel_extra_paths reads. Next.js server-side instrumentation
    # legitimately uses sdk-node (instrumentation.node.ts) or @vercel/otel.
    ("next", ("@vercel/otel", "@opentelemetry/sdk-node")),
    ("react", _BROWSER_OTEL_NEEDLES),
    ("vue", _BROWSER_OTEL_NEEDLES),
    ("angular", _BROWSER_OTEL_NEEDLES),
)


def otel_signals(framework: str) -> tuple[str, ...]:
    """The OpenTelemetry signals (lowercase substrings) the check accepts for one declared
    framework -- its first matching _OTEL_MARKERS row -- or () when it checks none. Pure."""
    name = str(framework).lower()
    return next((needles for marker, needles in _OTEL_MARKERS if marker in name), ())


def frameworks_missing_otel(frameworks: list[str], texts: dict[str, str]) -> list[str]:
    """Every declared framework with a row whose signals appear nowhere in `texts` (path -> content,
    matched case-insensitively across all of them as one blob). Fails OPEN: [] when `texts` is
    empty -- only positive evidence of absence counts. Pure."""
    if not texts:
        return []
    blob = "\n".join(texts.values()).lower()
    return [
        str(f) for f in frameworks
        if (needles := otel_signals(f)) and not any(needle in blob for needle in needles)
    ]


def run_check_hook(payload: dict[str, Any]) -> dict[str, Any]:
    """Everything the `--check-hook` CLI reports -- see this module's header."""
    frameworks = [str(f) for f in payload.get("frameworks") or []]
    texts = payload.get("texts") if isinstance(payload.get("texts"), dict) else {}
    return {
        "missing": frameworks_missing_otel(frameworks, texts),
        "signals": {f: list(s) for f in frameworks if (s := otel_signals(f))},
    }


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.gates.otel_signal_checks`."""
    # Each marker row: its own needle satisfies it, a blob with no signal does not.
    for marker, needles in _OTEL_MARKERS:
        assert otel_signals(f"My {marker.upper()} App") == needles, marker
        for needle in needles:
            assert frameworks_missing_otel([marker], {"f": needle.upper()}) == [], (marker, needle)
        assert frameworks_missing_otel([marker], {"f": "nothing here"}) == [marker], marker
    assert otel_signals("xUnit") == () and frameworks_missing_otel(["xUnit"], {"f": "x"}) == []

    # React: @vercel/otel or sdk-trace-web, never sdk-node alone (the live b4 miss).
    sdk_node = {"apps/web/package.json": '"@opentelemetry/sdk-node": "^0.52"'}
    assert frameworks_missing_otel(["React 19"], sdk_node) == ["React 19"]
    assert frameworks_missing_otel(["React 19"], {"p": '"@vercel/otel": "^1"'}) == []
    assert frameworks_missing_otel(["React 19"], {"m": "import { WebTracerProvider } from '@opentelemetry/sdk-trace-web'"}) == []
    # Next: sdk-node or @vercel/otel; a look-alike word is not a signal.
    assert frameworks_missing_otel(["Next.js 16"], sdk_node) == []
    assert frameworks_missing_otel(["Next.js 16"], {"p": '"@vercel/otel": "^1"'}) == []
    assert frameworks_missing_otel(["Next.js 16"], {"a": "const hotel = bookHotel()"}) == ["Next.js 16"]
    # Each framework needs its own signal, in declared order.
    assert frameworks_missing_otel(["Next.js 16", "React 19"], sdk_node) == ["React 19"]
    # ASP.NET Core by its needles, never by a browser signal.
    program = "builder.Services.AddOpenTelemetry().WithTracing(t => t.AddAspNetCoreInstrumentation());"
    assert frameworks_missing_otel(["ASP.NET Core Web API"], {"Program.cs": program}) == []
    assert frameworks_missing_otel(["ASP.NET Core Web API"], {"Api.csproj": 'Include="OpenTelemetry.Extensions.Hosting"'}) == []
    assert frameworks_missing_otel(["ASP.NET Core Web API"], {"p": "@opentelemetry/sdk-trace-web"}) == ["ASP.NET Core Web API"]
    # Nothing to read: fail open.
    assert frameworks_missing_otel(["React 19", "ASP.NET Core"], {}) == []

    # CLI shape: signals for every framework with a row, missing only with texts.
    out = run_check_hook({"frameworks": ["Next.js 16", "React 19", "xUnit"]})
    assert out == {"missing": [], "signals": {
        "Next.js 16": ["@vercel/otel", "@opentelemetry/sdk-node"],
        "React 19": ["@opentelemetry/sdk-trace-web", "@vercel/otel"],
    }}, out
    assert run_check_hook({"frameworks": ["Next.js 16", "React 19"], "texts": sdk_node})["missing"] == ["React 19"]
    assert run_check_hook({}) == {"missing": [], "signals": {}}
    print("otel_signal_checks self-check: all assertions passed")


if __name__ == "__main__":
    check_hook_cli(run_check_hook, _demo)
