"""Production route check (plan 2026-11-02 rev 4, A) and the shared batch HTTP prober (D2).

`probe_batch` sends many HTTP probes through ONE platform exec: a shell loop reads `METHOD URL` lines
from stdin and prints one `status final_url` line per probe, in order. The URLs ride stdin, never the
command (a route the agent's launch report names could hold a word a platform command refuses, R2),
and `-q` stays curl's first argument (it alone stops curl reading a .curlrc). A credential, when
given, is a header FILE the caller wrote in a platform-only directory (`-H @file`), so its value is
in no process's argv. Batching is what lets the signed-out auth probe (auth_gate) and this check
probe every route instead of a low cap: one exec per probe made each route cost a docker round trip.

The whole batch runs under ONE in-container `timeout` (AIDW_ROUTE_PROBE_BATCH_SECONDS): an app that
hangs every route costs that budget, not probes x the curl timeout, and the lines printed before the
kill survive (the outer exec returns normally; a route with no line reads 0).

`verdicts` judges the production boot's answers. Generic rules, no framework knowledge:
  * error -- a 5xx, no answer (0), or a redirect chain that ended on a local 3xx (a loop) on ANY
    tier: the production build is broken there. Blocks.
  * missing -- a 404 on EVERY booted tier for a literal, GET-able plan access-rule route (the
    reviewed plan says it exists), judged only when every tier booted for production. Blocks.
  * absent -- any other route that 404s on every checked tier: a launch-report route (the model's
    own report, which asks for concrete ids a fresh production boot rightly 404s), a sample id
    filled into a parameterized route, a spec-mined route whose data the tests created, or a plan
    route while a tier ran for development only (it may live there). Shown, never blocks.
  * not_found -- a 404 on one tier when another served the route (a page asked of the API tier).
  * ok -- everything else (2xx, a chain that left for the IdP, 401/403, 405 -- the route exists).
"""

from __future__ import annotations

import logging
import shlex
from typing import Any
from urllib.parse import quote

from .. import config

logger = logging.getLogger(__name__)

# Verdicts that block the production boot (failed_tests -> the e2e fix loop, criterion 6b).
BLOCKING = ("error", "missing")
# The one seed source whose route must exist: a literal, GET-able plan access rule (final review C2:
# the launch report is the model's own and is never trusted to block).
MUST_EXIST = frozenset({"rule"})

_SENTINEL = "aidw-probe-batch"  # printed first: its absence means the exec never ran the loop
# Run under `timeout <budget> bash -c <this>` (_run): stdin passes through to the loop.
_LOOP = (
    "echo " + _SENTINEL + "; "
    'while IFS=" " read -r m u; do '
    'if [ "$m" = GET ]; then set --; else set -- -X "$m"; fi; '
    "r=$(curl -q -s -L --max-redirs 5 {extra}--max-time {timeout} \"$@\" -o /dev/null "
    "-w '%{{http_code}} %{{url_effective}}' --url \"$u\" 2>/dev/null) || true; "
    'printf "%s\\n" "${{r:-000 $u}}"; '
    "done"
)


def _encoded(url: str) -> str:
    """The URL with spaces and control characters percent-encoded (existing escapes kept), so one
    probe is always exactly one stdin line and one curl argument."""
    return quote(url, safe=":/?#[]@!$&'()*+,;=%~")


async def _run(provider: Any, thread_id: str, probes: list[tuple[str, str]], *, timeout: int,
               header_file: str | None, ca_bundle: str | None) -> list[tuple[int, str]]:
    """Runs one batch of probes in a single platform exec and returns (status, final_url) per probe in
    order; a probe with no answer line reads 0 with its own URL. Raises RuntimeError when the batch
    printed no sentinel, which means the exec itself never ran."""
    extra = (f"--cacert {shlex.quote(ca_bundle)} " if ca_bundle else "") + (
        f"-H @{shlex.quote(header_file)} " if header_file else "")
    budget = config.AIDW_ROUTE_PROBE_BATCH_SECONDS
    result = await provider.exec_in_sandbox(
        thread_id, f"timeout {budget} bash -c {shlex.quote(_LOOP.format(extra=extra, timeout=timeout))}",
        runs_as="platform", stdin="".join(f"{method} {url}\n" for method, url in probes).encode(),
        timeout_seconds=budget + config.SANDBOX_DOCKER_TIMEOUT_SECONDS,
    )
    lines = (result.stdout or "").splitlines()
    if not lines or lines[0].strip() != _SENTINEL:
        raise RuntimeError(f"the route probe batch did not run (exit {getattr(result, 'returncode', '?')})")
    out: list[tuple[int, str]] = []
    for index, (_method, url) in enumerate(probes):
        parts = lines[index + 1].split(None, 1) if index + 1 < len(lines) else []
        try:
            status = int(parts[0]) if parts else 0
        except ValueError:
            status = 0
        out.append((status, parts[1].strip() if len(parts) > 1 else url))
    return out


async def probe_batch(
    provider: Any, thread_id: str, probes: list[tuple[str, str]], *, timeout: int,
    header_file: str | None = None, ca_bundle: str | None = None, retry: bool = False,
) -> list[tuple[int, str]]:
    """(status, final_url) for each (method, url) probe, in order, following redirects; 0 = no
    answer. One platform exec; with `retry`, ONE re-probe of the unanswered ones (the development
    boot: a dev server compiling a page on its first hit answers the second time -- a production
    server compiles nothing, so its check never retries). Raises RuntimeError when the exec produced
    no output at all -- a platform fault, never an app's unanswered routes; callers record it as a
    check that could not run."""
    if not probes:
        return []
    probes = [(method.upper(), _encoded(url)) for method, url in probes]
    out = await _run(provider, thread_id, probes, timeout=timeout, header_file=header_file, ca_bundle=ca_bundle)
    again = [i for i, (status, _) in enumerate(out) if status == 0] if retry else []
    if again:
        retried = await _run(provider, thread_id, [probes[i] for i in again], timeout=timeout,
                             header_file=header_file, ca_bundle=ca_bundle)
        for i, answer in zip(again, retried):
            out[i] = answer
    return out


def _errored(status: int) -> bool:
    """Whether a probe status counts as an error: no answer (0), a server error (5xx) or a redirect that
    was not followed through (3xx)."""
    return status == 0 or status >= 500 or 300 <= status < 400


def verdicts(rows: list[dict[str, Any]], *, judge_missing: bool = True) -> list[dict[str, Any]]:
    """Each probed row ({origin, tier, path, source, status, final}) with its `verdict` (module
    docstring). A route 404ing on every checked tier is `missing` only for a MUST_EXIST source and
    only with `judge_missing` (every tier booted for production -- final review C1); else `absent`.
    Pure."""
    status_by_path: dict[str, list[int]] = {}
    for r in rows:
        status_by_path.setdefault(str(r.get("path")), []).append(int(r.get("status") or 0))
    out = []
    for r in rows:
        status = int(r.get("status") or 0)
        if _errored(status):
            verdict = "error"
        elif status == 404:
            everywhere = all(s == 404 for s in status_by_path[str(r.get("path"))])
            if not everywhere:
                verdict = "not_found"
            else:
                verdict = "missing" if judge_missing and r.get("source") in MUST_EXIST else "absent"
        else:
            verdict = "ok"
        out.append({**r, "verdict": verdict})
    return out


def feedback(blocking: list[dict[str, Any]], limit: int, logs: list[str]) -> str:
    """The fixer's text for the blocking rows: each route once (a `missing` one across all its
    tiers) and how it failed, the first `limit` named and the rest counted, then `logs` (the failing
    tiers' log tails). Pure."""
    items: list[str] = []
    missing: set[str] = set()
    for r in blocking:
        if r["verdict"] == "missing":
            if r["path"] not in missing:
                missing.add(r["path"])
                items.append(f"{r['path']} answered 404 on every tier (the plan's access rules say it exists)")
            continue
        status = int(r.get("status") or 0)
        how = "answered nothing" if status == 0 else ("ended in a redirect loop" if 300 <= status < 400 else f"answered {status}")
        items.append(f"{r['path']} on the {r['tier']} tier ({r['origin']}) {how}")
    shown = "; ".join(items[:limit]) + (f"; and {len(items) - limit} more" if len(items) > limit else "")
    return (
        f"the app built for production failed on {len(items)} route(s), requested signed in as the widest test "
        f"persona: {shown}. Every route the app serves must work in the production build: no 5xx, no hang, no "
        "redirect loop, and no 404 for a route the plan's access rules name. The production boot starts with an "
        "empty store, so a request for a record that does not exist must answer 404, never a 5xx. Reproduce it "
        "against the production build and its start command, check production-only configuration (values the "
        "build or the server reads at startup, base paths, output settings), and fix the app -- never "
        "special-case these requests." + "".join(f"\n{log}" for log in logs)
    )


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.gates.prod_routes`. Covers probe_batch's single exec
    and retry, and the verdicts each route row gets."""
    import asyncio
    from types import SimpleNamespace

    from ..sandbox.provider import sandbox_command

    # --- probe_batch: ONE platform exec, `METHOD URL` lines on stdin, one `status final` line back
    # per probe, in order. A probe with no line (the exec ran out) reads 0; unanswered probes are
    # re-probed once (a dev server compiling on first hit answers the second time).
    calls: list[dict] = []

    class _Batch:
        """Provider stand-in that answers each probed (method, url) from a queue of scripted answer lines,
        or prints nothing when silent."""
        def __init__(self, answers: dict[str, list[str]], *, silent: bool = False) -> None:
            """Keeps the scripted answers per probe and whether the exec should stay silent."""
            self.answers, self.silent = answers, silent

        async def exec_in_sandbox(self, _t, command, **kw):
            """Records the call and returns the sentinel plus one queued answer line per probe on stdin
            (none once a queue is empty); a silent batch returns no output."""
            sandbox_command(command, runs_as=kw.get("runs_as"))  # past R2's platform refusals
            calls.append({"command": command, **kw})
            if self.silent:
                return SimpleNamespace(stdout="", stderr="", ok=False, returncode=1)
            out = [_SENTINEL]
            for row in kw["stdin"].decode().splitlines():
                method, url = row.split(" ", 1)
                queue = self.answers.get(f"{method} {url}") or []
                if queue:
                    out.append(queue.pop(0))
                # no answer queued: no line at all, as when the exec ran out mid-batch
            return SimpleNamespace(stdout="\n".join(out) + "\n", stderr="", ok=True, returncode=0)

    answers = {
        "GET http://127.0.0.1:3000/": ["200 http://127.0.0.1:3000/"],
        "POST http://127.0.0.1:5000/api/notes": ["401 http://127.0.0.1:5000/api/notes"],
        "GET http://127.0.0.1:3000/slow": ["000 http://127.0.0.1:3000/slow", "200 http://127.0.0.1:3000/slow"],
        "GET http://127.0.0.1:3000/a%20b": ["404 http://127.0.0.1:3000/a%20b"],
    }
    got = asyncio.run(probe_batch(
        _Batch(answers), "t",
        [("GET", "http://127.0.0.1:3000/"), ("POST", "http://127.0.0.1:5000/api/notes"),
         ("GET", "http://127.0.0.1:3000/slow"), ("GET", "http://127.0.0.1:3000/a b"),
         ("GET", "http://127.0.0.1:3000/gone")],
        timeout=15, header_file="/home/vscode/aidw/routes/r-0/h0", ca_bundle="/home/vscode/ca b.pem", retry=True,
    ))
    assert got == [(200, "http://127.0.0.1:3000/"), (401, "http://127.0.0.1:5000/api/notes"),
                   (200, "http://127.0.0.1:3000/slow"), (404, "http://127.0.0.1:3000/a%20b"),
                   (0, "http://127.0.0.1:3000/gone")], got
    first, retry = calls[-2], calls[-1]
    assert len(calls) == 2, "one batch, then ONE retry of the unanswered probes"
    assert retry["stdin"].decode().splitlines() == ["GET http://127.0.0.1:3000/slow", "GET http://127.0.0.1:3000/gone"], retry
    inner = shlex.split(first["command"])[4]  # timeout <budget> bash -c <the loop>
    assert first["runs_as"] == "platform" and "curl -q " in inner, inner
    assert inner.index("curl -q") < inner.index("--max-time"), "-q is curl's FIRST argument"
    assert "--max-time 15 " in inner and "--cacert '/home/vscode/ca b.pem' " in inner, inner
    assert "-H @/home/vscode/aidw/routes/r-0/h0 " in inner, inner
    assert "127.0.0.1" not in first["command"], "URLs ride stdin, never the command"
    # Final review I2: the whole batch runs under one in-container budget (lines printed before a
    # kill survive, the outer exec returns normally) read live from config; the exec bound is the
    # budget plus the docker margin, never the probes x timeout of a hanging app.
    assert first["command"].startswith(f"timeout {config.AIDW_ROUTE_PROBE_BATCH_SECONDS} bash -c "), first["command"]
    assert first["timeout_seconds"] == config.AIDW_ROUTE_PROBE_BATCH_SECONDS + config.SANDBOX_DOCKER_TIMEOUT_SECONDS
    # Without retry (the production check: a production server compiles nothing on first hit),
    # an unanswered probe stays 0 and there is ONE exec.
    calls.clear()
    once = asyncio.run(probe_batch(_Batch({"GET http://127.0.0.1:3000/gone": []}), "t",
                                   [("GET", "http://127.0.0.1:3000/gone")], timeout=15))
    assert once == [(0, "http://127.0.0.1:3000/gone")] and len(calls) == 1, (once, calls)
    # Nothing at all came back (not even the sentinel): the exec never ran -- a platform fault,
    # raised, never read as five unanswered routes the fixer would chase.
    try:
        asyncio.run(probe_batch(_Batch({}, silent=True), "t", [("GET", "http://127.0.0.1:3000/")], timeout=15))
    except RuntimeError:
        pass
    else:
        raise AssertionError("a batch with no output must raise")
    assert asyncio.run(probe_batch(_Batch({}), "t", [], timeout=15)) == [], "empty batch: no exec"

    # --- verdicts: generic production-boot rules, no framework knowledge.
    def row(origin, tier, path, source, status):
        """Builds one probed route row with an empty final URL."""
        return {"origin": origin, "tier": tier, "path": path, "source": source, "status": status, "final": ""}

    ui, api = "http://127.0.0.1:3000", "http://127.0.0.1:5000"
    judged = verdicts([
        row(ui, "ui", "/", "launch", 200), row(api, "api", "/", "launch", 404),            # served on its tier
        row(ui, "ui", "/admin", "launch", 404), row(api, "api", "/admin", "launch", 404),  # absent: the LLM's report
        row(ui, "ui", "/boom", "spec", 500), row(api, "api", "/boom", "spec", 404),        # 5xx anywhere
        row(ui, "ui", "/notes/1", "param", 404), row(api, "api", "/notes/1", "param", 404),  # sample id
        row(ui, "ui", "/n/abc", "spec", 404), row(api, "api", "/n/abc", "spec", 404),      # test-created data
        row(ui, "ui", "/api/notes", "api", 405), row(api, "api", "/api/notes", "api", 401),  # exists, guarded
        row(ui, "ui", "/hang", "rule", 0), row(api, "api", "/hang", "rule", 404),          # no answer
        row(ui, "ui", "/loop", "launch", 302), row(api, "api", "/loop", "launch", 404),    # redirect loop
        row(ui, "ui", "/rules", "rule", 404), row(api, "api", "/rules", "rule", 404),      # literal plan route
    ])
    by = {(r["origin"], r["path"]): r["verdict"] for r in judged}
    assert by[(ui, "/")] == "ok" and by[(api, "/")] == "not_found", by
    # Final review C2: only a literal plan access rule must exist. A launch-report route that 404s on
    # every tier is shown (absent) but never blocks -- the launch report is the model's, and asks for
    # concrete ids (`/api/orders/1`) a fresh production boot rightly 404s.
    assert by[(ui, "/admin")] == by[(api, "/admin")] == "absent", by
    assert MUST_EXIST == frozenset({"rule"})
    assert by[(ui, "/boom")] == "error" and by[(api, "/boom")] == "not_found", by
    assert by[(ui, "/notes/1")] == by[(api, "/notes/1")] == "absent", "a sample id never blocks on 404"
    assert by[(ui, "/n/abc")] == by[(api, "/n/abc")] == "absent", "a spec-mined route never blocks on 404"
    assert by[(ui, "/api/notes")] == by[(api, "/api/notes")] == "ok", "405/401 prove the route exists"
    assert by[(ui, "/hang")] == "error" and by[(ui, "/loop")] == "error", by
    assert by[(ui, "/rules")] == "missing", by
    assert {r["verdict"] for r in judged} <= set(BLOCKING) | {"ok", "not_found", "absent"}
    _demo_final_review_c1_tier(api, judged, row)


def _demo_final_review_c1_tier(api, judged, row) -> None:
    """Self-check, continued from _demo: Final review C1: with a tier that booted for development (no production recipe), a 404 on every CHECKED tier proves nothing -- the route may live on the unchecked one."""
    # Final review C1: with a tier that booted for development (no production recipe), a 404 on every
    # CHECKED tier proves nothing -- the route may live on the unchecked one. Never missing then.
    partial = {(r["origin"], r["path"]): r["verdict"] for r in verdicts(
        [row(api, "api", "/rules", "rule", 404), row(api, "api", "/boom", "spec", 503)], judge_missing=False)}
    assert partial == {(api, "/rules"): "absent", (api, "/boom"): "error"}, partial
    assert BLOCKING == ("error", "missing")
    # feedback: each blocking route named once (a missing one across all its tiers), how it failed,
    # the cap's tail counted, the logs appended.
    text = feedback([r for r in judged if r["verdict"] in BLOCKING], 5, ["log of x:\nboom"])
    assert "/rules answered 404 on every tier" in text and text.count("/rules") == 1, text
    assert "/boom on the ui tier (http://127.0.0.1:3000) answered 500" in text, text
    assert "/hang on the ui tier (http://127.0.0.1:3000) answered nothing" in text, text
    assert "more" not in text and "/admin" not in text and text.endswith("\nlog of x:\nboom"), text
    assert "; and 2 more." in feedback([r for r in judged if r["verdict"] in BLOCKING], 2, [])
    # Final review M6: never claims the development server served the route.
    assert "development server served" not in text, text
    assert "redirect loop" in feedback([r for r in judged if r["path"] == "/loop" and r["verdict"] == "error"], 5, [])
    print("prod_routes self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.gates.prod_routes
    _demo()
