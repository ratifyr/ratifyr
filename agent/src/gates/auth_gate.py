"""Deterministic application-auth gate (W4): probes the RUNNING app unauthenticated and verifies
the repo's auth posture is actually enforced -- never LLM self-attestation.

Runs inside e2e_run_node while the app is still up (the only window it exists), when the run's
sign-in posture is enforce (graph.auth_enforced -- the same predicate that injected the auth prompt
segments, so the gate never demands what the prompts never asked for). Violations land in
e2e["failed_tests"] and feed the SAME fix loop the suite does -- except in YOLO, which runs no auth
fix laps (R104): there the probe stays on e2e.auth_check, and exit criterion 7 judges it as in every
mode. This gate is deliberately NOT fail-open (unlike lighthouse): an unauthenticated 200 on a
protected route is a verified defect, not noise, and a pass needs evidence (R51) -- at least one
non-public route proven protected. Routes past the AUTH_GATE_MAX_PROBES cap are not probed: the
report counts them (`dropped_over_cap` -- a Metrics Report risk and part of criterion 7's detail),
but they never fail the check. The cap and the per-probe curl timeout have code floors a setting can
only raise (AUTH_GATE_MIN_PROBES, AUTH_GATE_MIN_CURL_TIMEOUT_SECONDS; R120, R147). The probed routes
are the ones e2e's launch report and specs name (agent-reported), and the auth plumbing below is
never probed.

Classification is allowlist-of-proof, not blocklist:
  * protected route/API: PASS only on 401/403, or a redirect chain that leaves the app for an
    external identity provider. 2xx served locally = VIOLATION. 404/405 = INCONCLUSIVE, reported
    but non-blocking (ASP.NET answers 405 from routing BEFORE auth; a hallucinated discovered route
    404s; neither proves auth either way).
  * any route: a 5xx, no answer, or a redirect chain that ended locally (a loop) = ERROR, a fixable
    defect like a violation (plan 2026-11-02 rev 4 D1): a signed-out request must be rejected by
    auth before the handler runs, and a public route never crashes.
  * allowlisted anonymous route: PASS on locally-served 2xx; a redirect to the IdP is a VIOLATION
    (the user explicitly required it reachable anonymously).
  * the platform's auth plumbing (AUTH_PLUMBING_ROUTES: /signin, callbacks, auth-config) is never
    probed at all (D12) -- it legitimately redirects to the IdP or answers anonymously.
  * SPA dev servers (Vite, Blazor WASM, ...) serve 200 + index.html for EVERY path by design --
    detected behaviorally via a catch-all probe, after which HTML-200 on a page route is
    NOT-APPLICABLE (auth lives on the API there) and only api_routes carry the verdict.

Probes carry no credential. When the fake IdP is up they trust the run's merged system+fake CA
bundle (`--cacert`), so a redirect into the HTTPS IdP completes and lands on its port (`_left_app`)
instead of dying in the TLS handshake.

Offline self-check of the pure classifier: `cd agent && uv run python -m src.gates.auth_gate`.
"""

from __future__ import annotations

import logging
import shlex
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from .. import config
from ..access_rules import split_method as split_method  # one definition; e2e_nodes imports it from here

if TYPE_CHECKING:  # pragma: no cover -- import cycle guard (graph imports the gates)
    from ..graph import VerificationResult

logger = logging.getLogger(__name__)

_LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "[::1]", "::1")
# The catch-all probe path: no real app serves this; a 200 for it means the server answers 200
# for EVERYTHING (an SPA shell / dev-server fallback), so page-route 200s prove nothing there.
_CATCHALL_PROBE_PATH = "/__aidw_auth_probe__/no-such-route"

# R147 (R120: nothing configurable narrows an auth verification to vacuity): code floors that the
# AUTH_GATE_MAX_PROBES and AUTH_GATE_CURL_TIMEOUT_SECONDS Org Settings can only raise, applied at the
# point of use. Without them a cap of 1 let one 401 "verify" an app whose other routes answer signed
# out, and a 1-second curl turned a slow open route (a dev server compiling on first hit) into an
# "inconclusive" that never fails. Security floors, not knobs.
AUTH_GATE_MIN_PROBES = 40
AUTH_GATE_MIN_CURL_TIMEOUT_SECONDS = 15


def is_allowlisted(route: str, anonymous_routes: list[str]) -> bool:
    """fnmatchCASE, not fnmatch: fnmatch normalizes case per-OS, so a win32 dev-box self-check
    would pass case-insensitively while the Linux sandbox matches exactly."""
    return any(fnmatchcase(route, pattern) for pattern in anonymous_routes)


# D12: the platform's own auth plumbing (the SPA auth-config endpoint, the auth libraries' own
# sign-in, callback and sign-out paths) is EXCLUDED from probing -- no verdict at all, never allowlisted. Probing it
# as protected would make the fixer lock the very routes sign-in needs; treating it as anonymous would
# flag /signin, which correctly redirects straight to the IdP, as a violation every lap. A route the
# USER declared anonymous keeps that contract (a redirect to sign-in is still a violation for it).
# Not a tunable: the prompt and the templates name exactly these.
# ponytail: /api/auth/* is Auth.js's whole namespace -- an app could hide a real endpoint there
# unprobed. This probe never covers it; ZAP's anonymous pass still scans it (only the signed-in pass
# leaves the plumbing out, so it never signs itself out).
AUTH_PLUMBING_ROUTES: tuple[str, ...] = (
    "/api/auth-config", "/auth-config", "/api/auth/*", "/signin", "/signin-oidc",
    "/signout-callback-oidc", "/authentication/*", "/logout", "/log-out", "/signout", "/sign-out",
    "/MicrosoftIdentity/*",
)


def _left_app(final_url: str, idp_port: int | None) -> bool:
    """True when a redirect chain ended somewhere OTHER than the app: an external host (the real
    IdP), or a LOCAL host on the fake IdP's port. The fake IdP runs on localhost, so a host-only
    check would read its login page as 'the app answered 200' -- a false violation on every
    protected route. Keyed on the port instead."""
    if not final_url:
        return False
    parts = urlsplit(final_url)
    final_host = (parts.hostname or "").lower()
    if final_host and final_host not in _LOCAL_HOSTS:
        return True
    return idp_port is not None and parts.port == idp_port


def classify_response(
    status: int,
    final_url: str,
    *,
    allowlisted: bool,
    spa_shell: bool = False,
    idp_port: int | None = None,
) -> str:
    """Pure verdict for one probed route: 'protected' | 'anonymous_ok' | 'violation' | 'error' |
    'inconclusive' | 'not_applicable'. `final_url` is curl's %{url_effective} after -L.

    'error' (plan rev 4 D1): a 5xx, no answer (0), or a redirect chain that ended locally on a 3xx
    (-L follows redirects, so a 3xx here means --max-redirs ran out: a loop). A signed-out request
    must be rejected by auth before the route's handler runs, and a public route never crashes --
    so this is a fixable defect on any route, allowlisted or not."""
    left_app = _left_app(final_url, idp_port)
    errored = status == 0 or status >= 500 or (300 <= status < 400 and not left_app)

    if allowlisted:
        if left_app:
            return "violation"  # the user required this route reachable WITHOUT sign-in
        if errored:
            return "error"
        return "anonymous_ok" if 200 <= status < 300 else "inconclusive"

    if left_app:
        return "protected"  # redirect chain left for the IdP -- exactly what enforcement looks like
    if status in (401, 403):
        return "protected"
    if errored:
        return "error"
    if 200 <= status < 300:
        return "not_applicable" if spa_shell else "violation"
    # 404/405: routing or method answered before auth could -- reported, never a pass. The
    # production route check (gates/prod_routes) is what proves a route exists.
    return "inconclusive"


def _auth_probes(
    base: str, routes: list[str], api_routes: list[str], service_urls: list[str], anonymous_routes: list[str],
) -> list[tuple[str, str, str, bool, str]]:
    """Every probe check_auth sends, API routes first, before the probe cap applies. Pure."""
    plumbing = list(AUTH_PLUMBING_ROUTES)  # D12: excluded from probing entirely
    page_routes = [r for r in routes if isinstance(r, str) and r.startswith("/") and not is_allowlisted(r, plumbing)]
    api_paths = [
        r for r in api_routes
        if isinstance(r, str) and split_method(r)[1].startswith("/") and not is_allowlisted(split_method(r)[1], plumbing)
    ]
    # API probes go to the UI base AND every booted service: a Next.js route handler lives on the
    # UI port (probing only the FastAPI service 404s it -- false pass), while a Blazor-style
    # absolute API base lives on its service (probing only the UI port 404s THAT). Deduped.
    api_bases = list(dict.fromkeys([base, *service_urls]))

    # (label, url, method, allowlisted, origin). The origin tells a method-less API route probed on
    # the UI port from a page route (access_rules.levels attributes each verdict by it).
    probes: list[tuple[str, str, str, bool, str]] = []
    # API probes FIRST: on an SPA shell every page verdict is not_applicable, so the APIs carry
    # the whole verdict -- they must never be the ones truncated by the probe cap.
    for raw in api_paths:
        method, path = split_method(raw)
        for api_base in api_bases:
            probes.append((raw, f"{api_base}{path}", method, is_allowlisted(path, anonymous_routes), "api"))
    for route in page_routes:
        probes.append((route, f"{base}{route}", "GET", is_allowlisted(route, anonymous_routes), "ui"))
    return probes


def _violation_line(v: dict[str, Any]) -> str:
    """One violation, as the fix loop's feedback names it. Pure."""
    if v["verdict"] == "error":
        status = v["status"]
        answer = ("no answer" if status == 0 else
                  "ended in a redirect loop" if 300 <= status < 400 else f"answered {status}")
        return (f"{v['route']} {answer} signed out (it must be rejected by auth before its handler runs, "
                "and a public route must never error)")
    if v["allowlisted"]:
        return f"{v['route']} is on the anonymous allowlist but redirected to sign-in ({v['final_url']})"
    return f"{v['route']} answered {v['status']} unauthenticated (must demand sign-in)"


async def check_auth(
    provider: Any,
    thread_id: str,
    *,
    ui_port: int,
    routes: list[str],
    api_routes: list[str],
    service_urls: list[str],
    anonymous_routes: list[str],
    idp_port: int | None = None,
    ca_bundle: str | None = None,
) -> "VerificationResult":
    """Probes every discovered page route (UI port) and API route (each booted service, falling
    back to the UI port when the stack serves both from one process). See module docstring for the
    verdict rules. `report` carries per-route verdicts for the exit report and the compliance
    auditor; `feedback` names the violations the fix loop must repair.

    Every probe -- the catch-all first -- goes through ONE platform exec (prod_routes.probe_batch,
    plan rev 4 D2; R5: the verdict must not come from a `curl` the agent planted on the image PATH,
    and `-q` stays curl's first argument). The URLs ride stdin, never the command: their paths come
    from the agent's launch report, and a platform command refuses some names outright (R2)."""
    from ..graph import VerificationResult
    from .prod_routes import probe_batch

    # localhost, not 127.0.0.1: curl tries both loopback families, and the e2e harness's own
    # readiness and page probes already use localhost. Observed live (Auth Phase 3a acceptance,
    # thread 5e879fdc): the app's start command `next dev --hostname localhost` listened on ::1
    # only, so every UI probe here was refused and read as "inconclusive" while all specs passed.
    base = f"http://localhost:{ui_port}"

    probes = _auth_probes(base, routes, api_routes, service_urls, anonymous_routes)
    max_probes = max(config.AUTH_GATE_MAX_PROBES, AUTH_GATE_MIN_PROBES)  # R147: read live, floored
    dropped = max(0, len(probes) - max_probes)
    probes = probes[:max_probes]

    timeout = max(config.AUTH_GATE_CURL_TIMEOUT_SECONDS, AUTH_GATE_MIN_CURL_TIMEOUT_SECONDS)  # R147: read live, floored
    answers = await probe_batch(
        provider, thread_id, [("GET", f"{base}{_CATCHALL_PROBE_PATH}")] + [(m, u) for _, u, m, _, _ in probes],
        timeout=timeout, ca_bundle=ca_bundle, retry=True,  # the development boot: first-hit compiles
    )
    catchall_status, catchall_final = answers[0]
    # A catch-all 200 answered locally = SPA shell. A catch-all that redirected to the IdP (external
    # host or the fake IdP's local port) is server-side auth over everything -- the strongest
    # possible pass signal, NOT an SPA shell; _left_app captures both.
    spa_shell = 200 <= catchall_status < 300 and not _left_app(catchall_final, idp_port)

    verdicts = _probe_verdicts(probes, answers[1:], base, spa_shell, idp_port)
    violations = [v for v in verdicts if v["verdict"] in ("violation", "error")]
    inconclusive = [v for v in verdicts if v["verdict"] == "inconclusive"]
    report = {
        "spa_shell": spa_shell,
        "probed": len(verdicts),
        "dropped_over_cap": dropped,
        "anonymous_routes": anonymous_routes,
        "verdicts": verdicts,
    }
    if violations:
        lines = "; ".join(_violation_line(v) for v in violations[:8])
        return VerificationResult(
            passed=False,
            feedback=(
                f"authentication enforcement check failed on {len(violations)} route(s): {lines}. "
                "Every non-allowlisted route and API endpoint must answer 401/403 or redirect to "
                "the identity provider for unauthenticated requests, before any handler work; allowlisted "
                "anonymous routes must stay reachable. Enforce centrally (fallback authorization policy / "
                "proxy / route guard), with no test sign-in path and no environment-conditional auth."
            ),
            report=report,
        )
    # R51: a pass needs evidence. All-inconclusive (every route 404s) or all-not-applicable (an SPA
    # shell whose API list is empty) proves nothing about sign-in, so it is never "verified". Probes
    # cut at the cap are not a failure: report["dropped_over_cap"] counts them.
    if not any(v["verdict"] == "protected" for v in verdicts):
        return VerificationResult(
            passed=False,
            feedback=(
                f"authentication enforcement could not be verified: no route was proven protected ({len(verdicts)} "
                f"probe(s), {len(inconclusive)} inconclusive). A protected page or API endpoint must answer 401/403 "
                "or redirect to the identity provider when requested signed out -- make sure the app's protected "
                "routes exist and are named in the launch report's routes and api_routes."
            ),
            report=report,
        )
    return VerificationResult(passed=True, feedback=_pass_feedback(len(verdicts), spa_shell, len(inconclusive), dropped, max_probes),
                              report=report)


def _probe_verdicts(probes: list, answers: list, base: str, spa_shell: bool, idp_port: int | None) -> list[dict[str, Any]]:
    """One verdict row per probe, in probe order, from its (status, final URL) answer. The SPA-shell
    excuse covers the UI origin only (a dev server can answer unknown /api paths with index.html); a
    booted service is never an SPA shell, so its 200 is a real unprotected API."""
    verdicts: list[dict[str, Any]] = []
    for (label, url, method, allowlisted, origin), (status, final_url) in zip(probes, answers):
        verdict = classify_response(
            status, final_url, allowlisted=allowlisted,
            spa_shell=spa_shell and url.startswith(base + "/"), idp_port=idp_port,
        )
        verdicts.append({
            "route": label, "url": url, "method": method, "status": status, "final_url": final_url,
            "allowlisted": allowlisted, "verdict": verdict, "origin": origin,
        })
    return verdicts


def _pass_feedback(probed: int, spa_shell: bool, inconclusive: int, dropped: int, max_probes: int) -> str:
    """The feedback line of a passing check: the probe count, plus the SPA-shell, inconclusive and
    over-the-cap notes that apply."""
    feedback = f"auth enforcement verified on {probed} probe(s)"
    if spa_shell:
        feedback += " (SPA shell detected -- page-route 200s not applicable, APIs carried the verdict)"
    if inconclusive:
        feedback += f"; {inconclusive} inconclusive (404/405/5xx before auth) -- reported, not blocking"
    if dropped:
        feedback += f"; {dropped} probe(s) dropped over the {max_probes} cap"
    return feedback


def _demo_classifier() -> None:
    """Self-check of the pure parts: classify_response's verdicts, allowlist matching, method-prefixed
    api_routes, and a fake IdP on a local port."""
    # Protected route, properly enforced.
    assert classify_response(401, "http://127.0.0.1:3000/x", allowlisted=False) == "protected"
    assert classify_response(403, "http://localhost:3000/x", allowlisted=False) == "protected"
    # Redirect chain that LEFT the app for the IdP (curl followed it; final host is external).
    assert classify_response(200, "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?...", allowlisted=False) == "protected"
    # The two false-pass traps the adversarial audit named: 405 from routing-before-auth, 404 from
    # a hallucinated discovered route -- inconclusive, never a silent pass.
    assert classify_response(405, "http://127.0.0.1:5000/api/orders", allowlisted=False) == "inconclusive"
    assert classify_response(404, "http://127.0.0.1:5000/api/nope", allowlisted=False) == "inconclusive"
    # Plan rev 4 D1: a signed-out request must be rejected by auth before the handler runs, so a 5xx,
    # no answer, or a redirect chain that ended locally (a loop: --max-redirs ran out) is an ERROR --
    # a fixable defect, never a silent inconclusive. A public (allowlisted) route never errors either.
    assert classify_response(500, "http://127.0.0.1:5000/api/boom", allowlisted=False) == "error"
    assert classify_response(503, "http://127.0.0.1:3000/x", allowlisted=False) == "error"
    assert classify_response(0, "", allowlisted=False) == "error"
    assert classify_response(302, "http://127.0.0.1:3000/loop", allowlisted=False) == "error"
    assert classify_response(500, "http://127.0.0.1:3000/health", allowlisted=True) == "error"
    assert classify_response(0, "", allowlisted=True) == "error"
    assert classify_response(404, "http://127.0.0.1:3000/health", allowlisted=True) == "inconclusive"
    # THE violation: unauthenticated 2xx served locally on a protected route.
    assert classify_response(200, "http://127.0.0.1:3000/expenses", allowlisted=False) == "violation"
    # ...unless the server is an SPA shell, where a page-route 200 proves nothing.
    assert classify_response(200, "http://127.0.0.1:5173/expenses", allowlisted=False, spa_shell=True) == "not_applicable"
    # Allowlisted anonymous routes: 2xx is the requirement; a redirect to sign-in breaks it.
    assert classify_response(200, "http://127.0.0.1:3000/health", allowlisted=True) == "anonymous_ok"
    assert classify_response(200, "https://login.microsoftonline.com/...", allowlisted=True) == "violation"

    # Allowlist semantics: fnmatchCASE (Linux prod), subtree spelled explicitly.
    assert is_allowlisted("/health", ["/health"])
    assert is_allowlisted("/health/live", ["/health*"])
    assert not is_allowlisted("/health/live", ["/health"]), "bare /health must NOT cover the subtree"
    assert not is_allowlisted("/Admin", ["/admin"]), "matching must be case-sensitive like the Linux sandbox"

    # Method-prefixed api_routes: 'POST /api/orders' probes with -X POST; a bare path stays GET.
    assert split_method("POST /api/orders") == ("POST", "/api/orders")
    assert split_method("/api/orders") == ("GET", "/api/orders")
    assert split_method("delete /api/x") == ("DELETE", "/api/x")
    assert split_method("not a route") == ("GET", "not a route")

    # Fake IdP on a local port: a redirect chain ending there is 'protected', not a local-200
    # violation; an allowlisted route redirecting there still breaks its anonymous contract; and the
    # catch-all landing there is server-side auth, not an SPA shell.
    assert classify_response(200, "http://localhost:9400/aidw/v2.0/authorize?x=1", allowlisted=False, idp_port=9400) == "protected"
    assert classify_response(200, "http://127.0.0.1:9400/aidw/v2.0/authorize", allowlisted=True, idp_port=9400) == "violation"
    assert classify_response(200, "http://127.0.0.1:3000/expenses", allowlisted=False, idp_port=9400) == "violation"  # app's own port, still a violation
    assert _left_app("http://localhost:9400/x", 9400) and not _left_app("http://localhost:3000/x", 9400)


def _demo_recorder():
    """(rec): a recorder of probe_batch's execs -- rec.seen (commands), rec.stdins, rec.runs_as --
    with rec.batch(answer) and rec.every(answer) building the provider stand-ins."""
    from types import SimpleNamespace

    from ..sandbox.provider import sandbox_command
    from .prod_routes import _SENTINEL

    rec = SimpleNamespace(seen=[], stdins=[], runs_as=[])

    class _Batch:
        """probe_batch's exec: one `status final` line per `METHOD URL` stdin line, after its sentinel."""
        def __init__(self, answer) -> None:
            """Keeps the (method, url) -> "status final_url" answer function the batch replies with."""
            self.answer = answer  # (method, url) -> "status final_url"

        async def exec_in_sandbox(self, _t, command, **kw):
            """Stand-in for the provider's exec: records the command, stdin and runs_as, and answers every
            probed line from the answer function after the sentinel."""
            sandbox_command(command, runs_as=kw.get("runs_as"))  # past R2's refusals
            rec.seen.append(command)
            rec.stdins.append(kw.get("stdin"))
            rec.runs_as.append(kw.get("runs_as"))
            rows = [line.split(" ", 1) for line in kw["stdin"].decode().splitlines()]
            return SimpleNamespace(stdout="\n".join([_SENTINEL, *(self.answer(m, u) for m, u in rows)]) + "\n",
                                   ok=True, returncode=0)

    rec.batch = _Batch
    rec.every = lambda answer: _Batch(lambda _m, _u: answer)
    return rec


def _demo_one_exec(rec) -> None:
    """Task 0b / R5 + D2: one platform exec probes the catch-all and every route, -q first, the CA
    bundle passed through, URLs on stdin only; the auth plumbing patterns cover exactly their paths."""
    import asyncio

    # Task 0b / R5 + D2: ONE platform exec probes the catch-all and every route, -q first, the CA
    # bundle passed through, and the probed URLs on stdin -- a route the agent's launch report names
    # never reaches the command, so one holding a word R2 refuses probes like any other.
    odd = ("/docs/python3", "/api/npx", "/files/tmp/x", "/x?p=/tmp/y")
    asyncio.run(check_auth(rec.every("401 http://127.0.0.1:3000/x"), "t", ui_port=3000, routes=list(odd), api_routes=[],
                           service_urls=[], anonymous_routes=[], ca_bundle="/home/vscode/ca b.pem"))
    loop = shlex.split(rec.seen[-1])[4]  # timeout <budget> bash -c <the loop>
    assert rec.runs_as[-1] == "platform" and "curl -q " in loop and "--cacert '/home/vscode/ca b.pem'" in loop, loop
    lines = rec.stdins[-1].decode().splitlines()
    assert lines[0] == f"GET http://localhost:3000{_CATCHALL_PROBE_PATH}" and len(lines) == 1 + len(odd), lines
    for path in odd:
        assert f"GET http://localhost:3000{path}" in lines and path not in rec.seen[-1], (path, rec.seen[-1])
    asyncio.run(check_auth(rec.every("401 http://127.0.0.1:3000/x"), "t", ui_port=3000, routes=["/"], api_routes=[],
                           service_urls=[], anonymous_routes=[]))
    assert "--cacert" not in rec.seen[-1]
    # D12: the platform's auth plumbing patterns cover exactly these paths (excluded from probing).
    # M3: sign-out routes too -- a sign-out page bounces to the IdP like /signin does, and would
    # otherwise fail signed-in Lighthouse as "not kept signed in" instead of being skipped like the
    # rest of the plumbing.
    for plumbing in ("/api/auth-config", "/auth-config", "/api/auth/session", "/signin", "/signin-oidc",
                     "/signout-callback-oidc", "/authentication/login-callback", "/logout", "/log-out",
                     "/signout", "/sign-out", "/MicrosoftIdentity/Account/SignOut"):
        assert is_allowlisted(plumbing, list(AUTH_PLUMBING_ROUTES)), plumbing
    assert not is_allowlisted("/api/orders", list(AUTH_PLUMBING_ROUTES))


def _demo_spa_shell(rec) -> None:
    """An SPA shell answers every path 200 locally: page routes are not applicable, a service's 200 is a
    real violation, plumbing is never probed, and every verdict names its origin."""
    import asyncio

    # SPA shell vs the API's own origin: every path answers 200 locally (an SPA shell). A service is
    # never an SPA shell, so its unauthenticated 200 is a real violation; the same API path on the UI
    # base stays not_applicable (a dev server answers unknown /api paths with index.html).
    spa = asyncio.run(check_auth(
        rec.every("200 http://127.0.0.1:3000/"), "t", ui_port=3000, routes=["/", "/signin"], api_routes=["/api/orders"],
        service_urls=["http://127.0.0.1:5000"], anonymous_routes=[], ca_bundle="/b.pem",
    ))
    verdicts = {v["url"]: v["verdict"] for v in spa.report["verdicts"]}
    assert spa.report["spa_shell"] and not spa.passed, spa.report
    assert verdicts["http://127.0.0.1:5000/api/orders"] == "violation", verdicts
    assert verdicts["http://localhost:3000/api/orders"] == "not_applicable", verdicts
    assert verdicts["http://localhost:3000/"] == "not_applicable", verdicts
    assert "http://localhost:3000/signin" not in verdicts, "auth plumbing is never probed (D12)"
    # Every verdict names its origin: an API probe is "api" on every base, a page route "ui".
    assert {v["url"]: v["origin"] for v in spa.report["verdicts"]} == {
        "http://localhost:3000/api/orders": "api", "http://127.0.0.1:5000/api/orders": "api",
        "http://localhost:3000/": "ui",
    }, spa.report["verdicts"]
    assert "AIDW_" not in spa.feedback and "--cacert /b.pem" in shlex.split(rec.seen[-1])[4], (spa.feedback, rec.seen[-1])


def _demo_plumbing_excluded(rec) -> None:
    """D12 (amended): auth plumbing is excluded from probing, not allowlisted; a user-declared anonymous
    route that redirects to the IdP is still a violation."""
    import asyncio

    # D12 (amended): plumbing is EXCLUDED from probing, not allowlisted. /signin legitimately
    # redirects straight to the IdP and /api/auth-config answers 200 anonymously -- neither may
    # yield a verdict. A USER-declared anonymous route that redirects to the IdP is still a violation.
    answers = {
        _CATCHALL_PROBE_PATH: "404 http://127.0.0.1:3000" + _CATCHALL_PROBE_PATH,
        "/signin": "200 https://localhost:9400/t/oauth2/v2.0/authorize?client_id=x",
        "/api/auth-config": "200 http://127.0.0.1:3000/api/auth-config",
        "/api/auth/session": "200 http://127.0.0.1:3000/api/auth/session",
        "/public": "200 https://localhost:9400/t/oauth2/v2.0/authorize?client_id=x",
        "/orders": "200 https://localhost:9400/t/oauth2/v2.0/authorize?client_id=x",
    }
    probed: list[str] = []

    def scripted(_method: str, url: str) -> str:
        """Answers a probe from the per-path answers table, recording the path probed."""
        path = urlsplit(url).path
        probed.append(path)
        return answers[path]

    plumbed = asyncio.run(check_auth(
        rec.batch(scripted), "t", ui_port=3000, routes=["/signin", "/public", "/orders"],
        api_routes=["/api/auth-config", "GET /api/auth/session"], service_urls=[],
        anonymous_routes=["/public"], idp_port=9400,
    ))
    by_route = {v["route"]: v["verdict"] for v in plumbed.report["verdicts"]}
    assert not {"/signin", "/api/auth-config", "/api/auth/session"} & set(probed), probed
    assert set(by_route) == {"/public", "/orders"}, by_route
    assert by_route == {"/public": "violation", "/orders": "protected"}, by_route
    assert not plumbed.passed and "/public" in plumbed.feedback and "/signin" not in plumbed.feedback, plumbed.feedback
    assert plumbed.report["anonymous_routes"] == ["/public"], "user allowlist semantics unchanged"


def _demo_evidence_and_floors(rec) -> None:
    """R51/D1/R147/D2: a pass needs a route proven protected, a route that errors signed out fails, the
    development boot retries unanswered probes once, the cap and timeout have code floors, and the
    default cap probes a large app whole."""
    import asyncio

    # R51 (audit3 D5): a pass needs evidence -- at least one non-public route proven protected, and no
    # violation. Every route 404ing, or an SPA shell with no API route to carry the verdict, proves
    # nothing about sign-in. Probes cut at the cap are counted (dropped_over_cap, R110), never a failure.
    from unittest.mock import patch

    def _check(answer: str):
        """Runs check_auth over two protected routes with every probe answered the same way."""
        return asyncio.run(check_auth(
            rec.every(answer), "t", ui_port=3000, routes=["/orders", "/admin"], api_routes=[], service_urls=[],
            anonymous_routes=[],
        ))

    lost = _check("404 http://127.0.0.1:3000/x")
    assert not lost.passed and "no route was proven protected" in lost.feedback, lost.feedback
    shell = _check("200 http://127.0.0.1:3000/")
    assert shell.report["spa_shell"] and not shell.passed and "no route was proven protected" in shell.feedback, shell.feedback
    guarded = _check("401 http://127.0.0.1:3000/x")
    assert guarded.passed and guarded.feedback == "auth enforcement verified on 2 probe(s)", guarded.feedback
    # D1: a route that errors signed out fails the check (-> failed_tests, the fixer), named with its
    # status, even when other routes are proven protected.
    crashed = _check("500 http://127.0.0.1:3000/x")
    assert not crashed.passed and "/orders answered 500 signed out" in crashed.feedback, crashed.feedback
    assert "before its handler runs" in crashed.feedback, crashed.feedback
    looped = _check("302 http://127.0.0.1:3000/x")
    assert "/orders ended in a redirect loop signed out" in looped.feedback, looped.feedback
    # The development boot retries unanswered probes once (a dev server compiling on first hit).
    before = len(rec.seen)
    _check("000 http://127.0.0.1:3000/x")
    assert len(rec.seen) - before == 2, "one batch, then one retry of the unanswered probes"
    # R147 (R120): the cap and the curl timeout have code floors (40 probes, 15 seconds) that a setting
    # can only raise. A cap of 1 still probes both routes, and a 1-second timeout still waits 15.
    with patch.object(config, "AUTH_GATE_MAX_PROBES", 1), patch.object(config, "AUTH_GATE_CURL_TIMEOUT_SECONDS", 1):
        floored = _check("401 http://127.0.0.1:3000/x")
    assert floored.passed and floored.report["dropped_over_cap"] == 0 and floored.report["probed"] == 2, floored.report
    assert floored.feedback == "auth enforcement verified on 2 probe(s)", floored.feedback
    assert "--max-time 15 " in shlex.split(rec.seen[-1])[4] and len(rec.stdins[-1].decode().splitlines()) == 3, rec.seen[-1]  # catch-all + 2 routes
    # D2: the default cap probes a large app whole -- 120 routes, nothing dropped.
    many = asyncio.run(check_auth(rec.every("401 http://127.0.0.1:3000/x"), "t", ui_port=3000,
                                  routes=[f"/p{i}" for i in range(120)], api_routes=[], service_urls=[], anonymous_routes=[]))
    assert (many.report["probed"], many.report["dropped_over_cap"]) == (120, 0), (many.report["probed"], many.report["dropped_over_cap"])


def _demo() -> None:
    """Self-check of the pure classifier: `cd agent && uv run python -m src.gates.auth_gate`."""
    _demo_classifier()
    rec = _demo_recorder()
    _demo_one_exec(rec)
    _demo_spa_shell(rec)
    _demo_plumbing_excluded(rec)
    _demo_evidence_and_floors(rec)
    print("auth_gate self-check: ok")

if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.gates.auth_gate
    _demo()
