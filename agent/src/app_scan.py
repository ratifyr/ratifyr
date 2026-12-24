"""The appscan input document and its "could not run" records (appscan Step 4, 4E): what e2e_nodes hands
provider.run_app_scan for each boot, and what it stores when a scan cannot run.

One document per boot: the development boot asks for DEV_CHECKS (the signed-out probe), the production boot for
PROD_CHECKS (the route check, Lighthouse, the UI probe and ZAP; appscan runs ZAP last whatever the order). The
document is the only place a credential travels (the container's stdin): `run` masks the result and its error
text with every credential value in it -- appscan's own secret_values, so ratifyr masks exactly what appscan
masks -- and leaves only the bearers and cookies registered under the thread before the container starts (never
a localStorage value, which may be a short word that would garble later text). Every setting reaches the scan through
`input_settings` (a scan ignores its environment), read live through config's appscan binding.

A scan that cannot run is not measured: a refused document, a provider error or a container that printed no
result comes back from `run` as (None, reason), and `not_measured` gives each check's "could not run" record --
no failed_tests entry, no fix lap, no red gate.

Pure except `read_sessions`, `read_ca` and `run`. `cd agent && uv run python -m src.app_scan`.
"""

from __future__ import annotations

import json
import logging
import shlex
from typing import Any
from urllib.parse import urlsplit

from appscan import input as scan_input
from appscan import settings as appscan_settings
from ratifyr_report import redaction

from . import config, repo_files, route_model, run_activity

logger = logging.getLogger(__name__)

DEV_CHECKS = ("routes_signed_out",)
PROD_CHECKS = ("routes", "lighthouse", "ui", "zap")
# appscan's check -> the e2e key its record is stored under (the keys e2e used before appscan).
RECORD_KEYS = {"routes_signed_out": "auth_check", "routes": "prod_routes", "lighthouse": "lighthouse",
               "ui": "ui_probe", "zap": "zap"}
# appscan's input schema caps a route or anonymous path at this length; a longer one refuses the whole document.
PATH_MAX_CHARS = 512
# appscan's input schema's settings.deadline_seconds range (input-1.json); a value outside refuses the document.
DEADLINE_RANGE = (60, 86400)
_ACCESS = ("anonymous", "signed_in", "roles")


def _sendable(path: Any) -> bool:
    """Whether the input schema takes `path` as a route or anonymous path: absolute and not over the cap. A
    launch report is agent-written; one bad path must not refuse the whole scan."""
    return isinstance(path, str) and path.startswith("/") and len(path) <= PATH_MAX_CHARS


def dev_targets(port: int, service_urls: list[str]) -> list[dict[str, Any]]:
    """The development boot's targets: the app on localhost (a dev server listening on ::1 only answers there,
    as the suite and the readiness probe reach it) and each supporting service (e2e["service_urls"]) as api."""
    return [{"url": f"http://localhost:{port}", "tier": "ui"}, *({"url": url, "tier": "api"} for url in service_urls)]


def prod_targets(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """_prod_scan_targets' rows as targets: a ui tier on localhost (the saved persona sessions belong to that
    origin, so a browser check opening 127.0.0.1 would carry none), an api tier on 127.0.0.1, each with its
    framework (ZAP's per-framework default filters)."""
    return [{"url": f"http://localhost:{urlsplit(row['base_url']).port}" if row["tier"] == "ui" else row["base_url"],
             "tier": row["tier"], **({"framework": row["framework"]} if row.get("framework") else {})} for row in rows]


def _wire(value: Any) -> Any:
    """A setting's value as settings.overrides takes it: a set as a sorted list, anything else as it is."""
    return sorted(value) if isinstance(value, (set, frozenset)) else value


def input_settings(*, filters: list[dict[str, Any]], safe_methods_only: bool) -> dict[str, Any]:
    """The settings block from live config: every appscan setting as an override (through config's binding, so
    UI_PROBE_TIMEOUT_SECONDS carries E2E_LIGHTHOUSE_TIMEOUT_SECONDS), the ZAP alert filters
    (repo_auth_settings.get_zap_filters, only the fields the schema takes: a stored row also names who added it)
    with safe_methods_only, and the scan's deadline. Lighthouse's and ZAP's numbers go as overrides only: the
    block's named fields would carry the same values, plus schema ranges narrower than ratifyr's that would
    refuse the whole scan. No ratifyr value can refuse the document: the deadline is clamped to the schema's
    DEADLINE_RANGE and an override appscan's own parser would refuse is left out (the scan then uses appscan's
    default), each with a warning naming the setting."""
    low, high = DEADLINE_RANGE
    deadline = config.APP_SCAN_DEADLINE_SECONDS
    if not low <= deadline <= high:
        logger.warning("app scan: APP_SCAN_DEADLINE_SECONDS=%s is outside appscan's %s-%s seconds; %s is sent",
                       deadline, low, high, min(max(deadline, low), high))
    return {
        "deadline_seconds": min(max(deadline, low), high),
        "zap": {"safe_methods_only": safe_methods_only,
                "filters": [{key: row[key] for key in ("rule_id", "path", "reason") if key in row} for row in filters]},
        "overrides": _overrides(),
    }


def _overrides() -> dict[str, Any]:
    """Every appscan setting's live value as settings.overrides takes it, read by appscan's own parser first as the
    scan will read it (a list joined with commas). One it would refuse -- a ratifyr value outside appscan's
    range, such as a 0 where appscan takes 1 or more -- is left out with a warning, never sent to refuse the
    whole document."""
    out: dict[str, Any] = {}
    for name, (_env, _default, parse) in appscan_settings._ENV.items():
        value = _wire(getattr(appscan_settings, name))
        try:
            parse(",".join(value) if isinstance(value, list) else str(value))
        except ValueError as exc:
            logger.warning("app scan: setting %s=%r is outside what appscan takes (%s); the scan uses appscan's "
                           "default for %s", config._APPSCAN_BORROWED.get(name, name), value, exc, name)
            continue
        out[name] = value
    return out


def input_routes(
    *, ui_routes: list[str], launch_routes: list[str], api_routes: list[str], rules: list[dict[str, Any]],
    touched: set[str], personas_by_route: dict[str, str | None],
) -> list[dict[str, Any]]:
    """The document's routes, in this order: each UI route (GET, ui; source launch when the launch report named
    it, else spec), each launch API route (split_method, api, source api), and each plan access rule that
    route_model.unprobeable accepts (its route as written, method, origin as tier, access and roles; source rule
    for GET or any method -- sent as GET -- else rule_write). Each carries `touched` (in `touched`, by the text
    given) and, on the ui tier, `credential`: personas_by_route's persona slug, or None (signed out) -- build it
    with _route_storage_states over the UI routes and the rules' routes; a route missing from it opens with the
    tier default (the widest persona), as _route_storage_states falls back. An api route carries none: the browser
    checks never open it and the route check and ZAP always send the tier default -- and appscan 1.0.0's
    scan._page_states gives a page the first route's credential whatever its tier, so an api route's None would
    open a ui page on the same path signed out. A path the schema would refuse (_sendable) is left out."""
    out: list[dict[str, Any]] = []

    def add(path: Any, tier: str, method: str, source: str, **extra: Any) -> None:
        """Appends one route, unless the schema would refuse its path."""
        if not _sendable(path):
            return
        seat = {"credential": personas_by_route[path]} if tier == "ui" and path in personas_by_route else {}
        out.append({"path": path, "method": method, "tier": tier, "source": source, **extra,
                    "touched": path in touched, **seat})

    launch = set(launch_routes)
    for route in ui_routes:
        add(route, "ui", "GET", "launch" if route in launch else "spec")
    for raw in api_routes:
        method, path = route_model.split_method(str(raw))
        add(path, "api", method, "api")
    for rule in rules:
        entry = _rule_route(rule)
        if entry:
            add(**entry)
    return out


def _rule_route(rule: Any) -> dict[str, Any] | None:
    """input_routes' arguments for one plan access rule, or None when route_model.unprobeable refuses it or its
    write method is not letters (the schema takes letters only)."""
    if not isinstance(rule, dict) or route_model.unprobeable(rule):
        return None
    method = str(rule.get("method") or "*").upper()
    write = method not in ("*", "GET")
    if write and not method.isalpha():
        return None
    return {"path": rule.get("route_as_written") or rule.get("route"),
            "tier": "api" if rule.get("origin") == "api" else "ui",
            "method": method if write else "GET", "source": "rule_write" if write else "rule",
            **({"access": rule["access"]} if rule.get("access") in _ACCESS else {}),
            "roles": [str(role) for role in rule.get("roles") or []]}


def start_file_lists(rules: Any, anonymous: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """appscan.json's `routes` and `anonymous` (appscan 5E): each plan access rule _rule_route accepts, in the start
    file's shape (path, method, tier, access, roles: no source, touched or credential), and each anonymous-allowlist
    pattern the schema takes. What a scan of the repository outside ratifyr (its CI workflow) checks. Pure."""
    routes = []
    for rule in rules if isinstance(rules, list) else []:
        entry = _rule_route(rule)
        if entry and _sendable(entry["path"]):
            routes.append({k: entry[k] for k in ("path", "method", "tier", "access", "roles") if entry.get(k)})
    return routes, [p for p in anonymous if _sendable(p)] if isinstance(anonymous, list) else []


def input_credentials(states: dict[str, dict[str, Any]], bearer: str | None) -> list[dict[str, Any]]:
    """One ui credential per saved persona session ({persona slug: storage state}, the widest first: the ui
    tier's default, which the route check and ZAP send), and the api tier's bearer (_mint_persona_bearer) when
    one was minted."""
    return [*({"name": slug, "tier": "ui", "storage_state": state} for slug, state in states.items()),
            *([{"tier": "api", "bearer": bearer}] if bearer else [])]


def build_input(
    *, targets: list[dict[str, Any]], routes: list[dict[str, Any]], anonymous: list[str], idp_origin: str | None,
    ca_pem: str, credentials: list[dict[str, Any]], design: dict[str, Any] | None, checks: tuple[str, ...] | list[str],
    settings: dict[str, Any],
) -> dict[str, Any]:
    """The input document (appscan schema/input-1.json). `idp_origin` may be any URL on the identity provider
    (e2e["idp_url"]): only its origin is sent. A route whose credential names no ui credential here (its saved
    session could not be read) opens with the tier default, as _route_storage_states falls back. Credentials
    appear only under `credentials`."""
    named = {c.get("name") for c in credentials if c.get("tier", "ui") == "ui"}
    idp = urlsplit(idp_origin or "")
    origin = f"{idp.scheme}://{idp.netloc}" if idp.scheme in ("http", "https") and idp.netloc else ""
    return {
        "schema_version": 1,
        "targets": targets,
        "routes": [r if r.get("credential") is None or r["credential"] in named
                   else {k: v for k, v in r.items() if k != "credential"} for r in routes],
        "anonymous": [path for path in anonymous if _sendable(path)],
        "identity": {**({"idp_origin": origin} if origin else {}), **({"ca_pem": ca_pem} if ca_pem else {})},
        "credentials": credentials,
        "design": design,
        "checks": list(checks),
        "settings": settings,
    }


async def read_sessions(provider: Any, thread_id: str, files: list[str]) -> dict[str, dict[str, Any]]:
    """{file: storage state} for the saved persona sessions (repo-relative, from _saved_sessions), read as
    agent:verify (repo_files.read_repo_file). One that cannot be read, is not JSON or that the input schema would
    refuse is left out -- its routes then open with the tier default -- and logged by name only."""
    root = scan_input.schema("input")
    out: dict[str, dict[str, Any]] = {}
    for file in files:
        state: Any = None
        try:
            state = json.loads(await repo_files.read_repo_file(provider, thread_id, file) or "")
        except (ValueError, RecursionError):
            pass
        if scan_input.problems(state, {"$ref": "#/$defs/storage_state"}, root):
            logger.warning("app scan: saved session %s is missing or not a storage state; its routes open with the "
                           "default session", file)
            continue
        out[file] = state
    return out


async def read_ca(provider: Any, thread_id: str, path: str | None) -> str:
    """The run's merged CA bundle (idp_overrides["SSL_CERT_FILE"]: the system roots and the fake IdP's CA) as
    text, read as platform; "" without one. Raises RuntimeError when it cannot be read: probing the IdP without
    it would read as errors, so the caller records the scan as not measured."""
    if not path:
        return ""
    got = await provider.exec_in_sandbox(thread_id, f"cat {shlex.quote(path)}", runs_as="platform")
    if not got.ok or not (got.stdout or "").strip():
        raise RuntimeError(f"the CA bundle {path} could not be read (exit {got.returncode})")
    return str(got.stdout)


async def run(provider: Any, thread_id: str, doc: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """(appscan's result, "") or (None, why it could not run). The document is checked first (a refused one
    never starts a container). The result and any error text of this call are masked with every credential value
    in the document (appscan's own secret_values and mask_result, so ratifyr masks exactly what appscan masks: a
    closed field is never rewritten, and one holding a value outside its vocabulary fails its check); only the bearers
    and cookies stay registered under the thread for later text (_thread_secrets). A result is returned whatever
    its checks say: one that failed or timed out says so in result["checks"]. SandboxInUseElsewhere and
    cancellation propagate."""
    from appscan import scan as appscan_scan  # lazy: it loads appscan's report renderer

    try:
        loaded = scan_input.load(doc)
    except scan_input.InputError as exc:
        return None, _masked(thread_id, f"appscan refused the input document: {exc}")
    redaction.register_secrets(thread_id, *_thread_secrets(loaded))
    every = [*redaction.secrets_for(thread_id), *appscan_scan.secret_values(loaded)]  # this call's masking only
    try:
        got = await provider.run_app_scan(thread_id, doc, deadline_seconds=scan_input.deadline_seconds(doc))
    except run_activity.SandboxInUseElsewhere:
        raise  # another process owns this sandbox: not this scan's failure
    except Exception as exc:  # noqa: BLE001 -- a scan that cannot run is a measurement gap, never a crash
        why = redaction.mask_known(f"the app scan could not run: {exc}", every)
        logger.warning("app scan for thread_id=%s: %s", thread_id, why)  # masked, no traceback: it would not be
        return None, why
    if not _readable(got.result):
        return None, redaction.mask_known(got.error or "the app scan printed no result", every)
    result: dict[str, Any] = appscan_scan.mask_result(got.result, every)
    return result, ""


def _readable(result: Any) -> bool:
    """Whether `result` has the shape appscan prints (checks, findings and summary), so mask_result and every gate
    can read it; anything else is a run that printed no result, never a crash."""
    return (isinstance(result, dict) and isinstance(result.get("checks"), dict)
            and isinstance(result.get("findings"), list) and isinstance(result.get("summary"), dict))


def _thread_secrets(loaded: dict[str, Any]) -> list[str]:
    """The credential values that stay registered under the thread after a scan, as e2e registered them before
    appscan: each bearer (the token and the header) and each cookie (a cookie header and every cookie's value).
    Never a localStorage value: one may be a short word ("dark", "true") that would garble every later
    failed_tests entry and fix prompt of the thread; it is masked in this scan's result only."""
    from appscan import scan as appscan_scan

    cookies_only = [{**c, "storage_state": {**c["storage_state"], "origins": []}} if c.get("storage_state") else c
                    for c in loaded["credentials"]]
    return appscan_scan.secret_values({**loaded, "credentials": cookies_only})


def _masked(thread_id: str, text: str) -> str:
    """`text` with this thread's registered secrets masked."""
    return redaction.mask_known(text, redaction.secrets_for(thread_id))


def not_measured(check: str, reason: str) -> dict[str, Any] | None:
    """`check`'s record when it could not run, in the shape e2e stored before appscan (criteria 7, 13 and 14 read
    these as not measured): the signed-out probe's probe_error record, the route check's and ZAP's failed
    records, no Lighthouse record, the UI probe's not_measured record. Without run_id and lap (stamped); the
    fields only the caller knows start empty: auth_check's anonymous_routes, prod_routes' unchecked_tiers,
    ui_probe's over_cap and notices."""
    if check == "routes_signed_out":
        return {"spa_shell": False, "probed": 0, "dropped_over_cap": 0, "anonymous_routes": [], "verdicts": [],
                "passed": False, "probe_error": True, "feedback": f"the signed-out probe could not run: {reason}"}
    if check == "routes":
        return {"status": "failed", "boot": "production", "rows": [], "probed": 0, "over_cap": 0, "passed": False,
                "unchecked_tiers": [], "reason": reason}
    if check == "zap":
        return {"status": "failed", "boot": "production", "passes": [], "alerts": [], "filtered": [], "elapsed": None,
                "reason": reason, "targets": [], "seed_count": 0, "mapped": None, "unseen": None}
    if check == "ui":
        return {"status": "not_measured", "reason": reason, "blocking": [], "advisory": [], "viewports": [],
                "screenshots": [], "errors": [], "routes_checked": 0, "over_cap": 0, "notices": []}
    if check == "lighthouse":
        return None
    raise ValueError(f"not an appscan check: {check!r}")


def measured(check: str, record: dict[str, Any]) -> bool:
    """Whether `check`'s record reads as a measurement to the gates (criteria 7, 13 and 14): a signed-out probe
    without probe_error, a complete route check or ZAP scan, a UI probe that is not not_measured, any Lighthouse
    record. not_measured's records never do."""
    if check == "routes_signed_out":
        return not record.get("probe_error")
    if check in ("routes", "zap"):
        return record.get("status") == "complete"
    if check == "ui":
        return record.get("status") != "not_measured"
    return True


def stamped(record: dict[str, Any] | None, run_id: Any, lap: Any) -> dict[str, Any] | None:
    """`record` stamped with this run and report lap (the report gate counts only a check of THIS tree)."""
    return None if record is None else {**record, "run_id": run_id, "lap": lap}


# ---- self-check ----

_TID = "app-scan-demo"
_BEARER = "Bearer planted-bearer-aaaa"
_COOKIE = "planted-cookie-aaaa"
_STORED = "planted-state-aaaa"


def _state(cookie: str) -> dict[str, Any]:
    """A saved Playwright session for the app on localhost."""
    return {"cookies": [{"name": "session", "value": cookie, "domain": "localhost", "path": "/", "httpOnly": True}],
            "origins": [{"origin": "http://localhost:3100", "localStorage": [{"name": "t", "value": _STORED}]}]}


class _Box:
    """A provider stand-in: files `cat` can read, and one app-scan outcome (an AppScanRun or an exception).
    Records each scan's document, deadline and the thread's registered secrets at the moment it started."""

    def __init__(self, files: dict[str, str] | None = None, outcome: Any = None) -> None:
        """Nothing run yet."""
        self.files, self.outcome = files or {}, outcome
        self.scans: list[tuple[dict[str, Any], int, frozenset[str]]] = []

    async def exec_in_sandbox(self, session_id: str, command: str, *, runs_as: str, **_: Any) -> Any:
        """`cat <file>`: the file's text, or exit 1."""
        from .sandbox.provider import ExecResult

        path = shlex.split(command)[1]
        return ExecResult(0, self.files[path], "") if path in self.files else ExecResult(1, "", f"cat: {path}: No such file or directory")

    async def run_app_scan(self, session_id: str, doc: dict[str, Any], *, deadline_seconds: int) -> Any:
        """Records the call, then returns or raises the outcome."""
        self.scans.append((doc, deadline_seconds, redaction.secrets_for(session_id)))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


_RULES = [
    {"id": "R1", "origin": "ui", "method": "GET", "route": "/about", "route_as_written": "/About", "access": "anonymous", "roles": []},
    {"id": "R2", "origin": "api", "method": "post", "route": "/api/orders", "access": "roles", "roles": ["admin"]},
    {"id": "R3", "origin": "ui", "method": "*", "route": "/signin", "access": "anonymous", "roles": []},  # plumbing
]
_PERSONAS = [{"name": "Reader", "slug": "reader", "roles": ["reader"]},
             {"name": "Admin", "slug": "admin", "roles": ["admin", "reader"]}]


def _demo_routes() -> list[dict[str, Any]]:
    """Case 1: a launch route, a spec route, POST /api/x, a GET rule, a write rule and an unprobeable rule give
    five entries, each with touched, and each ui one with its credential (a SIGNED_OUT rule's is None; an api
    route carries none); a path the schema would refuse is left out; a route missing from personas_by_route opens
    with the tier default."""
    from . import access_rules

    ui_routes = ["/", "/notes/1", "relative", "/" + "x" * PATH_MAX_CHARS]
    by_route: dict[str, str | None] = {}
    for path in [*ui_routes, "/About"]:  # as _route_storage_states chooses (every session saved)
        choice = access_rules.persona_for_route(_RULES, _PERSONAS, path)
        by_route[path] = choice["slug"] if isinstance(choice, dict) else None
    routes = input_routes(ui_routes=ui_routes, launch_routes=["/"], api_routes=["POST /api/x"], rules=_RULES,
                          touched={"/notes/1"}, personas_by_route=by_route)
    got = [(r["path"], r["source"], r["tier"], r["method"], r["touched"], r.get("credential", "default")) for r in routes]
    assert got == [("/", "launch", "ui", "GET", False, "admin"), ("/notes/1", "spec", "ui", "GET", True, "admin"),
                   ("/api/x", "api", "api", "POST", False, "default"), ("/About", "rule", "ui", "GET", False, None),
                   ("/api/orders", "rule_write", "api", "POST", False, "default")], got
    assert (routes[3]["access"], routes[4]["access"], routes[4]["roles"]) == ("anonymous", "roles", ["admin"]), routes
    lists = start_file_lists([*_RULES, {"route": "relative"}], ["/", "/public/**", "x", 3])
    assert lists == ([{"path": "/About", "method": "GET", "tier": "ui", "access": "anonymous"},
                      {"path": "/api/orders", "method": "POST", "tier": "api", "access": "roles", "roles": ["admin"]}],
                     ["/", "/public/**"]), lists
    assert start_file_lists(None, None) == ([], []), "a plan without rules: nothing"
    unseated = input_routes(ui_routes=["/x"], launch_routes=[], api_routes=[], rules=[], touched=set(), personas_by_route={})
    assert unseated == [{"path": "/x", "method": "GET", "tier": "ui", "source": "spec", "touched": False}], unseated
    return routes


def _demo_document(routes: list[dict[str, Any]]) -> dict[str, Any]:
    """Case 2, the document: appscan loads it, the ui target is on localhost and the api one on 127.0.0.1, only
    the IdP's origin goes, a route naming an unread session falls back to the default, and no credential value
    appears outside `credentials`."""
    rows = [{"base_url": "http://127.0.0.1:3100", "tier": "ui", "credential": None, "framework": "next", "log": "/l/web"},
            {"base_url": "http://127.0.0.1:3101", "tier": "api", "credential": None, "framework": "", "log": "/l/api"}]
    credentials = input_credentials({"admin": _state(_COOKIE), "reader": _state("planted-cookie-bbbb")}, _BEARER)
    doc = build_input(targets=prod_targets(rows), routes=[*routes, {"path": "/ghost", "credential": "gone"}],
                      anonymous=["/About", "about"], idp_origin="https://localhost:3120/t/v2.0", ca_pem="demo bundle",
                      credentials=credentials, design=None, checks=PROD_CHECKS,
                      settings=input_settings(filters=[], safe_methods_only=False))
    loaded = scan_input.load(doc)
    assert [(t["url"], t["tier"], t.get("framework")) for t in loaded["targets"]] == [
        ("http://localhost:3100", "ui", "next"), ("http://127.0.0.1:3101", "api", None)], loaded["targets"]
    assert loaded["identity"] == {"idp_origin": "https://localhost:3120", "ca_pem": "demo bundle"}, loaded["identity"]
    assert loaded["checks"] == list(PROD_CHECKS) and loaded["anonymous"] == ["/About"], loaded
    assert "credential" not in doc["routes"][-1] and doc["routes"][0]["credential"] == "admin", doc["routes"]
    assert [c.get("name") for c in loaded["credentials"]] == ["admin", "reader", None], "widest first: the ui default"
    outside = json.dumps({k: v for k, v in doc.items() if k != "credentials"})
    assert not any(v in outside for v in (_COOKIE, "planted-cookie-bbbb", _STORED, "planted-bearer-aaaa")), outside
    dev = scan_input.load(build_input(targets=dev_targets(3000, ["http://127.0.0.1:5000"]), routes=routes[:3],
                                      anonymous=[], idp_origin=None, ca_pem="", credentials=[], design=None,
                                      checks=DEV_CHECKS, settings=input_settings(filters=[], safe_methods_only=False)))
    assert [t["url"] for t in dev["targets"]] == ["http://localhost:3000", "http://127.0.0.1:5000"], dev["targets"]
    assert dev["identity"] == {"idp_origin": "", "ca_pem": ""} and dev["checks"] == ["routes_signed_out"], dev
    # appscan's scan._page_states gives a page the FIRST route's credential, whatever its tier: an api route on the
    # same path as a ui rule comes first, so it must carry none, or that page would open signed out.
    from appscan import scan as appscan_scan

    admin_rule = {"id": "R9", "origin": "ui", "method": "GET", "route": "/admin", "access": "roles", "roles": ["admin"]}
    shared = scan_input.load(build_input(
        targets=prod_targets(rows), routes=input_routes(ui_routes=[], launch_routes=[], api_routes=["GET /admin"], rules=[admin_rule],
                                                        touched=set(), personas_by_route={"/admin": "admin"}),
        anonymous=[], idp_origin=None, ca_pem="", credentials=credentials, design=None, checks=PROD_CHECKS,
        settings=input_settings(filters=[], safe_methods_only=False)))
    assert appscan_scan._page_states(shared, ["/admin"])[1].get("/admin") == _state(_COOKIE), "never signed out by an api route"
    return doc


def _demo_run(doc: dict[str, Any]) -> None:
    """Case 2, the call: the cookies and the bearer are registered under the thread before the container starts,
    a localStorage value never is; the result and the error text are masked with all of them; a provider error, a
    run with no result and a refused document each give (None, reason), the last without starting anything;
    SandboxInUseElsewhere propagates."""
    import asyncio

    from .sandbox.provider import AppScanRun

    empty = {"summary": {"degraded": []}, "findings": [], "checks": {}}
    box = _Box(outcome=AppScanRun({**empty, "auth_check": {"feedback": f"saw {_COOKIE} and {_STORED}"}}, (), ""))
    result, why = asyncio.run(run(box, _TID, doc))
    sent, deadline, known = box.scans[0]
    assert sent is doc and deadline == config.APP_SCAN_DEADLINE_SECONDS and why == "", (deadline, why)
    assert {_COOKIE, "planted-cookie-bbbb", "planted-bearer-aaaa", _BEARER} <= known, "registered before the call"
    assert result == {**empty, "auth_check": {"feedback": "saw <redacted> and <redacted>"}}, result
    assert _STORED not in known and _STORED not in redaction.secrets_for(_TID), "a localStorage value is masked here only"
    # appscan's own masking: a field outside its vocabulary fails its check closed (no record, no findings, the
    # summary worked out again); the other checks' findings keep their closed fields and lose the credentials.
    odd = AppScanRun({"summary": {"degraded": [], "gating": 2}, "checks": {"zap": {"status": "ok"}},
                      "findings": [{"tool": "zap", "gating": True}, {"tool": "routes", "gating": True, "title": f"near {_COOKIE}"}],
                      "zap": {"alerts": [{"risk": "High", "name": f"near {_COOKIE}"}, {"risk": _COOKIE}]}}, (), "")
    result, why = asyncio.run(run(_Box(outcome=odd), _TID, doc))
    assert result is not None and why == "" and result["zap"] is None, result
    assert result["findings"] == [{"tool": "routes", "gating": True, "title": "near <redacted>"}], result
    assert result["checks"]["zap"]["status"] == "failed" and result["summary"]["degraded"] == ["zap"], result
    assert result["summary"]["gating"] == 1, result
    for outcome, want in ((RuntimeError(f"app scan: not supported near {_COOKIE} or {_STORED}"),
                           "the app scan could not run: app scan: not supported near <redacted> or <redacted>"),
                          (AppScanRun(None, (), "app scan: exit 2 and no result: boom"), "app scan: exit 2 and no result: boom"),
                          (AppScanRun({"oops": 1}, (), ""), "the app scan printed no result"),
                          (AppScanRun({"checks": {}, "findings": {}, "summary": {}}, (), ""), "the app scan printed no result")):
        assert asyncio.run(run(_Box(outcome=outcome), _TID, doc)) == (None, want), want
    refused = _Box(outcome=AppScanRun(empty, (), ""))
    result, why = asyncio.run(run(refused, _TID, {**doc, "targets": [{"url": "ftp://x"}]}))
    assert result is None and "refused the input document" in why and "targets[0].url" in why and not refused.scans, why
    try:
        asyncio.run(run(_Box(outcome=run_activity.SandboxInUseElsewhere(_TID)), _TID, doc))
        raise AssertionError("SandboxInUseElsewhere must propagate")
    except run_activity.SandboxInUseElsewhere:
        pass


def _demo_reads() -> None:
    """read_sessions keeps only the sessions that parse as storage states; read_ca reads the bundle, "" without
    one, and raises when it cannot be read."""
    import asyncio

    box = _Box(files={"t/.auth/admin.json": json.dumps(_state(_COOKIE)), "t/.auth/bad.json": "{not json",
                      "t/.auth/odd.json": json.dumps({"cookies": 5}), "/ca/bundle.pem": "-----BEGIN CERTIFICATE-----"})
    files = ["t/.auth/admin.json", "t/.auth/bad.json", "t/.auth/odd.json", "t/.auth/gone.json"]
    assert asyncio.run(read_sessions(box, _TID, files)) == {"t/.auth/admin.json": _state(_COOKIE)}
    assert asyncio.run(read_ca(box, _TID, "/ca/bundle.pem")) == "-----BEGIN CERTIFICATE-----"
    assert asyncio.run(read_ca(box, _TID, None)) == ""
    try:
        asyncio.run(read_ca(box, _TID, "/ca/missing.pem"))
        raise AssertionError("an unreadable CA bundle must raise")
    except RuntimeError as exc:
        assert "could not be read" in str(exc), exc


def _demo_settings() -> None:
    """Case 3: input_settings follows live config (E2E_ROUTES_MAX; the UI probe's budget borrows Lighthouse's),
    sends every appscan setting and only the filter fields the schema takes, and appscan loads and binds it."""
    from unittest import mock

    filters = [{"rule_id": "10038", "path": "/api/**", "reason": "json api", "added_by": "someone", "added_at": "2026-12-01"}]
    with mock.patch.object(config, "E2E_ROUTES_MAX", 5), mock.patch.object(config, "E2E_LIGHTHOUSE_TIMEOUT_SECONDS", 40):
        block = input_settings(filters=filters, safe_methods_only=True)
    assert set(block["overrides"]) == set(appscan_settings._ENV), sorted(set(appscan_settings._ENV) ^ set(block["overrides"]))
    assert (block["overrides"]["E2E_ROUTES_MAX"], block["overrides"]["UI_PROBE_TIMEOUT_SECONDS"]) == (5, 40), block
    assert block["overrides"]["LIGHTHOUSE_BLOCKING_AUDITS"] == sorted(config.LIGHTHOUSE_BLOCKING_AUDITS)
    assert block["zap"] == {"safe_methods_only": True, "filters": [{"rule_id": "10038", "path": "/api/**", "reason": "json api"}]}
    assert block["deadline_seconds"] == config.APP_SCAN_DEADLINE_SECONDS
    doc = build_input(targets=dev_targets(3000, []), routes=[], anonymous=[], idp_origin=None, ca_pem="", credentials=[],
                      design=None, checks=PROD_CHECKS, settings=block)
    view = scan_input.settings_view(scan_input.load(doc))
    assert (view.E2E_ROUTES_MAX, view.UI_PROBE_TIMEOUT_SECONDS, view.AUTH_GATE_MAX_PROBES) == (5, 40, config.AUTH_GATE_MAX_PROBES)
    assert view.LIGHTHOUSE_BLOCKING_AUDITS == config.LIGHTHOUSE_BLOCKING_AUDITS and view.ZAP_DIR == appscan_settings.defaults()["ZAP_DIR"]
    # No ratifyr value refuses the document: a deadline outside appscan's range is clamped, an override appscan's
    # parser refuses (a 0 timeout where it takes 1 or more) is left out for appscan's default, each named.
    from unittest import TestCase

    with mock.patch.object(config, "APP_SCAN_DEADLINE_SECONDS", 30), mock.patch.object(config, "E2E_LIGHTHOUSE_TIMEOUT_SECONDS", 0), \
            TestCase().assertLogs(logger, "WARNING") as warned:
        low = input_settings(filters=[], safe_methods_only=False)
    assert low["deadline_seconds"] == DEADLINE_RANGE[0] and "UI_PROBE_TIMEOUT_SECONDS" not in low["overrides"], low
    assert low["overrides"]["E2E_LIGHTHOUSE_TIMEOUT_SECONDS"] == 0, "appscan's own Lighthouse timeout takes any int"
    assert [m for m in warned.output if "APP_SCAN_DEADLINE_SECONDS=30" in m] and [m for m in warned.output if "E2E_LIGHTHOUSE_TIMEOUT_SECONDS=0" in m]
    scan_input.load(build_input(targets=dev_targets(3000, []), routes=[], anonymous=[], idp_origin=None, ca_pem="", credentials=[],
                                design=None, checks=PROD_CHECKS, settings=low))  # loads: nothing refused
    with mock.patch.object(config, "APP_SCAN_DEADLINE_SECONDS", 100000):
        assert input_settings(filters=[], safe_methods_only=False)["deadline_seconds"] == DEADLINE_RANGE[1]
    # config bounds them where it can: every appscan setting that takes 1 or more is a pos_int on ratifyr's side.
    for name, (_env, _default, parse) in appscan_settings._ENV.items():
        if parse is appscan_settings._pos_int:
            assert config._SETTINGS[config._APPSCAN_BORROWED.get(name, name)].parser == "pos_int", name


def _demo_not_measured() -> None:
    """Case 4: not_measured gives the records e2e stored before appscan, stamped adds run and lap."""
    assert not_measured("routes_signed_out", "boom") == {
        "spa_shell": False, "probed": 0, "dropped_over_cap": 0, "anonymous_routes": [], "verdicts": [], "passed": False,
        "probe_error": True, "feedback": "the signed-out probe could not run: boom"}
    assert not_measured("routes", "boom") == {
        "status": "failed", "boot": "production", "rows": [], "probed": 0, "over_cap": 0, "passed": False,
        "unchecked_tiers": [], "reason": "boom"}
    assert not_measured("zap", "boom") == {
        "status": "failed", "boot": "production", "passes": [], "alerts": [], "filtered": [], "elapsed": None,
        "reason": "boom", "targets": [], "seed_count": 0, "mapped": None, "unseen": None}
    assert not_measured("lighthouse", "boom") is None
    assert not_measured("ui", "boom") == {
        "status": "not_measured", "reason": "boom", "blocking": [], "advisory": [], "viewports": [], "screenshots": [],
        "errors": [], "routes_checked": 0, "over_cap": 0, "notices": []}
    assert not any(measured(c, not_measured(c, "boom") or {}) for c in RECORD_KEYS if c != "lighthouse")
    assert measured("zap", {"status": "complete"}) and not measured("zap", {"status": "incomplete"})
    assert measured("routes_signed_out", {"passed": True}) and measured("ui", {"status": "passed"})
    assert set(RECORD_KEYS) == set(scan_input.CHECKS) == {*DEV_CHECKS, *PROD_CHECKS}
    try:
        not_measured("sqlmap", "boom")
        raise AssertionError("an unknown check must raise")
    except ValueError:
        pass
    assert stamped(not_measured("zap", "x"), "r1", 2) == {**(not_measured("zap", "x") or {}), "run_id": "r1", "lap": 2}
    assert stamped(None, "r1", 2) is None


def _demo() -> None:
    """Self-check (4E cases 1-4; case 5 is config._demo_appscan_binding)."""
    try:
        _demo_run(_demo_document(_demo_routes()))
        _demo_reads()
        _demo_settings()
        _demo_not_measured()
    finally:
        redaction.forget_secrets(_TID)
    print("app_scan self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.app_scan
    from src.app_scan import _demo as _packaged_demo  # the package's module, not a second copy under __main__

    _packaged_demo()
