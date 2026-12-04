"""Route model (Auth Phase 3b.1, R3): how a planned or reported route becomes the concrete URLs the
route-security prober requests.

Keys stay access_rules' (`canonical_route`, `rule_key`, `route_matches`, `rule_for`, unchanged). This
module adds the probe side: a rule's `route_as_written` (or a reported path that passed
`reported_routes`) made concrete (`concrete_paths`), why a rule can't be probed (`unprobeable`), the
auth plumbing list and its matcher, and the prober's wire schema and slash re-probe rule
(re-exported from the dependency-free leaf `probe_schema`, rulings C1 and C8).

Pure: no I/O. `cd agent && uv run python -m src.route_model`.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .access_rules import (
    CATCH_ALL,
    MAX_ROUTE_SEGMENTS,
    MAX_ROUTE_WILDCARDS,
    OPTIONAL,
    PARAM,
    _token,
    route_as_written,
)
from .access_rules import matches_patterns as matches_patterns  # re-exported: R3's one matcher
from .access_rules import split_method as split_method  # re-exported
from .probe_schema import (  # re-exported: the prober's wire schema (ruling C1)
    ANSWER_FIELDS as ANSWER_FIELDS,
    ERRORS as ERRORS,
    HOP_FIELDS as HOP_FIELDS,
    INPUT_FIELDS as INPUT_FIELDS,
    OUTPUT_FIELDS as OUTPUT_FIELDS,
    REQUEST_FIELDS as REQUEST_FIELDS,
    REQUEST_KINDS as REQUEST_KINDS,
    RESULT_FIELDS as RESULT_FIELDS,
    TUNABLE_FIELDS as TUNABLE_FIELDS,
    VARIANTS as VARIANTS,
    FlowHop as FlowHop,
    ProbeAnswer as ProbeAnswer,
    ProbeInput as ProbeInput,
    ProbeOutput as ProbeOutput,
    ProbeRequest as ProbeRequest,
    ProbeResult as ProbeResult,
    ProbeTunables as ProbeTunables,
    is_slash_redirect as is_slash_redirect,  # R3's slash re-probe rule, shared with the prober (C8)
)

# D12: the platform's own auth plumbing (the SPA auth-config endpoint, the auth libraries' own
# sign-in, callback and sign-out paths) is never probed. Probing it as protected would make the fixer
# lock the very routes sign-in needs; as anonymous, /signin (which correctly redirects straight to the
# IdP) would fail every lap. A plan rule on it is `unprobeable(plumbing)`. Not a tunable: the prompt
# and the templates name exactly these. Matched by `matches_patterns`, so case doesn't matter.
# `/api/auth` sits beside `/api/auth/*` because C9 covers a catch-all only in every form: Auth.js's
# `api/auth/[...nextauth]` canonicalises to `/api/auth/{**}`, whose absent form is `/api/auth`.
# ponytail: /api/auth/* is Auth.js's whole namespace -- an app could hide a real endpoint there
# unprobed; 3b.2's inventory closes that.
AUTH_PLUMBING_ROUTES: tuple[str, ...] = (
    "/api/auth-config", "/auth-config", "/api/auth", "/api/auth/*", "/signin", "/signin-oidc",
    "/signout-callback-oidc", "/authentication/*", "/logout", "/log-out", "/signout", "/sign-out",
    "/MicrosoftIdentity/*",
)

# R147 (R120: nothing configurable narrows an auth verification to vacuity): the per-request
# deadline's code floor, which the AUTH_GATE_CURL_TIMEOUT_SECONDS setting can only raise, applied at
# the point of use. A 1-second deadline turns a slow open route (a dev server compiling on first hit)
# into an "unanswered" that never fails. A security floor, not a knob.
AUTH_GATE_MIN_CURL_TIMEOUT_SECONDS = 15

UNPROBEABLE = "unprobeable"
UNPROBEABLE_PLUMBING = "unprobeable(plumbing)"
# R2: the methods the prober ever sends (never OPTIONS or HEAD); a reported route naming another is dropped.
PROBE_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

# R6: a reported or spec-mined path is probed only when it is a plain absolute path -- no whitespace,
# query, fragment, userinfo or backslash.
_REPORTED_PATH_RE = re.compile(r"/[^\s?#@\\]*")
# R3: a segment still holding one of these after substitution can't be requested as written.
_UNPROBEABLE_CHARS = frozenset("{}[]<>:*")


def reported_routes(routes: Any) -> list[tuple[str, str]]:
    """R6's filter for agent-reported and spec-mined routes: `split_method` first, then only a
    PROBE_METHODS method and a path matching `^/[^\\s?#@\\\\]*$` are kept. (METHOD, path) pairs,
    deduplicated, first one first."""
    out: list[tuple[str, str]] = []
    for raw in routes or []:
        if isinstance(raw, str):
            method, path = split_method(raw)
            if method in PROBE_METHODS and _REPORTED_PATH_RE.fullmatch(path):
                out.append((method, path))
    return list(dict.fromkeys(out))


def is_plumbing(route: Any) -> bool:
    """Whether `route` is auth plumbing (sign-in callbacks and the like) that no access rule may govern."""
    return matches_patterns(route, AUTH_PLUMBING_ROUTES)


def concrete_paths(path: Any) -> list[str]:
    """Every concrete path `path` names (R3): a rule's `route_as_written`, else its route, or a
    reported path that passed `reported_routes`. Each `{}` becomes `1`; each `{?}` is absent, then
    `1`; each `{**}` is absent, then `1/2`; every combination, absent first, each form judged on its
    own. Literal segments keep their case, and a trailing slash is kept. [] when the route is
    unprobeable: a literal segment holds one of `{ } [ ] < > : *`, or the route is past access_rules'
    shape caps (fail closed)."""
    text = route_as_written(path)
    segments = [s for s in text.split("/") if s]
    tokens = [_token(s.lower(), i == len(segments) - 1) for i, s in enumerate(segments)]
    if len(segments) > MAX_ROUTE_SEGMENTS or sum(t in (OPTIONAL, CATCH_ALL) for t in tokens) > MAX_ROUTE_WILDCARDS:
        return []
    forms: list[list[str]] = [[]]
    for segment, token in zip(segments, tokens):
        expanded = _expand_forms(forms, segment, token)
        if expanded is None:
            return []
        forms = expanded
    slash = "/" if text.endswith("/") else ""
    return list(dict.fromkeys("/" + "/".join(f) + (slash if f else "") for f in forms))


def _expand_forms(forms: list[list[str]], segment: str, token: str) -> list[list[str]] | None:
    """`forms` extended by one route segment (concrete_paths): a `{}` fills `1`, a `{?}` is absent
    then `1`, a `{**}` is absent then `1/2`, a literal is kept as written. None when the literal holds
    an unprobeable character."""
    if token == PARAM:
        return [f + ["1"] for f in forms]
    if token == OPTIONAL:
        return forms + [f + ["1"] for f in forms]
    if token == CATCH_ALL:
        return forms + [f + ["1", "2"] for f in forms]
    if _UNPROBEABLE_CHARS & set(segment):
        return None
    return [f + [segment] for f in forms]


def unprobeable(rule: dict[str, Any]) -> str | None:
    """Why a plan rule isn't probed (R3), or None: `unprobeable(plumbing)` when its route is the auth
    plumbing, `unprobeable` when it has no concrete path."""
    if is_plumbing(rule.get("route")):
        return UNPROBEABLE_PLUMBING
    if not concrete_paths(rule.get("route_as_written") or rule.get("route")):
        return UNPROBEABLE
    return None


def probe_url(base: str, path: str) -> str:
    """A concrete path on a base's origin (R3: built with urlunsplit, no query or fragment)."""
    parts = urlsplit(base)
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def classified_answer(
    result: ProbeResult, body_violation: Callable[[ProbeAnswer], bool],
) -> tuple[ProbeAnswer, bool]:
    """Which answer of a slash-re-probed request is classified (R3): R4b's 3xx-body rule
    (`body_violation`, the classifier's test for this subject) judges the original 3xx first, and a
    violation found there stands -- (the original, True). Otherwise the re-probe's answer, when there
    is one, is the one classified -- (it, False)."""
    if body_violation(result):
        return result, True
    return result.get("reprobe") or result, False


def _demo() -> None:
    """Self-check: route canonicalisation, pattern matching, plumbing routes and probe-answer classification."""
    from pathlib import Path

    from . import probe_schema
    from .access_rules import canonical_route

    # ---- route_as_written keeps case and the trailing slash; concrete forms keep them too ----
    assert route_as_written("/(shop)/Orders/[Id]/?x=1") == "/Orders/[Id]/"
    assert concrete_paths("/(shop)/Orders/[Id]/?x=1") == ["/Orders/1/"]
    assert concrete_paths("/Admin/Users") == ["/Admin/Users"] and concrete_paths("/") == ["/"]

    # ---- `{}` -> 1; `{?}` absent then 1; `{**}` absent then 1/2; every combination, absent first ----
    for raw, forms in (
        ("/orders/[id]", ["/orders/1"]), ("/users/:id", ["/users/1"]), ("/api/orders/{id:int}", ["/api/orders/1"]),
        ("/items/<int:id>/edit", ["/items/1/edit"]), ("/a/*/b", ["/a/1/b"]), ("/orders/{}", ["/orders/1"]),
        ("/api/orders/{id?}", ["/api/orders", "/api/orders/1"]), ("/users/:id?/edit", ["/users/edit", "/users/1/edit"]),
        ("/shop/[[...filters]]", ["/shop", "/shop/1/2"]), ("/files/{**rest}", ["/files", "/files/1/2"]),
        ("/static/*", ["/static", "/static/1/2"]), ("/docs/{**}", ["/docs", "/docs/1/2"]), ("/x/{?}", ["/x", "/x/1"]),
        ("/a/{?}/b/{**}", ["/a/b", "/a/1/b", "/a/b/1/2", "/a/1/b/1/2"]), ("/a/{?}/{?}", ["/a", "/a/1", "/a/1/1"]),
        ("/[[...all]]/", ["/", "/1/2/"]), ("/Shop/[[...f]]/", ["/Shop/", "/Shop/1/2/"]),
    ):
        assert concrete_paths(raw) == forms, (raw, concrete_paths(raw), forms)

    # ---- unprobeable / plumbing ----
    for odd in ("/file-{id}.txt", "/a/{/:id}", "/x:y", "/items/<int:id>.json", "/a/*b*/c", "/ab/[x]y"):
        assert concrete_paths(odd) == [], (odd, concrete_paths(odd))
    assert concrete_paths("/" + "/s" * 33) == [] and concrete_paths("/{?}" * 9) == []  # past the caps: fail closed
    assert concrete_paths("/{?}" * 8)[-1] == "/1" * 8

    def rule(route: str, written: str | None = None) -> dict[str, Any]:
        """A minimal access-rule dict for `route`, with the as-written form only when it differs."""
        out = {"route": canonical_route(route)}
        return {**out, "route_as_written": written} if written else out
    assert unprobeable(rule("/signin", "/SignIn")) == UNPROBEABLE_PLUMBING
    assert unprobeable(rule("/api/auth/[...nextauth]", "/api/auth/[...nextauth]")) == UNPROBEABLE_PLUMBING
    assert unprobeable(rule("/MicrosoftIdentity/Account/SignIn")) == UNPROBEABLE_PLUMBING  # case-blind
    assert unprobeable(rule("/files/{name}.txt", "/files/{name}.txt")) == UNPROBEABLE
    assert unprobeable(rule("/orders/[id]", "/orders/[id]")) is None and unprobeable(rule("/orders/{}")) is None
    assert unprobeable(rule("/api/{**}")) is None, "a broad rule merely overlapping the plumbing is probed"
    assert is_plumbing("/Signin") and is_plumbing("/api/auth/session") and not is_plumbing("/api/authors")
    # C9 reaches the plumbing too: [...nextauth] is /api/auth/{**}, covered only with its absent form
    assert is_plumbing("/api/auth") and is_plumbing("/api/auth/[...nextauth]") and is_plumbing("/authentication/{action}")
    assert not is_plumbing("/authentication/[...x]"), "no bare /authentication pattern: its absent form is probed"
    assert not is_plumbing("/signin/../admin"), "canonicalised before matching: no traversal past the plumbing"

    # ---- the URL: urlunsplit on the base's origin ----
    assert probe_url("http://localhost:3000", "/Orders/1/") == "http://localhost:3000/Orders/1/"
    assert probe_url("http://127.0.0.1:5080/ignored?q=1", "/api/x") == "http://127.0.0.1:5080/api/x"

    # ---- route sanitising (R6): split_method first, then ^/[^\s?#@\\]*$ ----
    assert split_method("POST /api/orders") == ("POST", "/api/orders") and split_method("/x") == ("GET", "/x")
    assert split_method("delete /api/x") == ("DELETE", "/api/x") and split_method("not a route") == ("GET", "not a route")
    def _demo_part2() -> None:
        """_demo, continued: slash re-probe: the rule, then the order; the wire schema: one stdlib-only leaf, its field tuples pinned to the TypedDicts."""
        assert reported_routes([
            "/orders", "POST /api/orders", "/orders", "/a b", "/search?q=1", "/x#top", "/u@host", "/a\\b", "orders",
            "not a route", "http://evil/x", "GET /api/x\n", 7, None, "/[id]", "PUT /api/items/{id}",
            "OPTIONS /api/x", "HEAD /api/x", "TRACE /api/x", "patch /api/p",  # R2 never sends OPTIONS or HEAD
        ]) == [("GET", "/orders"), ("POST", "/api/orders"), ("GET", "/[id]"), ("PUT", "/api/items/{id}"), ("PATCH", "/api/p")]
        assert reported_routes(None) == []

        # ---- slash re-probe: the rule, then the order ----
        u = "http://localhost:3000/orders"
        assert is_slash_redirect(u, "/orders/") and is_slash_redirect(u, "http://localhost:3000/orders/")
        assert is_slash_redirect("http://localhost:3000/orders/", "/orders") and is_slash_redirect(u, "orders/")
        for not_slash in ("/orders", "/Orders/", "/orders/x", "/orders/?a=1", "http://127.0.0.1:3000/orders/",
                          "https://localhost:3000/orders/", "http://localhost:3001/orders/", "//evil/orders/",
                          "http://localhost:99999/orders/", "", None):
            assert not is_slash_redirect(u, not_slash), not_slash

        def answer(status: int, **kw: Any) -> ProbeAnswer:
            """A probe answer with every field present, overridden by the given status and fields."""
            base = dict.fromkeys(ANSWER_FIELDS)
            return {**base, "truncated": False, "json_body": False, "evidence": "", "elapsed": 0.0, "status": status, **kw}  # type: ignore[return-value]
        reprobe = answer(401)
        big_308: ProbeResult = {**answer(308, location="/orders/", body_length=9000), "id": "r1", "retried": False, "reprobe": reprobe}
        small_308: ProbeResult = {**big_308, "body_length": 10}
        lone_302: ProbeResult = {**answer(302, location="/elsewhere"), "id": "r2", "retried": False, "reprobe": None}

        def too_big(a: ProbeAnswer) -> bool:
            """The self-check's 3xx-body rule: a redirect whose body is over 8 KiB counts as a violation."""
            return 300 <= (a["status"] or 0) < 400 and (a["body_length"] or 0) > 8192
        assert classified_answer(big_308, too_big) == (big_308, True), "a 3xx-body violation on the original stands"
        assert classified_answer(small_308, too_big) == (reprobe, False), "otherwise the re-probe's answer is classified"
        assert classified_answer(lone_302, too_big) == (lone_302, False)

        # ---- the wire schema: one stdlib-only leaf, its field tuples pinned to the TypedDicts ----
        for typed, fields in ((ProbeTunables, TUNABLE_FIELDS), (ProbeRequest, REQUEST_FIELDS), (ProbeInput, INPUT_FIELDS),
                              (ProbeAnswer, ANSWER_FIELDS), (ProbeResult, RESULT_FIELDS), (FlowHop, HOP_FIELDS),
                              (ProbeOutput, OUTPUT_FIELDS)):
            assert tuple(typed.__annotations__) == fields and typed.__required_keys__ == frozenset(fields), typed.__name__
        assert ProbeResult is probe_schema.ProbeResult and len(VARIANTS) == 11 and "valid" in VARIANTS
        assert is_slash_redirect is probe_schema.is_slash_redirect, "one rule for host and prober (C8)"
        assert {"mint_unanswered", "mint_refused"} <= set(ERRORS) and "mint_failed" not in ERRORS
        leaf = Path(probe_schema.__file__)
        src = leaf.read_text(encoding="utf-8")
        imports = set(re.findall(r"^(?:from|import) .*$", src, re.M))
        defs = re.findall(r"^def (\w+)", src, re.M)
        assert imports == {"from __future__ import annotations", "from typing import TypedDict",
                           "from urllib.parse import urljoin, urlsplit"}, imports
        assert defs == ["is_slash_redirect"] and src.count("def ") == 1, ("C8: only small shared stdlib helpers", defs)
        print("route_model self-check: ok")
    _demo_part2()


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.route_model
    _demo()
