"""Route model (Auth Phase 3b.1, R3): how a planned or reported route becomes the concrete URLs the
route-security prober requests.

Keys stay access_rules' (`canonical_route`, `rule_key`, `route_matches`, `rule_for`, unchanged). This
module adds the probe side: a rule's `route_as_written` (or a reported path that passed
`reported_routes`) made concrete (`concrete_paths`), why a rule can't be probed (`unprobeable`), the
auth plumbing list and its matcher (those four re-exported from appscan.routes, which runs the
probes), and the prober's wire schema and slash re-probe rule (re-exported from the dependency-free
leaf `probe_schema`, rulings C1 and C8).

Pure: no I/O. `cd agent && uv run python -m src.route_model`.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from appscan.routes import (  # re-exported: the probe side (concrete paths, the auth plumbing) lives in appscan
    AUTH_PLUMBING_ROUTES as AUTH_PLUMBING_ROUTES,
    UNPROBEABLE as UNPROBEABLE,
    UNPROBEABLE_PLUMBING as UNPROBEABLE_PLUMBING,
    concrete_paths as concrete_paths,
    is_plumbing as is_plumbing,
    probe_url as probe_url,
    unprobeable as unprobeable,
)

from .access_rules import matches_patterns as matches_patterns  # re-exported: R3's one matcher
from .access_rules import route_as_written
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

# R2: the methods the prober ever sends (never OPTIONS or HEAD); a reported route naming another is dropped.
PROBE_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

# R6: a reported or spec-mined path is probed only when it is a plain absolute path -- no whitespace,
# query, fragment, userinfo or backslash.
_REPORTED_PATH_RE = re.compile(r"/[^\s?#@\\]*")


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
