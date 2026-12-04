"""Access rules (Auth Phase 2): who may use which route, decided in one place.

An access rule is `{id, origin, method, route, access, roles, resource_scoped, story_ids}`: the
plan writes this ticket's changes to `_draft/access-rules.json` (schemas.AccessRulesFile), plan
verify resolves them against the prior rules (`resolve_rules`), checks them against the stories, the
role catalog and the anonymous allowlist (`rule_problems`, `uncovered_stories`), and compares them
request by request with the verified baseline (`loosenings`). A verified run stores them as one
matrix row, and `fold_rows` folds rows into a baseline. `levels` reads the anonymous probe,
`persona_for_route` picks the persona that audits a screen and `rules_table` renders the prompt
table.

Routes compare in one canonical form (`canonical_route`): lowercased, no query, and three tokens --
`{}` one segment, `{?}` zero or one, `{**}` zero or more. A rule's route is read as the set of
paths it names (`route_matches`), so a pattern is covered only when every path it names is. A
resolved rule also keeps `route_as_written` (case and trailing slash kept) for probing and display,
never as a key. `matches_patterns` is the one matcher for anonymous-allowlist and plumbing patterns.

Pure: no I/O. `cd agent && uv run python -m src.access_rules`.
"""

from __future__ import annotations

import copy
import re
from itertools import product
from typing import Any, Literal, TypedDict

from .gates.ledger_sync_checks import story_access
from .repo_auth_settings import _BRACE_SEGMENT_RE, _PATTERN_RE
from .repo_test_users import _cell
from .schemas import STORY_ACCESS as STORY_ACCESS  # re-exported: the one list of story tags

RULE_ACCESS = ("anonymous", "signed_in", "roles")
ORIGINS = ("ui", "api")
LEVELS = ("approved", "anon_probed", "role_probed")
LOOSENING_KINDS = ("anonymous", "signed_in", "roles_added", "unscoped", "retired", "baseline_unknown")
ANY_METHOD = "*"
SIGNED_OUT = "signed_out"
PARAM, CATCH_ALL, OPTIONAL = "{}", "{**}", "{?}"
# A38: bound verify's pattern work against an agent-written draft (one route has at most 2^8
# witnesses, the memoized recursions stay polynomial). Shape bounds, not operator knobs.
MAX_ROUTE_CHARS = 512
MAX_ROUTE_SEGMENTS = 32
MAX_ROUTE_WILDCARDS = 8

_TOKENS = (PARAM, OPTIONAL, CATCH_ALL)
# auth_gate.classify_response's verdicts that say something about a route's guard.
_DECISIVE = ("protected", "anonymous_ok", "violation")
_WITNESS = "__w__"
# How wide each access is; an unknown access reads as the broadest after and the narrowest before.
_RANK = {"anonymous": 0, "signed_in": 1, "roles": 2}
_KIND_BY_RANK = {0: "anonymous", 1: "signed_in", 2: "roles_added"}
_CAP_TEXT = (f"route is over the size limit ({MAX_ROUTE_CHARS} characters, {MAX_ROUTE_SEGMENTS} segments, "
             f"{MAX_ROUTE_WILDCARDS} {{?}}/{{**}} parts) -- not applied")
_CHECKS = ("plan.access_rules_wellformed", "plan.anonymous_within_allowlist", "plan.roles_in_catalog",
           "plan.rule_not_broader_than_story")


class ChangeSet(TypedDict):
    """One matrix row: one ticket's delta plus its full snapshot (A2, A36). A key is
    `list(rule_key(rule))`."""

    row_id: int
    work_branch: str  # the fold never reads it: lineage is base_row_ids alone (A36)
    base_row_ids: list[int]  # every row folded into the prior this ticket planned against
    rules: list[dict[str, Any]]  # the full resolved snapshot, each rule with `level`
    changed_keys: list[list[str]]  # THIS ticket's changes (resolve_rules' third element)
    retired_keys: list[list[str]]
    acked_keys: list[list[str]]  # loosening keys an admin approved at THIS ticket's Plan gate


class FoldResult(TypedDict):
    """The result of folding matrix rows: the rules in force and the row ids folded in."""
    rules: list[dict[str, Any]]
    row_ids: list[int]


# ---- canonical routes (P3) ----

# The path: brace groups, Express `:name?` (right after a '/', before '/' or the end) and anything
# but '?'/'#'. The rest is the query and fragment.
_PATH_RE = re.compile(r"(?:\{[^}]*\}|(?<=/):[A-Za-z0-9_]+\?(?=/|$)|[^?#])*")
_OPTIONAL_RE = re.compile(r"\{[^}*]*\?\}|:[a-z0-9_]+\?")
_CATCH_ALL_RE = re.compile(r"\[\[?\.\.\.[^\]]+\]\]?|\{\*\*?[^}*]+\}|\{[^}:]+:path\}|<path:[^>]+>")
_STAR_RE = re.compile(r"\*[a-z0-9_]*")
_PARAM_RE = re.compile(r"\[[^\]]+\]|\{[^}]+\}|<[^>]+>|:.+")


def _token(segment: str, last: bool) -> str:
    """One route segment as a canonical token: a known token as is, an optional, catch-all, `*` (catch-all
    only when last) or parameter pattern as its token, else the literal."""
    if segment in _TOKENS:
        return segment
    if _OPTIONAL_RE.fullmatch(segment):
        return OPTIONAL
    if _CATCH_ALL_RE.fullmatch(segment):
        return CATCH_ALL
    if _STAR_RE.fullmatch(segment):
        return CATCH_ALL if last else PARAM
    return PARAM if _PARAM_RE.fullmatch(segment) else segment


def _segments(path: Any) -> tuple[list[str], bool]:
    """(segments, trailing slash): the path only, empty and dot segments resolved, Next.js route
    groups and parallel slots dropped, case and parameter syntax as written."""
    text = _PATH_RE.match(str(path or "")[:MAX_ROUTE_CHARS]).group(0)  # A38: cut first
    segments: list[str] = []
    for segment in text.split("/"):
        if segment == "..":
            segments = segments[:-1]
        elif segment not in ("", "."):
            segments.append(segment)
    segments = [s for s in segments if not (s.startswith("@") or (s.startswith("(") and s.endswith(")")))]
    return segments, text.endswith("/")


def canonical_route(path: Any) -> str:
    """The one form every route compares in (P3, spec §9): the path only, lowercased, empty and dot
    segments resolved, Next.js route groups and parallel slots dropped, and each parameter shape a
    token (`{}`, `{?}`, `{**}`). Idempotent within resolve_rules' caps. A '%' is never decoded."""
    segments, _ = _segments(path)
    return "/" + "/".join(_token(s.lower(), i == len(segments) - 1) for i, s in enumerate(segments))


def route_as_written(path: Any) -> str:
    """The route the plan wrote, for probing and display only, never a key (R3): canonical_route's
    path, dot segments and dropped groups and slots, but case, parameter syntax and a trailing slash
    kept."""
    segments, trailing = _segments(path)
    return "/" + "/".join(segments) + ("/" if trailing and segments else "")


def _segs(route: Any) -> tuple[str, ...]:
    """A route's canonical segments (empty segments dropped)."""
    return tuple(s for s in canonical_route(route).split("/") if s)


def _method(method: Any) -> str:
    """An HTTP method upper-cased, with blank or `*` meaning any method."""
    text = str(method or "").strip().upper()
    return text if text and text != ANY_METHOD else ANY_METHOD


def rule_key(rule: dict[str, Any]) -> tuple[str, str, str]:
    """(origin, METHOD or '*', canonical route): what makes two rules the same rule (A37)."""
    return rule.get("origin"), _method(rule.get("method")), canonical_route(rule.get("route"))


def _num(rule_id: Any) -> int:
    """The number in an `AR-<n>` rule id; 0 for any other id."""
    found = re.fullmatch(r"AR-(\d+)", str(rule_id or ""))
    return int(found.group(1)) if found else 0


def _uniq(values: Any) -> list[Any]:
    """The values with duplicates removed, first occurrence kept; None is empty."""
    return list(dict.fromkeys(values or []))


# ---- matching (P13) ----

def _normalized(segs: tuple[str, ...]) -> tuple[str, ...]:
    """Each maximal run of tokens between literals in one order that names the same paths: k `{}`
    then one `{**}` when the run holds any (at least k segments), else k `{}` then its `{?}` (k to
    k+q segments). Two spellings of one path set then align the same way in both directions."""
    out: list[str] = []
    run: list[str] = []
    for s in (*segs, None):  # None flushes the last run
        if s in _TOKENS:
            run.append(s)
            continue
        out += [PARAM] * run.count(PARAM) + ([CATCH_ALL] if CATCH_ALL in run else [OPTIONAL] * run.count(OPTIONAL))
        run = []
        if s is not None:
            out.append(s)
    return tuple(out)


def _covers(rule: tuple[str, ...], path: tuple[str, ...]) -> bool:
    """Every path `path` names (it holds no `{?}`) is one `rule` names. Both sides are normalized
    first; the walk is memoized on (rule position, path position) (A38)."""
    rule, path = _normalized(rule), _normalized(path)
    memo: dict[tuple[int, int], bool] = {}

    def go(i: int, j: int) -> bool:
        """Whether the rule from position i covers the path from position j (memoized)."""
        if (i, j) not in memo:
            if i == len(rule):
                hit = j == len(path)
            elif j == len(path):
                hit = all(s in (OPTIONAL, CATCH_ALL) for s in rule[i:])
            else:
                x, y = rule[i], path[j]
                if x == CATCH_ALL:  # takes nothing, or takes y and stays
                    hit = go(i + 1, j) or go(i, j + 1)
                elif x == OPTIONAL:  # takes nothing, or exactly one segment
                    hit = go(i + 1, j) or (y != CATCH_ALL and go(i + 1, j + 1))
                elif y == CATCH_ALL:  # one segment or a literal never covers zero-or-more
                    hit = False
                else:
                    hit = (x == PARAM or x == y) and go(i + 1, j + 1)
            memo[(i, j)] = hit
        return memo[(i, j)]
    return go(0, 0)


def route_matches(rule_route: Any, path: Any) -> bool:
    """Whether `rule_route` covers `path`: a concrete path, or another route read as the set of paths
    it names (covered only when every one is). A path-side `{?}` splits into its two cases; a path
    with more than MAX_ROUTE_WILDCARDS of them (no capped route has) is unmatched, fail closed."""
    rule, target = _segs(rule_route), _segs(path)
    spots = [i for i, s in enumerate(target) if s == OPTIONAL]
    if len(spots) > MAX_ROUTE_WILDCARDS:
        return False
    for picks in product((False, True), repeat=len(spots)):
        one = dict(zip(spots, picks))  # True: that `{?}` is one segment; False: it is absent
        if not _covers(rule, tuple(PARAM if i in one else s for i, s in enumerate(target) if one.get(i, True))):
            return False
    return True


_CATCH_ALL_SEGMENT_RE = re.compile(r"/\{\*\*\}(?=/|$)")


def _pattern_regex(pattern: str) -> re.Pattern[str] | None:
    """An anonymous-route or plumbing pattern as a regex: `{x}` one segment, a trailing `/*` (group 1)
    one or more; None outside repo_auth_settings' grammar, which matches nothing (fail closed)."""
    text = str(pattern).lower()
    if not _PATTERN_RE.fullmatch(text):
        return None
    head, tail = (text[:-2], "(/.+)") if text.endswith("/*") else (text, "")
    pieces, at = [], 0
    for found in _BRACE_SEGMENT_RE.finditer(head):
        pieces += [re.escape(head[at:found.start()]), "[^/]+"]
        at = found.end()
    return re.compile("".join(pieces) + re.escape(head[at:]) + tail)


def _pattern_forms(route: str) -> list[str]:
    """Each form a canonical route names, as patterns see it (C9): every `{?}` absent or one segment
    (`{}`), every `{**}` absent or present; [] past MAX_ROUTE_WILDCARDS (unmatched, fail closed)."""
    segs = [s for s in route.split("/") if s]
    spots = [i for i, s in enumerate(segs) if s in (OPTIONAL, CATCH_ALL)]
    if len(spots) > MAX_ROUTE_WILDCARDS:
        return []
    forms = []
    for picks in product((False, True), repeat=len(spots)):
        keep = dict(zip(spots, picks))
        forms.append("/" + "/".join(PARAM if s == OPTIONAL else s for i, s in enumerate(segs) if keep.get(i, True)))
    return forms


def _takes(regex: re.Pattern[str], form: str) -> bool:
    """A present `{**}` (one or more segments) is taken only by a trailing `/*`, never by `{x}`."""
    found = regex.fullmatch(form)
    star = _CATCH_ALL_SEGMENT_RE.search(form)
    return bool(found) and (star is None or (regex.groups > 0 and found.start(1) <= star.start()))


def matches_patterns(route: Any, patterns: Any) -> bool:
    """R3's one matcher for the anonymous allowlist and the auth plumbing: the route canonicalised
    first (so `/public/../admin` is `/admin`), both sides lowercased, a regex fullmatch (never
    fnmatch, whose `*` crosses '/'). A route with a `{?}` or `{**}` is covered only when every form is
    (C9): `/shop/{?}` needs `/shop` and `/shop/*` (or `/shop/{x}`), `/docs/{**}` needs `/docs` and a
    trailing `/docs/*` -- `{x}` never takes a `{**}`."""
    text = canonical_route(route) if route else ""
    regexes = [r for r in map(_pattern_regex, patterns or ()) if r is not None]
    forms = _pattern_forms(text) if text else []
    return bool(forms) and all(any(_takes(r, form) for r in regexes) for form in forms)


def split_method(route: str) -> tuple[str, str]:
    """'POST /api/orders' -> ('POST', '/api/orders'); a bare '/path' -> ('GET', '/path'). Lets
    discovery declare non-GET endpoints (ASP.NET answers 405 from ROUTING for a wrong-method
    probe, before auth ever runs -- a GET-only prober can never get a verdict on a POST API)."""
    parts = route.split(None, 1)
    if len(parts) == 2 and parts[0].isalpha() and parts[1].startswith("/"):
        return parts[0].upper(), parts[1]
    return "GET", route


def _strictly_narrower(narrow: Any, wide: Any) -> bool:
    """`wide` covers `narrow`, and a concrete witness of `wide` that `narrow` misses proves it covers
    strictly more (rule 12). A strictness no witness shows keeps the tie: fail closed."""
    return route_matches(wide, narrow) and any(not route_matches(narrow, w) for w in witnesses(wide))


def _governing(rules: list[dict[str, Any]], origin: str, method: str, point: str) -> list[dict[str, Any]]:
    """Every rule that governs (origin, method, point) after the discard step (A11): ties stay (fail
    closed). A request for method '*' is governed only by '*' rules."""
    wanted = _method(method)
    hits = [
        r for r in rules
        if r.get("origin") == origin and _method(r.get("method")) in (ANY_METHOD, wanted) and route_matches(r.get("route"), point)
    ]
    # Drop a match whose route strictly covers another's, then a '*' match beside a literal-method
    # match on the same route.
    hits = [
        r for i, r in enumerate(hits)
        if not any(j != i and _strictly_narrower(n.get("route"), r.get("route")) for j, n in enumerate(hits))
    ]
    return [
        r for r in hits
        if not (_method(r.get("method")) == ANY_METHOD and any(
            _method(n.get("method")) != ANY_METHOD and canonical_route(n.get("route")) == canonical_route(r.get("route")) for n in hits))
    ]


def _specificity(rule: dict[str, Any]) -> tuple[int, int, int, bool]:
    """A sort key ranking rules from most to least specific: fewer wildcard tokens, fewer catch-alls, more
    segments, a literal method before any."""
    segs = _segs(rule.get("route"))
    return sum(s in _TOKENS for s in segs), segs.count(CATCH_ALL), -len(segs), _method(rule.get("method")) == ANY_METHOD


def rule_for(rules: list[dict[str, Any]], origin: str, method: str, path: str) -> dict[str, Any] | None:
    """The most specific rule governing the request: fewest wildcard tokens, then fewest `{**}`,
    then the most segments, then a literal method over '*', then list order."""
    return min(_governing(rules, origin, method, path), key=_specificity, default=None)


# ---- unify and witnesses (A11) ----

def _unify(a: tuple[str, ...], b: tuple[str, ...]) -> list[tuple[str, ...]]:
    """Segment patterns whose paths are exactly the paths both name. Memoized on the two positions
    (a substituted `{?}` head included), each result deduplicated (A38)."""
    memo: dict[tuple[tuple[str, ...], tuple[str, ...]], list[tuple[str, ...]]] = {}

    def go(a: tuple[str, ...], b: tuple[str, ...]) -> list[tuple[str, ...]]:
        """The patterns naming exactly the paths both segment tuples name (memoized)."""
        if (a, b) in memo:
            return memo[(a, b)]
        if a[:1] == (OPTIONAL,):
            out = go(a[1:], b) + go((PARAM, *a[1:]), b)
        elif b[:1] == (OPTIONAL,):
            out = go(a, b[1:]) + go(a, (PARAM, *b[1:]))
        elif not a or not b:  # the other side matches only if each remaining segment can take zero (A39)
            out = [()] if all(s in (OPTIONAL, CATCH_ALL) for s in a + b) else []
        elif CATCH_ALL in (a[0], b[0]):
            out = star(a, b)
        else:
            head = b[0] if a[0] == PARAM else a[0] if b[0] in (PARAM, a[0]) else None
            out = [] if head is None else [(head, *r) for r in go(a[1:], b[1:])]
        memo[(a, b)] = out = list(dict.fromkeys(out))
        return out

    def star(a: tuple[str, ...], b: tuple[str, ...]) -> list[tuple[str, ...]]:
        """go's case for two non-empty tuples where at least one starts with `{**}`: that catch-all
        takes zero segments, or one more of the other side's (both `{**}`: either side advances)."""
        if a[0] == CATCH_ALL and b[0] == CATCH_ALL:
            return [(CATCH_ALL, *r) for r in go(a[1:], b) + go(a, b[1:])]
        if a[0] == CATCH_ALL:
            return go(a[1:], b) + [(b[0], *r) for r in go(a, b[1:])]
        return go(a, b[1:]) + [(a[0], *r) for r in go(a[1:], b)]
    return go(a, b)


def unify(a: str, b: str) -> list[str]:
    """Canonical routes whose path sets together are exactly the intersection of `a`'s and `b`'s;
    [] when they are disjoint."""
    out: list[str] = []
    for pattern in _unify(_segs(a), _segs(b)):
        collapsed = [s for i, s in enumerate(pattern) if not (s == CATCH_ALL and i and pattern[i - 1] == CATCH_ALL)]
        out.append("/" + "/".join(collapsed))
    return _uniq(out)


def witnesses(route: str) -> list[str]:
    """Concrete paths for `route`: each `{}` one witness segment, each `{?}`/`{**}` absent or one,
    in every combination (absent first)."""
    paths: list[list[str]] = [[]]
    for s in _segs(route):
        if s == PARAM:
            paths = [p + [_WITNESS] for p in paths]
        elif s in (OPTIONAL, CATCH_ALL):
            paths = paths + [p + [_WITNESS] for p in paths]
        else:
            paths = [p + [s] for p in paths]
    return _uniq("/" + "/".join(p) for p in paths)


# ---- resolution (P5, A2, A37, A38) ----

def _resolved(rule_id: str, draft: dict[str, Any]) -> dict[str, Any]:
    """`route_as_written` (R3) is the draft's own path; a carried or matrix rule without one falls back
    to its canonical route."""
    return {"id": rule_id, "origin": draft.get("origin"), "method": _method(draft.get("method")),
            "route": canonical_route(draft.get("route")),
            "route_as_written": route_as_written(draft.get("route_as_written") or draft.get("route")),
            "access": draft.get("access"), "roles": _uniq(draft.get("roles")),
            "resource_scoped": bool(draft.get("resource_scoped")), "story_ids": _uniq(draft.get("story_ids"))}


def _differs(rule: dict[str, Any], before: dict[str, Any] | None) -> bool:
    """Whether `rule` changes `before` (its prior version): new, re-keyed, or another grant or story
    set. Roles and story ids compare as sets; `level` is ignored."""
    return (before is None or rule_key(rule) != rule_key(before) or rule.get("access") != before.get("access")
            or set(rule.get("roles") or []) != set(before.get("roles") or [])
            or bool(rule.get("resource_scoped")) != bool(before.get("resource_scoped"))
            or set(rule.get("story_ids") or []) != set(before.get("story_ids") or []))


def _over_cap(route: Any) -> bool:
    """Whether a route exceeds the size caps (characters, segments or wildcards) the checks enforce to bound
    matching work."""
    raw = str(route or "")
    canon = canonical_route(raw)
    segs = [s for s in canon.split("/") if s]
    return (len(raw) > MAX_ROUTE_CHARS or len(canon) > MAX_ROUTE_CHARS or len(segs) > MAX_ROUTE_SEGMENTS
            or sum(s in (OPTIONAL, CATCH_ALL) for s in segs) > MAX_ROUTE_WILDCARDS)


def _resolve_cited_drafts(
    kept: list[dict[str, Any]], prior_by_id: dict[Any, dict[str, Any]], retired: Any, problems: list[str],
    resolved: dict[Any, Any],
) -> set[str]:
    """resolve_rules: drafts naming an existing id replace that rule; returns the ids they claimed."""
    claimed: set[str] = set()
    for draft in (d for d in kept if d.get("id")):
        rule_id = draft["id"]
        if rule_id not in prior_by_id:
            problems.append(f"{rule_id} is not an existing rule id")
        elif rule_id in retired:
            problems.append(f"{rule_id} is in retired_rule_ids")
        elif rule_id in claimed:
            problems.append(f"{rule_id} is listed twice")
        else:
            claimed.add(rule_id)
            resolved[rule_id] = _resolved(rule_id, draft)
    return claimed


def _resolve_new_drafts(
    kept: list[dict[str, Any]], next_num: int, resolved: dict[Any, Any], live: dict[Any, Any], claimed: set[str],
) -> None:
    """resolve_rules: an id-less draft changes the live unclaimed rule on its key, else is a new AR-<n>."""
    for draft in (d for d in kept if not d.get("id")):
        rule_id = live.get(rule_key(draft))
        if rule_id is None or rule_id in claimed:
            next_num += 1
            rule_id = f"AR-{next_num}"
        claimed.add(rule_id)
        resolved[rule_id] = _resolved(rule_id, draft)


def resolve_rules(
    prior: list[dict[str, Any]], drafts: list[dict[str, Any]], retired_ids: list[str],
) -> tuple[list[dict[str, Any]], list[str], dict[str, list[list[str]]]]:
    """(rules, problems, this ticket's changes). Every prior rule not retired is carried; a draft
    with an id replaces that rule; an id-less draft on a live, unclaimed prior key is that rule
    changed, else a new `AR-<n+1>`. Any problem refuses the set; the changes come back either way."""
    problems: list[str] = []
    prior_by_id = {r.get("id"): r for r in prior}
    retired = _uniq(retired_ids)
    problems += [f"retired_rule_ids names {i}, which is not an existing rule" for i in retired if i not in prior_by_id]
    resolved = {i: _resolved(i, r) for i, r in prior_by_id.items() if i not in retired}
    kept = []
    for draft in drafts:
        if _over_cap(draft.get("route")):  # skipped as if absent (A38)
            problems.append(f"{draft.get('id') or 'a new rule'}: {_CAP_TEXT}")
        else:
            kept.append(draft)
    claimed = _resolve_cited_drafts(kept, prior_by_id, retired, problems, resolved)
    live = {rule_key(r): i for i, r in prior_by_id.items() if i not in retired}
    next_num = max((_num(i) for i in prior_by_id), default=0)
    _resolve_new_drafts(kept, next_num, resolved, live, claimed)
    rules = sorted(resolved.values(), key=lambda r: _num(r["id"]))
    holder = _key_holders(rules, problems)
    return rules, problems, _rule_changes(rules, prior_by_id, retired, holder)


def _key_holders(rules: list[dict[str, Any]], problems: list[str]) -> dict[tuple[str, str, str], str]:
    """resolve_rules: each rule key -> the first rule (in id order) on it; every later rule on the same
    key adds a "same route" problem."""
    holder: dict[tuple[str, str, str], str] = {}
    for r in rules:
        key = rule_key(r)
        if key in holder:
            origin, method, route = key
            problems.append(f"{holder[key]} and {r['id']} are the same route "
                            f"({origin} {'any method' if method == ANY_METHOD else method} {route})")
        holder.setdefault(key, r["id"])
    return holder


def _rule_changes(
    rules: list[dict[str, Any]], prior_by_id: dict[Any, dict[str, Any]], retired: Any,
    holder: dict[tuple[str, str, str], str],
) -> dict[str, list[list[str]]]:
    """resolve_rules' change set: the keys of rules that differ from their prior version, and the prior
    keys no resolved rule holds any more (retired, or re-keyed away)."""
    by_id = {r["id"]: r for r in rules}
    return {
        "changed_keys": [list(rule_key(r)) for r in rules if _differs(r, prior_by_id.get(r["id"]))],
        "retired_keys": [
            list(rule_key(p)) for i, p in prior_by_id.items()
            if (i in retired or (i in by_id and rule_key(by_id[i]) != rule_key(p))) and rule_key(p) not in holder
        ],
    }


# ---- plan checks (P14, A21, A22, A42) ----

def _story_words(access: str, roles: list[str]) -> str:
    """Plain words for who a story or rule admits (everyone, every signed-in user, or the named roles)."""
    if access == "anonymous":
        return "is open to everyone"
    if access == "signed_in":
        return "is for every signed-in user"
    return f"is for {', '.join(roles)} only" if roles else "is for no role"


def broader_than_story(rule: dict[str, Any], stories: dict[str, dict[str, Any]]) -> list[str]:
    """Each cited story the rule lets more people use than the story does (P14). A legacy story is
    signed_in; an unknown id is skipped (the wellformed check reports it)."""
    rule_id, route, access = rule.get("id"), rule.get("route"), rule.get("access")
    out = []
    for sid in _uniq(rule.get("story_ids")):
        if sid not in stories:
            continue
        story, story_roles = story_access(stories[sid])
        but = f"but {sid} {_story_words(story, story_roles)}"
        if story == "no_route":
            out.append(f"{rule_id} cites {sid}, which serves no route")
        elif access == "anonymous" and story != "anonymous":
            out.append(f"{rule_id} lets anonymous visitors into {route}, {but}")
        elif access == "signed_in" and story == "roles":
            out.append(f"{rule_id} lets every signed-in user into {route}, {but}")
        elif access == "roles" and story == "roles":
            extra = [r for r in _uniq(rule.get("roles")) if r not in story_roles]
            if extra:
                out.append(f"{rule_id} lets {', '.join(extra)} into {route}, {but}")
    return out


def _wellformed(rule: dict[str, Any], stories: dict[str, dict[str, Any]], *, carried: bool = False) -> list[str]:
    """A carried rule may cite a story this specification lacks: another session added it and merged
    after this branch forked (I1)."""
    rule_id, access, roles = rule.get("id"), rule.get("access"), rule.get("roles") or []
    method, route = _method(rule.get("method")), canonical_route(rule.get("route"))
    out = []
    if rule.get("origin") not in ORIGINS:
        out.append(f"{rule_id} has origin {rule.get('origin')!r} -- write \"ui\" (a page) or \"api\" (an endpoint)")
    if method != ANY_METHOD and not re.fullmatch(r"[A-Z]+", method):
        out.append(f"{rule_id} has method {method!r} -- write one HTTP method like GET, or \"*\" for any")
    if access not in RULE_ACCESS:
        out.append(f"{rule_id} has access {access!r} -- write \"anonymous\", \"signed_in\" or \"roles\"")
    if access == "roles" and not roles:
        out.append(f"{rule_id} is a roles rule with no roles -- name at least one catalog role")
    if access != "roles" and roles:
        out.append(f"{rule_id} lists roles but its access is {access!r} -- only a roles rule lists roles")
    if not rule.get("story_ids"):
        out.append(f"{rule_id} cites no story -- cite the stories whose routes it guards")
    out += [f"{rule_id} cites {sid}, which is not a story of this specification"
            for sid in _uniq(rule.get("story_ids")) if sid not in stories and not carried]
    if "%" in route:
        out.append(f"{rule_id}'s route {route} holds a percent-encoded character -- write the route decoded")
    return out


def rule_problems(
    rules: list[dict[str, Any]], *, stories: dict[str, dict[str, Any]], catalog: list[str], auth_mode: str,
    anonymous_routes: list[str], posture: str, touched_story_ids: list[str], prior: list[dict[str, Any]],
) -> dict[str, list[str]]:
    """The plan's four per-rule checks, by check id (P14, A21). The caller records them as skipped
    under posture `off`; the allowlist check runs only under `enforce`. A rule carried unchanged
    from `prior` is judged against this ticket's touched stories only: its other story ids may be
    another session's, merged after this branch forked (I1); a narrowed story is touched (A42)."""
    out: dict[str, list[str]] = {check: [] for check in _CHECKS}
    wellformed, allowlist, in_catalog, not_broader = _CHECKS
    prior_by_id = {p.get("id"): p for p in prior}
    listed = ", ".join(anonymous_routes or []) if auth_mode == "anonymous_list" else ""
    touched = {sid: stories[sid] for sid in touched_story_ids if sid in stories}
    for rule in rules:
        rule_id, route = rule.get("id"), canonical_route(rule.get("route"))
        before = prior_by_id.get(rule_id)
        changed = _differs(rule, before)
        out[wellformed] += _wellformed(rule, stories, carried=not changed)
        if posture == "enforce" and not _anonymous_allowed(rule, route, auth_mode, anonymous_routes):
            out[allowlist].append(f"{rule_id} lets anonymous visitors into {route}, which the anonymous allowlist "
                                  f"doesn't cover (anonymous routes: {listed or 'none'})")
        out[in_catalog] += _off_catalog_roles(rule, catalog)
        out[not_broader] += broader_than_story(rule, stories if changed else touched)  # carried rules too (A42)
        if changed:  # A21: only a rule this ticket changes
            out[not_broader] += _untouched_citations(rule, before, touched_story_ids)
    return out


def _off_catalog_roles(rule: dict[str, Any], catalog: list[str]) -> list[str]:
    """One problem per distinct role `rule` names that is not a role catalog value."""
    rule_id = rule.get("id")
    return [
        f"{rule_id} names role {role!r}, which isn't a role catalog value ({', '.join(catalog) or 'the catalog is empty'})"
        for role in _uniq(rule.get("roles")) if role not in catalog
    ]


def _anonymous_allowed(rule: dict[str, Any], route: str, auth_mode: str, anonymous_routes: list[str]) -> bool:
    """Whether the allowlist check passes `rule` at its canonical `route`: it is not anonymous, or the
    repository's anonymous_list setting lists a pattern matching the route."""
    return not (rule.get("access") == "anonymous"
                and not (auth_mode == "anonymous_list" and matches_patterns(route, anonymous_routes)))


def _untouched_citations(rule: dict[str, Any], before: dict[str, Any] | None, touched_story_ids: list[str]) -> list[str]:
    """A21 for a rule this ticket changes: one problem per cited story that is neither touched by this
    ticket nor already cited by the rule's prior version."""
    rule_id = rule.get("id")
    allowed = set(touched_story_ids) | set((before or {}).get("story_ids") or [])
    return [
        f"{rule_id} changes in this ticket but cites {sid}, which this ticket doesn't touch -- a changed rule "
        "cites the stories this ticket changes"
        for sid in _uniq(rule.get("story_ids")) if sid not in allowed
    ]


def uncovered_stories(rules: list[dict[str, Any]], touched_story_ids: list[str], stories: dict[str, dict[str, Any]]) -> list[str]:
    """Touched stories no rule cites, except no_route and deferred ones (A22). An id missing from
    `stories` reads as a legacy signed_in story: it needs a rule (fail closed)."""
    cited = {sid for r in rules for sid in r.get("story_ids") or []}
    out = []
    for sid in _uniq(touched_story_ids):
        story = stories.get(sid)
        if story is not None and (story_access(story)[0] == "no_route" or story.get("deferred")):
            continue
        if sid not in cited:
            out.append(sid)
    return out


# ---- loosening (P9, A10, A11, A38) ----

def _kind(before: dict[str, Any], after: dict[str, Any]) -> str | None:
    """The first loosening kind `after` is of `before`, or None."""
    rank_before, rank_after = _RANK.get(before.get("access"), 3), _RANK.get(after.get("access"), 0)
    if rank_after < rank_before:
        return _KIND_BY_RANK[rank_after]
    if rank_after == rank_before == _RANK["roles"] and set(after.get("roles") or []) - set(before.get("roles") or []):
        return "roles_added"
    if before.get("resource_scoped") and not after.get("resource_scoped") and rank_after >= rank_before:
        return "unscoped"
    return None


def broader(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Whether rule `a`'s grant loosens rule `b`'s (b before, a after). Reads only access, roles and
    resource_scoped."""
    return _kind(b, a) is not None


def _grant(rule: dict[str, Any]) -> dict[str, Any]:
    """The part of a rule that says who it admits: access, roles and whether it is resource-scoped."""
    return {"access": rule.get("access"), "roles": list(rule.get("roles") or []), "resource_scoped": bool(rule.get("resource_scoped"))}


def _same(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Whether two rules have the same key and admit exactly the same people."""
    return (rule_key(a) == rule_key(b) and a.get("access") == b.get("access")
            and set(a.get("roles") or []) == set(b.get("roles") or []) and bool(a.get("resource_scoped")) == bool(b.get("resource_scoped")))


def _methods(origin: str, method: str, *rule_lists: list[dict[str, Any]]) -> list[str]:
    """A lookup's methods: a literal method itself; '*' plus every literal method either list names
    for that origin."""
    if method != ANY_METHOD:
        return [method]
    return _uniq([ANY_METHOD, *(_method(r.get("method")) for rs in rule_lists for r in rs if r.get("origin") == origin)])


def loosenings(baseline_rules: list[dict[str, Any]] | None, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every (resolved rule, baseline rule) pair where the plan loosens what the verified baseline
    granted, request by request: (a) at each baseline rule's route and witnesses, (b) at each
    overlap of a resolved rule with a baseline rule. One item per pair, the first found."""
    if baseline_rules is None:
        return [{"id": None, "key": None, "kind": "baseline_unknown", "baseline_id": None, "baseline_unknown": True}] if rules else []
    items: list[dict[str, Any]] = []
    found: set[tuple[Any, Any]] = set()

    def add(rule: dict[str, Any] | None, base: dict[str, Any], kind: str) -> None:
        """Records one loosening (rule, baseline rule, kind) once."""
        pair = (rule["id"] if rule else None, base.get("id"))
        if pair not in found:
            found.add(pair)
            items.append({"id": pair[0], "key": list(rule_key(rule or base)), "kind": kind, "baseline_id": pair[1],
                          "before": _grant(base), "after": _grant(rule) if rule else None})

    def compare_at(origin: str, method: str, point: str) -> None:
        """Compares who the baseline and the new rules admit for one origin, method and witness path,
        recording each new grant the baseline did not already make."""
        was, now = _governing(baseline_rules, origin, method, point), _governing(rules, origin, method, point)
        for rule in now:
            if any(_same(rule, base) for base in was):  # the verified matrix already let it govern here
                continue
            for base in was:
                kind = _kind(base, rule)
                if kind:
                    add(rule, base, kind)

    def compare_overlap(rule: dict[str, Any], base: dict[str, Any]) -> None:
        """Part (b) for one (resolved rule, baseline rule) pair on the same origin and a compatible
        method: compares at every point of their overlap, or -- past the A38 pair budget -- the two
        grants directly."""
        rule_method, base_method = _method(rule.get("method")), _method(base.get("method"))
        if rule.get("origin") != base.get("origin") or (ANY_METHOD not in (rule_method, base_method) and rule_method != base_method):
            return
        overlaps = unify(rule.get("route"), base.get("route"))
        # A38 pair budget: too many points to enumerate -> fail closed on the two grants.
        if sum(2 ** sum(s in (OPTIONAL, CATCH_ALL) for s in _segs(u)) for u in overlaps) > 2 ** MAX_ROUTE_WILDCARDS:
            kind = _kind(base, rule)
            if kind:
                add(rule, base, kind)
            return
        methods = _methods(rule.get("origin"), rule_method if rule_method != ANY_METHOD else base_method, rules, baseline_rules)
        for overlap in overlaps:
            for method in methods:
                for point in [overlap, *witnesses(overlap)]:
                    compare_at(rule.get("origin"), method, point)

    for base in baseline_rules:  # (a)
        origin, route = base.get("origin"), canonical_route(base.get("route"))
        for method in _methods(origin, _method(base.get("method")), rules, baseline_rules):
            if not _governing(rules, origin, method, route):
                if base.get("access") != "anonymous":
                    add(None, base, "retired")
                continue
            for point in [route, *witnesses(route)]:
                compare_at(origin, method, point)
    for rule in rules:  # (b): shadows and partial overlaps, every resolved rule (A10)
        for base in baseline_rules:
            compare_overlap(rule, base)
    return items


# ---- the fold (A2, U5, A36) ----

def _fold_concurrent_row(
    cs: ChangeSet, acc: dict[tuple, dict[str, Any]], position: int, seen: Any, src: dict[tuple, int],
    change_sets: list[ChangeSet],
) -> None:
    """fold_rows: apply a concurrent row's own changes and retires to `acc`/`src` in place."""
    changed = {tuple(k) for k in cs.get("changed_keys") or []}
    acked = {tuple(k) for k in cs.get("acked_keys") or []}
    for rule in cs.get("rules") or []:
        key = rule_key(rule)
        if key not in changed:
            continue
        if key in acc and not seen(change_sets[src[key]]) and key not in acked:
            if broader(acc[key], rule) and not broader(rule, acc[key]):  # strictly narrower
                acc[key], src[key] = rule, position
        else:
            acc[key], src[key] = rule, position
    _fold_concurrent_retires(cs, acc, seen, src, change_sets, acked)


def _fold_concurrent_retires(
    cs: ChangeSet, acc: dict[tuple, dict[str, Any]], seen: Any, src: dict[tuple, int], change_sets: list[ChangeSet],
    acked: set[tuple],
) -> None:
    """_fold_concurrent_row's retires: a retired key leaves `acc`/`src` only when its kept rule came
    from a row this one saw, the retire was acknowledged, or the kept rule is anonymous."""
    for key in map(tuple, cs.get("retired_keys") or []):
        if key in acc and (seen(change_sets[src[key]]) or key in acked or acc[key].get("access") == "anonymous"):
            del acc[key], src[key]


def fold_rows(change_sets: list[ChangeSet]) -> FoldResult:
    """Matrix rows, oldest verified first, folded into one rule set. A row whose base_row_ids names
    every row folded so far is a snapshot; any other row is concurrent with what it never saw and
    applies only its own ticket's changes and retires, where a rule from a row it never saw yields
    only to a strictly narrower one or an acknowledged change. Inputs are never mutated."""
    acc: dict[tuple, dict[str, Any]] = {}
    src: dict[tuple, int] = {}  # key -> position in change_sets of the row whose rule is kept
    folded: list[ChangeSet] = []
    for position, cs in enumerate(change_sets):
        base = set(cs.get("base_row_ids") or [])

        def seen(row: ChangeSet) -> bool:
            """Whether a row is one the base names (only the rows it names fold in)."""
            return row.get("row_id") in base  # A36: only the rows it names
        if all(seen(o) for o in folded):
            acc = {rule_key(r): r for r in cs.get("rules") or []}
            src = dict.fromkeys(acc, position)
        else:
            _fold_concurrent_row(cs, acc, position, seen, src, change_sets)
        folded.append(cs)
    top = max((_num(r.get("id")) for r in acc.values()), default=0)
    holder: dict[Any, tuple] = {}
    out = []
    for key in sorted(acc, key=lambda k: (src[k], _num(acc[k].get("id")))):
        rule = copy.deepcopy(acc[key])
        if rule.get("id") in holder and holder[rule.get("id")] != key:
            top += 1
            rule["id"] = f"AR-{top}"
        holder[rule.get("id")] = key
        out.append(rule)
    return {"rules": sorted(out, key=lambda r: _num(r.get("id"))), "row_ids": [cs.get("row_id") for cs in folded]}


# ---- levels (P12, A24) ----

def levels(rules: list[dict[str, Any]], auth_check: dict[str, Any] | None) -> list[dict[str, Any]]:
    """New dicts, each with `level`: `anon_probed` when the decisive anonymous-probe verdicts
    attributed to the rule (its most specific match) are exactly its proof, its route holds no
    token and the probe used the rule's method; else `approved`. `role_probed` is never written."""
    decisive: dict[int, set[str]] = {}
    for verdict in (auth_check or {}).get("verdicts") or []:
        origin, route = verdict.get("origin"), verdict.get("route")
        if origin in ORIGINS and isinstance(route, str) and verdict.get("verdict") in _DECISIVE:
            rule = rule_for(rules, origin, *split_method(route))
            if rule is not None:
                decisive.setdefault(id(rule), set()).add(verdict["verdict"])
    out = []
    for rule in rules:
        proof = {"anonymous_ok"} if rule.get("access") == "anonymous" else {"protected"}
        literal = not any(s in _TOKENS for s in _segs(rule.get("route")))
        # A ui probe is a GET (rule_for only hands it a GET or '*' rule); an api '*' rule had one
        # of its methods probed, never all.
        method_probed = rule.get("origin") == "ui" or _method(rule.get("method")) != ANY_METHOD
        probed = decisive.get(id(rule)) == proof and literal and method_probed
        out.append({**rule, "level": "anon_probed" if probed else "approved"})
    return out


# ---- personas (P2) and the prompt table (P15) ----

def widest_persona(personas: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The persona with the most roles, first on a tie (e2e_nodes._widest_persona's rule)."""
    return max(personas, key=lambda p: len(p.get("roles") or []), default=None)


def persona_for_route(
    rules: list[dict[str, Any]], personas: list[dict[str, Any]], path: str,
) -> dict[str, Any] | None | Literal["signed_out"]:
    """Who audits the screen at `path`: signed out for an anonymous rule; for a roles rule the
    holder of one of its roles with the fewest roles (declared before automatic, then first);
    otherwise the widest persona. None without personas."""
    rule = rule_for(rules, "ui", "GET", path)
    if rule is not None and rule.get("access") == "anonymous":
        return SIGNED_OUT
    if rule is not None and rule.get("access") == "roles":
        wanted = set(rule.get("roles") or [])
        holders = [p for p in personas if wanted & set(p.get("roles") or [])]
        if holders:
            return min(holders, key=lambda p: (len(p.get("roles") or []), bool(p.get("auto"))))
    return widest_persona(personas)


def rules_table(rules: list[dict[str, Any]]) -> str:
    """The access rules as a markdown table for the prompts; every cell through repo_test_users._cell
    (R58: one row per rule, always)."""
    if not rules:
        return "(no access rules yet)"
    lines = ["| Rule | Origin | Method | Route | Access | Roles | Resource-scoped | Stories |", "|---|---|---|---|---|---|---|---|"]
    for r in rules:
        method = _method(r.get("method"))
        cells = [
            _cell(r.get("id")), _cell(r.get("origin")), "any" if method == ANY_METHOD else _cell(method),
            _cell(r.get("route"), 2 * MAX_ROUTE_CHARS),  # escaping at most doubles a capped route: never cut
            _cell(r.get("access")), ", ".join(_cell(x) for x in r.get("roles") or []) or "(none)",
            "yes" if r.get("resource_scoped") else "no", ", ".join(_cell(x) for x in r.get("story_ids") or []) or "(none)",
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _demo_canonical_route_p3_syntax():
    """Self-check part 1: canonical routes across frameworks' syntaxes, matching, unify and its bounded cost;
    returns the helpers later parts use."""
    import sys
    import time


    me = sys.modules[__name__]

    def R(n, origin, method, route, access, roles=(), scoped=False, stories=("US-0001",)):
        """An access rule dict for the self-check."""
        return {"id": f"AR-{n}", "origin": origin, "method": method, "route": route, "access": access,
                "roles": list(roles), "resource_scoped": scoped, "story_ids": list(stories)}

    def T(items):
        """Loosening items as (rule id, baseline id, kind) tuples."""
        return [(i["id"], i["baseline_id"], i["kind"]) for i in items]

    def L(baseline, rules):
        """The loosenings from `baseline` to `rules`, as tuples."""
        return T(loosenings(baseline, rules))

    # ---- canonical_route (P3): the syntax table, each row idempotent ----
    table = [
        ("/Orders//New/?tab=1#top", "/orders/new"), ("/(marketing)/about", "/about"),
        ("/dashboard/@analytics/[id]", "/dashboard/{}"), ("/orders/[id]", "/orders/{}"), ("/users/:id", "/users/{}"),
        ("/api/orders/{id:int}", "/api/orders/{}"), ("/api/orders/{id}", "/api/orders/{}"),
        ("/items/<int:id>", "/items/{}"), ("/items/<id>", "/items/{}"), ("/a/*/b", "/a/{}/b"),
        ("/api/orders/{id?}", "/api/orders/{?}"), ("/api/orders/{id:int?}", "/api/orders/{?}"),
        ("/users/:id?", "/users/{?}"), ("/shop/[[...filters]]", "/shop/{**}"), ("/shop/[...slug]", "/shop/{**}"),
        ("/files/{**rest}", "/files/{**}"), ("/files/{*rest}", "/files/{**}"), ("/files/{rest:path}", "/files/{**}"),
        ("/files/<path:rest>", "/files/{**}"), ("/static/*", "/static/{**}"), ("/v2/*splat", "/v2/{**}"),
        ("/a/./b/../c", "/a/c"), ("/a/{**}/{?}/{}", "/a/{**}/{?}/{}"),
        ("/a/{id?}#x", "/a/{?}"), ("/a?b={c}", "/a"), ("orders", "/orders"), ("", "/"), (None, "/"), ("/?x=1", "/"),
        ("/(auth)", "/"), ("/Admin/[UserId]", "/admin/{}"), ("/users/:id?/edit", "/users/{?}/edit"),
        ("/users/:id?x=1", "/users/{}"), ("/../a", "/a"), ("/admin%2Fnotes", "/admin%2fnotes"),
    ]
    for raw, canon in table:
        assert canonical_route(raw) == canon, (raw, canonical_route(raw), canon)
        assert canonical_route(canon) == canon, canon
    assert canonical_route("/" + "a" * 600) == "/" + "a" * 511  # A38: cut before the regex

    # ---- route_as_written (R3): canonical_route's path steps, but case, syntax and a trailing slash kept ----
    for raw, written in (
        ("/Orders/New/?tab=1#top", "/Orders/New/"), ("/(marketing)/About/", "/About/"), ("/dashboard/@analytics/[Id]", "/dashboard/[Id]"),
        ("/a/./B/../c", "/a/c"), ("/Orders//New", "/Orders/New"), ("/users/:Id?/edit?x=1", "/users/:Id?/edit"),
        ("/api/orders/{id:int?}", "/api/orders/{id:int?}"), ("orders/", "/orders/"), ("", "/"), (None, "/"), ("/", "/"),
        ("/(auth)/", "/"), ("/../A/", "/A/"), ("/admin%2Fnotes", "/admin%2Fnotes"),
    ):
        assert route_as_written(raw) == written, (raw, route_as_written(raw), written)
        assert route_as_written(written) == written and canonical_route(written) == canonical_route(raw), raw

    # ---- rule_key ----
    assert rule_key({"origin": "api", "method": "post", "route": "/api/Orders/{id}"}) == ("api", "POST", "/api/orders/{}")
    assert rule_key({"origin": "ui", "method": None, "route": "/x"})[1] == rule_key({"origin": "ui", "method": " * ", "route": "/x"})[1] == "*"
    assert STORY_ACCESS == ("anonymous", "signed_in", "roles", "no_route")

    # ---- route_matches (P13) ----
    assert route_matches("/orders/{}", "/orders/123") and not route_matches("/orders/{}", "/orders")
    assert not route_matches("/orders/{}", "/orders/1/2") and route_matches("/orders/[id]", "/Orders/7?x=1")
    assert route_matches("/docs/{**}", "/docs") and route_matches("/docs/{**}", "/docs/a/b")
    assert route_matches("/shop/{?}", "/shop") and route_matches("/shop/{?}", "/shop/a") and not route_matches("/shop/{?}", "/shop/a/b")
    assert route_matches("/Orders", "/orders") and route_matches("/", "/") and not route_matches("/", "/x")
    assert route_matches("/a/{**}/edit", "/a/x/y/edit") and not route_matches("/a/{**}/edit", "/a/x/y")
    return _demo_pattern_coverage(L, R, T, me, time)


def _demo_pattern_coverage(L, R, T, me, time):
    """Self-check, continued from _demo_canonical_route_p3_syntax: pattern coverage: covered only when every path the pattern names is."""
    # pattern coverage: covered only when every path the pattern names is
    for wide, narrow in (("/orders/{**}", "/orders/{}"), ("/orders/{**}", "/orders/{?}"), ("/orders/{?}", "/orders/{}")):
        assert route_matches(wide, narrow) and not route_matches(narrow, wide), (wide, narrow)
    assert route_matches("/x/{?}", "/x/{?}") and route_matches("/a/{**}", "/a/b/{?}") and not route_matches("/a/b", "/a/{}")
    started = time.perf_counter()
    assert not route_matches("/{**}/a" * 8 + "/b", "/a" * 31)  # A38: memoized, not C(31, 8) branches
    assert time.perf_counter() - started < 1, "route_matches must be memoized (A38)"
    # one path set written two ways: each run of tokens is normalized before aligning, so both
    # directions agree (an alignment-only walk said /{}/{**} doesn't cover /{**}/{}/{**})
    for one, other in (("/{**}/{}/{**}", "/{}/{**}"), ("/{**}/{}", "/{}/{**}"), ("/{?}/{}/{?}", "/{}/{?}/{?}")):
        assert route_matches(one, other) and route_matches(other, one), (one, other)
    # the path-side {?} split is bounded: more than MAX_ROUTE_WILDCARDS of them is unmatched (fail closed)
    assert route_matches("/{**}", "/{?}" * 8) and not route_matches("/{**}", "/{?}" * 9)

    # ---- matches_patterns (R3): one regex matcher for the allowlist and the plumbing ----
    for route, patterns, hit in (
        ("/Health", ["/health"], True), ("/health", ["/HEALTH"], True),  # both sides lowercased
        ("/MicrosoftIdentity/Account/SignOut", ["/microsoftidentity/*"], True),
        ("/health/live", ["/health"], False), ("/health", ["/health/*"], False),  # bare = exact; /* = under it
        ("/public/a/b", ["/public/*"], True), ("/publicity", ["/public/*"], False),
        ("/share/abc", ["/share/{token}"], True), ("/share/{}", ["/share/{token}"], True),  # {x}: one segment
        ("/share/a/b", ["/share/{token}"], False), ("/share", ["/share/{token}"], False),
        ("/t/acme/x", ["/t/{tenant}/*"], True), ("/file-7.txt", ["/file-{id}.txt"], True), ("/fileX7Ytxt", ["/file-{id}.txt"], False),
        # C9: a {?} / {**} route is covered only when every form is -- absent and present -- and a present
        # {**} only by a trailing /* that takes it
        ("/docs/{**}", ["/docs/*"], False), ("/docs/{**}", ["/docs", "/docs/*"], True),
        ("/docs/{**}", ["/docs", "/docs/{x}"], False), ("/shop/{?}", ["/shop/*"], False),
        ("/shop/{?}", ["/shop", "/shop/*"], True), ("/shop/{?}", ["/shop", "/shop/{x}"], True),
        ("/shop/{?}", ["/shop/{x}"], False), ("/a/{**}/b", ["/a/b", "/a/{x}/*"], False),
        ("/a/b/{**}", ["/a/{x}/*"], False), ("/a/b/{**}", ["/a/{x}", "/a/{x}/*"], True),
        ("/a/{}/{?}", ["/a/*"], True), ("/{**}", ["/", "/{x}"], False), ("/{**}", ["/"], False),
        ("/docs/[[...x]]", ["/docs", "/docs/*"], True), ("/docs/[[...x]]", ["/docs/*"], False),
        ("/files/{**rest}", ["/files/*"], False), ("/files/{**rest}", ["/files", "/files/*"], True),
        # the route is canonicalised first: no traversal past a pattern, and raw parameter syntax is a token
        ("/public/../admin", ["/public/*"], False), ("/public/./a/", ["/public/*"], True), ("/a/..", ["/a/{x}"], False),
        ("/blog/[...slug]", ["/blog/{slug}"], False), ("/shop/:id?", ["/shop/{x}"], False),
        ("/orders/[id]", ["/orders/{id}"], True), ("/Public//A?x=1", ["/public/*"], True),
        # never fnmatch: '*' and '?' in a pattern outside the grammar match nothing (fail closed)
        ("/a/b", ["/a*"], False), ("/ab", ["/a?"], False), ("/x", ["*", "/*", "x"], False), ("/x", [], False), (None, ["/"], False),
    ):
        assert matches_patterns(route, patterns) == hit, (route, patterns, hit)

    # ---- unify and witnesses (A11, A39) ----
    assert unify("/orgs/{}/settings", "/orgs/acme/{}") == ["/orgs/acme/settings"]
    assert unify("/users", "/users/{?}") == ["/users"] and unify("/a/b", "/a/c") == []
    both = unify("/a/{**}", "/a/b/{?}")
    return me, T, both, L, R


def _demo_rule_p13(both, R):
    """Self-check part 2: unify results, the most specific governing rule, and merging a plan's rules with the
    prior ones."""
    assert all(route_matches("/a/{**}", u) and route_matches("/a/b/{?}", u) for u in both), both
    assert any(route_matches(u, "/a/b") for u in both) and any(route_matches(u, "/a/b/x") for u in both), both
    assert not any(route_matches(u, "/a/b/x/y") or route_matches(u, "/a/c") for u in both), both
    assert unify("/a/{**}/b", "/a/x/{**}") == ["/a/x/{**}/b"]
    assert unify("/", "/{**}/{?}") == ["/"] and unify("/a", "/a/{**}/{?}") == ["/a"]  # A39
    assert witnesses("/a/{}/{?}") == ["/a/__w__", "/a/__w__/__w__"]
    assert witnesses("/x/{**}") == ["/x", "/x/__w__"] and witnesses("/a") == ["/a"]

    return _demo_rule_for_and_resolve_rules(R)


def _demo_rule_for_and_resolve_rules(R):
    """Self-check, continued from _demo_rule_p13: rule_for (P13) picks the most specific governing rule,
    with the discard step (A11, rule 12); then resolve_rules (P5, A2, A37) carries, replaces and
    allocates ids. Returns what part 3 reuses."""
    # ---- rule_for (P13) ----
    rf = [R(1, "ui", "*", "/orders/{}", "roles", ["Admin"]), R(2, "ui", "GET", "/orders/new", "anonymous"),
          R(3, "ui", "*", "/orders/{**}", "signed_in"), R(4, "api", "POST", "/api/orders", "roles", ["Admin"]),
          R(5, "api", "*", "/api/orders", "signed_in")]

    def pick(*args):
        """The id of the rule governing a request, or None."""
        return (rule_for(rf, *args) or {}).get("id")
    assert pick("ui", "GET", "/orders/new") == "AR-2" and pick("ui", "GET", "/orders/5") == "AR-1"
    assert pick("ui", "GET", "/orders/5/edit") == "AR-3" and pick("api", "POST", "/api/orders") == "AR-4"
    assert pick("api", "GET", "/api/orders") == "AR-5" and pick("api", "*", "/api/orders") == "AR-5"
    assert pick("api", "GET", "/orders/5") is None and pick("ui", "GET", "/reports") is None
    # the discard step (A11), in both list orders
    for wide, narrow, path in (("/a/{**}", "/a/b/{**}", "/a/b/x"), ("/a/{**}", "/a/{}/{}", "/a/x/y")):
        pair = [R(1, "ui", "*", wide, "roles", ["Admin"]), R(2, "ui", "*", narrow, "signed_in")]
        assert rule_for(pair, "ui", "GET", path)["route"] == narrow and rule_for(pair[::-1], "ui", "GET", path)["route"] == narrow
    # "two or more segments" is strictly narrower than "one or more", however each is written
    pair = [R(1, "ui", "*", "/{}/{**}", "signed_in"), R(2, "ui", "*", "/{**}/{}/{}", "roles", ["Admin"])]
    assert rule_for(pair, "ui", "GET", "/x/y")["id"] == rule_for(pair[::-1], "ui", "GET", "/x/y")["id"] == "AR-2"
    # rule 12: the discard step drops a rule only when a concrete witness of its route proves the other
    # strictly narrower; equal path sets tie, and so does a strictness no witness shows (fail closed)
    assert len(_governing([R(1, "ui", "*", "/{}/{**}", "signed_in"), R(2, "ui", "*", "/{**}/{}/{**}", "signed_in")], "ui", "GET", "/x")) == 2
    assert len(_governing([R(1, "ui", "*", "/{**}", "signed_in"), R(2, "ui", "*", "/{?}", "anonymous")], "ui", "GET", "/")) == 2

    # ---- resolve_rules (P5, A2, A37) ----
    fields = ["id", "origin", "method", "route", "route_as_written", "access", "roles", "resource_scoped", "story_ids"]
    p1 = R(1, "ui", "*", "/orders", "roles", ["Admin"], stories=["US-0001"])
    p2 = R(2, "api", "POST", "/api/orders", "roles", ["Admin"])
    p3 = {**R(3, "ui", "*", "/settings", "roles", ["Admin"]), "level": "approved"}
    p4 = R(4, "ui", "*", "/admin", "roles", ["Admin"])
    prior = [p1, p2, p3, p4]
    prior_snapshot = copy.deepcopy(prior)
    drafts = [
        {"origin": "ui", "method": "*", "route": "/Orders/", "access": "roles", "roles": ["Admin"], "story_ids": ["US-0001", "US-0004", "US-0001"]},
        {"id": "AR-2", "origin": "api", "method": "post", "route": "/api/orders", "access": "roles", "roles": ["Admin", "Sales"], "story_ids": ["US-0001"]},
        {"origin": "ui", "route": "/reports/[id]", "access": "roles", "roles": ["Admin"], "story_ids": ["US-0001"]},
        {"origin": "api", "method": "get", "route": "/api/health", "access": "anonymous", "story_ids": ["US-0001"]},
    ]
    rules, problems, changes = resolve_rules(prior, drafts, ["AR-4"])
    assert problems == [] and prior == prior_snapshot, problems
    assert [(r["id"], r["method"], r["route"]) for r in rules] == [
        ("AR-1", "*", "/orders"), ("AR-2", "POST", "/api/orders"), ("AR-3", "*", "/settings"),
        ("AR-5", "*", "/reports/{}"), ("AR-6", "GET", "/api/health")], rules
    assert all(list(r) == fields for r in rules) and rules[0]["story_ids"] == ["US-0001", "US-0004"]
    return rf, p1, p2, p3, p4, prior, rules, changes


def _demo_r3_route_written_keeps(rules, p3, p1, changes, p4, prior, p2, R):
    """Self-check part 3: route_as_written keeps the draft's spelling, and carried rules fall back to their
    canonical route."""
    assert rules[2] == {**{k: v for k, v in p3.items() if k != "level"}, "route_as_written": "/settings"}
    assert rules[1]["roles"] == ["Admin", "Sales"]
    # R3: route_as_written keeps the draft's case and trailing slash (the key doesn't); a carried rule
    # without one falls back to its canonical route; one that has it keeps it.
    assert [r["route_as_written"] for r in rules] == ["/Orders/", "/api/orders", "/settings", "/reports/[id]", "/api/health"]
    kept = resolve_rules([{**p1, "route_as_written": "/Orders/"}], [], [])[0]
    assert kept[0]["route_as_written"] == "/Orders/" and kept[0]["route"] == "/orders", kept
    assert changes == {"changed_keys": [list(rule_key(r)) for r in (rules[0], rules[1], rules[3], rules[4])],
                       "retired_keys": [list(rule_key(p4))]}, changes
    restate = {k: v for k, v in p3.items() if k not in ("id", "level")}
    rules, problems, changes = resolve_rules(prior, [restate], [])
    assert [r["id"] for r in rules] == ["AR-1", "AR-2", "AR-3", "AR-4"] and problems == []
    return _demo_resolve_rekeys_refusals_and_caps(rules, p1, changes, prior, p2, R, problems)


def _demo_resolve_rekeys_refusals_and_caps(rules, p1, changes, prior, p2, R, problems):
    """Self-check, continued from _demo_r3_route_written_keeps: a restated rule changes nothing, new ids
    after a retire, a re-keyed rule's changes, the refusals (one problem each) and the size caps (A38)."""
    assert changes == {"changed_keys": [], "retired_keys": []}, changes
    new = {"origin": "ui", "route": "/new", "access": "signed_in", "story_ids": ["US-0001"]}
    assert [r["id"] for r in resolve_rules([], [new], [])[0]] == ["AR-1"]
    assert [r["id"] for r in resolve_rules([p1, p2], [new], ["AR-2"])[0]] == ["AR-1", "AR-3"]
    moved = {**p1, "route": "/orders/all"}
    rules, problems, changes = resolve_rules([p1], [{k: v for k, v in p1.items() if k != "id"}, moved], [])
    assert [(r["id"], r["route"]) for r in rules] == [("AR-1", "/orders/all"), ("AR-2", "/orders")] and problems == []
    assert changes == {"changed_keys": [["ui", "*", "/orders/all"], ["ui", "*", "/orders"]], "retired_keys": []}, changes
    assert resolve_rules([p1], [moved], [])[2] == {"changed_keys": [["ui", "*", "/orders/all"]], "retired_keys": [["ui", "*", "/orders"]]}
    # refusals: exactly one problem each
    for case_drafts, retired, problem in (
        ([{**new, "id": "AR-9"}], [], "AR-9 is not an existing rule id"),
        ([], ["AR-8"], "retired_rule_ids names AR-8, which is not an existing rule"),
        ([{**new, "id": "AR-4"}], ["AR-4"], "AR-4 is in retired_rule_ids"),
        ([{**new, "id": "AR-1"}, {**new, "id": "AR-1", "route": "/other"}], [], "AR-1 is listed twice"),
        ([{**new, "route": "/new/"}, {**new, "route": "/New"}], [], "AR-5 and AR-6 are the same route (ui any method /new)"),
        ([{**p1, "id": "AR-3"}], [], "AR-1 and AR-3 are the same route (ui any method /orders)"),
    ):
        assert resolve_rules(prior, case_drafts, retired)[1] == [problem], (problem, resolve_rules(prior, case_drafts, retired)[1])
    # the caps (A38): refused and skipped as if absent
    cap = "route is over the size limit (512 characters, 32 segments, 8 {?}/{**} parts) -- not applied"
    grows = "/" + "x" * 480 + "/*" * 15
    assert len(grows) == 511 and len(canonical_route(grows)) == 528
    for route in ("/" + "a" * 600, "/" + "/s" * 33, "/{?}" * 9, grows):
        assert resolve_rules([], [{**new, "route": route}], []) == ([], [f"a new rule: {cap}"], {"changed_keys": [], "retired_keys": []}), route
    rules, problems, changes = resolve_rules([p1], [{**p1, "route": "/" + "a" * 600}], [])
    assert rules == [{**p1, "route_as_written": "/orders"}] and problems == [f"AR-1: {cap}"]
    assert changes == {"changed_keys": [], "retired_keys": []}
    catch_all = R(1, "ui", "*", "/[[...all]]", "signed_in")
    canon_catch_all = {**catch_all, "route": "/{**}", "route_as_written": "/[[...all]]"}
    opt16 = {**new, "access": "anonymous", "route": "".join(f"/{{p{i}?}}" for i in range(16))}
    rules, problems, changes = resolve_rules([catch_all], [opt16], [])
    return rules, changes, problems, new, catch_all, canon_catch_all, opt16


def _demo_broader_than_story_p14(rules, changes, canon_catch_all, problems, me, catch_all, new, opt16, L, R):
    """Self-check part 4: rules broader than their stories, rule problems under each posture, and loosening
    detection."""
    from unittest.mock import patch
    assert rules == [canon_catch_all] and len(problems) == 1 and changes == {"changed_keys": [], "retired_keys": []}
    with patch.object(me, "_governing", wraps=_governing) as spy:
        assert loosenings([catch_all], rules) == []
    assert spy.call_count <= 20, spy.call_count
    assert resolve_rules([], [{**new, "route": "/s" * 32}], [])[1] == []
    rules, problems, _ = resolve_rules([catch_all], [{**opt16, "route": "/{?}" * 8}], [])
    assert problems == [] and [r["id"] for r in rules] == ["AR-1", "AR-2"]
    assert L([catch_all], rules) == [("AR-2", "AR-1", "anonymous")]

    # ---- broader_than_story (P14) ----
    stories = {"US-A": {"access": "anonymous"}, "US-S": {"access": "signed_in"}, "US-L": {},
               "US-R": {"access": "roles", "roles": ["Sales", "Admin"]}, "US-N": {"access": "no_route"}}
    for sid in ("US-A", "US-S", "US-L", "US-R"):
        assert (broader_than_story(R(1, "ui", "*", "/x", "anonymous", stories=[sid]), stories) == []) == (sid == "US-A"), sid
        assert (broader_than_story(R(1, "ui", "*", "/x", "signed_in", stories=[sid]), stories) == []) == (sid != "US-R"), sid
        assert broader_than_story(R(1, "ui", "*", "/x", "roles", ["Admin"], stories=[sid]), stories) == [], sid
    assert broader_than_story(R(1, "ui", "*", "/x", "roles", ["Admin", "Ops"], stories=["US-R"]), stories) == [
        "AR-1 lets Ops into /x, but US-R is for Admin, Sales only"]
    assert broader_than_story(R(1, "ui", "*", "/x", "roles", ["Admin"], stories=["US-N"]), stories) == [
        "AR-1 cites US-N, which serves no route"]
    assert broader_than_story(R(1, "ui", "*", "/x", "anonymous", stories=["US-GONE"]), stories) == []

    # ---- uncovered_stories (A22) ----
    assert uncovered_stories([R(1, "ui", "*", "/x", "signed_in", stories=["US-S"])], ["US-S", "US-N", "US-A", "US-A", "US-GONE"], stories) == ["US-A", "US-GONE"]
    deferred = {**stories, "US-D": {"access": "roles", "roles": ["Admin"], "deferred": True}}
    assert uncovered_stories([R(1, "ui", "*", "/x", "signed_in", stories=["US-S"])], ["US-S", "US-D"], deferred) == []

    # ---- rule_problems (P14, A21, A42) ----
    keys = ["plan.access_rules_wellformed", "plan.anonymous_within_allowlist", "plan.roles_in_catalog", "plan.rule_not_broader_than_story"]

    def problems_of(rules, **kw):
        """The rule problems for `rules` with the fixture stories, catalogue and settings, overridden by `kw`."""
        args = {"stories": stories, "catalog": ["Admin", "Sales"], "auth_mode": "anonymous_list",
                "anonymous_routes": ["/api/health", "/Share/*"], "posture": "enforce",
                "touched_story_ids": [s for r in rules for s in r["story_ids"]], "prior": []}
        found = rule_problems(rules, **{**args, **kw})
        assert list(found) == keys, list(found)
        return found
    clean = [R(1, "api", "GET", "/api/health", "anonymous", stories=["US-A"]), R(2, "ui", "*", "/share/{}", "anonymous", stories=["US-A"]),
             R(3, "ui", "*", "/orders", "roles", ["Admin"], stories=["US-R"])]
    assert problems_of(clean) == {k: [] for k in keys}
    defects = [
        (R(1, "web", "*", "/orders", "roles", ["Admin"], stories=["US-R"]), keys[0]),
        (R(1, "ui", "get it", "/orders", "roles", ["Admin"], stories=["US-R"]), keys[0]),
        (R(1, "ui", "*", "/orders", "admins", stories=["US-S"]), keys[0]),
        (R(1, "ui", "*", "/orders", "roles", [], stories=["US-R"]), keys[0]),
        (R(1, "api", "GET", "/api/health", "anonymous", ["Admin"], stories=["US-A"]), keys[0]),
        (R(1, "ui", "*", "/orders", "roles", ["Admin"], stories=[]), keys[0]),
        (R(1, "ui", "*", "/orders", "roles", ["Admin"], stories=["US-9"]), keys[0]),
        (R(1, "ui", "*", "/admin%2Fnotes", "roles", ["Admin"], stories=["US-R"]), keys[0]),
        (R(1, "ui", "*", "/orders", "roles", ["Auditor"], stories=["US-S"]), keys[2]),
        (R(1, "ui", "*", "/orders", "roles", ["admin"], stories=["US-S"]), keys[2]),
        (R(1, "ui", "*", "/orders", "anonymous", stories=["US-A"]), keys[1]),
        (R(1, "ui", "*", "/orders", "signed_in", stories=["US-R"]), keys[3]),
    ]
    for rule, key in defects:
        found = problems_of([rule])
        assert len(found[key]) == 1 and all(not v for k, v in found.items() if k != key), (rule, found)
    assert problems_of([defects[7][0]])[keys[0]] == [
        "AR-1's route /admin%2fnotes holds a percent-encoded character -- write the route decoded"]
    assert "/api/health, /Share/*" in problems_of([defects[10][0]])[keys[1]][0]
    assert "(anonymous routes: none)" in problems_of([defects[10][0]], auth_mode="required")[keys[1]][0]
    assert problems_of([defects[10][0]], posture="preserve")[keys[1]] == []
    # R3: the allowlist check uses the regex matcher -- `{x}` covers a `{}` (fnmatch never did), and a
    # `{**}`/`{?}` only when every form is (C9: an anonymous /admin/{?} must not make /admin public)
    for route, patterns, ok in (("/s/{}", ["/S/{token}"], True), ("/docs/{**}", ["/docs", "/docs/*"], True),
                                ("/docs/{**}", ["/docs/*"], False), ("/docs/{**}", ["/docs", "/docs/{page}"], False),
                                ("/shop/{?}", ["/shop/{x}"], False), ("/admin/{?}", ["/admin/*"], False)):
        found = problems_of([R(1, "ui", "*", route, "anonymous", stories=["US-A"])], anonymous_routes=patterns)[keys[1]]
        assert (found == []) == ok, (route, patterns, found)
    # A21: a changed rule cites only this ticket's stories plus its prior version's
    stories21 = {"US-0001": {}, "US-0002": {"access": "roles", "roles": ["Admin"]}}
    prior21 = [R(1, "api", "GET", "/admin/notes", "roles", ["Admin"], stories=["US-0002"]),
               R(3, "ui", "*", "/reports", "roles", ["Admin"], stories=["US-0001"])]

    def problems21(rules, **kw):
        """rule_problems for the US-0002 fixture (a story touched this ticket against prior rules)."""
        return problems_of(rules, stories=stories21, touched_story_ids=["US-0002"], prior=prior21, **kw)
    found = problems21([*prior21, R(5, "api", "POST", "/admin/notes", "signed_in", stories=["US-0001"])])
    return _demo_carried_rules_and_broader(R, found, keys, prior21, problems21, problems_of, stories21)


def _demo_carried_rules_and_broader(R, found, keys, prior21, problems21, problems_of, stories21):
    """Self-check, continued from _demo_broader_than_story_p14: carried rules (A21, A42, I1) are judged
    against this ticket's touched stories while a changed rule keeps the full checks; then which grants
    are broader (A2, A11)."""
    assert found == {**{k: [] for k in keys}, keys[3]: [
        "AR-5 changes in this ticket but cites US-0001, which this ticket doesn't touch -- a changed rule cites the stories this ticket changes"]}, found
    assert problems21(prior21) == {k: [] for k in keys}
    assert problems21([prior21[0], {**prior21[1], "route": "/reports/{**}"}]) == {k: [] for k in keys}
    assert problems21([{**prior21[0], "method": "*"}, prior21[1]]) == {k: [] for k in keys}
    # A42: a carried rule follows its narrowed story
    carried = [R(1, "ui", "GET", "/admin", "signed_in", stories=["US-0002"])]
    assert problems_of(carried, stories=stories21, touched_story_ids=["US-0002"], prior=carried)[keys[3]] == [
        "AR-1 lets every signed-in user into /admin, but US-0002 is for Admin only"]
    # I1: a carried rule citing a story another session merged after this branch forked is no problem;
    # under an id collision it is judged only against this ticket's touched stories.
    foreign = [R(2, "ui", "GET", "/billing", "roles", ["Admin"], stories=["US-0009"])]
    assert problems_of(foreign, stories=stories21, touched_story_ids=["US-0002"], prior=foreign) == {k: [] for k in keys}
    collide = {**stories21, "US-0009": {"access": "roles", "roles": ["Sales"]}}
    assert problems_of(foreign, stories=collide, touched_story_ids=["US-0002"], prior=foreign) == {k: [] for k in keys}
    assert problems_of(foreign, stories=collide, touched_story_ids=["US-0009"], prior=foreign)[keys[3]] == [
        "AR-2 lets Admin into /billing, but US-0009 is for Sales only"]
    # ... a rule this ticket changes keeps the full checks.
    found = problems_of([{**foreign[0], "roles": ["Admin", "Sales"]}], stories=stories21, touched_story_ids=["US-0002"], prior=foreign)
    assert found == {**{k: [] for k in keys}, keys[0]: ["AR-2 cites US-0009, which is not a story of this specification"]}, found

    # ---- broader (A2, A11) ----
    def grant(access, roles=(), scoped=False):
        """A grant dict for the self-check."""
        return {"access": access, "roles": list(roles), "resource_scoped": scoped}
    assert broader(grant("signed_in"), grant("roles", ["Admin"])) and not broader(grant("roles", ["Admin"]), grant("signed_in"))
    assert broader(grant("roles", ["Admin", "Ops"]), grant("roles", ["Admin"])) and not broader(grant("roles", ["Admin"]), grant("roles", ["Admin", "Ops"]))
    return grant


def _demo_loosenings_p9_key(grant, R, L, T, me, rf):
    """Self-check part 5: which grants are broader, loosenings by key, and folding matrix rows across
    branches."""
    from unittest.mock import patch
    assert broader(grant("roles", ["Ops"]), grant("roles", ["Admin"])) and broader(grant("roles", ["Admin"]), grant("roles", ["Ops"]))
    assert not broader(grant("roles", ["Admin"]), grant("roles", ["Admin"]))
    assert broader(grant("signed_in"), grant("signed_in", scoped=True))
    assert broader(grant("admins"), grant("roles", ["Admin"])) and not broader(grant("admins"), grant("anonymous"))

    # ---- loosenings (P9): the same key ----
    ra = R(1, "ui", "*", "/r", "roles", ["Admin"])
    si = R(1, "ui", "*", "/r", "signed_in")
    for before, after, kind in (
        (ra, {**ra, "roles": ["Admin", "Sales"]}, "roles_added"), (ra, {**ra, "roles": ["Sales"]}, "roles_added"),
        (ra, {**ra, "access": "signed_in", "roles": []}, "signed_in"), (ra, {**ra, "access": "anonymous", "roles": []}, "anonymous"),
        (si, {**si, "access": "anonymous"}, "anonymous"), ({**si, "resource_scoped": True}, si, "unscoped"),
    ):
        assert L([before], [after]) == [("AR-1", "AR-1", kind)], (before, after)
    # nothing governs B any more
    assert L([ra], []) == [(None, "AR-1", "retired")]
    assert L([ra], [R(2, "ui", "GET", "/r", "roles", ["Admin"])]) == [(None, "AR-1", "retired")]
    assert L([R(1, "ui", "*", "/orders/{**}", "roles", ["Admin"])], [R(2, "ui", "*", "/orders/{}", "roles", ["Admin"])]) == [(None, "AR-1", "retired")]
    nest = [R(1, "ui", "*", "/a/{**}", "roles", ["Admin"]), R(2, "ui", "*", "/a", "roles", ["Admin"]), R(3, "ui", "*", "/a/{}", "roles", ["Admin"])]
    assert L(nest, nest[1:]) == [(None, "AR-1", "retired")]
    # re-keyed broader
    assert L([R(1, "ui", "GET", "/admin/users", "roles", ["Admin"])], [R(2, "ui", "*", "/admin/{**}", "signed_in")]) == [("AR-2", "AR-1", "signed_in")]
    assert L([R(1, "ui", "GET", "/r", "roles", ["Admin"])], [R(2, "ui", "*", "/r", "anonymous")]) == [("AR-2", "AR-1", "anonymous")]
    assert L([R(1, "ui", "GET", "/a", "roles", ["Admin"])], [R(1, "ui", "*", "/a", "signed_in")]) == [("AR-1", "AR-1", "signed_in")]
    # shadow
    o1 = R(1, "ui", "*", "/orders/{}", "roles", ["Admin"])
    assert L([o1], [o1, R(2, "ui", "*", "/orders/5", "anonymous")]) == [("AR-2", "AR-1", "anonymous")]
    assert L([ra], [ra, R(2, "ui", "GET", "/r", "anonymous")]) == [("AR-2", "AR-1", "anonymous")]
    # A10 / A11 / A39: overlaps found by (b)
    b0, b1 = R(1, "ui", "*", "/orgs/acme/{}", "roles", ["Admin", "Ops"]), R(2, "ui", "*", "/orgs/{}/settings", "roles", ["Admin"])
    items = loosenings([b0, b1], [{**b0, "roles": ["Ops"]}, b1])
    assert T(items) == [("AR-1", "AR-2", "roles_added")] and items[0]["key"] == ["ui", "*", "/orgs/acme/{}"], items
    x1, x2 = R(1, "api", "*", "/api/orgs/{**}", "roles", ["Admin"]), R(2, "api", "*", "/api/orgs/{}/members/{}", "roles", ["Admin"])
    assert L([x1, x2], [x1, {**x2, "roles": ["Admin", "Member"]}]) == [("AR-2", "AR-2", "roles_added")]
    y1, y2 = R(1, "ui", "*", "/a/{**}", "roles", ["Admin"]), R(2, "ui", "*", "/a/b/{**}", "signed_in")
    assert L([y1, y2], [y1, {**y2, "access": "anonymous"}]) == L([y2, y1], [{**y2, "access": "anonymous"}, y1]) == [("AR-2", "AR-2", "anonymous")]
    og = R(1, "ui", "*", "/orgs/{}/settings", "roles", ["Admin"])
    assert L([og], [og, R(2, "ui", "*", "/orgs/acme/{}", "signed_in")]) == [("AR-2", "AR-1", "signed_in")]
    users = R(1, "ui", "*", "/users/:id?", "roles", ["Admin"])
    assert L([users], [users, R(2, "ui", "*", "/users", "signed_in")]) == [("AR-2", "AR-1", "signed_in")]
    assert L(nest, [{**nest[0], "access": "signed_in", "roles": []}, *nest[1:]]) == [("AR-1", "AR-1", "signed_in")]
    # routes naming the same paths tie, so neither hides the other (fix round 1)
    for verified in ("/{}/{**}", "/{**}/{}"):
        before = R(1, "ui", "*", verified, "roles", ["Admin"])
        assert L([before], [before, R(2, "ui", "*", "/{**}/{}/{**}", "anonymous")]) == [("AR-2", "AR-1", "anonymous")], verified
    same_paths = [R(1, "ui", "*", "/{**}/{}/{**}", "roles", ["Admin"]), R(2, "ui", "*", "/{}/{**}", "roles", ["Admin", "Ops"])]
    assert L(same_paths, [*same_paths, R(3, "ui", "*", "/x", "roles", ["Ops"])]) == [("AR-3", "AR-1", "roles_added")]
    # a re-key to a route naming the same paths retires nothing
    one_or_more = R(1, "ui", "*", "/{}/{**}", "roles", ["Admin"])
    assert L([one_or_more], [{**one_or_more, "route": "/{**}/{}"}]) == []
    # the pair budget (A38): an over-budget pair isn't enumerated, it fails closed on broader()
    zig, zag = R(1, "ui", "*", "/{**}/x" * 6, "roles", ["A"]), R(2, "ui", "*", "/x/{**}" * 6, "anonymous")
    with patch.object(me, "_governing", wraps=_governing) as spy:
        assert L([zig], [zig, zag]) == [("AR-2", "AR-1", "anonymous")]
    assert spy.call_count <= 1000, spy.call_count
    # never a loosening
    an = R(1, "ui", "*", "/r", "anonymous")
    os_, oa, or_ = R(1, "ui", "*", "/orders/{**}", "signed_in"), R(1, "ui", "*", "/orders/{}", "anonymous"), R(2, "ui", "*", "/orders/{**}", "roles", ["Admin"])
    tie = [R(1, "ui", "*", "/a/{}/b", "roles", ["Admin"]), R(2, "ui", "*", "/a/b/{}", "signed_in")]
    mixed = [R(1, "ui", "*", "/r", "signed_in"), R(2, "ui", "GET", "/r", "roles", ["Admin"])]
    get_a = R(1, "ui", "GET", "/a", "roles", ["Admin"])
    for before, after in (
        ([si], [{**si, "access": "roles", "roles": ["Admin"]}]), ([an], [{**an, "access": "signed_in"}]), ([an], []),
        ([{**ra, "roles": ["Admin", "Sales"]}], [ra]), ([si], [{**si, "resource_scoped": True}]), ([ra], [ra]),
        ([get_a], [{**get_a, "method": "*"}]), ([ra], [ra, R(2, "ui", "*", "/s", "anonymous")]),
        ([ra], [ra, R(2, "api", "*", "/r", "anonymous")]), ([os_], [os_, R(2, "ui", "*", "/orders/5", "roles", ["Admin"])]),
        ([oa, or_], [oa, or_, R(3, "ui", "*", "/orders/5", "signed_in")]), (tie, tie), (mixed, mixed),
    ):
        assert L(before, after) == [], (before, after, L(before, after))
    # exact shapes
    assert loosenings([ra], [{**ra, "access": "anonymous", "roles": []}]) == [{
        "id": "AR-1", "key": ["ui", "*", "/r"], "kind": "anonymous", "baseline_id": "AR-1",
        "before": {"access": "roles", "roles": ["Admin"], "resource_scoped": False},
        "after": {"access": "anonymous", "roles": [], "resource_scoped": False}}]
    assert loosenings([ra], [])[0]["after"] is None
    no_method = R(1, "ui", None, "/r", "roles", ["Admin"])  # A37
    items = loosenings([no_method], [{**no_method, "access": "signed_in", "roles": []}])
    assert T(items) == [("AR-1", "AR-1", "signed_in")] and items[0]["key"] == ["ui", "*", "/r"]
    assert loosenings([no_method], [])[0]["key"] == ["ui", "*", "/r"]
    assert loosenings(None, [ra]) == [{"id": None, "key": None, "kind": "baseline_unknown", "baseline_id": None, "baseline_unknown": True}]
    assert loosenings(None, []) == [] and loosenings([], [ra]) == []

    # ---- fold_rows (A2, U5, A36) ----
    def row(row_id, branch, base, rules, changed=(), retired=(), acked=()):
        """A matrix row change set for the fold self-check."""
        def keyed(rs):
            """The rule keys of the given rules, as lists."""
            return [list(rule_key(r)) for r in rs]
        return {"row_id": row_id, "work_branch": branch, "base_row_ids": list(base), "rules": list(rules),
                "changed_keys": keyed(changed), "retired_keys": keyed(retired), "acked_keys": keyed(acked)}

    def short(fold):
        """The folded rules as (id, route) pairs."""
        return [(r["id"], r["route"]) for r in fold["rules"]]
    a1, a2, a3 = (R(n, "ui", "*", route, "roles", ["Admin"]) for n, route in ((1, "/a"), (2, "/b"), (3, "/c")))
    row1 = row(1, "w0", [], [a1, a2, a3], changed=[a1, a2, a3])
    reports, billing = R(4, "ui", "*", "/reports", "roles", ["Auditor"]), R(4, "ui", "*", "/billing", "roles", ["Billing"])
    fold = fold_rows([row1, row(2, "w1", [1], [a1, a2, a3, reports], changed=[reports]),
                      row(3, "w2", [1], [a1, a2, a3, billing], changed=[billing])])
    assert short(fold) == [("AR-1", "/a"), ("AR-2", "/b"), ("AR-3", "/c"), ("AR-4", "/reports"), ("AR-5", "/billing")], fold
    assert fold["row_ids"] == [1, 2, 3]
    print("access_rules self-check: concurrent fold keeps both rule sets: ok")
    a1s, a1o = {**a1, "access": "signed_in", "roles": []}, {**a1, "roles": ["Admin", "Ops"]}
    assert fold_rows([row1, row(2, "w1", [1], [a1s, a2, a3], changed=[a1s], acked=[a1s]),
                      row(3, "w2", [1], [a1o, a2, a3], changed=[a1o])])["rules"][0]["roles"] == ["Admin", "Ops"]
    assert fold_rows([row1, row(2, "w1", [1], [a1o, a2, a3], changed=[a1o]),
                      row(3, "w2", [1], [a1s, a2, a3], changed=[a1s])])["rules"][0]["roles"] == ["Admin", "Ops"]
    assert fold_rows([row1, row(2, "w1", [1], [a1o, a2, a3], changed=[a1o]),
                      row(3, "w2", [1], [a1s, a2, a3], changed=[a1s], acked=[a1s])])["rules"][0]["access"] == "signed_in"
    widened = row(2, "w1", [1], [a1o, a2, a3], changed=[a1o])
    assert short(fold_rows([row1, widened, row(3, "w2", [1], [a2, a3], retired=[a1])]))[0] == ("AR-1", "/a")
    assert short(fold_rows([row1, widened, row(3, "w2", [1], [a2, a3], retired=[a1], acked=[a1])])) == [("AR-2", "/b"), ("AR-3", "/c")]
    anon_a, x4 = {**a1, "access": "anonymous", "roles": []}, R(4, "ui", "*", "/x", "roles", ["Admin"])
    assert short(fold_rows([row(1, "w0", [], [anon_a, a2, a3]), row(2, "w1", [1], [anon_a, a2, a3, x4], changed=[x4]),
                            row(3, "w2", [1], [a2, a3], retired=[anon_a])])) == [("AR-2", "/b"), ("AR-3", "/c"), ("AR-4", "/x")]
    _demo_fold_rows_snapshots(R, rf, a1, a1s, a2, a3, fold, row, row1, short, widened)


def _demo_fold_rows_snapshots(R, rf, a1, a1s, a2, a3, fold, row, row1, short, widened) -> None:
    """Self-check, continued from _demo_loosenings_p9_key: a sequential chain gives its last snapshot."""
    # a sequential chain gives its last snapshot; this work branch's own unmerged row after it gives its own
    chain = [row(1, "w1", [], [a1]), row(2, "w2", [1], [a1, a2]), row(3, "w3", [1, 2], [a2, a3])]
    fold = fold_rows(chain)
    assert fold["rules"] == [a2, a3] and fold["row_ids"] == [1, 2, 3]
    fold = fold_rows([*chain, row(4, "w9", [1, 2, 3], [a3], retired=[a2])])
    assert fold["rules"] == [a3] and fold["row_ids"] == [1, 2, 3, 4]
    # lineage is base_row_ids, never the work branch (A36, F1)
    admin, rep2 = R(1, "ui", "GET", "/admin", "roles", ["Admin"]), R(2, "ui", "GET", "/reports", "roles", ["Auditor"])
    new2, new3 = R(2, "ui", "GET", "/new", "roles", ["Admin"]), R(3, "ui", "GET", "/new", "roles", ["Admin"])
    row7, row9 = row(7, "w0", [], [admin], changed=[admin]), row(9, "wT", [7], [admin, rep2], changed=[rep2])
    fold = fold_rows([row7, row9])
    assert short(fold) == [("AR-1", "/admin"), ("AR-2", "/reports")] and fold["row_ids"] == [7, 9]
    three = [("AR-1", "/admin"), ("AR-2", "/reports"), ("AR-3", "/new")]
    assert short(fold_rows([row7, row9, row(10, "wT", [7, 9], [admin, rep2, new3], changed=[new3])])) == three
    assert short(fold_rows([row7, row9, row(10, "wT", [7], [admin, new2], changed=[new2])])) == three
    assert short(fold_rows([row7, row9, row(10, "wT", [7, 9], [admin, new3], retired=[rep2])])) == [("AR-1", "/admin"), ("AR-3", "/new")]
    # F2: a row's keys are its own ticket's, so a later row of the same thread never re-applies them
    row2 = row(2, "wT", [1], [a1s, a2, a3], changed=[a1s], acked=[a1s])
    row3 = row(3, "wS", [1, 2], [a1, a2, a3], changed=[a1])
    x = R(4, "ui", "*", "/x", "roles", ["Admin"])
    f2 = [(r["id"], r["route"], r["access"]) for r in fold_rows([row1, row2, row3, row(4, "wT", [1, 2], [a1s, a2, a3, x], changed=[x])])["rules"]]
    assert f2 == [("AR-1", "/a", "roles"), ("AR-2", "/b", "roles"), ("AR-3", "/c", "roles"), ("AR-4", "/x", "roles")], f2
    assert [(r["id"], r["route"], r["access"]) for r in fold_rows([row1, row2, row3, row(4, "wT", [1, 2, 3], [a1, a2, a3, x], changed=[x])])["rules"]] == f2
    # F2b
    readd = R(4, "ui", "*", "/a", "roles", ["Admin"])
    fold = fold_rows([row1, row(2, "wT", [1], [a2, a3], retired=[a1], acked=[a1]), row(3, "wS", [1, 2], [a2, a3, readd], changed=[readd]),
                      row(4, "wT", [1, 2], [a2, a3, x], changed=[x])])
    assert short(fold) == [("AR-2", "/b"), ("AR-3", "/c"), ("AR-4", "/a"), ("AR-5", "/x")], fold
    rows = [row1, widened, row(3, "w2", [1], [a1s, a2, a3], changed=[a1s], acked=[a1s])]
    rows_snapshot = copy.deepcopy(rows)
    fold = fold_rows(rows)
    fold["rules"][0]["roles"].append("mutated")
    assert rows == rows_snapshot and fold_rows([]) == {"rules": [], "row_ids": []}

    # ---- levels (P12, A24) ----
    verdicts = [{"route": "/orders/5", "origin": "ui", "verdict": "protected"},
                {"route": "/orders/new", "origin": "ui", "verdict": "anonymous_ok"},
                {"route": "POST /api/orders", "origin": "api", "verdict": "protected"},
                {"route": "POST /api/orders", "origin": "api", "verdict": "violation"},
                {"route": "/orders/5/edit", "origin": "ui", "verdict": "inconclusive"},
                {"route": "/api/orders", "verdict": "protected"}]
    rf_snapshot = copy.deepcopy(rf)
    leveled = levels(rf, {"verdicts": verdicts})
    assert [r["level"] for r in leveled] == ["approved", "anon_probed", "approved", "approved", "approved"], leveled
    assert rf == rf_snapshot and all(r["level"] in LEVELS and r["level"] != "role_probed" for r in leveled)


def _demo_inconclusive_probe_beside_proof(rf, R):
    """Self-check part 6: probe answers and model validation, and which persona a route's screen is signed in
    as."""
    from typing import get_args

    from pydantic import ValidationError

    from .repo_test_users import effective_personas
    from .schemas import AccessRuleDraft, AccessRulesFile
    for check in ({"verdicts": [{"route": "/orders/new", "origin": "ui", "verdict": "protected"},
                                {"route": "POST /api/orders", "origin": "api", "verdict": "anonymous_ok"}]},
                  {"verdicts": [{"route": "/orders/new", "origin": "ui", "verdict": v} for v in ("not_applicable", "inconclusive")]},
                  None):
        assert {r["level"] for r in levels(rf, check)} == {"approved"}, check
    a24 = [R(1, "ui", "*", "/admin", "roles", ["Admin"]), R(2, "ui", "*", "/admin/{**}", "roles", ["Admin"]),
           R(3, "api", "GET", "/api/me", "signed_in"), R(4, "api", "*", "/api/x", "signed_in")]
    probe = {"verdicts": [{"route": route, "origin": origin, "verdict": "protected"}
                          for origin, route in (("ui", "/admin"), ("ui", "/admin/settings"), ("api", "/api/me"), ("api", "/api/x"))]}
    assert [r["level"] for r in levels(a24, probe)] == ["anon_probed", "approved", "anon_probed", "approved"]
    # an inconclusive probe beside the proof proves nothing either way (one base 404s, another 401s)
    probe["verdicts"].append({"route": "/admin", "origin": "ui", "verdict": "inconclusive"})
    assert levels(a24, probe)[0]["level"] == "anon_probed"

    # ---- persona_for_route (P2) ----
    personas = effective_personas([{"name": "ada", "email": "ada@x.test", "roles": ["Admin", "Sales"]},
                                   {"name": "bo", "email": "bo@x.test", "roles": ["Sales"]}],
                                  [{"value": "Admin"}, {"value": "Sales"}, {"value": "Auditor"}])
    assert [p["slug"] for p in personas] == ["ada-x-test", "bo-x-test", "role-auditor", "all-roles", "no-role"], personas
    screens = [R(1, "ui", "GET", "/", "anonymous"), R(2, "ui", "*", "/sales", "roles", ["Sales"]),
               R(3, "ui", "*", "/admin", "roles", ["Admin"]), R(4, "ui", "*", "/audit", "roles", ["Auditor"]),
               R(5, "ui", "*", "/desk", "roles", ["Auditor", "Sales"]), R(6, "ui", "*", "/me", "signed_in"),
               R(7, "ui", "*", "/ghost", "roles", ["Ghost"]), R(8, "api", "GET", "/api/thing", "roles", ["Admin"])]

    def persona(path, people=personas):
        """The persona slug (or signed-out marker) for a route's screen."""
        found = persona_for_route(screens, people, path)
        return found if found is None or found == SIGNED_OUT else found["slug"]
    assert persona("/") == persona("/", []) == SIGNED_OUT
    assert (persona("/sales"), persona("/Admin"), persona("/audit")) == ("bo-x-test", "ada-x-test", "role-auditor")
    assert persona("/desk") == persona("/desk", personas[::-1]) == "bo-x-test"
    assert {persona(path) for path in ("/me", "/nowhere", "/ghost", "/api/thing")} == {"all-roles"}
    assert persona("/me", []) is None
    assert widest_persona([{"slug": "x", "roles": ["A"]}, {"slug": "y", "roles": ["B"]}])["slug"] == "x"

    # ---- rules_table (P15) ----
    assert rules_table([R(1, "ui", "*", "/orders/{}", "roles", ["Admin", "Sales"], scoped=True, stories=["US-0001", "US-0002"]),
                        R(2, "api", "GET", "/a|b", "anonymous")]).splitlines() == [
        "| Rule | Origin | Method | Route | Access | Roles | Resource-scoped | Stories |",
        "|---|---|---|---|---|---|---|---|",
        "| AR-1 | ui | any | /orders/{} | roles | Admin, Sales | yes | US-0001, US-0002 |",
        "| AR-2 | api | GET | /a\\|b | anonymous | (none) | no | US-0001 |"]
    assert rules_table([]) == "(no access rules yet)"
    assert len(rules_table([R(1, "ui", "*", "/x", "signed_in", stories=["US-1\nUS-2"])]).splitlines()) == 3

    # ---- schema ----
    assert AccessRuleDraft.model_validate({"origin": "ui", "route": "/x", "access": "signed_in"}).model_dump() == {
        "id": None, "origin": "ui", "method": None, "route": "/x", "access": "signed_in", "roles": [],
        "resource_scoped": False, "story_ids": []}
    assert AccessRulesFile.model_validate({}).model_dump() == {"rules": [], "retired_rule_ids": []}
    for bad in ({"origin": "web", "route": "/x", "access": "signed_in"}, {"origin": "ui", "route": "/x", "access": "admins"},
                {"origin": "ui", "access": "signed_in"}):
        try:
            AccessRuleDraft.model_validate(bad)
        except ValidationError:
            continue
        raise AssertionError(bad)
    assert all(f.description for f in AccessRuleDraft.model_fields.values())
    assert get_args(AccessRuleDraft.model_fields["origin"].annotation) == ORIGINS
    assert get_args(AccessRuleDraft.model_fields["access"].annotation) == RULE_ACCESS
    print("access_rules self-check: ok")


def _demo() -> None:
    """Self-check entry point: runs every part."""
    me, T, both, L, R = _demo_canonical_route_p3_syntax()
    rf, p1, p2, p3, p4, prior, rules, changes = _demo_rule_p13(both, R)
    rules, changes, problems, new, catch_all, canon_catch_all, opt16 = _demo_r3_route_written_keeps(rules, p3, p1, changes, p4, prior, p2, R)
    grant = _demo_broader_than_story_p14(rules, changes, canon_catch_all, problems, me, catch_all, new, opt16, L, R)
    _demo_loosenings_p9_key(grant, R, L, T, me, rf)
    _demo_inconclusive_probe_beside_proof(rf, R)


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.access_rules
    _demo()
