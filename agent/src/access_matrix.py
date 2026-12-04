"""The verified route-access matrix (Auth Phase 2, P7/P8): dbo.repo_access_matrices, migration 0026.

APPEND-ONLY: one row per verified run, one ticket's delta plus its full snapshot (A36); nothing here
or anywhere else UPDATEs or DELETEs the table. `baseline` folds (access_rules.fold_rows) every row
among the repo's newest ACCESS_MATRIX_BASELINE_SCAN that GitHub says reached the source branch, so
an unmerged loosening never moves it and two concurrent merged sessions keep each other's rules. It
also hands back this work branch's own unmerged rows, so a plan's prior comes from the DB alone.

Same shape as metrics_report_store.py: plain async functions over session_store's shared aioodbc
pool; GitHub is read host-side through config_inventory's client with the session's push token.

Offline self-check (a fake pool and a scripted GitHub): `cd agent && uv run python -m src.access_matrix`.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, TypedDict
from urllib.parse import quote

import httpx

from . import access_rules, config_inventory, git_ops, session_store

logger = logging.getLogger(__name__)

# How many of the repo's newest rows `baseline` asks GitHub about (P8, SPEC-10). A bound on GitHub
# calls per plan, not an operator knob: a security floor (global constraints).
ACCESS_MATRIX_BASELINE_SCAN = 20
# matrix_json's format; a row at any other version is unreadable.
MATRIX_VERSION = 1

_MATRIX_KEYS = ("base_row_ids", "changed_keys", "retired_keys", "acked_keys", "rules")
_SELECT = ("SELECT TOP (?) id, owner, repo, verified_sha, source_branch, work_branch, run_id, verified_at, matrix_json "
           "FROM dbo.repo_access_matrices WHERE owner = ? AND repo = ?")
_ORDER = " ORDER BY verified_at DESC, id DESC"
_INSERT_SQL = ("INSERT INTO dbo.repo_access_matrices (owner, repo, verified_sha, source_branch, work_branch, run_id, "
               "matrix_json) OUTPUT INSERTED.id VALUES (?, ?, ?, ?, ?, ?, ?)")
_RECENT_SQL = _SELECT + _ORDER
# A57: this work branch's own newest rows, which other sessions' rows can never push out of the window.
_OWN_SQL = _SELECT + " AND work_branch = ?" + _ORDER
# (owner, repo, row id, source branch) GitHub said is merged. Positive answers only: an unmerged row
# can merge later. In-process; a restart clears it.
_MERGED_MEMO: set[tuple[str, str, int, str]] = set()


class BaselineUnavailable(Exception):
    """A transient failure (the DB, no push token, GitHub): the baseline can't be read right now (A1)."""


class Baseline(TypedDict):
    """The access baseline a run is judged against: the merged rows folded in (oldest first), the newest row
    and its verified commit, and the folded rules."""
    row_ids: list[int]  # the folded merged rows, oldest first
    newest_row_id: int | None
    verified_sha: str | None  # the newest merged row's
    rules: list[dict[str, Any]]  # the merged fold, which judges loosenings
    change_sets: list[access_rules.ChangeSet]  # the merged rows, oldest first
    own_change_sets: list[access_rules.ChangeSet]  # this work branch's unmerged rows, oldest first (A36)


def _is_key(key: Any) -> bool:
    """Whether `key` is a rule key: a list of three non-empty strings (origin, method, route)."""
    return isinstance(key, list) and len(key) == 3 and all(isinstance(part, str) and part for part in key)


def _shape_problem(matrix: dict[str, Any]) -> str | None:
    """B1: what is wrong with a matrix's five fields, or None. Shapes only; what they mean is the
    writers' contract. append_row runs it on its arguments, _matrix_of on each stored matrix (B2)."""
    rules = matrix["rules"]
    if not _rules_shaped(rules):
        return f"rules must be a list of rules, each with an id and a level in {access_rules.LEVELS}"
    ids = matrix["base_row_ids"]
    if not (isinstance(ids, list) and all(type(i) is int and i > 0 for i in ids)):
        return "base_row_ids must be a list of positive row ids"
    for name in ("changed_keys", "retired_keys", "acked_keys"):
        if not (isinstance(matrix[name], list) and all(map(_is_key, matrix[name]))):
            return f"{name} must be a list of [origin, METHOD, route] keys"
    if not rules and not matrix["retired_keys"]:
        return "a row with no rules must retire one: under the fold it would replace the baseline with nothing (A1)"
    return None


def _rules_shaped(rules: Any) -> bool:
    """Whether `rules` is a list of dicts, each with a non-empty string id and a level in access_rules.LEVELS."""
    return isinstance(rules, list) and all(
        isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"] and r.get("level") in access_rules.LEVELS
        for r in rules
    )


def _full_sha(value: Any) -> str:
    """`value`, or ValueError before it reaches a URL when it isn't a full commit id."""
    if not (isinstance(value, str) and config_inventory._COMMIT_SHA.fullmatch(value)):  # noqa: SLF001
        raise ValueError(f"{value!r} is not a full commit id")
    return value


async def append_row(
    owner: str, repo: str, *, verified_sha: str, source_branch: str, work_branch: str, run_id: str,
    rules: list[dict], base_row_ids: list[int], changed_keys: list[list[str]], retired_keys: list[list[str]],
    acked_keys: list[list[str]],
) -> int:
    """Appends one verified run's matrix row and returns its id (A2). Never updates. A row is ONE
    ticket (A36):
    - `base_row_ids`: every row folded into the prior this ticket planned against -- the merged rows
      in the window plus this work branch's own unmerged rows (access_baseline.prior_row_ids);
    - `changed_keys` / `retired_keys`: this ticket's changes only (resolve_rules' third element),
      never cumulative over the thread;
    - `acked_keys`: the keys of the loosening items an admin approved at this ticket's Plan gate;
    - `rules`: the full snapshot, each rule with its `level`.
    ValueError, before any SQL, for an empty owner, repo, branch or run id, a `verified_sha` that
    isn't a full lowercase commit id, or a matrix _shape_problem refuses."""
    if not (owner and repo and source_branch and work_branch and run_id):
        raise ValueError("a matrix row needs its owner, repo, source branch, work branch and run id")
    _full_sha(verified_sha)
    matrix = {"version": MATRIX_VERSION, "base_row_ids": base_row_ids, "changed_keys": changed_keys,
              "retired_keys": retired_keys, "acked_keys": acked_keys, "rules": rules}
    problem = _shape_problem(matrix)
    if problem:
        raise ValueError(problem)
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(_INSERT_SQL, owner, repo, verified_sha, source_branch, work_branch, run_id, json.dumps(matrix))
        row = await cur.fetchone()
    return int(row[0])


def _matrix_of(text: str | None) -> dict | None:
    """The five matrix fields of a stored matrix_json, or None when it isn't a JSON object at
    MATRIX_VERSION holding all five in _shape_problem's shapes (B2)."""
    try:
        matrix = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not (isinstance(matrix, dict) and type(matrix.get("version")) is int and matrix["version"] == MATRIX_VERSION
            and all(k in matrix for k in _MATRIX_KEYS)) or _shape_problem(matrix):
        return None
    return {k: matrix[k] for k in _MATRIX_KEYS}


def _row_of(record: tuple) -> dict:
    """One fetched record as a dict; the five matrix fields are all None when it's unreadable (A2)."""
    row_id, owner, repo, verified_sha, source_branch, work_branch, run_id, verified_at, text = record
    return {
        "id": row_id, "owner": owner, "repo": repo, "verified_sha": verified_sha, "source_branch": source_branch,
        "work_branch": work_branch, "run_id": run_id,
        "verified_at": verified_at.isoformat() if verified_at is not None else None,  # DATETIME2: naive UTC
        **(_matrix_of(text) or dict.fromkeys(_MATRIX_KEYS)),
    }


async def recent_rows(owner: str, repo: str, limit: int, *, work_branch: str | None = None) -> list[dict]:
    """The repo's newest `limit` rows, newest first (A13); with `work_branch`, only that branch's (A57)."""
    sql, params = (_RECENT_SQL, (limit, owner, repo)) if work_branch is None else (
        _OWN_SQL, (limit, owner, repo, work_branch))
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(sql, *params)
        records = await cur.fetchall()
    return [_row_of(record) for record in records]


class _NoSourceBranch(Exception):
    """GitHub has no such source branch: structural (the baseline is None), never "not merged" (M3)."""


async def _contains(client: httpx.AsyncClient, api: str, base: str, head: str) -> bool:
    """Whether `head` (a commit, or an already-quoted branch) holds `base`. Asked as
    `compare/{head}...{base}` -- `base` behind or identical -- so GitHub diffs only what `base` has
    that `head` lacks: nothing when it's merged, never everything a busy branch gained since (I3)."""
    compare = await config_inventory._github_get(client, f"{api}/compare/{head}...{base}")  # noqa: SLF001
    return compare["status"] in ("behind", "identical")


async def _is_merged(client: httpx.AsyncClient, api: str, row: dict[str, Any], source_branch: str) -> bool:
    """A3: whether GitHub says the row's commit reached `source_branch`, by any route:
    (a) the branch holds it (a merge or a fast-forward); or
    (b) one of the commit's PRs (any base) was merged no earlier than the row was verified, from a
        head holding the commit, by a merge commit the branch holds (a squash or rebase merge, into
        it or into a branch that later reached it). Checked in that order, so an unmerged or early
        PR costs no further request.
    A 404 for the row's own commit (force-pushed away, never pushed) is an answer: not merged. A 404
    because `source_branch` itself is gone (one branch lookup, only after a 404) raises
    _NoSourceBranch (M3). Any other failure raises (httpx.HTTPError, ValueError, KeyError, TypeError,
    AttributeError). Only a positive answer is memoized."""
    memo = (row["owner"], row["repo"], row["id"], source_branch)
    if memo in _MERGED_MEMO:
        return True
    sha = _full_sha(row["verified_sha"])
    target = quote(source_branch, safe="/")
    try:
        if await _contains(client, api, sha, target):
            _MERGED_MEMO.add(memo)
            return True
        pulls = await config_inventory._github_json(  # noqa: SLF001
            client, f"{api}/commits/{sha}/pulls", params={"per_page": 100})
    except config_inventory._GitHubStatus as exc:  # noqa: SLF001
        if exc.status_code != 404:
            raise
        try:  # the 404 is the row's own commit (an answer: not merged) unless the branch is gone
            await config_inventory._github_get(client, f"{api}/branches/{target}")  # noqa: SLF001
        except config_inventory._GitHubStatus as gone:  # noqa: SLF001
            if gone.status_code == 404:
                raise _NoSourceBranch(source_branch) from gone
            raise
        return False
    if not isinstance(pulls, list):
        raise ValueError(f"GitHub's pulls for {sha} are not a list")
    verified_at = datetime.fromisoformat(row["verified_at"]).replace(tzinfo=timezone.utc)
    for pr in pulls:
        if not pr["merged_at"] or datetime.fromisoformat(pr["merged_at"]) < verified_at:
            continue
        head = _full_sha(pr["head"]["sha"])
        if head != sha and not await _contains(client, api, sha, head):
            continue
        if await _contains(client, api, _full_sha(pr["merge_commit_sha"]), target):
            _MERGED_MEMO.add(memo)
            return True
    return False


def _change_set(row: dict[str, Any]) -> access_rules.ChangeSet:
    """A stored matrix row as the change set access_rules folds."""
    return {"row_id": row["id"], "work_branch": row["work_branch"], "base_row_ids": row["base_row_ids"],
            "rules": row["rules"], "changed_keys": row["changed_keys"], "retired_keys": row["retired_keys"],
            "acked_keys": row["acked_keys"]}


async def _merged_window_ids(
    thread_id: str, owner: str, repo: str, source_branch: str, work_branch: str, window: list[dict[str, Any]],
) -> set[int] | None:
    """baseline's merge check over the window: the ids of the rows GitHub says reached `source_branch`.
    None when the baseline is unknown (a warning names why); BaselineUnavailable as baseline documents."""
    for row in window:
        if not config_inventory._COMMIT_SHA.fullmatch(str(row["verified_sha"])):  # noqa: SLF001 -- None reads "None"
            logger.warning("matrix row %s has no full commit id", row["id"])
            return None
        if row["verified_at"] is None:
            logger.warning("matrix row %s has no verified_at", row["id"])
            return None
    token = await git_ops.get_push_token(thread_id)
    if not token:
        raise BaselineUnavailable(f"no push token to ask GitHub which of {owner}/{repo}'s matrix rows are merged")
    api = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        async with config_inventory._github_client(token) as client:  # noqa: SLF001
            merged_ids = {row["id"] for row in window if await _is_merged(client, api, row, source_branch)}
    except _NoSourceBranch:
        logger.warning("access baseline unknown: %s/%s has no branch %s", owner, repo, source_branch)
        return None
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise BaselineUnavailable(f"GitHub's merge check for {owner}/{repo} failed: {exc}") from exc
    if not merged_ids and (any(row["work_branch"] != work_branch for row in window)
                           or len(window) >= ACCESS_MATRIX_BASELINE_SCAN):
        logger.warning("%s/%s has %d matrix row(s), none merged into %s", owner, repo, len(window), source_branch)
        return None
    return merged_ids


async def baseline(thread_id: str, *, owner: str, repo: str, source_branch: str, work_branch: str) -> Baseline | None:
    """The merged-history baseline a plan compares with (P8, A1, A2, A3, A36, A56, A57): the fold of
    every row among the repo's newest ACCESS_MATRIX_BASELINE_SCAN (the window) that GitHub says
    reached `source_branch`, plus `work_branch`'s own unmerged rows (the window's and _OWN_SQL's),
    which only reach the caller's prior (fold_rows(sorted(change_sets + own_change_sets, key=row_id))),
    never `rules`. Reads nothing from the checkpoint, so a lost plan approval loses nothing (F1).
    Known-empty when the repo has no rows (no token read, no GitHub call), or when none is merged,
    every one is this work branch's own and the window isn't full (A56).
    None (structurally unknown, one warning naming why): no owner, repo or either branch; a window
    row without a full commit id or a verified_at; GitHub has no `source_branch` (M3); no row merged
    otherwise (spec §6); a merged or own row that can't be read.
    BaselineUnavailable (transient, chained, not logged here): the DB, no push token, any GitHub
    failure but a 404 for a row's own commit."""
    if not (owner and repo and source_branch and work_branch):
        logger.warning("access baseline unknown: owner, repo, source branch and work branch are all needed")
        return None
    window, own = await _baseline_windows(owner, repo, work_branch)
    rows = {row["id"]: row for row in (*window, *own)}
    merged_ids: set[int] = set()
    if window:
        found = await _merged_window_ids(thread_id, owner, repo, source_branch, work_branch, window)
        if found is None:
            return None
        merged_ids = found
    merged = sorted((rows[i] for i in merged_ids), key=lambda row: row["id"])
    mine = sorted((row for row in rows.values() if row["id"] not in merged_ids and row["work_branch"] == work_branch),
                  key=lambda row: row["id"])
    for row in (*merged, *mine):
        if row["rules"] is None:
            logger.warning("matrix row %s can't be read", row["id"])
            return None
    return _baseline_of(merged, mine)


async def _baseline_windows(owner: str, repo: str, work_branch: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(the repo's newest ACCESS_MATRIX_BASELINE_SCAN rows, the work branch's own); BaselineUnavailable
    (chained) on any DB failure, which is transient here."""
    try:
        window = await recent_rows(owner, repo, ACCESS_MATRIX_BASELINE_SCAN)
        own = await recent_rows(owner, repo, ACCESS_MATRIX_BASELINE_SCAN, work_branch=work_branch)
    except Exception as exc:  # any DB failure is transient here
        raise BaselineUnavailable(f"the access matrix of {owner}/{repo} could not be read: {exc}") from exc
    return window, own


def _baseline_of(merged: list[dict[str, Any]], mine: list[dict[str, Any]]) -> Baseline:
    """The Baseline from the merged rows (folded into `rules`) and the work branch's own unmerged rows."""
    change_sets = [_change_set(row) for row in merged]
    fold = access_rules.fold_rows(change_sets)
    newest = merged[-1] if merged else None
    return {
        "row_ids": fold["row_ids"], "newest_row_id": newest["id"] if newest else None,
        "verified_sha": newest["verified_sha"] if newest else None, "rules": fold["rules"],
        "change_sets": change_sets, "own_change_sets": [_change_set(row) for row in mine],
    }


def _demo_sha1_only_derives_short():
    """Self-check part 1: append_row and recent_rows against a fake database, matrix parsing, and the GitHub-
    backed baseline harness; returns the fixtures part 2 uses."""
    import asyncio
    import hashlib
    import inspect
    from contextlib import ExitStack
    from datetime import datetime as _dt
    from unittest.mock import AsyncMock, patch

    from .metrics_report_store import _FakeDb

    assert all(inspect.iscoroutinefunction(f) for f in (append_row, recent_rows, baseline)), "A13"

    class _Db(_FakeDb):
        """_FakeDb plus fetchall: `own` answers _OWN_SQL, `rows` any other query."""

        def __init__(self, row: Any = None, rows: Any = (), own: Any = ()) -> None:
            """A fake database answering one row, the window `rows`, and the `own` rows of a work branch."""
            super().__init__(row)
            self.rows, self.own = list(rows), list(own)

        async def fetchall(self) -> list:
            """The work branch's own rows for the own-rows query, the window rows for any other."""
            return self.own if self.calls[-1][0] == _OWN_SQL else self.rows

    def _with(fake: _FakeDb) -> Any:
        """Patches session_store's pool to answer with the fake database."""
        return patch.object(session_store, "_get_pool", AsyncMock(return_value=fake))

    warned: list[str] = []

    class _Capture(logging.Handler):
        """Log handler that collects warning messages for the self-check."""
        def emit(self, record: logging.LogRecord) -> None:
            """Records the formatted message."""
            warned.append(record.getMessage())

    logger.addHandler(_Capture())

    # sha1 only derives short stable fixture ids here, nothing secret (bandit B324).
    S = {n: hashlib.sha1(n.encode(), usedforsecurity=False).hexdigest() for n in ("a", "b", "c", "c3", "d", "e", "f", "b2", "m1", "m3", "d4", "r5")}
    N = {sha: name for name, sha in S.items()}
    K_admin, K_reports, K_export, K_billing = (["ui", "GET", p] for p in ("/admin", "/reports", "/export", "/billing"))

    def ar(n: int, key: list[str], *roles: str) -> dict[str, Any]:
        """An access-rule dict for the given rule key, signed-in or restricted to the given roles."""
        origin, method, route = key
        return {"id": f"AR-{n}", "origin": origin, "method": method, "route": route,
                "access": "roles" if roles else "signed_in", "roles": list(roles), "resource_scoped": False,
                "story_ids": [], "level": "approved"}

    def matrix(base: list[int], rules: list[dict], changed: list, retired: list = (), acked: list = ()) -> str:
        """A stored matrix row's JSON body from its base rows, rules and changed, retired and acknowledged
        keys."""
        return json.dumps({"version": 1, "base_row_ids": base, "changed_keys": changed,
                           "retired_keys": list(retired), "acked_keys": list(acked), "rules": rules})

    def rec(row_id: int, sha: str, work_branch: str, at: Any, text: str) -> tuple:
        """A DB-shaped record, as fetchall answers it (DATETIME2 -> naive datetime)."""
        return (row_id, "acme", "notes", S.get(sha, sha), "main", work_branch, f"run-{row_id}", at, text)

    def cs(record: tuple) -> dict[str, Any]:
        """The ChangeSet a readable record stands for."""
        m = json.loads(record[8])
        return {"row_id": record[0], "work_branch": record[5],
                **{k: m[k] for k in ("base_row_ids", "rules", "changed_keys", "retired_keys", "acked_keys")}}

    # ---- append_row (B1, A1, A2) ----
    rules = [ar(1, K_admin)]
    good: dict[str, Any] = dict(verified_sha=S["a"], source_branch="main", work_branch="ai-dev-workflow/s1", run_id="r1",
                                rules=rules, base_row_ids=[7], changed_keys=[K_admin], retired_keys=[], acked_keys=[])
    fake = _Db(row=(42,))
    with _with(fake):
        assert asyncio.run(append_row("acme", "notes", **good)) == 42
    (sql, params), = fake.calls
    assert sql == _INSERT_SQL and params[:6] == ("acme", "notes", S["a"], "main", "ai-dev-workflow/s1", "r1"), fake.calls
    assert json.loads(params[6]) == {"version": 1, "base_row_ids": [7], "changed_keys": [K_admin], "retired_keys": [],
                                     "acked_keys": [], "rules": rules}, params[6]
    fake = _Db(row=(43,))
    with _with(fake):
        assert asyncio.run(append_row("acme", "notes", **{**good, "rules": [], "retired_keys": [K_admin]})) == 43, (
            "a ticket that retired its last rule")
    for bad in (
        {"verified_sha": "HEAD"}, {"verified_sha": S["a"].upper()}, {"work_branch": ""}, {"run_id": ""},
        {"rules": [{**rules[0], "level": "verified"}]}, {"rules": [{**rules[0], "id": ""}]}, {"rules": "AR-1"},
        {"base_row_ids": ["7"]}, {"base_row_ids": [True]}, {"changed_keys": [["ui", "GET"]]}, {"acked_keys": "ui GET /a"},
        {"rules": [], "retired_keys": []},
    ):
        fake = _Db(row=(42,))
        with _with(fake):
            try:
                asyncio.run(append_row("acme", "notes", **{**good, **bad}))
            except ValueError:
                pass
            else:
                raise AssertionError(f"append_row accepted {bad}")
        assert fake.calls == [], (bad, fake.calls)

    # ---- recent_rows and its parsing (A2, A13, A57) ----
    full = rec(1, "a", "s1", _dt(2026, 10, 13, 9, 30), matrix([7], rules, [K_admin], [K_reports], [K_export]))
    fake = _Db(rows=[full, rec(5, "b", "s2", _dt(2026, 10, 13, 9, 0), "not json"), rec(6, "c", "s2", None, full[8])])
    with _with(fake):
        got = asyncio.run(recent_rows("acme", "notes", 20))
    assert fake.calls == [(_RECENT_SQL, (20, "acme", "notes"))], fake.calls
    assert got[0] == {
        "id": 1, "owner": "acme", "repo": "notes", "verified_sha": S["a"], "source_branch": "main", "work_branch": "s1",
        "run_id": "run-1", "verified_at": "2026-10-13T09:30:00", "base_row_ids": [7], "changed_keys": [K_admin],
        "retired_keys": [K_reports], "acked_keys": [K_export], "rules": rules,
    }, got[0]
    assert all(got[1][k] is None for k in ("base_row_ids", "changed_keys", "retired_keys", "acked_keys", "rules")), got[1]
    assert got[2]["verified_at"] is None and got[2]["rules"] == rules
    def _demo_sha1_only_derives_short_rest():
        """Checks recent_rows reads the work branch's own rows, and that malformed stored rows are skipped."""
        nonlocal fake, got
        fake = _Db(own=[full])
        with _with(fake):
            assert asyncio.run(recent_rows("acme", "notes", 20, work_branch="t"))[0]["id"] == 1
        assert fake.calls == [(_OWN_SQL, (20, "acme", "notes", "t"))], fake.calls
        v1 = json.loads(full[8])
        for text in ('{"version":1,"rules":{}}', None, json.dumps({**v1, "version": 2}),
                     json.dumps({k: v for k, v in v1.items() if k != "retired_keys"}), json.dumps({**v1, "base_row_ids": ["7"]})):
            assert _matrix_of(text) is None, text
        assert _matrix_of(full[8]) == {k: v1[k] for k in ("base_row_ids", "changed_keys", "retired_keys", "acked_keys", "rules")}

        # ---- baseline: a scripted GitHub ----
        R1 = rec(1, "a", "s1", _dt(2026, 10, 12, 8, 0), matrix([], [ar(1, K_admin)], [K_admin]))
        R2 = rec(2, "b", "s2", _dt(2026, 10, 12, 9, 30), matrix([1], [ar(1, K_admin), ar(2, K_reports)], [K_reports]))
        R3 = rec(3, "c", "s2", _dt(2026, 10, 13, 9, 30),
                 matrix([1, 2], [ar(1, K_admin), ar(2, K_reports), ar(3, K_export)], [K_export]))
        PR1 = {"number": 1, "merged_at": "2026-10-12T10:00:00Z", "head": {"sha": S["b2"]}, "merge_commit_sha": S["m1"]}
        PR2 = {"number": 2, "merged_at": None, "head": {"sha": S["c"]}, "merge_commit_sha": None}
        gh: dict[str, Any] = {}

        def script() -> None:
            """GitHub's default answers; each case edits gh after calling this."""
            gh.clear()
            gh.update(faults=[], pulls={"b": [PR1], "c": [PR1, PR2]}, branches={"main": 200}, compare={
                ("main", "a"): "behind", ("main", "b"): "diverged", ("main", "c"): "diverged",
                ("b2", "b"): "behind", ("main", "m1"): "behind", ("b2", "c"): "ahead",
            })

        seen: list[httpx.Request] = []

        def scripted(table: dict, key: Any) -> Any:
            """The scripted GitHub answer for `key`; an unscripted request fails the self-check."""
            if key not in table:
                raise AssertionError(f"unscripted GitHub request {key}")  # never one baseline catches
            return table[key]

        def handler(request: httpx.Request) -> httpx.Response:
            """The mock GitHub API: records each request and answers from the script, injecting the queued faults
        first."""
            seen.append(request)
            if gh["faults"]:
                fault = gh["faults"].pop(0)
                if isinstance(fault, int):
                    return httpx.Response(fault, json={"message": "scripted"})
                if fault == "not json":
                    return httpx.Response(200, text="<html>rate limited</html>")
                raise fault("scripted", request=request)
            rest = request.url.path.removeprefix("/repos/acme/notes/")
            if rest.startswith("compare/"):  # I3: compare/{branch or head}...{the commit it should hold}
                left, right = rest.removeprefix("compare/").split("...", 1)
                answer = scripted(gh["compare"], (N.get(left, left), N[right]))
                body: Any = {"status": answer}
            elif rest.startswith("branches/"):  # M3: asked only after a compare 404s
                answer = scripted(gh["branches"], rest.removeprefix("branches/"))
                body = {"name": rest.removeprefix("branches/")}
            else:
                commit, tail = rest.removeprefix("commits/").split("/")
                assert tail == "pulls", rest
                answer = body = scripted(gh["pulls"], N[commit])
            if isinstance(answer, int):
                return httpx.Response(answer, json={"message": "Not Found"})
            return httpx.Response(200, json=body)

        real_client = httpx.AsyncClient
        recent_calls: list[Any] = []

        def run(records: list[tuple], work_branch: str = "s9", *, source: str = "main", owner: str = "acme",
                token: Any = "tok", db: _Db | None = None, fresh: bool = True) -> Baseline | None:
            """baseline over `records` (newest first): the window, and the own rows on `work_branch`."""
            async def fake_recent(o: str, r: str, limit: int, *, work_branch: str | None = None) -> list[dict]:
                """Stub for recent_rows: the scripted records (newest first), optionally only one work branch's,
            up to `limit`."""
                recent_calls.append((limit, work_branch))
                return [_row_of(t) for t in records if work_branch is None or t[5] == work_branch][:limit]

            seen.clear()
            recent_calls.clear()
            if fresh:
                _MERGED_MEMO.clear()
            with ExitStack() as stack:
                stack.enter_context(_with(db) if db else patch.dict(globals(), recent_rows=fake_recent))
                stack.enter_context(patch.object(
                    httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)))
                async def push_token(thread_id: str) -> Any:
                    """Stub for the push token: the given token, or what the given function returns for the
                thread."""
                    return token(thread_id) if callable(token) else token

                stack.enter_context(patch.object(git_ops, "get_push_token", push_token))
                return asyncio.run(baseline("t1", owner=owner, repo="notes", source_branch=source, work_branch=work_branch))

        def paths() -> list[str]:
            """The GitHub API paths requested so far, relative to the fixture repository."""
            return [r.url.path.removeprefix("/repos/acme/notes/") for r in seen]

        # [3, 2, 1]: row 1 by ancestry, row 2 through PR #1's squash merge; row 3 isn't merged -- PR #1
        # merged before row 3 was verified (its head is never compared) and PR #2 never merged.
        script()
        expected = {"row_ids": [1, 2], "newest_row_id": 2, "verified_sha": S["b"], "rules": [ar(1, K_admin), ar(2, K_reports)],
                    "change_sets": [cs(R1), cs(R2)], "own_change_sets": []}
        assert run([R3, R2, R1]) == expected
        assert paths() == [f"compare/main...{S['c']}", f"commits/{S['c']}/pulls", f"compare/main...{S['b']}",
                           f"commits/{S['b']}/pulls", f"compare/{S['b2']}...{S['b']}", f"compare/main...{S['m1']}",
                           f"compare/main...{S['a']}"], paths()
        pulls_requests = [r for r in seen if r.url.path.endswith("/pulls")]
        assert pulls_requests[1].url.path == f"/repos/acme/notes/commits/{S['b']}/pulls"
        assert all(dict(r.url.params) == {"per_page": "100"} for r in pulls_requests), [str(r.url) for r in pulls_requests]
        assert all(r.url.query == b"" for r in seen if "/compare/" in r.url.path)
        assert _MERGED_MEMO == {("acme", "notes", 1, "main"), ("acme", "notes", 2, "main")}, _MERGED_MEMO
        # The memo: a second read asks only about row 3; another source branch asks about rows 1 and 2 again.
        assert run([R3, R2, R1], fresh=False) == expected
        assert paths() == [f"compare/main...{S['c']}", f"commits/{S['c']}/pulls"], paths()
        gh["compare"].update({("develop", "c"): "diverged", ("develop", "b"): "behind", ("develop", "a"): "behind"})
        assert run([R3, R2, R1], source="develop", fresh=False)["row_ids"] == [1, 2]
        assert f"compare/develop...{S['b']}" in paths() and f"compare/develop...{S['a']}" in paths(), paths()

        script()
        got = run([R3, R1])
        assert (got["row_ids"], got["newest_row_id"], got["verified_sha"]) == ([1], 1, S["a"]), got
        got = run([R1])
        return warned, S, K_admin, K_reports, K_export, K_billing, ar, _Db, rec, matrix, got, R1, R2, R3, PR1, gh, seen, recent_calls, script, expected, cs, run, paths
    return _demo_sha1_only_derives_short_rest()


def _demo_squash_merge_after_row(paths, got, S, gh, run, R1, script, R3, R2, seen, rec, matrix, K_billing, ar, K_admin, K_reports, cs, expected, K_export, warned, recent_calls, _Db, PR1):
    """Self-check part 2: baseline selection across merges (a squash merge after a verified row, force-pushes,
    unavailable data) and the warnings it logs."""
    import asyncio
    from datetime import datetime as _dt
    from unittest.mock import AsyncMock, patch
    from urllib.parse import unquote
    assert got["row_ids"] == [1] and paths() == [f"compare/main...{S['a']}"], paths()
    gh["compare"][("main", "a")] = "identical"
    assert run([R1])["row_ids"] == [1], "a fast-forward counts"

    # A squash merge after row 3 was verified, whose head is row 3's commit.
    PR3 = {"number": 3, "merged_at": "2026-10-13T11:00:00Z", "head": {"sha": S["c"]}, "merge_commit_sha": S["m3"]}
    script()
    gh["pulls"]["c"].append(PR3)
    gh["compare"][("main", "m3")] = "behind"
    got = run([R3, R2, R1])
    assert (got["row_ids"], got["newest_row_id"], got["verified_sha"]) == ([1, 2, 3], 3, S["c"]), got
    gh["pulls"]["c"][-1] = {**PR3, "merged_at": "2026-10-12T11:00:00Z"}
    assert run([R3, R1])["row_ids"] == [1], "merged before row 3's naive verified_at, read as UTC"
    gh["pulls"]["c"][-1] = {**PR3, "head": {"sha": S["b2"]}}
    assert run([R3, R2, R1])["row_ids"] == [1, 2], "a head that doesn't hold row 3's commit"
    # A3: merged into develop, which was later merge-committed into main; merged only into release/1.
    gh["pulls"]["c"][-1] = {**PR3, "number": 4, "merge_commit_sha": S["d4"]}
    gh["compare"][("main", "d4")] = "behind"
    assert run([R3, R2, R1])["row_ids"] == [1, 2, 3]
    gh["pulls"]["c"][-1] = {**PR3, "number": 5, "merge_commit_sha": S["r5"]}
    gh["compare"][("main", "r5")] = "diverged"
    assert run([R3, R2, R1])["row_ids"] == [1, 2]

    # Branch names in a path: quote(name, safe='/').
    script()
    gh["compare"][("release/2026", "a")] = "behind"
    assert run([R1], source="release/2026")["row_ids"] == [1]
    assert seen[0].url.raw_path.decode() == f"/repos/acme/notes/compare/release/2026...{S['a']}", seen[0].url.raw_path
    gh["compare"][("fix/#12+a&b", "a")] = "behind"
    assert run([R1], source="fix/#12+a&b")["row_ids"] == [1]
    raw = seen[0].url.raw_path.decode()
    assert raw.endswith(f"/compare/fix/%2312%2Ba%26b...{S['a']}") and seen[0].url.query == b"", seen[0].url
    assert unquote(raw.rsplit("...", 1)[0].split("/compare/", 1)[1]) == "fix/#12+a&b"

    # The fold (A2/U5): two merged rows planned on one base keep both rule sets.
    R3b = rec(3, "c3", "s3", _dt(2026, 10, 13, 9, 30), matrix([1], [ar(1, K_admin), ar(2, K_billing)], [K_billing]))
    script()
    gh["compare"].update({("main", "b"): "behind", ("main", "c3"): "behind"})
    got = run([R3b, R2, R1])
    assert got["rules"] == [ar(1, K_admin), ar(2, K_reports), {**ar(2, K_billing), "id": "AR-3"}], got["rules"]
    assert got["row_ids"] == [1, 2, 3] and got["change_sets"] == [cs(R1), cs(R2), cs(R3b)], got
    print("access_matrix self-check: two merged rows on one base keep both rule sets: ok")

    # ---- baseline: this work branch's own unmerged rows (A36, A56, A57) ----
    script()
    assert run([R3, R2, R1], "s2") == {**expected, "own_change_sets": [cs(R3)]}, "an own row never enters the merged fold"
    assert run([R3, R2, R1], "s1")["own_change_sets"] == []
    R4 = rec(4, "e", "s2", _dt(2026, 10, 13, 10, 30),
             matrix([1, 2, 3], [ar(1, K_admin), ar(2, K_reports), ar(3, K_export), ar(4, K_billing)], [K_billing]))
    gh["compare"][("main", "e")] = "diverged"
    gh["pulls"]["e"] = []
    assert run([R4, R3, R2, R1], "s2")["own_change_sets"] == [cs(R3), cs(R4)], "oldest first"
    R3x = (*R3[:8], "not json")
    warned.clear()
    assert run([R3x, R2, R1], "s2") is None and warned == ["matrix row 3 can't be read"], warned
    assert run([R3x, R2, R1]) == expected, "another branch's unmerged row is never read"
    warned.clear()
    assert run([R3, R2, R1], "") is None and recent_calls == [] and len(warned) == 1, (recent_calls, warned)
    # F1: a lost checkpoint. The prior comes from the DB alone: the merged rows plus the own rows.
    R9 = rec(9, "d", "t", _dt(2026, 10, 13, 9, 30),
             matrix([7], [ar(1, K_admin, "Admin"), ar(2, K_reports, "Auditor")], [K_reports]))
    R7 = rec(7, "a", "s0", _dt(2026, 10, 12, 8, 0), matrix([], [ar(1, K_admin, "Admin")], [K_admin]))
    script()
    gh["compare"][("main", "d")] = "diverged"
    gh["pulls"]["d"] = []
    got = run([R9, R7], "t")
    assert got == {"row_ids": [7], "newest_row_id": 7, "verified_sha": S["a"], "rules": [ar(1, K_admin, "Admin")],
                   "change_sets": [cs(R7)], "own_change_sets": [cs(R9)]}, got
    prior = access_rules.fold_rows(sorted(got["change_sets"] + got["own_change_sets"], key=lambda c: c["row_id"]))
    assert prior == {"rules": [ar(1, K_admin, "Admin"), ar(2, K_reports, "Auditor")], "row_ids": [7, 9]}, prior
    got = run([R9, R7], "u")
    assert got["own_change_sets"] == []
    assert access_rules.fold_rows(sorted(got["change_sets"] + got["own_change_sets"], key=lambda c: c["row_id"])) == {
        "rules": [ar(1, K_admin, "Admin")], "row_ids": [7]}

    # ---- baseline: known empty and None (A1, A3, A56) ----
    def no_token(_thread_id: str) -> str:
        """A token source the self-check asserts is never called (no rows means no GitHub request)."""
        raise AssertionError("no token is read when the repo has no rows")

    empty = {"row_ids": [], "newest_row_id": None, "verified_sha": None, "rules": [], "change_sets": [], "own_change_sets": []}
    assert run([], token=no_token) == empty and seen == []
    script()
    warned.clear()
    assert run([R3]) is None and warned == ["acme/notes has 1 matrix row(s), none merged into main"], warned
    assert run([R3], "s2") == {**empty, "own_change_sets": [cs(R3)]}, "a repo's first thread plans from its own row (A56)"
    with patch.dict(globals(), ACCESS_MATRIX_BASELINE_SCAN=1):
        assert run([R3], "s2") is None, "a full window may hide an older merged row"
    R5 = rec(5, "f", "s5", _dt(2026, 10, 13, 9, 45), matrix([1], [ar(1, K_admin)], [K_admin]))
    gh["compare"][("main", "f")] = "diverged"
    gh["pulls"]["f"] = []
    gh["compare"][("main", "d")] = "diverged"
    gh["pulls"]["d"] = []
    db = _Db(rows=[R5, R3, R2, R1], own=[R9])
    with patch.dict(globals(), ACCESS_MATRIX_BASELINE_SCAN=4):
        got = run([], "t", db=db)
    assert got["own_change_sets"] == [cs(R9)] and got["row_ids"] == [1, 2], got
    def _demo_squash_merge_after_row_rest():
        """Checks the merge check against GitHub for commits and source branches it does not hold."""
        assert db.calls == [(_RECENT_SQL, (4, "acme", "notes")), (_OWN_SQL, (4, "acme", "notes", "t"))], db.calls
        gh["compare"][("main", "c")] = 404
        gh["pulls"]["c"] = 404
        assert run([R3, R1])["row_ids"] == [1], "GitHub doesn't hold row 3's commit: not merged, never a failure"
        assert paths() == [f"compare/main...{S['c']}", "branches/main", f"compare/main...{S['a']}"], paths()
        # M3: a source branch GitHub doesn't hold is structural -- None, never "not merged" (which, with
        # only this work branch's own rows, would read as known-empty with no hold).
        gh["compare"][("gone", "c")] = 404
        gh["branches"]["gone"] = 404
        warned.clear()
        assert run([R3], "s2", source="gone") is None and warned == ["access baseline unknown: acme/notes has no branch gone"], warned
        assert paths() == [f"compare/gone...{S['c']}", "branches/gone"], paths()
        script()
        assert run([R1], owner="") is None and recent_calls == []
        warned.clear()
        for text in ("not json", json.dumps({**json.loads(R1[8]), "version": 2}),
                     json.dumps({k: v for k, v in json.loads(R1[8]).items() if k != "acked_keys"})):
            assert run([(*R1[:8], text)]) is None
        assert warned == ["matrix row 1 can't be read"] * 3, warned
        warned.clear()
        assert run([rec(3, "HEAD", "s2", R3[7], R3[8]), R1]) is None and seen == []
        assert run([rec(3, "c", "s2", None, R3[8]), R1]) is None and seen == []
        assert warned == ["matrix row 3 has no full commit id", "matrix row 3 has no verified_at"], warned

        # ---- baseline: BaselineUnavailable, chained, never logged here (A1) ----
        def unavailable(records: list[tuple], **kw: Any) -> BaselineUnavailable:
            """The BaselineUnavailable a run raises for these records, or None when it does not raise."""
            try:
                run(records, **kw)
            except BaselineUnavailable as exc:
                return exc
            raise AssertionError(f"no BaselineUnavailable for {gh}")

        warned.clear()
        script()
        assert unavailable([R1], token=None)
        for faults in ([500, 502], [httpx.ReadTimeout, httpx.ReadTimeout], [403], [429], ["not json"]):
            script()
            gh["faults"] = list(faults)
            assert isinstance(unavailable([R1]).__cause__, (httpx.HTTPError, ValueError)), faults
        script()
        gh["compare"][("b2", "b")] = 404
        assert "404" in str(unavailable([R2])), "a 404 on a PR head's compare is a failure"
        script()
        gh["compare"][("gone", "c")] = 404
        gh["branches"]["gone"] = 502
        assert "502" in str(unavailable([R3], source="gone")), "the M3 branch check's own failure is transient"
        for pulls in ({"message": "x"}, [{**PR1, "merge_commit_sha": None}]):
            script()
            gh["pulls"]["b"] = pulls
            assert isinstance(unavailable([R2]).__cause__, ValueError), pulls
        down = RuntimeError("database unavailable")
        with patch.dict(globals(), recent_rows=AsyncMock(side_effect=down)):
            try:
                asyncio.run(baseline("t1", owner="acme", repo="notes", source_branch="main", work_branch="s9"))
            except BaselineUnavailable as exc:
                assert exc.__cause__ is down
            else:
                raise AssertionError("a DB error must raise BaselineUnavailable")
        assert warned == [], warned
        script()
        gh["faults"] = [503]
        assert run([R1])["row_ids"] == [1], "one 503 is retried"
        print("access_matrix self-check: ok")
    _demo_squash_merge_after_row_rest()


def _demo() -> None:
    """Self-check entry point: runs both parts."""
    warned, S, K_admin, K_reports, K_export, K_billing, ar, _Db, rec, matrix, got, R1, R2, R3, PR1, gh, seen, recent_calls, script, expected, cs, run, paths = _demo_sha1_only_derives_short()
    _demo_squash_merge_after_row(paths, got, S, gh, run, R1, script, R3, R2, seen, rec, matrix, K_billing, ar, K_admin, K_reports, cs, expected, K_export, warned, recent_calls, _Db, PR1)


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.access_matrix
    logging.basicConfig(level=logging.WARNING)
    _demo()
