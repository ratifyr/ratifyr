"""Per-repo scan policy (dbo.repo_scan_policy, migration 0032): a repository admin's declared list
of rule scopes the Code Health scan does not count, because the rule class misfires on the
repository's nature -- a tooling repository whose job is to exec subprocesses, a scripts directory
that reads files by name. The platform ignores repo-level tool configs (.bandit, eslint overrides,
.gitleaks.toml) on purpose: a config file in the tree is invisible to the person reading the score.
This is the one declared, visible way: every scope is listed with the number of findings it
removed on every Metrics Report and in the Quality tab, so a scoped score is an honest score.

Shape (validated here, stdlib only):

    {"version": 1, "scopes": [{"tool": "<finding tool name as repo_scan reports it>",
                               "rule_id": "<exact rule id, or a prefix ending in *>",
                               "paths": ["<repo-relative prefix>", ...],   # optional; absent = whole repo
                               "reason": "<why this rule class does not apply here, <= 240 chars>"}]}

Refused, never stored: an unknown tool; a secret-scanning tool (a scope may not hide a secret);
an empty reason; more scopes than AIDW_SCAN_POLICY_MAX_SCOPES. And at apply time
(repo_scan.apply_scan_policy) a scope never removes a `secret`-category or `critical` finding
whatever it says -- the policy is for rule classes, not for hiding real problems.

Keyed on (owner, repo) like repo_design_settings: the policy is a property of the codebase. No
history table (YAGNI: updated_by/updated_at say who and when; the report says what).

Offline self-check: `cd agent && uv run python -m src.repo_scan_policy`.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Self

from . import config, session_store

logger = logging.getLogger(__name__)

POLICY_VERSION = 1
RULE_ID_MAX_CHARS = 120
PATH_MAX_CHARS = 200
PATHS_MAX = 20
REASON_MAX_CHARS = 240


class ScanPolicyUnreadable(Exception):
    """The stored policy is not valid JSON or fails validation: a 500 for the settings page, no policy
    for the scan (it degrades to "no scopes", which only ever counts MORE findings)."""


def _known_tools() -> tuple[frozenset[str], frozenset[str]]:
    """(every tool name the scan reports -- the ToolSpec names the report's Tools table shows and a
    finding's `sources` carry -- and the secret-scanning ones a scope may never name)."""
    from . import (
        repo_scan,  # local: repo_scan is heavy, and it imports this module at scan time
    )

    return frozenset(repo_scan.TOOLS_BY_NAME), repo_scan.SECRET_TOOL_NAMES


def _path_problem(path: Any) -> str | None:
    """Why a scope path is invalid (empty, too long, unprintable, absolute, backslashed or with ./.. segments),
    or None when it is a clean repo-relative path."""
    if not isinstance(path, str) or not path.strip():
        return "every path must be a non-empty string"
    p = path.strip()
    if len(p) > PATH_MAX_CHARS or not p.isprintable():
        return f"a path must be printable and at most {PATH_MAX_CHARS} characters"
    if p.startswith("/") or "\\" in p or any(seg in ("..", ".", "") for seg in p.strip("/").split("/")):
        return f"path '{p}' must be repo-relative (no leading '/', no '.' or '..' segments, no '\\')"
    return None


def policy_problems(value: Any) -> list[str]:
    """Every problem with a policy document, in the server's words; [] when it is valid."""
    if not isinstance(value, dict):
        return ["send the policy as an object with 'version' and 'scopes'"]
    if value.get("version") != POLICY_VERSION:
        return [f"policy version must be {POLICY_VERSION}"]
    scopes = value.get("scopes")
    if not isinstance(scopes, list) or not all(isinstance(s, dict) for s in scopes):
        return ["'scopes' must be a list of objects"]
    cap = config.AIDW_SCAN_POLICY_MAX_SCOPES
    if len(scopes) > cap:
        return [f"at most {cap} scopes (AIDW_SCAN_POLICY_MAX_SCOPES); this policy has {len(scopes)}"]
    known, secret_tools = _known_tools()
    problems: list[str] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    for i, scope in enumerate(scopes, 1):
        where = f"scope {i}"
        scope_problems, key = _scope_problems(where, scope, known, secret_tools)
        problems.extend(scope_problems)
        if key in seen:
            problems.append(f"{where}: repeats an earlier scope ({key[0]} {key[1]})")
        seen.add(key)
    return problems


def _scope_problems(
    where: str, scope: dict, known: Any, secret_tools: Any,
) -> tuple[list[str], tuple[str, str, tuple[str, ...]]]:
    """One scope's problems, in field order, and its identity key (tool, rule, sorted paths)."""
    tool, rule, reason = scope.get("tool"), scope.get("rule_id"), scope.get("reason")
    paths = scope.get("paths", [])
    if paths is None:
        paths = []
    problems = (_tool_problems(where, tool, known, secret_tools) + _rule_problems(where, rule)
                + _paths_problems(where, paths) + _reason_problems(where, reason))
    key = (str(tool), rule.strip() if isinstance(rule, str) else "",
           tuple(sorted(str(p).strip() for p in paths)) if isinstance(paths, list) else ())
    return problems, key


def _tool_problems(where: str, tool: Any, known: Any, secret_tools: Any) -> list[str]:
    """A scope's `tool` problem: unknown, or a secrets tool a policy may never scope."""
    if not isinstance(tool, str) or tool not in known:
        return [f"{where}: unknown tool {tool!r}; known tools: {', '.join(sorted(known))}"]
    if tool in secret_tools:
        return [f"{where}: a scan policy never hides secrets ({tool}); fix or rotate them instead"]
    return []


def _rule_problems(where: str, rule: Any) -> list[str]:
    """A scope's `rule_id` problem: missing, or not an exact id / prefix ending in `*` within the cap."""
    if not isinstance(rule, str) or not rule.strip():
        return [f"{where}: 'rule_id' must be a non-empty string (exact id, or a prefix ending in *)"]
    if len(rule) > RULE_ID_MAX_CHARS or not rule.isprintable() or "*" in rule.rstrip("*"):
        return [f"{where}: 'rule_id' may use '*' only at its end and must be printable, at most {RULE_ID_MAX_CHARS} characters"]
    return []


def _paths_problems(where: str, paths: Any) -> list[str]:
    """A scope's `paths` problems: not a list, over the cap, or one line per bad path."""
    if not isinstance(paths, list):
        return [f"{where}: 'paths' must be a list of repo-relative prefixes"]
    if len(paths) > PATHS_MAX:
        return [f"{where}: at most {PATHS_MAX} paths"]
    return [f"{where}: {p}" for p in (_path_problem(x) for x in paths) if p]


def _reason_problems(where: str, reason: Any) -> list[str]:
    """A scope's `reason` problem: missing, unprintable or over the cap."""
    if not isinstance(reason, str) or not reason.strip():
        return [f"{where}: needs a reason -- why this rule class does not apply to this repository"]
    if len(reason.strip()) > REASON_MAX_CHARS or not reason.isprintable():
        return [f"{where}: the reason must be printable and at most {REASON_MAX_CHARS} characters"]
    return []


def normalize_policy(value: dict[str, Any]) -> dict[str, Any]:
    """The canonical document for a policy policy_problems accepted: trimmed strings, sorted paths,
    known keys only, scope order kept (it is the report's order)."""
    return {
        "version": POLICY_VERSION,
        "scopes": [
            {
                "tool": s["tool"],
                "rule_id": s["rule_id"].strip(),
                "paths": sorted(p.strip().rstrip("/") for p in (s.get("paths") or [])),
                "reason": s["reason"].strip(),
            }
            for s in value["scopes"]
        ],
    }


async def read_policy(owner: str, repo: str) -> list[dict[str, Any]]:
    """The stored scopes ([] when none). A stored document that is not valid JSON or no longer passes
    validation raises ScanPolicyUnreadable: the page says so, and the scan applies no scopes."""
    pool = await session_store._get_pool()
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("SELECT policy FROM dbo.repo_scan_policy WHERE owner = ? AND repo = ?", owner, repo)
        row = await cur.fetchone()
    if not row or not row[0]:
        return []
    try:
        value = json.loads(row[0])
    except json.JSONDecodeError as exc:
        raise ScanPolicyUnreadable(f"the stored scan policy for {owner}/{repo} is not valid JSON") from exc
    problems = policy_problems(value)
    if problems:
        raise ScanPolicyUnreadable(f"the stored scan policy for {owner}/{repo} fails validation: {problems[0]}")
    return normalize_policy(value)["scopes"]


async def set_policy(owner: str, repo: str, policy: dict[str, Any] | None, updated_by: str | None) -> None:
    """Stores the normalized document; None or no scopes clears the repo's policy."""
    text = json.dumps(normalize_policy(policy), separators=(",", ":")) if policy and policy.get("scopes") else None
    pool = await session_store._get_pool()
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            """
            MERGE dbo.repo_scan_policy AS target
            USING (SELECT ? AS owner, ? AS repo) AS src
              ON target.owner = src.owner AND target.repo = src.repo
            WHEN MATCHED THEN UPDATE SET policy = ?, updated_by = ?, updated_at = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (owner, repo, policy, updated_by) VALUES (?, ?, ?, ?);
            """,
            owner, repo,
            text, updated_by,
            owner, repo, text, updated_by,
        )


async def scopes_for_repo(owner: str, repo: str) -> tuple[dict[str, Any], ...]:
    """The scopes a scan applies, degrading to () on ANY failure (DB down, corrupt row): no policy
    only ever counts more findings, never fewer, so a scan must not fail or block on it."""
    try:
        return tuple(await read_policy(owner, repo))
    except Exception:
        logger.warning("scan policy for %s/%s unreadable; scanning with no scopes", owner, repo, exc_info=True)
        return ()


async def scopes_for_thread(thread_id: str) -> tuple[dict[str, Any], ...]:
    """The scopes for the repository a session scans (sessions row -> owner/repo), () when the
    thread is not a session (a health-report job passes its scopes explicitly) or anything fails."""
    try:
        row = await session_store.get_session(thread_id)
    except Exception as exc:  # noqa: BLE001 -- same degrade-to-nothing rule as scopes_for_repo
        # One line, no traceback: a thread that is not a session (a job id, a self-check's fake) is
        # the expected case here, and the scan goes on with every finding counted.
        logger.warning("scan policy: session %s not readable (%s); scanning with no scopes", thread_id, type(exc).__name__)
        return ()
    if not row or not row.get("owner") or not row.get("repo"):
        return ()
    return await scopes_for_repo(row["owner"], row["repo"])


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.repo_scan_policy`
    """Offline self-check of policy validation, normalisation, scope matching and the fail-safe DB read."""
    import asyncio
    from unittest.mock import patch

    ok = {"version": 1, "scopes": [
        {"tool": "bandit", "rule_id": "B603", "paths": ["agent/", "scripts"], "reason": "the agent execs tools by design"},
        {"tool": "eslint-security", "rule_id": "security/detect-non-literal-*", "reason": "tooling scripts read files by name"},
    ]}
    assert policy_problems(ok) == [], policy_problems(ok)
    norm = normalize_policy(ok)
    assert norm["scopes"][0]["paths"] == ["agent", "scripts"] and norm["scopes"][1]["paths"] == [], norm
    assert "added" not in json.dumps(norm), "known keys only"

    def one(scope: dict[str, Any]) -> list[str]:
        """The problems policy_problems finds in a policy holding just `scope`."""
        return policy_problems({"version": 1, "scopes": [scope]})

    base = ok["scopes"][0]
    for bad, needle in (
        ({**base, "tool": "gitleaks"}, "never hides secrets"),
        ({**base, "tool": "nope"}, "unknown tool"),
        ({**base, "tool": "Bandit"}, "unknown tool"),  # exact, as repo_scan reports it
        ({**base, "rule_id": ""}, "non-empty"),
        ({**base, "rule_id": "B6*3"}, "only at its end"),
        ({**base, "paths": ["/abs"]}, "repo-relative"),
        ({**base, "paths": ["a/../b"]}, "repo-relative"),
        ({**base, "paths": "agent"}, "list of repo-relative"),
        ({**base, "reason": "  "}, "needs a reason"),
        ({**base, "reason": "x" * 241}, "at most 240"),
        ({"tool": "bandit", "rule_id": "B603"}, "needs a reason"),
    ):
        problems = one(bad)
        assert problems and needle in problems[0], (bad, problems)
    assert "repeats" in policy_problems({"version": 1, "scopes": [base, dict(base)]})[0]
    assert policy_problems({"version": 2, "scopes": []})[0].startswith("policy version")
    assert policy_problems([])[0].startswith("send the policy")
    assert len(policy_problems({"version": 1, "scopes": [{}]})) == 3, "tool, rule_id, reason -- none a crash"
    with patch.object(config, "AIDW_SCAN_POLICY_MAX_SCOPES", 1):
        assert "at most 1 scopes" in policy_problems(ok)[0], "the cap is read live"

    # --- storage: a corrupt or invalid stored row is unreadable for the page, nothing for the scan ---
    class _Cur:
        """Fake aioodbc cursor whose fetchone returns the stored policy text."""
        def __init__(self, text: str | None) -> None:
            """A cursor over the stored text (None = no row)."""
            self.text = text

        async def __aenter__(self) -> Self:
            """Enters the cursor's context."""
            return self

        async def __aexit__(self, *a: object) -> None:
            """Leaves the context; nothing to release."""
            return None

        async def execute(self, *a: Any) -> None:
            """Accepts any query."""
            return None

        async def fetchone(self) -> Any:
            """One row holding the stored text, or None when there is none."""
            return (self.text,) if self.text is not None else None

    class _Conn(_Cur):
        """Fake connection that hands out cursors over the same text."""
        def cursor(self) -> _Cur:
            """A cursor over the stored text."""
            return _Cur(self.text)

    class _Pool:
        """Fake pool whose connections all read the same stored text."""
        def __init__(self, text: str | None) -> None:
            """A pool over the stored text."""
            self.text = text

        def acquire(self) -> _Conn:
            """A connection over the stored text."""
            return _Conn(self.text)

    def pool_of(text: str | None) -> Any:
        """A stand-in for session_store._get_pool returning a fake pool over `text`."""
        async def get() -> _Pool:
            """The fake pool."""
            return _Pool(text)
        return get

    for text, expect in ((None, []), (json.dumps(norm), norm["scopes"])):
        with patch.object(session_store, "_get_pool", pool_of(text)):
            assert asyncio.run(read_policy("o", "r")) == expect, text
    for text in ("{not json", json.dumps({"version": 1, "scopes": [{"tool": "gitleaks", "rule_id": "x", "reason": "r"}]})):
        with patch.object(session_store, "_get_pool", pool_of(text)):
            try:
                asyncio.run(read_policy("o", "r"))
                raise AssertionError("accepted a corrupt policy")
            except ScanPolicyUnreadable:
                pass
            assert asyncio.run(scopes_for_repo("o", "r")) == (), "the scan degrades to no scopes"

    async def no_session(thread_id: str) -> None:
        """Stand-in for session_store.get_session: no such session."""
        return None

    with patch.object(session_store, "get_session", no_session):
        assert asyncio.run(scopes_for_thread("job-1")) == (), "a health-report job id is not a session"
    print("repo_scan_policy self-check OK")


if __name__ == "__main__":
    _demo()
