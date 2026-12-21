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
from typing import Any

# The document's validation and normalization are codescan's (ratifyr/images, MIT): `codescan scan --policy` reads the
# same file. Its tool list is ratifyr's TOOLS through config.py's codescan binding (KNOWN_SCAN_TOOLS).
from codescan.policy import POLICY_VERSION as POLICY_VERSION  # read as repo_scan_policy.POLICY_VERSION (settings_view)
from codescan.policy import normalize_policy, policy_problems

from . import config, session_store
from .db import dialect, pool

logger = logging.getLogger(__name__)


class ScanPolicyUnreadable(Exception):
    """The stored policy is not valid JSON or fails validation: a 500 for the settings page, no policy
    for the scan (it degrades to "no scopes", which only ever counts MORE findings)."""


async def read_policy(owner: str, repo: str) -> list[dict[str, Any]]:
    """The stored scopes ([] when none). A stored document that is not valid JSON or no longer passes
    validation raises ScanPolicyUnreadable: the page says so, and the scan applies no scopes."""
    raw = await pool.fetch_val("SELECT policy FROM dbo.repo_scan_policy WHERE owner = %s AND repo = %s", owner, repo)
    if not raw:
        return []
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScanPolicyUnreadable(f"the stored scan policy for {owner}/{repo} is not valid JSON") from exc
    problems = policy_problems(value)
    if problems:
        raise ScanPolicyUnreadable(f"the stored scan policy for {owner}/{repo} fails validation: {problems[0]}")
    return normalize_policy(value)["scopes"]


async def set_policy(owner: str, repo: str, policy: dict[str, Any] | None, updated_by: str | None) -> None:
    """Stores the normalized document; None or no scopes clears the repo's policy."""
    text = json.dumps(normalize_policy(policy), separators=(",", ":")) if policy and policy.get("scopes") else None
    await pool.execute(
        dialect.upsert("dbo.repo_scan_policy", ["owner", "repo"], ["policy", "updated_by"], set_now=["updated_at"]),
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
    from .metrics_report_store import _FakeDb

    for text, expect in ((None, []), (json.dumps(norm), norm["scopes"])):
        with _FakeDb(text).patched():
            assert asyncio.run(read_policy("o", "r")) == expect, text
    for text in ("{not json", json.dumps({"version": 1, "scopes": [{"tool": "gitleaks", "rule_id": "x", "reason": "r"}]})):
        with _FakeDb(text).patched():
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
