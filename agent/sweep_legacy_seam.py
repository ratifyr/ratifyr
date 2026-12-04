"""One-time sweep (design spec 2026-10-04, Phase 0a): scan the default branch of every repo this
platform has worked on for the legacy AIDW_TEST_AUTH sign-in seam and print a report. With
--open-issues, also open (at most one) GitHub issue per affected repo -- an outward-facing action,
so it is never the default.

    cd agent && uv run python sweep_legacy_seam.py [--open-issues] [--token-env GITHUB_TOKEN]

The token needs read access to the repos (and issues:write for --open-issues). Repos it can't see
are reported as `unreachable`, never silently skipped.
"""

from __future__ import annotations

from src.env_bootstrap import bootstrap_env

bootstrap_env()  # repo-root .env, then the config vault -- before any import that reads os.environ

import argparse  # noqa: E402
import asyncio  # noqa: E402
import os  # noqa: E402
import sys  # noqa: E402

import httpx  # noqa: E402

from src import config, legacy_seam_scan, session_store  # noqa: E402


async def _repos() -> list[tuple[str, str]]:
    """Every (owner, repo) this platform has a sessions, auth-settings, test-config or test-user row for,
    sorted and de-duplicated."""
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            "SELECT owner, repo FROM dbo.sessions "
            "UNION SELECT owner, repo FROM dbo.repo_auth_settings "
            "UNION SELECT owner, repo FROM dbo.repo_test_config "
            "UNION SELECT owner, repo FROM dbo.repo_test_users"
        )
        rows = await cur.fetchall()
    return sorted({(str(r[0]), str(r[1])) for r in rows})


async def main() -> int:
    """Runs the sweep over every known repo and prints one report block per repo plus a summary; returns 2
    when the token env var is unset, 1 when any repo could not be scanned, else 0."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--open-issues", action="store_true", help="open one GitHub issue per affected repo")
    parser.add_argument("--token-env", default="GITHUB_TOKEN", help="env var holding the GitHub token")
    args = parser.parse_args()
    token = os.environ.get(args.token_env)
    if not token:
        print(f"{args.token_env} is not set", file=sys.stderr)
        return 2
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    affected = 0
    errors = 0
    async with httpx.AsyncClient(headers=headers, timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as client:
        for owner, repo in await _repos():
            lines = await legacy_seam_scan.sweep_repo(client, owner, repo, open_issues=args.open_issues)
            for line in lines:
                print(line)
            if ": SEAM FOUND" in lines[0]:
                affected += 1
            if ": error: " in lines[0]:
                errors += 1
    print(f"\n{affected} repo(s) with the legacy seam in application code; {errors} repo(s) could not be scanned (see 'error' lines).")
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; close what _repos() opened
    pool.close()
    await pool.wait_closed()
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
