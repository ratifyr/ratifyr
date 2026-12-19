"""Durable store for on-demand "Generate Code Health Report" jobs (dbo.health_reports,
`agent/db/migrations/postgres/0001_baseline.sql`).

One row per job, mutated in place through queued -> running -> completed|failed. Deliberately a
separate table from `dbo.sessions` (session_store.py): a report job has no work branch, no PR, and
its sandbox is torn down the instant the scan finishes -- session_store.py's schema (NOT NULL
work_branch, a status vocabulary with no "queued"/"running") doesn't fit a gate-less scan job.

Self-check runs against a real DB (local or Azure, whichever `src.db` resolves to): `cd agent &&
uv run python -m src.health_report_store`.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from .db import dialect, pool

logger = logging.getLogger(__name__)

_COLUMNS = (
    "job_id", "owner", "repo", "branch", "user_login", "status",
    "report_json", "error_message", "created_at", "completed_at",
)

# Statuses a fresh process treats as "predates me, and I have no memory of provisioning it" --
# see health_report.reap_orphaned_jobs, the only other reader of this exact set.
ACTIVE_STATUSES = ("queued", "running")


def _parsed(row: dict[str, Any]) -> dict[str, Any]:
    """A dbo.health_reports row (the pool reads job_id as a lowercase string) with the report JSON parsed."""
    if row.get("report_json"):
        row["report_json"] = json.loads(row["report_json"])
    return row


async def create_job(job_id: str, *, owner: str, repo: str, branch: str, user_login: str) -> None:
    """Inserts a new queued health-report job for the repository and branch."""
    await pool.execute(
        """
        INSERT INTO dbo.health_reports (job_id, owner, repo, branch, user_login, status)
        VALUES (%s, %s, %s, %s, %s, 'queued')
        """,
        job_id, owner, repo, branch, user_login,
    )


async def has_active_job(owner: str, repo: str) -> bool:
    """health_report_api.py's 409 guard: at most one queued/running report job per (owner, repo)
    at a time -- adapted from sessions_api.py's _reject_if_another_ticket_open, same reasoning
    (an unbounded number of tabs/clicks would otherwise each provision a real clone-and-bootstrap
    container)."""
    return await pool.fetch_val(
        "SELECT job_id FROM dbo.health_reports "
        "WHERE owner = %s AND repo = %s AND status IN ('queued', 'running') "
        "ORDER BY created_at OFFSET 0 ROWS FETCH NEXT %s ROWS ONLY",
        owner, repo, 1,
    ) is not None


async def mark_running(job_id: str) -> None:
    """Marks a job running."""
    await pool.execute("UPDATE dbo.health_reports SET status = 'running' WHERE job_id = %s", job_id)


async def mark_completed(job_id: str, report: dict[str, Any]) -> None:
    """Marks a job completed and stores its report as JSON."""
    await pool.execute(
        f"""
        UPDATE dbo.health_reports
        SET status = 'completed', report_json = %s, completed_at = {dialect.now()}
        WHERE job_id = %s
        """,
        json.dumps(report), job_id,
    )


async def mark_failed(job_id: str, error_message: str) -> None:
    """Marks a job failed with its error message."""
    await pool.execute(
        f"""
        UPDATE dbo.health_reports
        SET status = 'failed', error_message = %s, completed_at = {dialect.now()}
        WHERE job_id = %s
        """,
        error_message[:1000], job_id,
    )


async def get_job(job_id: str) -> dict[str, Any] | None:
    """One job's row, or None when no job has that id."""
    row = await pool.fetch_one(f"SELECT {', '.join(_COLUMNS)} FROM dbo.health_reports WHERE job_id = %s", job_id)
    return _parsed(row) if row else None


async def list_active_jobs() -> list[dict[str, Any]]:
    """Every job still `queued`/`running` -- health_report.reap_orphaned_jobs' only caller,
    reading this once at process startup. A fresh process cannot have legitimately started any
    work of its own yet, so every row this returns predates it and is, by definition, orphaned
    (its sandbox provider's in-memory registry was wiped by the same restart)."""
    rows = await pool.fetch_all(
        f"SELECT {', '.join(_COLUMNS)} FROM dbo.health_reports WHERE status IN ('queued', 'running')"
    )
    return [_parsed(row) for row in rows]


async def _demo() -> None:
    """Self-check against a live database (on the demo skip list): creates, runs, completes and fails jobs and
    reads them back."""
    import uuid

    job_id = str(uuid.uuid4())
    await create_job(job_id, owner="octocat", repo="hello-world", branch="main", user_login="octocat")
    assert await has_active_job("octocat", "hello-world")
    await mark_running(job_id)
    row = await get_job(job_id)
    assert row is not None and row["status"] == "running"
    await mark_completed(job_id, {"schema_version": 1, "summary": {"health_score": 87}})
    row = await get_job(job_id)
    assert row is not None and row["status"] == "completed" and row["report_json"]["summary"]["health_score"] == 87
    assert not await has_active_job("octocat", "hello-world")
    print("health_report_store self-check OK")


if __name__ == "__main__":
    asyncio.run(_demo())
