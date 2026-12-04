"""The authoritative copy of each run's Metrics Report (SQL Server, `agent/db/migrations/
0024_metrics_reports.sql`), design spec 2026-10-08 section 4.2.

One row per (thread_id, run_id), upserted at finalize. The report model is stored as canonical JSON
(sorted keys, no whitespace) next to its sha256. A read whose hash no longer matches is refused,
not served: the Report tab renders only from this table, and the repo copies (EXIT-REPORT.md,
history/*) are display copies an agent can edit.

Same shape as repo_auth_settings.py: plain async functions over session_store's shared aioodbc pool.

Offline self-check (a fake pool stands in for SQL): `cd agent && uv run python -m src.metrics_report_store`.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from . import session_store

logger = logging.getLogger(__name__)


def canonical_json(report: dict[str, Any]) -> str:
    """The exact text stored and hashed. allow_nan=False: NaN/Infinity is not JSON, and a report
    carrying one must fail at write time rather than break every reader."""
    return json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha256(text: str) -> str:
    """The hex sha256 of the text's UTF-8 bytes."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


async def put_run_report(*, thread_id: str, run_id: str, owner: str, repo: str, sha: str, report: dict) -> str:
    """Upsert this run's report; returns the sha256 of the stored JSON. A re-finalize of the same run
    replaces the row and refreshes created_at, so "latest" always means the latest write."""
    text = canonical_json(report)
    digest = _sha256(text)
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            """
            MERGE dbo.metrics_reports WITH (HOLDLOCK) AS target
            USING (SELECT ? AS thread_id, ? AS run_id) AS src
              ON target.thread_id = src.thread_id AND target.run_id = src.run_id
            WHEN MATCHED THEN UPDATE SET owner = ?, repo = ?, sha = ?, report_json = ?, report_sha256 = ?,
              created_at = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (thread_id, run_id, owner, repo, sha, report_json, report_sha256)
              VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            thread_id, run_id, owner, repo, sha, text, digest,
            thread_id, run_id, owner, repo, sha, text, digest,
        )
    return digest


async def get_run_report(thread_id: str, run_id: str | None = None) -> dict | None:
    """This run's report, or the thread's latest when `run_id` is None; None when there is no row,
    or when the stored JSON no longer matches its sha256 (logged)."""
    sql = "SELECT TOP (1) run_id, report_json, report_sha256 FROM dbo.metrics_reports WHERE thread_id = ?"
    params: list[Any] = [thread_id]
    if run_id is not None:
        sql += " AND run_id = ?"
        params.append(run_id)
    sql += " ORDER BY created_at DESC, run_id DESC"
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(sql, *params)
        row = await cur.fetchone()
    if not row:
        return None
    found_run_id, text, stored_digest = row
    if _sha256(text) != str(stored_digest).strip():
        logger.error("metrics_reports %s/%s failed its sha256 check -- not served", thread_id, found_run_id)
        return None
    return json.loads(text)


async def delete_by_thread(thread_id: str) -> None:
    """sessions_api.delete_session_full's purge: a deleted session leaves no report behind."""
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("DELETE FROM dbo.metrics_reports WHERE thread_id = ?", thread_id)


class _FakeDb:
    """Self-check scaffolding (also used by code_health_cache._demo): pool, connection and cursor
    in one. Records every execute with whitespace-collapsed SQL, answers fetchone with `row`."""

    def __init__(self, row: Any = None) -> None:
        """Keeps the row fetchone returns and starts with no recorded calls."""
        self.row, self.calls = row, []

    def acquire(self) -> "_FakeDb":
        """Returns itself as the connection."""
        return self

    def cursor(self) -> "_FakeDb":
        """Returns itself as the cursor."""
        return self

    async def __aenter__(self) -> "_FakeDb":
        """Enters as itself."""
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        """Nothing to close; exceptions propagate."""
        return False

    async def execute(self, sql: str, *params: Any) -> None:
        """Records the statement, whitespace-collapsed, with its parameters."""
        self.calls.append((" ".join(sql.split()), params))

    async def fetchone(self) -> Any:
        """The configured row."""
        return self.row


def _demo() -> None:
    """Self-check: canonical JSON, the put upsert and its hash, latest and per-run reads with tamper refusal and
    CHAR padding, NaN refusal, and delete by thread."""
    import asyncio
    from unittest.mock import AsyncMock, patch

    def _with(fake: _FakeDb):
        """Patches session_store's pool getter to return the given fake."""
        return patch.object(session_store, "_get_pool", AsyncMock(return_value=fake))

    report = {"schema_version": 1, "scores": [{"key": "code_health", "score": 82}], "a": "x"}
    canonical = '{"a":"x","schema_version":1,"scores":[{"key":"code_health","score":82}]}'
    assert canonical_json(report) == canonical
    assert canonical_json(dict(reversed(list(report.items())))) == canonical, "key order never matters"

    # put: one MERGE upsert, both halves get the same canonical text and hash.
    fake = _FakeDb()
    with _with(fake):
        digest = asyncio.run(put_run_report(thread_id="t1", run_id="r1", owner="o", repo="r", sha="abc", report=report))
    assert digest == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    (sql, params), = fake.calls
    assert sql.startswith("MERGE dbo.metrics_reports WITH (HOLDLOCK)") and "created_at = SYSUTCDATETIME()" in sql, sql
    assert params == ("t1", "r1", "o", "r", "abc", canonical, digest) * 2, params

    # get: latest by default, a specific run on request, verified against its hash.
    fake = _FakeDb(row=("r1", canonical, digest))
    with _with(fake):
        assert asyncio.run(get_run_report("t1")) == report
        assert asyncio.run(get_run_report("t1", "r1")) == report
    (latest_sql, latest_params), (run_sql, run_params) = fake.calls
    assert latest_sql.endswith("WHERE thread_id = ? ORDER BY created_at DESC, run_id DESC") and latest_params == ("t1",)
    assert "AND run_id = ?" in run_sql and run_params == ("t1", "r1")
    with _with(_FakeDb(row=("r1", canonical.replace('"x"', '"y"'), digest))):
        assert asyncio.run(get_run_report("t1")) is None, "an edited row is never served"
    with _with(_FakeDb(row=("r1", canonical, digest + "  "))):
        assert asyncio.run(get_run_report("t1")) == report, "CHAR padding is not tampering"
    with _with(_FakeDb(row=None)):
        assert asyncio.run(get_run_report("t1")) is None

    # NaN never reaches the table.
    fake = _FakeDb()
    with _with(fake):
        try:
            asyncio.run(put_run_report(thread_id="t", run_id="r", owner="o", repo="r", sha="s", report={"x": float("nan")}))
        except ValueError:
            pass
        else:
            raise AssertionError("a NaN report must be refused")
    assert fake.calls == []

    fake = _FakeDb()
    with _with(fake):
        asyncio.run(delete_by_thread("t1"))
    assert fake.calls == [("DELETE FROM dbo.metrics_reports WHERE thread_id = ?", ("t1",))]
    print("metrics_report_store self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.metrics_report_store
    _demo()
