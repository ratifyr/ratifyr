"""The authoritative copy of each run's Metrics Report (dbo.metrics_reports,
`agent/db/migrations/postgres/0001_baseline.sql`), design spec 2026-10-08 section 4.2.

One row per (thread_id, run_id), upserted at finalize. The report model is stored as canonical JSON
(sorted keys, no whitespace) next to its sha256. A read whose hash no longer matches is refused,
not served: the Report tab renders only from this table, and the repo copies (EXIT-REPORT.md,
history/*) are display copies an agent can edit.

Plain async functions over the common database layer (src/db).

Offline self-check (a fake pool stands in for SQL): `cd agent && uv run python -m src.metrics_report_store`.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from .db import dialect, pool

logger = logging.getLogger(__name__)

_REPORT_COLS = ["owner", "repo", "sha", "report_json", "report_sha256"]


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
    await pool.execute(
        dialect.upsert("dbo.metrics_reports", ["thread_id", "run_id"], _REPORT_COLS, set_now=["created_at"]),
        thread_id, run_id, owner, repo, sha, text, digest,
    )
    return digest


async def get_run_report(thread_id: str, run_id: str | None = None) -> dict | None:
    """This run's report, or the thread's latest when `run_id` is None; None when there is no row,
    or when the stored JSON no longer matches its sha256 (logged)."""
    sql = "SELECT run_id, report_json, report_sha256 FROM dbo.metrics_reports WHERE thread_id = %s"
    params: list[Any] = [thread_id]
    if run_id is not None:
        sql += " AND run_id = %s"
        params.append(run_id)
    sql += " ORDER BY created_at DESC, run_id DESC OFFSET 0 ROWS FETCH NEXT %s ROWS ONLY"
    row = await pool.fetch_one(sql, *params, 1)
    if not row:
        return None
    text = row["report_json"]
    if _sha256(text) != str(row["report_sha256"]).strip():
        logger.error("metrics_reports %s/%s failed its sha256 check -- not served", thread_id, row["run_id"])
        return None
    return json.loads(text)


async def delete_by_thread(thread_id: str) -> None:
    """sessions_api.delete_session_full's purge: a deleted session leaves no report behind."""
    await pool.execute("DELETE FROM dbo.metrics_reports WHERE thread_id = %s", thread_id)


class _FakeDb:
    """Self-check scaffolding (also used by other modules' _demo()s). patched() stands it in for src.db.pool:
    execute/fetch_one/fetch_val/fetch_all record their whitespace-collapsed SQL; the fetches answer `row` (fetch_all
    as its only row) and execute answers `rowcount`. acquire() yields the fake itself as the transaction."""

    def __init__(self, row: Any = None) -> None:
        """Keeps the row the fetches return and starts with no recorded calls."""
        self.row = row
        self.rowcount = 1
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def patched(self) -> Any:
        """A context manager that routes src.db.pool's calls to this fake."""
        from unittest.mock import patch

        return patch.multiple(pool, execute=self.execute, fetch_one=self.fetch_one, fetch_val=self.fetch_one,
                              fetch_all=self.fetch_all, acquire=self.acquire)

    async def fetch_one(self, sql: str, *params: Any) -> Any:
        """Records the statement like execute; answers the configured row."""
        await self.execute(sql, *params)
        return self.row

    async def fetch_all(self, sql: str, *params: Any) -> list[Any]:
        """Records the statement like execute; answers the configured row as the only one (none for None)."""
        await self.execute(sql, *params)
        return [] if self.row is None else [self.row]

    def acquire(self) -> "_FakeDb":
        """Returns itself as the transaction."""
        return self

    async def __aenter__(self) -> "_FakeDb":
        """Enters as itself."""
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        """Nothing to close; exceptions propagate."""
        return False

    async def execute(self, sql: str, *params: Any) -> int:
        """Records the statement, whitespace-collapsed, with its parameters; answers `rowcount`."""
        self.calls.append((" ".join(sql.split()), params))
        return self.rowcount


def _demo() -> None:
    """Self-check: canonical JSON, the put upsert and its hash, latest and per-run reads with tamper refusal and
    CHAR padding, NaN refusal, and delete by thread."""
    import asyncio

    def _with(fake: _FakeDb) -> Any:
        """Stands the given fake in for src.db.pool."""
        return fake.patched()

    report ={"schema_version": 1, "scores": [{"key": "code_health", "score": 82}], "a": "x"}
    canonical = '{"a":"x","schema_version":1,"scores":[{"key":"code_health","score":82}]}'
    assert canonical_json(report) == canonical
    assert canonical_json(dict(reversed(list(report.items())))) == canonical, "key order never matters"

    # put: one upsert (a re-finalize replaces the row and refreshes created_at), with the canonical text and hash.
    fake = _FakeDb()
    with _with(fake):
        digest = asyncio.run(put_run_report(thread_id="t1", run_id="r1", owner="o", repo="r", sha="abc", report=report))
    assert digest == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    (sql, params), = fake.calls
    assert sql == dialect.upsert("dbo.metrics_reports", ["thread_id", "run_id"], _REPORT_COLS, set_now=["created_at"]), sql
    assert params == ("t1", "r1", "o", "r", "abc", canonical, digest), params

    # get: latest by default, a specific run on request, verified against its hash.
    def _row(text: str, stored: str) -> dict[str, str]:
        """A metrics_reports row as pool.fetch_one returns it."""
        return {"run_id": "r1", "report_json": text, "report_sha256": stored}

    fake = _FakeDb(row=_row(canonical, digest))
    with _with(fake):
        assert asyncio.run(get_run_report("t1")) == report
        assert asyncio.run(get_run_report("t1", "r1")) == report
    (latest_sql, latest_params), (run_sql, run_params) = fake.calls
    assert latest_sql.endswith("WHERE thread_id = %s ORDER BY created_at DESC, run_id DESC OFFSET 0 ROWS FETCH NEXT %s ROWS ONLY")
    assert latest_params == ("t1", 1), latest_params
    assert "AND run_id = %s" in run_sql and run_params == ("t1", "r1", 1)
    with _with(_FakeDb(row=_row(canonical.replace('"x"', '"y"'), digest))):
        assert asyncio.run(get_run_report("t1")) is None, "an edited row is never served"
    with _with(_FakeDb(row=_row(canonical, digest + "  "))):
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
    assert fake.calls == [("DELETE FROM dbo.metrics_reports WHERE thread_id = %s", ("t1",))]
    print("metrics_report_store self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.metrics_report_store
    _demo()
