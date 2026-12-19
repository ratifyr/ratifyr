"""The app's database access: one async pool with one transaction per `acquire()`, synchronous transactions
for the migration runner, bootstrap and rekey (`sync_tx`), the boot probe, and session-level locks on a
dedicated connection (`hold_lock`). Store modules reach the database only through this module and dialect.py
(scripts/check-db-portability.mjs).

SQL is written once for both engines: `%s` placeholders (this backend turns them into pyodbc's `?`; a literal
`%` is refused, so the text means the same everywhere), ANSI statements, and dialect.py for the rest. Rows come
back as dicts with lowercase keys, and UUID values as lowercase strings.

This is the SQL Server backend (aioodbc/pyodbc). Offline self-check: `cd agent && uv run python -m src.db.pool`;
the live behaviour is pinned by tests/test_db_pool.py.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import time
import uuid
from collections.abc import AsyncIterator, Iterator, Sequence
from typing import Any

import aioodbc
import pyodbc

from . import conn, dialect

logger = logging.getLogger(__name__)

_CLOSE_SECONDS = 5  # reset(): a dead pool may never close; it is unreferenced either way
_LOCK_RETRY_SECONDS = 0.25  # hold_lock: the pause between try-locks while it waits

_pool: aioodbc.Pool | None = None
_pool_lock = asyncio.Lock()


def _qmarks(sql: str) -> str:
    """`%s` -> pyodbc's `?`. A `?` already there or any other `%` is refused: the same text must mean the same
    on both engines (pass a LIKE pattern as a parameter)."""
    if "?" in sql or "%" in sql.replace("%s", ""):
        raise ValueError(f"SQL may hold only %s placeholders, no literal % or ?: {sql}")
    return sql.replace("%s", "?")


def _value(value: Any) -> Any:
    """A UUID as its lowercase string (the ids every caller mints and compares); anything else as it is."""
    return str(value) if isinstance(value, uuid.UUID) else value


def _row(description: Sequence[Sequence[Any]], values: Sequence[Any]) -> dict[str, Any]:
    """One row as a dict: lowercase column names, normalized values."""
    return {col[0].lower(): _value(v) for col, v in zip(description, values)}


def _guid(raw: bytes | None) -> uuid.UUID | None:
    """pyodbc output converter for UNIQUEIDENTIFIER (SQL_GUID): the driver's 16 bytes as a uuid.UUID. Set per
    connection, not with the process-wide pyodbc.native_uuid, which would change the rows of every legacy
    store that still reads GUIDs as uppercase strings."""
    return None if raw is None else uuid.UUID(bytes_le=raw)


class Tx:
    """One transaction on a pooled connection (acquire())."""

    def __init__(self, connection: aioodbc.Connection) -> None:
        self._conn = connection

    @contextlib.asynccontextmanager
    async def _cursor(self, sql: str, params: tuple[Any, ...]) -> AsyncIterator[Any]:
        """A cursor that has run `sql`, closed afterwards."""
        sql = _qmarks(sql)
        cur = await self._conn.cursor()
        try:
            await cur.execute(sql, *params)
            yield cur
        finally:
            await cur.close()

    async def fetch_one(self, sql: str, *params: Any) -> dict[str, Any] | None:
        """The first row, or None."""
        async with self._cursor(sql, params) as cur:
            row = await cur.fetchone()
            return _row(cur.description, row) if row else None

    async def fetch_all(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        """Every row."""
        async with self._cursor(sql, params) as cur:
            return [_row(cur.description, r) for r in await cur.fetchall()]

    async def fetch_val(self, sql: str, *params: Any) -> Any:
        """The first column of the first row, or None."""
        async with self._cursor(sql, params) as cur:
            row = await cur.fetchone()
            return _value(row[0]) if row else None

    async def execute(self, sql: str, *params: Any) -> int:
        """Runs a statement; the number of rows it changed."""
        async with self._cursor(sql, params) as cur:
            return int(cur.rowcount)


async def _get_pool() -> aioodbc.Pool:
    """The pool, built on first use behind a double-checked lock (concurrent first callers would each build
    one and leak all but the last). connection_kwargs() runs off the event loop: in Azure mode it fetches a
    token over HTTP."""
    global _pool
    if _pool is None:
        async with _pool_lock:
            if _pool is None:
                _pool = await aioodbc.create_pool(autocommit=False, **(await asyncio.to_thread(conn.connection_kwargs)))
    return _pool


@contextlib.asynccontextmanager
async def acquire() -> AsyncIterator[Tx]:
    """One transaction: committed on a clean exit, rolled back on an exception, which is re-raised."""
    pool = await _get_pool()
    async with pool.acquire() as connection:
        await connection.add_output_converter(pyodbc.SQL_GUID, _guid)
        try:
            yield Tx(connection)
        except BaseException:
            try:
                await connection.rollback()
            except Exception:  # noqa: BLE001 -- a dead connection: close it so the pool never hands it out again
                with contextlib.suppress(Exception):
                    await connection.close()
            raise
        await connection.commit()


async def fetch_one(sql: str, *params: Any) -> dict[str, Any] | None:
    """One statement in its own transaction: the first row, or None."""
    async with acquire() as tx:
        return await tx.fetch_one(sql, *params)


async def fetch_all(sql: str, *params: Any) -> list[dict[str, Any]]:
    """One statement in its own transaction: every row."""
    async with acquire() as tx:
        return await tx.fetch_all(sql, *params)


async def fetch_val(sql: str, *params: Any) -> Any:
    """One statement in its own transaction: the first column of the first row, or None."""
    async with acquire() as tx:
        return await tx.fetch_val(sql, *params)


async def execute(sql: str, *params: Any) -> int:
    """One statement in its own transaction: the number of rows it changed."""
    async with acquire() as tx:
        return await tx.execute(sql, *params)


async def reset() -> None:
    """Drops the pool after a connectivity error (main.py's 503 handler): a database restart leaves every pooled
    connection dead and the pool never validates them, so the next caller opens a fresh one."""
    global _pool
    async with _pool_lock:
        pool, _pool = _pool, None
    if pool is not None:
        pool.close()
        try:
            await asyncio.wait_for(pool.wait_closed(), timeout=_CLOSE_SECONDS)
        except Exception:  # noqa: BLE001 -- see _CLOSE_SECONDS
            logger.warning("database pool did not close cleanly after a database error", exc_info=True)


def _connect(*, timeout: int | None = None) -> pyodbc.Connection:
    """A dedicated synchronous connection (autocommit off) that reads GUIDs as uuid.UUID."""
    connection = conn.connect(timeout=timeout)
    connection.add_output_converter(pyodbc.SQL_GUID, _guid)
    return connection


class SyncTx:
    """One transaction on a dedicated synchronous connection (sync_tx())."""

    def __init__(self, connection: pyodbc.Connection) -> None:
        self._conn = connection

    def _cursor(self, sql: str, params: tuple[Any, ...]) -> Any:
        """A cursor that has run `sql`."""
        return self._conn.cursor().execute(_qmarks(sql), *params)

    def fetch_one(self, sql: str, *params: Any) -> dict[str, Any] | None:
        """The first row, or None."""
        cur = self._cursor(sql, params)
        row = cur.fetchone()
        return _row(cur.description, row) if row else None

    def fetch_all(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        """Every row."""
        cur = self._cursor(sql, params)
        return [_row(cur.description, r) for r in cur.fetchall()]

    def fetch_val(self, sql: str, *params: Any) -> Any:
        """The first column of the first row, or None."""
        row = self._cursor(sql, params).fetchone()
        return _value(row[0]) if row else None

    def execute(self, sql: str, *params: Any) -> int:
        """Runs a statement; the number of rows it changed."""
        return int(self._cursor(sql, params).rowcount)


@contextlib.contextmanager
def sync_tx(*, as_owner: bool = False) -> Iterator[SyncTx]:
    """One transaction on a new connection (migrate, bootstrap, rekey): committed on a clean exit, rolled back
    on an exception. `as_owner` picks the schema owner's login where the engine has one; SQL Server's agent
    login owns the schema, so it is ignored here."""
    del as_owner
    connection = _connect()
    try:
        yield SyncTx(connection)
        connection.commit()
    except BaseException:
        with contextlib.suppress(Exception):  # a dead connection has nothing left to roll back
            connection.rollback()
        raise
    finally:
        connection.close()


def probe(timeout: float) -> None:
    """Opens and closes one connection with a `timeout`-second login timeout; raises when the database can't be
    reached (main.py's boot probe)."""
    conn.connect(timeout=max(1, math.ceil(timeout))).close()  # ODBC reads a 0 s login timeout as "none"


class Lock:
    """A lock held by hold_lock() on its own connection, until release() or the process ends."""

    def __init__(self, connection: pyodbc.Connection, unlock: str, key: str | int) -> None:
        self._conn, self._unlock, self._key = connection, unlock, key

    def alive(self) -> bool:
        """Whether the lock's connection still answers (a database restart ends it, and the lock with it)."""
        try:
            self._conn.cursor().execute("SELECT 1").fetchone()
            return True
        except Exception:  # noqa: BLE001 -- any failure means the session, and the lock, are gone
            return False

    def release(self) -> None:
        """Releases the lock (explicitly: a pooled ODBC session outlives close()) and closes its connection."""
        with contextlib.suppress(Exception):  # a dead connection has lost the lock already
            self._conn.cursor().execute(self._unlock, self._key)
        with contextlib.suppress(Exception):
            self._conn.close()


def hold_lock(name: str, *, shared: bool, wait_seconds: float) -> Lock | None:
    """Takes the session-level lock `name` (shared or exclusive) on a dedicated autocommit connection, trying
    every _LOCK_RETRY_SECONDS; None when it isn't granted within `wait_seconds`. Raises when the database can't
    be reached."""
    connection = conn.connect()
    connection.autocommit = True
    sql, key = _qmarks(dialect.try_lock_sql(shared)), dialect.lock_key(name)
    deadline = time.monotonic() + wait_seconds
    try:
        while not connection.cursor().execute(sql, key).fetchone()[0]:
            if time.monotonic() >= deadline:
                connection.close()
                return None
            time.sleep(_LOCK_RETRY_SECONDS)
    except BaseException:
        connection.close()
        raise
    return Lock(connection, _qmarks(dialect.unlock_sql(shared)), key)


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.db.pool` (offline, never connects)
    """Offline self-check: placeholder conversion and row normalization."""
    assert _qmarks("a = %s AND b = %s") == "a = ? AND b = ?"
    for bad in ("x LIKE '5%'", "a = ?"):
        try:
            _qmarks(bad)
            raise AssertionError(f"{bad!r} must be refused")
        except ValueError:
            pass
    sid = uuid.UUID("6F9619FF-8B86-D011-B42D-00C04FC964FF")
    assert _row([("Session_Id",), ("N",)], (sid, 3)) == {"session_id": "6f9619ff-8b86-d011-b42d-00c04fc964ff", "n": 3}
    assert _guid(sid.bytes_le) == sid and _guid(None) is None
    print("db.pool self-check: ok")


if __name__ == "__main__":
    _demo()
