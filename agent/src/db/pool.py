"""The app's database access: one async pool with one transaction per `acquire()`, synchronous transactions
for the migration runner, bootstrap and rekey (`sync_tx`), the boot probe, and session-level locks on a
dedicated connection (`hold_lock`). Store modules reach the database only through this module and dialect.py
(scripts/check-db-portability.mjs).

SQL is written once for both engines: `%s` placeholders (the SQL Server backend turns them into pyodbc's `?`; a
literal `%` or `?` is refused on both, so the text means the same everywhere), ANSI statements, and dialect.py for
the rest. Rows come back as dicts with lowercase keys, and UUID values as lowercase strings.

Two backends, picked by conn.engine(): SQL Server (aioodbc/pyodbc) and PostgreSQL (psycopg, psycopg_pool; str
parameters lose any NUL character there, which PostgreSQL text cannot hold). Offline self-check:
`cd agent && uv run python -m src.db.pool`; the live behaviour is pinned by tests/test_db_pool.py.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import math
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from typing import Any, TypeVar

import aioodbc
import psycopg
import psycopg_pool
import pyodbc
from psycopg.rows import dict_row

from . import conn, dialect

logger = logging.getLogger(__name__)

_CLOSE_SECONDS = 5  # reset(): a dead pool may never close; it is unreferenced either way
_LOCK_RETRY_SECONDS = 0.25  # hold_lock: the pause between try-locks while it waits
_PG_POOL_MAX = 10  # aioodbc's default size; psycopg_pool's maximum would be its minimum, 4

# The driver's errors, for main.py's 503 handler: Error is any database error, CONNECTIVITY_ERRORS the ones that
# mean the server could not be reached or a pooled connection died (psycopg_pool's PoolTimeout is an
# OperationalError). Chosen once at import: main.py loads the environment before it imports this module.
Error: type[Exception]
CONNECTIVITY_ERRORS: tuple[type[Exception], ...]
if conn.engine() == "postgres":
    Error, CONNECTIVITY_ERRORS = psycopg.Error, (psycopg.OperationalError, psycopg.InterfaceError)
else:
    Error, CONNECTIVITY_ERRORS = pyodbc.Error, (pyodbc.OperationalError, pyodbc.InterfaceError)

# E11: the agent's role must not own a table nor bypass privileges, so a SQL injection can't drop or alter the
# schema; the owner role (bootstrap, migrate) owns it.
_PRIVILEGED = ("SELECT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) AS privileged,"
               " (SELECT COUNT(*) FROM pg_tables WHERE tableowner = current_user) AS owned")

T = TypeVar("T")
_pool: Any = None  # aioodbc.Pool or psycopg_pool.AsyncConnectionPool
_pool_lock = asyncio.Lock()


def _postgres() -> bool:
    """Whether the PostgreSQL backend serves this call (else SQL Server)."""
    return conn.engine() == "postgres"


def _driver_sql(sql: str) -> str:
    """`sql` for the driver: `%s` stays for psycopg and becomes pyodbc's `?`. A `?` already there or any other
    `%` is refused on both: the same text must mean the same on both engines (pass a LIKE pattern as a
    parameter)."""
    if "?" in sql or "%" in sql.replace("%s", ""):
        raise ValueError(f"SQL may hold only %s placeholders, no literal % or ?: {sql}")
    return sql if _postgres() else sql.replace("%s", "?")


def _args(sql: str, params: Sequence[Any]) -> tuple[Any, ...]:
    """cursor.execute's arguments: pyodbc takes the parameters spread, psycopg as one tuple, with NUL removed
    from str values (PostgreSQL text rejects it; SQL Server keeps it)."""
    if not _postgres():
        return (_driver_sql(sql), *params)
    return _driver_sql(sql), tuple(p.replace("\x00", "") if isinstance(p, str) else p for p in params)


def _value(value: Any) -> Any:
    """A UUID as its lowercase string (the ids every caller mints and compares); anything else as it is."""
    return str(value) if isinstance(value, uuid.UUID) else value


def _values(row: Any) -> Sequence[Any]:
    """A row's values in column order: the app pool's psycopg rows are dicts (dict_row), the others sequences."""
    return list(row.values()) if isinstance(row, dict) else row


def _columns(description: Sequence[Sequence[Any]]) -> list[str]:
    """A result's column names, lowercased. A blank or repeated name raises ValueError: the engines name an
    unaliased expression differently (SQL Server '', PostgreSQL `count`), so every fetch_one/fetch_all column
    needs its own alias (fetch_val reads a single unaliased value)."""
    names = [col[0].lower() for col in description]
    if "" in names or len(set(names)) < len(names):
        raise ValueError(f"alias every selected column with its own name (SELECT COUNT(*) AS n): got {names}")
    return names


def _row(names: Sequence[str], row: Any) -> dict[str, Any]:
    """One row as a dict keyed by `names` (_columns), with normalized values."""
    return {name: _value(v) for name, v in zip(names, _values(row))}


def _guid(raw: bytes | None) -> uuid.UUID | None:
    """pyodbc output converter for UNIQUEIDENTIFIER (SQL_GUID): the driver's 16 bytes as a uuid.UUID. Set per
    connection, not with the process-wide pyodbc.native_uuid, which would reach every other pyodbc connection
    too."""
    return None if raw is None else uuid.UUID(bytes_le=raw)


async def _settle(work: Awaitable[T]) -> T:
    """Awaits `work` to its end even if the task is cancelled meanwhile, then re-raises the cancellation. A pyodbc
    call cannot be stopped once its executor thread runs it, and touching the same connection from another thread
    before it returns can crash the driver (measured: an access violation from a cursor closed mid-statement)."""
    inner = asyncio.ensure_future(work)
    cancelled = False
    while not inner.done():
        try:
            await asyncio.shield(inner)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:  # noqa: BLE001 -- inner finished with its own error: inner.result() below raises it
            break
    if cancelled:
        if not inner.cancelled():
            inner.exception()  # retrieved: the cancellation wins
        raise asyncio.CancelledError
    return inner.result()


async def _one(cur: Any) -> dict[str, Any] | None:
    """fetch_one's read: the first row, or None."""
    names = _columns(cur.description)
    row = await cur.fetchone()
    return _row(names, row) if row else None


async def _all(cur: Any) -> list[dict[str, Any]]:
    """fetch_all's read: every row."""
    names = _columns(cur.description)
    return [_row(names, r) for r in await cur.fetchall()]


async def _val(cur: Any) -> Any:
    """fetch_val's read: the first column of the first row, or None."""
    row = await cur.fetchone()
    return _value(_values(row)[0]) if row else None


async def _count(cur: Any) -> int:
    """execute's read: the number of rows the statement changed."""
    return int(cur.rowcount)


class Tx:
    """One transaction on a pooled connection (acquire())."""

    def __init__(self, connection: Any) -> None:
        self._conn = connection

    async def _run(self, sql: str, params: tuple[Any, ...], read: Callable[[Any], Awaitable[T]]) -> T:
        """Runs `sql` on its own cursor and returns read(cursor). The call, the cursor's close included, runs to its
        end even if the task is cancelled (_settle), so acquire() never touches a connection that is still busy."""
        args = _args(sql, params)

        async def call() -> T:
            cur = self._conn.cursor()
            if inspect.isawaitable(cur):  # aioodbc's cursor() is a coroutine, psycopg's a plain call
                cur = await cur
            try:
                await cur.execute(*args)
                return await read(cur)
            finally:
                await cur.close()
        return await _settle(call())

    async def fetch_one(self, sql: str, *params: Any) -> dict[str, Any] | None:
        """The first row, or None."""
        return await self._run(sql, params, _one)

    async def fetch_all(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        """Every row."""
        return await self._run(sql, params, _all)

    async def fetch_val(self, sql: str, *params: Any) -> Any:
        """The first column of the first row, or None."""
        return await self._run(sql, params, _val)

    async def execute(self, sql: str, *params: Any) -> int:
        """Runs a statement; the number of rows it changed."""
        return await self._run(sql, params, _count)


async def _shared_pool() -> Any:
    """The pool, built on first use behind a double-checked lock (concurrent first callers would each build
    one and leak all but the last). connection_kwargs() runs off the event loop: in Azure mode it fetches a
    token over HTTP."""
    global _pool
    if _pool is None:
        async with _pool_lock:
            if _pool is None:
                if _postgres():
                    _pool = await _open_postgres_pool()
                else:
                    _pool = await aioodbc.create_pool(autocommit=False, after_created=_after_created,
                                                      **(await asyncio.to_thread(conn.connection_kwargs)))
    return _pool


async def _open_postgres_pool() -> psycopg_pool.AsyncConnectionPool[Any]:
    """The PostgreSQL pool, opened, once its role is known to be neither a superuser nor a table owner (E11):
    raises RuntimeError otherwise, so the agent refuses to boot."""
    opened: psycopg_pool.AsyncConnectionPool[Any] = psycopg_pool.AsyncConnectionPool(
        conn.pg_conninfo(), kwargs={"row_factory": dict_row}, max_size=_PG_POOL_MAX, open=False)
    try:
        await opened.open(wait=True)
        async with opened.connection() as connection:
            privileged, owned = _values(await (await connection.execute(_PRIVILEGED)).fetchone())
        if privileged or owned:
            raise RuntimeError(f"AIDW_DB_USER {conn.pg_names()[2]!r} is a superuser, bypasses row security or owns "
                               f"{owned} table(s): the agent connects as its own role (ratifyr_app), which the "
                               "owner role grants rows to (db_bootstrap)")
    except BaseException:
        await opened.close()
        raise
    return opened


async def _after_created(connection: pyodbc.Connection) -> None:
    """aioodbc's hook on each new pooled connection: read GUIDs as uuid.UUID (_guid)."""
    connection.add_output_converter(pyodbc.SQL_GUID, _guid)


async def _discard(connection: Any) -> None:
    """Closes a connection whose transaction did not end cleanly, so the pool drops it rather than hand an open
    transaction to the next caller (both drivers roll back on close). The close runs to its end even through a
    cancellation (_settle): a half-closed connection would go back to the pool."""
    try:
        await _settle(connection.close())
    except Exception:  # noqa: BLE001 -- the close failed; nothing more can be done for this connection
        logger.warning("could not close a database connection after a failed transaction", exc_info=True)


@contextlib.asynccontextmanager
async def _checkout() -> AsyncIterator[Any]:
    """A pooled connection, given back on exit (a closed one is dropped by either pool)."""
    pool = await _shared_pool()
    if not _postgres():
        async with pool.acquire() as connection:
            yield connection
        return
    connection = await pool.getconn()
    try:
        yield connection
    finally:
        await pool.putconn(connection)


@contextlib.asynccontextmanager
async def acquire() -> AsyncIterator[Tx]:
    """One transaction: committed on a clean exit, rolled back on an exception, which is re-raised. When the
    commit or the rollback does not complete (it raised, or the task was cancelled), the connection is closed
    instead of going back to the pool."""
    async with _checkout() as connection:
        settled = False
        try:
            try:
                yield Tx(connection)
            except Exception:
                await _settle(connection.rollback())
                settled = True
                raise
            await _settle(connection.commit())
            settled = True
        finally:
            if not settled:
                await _discard(connection)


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
    if pool is None:
        return
    try:
        if isinstance(pool, psycopg_pool.AsyncConnectionPool):
            await pool.close(timeout=_CLOSE_SECONDS)
        else:
            pool.close()
            await asyncio.wait_for(pool.wait_closed(), timeout=_CLOSE_SECONDS)
    except Exception:  # noqa: BLE001 -- see _CLOSE_SECONDS
        logger.warning("database pool did not close cleanly after a database error", exc_info=True)


def _connect(*, timeout: int | None = None, as_owner: bool = False) -> Any:
    """A dedicated synchronous connection (autocommit off). PostgreSQL: as the agent's role, or the schema owner's
    with `as_owner`. SQL Server: the agent's login, which owns the schema, with GUIDs read as uuid.UUID."""
    if _postgres():
        return psycopg.connect(conn.pg_conninfo(as_owner=as_owner), connect_timeout=timeout)  # None: libpq's
    connection = conn.connect(timeout=timeout)
    connection.add_output_converter(pyodbc.SQL_GUID, _guid)
    return connection


class SyncTx:
    """One transaction on a dedicated synchronous connection (sync_tx())."""

    def __init__(self, connection: Any) -> None:
        self._conn = connection

    def _cursor(self, sql: str, params: tuple[Any, ...]) -> Any:
        """A cursor that has run `sql`."""
        cur = self._conn.cursor()
        cur.execute(*_args(sql, params))
        return cur

    def fetch_one(self, sql: str, *params: Any) -> dict[str, Any] | None:
        """The first row, or None."""
        cur = self._cursor(sql, params)
        names = _columns(cur.description)
        row = cur.fetchone()
        return _row(names, row) if row else None

    def fetch_all(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        """Every row."""
        cur = self._cursor(sql, params)
        names = _columns(cur.description)
        return [_row(names, r) for r in cur.fetchall()]

    def fetch_val(self, sql: str, *params: Any) -> Any:
        """The first column of the first row, or None."""
        row = self._cursor(sql, params).fetchone()
        return _value(row[0]) if row else None

    def execute(self, sql: str, *params: Any) -> int:
        """Runs a statement; the number of rows it changed."""
        return int(self._cursor(sql, params).rowcount)

    def run_script(self, sql: str) -> None:
        """Runs a migration file's SQL as it is, with no parameters: no placeholder conversion, so its comments may
        hold any character, and several statements may run in one call."""
        self._conn.cursor().execute(sql)


@contextlib.contextmanager
def sync_tx(*, as_owner: bool = False) -> Iterator[SyncTx]:
    """One transaction on a new connection (migrate, bootstrap, rekey): committed on a clean exit, rolled back
    on an exception. `as_owner` picks the schema owner's role on PostgreSQL; SQL Server's agent login owns the
    schema, so it is ignored there."""
    connection = _connect(as_owner=as_owner)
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
    _connect(timeout=max(1, math.ceil(timeout))).close()  # ODBC reads a 0 s login timeout as "none"


class Lock:
    """A lock held by hold_lock() on its own connection, until release() or the process ends."""

    def __init__(self, connection: Any, unlock: tuple[Any, ...]) -> None:
        self._conn, self._unlock = connection, unlock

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
            self._conn.cursor().execute(*self._unlock)
        with contextlib.suppress(Exception):
            self._conn.close()


def hold_lock(name: str, *, shared: bool, wait_seconds: float) -> Lock | None:
    """Takes the session-level lock `name` (shared or exclusive) on a dedicated autocommit connection, trying
    every _LOCK_RETRY_SECONDS; None when it isn't granted within `wait_seconds`. Raises when the database can't
    be reached."""
    connection = _connect()
    connection.autocommit = True
    key = dialect.lock_key(name)
    try_lock = _args(dialect.try_lock_sql(shared), (key,))
    deadline = time.monotonic() + wait_seconds
    try:
        while not _values(connection.cursor().execute(*try_lock).fetchone())[0]:
            if time.monotonic() >= deadline:
                connection.close()
                return None
            time.sleep(_LOCK_RETRY_SECONDS)
    except BaseException:
        connection.close()
        raise
    return Lock(connection, _args(dialect.unlock_sql(shared), (key,)))


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.db.pool` (offline, never connects)
    """Offline self-check: placeholder conversion and parameters per engine, column names and row normalization."""
    import os
    from unittest.mock import patch

    def refused(call: Any, arg: Any) -> bool:
        """Whether call(arg) raises ValueError."""
        try:
            call(arg)
        except ValueError:
            return True
        return False

    with patch.dict(os.environ, {"AIDW_DB_ENGINE": "mssql"}):
        assert _driver_sql("a = %s AND b = %s") == "a = ? AND b = ?"
        assert refused(_driver_sql, "x LIKE '5%'") and refused(_driver_sql, "a = ?")
        assert _args("a = %s AND b = %s", ("x\x00y", 2)) == ("a = ? AND b = ?", "x\x00y", 2), "SQL Server keeps NUL"
    with patch.dict(os.environ, {"AIDW_DB_ENGINE": "postgres"}):
        assert _driver_sql("a = %s AND b = %s") == "a = %s AND b = %s"
        assert refused(_driver_sql, "x LIKE '5%'") and refused(_driver_sql, "a = ?")
        assert _args("a = %s AND b = %s", ("x\x00y", b"\x00", None)) == ("a = %s AND b = %s", ("xy", b"\x00", None))
        assert _args("SELECT 1", ()) == ("SELECT 1", ())
    sid = uuid.UUID("6F9619FF-8B86-D011-B42D-00C04FC964FF")
    names = _columns([("Session_Id",), ("N",)])
    assert _row(names, (sid, 3)) == {"session_id": "6f9619ff-8b86-d011-b42d-00c04fc964ff", "n": 3}
    assert _row(names, {"session_id": sid, "n": 3}) == _row(names, (sid, 3)), "dict_row rows read the same"
    assert _values({"n": 7})[0] == _values((7,))[0] == 7
    # SELECT COUNT(*) is '' on SQL Server and `count` on PostgreSQL; a repeated name would lose a value.
    assert refused(_columns, [("",)]) and refused(_columns, [("id",), ("ID",)])
    assert _guid(sid.bytes_le) == sid and _guid(None) is None
    print("db.pool self-check: ok")


if __name__ == "__main__":
    _demo()
