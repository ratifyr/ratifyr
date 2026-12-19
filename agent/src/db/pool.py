"""The app's database access: one pool with one async transaction per `acquire()`, synchronous transactions
for the migration runner, bootstrap and rekey (`sync_tx`), the boot probe, and session-level locks on a
dedicated connection (`hold_lock`). Store modules reach the database only through this module and dialect.py
(scripts/check-db-portability.mjs).

SQL is written once for both engines: `%s` placeholders (the SQL Server backend turns them into pyodbc's `?`; a
literal `%` or `?` is refused on both, so the text means the same everywhere), ANSI statements, and dialect.py for
the rest. Rows come back as dicts with lowercase keys, and UUID values as lowercase strings.

Two backends, picked by conn.engine(): SQL Server (aioodbc/pyodbc) and PostgreSQL (psycopg's sync driver and
psycopg_pool.ConnectionPool; str parameters lose any NUL character there, which PostgreSQL text cannot hold).
Both run every driver call in a worker thread, aioodbc's own model: psycopg's async mode refuses Windows' default
Proactor event loop, which the agent's asyncio subprocesses need. PostgreSQL's threads are the pool's own
(_PG_THREADS). Offline self-check:
`cd agent && uv run python -m src.db.pool`; the live behaviour is pinned by tests/test_db_pool.py.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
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
# PostgreSQL's worker threads, the pool's own executor rather than asyncio's default one (which other work shares,
# 8 threads on a 4-vCPU host): with a running call and a cancel for each of the pool's connections, plus the pool's
# opening, closing and an undo, every call finds a thread. Statements waiting on another transaction's row lock
# then never queue that transaction's commit, or the cancel that would end their wait, behind themselves.
_PG_THREADS = 2 * _PG_POOL_MAX + 4

# The driver's base error, for main.py's 503 handler (which asks is_connectivity_error of each). Chosen once at
# import: main.py loads the environment before it imports this module.
Error: type[Exception] = psycopg.Error if conn.engine() == "postgres" else pyodbc.Error
# PostgreSQL SQLSTATEs besides class 08 that mean the server is going away or not yet serving: admin_shutdown,
# crash_shutdown, cannot_connect_now.
_PG_SERVER_GONE = frozenset({"57P01", "57P02", "57P03"})


def is_connectivity_error(exc: BaseException) -> bool:
    """Whether `exc` means the database could not be reached or a connection died (main.py answers 503 and drops the
    pool), rather than that a statement failed on a server that is there. SQL Server: pyodbc's OperationalError and
    InterfaceError. PostgreSQL: an InterfaceError; an OperationalError with no SQLSTATE, which no server sent (a
    refused or lost connection, a closed one, psycopg_pool's PoolTimeout, which a busy pool never raises: acquire()
    waits for a free connection first, _gate); SQLSTATE class 08 (connection_exception); and _PG_SERVER_GONE. Not
    query_canceled, deadlock_detected, serialization_failure or lock_not_available: OperationalErrors as well, but
    from a server that answered."""
    if isinstance(exc, (pyodbc.OperationalError, pyodbc.InterfaceError, psycopg.InterfaceError)):
        return True
    if not isinstance(exc, psycopg.OperationalError):
        return False
    state = exc.sqlstate
    return state is None or state.startswith("08") or state in _PG_SERVER_GONE

# E11: the agent's role must not own a table nor bypass privileges, so a SQL injection can't drop or alter the
# schema; the owner role (bootstrap, migrate) owns it.
_PRIVILEGED = ("SELECT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) AS privileged,"
               " (SELECT COUNT(*) FROM pg_tables WHERE tableowner = current_user) AS owned")

T = TypeVar("T")
_pool: Any = None  # aioodbc.Pool or psycopg_pool.ConnectionPool
_gate: asyncio.Semaphore | None = None  # PostgreSQL: one slot per pooled connection, set and cleared with _pool
_threads: ThreadPoolExecutor | None = None  # PostgreSQL: the pool's executor (_PG_THREADS), set and cleared with _pool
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


async def _settle(work: Awaitable[T], *, on_cancel: Callable[[], Any] | None = None,
                  undo: Callable[[T], Awaitable[Any]] | None = None) -> T:
    """Awaits `work` to its end even if the task is cancelled meanwhile, then re-raises the cancellation. A driver
    call cannot be stopped once its worker thread runs it, and touching the same connection from another thread
    before it returns can crash the driver (measured on pyodbc: an access violation from a cursor closed
    mid-statement). When the cancellation arrives, `on_cancel()` starts cutting the wait short (psycopg's thread-safe
    connection.cancel, in another worker thread, never awaited); when `work` succeeded anyway, `undo(result)` runs to
    its end before the cancellation goes on (a connection taken from the pool goes back). The event loop never
    blocks."""
    inner = asyncio.ensure_future(work)
    cancelled = False
    while not inner.done():
        try:
            await asyncio.shield(inner)
        except asyncio.CancelledError:
            if on_cancel is not None and not cancelled:
                on_cancel()
            cancelled = True
        except Exception:  # noqa: BLE001 -- inner finished with its own error: inner.result() below raises it
            break
    if cancelled:
        if not inner.cancelled() and inner.exception() is None and undo is not None:
            await _settle(undo(inner.result()))
        raise asyncio.CancelledError
    return inner.result()


def _thread(threads: ThreadPoolExecutor, call: Callable[..., T], *args: Any) -> asyncio.Future[T]:
    """call(*args) in one of the PostgreSQL pool's own worker threads (_PG_THREADS)."""
    return asyncio.get_running_loop().run_in_executor(threads, call, *args)


def _quietly(call: Callable[[], Any]) -> None:
    """call(), its failure only logged (_settle's on_cancel runs unawaited in a worker thread)."""
    try:
        call()
    except Exception:  # noqa: BLE001 -- a cancel that could not be sent: the statement just runs to its end
        logger.warning("could not cancel a running database statement", exc_info=True)


def _result(read: str, cur: Any, fetched: Any) -> Any:
    """A statement's result for `read` ("one", "all", "val" or "count": fetch_one, fetch_all, fetch_val, execute),
    from its cursor and what was fetched from it. A blank or repeated column name raises ValueError for one and all
    (_columns), whether or not a row came back."""
    if read == "count":
        return int(cur.rowcount)
    if read == "val":
        return _value(_values(fetched)[0]) if fetched else None
    names = _columns(cur.description)
    if read == "all":
        return [_row(names, r) for r in fetched]
    return _row(names, fetched) if fetched else None


def _run_sync(connection: Any, args: tuple[Any, ...], read: str) -> Any:
    """Runs one statement (_args) on its own cursor of a synchronous connection and returns its result (_result)."""
    cur = connection.cursor()
    try:
        cur.execute(*args)
        fetched = None if read == "count" else cur.fetchall() if read == "all" else cur.fetchone()
        return _result(read, cur, fetched)
    finally:
        cur.close()


def _call(threads: ThreadPoolExecutor | None, method: Callable[..., Any], *args: Any) -> Awaitable[Any]:
    """A connection method as an awaitable: psycopg's (synchronous) in one of the pool's `threads`, aioodbc's
    (`threads` None) as the coroutine it already is."""
    return _thread(threads, method, *args) if threads is not None else method(*args)


class Tx:
    """One transaction on a pooled connection (acquire()); `threads` is the PostgreSQL pool's executor, None for
    SQL Server."""

    def __init__(self, connection: Any, threads: ThreadPoolExecutor | None = None) -> None:
        self._conn, self._threads = connection, threads

    async def _run(self, sql: str, params: tuple[Any, ...], read: str) -> Any:
        """Runs `sql` on its own cursor and returns its result (_result). The call, the cursor's close included, runs
        to its end even if the task is cancelled (_settle), so acquire() never touches a connection that is still
        busy; on PostgreSQL a cancellation also cancels the statement on the server."""
        args = _args(sql, params)
        threads = self._threads
        if threads is not None:
            return await _settle(_thread(threads, _run_sync, self._conn, args, read),
                                 on_cancel=lambda: _thread(threads, _quietly, self._conn.cancel))

        async def call() -> Any:
            cur = await self._conn.cursor()
            try:
                await cur.execute(*args)
                fetched = None if read == "count" else await (cur.fetchall() if read == "all" else cur.fetchone())
                return _result(read, cur, fetched)
            finally:
                await cur.close()
        return await _settle(call())

    async def fetch_one(self, sql: str, *params: Any) -> dict[str, Any] | None:
        """The first row, or None."""
        return await self._run(sql, params, "one")

    async def fetch_all(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        """Every row."""
        return await self._run(sql, params, "all")

    async def fetch_val(self, sql: str, *params: Any) -> Any:
        """The first column of the first row, or None."""
        return await self._run(sql, params, "val")

    async def execute(self, sql: str, *params: Any) -> int:
        """Runs a statement; the number of rows it changed."""
        return await self._run(sql, params, "count")


async def _shared_pool() -> Any:
    """The pool, built on first use behind a double-checked lock (concurrent first callers would each build
    one and leak all but the last). connection_kwargs() and the PostgreSQL pool's opening run off the event loop:
    in Azure mode the first fetches a token over HTTP. A PostgreSQL pool opened for a task cancelled meanwhile is
    closed again (_settle's undo), and its executor shut down."""
    global _pool, _gate, _threads
    if _pool is None:
        async with _pool_lock:
            if _pool is None:
                if _postgres():
                    threads = ThreadPoolExecutor(_PG_THREADS, thread_name_prefix="db")
                    try:
                        _pool = await _settle(_thread(threads, _open_postgres_pool),
                                              undo=lambda opened: _thread(threads, opened.close, _CLOSE_SECONDS))
                    except BaseException:
                        threads.shutdown(wait=False)
                        raise
                    _gate, _threads = asyncio.Semaphore(_PG_POOL_MAX), threads
                else:
                    _pool = await aioodbc.create_pool(autocommit=False, after_created=_after_created,
                                                      **(await asyncio.to_thread(conn.connection_kwargs)))
    return _pool


def _open_postgres_pool() -> psycopg_pool.ConnectionPool[Any]:
    """The PostgreSQL pool, opened, once its role is known to be neither a superuser nor a table owner (E11):
    raises RuntimeError otherwise, so the agent refuses to boot. Synchronous: _shared_pool runs it in a pool thread."""
    opened: psycopg_pool.ConnectionPool[Any] = psycopg_pool.ConnectionPool(
        conn.pg_conninfo(), kwargs={"row_factory": dict_row}, max_size=_PG_POOL_MAX, open=False)
    try:
        opened.open(wait=True)
        with opened.connection() as connection:
            privileged, owned = _values(connection.execute(_PRIVILEGED).fetchone())
        if privileged or owned:
            raise RuntimeError(f"AIDW_DB_USER {conn.pg_names()[2]!r} is a superuser, bypasses row security or owns "
                               f"{owned} table(s): the agent connects as its own role (ratifyr_app), which the "
                               "owner role grants rows to (db_bootstrap)")
    except BaseException:
        opened.close()
        raise
    return opened


async def _after_created(connection: pyodbc.Connection) -> None:
    """aioodbc's hook on each new pooled connection: read GUIDs as uuid.UUID (_guid)."""
    connection.add_output_converter(pyodbc.SQL_GUID, _guid)


async def _discard(connection: Any, threads: ThreadPoolExecutor | None) -> None:
    """Closes a connection whose transaction did not end cleanly, so the pool drops it rather than hand an open
    transaction to the next caller (both drivers roll back on close). The close runs to its end even through a
    cancellation (_settle): a half-closed connection would go back to the pool."""
    try:
        await _settle(_call(threads, connection.close))
    except Exception:  # noqa: BLE001 -- the close failed; nothing more can be done for this connection
        logger.warning("could not close a database connection after a failed transaction", exc_info=True)


@contextlib.asynccontextmanager
async def _checkout() -> AsyncIterator[tuple[Any, ThreadPoolExecutor | None]]:
    """A pooled connection and the executor its calls run in (PostgreSQL; None for SQL Server), given back on exit (a
    closed one is dropped by either pool). On PostgreSQL a task first waits, as long as it takes, for one of _gate's
    slots (as aioodbc's acquire() waits, with no limit and no thread), so the pool's own getconn finds a connection
    at once: a busy pool is not an outage (no PoolTimeout), and no worker thread sits blocked in getconn while the
    threads that would free a connection wait for one. Both getconn and putconn run in pool threads to their end
    (_settle)."""
    pool = await _shared_pool()
    if not _postgres():
        async with pool.acquire() as connection:
            yield connection, None
        return
    gate, threads = _gate, _threads
    assert gate is not None and threads is not None, "_shared_pool sets both with a PostgreSQL pool"
    async with gate:
        connection = await _settle(_thread(threads, pool.getconn),
                                   undo=lambda taken: _thread(threads, pool.putconn, taken))
        try:
            yield connection, threads
        finally:
            await _settle(_thread(threads, pool.putconn, connection))


@contextlib.asynccontextmanager
async def acquire() -> AsyncIterator[Tx]:
    """One transaction: committed on a clean exit, rolled back on an exception, which is re-raised. When the
    commit or the rollback does not complete (it raised, or the task was cancelled), the connection is closed
    instead of going back to the pool."""
    async with _checkout() as (connection, threads):
        settled = False
        try:
            try:
                yield Tx(connection, threads)
            except Exception:
                await _settle(_call(threads, connection.rollback))
                settled = True
                raise
            await _settle(_call(threads, connection.commit))
            settled = True
        finally:
            if not settled:
                await _discard(connection, threads)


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
    connection dead and the pool never validates them, so the next caller opens a fresh one. Work already holding the
    old pool keeps it: a transaction on a checked-out connection runs to its end there (psycopg_pool's close leaves
    checked-out connections open; putconn closes them), and a task waiting on the old _gate gets the closed pool's
    PoolClosed, a connectivity error. So the old PostgreSQL executor is not shut down: each transaction holds the one
    its connection came with (_checkout), and its idle threads exit once nothing references it. The pool, _gate and
    _pool_lock belong to the event loop that used them (a contended asyncio lock binds to its loop), so the lock is
    replaced too: a process that runs several loops one after another (the tests) resets between them."""
    global _pool, _gate, _threads, _pool_lock
    async with _pool_lock:
        pool, threads, _pool, _gate, _threads = _pool, _threads, None, None, None
    _pool_lock = asyncio.Lock()
    if pool is None:
        return
    try:
        if threads is not None:
            await _thread(threads, pool.close, _CLOSE_SECONDS)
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

    def fetch_one(self, sql: str, *params: Any) -> dict[str, Any] | None:
        """The first row, or None."""
        return _run_sync(self._conn, _args(sql, params), "one")

    def fetch_all(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        """Every row."""
        return _run_sync(self._conn, _args(sql, params), "all")

    def fetch_val(self, sql: str, *params: Any) -> Any:
        """The first column of the first row, or None."""
        return _run_sync(self._conn, _args(sql, params), "val")

    def execute(self, sql: str, *params: Any) -> int:
        """Runs a statement; the number of rows it changed."""
        return _run_sync(self._conn, _args(sql, params), "count")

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
    sid = uuid.UUID(int=0xABCDEF)  # built at run time; its hex letters show the string comes back lowercase
    names = _columns([("Session_Id",), ("N",)])
    assert _row(names, (sid, 3)) == {"session_id": str(sid), "n": 3} and str(sid).endswith("-000000abcdef")
    assert _row(names, {"session_id": sid, "n": 3}) == _row(names, (sid, 3)), "dict_row rows read the same"
    assert _values({"n": 7})[0] == _values((7,))[0] == 7
    # SELECT COUNT(*) is '' on SQL Server and `count` on PostgreSQL; a repeated name would lose a value.
    assert refused(_columns, [("",)]) and refused(_columns, [("id",), ("ID",)])
    assert _guid(sid.bytes_le) == sid and _guid(None) is None
    # Connectivity: a lost or refused connection and a server going away; never a statement the server failed.
    from psycopg import errors as pg
    for lost in (psycopg.OperationalError("connection failed: Connection refused"), psycopg.InterfaceError("closed"),
                 psycopg_pool.PoolTimeout("couldn't get a connection"), pg.ConnectionFailure(), pg.AdminShutdown(),
                 pg.CannotConnectNow(), pyodbc.OperationalError("08S01", "link failure"), pyodbc.InterfaceError()):
        assert is_connectivity_error(lost), lost
    for failed in (pg.QueryCanceled(), pg.DeadlockDetected(), pg.SerializationFailure(), pg.LockNotAvailable(),
                   pg.UndefinedTable(), psycopg.Error("x"), pyodbc.ProgrammingError("42S02", "x"), ValueError()):
        assert not is_connectivity_error(failed), failed
    print("db.pool self-check: ok")


if __name__ == "__main__":
    _demo()
