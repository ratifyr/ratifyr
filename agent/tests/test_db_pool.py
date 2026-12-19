"""The common layer (src/db/pool.py, src/db/dialect.py) on a live database: transactions, row normalization,
the dialect's statements, sync transactions, session locks and the probe.

THROWAWAY database only (ci.yml's `db` job): `AIDW_DB_TESTS=1 uv run pytest -m db tests/test_db_pool.py`. The
module creates dbo.pool_test (dropping any left by an aborted run) and drops it afterwards.
"""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from multiprocessing.connection import Connection
from typing import Any, Awaitable, Callable, Iterator

import pytest
from psycopg.sql import SQL, Identifier, Literal

from src.db import conn, dialect, pool

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(os.environ.get("AIDW_DB_TESTS") != "1", reason="needs a live database (AIDW_DB_TESTS=1)"),
]

LOCK_WAIT = 0.6  # seconds a refused hold_lock waits before it answers None
CANCEL_AFTER = 0.2  # seconds into the body (or into its one-second statement) the task is cancelled
LEFTOVER_WAIT = 5  # a read that waits longer is blocked by a transaction left open
# _other_process_gets_exclusive's worker is spawned (a fresh interpreter, which imports this module), never forked: a
# fork would copy this process's open pool and its threads.
SPAWN = multiprocessing.get_context("spawn")


def _run(case: Callable[[], Awaitable[Any]]) -> Any:
    """Runs an async case on its own loop, then drops the pool (it is bound to that loop)."""
    async def main() -> Any:
        try:
            return await case()
        finally:
            await pool.reset()
    return asyncio.run(main())


@pytest.fixture(scope="module")
def table() -> Iterator[str]:
    """A fresh dbo.pool_test (k, v, id identity, updated_at) for the module, dropped afterwards. The tests
    spell its name in their SQL: literal statements, no string-built SQL."""
    with pool.sync_tx(as_owner=True) as tx:
        tx.execute("DROP TABLE IF EXISTS dbo.pool_test")
        tx.execute("CREATE TABLE dbo.pool_test (k VARCHAR(64) NOT NULL PRIMARY KEY, v VARCHAR(64) NULL, "
                   "id INT GENERATED ALWAYS AS IDENTITY NOT NULL, updated_at TIMESTAMP NULL)")
    yield "dbo.pool_test"
    with pool.sync_tx(as_owner=True) as tx:
        tx.execute("DROP TABLE dbo.pool_test")


def test_acquire_commits_a_clean_block_and_rolls_back_a_failed_one(table: str) -> None:
    """Both writes of a clean block land; a block that raises leaves nothing, and its error comes out."""
    async def case() -> None:
        async with pool.acquire() as tx:
            await tx.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "c1", "a")
            await tx.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "c2", "b")
        with pytest.raises(RuntimeError, match="boom"):
            async with pool.acquire() as tx:
                await tx.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "r1", "a")
                raise RuntimeError("boom")
        keys = await pool.fetch_all("SELECT k FROM dbo.pool_test WHERE k IN (%s, %s, %s) ORDER BY k", "c1", "c2", "r1")
        assert keys == [{"k": "c1"}, {"k": "c2"}]
    _run(case)


def test_fetch_normalizes_rows_and_execute_counts_rows(table: str) -> None:
    """Lowercase keys and lowercase UUID strings from every fetch; None for no row; execute's rowcount."""
    sid = uuid.uuid4()
    cast = "CAST(%s AS UUID)"
    async def case() -> None:
        row = await pool.fetch_one(f"SELECT %s AS Mixed_Name, {cast} AS Session_Id", "x", str(sid).upper())
        assert row == {"mixed_name": "x", "session_id": str(sid)}
        assert await pool.fetch_val(f"SELECT {cast}", str(sid).upper()) == str(sid)
        assert await pool.fetch_all(f"SELECT {cast} AS ID", str(sid)) == [{"id": str(sid)}]
        assert await pool.fetch_one("SELECT k FROM dbo.pool_test WHERE k = %s", "none") is None
        assert await pool.fetch_val("SELECT k FROM dbo.pool_test WHERE k = %s", "none") is None
        assert await pool.fetch_all("SELECT k FROM dbo.pool_test WHERE k = %s", "none") == []
        await pool.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "n1", "old")
        await pool.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "n2", "old")
        assert await pool.execute("UPDATE dbo.pool_test SET v = %s WHERE k IN (%s, %s)", "new", "n1", "n2") == 2
        assert await pool.execute("UPDATE dbo.pool_test SET v = %s WHERE k = %s", "new", "none") == 0
    _run(case)


def test_fetch_refuses_unaliased_or_repeated_columns(table: str) -> None:
    """A repeated name (two unaliased COUNT(*)s are both `count`) is refused by fetch_one/fetch_all; fetch_val still
    reads a single unaliased value."""
    refused = ["SELECT k, K FROM dbo.pool_test", "SELECT COUNT(*), COUNT(k) FROM dbo.pool_test"]

    async def case() -> None:
        for sql in refused:
            with pytest.raises(ValueError, match="alias"):
                await pool.fetch_one(sql)
            with pytest.raises(ValueError, match="alias"):
                await pool.fetch_all(sql)
        assert isinstance(await pool.fetch_val("SELECT COUNT(*) FROM dbo.pool_test"), int)
        assert await pool.fetch_one("SELECT COUNT(*) AS n FROM dbo.pool_test WHERE k = %s", "none") == {"n": 0}
    _run(case)


async def _leftover_rows(table: str, key: str) -> int:
    """Rows under `key` as a new transaction sees them; a transaction left open on a pooled connection either shows
    its own row or blocks this read past LEFTOVER_WAIT."""
    return await asyncio.wait_for(pool.fetch_val("SELECT COUNT(*) FROM dbo.pool_test WHERE k = %s", key), LEFTOVER_WAIT)


def test_acquire_closes_the_connection_when_commit_fails(table: str) -> None:
    """A commit that raises leaves the connection closed and out of the pool, and its write is gone."""
    async def case() -> None:
        def lost_commit() -> None:  # raises when called, in the pool's worker thread
            raise RuntimeError("commit lost")
        with pytest.raises(RuntimeError, match="commit lost"):
            async with pool.acquire() as tx:
                await tx.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "cf1", "a")
                connection = tx._conn
                connection.commit = lost_commit
        shared = await pool._shared_pool()
        held = list(shared._pool)  # its idle connections
        assert connection.closed and connection not in held
        assert await _leftover_rows(table, "cf1") == 0
    _run(case)


@pytest.mark.parametrize("during", ["await", "statement"])
def test_acquire_closes_the_connection_when_cancelled(table: str, during: str) -> None:
    """A task cancelled inside its block (between statements, or while one runs) leaves the connection closed, and
    the next transaction sees no row and no lock from it."""
    key, slow = f"cx-{during}", "SELECT pg_sleep(1)"
    async def case() -> None:
        held: list[Any] = []
        async def body() -> None:
            async with pool.acquire() as tx:
                await tx.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", key, "a")
                held.append(tx._conn)
                if during == "await":
                    await asyncio.sleep(LEFTOVER_WAIT * 6)
                else:
                    await tx.execute(slow)
        task = asyncio.create_task(body())
        while not held:
            await asyncio.sleep(0.01)
        await asyncio.sleep(CANCEL_AFTER)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert held[0].closed
        assert await _leftover_rows(table, key) == 0
        await pool.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", key, "b")
        assert await _leftover_rows(table, key) == 1
    _run(case)

def test_dialect_statements_run(table: str) -> None:
    """upsert inserts then updates (stamping updated_at both times) and leaves its insert_only columns alone on a
    match, insert_if_absent keeps the first row, and insert_returning returns the new identity."""
    async def case() -> None:
        upsert = dialect.upsert(table, ["k"], ["v"], set_now=["updated_at"])
        await pool.execute(upsert, "u1", "first")
        first = await pool.fetch_one("SELECT v, updated_at FROM dbo.pool_test WHERE k = %s", "u1")
        await pool.execute(upsert, "u1", "second")
        second = await pool.fetch_one("SELECT v, updated_at FROM dbo.pool_test WHERE k = %s", "u1")
        assert first and second and first["v"] == "first" and second["v"] == "second"
        assert isinstance(first["updated_at"], datetime) and second["updated_at"] >= first["updated_at"]
        # A key column in set_cols is rewritten on a match; an insert_only column keeps the inserted value.
        keep_v = dialect.upsert(table, ["k"], ["k"], set_now=["updated_at"], insert_only=["v"])
        await pool.execute(keep_v, "o1", "first")
        await pool.execute(keep_v, "o1", "second")
        assert await pool.fetch_val("SELECT v FROM dbo.pool_test WHERE k = %s", "o1") == "first"
        absent = dialect.insert_if_absent(table, ["k", "v"], ["k"])
        await pool.execute(absent, "i1", "first")
        await pool.execute(absent, "i1", "second")
        assert await pool.fetch_val("SELECT v FROM dbo.pool_test WHERE k = %s", "i1") == "first"
        new_id = await pool.fetch_val(dialect.insert_returning(table, ["k", "v"], "id"), "ret1", "x")
        assert new_id == await pool.fetch_val("SELECT id FROM dbo.pool_test WHERE k = %s", "ret1")
    _run(case)


def test_pool_runs_on_the_default_event_loop() -> None:
    """A round trip through the pool on asyncio.run's default loop. On Windows that is a ProactorEventLoop (the agent's
    asyncio subprocesses need it), which psycopg's async mode refuses; the PostgreSQL backend runs psycopg's sync
    driver in worker threads, so it works there too."""
    async def case() -> tuple[Any, str]:
        value = await asyncio.wait_for(pool.fetch_val("SELECT %s AS v", "round trip"), 20)
        return value, type(asyncio.get_running_loop()).__name__
    value, loop = _run(case)
    assert value == "round trip"
    if sys.platform == "win32":
        assert loop == "ProactorEventLoop", loop


def test_a_busy_pool_waits_for_a_connection() -> None:
    """Four times as many concurrent transactions as the pool has connections all finish: the extra ones wait for a
    free connection (no PoolTimeout, nothing counted as an outage), and no worker thread blocks waiting for one, so
    the threads that commit and give connections back always run."""
    async def hold() -> int:
        async with pool.acquire() as tx:
            value = await tx.fetch_val("SELECT 1")
            await asyncio.sleep(0.2)
            return int(value)

    async def case() -> list[int]:
        return await asyncio.wait_for(asyncio.gather(*(hold() for _ in range(4 * pool._PG_POOL_MAX))), 20)
    assert _run(case) == [1] * 4 * pool._PG_POOL_MAX


@pytest.mark.timeout(60)  # a deadlock never ends: wait_for's cancellation waits on the stuck threads too
def test_row_lock_waits_never_starve_the_lock_holders_commit(table: str) -> None:
    """As many transactions as the pool has connections update one row on a warm pool (every connection open), with
    asyncio's default executor at 8 threads, as on a 4-vCPU host. The ones waiting for the row lock each hold a worker
    thread; the lock holder's commit and putconn still find one (the pool's own executor), so all of them finish."""

    async def hold() -> None:
        async with pool.acquire() as tx:
            await tx.fetch_val("SELECT 1")
            await asyncio.sleep(0.3)

    async def write(value: str) -> None:
        async with pool.acquire() as tx:
            await tx.execute("UPDATE dbo.pool_test SET v = %s WHERE k = %s", value, "rowlock")
            await asyncio.sleep(0.05)  # the row lock stays held while the others queue on it

    async def case() -> Any:
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(8))
        await pool.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "rowlock", "start")
        await asyncio.gather(*(hold() for _ in range(pool._PG_POOL_MAX)))  # warm: the pool opens every connection
        await asyncio.wait_for(asyncio.gather(*(write(str(i)) for i in range(pool._PG_POOL_MAX))), 20)
        return await pool.fetch_val("SELECT v FROM dbo.pool_test WHERE k = %s", "rowlock")
    assert _run(case) in {str(i) for i in range(pool._PG_POOL_MAX)}


@pytest.mark.timeout(60)  # a transaction left open keeps its lock, and the table's teardown waits on it
def test_reset_lets_the_transactions_in_flight_finish(table: str) -> None:
    """reset() mid-flight (main.py's 503 handler, after one connection was lost): every transaction holding a pooled
    connection, paused between two statements, still finishes on it and commits, and its connection is closed when
    given back to the closed pool; the transactions waiting for a connection (_gate) fail with a pool.Error (the
    closed pool's PoolClosed). None is left open on the server."""
    in_flight, waiting = pool._PG_POOL_MAX, 3

    async def case() -> tuple[list[Any], list[Any]]:
        resume = asyncio.Event()
        held: list[Any] = []

        async def body(i: int) -> Any:
            async with pool.acquire() as tx:
                await tx.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", f"rs{i}", "a")
                held.append(tx._conn)
                await resume.wait()
                return await tx.fetch_val("SELECT COUNT(*) FROM dbo.pool_test WHERE k = %s", f"rs{i}")

        tasks = [asyncio.create_task(body(i)) for i in range(in_flight + waiting)]
        while len(held) < in_flight:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)  # the other `waiting` tasks are queued on _gate
        await pool.reset()
        resume.set()
        return list(await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 20)), held

    results, held = _run(case)
    assert not [r for r in results if not (r == 1 or isinstance(r, pool.Error))], results
    assert results.count(1) == in_flight, results
    assert all(pool.is_connectivity_error(r) for r in results if r != 1), results
    assert len(held) == in_flight and all(connection.closed for connection in held)
    open_states = ("SELECT COUNT(*) AS n FROM pg_stat_activity WHERE usename = current_user AND pid <> pg_backend_pid()"
                   " AND state IN ('idle in transaction', 'idle in transaction (aborted)')")
    deadline = time.monotonic() + LEFTOVER_WAIT  # a closed connection's backend exits a moment later
    while True:
        with pool.sync_tx() as tx:
            left_open, committed = tx.fetch_val(open_states), tx.fetch_val(
                "SELECT COUNT(*) FROM dbo.pool_test WHERE k = ANY(%s)", [f"rs{i}" for i in range(in_flight)])
        if left_open == 0 or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    assert (left_open, committed) == (0, in_flight)


def test_sync_tx_commits_and_rolls_back(table: str) -> None:
    """A clean sync block commits; one that raises leaves nothing."""
    with pool.sync_tx() as tx:
        assert tx.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "s1", "a") == 1
    with pytest.raises(RuntimeError), pool.sync_tx() as tx:
        tx.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", "s2", "a")
        raise RuntimeError("boom")
    with pool.sync_tx() as tx:
        assert tx.fetch_all("SELECT k, v FROM dbo.pool_test WHERE k IN (%s, %s)", "s1", "s2") == [{"k": "s1", "v": "a"}]
        assert tx.fetch_one("SELECT v FROM dbo.pool_test WHERE k = %s", "s1") == {"v": "a"}
        assert tx.fetch_val("SELECT v FROM dbo.pool_test WHERE k = %s", "s2") is None


def _try_exclusive(name: str, channel: Connection) -> None:
    """A worker process: tries the exclusive lock `name` once, sends whether it got it, then lets it go."""
    lock = pool.hold_lock(name, shared=False, wait_seconds=0)
    channel.send(lock is not None)
    if lock is not None:
        lock.release()


def _other_process_gets_exclusive(name: str) -> bool:
    """Whether a separate process (its own sessions) is granted the exclusive lock right now. Only the worker holds
    its end of the channel, so a worker that dies ends recv() with EOFError instead of a wait forever."""
    mine, theirs = SPAWN.Pipe()
    worker = SPAWN.Process(target=_try_exclusive, args=(name, theirs))
    worker.start()
    theirs.close()
    try:
        return mine.recv()
    finally:
        worker.join()


def test_hold_lock_shared_exclusive_and_timeout() -> None:
    """Shared holders coexist; an exclusive try waits wait_seconds and answers None; release() frees the lock for
    another process."""
    name = f"pool-test-{uuid.uuid4().hex[:12]}"
    a = pool.hold_lock(name, shared=True, wait_seconds=0)
    b = pool.hold_lock(name, shared=True, wait_seconds=0)
    assert a and b and a.alive() and b.alive()
    started = time.monotonic()
    assert pool.hold_lock(name, shared=False, wait_seconds=LOCK_WAIT) is None
    assert time.monotonic() - started >= LOCK_WAIT
    a.release()
    assert not a.alive() and not _other_process_gets_exclusive(name), "one shared holder is left"
    b.release()
    assert _other_process_gets_exclusive(name)
    x = pool.hold_lock(name, shared=False, wait_seconds=0)
    assert x and x.alive()
    assert pool.hold_lock(name, shared=True, wait_seconds=0) is None
    x.release()
    assert _other_process_gets_exclusive(name)


def test_probe_connects_and_raises_when_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    """probe() returns on a reachable database and raises within its timeout on an unreachable one."""
    pool.probe(5)
    monkeypatch.setenv("AIDW_DB_HOST", "127.0.0.1")
    monkeypatch.setenv("AIDW_DB_PORT", "1")
    with pytest.raises(Exception):  # noqa: B017 -- the driver's own connection error
        pool.probe(2)


def test_driver_errors_are_the_engines_own(monkeypatch: pytest.MonkeyPatch) -> None:
    """main.py's 503 handler catches pool.Error, the driver's own class, and asks pool.is_connectivity_error of it:
    a failed statement is a pool.Error and no connectivity error, an unreachable server both."""
    assert pool.Error.__module__ == "psycopg"
    with pytest.raises(pool.Error) as failed:
        _run(lambda: pool.fetch_val("SELECT n FROM dbo.no_such_table"))
    assert not pool.is_connectivity_error(failed.value)
    monkeypatch.setenv("AIDW_DB_HOST", "127.0.0.1")
    monkeypatch.setenv("AIDW_DB_PORT", "1")
    with pytest.raises(pool.Error) as unreachable:
        pool.probe(2)
    assert pool.is_connectivity_error(unreachable.value)


def test_a_cancelled_or_deadlocked_statement_is_no_connectivity_error(table: str) -> None:
    """psycopg's OperationalError also covers a statement the server cancelled (statement_timeout) and a deadlock: the
    server answered, so neither is a connectivity error (no 503, no pool reset), unlike a refused connection
    (test_driver_errors_are_the_engines_own)."""

    async def timed_out() -> None:
        async with pool.acquire() as tx:
            await tx.execute("SET LOCAL statement_timeout = 100")
            await tx.execute("SELECT pg_sleep(2)")

    async def crossed(first: str, second: str, mine: asyncio.Event, other: asyncio.Event) -> None:
        async with pool.acquire() as tx:
            await tx.execute("UPDATE dbo.pool_test SET v = %s WHERE k = %s", "x", first)
            mine.set()
            await other.wait()
            await tx.execute("UPDATE dbo.pool_test SET v = %s WHERE k = %s", "x", second)

    async def case() -> list[Any]:
        with pytest.raises(pool.Error) as cancelled:
            await timed_out()
        for key in ("dl1", "dl2"):
            await pool.execute("INSERT INTO dbo.pool_test (k, v) VALUES (%s, %s)", key, "a")
        one, two = asyncio.Event(), asyncio.Event()
        results = await asyncio.wait_for(asyncio.gather(crossed("dl1", "dl2", one, two), crossed("dl2", "dl1", two, one),
                                                        return_exceptions=True), 20)
        return [cancelled.value, *(r for r in results if r is not None)]
    errors = _run(case)
    assert [type(e).__name__ for e in errors] == ["QueryCanceled", "DeadlockDetected"], errors
    assert [e.sqlstate for e in errors] == ["57014", "40P01"]
    assert not any(pool.is_connectivity_error(e) for e in errors)


@pytest.mark.parametrize("as_role", ["owner", "superuser"])
def test_app_role_cannot_own(monkeypatch: pytest.MonkeyPatch, as_role: str) -> None:
    """E11: the agent refuses to boot (the boot probe and pool creation raise RoleRefused) as a role that owns the
    tables or is a superuser, so a SQL injection through the agent cannot change the schema."""
    user, password = {"owner": (os.environ.get("AIDW_DB_OWNER_USER") or "ratifyr_owner", "AIDW_DB_OWNER_PASSWORD"),
                      "superuser": ("postgres", "POSTGRES_PASSWORD")}[as_role]
    monkeypatch.setenv("AIDW_DB_USER", user)
    monkeypatch.setenv("AIDW_DB_PASSWORD", os.environ[password])
    with pytest.raises(pool.RoleRefused, match="the agent connects as its own role"):
        pool.probe(5)
    with pytest.raises(pool.RoleRefused, match="the agent connects as its own role"):
        _run(lambda: pool.fetch_val("SELECT 1"))


@pytest.mark.parametrize("inherit", ["INHERIT", "NOINHERIT"])
def test_app_role_cannot_be_a_member_of_the_owner(monkeypatch: pytest.MonkeyPatch, inherit: str) -> None:
    """E11: a role in the owner role holds the owner's rights (INHERIT) or can SET ROLE to it (NOINHERIT), so the
    boot probe and the pool refuse it as they refuse the owner itself."""
    owner = os.environ.get("AIDW_DB_OWNER_USER") or "ratifyr_owner"
    member, secret = f"ratifyr_member_{uuid.uuid4().hex[:12]}", uuid.uuid4().hex
    create = SQL("CREATE ROLE {} LOGIN {} PASSWORD {} IN ROLE {}").format(
        Identifier(member), SQL(inherit), Literal(secret), Identifier(owner))
    with conn.connect_postgres_superuser(timeout=5) as admin:
        admin.execute(create)
    try:
        monkeypatch.setenv("AIDW_DB_USER", member)
        monkeypatch.setenv("AIDW_DB_PASSWORD", secret)
        with pytest.raises(pool.RoleRefused, match="member of the owner"):
            pool.probe(5)
        with pytest.raises(pool.RoleRefused, match="member of the owner"):
            _run(lambda: pool.fetch_val("SELECT 1"))
    finally:
        with conn.connect_postgres_superuser(timeout=5) as admin:
            admin.execute(SQL("DROP ROLE {}").format(Identifier(member)))
