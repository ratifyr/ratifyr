"""Durable LangGraph checkpointing: open human gates and in-flight thread state survive agent restarts (the
in-memory saver cost four spec redrafts in one working session, 2026-08-31: every restart abandoned the paused
interrupt). One saver serves the whole agent, its rows keyed by thread_id (== dbo.sessions.session_id).

PostgreSQL (AIDW_DB_ENGINE=postgres): langgraph-checkpoint-postgres's saver, on its own pool (autocommit,
prepare_threshold 0, dict rows, as it requires), never mixed with the app's transactional pool (E2).
- Its tables (checkpoints, checkpoint_blobs, checkpoint_writes, checkpoint_migrations) sit in schema public. The
  owner role creates and migrates them in `db_bootstrap --apply` (setup_postgres), never the agent; the agent's
  role gets their rows through the owner's default privileges.
- They carry no org column: a session's delete removes its thread (delete_thread_checkpoints, fail-soft), and
  main.py's maintenance prunes all but each thread's latest checkpoint (prune) and deletes the threads left with
  no session row (delete_orphans, E15).
- Fail loud: attach_checkpointer raises when the saver cannot reach its tables, and nothing falls back to the
  in-memory saver.
- The saver is the SYNC PostgresSaver behind an async adapter (_Saver): psycopg's async mode refuses Windows'
  Proactor event loop, which the agent's asyncio subprocesses need (db/pool.py moved the app pool for the same
  reason).

SQL Server (until SQLite goes): AsyncSqliteSaver on one file, agent/data/checkpoints.sqlite (AIDW_CHECKPOINT_DB;
in a container it must sit on a mounted volume). Fail-soft: a failed attach logs and leaves the in-memory saver,
with workflow_persistence hydration as the cross-restart fallback. Valid only while uvicorn runs one worker.

Engine-specific by nature: the driver import and the saver's SQL live here (scripts/check-db-portability.mjs). The
checkpoint cases in tests/test_db_contract.py pin the PostgreSQL behaviour.
"""

from __future__ import annotations

import contextlib
import logging
import os
from collections.abc import AsyncIterator, Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypeVar

import psycopg
from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import ChannelVersions, Checkpoint, CheckpointMetadata, CheckpointTuple
from langgraph.checkpoint.postgres import PostgresSaver
from psycopg.rows import DictRow, dict_row
from psycopg_pool import ConnectionPool

from .db import conn, pool

logger = logging.getLogger(__name__)

_DEFAULT_DB_PATH = Path(__file__).parents[1] / "data" / "checkpoints.sqlite"
# The saver's pooled connections, a fixed number; its executor has one thread for each, so a call never waits for a
# connection inside a thread, and calls beyond them queue on the executor, with no timeout.
_SAVER_CONNECTIONS = 4
# attach's first login, before the pool opens: a refused login fails with the server's own reason (a wrong
# password, no such database), not psycopg_pool's 30 s "pool initialization incomplete".
_LOGIN_TIMEOUT_SECONDS = 5
_CLOSE_SECONDS = 5  # close_checkpointer: how long psycopg_pool's close waits for its own workers

# All but each (thread, namespace)'s newest %s checkpoints, with their pending writes, and the blobs that only they
# reference; one statement, so one transaction on one snapshot. A run saving meanwhile is safe: what it commits after
# the snapshot is not seen, and its new checkpoint reads blobs that a kept checkpoint references, or new ones.
_PRUNE_KEEPING = """
WITH ranked AS (
    SELECT thread_id, checkpoint_ns, checkpoint_id, checkpoint -> 'channel_versions' AS versions,
           row_number() OVER (PARTITION BY thread_id, checkpoint_ns ORDER BY checkpoint_id DESC) AS n
    FROM checkpoints
), versions AS (
    SELECT r.thread_id, r.checkpoint_ns, v.key AS channel, v.value AS version, r.n > %s AS freed
    FROM ranked r CROSS JOIN LATERAL jsonb_each_text(r.versions) AS v
), deleted AS (
    DELETE FROM checkpoints c USING ranked r
    WHERE r.n > %s AND (c.thread_id, c.checkpoint_ns, c.checkpoint_id) = (r.thread_id, r.checkpoint_ns, r.checkpoint_id)
    RETURNING c.thread_id, c.checkpoint_ns, c.checkpoint_id
), writes AS (
    DELETE FROM checkpoint_writes w USING deleted d
    WHERE (w.thread_id, w.checkpoint_ns, w.checkpoint_id) = (d.thread_id, d.checkpoint_ns, d.checkpoint_id)
), blobs AS (
    DELETE FROM checkpoint_blobs b
    USING (SELECT thread_id, checkpoint_ns, channel, version FROM versions
           GROUP BY thread_id, checkpoint_ns, channel, version HAVING bool_and(freed)) g
    WHERE (b.thread_id, b.checkpoint_ns, b.channel, b.version) = (g.thread_id, g.checkpoint_ns, g.channel, g.version)
)
SELECT COUNT(*) AS deleted FROM deleted
"""
_THREADS = "SELECT DISTINCT thread_id FROM checkpoints"
# A uuid's text is lowercase; a thread id may not be (run_headless's --thread once kept the case it was given).
_ORPHANS = """
SELECT DISTINCT thread_id FROM checkpoints c
WHERE NOT EXISTS (SELECT 1 FROM dbo.sessions s WHERE s.session_id::text = lower(c.thread_id))
"""
_COUNT = "SELECT COUNT(*) AS n FROM checkpoints"
_MIGRATED = "SELECT MAX(v) AS v FROM checkpoint_migrations"

T = TypeVar("T")
_saver: Any | None = None  # the attached saver: _Saver on PostgreSQL, AsyncSqliteSaver on SQL Server
_conn: Any | None = None  # SQL Server: the aiosqlite connection under AsyncSqliteSaver


class _Blob:
    """A str channel value with a NUL in it, which the checkpoint's jsonb refuses inline: wrapped, upstream's put
    sends it to checkpoint_blobs like any non-primitive, and _Saver._dump_blobs stores the str itself there."""

    __slots__ = ("value",)

    def __init__(self, value: str) -> None:
        self.value = value


class _Saver(PostgresSaver):
    """The sync PostgresSaver with the async methods LangGraph calls (aget_tuple, alist, aput, aput_writes) and the
    ones this module calls (adelete_thread, aprune). Each runs its sync twin in the saver's own executor (`threads`,
    never asyncio's default one, which db/pool.py saw deadlock when blocked statements filled it), to its end even
    when the caller is cancelled (pool._settle): the call returns its pooled connection itself, idle, and the
    cancellation goes on after it. No lock: each call takes its own pooled connection, as AsyncPostgresSaver does on a
    pool, where the sync saver's lock would serialise every call.

    NUL: upstream keeps str, int, float, bool and None channel values inline in the checkpoint's jsonb, which refuses
    \\u0000, and command, test and model output can carry one. put sends such a str to checkpoint_blobs instead, as
    the serde's bytes, and get loads it back exactly (a blob at the checkpoint's channel version wins over inline).
    Metadata needs nothing: upstream strips NUL from its top-level strings and from the config's it copies there."""

    def __init__(self, connections: ConnectionPool[psycopg.Connection[DictRow]], threads: ThreadPoolExecutor) -> None:
        super().__init__(connections)
        self.lock = contextlib.nullcontext()  # type: ignore[assignment]  # a duck-typed lock that never waits
        self.connections, self.threads = connections, threads

    def put(self, config: RunnableConfig, checkpoint: Checkpoint, metadata: CheckpointMetadata,
            new_versions: ChannelVersions) -> RunnableConfig:
        """Upstream's put, a str with a NUL in it wrapped (_Blob) so that it goes to checkpoint_blobs."""
        values = checkpoint["channel_values"]
        if nul := {k: _Blob(v) for k, v in values.items() if isinstance(v, str) and "\x00" in v}:
            checkpoint = checkpoint.copy()
            checkpoint["channel_values"] = {**values, **nul}
        return super().put(config, checkpoint, metadata, new_versions)

    def _dump_blobs(self, thread_id: str, checkpoint_ns: str, values: dict[str, Any],
                    versions: ChannelVersions) -> list[tuple[str, str, str, str, str, bytes | None]]:
        """Upstream's, a _Blob unwrapped: the blob is the str itself."""
        return super()._dump_blobs(thread_id, checkpoint_ns,
                                   {k: v.value if isinstance(v, _Blob) else v for k, v in values.items()}, versions)

    async def sync(self, call: Callable[[], T]) -> T:
        """call() in the saver's executor, settled."""
        return await pool._settle(pool._thread(self.threads, call))

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        return await self.sync(lambda: self.get_tuple(config))

    async def alist(self, config: RunnableConfig | None, *, filter: dict[str, Any] | None = None,
                    before: RunnableConfig | None = None, limit: int | None = None) -> AsyncIterator[CheckpointTuple]:
        """The rows are read in the worker thread, then yielded."""
        for item in await self.sync(lambda: list(self.list(config, filter=filter, before=before, limit=limit))):
            yield item

    async def aput(self, config: RunnableConfig, checkpoint: Checkpoint, metadata: CheckpointMetadata,
                   new_versions: ChannelVersions) -> RunnableConfig:
        return await self.sync(lambda: self.put(config, checkpoint, metadata, new_versions))

    async def aput_writes(self, config: RunnableConfig, writes: Sequence[tuple[str, Any]], task_id: str,
                          task_path: str = "") -> None:
        await self.sync(lambda: self.put_writes(config, writes, task_id, task_path))

    async def adelete_thread(self, thread_id: str) -> None:
        await self.sync(lambda: self.delete_thread(thread_id))

    async def aprune(self, thread_ids: Sequence[str], *, strategy: str = "keep_latest") -> None:
        await self.sync(lambda: self.prune(thread_ids, strategy=strategy))

    def fetch_all(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        """Every row of one statement on a pooled connection (sync: run it through `sync`)."""
        with self.connections.connection() as connection:
            return connection.execute(sql, params).fetchall()


def db_path() -> Path:
    """SQL Server: the SQLite checkpoint database path, AIDW_CHECKPOINT_DB if set, else the default under agent/data."""
    return Path(os.environ.get("AIDW_CHECKPOINT_DB") or _DEFAULT_DB_PATH)


def _open_saver(threads: ThreadPoolExecutor) -> _Saver:
    """The saver on its opened pool, once a login works and its tables are at the saver's own migration
    (db_bootstrap --apply sets them up); raises otherwise, the pool closed. Sync: runs in `threads`."""
    pool.probe(_LOGIN_TIMEOUT_SECONDS)
    connections: ConnectionPool[psycopg.Connection[DictRow]] = ConnectionPool(
        conn.pg_conninfo(), min_size=_SAVER_CONNECTIONS, open=False, check=ConnectionPool.check_connection,
        kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row})
    try:
        connections.open(wait=True)
        saver = _Saver(connections, threads)
        needed = len(saver.MIGRATIONS) - 1
        try:
            migrated = saver.fetch_all(_MIGRATED)[0]["v"]
        except psycopg.errors.UndefinedTable as exc:
            raise RuntimeError("the checkpoint tables are missing: run `python -m src.db_bootstrap --apply`") from exc
        if migrated is None or migrated < needed:
            raise RuntimeError(f"the checkpoint tables are at migration {migrated}, the saver needs {needed}: "
                               "run `python -m src.db_bootstrap --apply`")
        if migrated > needed:
            raise RuntimeError(f"the checkpoint tables are at migration {migrated}, set up by a newer saver than this "
                               f"one ({needed}): deploy that version again, or restore the database")
    except BaseException:
        connections.close()
        raise
    return saver


async def attach_checkpointer(graph: Any) -> None:
    """Attaches the durable saver to the compiled graph in place of the in-memory one it booted with; a second call
    attaches the same saver. Called before the graph runs (main.py's _await_database, run_headless): the installed
    Pregel reads `self.checkpointer` at run time on every invoke.

    PostgreSQL: raises when the database refuses the login or its saver tables are missing or behind, and leaves the
    graph's saver as it was. SQL Server: SQLite, fail-soft (see the module docstring)."""
    global _saver
    if _saver is None:
        if conn.engine() != "postgres":
            await _attach_sqlite()
        else:
            threads = ThreadPoolExecutor(_SAVER_CONNECTIONS, thread_name_prefix="checkpoint")
            try:
                saver = await pool._settle(pool._thread(threads, _open_saver, threads),
                                           undo=lambda opened: pool._thread(threads, opened.connections.close))
            except BaseException:
                threads.shutdown(wait=False)
                raise
            _saver = saver
            logger.info("durable checkpointer attached: PostgresSaver")
    if _saver is not None:
        graph.checkpointer = _saver


async def _attach_sqlite() -> None:
    """SQL Server: AsyncSqliteSaver on db_path(); any failure logs loudly and leaves the in-memory saver."""
    global _saver, _conn
    try:
        import aiosqlite
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

        path = db_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        _conn = await aiosqlite.connect(path)
        saver = AsyncSqliteSaver(_conn)
        await saver.setup()
        _saver = saver
        logger.info("durable checkpointer attached: AsyncSqliteSaver at %s", path)
    except Exception:  # noqa: BLE001 - SQLite never blocks boot on checkpoint durability
        logger.warning("durable checkpointer attach FAILED -- continuing on the in-memory saver "
                       "(gates will not survive a restart)", exc_info=True)


async def close_checkpointer() -> None:
    """Shutdown counterpart of attach_checkpointer: closes the saver's pool (and its executor) or the aiosqlite
    connection. Never raises."""
    global _saver, _conn
    saver, _saver = _saver, None
    try:
        if isinstance(saver, _Saver):
            try:
                await pool._thread(saver.threads, saver.connections.close, _CLOSE_SECONDS)
            finally:
                saver.threads.shutdown(wait=False)
        elif _conn is not None:
            await _conn.close()
    except Exception:  # noqa: BLE001 - shutdown must not raise
        logger.warning("closing the checkpointer failed", exc_info=True)
    _conn = None


async def delete_thread_checkpoints(thread_id: str) -> None:
    """Best-effort removal of one thread's checkpoints, from the session delete path. Fail-soft, like the rest of that
    delete: on PostgreSQL delete_orphans catches what it leaves."""
    if _saver is None:
        return
    try:
        await _saver.adelete_thread(thread_id)
        logger.info("checkpoints deleted for thread_id=%s", thread_id)
    except Exception:  # noqa: BLE001 - teardown steps are fail-soft, like the rest of delete
        logger.warning("deleting checkpoints failed for thread_id=%s", thread_id, exc_info=True)


def _postgres_saver() -> _Saver:
    """The attached PostgreSQL saver; RuntimeError when there is none (SQL Server, or not attached yet)."""
    if not isinstance(_saver, _Saver):
        raise RuntimeError("no PostgreSQL checkpointer is attached")
    return _saver


async def prune(keep: int) -> int:
    """Deletes all but each thread's newest `keep` checkpoints (per namespace) and returns how many went. The kept
    ones keep their pending writes (an open gate's interrupt, E4) and the blobs they reference. keep 1, the default
    (nothing reads history), is the saver's own aprune("keep_latest"), which also drops finished subgraph calls; its
    count is the table's shrinkage, so checkpoints saved meanwhile lower it. More than 1 is _PRUNE_KEEPING. Neither
    rebuilds a DeltaChannel (the saver's refuses one), which the graph does not use."""
    if keep < 1:
        raise ValueError(f"keep must be 1 or more, got {keep}")
    saver = _postgres_saver()
    if keep > 1:
        return int((await saver.sync(lambda: saver.fetch_all(_PRUNE_KEEPING, keep, keep)))[0]["deleted"])
    before = (await saver.sync(lambda: saver.fetch_all(_COUNT)))[0]["n"]
    await saver.aprune([row["thread_id"] for row in await saver.sync(lambda: saver.fetch_all(_THREADS))])
    return max(0, before - (await saver.sync(lambda: saver.fetch_all(_COUNT)))[0]["n"])


async def delete_orphans() -> int:
    """Deletes the checkpoints of every thread with no dbo.sessions row (E15): a session delete whose fail-soft
    checkpoint delete failed leaves one. Returns how many threads went. A session's row exists before its graph first
    runs (provision, run_headless), so a live thread is never one."""
    saver = _postgres_saver()
    orphans = [row["thread_id"] for row in await saver.sync(lambda: saver.fetch_all(_ORPHANS))]
    for thread_id in orphans:
        await saver.adelete_thread(thread_id)
    return len(orphans)


def setup_postgres() -> None:
    """Creates or migrates the saver's tables, as the owner role (db_bootstrap --apply). Autocommit: its migrations
    create indexes CONCURRENTLY, which no transaction may hold."""
    with psycopg.connect(conn.pg_conninfo(as_owner=True), autocommit=True, row_factory=dict_row) as connection:
        PostgresSaver(connection).setup()
