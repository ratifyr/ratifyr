"""The one-time move from SQL Server to PostgreSQL (src/move_from_sqlserver.py; spec 5.8, E4, E10) on live databases.

SQL Server left the agent with this tree, so the source is seeded by the LAST SQL SERVER RELEASE's code (LEGACY_SHA)
and moved and read back by this tree's. ci.yml's `move` job, against a throwaway SQL Server and a throwaway PostgreSQL
18, with both engines' connection variables set (AIDW_SQL_* with MSSQL_SA_PASSWORD, and AIDW_DB_* with
POSTGRES_PASSWORD):

1. This file as a script, on the legacy tree (its `src` first on the path, its venv with the `move` extra):
   `cd <legacy>/agent && AIDW_DB_ENGINE=mssql PYTHONPATH=. uv run python -P <this>/agent/tests/test_move.py seed.json`.
   That release's db_bootstrap creates a scratch SQL Server database at the last SQL Server migration; its store APIs
   seed one row in every table and read each one back (_read); the JSON holds the database's name, the seeded
   names, those reads (_canon) and every table's row count.
2. `AIDW_DB_TESTS=1 AIDW_MOVE_SEED=seed.json uv run pytest -m db tests/test_move.py` on this tree: it moves that
   source into a scratch PostgreSQL database at the baseline (this tree's db_bootstrap) and reads the same rows back
   through this tree's store APIs, which must equal the legacy reads. Both scratch databases are dropped at the end.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import enum
import json
import os
import sys
import uuid
from collections.abc import Callable, Iterator
from datetime import date
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from psycopg import sql
from pydantic import BaseModel

# The same modules and store APIs on both trees: the legacy release's in script mode, this tree's under pytest.
from src import (
    access_matrix, code_health_cache, config_secrets, db_bootstrap, health_report_store, metrics_report_store,
    move_from_sqlserver, org_settings, repo_auth_settings, repo_design_settings, repo_scan_policy, repo_test_config,
    repo_test_users, run_event_store, runtime_settings, seats, secret_store, session_store, verify_check_store,
)
from src.db import conn, pool
from src.run_events import RunEvent, RunEventType

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(os.environ.get("AIDW_DB_TESTS") != "1", reason="needs live databases (AIDW_DB_TESTS=1)"),
]

# The last commit with the SQL Server backend: ci.yml's `move` job checks it out to seed the source (step 1 above).
LEGACY_SHA = "20514a32d1c135abca0be2832263e63590a447ce"
SHA = "0123456789abcdef" * 2 + "01234567"
BY = "move-tester"
CONFIG_VALUE = "sealed-config-value"  # a repo config secret's plain value, sealed under KEY
KEY = base64.urlsafe_b64encode(bytes([7]) * 32).decode()  # a throwaway AIDW_CONFIG_SECRET_KEY
# SQL Server's row count of one table, and the scratch source's drop: names are bound parameters, quoted by QUOTENAME
# on the server. ROLLBACK IMMEDIATE ends the sessions ODBC connection pooling keeps open after close().
SOURCE_COUNT = "DECLARE @q nvarchar(300) = N'SELECT COUNT_BIG(*) FROM dbo.' + QUOTENAME(?); EXEC (@q)"
DROP_SOURCE = ("DECLARE @d nvarchar(300) = QUOTENAME(?); EXEC (N'ALTER DATABASE ' + @d + N' SET SINGLE_USER WITH ROLLBACK"
               " IMMEDIATE; DROP DATABASE ' + @d)")
# The four identity columns: (table, column, the largest value's SQL on either engine).
IDENTITIES = (
    ("run_events", "seq", "SELECT MAX(seq) AS m FROM dbo.run_events"),
    ("verify_check_results", "id", "SELECT MAX(id) AS m FROM dbo.verify_check_results"),
    ("repo_auth_settings_history", "id", "SELECT MAX(id) AS m FROM dbo.repo_auth_settings_history"),
    ("repo_access_matrices", "id", "SELECT MAX(id) AS m FROM dbo.repo_access_matrices"),
)
RULES = [{"id": "AR-1", "level": "approved", "origin": "app", "method": "GET", "route": "/reports"}]


def _no_nul(value: Any) -> Any:
    """`value` with NUL removed from every str inside it (PostgreSQL text cannot hold one; the move strips it)."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {k: _no_nul(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_no_nul(v) for v in value)
    return value


def _canon(value: Any) -> Any:
    """`value` as JSON: a model or dataclass as its fields, an enum as its value, a date or datetime as ISO text,
    bytes as base64, a UUID or Decimal as text, a tuple as a list, dict keys as text. A type it does not know is left
    for json.dumps to refuse, so nothing is compared by a lossy stand-in."""
    if isinstance(value, BaseModel):
        return _canon(value.model_dump())
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _canon(dataclasses.asdict(value))
    if isinstance(value, enum.Enum):
        return _canon(value.value)
    if isinstance(value, date):  # datetime included
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(value)).decode()
    if isinstance(value, (uuid.UUID, Decimal)):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _canon(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canon(v) for v in value]
    return value


def _json(value: Any) -> Any:
    """`value` exactly as the seed JSON carries it (_canon, then a round trip through json)."""
    return json.loads(json.dumps(_canon(value)))


def _source_counts(connect: Callable[..., Any]) -> dict[str, int]:
    """Every moved table's row count on the source, read on a connection of its own from `connect` (this tree's
    move_from_sqlserver.connect, or the legacy release's db.connect in script mode)."""
    source = connect(timeout=10)
    try:
        return {t: int(source.cursor().execute(SOURCE_COUNT, t).fetchval()) for t in move_from_sqlserver.MOVE_ORDER}
    finally:
        source.close()


def _target_counts() -> dict[str, int]:
    """Every moved table's row count on the scratch target (AIDW_DB_NAME), as the owner."""
    with psycopg.connect(conn.pg_conninfo(as_owner=True)) as target:
        return {t: target.execute(sql.SQL("SELECT COUNT(*) FROM {}").format(sql.Identifier("dbo", t))).fetchone()[0]
                for t in move_from_sqlserver.MOVE_ORDER}


@contextlib.contextmanager
def _scratch_target() -> Iterator[str]:
    """A new PostgreSQL database at the baseline (db_bootstrap, as compose's migrate makes one), named in
    AIDW_DB_NAME while it lasts; dropped afterwards, and AIDW_DB_NAME restored."""
    name = f"ratifyr_move_{uuid.uuid4().hex[:12]}"
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("AIDW_DB_NAME", name)
        db_bootstrap.run()
        try:
            yield name
        finally:
            with contextlib.closing(conn.connect_postgres_superuser(timeout=10)) as su:
                su.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


class _Seed(SimpleNamespace):
    """The names one seeding used: owner/repo (mixed case), the session, and every other row's key."""


async def _seed() -> _Seed:
    """One row in every moved table through the store APIs (the legacy release's, on SQL Server), with a NUL in the
    session's title."""
    s = _Seed(owner="Acme", repo=f"Move-X-{uuid.uuid4().hex[:8]}", sid=str(uuid.uuid4()), job=str(uuid.uuid4()),
              thread=str(uuid.uuid4()), key=f"MOVE_TEST_{uuid.uuid4().hex[:8].upper()}", user=f"move-{uuid.uuid4().hex[:8]}",
              scope="move-test", name=str(uuid.uuid4()))
    await session_store.create_session(
        session_id=s.sid, owner=s.owner, repo=s.repo, user_login="OctoCat", source_branch="main",
        work_branch=f"ai-dev-workflow/{s.sid}", title="Move\x00 case", provider="claude", code_gen_mode="mission_critical")
    events = [RunEvent(run_id="run1", session_id=s.sid, type=RunEventType.NODE_FINISHED, stage="plan", node="draft",
                       summary=f"event {i}", payload={"i": i}) for i in range(2)]
    assert all(e.seq is not None for e in await run_event_store.append_events(events)), "events not stored"
    await verify_check_store.append_results(s.sid, "run1", "specification", 1, "after_submit", "yolo", "blocking", True,
                                            [{"id": "spec.cites", "status": "passed"}])
    if await org_settings.get_org_settings() is None:  # the one org row: kept as it is when the source has it
        await org_settings.set_org_settings("claude", None, BY)
    await repo_auth_settings.set_settings(s.owner, s.repo, {"auth_mode": "none"}, BY)
    assert await repo_auth_settings.set_detected_auth(s.owner, s.repo, {"seq": 1, "writer": "move"}, expected_seq=None)
    await repo_auth_settings.append_history(s.owner, s.repo, changed_by=BY, section="auth_mode",
                                            before={"auth_mode": "required"}, after={"auth_mode": "none"}, loosening=True)
    await repo_test_users.set_users(s.owner, s.repo, [{"name": "Ann", "roles": ["admin"]}], BY)
    await repo_test_config.set_config(s.owner, s.repo, [{"key": "FEATURE_FLAG", "value": "on"}], BY)
    await repo_design_settings.set_design_md(s.owner, s.repo, "# Design\n", BY)
    await repo_scan_policy.set_policy(s.owner, s.repo, {"version": 1, "scopes": [
        {"tool": "bandit", "rule_id": "B603", "paths": ["agent"], "reason": "move"}]}, BY)
    await health_report_store.create_job(s.job, owner=s.owner, repo=s.repo, branch="main", user_login="OctoCat")
    await health_report_store.mark_completed(s.job, {"summary": {"health_score": 91}})
    await runtime_settings.set_value(s.key, "1", BY)
    await metrics_report_store.put_run_report(thread_id=s.thread, run_id="r1", owner=s.owner, repo=s.repo, sha=SHA,
                                              report={"n": 1})
    await code_health_cache.put_section(s.owner, s.repo, SHA, "t" * 64, "s" * 64, {"score": 1})
    await access_matrix.append_row(s.owner, s.repo, verified_sha=SHA, source_branch="main", work_branch="wb-1",
                                   run_id="r1", rules=RULES, base_row_ids=[], changed_keys=[["app", "GET", "/reports"]],
                                   retired_keys=[], acked_keys=[])
    await config_secrets.set_secret(s.owner, s.repo, "API_TOKEN", CONFIG_VALUE, set_by=BY)
    await secret_store.put(s.scope, s.name, "sealed-platform-value", set_by=BY)
    await secret_store.provenance_key()  # generated on first use, else the source's newest stays
    await seats.record_use(s.user)
    return s


async def _read(s: _Seed) -> dict[str, Any]:
    """The seeded rows as the store APIs read them, one entry per table, the owner/repo asked in lower case (E1)."""
    owner, repo = s.owner.lower(), s.repo.lower()
    overrides = await runtime_settings.list_overrides()
    return {
        "sessions": await session_store.get_session(s.sid),
        "run_events": await run_event_store.list_events_by_session(s.sid),
        "verify_check_results": await verify_check_store.list_attempts(s.sid),
        "org_settings": await org_settings.get_org_settings(),
        "repo_auth_settings": (await repo_auth_settings.get_settings(owner, repo),
                               await repo_auth_settings.get_detected_auth(owner, repo)),
        "repo_auth_settings_history": await repo_auth_settings.latest_history(owner, repo),
        "repo_test_users": await repo_test_users.get_users(owner, repo),
        "repo_test_config": await repo_test_config.get_config(owner, repo),
        "repo_design_settings": await repo_design_settings.get_design_md(owner, repo),
        "repo_scan_policy": await repo_scan_policy.read_policy(owner, repo),
        "health_reports": await health_report_store.get_job(s.job),
        "runtime_settings": overrides.get(s.key),
        "metrics_reports": await metrics_report_store.get_run_report(s.thread, "r1"),
        "code_health_cache": await code_health_cache.get_section(owner, repo, SHA, "t" * 64, "s" * 64),
        "repo_access_matrices": await access_matrix.recent_rows(owner, repo, 10),
        "repo_config_secrets": await config_secrets.load_secrets(owner, repo, thread_id=str(uuid.uuid4())),
        "platform_secrets": await secret_store.get(s.scope, s.name),
        "provenance_keys": await secret_store.provenance_keyring(),
        "seat_usage": await seats.monthly_counts(),
    }


def _drop_source(name: str) -> None:
    """Drops the scratch SQL Server database `name`, as sa in master."""
    with contextlib.closing(move_from_sqlserver.connect_sql_login(
            user="sa", password=os.environ["MSSQL_SA_PASSWORD"], database="master", timeout=10)) as sa:
        sa.execute(DROP_SOURCE, name)


@pytest.fixture(scope="module")
def moved() -> Iterator[SimpleNamespace]:
    """The legacy-seeded SQL Server source (AIDW_MOVE_SEED), moved into a scratch PostgreSQL target and read back
    there through this tree's store APIs; the target stays AIDW_DB_NAME for the module's cases. Both databases are
    dropped at the end. Fails when AIDW_MOVE_SEED is unset: without a seeded source nothing here can run."""
    path = os.environ.get("AIDW_MOVE_SEED")
    if not path:
        pytest.fail("AIDW_MOVE_SEED is not set: seed the source with the last SQL Server release first (this file's "
                    "docstring, step 1; ci.yml's `move` job)")
    seeded = json.loads(Path(path).read_text(encoding="utf-8"))
    seed = _Seed(**seeded["seed"])
    with pytest.MonkeyPatch.context() as mp, asyncio.Runner() as loop:
        mp.setenv("AIDW_CONFIG_SECRET_KEY", KEY)
        mp.setenv("AIDW_SQL_DATABASE", seeded["database"])
        try:
            source_before = _source_counts(move_from_sqlserver.connect)
            with _scratch_target():
                source = move_from_sqlserver.connect(timeout=10)
                try:
                    counts = move_from_sqlserver.run(source_conn=source,
                                                     target_conninfo=conn.pg_conninfo(as_owner=True))
                finally:
                    source.close()
                try:
                    yield SimpleNamespace(loop=loop, seed=seed, before=seeded["before"], seeded_counts=seeded["counts"],
                                          after=_json(loop.run(_read(seed))), counts=counts,
                                          source_before=source_before,
                                          source_after=_source_counts(move_from_sqlserver.connect))
                finally:
                    loop.run(pool.reset())
        finally:
            _drop_source(seeded["database"])


def test_every_table_moves_with_equal_counts(moved):
    """run() returns every table but schema_migrations, each with the source's count, at least the seeded row;
    the target holds those counts and the source is unchanged since the legacy release seeded it."""
    assert set(moved.counts) == set(move_from_sqlserver.MOVE_ORDER), moved.counts
    assert "schema_migrations" not in moved.counts
    assert moved.counts == moved.seeded_counts == moved.source_before == moved.source_after, (
        moved.counts, moved.seeded_counts, moved.source_before)
    assert all(n >= 1 for n in moved.counts.values()), moved.counts
    assert _target_counts() == moved.counts


def test_the_seeded_rows_read_back_on_postgres(moved):
    """Every seeded row reads back through this tree's store API on PostgreSQL as it did through the legacy release's
    on SQL Server; the session title's NUL is gone (stripped), and the owner/repo asked in lower case reach the
    mixed-case rows (E1)."""
    assert moved.before["sessions"]["title"] == "Move\x00 case" and moved.after["sessions"]["title"] == "Move case"
    assert moved.after["sessions"]["owner"] == "Acme" and moved.after["sessions"]["repo"] == moved.seed.repo
    for table in move_from_sqlserver.MOVE_ORDER:
        assert moved.after[table] == _no_nul(moved.before[table]), table
    assert moved.loop.run(session_store.other_open_ticket(str(uuid.uuid4()), "acme", moved.seed.repo.lower())) == \
        moved.seed.sid


def test_a_sealed_secret_opens_with_the_same_key(moved):
    """A platform secret and a repo config secret sealed on SQL Server open on PostgreSQL with the same
    AIDW_CONFIG_SECRET_KEY: the AAD names scope/name and owner/repo/env, never the engine."""
    assert moved.after["platform_secrets"] == "sealed-platform-value"
    assert moved.after["repo_config_secrets"] == {"API_TOKEN": CONFIG_VALUE}


def test_identity_values_keep_their_ids(moved):
    """COPY writes the source's values into GENERATED ALWAYS identity columns (as OVERRIDING SYSTEM VALUE would): the
    run events' seqs and the matrix row's id are the source's."""
    with psycopg.connect(conn.pg_conninfo(as_owner=True)) as target:
        kinds = dict(target.execute(
            "SELECT table_name || '.' || column_name, identity_generation FROM information_schema.columns"
            " WHERE table_schema = 'dbo' AND is_identity = 'YES'").fetchall())
    assert kinds == {f"{t}.{c}": "ALWAYS" for t, c, _ in IDENTITIES}, kinds
    assert [e["seq"] for e in moved.after["run_events"]] == [e["seq"] for e in moved.before["run_events"]]
    assert [r["id"] for r in moved.after["repo_access_matrices"]] == [r["id"] for r in moved.before["repo_access_matrices"]]


def test_new_rows_get_fresh_ids(moved):
    """E4: after the move each identity sequence continues past the moved values, so the first new row in every
    identity table gets a fresh id (no duplicate key), and the detection's compare-and-swap continues from its
    moved seq."""
    s, run = moved.seed, moved.loop.run

    async def largest() -> dict[str, Any]:
        """Each identity table's largest value."""
        return {table: await pool.fetch_val(query) for table, _, query in IDENTITIES}

    async def new_rows() -> int:
        """One new row in each identity table, through the store APIs; the matrix row's id."""
        appended = await run_event_store.append_events([RunEvent(
            run_id="run2", session_id=s.sid, type=RunEventType.NODE_FINISHED, stage="plan", node="draft",
            summary="after the move", payload={})])
        assert appended[0].seq is not None, "the event was not stored"
        await verify_check_store.append_results(s.sid, "run2", "specification", 1, "after_submit", "yolo", "blocking",
                                                True, [{"id": "spec.cites", "status": "passed"}])
        await repo_auth_settings.append_history(s.owner, s.repo, changed_by=BY, section="roles", before=None,
                                                after=[{"value": "admin"}])
        return await access_matrix.append_row(
            s.owner, s.repo, verified_sha=SHA, source_branch="main", work_branch="wb-2", run_id="r2", rules=RULES,
            base_row_ids=[], changed_keys=[["app", "GET", "/reports"]], retired_keys=[], acked_keys=[])

    moved_max = run(largest())
    matrix_id = run(new_rows())
    after = run(largest())
    assert matrix_id > moved_max["repo_access_matrices"], (matrix_id, moved_max)
    assert all(after[t] > moved_max[t] for t in after), (moved_max, after)
    assert run(repo_auth_settings.set_detected_auth(s.owner.lower(), s.repo, {"seq": 2}, expected_seq=1))


def test_the_agents_needs_move_check_sees_the_moved_rows(moved):
    """E10: the read main.py's agent makes while the environment names SQL Server (TARGET_HOLDS_ROWS, as the agent's
    role through the common pool) finds no row in a new database at the baseline, which keeps the agent in
    needs-move, and finds the moved rows, which start it."""
    def holds_rows() -> bool:
        """TARGET_HOLDS_ROWS on AIDW_DB_NAME through a pool of its own (the pool is cached per database)."""
        async def read() -> bool:
            try:
                return await pool.fetch_val(move_from_sqlserver.TARGET_HOLDS_ROWS)
            finally:
                await pool.reset()
        return moved.loop.run(read())

    assert holds_rows() is True, "the moved target"
    with _scratch_target():
        assert holds_rows() is False, "a new target at the baseline"


def test_a_second_move_into_a_filled_target_is_refused(moved):
    """run() refuses a target that holds rows, names how to start over, and writes nothing."""
    counts = _target_counts()
    source = move_from_sqlserver.connect(timeout=10)
    try:
        with pytest.raises(move_from_sqlserver.MoveRefused, match="not empty") as refused:
            move_from_sqlserver.run(source_conn=source, target_conninfo=conn.pg_conninfo(as_owner=True))
    finally:
        source.close()
    assert "docker volume rm" in str(refused.value) and "_postgres-data" in str(refused.value), refused.value
    assert _target_counts() == counts


def test_a_target_past_the_baseline_is_refused(moved):
    """run() refuses a target whose migrations are anything but the baseline alone."""
    extra = "0002_not_a_baseline.sql"
    with psycopg.connect(conn.pg_conninfo(as_owner=True)) as target:
        target.execute("INSERT INTO dbo.schema_migrations (filename) VALUES (%s)", (extra,))
    source = move_from_sqlserver.connect(timeout=10)
    try:
        with pytest.raises(move_from_sqlserver.MoveRefused, match=move_from_sqlserver.BASELINE):
            move_from_sqlserver.run(source_conn=source, target_conninfo=conn.pg_conninfo(as_owner=True))
    finally:
        source.close()
        with psycopg.connect(conn.pg_conninfo(as_owner=True)) as target:
            target.execute("DELETE FROM dbo.schema_migrations WHERE filename = %s", (extra,))


def test_a_source_before_the_last_release_is_refused(moved):
    """A source whose last migration is 0036 (or earlier) is refused with the upgrade step. The case removes 0037's
    row inside a transaction it rolls back, so the source never changes."""
    source = move_from_sqlserver.connect(timeout=10)  # autocommit off: the DELETE stays in this transaction
    try:
        source.cursor().execute("DELETE FROM dbo.schema_migrations WHERE filename = ?",
                                move_from_sqlserver.LAST_SQL_SERVER_MIGRATION)
        with pytest.raises(move_from_sqlserver.MoveRefused, match="upgrade to the last SQL Server release first"):
            move_from_sqlserver.run(source_conn=source, target_conninfo=conn.pg_conninfo(as_owner=True))
    finally:
        source.rollback()
        source.close()
    source = move_from_sqlserver.connect(timeout=10)
    try:
        last = source.cursor().execute("SELECT MAX(filename) FROM dbo.schema_migrations").fetchval()
    finally:
        source.close()
    assert last == move_from_sqlserver.LAST_SQL_SERVER_MIGRATION


def test_a_failed_move_leaves_the_target_empty(moved, monkeypatch):
    """The copy is one target transaction: a failure part way leaves every table empty, so a rerun starts from an
    empty target (spec 5.8)."""
    real_copy = move_from_sqlserver._copy

    def failing_copy(source: Any, target: Any, table: str) -> int:
        """_copy, failing on the third table after the first two copied."""
        if table == move_from_sqlserver.MOVE_ORDER[2]:
            raise RuntimeError("copy failed part way")
        return real_copy(source, target, table)

    monkeypatch.setattr(move_from_sqlserver, "_copy", failing_copy)
    with _scratch_target():
        source = move_from_sqlserver.connect(timeout=10)
        try:
            with pytest.raises(RuntimeError, match="part way"):
                move_from_sqlserver.run(source_conn=source, target_conninfo=conn.pg_conninfo(as_owner=True))
        finally:
            source.close()
        assert set(_target_counts().values()) == {0}


def _seed_source(out: str) -> None:
    """Script mode, on the legacy tree (step 1): a scratch SQL Server database by that release's db_bootstrap, seeded
    and read back through its store APIs; writes the JSON the module fixture reads to `out`."""
    from src import db  # the legacy release's: SQL Server's connection settings, re-exported

    if not hasattr(db, "connect"):
        sys.exit(f"run this on the last SQL Server release's tree ({LEGACY_SHA}): this tree cannot reach SQL Server")
    if db.engine() != "mssql":  # read at import too (that release's pool.Error), so it must come from the caller
        sys.exit("run this with AIDW_DB_ENGINE=mssql")
    name = f"ratifyr_move_{uuid.uuid4().hex[:12]}"
    os.environ.update(AIDW_SQL_DATABASE=name, AIDW_CONFIG_SECRET_KEY=KEY)
    db_bootstrap.run()

    async def seed_and_read() -> tuple[_Seed, dict[str, Any]]:
        """Seeds, reads back, and drops the pool before the loop ends."""
        try:
            seed = await _seed()
            return seed, await _read(seed)
        finally:
            await pool.reset()

    seed, before = asyncio.run(seed_and_read())
    seeded = {"database": name, "seed": vars(seed), "before": _canon(before), "counts": _source_counts(db.connect)}
    Path(out).write_text(json.dumps(seeded), encoding="utf-8")
    print(f"seeded {name}: {sum(seeded['counts'].values())} rows in {len(seeded['counts'])} tables")


if __name__ == "__main__":  # pragma: no cover -- step 1 of the module docstring, on the legacy tree
    if len(sys.argv) != 2:
        sys.exit("usage: python -P tests/test_move.py <seed.json>   (on the last SQL Server release's tree)")
    _seed_source(sys.argv[1])
