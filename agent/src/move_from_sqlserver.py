"""The one-time move of a ratifyr database from SQL Server into PostgreSQL (spec 5.8; roadmap E4, E10).

`python -m src.move_from_sqlserver` (compose: `docker compose --profile move run --rm move`, SELF_HOSTING.md
"Upgrade") reads the source with today's SQL Server settings (AIDW_SQL_*: windows, sql-login or azure-token, as
db/conn.py chooses) and writes the target as its schema owner (AIDW_DB_* with AIDW_DB_OWNER_PASSWORD). It prints
every table's row count.

- The source must be at the last SQL Server release's last migration (LAST_SQL_SERVER_MIGRATION). An older one is
  refused: upgrade to that release first, with the agent stopped, so its post-deploy migrations apply.
- The target must hold the PostgreSQL baseline alone (compose's migrate, db_bootstrap) and no rows.
- Every dbo table but schema_migrations is copied in MOVE_ORDER, parents before the tables whose foreign keys name
  them, with COPY. COPY writes the source's values into the GENERATED ALWAYS identity columns (like OVERRIDING
  SYSTEM VALUE), and each identity sequence then continues after its column's largest value (E4). NUL is stripped
  from text, which PostgreSQL cannot hold.
- The whole copy is one target transaction, which commits only when every table's row count equals the source's.
  A failure leaves the target empty, so a rerun starts over. The source is only read.
- Sealed secrets move as they are: the same AIDW_CONFIG_SECRET_KEY opens them, since their AAD names the row, never
  the engine. LangGraph checkpoints are not moved (owner decision, 2026-12-18).

Its tests are tests/test_move.py (ci.yml's `move` job), on live databases.
"""

from __future__ import annotations

import sys
from typing import Any

import psycopg
from psycopg import sql

from .db import conn

LAST_SQL_SERVER_MIGRATION = "0037_repo_auth_detected_seq_resync.sql"
BASELINE = "0001_baseline.sql"
# Every dbo table but schema_migrations: sessions before run_events and verify_check_results, whose foreign keys
# name it; the rest in the baseline's order.
MOVE_ORDER: tuple[str, ...] = (
    "sessions", "run_events", "verify_check_results", "org_settings", "repo_auth_settings", "repo_test_users",
    "repo_test_config", "repo_design_settings", "health_reports", "runtime_settings", "metrics_reports",
    "code_health_cache", "repo_auth_settings_history", "repo_access_matrices", "repo_config_secrets",
    "repo_scan_policy", "platform_secrets", "provenance_keys", "seat_usage",
)
_BATCH_ROWS = 100  # rows per source fetch: a run event can carry megabytes of command input and output

_SOURCE_LAST = "SELECT MAX(filename) FROM dbo.schema_migrations"
_SOURCE_TABLES = ("SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES"
                  " WHERE TABLE_SCHEMA = 'dbo' AND TABLE_TYPE = 'BASE TABLE'")
# One table's rows, and its row count, on SQL Server: the name is a bound parameter that QUOTENAME quotes there.
_SOURCE_ROWS = "DECLARE @q nvarchar(300) = N'SELECT * FROM dbo.' + QUOTENAME(?); EXEC (@q)"
_SOURCE_COUNT = "DECLARE @q nvarchar(300) = N'SELECT COUNT_BIG(*) FROM dbo.' + QUOTENAME(?); EXEC (@q)"
_TARGET_IDENTITIES = ("SELECT table_name, column_name FROM information_schema.columns"
                      " WHERE table_schema = 'dbo' AND is_identity = 'YES'")
_CONTINUE = ("SELECT setval(pg_get_serial_sequence(%s, %s), COALESCE(MAX({column}), 1), MAX({column}) IS NOT NULL)"
             " FROM {table}")


class MoveRefused(Exception):
    """The move did not happen and the target is unchanged; the message says why."""


def _table(name: str) -> sql.Composable:
    """dbo.<name> as a quoted PostgreSQL identifier."""
    return sql.Identifier("dbo", name)


def _value(target: psycopg.Connection, statement: sql.Composed) -> Any:
    """The one value of a statement that always returns one row (an aggregate, EXISTS)."""
    row = target.execute(statement).fetchone()
    if row is None:
        raise RuntimeError(f"no row from {statement!r}")
    return row[0]


def _check_source(source: Any) -> None:
    """MoveRefused unless the source is at LAST_SQL_SERVER_MIGRATION and its tables are MOVE_ORDER's."""
    cursor = source.cursor()
    try:
        last = cursor.execute(_SOURCE_LAST).fetchval()
        if last != LAST_SQL_SERVER_MIGRATION:
            raise MoveRefused(
                f"the SQL Server database's last migration is {last}, not {LAST_SQL_SERVER_MIGRATION}: upgrade to the "
                "last SQL Server release first, with the agent stopped so every migration applies, then move "
                "(SELF_HOSTING.md, Upgrade)")
        tables = {row[0].lower() for row in cursor.execute(_SOURCE_TABLES).fetchall()} - {"schema_migrations"}
    finally:
        cursor.close()
    if tables != set(MOVE_ORDER):
        raise MoveRefused(f"the SQL Server database's tables are not the move's: missing {sorted(set(MOVE_ORDER) - tables)},"
                          f" unexpected {sorted(tables - set(MOVE_ORDER))}")


def _check_target(target: psycopg.Connection) -> None:
    """MoveRefused unless the target's migrations are BASELINE alone and no moved table holds a row."""
    try:
        applied = [row[0] for row in target.execute("SELECT filename FROM dbo.schema_migrations ORDER BY filename")]
    except psycopg.errors.UndefinedTable:
        applied = []
    if applied != [BASELINE]:
        raise MoveRefused(f"the PostgreSQL database must hold the baseline {BASELINE} alone, and it has {applied or 'none'}:"
                          " move into a new database that migrate (db_bootstrap) created")
    filled = [t for t in MOVE_ORDER if _value(target, sql.SQL("SELECT EXISTS (SELECT 1 FROM {})").format(_table(t)))]
    if filled:
        raise MoveRefused(f"the PostgreSQL database is not empty ({', '.join(filled)} hold rows): the move writes only"
                          " into a new database")


def _copy(source: Any, target: psycopg.Connection, table: str) -> int:
    """Streams one table from the source into the target with COPY, NUL stripped from text; the rows copied."""
    cursor = source.cursor()
    try:
        cursor.execute(_SOURCE_ROWS, table)
        columns = sql.SQL(", ").join(sql.Identifier(col[0].lower()) for col in cursor.description)
        copied = 0
        with target.cursor().copy(sql.SQL("COPY {} ({}) FROM STDIN").format(_table(table), columns)) as copy:
            while rows := cursor.fetchmany(_BATCH_ROWS):
                for row in rows:
                    copy.write_row([v.replace("\x00", "") if isinstance(v, str) else v for v in row])
                copied += len(rows)
        return copied
    finally:
        cursor.close()


def _continue_identities(target: psycopg.Connection) -> None:
    """Each identity column's sequence continues after the column's largest value; an empty table's starts at 1."""
    for table, column in target.execute(_TARGET_IDENTITIES).fetchall():
        statement = sql.SQL(_CONTINUE).format(column=sql.Identifier(column), table=_table(table))
        target.execute(statement, (f"dbo.{table}", column))


def _counts(source: Any, target: psycopg.Connection) -> tuple[dict[str, int], dict[str, int]]:
    """Every moved table's row count, on the source and on the target."""
    cursor = source.cursor()
    try:
        expected = {t: int(cursor.execute(_SOURCE_COUNT, t).fetchval()) for t in MOVE_ORDER}
    finally:
        cursor.close()
    moved = {t: int(_value(target, sql.SQL("SELECT COUNT(*) FROM {}").format(_table(t)))) for t in MOVE_ORDER}
    return expected, moved


def run(*, source_conn: Any, target_conninfo: str) -> dict[str, int]:
    """Moves every table from `source_conn` (a pyodbc connection to the SQL Server database, only read) into the
    PostgreSQL database at `target_conninfo` (as its schema owner) in one transaction. Returns each table's row
    count. MoveRefused, with nothing written, for a source or target the module docstring's rules refuse, or when a
    table's count differs from the source's."""
    _check_source(source_conn)
    with psycopg.connect(target_conninfo) as target:  # one transaction: committed on a clean exit, else rolled back
        _check_target(target)
        for table in MOVE_ORDER:
            _copy(source_conn, target, table)
        _continue_identities(target)
        expected, moved = _counts(source_conn, target)
        if moved != expected:
            differ = {t: (expected[t], moved[t]) for t in MOVE_ORDER if expected[t] != moved[t]}
            raise MoveRefused(f"row counts differ (table: source, copied): {differ}; nothing was written. Is an agent"
                              " still writing to the SQL Server database? Stop it and run the move again")
    return moved


def _main() -> int:
    """The CLI: moves the AIDW_SQL_* database into the AIDW_DB_* one and prints the counts; 1 when refused."""
    source = conn.connect(timeout=30)
    try:
        counts = run(source_conn=source, target_conninfo=conn.pg_conninfo(as_owner=True))
    except MoveRefused as exc:
        print(f"move refused: {exc}", file=sys.stderr)
        return 1
    finally:
        source.close()
    for table, rows in counts.items():
        print(f"{table}: {rows}")
    print(f"moved {sum(counts.values())} rows in {len(counts)} tables")
    return 0


if __name__ == "__main__":  # pragma: no cover -- reads and writes live databases; tests/test_move.py covers run()
    sys.exit(_main())
