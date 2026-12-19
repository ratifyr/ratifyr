"""The one-time move of a ratifyr database from SQL Server into PostgreSQL (spec 5.8; roadmap E4, E10).

`python -m src.move_from_sqlserver` (compose: `docker compose --profile move run --rm move`, SELF_HOSTING.md
"Upgrade") reads the source with the SQL Server release's settings (AIDW_SQL_*: windows, sql-login or azure-token, as
mode() chooses) and writes the target as its schema owner (AIDW_DB_* with AIDW_DB_OWNER_PASSWORD). It prints
every table's row count. This module alone reaches SQL Server: pyodbc and azure-identity are the `move` extra
(pyproject), imported only when a connection opens.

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

Its tests are tests/test_move.py (ci.yml's `move` job), on live databases; the connection settings' offline
self-check is _demo (run by import: `python -m` moves).

SQL Server connection modes, chosen by AIDW_SQL_AUTH (when unset: `azure-token` if AZURE_SQL_SERVER is set, else
`sql-login` if AIDW_SQL_USER is set, else `windows`):

- `windows`: Windows Trusted_Connection to AIDW_SQL_LOCAL_SERVER / AIDW_SQL_LOCAL_DATABASE (local dev against an
  already-provisioned localhost `Ai-Dev-Workflow` DB; no secrets involved).
- `azure-token` (the hosted edition): AAD auth via a token fetched with DefaultAzureCredential and handed to pyodbc
  via SQL_COPT_SS_ACCESS_TOKEN -- NOT driver-native ActiveDirectoryMsi, which has a documented history of breaking
  against Container Apps' App-Service-style managed-identity endpoint (IDENTITY_ENDPOINT/IDENTITY_HEADER).
- `sql-login` (self-host compose): AIDW_SQL_USER / AIDW_SQL_PASSWORD against AIDW_SQL_SERVER / AIDW_SQL_DATABASE.
"""

from __future__ import annotations

import os
import struct
import sys
from typing import TYPE_CHECKING, Any

import psycopg
from psycopg import sql

from . import config
from .db import conn

if TYPE_CHECKING:
    import pyodbc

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
# Whether any moved table holds a row: the agent's needs-move check (main._await_database, E10), which it runs as its
# own role through the common pool while the environment still names SQL Server. A literal statement, no string-built
# SQL; _demo holds its tables equal to MOVE_ORDER.
TARGET_HOLDS_ROWS = (
    "SELECT EXISTS (SELECT 1 FROM dbo.sessions UNION ALL SELECT 1 FROM dbo.run_events"
    " UNION ALL SELECT 1 FROM dbo.verify_check_results UNION ALL SELECT 1 FROM dbo.org_settings"
    " UNION ALL SELECT 1 FROM dbo.repo_auth_settings UNION ALL SELECT 1 FROM dbo.repo_test_users"
    " UNION ALL SELECT 1 FROM dbo.repo_test_config UNION ALL SELECT 1 FROM dbo.repo_design_settings"
    " UNION ALL SELECT 1 FROM dbo.health_reports UNION ALL SELECT 1 FROM dbo.runtime_settings"
    " UNION ALL SELECT 1 FROM dbo.metrics_reports UNION ALL SELECT 1 FROM dbo.code_health_cache"
    " UNION ALL SELECT 1 FROM dbo.repo_auth_settings_history UNION ALL SELECT 1 FROM dbo.repo_access_matrices"
    " UNION ALL SELECT 1 FROM dbo.repo_config_secrets UNION ALL SELECT 1 FROM dbo.repo_scan_policy"
    " UNION ALL SELECT 1 FROM dbo.platform_secrets UNION ALL SELECT 1 FROM dbo.provenance_keys"
    " UNION ALL SELECT 1 FROM dbo.seat_usage) AS filled"
)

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


_DRIVER = "{ODBC Driver 18 for SQL Server}"
_SQL_COPT_SS_ACCESS_TOKEN = 1256
MODES = ("windows", "azure-token", "sql-login")


class MoveRefused(Exception):
    """The move did not happen and the target is unchanged; the message says why."""


def _odbc_value(value: str) -> str:
    """One ODBC connection-string value, braced so `;`, `=`, `{` or a leading space in a password
    cannot end the attribute early; a `}` inside is doubled (the ODBC escaping rule)."""
    return "{" + value.replace("}", "}}") + "}"


def mode() -> str:
    """The connection mode: AIDW_SQL_AUTH when set (ValueError if unknown), else azure-token when
    AZURE_SQL_SERVER is set, sql-login when AIDW_SQL_USER is set, otherwise windows."""
    explicit = os.environ.get("AIDW_SQL_AUTH", "").strip().lower()
    if explicit:
        if explicit not in MODES:
            raise ValueError(f"AIDW_SQL_AUTH={explicit!r}: expected one of {', '.join(MODES)}")
        return explicit
    if os.environ.get("AZURE_SQL_SERVER"):
        return "azure-token"
    if os.environ.get("AIDW_SQL_USER"):
        return "sql-login"
    return "windows"


def _windows_connection_string() -> str:
    """ODBC connection string for a local SQL Server with Windows (trusted) authentication."""
    server = os.environ.get("AIDW_SQL_LOCAL_SERVER") or "localhost"
    database = os.environ.get("AIDW_SQL_LOCAL_DATABASE") or "Ai-Dev-Workflow"
    return (
        f"DRIVER={_DRIVER};SERVER={server};DATABASE={database};"
        "Trusted_Connection=yes;TrustServerCertificate=yes;"
    )


def _azure_connection_string() -> str:
    """ODBC connection string for Azure SQL; the access token is passed separately at connect time."""
    server = os.environ["AZURE_SQL_SERVER"]
    database = os.environ["AZURE_SQL_DATABASE"]
    return f"DRIVER={_DRIVER};SERVER={server};DATABASE={database};Encrypt=yes;"


def sql_login_connection_string(*, user: str | None = None, password: str | None = None, database: str | None = None) -> str:
    """The SQL-login string; the keyword arguments let a caller connect as `sa` to `master` (tests/test_move.py)."""
    server = os.environ.get("AIDW_SQL_SERVER") or "mssql"
    database = database or os.environ.get("AIDW_SQL_DATABASE") or "ratifyr"
    user = user if user is not None else os.environ.get("AIDW_SQL_USER", "")
    password = password if password is not None else os.environ.get("AIDW_SQL_PASSWORD", "")
    if not user or not password:
        raise RuntimeError("AIDW_SQL_AUTH=sql-login needs AIDW_SQL_USER and AIDW_SQL_PASSWORD")
    # ponytail: TrustServerCertificate=yes -- compose's mssql has a self-signed certificate on a
    # private network; set AIDW_SQL_TRUST_SERVER_CERTIFICATE=no once the server has a real one.
    trust = "no" if os.environ.get("AIDW_SQL_TRUST_SERVER_CERTIFICATE", "yes").lower() == "no" else "yes"
    return (
        f"DRIVER={_DRIVER};SERVER={server};DATABASE={database};"
        f"UID={_odbc_value(user)};PWD={_odbc_value(password)};Encrypt=yes;TrustServerCertificate={trust};"
    )


def connect_sql_login(*, user: str, password: str, database: str, timeout: int) -> pyodbc.Connection:
    """An autocommit connection as SQL login `user` to `database`, with a `timeout`-second login timeout."""
    import pyodbc

    return pyodbc.connect(sql_login_connection_string(user=user, password=password, database=database),
                          autocommit=True, timeout=timeout)


def _azure_access_token_struct() -> bytes:
    """An Entra access token for Azure SQL packed as the ODBC SQL_COPT_SS_ACCESS_TOKEN struct. Raises
    RuntimeError when the optional `move` extra (azure-identity) is not installed."""
    try:
        from azure.identity import DefaultAzureCredential
    except ImportError as exc:  # optional extra: pyproject [project.optional-dependencies] move
        raise RuntimeError("AZURE_SQL_SERVER is set but azure-identity is not installed: uv sync --extra move") from exc

    token = DefaultAzureCredential().get_token("https://database.windows.net/.default").token
    token_bytes = token.encode("utf-16-le")
    return struct.pack("=i", len(token_bytes)) + token_bytes


def connection_kwargs() -> dict:
    """dsn/attrs_before for connect() -- the one place the mode branches."""
    current = mode()
    if current == "azure-token":
        return {
            "dsn": _azure_connection_string(),
            "attrs_before": {_SQL_COPT_SS_ACCESS_TOKEN: _azure_access_token_struct()},
        }
    if current == "sql-login":
        return {"dsn": sql_login_connection_string()}
    return {"dsn": _windows_connection_string()}


def connect(*, timeout: int | None = None) -> pyodbc.Connection:
    """A connection to the source (autocommit off), in mode()'s way. `timeout`: the login timeout in seconds."""
    import pyodbc

    kwargs = connection_kwargs()
    extra = {"timeout": timeout} if timeout is not None else {}
    return pyodbc.connect(kwargs["dsn"], attrs_before=kwargs.get("attrs_before"), **extra)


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
        raise MoveRefused(
            f"the PostgreSQL database is not empty ({', '.join(filled)} hold rows): the move writes only into a new"
            " database. To start over: stop the stack (`docker compose --profile move down`, never -v: that deletes the"
            " SQL Server volume too); remove the PostgreSQL volume (`docker volume rm <project>_postgres-data`,"
            " ratifyr_postgres-data by default); then run `docker compose --profile move run --rm move` again, which"
            " runs migrate on the new volume first and then the move")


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
    # One transaction: committed on a clean exit, else rolled back.
    with psycopg.connect(target_conninfo, connect_timeout=config.AIDW_DB_CONNECT_TIMEOUT_SECONDS) as target:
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
    source = connect(timeout=30)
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


def _demo() -> None:  # pragma: no cover -- run by import (tests/test_demos.py, CI's agent-demo-checks): `-m` moves
    """Offline self-check of mode selection and every connection string; never connects, needs no pyodbc."""
    from unittest.mock import patch

    def env(**values: str) -> dict[str, str]:
        """An environment with every SQL variable cleared and `values` set, so each case starts clean."""
        # Empty means unset (the code reads `get(...) or default`), so every case starts clean.
        base = {k: "" for k in ("AIDW_SQL_AUTH", "AZURE_SQL_SERVER", "AZURE_SQL_DATABASE", "AIDW_SQL_USER",
                                "AIDW_SQL_PASSWORD", "AIDW_SQL_SERVER", "AIDW_SQL_DATABASE",
                                "AIDW_SQL_LOCAL_SERVER", "AIDW_SQL_LOCAL_DATABASE", "AIDW_SQL_TRUST_SERVER_CERTIFICATE")}
        return {**base, **values}

    # Inferred mode = what the SQL Server releases inferred; an explicit AIDW_SQL_AUTH wins.
    with patch.dict(os.environ, env()):
        assert mode() == "windows"
        dsn = connection_kwargs()["dsn"]
        assert "Trusted_Connection=yes" in dsn and "SERVER=localhost" in dsn and "Ai-Dev-Workflow" in dsn, dsn
    with patch.dict(os.environ, env(AZURE_SQL_SERVER="x.database.windows.net", AZURE_SQL_DATABASE="d")):
        assert mode() == "azure-token"
        assert _azure_connection_string() == f"DRIVER={_DRIVER};SERVER=x.database.windows.net;DATABASE=d;Encrypt=yes;"
    with patch.dict(os.environ, env(AIDW_SQL_USER="ratifyr", AIDW_SQL_PASSWORD="p")):
        assert mode() == "sql-login"
        dsn = connection_kwargs()["dsn"]
        assert dsn == (f"DRIVER={_DRIVER};SERVER=mssql;DATABASE=ratifyr;UID={{ratifyr}};PWD={{p}};"
                       "Encrypt=yes;TrustServerCertificate=yes;"), dsn
    with patch.dict(os.environ, env(AIDW_SQL_AUTH="windows", AIDW_SQL_USER="ratifyr", AIDW_SQL_PASSWORD="p")):
        assert mode() == "windows", "an explicit mode wins over inference"
    with patch.dict(os.environ, env(AIDW_SQL_AUTH="sql")):
        try:
            mode()
            raise AssertionError("an unknown mode must be refused")
        except ValueError as exc:
            assert "sql-login" in str(exc)
    # A password that would end the attribute early stays inside its braces; `}` is doubled.
    with patch.dict(os.environ, env(AIDW_SQL_USER="u", AIDW_SQL_PASSWORD="a;b}c=d", AIDW_SQL_SERVER="db,1433",
                                    AIDW_SQL_TRUST_SERVER_CERTIFICATE="no")):
        dsn = connection_kwargs()["dsn"]
        assert "PWD={a;b}}c=d};" in dsn and "SERVER=db,1433;" in dsn and "TrustServerCertificate=no;" in dsn, dsn
    assert sql_login_connection_string(user="sa", password="s", database="master").count("DATABASE=master;") == 1
    with patch.dict(os.environ, env(AIDW_SQL_AUTH="sql-login")):
        try:
            connection_kwargs()
            raise AssertionError("sql-login without credentials must say so")
        except RuntimeError as exc:
            assert "AIDW_SQL_USER" in str(exc)
    assert "pyodbc" not in sys.modules, "the connection settings need no driver"
    # The agent's needs-move check reads every moved table, in MOVE_ORDER, and nothing else.
    import re

    assert re.findall(r"\bFROM dbo\.(\w+)", TARGET_HOLDS_ROWS) == list(MOVE_ORDER), TARGET_HOLDS_ROWS
    print("move_from_sqlserver self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- reads and writes live databases; tests/test_move.py covers run()
    sys.exit(_main())
