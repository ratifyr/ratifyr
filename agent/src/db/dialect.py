"""The one place for engine-specific SQL. Each function returns a SQL string for the engine `conn.engine()`
names at call time, with `%s` placeholders (pool turns them into the driver's own)."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Sequence
from pathlib import Path

from . import conn

MIGRATIONS = Path(__file__).resolve().parents[2] / "db" / "migrations"  # agent/db/migrations/<engine>/*.sql
_ROLE = re.compile(r"[a-z][a-z0-9_]{0,62}")  # PostgreSQL names written into DDL unquoted, so validated first


def _postgres() -> bool:
    """Whether this call emits PostgreSQL (else SQL Server)."""
    return conn.engine() == "postgres"


def _merge_head(table: str, cols: Sequence[str], key_cols: Sequence[str]) -> str:
    """SQL Server's MERGE up to its WHEN clauses: `cols` as one parameter row `s`, matched on `key_cols`.
    HOLDLOCK keeps the key range locked until the statement ends, so two first inserts cannot race."""
    # ponytail: the `s` row's parameters are untyped, so a None bound for a VARBINARY column fails on SQL Server
    # (varchar to varbinary, error 257); no upsert writes a nullable binary column today. Pass the column's
    # type in a CAST here if one ever must.
    select = ", ".join(f"%s AS {c}" for c in cols)
    on = " AND ".join(f"t.{c} = s.{c}" for c in key_cols)
    return f"MERGE {table} WITH (HOLDLOCK) AS t USING (SELECT {select}) AS s ON {on}"


def upsert(table: str, key_cols: Sequence[str], set_cols: Sequence[str], *, set_now: Sequence[str] = (),
           insert_only: Sequence[str] = ()) -> str:
    """Insert a row, or update `set_cols` when its `key_cols` exist; `set_now` columns get the current UTC time
    on both paths, and `insert_only` columns are written by the insert alone. A key column also named in
    `set_cols` is rewritten on a match (its stored spelling, where keys match case-insensitively). Parameters:
    `key_cols`, the other `set_cols`, then `insert_only`."""
    if not set_cols and not set_now:
        raise ValueError("an upsert with nothing to update is insert_if_absent")
    cols, stamp = list(dict.fromkeys([*key_cols, *set_cols, *insert_only])), now()
    if _postgres():
        values = ", ".join(["%s"] * len(cols) + [stamp] * len(set_now))
        updates = ", ".join([f"{c} = EXCLUDED.{c}" for c in set_cols] + [f"{c} = {stamp}" for c in set_now])
        return (f"INSERT INTO {table} ({', '.join([*cols, *set_now])}) VALUES ({values})"
                f" ON CONFLICT ({', '.join(key_cols)}) DO UPDATE SET {updates}")
    updates = ", ".join([f"{c} = s.{c}" for c in set_cols] + [f"{c} = {stamp}" for c in set_now])
    values = ", ".join([f"s.{c}" for c in cols] + [stamp] * len(set_now))
    return (f"{_merge_head(table, cols, key_cols)} WHEN MATCHED THEN UPDATE SET {updates}"
            f" WHEN NOT MATCHED THEN INSERT ({', '.join([*cols, *set_now])}) VALUES ({values});")


def insert_if_absent(table: str, cols: Sequence[str], key_cols: Sequence[str]) -> str:
    """Insert a row unless its `key_cols` exist (the first writer wins). Parameters in `cols` order."""
    if _postgres():
        return (f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})"
                f" ON CONFLICT ({', '.join(key_cols)}) DO NOTHING")
    values = ", ".join(f"s.{c}" for c in cols)
    return f"{_merge_head(table, cols, key_cols)} WHEN NOT MATCHED THEN INSERT ({', '.join(cols)}) VALUES ({values});"


def insert_returning(table: str, cols: Sequence[str], *returning: str, rows: int = 1) -> str:
    """Insert `rows` rows and return each one's `returning` columns (fetch_val for one value, fetch_one or
    fetch_all for more). Parameters in `cols` order, row after row. Neither engine promises the returned rows'
    order for several rows: sort them by an identity column."""
    names = ", ".join(cols)
    values = ", ".join([f"({', '.join(['%s'] * len(cols))})"] * rows)
    if _postgres():
        return f"INSERT INTO {table} ({names}) VALUES {values} RETURNING {', '.join(returning)}"
    return f"INSERT INTO {table} ({names}) OUTPUT {', '.join(f'INSERTED.{c}' for c in returning)} VALUES {values}"


def now() -> str:
    """The current UTC time as a naive timestamp."""
    return "timezone('utc', now())" if _postgres() else "SYSUTCDATETIME()"


def tracking_table_ddl() -> str:
    """db_migrate's tracking table dbo.schema_migrations (one row per applied migration file), created only when
    it is missing."""
    if _postgres():
        return ("CREATE TABLE IF NOT EXISTS dbo.schema_migrations (filename VARCHAR(255) NOT NULL PRIMARY KEY,"
                f" applied_at TIMESTAMP(0) NOT NULL DEFAULT {now()})")
    return """
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'schema_migrations' AND schema_id = SCHEMA_ID('dbo'))
CREATE TABLE dbo.schema_migrations (
    filename    NVARCHAR(255) NOT NULL PRIMARY KEY,
    applied_at  DATETIME2(0)  NOT NULL DEFAULT SYSUTCDATETIME()
);
"""


def migrations_dir() -> Path:
    """db_migrate's folder of numbered .sql files for this engine."""
    return MIGRATIONS / conn.engine()


DATABASE_EXISTS = "SELECT 1 FROM pg_database WHERE datname = %s"  # bootstrap_sql's CREATE DATABASE has no IF NOT EXISTS


def bootstrap_sql(database: str, owner: str, app: str, owner_password: str,
                  app_password: str) -> tuple[list[str], str, list[str]]:
    """PostgreSQL's bootstrap (db_bootstrap), as (statements for the superuser in database `postgres`, the CREATE
    DATABASE the superuser runs when DATABASE_EXISTS finds no `database`, statements for the owner in
    `database`). Each role is created if missing and its LOGIN PASSWORD re-applied on every run, so a changed
    password in the environment rotates it. The owner owns the database and every table; the agent's role
    `app` gets only row access, now and on every table the owner creates later. Passwords are SQL literals
    (DDL takes no parameters); names are validated. Pure."""
    for kind, name in (("database", database), ("owner role", owner), ("agent role", app)):
        if not _ROLE.fullmatch(name):
            raise ValueError(f"{kind} name {name!r} must be lowercase letters, digits and _ (starting with a letter)")
    if owner == app or "postgres" in (owner, app):
        raise ValueError("the owner and agent roles must differ from each other and from postgres")
    for var, password in (("AIDW_DB_OWNER_PASSWORD", owner_password), ("AIDW_DB_PASSWORD", app_password)):
        if not password:
            raise ValueError(f"{var} is empty")
    superuser = [
        statement
        for role, password in ((owner, owner_password), (app, app_password))
        for statement in (
            f"DO $$BEGIN CREATE ROLE {role}; EXCEPTION WHEN duplicate_object THEN NULL; END$$",
            f"ALTER ROLE {role} WITH LOGIN PASSWORD {conn.pg_literal(password)}",
        )
    ]
    create_database = f"CREATE DATABASE {database} OWNER {owner}"
    owner_statements = [
        "CREATE EXTENSION IF NOT EXISTS citext",
        "CREATE SCHEMA IF NOT EXISTS dbo",
        f"GRANT USAGE ON SCHEMA dbo, public TO {app}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA dbo, public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {app}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA dbo, public GRANT USAGE, SELECT ON SEQUENCES TO {app}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA dbo, public TO {app}",
    ]
    return superuser, create_database, owner_statements


def try_lock_sql(shared: bool) -> str:
    """Take a session-level lock with no wait; one parameter (lock_key's value). Yields 1 when granted, else 0.
    The lock lasts until unlock_sql or the end of the database session."""
    if _postgres():
        return f"SELECT CASE WHEN pg_try_advisory_lock{'_shared' if shared else ''}(%s) THEN 1 ELSE 0 END"
    return (f"DECLARE @r int; EXEC @r = sp_getapplock @Resource = %s, @LockMode = '{'Shared' if shared else 'Exclusive'}',"
            " @LockOwner = 'Session', @LockTimeout = 0; SELECT CASE WHEN @r >= 0 THEN 1 ELSE 0 END")


def unlock_sql(shared: bool) -> str:
    """Release one hold of a try_lock_sql lock; one parameter (lock_key's value). Closing the connection is not
    enough on SQL Server: with ODBC connection pooling (pyodbc's default) the session, and its lock, outlive
    close()."""
    if _postgres():
        return f"SELECT pg_advisory_unlock{'_shared' if shared else ''}(%s)"
    return "EXEC sp_releaseapplock @Resource = %s, @LockOwner = 'Session'"


def lock_key(name: str) -> str | int:
    """try_lock_sql's parameter for a lock name: SQL Server takes the name; PostgreSQL a positive bigint."""
    if _postgres():
        return int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big") >> 1
    return name


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.db.dialect` (offline)
    """Offline self-check: the exact SQL each function emits on both engines, and the lock key's range."""
    from unittest.mock import patch

    with patch.dict(os.environ, {"AIDW_DB_ENGINE": "mssql"}):
        assert upsert("dbo.t", ["a", "b"], ["c"], set_now=["updated_at"]) == (
            "MERGE dbo.t WITH (HOLDLOCK) AS t USING (SELECT %s AS a, %s AS b, %s AS c) AS s"
            " ON t.a = s.a AND t.b = s.b"
            " WHEN MATCHED THEN UPDATE SET c = s.c, updated_at = SYSUTCDATETIME()"
            " WHEN NOT MATCHED THEN INSERT (a, b, c, updated_at) VALUES (s.a, s.b, s.c, SYSUTCDATETIME());"
        ), upsert("dbo.t", ["a", "b"], ["c"], set_now=["updated_at"])
        assert upsert("dbo.t", ["a"], ["a", "c"], insert_only=["d"]) == (
            "MERGE dbo.t WITH (HOLDLOCK) AS t USING (SELECT %s AS a, %s AS c, %s AS d) AS s ON t.a = s.a"
            " WHEN MATCHED THEN UPDATE SET a = s.a, c = s.c"
            " WHEN NOT MATCHED THEN INSERT (a, c, d) VALUES (s.a, s.c, s.d);"
        )
        assert insert_if_absent("dbo.t", ["a", "b", "c"], ["a", "b"]) == (
            "MERGE dbo.t WITH (HOLDLOCK) AS t USING (SELECT %s AS a, %s AS b, %s AS c) AS s"
            " ON t.a = s.a AND t.b = s.b"
            " WHEN NOT MATCHED THEN INSERT (a, b, c) VALUES (s.a, s.b, s.c);"
        )
        assert insert_returning("dbo.t", ["a", "b"], "id") == "INSERT INTO dbo.t (a, b) OUTPUT INSERTED.id VALUES (%s, %s)"
        assert insert_returning("dbo.t", ["a"], "id", "ts", rows=2) == (
            "INSERT INTO dbo.t (a) OUTPUT INSERTED.id, INSERTED.ts VALUES (%s), (%s)"
        )
        assert now() == "SYSUTCDATETIME()"
        assert "IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'schema_migrations'" in tracking_table_ddl()
        assert try_lock_sql(shared=True) == (
            "DECLARE @r int; EXEC @r = sp_getapplock @Resource = %s, @LockMode = 'Shared', @LockOwner = 'Session',"
            " @LockTimeout = 0; SELECT CASE WHEN @r >= 0 THEN 1 ELSE 0 END"
        )
        assert "@LockMode = 'Exclusive'" in try_lock_sql(shared=False)
        assert unlock_sql(shared=True) == unlock_sql(shared=False) == (
            "EXEC sp_releaseapplock @Resource = %s, @LockOwner = 'Session'"
        )
        assert lock_key("aidw-agent-running") == "aidw-agent-running"
    with patch.dict(os.environ, {"AIDW_DB_ENGINE": "postgres"}):
        assert upsert("dbo.t", ["a", "b"], ["c"], set_now=["updated_at"]) == (
            "INSERT INTO dbo.t (a, b, c, updated_at) VALUES (%s, %s, %s, timezone('utc', now()))"
            " ON CONFLICT (a, b) DO UPDATE SET c = EXCLUDED.c, updated_at = timezone('utc', now())"
        )
        assert upsert("dbo.t", ["a"], ["a", "c"], insert_only=["d"]) == (
            "INSERT INTO dbo.t (a, c, d) VALUES (%s, %s, %s) ON CONFLICT (a) DO UPDATE SET a = EXCLUDED.a, c = EXCLUDED.c"
        )
        assert insert_if_absent("dbo.t", ["a", "b", "c"], ["a", "b"]) == (
            "INSERT INTO dbo.t (a, b, c) VALUES (%s, %s, %s) ON CONFLICT (a, b) DO NOTHING"
        )
        assert insert_returning("dbo.t", ["a", "b"], "id") == "INSERT INTO dbo.t (a, b) VALUES (%s, %s) RETURNING id"
        assert insert_returning("dbo.t", ["a"], "id", "ts", rows=2) == (
            "INSERT INTO dbo.t (a) VALUES (%s), (%s) RETURNING id, ts"
        )
        assert now() == "timezone('utc', now())"
        assert tracking_table_ddl() == (
            "CREATE TABLE IF NOT EXISTS dbo.schema_migrations (filename VARCHAR(255) NOT NULL PRIMARY KEY,"
            " applied_at TIMESTAMP(0) NOT NULL DEFAULT timezone('utc', now()))"
        )
        assert try_lock_sql(shared=True) == "SELECT CASE WHEN pg_try_advisory_lock_shared(%s) THEN 1 ELSE 0 END"
        assert try_lock_sql(shared=False) == "SELECT CASE WHEN pg_try_advisory_lock(%s) THEN 1 ELSE 0 END"
        assert unlock_sql(shared=True) == "SELECT pg_advisory_unlock_shared(%s)"
        assert unlock_sql(shared=False) == "SELECT pg_advisory_unlock(%s)"
        key = lock_key("aidw-agent-running")
        assert isinstance(key, int) and 0 < key < 2**63, key
        assert migrations_dir() == MIGRATIONS / "postgres" and (migrations_dir() / "0001_baseline.sql").is_file()
    with patch.dict(os.environ, {"AIDW_DB_ENGINE": "mssql"}):
        assert (migrations_dir() / "0001_create_sessions.sql").is_file(), migrations_dir()
    # The bootstrap's exact SQL (db_bootstrap's self-check covers the quoting and the refused names).
    superuser, create_database, owner_statements = bootstrap_sql("ratifyr", "ratifyr_owner", "ratifyr_app", "o",
                                                                 "a\\b")
    assert superuser == [
        "DO $$BEGIN CREATE ROLE ratifyr_owner; EXCEPTION WHEN duplicate_object THEN NULL; END$$",
        "ALTER ROLE ratifyr_owner WITH LOGIN PASSWORD 'o'",
        "DO $$BEGIN CREATE ROLE ratifyr_app; EXCEPTION WHEN duplicate_object THEN NULL; END$$",
        "ALTER ROLE ratifyr_app WITH LOGIN PASSWORD  E'a\\\\b'",
    ], superuser
    assert create_database == "CREATE DATABASE ratifyr OWNER ratifyr_owner"
    assert owner_statements == [
        "CREATE EXTENSION IF NOT EXISTS citext",
        "CREATE SCHEMA IF NOT EXISTS dbo",
        "GRANT USAGE ON SCHEMA dbo, public TO ratifyr_app",
        "ALTER DEFAULT PRIVILEGES IN SCHEMA dbo, public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ratifyr_app",
        "ALTER DEFAULT PRIVILEGES IN SCHEMA dbo, public GRANT USAGE, SELECT ON SEQUENCES TO ratifyr_app",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA dbo, public TO ratifyr_app",
    ], owner_statements
    print("db.dialect self-check: ok")


if __name__ == "__main__":
    _demo()
