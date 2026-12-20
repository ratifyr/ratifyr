"""The one place for engine-specific SQL: each function returns a PostgreSQL statement with `%s` placeholders.
Store modules build their SQL here and in plain ANSI, so the engine's own syntax stays in one file
(scripts/check-db-portability.mjs)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from pathlib import Path

from . import conn

MIGRATIONS = Path(__file__).resolve().parents[2] / "db" / "migrations"  # agent/db/migrations/postgres/*.sql
_ROLE = re.compile(r"[a-z][a-z0-9_]{0,62}")  # PostgreSQL names written into DDL unquoted, so validated first
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?")  # a [schema.]table or a column


def _names(table: str, *columns: Sequence[str]) -> None:
    """The builders write table and column names into the SQL unquoted (values are always %s parameters), so
    anything but a plain name is refused."""
    for name in (table, *(c for cols in columns for c in cols)):
        if not _NAME.fullmatch(name):
            raise ValueError(f"not a plain SQL name: {name!r}")


def upsert(table: str, key_cols: Sequence[str], set_cols: Sequence[str], *, set_now: Sequence[str] = (),
           insert_only: Sequence[str] = ()) -> str:
    """Insert a row, or update `set_cols` when its `key_cols` exist; `set_now` columns get the current UTC time
    on both paths, and `insert_only` columns are written by the insert alone. A key column also named in
    `set_cols` is rewritten on a match (its stored spelling, where keys match case-insensitively). Parameters:
    `key_cols`, the other `set_cols`, then `insert_only`."""
    if not set_cols and not set_now:
        raise ValueError("an upsert with nothing to update is insert_if_absent")
    _names(table, key_cols, set_cols, set_now, insert_only)
    cols, stamp = list(dict.fromkeys([*key_cols, *set_cols, *insert_only])), now()
    values = ", ".join(["%s"] * len(cols) + [stamp] * len(set_now))
    updates = ", ".join([f"{c} = EXCLUDED.{c}" for c in set_cols] + [f"{c} = {stamp}" for c in set_now])
    return (f"INSERT INTO {table} ({', '.join([*cols, *set_now])}) VALUES ({values})"
            f" ON CONFLICT ({', '.join(key_cols)}) DO UPDATE SET {updates}")


def insert_if_absent(table: str, cols: Sequence[str], key_cols: Sequence[str]) -> str:
    """Insert a row unless its `key_cols` exist (the first writer wins). Parameters in `cols` order."""
    _names(table, cols, key_cols)
    return (f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})"
            f" ON CONFLICT ({', '.join(key_cols)}) DO NOTHING")


def insert_returning(table: str, cols: Sequence[str], *returning: str, rows: int = 1) -> str:
    """Insert `rows` rows and return each one's `returning` columns (fetch_val for one value, fetch_one or
    fetch_all for more). Parameters in `cols` order, row after row. The returned rows' order is not promised for
    several rows: sort them by an identity column."""
    _names(table, cols, returning)
    values = ", ".join([f"({', '.join(['%s'] * len(cols))})"] * rows)
    return f"INSERT INTO {table} ({', '.join(cols)}) VALUES {values} RETURNING {', '.join(returning)}"


def now() -> str:
    """The current UTC time as a naive timestamp."""
    return "timezone('utc', now())"


def tracking_table_ddl() -> str:
    """db_migrate's tracking table dbo.schema_migrations (one row per applied migration file), created only when
    it is missing."""
    return ("CREATE TABLE IF NOT EXISTS dbo.schema_migrations (filename VARCHAR(255) NOT NULL PRIMARY KEY,"
            f" applied_at TIMESTAMP(0) NOT NULL DEFAULT {now()})")


def migrations_dir() -> Path:
    """db_migrate's folder of numbered .sql files."""
    return MIGRATIONS / "postgres"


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
    return f"SELECT CASE WHEN pg_try_advisory_lock{'_shared' if shared else ''}(%s) THEN 1 ELSE 0 END"


def unlock_sql(shared: bool) -> str:
    """Release one hold of a try_lock_sql lock; one parameter (lock_key's value)."""
    return f"SELECT pg_advisory_unlock{'_shared' if shared else ''}(%s)"


def lock_key(name: str) -> int:
    """try_lock_sql's parameter for a lock name: a positive bigint from its hash."""
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big") >> 1


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.db.dialect` (offline)
    """Offline self-check: the exact SQL each function emits, and the lock key's range."""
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
    for bad in (lambda: upsert("dbo.t; DROP TABLE x", ["a"], ["b"]), lambda: insert_if_absent("dbo.t", ["a b"], ["a"]),
                lambda: insert_returning("dbo.t", ["a"], "id) RETURNING (x"), lambda: upsert("t", ["a"], ["b"], set_now=["c--"])):
        try:
            bad()
        except ValueError:
            continue
        raise AssertionError("a name that is not a plain SQL name was written into the SQL")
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
