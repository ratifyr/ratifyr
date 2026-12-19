"""Connection settings -- single place that knows how to reach the sessions DB, a PostgreSQL database. Used by
db/pool.py, db_migrate.py, db_bootstrap.py and checkpoint.py so none of them reinvents the connection string.

`pg_conninfo`: AIDW_DB_HOST, AIDW_DB_PORT, AIDW_DB_NAME and AIDW_DB_SSLMODE, as one of three roles: the agent's
(AIDW_DB_USER / AIDW_DB_PASSWORD), the schema owner's for migrate and bootstrap (AIDW_DB_OWNER_USER /
AIDW_DB_OWNER_PASSWORD), or the image's superuser `postgres` (POSTGRES_PASSWORD) for bootstrap alone. Reaching the
SQL Server an older install used is the move tool's alone (src/move_from_sqlserver.py).

These are boot values read straight from the process environment (public-release design D15),
never config.py `_SETTINGS`: the connection is needed before any settings session can be pinned (the
settings live in this database), and a password must not appear in, or be overridable from, the
Org Settings screen.
"""

from __future__ import annotations

import os

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo


def sql_server_signal() -> bool:
    """Whether the environment still names the SQL Server an install used before PostgreSQL (E10): any of
    AIDW_SQL_SERVER, AIDW_SQL_USER or MSSQL_SA_PASSWORD set (compose sets AIDW_SQL_SERVER while .env holds
    MSSQL_SA_PASSWORD). With it set, the agent stays in needs-move until the data has moved (main._await_database
    asks the database), whatever AIDW_DB_PASSWORD says."""
    return any(os.environ.get(name) for name in ("AIDW_SQL_SERVER", "AIDW_SQL_USER", "MSSQL_SA_PASSWORD"))


def needs_move() -> bool:
    """needs-move from the environment alone (E10): the SQL Server signal (sql_server_signal) with AIDW_DB_PASSWORD
    unset, an .env from before PostgreSQL. The agent then explains the one-time move (main.NEEDS_MOVE_TEXT) without
    connecting, and compose's migrate applies nothing, instead of retrying a database they have no settings for."""
    return not os.environ.get("AIDW_DB_PASSWORD") and sql_server_signal()


def pg_names() -> tuple[str, str, str]:
    """PostgreSQL's (database, owner role, agent role): AIDW_DB_NAME, AIDW_DB_OWNER_USER and AIDW_DB_USER, or their
    defaults ratifyr, ratifyr_owner and ratifyr_app."""
    return (os.environ.get("AIDW_DB_NAME") or "ratifyr", os.environ.get("AIDW_DB_OWNER_USER") or "ratifyr_owner",
            os.environ.get("AIDW_DB_USER") or "ratifyr_app")


def pg_conninfo(*, as_owner: bool = False, superuser: bool = False, dbname: str | None = None) -> str:
    """The libpq connection string for the agent's role; the schema owner's with `as_owner`; the superuser
    `postgres` with `superuser`. `dbname` replaces AIDW_DB_NAME. RuntimeError when that role's password is unset."""
    database, owner, app = pg_names()
    user, var = ("postgres", "POSTGRES_PASSWORD") if superuser else (
        (owner, "AIDW_DB_OWNER_PASSWORD") if as_owner else (app, "AIDW_DB_PASSWORD"))
    if not os.environ.get(var):
        raise RuntimeError(f"{var} is not set")
    return make_conninfo(host=os.environ.get("AIDW_DB_HOST") or "postgres", port=os.environ.get("AIDW_DB_PORT") or "5432",
                         dbname=dbname or database, user=user, password=os.environ[var],
                         sslmode=os.environ.get("AIDW_DB_SSLMODE") or "prefer")


def connect_postgres_superuser(*, timeout: int) -> psycopg.Connection:
    """An autocommit connection as superuser `postgres` to its maintenance database `postgres`, with a
    `timeout`-second connect timeout (db_bootstrap creates the roles and the database there)."""
    return psycopg.connect(pg_conninfo(superuser=True, dbname="postgres"), autocommit=True, connect_timeout=timeout)


def pg_literal(value: str) -> str:
    """`value` as a PostgreSQL string literal, quoted by psycopg: DDL such as ALTER ROLE ... PASSWORD takes no
    parameters."""
    return sql.Literal(value).as_string()


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.db.conn` (offline, never connects)
    """Offline self-check of needs_move and pg_conninfo; never connects."""
    from unittest.mock import patch

    # E10: an .env from before PostgreSQL (any SQL Server variable, no agent password) needs the move; PostgreSQL
    # settings do not.
    old = {"AIDW_DB_PASSWORD": "", "AIDW_SQL_SERVER": "", "AIDW_SQL_USER": "", "MSSQL_SA_PASSWORD": ""}
    for name in ("AIDW_SQL_SERVER", "AIDW_SQL_USER", "MSSQL_SA_PASSWORD"):
        with patch.dict(os.environ, {**old, name: "x"}):
            assert needs_move() and sql_server_signal(), name
        # The password set: not certain from the environment, but the signal stays (the agent asks the database).
        with patch.dict(os.environ, {**old, name: "x", "AIDW_DB_PASSWORD": "p"}):
            assert not needs_move() and sql_server_signal(), name
    with patch.dict(os.environ, old):
        assert not needs_move() and not sql_server_signal(), \
            "a fresh PostgreSQL install that lacks its password is not a move"
    _demo_postgres()
    print("db.conn self-check: ok")


def _demo_postgres() -> None:  # pragma: no cover -- part of _demo (offline)
    """pg_conninfo's defaults and its three roles, a missing password refused, and pg_literal's quoting."""
    from unittest.mock import patch

    from psycopg.conninfo import conninfo_to_dict

    names = ("AIDW_DB_HOST", "AIDW_DB_PORT", "AIDW_DB_NAME", "AIDW_DB_USER", "AIDW_DB_SSLMODE", "AIDW_DB_OWNER_USER")
    blank = {k: "" for k in names}
    with patch.dict(os.environ, {**blank, "AIDW_DB_PASSWORD": "a p'w", "AIDW_DB_OWNER_PASSWORD": "o",
                                 "POSTGRES_PASSWORD": "s"}):
        assert conninfo_to_dict(pg_conninfo()) == {"host": "postgres", "port": "5432", "dbname": "ratifyr",
                                                   "user": "ratifyr_app", "password": "a p'w", "sslmode": "prefer"}
        assert conninfo_to_dict(pg_conninfo(as_owner=True))["user"] == "ratifyr_owner"
        su = conninfo_to_dict(pg_conninfo(superuser=True, dbname="postgres"))
        assert (su["user"], su["dbname"]) == ("postgres", "postgres"), su
    with patch.dict(os.environ, {**blank, "AIDW_DB_HOST": "db", "AIDW_DB_PORT": "6543", "AIDW_DB_NAME": "x",
                                 "AIDW_DB_USER": "agent", "AIDW_DB_PASSWORD": "p", "AIDW_DB_SSLMODE": "require"}):
        assert conninfo_to_dict(pg_conninfo()) == {"host": "db", "port": "6543", "dbname": "x", "user": "agent",
                                                   "password": "p", "sslmode": "require"}
    with patch.dict(os.environ, {**blank, "AIDW_DB_PASSWORD": "p", "AIDW_DB_OWNER_PASSWORD": ""}):
        try:
            pg_conninfo(as_owner=True)
            raise AssertionError("an unset owner password must be refused")
        except RuntimeError as exc:
            assert "AIDW_DB_OWNER_PASSWORD" in str(exc)
    assert pg_literal("it's;x") == "'it''s;x'" and pg_literal("a\\b") == " E'a\\\\b'"


if __name__ == "__main__":
    _demo()
