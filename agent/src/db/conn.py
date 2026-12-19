"""Connection settings -- single place that knows how to reach the sessions DB, and which engine it
is (`engine()`, AIDW_DB_ENGINE). Used by db/pool.py, db_migrate.py, db_bootstrap.py, session_store.py
and health_report_store.py so none of them reinvents the auth-mode branch.

PostgreSQL (`pg_conninfo`): AIDW_DB_HOST, AIDW_DB_PORT, AIDW_DB_NAME and AIDW_DB_SSLMODE, as one of three
roles: the agent's (AIDW_DB_USER / AIDW_DB_PASSWORD), the schema owner's for migrate and bootstrap
(AIDW_DB_OWNER_USER / AIDW_DB_OWNER_PASSWORD), or the image's superuser `postgres` (POSTGRES_PASSWORD) for
bootstrap alone.

SQL Server: three modes, chosen by AIDW_SQL_AUTH (when unset: `azure-token` if AZURE_SQL_SERVER is set, else
`sql-login` if AIDW_SQL_USER is set, else `windows` -- exactly what existing deployments infer today):

- `windows`: Windows Trusted_Connection to AIDW_SQL_LOCAL_SERVER / AIDW_SQL_LOCAL_DATABASE (local
  dev against an already-provisioned localhost `Ai-Dev-Workflow` DB; no secrets involved).
- `azure-token` (the hosted edition): AAD auth via a token fetched ourselves with
  DefaultAzureCredential and handed to pyodbc via SQL_COPT_SS_ACCESS_TOKEN -- NOT driver-native
  ActiveDirectoryMsi, which has a documented history of breaking against Container Apps'
  App-Service-style managed-identity endpoint (IDENTITY_ENDPOINT/IDENTITY_HEADER).
- `sql-login` (self-host compose): AIDW_SQL_USER / AIDW_SQL_PASSWORD against AIDW_SQL_SERVER /
  AIDW_SQL_DATABASE.

These are boot values read straight from the process environment (public-release design D15),
never config.py `_SETTINGS`: the connection is needed before any settings session can be pinned (the
settings live in this database), and a password must not appear in, or be overridable from, the
Org Settings screen.
"""

from __future__ import annotations

import os
import struct
from typing import Literal

import psycopg
import pyodbc
from psycopg import sql
from psycopg.conninfo import make_conninfo

_DRIVER = "{ODBC Driver 18 for SQL Server}"
_SQL_COPT_SS_ACCESS_TOKEN = 1256
MODES = ("windows", "azure-token", "sql-login")


def engine() -> Literal["mssql", "postgres"]:
    """The database engine: AIDW_DB_ENGINE, `postgres` when unset (ValueError on any other value)."""
    value = os.environ.get("AIDW_DB_ENGINE", "").strip().lower() or "postgres"
    if value == "mssql":
        return "mssql"
    if value == "postgres":
        return "postgres"
    raise ValueError(f"AIDW_DB_ENGINE={value!r}: expected mssql or postgres")


def needs_move() -> bool:
    """Whether the environment still describes a SQL Server install from before PostgreSQL (E10): engine postgres,
    AIDW_DB_PASSWORD unset, and any of AIDW_SQL_SERVER, AIDW_SQL_USER or MSSQL_SA_PASSWORD set. The agent then
    explains the one-time move (main.NEEDS_MOVE_TEXT) and compose's migrate applies nothing, instead of retrying a
    database they have no settings for."""
    return (engine() == "postgres" and not os.environ.get("AIDW_DB_PASSWORD")
            and any(os.environ.get(name) for name in ("AIDW_SQL_SERVER", "AIDW_SQL_USER", "MSSQL_SA_PASSWORD")))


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
        raise RuntimeError(f"{var} is not set (AIDW_DB_ENGINE=postgres)")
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
    """The SQL-login string; the keyword arguments let db_bootstrap connect as `sa` to `master`."""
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
    """An autocommit connection as SQL login `user` to `database`, with a `timeout`-second login timeout (db_bootstrap
    connects as sa)."""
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


def is_azure() -> bool:
    """Whether connections authenticate to Azure SQL with a managed-identity token."""
    return mode() == "azure-token"


def connection_kwargs() -> dict:
    """dsn/attrs_before for aioodbc.create_pool() and connect() -- the one place the mode branches."""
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
    """Sync connection -- the migration runner, the rekey lock and session_store's self-check use
    this directly. `timeout`: the login timeout in seconds (the boot probe keeps it short so an
    unreachable database fails fast instead of hanging on the driver's default)."""
    kwargs = connection_kwargs()
    extra = {"timeout": timeout} if timeout is not None else {}
    return pyodbc.connect(kwargs["dsn"], attrs_before=kwargs.get("attrs_before"), **extra)


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.db.conn` (offline, never connects)
    """Offline self-check of mode selection and every connection string; never connects."""
    from unittest.mock import patch

    def env(**values: str) -> dict[str, str]:
        """An environment with every SQL variable cleared and `values` set, so each case starts clean."""
        # Empty means unset (the code reads `get(...) or default`), so every case starts clean.
        base = {k: "" for k in ("AIDW_SQL_AUTH", "AZURE_SQL_SERVER", "AZURE_SQL_DATABASE", "AIDW_SQL_USER",
                                "AIDW_SQL_PASSWORD", "AIDW_SQL_SERVER", "AIDW_SQL_DATABASE",
                                "AIDW_SQL_LOCAL_SERVER", "AIDW_SQL_LOCAL_DATABASE", "AIDW_SQL_TRUST_SERVER_CERTIFICATE")}
        return {**base, **values}

    # Inferred mode = what deployments infer today; an explicit AIDW_SQL_AUTH wins.
    with patch.dict(os.environ, env()):
        assert mode() == "windows"
        dsn = connection_kwargs()["dsn"]
        assert "Trusted_Connection=yes" in dsn and "SERVER=localhost" in dsn and "Ai-Dev-Workflow" in dsn, dsn
    with patch.dict(os.environ, env(AZURE_SQL_SERVER="x.database.windows.net", AZURE_SQL_DATABASE="d")):
        assert mode() == "azure-token" and is_azure()
        assert _azure_connection_string() == f"DRIVER={_DRIVER};SERVER=x.database.windows.net;DATABASE=d;Encrypt=yes;"
    with patch.dict(os.environ, env(AIDW_SQL_USER="ratifyr", AIDW_SQL_PASSWORD="p")):
        assert mode() == "sql-login" and not is_azure()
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
    # The engine: postgres when unset or empty, either name in any case, anything else refused.
    for raw, want in (("", "postgres"), (" MSSQL ", "mssql"), (" Postgres ", "postgres")):
        with patch.dict(os.environ, {"AIDW_DB_ENGINE": raw}):
            assert engine() == want, raw
    with patch.dict(os.environ, {"AIDW_DB_ENGINE": "sqlite"}):
        try:
            engine()
            raise AssertionError("an unknown engine must be refused")
        except ValueError as exc:
            assert "postgres" in str(exc)
    # E10: an .env from before PostgreSQL (any SQL Server variable, no agent password) needs the move; PostgreSQL
    # settings, or the mssql engine chosen on purpose, do not.
    old = {"AIDW_DB_ENGINE": "", "AIDW_DB_PASSWORD": "", "AIDW_SQL_SERVER": "", "AIDW_SQL_USER": "",
           "MSSQL_SA_PASSWORD": ""}
    for name in ("AIDW_SQL_SERVER", "AIDW_SQL_USER", "MSSQL_SA_PASSWORD"):
        with patch.dict(os.environ, {**old, name: "x"}):
            assert needs_move(), name
        with patch.dict(os.environ, {**old, name: "x", "AIDW_DB_PASSWORD": "p"}):
            assert not needs_move(), name
        with patch.dict(os.environ, {**old, name: "x", "AIDW_DB_ENGINE": "mssql"}):
            assert not needs_move(), name
    with patch.dict(os.environ, old):
        assert not needs_move(), "a fresh PostgreSQL install that lacks its password is not a move"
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
