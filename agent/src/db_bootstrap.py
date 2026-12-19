"""Self-host database bootstrap: docker-compose.yml's one-shot `migrate` service.

As `sa` (MSSQL_SA_PASSWORD, the variable the mssql image itself reads) it creates the database and
a non-sa login that owns it, if missing, and re-applies that login's password from the environment
(so rotating AIDW_SQL_PASSWORD in `.env` and re-running `migrate` rotates it); then, as that login,
it applies every pending migration (db_migrate.run). The agent itself never sees the sa password.

db_migrate's two-phase rule: a destructive (post-deploy) migration must never run while an agent that
may still read the dropped object is serving. Before migrating, this takes the agents' running lock
(config_secrets.RUNNING_LOCK) exclusively with no wait. Granted: no agent is running, so every pending
migration is applied (the lock is held meanwhile, so an agent starting now waits). Refused: an agent
is running, so only the additive pre-deploy prefix is applied and the rest wait for a run with the
agent stopped. SELF_HOSTING.md's upgrade is therefore `docker compose stop agent` then
`docker compose up -d`, which applies everything before the new agent starts.

PostgreSQL (AIDW_DB_ENGINE=postgres): as the superuser `postgres` (POSTGRES_PASSWORD, the postgres image's own
variable) it creates the owner role (AIDW_DB_OWNER_USER, default ratifyr_owner) and the agent's role
(AIDW_DB_USER, default ratifyr_app) if missing, re-applies both passwords from the environment, and creates the
database owned by the owner role if missing; then, as the owner, it adds the citext extension and the dbo schema
and grants the agent's role row access to every table, present and future (dialect.bootstrap_sql). Migrations run
as the owner, so the agent's role owns nothing and the agent refuses to boot as anything else (pool, E11). The
running lock and the migrations follow, as above, and then the LangGraph saver's own setup (checkpoint.setup_postgres:
its tables in schema public, which those default privileges reach), whether or not an agent runs: its migrations
so far only add (Renovate holds the saver's updates for a person), and an agent refuses to attach to tables behind
the saver it runs.

Run: `cd agent && uv run python -m src.db_bootstrap --apply`. Without `--apply` it runs its offline
self-check.
"""

from __future__ import annotations

import logging
import os
import re
import time
from collections.abc import Callable
from typing import Any

from . import checkpoint, config_secrets, db, db_migrate
from .db import conn, dialect, pool

logger = logging.getLogger(__name__)

_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")  # bracketed into DDL, so validated first
_CONNECT_ATTEMPTS = 30  # the server answers its healthcheck slightly before it accepts every login
_CONNECT_PAUSE_SECONDS = 2


def _literal(value: str) -> str:
    """An N'...' literal: DDL such as CREATE LOGIN ... WITH PASSWORD cannot take parameters."""
    return "N'" + value.replace("'", "''") + "'"


def bootstrap_statements(database: str, login: str, password: str) -> tuple[list[str], list[str]]:
    """(statements in master, statements in the database). Pure."""
    for kind, name in (("database", database), ("login", login)):
        if not _NAME.fullmatch(name):
            raise ValueError(f"{kind} name {name!r} must be letters, digits and _ (starting with a letter)")
    if login.lower() == "sa":
        raise ValueError("AIDW_SQL_USER must not be sa: the agent gets its own login")
    if not password:
        raise ValueError("AIDW_SQL_PASSWORD is empty")
    master = [
        f"IF DB_ID({_literal(database)}) IS NULL CREATE DATABASE [{database}]",
        (f"IF SUSER_ID({_literal(login)}) IS NULL CREATE LOGIN [{login}] WITH PASSWORD = {_literal(password)} "
         f"ELSE ALTER LOGIN [{login}] WITH PASSWORD = {_literal(password)}"),
    ]
    inside = [
        f"IF USER_ID({_literal(login)}) IS NULL CREATE USER [{login}] FOR LOGIN [{login}]",
        f"IF IS_ROLEMEMBER('db_owner', {_literal(login)}) = 0 ALTER ROLE db_owner ADD MEMBER [{login}]",
    ]
    return master, inside


def _retrying(connect: Callable[[], Any]) -> Any:
    """connect(), retried while the server is still starting; raises once the attempts run out."""
    for attempt in range(1, _CONNECT_ATTEMPTS + 1):
        try:
            return connect()
        except pool.Error as exc:
            if attempt == _CONNECT_ATTEMPTS:
                raise
            logger.info("database not accepting logins yet (%s); retrying", exc.args[0] if exc.args else exc)
            time.sleep(_CONNECT_PAUSE_SECONDS)
    raise AssertionError("unreachable")


def _connect_as_sa(database: str) -> Any:
    """An autocommit connection to `database` as the SQL Server sa login (MSSQL_SA_PASSWORD), retried while the
    server is still starting."""
    return _retrying(lambda: db.connect_sql_login(user="sa", password=os.environ.get("MSSQL_SA_PASSWORD", ""),
                                                  database=database, timeout=5))


def _bootstrap_postgres() -> None:
    """The roles and the database as the superuser, then the extension, schema and grants as the owner role."""
    database, owner, app = conn.pg_names()
    superuser, create_database, owner_statements = dialect.bootstrap_sql(
        database, owner, app, os.environ.get("AIDW_DB_OWNER_PASSWORD", ""), os.environ.get("AIDW_DB_PASSWORD", ""))
    connection = _retrying(lambda: conn.connect_postgres_superuser(timeout=5))
    try:
        for statement in superuser:
            connection.execute(statement)
        if not connection.execute(dialect.DATABASE_EXISTS, (database,)).fetchone():
            connection.execute(create_database)
    finally:
        connection.close()
    with pool.sync_tx(as_owner=True) as tx:
        for statement in owner_statements:
            tx.run_script(statement)
    logger.info("database %s, owner role %s and agent role %s ready", database, owner, app)


def _bootstrap_mssql() -> None:
    """The database, the agent's SQL login and its db_owner user, as sa."""
    database = os.environ.get("AIDW_SQL_DATABASE") or "ratifyr"
    login = os.environ.get("AIDW_SQL_USER", "")
    master, inside = bootstrap_statements(database, login, os.environ.get("AIDW_SQL_PASSWORD", ""))
    connection = _connect_as_sa("master")
    try:
        for statement in master:
            connection.execute(statement)
    finally:
        connection.close()
    connection = _connect_as_sa(database)
    try:
        for statement in inside:
            connection.execute(statement)
    finally:
        connection.close()
    logger.info("database %s and login %s ready", database, login)


def run() -> list[str]:
    """Creates the database and its logins or roles if missing, then applies the migrations: every one when no
    agent holds the running lock, only the additive pre-deploy ones while an agent runs. Returns the applied
    migration names."""
    if db.engine() == "postgres":
        _bootstrap_postgres()
    else:
        _bootstrap_mssql()
    # As the agent's login or role: the lock lives in the agent's database.
    guard = pool.hold_lock(config_secrets.RUNNING_LOCK, shared=False, wait_seconds=0)
    try:
        if guard is None:
            logger.warning("an agent is running: applying only the additive (pre-deploy) migrations. Stop the "
                           "agent and run migrate again for the rest (SELF_HOSTING.md, Upgrade).")
        applied = db_migrate.run(pre_deploy=guard is None)
        if db.engine() == "postgres":
            checkpoint.setup_postgres()
            logger.info("checkpoint tables ready")
        return applied
    finally:
        if guard is not None:
            guard.release()


def _demo() -> None:  # pragma: no cover -- offline, never connects
    """Self-check (offline): the bootstrap statements quote names and passwords safely, and an unsafe database
    or login name is refused."""
    master, inside = bootstrap_statements("ratifyr", "ratifyr", "it's;}x")
    assert master[0] == "IF DB_ID(N'ratifyr') IS NULL CREATE DATABASE [ratifyr]", master
    assert "WITH PASSWORD = N'it''s;}x'" in master[1] and "ELSE ALTER LOGIN [ratifyr]" in master[1], master[1]
    assert inside[0].endswith("CREATE USER [ratifyr] FOR LOGIN [ratifyr]") and "db_owner" in inside[1]
    for bad in ("ratifyr]; DROP TABLE x--", "1db", "", "a b"):
        try:
            bootstrap_statements(bad, "ratifyr", "p")
            raise AssertionError(f"database name {bad!r} must be refused")
        except ValueError:
            pass
    for refused in (("ratifyr", "sa", "p"), ("ratifyr", "SA", "p"), ("ratifyr", "ratifyr", "")):
        try:
            bootstrap_statements(*refused)
            raise AssertionError(f"{refused} must be refused")
        except ValueError:
            pass
    _demo_postgres()
    print("db_bootstrap self-check: ok")


def _demo_postgres() -> None:  # pragma: no cover -- part of _demo (offline)
    """PostgreSQL: both passwords are quoted as literals (dialect's self-check pins every statement), and an unsafe
    role or database name, an empty password, or a role shared or named postgres is refused."""
    superuser, _, owner_statements = dialect.bootstrap_sql("ratifyr", "ratifyr_owner", "ratifyr_app", "it's;x",
                                                           "it's;x")
    assert superuser[1] == "ALTER ROLE ratifyr_owner WITH LOGIN PASSWORD 'it''s;x'", superuser
    assert superuser[3] == "ALTER ROLE ratifyr_app WITH LOGIN PASSWORD 'it''s;x'", superuser
    assert all("it's" not in statement for statement in superuser + owner_statements)
    for bad in (("ratifyr", "ratifyr_owner", "ratifyr_app; DROP ROLE x"), ("ratifyr", "Ratifyr_owner", "ratifyr_app"),
                ("ratifyr", "ratifyr_owner", "1app"), ("ratifyr", "ratifyr_owner", "a" * 64),
                ("rat ifyr", "ratifyr_owner", "ratifyr_app"), ("ratifyr", "ratifyr_app", "ratifyr_app"),
                ("ratifyr", "postgres", "ratifyr_app")):
        try:
            dialect.bootstrap_sql(*bad, "p", "p")
            raise AssertionError(f"{bad} must be refused")
        except ValueError:
            pass
    for passwords in (("", "p"), ("p", "")):
        try:
            dialect.bootstrap_sql("ratifyr", "ratifyr_owner", "ratifyr_app", *passwords)
            raise AssertionError("an empty password must be refused")
        except ValueError:
            pass


if __name__ == "__main__":  # pragma: no cover
    # `--apply` touches the database (compose's migrate service); a bare run is the offline self-check,
    # so CI's demo loop (every module with a _demo runs as `python -m`) never connects.
    import sys

    if sys.argv[1:] == ["--apply"] and conn.needs_move():
        # E10: an install still on SQL Server, before selfhost-init added the PostgreSQL passwords. Succeeding lets
        # the agent start and explain (main.NEEDS_MOVE_TEXT); failing would stop the whole stack with less said.
        print("nothing applied: the data is still on SQL Server and has to be moved first (SELF_HOSTING.md, Upgrade)")
    elif sys.argv[1:] == ["--apply"]:
        logging.basicConfig(level=logging.INFO)
        applied = run()
        print(f"applied {len(applied)} migration(s): {', '.join(applied)}" if applied else "schema up to date, nothing to apply")
    elif not sys.argv[1:]:
        _demo()
    else:
        sys.exit("usage: python -m src.db_bootstrap [--apply]")
