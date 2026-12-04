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

Run: `cd agent && uv run python -m src.db_bootstrap --apply`. Without `--apply` it runs its offline
self-check.
"""

from __future__ import annotations

import logging
import os
import re
import time

from . import config_secrets, db, db_migrate

logger = logging.getLogger(__name__)

_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")  # bracketed into DDL, so validated first
_CONNECT_ATTEMPTS = 30  # mssql answers its healthcheck slightly before it accepts every login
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


def _connect_as_sa(database: str):
    """An autocommit pyodbc connection to `database` as the SQL Server sa login (MSSQL_SA_PASSWORD), retried
    while the server is still starting; raises once the attempts run out."""
    import pyodbc

    dsn = db.sql_login_connection_string(user="sa", password=os.environ.get("MSSQL_SA_PASSWORD", ""), database=database)
    for attempt in range(1, _CONNECT_ATTEMPTS + 1):
        try:
            return pyodbc.connect(dsn, autocommit=True, timeout=5)
        except pyodbc.Error as exc:
            if attempt == _CONNECT_ATTEMPTS:
                raise
            logger.info("mssql not accepting logins yet (%s); retrying", exc.args[0] if exc.args else exc)
            time.sleep(_CONNECT_PAUSE_SECONDS)
    raise AssertionError("unreachable")


def run() -> list[str]:
    """Creates the database, the agent's SQL login and its db_owner user if missing, then applies the
    migrations: every one when no agent holds the running lock, only the additive pre-deploy ones while an agent
    runs. Returns the applied migration names."""
    database = os.environ.get("AIDW_SQL_DATABASE") or "ratifyr"
    login = os.environ.get("AIDW_SQL_USER", "")
    master, inside = bootstrap_statements(database, login, os.environ.get("AIDW_SQL_PASSWORD", ""))
    conn = _connect_as_sa("master")
    try:
        for statement in master:
            conn.execute(statement)
    finally:
        conn.close()
    conn = _connect_as_sa(database)
    try:
        for statement in inside:
            conn.execute(statement)
    finally:
        conn.close()
    logger.info("database %s and login %s ready", database, login)
    guard = db.connect()  # as the agent's login: the lock lives in the agent's database
    guard.autocommit = True
    try:
        status = guard.cursor().execute(
            config_secrets._APPLOCK_SQL, config_secrets.RUNNING_LOCK, "Exclusive", 0).fetchone()[0]
        agent_running = status < 0
        if agent_running:
            logger.warning("an agent is running: applying only the additive (pre-deploy) migrations. Stop the "
                           "agent and run migrate again for the rest (SELF_HOSTING.md, Upgrade).")
        return db_migrate.run(pre_deploy=agent_running)
    finally:
        guard.close()  # releases the exclusive lock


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
    print("db_bootstrap self-check: ok")


if __name__ == "__main__":  # pragma: no cover
    # `--apply` touches the database (compose's migrate service); a bare run is the offline self-check,
    # so CI's demo loop (every module with a _demo runs as `python -m`) never connects.
    import sys

    if sys.argv[1:] == ["--apply"]:
        logging.basicConfig(level=logging.INFO)
        applied = run()
        print(f"applied {len(applied)} migration(s): {', '.join(applied)}" if applied else "schema up to date, nothing to apply")
    elif not sys.argv[1:]:
        _demo()
    else:
        sys.exit("usage: python -m src.db_bootstrap [--apply]")
