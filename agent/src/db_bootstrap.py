"""Self-host database bootstrap: docker-compose.yml's one-shot `migrate` service.

As the superuser `postgres` (POSTGRES_PASSWORD, the postgres image's own variable) it creates the owner role
(AIDW_DB_OWNER_USER, default ratifyr_owner) and the agent's role (AIDW_DB_USER, default ratifyr_app) if missing,
re-applies both passwords from the environment (so rotating one in `.env` and re-running `migrate` rotates it), and
creates the database owned by the owner role if missing; then, as the owner, it adds the citext extension and the
dbo schema and grants the agent's role row access to every table, present and future (dialect.bootstrap_sql).
Migrations run as the owner (db_migrate.run), so the agent's role owns nothing and the agent refuses to boot as
anything else (pool, E11). The agent itself never sees the superuser's password.

db_migrate's two-phase rule: a destructive (post-deploy) migration must never run while an agent that
may still read the dropped object is serving. Before migrating, this takes the agents' running lock
(config_secrets.RUNNING_LOCK) exclusively with no wait. Granted: no agent is running, so every pending
migration is applied (the lock is held meanwhile, so an agent starting now waits). Refused: an agent
is running, so only the additive pre-deploy prefix is applied and the rest wait for a run with the
agent stopped. SELF_HOSTING.md's upgrade is therefore `docker compose stop agent` then
`docker compose up -d`, which applies everything before the new agent starts.

The LangGraph saver's own setup follows the migrations (checkpoint.setup_postgres: its tables in schema public, which
the owner's default privileges reach), whether or not an agent runs: its migrations so far only add (Renovate holds
the saver's updates for a person), and an agent refuses to attach to tables behind the saver it runs.

Run: `cd agent && uv run python -m src.db_bootstrap --apply`. Without `--apply` it runs its offline
self-check.
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable
from typing import Any

from . import checkpoint, config, config_secrets, db_migrate
from .db import conn, dialect, pool

logger = logging.getLogger(__name__)

_CONNECT_ATTEMPTS = 30  # the server answers its healthcheck slightly before it accepts every login
_CONNECT_PAUSE_SECONDS = 2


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


def _bootstrap_postgres() -> None:
    """The roles and the database as the superuser, then the extension, schema and grants as the owner role."""
    database, owner, app = conn.pg_names()
    superuser, create_database, owner_statements = dialect.bootstrap_sql(
        database, owner, app, os.environ.get("AIDW_DB_OWNER_PASSWORD", ""), os.environ.get("AIDW_DB_PASSWORD", ""))
    connection = _retrying(lambda: conn.connect_postgres_superuser(timeout=config.AIDW_DB_CONNECT_TIMEOUT_SECONDS))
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


def run() -> list[str]:
    """Creates the database and its roles if missing, then applies the migrations: every one when no agent holds the
    running lock, only the additive pre-deploy ones while an agent runs; then the saver's tables. Returns the applied
    migration names."""
    _bootstrap_postgres()
    # As the agent's role: the lock lives in the agent's database.
    guard = pool.hold_lock(config_secrets.RUNNING_LOCK, shared=False, wait_seconds=0)
    try:
        if guard is None:
            logger.warning("an agent is running: applying only the additive (pre-deploy) migrations. Stop the "
                           "agent and run migrate again for the rest (SELF_HOSTING.md, Upgrade).")
        applied = db_migrate.run(pre_deploy=guard is None)
        checkpoint.setup_postgres()
        logger.info("checkpoint tables ready")
        return applied
    finally:
        if guard is not None:
            guard.release()


def _demo() -> None:  # pragma: no cover -- offline, never connects
    """Self-check (offline): both passwords are quoted as literals (dialect's self-check pins every statement), and an
    unsafe role or database name, an empty password, or a role shared or named postgres is refused."""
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
    print("db_bootstrap self-check: ok")


if __name__ == "__main__":  # pragma: no cover
    # `--apply` touches the database (compose's migrate service); a bare run is the offline self-check,
    # so CI's demo loop (every module with a _demo runs as `python -m`) never connects.
    import sys

    if sys.argv[1:] == ["--apply"]:
        from .env_bootstrap import bootstrap_env

        bootstrap_env()  # the repo-root .env, as main.py loads it: a dev machine keeps its AIDW_DB_* values there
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
