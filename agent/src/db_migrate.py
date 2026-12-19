"""Tiny migration runner -- no ORM, no Alembic, just numbered .sql files plus a tracking table, connected
as the schema owner (pool.sync_tx(as_owner=True)). `agent/db/migrations/<engine>/*.sql` (dialect.migrations_dir)
is the single DDL source of truth for each engine.

Run: `cd agent && uv run python -m src.db_migrate` (deploy.yml's pre-swap step adds `--pre-deploy`).
"""

from __future__ import annotations

import argparse
import logging
from itertools import takewhile

from .db import dialect, pool

logger = logging.getLogger(__name__)

# A migration that is safe to apply while the OLD agent still serves traffic -- additive only: new
# tables, new nullable columns, new indexes -- says so with this exact first line. deploy.yml's
# pre-swap step (`--pre-deploy`, R63/R111) applies only those; anything that drops or renames waits
# for the post-deploy step, after the code that stopped using the object is live (0023's rule).
PRE_DEPLOY_MARKER = "-- aidw:pre-deploy"


def _is_pre_deploy(sql: str) -> bool:
    """Whether a migration's SQL opts into the pre-deploy pass: its first line is exactly
    PRE_DEPLOY_MARKER. Pure."""
    return sql.partition("\n")[0].strip() == PRE_DEPLOY_MARKER


def _pre_deploy_prefix(pending: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The leading run of pending (filename, sql) migrations marked PRE_DEPLOY_MARKER. It stops at
    the first unmarked file: filename order is apply order, so a marked file behind a destructive one
    waits with it. Pure."""
    return list(takewhile(lambda migration: _is_pre_deploy(migration[1]), pending))


def run(*, pre_deploy: bool = False) -> list[str]:
    """Applies every migration file not yet recorded, in filename order. Returns the filenames
    applied this run -- empty on a repeat run, since that's the idempotency contract.
    `pre_deploy` (deploy.yml, before the bicep revision swap): only _pre_deploy_prefix of them; the
    rest wait for the post-deploy run."""
    with pool.sync_tx(as_owner=True) as tx:
        tx.run_script(dialect.tracking_table_ddl())
    with pool.sync_tx(as_owner=True) as tx:
        applied = {row["filename"] for row in tx.fetch_all("SELECT filename FROM dbo.schema_migrations")}

    pending = [
        (path.name, path.read_text(encoding="utf-8"))
        for path in sorted(dialect.migrations_dir().glob("*.sql")) if path.name not in applied
    ]
    ready = _pre_deploy_prefix(pending) if pre_deploy else pending
    if len(ready) < len(pending):
        logger.info("%d migration(s) wait for the post-deploy run, starting at %s",
                    len(pending) - len(ready), pending[len(ready)][0])

    newly_applied: list[str] = []
    for name, sql in ready:
        with pool.sync_tx(as_owner=True) as tx:  # one transaction per file: its DDL and its tracking row
            tx.run_script(sql)
            tx.execute("INSERT INTO dbo.schema_migrations (filename) VALUES (%s)", name)
        newly_applied.append(name)
        logger.info("applied migration %s", name)
    return newly_applied


def _demo() -> None:
    """Offline self-check of the pre-deploy rule (R111) -- its __main__ migrates a live DB, so run it as
    `cd agent && uv run python -c "from src import db_migrate; db_migrate._demo()"`."""
    marked = f"{PRE_DEPLOY_MARKER}\nALTER TABLE dbo.t ADD c INT NULL;"
    pending = [
        ("0024_a.sql", marked), ("0025_b.sql", marked.replace("\n", "\r\n")),
        ("0026_drop.sql", "-- drops a column\nALTER TABLE dbo.t DROP COLUMN c;"), ("0027_c.sql", marked),
    ]
    assert [name for name, _ in _pre_deploy_prefix(pending)] == ["0024_a.sql", "0025_b.sql"], (
        "stops at the first unmarked file: 0027 waits behind 0026 for the post-deploy run")
    assert _pre_deploy_prefix(pending[2:]) == [] and _pre_deploy_prefix([]) == []
    assert not _is_pre_deploy(f"-- note\n{PRE_DEPLOY_MARKER}\n"), "only the first line declares it"
    on_disk = {path.name: path.read_text(encoding="utf-8") for path in (dialect.MIGRATIONS / "mssql").glob("*.sql")}
    assert not _is_pre_deploy(on_disk["0023_drop_projects.sql"]), "0023 drops a column: only after the code stopped reading it"
    assert _is_pre_deploy(on_disk["0024_metrics_reports.sql"]) and _is_pre_deploy(on_disk["0025_auth_posture_and_roles.sql"])
    assert _is_pre_deploy(on_disk["0026_access_matrices.sql"]) and not _is_pre_deploy(on_disk["0027_drop_repo_access_matrix.sql"]), (
        "0026 is additive; 0027 drops a table, so it waits for the post-deploy run")
    baseline = (dialect.MIGRATIONS / "postgres" / "0001_baseline.sql").read_text(encoding="utf-8")
    assert _is_pre_deploy(baseline), "the PostgreSQL baseline only creates, so it may run before the agent swaps"
    print("db_migrate self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.db_migrate [--pre-deploy]
    # argparse, not a bare argv check: a mistyped flag must stop here, never migrate everything early.
    parser = argparse.ArgumentParser(description="Apply the pending agent/db/migrations/<engine>/*.sql files.")
    parser.add_argument(
        "--pre-deploy", action="store_true",
        help="apply only the leading pending files marked as safe before the new agent serves traffic",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    applied_now = run(pre_deploy=args.pre_deploy)
    if applied_now:
        print(f"applied {len(applied_now)} migration(s): {', '.join(applied_now)}")
    else:
        print("schema up to date, nothing to apply")
