"""The database layer. `conn`: connection settings and the engine; `pool`: the app's pool, transactions and
locks; `dialect`: the engine-specific SQL (scripts/check-db-portability.mjs keeps drivers and engine SQL here). conn's names are
re-exported here, so `from . import db; db.connect()` keeps working."""

from .conn import (
    MODES, connect, connect_sql_login, connection_kwargs, engine, is_azure, mode, sql_login_connection_string,
)

__all__ = ["MODES", "connect", "connect_sql_login", "connection_kwargs", "engine", "is_azure", "mode",
           "sql_login_connection_string"]
