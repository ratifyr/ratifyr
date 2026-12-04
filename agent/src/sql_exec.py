"""One write statement on the shared aioodbc pool (session_store's), for the small settings tables
whose writers are each a single MERGE or UPDATE."""
from __future__ import annotations

from typing import Any

from . import session_store


async def execute(sql: str, *params: Any) -> None:
    """Runs `sql` with `params` on a pooled connection and cursor; the pool is autocommit, so the
    write is durable when this returns. Raises whatever the driver raises."""
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(sql, *params)
