"""The Code Health section cache (dbo.code_health_cache, `agent/db/migrations/postgres/0001_baseline.sql`),
design spec 2026-10-08 section 5.1.

One section per (owner, repo, sha, toolchain digest, settings digest). Whichever scope computes it
first writes it; every later reader, light report or full run, renders that same row. No writer
column partitions it: a section is written only from an exclusive scan, in a run's sandbox as in
the light job's (Auth Phase 3a, ruling P23 -- code_health.compute_code_health). That is what
makes the two scopes' Code Health byte-identical for one commit. A row is never replaced (first
writer wins), so a caller that just computed a section must re-read it with get_section and render
what the table holds, not what it computed.

Offline self-check (a fake pool stands in for SQL): `cd agent && uv run python -m src.code_health_cache`.
"""

from __future__ import annotations

import json

from .db import dialect, pool

_KEY_COLS = ["owner", "repo", "sha", "toolchain_digest", "settings_digest"]
_KEY_WHERE = "owner = %s AND repo = %s AND sha = %s AND toolchain_digest = %s AND settings_digest = %s"


async def get_section(owner: str, repo: str, sha: str, toolchain_digest: str, settings_digest: str) -> dict | None:
    """The cached Code Health section for this exact key (repo, commit, toolchain digest, settings digest), or None on a miss."""
    text = await pool.fetch_val(
        f"SELECT section_json FROM dbo.code_health_cache WHERE {_KEY_WHERE}",
        owner, repo, sha, toolchain_digest, settings_digest,
    )
    return json.loads(text) if text is not None else None


async def put_section(
    owner: str, repo: str, sha: str, toolchain_digest: str, settings_digest: str, section: dict,
) -> None:
    """Insert unless the key already exists (first writer wins; dialect.insert_if_absent makes two concurrent
    writers for one key safe instead of a primary-key violation)."""
    # ponytail: no eviction -- one row per scanned commit per toolchain/settings change. Add an age
    # sweep if the table's size ever matters.
    text = json.dumps(section, sort_keys=True, separators=(",", ":"), allow_nan=False)
    await pool.execute(
        dialect.insert_if_absent("dbo.code_health_cache", [*_KEY_COLS, "section_json"], _KEY_COLS),
        owner, repo, sha, toolchain_digest, settings_digest, text,
    )


def _demo() -> None:
    """Offline self-check against the fake DB: a put section is read back under the same key and missed under any other."""
    import asyncio

    from .metrics_report_store import _FakeDb

    key = ("octo", "notes", "abc123", "t" * 64, "s" * 64)
    section = {"sha": "abc123", "category": {"key": "code_health", "score": 84}, "findings": []}

    fake = _FakeDb()
    with fake.patched():
        asyncio.run(put_section(*key, section))
    (sql, params), = fake.calls
    first_writer_wins = dialect.insert_if_absent("dbo.code_health_cache", [*_KEY_COLS, "section_json"], _KEY_COLS)
    assert sql == first_writer_wins, sql
    assert params == (*key, '{"category":{"key":"code_health","score":84},"findings":[],"sha":"abc123"}'), params

    fake = _FakeDb(row=params[-1])
    with fake.patched():
        assert asyncio.run(get_section(*key)) == section
    assert fake.calls == [(f"SELECT section_json FROM dbo.code_health_cache WHERE {_KEY_WHERE}", key)]
    with _FakeDb(row=None).patched():
        assert asyncio.run(get_section(*key)) is None
    print("code_health_cache self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.code_health_cache
    _demo()
