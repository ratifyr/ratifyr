"""Platform secrets in the database (public-release design D15; dbo.platform_secrets, migration 0034).

One store for both editions -- no product code reads a Key Vault. Values are sealed with
config_secrets' AES-GCM primitive under AIDW_CONFIG_SECRET_KEY, AAD = "scope/name" (a ciphertext
copied onto another row fails to decrypt), and never appear in a log line, exception or API
response. What lives here:

- ORG_SCOPE / ORG_CREDENTIAL_NAME: the org's coding-agent credential (Anthropic API key or Copilot
  PAT); org_settings.credential_secret_name records the name.
- GITHUB_SCOPE: each user's GitHub token pair, keyed by GitHub user id (JSON; sessions_api writes it
  from the provision body, github_tokens.py refreshes it).
- CLAUDE_USER_SCOPE: each user's own Claude subscription token (`claude setup-token`), keyed by GitHub
  user id, saved by that user on My settings (personal_settings.py); handed to a session's sandbox
  whenever that user opens or acts on it (sessions_api._hand_claude_token).
- provenance_key(): the provenance record's MAC key, a PLAIN row in dbo.provenance_keys (D9) --
  generated once with MERGE WITH (HOLDLOCK), independent of the config key.

A read never blanks on trouble: a missing key, a row sealed under another key, or a row that fails
authentication raises SecretStoreError naming the fix (`python -m src.config_secrets rekey`). A row
that simply does not exist is None.

Offline self-check: `cd agent && uv run python -m src.secret_store`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidTag

from . import config_secrets, session_store

logger = logging.getLogger(__name__)

ORG_SCOPE = "org"
ORG_CREDENTIAL_NAME = "org-provider-credential"
GITHUB_SCOPE = "github-user"
CLAUDE_USER_SCOPE = "claude-user"
_MAC_KEY_BYTES = 32


class SecretStoreError(Exception):
    """The store cannot give a usable answer. Never carries a value or ciphertext."""


def _aad(scope: str, name: str) -> str:
    """The AES-GCM associated data for a row, scope/name, so a ciphertext copied onto another row fails to
    decrypt."""
    return f"{scope}/{name}"


async def get(scope: str, name: str) -> str | None:
    """The decrypted value of a stored secret, or None when no row exists. Raises SecretStoreError when the key
    is missing, the row is sealed under another key, or it fails authentication."""
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("SELECT ciphertext, key_id FROM dbo.platform_secrets WHERE scope = ? AND name = ?", scope, name)
        row = await cur.fetchone()
    if row is None:
        return None
    try:
        if (row[1] or "").strip() != config_secrets.key_id():
            raise SecretStoreError(
                f"{scope}/{name} is sealed under a different key -- stop the agent and run "
                "`python -m src.config_secrets rekey OLD NEW`, or restore the previous AIDW_CONFIG_SECRET_KEY"
            )
        return config_secrets.decrypt(row[0], aad=_aad(scope, name))
    except config_secrets.ConfigSecretsUnavailable as exc:
        raise SecretStoreError(str(exc)) from None
    except (InvalidTag, ValueError):
        raise SecretStoreError(f"{scope}/{name} could not be decrypted (tampered row or wrong key)") from None


async def put(scope: str, name: str, value: str, *, set_by: str | None) -> None:
    """Encrypts and stores a secret under the current key, inserting or replacing the row atomically (MERGE WITH
    HOLDLOCK) and recording who set it. Raises SecretStoreError when no key is configured."""
    try:
        blob, kid = config_secrets.encrypt(value, aad=_aad(scope, name)), config_secrets.key_id()
    except config_secrets.ConfigSecretsUnavailable as exc:
        raise SecretStoreError(str(exc)) from None
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            """
            MERGE dbo.platform_secrets WITH (HOLDLOCK) AS target
            USING (SELECT ? AS scope, ? AS name) AS src ON target.scope = src.scope AND target.name = src.name
            WHEN MATCHED THEN UPDATE SET ciphertext = ?, key_id = ?, set_by = ?, set_at = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (scope, name, ciphertext, key_id, set_by) VALUES (?, ?, ?, ?, ?);
            """,
            scope, name, blob, kid, set_by, scope, name, blob, kid, set_by,
        )


async def saved_at(scope: str, name: str) -> datetime | None:
    """When a secret was last set (UTC), or None when no row exists. Reads no ciphertext, so it needs no key."""
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("SELECT set_at FROM dbo.platform_secrets WHERE scope = ? AND name = ?", scope, name)
        row = await cur.fetchone()
    return row[0] if row else None


async def delete(scope: str, name: str) -> None:
    """Removes a stored secret; a missing row is not an error."""
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("DELETE FROM dbo.platform_secrets WHERE scope = ? AND name = ?", scope, name)


async def get_json(scope: str, name: str) -> dict[str, Any] | None:
    """A stored secret parsed as a JSON object, or None when no row exists."""
    raw = await get(scope, name)
    return json.loads(raw) if raw else None


async def put_json(scope: str, name: str, value: dict[str, Any], *, set_by: str | None) -> None:
    """Stores a JSON object as a secret, compactly serialised."""
    await put(scope, name, json.dumps(value, separators=(",", ":")), set_by=set_by)


async def get_org_credential(name: str) -> str:
    """The saved org credential, "" when none is stored under `name` (a deployment upgraded from the
    Key Vault store: the admin saves it once more in Settings). Raises SecretStoreError otherwise."""
    value = await get(ORG_SCOPE, name)
    if value is None:
        logger.warning("org credential %r has no stored value; an admin must save it again in Settings", name)
        return ""
    return value


async def set_org_credential(value: str, *, set_by: str | None = None) -> str:
    """Stores the org's coding-agent credential under the fixed name and returns that name for org_settings to
    record."""
    await put(ORG_SCOPE, ORG_CREDENTIAL_NAME, value, set_by=set_by)
    return ORG_CREDENTIAL_NAME


async def provenance_key() -> tuple[str, bytes]:
    """(kid, mac key): the newest row, generated on first use. MERGE WITH (HOLDLOCK) makes the
    first boot of two replicas insert exactly one key (a row already there matches and nothing is
    inserted); both then read the same row."""
    key = os.urandom(_MAC_KEY_BYTES)
    kid = hashlib.sha256(key).hexdigest()[:16]
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            """
            MERGE dbo.provenance_keys WITH (HOLDLOCK) AS target
            USING (SELECT ? AS kid, ? AS mac_key) AS src ON 1 = 1
            WHEN NOT MATCHED THEN INSERT (kid, mac_key) VALUES (src.kid, src.mac_key);
            """,
            kid, key,
        )
        await cur.execute("SELECT TOP 1 kid, mac_key FROM dbo.provenance_keys ORDER BY created_at DESC, kid")
        row = await cur.fetchone()
    return row[0], bytes(row[1])


async def provenance_keyring() -> dict[str, bytes]:
    """Every provenance key by kid: lines written before a rotation verify under their own kid."""
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("SELECT kid, mac_key FROM dbo.provenance_keys")
        rows = await cur.fetchall()
    return {row[0]: bytes(row[1]) for row in rows}


def _demo() -> None:
    """`cd agent && uv run python -m src.secret_store`: a fake pool, real crypto."""
    import asyncio
    import base64
    from unittest.mock import AsyncMock, patch

    class _Db:
        """Fake aioodbc pool and connection holding secrets and provenance keys in memory and recording every
        statement."""
        def __init__(self) -> None:
            """Starts with no secrets, no provenance keys and no statements."""
            self.secrets: dict[tuple[str, str], tuple[bytes, str, Any, datetime]] = {}
            self.keys: list[tuple[str, bytes]] = []
            self.sql: list[str] = []

        def acquire(self) -> _Db:
            """Returns itself as the connection."""
            return self

        async def __aenter__(self) -> _Db:
            """Enters as the connection itself."""
            return self

        async def __aexit__(self, *exc: object) -> None:
            """Nothing to close."""
            return None

        def cursor(self) -> _Cur:
            """A cursor over this fake database."""
            return _Cur(self)

    class _Cur:
        """Fake cursor that interprets the store's statements against the fake database."""
        def __init__(self, db: _Db) -> None:
            """Binds to the fake database with no result rows."""
            self.db = db
            self.rows: list[Any] = []

        async def __aenter__(self) -> _Cur:
            """Enters as the cursor itself."""
            return self

        async def __aexit__(self, *exc: object) -> None:
            """Nothing to close."""
            return None

        async def execute(self, sql: str, *a: Any) -> None:
            """Applies a secret upsert, provenance-key insert or delete, or loads the rows a select would
            return, recording the normalised statement."""
            db, sql = self.db, " ".join(sql.split())
            db.sql.append(sql)
            if sql.startswith("MERGE dbo.platform_secrets"):
                db.secrets[(a[0], a[1])] = (a[2], a[3], a[4], datetime(2026, 12, 5, 12, 0))
            elif sql.startswith("SELECT set_at"):
                hit = db.secrets.get((a[0], a[1]))
                self.rows = [(hit[3],)] if hit else []
            elif sql.startswith("MERGE dbo.provenance_keys"):
                if not db.keys:
                    db.keys.append((a[0], a[1]))
            elif sql.startswith("DELETE"):
                db.secrets.pop((a[0], a[1]), None)
            elif sql.startswith("SELECT TOP 1") and "FROM dbo.provenance_keys" in sql:
                self.rows = db.keys[-1:]
            elif "FROM dbo.provenance_keys" in sql:
                self.rows = list(db.keys)
            else:
                hit = db.secrets.get((a[0], a[1]))
                self.rows = [hit[:2]] if hit else []

        async def fetchone(self) -> Any:
            """The first result row, or None."""
            return self.rows[0] if self.rows else None

        async def fetchall(self) -> list[Any]:
            """Every result row."""
            return list(self.rows)

    def _key(b: int) -> str:
        """A valid 32-byte config key made of one repeated byte, base64url-encoded."""
        return base64.urlsafe_b64encode(bytes([b]) * 32).decode()

    def _raises(coro: Any) -> str:
        """Runs a coroutine that must raise SecretStoreError and returns its message."""
        try:
            asyncio.run(coro)
        except SecretStoreError as exc:
            return str(exc)
        raise AssertionError("expected SecretStoreError")

    db = _Db()
    with patch.object(session_store, "_get_pool", AsyncMock(return_value=db)):
        with patch.dict(os.environ, {"AIDW_CONFIG_SECRET_KEY": _key(1)}):
            # Round trip; the stored bytes never contain the value; the upsert holds its range lock.
            asyncio.run(put("org", "n1", "sk-ant-api-value", set_by="ada"))
            assert b"sk-ant-api-value" not in db.secrets[("org", "n1")][0]
            assert asyncio.run(get("org", "n1")) == "sk-ant-api-value"
            assert all("WITH (HOLDLOCK)" in s for s in db.sql if s.startswith("MERGE"))
            assert asyncio.run(get("org", "missing")) is None
            # The org credential: saved under the fixed name, "" (not an error) when absent.
            assert asyncio.run(set_org_credential("sk-ant-key", set_by="ada")) == ORG_CREDENTIAL_NAME
            assert asyncio.run(get_org_credential(ORG_CREDENTIAL_NAME)) == "sk-ant-key"
            assert asyncio.run(get_org_credential("never-saved")) == ""
            # JSON rows (the GitHub token pair); a row copied onto another name fails authentication.
            asyncio.run(put_json(GITHUB_SCOPE, "42", {"access_token": "gho_x", "expires_at": 9}, set_by=None))
            assert asyncio.run(get_json(GITHUB_SCOPE, "42")) == {"access_token": "gho_x", "expires_at": 9}
            db.secrets[(GITHUB_SCOPE, "43")] = db.secrets[(GITHUB_SCOPE, "42")]
            assert "could not be decrypted" in _raises(get(GITHUB_SCOPE, "43"))
            asyncio.run(delete(GITHUB_SCOPE, "43"))
            assert asyncio.run(get_json(GITHUB_SCOPE, "43")) is None
            # When a row was set, without decrypting it; None for a missing row.
            assert asyncio.run(saved_at(GITHUB_SCOPE, "42")) == datetime(2026, 12, 5, 12, 0)
            assert asyncio.run(saved_at(CLAUDE_USER_SCOPE, "42")) is None
        # Another key: the org credential read RAISES (never blanks) and names the fix.
        with patch.dict(os.environ, {"AIDW_CONFIG_SECRET_KEY": _key(2)}):
            assert "rekey" in _raises(get_org_credential(ORG_CREDENTIAL_NAME))
        # No key at all: put and get both raise, nothing is stored.
        with patch.dict(os.environ, {}):
            os.environ.pop("AIDW_CONFIG_SECRET_KEY", None)
            before = dict(db.secrets)
            assert "not configured" in _raises(put("org", "n2", "v", set_by=None))
            assert "not configured" in _raises(get("org", "n1"))
            assert db.secrets == before
            # The provenance key needs no config key, is generated once, and is stable.
            kid, key = asyncio.run(provenance_key())
            assert len(key) == _MAC_KEY_BYTES and kid == hashlib.sha256(key).hexdigest()[:16]
            assert asyncio.run(provenance_key()) == (kid, key) and len(db.keys) == 1
            assert any(s.startswith("MERGE dbo.provenance_keys WITH (HOLDLOCK)") for s in db.sql)
            # A rotation adds a row: the newest signs, the keyring keeps every kid.
            db.keys.append(("rotated", b"\x07" * _MAC_KEY_BYTES))
            assert asyncio.run(provenance_key()) == ("rotated", b"\x07" * _MAC_KEY_BYTES)
            assert asyncio.run(provenance_keyring()) == {kid: key, "rotated": b"\x07" * _MAC_KEY_BYTES}
    print("secret_store self-check: ok")


if __name__ == "__main__":  # pragma: no cover
    _demo()
