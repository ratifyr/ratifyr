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
  generated on first use, independent of the config key.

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

from . import config_secrets
from .db import dialect, pool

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
    row = await pool.fetch_one("SELECT ciphertext, key_id FROM dbo.platform_secrets WHERE scope = %s AND name = %s",
                               scope, name)
    if row is None:
        return None
    try:
        if (row["key_id"] or "").strip() != config_secrets.key_id():
            raise SecretStoreError(
                f"{scope}/{name} is sealed under a different key -- stop the agent and run "
                "`python -m src.config_secrets rekey OLD NEW`, or restore the previous AIDW_CONFIG_SECRET_KEY"
            )
        return config_secrets.decrypt(row["ciphertext"], aad=_aad(scope, name))
    except config_secrets.ConfigSecretsUnavailable as exc:
        raise SecretStoreError(str(exc)) from None
    except (InvalidTag, ValueError):
        raise SecretStoreError(f"{scope}/{name} could not be decrypted (tampered row or wrong key)") from None


async def put(scope: str, name: str, value: str, *, set_by: str | None) -> None:
    """Encrypts and stores a secret under the current key, inserting or replacing the row atomically (a race-free
    dialect.upsert) and recording who set it. Raises SecretStoreError when no key is configured."""
    try:
        blob, kid = config_secrets.encrypt(value, aad=_aad(scope, name)), config_secrets.key_id()
    except config_secrets.ConfigSecretsUnavailable as exc:
        raise SecretStoreError(str(exc)) from None
    await pool.execute(
        dialect.upsert("dbo.platform_secrets", ["scope", "name"], ["ciphertext", "key_id", "set_by"], set_now=["set_at"]),
        scope, name, blob, kid, set_by,
    )


async def saved_at(scope: str, name: str) -> datetime | None:
    """When a secret was last set (UTC), or None when no row exists. Reads no ciphertext, so it needs no key."""
    return await pool.fetch_val("SELECT set_at FROM dbo.platform_secrets WHERE scope = %s AND name = %s", scope, name)


async def delete(scope: str, name: str) -> None:
    """Removes a stored secret; a missing row is not an error."""
    await pool.execute("DELETE FROM dbo.platform_secrets WHERE scope = %s AND name = %s", scope, name)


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
    """(kid, mac key): the newest row, generated on first use (inserted only while the table is empty, so
    a row already there wins), then read back in the same transaction."""
    # ponytail: two replicas' first boots at the same instant can each insert a key (the empty check
    # takes no range lock, portably). Both keys stay valid: lines verify under their own kid and every
    # later call signs with the newest. Take a table lock first if exactly one key ever matters.
    key = os.urandom(_MAC_KEY_BYTES)
    kid = hashlib.sha256(key).hexdigest()[:16]
    async with pool.acquire() as tx:
        await tx.execute(
            "INSERT INTO dbo.provenance_keys (kid, mac_key) SELECT %s, %s"
            " WHERE NOT EXISTS (SELECT 1 FROM dbo.provenance_keys)",
            kid, key,
        )
        (row,) = await tx.fetch_all(  # the insert above leaves at least one row
            "SELECT kid, mac_key FROM dbo.provenance_keys ORDER BY created_at DESC, kid"
            " OFFSET 0 ROWS FETCH NEXT %s ROWS ONLY",
            1,
        )
    return row["kid"], bytes(row["mac_key"])


async def provenance_keyring() -> dict[str, bytes]:
    """Every provenance key by kid: lines written before a rotation verify under their own kid."""
    rows = await pool.fetch_all("SELECT kid, mac_key FROM dbo.provenance_keys")
    return {row["kid"]: bytes(row["mac_key"]) for row in rows}


def _demo() -> None:
    """`cd agent && uv run python -m src.secret_store`: a fake pool, real crypto."""
    import asyncio
    import base64
    import contextlib
    from collections.abc import AsyncIterator
    from unittest.mock import patch

    put_sql = dialect.upsert("dbo.platform_secrets", ["scope", "name"], ["ciphertext", "key_id", "set_by"],
                             set_now=["set_at"])

    class _Db:
        """Fake src.db.pool holding secrets and provenance keys in memory, interpreting the store's statements and
        recording every one."""
        def __init__(self) -> None:
            """Starts with no secrets, no provenance keys and no statements."""
            self.secrets: dict[tuple[str, str], tuple[bytes, str, Any, datetime]] = {}
            self.keys: list[tuple[str, bytes]] = []
            self.sql: list[str] = []

        def patched(self) -> Any:
            """A context manager that stands this fake in for src.db.pool."""
            return patch.multiple(pool, acquire=self.acquire, execute=self.execute, fetch_one=self.fetch_one,
                                  fetch_val=self.fetch_val, fetch_all=self.fetch_all)

        @contextlib.asynccontextmanager
        async def acquire(self) -> AsyncIterator[_Db]:
            """One transaction: the fake itself."""
            yield self

        async def execute(self, sql: str, *a: Any) -> int:
            """Applies the secret upsert, the provenance-key insert or a delete."""
            self.sql.append(sql)
            if sql == put_sql:
                self.secrets[(a[0], a[1])] = (a[2], a[3], a[4], datetime(2026, 12, 5, 12, 0))
            elif sql.startswith("INSERT INTO dbo.provenance_keys") and "WHERE NOT EXISTS" in sql:
                if not self.keys:
                    self.keys.append((a[0], a[1]))
            elif sql.startswith("DELETE FROM dbo.platform_secrets"):
                self.secrets.pop((a[0], a[1]), None)
            else:
                raise AssertionError(f"unexpected statement: {sql}")
            return 1

        async def fetch_one(self, sql: str, *a: Any) -> dict[str, Any] | None:
            """A secret's sealed value and key id (get)."""
            self.sql.append(sql)
            hit = self.secrets.get((a[0], a[1]))
            return {"ciphertext": hit[0], "key_id": hit[1]} if hit else None

        async def fetch_val(self, sql: str, *a: Any) -> Any:
            """A secret's set_at (saved_at)."""
            self.sql.append(sql)
            hit = self.secrets.get((a[0], a[1]))
            return hit[3] if hit else None

        async def fetch_all(self, sql: str, *a: Any) -> list[dict[str, Any]]:
            """The newest provenance key (FETCH NEXT 1), or every one."""
            self.sql.append(sql)
            keys = self.keys[-a[0]:] if "FETCH NEXT %s ROWS ONLY" in sql else self.keys
            return [{"kid": kid, "mac_key": mac} for kid, mac in keys]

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
    with db.patched():
        with patch.dict(os.environ, {"AIDW_CONFIG_SECRET_KEY": _key(1)}):
            # Round trip; the stored bytes never contain the value; the write is the race-free upsert.
            asyncio.run(put("org", "n1", "sk-ant-api-value", set_by="ada"))
            assert b"sk-ant-api-value" not in db.secrets[("org", "n1")][0]
            assert asyncio.run(get("org", "n1")) == "sk-ant-api-value"
            assert put_sql in db.sql, db.sql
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
            # A rotation adds a row: the newest signs, the keyring keeps every kid.
            db.keys.append(("rotated", b"\x07" * _MAC_KEY_BYTES))
            assert asyncio.run(provenance_key()) == ("rotated", b"\x07" * _MAC_KEY_BYTES)
            assert asyncio.run(provenance_keyring()) == {kid: key, "rotated": b"\x07" * _MAC_KEY_BYTES}
    print("secret_store self-check: ok")


if __name__ == "__main__":  # pragma: no cover
    _demo()
