"""Per-repo config SECRETS, encrypted at the application level (dbo.repo_config_secrets, migration 0028).

Write-only by design: a value goes in through set_secret and comes out only through load_secrets, for
the one boot that needs it (DB ciphertext -> host memory -> tmpfs app.env). No API response, log line,
history row or exception message carries a value or ciphertext -- names only.

AES-GCM, random 12-byte nonce prepended to the sealed bytes, AAD = "owner/repo/env_name" (owner and
repo lowercased) so a ciphertext copied onto another row fails to decrypt. The key is the vault secret AIDW-CONFIG-SECRET-KEY
(env_bootstrap delivers it as AIDW_CONFIG_SECRET_KEY): 32 bytes, urlsafe-base64. It is read live at each
call, never cached. A row sealed under a different key (key_id mismatch) reads as blank.

The same primitive seals the platform's own secrets (secret_store.py, dbo.platform_secrets). Rotating
the key: stop the agent, then `uv run python -m src.config_secrets rekey OLD NEW` re-encrypts every
row of both tables in one transaction. It refuses while an agent (or run_headless) is up: every such
process holds a shared application lock (hold_running_lock) that rekey's exclusive one cannot take.

Offline self-check: `cd agent && uv run python -m src.config_secrets`.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import logging
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import redaction, repo_auth_settings, session_store

logger = logging.getLogger(__name__)

_KEY_ENV = "AIDW_CONFIG_SECRET_KEY"
_KEY_BYTES = 32  # AES-256
_NONCE_BYTES = 12  # AES-GCM standard nonce


class ConfigSecretsUnavailable(Exception):
    """AIDW_CONFIG_SECRET_KEY is unset or not a 32-byte urlsafe-base64 value."""


def _key() -> bytes:
    """The configured config-secrets key, from AIDW_CONFIG_SECRET_KEY; raises ConfigSecretsUnavailable when it
    is missing or malformed."""
    return _parse_key(os.environ.get(_KEY_ENV, ""))


def _parse_key(raw: str) -> bytes:
    """Decodes a urlsafe-base64 key (padding optional) and requires exactly the AES key length; raises
    ConfigSecretsUnavailable otherwise."""
    raw = raw.strip()
    if not raw:
        raise ConfigSecretsUnavailable("the config secret key is not configured")
    try:
        key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (binascii.Error, ValueError):
        raise ConfigSecretsUnavailable("the config secret key is malformed") from None
    if len(key) != _KEY_BYTES:
        raise ConfigSecretsUnavailable("the config secret key is malformed")
    return key


def key_id(key: bytes | None = None) -> str:
    """A short, non-secret id of a key (the first 16 hex of its SHA-256), stored beside each row so a rekey can
    tell which key sealed it."""
    return hashlib.sha256(key or _key()).hexdigest()[:16]


def encrypt(plaintext: str, *, aad: str, key: bytes | None = None) -> bytes:
    """Seals `plaintext` with AES-GCM under the key, bound to `aad`; returns nonce + ciphertext."""
    nonce = os.urandom(_NONCE_BYTES)
    return nonce + AESGCM(key or _key()).encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))


def decrypt(blob: bytes, *, aad: str, key: bytes | None = None) -> str:
    """Raises cryptography's InvalidTag on a wrong key, wrong aad or tampered blob."""
    blob = bytes(blob)
    return AESGCM(key or _key()).decrypt(blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], aad.encode("utf-8")).decode("utf-8")


# The application lock every agent / run_headless process holds SHARED for its lifetime, and rekey
# takes EXCLUSIVE with no wait: an SQL Server sp_getapplock on a dedicated session, so it spans hosts
# and replicas that share the database. Not a setting: a protocol name.
RUNNING_LOCK = "aidw-agent-running"
_running_conn = None  # the dedicated connection holding the shared lock; never closed (process lifetime)
_APPLOCK_SQL = (
    "DECLARE @r int; EXEC @r = sp_getapplock @Resource = ?, @LockMode = ?, @LockOwner = 'Session', "
    "@LockTimeout = ?; SELECT @r"
)


def hold_running_lock() -> None:
    """Take the shared running lock for this process's lifetime (main.py's lifespan, run_headless).
    A rekey in progress holds it exclusively: then this refuses to start rather than read secrets
    mid-rotation. A database that is not reachable yet only logs -- the process still starts (the
    lifespan tolerates a not-ready DB), and a rekey meanwhile cannot see it: documented ceiling.
    Called again periodically (main.py's _keep_running_lock): a held lock whose session died with a
    database restart is taken again, so a rekey cannot slip in beside a running agent."""
    global _running_conn
    if _running_conn is not None:
        try:
            _running_conn.cursor().execute("SELECT 1").fetchone()
            return
        except Exception:  # noqa: BLE001 -- its session died, and the lock with it
            logger.warning("the %s lock's database session died; taking the lock again", RUNNING_LOCK)
            with contextlib.suppress(Exception):
                _running_conn.close()
            _running_conn = None
    from . import db

    try:
        conn = db.connect()
        conn.autocommit = True
        status = conn.cursor().execute(_APPLOCK_SQL, RUNNING_LOCK, "Shared", 10000).fetchone()[0]
    except Exception:  # noqa: BLE001 -- DB not up yet: start anyway, see docstring
        logger.warning("could not take the %s lock (database unreachable?); a rekey cannot see this process", RUNNING_LOCK, exc_info=True)
        return
    if status < 0:
        conn.close()
        raise RuntimeError("a config secret key rotation (rekey) is in progress; start the agent after it finishes")
    _running_conn = conn


def _rekey_rows(conn, old: bytes, new: bytes) -> dict[str, int]:
    """Re-seal every row of dbo.repo_config_secrets and dbo.platform_secrets from `old` to `new` on
    `conn` (one transaction, the caller commits). Rows already under `new` are left alone; a row
    under neither key, or one `old` cannot open, aborts the whole run (nothing is half-rotated)."""
    old_kid, new_kid = key_id(old), key_id(new)
    counts = {"resealed": 0, "already_new": 0}
    tables = (
        ("dbo.repo_config_secrets", ("owner", "repo", "env_name"), lambda r: f"{r[0].lower()}/{r[1].lower()}/{r[2]}"),
        ("dbo.platform_secrets", ("scope", "name"), lambda r: f"{r[0]}/{r[1]}"),
    )
    cur = conn.cursor()
    for table, cols, aad_of in tables:
        rows = cur.execute(f"SELECT {', '.join(cols)}, ciphertext, key_id FROM {table}").fetchall()  # noqa: S608 -- constant identifiers
        for row in rows:
            keys, blob, kid = tuple(row[:len(cols)]), row[len(cols)], (row[len(cols) + 1] or "").strip()
            if kid == new_kid:
                counts["already_new"] += 1
                continue
            if kid != old_kid:
                raise RuntimeError(f"a row of {table} is sealed under neither key (key_id {kid}); nothing was changed")
            try:
                plain = decrypt(blob, aad=aad_of(keys), key=old)
            except (InvalidTag, ValueError):
                raise RuntimeError(f"a row of {table} does not open with the old key; nothing was changed") from None
            where = " AND ".join(f"{c} = ?" for c in cols)
            cur.execute(f"UPDATE {table} SET ciphertext = ?, key_id = ? WHERE {where}",  # noqa: S608 -- constant identifiers
                        encrypt(plain, aad=aad_of(keys), key=new), new_kid, *keys)
            counts["resealed"] += 1
    return counts


def rekey(old_raw: str, new_raw: str) -> int:
    """`python -m src.config_secrets rekey OLD NEW`: 0 on success, 2 when refused. Stop the agent
    first; afterwards set AIDW_CONFIG_SECRET_KEY to NEW everywhere and start it again."""
    from . import db

    old, new = _parse_key(old_raw), _parse_key(new_raw)
    conn = db.connect()
    conn.autocommit = True
    try:
        status = conn.cursor().execute(_APPLOCK_SQL, RUNNING_LOCK, "Exclusive", 0).fetchone()[0]
        if status < 0:
            print("rekey refused: an agent or run_headless process is running -- stop it first", file=sys.stderr)
            return 2
        conn.autocommit = False
        try:
            counts = _rekey_rows(conn, old, new)
        except RuntimeError as exc:
            conn.rollback()
            print(f"rekey refused: {exc}", file=sys.stderr)
            return 2
        conn.commit()
        print(f"rekey done: {counts['resealed']} row(s) resealed, {counts['already_new']} already under the new key")
        return 0
    finally:
        conn.close()  # releases the session-owned application lock


def _aad(owner: str, repo: str, env_name: str) -> str:
    """The associated data that binds a repo config secret to its row: owner/repo lowercased, then the env name."""
    # owner/repo lowercased: the table matches them case-insensitively, so a differently-cased
    # caller reaches the same row and must be able to open it.
    return f"{owner.lower()}/{repo.lower()}/{env_name}"


async def secret_names_set(owner: str, repo: str) -> set[str]:
    """Which secrets have a stored row. Never decrypts, so it works without the key."""
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("SELECT env_name FROM dbo.repo_config_secrets WHERE owner = ? AND repo = ?", owner, repo)
        return {r[0] for r in await cur.fetchall()}


async def secret_set_times(owner: str, repo: str) -> dict[str, str]:
    """{env_name: when it was last set} for each stored secret -- a secret's stored state, never its
    value (app_config.config_fingerprint). Never decrypts."""
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute("SELECT env_name, set_at FROM dbo.repo_config_secrets WHERE owner = ? AND repo = ?", owner, repo)
        return {r[0]: str(r[1]) for r in await cur.fetchall()}


async def _is_set(owner: str, repo: str, env_name: str) -> bool:
    """Whether a secret row exists for this repo and env name."""
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            "SELECT 1 FROM dbo.repo_config_secrets WHERE owner = ? AND repo = ? AND env_name = ?",
            owner, repo, env_name,
        )
        return await cur.fetchone() is not None


async def set_secret(owner: str, repo: str, env_name: str, value: str, *, set_by: str) -> None:
    """Encrypts and stores (inserts or replaces) one repo config secret, then appends a history row; raises
    ConfigSecretsUnavailable before any write when the key is not configured."""
    blob = encrypt(value, aad=_aad(owner, repo, env_name))  # raises ConfigSecretsUnavailable before any write
    kid = key_id()
    was_set = await _is_set(owner, repo, env_name)
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        # env_name is set on a match too: the key matches it case-insensitively, and load_secrets
        # rebuilds the AAD from the stored name, which must be the one this blob was sealed under.
        await cur.execute(
            """
            MERGE dbo.repo_config_secrets WITH (HOLDLOCK) AS target
            USING (SELECT ? AS owner, ? AS repo, ? AS env_name) AS src
              ON target.owner = src.owner AND target.repo = src.repo AND target.env_name = src.env_name
            WHEN MATCHED THEN UPDATE SET env_name = ?, ciphertext = ?, key_id = ?, set_by = ?, set_at = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (owner, repo, env_name, ciphertext, key_id, set_by) VALUES (?, ?, ?, ?, ?, ?);
            """,
            owner, repo, env_name, env_name, blob, kid, set_by, owner, repo, env_name, blob, kid, set_by,
        )
    await repo_auth_settings.append_history(
        owner, repo, changed_by=set_by, section="config",
        before={"name": env_name, "set": was_set}, after={"name": env_name, "set": True},
    )


async def clear_secret(owner: str, repo: str, env_name: str, *, set_by: str) -> None:
    """Deletes one repo config secret and records it in the history; a no-op, with no history row, when nothing
    was set."""
    if not await _is_set(owner, repo, env_name):
        return  # nothing to clear: no write, and no history row for a non-change
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            "DELETE FROM dbo.repo_config_secrets WHERE owner = ? AND repo = ? AND env_name = ?",
            owner, repo, env_name,
        )
    await repo_auth_settings.append_history(
        owner, repo, changed_by=set_by, section="config",
        before={"name": env_name, "set": True}, after={"name": env_name, "set": False},
    )


async def load_secrets(owner: str, repo: str, *, thread_id: str) -> dict[str, str]:
    """Every decryptable secret, registered for masking under thread_id. A row sealed under another
    key, or that fails authentication, is skipped (reads as blank) and logged by NAME only. The key
    is resolved only when a row exists: a repo with no secrets needs none."""
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            "SELECT env_name, ciphertext, key_id FROM dbo.repo_config_secrets WHERE owner = ? AND repo = ?",
            owner, repo,
        )
        rows = await cur.fetchall()
    if not rows:
        return {}
    kid = key_id()
    out: dict[str, str] = {}
    for name, blob, row_kid in rows:
        if (row_kid or "").strip() != kid:
            logger.warning("config secret %s for %s/%s was sealed under a different key; reading as blank", name, owner, repo)
            continue
        try:
            out[name] = decrypt(blob, aad=_aad(owner, repo, name))
        except (InvalidTag, ValueError):
            logger.warning("config secret %s for %s/%s could not be decrypted; reading as blank", name, owner, repo)
    redaction.register_secrets(thread_id, *out.values())
    return out


def _demo() -> None:
    """`cd agent && uv run python -m src.config_secrets`."""
    import asyncio
    import base64
    import logging
    import os
    import sys
    from typing import Any
    from unittest.mock import AsyncMock, patch

    from . import redaction, session_store

    class _Cur:
        """Fake async cursor that runs the module's few SQL statements against the in-memory _Db."""
        rows: list[Any]

        def __init__(self, db: _Db) -> None:
            """Starts with no result rows."""
            self.db = db
            self.rows = []

        async def __aenter__(self) -> _Cur:
            """Async context entry: the cursor itself."""
            return self

        async def __aexit__(self, *exc: object) -> None:
            """Async context exit: nothing to release."""
            return None

        async def execute(self, sql: str, *a: Any) -> None:
            """Applies one statement (merge, select, delete, history insert) to the fake tables, matching key
            columns case-insensitively like the real collation."""
            db, sql = self.db, sql.strip()
            # Every key column matches case-insensitively, like the table's collation; a row keeps
            # the env_name it was stored under unless the statement sets it.
            key = tuple(str(x).lower() for x in a[:3]) if a else ()
            if "repo_auth_settings_history" in sql:
                db.history.append(a)
            elif sql.startswith("MERGE"):
                db.merges.append(sql)
                existing = db.rows.get(key)
                env, blob, kid, set_by = a[-4:]  # the INSERT's own values
                name = env if existing is None or "SET env_name = ?" in sql else existing[0]
                db.rows[key] = (name, blob, kid, set_by)
            elif sql.startswith("DELETE"):
                db.rows.pop(key, None)
            elif "WHERE owner = ? AND repo = ? AND env_name = ?" in sql:
                self.rows = [(1,)] if key in db.rows else []
            elif "ciphertext" in sql:
                self.rows = [v[:3] for k, v in db.rows.items() if k[:2] == key[:2]]
            else:
                self.rows = [(v[0],) for k, v in db.rows.items() if k[:2] == key[:2]]

        async def fetchone(self) -> Any:
            """The first result row, or None."""
            return self.rows[0] if self.rows else None

        async def fetchall(self) -> list[Any]:
            """Every result row."""
            return self.rows

    class _Db:
        """Fake pool and connection holding the secret rows, the history rows and the merges run."""
        def __init__(self) -> None:
            """Starts with empty tables."""
            self.rows: dict[tuple[str, ...], tuple[str, bytes, str, str]] = {}  # -> (env_name, blob, key_id, set_by)
            self.history: list[tuple[Any, ...]] = []
            self.merges: list[str] = []

        def acquire(self) -> _Db:
            """Pool acquire: the fake itself."""
            return self

        async def __aenter__(self) -> _Db:
            """Async context entry: the fake itself."""
            return self

        async def __aexit__(self, *exc: object) -> None:
            """Async context exit: nothing to release."""
            return None

        def cursor(self) -> _Cur:
            """A new fake cursor on this database."""
            return _Cur(self)

    def _key(b: int) -> str:
        """A urlsafe-base64 32-byte key made of byte `b`."""
        return base64.urlsafe_b64encode(bytes([b]) * 32).decode()

    def _raises(exc: type[Exception], fn: Any, *a: Any, **kw: Any) -> bool:
        """Whether calling fn(*a, **kw) raises `exc`."""
        try:
            fn(*a, **kw)
        except exc:
            return True
        return False

    db = _Db()
    pool = patch.object(session_store, "_get_pool", AsyncMock(return_value=db))
    with pool, patch.dict(os.environ, {"AIDW_CONFIG_SECRET_KEY": _key(1)}):
        blob = encrypt("s3cret-value", aad="o/r/STRIPE_API_KEY")
        assert decrypt(blob, aad="o/r/STRIPE_API_KEY") == "s3cret-value"
        assert encrypt("s3cret-value", aad="o/r/STRIPE_API_KEY") != blob, "random nonce per call"
        assert _raises(Exception, decrypt, blob, aad="o/r/OTHER"), "aad mismatch must fail"

        asyncio.run(set_secret("o", "r", "STRIPE_API_KEY", "s3cret-value", set_by="ada"))
        asyncio.run(set_secret("o", "r", "DB_PASSWORD", "hunter2hunter2", set_by="ada"))
        assert len(db.history) == 2
        assert b"s3cret" not in repr(db.history).encode() and "hunter2" not in repr(db.history), db.history
        assert db.history[0][3] == "config" and '"set": false' in db.history[0][4] and '"set": true' in db.history[0][5], db.history[0]

        me = sys.modules[__name__]
        with patch.object(me, "decrypt", side_effect=AssertionError("names must not decrypt")):
            assert asyncio.run(secret_names_set("o", "r")) == {"STRIPE_API_KEY", "DB_PASSWORD"}

        assert asyncio.run(load_secrets("o", "r", thread_id="t1")) == {
            "STRIPE_API_KEY": "s3cret-value", "DB_PASSWORD": "hunter2hunter2"}
        assert redaction.secrets_for("t1") == {"s3cret-value", "hunter2hunter2"}
        redaction.forget_secrets("t1")

        asyncio.run(clear_secret("o", "r", "DB_PASSWORD", set_by="ada"))
        assert asyncio.run(secret_names_set("o", "r")) == {"STRIPE_API_KEY"}
        assert '"set": false' in db.history[-1][5] and "hunter2" not in repr(db.history)
        # The upsert holds its range lock: two first sets of one name can't both take NOT MATCHED.
        assert db.merges and all(m.startswith("MERGE dbo.repo_config_secrets WITH (HOLDLOCK) AS target") for m in db.merges), db.merges

        # The tables match owner/repo case-insensitively, so the AAD does too: sealed as Org/Repo,
        # read back as org/repo, it still decrypts (a differently-cased caller never reads blank).
        asyncio.run(set_secret("Org", "Repo", "MAIL_PASSWORD", "mail-pw-value", set_by="ada"))
        assert asyncio.run(load_secrets("org", "repo", thread_id="t-case")) == {"MAIL_PASSWORD": "mail-pw-value"}
        # A re-set under another env-name casing lands on the same row (the key matches it
        # case-insensitively): the row takes the name it was sealed under, so it stays readable.
        asyncio.run(set_secret("Org", "Repo", "mail_password", "mail-pw-value-2", set_by="ada"))
        assert asyncio.run(load_secrets("org", "repo", thread_id="t-case")) == {"mail_password": "mail-pw-value-2"}
        redaction.forget_secrets("t-case")

        # Clearing a secret that was never set changes nothing, so it writes no history row.
        n_hist = len(db.history)
        asyncio.run(clear_secret("o", "r", "NEVER_SET_TOKEN", set_by="ada"))
        assert len(db.history) == n_hist, db.history[n_hist:]
        asyncio.run(clear_secret("Org", "Repo", "mail_password", set_by="ada"))
        assert len(db.history) == n_hist + 1, "clearing one that was set still records it"

    # A deployment without the key, and a repo with no secrets: nothing to decrypt, so no key is
    # needed -- {} without raising. With a row present, the missing key still raises.
    with pool, patch.dict(os.environ, {}):
        os.environ.pop("AIDW_CONFIG_SECRET_KEY", None)
        assert asyncio.run(load_secrets("o", "no-secrets-here", thread_id="t-none")) == {}
        assert _raises(ConfigSecretsUnavailable, asyncio.run, load_secrets("o", "r", thread_id="t-none"))

    # wrong_key: a row sealed with key A, read with key B -> skipped (blank), logged by name only.
    class _Cap(logging.Handler):
        """Log handler that captures each message, to prove no secret value is logged."""
        def __init__(self) -> None:
            """Starts an empty capture list."""
            super().__init__()
            self.lines: list[str] = []

        def emit(self, record: logging.LogRecord) -> None:
            """Appends the record's message."""
            self.lines.append(record.getMessage())

    cap = _Cap()
    logger.addHandler(cap)
    with pool, patch.dict(os.environ, {"AIDW_CONFIG_SECRET_KEY": _key(2)}):
        assert asyncio.run(load_secrets("o", "r", thread_id="t2")) == {}
        assert redaction.secrets_for("t2") == frozenset()
    assert cap.lines and any("STRIPE_API_KEY" in ln for ln in cap.lines), cap.lines
    def _demo_part2() -> None:
        """_demo, continued: missing_key / malformed key -> ConfigSecretsUnavailable, nothing stored; rekey: re-seals every row from key 1 to key 2 in both tables; refuses while an...."""
        nonlocal me
        assert not any("s3cret" in ln or "ciphertext" in ln.lower() for ln in cap.lines), cap.lines

        # missing_key / malformed key -> ConfigSecretsUnavailable, nothing stored.
        n = len(db.rows)
        for env in ({}, {"AIDW_CONFIG_SECRET_KEY": "not-a-key"}, {"AIDW_CONFIG_SECRET_KEY": _key(1)[:-4]}):
            with pool, patch.dict(os.environ, env):
                if not env:
                    os.environ.pop("AIDW_CONFIG_SECRET_KEY", None)
                assert _raises(ConfigSecretsUnavailable, key_id)
                assert _raises(ConfigSecretsUnavailable, encrypt, "x", aad="a")
                assert _raises(ConfigSecretsUnavailable, asyncio.run, set_secret("o", "r", "NEW_TOKEN", "vvvvvvvv", set_by="ada"))
        assert len(db.rows) == n

        # rekey: re-seals every row from key 1 to key 2 in both tables; refuses while an agent holds the
        # running lock, and aborts (nothing changed) on a row under neither key. A fake sync connection.
        k1, k2 = base64.urlsafe_b64decode(_key(1)), base64.urlsafe_b64decode(_key(2))

        class _SyncCur:
            """Fake synchronous cursor for the rekey path: answers the app lock, the row reads and the updates from
        the fake connection."""
            result: Any

            def __init__(self, conn: _SyncConn) -> None:
                """Starts with no result."""
                self.conn = conn
                self.result = []

            def execute(self, sql: str, *a: Any) -> _SyncCur:
                """Answers sp_getapplock with the connection's lock status, the row selects with its tables, and
            applies updates to them."""
                c = self.conn
                if "sp_getapplock" in sql:
                    self.result = [(c.lock_status,)]
                elif sql.startswith("SELECT") and "repo_config_secrets" in sql:
                    self.result = [(o, r, e, b, k) for (o, r, e), (b, k) in c.cfg.items()]
                elif sql.startswith("SELECT"):
                    self.result = [(s, nm, b, k) for (s, nm), (b, k) in c.plat.items()]
                elif "UPDATE dbo.repo_config_secrets" in sql:
                    c.cfg[tuple(a[2:5])] = (a[0], a[1])
                elif "UPDATE dbo.platform_secrets" in sql:
                    c.plat[tuple(a[2:4])] = (a[0], a[1])
                return self

            def fetchone(self) -> Any:
                """The first result row."""
                return self.result[0]

            def fetchall(self) -> Any:
                """Every result row."""
                return self.result

        class _SyncConn:
            """Fake pyodbc connection for rekey: a lock status, one sealed repo secret and one platform secret, and
        commit/rollback/close flags."""
            def __init__(self, lock_status: int) -> None:
                """Seeds the lock status and the two sealed rows under the old key."""
                self.lock_status, self.autocommit, self.committed, self.closed, self.rolled_back = lock_status, True, False, False, False
                self.cfg = {("O", "R", "API_KEY"): (encrypt("v1", aad="o/r/API_KEY", key=k1), key_id(k1))}
                self.plat = {("org", "org-provider-credential"): (encrypt("sk-x", aad="org/org-provider-credential", key=k1), key_id(k1))}

            def cursor(self) -> _SyncCur:
                """A new fake cursor on this connection."""
                return _SyncCur(self)

            def commit(self) -> None:
                """Marks the transaction committed."""
                self.committed = True

            def rollback(self) -> None:
                """Marks the transaction rolled back."""
                self.committed, self.rolled_back = False, True

            def close(self) -> None:
                """Marks the connection closed."""
                self.closed = True

        from . import db as _db
        busy = _SyncConn(lock_status=-1)
        with patch.object(_db, "connect", return_value=busy):
            assert rekey(_key(1), _key(2)) == 2, "rekey must refuse while the running lock is held"
        assert not busy.committed and busy.cfg[("O", "R", "API_KEY")][1] == key_id(k1) and busy.closed
        free = _SyncConn(lock_status=0)
        with patch.object(_db, "connect", return_value=free):
            assert rekey(_key(1), _key(2)) == 0
        assert free.committed and {v[1] for v in (*free.cfg.values(), *free.plat.values())} == {key_id(k2)}
        assert decrypt(free.plat[("org", "org-provider-credential")][0], aad="org/org-provider-credential", key=k2) == "sk-x"
        assert decrypt(free.cfg[("O", "R", "API_KEY")][0], aad="o/r/API_KEY", key=k2) == "v1"
        mixed = _SyncConn(lock_status=0)
        mixed.plat[("org", "x")] = (b"junk", "ffffffffffffffff")
        with patch.object(_db, "connect", return_value=mixed):
            assert rekey(_key(1), _key(2)) == 2, "a row under neither key aborts the run"
        assert not mixed.committed and mixed.rolled_back, "the partial run must roll back"
        # hold_running_lock refuses to start while a rekey holds the lock exclusively.
        me = sys.modules[__name__]
        with patch.object(_db, "connect", return_value=_SyncConn(lock_status=-1)), patch.object(me, "_running_conn", None):
            assert _raises(RuntimeError, hold_running_lock)
        with patch.object(_db, "connect", return_value=_SyncConn(lock_status=0)), patch.object(me, "_running_conn", None):
            hold_running_lock()
            assert me._running_conn is not None
        # A held lock whose session died (the database restarted) is taken again; a live one is kept.

        class _DeadConn:
            """Fake connection whose cursor fails as a dropped link does."""
            closed = False

            def cursor(self) -> Any:
                """Fails with a communication-link error."""
                raise OSError("08S01 communication link failure")

            def close(self) -> None:
                """Marks the connection closed."""
                self.closed = True

        dead, fresh = _DeadConn(), _SyncConn(lock_status=0)
        with patch.object(_db, "connect", return_value=fresh), patch.object(me, "_running_conn", dead):
            hold_running_lock()
            assert me._running_conn is fresh and dead.closed
        with patch.object(_db, "connect", side_effect=AssertionError("a live lock is not taken again")), \
                patch.object(me, "_running_conn", fresh):
            hold_running_lock()
            assert me._running_conn is fresh
        print("config_secrets self-check: ok")
    _demo_part2()


if __name__ == "__main__":  # pragma: no cover
    if sys.argv[1:2] == ["rekey"] and len(sys.argv) == 4:
        sys.exit(rekey(sys.argv[2], sys.argv[3]))
    _demo()
