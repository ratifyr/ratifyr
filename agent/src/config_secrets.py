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
import hashlib
import logging
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ratifyr_report import redaction

from . import repo_auth_settings
from .db import dialect, pool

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


# The session lock every agent / run_headless process holds SHARED for its lifetime, and rekey takes
# EXCLUSIVE with no wait (pool.hold_lock, on a dedicated database session), so it spans hosts and
# replicas that share the database. Not settings: a protocol name and the spec's wait.
RUNNING_LOCK = "aidw-agent-running"
_RUNNING_LOCK_WAIT_SECONDS = 10  # an agent starting during a rekey waits this long for it to end
_running_lock: pool.Lock | None = None  # this process's shared hold; never released (process lifetime)


def hold_running_lock() -> None:
    """Take the shared running lock for this process's lifetime (main.py's lifespan, run_headless).
    A rekey in progress holds it exclusively: then this refuses to start rather than read secrets
    mid-rotation. A database that is not reachable yet only logs -- the process still starts (the
    lifespan tolerates a not-ready DB), and a rekey meanwhile cannot see it: documented ceiling.
    Called again periodically (main.py's _keep_running_lock): a held lock whose session died with a
    database restart is taken again, so a rekey cannot slip in beside a running agent."""
    global _running_lock
    if _running_lock is not None:
        if _running_lock.alive():
            return
        logger.warning("the %s lock's database session died; taking the lock again", RUNNING_LOCK)
        _running_lock.release()
        _running_lock = None
    try:
        lock = pool.hold_lock(RUNNING_LOCK, shared=True, wait_seconds=_RUNNING_LOCK_WAIT_SECONDS)
    except Exception:  # noqa: BLE001 -- DB not up yet: start anyway, see docstring
        logger.warning("could not take the %s lock (database unreachable?); a rekey cannot see this process", RUNNING_LOCK, exc_info=True)
        return
    if lock is None:
        raise RuntimeError("a config secret key rotation (rekey) is in progress; start the agent after it finishes")
    _running_lock = lock


def _rekey_rows(tx: pool.SyncTx, old: bytes, new: bytes) -> dict[str, int]:
    """Re-seal every row of dbo.repo_config_secrets and dbo.platform_secrets from `old` to `new` in
    `tx` (one transaction). Rows already under `new` are left alone; a row under neither key, or one
    `old` cannot open, raises RuntimeError, which rolls the whole run back (nothing is half-rotated)."""
    old_kid, new_kid = key_id(old), key_id(new)
    counts = {"resealed": 0, "already_new": 0}
    tables = (
        ("dbo.repo_config_secrets", ("owner", "repo", "env_name"), lambda r: f"{r[0].lower()}/{r[1].lower()}/{r[2]}"),
        ("dbo.platform_secrets", ("scope", "name"), lambda r: f"{r[0]}/{r[1]}"),
    )
    for table, cols, aad_of in tables:
        rows = tx.fetch_all(f"SELECT {', '.join(cols)}, ciphertext, key_id FROM {table}")  # noqa: S608 -- constant identifiers
        for row in rows:
            keys, blob, kid = tuple(row[c] for c in cols), row["ciphertext"], (row["key_id"] or "").strip()
            if kid == new_kid:
                counts["already_new"] += 1
                continue
            if kid != old_kid:
                raise RuntimeError(f"a row of {table} is sealed under neither key (key_id {kid}); nothing was changed")
            try:
                plain = decrypt(blob, aad=aad_of(keys), key=old)
            except (InvalidTag, ValueError):
                raise RuntimeError(f"a row of {table} does not open with the old key; nothing was changed") from None
            where = " AND ".join(f"{c} = %s" for c in cols)
            tx.execute(f"UPDATE {table} SET ciphertext = %s, key_id = %s WHERE {where}",  # noqa: S608 -- constant identifiers
                       encrypt(plain, aad=aad_of(keys), key=new), new_kid, *keys)
            counts["resealed"] += 1
    return counts


def rekey(old_raw: str, new_raw: str) -> int:
    """`python -m src.config_secrets rekey OLD NEW`: 0 on success, 2 when refused. Stop the agent
    first; afterwards set AIDW_CONFIG_SECRET_KEY to NEW everywhere and start it again."""
    old, new = _parse_key(old_raw), _parse_key(new_raw)
    lock = pool.hold_lock(RUNNING_LOCK, shared=False, wait_seconds=0)
    if lock is None:
        print("rekey refused: an agent or run_headless process is running -- stop it first", file=sys.stderr)
        return 2
    try:
        with pool.sync_tx() as tx:
            counts = _rekey_rows(tx, old, new)
    except RuntimeError as exc:
        print(f"rekey refused: {exc}", file=sys.stderr)
        return 2
    finally:
        lock.release()
    print(f"rekey done: {counts['resealed']} row(s) resealed, {counts['already_new']} already under the new key")
    return 0


def _aad(owner: str, repo: str, env_name: str) -> str:
    """The associated data that binds a repo config secret to its row: owner/repo lowercased, then the env name."""
    # owner/repo lowercased: the table matches them case-insensitively, so a differently-cased
    # caller reaches the same row and must be able to open it.
    return f"{owner.lower()}/{repo.lower()}/{env_name}"


async def secret_names_set(owner: str, repo: str) -> set[str]:
    """Which secrets have a stored row. Never decrypts, so it works without the key."""
    rows = await pool.fetch_all("SELECT env_name FROM dbo.repo_config_secrets WHERE owner = %s AND repo = %s", owner, repo)
    return {r["env_name"] for r in rows}


async def secret_set_times(owner: str, repo: str) -> dict[str, str]:
    """{env_name: when it was last set} for each stored secret -- a secret's stored state, never its
    value (app_config.config_fingerprint). Never decrypts."""
    rows = await pool.fetch_all(
        "SELECT env_name, set_at FROM dbo.repo_config_secrets WHERE owner = %s AND repo = %s", owner, repo)
    return {r["env_name"]: str(r["set_at"]) for r in rows}


async def _is_set(owner: str, repo: str, env_name: str) -> bool:
    """Whether a secret row exists for this repo and env name."""
    return await pool.fetch_val(
        "SELECT 1 FROM dbo.repo_config_secrets WHERE owner = %s AND repo = %s AND env_name = %s",
        owner, repo, env_name,
    ) is not None


async def set_secret(owner: str, repo: str, env_name: str, value: str, *, set_by: str) -> None:
    """Encrypts and stores (inserts or replaces) one repo config secret, then appends a history row; raises
    ConfigSecretsUnavailable before any write when the key is not configured. The history row is its own
    write on repo_auth_settings' connection: a failed history write leaves the secret stored."""
    blob = encrypt(value, aad=_aad(owner, repo, env_name))  # raises ConfigSecretsUnavailable before any write
    kid = key_id()
    was_set = await _is_set(owner, repo, env_name)
    # env_name is rewritten on a match too: the key matches it case-insensitively, and load_secrets
    # rebuilds the AAD from the stored name, which must be the one this blob was sealed under.
    await pool.execute(
        dialect.upsert("dbo.repo_config_secrets", ["owner", "repo", "env_name"],
                       ["env_name", "ciphertext", "key_id", "set_by"], set_now=["set_at"]),
        owner, repo, env_name, blob, kid, set_by,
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
    await pool.execute(
        "DELETE FROM dbo.repo_config_secrets WHERE owner = %s AND repo = %s AND env_name = %s", owner, repo, env_name)
    await repo_auth_settings.append_history(
        owner, repo, changed_by=set_by, section="config",
        before={"name": env_name, "set": True}, after={"name": env_name, "set": False},
    )


async def load_secrets(owner: str, repo: str, *, thread_id: str) -> dict[str, str]:
    """Every decryptable secret, registered for masking under thread_id. A row sealed under another
    key, or that fails authentication, is skipped (reads as blank) and logged by NAME only. The key
    is resolved only when a row exists: a repo with no secrets needs none."""
    rows = await pool.fetch_all(
        "SELECT env_name, ciphertext, key_id FROM dbo.repo_config_secrets WHERE owner = %s AND repo = %s", owner, repo)
    if not rows:
        return {}
    kid = key_id()
    out: dict[str, str] = {}
    for row in rows:
        name, blob = row["env_name"], row["ciphertext"]
        if (row["key_id"] or "").strip() != kid:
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
    import contextlib
    import logging
    import os
    import sys
    from collections.abc import Iterator
    from typing import Any
    from unittest.mock import MagicMock, patch

    from ratifyr_report import redaction

    set_sql = dialect.upsert("dbo.repo_config_secrets", ["owner", "repo", "env_name"],
                             ["env_name", "ciphertext", "key_id", "set_by"], set_now=["set_at"])

    class _Db:
        """Fake src.db.pool (and repo_auth_settings.append_history) holding the secret rows, the history rows and
        the writes run. Key columns match case-insensitively, like the table's collation."""
        def __init__(self) -> None:
            """Starts with empty tables."""
            self.rows: dict[tuple[str, ...], tuple[str, bytes, str, str]] = {}  # -> (env_name, blob, key_id, set_by)
            self.history: list[dict[str, Any]] = []
            self.writes: list[str] = []

        async def execute(self, sql: str, *a: Any) -> int:
            """Applies the upsert (which stores the env_name it was given, on a match too) or the delete."""
            self.writes.append(sql)
            key = tuple(str(x).lower() for x in a[:3])
            if sql == set_sql:
                self.rows[key] = (a[2], a[3], a[4], a[5])
            elif sql.startswith("DELETE FROM dbo.repo_config_secrets"):
                self.rows.pop(key, None)
            else:
                raise AssertionError(f"unexpected statement: {sql}")
            return 1

        async def fetch_val(self, sql: str, *a: Any) -> Any:
            """_is_set's probe: 1 when the row exists, else None."""
            return 1 if tuple(str(x).lower() for x in a[:3]) in self.rows else None

        async def fetch_all(self, sql: str, *a: Any) -> list[dict[str, Any]]:
            """The repo's rows: names only, or names with their sealed values."""
            mine = [v for k, v in self.rows.items() if k[:2] == (a[0].lower(), a[1].lower())]
            if "ciphertext" in sql:
                return [{"env_name": n, "ciphertext": b, "key_id": k} for n, b, k, _ in mine]
            return [{"env_name": n} for n, *_ in mine]

        async def append_history(self, owner: str, repo: str, **row: Any) -> None:
            """repo_auth_settings.append_history's stand-in: records the row."""
            self.history.append(row)

    @contextlib.contextmanager
    def faked() -> Iterator[None]:
        """Stands `db` in for the database."""
        with patch.multiple(pool, execute=db.execute, fetch_val=db.fetch_val, fetch_all=db.fetch_all), \
                patch.object(repo_auth_settings, "append_history", db.append_history):
            yield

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
    with faked(), patch.dict(os.environ, {"AIDW_CONFIG_SECRET_KEY": _key(1)}):
        blob = encrypt("s3cret-value", aad="o/r/STRIPE_API_KEY")
        assert decrypt(blob, aad="o/r/STRIPE_API_KEY") == "s3cret-value"
        assert encrypt("s3cret-value", aad="o/r/STRIPE_API_KEY") != blob, "random nonce per call"
        assert _raises(Exception, decrypt, blob, aad="o/r/OTHER"), "aad mismatch must fail"

        asyncio.run(set_secret("o", "r", "STRIPE_API_KEY", "s3cret-value", set_by="ada"))
        asyncio.run(set_secret("o", "r", "DB_PASSWORD", "hunter2hunter2", set_by="ada"))
        assert len(db.history) == 2
        assert "s3cret" not in repr(db.history) and "hunter2" not in repr(db.history), db.history
        assert db.history[0] == {"changed_by": "ada", "section": "config", "before": {"name": "STRIPE_API_KEY", "set": False},
                                 "after": {"name": "STRIPE_API_KEY", "set": True}}, db.history[0]

        me = sys.modules[__name__]
        with patch.object(me, "decrypt", side_effect=AssertionError("names must not decrypt")):
            assert asyncio.run(secret_names_set("o", "r")) == {"STRIPE_API_KEY", "DB_PASSWORD"}

        assert asyncio.run(load_secrets("o", "r", thread_id="t1")) == {
            "STRIPE_API_KEY": "s3cret-value", "DB_PASSWORD": "hunter2hunter2"}
        assert redaction.secrets_for("t1") == {"s3cret-value", "hunter2hunter2"}
        redaction.forget_secrets("t1")

        asyncio.run(clear_secret("o", "r", "DB_PASSWORD", set_by="ada"))
        assert asyncio.run(secret_names_set("o", "r")) == {"STRIPE_API_KEY"}
        assert db.history[-1]["after"] == {"name": "DB_PASSWORD", "set": False} and "hunter2" not in repr(db.history)
        # The write is the race-free upsert: two first sets of one name can't both insert.
        assert set_sql in db.writes, db.writes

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
    with faked(), patch.dict(os.environ, {}):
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
    with faked(), patch.dict(os.environ, {"AIDW_CONFIG_SECRET_KEY": _key(2)}):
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
            with faked(), patch.dict(os.environ, env):
                if not env:
                    os.environ.pop("AIDW_CONFIG_SECRET_KEY", None)
                assert _raises(ConfigSecretsUnavailable, key_id)
                assert _raises(ConfigSecretsUnavailable, encrypt, "x", aad="a")
                assert _raises(ConfigSecretsUnavailable, asyncio.run, set_secret("o", "r", "NEW_TOKEN", "vvvvvvvv", set_by="ada"))
        assert len(db.rows) == n

        # rekey: re-seals every row from key 1 to key 2 in both tables; refuses while an agent holds the
        # running lock, and aborts (nothing changed) on a row under neither key. Fake pool.hold_lock / sync_tx.
        k1, k2 = base64.urlsafe_b64decode(_key(1)), base64.urlsafe_b64decode(_key(2))

        class _Tables:
            """Fake sync transaction for rekey: one sealed repo secret and one platform secret, put back on a
            rollback, and commit/rollback flags."""
            def __init__(self) -> None:
                """Seeds the two sealed rows under the old key."""
                self.committed = self.rolled_back = False
                self.cfg = {("O", "R", "API_KEY"): (encrypt("v1", aad="o/r/API_KEY", key=k1), key_id(k1))}
                self.plat = {("org", "org-provider-credential"): (encrypt("sk-x", aad="org/org-provider-credential", key=k1), key_id(k1))}

            def fetch_all(self, sql: str, *a: Any) -> list[dict[str, Any]]:
                """One table's rows, keyed by column name."""
                if "repo_config_secrets" in sql:
                    return [{"owner": o, "repo": r, "env_name": e, "ciphertext": b, "key_id": k} for (o, r, e), (b, k) in self.cfg.items()]
                return [{"scope": s, "name": nm, "ciphertext": b, "key_id": k} for (s, nm), (b, k) in self.plat.items()]

            def execute(self, sql: str, *a: Any) -> int:
                """Applies one re-seal UPDATE (ciphertext, key_id, then the row's key)."""
                (self.cfg if "UPDATE dbo.repo_config_secrets" in sql else self.plat)[tuple(a[2:])] = (a[0], a[1])
                return 1

            @contextlib.contextmanager
            def tx(self, *, as_owner: bool = False) -> Iterator[_Tables]:
                """pool.sync_tx's stand-in: commits on a clean exit, puts the rows back on an exception."""
                cfg, plat = dict(self.cfg), dict(self.plat)
                try:
                    yield self
                except BaseException:
                    self.cfg, self.plat, self.rolled_back = cfg, plat, True
                    raise
                self.committed = True

        class _Lock:
            """Fake pool.Lock: alive or not, and whether it was released."""
            def __init__(self, alive: bool = True) -> None:
                """A held lock whose session is `alive`."""
                self.is_alive, self.released = alive, False

            def alive(self) -> bool:
                """Whether its session still answers."""
                return self.is_alive

            def release(self) -> None:
                """Marks it released."""
                self.released = True

        busy, refused = _Tables(), MagicMock(return_value=None)
        with patch.object(pool, "hold_lock", refused), patch.object(pool, "sync_tx", busy.tx):
            assert rekey(_key(1), _key(2)) == 2, "rekey must refuse while the running lock is held"
        refused.assert_called_once_with(RUNNING_LOCK, shared=False, wait_seconds=0)
        assert not busy.committed and busy.cfg[("O", "R", "API_KEY")][1] == key_id(k1)
        free, lock = _Tables(), _Lock()
        with patch.object(pool, "hold_lock", return_value=lock), patch.object(pool, "sync_tx", free.tx):
            assert rekey(_key(1), _key(2)) == 0
        assert free.committed and lock.released and {v[1] for v in (*free.cfg.values(), *free.plat.values())} == {key_id(k2)}
        assert decrypt(free.plat[("org", "org-provider-credential")][0], aad="org/org-provider-credential", key=k2) == "sk-x"
        assert decrypt(free.cfg[("O", "R", "API_KEY")][0], aad="o/r/API_KEY", key=k2) == "v1"
        mixed, lock = _Tables(), _Lock()
        mixed.plat[("org", "x")] = (b"junk", "ffffffffffffffff")
        with patch.object(pool, "hold_lock", return_value=lock), patch.object(pool, "sync_tx", mixed.tx):
            assert rekey(_key(1), _key(2)) == 2, "a row under neither key aborts the run"
        assert not mixed.committed and mixed.rolled_back and lock.released, "the partial run must roll back"
        assert mixed.cfg[("O", "R", "API_KEY")][1] == key_id(k1), "the row resealed before the abort is put back"
        # hold_running_lock refuses to start while a rekey holds the lock exclusively.
        me = sys.modules[__name__]
        with patch.object(pool, "hold_lock", return_value=None), patch.object(me, "_running_lock", None):
            assert _raises(RuntimeError, hold_running_lock)
        taken = MagicMock(return_value=_Lock())
        with patch.object(pool, "hold_lock", taken), patch.object(me, "_running_lock", None):
            hold_running_lock()
            assert me._running_lock is taken.return_value
        taken.assert_called_once_with(RUNNING_LOCK, shared=True, wait_seconds=10)
        # A database not up yet: the process starts anyway, without the lock.
        with patch.object(pool, "hold_lock", side_effect=OSError("08001 unreachable")), patch.object(me, "_running_lock", None):
            hold_running_lock()
            assert me._running_lock is None
        # A held lock whose session died (the database restarted) is taken again; a live one is kept.
        dead, fresh = _Lock(alive=False), _Lock()
        with patch.object(pool, "hold_lock", return_value=fresh), patch.object(me, "_running_lock", dead):
            hold_running_lock()
            assert me._running_lock is fresh and dead.released
        with patch.object(pool, "hold_lock", side_effect=AssertionError("a live lock is not taken again")), \
                patch.object(me, "_running_lock", fresh):
            hold_running_lock()
            assert me._running_lock is fresh
        print("config_secrets self-check: ok")
    _demo_part2()


if __name__ == "__main__":  # pragma: no cover
    if sys.argv[1:2] == ["rekey"] and len(sys.argv) == 4:
        sys.exit(rekey(sys.argv[2], sys.argv[3]))
    _demo()
