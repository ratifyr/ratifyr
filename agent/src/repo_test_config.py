"""Per-repo application config values -- the repo's one config list (dbo.repo_test_config, migration 0013).

Keyed on (owner, repo), same reasoning as repo_auth_settings: config is a property of the codebase.
Each entry (normalize_entries fills any missing field with its default):
- key: "NAME" or .NET's "Section:Key" (-> env name via sandbox_env.config_key_to_env);
- value: ordinary entries only; always "" for a secret, whose value lives encrypted in
  config_secrets (dbo.repo_config_secrets) -- nothing sensitive is ever stored here;
- secret: bool -- a secret-like name (config_names.is_secret_like, C4) always is one;
- source: user | ai | detected | boot-error;
- added_by: a login, or "run:<id>" for the AI; updated_by: the last PERSON to edit it;
- purpose: str; required_at_startup: bool;
- proposed: true while an AI-proposed ordinary value is untouched by a person;
- unread_on: {branch, run_id} once the code stopped reading an ai/detected entry, else None;
- added_on: the work branch an AI-added entry was added on ("" otherwise, or from before it existed).
C5 (people win): the AI never changes an entry a person added or edited.

No per-thread cache (unlike repo_auth_settings): e2e reads config straight from SQL by owner/repo
via the session row it already fetches, so a resumed run in a fresh process still gets it.

Offline self-check: `cd agent && uv run python -m src.repo_test_config`.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from . import config_names, sandbox_env, session_store

logger = logging.getLogger(__name__)

_SOURCES = ("detected", "user", "boot-error", "ai")


def _unread_on(raw: Any) -> dict[str, str] | None:
    """The branch and run id an entry stopped being read on, or None unless both are present."""
    if isinstance(raw, dict) and raw.get("branch") and raw.get("run_id"):
        return {"branch": str(raw["branch"]), "run_id": str(raw["run_id"])}
    return None


def normalize_entries(entries: Any) -> list[dict[str, Any]]:
    """Clamp any stored/user shape to a clean list, dropping entries whose key can't map to a legal
    env var (the env file is shell-sourced -- sandbox_env.ENV_NAME_RE is the boundary), de-duping by
    resolved env name, compared case-insensitively (first wins), forcing secret-like names to secrets (C4) and blanking the value
    on secret and platform-identity entries. An identity entry is the platform's: never a secret."""
    clean: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in entries or []:
        key = str(entry.get("key") or "").strip() if isinstance(entry, dict) else ""
        if not key:
            continue
        env_name = sandbox_env.config_key_to_env(key)
        if not _listable_env(env_name, seen):
            continue
        seen.add(env_name.lower())  # the secrets table compares names case-insensitively
        clean.append(_clean_entry(entry, key, env_name))
    return clean


def _listable_env(env_name: str, seen: set[str]) -> bool:
    """Whether a config entry's env name may be listed: a legal env name, not reserved, not one the
    platform's test harness sets (BASE_URL, E2E_*, the boot's PORT and the like:
    config_names.is_platform_harness_env), and not already seen case-insensitively."""
    return not (not sandbox_env.ENV_NAME_RE.fullmatch(env_name) or sandbox_env.is_reserved_env_name(env_name)
                or config_names.is_platform_harness_env(env_name) or env_name.lower() in seen)


def _clean_entry(entry: dict[str, Any], key: str, env_name: str) -> dict[str, Any]:
    """One stored/user entry in the clean shape normalize_entries returns: secret-like names forced
    to secrets (C4), the value blanked on secret and identity entries, unknown sources read as user."""
    # Ruling R3: an identity row never holds a value. The platform supplies it at e2e; a value
    # stored before Phase 1 was never injected; and the page re-sending it must not 422 forever.
    identity = sandbox_env.is_platform_identity_env(env_name)
    is_secret = not identity and (bool(entry.get("secret")) or config_names.is_secret_like(env_name))
    value = "" if is_secret or identity else str(entry.get("value") or "")
    source = entry.get("source") if entry.get("source") in _SOURCES else "user"
    return {
        "key": key,
        "value": value,
        "secret": is_secret,
        "source": source,
        "added_by": str(entry.get("added_by") or ""),
        "updated_by": str(entry.get("updated_by") or ""),
        "purpose": str(entry.get("purpose") or "").strip(),
        # A managed (identity) row is the platform's: nothing about how the app starts hangs on it.
        "required_at_startup": bool(entry.get("required_at_startup")) and not identity,
        "proposed": bool(entry.get("proposed")) and bool(value),
        "unread_on": _unread_on(entry.get("unread_on")),
        "added_on": str(entry.get("added_on") or ""),
    }


def delete_confirmation(env_name: str, *, secret: bool) -> str:
    """What a person types to remove an entry (C3): its name, or "delete NAME" for a secret, whose
    value can't be recovered. The Settings hint and DELETE /repo-test-config/entry both use this."""
    return f"delete {env_name}" if secret else env_name


def history_summary(entries: list[dict[str, Any]]) -> list[dict[str, str]]:
    """A `config` history row's before/after: names, kinds and ordinary values -- never a secret's --
    and `proposed` on a value the AI proposed and no person confirmed yet, so a confirm is a change;
    `required` on an entry the app can't start without, so flipping it is a change too."""
    return [
        {"name": sandbox_env.config_key_to_env(e["key"]), "kind": "secret", **({"required": True} if e["required_at_startup"] else {})}
        if e["secret"]
        else {"name": sandbox_env.config_key_to_env(e["key"]), "kind": "value", "value": e["value"],
              **({"proposed": True} if e["proposed"] else {}), **({"required": True} if e["required_at_startup"] else {})}
        for e in entries
    ]


def to_env(entries: list[dict[str, Any]]) -> dict[str, str]:
    """The env-var map injected at boot: non-secret entries with a non-empty value only. Empty
    values are dropped (KEY='' binds as present-but-empty in .NET -- worse than missing)."""
    out: dict[str, str] = {}
    for entry in entries:
        if entry.get("secret"):
            continue
        value = str(entry.get("value") or "")
        if not value:
            continue
        env_name = sandbox_env.config_key_to_env(entry["key"])
        if sandbox_env.is_reserved_env_name(env_name):
            continue  # defensive: a row stored before the denylist existed
        out[env_name] = value
    return out


class ConfigUnreadable(Exception):
    """The stored list is not a JSON list. Raised, never read as empty: an empty list would let the next
    save overwrite it, and prepare_app_env would replace its last good files with nothing."""


async def get_config(owner: str, repo: str) -> list[dict[str, Any]]:
    """The repository's config entries, normalised; [] when it has none. Raises ConfigUnreadable when the stored
    list is corrupt, never reading it as empty."""
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            "SELECT entries FROM dbo.repo_test_config WHERE owner = ? AND repo = ?", owner, repo,
        )
        row = await cur.fetchone()
    if not row or not row[0]:
        return []
    try:
        parsed = json.loads(row[0])
    except json.JSONDecodeError:
        parsed = None
    if not isinstance(parsed, list):
        raise ConfigUnreadable(f"the stored config list for {owner}/{repo} is corrupt")
    return normalize_entries(parsed)


async def set_config(owner: str, repo: str, entries: list[dict[str, Any]], updated_by: str | None) -> None:
    """Replaces the repository's config entries (normalised) and records who saved them."""
    clean = normalize_entries(entries)
    pool = await session_store._get_pool()  # noqa: SLF001
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            """
            MERGE dbo.repo_test_config AS target
            USING (SELECT ? AS owner, ? AS repo) AS src
              ON target.owner = src.owner AND target.repo = src.repo
            WHEN MATCHED THEN UPDATE SET entries = ?, updated_by = ?, updated_at = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (owner, repo, entries, updated_by) VALUES (?, ?, ?, ?);
            """,
            owner, repo,
            json.dumps(clean), updated_by,
            owner, repo, json.dumps(clean), updated_by,
        )


async def merge_detected(owner: str, repo: str, keys: list[str], source: str = "detected") -> None:
    """Additive-only upsert of newly-detected config KEYS (value-empty rows) — never clobbers a
    user-supplied value or an existing row's secret flag. Called from the tech-stack post-approve
    hook and the e2e boot-error mop-up; both run every run, so it must be idempotent."""
    existing = await get_config(owner, repo)
    have = {sandbox_env.config_key_to_env(e["key"]).lower() for e in existing}  # names match case-insensitively
    added = False
    for key in keys:
        key = str(key or "").strip()
        if not key:
            continue
        env_name = sandbox_env.config_key_to_env(key)
        if not sandbox_env.ENV_NAME_RE.fullmatch(env_name) or env_name.lower() in have:
            continue
        have.add(env_name.lower())
        existing.append({"key": key, "value": "", "secret": False, "source": source})
        added = True
    if added:
        await set_config(owner, repo, existing, updated_by=source)


async def merge_declared(owner: str, repo: str, declarations: list[dict[str, Any]], *, run_id: str, branch: str) -> None:
    """Add the settings the AI declared during run `run_id` on work branch `branch`. Each declaration is
    {"name": ENV_NAME, "secret": bool, "value": str, "purpose": str, "required_at_startup": bool}.
    - An invalid, reserved or sign-in name is skipped (config_names.validate_declared_name).
    - C4: a secret-like name is always a secret and its value is dropped -- the AI never sets one.
    - A new ordinary entry with a value is `proposed` (in use at once, flagged for review).
    - C5: an entry a person added or edited is never changed. Any other existing entry gains a
      purpose when it has none, and may only be TIGHTENED (M4): ordinary -> secret (its value
      dropped), required_at_startup false -> true. Never loosened, never given a new value."""
    entries = await get_config(owner, repo)
    by_env = {sandbox_env.config_key_to_env(e["key"]).lower(): e for e in entries}  # case-insensitive; stored spelling kept
    changed = False
    for d in declarations:
        name = str(d.get("name") or "").strip()
        if (reason := config_names.validate_declared_name(name)) is not None:
            logger.warning("config declaration skipped for %s/%s: %s", owner, repo, reason)
            continue
        purpose = str(d.get("purpose") or "").strip()
        current = by_env.get(name.lower())
        if current is None:
            # Through normalize_entries, so every field exists and C4 drops a secret-like name's value.
            by_env[name.lower()] = entry = normalize_entries([{
                "key": name, "value": d.get("value"), "secret": d.get("secret"), "source": "ai",
                "added_by": f"run:{run_id}", "added_on": branch, "purpose": purpose,
                "required_at_startup": d.get("required_at_startup"),
                "proposed": True,  # kept only on an ordinary entry with a value
            }])[0]  # validate_declared_name passed, so normalize keeps it
            entries.append(entry)
            changed = True
        elif current["source"] != "user" and not current["updated_by"]:
            tightened = _tightening(current, d, purpose)
            current.update(tightened)
            changed = changed or bool(tightened)
    if changed:
        await set_config(owner, repo, entries, updated_by=f"run:{run_id}")


def _tightening(current: dict[str, Any], declared: dict[str, Any], purpose: str) -> dict[str, Any]:
    """The fields a declaration may change on an existing AI-managed entry (M4): a purpose when it
    has none, ordinary -> secret (its value dropped), required_at_startup false -> true. Never a
    loosening, never a new value; {} when nothing tightens."""
    return {
        **({"purpose": purpose} if purpose and not current["purpose"] else {}),
        **({"secret": True, "value": "", "proposed": False} if declared.get("secret") and not current["secret"] else {}),
        **({"required_at_startup": True} if declared.get("required_at_startup") and not current["required_at_startup"] else {}),
    }


async def mark_unread(
    owner: str, repo: str, read_names: set[str], *, sections: set[str] | frozenset[str] = frozenset(), branch: str,
    run_id: str,
) -> None:
    """Flag each ai/detected entry the code no longer reads ("not read on <branch> as of run <id>",
    C3), and clear the flag once it is read again. A name under a section the code reads (`sections`,
    .NET's GetSection: config_names.section_covers) is read. Informational only: nothing is ever
    removed, and an entry a person added is never flagged."""
    entries = await get_config(owner, repo)
    changed = False
    for e in entries:
        if e["source"] not in ("ai", "detected"):
            continue
        name = sandbox_env.config_key_to_env(e["key"])
        if name.lower() in {n.lower() for n in read_names} or config_names.section_covers(name, sections):
            flag = None
        elif e["unread_on"] and e["unread_on"]["branch"] == branch:
            continue  # already flagged on this branch: keep the run it was first seen unread in
        else:
            flag = {"branch": branch, "run_id": run_id}
        if e["unread_on"] != flag:
            e["unread_on"] = flag
            changed = True
    if changed:
        await set_config(owner, repo, entries, updated_by=f"run:{run_id}")


def _demo() -> None:
    """`cd agent && uv run python -m src.repo_test_config`."""
    n = normalize_entries([
        {"key": "AzureAd:TenantId", "value": "abc", "source": "user"},  # identity (R3): kept, value blanked
        {"key": "  ", "value": "x"},                                  # empty key dropped
        {"key": "Bad Key With Spaces", "value": "y"},                 # invalid env name dropped
        {"key": "Stripe:Secret", "value": "sk_live", "secret": True}, # secret value blanked
        {"key": "AzureAd__TenantId", "value": "dup"},                 # env-name dup of entry 1 dropped
    ])
    assert [e["key"] for e in n] == ["AzureAd:TenantId", "Stripe:Secret"], n
    assert n[1]["value"] == "" and n[1]["secret"] is True, n
    env = to_env(n)
    assert n[0]["value"] == "", "an identity row never holds a value (R3) -- the platform supplies it"
    assert env == {}, env  # identity blanked, secret + empty excluded
    assert to_env(normalize_entries([{"key": "Api:BaseUrl", "value": "http://x"}])) == {"Api__BaseUrl": "http://x"}
    assert to_env(normalize_entries([{"key": "A:B", "value": ""}])) == {}, "empty value excluded"

    # Reserved names never reach a booted app (design spec §2), whatever their source.
    r = normalize_entries([
        {"key": "NODE_OPTIONS", "value": "--require /tmp/evil.js", "source": "user"},
        {"key": "NODE_ENV", "value": "", "source": "detected"},
        {"key": "API_BASE_URL", "value": "http://x", "source": "user"},
    ])
    assert [e["key"] for e in r] == ["API_BASE_URL"], r
    # ...nor does a name the platform's test harness sets for every e2e run.
    h = normalize_entries([{"key": "BASE_URL", "value": "http://x", "source": "detected"},
                           {"key": "E2E_ADMIN_EMAIL", "source": "detected"}, {"key": "API_BASE_URL"}])
    assert [e["key"] for e in h] == ["API_BASE_URL"], h
    # I3: nor the boot's own exports (PORT, ...) or a process-mode switch (NEXT_RUNTIME, CI).
    assert normalize_entries([{"key": n, "source": "detected"} for n in ("PORT", "WEB_ORIGIN", "NEXT_RUNTIME", "CI")]) == []
    assert to_env([{"key": "NODE_OPTIONS", "value": "x", "secret": False}]) == {}, "legacy rows filtered at injection too"

    # Old-shape rows load with the new fields at their defaults.
    old = normalize_entries([{"key": "Api:BaseUrl", "value": "http://x", "secret": False, "source": "user"}])
    assert old == [{"key": "Api:BaseUrl", "value": "http://x", "secret": False, "source": "user", "added_by": "",
                    "updated_by": "", "purpose": "", "required_at_startup": False, "proposed": False,
                    "unread_on": None, "added_on": ""}], old
    # C4 on every load: a secret-like name is a secret (value dropped); an identity row never is.
    c4 = normalize_entries([{"key": "STRIPE_API_KEY", "value": "sk_test_x", "proposed": True},
                            {"key": "AzureAd:ClientSecret", "value": "x", "secret": True, "proposed": True,
                             "required_at_startup": True}])
    assert [(e["secret"], e["value"], e["proposed"], e["required_at_startup"]) for e in c4] == [
        (True, "", False, False), (False, "", False, False)], "an identity row always has its managed shape"

    import asyncio
    import sys
    from unittest.mock import AsyncMock, patch

    # Names that differ only by case are one entry (the secrets table compares them case-insensitively):
    # the first is kept.
    ci = normalize_entries([{"key": "Stripe_Key", "value": "a"}, {"key": "STRIPE_KEY", "value": "b"},
                            {"key": "Mail:Host"}, {"key": "mail__host"}])
    assert [e["key"] for e in ci] == ["Stripe_Key", "Mail:Host"], ci

    # A corrupt stored row raises instead of reading as an empty list (an empty list would let a save
    # overwrite it and prepare_app_env replace its last good files with nothing).
    class _Pool:
        """Fake pool, connection and cursor whose one query returns the given raw stored value."""
        def __init__(self, raw: Any) -> None:
            """Keeps the raw value the query returns."""
            self.raw = raw

        def acquire(self) -> "_Pool":
            """Returns itself as the connection."""
            return self

        def cursor(self) -> "_Pool":
            """Returns itself as the cursor."""
            return self

        async def __aenter__(self) -> "_Pool":
            """Enters as itself."""
            return self

        async def __aexit__(self, *exc: Any) -> None:
            """Nothing to close."""
            return None

        async def execute(self, *a: Any) -> None:
            """Accepts any statement."""
            return None

        async def fetchone(self) -> Any:
            """One row holding the raw stored value."""
            return (self.raw,)

    for raw, want in (("not json {", None), ('{"a": 1}', None), ('[{"key": "A_B", "value": "1"}]', ["A_B"]), ("", [])):
        with patch.object(session_store, "_get_pool", AsyncMock(return_value=_Pool(raw))):
            try:
                got = [e["key"] for e in asyncio.run(get_config("o", "r"))]
            except ConfigUnreadable:
                got = None
        assert got == want, (raw, got)
    def _demo_part2() -> None:
        """_demo, continued: A change to required_at_startup alone is a change in the history summary; I6: an AI-added entry carries the work branch it was added on, beside the run."""

        # A change to required_at_startup alone is a change in the history summary.
        a = normalize_entries([{"key": "A_B", "value": "1"}])
        b = normalize_entries([{"key": "A_B", "value": "1", "required_at_startup": True}])
        assert history_summary(a) != history_summary(b), "required_at_startup must show in a config history row"

        store: dict[str, list[dict[str, Any]]] = {"rows": []}

        async def fake_get(owner: str, repo: str) -> list[dict[str, Any]]:
            """Stand-in for get_config over the in-memory store, normalised as the real read is."""
            return normalize_entries(json.loads(json.dumps(store["rows"])))

        async def fake_set(owner: str, repo: str, entries: list[dict[str, Any]], updated_by: str | None) -> None:
            """Stand-in for set_config that normalises the entries into the in-memory store."""
            store["rows"] = normalize_entries(entries)

        def row(env: str) -> dict[str, Any]:
            """The stored entry whose key maps to the given environment variable name."""
            return next(e for e in store["rows"] if sandbox_env.config_key_to_env(e["key"]) == env)

        me = sys.modules[__name__]
        with patch.object(me, "get_config", fake_get), patch.object(me, "set_config", fake_set):
            person = {"key": "FEATURE_X", "value": "on", "secret": False, "source": "user", "added_by": "ada",
                      "updated_by": "ada"}
            edited = {"key": "Mail:Host", "value": "smtp.test", "source": "detected", "updated_by": "bob"}
            old_ai = {"key": "PAGE_SIZE", "value": "20", "source": "ai", "added_by": "run:r0", "proposed": True}
            store["rows"] = normalize_entries([person, edited, old_ai])
            before = json.loads(json.dumps(store["rows"]))
            asyncio.run(merge_declared("o", "r", [
                {"name": "STRIPE_API_KEY", "value": "sk_test_fake", "purpose": "Stripe payments"},  # C4
                {"name": "FEATURE_X", "value": "off", "secret": True, "purpose": "AI's words"},     # C5: person's
                {"name": "Mail__Host", "value": "x", "purpose": "AI's words"},                      # C5: person-edited
                {"name": "PAGE_SIZE", "value": "50", "purpose": "Rows per page"},                  # AI: purpose only
                {"name": "SEARCH_URL", "value": "http://search.test", "required_at_startup": True},
                {"name": "AzureAd__ClientId", "value": "x"}, {"name": "NODE_OPTIONS"}, {"name": "bad name"},
            ], run_id="9ac8f00d", branch="feat/x"))
            stripe = row("STRIPE_API_KEY")
            # I6: an AI-added entry carries the work branch it was added on, beside the run.
            assert (stripe["secret"], stripe["value"], stripe["source"], stripe["added_by"], stripe["proposed"], stripe["added_on"]) == (
                True, "", "ai", "run:9ac8f00d", False, "feat/x"), stripe
            assert stripe["purpose"] == "Stripe payments" and "sk_test_fake" not in json.dumps(store["rows"]), stripe
            assert row("FEATURE_X") == before[0] and row("Mail__Host") == before[1], "C5: people win"
            page = row("PAGE_SIZE")
            assert (page["value"], page["purpose"], page["added_by"], page["proposed"], page["added_on"]) == (
                "20", "Rows per page", "run:r0", True, ""), "an existing entry keeps where it came from"
            search = row("SEARCH_URL")
            assert (search["value"], search["proposed"], search["required_at_startup"]) == ("http://search.test", True, True), search
            assert [sandbox_env.config_key_to_env(e["key"]) for e in store["rows"]] == [
                "FEATURE_X", "Mail__Host", "PAGE_SIZE", "STRIPE_API_KEY", "SEARCH_URL"], "invalid/reserved/identity skipped"
            # A purpose is only ever filled in, never replaced.
            asyncio.run(merge_declared("o", "r", [{"name": "PAGE_SIZE", "purpose": "other"}], run_id="r2", branch="feat/x"))
            assert row("PAGE_SIZE")["purpose"] == "Rows per page"
            # The same new name twice in one batch: the second never replaces the value; it may only fill a
            # blank purpose (or tighten, below).
            asyncio.run(merge_declared("o", "r", [{"name": "DUP_FLAG", "value": "1"},
                                                  {"name": "DUP_FLAG", "value": "2", "purpose": "p"}], run_id="r2", branch="feat/x"))
            dup = row("DUP_FLAG")
            assert (dup["value"], dup["secret"], dup["purpose"], dup["proposed"], dup["updated_by"], dup["unread_on"]) == (
                "1", False, "p", True, "", None), dup
            store["rows"] = [e for e in store["rows"] if e["key"] != "DUP_FLAG"]

            # M4: a later declaration may TIGHTEN an entry no person owns or edited -- ordinary -> secret (its
            # value dropped, no longer proposed), required_at_startup false -> true -- and never loosen one.
            store["rows"] += normalize_entries([
                {"key": "MAIL_FROM", "value": "x@mail.test", "source": "ai", "added_by": "run:r0", "proposed": True},
                {"key": "SESSION_SALT", "secret": True, "source": "ai", "added_by": "run:r0", "required_at_startup": True},
                {"key": "LEGACY_HOST", "source": "detected"},
            ])
            asyncio.run(merge_declared("o", "r", [
                {"name": "MAIL_FROM", "secret": True, "value": "y@mail.test", "required_at_startup": True},
                {"name": "SESSION_SALT", "secret": False, "value": "abc", "required_at_startup": False},  # loosen: ignored
                {"name": "LEGACY_HOST", "required_at_startup": True},
                {"name": "FEATURE_X", "secret": True, "required_at_startup": True},  # C5: a person's, untouched
            ], run_id="r5", branch="feat/x"))
            mail, salt = row("MAIL_FROM"), row("SESSION_SALT")
            assert (mail["secret"], mail["value"], mail["proposed"], mail["required_at_startup"], mail["added_by"], mail["updated_by"]) == (
                True, "", False, True, "run:r0", ""), mail
            assert "x@mail.test" not in json.dumps(store["rows"]) and "y@mail.test" not in json.dumps(store["rows"]), store["rows"]
            assert (salt["secret"], salt["value"], salt["required_at_startup"]) == (True, "", True), salt
            assert row("LEGACY_HOST")["required_at_startup"] is True and row("FEATURE_X") == before[0], store["rows"]
            store["rows"] = [e for e in store["rows"] if e["key"] not in ("MAIL_FROM", "SESSION_SALT", "LEGACY_HOST")]

            # Names match case-insensitively everywhere: a re-declared / re-detected spelling of an entry that
            # exists adds nothing and rewrites nothing (the stored spelling stays), and C5 still holds.
            snapshot = json.loads(json.dumps(store["rows"]))
            asyncio.run(merge_declared("o", "r", [{"name": "feature_x", "secret": True, "required_at_startup": True},
                                                  {"name": "page_size", "purpose": "other"}], run_id="r9", branch="feat/x"))
            asyncio.run(merge_detected("o", "r", ["mail__host", "Feature_X"]))
            assert store["rows"] == snapshot, "a differently-cased name is the same entry: nothing changes"
            asyncio.run(mark_unread("o", "r", {"FEATURE_X", "mail__host"}, branch="feat/x", run_id="r9"))
            assert row("Mail__Host")["unread_on"] is None, "read under another case is still read"
            asyncio.run(mark_unread("o", "r", {"Mail__Host", "page_size", "stripe_api_key", "search_url"}, branch="feat/x", run_id="r9b"))
            assert all(e["unread_on"] is None for e in store["rows"]), store["rows"]
            store["rows"] = snapshot

            # mark_unread: only ai and detected rows; set when not read, cleared once read again.
            store["rows"].append(normalize_entries([{"key": "OLD_FLAG", "source": "boot-error"}])[0])
            asyncio.run(mark_unread("o", "r", {"Mail__Host"}, branch="feat/x", run_id="r3"))
            flag = {"branch": "feat/x", "run_id": "r3"}
            assert row("PAGE_SIZE")["unread_on"] == flag and row("STRIPE_API_KEY")["unread_on"] == flag, store["rows"]
            assert row("Mail__Host")["unread_on"] is None, "read: not flagged"
            assert row("FEATURE_X")["unread_on"] is None and row("OLD_FLAG")["unread_on"] is None, "user/boot-error untouched"
            asyncio.run(mark_unread("o", "r", {"Mail__Host"}, branch="feat/x", run_id="r3b"))
            assert row("PAGE_SIZE")["unread_on"] == flag, "still unread on the same branch: the first run is kept"
            asyncio.run(mark_unread("o", "r", {"Mail__Host"}, branch="main", run_id="r3c"))
            assert row("PAGE_SIZE")["unread_on"] == {"branch": "main", "run_id": "r3c"}, "another branch: its own run"
            asyncio.run(mark_unread("o", "r", {"PAGE_SIZE", "STRIPE_API_KEY", "SEARCH_URL", "Mail__Host"}, branch="feat/x", run_id="r4"))
            assert all(e["unread_on"] is None for e in store["rows"]), store["rows"]
            # I4: a section read (.NET's GetSection("Search")) reads every listed name under it.
            store["rows"].append(normalize_entries([{"key": "Search:Url", "source": "ai", "added_by": "run:r4"}])[0])
            asyncio.run(mark_unread("o", "r", {"PAGE_SIZE", "STRIPE_API_KEY", "SEARCH_URL", "Mail__Host"},
                                    sections={"Search"}, branch="feat/x", run_id="r5"))
            assert row("Search__Url")["unread_on"] is None, "read through its section"
            asyncio.run(mark_unread("o", "r", {"PAGE_SIZE", "STRIPE_API_KEY", "SEARCH_URL", "Mail__Host"},
                                    sections={"Searcher"}, branch="feat/x", run_id="r6"))
            assert row("Search__Url")["unread_on"] == {"branch": "feat/x", "run_id": "r6"}, "another section reads nothing of it"
        print("repo_test_config self-check: ok")
    _demo_part2()


if __name__ == "__main__":  # pragma: no cover
    _demo()
