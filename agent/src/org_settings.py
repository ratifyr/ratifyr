"""Org-wide active coding-agent provider + a pointer to its credential (SQL Server,
agent/db/migrations/0003_create_org_settings.sql) -- the DB-backed store an org admin's Settings
UI (Part 4) reads from and writes to, so the active provider (Claude Code or GitHub Copilot) can
change without a redeploy.

Exactly one row, id=1 (see the migration's own header comment for why a CHECK-pinned singleton,
not app code, enforces this). credential_secret_name is a pointer only -- the name secret_store.py keeps the real credential
under (dbo.platform_secrets) -- this module never sees or handles the credential value itself.

No caching here: Task 3's get_provider() owns the TTL cache in front of get_org_settings(); this
module is the plain DB access layer underneath it, the same division sandbox_env.py's mapping-table
functions have relative to their own callers.

Self-check is offline only (no live DB in this environment, same limitation as every other
DB-touching module's own self-check on this branch) -- it exercises the dataclass, not SQL. The
real MERGE/SELECT statements are verified by Part 4's own final verification task, against a real
DB, the same way Part 1's Task 12 verified its own work against a real container.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from . import session_store, sql_exec


@dataclass(frozen=True)
class OrgSettings:
    """The deployment's single org-settings row: model provider, credential reference, validation status,
    support repo, default DESIGN.md and the gitleaks allowlist overrides."""
    provider: str
    credential_secret_name: str | None
    updated_at: datetime
    updated_by: str | None
    # Migration 0007 (Phase E audit I-1): last_validation_ok/last_validated_at, I-1's periodic
    # re-probe result, written by record_validation_result() below; both None until the first probe
    # ever runs. (0007's credential_kind column, the Claude subscription-token mode, is gone: 0033.)
    last_validation_ok: bool | None = None
    last_validated_at: datetime | None = None
    # Migration 0011: "owner/repo" of the TOOL's own support repo, where failed-run issues are
    # filed (never the customer repo). None = not configured.
    support_repo: str | None = None
    # Migration 0017: deployment-wide default DESIGN.md, used by repo_design_settings.
    # get_effective_design_md() as the fallback when a repo has no override of its own. None = no
    # default set -- the platform falls back further to its existing per-repo reverse-engineered
    # DESIGN.md behavior (impeccable's `document` command).
    design_md: str | None = None
    # Migration 0019: org-wide extra gitleaks allowlist entries (repo_scan.py's
    # _build_gitleaks_command reads these), one pattern per line. `gitleaks_extra_stopwords` are
    # literal substrings matched against a flagged secret's VALUE (same treatment as the module's
    # own hardcoded _GITLEAKS_STOPWORDS -- no regex, no escaping). `gitleaks_extra_allow_paths` are
    # raw regex excluding whole files/dirs from secret scanning (passed through UNESCAPED, unlike
    # the module's own _GITLEAKS_ALLOWLIST_PATHS, which re.escapes plain directory NAMES -- these
    # are meant to already be patterns, e.g. "**/e2e/**"). Both None = no override, today's exact
    # behavior.
    gitleaks_extra_stopwords: str | None = None
    gitleaks_extra_allow_paths: str | None = None


async def get_org_settings() -> OrgSettings | None:
    """None before the single row is ever written -- e.g. a fresh deployment whose admin hasn't
    visited the Settings UI yet, still running whatever AGENT_PROVIDER the container's own env
    sets (Task 3's get_provider() is where that fallback actually happens, not here)."""
    pool = await session_store._get_pool()  # noqa: SLF001 -- same package; one shared aioodbc pool, not a second one
    async with pool.acquire() as conn, conn.cursor() as cur:
        await cur.execute(
            "SELECT provider, credential_secret_name, updated_at, updated_by, "
            "last_validation_ok, last_validated_at, support_repo, design_md, "
            "gitleaks_extra_stopwords, gitleaks_extra_allow_paths FROM dbo.org_settings WHERE id = 1"
        )
        row = await cur.fetchone()
        if row is None:
            return None
        return OrgSettings(
            provider=row[0], credential_secret_name=row[1], updated_at=row[2], updated_by=row[3],
            last_validation_ok=row[4], last_validated_at=row[5],
            support_repo=row[6], design_md=row[7],
            gitleaks_extra_stopwords=row[8], gitleaks_extra_allow_paths=row[9],
        )


async def set_org_settings(provider: str, credential_secret_name: str | None, updated_by: str) -> None:
    """MERGE upsert against the single fixed row (id=1), mirroring the per-repo upserts' exact
    shape -- the only difference is the key being a constant rather than caller-supplied columns,
    since this table has no natural key beyond "the one row"."""
    await sql_exec.execute(
        """
        MERGE dbo.org_settings AS target
        USING (SELECT 1 AS id) AS src
          ON target.id = src.id
        WHEN MATCHED THEN UPDATE SET provider = ?, credential_secret_name = ?, updated_by = ?, updated_at = SYSUTCDATETIME()
        WHEN NOT MATCHED THEN INSERT (id, provider, credential_secret_name, updated_by) VALUES (1, ?, ?, ?);
        """,
        provider, credential_secret_name, updated_by,
        provider, credential_secret_name, updated_by,
    )


async def set_support_repo(support_repo: str | None, updated_by: str, *, fallback_provider: str) -> None:
    """Migration 0011's one writer. MERGE, not a bare UPDATE: requiring an existing row coupled
    this unrelated pointer to the provider/credential save, which on a fresh deployment demands the
    org credential store -- observed live 2026-08-30: the support repo could
    not be saved at all until an org vault existed. When the row must be invented, its provider is
    `fallback_provider` (the caller passes the same env fallback chat_model.get_provider() would
    use), so the DB row can never disagree with what a session would actually have run under."""
    await sql_exec.execute(
        """
        MERGE dbo.org_settings AS target
        USING (SELECT 1 AS id) AS src
          ON target.id = src.id
        WHEN MATCHED THEN UPDATE SET support_repo = ?, updated_by = ?, updated_at = SYSUTCDATETIME()
        WHEN NOT MATCHED THEN INSERT (id, provider, support_repo, updated_by) VALUES (1, ?, ?, ?);
        """,
        support_repo, updated_by,
        fallback_provider, support_repo, updated_by,
    )


async def set_design_md(design_md: str | None, updated_by: str, *, fallback_provider: str) -> None:
    """Migration 0017's one writer. Same MERGE-with-invented-row shape as set_support_repo (0011)
    and for the same reason: this pointer must be savable on a fresh deployment with no org vault
    and no row yet, and the invented row's provider must be `fallback_provider` (the caller's own
    env fallback) so it can never disagree with what a session would actually run under."""
    value = (design_md or "").strip() or None
    await sql_exec.execute(
        """
        MERGE dbo.org_settings AS target
        USING (SELECT 1 AS id) AS src
          ON target.id = src.id
        WHEN MATCHED THEN UPDATE SET design_md = ?, updated_by = ?, updated_at = SYSUTCDATETIME()
        WHEN NOT MATCHED THEN INSERT (id, provider, design_md, updated_by) VALUES (1, ?, ?, ?);
        """,
        value, updated_by,
        fallback_provider, value, updated_by,
    )


class GitleaksAllowlistError(ValueError):
    """Raised when a gitleaks allowlist field contains a literal single quote, which would
    corrupt the TOML config repo_scan.py's _build_gitleaks_command generates (both fields are
    spliced into TOML *literal* single-quoted strings, whose one forbidden character is a literal
    `'` -- see that function's own comment). Callers (the PUT endpoint) turn this into a 422."""


def _reject_literal_quote(value: str | None, field_name: str) -> None:
    """Raises GitleaksAllowlistError when value contains a single quote, which would corrupt the generated
    gitleaks config; None and empty values pass."""
    if value and "'" in value:
        raise GitleaksAllowlistError(
            f"{field_name} cannot contain a literal single quote (') -- it would corrupt the "
            "generated gitleaks config on the next scan. Remove it and try again."
        )


async def set_gitleaks_allowlist(
    extra_stopwords: str | None, extra_allow_paths: str | None, updated_by: str, *, fallback_provider: str
) -> None:
    """Migration 0019's one writer. Same MERGE-with-invented-row shape as set_design_md/
    set_support_repo, for the same reason: must be savable on a fresh deployment with no org vault
    and no row yet. Both fields saved together -- they're edited as one settings sub-section."""
    _reject_literal_quote(extra_stopwords, "Extra stopwords")
    _reject_literal_quote(extra_allow_paths, "Extra allow-paths")
    stopwords_value = (extra_stopwords or "").strip() or None
    allow_paths_value = (extra_allow_paths or "").strip() or None
    await sql_exec.execute(
        """
        MERGE dbo.org_settings AS target
        USING (SELECT 1 AS id) AS src
          ON target.id = src.id
        WHEN MATCHED THEN UPDATE SET gitleaks_extra_stopwords = ?, gitleaks_extra_allow_paths = ?, updated_by = ?, updated_at = SYSUTCDATETIME()
        WHEN NOT MATCHED THEN INSERT (id, provider, gitleaks_extra_stopwords, gitleaks_extra_allow_paths, updated_by) VALUES (1, ?, ?, ?, ?);
        """,
        stopwords_value, allow_paths_value, updated_by,
        fallback_provider, stopwords_value, allow_paths_value, updated_by,
    )


async def record_validation_result(ok: bool) -> None:
    """I-1's periodic re-probe write-back: a plain UPDATE, deliberately not routed through
    set_org_settings's MERGE above -- this only ever runs against an already-existing row (there is
    nothing to (re)validate before some provider/credential has been saved at least once), and a
    bare UPDATE can't accidentally resurrect a deleted row or touch provider/credential_secret_name,
    which this call has no opinion on. Called from sessions_api._org_settings_
    response()'s staleness check, never from the PUT path -- see that function's own docstring."""
    await sql_exec.execute(
        "UPDATE dbo.org_settings SET last_validation_ok = ?, last_validated_at = SYSUTCDATETIME() WHERE id = 1",
        ok,
    )


def _demo() -> None:
    """Offline self-check: `cd agent && uv run python -m src.org_settings`. No live DB in this
    environment (see module docstring) -- exercises only the dataclass, the one piece of pure
    logic in this module. The MERGE/SELECT SQL itself is verified by Part 4's final verification
    task against a real DB (same as Part 1's Task 12 did against a real container)."""
    settings = OrgSettings(
        provider="claude",
        credential_secret_name="org-claude-api-key",
        updated_at=datetime(2026, 8, 21, 12, 0, 0),
        updated_by="octocat",
        last_validation_ok=True,
        last_validated_at=datetime(2026, 8, 21, 12, 0, 0),
    )
    assert settings.provider == "claude", settings
    assert settings.credential_secret_name == "org-claude-api-key", settings
    assert settings.updated_at == datetime(2026, 8, 21, 12, 0, 0), settings
    assert settings.updated_by == "octocat", settings
    assert settings.last_validation_ok is True, settings
    assert settings.design_md is None, settings  # not passed above; defaults to None

    # last_validation_ok/last_validated_at default to None (migration 0007's nullable columns) -- a caller building an OrgSettings from a pre-0007 row (or from
    # any SELECT that hasn't been widened, if one is ever added later) must not be forced to name
    # them, and must get None rather than a constructor error.
    defaulted = OrgSettings(
        provider="claude", credential_secret_name="org-claude-api-key",
        updated_at=datetime(2026, 8, 21, 12, 0, 0), updated_by="octocat",
    )
    assert defaulted.last_validation_ok is None, defaulted
    assert defaulted.last_validated_at is None, defaulted
    assert defaulted.design_md is None, defaulted  # migration 0017's new nullable column, same treatment
    assert defaulted.gitleaks_extra_stopwords is None, defaulted  # migration 0019, same treatment
    assert defaulted.gitleaks_extra_allow_paths is None, defaulted

    # _reject_literal_quote is the one piece of pure validation logic in this module -- must fire
    # on a literal quote and stay silent on ordinary text (including None/empty).
    try:
        _reject_literal_quote("it's a test", "Extra stopwords")
    except GitleaksAllowlistError:
        pass
    else:
        raise AssertionError("_reject_literal_quote must raise on a literal single quote")
    _reject_literal_quote("e2e-smoke", "Extra stopwords")  # must not raise
    _reject_literal_quote(None, "Extra stopwords")  # must not raise

    # frozen=True must actually block mutation, not just be decorative.
    try:
        settings.provider = "copilot"  # type: ignore[misc]
    except AttributeError:
        pass
    else:
        raise AssertionError("OrgSettings must be frozen")

    # credential_secret_name/updated_by are the two nullable columns (no credential configured
    # yet; a row predating an audit-trail caller) -- the dataclass must carry None through
    # untouched, the same round-trip a real SELECT with NULL columns would produce.
    unconfigured = OrgSettings(
        provider="copilot", credential_secret_name=None,
        updated_at=datetime(2026, 8, 21, 12, 0, 0), updated_by=None,
    )
    assert unconfigured.credential_secret_name is None, unconfigured
    assert unconfigured.updated_by is None, unconfigured

    with_design_md = OrgSettings(
        provider="claude", credential_secret_name=None,
        updated_at=datetime(2026, 8, 21, 12, 0, 0), updated_by=None,
        design_md="---\ncolors:\n  primary: \"#000\"\n---\n",
    )
    assert with_design_md.design_md is not None and "primary" in with_design_md.design_md, with_design_md

    print("org_settings self-check: ok (dataclass only, no live DB in this environment)")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.org_settings
    # Re-dispatch through the PACKAGE name on purpose -- the unconditional convention on this
    # branch (chat_model.py, model_config.py, structured_output.py, etc.): `python -m
    # src.org_settings` loads this file as "__main__", so a direct _demo() call would import this
    # module a second time under a separate sys.modules identity.
    from src.org_settings import _demo as _packaged_demo

    _packaged_demo()
