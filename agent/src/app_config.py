"""The repo's config values, delivered into the sandbox before every app or test boot (design spec
2026-10-21, Goals 6-8; C1, C2).

prepare_app_env writes, from the DB each time (so losing the tmpfs costs nothing):
- sandbox_env.APP_ENV_PATH (`app.env`, RAM-only tmpfs): ordinary values (AI-proposed ones too),
  secrets and the platform's own values (sandbox_env.sandbox_env: identity names only ever from the
  platform). run-as-agent's `app` mode reads it -- the booted app;
- sandbox_env.CONFIG_ENV_PATH (`config.env`, same tmpfs): the ordinary values a person set or
  confirmed (`proposed` false) -- an AI-proposed value could steer the platform's own test runners
  (PYTEST_ADDOPTS, CI, ...). `run` mode reads it -- every platform test runner (C1). Neither file
  reaches `cli` or `verify` mode;
- SNAPSHOT_PATH (agent-work/, gitignored): a JSON list, one object per entry --
  {"name": ENV_NAME, "kind": "value" | "secret" | "managed", "purpose": str,
   "required_at_startup": bool, "proposed": bool, "value": str (kind "value" only)}. Never a
  secret's value. "managed" is a platform sign-in name (sandbox_env.is_platform_identity_env). The agent
  reads it (Task 6's declare hook, and `aidw-config env`, which exports only `proposed` false).
Secret values travel only DB -> host memory -> tmpfs app.env -> app process, and are registered for
masking as they load (config_secrets.load_secrets). Nothing here logs a value. They never enter an
agent turn's or a `run`/`verify`-mode process's own environment, or any on-disk file. A RUNNING
app's environment, though, is readable by any process of the same (agent) uid through
/proc/<pid>/environ -- the same risk class as the app's own AI-written code holding its env -- so
the values used here must be test or non-production credentials.

Offline self-check: `cd agent && uv run python -m src.app_config`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from . import config as workflow_config
from ratifyr_report import redaction
from . import config_inventory, config_names, config_secrets, sandbox_env, repo_files, repo_test_config, session_store
from .sandbox.provider import SandboxProvider

logger = logging.getLogger(__name__)

# Read in the sandbox by the image's own files (Task 6), at this exact path: a protocol fact, not a
# tunable -- a host-side override would only desync the two.
SNAPSHOT_PATH = "agent-work/config-names.json"
# e2e's supporting-service logs and its production boot's logs (e2e_nodes'
# `agent-work/e2e-service-{index}.log`, `agent-work/e2e-prod-{index}.log`).
_SERVICE_LOG_RE = re.compile(r"e2e-(?:service|prod)-\d+\.log")


@dataclass
class AppEnv:
    """What one app boot gets. `blank`: listed names with no value at THIS boot -- an ordinary "", or a
    secret not set (or unreadable) -- after everything the boot supplies: a name its platform values
    (Auth.js's AUTH_SECRET/AUTH_URL under the fake IdP, T7 ruling 2) or its own commands export (a
    discovered API URL name, I3) supply is never blank for it."""
    ordinary: dict[str, str]
    secrets: dict[str, str]
    blank: set[str]
    required_blank: set[str]  # the blank ones the app needs to start (required_at_startup)
    configured: set[str] = field(default_factory=set)  # the listed names that are NOT blank for this boot


@dataclass
class ConfigStatus:
    """Run mode's view (config.env: every platform test runner, C1) for waiting-on-config. `blank`:
    listed names config.env doesn't carry -- no value, an AI-proposed one no person confirmed, or a
    secret (secrets never reach a test runner, so a unit test that needs one waits, C1). `read`: of
    the deps asked about that are blank, those the app's code is confirmed to read."""
    blank: set[str]
    read: set[str]


def _snapshot_row(entry: dict[str, Any]) -> dict[str, Any]:
    """One config entry as a snapshot row: env-var name, kind (managed, secret or value), purpose and flags; the
    value is included only for a plain value, never for a secret or a platform-managed name."""
    name = sandbox_env.config_key_to_env(entry["key"])
    kind = "managed" if sandbox_env.is_platform_identity_env(name) else "secret" if entry["secret"] else "value"
    row = {"name": name, "kind": kind, "purpose": entry["purpose"], "required_at_startup": entry["required_at_startup"],
           "proposed": entry["proposed"]}
    return row | {"value": entry["value"]} if kind == "value" else row


def _blank_names(
    entries: list[dict[str, Any]], ordinary: dict[str, str], secrets: dict[str, str], boot_supplied: set[str],
) -> tuple[set[str], set[str]]:
    """(blank, required_blank): the listed names this boot has no value for -- not a platform identity
    name, an ordinary value, a set secret or a name the boot supplies -- and of those, the ones the app
    needs to start."""
    blank: set[str] = set()
    required_blank: set[str] = set()
    for entry in entries:
        name = sandbox_env.config_key_to_env(entry["key"])
        if sandbox_env.is_platform_identity_env(name) or name in ordinary or name in secrets or name in boot_supplied:
            continue
        blank.add(name)
        if entry["required_at_startup"]:
            required_blank.add(name)
    return blank, required_blank


async def prepare_app_env(
    provider: SandboxProvider, thread_id: str, *, owner: str, repo: str, platform: dict[str, str] | None,
    supplied: Iterable[str] = (),
) -> AppEnv:
    """Rewrite app.env, config.env and the names snapshot from the repo's list (see the module
    docstring). Called right after every provision (a fresh tmpfs is empty), before every app boot
    with that boot's platform values, and after every harvest. `supplied`: the names the boot's own
    commands export (e2e: the discovered API URL names); with `platform` they are what the boot
    supplies, so never blank for it (I3). Reads are best-effort:
    - an unreadable list writes app.env with the platform's values only and leaves config.env and
      the snapshot as they were (an empty list would read as "no settings" to the test runners and
      the agent's declare hook);
    - an unreadable secret store (the key missing, ConfigSecretsUnavailable, or the DB) reads every
      secret as blank.
    A failed app.env or config.env write raises; a failed snapshot write is only a warning."""
    try:
        entries = await repo_test_config.get_config(owner, repo)
    except Exception:  # noqa: BLE001 -- best-effort, as the boot's config always was
        logger.warning("could not load the config list for %s/%s; this boot gets the platform's values only, "
                       "config.env and the snapshot keep their last contents", owner, repo, exc_info=True)
        await sandbox_env.write_env_file(provider, thread_id, {}, platform, path=sandbox_env.APP_ENV_PATH)
        return AppEnv({}, {}, set(), set())
    secret_names = {sandbox_env.config_key_to_env(e["key"]) for e in entries if e["secret"]}
    loaded: dict[str, str] = {}
    if secret_names:
        try:
            loaded = await config_secrets.load_secrets(owner, repo, thread_id=thread_id)
        except Exception as exc:  # noqa: BLE001 -- never the exception text: no value may reach a log
            logger.warning("config secrets for %s/%s are unavailable (%s); every secret reads as blank",
                           owner, repo, type(exc).__name__)
    ordinary = repo_test_config.to_env(entries)
    # Listed secrets only, and never an empty one (like to_env: KEY='' binds as present-but-empty).
    secrets = {name: value for name, value in loaded.items() if name in secret_names and value}
    blank, required_blank = _blank_names(entries, ordinary, secrets, {*(platform or {}), *supplied})

    await sandbox_env.write_env_file(provider, thread_id, {**ordinary, **secrets}, platform, path=sandbox_env.APP_ENV_PATH)
    await sandbox_env.write_env_file(provider, thread_id, confirmed_env(entries), path=sandbox_env.CONFIG_ENV_PATH)
    # Best-effort: only the agent's own tools read the snapshot; the booted app never does.
    try:
        await repo_files.write_repo_file(provider, thread_id, SNAPSHOT_PATH, json.dumps([_snapshot_row(e) for e in entries], indent=2))
    except Exception as exc:  # noqa: BLE001 -- the type only: no value may reach a log
        logger.warning("could not write the config names snapshot for %s/%s (%s); the boot goes on",
                       owner, repo, type(exc).__name__)
    logger.info("app env for %s/%s (thread_id=%s): %d ordinary, %d secret, blank %s",
                owner, repo, thread_id, len(ordinary), len(secrets), sorted(blank))
    listed = {sandbox_env.config_key_to_env(e["key"]) for e in entries}
    return AppEnv(ordinary, secrets, blank, required_blank, listed - blank)


def confirmed_env(entries: list[dict[str, Any]]) -> dict[str, str]:
    """config.env's contents: it reaches the platform's own test runners (`run` mode), so only the
    ordinary values a person set or confirmed -- an AI-proposed one (PYTEST_ADDOPTS, CI, ...) could
    steer them. The app gets that one anyway (app.env)."""
    return repo_test_config.to_env([e for e in entries if not e["proposed"]])


def run_mode_blank(entries: list[dict[str, Any]]) -> set[str]:
    """ConfigStatus.blank: the listed names config.env (confirmed_env) doesn't carry. A platform
    identity name is the platform's, never blank."""
    delivered = confirmed_env(entries)
    names = (sandbox_env.config_key_to_env(e["key"]) for e in entries)
    return {n for n in names if n not in delivered and not sandbox_env.is_platform_identity_env(n)}


async def run_mode_configured(thread_id: str) -> list[str]:
    """The names run mode's test runners have a value for (E2E_CONFIG_SET in a run-mode Playwright
    suite): exactly the names config.env carries (confirmed_env) -- confirmed ordinary entries, never
    a secret or an AI-proposed one. Never raises: an unreadable list reads as none are set."""
    try:
        row = await session_store.get_session(thread_id) or {}
        return sorted(confirmed_env(await repo_test_config.get_config(row.get("owner") or "", row.get("repo") or "")))
    except Exception:  # noqa: BLE001 -- best-effort, as waiting_on_config
        logger.warning("could not read the configured set for thread_id=%s; none reported", thread_id, exc_info=True)
        return []


async def config_status(
    provider: SandboxProvider, thread_id: str, *, owner: str, repo: str, deps: Iterable[str] = (),
) -> ConfigStatus:
    """Run mode's ConfigStatus for the repo's list, confirming reads only for `deps` that are blank --
    a targeted lookup (config_inventory.confirm_reads), never the capped whole-repo scan (T7 ruling 1).
    Never decrypts: run mode never gets a secret, set or not. Raises when the list or the lookup can't
    be read (waiting_on_config then excuses nothing)."""
    blank = run_mode_blank(await repo_test_config.get_config(owner, repo))
    asked = set(deps) & blank
    return ConfigStatus(blank, await config_inventory.confirm_reads(provider, thread_id, asked) if asked else set())


def waiting_tests(failed: Iterable[str], *, blank: set[str], read: set[str]) -> set[str]:
    """The tests that did not pass -- failed OR skipped, as every test_results parser reports a skip --
    waiting on config (spec Goal 8): each names its settings with `[config:NAME]`
    (config_names.test_config_deps), and every one is blank AND read by the app's code. A tag on a
    setting the code never reads excuses nothing (Review Focus 4). Decided by the tag alone, never a
    skip reason. Pure."""
    out: set[str] = set()
    for test in failed:
        deps = set(config_names.test_config_deps(test))
        if deps and deps <= blank and deps <= read:
            out.add(test)
    return out


def not_applicable_tests(skipped: Iterable[str], *, configured: set[str], read: set[str]) -> dict[str, list[str]]:
    """{test: its names} for the tests that SKIPPED (never one that failed: the caller passes skips
    only) and are not applicable (live fix 9, the mirror image of waiting_tests): each tags the
    not-configured behaviour it exercises with `[config-unset:NAME]` (config_names.test_config_unset_deps,
    fail closed), and every NAME has a value for the delivery context AND is read by the app's code
    (`read`: a tag on a setting the code never reads excuses nothing -- waiting_tests' own second
    condition). `configured`: an app boot's AppEnv.configured (not blank after its overlay and supplied
    names: exactly what E2E_CONFIG_SET carried). End-to-end only: E2E_CONFIG_SET reaches only the
    Playwright suite and ac_eval reads every suite skip as a failure, so run mode has no
    not-applicable path. A skip with any tagged NAME blank or unread is a normal skip. Decided by the
    tag, the set and the confirmed reads alone, never a skip reason. Pure."""
    out: dict[str, list[str]] = {}
    for test in sorted(set(skipped)):
        names = config_names.test_config_unset_deps(test)
        if names and set(names) <= configured and set(names) <= read:
            out[test] = names
    return out


async def not_applicable_on_config(
    provider: SandboxProvider, thread_id: str, skipped: Iterable[str], *, configured: set[str],
) -> dict[str, list[str]]:
    """not_applicable_tests for an app boot's `configured` names (AppEnv.configured), the reads
    confirmed by the targeted lookup waiting_on_config uses (config_inventory.confirm_reads) for the
    tagged names that have a value only. Nothing tagged and set: no lookup. Never raises: a failure is
    logged and excuses nothing, so the skips read as they do today."""
    skipped = list(skipped)
    names = {n for t in skipped for n in config_names.test_config_unset_deps(t)} & set(configured)
    if not names:
        return {}
    try:
        read = await config_inventory.confirm_reads(provider, thread_id, names)
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("could not tell which skipped tests are not applicable for thread_id=%s; none excused", thread_id, exc_info=True)
        return {}
    return not_applicable_tests(skipped, configured=set(configured), read=set(read))


async def waiting_on_config(
    provider: SandboxProvider, thread_id: str, failed: Iterable[str], *, blank: set[str] | None = None,
) -> dict[str, list[str]]:
    """{test: its config deps} for the `failed` tests (failed or skipped: waiting_tests) waiting on
    config. `blank`: an app boot's own blank set (AppEnv.blank, after its platform overlay -- e2e);
    None is run mode (every platform test
    runner: config_status from the session's repo list). Nothing tagged: no DB, no lookup. Never
    raises: a failure is logged and excuses nothing, so the tests fail as today."""
    failed = list(failed)
    deps = {d for t in failed for d in config_names.test_config_deps(t)}
    if not deps:
        return {}
    try:
        if blank is None:
            row = await session_store.get_session(thread_id) or {}
            status = await config_status(provider, thread_id, owner=row.get("owner") or "", repo=row.get("repo") or "", deps=deps)
        else:
            status = ConfigStatus(set(blank), await config_inventory.confirm_reads(provider, thread_id, deps & set(blank)))
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("could not tell which failing tests wait on config for thread_id=%s; none excused", thread_id, exc_info=True)
        return {}
    return {t: config_names.test_config_deps(t) for t in sorted(waiting_tests(failed, blank=status.blank, read=status.read))}


async def config_fingerprint(owner: str, repo: str) -> str:
    """A digest of the repo's stored config: its list (no secret value is ever in it) and when each
    secret was last set (config_secrets.secret_set_times). Any person's change to either changes it --
    how the tech-stack probe tells an unchanged re-submit after a store hold (I5), never from error
    text. "" when either can't be read: never equal to a recorded one."""
    try:
        entries = await repo_test_config.get_config(owner, repo)
        times = await config_secrets.secret_set_times(owner, repo)
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("could not read the stored config of %s/%s for its fingerprint", owner, repo, exc_info=True)
        return ""
    return hashlib.sha256(json.dumps([entries, sorted(times.items())], sort_keys=True).encode("utf-8")).hexdigest()


def startup_blocker(app_env: AppEnv, *, store_signature: bool, boot_failed: bool) -> str | None:
    """Why an app boot must hold for a person (spec Goal 8, Brownfield), or None. A setting the app
    needs to start (required_at_startup, declared by the AI or a person) still blank after everything
    this boot supplies holds before the boot; at the tech-stack probe only (I5), an app whose code
    calls a config-store SDK (config_inventory.repo_uses_config_store) and whose boot failed holds
    after it. Decided from the declaration, the static signature and the boot outcome only -- never
    error text. Pure."""
    if app_env.required_blank:
        return f"The app can't start until these settings have values: {', '.join(sorted(app_env.required_blank))}."
    if store_signature and boot_failed:
        return "The app's own config store is unreachable in the sandbox, so the app can't start here."
    return None


async def mask_app_logs(provider: SandboxProvider, thread_id: str) -> None:
    """C2: mask every secret registered for the thread (redaction.secrets_for) in place in the app
    logs the platform collected -- the app log, each supporting service's log and Playwright's JSON
    report -- before a turn reads them. A generated app that prints a secret has an app bug; this
    keeps the value out of the fixer's reach anyway. Read as the agent (R5: a planted symlink can't
    point the platform's read at a platform file), written back as the platform through tree-write."""
    known = redaction.secrets_for(thread_id)
    if not known:
        return
    from .e2e_nodes import E2E_REPORT_PATH  # lazy: e2e_nodes imports this module

    listing = await provider.exec_in_sandbox(thread_id, "ls -1 agent-work 2>/dev/null || true", runs_as="agent:verify")
    services = [f"agent-work/{n}" for n in (listing.stdout or "").splitlines() if _SERVICE_LOG_RE.fullmatch(n)]
    for path in dict.fromkeys([workflow_config.E2E_APP_LOG_PATH, *services, E2E_REPORT_PATH]):
        raw = await repo_files.read_repo_file(provider, thread_id, path)
        if raw and (masked := redaction.mask_known(raw, known)) != raw:
            await repo_files.write_repo_file(provider, thread_id, path, masked)


def _demo_ai_proposed_person_has():
    """Self-check: which entries reach the app and which reach the platform's test runners (an AI-proposed value
    no person confirmed reaches only the app), what a missing required entry blocks, and that no secret value is
    logged."""
    import asyncio
    from unittest.mock import AsyncMock, patch

    from .sandbox.provider import TREE_WRITE, ExecResult, sandbox_command

    class _Rec:
        """Records every exec; plays the tree's files for read_repo_file (cat) and tree-write."""

        def __init__(self, files: dict[str, str] | None = None, *, fail: tuple[str, ...] = ()) -> None:
            """Seeds the fake tree's files and the exact commands that should fail."""
            self.calls: list[tuple[str, str, bytes | None]] = []
            self.files = dict(files or {})
            self.fail = fail  # these exact commands exit 1

        async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str, stdin: bytes | None = None, **_kw: Any) -> ExecResult:
            """Records each exec, then plays ls, cat and tree-write against the fake files; a command listed in
            `fail` exits 1."""
            sandbox_command(command, runs_as=runs_as)  # classified, and past R2's refusals
            self.calls.append((command, runs_as, stdin))
            if command in self.fail:
                return ExecResult(1, "", "No space left on device")
            if command.startswith("ls "):
                return ExecResult(0, "".join(f"{p.split('/', 1)[1]}\n" for p in self.files if p.startswith("agent-work/")), "")
            if command.startswith(("cat ", f"{TREE_WRITE} ")):
                path = command.split(" ", 1)[1].strip("'")
                if stdin is not None:
                    self.files[path] = stdin.decode("utf-8")
                elif path not in self.files:
                    return ExecResult(1, "", "No such file or directory")
                return ExecResult(0, self.files[path], "")
            return ExecResult(0, "", "")

    class _Cap(logging.Handler):
        """Log handler that captures every formatted record for the assertions."""
        def __init__(self) -> None:
            """Captures at DEBUG into an empty list."""
            super().__init__(logging.DEBUG)
            self.lines: list[str] = []

        def emit(self, record: logging.LogRecord) -> None:
            """Appends the message, plus the traceback when the record has one."""
            self.lines.append(record.getMessage() + (self.format(record) if record.exc_info else ""))

    stripe, platform_secret = "sk_test_secret_value", "platform-auth-secret"
    entries = repo_test_config.normalize_entries([
        {"key": "PAGE_SIZE", "value": "20", "purpose": "Rows per page"},
        {"key": "Search:Url", "value": "http://search.test", "required_at_startup": True},
        # AI-proposed, no person has confirmed it: the app gets it, the platform's test runners don't.
        {"key": "PYTEST_ADDOPTS", "value": "-p no:cacheprovider", "source": "ai", "proposed": True},
        {"key": "FEATURE_FLAG", "value": ""},
        {"key": "MAIL_HOST", "value": "", "required_at_startup": True},
        {"key": "STRIPE_API_KEY", "secret": True, "purpose": "Stripe payments"},
        {"key": "DB_PASSWORD", "secret": True, "required_at_startup": True},  # never set
        {"key": "AzureAd:ClientId", "value": "user-typed"},  # managed: the platform's, never the list's
    ])
    # ORPHAN: no list entry. DB_PASSWORD: stored empty, so still blank.
    loaded = {"STRIPE_API_KEY": stripe, "ORPHAN_TOKEN": "orphan-secret-value", "DB_PASSWORD": ""}
    platform = {"AzureAd__ClientId": "fake-client", "AUTH_SECRET": platform_secret}

    def _run(rec: _Rec, *, load: Any, platform_env: dict[str, str] | None) -> tuple[AppEnv, list[str]]:
        """Builds the app environment against `rec` with the given loader and platform env, capturing every log
        line emitted meanwhile; returns both."""
        cap = _Cap()
        root = logging.getLogger()
        root.addHandler(cap)
        old_level = root.level
        root.setLevel(logging.DEBUG)
        try:
            with patch.object(repo_test_config, "get_config", AsyncMock(return_value=entries)), \
                    patch.object(config_secrets, "load_secrets", load):
                out = asyncio.run(prepare_app_env(rec, "t-app", owner="o", repo="r", platform=platform_env))
        finally:
            root.removeHandler(cap)
            root.setLevel(old_level)
        return out, cap.lines

    rec = _Rec()
    env, lines = _run(rec, load=AsyncMock(return_value=loaded), platform_env=platform)
    assert env.ordinary == {"PAGE_SIZE": "20", "Search__Url": "http://search.test", "PYTEST_ADDOPTS": "-p no:cacheprovider"}, env
    assert env.secrets == {"STRIPE_API_KEY": stripe}, "a loaded secret with no list entry is not injected"
    assert env.blank == {"FEATURE_FLAG", "MAIL_HOST", "DB_PASSWORD"}, "a managed name is never blank"
    assert env.required_blank == {"MAIL_HOST", "DB_PASSWORD"}, env
    # F2: the names with a value at this boot (listed minus blank): a set secret, an ordinary value
    # (proposed too), a platform-managed name -- never a blank one, never a value.
    assert env.configured == {"PAGE_SIZE", "Search__Url", "PYTEST_ADDOPTS", "STRIPE_API_KEY", "AzureAd__ClientId"}, env.configured

    # Three writes, all as the platform, every value on stdin and none in a command (R10).
    (app_cmd, app_as, app_in), (cfg_cmd, cfg_as, cfg_in), (snap_cmd, snap_as, snap_in) = rec.calls
    assert (app_cmd, app_as) == (sandbox_env._env_write_command(sandbox_env.APP_ENV_PATH), "platform"), app_cmd  # noqa: SLF001
    assert (cfg_cmd, cfg_as) == (sandbox_env._env_write_command(sandbox_env.CONFIG_ENV_PATH), "platform"), cfg_cmd  # noqa: SLF001
    assert (snap_cmd, snap_as) == (repo_files.tree_write_command(SNAPSHOT_PATH), "platform"), snap_cmd
    # app.env: ordinary values (proposed ones too), secrets and the platform's values; the sign-in
    # name only the platform's.
    assert app_in == (f"AUTH_SECRET={platform_secret}\0AzureAd__ClientId=fake-client\0PAGE_SIZE=20\0"
                      f"PYTEST_ADDOPTS=-p no:cacheprovider\0STRIPE_API_KEY={stripe}\0Search__Url=http://search.test\0").encode(), app_in
    # config.env: ordinary values a person set or confirmed -- no AI-proposed one (it could steer the
    # platform's own test runners), no secret, no platform value.
    assert cfg_in == b"PAGE_SIZE=20\0Search__Url=http://search.test\0", cfg_in
    snapshot = json.loads(snap_in or b"")
    assert snapshot == [
        {"name": "PAGE_SIZE", "kind": "value", "purpose": "Rows per page", "required_at_startup": False, "proposed": False, "value": "20"},
        {"name": "Search__Url", "kind": "value", "purpose": "", "required_at_startup": True, "proposed": False, "value": "http://search.test"},
        {"name": "PYTEST_ADDOPTS", "kind": "value", "purpose": "", "required_at_startup": False, "proposed": True, "value": "-p no:cacheprovider"},
        {"name": "FEATURE_FLAG", "kind": "value", "purpose": "", "required_at_startup": False, "proposed": False, "value": ""},
        {"name": "MAIL_HOST", "kind": "value", "purpose": "", "required_at_startup": True, "proposed": False, "value": ""},
        {"name": "STRIPE_API_KEY", "kind": "secret", "purpose": "Stripe payments", "required_at_startup": False, "proposed": False},
        {"name": "DB_PASSWORD", "kind": "secret", "purpose": "", "required_at_startup": True, "proposed": False},
        {"name": "AzureAd__ClientId", "kind": "managed", "purpose": "", "required_at_startup": False, "proposed": False},
    ], snapshot
    for value in (stripe, platform_secret, "orphan-secret-value", "user-typed"):
        assert value.encode() not in (cfg_in or b"") + (snap_in or b""), value
        assert not any(value in c for c, _, _ in rec.calls), f"{value} rode a command"
        assert not any(value in line for line in lines), (value, lines)

    # No platform values (provision, harvest): no sign-in name at all, still both files and the snapshot.
    rec = _Rec()
    _run(rec, load=AsyncMock(return_value=loaded), platform_env=None)
    assert rec.calls[0][2] == (f"PAGE_SIZE=20\0PYTEST_ADDOPTS=-p no:cacheprovider\0STRIPE_API_KEY={stripe}\0"
                               "Search__Url=http://search.test\0").encode(), rec.calls[0]
    assert len(rec.calls) == 3

    # The list can't be read (the DB): app.env still gets this boot's platform values, but config.env
    # and the snapshot keep their last good contents -- an empty list would read as "no settings" to
    # the test runners and to the agent's declare hook.
    rec = _Rec()
    cap = _Cap()
    logging.getLogger().addHandler(cap)
    try:
        with patch.object(repo_test_config, "get_config", AsyncMock(side_effect=RuntimeError("SQL Server unreachable"))), \
                patch.object(config_secrets, "load_secrets", AsyncMock(side_effect=AssertionError("no list, no secrets"))):
            env = asyncio.run(prepare_app_env(rec, "t-app", owner="o", repo="r", platform=platform))
    finally:
        logging.getLogger().removeHandler(cap)
    assert env == AppEnv({}, {}, set(), set()), env
    assert [(c, runs_as) for c, runs_as, _ in rec.calls] == [
        (sandbox_env._env_write_command(sandbox_env.APP_ENV_PATH), "platform")], rec.calls  # noqa: SLF001
    assert rec.calls[0][2] == f"AUTH_SECRET={platform_secret}\0AzureAd__ClientId=fake-client\0".encode(), rec.calls[0]
    assert any("config list" in line for line in cap.lines), cap.lines

    def _s_unreadable_secrets_and_failed_writes():
        """The secret key missing reads every secret as blank; a failed snapshot write is only a warning while a failed app.env or config.env write raises; then the mask check's secret is registered and its fixtures handed on."""
        nonlocal env, lines, rec
        # The secret key missing (ConfigSecretsUnavailable): every secret reads as blank, a warning
        # names no value, and the boot goes on.
        rec = _Rec()
        env, lines = _run(rec, load=AsyncMock(side_effect=config_secrets.ConfigSecretsUnavailable("the config secret key is not configured")),
                          platform_env=platform)
        assert env.secrets == {} and env.blank == {"FEATURE_FLAG", "MAIL_HOST", "DB_PASSWORD", "STRIPE_API_KEY"}, env
        assert stripe.encode() not in (rec.calls[0][2] or b"") and len(rec.calls) == 3, rec.calls
        assert any("blank" in line for line in lines), lines

        # The snapshot is the agent's convenience (its declare hook, `aidw-config env`): a failed write is
        # a warning naming no value, and the boot goes on with both env files written. A failed app.env
        # or config.env write still raises -- the boot would otherwise run on an earlier lap's values.
        snap_write = repo_files.tree_write_command(SNAPSHOT_PATH)
        rec = _Rec(fail=(snap_write,))
        env, lines = _run(rec, load=AsyncMock(return_value=loaded), platform_env=platform)
        assert env.ordinary["PAGE_SIZE"] == "20" and [c for c, _, _ in rec.calls][-1] == snap_write, rec.calls
        assert any("snapshot" in line for line in lines), lines
        assert not any(v in line for line in lines for v in ("http://search.test", "-p no:cacheprovider", stripe)), lines
        for path in (sandbox_env.APP_ENV_PATH, sandbox_env.CONFIG_ENV_PATH):
            try:
                _run(_Rec(fail=(sandbox_env._env_write_command(path),)), load=AsyncMock(return_value=loaded), platform_env=platform)  # noqa: SLF001
            except RuntimeError:
                continue
            raise AssertionError(f"a failed {path} write must raise")

        # mask_app_logs (C2): every registered secret masked in place in the platform-collected app logs
        # (the app log, each service log, Playwright's JSON report) -- read as the agent, written back by
        # the platform through tree-write; an unchanged file is never rewritten.
        redaction.register_secrets("t-mask", stripe)
        return stripe, entries, _Rec, rec
    return _s_unreadable_secrets_and_failed_writes()


def _demo_nothing_registered_nothing_mask(rec, _Rec, stripe, entries):
    """Self-check: mask_app_logs redacts known secret values in exactly the platform-collected app logs, the
    startup blocker's cases, and config_fingerprint telling a changed config from an unchanged one."""
    import asyncio
    import sys
    from unittest.mock import AsyncMock, patch

    from .sandbox.provider import TREE_WRITE
    try:
        rec = _Rec({
            workflow_config.E2E_APP_LOG_PATH: f"boot: key={stripe}\n",
            "agent-work/e2e-service-1.log": f"svc {stripe}",
            "agent-work/e2e-report.json": json.dumps({"error": f"got {stripe}"}),
            "agent-work/notes.log": f"not an app log {stripe}",
            "agent-work/e2e-service-2.log": "clean",
            "agent-work/e2e-prod-1.log": f"prod {stripe}",  # the production boot's log
        })
        asyncio.run(mask_app_logs(rec, "t-mask"))
    finally:
        redaction.forget_secrets("t-mask")
    assert rec.files[workflow_config.E2E_APP_LOG_PATH] == "boot: key=<redacted>\n", rec.files
    assert rec.files["agent-work/e2e-service-1.log"] == "svc <redacted>", rec.files
    assert rec.files["agent-work/e2e-prod-1.log"] == "prod <redacted>", rec.files
    assert json.loads(rec.files["agent-work/e2e-report.json"]) == {"error": "got <redacted>"}, rec.files
    assert stripe in rec.files["agent-work/notes.log"], "only the platform-collected app logs"
    writes = [c for c, runs_as, _ in rec.calls if runs_as == "platform"]
    assert sorted(writes) == sorted(repo_files.tree_write_command(p) for p in (
        workflow_config.E2E_APP_LOG_PATH, "agent-work/e2e-service-1.log", "agent-work/e2e-prod-1.log",
        "agent-work/e2e-report.json")), writes
    assert {runs_as for c, runs_as, _ in rec.calls if not c.startswith(TREE_WRITE)} == {"agent:verify"}, rec.calls
    # Nothing registered: nothing to mask, no exec at all.
    rec = _Rec({workflow_config.E2E_APP_LOG_PATH: "x"})
    asyncio.run(mask_app_logs(rec, "t-none"))
    assert rec.calls == [], rec.calls

    # Blank after the boot's platform overlay (T7 ruling 2): a name this boot's platform values
    # supply (Auth.js's AUTH_SECRET/AUTH_URL under the fake IdP) is never blank -- nor, when the
    # repo marked it required at startup, a reason to hold.
    overlay_entries = repo_test_config.normalize_entries([
        {"key": "AUTH_SECRET", "secret": True, "required_at_startup": True},
        {"key": "AUTH_URL", "value": "", "required_at_startup": True},
    ])
    with patch.object(repo_test_config, "get_config", AsyncMock(return_value=overlay_entries)), \
            patch.object(config_secrets, "load_secrets", AsyncMock(return_value={})):
        supplied = asyncio.run(prepare_app_env(_Rec(), "t-app", owner="o", repo="r",
                                               platform={"AUTH_SECRET": "p", "AUTH_URL": "http://localhost:1"}))
        unsupplied = asyncio.run(prepare_app_env(_Rec(), "t-app", owner="o", repo="r", platform=None))
    assert supplied.blank == set() and supplied.required_blank == set(), supplied
    assert unsupplied.required_blank == {"AUTH_SECRET", "AUTH_URL"}, unsupplied
    # I3: nor is a name the boot's own command exports (`supplied`: a discovered API URL name pointed at
    # the booted backend) -- not blank, not a startup hold, never an excuse for an e2e test tagged with it.
    api_entries = repo_test_config.normalize_entries([
        {"key": "API_BASE_URL", "value": "", "required_at_startup": True}, {"key": "MAIL_HOST", "value": ""}])
    with patch.object(repo_test_config, "get_config", AsyncMock(return_value=api_entries)), \
            patch.object(config_secrets, "load_secrets", AsyncMock(return_value={})):
        exported = asyncio.run(prepare_app_env(_Rec(), "t-app", owner="o", repo="r", platform=None, supplied={"API_BASE_URL"}))
    assert (exported.blank, exported.required_blank) == ({"MAIL_HOST"}, set()), exported
    assert exported.configured == {"API_BASE_URL"}, "a name the boot supplies has a value for it"
    assert startup_blocker(exported, store_signature=False, boot_failed=False) is None
    assert waiting_tests(["[US-0003.1][config:API_BASE_URL] lists the orders"], blank=exported.blank, read={"API_BASE_URL"}) == set()

    def _s_waiting_and_not_applicable():
        """waiting_tests, not_applicable_tests and their targeted lookups, run mode's blank set, config_status, waiting_on_config, startup_blocker and config_fingerprint."""
        # waiting_tests (spec Goal 8): a failing test waits on config only when it names its settings
        # ([config:NAME]) and every one is blank AND read by the app's code.
        both = "[US-0001.1][config:EMAIL_API_KEY][config:MAIL_FROM] sends the receipt"
        one = "[US-0001.2][config:EMAIL_API_KEY] retries"
        assert waiting_tests([both, one], blank={"EMAIL_API_KEY", "MAIL_FROM"}, read={"EMAIL_API_KEY", "MAIL_FROM"}) == {both, one}
        # waiting_requires_read (Review Focus 4): a dep that is blank but never read is not waiting --
        # a test can't excuse itself by tagging a setting the app doesn't use.
        assert waiting_tests([one], blank={"EMAIL_API_KEY"}, read=set()) == set()
        assert waiting_tests([both], blank={"EMAIL_API_KEY", "MAIL_FROM"}, read={"EMAIL_API_KEY"}) == set()
        # One dep set (not blank): the failure is real.
        assert waiting_tests([both], blank={"EMAIL_API_KEY"}, read={"EMAIL_API_KEY", "MAIL_FROM"}) == set()
        # No marker: never waiting.
        assert waiting_tests(["[US-0001.3] shows the total"], blank={"EMAIL_API_KEY"}, read={"EMAIL_API_KEY"}) == set()
        # An unparseable tag beside a good one: never waiting (fail closed, config_names.test_config_deps).
        malformed = "[US-0001.4][config:EMAIL_API_KEY][config:bad-name] retries"
        assert waiting_tests([malformed], blank={"EMAIL_API_KEY"}, read={"EMAIL_API_KEY"}) == set()
        # Live fix 6: a test that skipped itself is "not passed" in the runner's report, so it waits under
        # exactly the same conditions -- and an untagged, malformed or set-dep skip stays as it was.
        from . import test_results

        skips = test_results.parse_vitest_json(json.dumps({"testResults": [{"assertionResults": [
            {"fullName": n, "status": "skipped"} for n in (one, both, malformed, "[US-0001.3] plain")]}]}))
        assert waiting_tests([n for n, o in skips.items() if o != "pass"], blank={"EMAIL_API_KEY"},
                             read={"EMAIL_API_KEY", "MAIL_FROM"}) == {one}

        # not_applicable_tests (live fix 9): the mirror image of waiting -- a SKIPPED test whose every
        # [config-unset:NAME] has a value for the delivery context (an app boot's AppEnv.configured) AND is
        # read by the app's code is not applicable, never a failure. Decided by the tag, the set and the
        # confirmed reads only, never a skip reason.
        unset = "[US-0006.2][config-unset:LINK_SIGNING_SECRET] Share with the secret unset shows the notice"
        two = "[US-0006.3][config-unset:LINK_SIGNING_SECRET][config-unset:MAIL_FROM] both unset"
        both_names = {"LINK_SIGNING_SECRET", "MAIL_FROM"}
        assert not_applicable_tests([unset, two], configured=both_names, read=both_names) == {
            unset: ["LINK_SIGNING_SECRET"], two: ["LINK_SIGNING_SECRET", "MAIL_FROM"]}
        assert not_applicable_tests([unset], configured=set(), read=both_names) == {}, "blank: a normal skip"
        assert not_applicable_tests([two], configured={"LINK_SIGNING_SECRET"}, read=both_names) == {}, "one tagged name blank: a normal skip"
        # Amendment (security review): a tag naming a setting the app never reads excuses nothing -- the
        # same fail-closed second condition as waiting_tests.
        assert not_applicable_tests([unset], configured=both_names, read=set()) == {}, "set but never read: a normal skip"
        assert not_applicable_tests([two], configured=both_names, read={"LINK_SIGNING_SECRET"}) == {}, "one tagged name unread"
        assert not_applicable_tests(["[US-0006.4] untagged", one], configured={"LINK_SIGNING_SECRET", "EMAIL_API_KEY"},
                                    read={"LINK_SIGNING_SECRET", "EMAIL_API_KEY"}) == {}
        bad_unset = "[US-0006.5][config-unset:LINK_SIGNING_SECRET][config-unset:bad-name] x"
        assert not_applicable_tests([bad_unset], configured=both_names, read=both_names) == {}, "fail closed on a malformed tag"
        # One name tagged both ways (config_names._double_tagged) is excused in neither state: blank, a
        # normal failure/skip, never waiting; set, a normal skip, never not applicable.
        double = "[US-0006.6][config:LINK_SIGNING_SECRET][config-unset:LINK_SIGNING_SECRET] x"
        assert waiting_tests([double], blank=both_names, read=both_names) == set(), "blank: never waiting"
        assert not_applicable_tests([double], configured=both_names, read=both_names) == {}, "set: never not applicable"
        # not_applicable_on_config: confirms reads for the tagged names that have a value only (the targeted
        # lookup waiting_on_config uses); nothing tagged or nothing set: no lookup; a failed lookup excuses
        # nothing.
        with patch.object(config_inventory, "confirm_reads", AsyncMock(return_value={"LINK_SIGNING_SECRET"})) as na_confirm:
            got = asyncio.run(not_applicable_on_config(_Rec(), "t-app", [unset, two, "[US-0006.4] untagged"], configured=both_names | {"X"}))
        assert got == {unset: ["LINK_SIGNING_SECRET"]} and na_confirm.await_args.args[2] == both_names, (got, na_confirm.await_args)
        with patch.object(config_inventory, "confirm_reads", AsyncMock(side_effect=AssertionError("no lookup"))):
            assert asyncio.run(not_applicable_on_config(_Rec(), "t-app", ["[US-0006.4] untagged"], configured=both_names)) == {}
            assert asyncio.run(not_applicable_on_config(_Rec(), "t-app", [unset], configured=set())) == {}, "nothing set: no lookup"
        with patch.object(config_inventory, "confirm_reads", AsyncMock(side_effect=RuntimeError("git grep failed"))):
            assert asyncio.run(not_applicable_on_config(_Rec(), "t-app", [unset], configured=both_names)) == {}

        # Run mode's blank set (T7 ruling 2): config.env carries only confirmed ordinary values, so an
        # AI-proposed value and every secret are blank there; an identity name is the platform's.
        run_entries = repo_test_config.normalize_entries([
            {"key": "PAGE_SIZE", "value": "20"},
            {"key": "SEARCH_URL", "value": "http://ai.test", "source": "ai", "proposed": True},
            {"key": "MAIL_FROM", "value": ""},
            {"key": "STRIPE_API_KEY", "secret": True},
            {"key": "AzureAd:ClientId"},
        ])
        assert run_mode_blank(run_entries) == {"SEARCH_URL", "MAIL_FROM", "STRIPE_API_KEY"}, run_mode_blank(run_entries)

        # config_status: run-mode blank from the list; reads confirmed by a targeted lookup of just the
        # blank deps asked about (config_inventory.confirm_reads) -- never the capped whole-repo scan.
        confirm = AsyncMock(return_value={"MAIL_FROM"})
        with patch.object(repo_test_config, "get_config", AsyncMock(return_value=run_entries)), \
                patch.object(config_inventory, "confirm_reads", confirm), \
                patch.object(config_inventory, "scan_reads", AsyncMock(side_effect=AssertionError("never the capped scan"))):
            status = asyncio.run(config_status(_Rec(), "t-app", owner="o", repo="r", deps={"MAIL_FROM", "PAGE_SIZE", "NOT_LISTED"}))
        assert status == ConfigStatus({"SEARCH_URL", "MAIL_FROM", "STRIPE_API_KEY"}, {"MAIL_FROM"}), status
        assert confirm.await_args.args[2] == {"MAIL_FROM"}, "only the blank deps are looked up"

        # waiting_on_config: run mode (blank=None) through the session row and config_status; an app boot
        # passes its own blank set (AppEnv.blank). Nothing tagged: no DB, no lookup. A failure reads as
        # nothing waiting -- the tests then fail as today.
        me = sys.modules[__name__]
        session = AsyncMock(return_value={"owner": "o", "repo": "r"})
        with patch.object(session_store, "get_session", session), \
                patch.object(me, "config_status", AsyncMock(return_value=ConfigStatus({"EMAIL_API_KEY"}, {"EMAIL_API_KEY"}))):
            got = asyncio.run(waiting_on_config(_Rec(), "t-app", [one, "[US-0001.3] plain", both]))
            assert got == {one: ["EMAIL_API_KEY"]}, got
            assert me.config_status.await_args.kwargs["deps"] == {"EMAIL_API_KEY", "MAIL_FROM"}
            assert asyncio.run(waiting_on_config(_Rec(), "t-app", ["[US-0001.3] plain"])) == {}
            assert me.config_status.await_count == 1, "nothing tagged: no lookup"
        with patch.object(config_inventory, "confirm_reads", AsyncMock(return_value={"EMAIL_API_KEY"})) as boot_confirm:
            got = asyncio.run(waiting_on_config(_Rec(), "t-app", [one, both], blank={"EMAIL_API_KEY", "AUTH_URL"}))
        assert got == {one: ["EMAIL_API_KEY"]} and boot_confirm.await_args.args[2] == {"EMAIL_API_KEY"}, got
        with patch.object(config_inventory, "confirm_reads", AsyncMock(side_effect=RuntimeError("git grep failed"))):
            assert asyncio.run(waiting_on_config(_Rec(), "t-app", [one], blank={"EMAIL_API_KEY"})) == {}

        # startup_blocker (spec Goal 8, Brownfield): a required-at-startup setting still blank after the
        # boot's overlay holds the run, naming it; a static config-store signature plus a failed boot holds
        # too. Never error text.
        held = startup_blocker(AppEnv({}, {}, {"MAIL_HOST", "DB_PASSWORD"}, {"MAIL_HOST", "DB_PASSWORD"}),
                               store_signature=False, boot_failed=False)
        assert held is not None and "DB_PASSWORD, MAIL_HOST" in held, held
        clear = AppEnv({}, {}, {"FEATURE_FLAG"}, set())
        assert "config store is unreachable in the sandbox" in (startup_blocker(clear, store_signature=True, boot_failed=True) or "")
        assert startup_blocker(clear, store_signature=True, boot_failed=False) is None
        assert startup_blocker(clear, store_signature=False, boot_failed=True) is None
        assert startup_blocker(clear, store_signature=False, boot_failed=False) is None

        # config_fingerprint (I5): the repo's stored config -- the list and when each secret was set --
        # so an unchanged re-submit is told from a changed one without error text; unreadable: "".
        def fingerprint(listed: list[dict[str, Any]], times: Any) -> str:
            """config_fingerprint for o/r with the stored list and secret set-times stubbed."""
            with patch.object(repo_test_config, "get_config", AsyncMock(return_value=listed)), \
                    patch.object(config_secrets, "secret_set_times", times if isinstance(times, AsyncMock) else AsyncMock(return_value=times)):
                return asyncio.run(config_fingerprint("o", "r"))

        t0 = {"STRIPE_API_KEY": "2026-10-22 10:00:00"}
        base_fp = fingerprint(entries, t0)
        assert base_fp and base_fp == fingerprint(repo_test_config.normalize_entries(json.loads(json.dumps(entries))), dict(t0))
        assert fingerprint(entries[:-1], t0) != base_fp, "an edited list"
        assert fingerprint(entries, {"STRIPE_API_KEY": "2026-10-22 10:05:00"}) != base_fp, "a secret set again"
        assert fingerprint(entries, {}) != base_fp, "a secret cleared"
        assert fingerprint(entries, AsyncMock(side_effect=RuntimeError("db down"))) == ""
        assert stripe not in base_fp
        print("app_config self-check: ok")
    return _s_waiting_and_not_applicable()


def _demo() -> None:
    """`cd agent && uv run python -m src.app_config`."""
    stripe, entries, _Rec, rec = _demo_ai_proposed_person_has()
    _demo_nothing_registered_nothing_mask(rec, _Rec, stripe, entries)


if __name__ == "__main__":  # pragma: no cover
    _demo()
