"""The sandbox env files for a repo's app: rendering, the atomic tmpfs write, and the shared name rules.

What lands in the app's env comes from the per-repo config list and encrypted secrets
(app_config.prepare_app_env); this module is only the boundary that writes it. The values land as an
env file of NUL-separated KEY=VALUE records at APP_ENV_PATH (a RAM-only tmpfs, vscode 0700, outside
the repo working tree -- never on disk, never committed, never scanned, never in `docker inspect`
Config.Env; the file itself the agent can't open). Only the root-owned launcher's `app` mode reads it,
into the env of the app the e2e stage boots (Auth Phase 3a, R10): a secret never enters an agent
turn's or a `run`/`verify`-mode process's own environment. A RUNNING app's environment, though, is
readable by any process of the same (agent) uid through /proc/<pid>/environ -- the same risk class as
the app's own AI-written code holding its env -- so app values must be test or non-production
credentials.

Offline self-check (env rendering): `cd agent && uv run python -m src.sandbox_env`.
"""

from __future__ import annotations

import logging
import os
import shlex

from .config_names import (  # noqa: F401  (re-exported: every existing sandbox_env.X caller keeps working)
    ENV_NAME_RE, config_key_to_env, is_platform_identity_env, is_reserved_env_name,
)
from .sandbox.provider import SandboxProvider

logger = logging.getLogger(__name__)

def sandbox_env(user: dict[str, str], platform: dict[str, str] | None = None) -> dict[str, str]:
    """What lands in APP_ENV_PATH: user-sourced values (repo config) minus platform-owned
    identity names, then the platform's own values on top. Pure."""
    dropped = sorted(k for k in user if is_platform_identity_env(k))
    if dropped:
        logger.warning("not injecting platform-owned identity settings from repo config: %s", dropped)
    return {**{k: v for k, v in user.items() if not is_platform_identity_env(k)}, **(platform or {})}


# The exact paths the launcher reads (agent/sandbox-image/bin/run-as-agent): app.env in `app` mode
# (ordinary values, secrets, the platform's values), config.env in `run` mode (person-set or
# -confirmed ordinary values only; app_config.prepare_app_env writes both). Their dir is a RAM-only
# tmpfs, vscode 0700 (local_docker's --tmpfs): never on disk, gone when the container stops, outside
# /workspace/repo so repo tooling (gitleaks, commits, find) never sees them, and the files
# themselves out of the agent's reach -- a running app's environment is not (see the module
# docstring). Image and provider facts, never interpolated from user input.
APP_ENV_PATH = "/home/vscode/aidw-env/app.env"
CONFIG_ENV_PATH = "/home/vscode/aidw-env/config.env"
# cli.env, read in `cli` mode on every turn: CLAUDE_CODE_OAUTH_TOKEN only, the Claude subscription token
# of whoever acted on the session last (sessions_api._hand_claude_token), or empty for the org key.
CLI_ENV_PATH = "/home/vscode/aidw-env/cli.env"

# --- env-file rendering + sandbox injection ---------------------------------------------------


def render_env_file(secrets: dict[str, str]) -> bytes:
    """The launcher's env-file format (R1/R10): one `KEY=VALUE` record per entry, each ended by a
    NUL byte. A value is raw UTF-8, never shell-parsed, so quotes, `$(...)`, spaces and newlines
    reach the app byte for byte. Refused here, never written -- the launcher would refuse the whole
    launch on either -- with a warning: a key outside ENV_NAME_RE (sessions_api already rejects
    them at save; this is the defensive half) and a value holding a NUL byte, which no environment
    variable can carry. Sorted, so the bytes are deterministic. Pure."""
    records = []
    for key, value in sorted(secrets.items()):
        if not ENV_NAME_RE.fullmatch(key):
            logger.warning("refusing to render env entry with invalid name %r", key)
            continue
        if "\0" in value:
            logger.warning("refusing to render env entry %r: its value holds a NUL byte", key)
            continue
        records.append(f"{key}={value}\0".encode("utf-8"))
    return b"".join(records)


async def write_env_file(
    provider: SandboxProvider, thread_id: str, secrets: dict[str, str], platform: dict[str, str] | None = None,
    *, path: str = APP_ENV_PATH,
) -> None:
    """THE sandbox-injection boundary for the launcher's env files (APP_ENV_PATH, CONFIG_ENV_PATH):
    app_config.prepare_app_env writes through here, so user-sourced
    identity names are stripped for every writer.

    Replaces `path` as the platform, the records on stdin -- never in the command, whose argv any
    process in the sandbox can read (R10) -- under umask 077 in vscode's 0700 tmpfs dir, through a
    temp file and a rename, so the launcher never reads half a file. Empty `secrets` and `platform`
    write an empty file: every launch gets exactly the env its boot asked for, never an earlier
    boot's."""
    result = await provider.exec_in_sandbox(
        thread_id,
        _env_write_command(path),
        runs_as="platform",
        stdin=render_env_file(sandbox_env(secrets, platform)),
    )
    if not result.ok:
        raise RuntimeError(f"failed to write {path}: {result.stderr}")


def _env_write_command(path: str) -> str:
    """stdin -> `path`, atomically: a fresh mktemp file beside it (umask 077), then a rename -- never
    a fixed temp name, which a concurrent writer (two boots at once) truncated and
    renamed out from under this one (final review, Minor 6). A failed write removes its temp file.
    Pure."""
    q = shlex.quote(path)
    return f'umask 077 && t=$(mktemp {q}.XXXXXXXXXX) && {{ cat > "$t" && mv -f "$t" {q} || {{ rm -f "$t"; exit 1; }}; }}'


def _demo() -> None:
    """Offline self-check: `cd agent && uv run python -m src.sandbox_env`."""

    # R10's env file: NUL-separated records, values raw. `;`, `'`, `$(`, a space, a newline and
    # non-ASCII round-trip byte for byte -- through Python's split and through the launcher's own
    # read loop (run-as-agent's read_env_file: `read -r -d ''` plus its key check), run by bash.
    tricky = {"A_KEY": "it's $HOME `x`", "B_KEY": "with space", "C_KEY": "a;b'c$(id)d e\nline2\n", "D_KEY": "café", "E": ""}
    rendered = render_env_file(tricky)
    assert rendered.startswith(b"A_KEY=it's $HOME `x`\0B_KEY=with space\0C_KEY=a;b'c$(id)d e\nline2\n\0"), rendered
    assert rendered.endswith(b"\0") and b"'\"'\"'" not in rendered, "no shell quoting survives into a value"
    parsed = dict(rec.decode("utf-8").split("=", 1) for rec in rendered.split(b"\0")[:-1])
    assert parsed == tricky, parsed
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash:
        loop = (
            "while IFS= read -r -d '' rec; do [[ $rec =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || exit 9; "
            "printf '%s\\0' \"$rec\"; done; [[ -z $rec ]] || exit 8"
        )
        out = subprocess.run([bash, "-c", loop], input=rendered, capture_output=True, check=True).stdout
        assert out == rendered, out
    else:
        print("sandbox_env self-check: no bash on PATH, the launcher read loop was skipped")
    assert render_env_file({}) == b"", "no entries: an empty file, which the launcher accepts"
    # A NUL byte can't live in an environment: refused, never written (it would split the record).
    assert render_env_file({"NUL_VAL": "a\0b", "OK": "v"}) == b"OK=v\0"

    # write_env_file: the records ride stdin to the platform (vscode), never the command (R10).
    import asyncio

    from .sandbox.provider import ExecResult, sandbox_command

    sent: list[tuple[str, str, bytes | None]] = []

    class _Rec:
        """Stand-in provider that checks each command's classification and records the command, its user and its
        stdin."""
        async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str, stdin: bytes | None = None, **_kw: object) -> ExecResult:
            """Checks the command against the provider's classification, records it, and succeeds."""
            sandbox_command(command, runs_as=runs_as)  # classified, and past R2's refusals
            sent.append((command, runs_as, stdin))
            return ExecResult(0, "", "")

    asyncio.run(write_env_file(_Rec(), "t", {"DB_PASSWORD": "pw;'$(v) 1", "AzureAd__ClientSecret": "REAL"},  # type: ignore[arg-type]
                               platform={"AUTH_SECRET": "s3cr3t-auth"}))
    ((command, runs_as, stdin),) = sent
    # Both env files live on the sandbox's RAM-only tmpfs (local_docker's --tmpfs), never on disk.
    assert APP_ENV_PATH == "/home/vscode/aidw-env/app.env" and CONFIG_ENV_PATH == "/home/vscode/aidw-env/config.env"
    assert CLI_ENV_PATH == "/home/vscode/aidw-env/cli.env"  # run-as-agent's cli mode reads exactly this path
    assert runs_as == "platform" and command == (
        "umask 077 && t=$(mktemp /home/vscode/aidw-env/app.env.XXXXXXXXXX) && "
        '{ cat > "$t" && mv -f "$t" /home/vscode/aidw-env/app.env || { rm -f "$t"; exit 1; }; }'
    ), command
    assert stdin == b"AUTH_SECRET=s3cr3t-auth\0DB_PASSWORD=pw;'$(v) 1\0", stdin
    assert "pw;" not in command and "s3cr3t" not in command
    # `path` picks the file; the same atomic write, the same identity-name strip.
    sent.clear()
    asyncio.run(write_env_file(_Rec(), "t", {"PAGE_SIZE": "20", "AzureAd__ClientId": "x"}, path=CONFIG_ENV_PATH))  # type: ignore[arg-type]
    ((command, runs_as, stdin),) = sent
    assert command == _env_write_command(CONFIG_ENV_PATH) and runs_as == "platform" and stdin == b"PAGE_SIZE=20\0", (command, stdin)
    def _s_concurrent_writers_and_env_names() -> None:
        """Two writers at once, render_env_file dropping a malformed key, config_key_to_env, the reserved env names, and platform identity filtering at the sandbox boundary."""
        # Final review, Minor 6: two writers at once (two boots at once), run for real
        # by bash on a scratch dir. A has its temp file open when B writes and renames; A then finishes.
        # Each has its own temp file: both succeed, the last rename wins whole, and no temp file is left.
        # (A fixed `.tmp` name let B truncate and rename A's file: A's mv failed and the env file mixed.)
        if bash:
            import tempfile
            import time
            from pathlib import Path

            with tempfile.TemporaryDirectory() as tmp:
                target = tmp.replace("\\", "/") + "/app.env"
                writer_a = subprocess.Popen([bash, "-c", _env_write_command(target)], stdin=subprocess.PIPE,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                assert writer_a.stdin is not None
                writer_a.stdin.write(b"A=1\0")
                writer_a.stdin.flush()
                deadline = time.monotonic() + 30
                while not any(f.read_bytes() == b"A=1\0" for f in Path(tmp).iterdir()):
                    assert time.monotonic() < deadline, "writer A never opened its temp file"
                    time.sleep(0.05)
                writer_b = subprocess.run([bash, "-c", _env_write_command(target)], input=b"B=2\0", capture_output=True)
                out_a, err_a = writer_a.communicate(b"A2=2\0")
                assert writer_b.returncode == 0 and writer_a.returncode == 0, (writer_b, writer_a.returncode, err_a)
                assert Path(target).read_bytes() == b"A=1\0A2=2\0" and os.listdir(tmp) == ["app.env"], os.listdir(tmp)

        # render_env_file's defensive half: a malformed key is DROPPED, never emitted into the file the
        # launcher would refuse whole.
        assert render_env_file({"OK_KEY": "v", "X; touch /tmp/pwned #": "v"}) == b"OK_KEY=v\0"
        # config_key_to_env: colon separator -> double underscore; result still ENV_NAME_RE-legal.
        assert config_key_to_env("AzureAd:TenantId") == "AzureAd__TenantId"
        assert ENV_NAME_RE.fullmatch(config_key_to_env("Nested:A:B"))
        # Newline no longer slips through (the $-vs-\Z fix): a trailing-newline name is illegal.
        assert not ENV_NAME_RE.fullmatch("NAME\n"), "trailing newline must be rejected"

        # Reserved env names: a vault secret / test-config row must never set boot, code-loading, TLS
        # trust or platform-namespace variables (design spec §2/§11). Case-insensitive.
        for reserved in ("NODE_OPTIONS", "node_options", "DOTNET_STARTUP_HOOKS", "ASPNETCORE_ENVIRONMENT",
                         "SSL_CERT_FILE", "NODE_TLS_REJECT_UNAUTHORIZED", "LD_PRELOAD", "AIDW_TEST_AUTH", "PATH"):
            assert is_reserved_env_name(reserved), reserved
        for allowed in ("API_BASE_URL", "ConnectionStrings__Default", "AzureAd__ClientId", "STRIPE_KEY"):
            assert not is_reserved_env_name(allowed), allowed
        # CLR profiler injection (COR_PROFILER et al / CORECLR_ prefix) and Node's module-path override
        # are the same class as DOTNET_STARTUP_HOOKS / PYTHONPATH above (fix round 1).
        for reserved in ("CORECLR_ENABLE_PROFILING", "coreclr_profiler_path", "COR_PROFILER", "DOTNET_PROFILER_PATH", "NODE_PATH"):
            assert is_reserved_env_name(reserved), reserved
        for allowed in ("CORS_ORIGINS", "DOTNET_gcServer"):
            assert not is_reserved_env_name(allowed), allowed
        # M5 (2026-10-04, spec §2): *_ENVIRONMENT suffix, _CA_ trust-store segment, and the JVM/Ruby/
        # Perl injection vars the denylist was missing.
        for reserved in ("APP_ENVIRONMENT", "AWS_CA_BUNDLE", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "RUBYOPT", "PERL5OPT"):
            assert is_reserved_env_name(reserved), reserved
        for allowed in ("CORS_ORIGINS", "LOCAL_CACHE_DIR", "AzureAd__ClientId", "ENV_NAME_PREFIX"):
            assert not is_reserved_env_name(allowed), allowed
        # --- platform identity filtering at the sandbox boundary -----------------------------------
        for name in ("AzureAd__ClientSecret", "azuread:clientid", "AUTH_MICROSOFT_ENTRA_ID_SECRET",
                     "azure_client_secret", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_PASSWORD",
                     # Other real-world Entra spellings (next-auth v4, Auth.js azure-ad, custom sections):
                     "AZURE_AD_CLIENT_SECRET", "AUTH_AZURE_AD_SECRET", "Entra__ClientSecret", "ENTRA_TENANT_ID",
                     "AAD_CLIENT_ID", "MicrosoftIdentity__ClientSecret"):
            assert is_platform_identity_env(name), name
        for name in ("AZURE_STORAGE_CONNECTION_STRING", "AzureWebJobsStorage", "AUTH_SECRET", "AUTH_URL", "API_KEY",
                     "ConnectionStrings__Default", "ENTRANCE_FEE", "AADHAAR_API_KEY"):
            assert not is_platform_identity_env(name), name
        env = sandbox_env({"AzureAd__ClientSecret": "REAL", "AZURE_CLIENT_SECRET": "REAL", "API_KEY": "k"},
                          platform={"AzureAd__ClientSecret": "fake", "AzureAd__Instance": "https://localhost:9400/"})
        assert env == {"API_KEY": "k", "AzureAd__ClientSecret": "fake", "AzureAd__Instance": "https://localhost:9400/"}, env
        assert b"REAL" not in render_env_file(env)
        # Auth.js's AUTH_SECRET / AUTH_URL are ordinary repo settings (a person sets them for an app on
        # another provider); whenever a boot supplies the platform's (its fake IdP), the platform's win.
        own = {"AUTH_SECRET": "repo-secret", "AUTH_URL": "http://repo"}
        assert sandbox_env(own, platform={"AUTH_SECRET": "idp-secret", "AUTH_URL": "http://localhost:3000"}) == {
            "AUTH_SECRET": "idp-secret", "AUTH_URL": "http://localhost:3000"}
        assert sandbox_env(own, platform=None) == own, "no platform value: the repo's own reaches the app"
        assert sandbox_env({"azuread__clientsecret": "REAL", "X": "1"}) == {"X": "1"}, "case-insensitive, no platform half"
        print("sandbox_env self-check: ok")
    return _s_concurrent_writers_and_env_names()


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.sandbox_env
    _demo()
