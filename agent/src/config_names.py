"""Shared, dependency-free rules for repo config values: env-name validity, secret-like names, the
source patterns that find config reads, the static config-store signatures, and the `[config:NAME]`
and `[config-unset:NAME]` test markers. stdlib only: the sandbox image build copies this file in
through the `src` build context (the sandbox hooks import it as a flat sibling file), and
pipeline_layout._assert_sandbox_leaves_dependency_free checks it, so it must never import config.py or
anything project-local.

CLI: `python config_names.py --check-name NAME` prints a JSON verdict; `--reads PATH...` prints the
JSON list of declarable env names those files read (the sandbox declare hook,
check-config-declared-stop.mjs); `--blank-tags SNAPSHOT PATH...` prints the JSON list of settings a
`[config:NAME]` tag in those files names that a test run gets no value for (check-coverage-stop.mjs);
with no arguments it runs the self-check.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import sys

# The one legal shape for an env var name that ends up in APP_ENV_PATH. SECURITY BOUNDARY, not a
# style rule: the launcher (run-as-agent's read_env_file) refuses the WHOLE app launch on a record
# whose key fails its `^[A-Za-z_][A-Za-z0-9_]*=`, and this is a subset of that. Enforced at
# selection-save time in sessions_api AND defensively in render_env_file; the UI's client-side
# check is advisory.
ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_ENV_NAME_MAX = 128

# Env names a test-config row or a Key Vault secret must never set. They change how a process
# boots or loads code, which certificates it trusts, inject a CLR profiler or override a module
# search path, or they sit in the platform's own AIDW_ namespace (design spec 2026-10-04 §2/§11,
# red-team H5). A security boundary, NOT an operator knob (AGENTS.md), so a plain code constant.
# Compared case-insensitively: the .NET binder ignores case.
# Package managers read their whole config from the env (a config file, the script shell, yarnPath): npm from
# NPM_CONFIG_*, pnpm from PNPM_CONFIG_*, yarn from YARN_*, and corepack's COREPACK_* picks where a package manager
# itself is downloaded from. The package manager's own code-injection class, like NODE_OPTIONS.
_RESERVED_ENV_PREFIXES = ("AIDW_", "LD_", "DYLD_", "NODE_TLS_", "CORECLR_", "NPM_CONFIG_", "PNPM_CONFIG_", "YARN_",
                          "COREPACK_")
_RESERVED_ENV_NAMES = frozenset({
    "ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT", "NODE_ENV", "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS",
    "DOTNET_STARTUP_HOOKS", "ASPNETCORE_HOSTINGSTARTUPASSEMBLIES", "DOTNET_ADDITIONAL_DEPS",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "BASH_ENV", "ENV", "PATH", "HOME", "SHELL",
    "COR_ENABLE_PROFILING", "COR_PROFILER", "COR_PROFILER_PATH", "COR_PROFILER_PATH_32", "COR_PROFILER_PATH_64",
    "DOTNET_ENABLE_PROFILING", "DOTNET_PROFILER", "DOTNET_PROFILER_PATH", "NODE_PATH",
    # M5 (2026-10-04, spec §2): JVM/Ruby/Perl's own code-injection env vars -- same class as
    # NODE_OPTIONS/DOTNET_STARTUP_HOOKS above, just for stacks this platform hadn't generated yet.
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "RUBYOPT", "PERL5OPT",
    # Process-mode selectors, like NODE_ENV: which runtime a module loads into (Next.js sets
    # NEXT_RUNTIME itself) and whether tools run in CI mode -- never an app setting (I3).
    "NEXT_RUNTIME", "CI",
})


def is_reserved_env_name(name: str) -> bool:
    """Whether a config name is reserved by the platform or a runtime (selects an environment, trust store or
    other boot behaviour), so a repository may not declare it."""
    upper = name.upper()
    return (
        upper in _RESERVED_ENV_NAMES
        or upper.startswith(_RESERVED_ENV_PREFIXES)
        # M5: any `*_ENVIRONMENT` name (ASPNETCORE_ENVIRONMENT's own pattern, generalized) and any
        # name carrying a CA-trust segment (e.g. AWS_CA_BUNDLE) -- both select which environment/
        # trust store a process boots into, the same class this allowlist already reserves by name.
        # AzureAd__ClientId etc (0b) stay allowed: neither suffix nor substring matches that shape.
        or upper.endswith("ENVIRONMENT")
        or "_CA_" in upper
    )


# Identity settings the PLATFORM supplies at e2e (the fake IdP's overrides). A user-supplied copy --
# above all a real Entra client secret -- must never reach the sandbox, where every agent turn could
# read it (design spec 2026-10-04 §0/§11). Enforced at the sandbox boundary (write_env_file) and,
# since Phase 1 (ruling R3), refused at save time too: the config list save (sessions_api) and an
# AI declaration (validate_declared_name).
# Uppercased-prefix match: AZUREAD covers AzureAd: and AzureAd__; ENTRA_ covers Entra__ and ENTRA_*
# (not ENTRANCE_*); AAD_ not AADHAAR_*. Narrower than spec section 2's blanket AZURE_* on purpose (D11):
# AZURE_STORAGE_CONNECTION_STRING and friends are ordinary app config.
_PLATFORM_IDENTITY_PREFIXES = (
    "AZUREAD", "AZURE_AD_", "AUTH_AZURE_AD_", "AUTH_MICROSOFT_ENTRA_ID_", "ENTRA_", "AAD_", "MICROSOFTIDENTITY",
)
_PLATFORM_IDENTITY_NAMES = frozenset({
    "AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_SECRET", "AZURE_CLIENT_CERTIFICATE_PATH",
    "AZURE_CLIENT_CERTIFICATE_PASSWORD", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST",
    "AZURE_USERNAME", "AZURE_PASSWORD",
})
# Not here: Auth.js's AUTH_SECRET / AUTH_URL. The platform supplies them only when its fake IdP
# signs the app in (e2e_nodes' idp modes personas/values); an Auth.js app on another provider needs
# its own, so they are ordinary repo settings (AUTH_SECRET a secret, C4). Whenever a boot does
# supply them, sandbox_env.sandbox_env layers the platform's values last, so they win.


def is_platform_identity_env(name: str) -> bool:
    """Whether a name is one of the identity settings the platform itself supplies at e2e (the fake IdP's
    overrides)."""
    upper = name.upper()
    return upper.startswith(_PLATFORM_IDENTITY_PREFIXES) or upper in _PLATFORM_IDENTITY_NAMES


# What the platform's test harness sets for every e2e run -- the suite's BASE_URL (e2e_nodes) and
# the platform sign-in global setup's E2E_* -- and what every app boot command exports itself
# (the start file's port variables PORT / ASPNETCORE_URLS and an api's WEB_ORIGIN, the tech-stack
# probe's _with_port_env, e2e_nodes' _DEBUG_BOOT_ENV switches not already reserved; its self-check
# pins that list to this one). Never
# an app setting: never declared, harvested or listed, so never blank. Exact names, as set.
_PLATFORM_HARNESS_NAMES = frozenset({
    "BASE_URL", "PORT", "ASPNETCORE_URLS", "WEB_ORIGIN",
    "ASPNETCORE_DETAILEDERRORS", "NEXT_TELEMETRY_DISABLED", "FLASK_DEBUG", "PYTHONUNBUFFERED",
})
_PLATFORM_HARNESS_PREFIXES = ("E2E_",)


def is_platform_harness_env(name: str) -> bool:
    """Whether a name is one the platform's own test harness sets."""
    return name in _PLATFORM_HARNESS_NAMES or name.startswith(_PLATFORM_HARNESS_PREFIXES)


def is_platform_supplied_env(name: str) -> bool:
    """A name the platform itself supplies (a sign-in setting, or the test harness's): never the
    AI's to declare and never added by the after-turn harvest."""
    return is_platform_identity_env(name) or is_platform_harness_env(name)


def config_key_to_env(key: str) -> str:
    """.NET config path -> env var name: `AzureAd:TenantId` -> `AzureAd__TenantId` (the standard
    double-underscore convention every ASP.NET config binder understands). Case is preserved (the
    binder is case-insensitive; SPA `process.env.X` keys are already env-shaped and pass through).
    The result is still validated against ENV_NAME_RE by every caller -- this only maps the
    separator, it does not sanitize."""
    return key.replace(":", "__")


# --- secret-like names (C4) -------------------------------------------------------------------

# Segments split on `_`, `__`, `:`, `.`, `-` and camelCase boundaries. A whole segment match keeps
# MONKEY_COUNT / KEYBOARD_LAYOUT ordinary. The compounds are matched anywhere in the whole name
# with separators removed, so EMAIL_APIKEY, DbConnStr, DB_CONN_STR and S3_ACCESSKEYID are caught.
_SECRET_SEGMENTS = frozenset({
    "KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "PWD", "CONNECTION", "CONNSTR", "CREDENTIAL",
    "CREDENTIALS", "PRIVATE", "SIGNING", "CERT",
})
_SECRET_COMPOUNDS = (
    "APIKEY", "ACCESSKEY", "SECRETKEY", "PRIVATEKEY", "CLIENTSECRET", "AUTHTOKEN", "ACCESSTOKEN",
    "CONNSTR", "CONNECTIONSTRING", "PASSWORD", "PASSWD",
)
_SEGMENT_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def is_secret_like(name: str) -> bool:
    """Whether a config name looks like it holds a secret (a key, token, password or connection-string
    segment), checked segment by segment."""
    for chunk in re.split(r"[_:.\-]+", name):
        if any(seg.upper() in _SECRET_SEGMENTS for seg in _SEGMENT_RE.findall(chunk)):
            return True
    return any(c in re.sub(r"[_:.\-]+", "", name).upper() for c in _SECRET_COMPOUNDS)


def validate_declared_name(name: str) -> str | None:
    """None when `name` may be declared as a repo config value, else the reason it may not."""
    if len(name) > _ENV_NAME_MAX:
        return f"name is longer than {_ENV_NAME_MAX} characters"
    if not ENV_NAME_RE.fullmatch(name):
        return f"invalid name {name!r}: must match {ENV_NAME_RE.pattern}"
    if is_reserved_env_name(name):
        return f"{name} is a reserved name (platform/process-loading setting)"
    if is_platform_identity_env(name):
        return f"{name} is a platform-managed identity setting (supplied by the platform at e2e)"
    if is_platform_harness_env(name):
        return f"{name} is set by the platform's test harness at every e2e run or app boot, never by the app's config"
    return None


# --- config reads -----------------------------------------------------------------------------

_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_CONNSTR_PATTERN = re.compile(r"""GetConnectionString\(\s*["']([^"']+)["']\s*\)""")
# Config-read call shapes across .NET, JS/Vite and Python. Each captures the key in group 1.
CONFIG_READ_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""GetValue<[^>]+>\(\s*["']([^"']+)["']\s*\)"""),
    re.compile(r"""Environment\.GetEnvironmentVariable\(\s*["']([^"']+)["']\s*\)"""),
    re.compile(rf"""process\.env\.({_NAME})"""),
    re.compile(rf"""process\.env\[\s*["']({_NAME})["']\s*\]"""),
    re.compile(rf"""os\.environ\[\s*["']({_NAME})["']\s*\]"""),
    re.compile(rf"""os\.environ\.get\(\s*["']({_NAME})["']"""),
    re.compile(rf"""os\.getenv\(\s*["']({_NAME})["']"""),
    re.compile(rf"""import\.meta\.env\.({_NAME})"""),
    _CONNSTR_PATTERN,
)
# .NET only (INDEXER_FILE_EXTS): a string-keyed indexer on ANY identifier containing "config" --
# builder.Configuration, an injected _configuration/_config, appConfig, settings.Configuration.
# In JS/TS/Python `config["x"]` is usually a plain object/dict, so it is no read there.
CONFIG_INDEXER_PATTERN = re.compile(r"""[A-Za-z0-9_]*(?i:config)[A-Za-z0-9_]*\[\s*["']([^"']+)["']\s*\]""")
INDEXER_FILE_EXTS = (".cs", ".razor", ".cshtml")
# The captured key gets this prefix (.NET: GetConnectionString("X") reads ConnectionStrings:X).
_KEY_PREFIX = {_CONNSTR_PATTERN: "ConnectionStrings:"}
# .NET's options pattern: GetSection("A") (or "A:B") reads a SECTION -- every setting under it, by
# the binder's own prefix rule (A__*) -- never a setting named A, so it is no read of one (I4).
CONFIG_SECTION_PATTERN = re.compile(r"""GetSection\(\s*["']([^"']+)["']\s*\)""")
# Source files the scan reads.
CONFIG_READ_FILE_GLOBS = ("*.cs", "*.razor", "*.cshtml", "*.ts", "*.tsx", "*.js", "*.mjs", "*.py")
# Directories never scanned for reads, at any depth: dependency and build output, the platform's own
# scratch, VCS and caches, unit-test helpers. ONE set for the after-turn harvest's listing
# (config_inventory.scan_reads) and the declare hook (declarable_reads), so the hook never nudges for
# a read the harvest would never see; config_inventory's self-check pins it to its own _SKIP_DIRS.
CONFIG_READ_SKIP_DIRS = (
    "agent-work", ".ai-dev-workflow", "node_modules", ".playwright-browsers", "bin", "obj", "dist", "build",
    "out", ".next", ".nuxt", ".angular", ".venv", "venv", "vendor", "TestResults", "coverage", ".git",
    ".svelte-kit", ".output", ".cache", "storybook-static", "target", "site-packages", "__pycache__",
    "__tests__", "__mocks__",
)
# Fixed strings: every match of a pattern above holds one (the self-check pins it), so the sandbox
# scan (config_inventory.scan_reads) greps for them and reads only the files that hold one.
CONFIG_READ_NEEDLES = (
    "GetSection(", "GetValue<", "GetEnvironmentVariable(", "process.env", "os.environ",
    "os.getenv(", "import.meta.env", "GetConnectionString(",
)
# CONFIG_INDEXER_PATTERN's own needles, grepped in INDEXER_FILE_EXTS files only: in JS/TS/Python a mere
# mention of "config" would fill the scan's file cap and switch off its "no longer read" flag.
CONFIG_INDEXER_NEEDLES = ("onfig", "ONFIG")


def extract_keys(texts: dict[str, str]) -> list[str]:
    """Distinct config keys (as written in source, `Section:Key` for .NET) in first-seen order:
    by position in each text across all patterns, texts in dict order."""
    seen: dict[str, None] = {}
    for path, content in texts.items():
        patterns = CONFIG_READ_PATTERNS + ((CONFIG_INDEXER_PATTERN,) if path.lower().endswith(INDEXER_FILE_EXTS) else ())
        hits = [(m.start(), _KEY_PREFIX.get(p, "") + m.group(1))
                for p in patterns for m in p.finditer(content) if m.group(1)]
        for _, key in sorted(hits, key=lambda h: h[0]):
            seen.setdefault(key, None)
    return list(seen)


def extract_reads(texts: dict[str, str]) -> list[str]:
    """Distinct env var names the source reads, in first-seen order. A section read is not one
    (extract_sections)."""
    return list(dict.fromkeys(config_key_to_env(k) for k in extract_keys(texts)))


def extract_sections(texts: dict[str, str]) -> list[str]:
    """Distinct config sections the source reads (CONFIG_SECTION_PATTERN), as env-name prefixes
    (`Mail:Smtp` -> `Mail__Smtp`), in first-seen order."""
    return list(dict.fromkeys(
        config_key_to_env(m.group(1)) for c in texts.values() for m in CONFIG_SECTION_PATTERN.finditer(c)))


def section_covers(name: str, sections: list[str] | set[str] | frozenset[str]) -> bool:
    """Whether env name `name` sits under one of `sections` (extract_sections) -- `Search__Url` under
    `Search` -- so reading the section reads it. Case-insensitive, like the .NET binder."""
    upper = name.upper()
    return any(upper.startswith(s.upper() + "__") for s in sections)


def declarable_reads(paths: list[str]) -> list[str]:
    """The env names the source files at `paths` read (extract_reads) that may be declared --
    reserved and platform-supplied names are the platform's, never the agent's to declare. A path
    outside CONFIG_READ_FILE_GLOBS, under a CONFIG_READ_SKIP_DIRS directory, or one that can't be read
    is skipped."""
    texts: dict[str, str] = {}
    for path in paths:
        if not any(fnmatch.fnmatchcase(os.path.basename(path), g) for g in CONFIG_READ_FILE_GLOBS):
            continue
        if any(part in CONFIG_READ_SKIP_DIRS for part in path.replace(os.sep, "/").split("/")[:-1]):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                texts[path] = fh.read()
        except OSError:
            continue
    return [name for name in extract_reads(texts) if validate_declared_name(name) is None]


# Static store-SDK calls: the app fetches its own config from a store the platform cannot see. Not a
# local file loader (dotenv): its file is in the tree or nowhere, never unreachable (I5).
CONFIG_STORE_SIGNATURES: tuple[re.Pattern[str], ...] = (
    re.compile(r"AddAzureKeyVault"),
    re.compile(r"SecretClient\("),
    re.compile(r"@azure/keyvault-secrets"),
    re.compile(r"""boto3\.client\(\s*["']secretsmanager["']"""),
    re.compile(r"SecretsManagerClient"),
    re.compile(r"GetSecretValueCommand"),
)


def uses_config_store(texts: dict[str, str]) -> bool:
    """Whether any of the given files uses a configuration store the inventory recognises."""
    return any(sig.search(c) for c in texts.values() for sig in CONFIG_STORE_SIGNATURES)


_CONFIG_MARKER_RE = re.compile(rf"\[config:({_NAME})\]")
_CONFIG_MARKER_START = "[config:"


def test_config_deps(test_name: str) -> list[str]:
    """Config names a test declares it needs, from `[config:NAME]` markers in its title (the same
    convention as the `[US-xxxx.x]` ids). Distinct, in order. Fail closed: a title holding any
    `[config:` that doesn't open a well-formed marker names nothing -- `[config:A][config:bad-name]`
    never reads as "waits on A" only -- and a title tagging one name both `[config:NAME]` and
    `[config-unset:NAME]` names nothing (_double_tagged)."""
    found = _CONFIG_MARKER_RE.findall(test_name)
    if test_name.count(_CONFIG_MARKER_START) != len(found) or _double_tagged(test_name):
        return []
    return list(dict.fromkeys(found))


test_config_deps.__test__ = False  # type: ignore[attr-defined]  # not a pytest test despite the name

_CONFIG_UNSET_MARKER_RE = re.compile(rf"\[config-unset:({_NAME})\]")
_CONFIG_UNSET_MARKER_START = "[config-unset:"


def test_config_unset_deps(test_name: str) -> list[str]:
    """Config names whose NOT-configured behaviour a test exercises, from `[config-unset:NAME]` markers
    in its title (live fix 9: such a test skips itself while NAME has a value). Distinct, in order.
    Fail closed exactly like test_config_deps: any `[config-unset:` that doesn't open a well-formed
    marker makes the title name nothing, as does one name tagged both ways (_double_tagged)."""
    found = _CONFIG_UNSET_MARKER_RE.findall(test_name)
    if test_name.count(_CONFIG_UNSET_MARKER_START) != len(found) or _double_tagged(test_name):
        return []
    return list(dict.fromkeys(found))


test_config_unset_deps.__test__ = False  # type: ignore[attr-defined]  # not a pytest test despite the name


def _double_tagged(test_name: str) -> bool:
    """Whether one name carries both `[config:NAME]` and `[config-unset:NAME]` (case-insensitive, like
    the .NET binder). Such a test would be excused in BOTH states -- blank: waiting; set: not
    applicable -- so its criterion would never be verified: both parsers fail closed on it."""
    return bool({n.upper() for n in _CONFIG_MARKER_RE.findall(test_name)}
                & {n.upper() for n in _CONFIG_UNSET_MARKER_RE.findall(test_name)})


def blank_tagged(snapshot_path: str, paths: list[str]) -> list[str]:
    """The settings a well-formed `[config:NAME]` tag in the files at `paths` names that a test run
    gets no value for, per the platform's names snapshot (app_config.SNAPSHOT_PATH): a secret, an
    AI-proposed value no person confirmed, or a blank value (what config.env leaves out). Sorted; []
    when the snapshot can't be read. The MCTG coverage Stop hook's caveat (check-coverage-stop.mjs)."""
    try:
        with open(snapshot_path, encoding="utf-8") as fh:
            rows = json.load(fh)
    except (OSError, ValueError):
        return []
    if not isinstance(rows, list):
        return []
    blank = {
        str(row.get("name")) for row in rows if isinstance(row, dict)
        and (row.get("kind") == "secret" or (row.get("kind") == "value" and (row.get("proposed") or not row.get("value"))))
    }
    tagged: set[str] = set()
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                tagged.update(_CONFIG_MARKER_RE.findall(fh.read()))
        except OSError:
            continue
    return sorted(tagged & blank)


def _demo_platform_supplied_sign_names():
    """Self-check: which names count as secret-like and which do not."""
    for n in ("EMAIL_API_KEY", "DB__CONNECTION", "JwtSigningKey", "GITHUB_TOKEN", "EMAIL_APIKEY",
              "CACHE_KEY_PREFIX", "DbConnStr", "DB_CONN_STR", "S3_ACCESSKEYID", "ConnectionStrings:Main", "Db.Password"):
        assert is_secret_like(n), n
    for n in ("MAX_UPLOAD_MB", "KEYBOARD_LAYOUT", "MONKEY_COUNT", "FEATURE_FLAG"):
        assert not is_secret_like(n), n

    assert "identity" in (validate_declared_name("AzureAd__ClientId") or "")
    assert "reserved" in (validate_declared_name("AIDW_X") or "")
    assert "invalid name" in (validate_declared_name("bad name") or "")
    assert "longer" in (validate_declared_name("A" * 129) or "")
    assert validate_declared_name("EMAIL_API_KEY") is None
    # Platform-supplied: the sign-in names (identity) and the test harness's BASE_URL and E2E_* --
    # never the app's to declare. Auth.js's AUTH_SECRET / AUTH_URL are ordinary repo settings (the
    # platform supplies them only under its fake IdP): declarable, AUTH_SECRET a secret (C4).
    for n in ("BASE_URL", "E2E_ADMIN_PASSWORD"):
        assert is_platform_harness_env(n) and "test harness" in (validate_declared_name(n) or ""), n
    def _demo_platform_supplied_sign_names_rest():
        """Checks which env names count as platform-supplied or secret-like, including what every e2e boot command exports."""
        nonlocal n
        assert all(is_platform_supplied_env(n) for n in ("BASE_URL", "E2E_X", "AzureAd__ClientId"))
        for n in ("API_BASE_URL", "BASE_URL_V2", "NEXTAUTH_SECRET", "MY_E2E_FLAG", "AUTH_SECRET", "AUTH_URL"):
            assert not is_platform_supplied_env(n) and validate_declared_name(n) is None, n
        assert is_secret_like("AUTH_SECRET") and not is_secret_like("AUTH_URL")
        # I3: what every e2e boot command exports itself (the app's port, a service's WEB_ORIGIN, the
        # debug-shape switches) is the harness's too; process-mode selectors are reserved.
        for n in ("PORT", "ASPNETCORE_URLS", "WEB_ORIGIN", "ASPNETCORE_DETAILEDERRORS", "NEXT_TELEMETRY_DISABLED",
                  "FLASK_DEBUG", "PYTHONUNBUFFERED"):
            assert is_platform_harness_env(n) and "test harness" in (validate_declared_name(n) or ""), n
        for n in ("NEXT_RUNTIME", "CI", "next_runtime", "npm_config_userconfig", "NPM_CONFIG_SCRIPT_SHELL", "YARN_RC_FILENAME",
                  "pnpm_config_script_shell", "COREPACK_NPM_REGISTRY"):
            assert is_reserved_env_name(n) and "reserved" in (validate_declared_name(n) or ""), n
    _demo_platform_supplied_sign_names_rest()


def _demo_live_fix_net_s():
    """Self-check for live-run fixes: port and CI names are neither platform-supplied nor reserved, and config
    keys map to env names."""
    for n in ("API_PORT", "PORT_RANGE", "CIRCLE_CI", "CI_TOKEN_URL"):
        assert not is_platform_supplied_env(n) and not is_reserved_env_name(n), n
    assert not ENV_NAME_RE.fullmatch("NAME\n")
    assert config_key_to_env("AzureAd:TenantId") == "AzureAd__TenantId"

    src = {
        "a.py": 'os.environ["PY_A"]; os.environ.get("PY_B", "x"); os.getenv("PY_C")',
        "b.ts": "process.env.NODE_A; import.meta.env.VITE_X; process.env.NODE_A",
        "c.cs": 'Configuration.GetConnectionString("Main"); Configuration["AzureAd:TenantId"]',
    }
    assert extract_reads(src) == [
        "PY_A", "PY_B", "PY_C", "NODE_A", "VITE_X", "ConnectionStrings__Main", "AzureAd__TenantId",
    ], extract_reads(src)
    assert extract_keys(src)[-2] == "ConnectionStrings:Main"
    # Live fix 6: .NET's injected IConfiguration is a lower-case parameter or `_configuration` field as
    # often as `builder.Configuration` -- a read either way (missing it left a waiting test unconfirmed).
    injected = {"LinkSigner.cs": 'IsNullOrWhiteSpace(_configuration["LINK_SIGNING_SECRET"]); configuration["Mail:From"]'}
    assert extract_reads(injected) == ["LINK_SIGNING_SECRET", "Mail__From"], extract_reads(injected)
    # Live fix 7: a string-keyed indexer on ANY identifier containing "config" is a read (_config,
    # appConfig, settings.Configuration). Accepted over-match: `reconfigure["X"]` also reads as one.
    named = {"a.cs": '_config["A_ONE"]; config["B_TWO"]; appConfig["Mail:From"]; settings.Configuration["C_THREE"]; CONFIG["D_FOUR"]; myDict["NOPE"]',
             "b.razor": 'configuration["E_FIVE"]', "c.cshtml": '@Model.Config["F_SIX"]'}
    assert extract_reads(named) == ["A_ONE", "B_TWO", "Mail__From", "C_THREE", "D_FOUR", "E_FIVE", "F_SIX"], extract_reads(named)
    # ...but only in .NET sources: a JS/TS/Python `config["x"]` is a plain object/dict, not a read.
    assert extract_reads({"a.ts": 'config["X"]; _config["Y"]; Configuration["Z"]', "b.py": 'config["X"]; app_config["W"]'}) == []
    assert CONFIG_READ_FILE_GLOBS[0] == "*.cs"
    # I4: .NET's options pattern reads a SECTION, never a setting of that name: GetSection("Search") is
    # no read of `Search` -- it reads every Search__* (the binder's prefix rule, case-insensitive).
    options = {"Program.cs": 'builder.Services.Configure<SearchOptions>(builder.Configuration.GetSection("Search"));'
                             ' var m = Configuration.GetSection("Mail:Smtp"); var t = Configuration["Legacy:Timeout"];'}
    assert extract_reads(options) == ["Legacy__Timeout"] and extract_keys(options) == ["Legacy:Timeout"], extract_reads(options)
    assert extract_sections(options) == ["Search", "Mail__Smtp"], extract_sections(options)
    for name, covered in (("Search__Url", True), ("search__url", True), ("Mail__Smtp__Host", True), ("Search", False),
                          ("SearchX__Url", False), ("Mail__From", False), ("Legacy__Timeout", False)):
        assert section_covers(name, extract_sections(options)) is covered, name
    # Every pattern's match holds one of the scan's grep needles (a file without one is never read) --
    # the .NET-only indexer's own needles (grepped in INDEXER_FILE_EXTS files only), the rest the shared ones.
    every = ('Configuration["A"] _configuration["L"] _config["M"] CONFIG["N"] GetSection("B") GetValue<int>("C") Environment.GetEnvironmentVariable("D") '
             "process.env.E process.env['F'] os.environ['G'] os.environ.get('H') os.getenv('I') "
             'import.meta.env.J GetConnectionString("K")')
    pinned = [(p, CONFIG_READ_NEEDLES) for p in (*CONFIG_READ_PATTERNS, CONFIG_SECTION_PATTERN)] + [(CONFIG_INDEXER_PATTERN, CONFIG_INDEXER_NEEDLES)]
    for p, needles in pinned:
        hits = list(p.finditer(every))
        assert hits and all(any(n in m.group(0) for n in needles) for m in hits), p.pattern
    # A JS/TS/Python file merely mentioning "config" holds no shared needle (it would fill the scan's cap).
    assert not any(n in "const config = loadConfig(); CONFIG.debug" for n in CONFIG_READ_NEEDLES)

    def _demo_live_fix_net_s_rest():
        """Reads: the declarable names the given files read (the declare hook's one call)."""
        nonlocal name
        # --reads: the declarable names the given files read (the declare hook's one call).
        import tempfile
        from contextlib import redirect_stdout
        from io import StringIO

        with tempfile.TemporaryDirectory() as tmp:
            files = {"a.ts": "process.env.API_URL; process.env.NODE_ENV; process.env.AzureAd__ClientId; "
                             "process.env.BASE_URL; process.env.AUTH_SECRET; process.env.E2E_ADMIN_EMAIL",
                     "b.py": "os.getenv('PAGE_SIZE'); os.environ['API_URL']", "c.md": "process.env.NOT_SOURCE",
                     # I3: a process-mode switch and the boot's own port are never the agent's to declare.
                     "instrumentation.ts": "if (process.env.NEXT_RUNTIME === 'nodejs') listen(process.env.PORT); process.env.CI",
                     # I4: a section is never a setting to declare.
                     "Program.cs": 'services.Configure<SearchOptions>(Configuration.GetSection("Search"));',
                     os.path.join("__tests__", "d.ts"): "process.env.TEST_ONLY", os.path.join("dist", "e.js"): "process.env.BUILT"}
            for name, text in files.items():
                os.makedirs(os.path.dirname(os.path.join(tmp, name)), exist_ok=True)
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
            out = StringIO()
            with redirect_stdout(out):
                main(["--reads", *(os.path.join(tmp, n) for n in (*files, "gone.ts"))])
            assert json.loads(out.getvalue()) == ["API_URL", "AUTH_SECRET", "PAGE_SIZE"], out.getvalue()

        assert test_config_deps("[US-0001.2][config:EMAIL_API_KEY] sends mail") == ["EMAIL_API_KEY"]
        assert test_config_deps("plain [config:A][config:B][config:A]") == ["A", "B"]
        assert test_config_deps("no marker") == []
        # Fail closed: any `[config:` that isn't a well-formed marker makes the title name nothing.
        for bad in ("[config:A][config:bad-name] x", "[config:A][config:] x", "[config:A][config: B] x", "[config:A] [config:B x"):
            assert test_config_deps(bad) == [], bad
        # Live fix 9: `[config-unset:NAME]` marks a test of NAME's not-configured behaviour -- parsed apart
        # from `[config:NAME]` (neither reads the other) and fail closed the same way.
        unset = "[US-0006.2][config-unset:LINK_SIGNING_SECRET] Share with the secret unset shows the notice"
        assert test_config_unset_deps(unset) == ["LINK_SIGNING_SECRET"] and test_config_deps(unset) == []
        assert test_config_unset_deps("x [config-unset:A][config-unset:B][config-unset:A]") == ["A", "B"]
        assert test_config_unset_deps("[US-0001.2][config:EMAIL_API_KEY] sends mail") == []
        assert test_config_unset_deps("[config:A][config-unset:B] x") == ["B"] and test_config_deps("[config:A][config-unset:B] x") == ["A"]
        for bad in ("[config-unset:A][config-unset:bad-name] x", "[config-unset:A][config-unset:] x",
                    "[config-unset:A][config-unset: B] x", "[config-unset:A] [config-unset:B x"):
            assert test_config_unset_deps(bad) == [], bad
        # One name tagged both ways would be excused in BOTH states (blank: waiting; set: not applicable),
        # so its criterion would never be verified. Fail closed: such a title names nothing either way --
        # case-insensitive, like the .NET binder. Different names on each tag stay as they were (above).
        for both in ("[US-1.1][config:A][config-unset:A] x", "[config-unset:A][config:B][config:A] x", "[config:a][config-unset:A] x"):
            assert test_config_deps(both) == [] and test_config_unset_deps(both) == [], both

        # --blank-tags: the tagged settings a test run gets no value for, per the names snapshot -- a
        # secret, an unconfirmed AI-proposed value, a blank one; never a set or managed one.
        with tempfile.TemporaryDirectory() as tmp:
            snap = os.path.join(tmp, "config-names.json")
            with open(snap, "w", encoding="utf-8") as fh:
                json.dump([
                    {"name": "EMAIL_API_KEY", "kind": "secret"}, {"name": "PAGE_SIZE", "kind": "value", "value": "20", "proposed": False},
                    {"name": "SEARCH_URL", "kind": "value", "value": "http://x", "proposed": True},
                    {"name": "MAIL_FROM", "kind": "value", "value": ""}, {"name": "AzureAd__ClientId", "kind": "managed"},
                ], fh)
            spec = os.path.join(tmp, "mail.test.ts")
            with open(spec, "w", encoding="utf-8") as fh:
                fh.write("test('[US-1.1][config:EMAIL_API_KEY] a'); test('[config:PAGE_SIZE] b'); test('[config:SEARCH_URL][config:MAIL_FROM] c');"
                         " test('[config:AzureAd__ClientId] d'); test('[config:UNLISTED] e')")
            out = StringIO()
            with redirect_stdout(out):
                main(["--blank-tags", snap, spec, os.path.join(tmp, "gone.ts")])
            assert json.loads(out.getvalue()) == ["EMAIL_API_KEY", "MAIL_FROM", "SEARCH_URL"], out.getvalue()
            assert blank_tagged(os.path.join(tmp, "no-snapshot.json"), [spec]) == []

        for sig in ('AddAzureKeyVault(x)', "new SecretClient(uri", "from '@azure/keyvault-secrets'",
                    'boto3.client("secretsmanager")', "new SecretsManagerClient({})",
                    "new GetSecretValueCommand("):
            assert uses_config_store({"f": sig}), sig
        # I5: a local file loader is no unreachable store -- its file is in the tree or not at all.
        for local in ("process.env.X", "dotenv.config({ path: '.env.local' })", "require('dotenv').config()"):
            assert not uses_config_store({"f": local}), local
        print("config_names self-check: all assertions passed")
    _demo_live_fix_net_s_rest()


def _demo() -> None:
    """Self-check entry point."""
    _demo_platform_supplied_sign_names()
    _demo_live_fix_net_s()


def main(argv: list[str]) -> int:
    """Command line for sandbox hooks: --check-name, --reads and --blank-tags print JSON; no arguments runs
    the self-check."""
    if len(argv) == 2 and argv[0] == "--check-name":
        err = validate_declared_name(argv[1])
        print(json.dumps({"name": argv[1], "valid": err is None, "error": err, "secret": is_secret_like(argv[1])}))
        return 0
    if argv[:1] == ["--reads"]:
        print(json.dumps(declarable_reads(argv[1:])))
        return 0
    if argv[:1] == ["--blank-tags"] and len(argv) >= 2:
        print(json.dumps(blank_tagged(argv[1], argv[2:])))
        return 0
    _demo()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
