"""Boot the fake Entra ID (v2) issuer for an app's e2e and hand back the env overrides that point
the app at it.

Option B of docs/superpowers/specs/2026-10-04-app-auth-rbac-design.md section 0: an HTTPS issuer on
localhost the app reaches only through standard Entra config (AzureAd__Instance + TenantId compose to
https://localhost:<port>/<tid>/v2.0), with the per-boot CA trusted through env vars alone -- no
root, no system trust store. Tenant GUID, client GUID and client secret are random per boot, so app
code can't key off a fixed fake id; persona oids are stable. Whether to boot at all is the caller's
call (posture); who it serves is the caller's list (repo_test_users.effective_personas, which always includes a signed-in persona), so sign-in is always exercised.

The route-security prober (Auth Phase 3b.1, R1) gets its own IdP accounts beside the personas --
never in E2E_PERSONAS -- and a per-boot mint secret for server.js's `POST /<tid>/aidw/mint`. The
secret lives only in the config (stdin -> vscode's 0700 dir); mint_secret() reads it back for the
prober's stdin.

The pure halves (deterministic_oid / probe_accounts / build_config / issuer_url / env_overrides) are
self-checked offline: `cd agent && uv run python -m src.fake_idp`. The whole thing (certs, boot, both
code flows, the mint endpoint and its variants, PyJWT + jose validation) runs inside the sandbox
image: agent/sandbox-image/fakeidp/selftest/run.sh.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import secrets
import shlex
import uuid
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # runtime stays stdlib-only, so the image selftest can load this file standalone
    from .sandbox.provider import SandboxProvider

try:
    from .probe_schema import MINT_HEADER  # the prober's wire leaf owns it (server.js mirrors the literal)
    from ratifyr_report.redaction import register_secrets
except ImportError:  # the image selftest (fakeidp/selftest/check.py) loads this file outside the package,
    from probe_schema import MINT_HEADER  # with its sibling probe_schema.py on sys.path

    def register_secrets(thread_id: str, *values: str | None) -> None:  # noqa: ARG001 -- no sinks to mask there
        """No-op stand-in for redaction.register_secrets when this file runs outside the package (image selftest)."""
        return None

logger = logging.getLogger(__name__)

SERVER_JS = "/opt/aidw/fakeidp/server.js"
# Everything the IdP keeps private, in vscode's 0700 secrets dir (Auth Phase 3a, R10): the TLS key
# and the config (which holds the client secret), and the IdP's own pid and log files -- platform
# writes, so they stay out of the agent-writable tree, where a planted symlink would aim them.
SECRET_DIR = "/home/vscode/aidw"
IDP_DIR = f"{SECRET_DIR}/idp"
CONFIG_PATH = f"{IDP_DIR}/config.json"
PID_PATH = f"{SECRET_DIR}/idp.pid"
LOG_PATH = f"{SECRET_DIR}/idp.log"
# The public certs the agent's app trusts: vscode-owned, 0755/0644, outside /home/vscode (0700, the
# agent can't traverse it). /run/aidw is the image's vscode 0755 dir -- a fresh tmpfs per container
# start on local Docker -- so the agent can read the certs but never write or swap them.
CERT_DIR = "/run/aidw/idp"
CA_PATH = f"{CERT_DIR}/ca.pem"
BUNDLE_PATH = f"{CERT_DIR}/bundle.pem"  # system roots + the fake CA
SYSTEM_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
# repo_test_users.effective_personas serves this identity (slug `no-role`) when no declared user is role-less. No platform name in it: tests may
# copy it verbatim. Deliberately not a plain "Test User": oids derive from names, so a declared user
# with the same name would collapse into one IdP account and lose a sign-in button.
DEFAULT_PERSONA = {"name": "No-Role Test User", "email": "no-role.user@example.test", "roles": []}
# R1: the prober's account names. The whole `aidw-probe` prefix is reserved: no test user's name,
# slug or email may start with it (reserved_name_problems), whatever the role catalog becomes.
PROBE_PREFIX = "aidw-probe"
PROBE_NONE = f"{PROBE_PREFIX}-none"
PROBE_ALL = f"{PROBE_PREFIX}-all"
PROBE_ROLE = f"{PROBE_PREFIX}-role-"  # + the role value: one account per catalog role

_READY_POLL_SECONDS = 1

# Per-boot config, CA + localhost leaf, then the public certs. Run as the platform (vscode), the
# config -- it holds the client secret -- read from stdin first (R10: never in the command, whose
# argv any process can read). The private half is made under umask 077 in IDP_DIR; the certs are
# written under umask 022 into CERT_DIR, by `cat` so each file is a fresh 0644 one. Static: every
# value in it is a module constant.
_SETUP_SCRIPT = f"""set -e
umask 077
rm -rf {IDP_DIR} {CERT_DIR}
mkdir -p {IDP_DIR}
cd {IDP_DIR}
cat > config.json
openssl req -x509 -newkey rsa:2048 -noenc -days 7 -subj '/CN=Local Test IdP CA' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -noenc -subj '/CN=localhost' -keyout tls.key -out tls.csr
printf 'basicConstraints=critical,CA:FALSE\\nkeyUsage=critical,digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\nsubjectAltName=DNS:localhost,IP:127.0.0.1\\n' > leaf.ext
openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile leaf.ext -out tls.pem
rm -f ca.key tls.csr leaf.ext ca.srl
umask 022
mkdir -p {CERT_DIR}
cat ca.pem > {CA_PATH}
cat {SYSTEM_CA_BUNDLE} ca.pem > {BUNDLE_PATH}
rm -f ca.pem
"""


def deterministic_oid(name: str) -> str:
    """A stable GUID per user name, so a persona's oid is the same across boots/resumes (the app
    may store it). Derived from the name -- not random -- and shaped as a v4-looking GUID."""
    h = hashlib.sha1(name.encode("utf-8"), usedforsecurity=False).hexdigest()  # an identifier, not a secret
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def issuer_url(port: int, tenant_id: str) -> str:
    """The fake IdP's issuer URL for `tenant_id` on `port`, on localhost to match the browsed app's host."""
    # localhost, NOT 127.0.0.1: the issuer host must match the browsed app's host (see server.js).
    return f"https://localhost:{port}/{tenant_id}/v2.0"


def mint_url(port: int, tenant_id: str) -> str:
    """R1: server.js's mint endpoint -- tenant-scoped (/common/aidw/mint is a 404), beside the issuer."""
    return f"https://localhost:{port}/{tenant_id}/aidw/mint"


def probe_accounts(roles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """R1: the prober's own IdP accounts for a role catalog (app_auth["roles"], the list
    repo_test_users.effective_personas also takes): PROBE_NONE with no role, PROBE_ALL with every
    catalog role, and PROBE_ROLE + <role> holding exactly that one role -- so no persona config can
    make a role check vacuous (spec L1364). Role values are unique ignoring case, so no two accounts
    share a name. Each {name, oid, email, roles}, its oid stable per name like a persona's. A role
    account's email is built from its oid: a role value may hold dots anywhere (`a..b`, `b.`), which
    no address's local part may. Pure."""
    catalog = [v for v in dict.fromkeys(str(r.get("value") or "") for r in roles or []) if v]
    accounts = []
    for name, held in [(PROBE_NONE, []), (PROBE_ALL, catalog), *((f"{PROBE_ROLE}{v}", [v]) for v in catalog)]:
        oid = deterministic_oid(name)
        local = f"{PROBE_ROLE}{oid}" if name.startswith(PROBE_ROLE) else name
        accounts.append({"name": name, "oid": oid, "email": f"{local}@example.test", "roles": held})
    return accounts


def reserved_name_problems(users: list[dict[str, Any]]) -> list[str]:
    """One sentence per test user (repo_test_users.normalize_users shape) whose name, slug or email
    starts with the prober's reserved PROBE_PREFIX, ignoring case -- for the Repository Settings save
    (sessions_api), so no stored user can ever share a prober account's name, so its oid, whatever
    the catalog later adds. Pure."""
    return [
        f"test user {u.get('name')!r}: names, slugs and emails starting with {PROBE_PREFIX!r} are reserved "
        "for the platform's route-security prober accounts -- choose another name and email"
        for u in users
        if any(str(u.get(k) or "").lower().startswith(PROBE_PREFIX) for k in ("name", "slug", "email"))
    ]


def build_config(personas: list[dict[str, Any]], roles: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """server.js's config: fresh tenant/client GUIDs and secrets per boot, one user per persona
    (repo_test_users.effective_personas decides who -- this module stays stdlib-only) with a stable
    oid, and the prober's accounts for the role catalog `roles` (probe_accounts) -- users sign in
    from a button, accounts only by oid. Raises ValueError when a persona has a prober account's name,
    so its oid -- the IdP keys accounts by oid, so one would silently replace the other. The save
    refuses such a name (reserved_name_problems); this is the backstop for a user stored before that."""
    config = {
        "tenantId": str(uuid.uuid4()),
        "clientId": str(uuid.uuid4()),
        "clientSecret": secrets.token_urlsafe(32),
        "mintSecret": secrets.token_urlsafe(32),
        "certFile": f"{IDP_DIR}/tls.pem",
        "keyFile": f"{IDP_DIR}/tls.key",
        "users": [
            {
                "oid": deterministic_oid(u["name"]),
                "name": u["name"],
                "email": u.get("email") or "",
                "roles": u.get("roles") or [],
            }
            for u in personas
        ],
        "accounts": probe_accounts(roles or []),
    }
    taken = {a["name"] for a in config["accounts"]}  # oids derive from names; persona names are unique
    clash = [u["name"] for u in config["users"] if u["name"] in taken]
    if clash:
        raise ValueError("; ".join(
            f"rename test user {n!r} in Repository Settings (the name is reserved for the platform's prober)" for n in clash
        ))
    return config


def env_overrides(port: int, config: dict[str, Any]) -> dict[str, str]:
    """Standard Entra config plus env-only CA trust. E2E_IDP_URL is for the platform's Playwright
    wrapper: the caller pops it so it never lands in the app's env file (it would be a test-mode signal)."""
    tid, cid = config["tenantId"], config["clientId"]
    return {
        "AzureAd__Instance": f"https://localhost:{port}/",  # + TenantId + "/v2.0" == the issuer
        "AzureAd__TenantId": tid,
        "AzureAd__ClientId": cid,
        "AzureAd__ClientSecret": config["clientSecret"],
        "AzureAd__Audience": cid,
        "SSL_CERT_FILE": BUNDLE_PATH,  # OpenSSL consumers: .NET on Linux, Python ssl/urllib, httpx
        "REQUESTS_CA_BUNDLE": BUNDLE_PATH,  # requests ignores SSL_CERT_FILE (it uses certifi)
        "NODE_EXTRA_CA_CERTS": CA_PATH,  # Node appends this to its bundled roots
        "E2E_IDP_URL": issuer_url(port, tid),
    }


async def start(
    provider: SandboxProvider, thread_id: str, personas: list[dict[str, Any]], port: int,
    ready_timeout_seconds: int, *, roles: list[dict[str, Any]],
) -> dict[str, str]:
    """Generate the CA/leaf and config (personas, plus the prober's accounts for the role catalog
    `roles`), boot the IdP backgrounded, wait up to ready_timeout_seconds for its discovery doc over
    TLS, and return the env overrides -- never the mint secret (mint_secret reads it). Raises on any
    failure (the caller reports cannot_verify and truncates the message -- it is passed through
    whole here)."""
    config = build_config(personas, roles)
    # Registered before they travel (R12): masked in every sink, and on ACI, where stdin rides argv,
    # the exec that carries them sweeps the agent first.
    register_secrets(thread_id, config["clientSecret"], config["mintSecret"])
    # The IdP is the platform's (vscode's), never the agent's: its key, config, pid and log stay in
    # vscode's 0700 dir, its process out of the agent's reach, and the agent sweep leaves it running (R6).
    setup = await provider.exec_in_sandbox(
        thread_id, _SETUP_SCRIPT, runs_as="platform", stdin=json.dumps(config).encode("utf-8"),
    )
    if not setup.ok:
        raise RuntimeError(f"fake IdP setup (openssl/config) failed: {setup.stderr or setup.stdout}")

    boot_cmd = (
        f"umask 077; setsid nohup node {shlex.quote(SERVER_JS)} --port {port} --config {shlex.quote(CONFIG_PATH)} "
        f"> {shlex.quote(LOG_PATH)} 2>&1 & echo $! > {shlex.quote(PID_PATH)}"
    )
    launch = await provider.exec_in_sandbox(thread_id, boot_cmd, runs_as="platform")
    if not launch.ok:
        raise RuntimeError(f"could not launch fake IdP: {launch.stderr}")

    issuer = issuer_url(port, config["tenantId"])
    discovery = f"{issuer}/.well-known/openid-configuration"
    # -q first: a platform curl never reads a .curlrc (provider.platform_command).
    probe_cmd = (
        f"curl -q -s -o /dev/null -w '%{{http_code}}' --max-time 5 --cacert {shlex.quote(CA_PATH)} "
        f"{shlex.quote(discovery)} || true"
    )
    for _ in range(max(1, ready_timeout_seconds // _READY_POLL_SECONDS)):
        probe = await provider.exec_in_sandbox(thread_id, probe_cmd, runs_as="platform")
        if (probe.stdout or "").strip() == "200":
            logger.info("fake IdP ready for %s at %s", thread_id, issuer)
            return env_overrides(port, config)
        await asyncio.sleep(_READY_POLL_SECONDS)
    # The log is vscode's own file now (R10), so the platform reads it.
    log = await provider.exec_in_sandbox(thread_id, f"cat {shlex.quote(LOG_PATH)} 2>/dev/null || true", runs_as="platform")
    raise RuntimeError(f"fake IdP never answered discovery at {discovery} -- log: {log.stdout}")


# Prints the config's mint secret and nothing else: the path is the only argument, never the secret.
_READ_MINT_SECRET = "import json, sys; print(json.load(open(sys.argv[1]))['mintSecret'])"


async def mint_secret(provider: SandboxProvider, thread_id: str) -> str:
    """R1: this boot's mint secret, read back from the IdP config as the platform, for the prober's
    stdin only -- never env, a command, state or a log. Registered for masking here as well: the
    process reading it need not be the one that booted the IdP. Raises when there is none to read
    (no IdP booted, or one booted before R1)."""
    read = await provider.exec_in_sandbox(
        thread_id, f"python3 -I -c {shlex.quote(_READ_MINT_SECRET)} {shlex.quote(CONFIG_PATH)}", runs_as="platform",
    )
    secret = read.stdout.strip() if read.ok else ""
    if not secret:
        raise RuntimeError(f"could not read the fake IdP's mint secret (exit {read.returncode}): {read.stderr.strip()}")
    register_secrets(thread_id, secret)
    return secret


def _demo_personas_and_config() -> tuple[Any, ...]:
    """Self-check part 1: deterministic persona ids and the IdP config built from exactly the personas given.
    Returns what the token checks reuse."""
    import re

    oid = deterministic_oid("Ada Admin")
    assert oid == deterministic_oid("Ada Admin") and len(oid) == 36 and oid[14] == "4", oid

    # build_config serves exactly the personas it is given -- repo_test_users.effective_personas
    # decides who (this module stays stdlib-only), so the IdP and the wrapper's list can't disagree.
    assert build_config([])["users"] == [], "no defaulting here any more"
    cfg = build_config([{"name": "Ada", "email": "ada@test.local", "roles": ["Admin"]}, dict(DEFAULT_PERSONA)])
    assert [u["oid"] for u in cfg["users"]] == [deterministic_oid("Ada"), deterministic_oid("No-Role Test User")], cfg
    assert cfg["users"][0]["roles"] == ["Admin"] and cfg["users"][0]["email"] == "ada@test.local", cfg
    other = build_config([{"name": "Ada"}])
    assert str(uuid.UUID(cfg["tenantId"])) == cfg["tenantId"] and str(uuid.UUID(cfg["clientId"])) == cfg["clientId"]
    assert len({cfg["tenantId"], cfg["clientId"], other["tenantId"], other["clientId"]}) == 4, "ids not per boot"
    assert cfg["clientSecret"] != other["clientSecret"] and len(cfg["clientSecret"]) >= 32
    assert cfg["mintSecret"] != other["mintSecret"] and len(cfg["mintSecret"]) >= 32
    assert cfg["mintSecret"] != cfg["clientSecret"]

    assert [u["name"] for u in cfg["users"]] == ["Ada", "No-Role Test User"], cfg["users"]

    def _s_prober_accounts_and_save_refusals() -> tuple[Any, ...]:
        """R1: the prober's accounts sit beside the personas, never among them; every email is a plain valid address; the save refuses the reserved prefix in a name, slug or email."""
        # R1: the prober's accounts sit beside the personas, never among them; with no catalog, just
        # none and all (holding nothing). One per catalog role, exactly that role, under one uniform
        # name shape (a role valued `none`/`all` can't take a fixed account's name); every oid distinct,
        # and stable per account.
        assert [a["name"] for a in cfg["accounts"]] == [PROBE_NONE, PROBE_ALL] and not any(a["roles"] for a in cfg["accounts"])
        catalog = [{"value": "Admin", "display_name": "Administrator"}, {"value": "Ops..Read."}, {"value": "Admin"},
                   {"value": "all"}, {"value": ""}]
        accts = build_config([{"name": "Ada", "roles": ["Admin"]}], catalog)["accounts"]
        assert [(a["name"], a["roles"]) for a in accts] == [
            ("aidw-probe-none", []), ("aidw-probe-all", ["Admin", "Ops..Read.", "all"]), ("aidw-probe-role-Admin", ["Admin"]),
            ("aidw-probe-role-Ops..Read.", ["Ops..Read."]), ("aidw-probe-role-all", ["all"]),
        ], accts
        assert accts == probe_accounts(catalog) and accts[0]["oid"] == deterministic_oid(PROBE_NONE), accts
        assert len({a["oid"] for a in accts} | {deterministic_oid("Ada")}) == len(accts) + 1, accts
        # Every email a plain valid address: the fixed accounts' names, a role account's oid (never its value).
        assert [a["email"] for a in accts[:3]] == [
            "aidw-probe-none@example.test", "aidw-probe-all@example.test", f"aidw-probe-role-{accts[2]['oid']}@example.test"]
        assert all(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*@example\.test", a["email"]) for a in accts), accts
        assert len({a["email"] for a in accts}) == len(accts), accts
        assert mint_url(9400, "t1") == "https://localhost:9400/t1/aidw/mint" and issuer_url(9400, "t1").startswith(
            mint_url(9400, "t1").removesuffix("/aidw/mint"))
        # The save refuses the reserved prefix in a name, slug or email (any case); the IdP-start check
        # stays as the backstop for a user stored before that, naming what to rename and where.
        assert reserved_name_problems([
            {"name": "Ada", "slug": "ada", "email": "ada@x.test"}, {"name": "AIDW-Probe-All", "slug": "x", "email": ""},
            {"name": "Bo", "slug": "aidw-probe-bo", "email": ""}, {"name": "Cy", "slug": "cy", "email": "aidw-probe-role-x@x.test"},
            {"name": "Aidw Probe", "slug": "aidw-probe", "email": "ok@x.test"},
        ]) == [
            f"test user {n!r}: names, slugs and emails starting with 'aidw-probe' are reserved for the platform's "
            "route-security prober accounts -- choose another name and email" for n in ("AIDW-Probe-All", "Bo", "Cy", "Aidw Probe")
        ]
        try:
            build_config([{"name": "Ada"}, {"name": "aidw-probe-role-Admin"}], catalog)
            raise AssertionError("a persona named like a prober account would share its oid")
        except ValueError as exc:
            assert str(exc) == ("rename test user 'aidw-probe-role-Admin' in Repository Settings (the name is reserved "
                                "for the platform's prober)"), exc
        return catalog, cfg
    return _s_prober_accounts_and_save_refusals()


def _demo_env_and_tokens(catalog: Any, cfg: Any) -> None:
    """Self-check part 2: the app env overrides point at the issuer, and minting runs the right sandbox commands
    under the right user."""
    env = env_overrides(9400, cfg)
    tid, cid = cfg["tenantId"], cfg["clientId"]
    assert env["E2E_IDP_URL"] == issuer_url(9400, tid) == f"https://localhost:9400/{tid}/v2.0"
    # Microsoft.Identity.Web's own composition must land exactly on the issuer.
    assert env["AzureAd__Instance"] + env["AzureAd__TenantId"] + "/v2.0" == env["E2E_IDP_URL"]
    assert env["AzureAd__ClientId"] == env["AzureAd__Audience"] == cid
    assert env["AzureAd__ClientSecret"] == cfg["clientSecret"]
    assert env["SSL_CERT_FILE"] == env["REQUESTS_CA_BUNDLE"] == BUNDLE_PATH and env["NODE_EXTRA_CA_CERTS"] == CA_PATH
    assert not [k for k in env if k.startswith(("AIDW_", "OIDC_"))], env
    # The mint secret is the prober's alone: not in the overrides, so not in the app.env they render.
    from .sandbox_env import render_env_file, sandbox_env

    assert cfg["mintSecret"] not in json.dumps(env), "the mint secret never reaches the app's env"
    assert cfg["mintSecret"].encode() not in render_env_file(sandbox_env({}, env)), "nor app.env"

    script = _SETUP_SCRIPT
    assert script.startswith("set -e\numask 077\n") and "subjectAltName=DNS:localhost,IP:127.0.0.1\\n'" in script
    # The config (stdin) is read before anything else could consume it; the private half stays in
    # vscode's 0700 dir, and only the public certs land, world-readable, in CERT_DIR.
    assert script.index("cat > config.json") < script.index("openssl"), script
    assert script.index("umask 022") > script.index("rm -f ca.key"), script
    assert f"cat ca.pem > {CA_PATH}\n" in script and f"ca.pem > {BUNDLE_PATH}\n" in script
    assert IDP_DIR.startswith("/home/vscode/aidw/") and not CERT_DIR.startswith("/home/") and "agent-work" not in PID_PATH + LOG_PATH

    def _s_exec_identities_and_mint_secret() -> None:
        """Auth Phase 3a: who runs each exec, pinned, the client and mint secrets on stdin only, and
        mint_secret's single platform read of the config."""
        # Auth Phase 3a: who runs each exec, pinned -- the IdP is the platform's own process (setup, boot,
        # probe, its own log), and the config with the client secret rides stdin, never a command (R10).
        from ratifyr_report.redaction import forget_secrets, secrets_for
        from .sandbox.provider import ExecResult, sandbox_command

        seen: list[tuple[str, str | None]] = []
        commands: list[str] = []
        stdins: list[bytes | None] = []

        class _Recorder:
            """Fake sandbox provider that records each command, the user it runs as and its stdin."""
            async def exec_in_sandbox(self, _thread_id: str, command: str, *, runs_as: str | None = None,
                                      stdin: bytes | None = None, **_kw: Any) -> ExecResult:
                """Records the command (after the real classifier) and answers the mint-secret read and curl probes."""
                sandbox_command(command, runs_as=runs_as)  # classified, and past R2's platform refusals
                seen.append((command.split(" ", 1)[0], runs_as))
                commands.append(command)
                stdins.append(stdin)
                if command.startswith("python3 "):  # mint_secret's read: the secret as the config holds it
                    return ExecResult(0, f"{sent_config['mintSecret']}\n", "") if read_ok else ExecResult(1, "", "KeyError")
                return ExecResult(0, "500" if command.startswith("curl ") else "", "")

        sent_config: dict[str, Any] = {}
        read_ok = True
        try:
            asyncio.run(start(_Recorder(), "t-idp", [dict(DEFAULT_PERSONA)], 9400, 1, roles=catalog))  # type: ignore[arg-type]
            raise AssertionError("a probe that never answers 200 must raise")
        except RuntimeError as exc:
            assert "never answered discovery" in str(exc), exc
        assert seen == [("set", "platform"), ("umask", "platform"), ("curl", "platform"), ("cat", "platform")], seen
        assert commands[0] == _SETUP_SCRIPT and stdins[1:] == [None, None, None], stdins
        sent_config = json.loads(stdins[0] or b"")
        assert sent_config["certFile"] == f"{IDP_DIR}/tls.pem" and sent_config["keyFile"] == f"{IDP_DIR}/tls.key", sent_config
        assert [u["name"] for u in sent_config["users"]] == [DEFAULT_PERSONA["name"]], "personas only: accounts are not personas"
        assert sent_config["accounts"] == probe_accounts(catalog), sent_config["accounts"]
        for secret in (sent_config["clientSecret"], sent_config["mintSecret"]):
            assert not any(secret in c for c in commands), "no secret rides a command"
        assert secrets_for("t-idp") == {sent_config["clientSecret"], sent_config["mintSecret"]}, "registered before travelling"
        assert commands[1].startswith("umask 077; ") and f"> {LOG_PATH} 2>&1 & echo $! > {PID_PATH}" in commands[1], commands[1]
        forget_secrets("t-idp")

        # mint_secret: one platform read of the config (python3 -I, the path its only argument),
        # the secret back without its newline, registered for masking in the reading process too.
        assert asyncio.run(mint_secret(_Recorder(), "t-idp")) == sent_config["mintSecret"]  # type: ignore[arg-type]
        assert seen[-1] == ("python3", "platform") and commands[-1].startswith("python3 -I -c "), commands[-1]
        assert commands[-1].endswith(f" {CONFIG_PATH}") and sent_config["mintSecret"] not in commands[-1], commands[-1]
        assert secrets_for("t-idp") == {sent_config["mintSecret"]}, secrets_for("t-idp")
        forget_secrets("t-idp")
        read_ok = False
        try:
            asyncio.run(mint_secret(_Recorder(), "t-idp"))  # type: ignore[arg-type]
            raise AssertionError("an unreadable mint secret must raise")
        except RuntimeError as exc:
            assert "mint secret (exit 1): KeyError" in str(exc), exc
        assert not secrets_for("t-idp")
        print("fake_idp self-check: ok")
    return _s_exec_identities_and_mint_secret()


def _demo() -> None:
    """`cd agent && uv run python -m src.fake_idp`."""
    catalog, cfg = _demo_personas_and_config()
    _demo_env_and_tokens(catalog, cfg)


if __name__ == "__main__":  # pragma: no cover
    _demo()
