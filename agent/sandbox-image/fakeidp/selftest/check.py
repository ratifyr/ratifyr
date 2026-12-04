"""Helpers for run.sh: boot through the real fake_idp.start(), then discovery / claim / JWT checks,
and the R1 mint endpoint (accounts, variants, refusals, where the secret must never be)."""
import asyncio
import base64
import importlib.util
import json
import os
import shlex
import subprocess
import sys
import time
import uuid
from types import SimpleNamespace

USERS = [{"name": "Ada Admin", "email": "ada@example.test", "roles": ["Admin"]}, {"name": "Nora NoRole"}]
# The role catalog (app_auth["roles"]): the prober's accounts come from it, never from USERS.
ROLES = [{"value": "Admin", "display_name": "Administrator"}, {"value": "Auditor", "display_name": "Auditor"}]
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
TIMES = ("iat", "exp", "nbf")
# Claims an ID token gets from its own sign-in (nonce, session, hashes), which a minted one has none of.
FLOW_ONLY = {"nonce", "at_hash", "c_hash", "s_hash", "sid", "auth_time", "acr", "amr"}


class Result:  # the ExecResult shape fake_idp reads
    def __init__(self, proc):
        self.returncode = proc.returncode
        self.ok = proc.returncode == 0
        self.stdout, self.stderr = proc.stdout.decode(errors="replace"), proc.stderr.decode(errors="replace")


class LocalSandbox:  # SandboxProvider stand-in: this already runs inside the image, as vscode
    def __init__(self):
        self.commands, self.stdins = [], []

    async def exec_in_sandbox(self, _thread_id, command, stdin=None, **_):
        self.commands.append(command)
        self.stdins.append(stdin)
        return Result(subprocess.run(["sh", "-c", command], input=stdin or b"", capture_output=True))


def load(src):
    sys.path.append(os.path.dirname(src))  # its sibling probe_schema.py (MINT_HEADER), after the stdlib
    spec = importlib.util.spec_from_file_location("fake_idp", src)
    fake_idp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fake_idp)
    return fake_idp


def boot(src, port):
    fake_idp, sandbox = load(src), LocalSandbox()
    env = asyncio.run(fake_idp.start(sandbox, "selftest", USERS, int(port), 20, roles=ROLES))
    config = json.loads(sandbox.stdins[0])
    for name in ("clientSecret", "mintSecret"):  # argv: no exec of the boot carried either secret
        assert not any(config[name] in c for c in sandbox.commands), f"{name} rode a command"
    assert config["mintSecret"] not in json.dumps(env), "the mint secret is in the env overrides"
    env |= {
        "OID_ADA": fake_idp.deterministic_oid("Ada Admin"), "OID_NORA": fake_idp.deterministic_oid("Nora NoRole"),
        "OID_PROBE_ALL": fake_idp.deterministic_oid(fake_idp.PROBE_ALL),
    }
    print("\n".join(f"export {k}={shlex.quote(v)}" for k, v in env.items()))


def discovery(disco, common, instance):
    d, c, i = (json.load(open(f)) for f in (disco, common, instance))
    iss, tid = os.environ["E2E_IDP_URL"], os.environ["AzureAd__TenantId"]
    base = iss[: -len(f"/{tid}/v2.0")]
    want = {
        "issuer": iss,
        "authorization_endpoint": f"{base}/{tid}/oauth2/v2.0/authorize",
        "token_endpoint": f"{base}/{tid}/oauth2/v2.0/token",
        "end_session_endpoint": f"{base}/{tid}/oauth2/v2.0/logout",
        "jwks_uri": f"{base}/{tid}/discovery/v2.0/keys",
    }
    assert {k: d.get(k) for k in want} == want, d
    # Entra advertises Graph's userinfo; Auth.js refuses a provider without one.
    graph = "https://graph.microsoft.com/oidc/userinfo"
    assert d.get("userinfo_endpoint") == graph and c.get("userinfo_endpoint") == graph, (d, c)
    assert "pushed_authorization_request_endpoint" not in d, d
    assert c["issuer"] == f"{base}/{{tenantid}}/v2.0" and c["jwks_uri"] == f"{base}/common/discovery/v2.0/keys", c
    host = base.removeprefix("https://")
    assert i["tenant_discovery_endpoint"] == f"{iss}/.well-known/openid-configuration", i
    assert i["metadata"] == [{"preferred_network": host, "preferred_cache": host, "aliases": [host]}], i


def b64json(segment):
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def tokens(path, oid, roles):
    import httpx
    import jwt
    import requests

    r = json.load(open(path))
    iss, tid, cid = os.environ["E2E_IDP_URL"], os.environ["AzureAd__TenantId"], os.environ["AzureAd__ClientId"]
    assert r["token_type"] == "Bearer" and r["refresh_token"] and r["id_token"], r
    assert b64json(r["client_info"]) == {"uid": oid, "utid": tid}, r["client_info"]
    # Each client trusts the fake CA only through the env vars env_overrides() hands the app.
    jwks_uri = requests.get(f"{iss}/.well-known/openid-configuration", timeout=5).json()["jwks_uri"]  # REQUESTS_CA_BUNDLE
    assert httpx.get(jwks_uri).status_code == 200  # SSL_CERT_FILE
    key = jwt.PyJWKClient(jwks_uri).get_signing_key_from_jwt(r["access_token"]).key  # urllib: SSL_CERT_FILE
    want_roles = roles.split(",") if roles else None
    at = jwt.decode(r["access_token"], key, algorithms=["RS256"], audience=cid, issuer=iss)
    assert jwt.get_unverified_header(r["access_token"])["typ"] == "JWT"
    got = (at["tid"], at["ver"], at["azp"], at["oid"], at["scp"], at.get("roles"))
    assert got == (tid, "2.0", cid, oid, "access_as_user", want_roles), at
    assert "scope" not in at and "client_id" not in at and "nbf" in at, at
    idt = jwt.decode(r["id_token"], key, algorithms=["RS256"], audience=cid, issuer=iss)
    assert (idt["tid"], idt["ver"], idt["oid"], idt.get("roles")) == (tid, "2.0", oid, want_roles), idt
    assert idt["name"] and idt["preferred_username"], idt
    try:
        jwt.decode(r["access_token"], key, algorithms=["RS256"], audience=f"api://{cid}", issuer=iss)
    except jwt.InvalidAudienceError:
        pass
    else:
        raise AssertionError("an access token validated for the wrong audience")
    print(f"tokens ok: {path}")


def is_guid(value):
    try:
        return str(uuid.UUID(value)) == value
    except (TypeError, ValueError):
        return False


def delta(base, other, ignore=("jti", *TIMES)):
    """{claim: (base value, other value)} for every claim that differs, outside `ignore`."""
    return {k: (base.get(k), other.get(k)) for k in set(base) | set(other) if k not in ignore and base.get(k) != other.get(k)}


def _assert_variant(variant, p, d, vp, now, cid, all_oid, base, iss, tid):
    """mint()'s check of one variant against `valid`: exactly its change (extracted; behaviour
    unchanged -- the chain continues in _assert_variant_rest)."""
    if variant == "wrong_aud":
        assert set(d) == {"aud"} and is_guid(p["aud"]) and p["aud"] not in (cid, GRAPH_APP_ID), d
    elif variant == "aud_graph":
        assert set(d) == {"aud"} and p["aud"] == GRAPH_APP_ID, d
    elif variant == "app_only":
        assert set(d) == {"scp", "roles", "name", "preferred_username", "oid", "sub", "idtyp"}, d
        assert p["idtyp"] == "app" and p["oid"] == p["sub"] and is_guid(p["oid"]) and p["oid"] != all_oid, p
        assert not {"scp", "roles", "name", "preferred_username"} & set(p), p
    elif variant == "expired":
        assert not d and p["exp"] < now and abs(p["iat"] - (now - 3 * 86400)) < 300, p
        assert p["nbf"] == p["iat"] and p["exp"] - p["iat"] == vp["exp"] - vp["iat"], p
    else:
        _assert_variant_rest(variant, p, d, now, base, iss, tid)


def _assert_variant_rest(variant, p, d, now, base, iss, tid):
    """The rest of _assert_variant's chain (extracted; behaviour unchanged)."""
    if variant == "nbf_future":
        assert not d and p["nbf"] == p["iat"] + 86400 and abs(p["iat"] - now) < 300, p
    elif variant == "wrong_issuer":
        assert set(d) == {"iss"} and p["iss"].startswith(f"{base}/") and p["iss"].endswith("/v2.0") and p["iss"] != iss, d
    elif variant == "other_tenant":
        assert set(d) == {"tid", "iss"} and is_guid(p["tid"]) and p["tid"] != tid and p["iss"] == f"{base}/{p['tid']}/v2.0", d
    elif variant == "unknown_role":
        assert set(d) == {"roles"} and p["roles"] == ["aidw-unknown-role"], d


def _mint_setup(src: str) -> SimpleNamespace:
    """What every mint check shares: the loaded fake_idp, the IdP's issuer, tenant, client and base
    URL, the mint URL, the mint secret (read the way the platform reads it) and its header, the probe
    accounts, the published JWKS, and the post / minted / claims helpers."""
    import jwt
    import requests

    fake_idp, sandbox = load(src), LocalSandbox()
    iss, tid, cid = os.environ["E2E_IDP_URL"], os.environ["AzureAd__TenantId"], os.environ["AzureAd__ClientId"]
    base = iss[: -len(f"/{tid}/v2.0")]
    url = fake_idp.mint_url(int(base.rsplit(":", 1)[1]), tid)
    # One header name: probe_schema's (fake_idp re-exports it), and server.js's literal (Node
    # lowercases incoming header names) -- the requests below prove it works, this pins the text.
    assert f'const MINT_HEADER = "{fake_idp.MINT_HEADER.lower()}";' in open(fake_idp.SERVER_JS).read()
    secret = asyncio.run(fake_idp.mint_secret(sandbox, "selftest"))
    assert len(secret) >= 32 and not any(secret in c for c in sandbox.commands), "mint_secret's read carried the secret"
    head = {fake_idp.MINT_HEADER: secret}
    accounts = {a["name"]: a for a in fake_idp.probe_accounts(ROLES)}
    all_oid = accounts[fake_idp.PROBE_ALL]["oid"]

    def post(body, headers=head, at=url, method="POST"):
        """Sends body as JSON to the mint (by default: POST, with the secret) and returns the response."""
        return requests.request(method, at, headers=headers, json=body, timeout=5)

    def minted(subject, variant):
        """A token minted for subject in variant, asserting the mint answered 200 with only a token."""
        r = post({"subject": subject, "variant": variant})
        assert r.status_code == 200 and set(r.json()) == {"token"}, (subject, variant, r.status_code)
        return r.json()["token"]

    jwks = jwt.PyJWKClient(requests.get(f"{iss}/.well-known/openid-configuration", timeout=5).json()["jwks_uri"])
    published = jwks.get_signing_keys()
    assert len(published) == 1, "one published key: the mint's second key stays unpublished"
    key = published[0].key

    def claims(token, **verify):  # signature checked against the published JWKS; claims as asked
        """The token's claims, its signature checked against the published key; claim checks as `verify` asks."""
        opts = {"verify_aud": False, "verify_iss": False, "verify_exp": False, "verify_nbf": False, "verify_iat": False}
        return jwt.decode(token, key, algorithms=["RS256"], options={**opts, **verify}, audience=cid, issuer=iss)

    return SimpleNamespace(
        fake_idp=fake_idp, iss=iss, tid=tid, cid=cid, base=base, url=url, secret=secret, head=head,
        accounts=accounts, all_oid=all_oid, post=post, minted=minted, jwks=jwks, claims=claims,
    )


def _mint_accounts(m: SimpleNamespace) -> None:
    """1. Every account holds exactly its roles, under its own oid; accounts are minted like personas."""
    oids = {}
    for name, acct in m.accounts.items():
        p = m.claims(m.minted(acct["oid"], "valid"), verify_aud=True, verify_iss=True, verify_exp=True, verify_nbf=True)
        assert (p["oid"], p["sub"], p.get("roles")) == (acct["oid"], acct["oid"], acct["roles"] or None), (name, p)
        assert p["preferred_username"] == acct["email"] and p["name"] == name, (name, p)
        oids[name] = p["oid"]
    assert len(set(oids.values())) == len(oids) == 2 + len(ROLES), oids
    assert not set(oids.values()) & {os.environ["OID_ADA"], os.environ["OID_NORA"]}, "an account shares a persona's oid"
    assert m.accounts["aidw-probe-role-Admin"]["roles"] == ["Admin"] and m.accounts[m.fake_idp.PROBE_ALL]["roles"] == ["Admin", "Auditor"]
    assert m.claims(m.minted(os.environ["OID_ADA"], "valid"))["roles"] == ["Admin"], "any configured subject mints"
    print(f"accounts ok: {sorted(oids)} -- exact roles, {len(oids)} distinct oids")


def _mint_valid_vs_real(m: SimpleNamespace, real_path: str) -> tuple[dict, dict]:
    """2. `valid` against the real oidc-provider access token, then `id_token` against the real ID
    token. Returns the valid token's claims and header, which the variants are measured against."""
    import jwt

    # `valid` field by field: same header, same claim set, equal values but the per-token jti and
    # times, whose shape matches (nbf = iat, same ttl).
    real = json.load(open(real_path))
    valid = m.minted(m.all_oid, "valid")
    with open("minted.json", "w") as f:  # for jose (run.sh); a file in the scratch dir, never printed
        json.dump({"access_token": valid}, f)
    rh, vh = jwt.get_unverified_header(real["access_token"]), jwt.get_unverified_header(valid)
    assert rh == vh and set(vh) == {"alg", "typ", "kid"} and vh["typ"] == "JWT", (rh, vh)
    rp, vp = m.claims(real["access_token"]), m.claims(valid, verify_aud=True, verify_iss=True, verify_exp=True)
    assert set(rp) == set(vp), sorted(set(rp) ^ set(vp))
    assert not delta(rp, vp), delta(rp, vp)
    assert vp["jti"] != rp["jti"] and vp["nbf"] == vp["iat"] and rp["nbf"] == rp["iat"], "jti/nbf shape"
    assert vp["exp"] - vp["iat"] == rp["exp"] - rp["iat"] and abs(vp["iat"] - time.time()) < 300, "ttl"
    print(f"valid == real access token: header {sorted(vh)}, claims {sorted(vp)} (jti, iat, exp, nbf per token)")

    # The ID-token variant against the real ID token the same way, minus what only a sign-in carries.
    ri = jwt.get_unverified_header(real["id_token"])
    it = m.minted(m.all_oid, "id_token")
    assert jwt.get_unverified_header(it) == ri, (ri, jwt.get_unverified_header(it))
    rip, vip = m.claims(real["id_token"]), m.claims(it, verify_aud=True, verify_iss=True, verify_exp=True)
    assert set(vip) == set(rip) - FLOW_ONLY and not delta(rip, vip, ignore=("iat", "exp", *FLOW_ONLY)), (sorted(rip), sorted(vip))
    assert vip["exp"] - vip["iat"] == rip["exp"] - rip["iat"] and "scp" not in vip and "azp" not in vip, vip
    print(f"id_token == real ID token: claims {sorted(vip)} (no scp)")
    return vp, vh


def _mint_variants(m: SimpleNamespace, vp: dict, vh: dict) -> None:
    """3. Every variant: exactly its change against `valid` (claims vp, header vh), validly signed by
    the published key -- except unknown_key, which the JWKS must refuse."""
    import jwt

    now = time.time()
    for variant in ("wrong_aud", "aud_graph", "app_only", "expired", "nbf_future", "wrong_issuer", "other_tenant",
                    "unknown_role"):
        p = m.claims(m.minted(m.all_oid, variant))
        d = delta(vp, p)
        _assert_variant(variant, p, d, vp, now, m.cid, m.all_oid, m.base, m.iss, m.tid)
        print(f"variant ok: {variant} -- changed {sorted(d) or ['times']}")
    unknown = m.minted(m.all_oid, "unknown_key")
    assert jwt.get_unverified_header(unknown) == vh, "unknown_key carries the published kid, as a forger would"
    assert not delta(vp, jwt.decode(unknown, options={"verify_signature": False})), "unknown_key bends only the key"
    assert m.jwks.get_signing_key_from_jwt(unknown).key_id == vh["kid"]
    try:
        m.claims(unknown)
    except jwt.InvalidSignatureError:
        print("variant ok: unknown_key -- the published JWKS refuses its signature")
    else:
        raise AssertionError("unknown_key verified against the published JWKS")


def _mint_refusals(m: SimpleNamespace) -> tuple[dict, str]:
    """4. Every refusal is the same 404 an unknown path gets; a bad request from a secret holder is a
    400. Returns the refusals and the mint secret."""
    import requests

    base, tid, url, secret, head, post, all_oid = m.base, m.tid, m.url, m.secret, m.head, m.post, m.all_oid
    nf = requests.post(f"{base}/{tid}/aidw/nope", headers=head, timeout=5)
    assert nf.status_code == 404, nf.status_code
    body = {"subject": all_oid, "variant": "valid"}
    refusals = {
        **{f"{method} with the secret": post(body, method=method) for method in ("GET", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD")},
        "POST /common/aidw/mint": post(body, at=f"{base}/common/aidw/mint"),
        "POST .../aidw/mint/ (trailing slash)": post(body, at=f"{url}/"),
        "no secret": post(body, headers={}),
        "empty secret": post(body, headers={m.fake_idp.MINT_HEADER: ""}),
        "wrong secret, same length": post(body, headers={m.fake_idp.MINT_HEADER: "x" * len(secret)}),
        "secret plus a suffix": post(body, headers={m.fake_idp.MINT_HEADER: secret + "x"}),
        "secret in another header": post(body, headers={"Authorization": f"Bearer {secret}"}),
        "unknown subject": post({"subject": str(uuid.uuid4()), "variant": "valid"}),
        "no subject": post({"variant": "valid"}),
        "subject by name, not oid": post({"subject": m.fake_idp.PROBE_ALL, "variant": "valid"}),
    }
    for case, r in refusals.items():
        assert r.status_code == 404 and (r.request.method == "HEAD" or r.content == nf.content), (case, r.status_code)
    for case, r in {"unknown variant": post({"subject": all_oid, "variant": "nope"}),
                    "prototype variant": post({"subject": all_oid, "variant": "__proto__"}),
                    "not JSON": requests.post(url, headers=head, data=b"{", timeout=5)}.items():
        assert r.status_code == 400, (case, r.status_code)
    return refusals, secret


def _mint_accounts_variants_refusals(real_path: str, src: str) -> tuple[dict, str]:
    """R1's checks before the secret sweep, in order: accounts, `valid` and `id_token` against the real
    tokens, every variant, every refusal. Returns the refusals and the mint secret."""
    m = _mint_setup(src)
    _mint_accounts(m)
    vp, vh = _mint_valid_vs_real(m, real_path)
    _mint_variants(m, vp, vh)
    return _mint_refusals(m)


def _mint_secret_never_leaks(refusals, secret):
    print(f"404 ok: {sorted(refusals)}; 400 for a bad variant or body")

    # 5. Where the secret must never be: argv (every process, now), the IdP's environment, its log,
    #    the env overrides (exported into this process by run.sh), and every other file of the
    #    platform's dirs -- app.env's home included. The config itself holds it (the sweep's control).
    needle = secret.encode()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            assert needle not in open(f"/proc/{pid}/cmdline", "rb").read(), f"the secret is in pid {pid}'s argv"
        except (FileNotFoundError, ProcessLookupError):  # it exited meanwhile
            pass
    idp_pid = open("/home/vscode/aidw/idp.pid").read().strip()
    assert needle not in open(f"/proc/{idp_pid}/environ", "rb").read(), "the secret is in the IdP's environment"
    assert needle not in open("/home/vscode/aidw/idp.log", "rb").read(), "the secret is in idp.log"
    assert not [k for k, v in os.environ.items() if secret in v], "the secret is in the env overrides"
    swept = []
    for root in ("/home/vscode/aidw", "/run/aidw"):
        for d, _, files in os.walk(root):
            for f in files:
                path = os.path.join(d, f)
                holds = needle in open(path, "rb").read()
                assert holds == (path == "/home/vscode/aidw/idp/config.json"), f"secret found in {path}" if holds else path
                swept.append(path)
    print(f"secret ok: absent from argv, the IdP env, idp.log, the overrides and {len(swept) - 1} other platform file(s)")


def mint(real_path, src):
    """R1, against the running IdP: aidw-probe-all's real tokens (from run.sh's own auth-code flow)
    are the baseline. Prints claim names and counts only -- never a token or the secret."""
    refusals, secret = _mint_accounts_variants_refusals(real_path, src)
    _mint_secret_never_leaks(refusals, secret)


if __name__ == "__main__":
    {"boot": boot, "discovery": discovery, "tokens": tokens, "mint": mint}[sys.argv[1]](*sys.argv[2:])
