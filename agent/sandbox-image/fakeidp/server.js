"use strict";
/*
 * Fake Microsoft Entra ID (v2 endpoint) for ai-dev-workflow e2e.
 *
 * Faithful enough that the app under test runs its REAL Entra libraries unmodified
 * (Microsoft.Identity.Web, MSAL, Auth.js, jose/PyJWT) and reaches this server only through standard
 * config: AzureAd__Instance=https://localhost:<port>/ plus TenantId/ClientId/ClientSecret. Booted by
 * agent/src/fake_idp.py, which picks the per-boot tenant/client GUIDs + secret and generates the TLS
 * CA + localhost leaf (the app trusts the CA through SSL_CERT_FILE / NODE_EXTRA_CA_CERTS only).
 *
 *   node server.js --port <port> --config <config.json>
 *   config.json: { tenantId, clientId, clientSecret, mintSecret, certFile, keyFile,
 *                  users: [{ oid, name, email, roles: [] }],     the personas: one sign-in button each
 *                  accounts: [{ oid, name, email, roles: [] }] } the prober's own (R1): no button
 *
 * https://localhost:<port>
 *   /<tid>/v2.0/.well-known/openid-configuration   discovery; issuer = https://localhost:<port>/<tid>/v2.0
 *   /<tid>/oauth2/v2.0/{authorize,token,logout}    also served under /common
 *   /<tid>/discovery/v2.0/keys                     JWKS, also under /common
 *   /common/v2.0/.well-known/openid-configuration  multi-tenant metadata, issuer .../{tenantid}/v2.0
 *   /common/discovery/instance                     instance discovery (aliases = this host)
 *   /interaction/<uid>                             sign-in page: one button per test user
 *   POST /<tid>/aidw/mint                          the prober's token minter (R1), header
 *                                                  X-AIDW-Mint-Secret; anything else there is a 404
 *
 * Where oidc-provider 8.5.1 is bent into Entra's shape (refs are into its lib/):
 * - endpoint URLs: routes + a pathFor override; it would otherwise mount every route under the
 *   issuer path (provider.js:155-218, helpers/oidc_context.js:88-98);
 * - access tokens: formats.customizers.jwt turns its RFC 9068 JWT into an Entra v2 token
 *   (models/formats/jwt.js:118-160);
 * - one client is both the web app (secret) and the SPA (Origin + PKCE, no secret): tokenRequest();
 * - consent: Entra apps are admin-consented, so loadExistingGrant grants whatever is asked.
 */

const crypto = require("crypto");
const fs = require("fs");
const https = require("https");

const arg = (name) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
};
const PORT = parseInt(arg("port") || "9400", 10);
const cfg = JSON.parse(fs.readFileSync(arg("config"), "utf8"));
const { tenantId: TID, clientId: CID, clientSecret: SECRET, mintSecret: MINT_SECRET } = cfg;
if (!TID || !CID || !SECRET || !MINT_SECRET) throw new Error("config needs tenantId, clientId, clientSecret and mintSecret");
// Personas and prober accounts alike can sign in (POST their oid) and be minted; only personas get a button.
const USERS = new Map([...cfg.users, ...cfg.accounts].map((u) => [u.oid, u]));
const HOST = `localhost:${PORT}`; // localhost, NOT 127.0.0.1: must be the same host the browser uses for the app
const BASE = `https://${HOST}`;
const ISSUER = `${BASE}/${TID}/v2.0`;
const RESOURCE = `api://${CID}`; // the App ID URI; access tokens still carry aud = the client GUID
const API_SCOPES = `${RESOURCE}/access_as_user ${CID}/access_as_user`; // both spellings Entra accepts
const GRAPH_USERINFO = "https://graph.microsoft.com/oidc/userinfo"; // what Entra advertises; never served here
const TENANT_ROUTE = new RegExp(`^/(?:${TID}|common)(/oauth2/v2\\.0/.+|/discovery/v2\\.0/keys)$`);
const MINT_PATH = `/${TID}/aidw/mint`; // tenant only: /common/aidw/mint is an unknown path like any other
const MINT_HEADER = "x-aidw-mint-secret";
const GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"; // Microsoft Graph's appId: a token for another API
const TOKEN_TTL = 60 * 60; // oidc-provider's default AccessToken and IdToken ttl (helpers/defaults.js), which real tokens get
const DAY = 24 * 60 * 60;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function isLocal(u) {
  try {
    const x = new URL(u);
    return LOCAL_HOSTS.has(x.hostname) && (x.protocol === "http:" || x.protocol === "https:");
  } catch {
    return false;
  }
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
async function readBody(req) {
  let body = "";
  for await (const chunk of req) body += chunk;
  return body;
}
function send(req, res, status, body) {
  if (isLocal(req.headers.origin)) res.setHeader("access-control-allow-origin", req.headers.origin);
  res.writeHead(status, { "content-type": "application/json", vary: "Origin" });
  res.end(JSON.stringify(body));
}

// Entra omits roles (and email) entirely when a user has none; apps must cope, so the fake does too.
function userClaims(u) {
  return {
    oid: u.oid,
    name: u.name,
    preferred_username: u.email || u.name,
    ...(u.roles?.length ? { roles: u.roles } : {}),
  };
}
// The ID token's (and findAccount's) claim set for a user.
const accountClaims = (u) => ({ sub: u.oid, tid: TID, ver: "2.0", ...userClaims(u), ...(u.email ? { email: u.email } : {}) });

// lang + <main>: anything that audits this page (lighthouse on a redirect) must not flag the fake.
// Personas only: a prober account signs in by posting its oid, and no platform name reaches a page tests may copy.
const loginPage = () => `<!doctype html><html lang="en"><head><title>Sign in</title></head><body><main><h1>Test sign-in</h1>
${cfg.users.map((u) => `<form method="post" style="margin:6px 0"><input type="hidden" name="oid" value="${esc(u.oid)}"/>
<button type="submit" data-testid="login-${esc(u.email || u.name)}" style="padding:8px 16px;font-size:16px">Sign in as ${esc(u.name)}${u.roles?.length ? ` (${esc(u.roles.join(", "))})` : ""}</button></form>`).join("\n")}
</main></body></html>`;

const commonMetadata = {
  issuer: `${BASE}/{tenantid}/v2.0`,
  authorization_endpoint: `${BASE}/common/oauth2/v2.0/authorize`,
  token_endpoint: `${BASE}/common/oauth2/v2.0/token`,
  end_session_endpoint: `${BASE}/common/oauth2/v2.0/logout`,
  jwks_uri: `${BASE}/common/discovery/v2.0/keys`,
  userinfo_endpoint: GRAPH_USERINFO,
  response_modes_supported: ["query", "fragment", "form_post"],
  response_types_supported: ["code"],
  scopes_supported: ["openid", "profile", "email", "offline_access"],
  subject_types_supported: ["public"],
  id_token_signing_alg_values_supported: ["RS256"],
  token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
  code_challenge_methods_supported: ["S256"],
};

function instanceMetadata(url) {
  // Like Entra: answer for the tenant named in ?authorization_endpoint=https://<host>/<tenant>/oauth2/...
  const named = /^https:\/\/[^/]+\/([^/]+)\/oauth2\//.exec(url.searchParams.get("authorization_endpoint") || "");
  return {
    tenant_discovery_endpoint: `${BASE}/${named ? named[1] : TID}/v2.0/.well-known/openid-configuration`,
    "api-version": "1.1",
    metadata: [{ preferred_network: HOST, preferred_cache: HOST, aliases: [HOST] }],
  };
}

// Entra decides confidential vs SPA by the redirect URI's platform; oidc-provider allows one auth
// method per client. So: a browser (Origin) redemption without a secret is the SPA platform, where
// PKCE is mandatory as in Entra; anything else must carry the secret, which oidc-provider verifies.
async function tokenRequest(req) {
  const form = new URLSearchParams(await readBody(req));
  if (req.headers.origin && !form.has("client_secret") && !req.headers.authorization) {
    if (form.get("grant_type") === "authorization_code" && !form.get("code_verifier")) {
      return "AADSTS9002325: Proof Key for Code Exchange is required for cross-origin authorization code redemption.";
    }
    form.set("client_secret", SECRET); // ponytail: one registered client plays both platforms
  }
  // Entra treats offline_access as implicit. oidc-provider drops it at /authorize unless
  // prompt=consent (actions/authorization/check_scope.js:26-34), then refuses a refresh asking for it
  // (actions/grants/refresh_token.js:95-101).
  if (form.has("scope")) form.set("scope", form.get("scope").split(" ").filter((s) => s && s !== "offline_access").join(" "));
  req.body = form.toString(); // stream consumed, so shared/selective_body.js:15-31 parses req.body
  return undefined;
}

// Reshape oidc-provider's RFC 9068 access token into an Entra v2 one (models/formats/jwt.js:118-160).
async function entraAccessToken(_ctx, token, jwt) {
  const p = jwt.payload;
  const u = USERS.get(token.accountId);
  const scp = [...new Set((p.scope || "").split(" ").filter(Boolean).map((s) => s.split("/").pop()))].join(" ");
  delete p.scope; // Entra: scp, short names
  delete p.client_id; // Entra: azp
  Object.assign(p, { azp: token.clientId, tid: TID, ver: "2.0", nbf: p.iat, ...(scp ? { scp } : {}), ...(u ? userClaims(u) : {}) });
  jwt.header = { typ: "JWT" }; // overrides "at+jwt" (helpers/jwt.js sign(): fields spread last)
}

// Per-boot signing keys: never the library's built-in dev keys (public, so anyone could mint tokens).
// The kid is set to what oidc-provider would compute (RFC 7638 thumbprint, initialize_keystore.js
// calculateKid), so the mint endpoint below can stamp the same one.
const SIGNING_KEY = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const SIGNING_JWK = SIGNING_KEY.export({ format: "jwk" });
const KID = crypto.createHash("sha256").update(JSON.stringify({ e: SIGNING_JWK.e, kty: "RSA", n: SIGNING_JWK.n })).digest("base64url");
// Never published: signs the `unknown_key` variant. It carries the published kid, as a forger would.
const UNPUBLISHED_KEY = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;

const b64json = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
function signRs256(payload, key) {
  const input = `${b64json({ alg: "RS256", typ: "JWT", kid: KID })}.${b64json(payload)}`;
  return `${input}.${crypto.sign("sha256", Buffer.from(input), key).toString("base64url")}`;
}

// R1's variants: how each bends a valid access token's claims (`expired` and `id_token` are built
// that way in mintToken; `unknown_key` changes only the signing key).
const VARIANTS = {
  valid: () => {},
  wrong_aud: (p) => { p.aud = crypto.randomUUID(); },
  aud_graph: (p) => { p.aud = GRAPH_APP_ID; },
  id_token: () => {},
  app_only: (p) => {
    for (const k of ["scp", "roles", "name", "preferred_username"]) delete p[k];
    p.oid = p.sub = crypto.randomUUID();
    p.idtyp = "app";
  },
  expired: () => {},
  nbf_future: (p) => { p.nbf += DAY; },
  unknown_key: () => {},
  wrong_issuer: (p) => { p.iss = `${BASE}/${crypto.randomUUID()}/v2.0`; },
  other_tenant: (p) => { p.tid = crypto.randomUUID(); p.iss = `${BASE}/${p.tid}/v2.0`; },
  unknown_role: (p) => { p.roles = ["aidw-unknown-role"]; },
};

// One token for a configured user (persona or prober account), shaped exactly like the provider's
// own -- the access token goes through entraAccessToken -- then bent per variant.
async function mintToken(u, variant) {
  const now = Math.floor(Date.now() / 1000);
  const iat = variant === "expired" ? now - 3 * DAY : now; // so exp and nbf move with it
  if (variant === "id_token") {
    return signRs256({ ...accountClaims(u), aud: CID, exp: iat + TOKEN_TTL, iat, iss: ISSUER }, SIGNING_KEY);
  }
  // The provider's own pre-customizer payload (models/formats/jwt.js getValueAndPayload).
  const jwt = { payload: { jti: crypto.randomBytes(32).toString("base64url"), sub: u.oid, iat, exp: iat + TOKEN_TTL,
    scope: `${RESOURCE}/access_as_user`, client_id: CID, iss: ISSUER, aud: CID } };
  await entraAccessToken(undefined, { accountId: u.oid, clientId: CID }, jwt);
  VARIANTS[variant](jwt.payload);
  return signRs256(jwt.payload, variant === "unknown_key" ? UNPUBLISHED_KEY : SIGNING_KEY);
}

const MINT_DIGEST = crypto.createHash("sha256").update(MINT_SECRET).digest();
// Constant time: both sides hashed to one length first, so not even the length leaks.
const mintAllowed = (given) => typeof given === "string"
  && crypto.timingSafeEqual(crypto.createHash("sha256").update(given).digest(), MINT_DIGEST);

// POST /<tid>/aidw/mint {subject: <oid>, variant} -> {token}. Every refusal but a bad request from
// a caller holding the secret is the same 404 an unknown path gets.
async function mint(req, res) {
  if (req.method !== "POST" || !mintAllowed(req.headers[MINT_HEADER])) return send(req, res, 404, { error: "not_found" });
  let body;
  try {
    body = JSON.parse(await readBody(req));
  } catch {
    return send(req, res, 400, { error: "invalid_request", error_description: "body is not JSON" });
  }
  const u = typeof body?.subject === "string" ? USERS.get(body.subject) : undefined;
  if (!u) return send(req, res, 404, { error: "not_found" });
  if (typeof body.variant !== "string" || !Object.hasOwn(VARIANTS, body.variant)) {
    return send(req, res, 400, { error: "invalid_request", error_description: "unknown variant" });
  }
  return send(req, res, 200, { token: await mintToken(u, body.variant) });
}

// The sign-in form's POST: signs the chosen test user in, or a 400 for an unknown one.
async function signIn(req, res, provider) {
  // The form posts back to the page's own URL, which is the _interaction cookie's path
  // (actions/authorization/interactions.js:127-136), so interactionFinished finds the cookie.
  const oid = new URLSearchParams(await readBody(req)).get("oid");
  if (!USERS.has(oid)) return send(req, res, 400, { error: "invalid_request", error_description: "unknown test user" });
  // consent/select_account keys resolve those prompts too, so prompt=consent|select_account can't loop
  return await provider.interactionFinished(req, res, { login: { accountId: oid }, consent: {}, select_account: {} }, { mergeWithLastSubmission: false });
}

// The oidc-provider route a tenant path maps to (the tenant's discovery document included), else undefined.
function internalPath(path) {
  return path === `/${TID}/v2.0/.well-known/openid-configuration`
    ? "/.well-known/openid-configuration"
    : TENANT_ROUTE.exec(path)?.[1];
}

// Why a token request is refused (tokenRequest's checks); undefined for one it accepts or any other request.
async function tokenRefusal(req, internal) {
  return req.method === "POST" && internal === "/oauth2/v2.0/token" ? await tokenRequest(req) : undefined;
}

async function main() {
  const { default: Provider, errors, interactionPolicy } = await import("oidc-provider");

  const policy = interactionPolicy.base();
  policy.add(new interactionPolicy.Prompt({ name: "select_account", requestable: true })); // MSAL's favourite prompt

  const provider = new Provider(ISSUER, {
    clients: [{
      client_id: CID,
      client_secret: SECRET,
      token_endpoint_auth_method: "client_secret_post", // Basic is accepted too (shared/token_auth.js:106)
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      redirect_uris: ["https://localhost/unused"], // redirectUriAllowed (below) is what decides
    }],
    jwks: { keys: [{ ...SIGNING_JWK, kid: KID, use: "sig", alg: "RS256" }] },
    cookies: { keys: [crypto.randomBytes(32).toString("hex")] },
    routes: {
      authorization: "/oauth2/v2.0/authorize",
      token: "/oauth2/v2.0/token",
      end_session: "/oauth2/v2.0/logout",
      jwks: "/discovery/v2.0/keys",
    },
    scopes: ["openid", "profile", "email", "offline_access"],
    // ponytail: every claim on openid, ungated by profile/email like Entra's are; tighten if an app trips on it
    claims: { openid: ["sub", "oid", "tid", "ver", "name", "preferred_username", "email", "roles"] },
    conformIdTokenClaims: false,
    clientAuthMethods: ["client_secret_post", "client_secret_basic"],
    clientBasedCORS: (_ctx, origin) => isLocal(origin),
    pkce: { required: () => false }, // optional for web apps; tokenRequest() enforces it for SPAs
    issueRefreshToken: async (_ctx, client) => client.grantTypeAllowed("refresh_token"),
    expiresWithSession: async () => false,
    interactions: { policy },
    async loadExistingGrant(ctx) {
      const grant = new ctx.oidc.provider.Grant({ clientId: ctx.oidc.client.clientId, accountId: ctx.oidc.account.accountId });
      grant.addOIDCScope("openid profile email offline_access");
      grant.addResourceScope(RESOURCE, API_SCOPES);
      await grant.save();
      return grant;
    },
    async findAccount(_ctx, id) {
      const u = USERS.get(id);
      return u && { accountId: id, claims: async () => accountClaims(u) };
    },
    features: {
      devInteractions: { enabled: false },
      // Entra's userinfo lives on Graph: the fake advertises Graph's URL as Entra does (discovery below)
      // and serves no endpoint of its own, so it never accepts a userinfo call real Entra would refuse.
      userinfo: { enabled: false },
      pushedAuthorizationRequests: { enabled: false },
      resourceIndicators: {
        enabled: true,
        defaultResource: () => RESOURCE,
        getResourceServerInfo(_ctx, indicator) {
          if (indicator !== RESOURCE) throw new errors.InvalidTarget();
          return { scope: API_SCOPES, audience: CID, accessTokenFormat: "jwt" };
        },
      },
      rpInitiatedLogout: {
        enabled: true,
        // No "sign out?" page: submit oidc-provider's own xsrf form at once (actions/end_session.js renderLogout).
        async logoutSource(ctx, form) {
          ctx.body = `<!doctype html><html><body>${form.replace("</form>", '<input type="hidden" name="logout" value="yes"/></form>')}<script>document.forms[0].submit()</script></body></html>`;
        },
      },
    },
    formats: { customizers: { jwt: entraAccessToken } },
    // Fills discovery keys oidc-provider left unset (actions/discovery.js:144). Auth.js refuses a provider
    // whose discovery has no userinfo_endpoint, though it never calls it for an OIDC provider.
    discovery: { userinfo_endpoint: GRAPH_USERINFO },
    async renderError(ctx, out) {
      ctx.type = "html";
      ctx.body = `<!doctype html><html><body><h1>Sign-in error</h1><pre>${esc(JSON.stringify(out, null, 2))}</pre></body></html>`;
    },
  });

  // Endpoints live under /<tid>/..., not under the issuer path /<tid>/v2.0 that oidc-provider assumes.
  const routePath = provider.pathFor.bind(provider);
  provider.pathFor = (name, opts = {}) => `/${TID}${routePath(name, { ...opts, mountPath: "" })}`;
  // Any localhost callback: the app's exact redirect and post-logout paths aren't known ahead of time.
  provider.Client.prototype.redirectUriAllowed = isLocal;
  provider.Client.prototype.postLogoutRedirectUriAllowed = isLocal;
  // MSAL keys its account cache on client_info = b64url({uid: oid, utid: tid}), sent on every token response.
  provider.use(async (ctx, next) => {
    await next();
    const oid = ctx.oidc?.account?.accountId;
    if (oid && ctx.body?.access_token) {
      ctx.body.client_info = Buffer.from(JSON.stringify({ uid: oid, utid: TID })).toString("base64url");
    }
  });
  for (const ev of ["authorization.error", "grant.error", "end_session.error", "server_error"]) {
    provider.on(ev, (_ctx, err) => console.error(`${ev}: ${err.message} ${err.error_description || ""}`));
  }

  const callback = provider.callback();
  https.createServer({ cert: fs.readFileSync(cfg.certFile), key: fs.readFileSync(cfg.keyFile) }, async (req, res) => {
    const url = new URL(req.url, BASE);
    const path = url.pathname;
    console.log(req.method, path); // path only: no codes or tokens in the log
    try {
      if (path === MINT_PATH) return await mint(req, res);
      const interaction = /^\/interaction\/[\w-]+$/.test(path);
      if (interaction && req.method === "GET") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        return res.end(loginPage());
      }
      if (interaction && req.method === "POST") return await signIn(req, res, provider);
      if (path === "/common/discovery/instance") return send(req, res, 200, instanceMetadata(url));
      if (path === "/common/v2.0/.well-known/openid-configuration") return send(req, res, 200, commonMetadata);
      const internal = internalPath(path);
      if (!internal) return send(req, res, 404, { error: "not_found" });
      const refused = await tokenRefusal(req, internal);
      if (refused) return send(req, res, 400, { error: "invalid_request", error_description: refused });
      req.url = internal + url.search;
      return callback(req, res);
    } catch (e) {
      console.error(e);
      return send(req, res, e.statusCode || 500, { error: e.error || "server_error", error_description: e.error_description || e.message });
    }
  }).listen(PORT, () => console.log(`fake Entra IdP listening on ${ISSUER} with ${USERS.size} user(s)`));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
