// Auth.js leg: @auth/core's real Auth() with MicrosoftEntraID configured as the nextjs-dotnet template's
// src/auth.ts (agent/src/templates/tech_stacks/nextjs-dotnet.md), signed in as Ada through the fake IdP:
// csrf -> signin -> authorize -> persona POST -> callback -> session. No Next.js: Auth() is what its
// route handlers call. Run from a directory where @auth/core is installed (run.sh copies it there).
// Also pins the template's backend-for-frontend rule: the session the browser can fetch carries no token,
// and the server reads the API token from the encrypted cookie the way the template's apiToken() does.
import crypto from "node:crypto";
import { Auth, setEnvDefaults } from "@auth/core";
import { getToken } from "@auth/core/jwt"; // what next-auth/jwt re-exports
import MicrosoftEntraID from "@auth/core/providers/microsoft-entra-id";

const APP = "http://localhost:3000";
const DONE = `${APP}/dashboard`;
const env = process.env;
const clientId = env.AzureAd__ClientId;
const config = {
  basePath: "/api/auth", // next-auth's
  providers: [
    MicrosoftEntraID({
      clientId,
      clientSecret: env.AzureAd__ClientSecret,
      issuer: `${env.AzureAd__Instance}${env.AzureAd__TenantId}/v2.0`,
      authorization: { params: { scope: `openid profile email offline_access api://${clientId}/access_as_user` } },
      profile: (p) => ({ id: p.oid ?? p.sub, name: p.name, email: p.email ?? p.preferred_username }),
    }),
  ],
  callbacks: {
    jwt({ token, account, profile }) {
      if (account) {
        token.accessToken = account.access_token;
        token.roles = profile?.roles ?? [];
      }
      return token;
    },
    session({ session, token }) {
      session.roles = token.roles ?? [];
      return session;
    },
  },
};
// What next-auth does with the app's env: AUTH_URL implies a trusted host, AUTH_SECRET signs the cookies.
const appEnv = { AUTH_URL: APP, AUTH_SECRET: crypto.randomBytes(32).toString("hex") };
setEnvDefaults(appEnv, config, true);

// Path-less cookie jar: enough for one app and one IdP; an emptied cookie is a deleted one.
function jar() {
  const j = new Map();
  return {
    header: () => [...j].map(([k, v]) => `${k}=${v}`).join("; "),
    take(res) {
      for (const c of res.headers.getSetCookie()) {
        const kv = c.split(";")[0];
        const i = kv.indexOf("=");
        const [k, v] = [kv.slice(0, i), kv.slice(i + 1)];
        if (v) j.set(k, v);
        else j.delete(k);
      }
      return res;
    },
  };
}
const app = jar();
const idp = jar();
const auth = async (url, init = {}) =>
  app.take(await Auth(new Request(new URL(url, APP), { ...init, headers: { ...init.headers, cookie: app.header() } }), config));
const idpFetch = async (url, init = {}) =>
  idp.take(await fetch(url, { redirect: "manual", ...init, headers: { ...init.headers, cookie: idp.header() } }));
async function hop(res, what) {
  if (res.status < 300 || res.status > 399) throw new Error(`${what}: ${res.status} ${await res.text()}`);
  return new URL(res.headers.get("location"), res.url || APP).href;
}
const form = { "content-type": "application/x-www-form-urlencoded" };

const { csrfToken } = await (await auth("/api/auth/csrf")).json();
const authorize = await hop(
  await auth("/api/auth/signin/microsoft-entra-id", { method: "POST", headers: form, body: new URLSearchParams({ csrfToken, callbackUrl: DONE }) }),
  "signin",
);
if (!authorize.startsWith(`${env.AzureAd__Instance}${env.AzureAd__TenantId}/oauth2/v2.0/authorize?`)) throw new Error(`signin went to ${authorize}`);
const page = await hop(await idpFetch(authorize), "authorize");
if (!(await (await idpFetch(page)).text()).includes('data-testid="login-ada@example.test"')) throw new Error("sign-in page lacks Ada");
const resume = await hop(await idpFetch(page, { method: "POST", headers: form, body: new URLSearchParams({ oid: env.OID_ADA }) }), "persona POST");
const callback = await hop(await idpFetch(resume), "resume");
if (!callback.startsWith(`${APP}/api/auth/callback/microsoft-entra-id?`)) throw new Error(`IdP returned to ${callback}`);

const landed = await auth(callback);
if (landed.status !== 302 || landed.headers.get("location") !== DONE) {
  throw new Error(`callback answered ${landed.status} -> ${landed.headers.get("location")}, not 302 -> ${DONE}`);
}
const body = await (await auth("/api/auth/session")).text();
const s = JSON.parse(body);
const got = { name: s?.user?.name, email: s?.user?.email, roles: s?.roles };
if (JSON.stringify(got) !== JSON.stringify({ name: "Ada Admin", email: "ada@example.test", roles: ["Admin"] })) {
  throw new Error(`session: ${body}`);
}
// The template's apiToken() (src/lib/dal.ts): the request's cookies, AUTH_SECRET, and the cookie name/salt AUTH_URL implies.
const jwt = await getToken({
  req: { headers: new Headers({ cookie: app.header() }) },
  secret: appEnv.AUTH_SECRET,
  secureCookie: appEnv.AUTH_URL.startsWith("https://"),
});
const accessToken = jwt?.accessToken;
if (typeof accessToken !== "string" || !accessToken) throw new Error("server-side read found no access token in the session cookie");
// What the browser can fetch carries no token: no token-named key at any depth, and not the token's value under any name.
const leaked = [];
JSON.parse(body, (k, v) => (/token/i.test(k) && leaked.push(k), v));
if (leaked.length || body.includes(accessToken)) {
  throw new Error(`/api/auth/session hands browser JavaScript a token (${leaked.join(", ") || "the access token's value"}): ${body}`);
}
console.log(`authjs ok: callback 302 -> ${DONE}, session user ${got.name} <${got.email}> roles=${got.roles}, no token; server-side read ok`);
