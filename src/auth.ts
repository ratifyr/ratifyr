import NextAuth from "next-auth";
import GitHub from "next-auth/providers/github";
import { getToken, type JWT } from "next-auth/jwt";
import { cookies } from "next/headers";
import { agentFetch } from "@/lib/agent-client";
import { accessNow, githubApiBase, orgRecheckDue, orgResults, signInAllowed, withoutTrailingSlashes } from "@/lib/github-access.mjs";

// GitHub-only sign-in (public-release design D14, R1, R2). A GitHub App (or an OAuth App as the
// fallback) registered by the operator; AUTH_GITHUB_ENTERPRISE_URL points it at GitHub Enterprise
// Server. The agent holds the same client id/secret so it can refresh a user's token itself.
const GITHUB_CLIENT_ID = process.env.AUTH_GITHUB_ID;
const GITHUB_CLIENT_SECRET = process.env.AUTH_GITHUB_SECRET;
const GITHUB_ENTERPRISE_URL = withoutTrailingSlashes(process.env.AUTH_GITHUB_ENTERPRISE_URL ?? "") || undefined;
const GITHUB_BASE_URL = GITHUB_ENTERPRISE_URL ?? "https://github.com";
const GITHUB_API_BASE = githubApiBase(GITHUB_ENTERPRISE_URL);

declare module "next-auth" {
  interface Session {
    githubId?: string;
    /** GitHub login (handle). Advisory only downstream -- never an identity key; githubId is. */
    login?: string;
    /** False once the GitHub token could not be refreshed -- the UI asks the user to sign in again. */
    githubConnected: boolean;
    /** Display-gating only (hide the Org settings link, 404 the page); API routes re-check the JWT. */
    isAdmin: boolean;
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    /** GitHub user access token. Server-side only -- never copied onto the session object; read
     * it via getServerAuthToken(). */
    accessToken?: string;
    githubId?: string;
    login?: string;
    /** Present when the App expires user tokens (8 hours). Server-side only. */
    githubRefreshToken?: string;
    /** Epoch seconds; undefined means a non-expiring token (no refresh needed). */
    githubExpiresAt?: number;
    githubRefreshTokenExpiresAt?: number;
    /** Org half of the access rules (github-access.mjs): an active member of an allowed org / an
     * owner of the admin org. Re-checked with GitHub when the token refreshes and at least every
     * ORG_RECHECK_SECONDS; the env lists are never cached here -- accessNow reads them live. */
    allowedByOrg?: boolean;
    adminByOrg?: boolean;
    /** Epoch seconds of the last org check. */
    accessCheckedAt?: number;
  }
}

/** The access settings, read live on every check so a change applies on the next request. */
function accessEnv() {
  return {
    allowedOrgs: process.env.AIDW_ALLOWED_GITHUB_ORGS,
    allowedLogins: process.env.AIDW_ALLOWED_GITHUB_LOGINS,
    adminLogins: process.env.AIDW_ADMIN_GITHUB_LOGINS,
    adminOrg: process.env.AIDW_ADMIN_GITHUB_ORG,
  };
}

/** Re-checks the org half with GitHub and stamps the time of the last SUCCESSFUL check. On a GitHub
 * outage the cached result stays, but accessNow honours it only for ORG_RESULT_MAX_AGE_SECONDS after
 * that stamp; past it the org half counts as "no" until a check succeeds (fail closed). */
async function recheckOrgs(token: JWT, nowSeconds: number): Promise<void> {
  const env = accessEnv();
  const results = await orgResults({ ...env, accessToken: token.accessToken, apiBase: GITHUB_API_BASE });
  if (!results) return; // GitHub did not answer: retry on the next read; the stamp is NOT renewed
  token.allowedByOrg = results.allowedByOrg;
  token.adminByOrg = results.adminByOrg;
  token.accessCheckedAt = nowSeconds;
}

/**
 * Decrypt the CURRENT session JWT straight from the request's cookies, for API routes / server
 * components that need the raw tokens, which are deliberately NOT on the session object (the
 * session is serialized into the RSC payload and returned by /api/auth/session -- putting a
 * repo-scoped token there hands it to the browser).
 *
 * Request context only (route handlers, RSC, server actions) -- next/headers cookies() throws in
 * edge middleware, which is fine: middleware only checks session presence.
 */
export async function getServerAuthToken(): Promise<JWT | null> {
  const store = await cookies();
  const header = store
    .getAll()
    .map((c) => `${c.name}=${c.value}`)
    .join("; ");
  if (!header) return null;
  // Cookie name differs by scheme (__Secure- prefix on https) -- try both rather than guessing
  // from env. getToken reassembles chunked (.0/.1) cookies itself.
  for (const secureCookie of [true, false]) {
    const token = await getToken({
      req: { headers: { cookie: header } },
      secret: process.env.AUTH_SECRET!,
      secureCookie,
    });
    if (token) return token as JWT;
  }
  return null;
}

/**
 * Server-derived audit-trail identity (updated_by / created_by fields) -- must come from the
 * session JWT, never from a client body: the GitHub login, then the immutable GitHub id.
 */
export function auditIdentity(token: JWT | null): string | undefined {
  return token?.login ?? token?.githubId;
}

/** Server-side Admin gate for org-level surfaces. Reads the JWT directly -- the session object's
 * isAdmin is display-gating only. Request context only (same constraint as getServerAuthToken). */
export async function isAdminRequest(): Promise<boolean> {
  const token = await getServerAuthToken();
  if (!token) return false;
  // The env lists live on every call (a removed admin loses it on the next request); the org-owner
  // part from the JWT, at most ORG_RECHECK_SECONDS old.
  return accessNow(accessEnv(), token).admin;
}

/** Hands a freshly refreshed pair to the agent, which keeps its own copy live for long runs
 * (GitHub rotates the refresh token on every refresh). Write-only, best-effort. */
async function forwardTokensToAgent(token: JWT): Promise<void> {
  if (!token.githubId || !token.accessToken || !token.githubRefreshToken || !token.githubExpiresAt) return;
  try {
    await agentFetch("github-tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        github_id: token.githubId,
        access_token: token.accessToken,
        refresh_token: token.githubRefreshToken,
        expires_at: token.githubExpiresAt,
        refresh_token_expires_at: token.githubRefreshTokenExpiresAt ?? null,
        login: token.login ?? null,
      }),
    });
  } catch {
    // The agent keeps its older pair; its own refresh then tells the user to sign in again.
  }
}

/** "revoked": GitHub refused the refresh (spent token or revoked grant) -- the caller signs the user out. */
type RefreshOutcome = "unchanged" | "refreshed" | "revoked";

async function refreshGithubIfNeeded(token: JWT): Promise<RefreshOutcome> {
  // Only apps with token expiration enabled hand out refresh tokens + a real expiry.
  if (!token.accessToken || !token.githubRefreshToken || !token.githubExpiresAt) return "unchanged";
  if (token.githubExpiresAt * 1000 - Date.now() > 5 * 60_000) return "unchanged";
  try {
    const res = await fetch(`${GITHUB_BASE_URL}/login/oauth/access_token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: new URLSearchParams({
        client_id: GITHUB_CLIENT_ID!,
        client_secret: GITHUB_CLIENT_SECRET!,
        grant_type: "refresh_token",
        refresh_token: token.githubRefreshToken,
      }),
    });
    const data = (await res.json()) as {
      access_token?: string;
      refresh_token?: string;
      expires_in?: number;
      refresh_token_expires_in?: number;
    };
    if (!data.access_token) {
      // Spent refresh token (the agent refreshed it during a long run) or revoked grant: GitHub
      // answers both the same way, and either way the user must sign in again.
      return "revoked";
    }
    const now = Math.floor(Date.now() / 1000);
    token.accessToken = data.access_token;
    token.githubExpiresAt = now + Number(data.expires_in ?? 28800);
    if (data.refresh_token) token.githubRefreshToken = data.refresh_token;
    if (data.refresh_token_expires_in) token.githubRefreshTokenExpiresAt = now + Number(data.refresh_token_expires_in);
    await forwardTokensToAgent(token);
    return "refreshed";
  } catch {
    // Network hiccup: leave the (possibly stale) token; the next request retries.
    return "unchanged";
  }
}

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    GitHub({
      clientId: GITHUB_CLIENT_ID,
      clientSecret: GITHUB_CLIENT_SECRET,
      ...(GITHUB_ENTERPRISE_URL ? { enterprise: { baseUrl: GITHUB_ENTERPRISE_URL } } : {}),
      // A GitHub App ignores scopes (its permissions are set on the App). The OAuth App fallback
      // needs "repo" for the repo/branch picker, clone and push, and "read:org" for the org
      // allowlist / org-owner admin rule.
      authorization: { params: { scope: "read:user user:email repo read:org" } },
    }),
  ],
  session: { strategy: "jwt" },
  callbacks: {
    async signIn({ account, profile }) {
      // Deliberately OPEN by default (owner decision R1, public-release design): any GitHub account
      // may sign in unless AIDW_ALLOWED_GITHUB_ORGS / AIDW_ALLOWED_GITHUB_LOGINS is set. Not fail-
      // closed on purpose -- src/instrumentation.ts warns at every server start while it is open.
      const env = accessEnv();
      return signInAllowed({
        allowedOrgs: env.allowedOrgs,
        allowedLogins: env.allowedLogins,
        login: (profile as { login?: string } | undefined)?.login,
        githubId: account?.providerAccountId,
        accessToken: account?.access_token,
        apiBase: GITHUB_API_BASE,
      });
    },
    async jwt({ token, account, profile }) {
      if (account?.provider === "github") {
        token.accessToken = account.access_token;
        token.githubId = account.providerAccountId;
        token.login = (profile as { login?: string } | undefined)?.login;
        // Present only when the App expires user tokens.
        token.githubRefreshToken = account.refresh_token;
        token.githubExpiresAt = account.expires_at;
        token.githubRefreshTokenExpiresAt = (account as { refresh_token_expires_at?: number }).refresh_token_expires_at;
        await recheckOrgs(token, Math.floor(Date.now() / 1000));
        return token;
      }
      // Routine read (no sign-in event). Returning null clears the session cookie (Auth.js core's
      // session action), which signs the user out; src/proxy.ts then refuses the request.
      const outcome = await refreshGithubIfNeeded(token);
      if (outcome === "revoked") return null;
      const now = Math.floor(Date.now() / 1000);
      if (outcome === "refreshed" || orgRecheckDue(token.accessCheckedAt, now)) await recheckOrgs(token, now);
      // Removed from the allowlist (or no longer in an allowed org): signed out on this request.
      if (!accessNow(accessEnv(), token).allowed) return null;
      return token;
    },
    async session({ session, token }) {
      // Identity/display fields only -- tokens stay on the JWT (getServerAuthToken).
      session.githubId = token.githubId;
      session.login = token.login;
      session.githubConnected = Boolean(token.accessToken);
      session.isAdmin = accessNow(accessEnv(), token).admin;
      return session;
    },
  },
});
