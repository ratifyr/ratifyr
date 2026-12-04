// GitHub-only sign-in rules (public-release design D14, R1): who may sign in and who is an admin.
// Plain .mjs with no imports so `node --test src/lib/github-access.test.mjs` runs it without a build.
//
// Two halves, so a change to the lists applies on the next request rather than the next sign-in:
// - the env lists (AIDW_ALLOWED_GITHUB_LOGINS, AIDW_ADMIN_GITHUB_LOGINS) are re-read live on every
//   check (`accessNow`) -- no network;
// - org membership / ownership needs the user's token and a GitHub call, so its result is cached on
//   the JWT and re-checked when the token refreshes and at least every ORG_RECHECK_SECONDS.

/** How long a cached org-membership result may be used before it is checked again with GitHub. */
export const ORG_RECHECK_SECONDS = 15 * 60;

/** A comma/space separated env list, lowercased, empties dropped. @param {string | undefined} raw */
export function parseList(raw) {
  return (raw ?? "").split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
}

/**
 * Does a configured list name this user? `id:<n>` entries match the immutable GitHub id; bare entries
 * match the login. Logins can be renamed and GitHub frees the old name for anyone to register, so
 * `id:<n>` is the safe form (see `bareLogins`).
 * @param {string | undefined} raw @param {{ login?: string, githubId?: string | number }} who
 */
export function listIncludes(raw, { login, githubId }) {
  const listed = parseList(raw);
  if (githubId !== undefined && githubId !== null && listed.includes(`id:${String(githubId).toLowerCase()}`)) return true;
  return Boolean(login && listed.includes(login.toLowerCase()));
}

/** The bare-login entries of a list (everything but `id:<n>`) -- the renameable ones. @param {string | undefined} raw */
export function bareLogins(raw) {
  return parseList(raw).filter((entry) => !entry.startsWith("id:"));
}

/** Is a cached org result due for a re-check? @param {number | undefined} checkedAt @param {number} nowSeconds */
export function orgRecheckDue(checkedAt, nowSeconds) {
  return !checkedAt || nowSeconds - checkedAt >= ORG_RECHECK_SECONDS;
}

/** How long a cached org result may still grant access while GitHub cannot be reached. Past it the org
 * half of the rules counts as "no" (fail closed) until a check succeeds again, so an outage never keeps
 * a revoked membership alive. */
export const ORG_RESULT_MAX_AGE_SECONDS = 2 * ORG_RECHECK_SECONDS;

/** May a cached org result still be used? @param {number | undefined} checkedAt @param {number} nowSeconds */
export function orgResultUsable(checkedAt, nowSeconds) {
  return Boolean(checkedAt) && nowSeconds - checkedAt < ORG_RESULT_MAX_AGE_SECONDS;
}

/** `url` without trailing slashes: `url.replace(/\/+$/, "")` without re-scanning a slash run from each of
 * its positions (quadratic on a long run). @param {string} url */
export function withoutTrailingSlashes(url) {
  let end = url.length;
  while (end > 0 && url.charAt(end - 1) === "/") end--;
  return url.slice(0, end);
}

/** The GitHub REST base for github.com or a GitHub Enterprise Server URL. @param {string | undefined} enterpriseUrl */
export function githubApiBase(enterpriseUrl) {
  const base = withoutTrailingSlashes(enterpriseUrl ?? "");
  return base ? `${base}/api/v3` : "https://api.github.com";
}

/**
 * The user's ACTIVE membership in `org` ({ state, role }) read with their own token; null when they
 * are not a member or the token may not read it; undefined when GitHub could not answer (network
 * error, 5xx, rate limit) -- a re-check then keeps its previous result instead of revoking access.
 * @param {string} apiBase @param {string} org @param {string} accessToken @param {typeof fetch} [fetchImpl]
 */
export async function orgMembership(apiBase, org, accessToken, fetchImpl = fetch) {
  let res;
  try {
    res = await fetchImpl(`${apiBase}/user/memberships/orgs/${encodeURIComponent(org)}`, {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/vnd.github+json" },
    });
  } catch {
    return undefined;
  }
  const status = res.status ?? (res.ok ? 200 : 404);
  const rateLimited = status === 429 || (status === 403 && res.headers?.get?.("x-ratelimit-remaining") === "0");
  if (status >= 500 || rateLimited) return undefined;
  if (!res.ok) return null;
  try {
    const membership = await res.json();
    return membership?.state === "active" ? membership : null;
  } catch {
    return undefined;
  }
}

/**
 * The org half of the rules, for the JWT: `allowedByOrg` (an active member of any AIDW_ALLOWED_GITHUB_ORGS
 * org) and `adminByOrg` (an owner of AIDW_ADMIN_GITHUB_ORG). Returns null when GitHub could not
 * answer for some org -- the caller keeps the cached result and tries again on the next read.
 * @param {{ allowedOrgs?: string, adminOrg?: string, accessToken?: string, apiBase: string, fetchImpl?: typeof fetch }} p
 * @returns {Promise<{ allowedByOrg: boolean, adminByOrg: boolean } | null>}
 */
export async function orgResults({ allowedOrgs, adminOrg, accessToken, apiBase, fetchImpl }) {
  let allowedByOrg = false;
  let adminByOrg = false;
  if (!accessToken) return { allowedByOrg, adminByOrg };
  for (const org of parseList(allowedOrgs)) {
    const membership = await orgMembership(apiBase, org, accessToken, fetchImpl);
    if (membership === undefined) return null;
    if (membership) { allowedByOrg = true; break; }
  }
  const owner = (adminOrg ?? "").trim();
  if (owner) {
    const membership = await orgMembership(apiBase, owner, accessToken, fetchImpl);
    if (membership === undefined) return null;
    adminByOrg = membership?.role === "admin";
  }
  return { allowedByOrg, adminByOrg };
}

/**
 * Access right now: the env lists read live, the org results taken from the JWT. Sign-in stays open
 * when no allowlist is configured (R1). An org result only counts while that env setting is still set
 * and while its last successful check is younger than ORG_RESULT_MAX_AGE_SECONDS.
 * @param {{ allowedOrgs?: string, allowedLogins?: string, adminLogins?: string, adminOrg?: string }} env
 * @param {{ login?: string, githubId?: string, allowedByOrg?: boolean, adminByOrg?: boolean, accessCheckedAt?: number }} who
 * @param {number} [nowSeconds]
 */
export function accessNow(env, who, nowSeconds = Math.floor(Date.now() / 1000)) {
  const orgsSet = parseList(env.allowedOrgs).length > 0;
  const loginsSet = parseList(env.allowedLogins).length > 0;
  const orgUsable = orgResultUsable(who.accessCheckedAt, nowSeconds);
  const allowed = (!orgsSet && !loginsSet) || listIncludes(env.allowedLogins, who) || (orgsSet && orgUsable && who.allowedByOrg === true);
  const admin = listIncludes(env.adminLogins, who) || (Boolean((env.adminOrg ?? "").trim()) && orgUsable && who.adminByOrg === true);
  return { allowed, admin };
}

/**
 * The sign-in gate (R1: open by default). With an allowlist set, the user must be listed (by
 * `id:<n>` or login) or an active member of a listed org.
 * @param {{ allowedOrgs?: string, allowedLogins?: string, login?: string, githubId?: string, accessToken?: string, apiBase: string, fetchImpl?: typeof fetch }} p
 */
export async function signInAllowed({ allowedOrgs, allowedLogins, login, githubId, accessToken, apiBase, fetchImpl }) {
  const who = { login, githubId };
  const first = accessNow({ allowedOrgs, allowedLogins }, who);
  if (first.allowed) return true;
  if (!parseList(allowedOrgs).length) return false;
  const orgs = await orgResults({ allowedOrgs, accessToken, apiBase, fetchImpl });
  return Boolean(orgs?.allowedByOrg); // GitHub unreachable at sign-in: refuse, the user can retry
}

/**
 * Admin: listed in AIDW_ADMIN_GITHUB_LOGINS (by `id:<n>` or login) or an owner of AIDW_ADMIN_GITHUB_ORG.
 * @param {{ adminLogins?: string, adminOrg?: string, login?: string, githubId?: string, accessToken?: string, apiBase: string, fetchImpl?: typeof fetch }} p
 */
export async function isAdmin({ adminLogins, adminOrg, login, githubId, accessToken, apiBase, fetchImpl }) {
  if (listIncludes(adminLogins, { login, githubId })) return true;
  if (!(adminOrg ?? "").trim()) return false;
  const orgs = await orgResults({ adminOrg, accessToken, apiBase, fetchImpl });
  return Boolean(orgs?.adminByOrg);
}
