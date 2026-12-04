// node --test src/lib/github-access.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ORG_RECHECK_SECONDS, ORG_RESULT_MAX_AGE_SECONDS, accessNow, bareLogins, githubApiBase, isAdmin, listIncludes,
  orgRecheckDue, orgResultUsable, orgResults, signInAllowed,
} from "./github-access.mjs";

test("a cached org result stops granting access once no check has succeeded for ORG_RESULT_MAX_AGE_SECONDS", () => {
  const env = { allowedOrgs: "acme", adminOrg: "acme", adminLogins: "id:7" };
  const now = 1_000_000;
  const org = { login: "bob", githubId: "9", allowedByOrg: true, adminByOrg: true };
  assert.equal(ORG_RESULT_MAX_AGE_SECONDS, 2 * ORG_RECHECK_SECONDS);
  // Fresh (and still usable just inside the cap): the org half grants access.
  assert.deepEqual(accessNow(env, { ...org, accessCheckedAt: now }, now), { allowed: true, admin: true });
  assert.deepEqual(accessNow(env, { ...org, accessCheckedAt: now - ORG_RESULT_MAX_AGE_SECONDS + 1 }, now), { allowed: true, admin: true });
  // A GitHub outage longer than the cap: the stale result no longer counts (fail closed).
  assert.deepEqual(accessNow(env, { ...org, accessCheckedAt: now - ORG_RESULT_MAX_AGE_SECONDS }, now), { allowed: false, admin: false });
  assert.deepEqual(accessNow(env, { ...org }, now), { allowed: false, admin: false }, "never checked = not usable");
  // Env-list grants never depend on the org check.
  assert.deepEqual(accessNow(env, { login: "ops", githubId: "7", accessCheckedAt: 0 }, now), { allowed: false, admin: true });
  assert.equal(orgResultUsable(undefined, now), false);
});

const API = "https://api.github.com";

/** A fake GitHub: `memberships` maps org -> { state, role }; anything else answers 404. */
function fakeGitHub(memberships) {
  const calls = [];
  // A Map, so an org named like an Object.prototype key ("constructor") is a 404, not a membership.
  const byOrg = new Map(Object.entries(memberships));
  const fetchImpl = async (url, init) => {
    calls.push({ url, auth: init.headers.Authorization });
    const org = decodeURIComponent(url.split("/user/memberships/orgs/")[1]);
    const m = byOrg.get(org);
    return { ok: Boolean(m), json: async () => m };
  };
  return { fetchImpl, calls };
}

test("sign-in is open when no allowlist is set", async () => {
  const gh = fakeGitHub({});
  assert.equal(await signInAllowed({ login: "stranger", accessToken: "t", apiBase: API, fetchImpl: gh.fetchImpl }), true);
  assert.equal(gh.calls.length, 0);
});

test("a set allowlist refuses a stranger and admits listed logins and org members", async () => {
  const gh = fakeGitHub({ pending: { state: "pending", role: "member" } }); // the stranger belongs to no listed org
  const base = { allowedOrgs: "acme, pending", allowedLogins: "Octo", apiBase: API, fetchImpl: gh.fetchImpl };
  assert.equal(await signInAllowed({ ...base, login: "stranger", accessToken: "t" }), false);
  assert.equal(await signInAllowed({ ...base, login: "octo", accessToken: "t" }), true);
  const member = fakeGitHub({ acme: { state: "active", role: "member" } });
  assert.equal(await signInAllowed({ ...base, fetchImpl: member.fetchImpl, login: "dev", accessToken: "ghu_dev" }), true);
  assert.equal(member.calls[0].auth, "Bearer ghu_dev");
  // An invitation not yet accepted is not membership.
  assert.equal(await signInAllowed({ allowedOrgs: "pending", login: "dev", accessToken: "t", apiBase: API, fetchImpl: gh.fetchImpl }), false);
  // Logins-only allowlist: no org lookup at all.
  assert.equal(await signInAllowed({ allowedLogins: "octo", login: "dev", accessToken: "t", apiBase: API, fetchImpl: gh.fetchImpl }), false);
});

test("admin by login, by id:<n>, and by org ownership", async () => {
  const gh = fakeGitHub({ acme: { state: "active", role: "admin" }, other: { state: "active", role: "member" } });
  const base = { apiBase: API, accessToken: "t", fetchImpl: gh.fetchImpl };
  assert.equal(await isAdmin({ ...base, adminLogins: "alice, Bob", login: "bob", githubId: "7" }), true);
  assert.equal(await isAdmin({ ...base, adminLogins: "alice id:42", login: "renamed", githubId: "42" }), true);
  assert.equal(await isAdmin({ ...base, adminLogins: "alice", login: "carol", githubId: "9" }), false);
  assert.equal(await isAdmin({ ...base, adminOrg: "acme", login: "carol", githubId: "9" }), true);
  assert.equal(await isAdmin({ ...base, adminOrg: "other", login: "carol", githubId: "9" }), false);
  assert.equal(await isAdmin({ ...base, login: "carol", githubId: "9" }), false);
});

test("GitHub Enterprise Server API base", () => {
  assert.equal(githubApiBase(undefined), "https://api.github.com");
  assert.equal(githubApiBase("https://ghe.example.com/"), "https://ghe.example.com/api/v3");
});

test("id:<n> entries match the immutable id; bare entries match the login and are listed as renameable", () => {
  assert.equal(listIncludes("id:42, alice", { login: "someone-else", githubId: "42" }), true);
  assert.equal(listIncludes("id:42", { login: "alice", githubId: "7" }), false, "a login never matches an id entry");
  assert.equal(listIncludes("alice", { login: "Alice", githubId: "7" }), true);
  assert.equal(listIncludes("", { login: "alice", githubId: "7" }), false);
  assert.deepEqual(bareLogins("id:42, Alice bob,ID:9"), ["alice", "bob"]);
  assert.deepEqual(bareLogins(undefined), []);
});

test("access is recomputed live from the env: removal applies on the next check, org results only while set", () => {
  const who = { login: "bob", githubId: "9", allowedByOrg: true, adminByOrg: true, accessCheckedAt: Math.floor(Date.now() / 1000) };
  assert.deepEqual(accessNow({ adminLogins: "bob" }, { login: "bob", githubId: "9" }), { allowed: true, admin: true });
  // The same JWT after the admin list and the allowlist change: no sign-in in between.
  assert.equal(accessNow({ adminLogins: "carol" }, { login: "bob", githubId: "9" }).admin, false);
  assert.equal(accessNow({ allowedLogins: "carol" }, { login: "bob", githubId: "9" }).allowed, false);
  assert.equal(accessNow({ allowedLogins: "id:9" }, { login: "renamed", githubId: "9" }).allowed, true);
  // R1: no allowlist at all = open.
  assert.equal(accessNow({}, { login: "stranger", githubId: "1" }).allowed, true);
  // Cached org results count only while the matching env setting is still set.
  assert.deepEqual(accessNow({ allowedOrgs: "acme", adminOrg: "acme" }, who), { allowed: true, admin: true });
  assert.deepEqual(accessNow({ allowedLogins: "carol" }, who), { allowed: false, admin: false });
});

test("org results are re-checked every ORG_RECHECK_SECONDS and survive a GitHub outage", async () => {
  assert.equal(orgRecheckDue(undefined, 1000), true);
  assert.equal(orgRecheckDue(1000, 1000 + ORG_RECHECK_SECONDS - 1), false);
  assert.equal(orgRecheckDue(1000, 1000 + ORG_RECHECK_SECONDS), true);
  const ok = fakeGitHub({ acme: { state: "active", role: "admin" } });
  assert.deepEqual(await orgResults({ allowedOrgs: "acme", adminOrg: "acme", accessToken: "t", apiBase: API, fetchImpl: ok.fetchImpl }),
    { allowedByOrg: true, adminByOrg: true });
  const demoted = fakeGitHub({ acme: { state: "active", role: "member" } });
  assert.deepEqual(await orgResults({ adminOrg: "acme", accessToken: "t", apiBase: API, fetchImpl: demoted.fetchImpl }),
    { allowedByOrg: false, adminByOrg: false });
  // Unreachable, 5xx and rate-limited answers return null (keep the cached result), never "not a member".
  const down = async () => { throw new Error("ECONNRESET"); };
  assert.equal(await orgResults({ adminOrg: "acme", accessToken: "t", apiBase: API, fetchImpl: down }), null);
  const serverError = async () => ({ ok: false, status: 502, json: async () => ({}) });
  assert.equal(await orgResults({ allowedOrgs: "acme", accessToken: "t", apiBase: API, fetchImpl: serverError }), null);
  const limited = async () => ({ ok: false, status: 403, headers: { get: (h) => (h === "x-ratelimit-remaining" ? "0" : null) }, json: async () => ({}) });
  assert.equal(await orgResults({ adminOrg: "acme", accessToken: "t", apiBase: API, fetchImpl: limited }), null);
  // A plain 403/404 is an answer: not a member.
  const forbidden = async () => ({ ok: false, status: 403, headers: { get: () => "4999" }, json: async () => ({}) });
  assert.deepEqual(await orgResults({ adminOrg: "acme", accessToken: "t", apiBase: API, fetchImpl: forbidden }),
    { allowedByOrg: false, adminByOrg: false });
  // No token: no call, nothing granted.
  assert.deepEqual(await orgResults({ adminOrg: "acme", apiBase: API, fetchImpl: down }), { allowedByOrg: false, adminByOrg: false });
});

test("sign-in by id survives a rename; GitHub down at sign-in with an org allowlist refuses", async () => {
  assert.equal(await signInAllowed({ allowedLogins: "id:42", login: "new-name", githubId: "42", accessToken: "t", apiBase: API }), true);
  const down = async () => { throw new Error("ECONNRESET"); };
  assert.equal(await signInAllowed({ allowedOrgs: "acme", login: "dev", githubId: "5", accessToken: "t", apiBase: API, fetchImpl: down }), false);
});
