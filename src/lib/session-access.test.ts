import { beforeEach, describe, expect, it, vi } from "vitest";

const auth = vi.fn();
const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ auth: () => auth(), getServerAuthToken: () => getServerAuthToken() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const reposGet = vi.fn();
const githubConnected = vi.fn();
vi.mock("@/lib/github", () => ({
  getOctokit: async () => ({ rest: { repos: { get: reposGet } } }),
  githubConnected: () => githubConnected(),
}));
const e2e = vi.hoisted(() => ({ on: false }));
vi.mock("@/lib/e2e", () => ({
  E2E_GITHUB_ID: "e2e-user",
  get E2E_MODE() {
    return e2e.on;
  },
  githubAccessToken: (token: { accessToken?: string } | null) => token?.accessToken ?? (e2e.on ? "pat-e2e" : undefined),
}));

import {
  getAuthorizedSession,
  hasRepoAccess,
  isAuthenticated,
  lookupSessionWithAuthorization,
  requireAuthorizedSession,
  requireRepoAccess,
  sandboxCredentials,
} from "@/lib/session-access";

const row = { session_id: "s-1", owner: "octo-org", repo: "demo" };
const notFound = Object.assign(new Error("Not Found"), { status: 404 });

beforeEach(() => {
  e2e.on = false;
  auth.mockReset();
  getServerAuthToken.mockReset();
  agentFetch.mockReset();
  reposGet.mockReset();
  githubConnected.mockReset().mockResolvedValue(true);
});

describe("hasRepoAccess / requireRepoAccess", () => {
  it("asks GitHub with the caller's token: readable = access, 404 = none", async () => {
    reposGet.mockResolvedValueOnce({ data: {} });
    expect(await hasRepoAccess("octo-org", "demo")).toBe(true);
    expect(reposGet).toHaveBeenCalledWith({ owner: "octo-org", repo: "demo" });
    reposGet.mockRejectedValueOnce(notFound);
    expect(await hasRepoAccess("octo-org", "hidden")).toBe(false);
  });

  it("rethrows anything but a 404 (fails closed, never a silent yes)", async () => {
    reposGet.mockRejectedValue(Object.assign(new Error("rate limited"), { status: 403 }));
    await expect(hasRepoAccess("octo-org", "demo")).rejects.toThrow("rate limited");
  });

  it("a caller with no GitHub token can read no repo: false, never a throw", async () => {
    githubConnected.mockResolvedValue(false);
    expect(await hasRepoAccess("octo-org", "demo")).toBe(false);
    expect(reposGet).not.toHaveBeenCalled();
    expect((await requireRepoAccess("octo-org", "demo"))?.status).toBe(403);
  });

  it("requireRepoAccess: null on access, a 403 answer without", async () => {
    reposGet.mockResolvedValueOnce({ data: {} });
    expect(await requireRepoAccess("octo-org", "demo")).toBeNull();
    reposGet.mockRejectedValueOnce(notFound);
    const res = await requireRepoAccess("octo-org", "hidden");
    expect(res?.status).toBe(403);
    expect(await res?.json()).toEqual({ detail: "You do not have access to this repository" });
  });
});

describe("isAuthenticated", () => {
  it("is true with a session, false without, and true in E2E mode", async () => {
    auth.mockResolvedValue({ user: {} });
    expect(await isAuthenticated()).toBe(true);
    auth.mockResolvedValue(null);
    expect(await isAuthenticated()).toBe(false);
    e2e.on = true;
    expect(await isAuthenticated()).toBe(true);
  });
});

describe("lookupSessionWithAuthorization", () => {
  it("not_found only when the agent says 404", async () => {
    agentFetch.mockResolvedValue(new Response(null, { status: 404 }));
    expect(await lookupSessionWithAuthorization("a/b")).toEqual({ kind: "not_found" });
    expect(agentFetch).toHaveBeenCalledWith("sessions/a%2Fb");
    expect(reposGet).not.toHaveBeenCalled();
  });

  it("denied on any other agent error (fail closed)", async () => {
    agentFetch.mockResolvedValue(Response.json({ detail: "agent unreachable" }, { status: 502 }));
    expect(await lookupSessionWithAuthorization("s-1")).toEqual({ kind: "denied" });
  });

  it("denied when the caller cannot see the session's repo", async () => {
    agentFetch.mockResolvedValue(Response.json(row));
    reposGet.mockRejectedValue(notFound);
    expect(await lookupSessionWithAuthorization("s-1")).toEqual({ kind: "denied" });
    expect(reposGet).toHaveBeenCalledWith({ owner: "octo-org", repo: "demo" });
  });

  it("authorized with the row when the caller can see the repo", async () => {
    agentFetch.mockResolvedValue(Response.json(row));
    reposGet.mockResolvedValue({ data: {} });
    expect(await lookupSessionWithAuthorization("s-1")).toEqual({ kind: "authorized", session: row });
  });
});

describe("getAuthorizedSession / requireAuthorizedSession", () => {
  it("collapse not_found and denied into null / 404", async () => {
    agentFetch.mockResolvedValue(new Response(null, { status: 404 }));
    expect(await getAuthorizedSession("s-1")).toBeNull();
    agentFetch.mockImplementation(async () => Response.json(row));
    reposGet.mockRejectedValue(notFound);
    expect(await getAuthorizedSession("s-1")).toBeNull();
    const res = await requireAuthorizedSession("s-1");
    expect(res).toBeInstanceOf(Response);
    expect((res as Response).status).toBe(404);
    expect(await (res as Response).json()).toEqual({ detail: "session not found" });
  });

  it("answer an existing and an unknown session alike to a caller with no GitHub token", async () => {
    // A 500 for one and a 404 for the other would tell the caller which session ids exist.
    githubConnected.mockResolvedValue(false);
    agentFetch.mockImplementation(async () => Response.json(row));
    const existing = (await requireAuthorizedSession("s-1")) as Response;
    agentFetch.mockImplementation(async () => new Response(null, { status: 404 }));
    const unknown = (await requireAuthorizedSession("s-2")) as Response;
    expect([existing.status, unknown.status]).toEqual([404, 404]);
    expect(await existing.json()).toEqual(await unknown.json());
  });

  it("return the row when authorized", async () => {
    agentFetch.mockImplementation(async () => Response.json(row));
    reposGet.mockResolvedValue({ data: {} });
    expect(await getAuthorizedSession("s-1")).toEqual(row);
    expect(await requireAuthorizedSession("s-1")).toEqual({ session: row });
  });
});

describe("sandboxCredentials", () => {
  it("null without a GitHub token or without a GitHub id", async () => {
    getServerAuthToken.mockResolvedValue(null);
    expect(await sandboxCredentials()).toBeNull();
    getServerAuthToken.mockResolvedValue({ accessToken: "gh-token-placeholder" });
    expect(await sandboxCredentials()).toBeNull();
    getServerAuthToken.mockResolvedValue({ githubId: "1" });
    expect(await sandboxCredentials()).toBeNull();
  });

  it("the full pair from the JWT", async () => {
    getServerAuthToken.mockResolvedValue({
      accessToken: "gh-token-placeholder",
      githubId: "1",
      login: "octo-user",
      githubRefreshToken: "gh-refresh-placeholder",
      githubExpiresAt: 100,
      githubRefreshTokenExpiresAt: 200,
    });
    expect(await sandboxCredentials()).toEqual({
      github_token: "gh-token-placeholder",
      user_login: "octo-user",
      github_id: "1",
      github_refresh_token: "gh-refresh-placeholder",
      github_expires_at: 100,
      github_refresh_token_expires_at: 200,
    });
  });

  it("a non-expiring token: empty refresh fields; login defaults to empty", async () => {
    getServerAuthToken.mockResolvedValue({ accessToken: "gh-token-placeholder", githubId: "1" });
    expect(await sandboxCredentials()).toMatchObject({
      user_login: "",
      github_refresh_token: "",
      github_expires_at: null,
      github_refresh_token_expires_at: null,
    });
  });

  it("E2E mode: the PAT and the synthetic identity", async () => {
    e2e.on = true;
    getServerAuthToken.mockResolvedValue(null);
    expect(await sandboxCredentials()).toMatchObject({ github_token: "pat-e2e", github_id: "e2e-user", user_login: "e2e-user" });
  });
});
