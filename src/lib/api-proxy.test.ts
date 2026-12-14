import { NextResponse } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
const isAdminRequest = vi.fn();
vi.mock("@/auth", () => ({
  getServerAuthToken: () => getServerAuthToken(),
  isAdminRequest: () => isAdminRequest(),
  auditIdentity: (token: { login?: string; githubId?: string } | null) => token?.login ?? token?.githubId,
}));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
const hasRepoAccess = vi.fn();
const requireAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  hasRepoAccess: (owner: string, repo: string) => hasRepoAccess(owner, repo),
  requireRepoAccess: async (owner: string, repo: string) =>
    (await hasRepoAccess(owner, repo)) ? null : Response.json({ detail: "no access" }, { status: 403 }),
  requireAuthorizedSession: (id: string) => requireAuthorizedSession(id),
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
  blankToNull,
  forward,
  proxyAdminWrite,
  proxyRepoGet,
  proxyRepoWrite,
  proxySessionAction,
  repoListingQuery,
  sendJson,
  sessionIdFrom,
} from "@/lib/api-proxy";

const signedIn = { login: "octo-user", githubId: "1", accessToken: "gh-token-placeholder" };
const get = (query: string) => new Request(`http://localhost/api/x${query}`);
const put = (body: unknown) => new Request("http://localhost/api/x", { method: "PUT", body: JSON.stringify(body) });
const agentBody = (call = 0) => JSON.parse(agentFetch.mock.calls.at(call)?.[1].body as string);

beforeEach(() => {
  e2e.on = false;
  vi.clearAllMocks();
  getServerAuthToken.mockResolvedValue(signedIn);
  hasRepoAccess.mockResolvedValue(true);
  isAuthenticated.mockResolvedValue(true);
  isAdminRequest.mockResolvedValue(true);
  agentFetch.mockImplementation(async () => Response.json({ saved: true }, { status: 201 }));
});

describe("small helpers", () => {
  it("forward keeps body and status", async () => {
    const res = await forward(Response.json({ detail: "bad" }, { status: 422 }));
    expect([res.status, await res.json()]).toEqual([422, { detail: "bad" }]);
  });

  it("forward passes a no-content answer through with no body", async () => {
    const res = await forward(new Response(null, { status: 204 }));
    expect([res.status, await res.text()]).toEqual([204, ""]);
  });

  it("sendJson sends a JSON body with the method", async () => {
    await sendJson("repo-x", "DELETE", { a: 1 });
    expect(agentFetch).toHaveBeenCalledWith("repo-x", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: '{"a":1}',
    });
  });

  it("blankToNull", () => {
    expect([blankToNull(" x "), blankToNull("  "), blankToNull(""), blankToNull(null), blankToNull(3)]).toEqual([" x ", null, null, null, null]);
  });
});

describe("proxyRepoGet", () => {
  it("401 when not signed in", async () => {
    getServerAuthToken.mockResolvedValue(null);
    const res = await proxyRepoGet(get("?owner=o&repo=r"), "repo-x");
    expect(res.status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("400 without owner or repo", async () => {
    for (const q of ["", "?owner=o", "?repo=r", "?owner=&repo=r"]) {
      expect((await proxyRepoGet(get(q), "repo-x")).status).toBe(400);
    }
    expect(hasRepoAccess).not.toHaveBeenCalled();
  });

  it("403 without repo access: the agent is never asked", async () => {
    hasRepoAccess.mockResolvedValue(false);
    const res = await proxyRepoGet(get("?owner=o&repo=r"), "repo-x");
    expect(res.status).toBe(403);
    expect(hasRepoAccess).toHaveBeenCalledWith("o", "r");
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("forwards only owner and repo (no other query params) and passes the answer through", async () => {
    const res = await proxyRepoGet(get("?owner=o&repo=r&extra=1"), "repo-x");
    expect(agentFetch).toHaveBeenCalledWith("repo-x?owner=o&repo=r");
    expect([res.status, await res.json()]).toEqual([201, { saved: true }]);
  });

  it("withGithubToken puts the caller's token in a header, never the URL", async () => {
    await proxyRepoGet(get("?owner=o&repo=r"), "repo-x", true);
    expect(agentFetch).toHaveBeenCalledWith("repo-x?owner=o&repo=r", { headers: { "x-aidw-github-token": "gh-token-placeholder" } });
  });

  it("withGithubToken and no token: no header", async () => {
    getServerAuthToken.mockResolvedValue({ login: "octo-user" });
    await proxyRepoGet(get("?owner=o&repo=r"), "repo-x", true);
    expect(agentFetch).toHaveBeenCalledWith("repo-x?owner=o&repo=r", { headers: {} });
  });

  it("E2E mode lets a caller with no session through to the access check", async () => {
    e2e.on = true;
    getServerAuthToken.mockResolvedValue(null);
    expect((await proxyRepoGet(get("?owner=o&repo=r"), "repo-x")).status).toBe(201);
  });
});

describe("proxyRepoWrite", () => {
  const build = (body: { owner: string; repo: string }, githubToken: string) => ({ ...body, github_token: githubToken });

  it("401 when not signed in", async () => {
    getServerAuthToken.mockResolvedValue(null);
    expect((await proxyRepoWrite(put({ owner: "o", repo: "r" }), "PUT", "repo-x", build)).status).toBe(401);
  });

  it("401 with a reconnect hint when the GitHub token is gone", async () => {
    getServerAuthToken.mockResolvedValue({ login: "octo-user" });
    const res = await proxyRepoWrite(put({ owner: "o", repo: "r" }), "PUT", "repo-x", build);
    expect(res.status).toBe(401);
    expect((await res.json()).detail).toMatch(/Reconnect/);
  });

  it("400 with the default check's message", async () => {
    const res = await proxyRepoWrite(put({ owner: "o" }), "PUT", "repo-x", build);
    expect([res.status, await res.json()]).toEqual([400, { detail: "owner and repo are required" }]);
  });

  it("400 with a custom check's message", async () => {
    const res = await proxyRepoWrite(put({ owner: "o", repo: "r" }), "PUT", "repo-x", build, () => "need more");
    expect([res.status, await res.json()]).toEqual([400, { detail: "need more" }]);
  });

  it("403 without repo access, checked against the body's owner/repo", async () => {
    hasRepoAccess.mockResolvedValue(false);
    expect((await proxyRepoWrite(put({ owner: "o", repo: "r" }), "PUT", "repo-x", build)).status).toBe(403);
    expect(hasRepoAccess).toHaveBeenCalledWith("o", "r");
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("sends the built body with the method and forwards the answer", async () => {
    const res = await proxyRepoWrite(put({ owner: "o", repo: "r" }), "DELETE", "repo-x", build);
    expect(agentFetch.mock.calls[0][0]).toBe("repo-x");
    expect(agentFetch.mock.calls[0][1].method).toBe("DELETE");
    expect(agentBody()).toEqual({ owner: "o", repo: "r", github_token: "gh-token-placeholder" });
    expect(res.status).toBe(201);
  });

  it("E2E mode: no session, the PAT stands in for the caller's token", async () => {
    e2e.on = true;
    getServerAuthToken.mockResolvedValue(null);
    const res = await proxyRepoWrite(put({ owner: "o", repo: "r" }), "PUT", "repo-x", build);
    expect(res.status).toBe(201);
    expect(agentBody()).toEqual({ owner: "o", repo: "r", github_token: "pat-e2e" });
  });
});

describe("proxyAdminWrite", () => {
  const call = vi.fn(async (updatedBy: string) => Response.json({ updatedBy }));

  it("403 for a non-admin: the agent call never runs", async () => {
    isAdminRequest.mockResolvedValue(false);
    const res = await proxyAdminWrite(call);
    expect([res.status, await res.json()]).toEqual([403, { detail: "Admin role required" }]);
    expect(call).not.toHaveBeenCalled();
  });

  it("401 when no audit identity can be derived", async () => {
    getServerAuthToken.mockResolvedValue(null);
    expect((await proxyAdminWrite(call)).status).toBe(401);
    expect(call).not.toHaveBeenCalled();
  });

  it("passes the server-derived identity (login, else GitHub id)", async () => {
    expect(await (await proxyAdminWrite(call)).json()).toEqual({ updatedBy: "octo-user" });
    getServerAuthToken.mockResolvedValue({ githubId: "1" });
    expect(await (await proxyAdminWrite(call)).json()).toEqual({ updatedBy: "1" });
  });

  it("E2E mode skips the admin rule but still needs an identity", async () => {
    e2e.on = true;
    isAdminRequest.mockResolvedValue(false);
    expect((await proxyAdminWrite(call)).status).toBe(200);
    expect(isAdminRequest).not.toHaveBeenCalled();
  });
});

describe("sessionIdFrom / proxySessionAction", () => {
  const post = (body: unknown) => new Request("http://localhost/api/x", { method: "POST", body: JSON.stringify(body) });

  it("sessionIdFrom: the id, or a 400", async () => {
    expect(await sessionIdFrom(post({ sessionId: "s-1" }))).toBe("s-1");
    const res = (await sessionIdFrom(post({}))) as Response;
    expect([res.status, await res.json()]).toEqual([400, { detail: "sessionId is required" }]);
  });

  it("400 without a session id; 404 for a session the caller may not act on", async () => {
    const call = vi.fn();
    expect((await proxySessionAction(post({}), call)).status).toBe(400);
    requireAuthorizedSession.mockResolvedValue(NextResponse.json({ detail: "session not found" }, { status: 404 }));
    const res = await proxySessionAction(post({ sessionId: "s-1" }), call);
    expect(res.status).toBe(404);
    expect(requireAuthorizedSession).toHaveBeenCalledWith("s-1");
    expect(call).not.toHaveBeenCalled();
  });

  it("runs the call and forwards its answer; a non-JSON body becomes {}", async () => {
    requireAuthorizedSession.mockResolvedValue({ session: { session_id: "s-1" } });
    const res = await proxySessionAction(post({ sessionId: "s-1" }), async (id) => Response.json({ id }, { status: 202 }));
    expect([res.status, await res.json()]).toEqual([202, { id: "s-1" }]);
    const empty = await proxySessionAction(post({ sessionId: "s-1" }), async () => new Response("", { status: 200 }));
    expect(await empty.json()).toEqual({});
    const none = await proxySessionAction(post({ sessionId: "s-1" }), async () => new Response(null, { status: 204 }));
    expect([none.status, await none.text()]).toEqual([204, ""]);
  });
});

describe("repoListingQuery", () => {
  it("401 when not signed in, 400 without owner/repo", async () => {
    isAuthenticated.mockResolvedValue(false);
    expect(((await repoListingQuery(get("?owner=o&repo=r"))) as Response).status).toBe(401);
    isAuthenticated.mockResolvedValue(true);
    expect(((await repoListingQuery(get("?owner=o"))) as Response).status).toBe(400);
  });

  it("the query plus whether the caller may read the repo", async () => {
    hasRepoAccess.mockResolvedValue(false);
    const q = await repoListingQuery(get("?owner=o&repo=r&source_branch=main"));
    expect(q).toMatchObject({ owner: "o", repo: "r", allowed: false });
    expect((q as { searchParams: URLSearchParams }).searchParams.get("source_branch")).toBe("main");
  });
});
