import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  requireRepoAccess: async (o: string, r: string) => ((await hasRepoAccess(o, r)) ? null : Response.json({}, { status: 403 })),
}));

import { PUT } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/repos/scan-policy", { method: "PUT", body: JSON.stringify(body) });
const policy = { version: 1, scopes: [] };

describe("PUT /api/repos/scan-policy", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockResolvedValue(Response.json({ detail: "admins only" }, { status: 403 }));
  });

  it("403 without repo access, before the agent", async () => {
    hasRepoAccess.mockResolvedValue(false);
    expect((await PUT(req({ owner: "o", repo: "r", policy }))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("401 signed out, 400 without repo", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await PUT(req({ owner: "o", repo: "r", policy }))).status).toBe(401);
    expect((await PUT(req({ repo: "r", policy }))).status).toBe(400);
  });

  it("sends the policy with the caller's token and passes the agent's verdict through", async () => {
    const res = await PUT(req({ owner: "o", repo: "r", policy, updated_by: "spoofed" }));
    expect([res.status, await res.json()]).toEqual([403, { detail: "admins only" }]);
    expect(agentFetch.mock.calls[0][0]).toBe("repo-scan-policy");
    expect(JSON.parse(agentFetch.mock.calls[0][1].body)).toEqual({ owner: "o", repo: "r", github_token: "gh-token-placeholder", policy });
  });
});
