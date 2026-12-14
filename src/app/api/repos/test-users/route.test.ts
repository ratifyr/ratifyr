import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  requireRepoAccess: async (o: string, r: string) => ((await hasRepoAccess(o, r)) ? null : Response.json({}, { status: 403 })),
}));

import { GET } from "./route";

const req = (q = "?owner=o&repo=r") => new Request(`http://localhost/api/repos/test-users${q}`);

describe("GET /api/repos/test-users", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockResolvedValue(Response.json({ users: [{ name: "tester" }] }));
  });

  it("401 signed out, 400 without owner/repo, 403 without repo access -- the agent never asked", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await GET(req())).status).toBe(401);
    expect((await GET(req("?owner=o"))).status).toBe(400);
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await GET(req())).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("forwards to the agent's repo-test-users for that repo", async () => {
    const res = await GET(req());
    expect(agentFetch).toHaveBeenCalledWith("repo-test-users?owner=o&repo=r");
    expect(await res.json()).toEqual({ users: [{ name: "tester" }] });
  });
});
