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

const req = (body: unknown) => new Request("http://localhost/api/repos/access-settings", { method: "PUT", body: JSON.stringify(body) });

describe("PUT /api/repos/access-settings", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockImplementation(async () => Response.json({ ok: true }));
  });

  it("401 signed out, 400 without repo, 403 without access", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await PUT(req({ owner: "o", repo: "r" }))).status).toBe(401);
    expect((await PUT(req({ repo: "r" }))).status).toBe(400);
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await PUT(req({ owner: "o", repo: "r" }))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("maps every section to the agent's names", async () => {
    await PUT(req({ owner: "o", repo: "r", authMode: "required", anonymousRoutes: ["/"], roles: [{ name: "admin" }], testUsers: [{ name: "t" }] }));
    expect(agentFetch.mock.calls[0][0]).toBe("repo-access-settings");
    expect(JSON.parse(agentFetch.mock.calls[0][1].body)).toEqual({
      owner: "o",
      repo: "r",
      github_token: "gh-token-placeholder",
      auth_mode: "required",
      anonymous_routes: ["/"],
      roles: [{ name: "admin" }],
      test_users: [{ name: "t" }],
    });
  });

  it("a section left out is not sent, so the agent keeps it as stored", async () => {
    await PUT(req({ owner: "o", repo: "r", authMode: "none" }));
    const body = JSON.parse(agentFetch.mock.calls[0][1].body);
    expect(Object.keys(body).sort()).toEqual(["auth_mode", "github_token", "owner", "repo"]);
  });
});
