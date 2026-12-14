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

const req = (q = "?owner=o&repo=r") => new Request(`http://localhost/api/repos/auth-settings${q}`);

describe("GET /api/repos/auth-settings", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockResolvedValue(Response.json({ auth_required: true }, { status: 200 }));
  });

  it("another team's posture stays hidden: 403 without repo access", async () => {
    hasRepoAccess.mockResolvedValue(false);
    expect((await GET(req())).status).toBe(403);
    expect(hasRepoAccess).toHaveBeenCalledWith("o", "r");
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("401 signed out, 400 without repo", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await GET(req())).status).toBe(401);
    expect((await GET(req("?owner=o"))).status).toBe(400);
  });

  it("forwards to repo-auth-settings without the token", async () => {
    expect(await (await GET(req())).json()).toEqual({ auth_required: true });
    expect(agentFetch).toHaveBeenCalledWith("repo-auth-settings?owner=o&repo=r");
  });
});
