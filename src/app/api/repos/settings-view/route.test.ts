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

const req = (q = "?owner=o&repo=r") => new Request(`http://localhost/api/repos/settings-view${q}`);

describe("GET /api/repos/settings-view", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockResolvedValue(Response.json({ sections: [] }));
  });

  it("401 signed out, 403 without repo access", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await GET(req())).status).toBe(401);
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await GET(req())).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("sends the caller's GitHub token in a header, not the URL", async () => {
    const res = await GET(req());
    expect(agentFetch).toHaveBeenCalledWith("repo-settings-view?owner=o&repo=r", {
      headers: { "x-aidw-github-token": "gh-token-placeholder" },
    });
    expect(await res.json()).toEqual({ sections: [] });
  });
});
