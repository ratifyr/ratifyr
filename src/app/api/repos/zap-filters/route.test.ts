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

const req = (body: unknown) => new Request("http://localhost/api/repos/zap-filters", { method: "PUT", body: JSON.stringify(body) });
const filters = [{ rule_id: "10021", path: "/health", reason: "static" }];

describe("PUT /api/repos/zap-filters", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockResolvedValue(Response.json({ filters }));
  });

  it("401 signed out, 400 without repo, 403 without access", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await PUT(req({ owner: "o", repo: "r", filters }))).status).toBe(401);
    expect((await PUT(req({ owner: "o", filters }))).status).toBe(400);
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await PUT(req({ owner: "o", repo: "r", filters }))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("sends the filter list with the caller's token", async () => {
    expect((await PUT(req({ owner: "o", repo: "r", filters }))).status).toBe(200);
    expect(agentFetch.mock.calls[0][0]).toBe("repo-zap-filters");
    expect(JSON.parse(agentFetch.mock.calls[0][1].body)).toEqual({ owner: "o", repo: "r", github_token: "gh-token-placeholder", filters });
  });
});
