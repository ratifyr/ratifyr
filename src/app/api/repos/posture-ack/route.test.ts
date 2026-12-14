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

const req = (body: unknown) => new Request("http://localhost/api/repos/posture-ack", { method: "PUT", body: JSON.stringify(body) });

describe("PUT /api/repos/posture-ack", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockResolvedValue(Response.json({ acknowledged: true }));
  });

  it("401 signed out or without a GitHub token, 400 without repo, 403 without access", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await PUT(req({ owner: "o", repo: "r" }))).status).toBe(401);
    getServerAuthToken.mockResolvedValueOnce({ login: "octo-user" });
    expect((await PUT(req({ owner: "o", repo: "r" }))).status).toBe(401);
    expect((await PUT(req({ owner: "o" }))).status).toBe(400);
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await PUT(req({ owner: "o", repo: "r" }))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("sends owner, repo and the caller's token -- never a client-claimed acknowledger", async () => {
    const res = await PUT(req({ owner: "o", repo: "r", acknowledged_by: "someone-else" }));
    expect(await res.json()).toEqual({ acknowledged: true });
    const [path, init] = agentFetch.mock.calls[0];
    expect([path, init.method]).toEqual(["repo-posture-ack", "PUT"]);
    expect(JSON.parse(init.body)).toEqual({ owner: "o", repo: "r", github_token: "gh-token-placeholder" });
  });
});
