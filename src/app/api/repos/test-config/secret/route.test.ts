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

const req = (body: unknown) => new Request("http://localhost/api/repos/test-config/secret", { method: "PUT", body: JSON.stringify(body) });
const base = { owner: "o", repo: "r", envName: "API_KEY" };

describe("PUT /api/repos/test-config/secret", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockImplementation(async () => Response.json({ set: true }));
  });

  it("400 unless value is a string or null", async () => {
    for (const body of [{ ...base }, { ...base, value: 5 }, { ...base, value: { x: 1 } }, { owner: "o", repo: "r", value: "v" }]) {
      expect((await PUT(req(body))).status).toBe(400);
    }
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("401 signed out, 403 without access -- the value never reaches the agent", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await PUT(req({ ...base, value: "placeholder-value" }))).status).toBe(401);
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await PUT(req({ ...base, value: "placeholder-value" }))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("sets a value, clears with null, and answers only the agent's {set}", async () => {
    const res = await PUT(req({ ...base, value: "placeholder-value" }));
    expect(await res.json()).toEqual({ set: true });
    await PUT(req({ ...base, value: null }));
    const bodies = agentFetch.mock.calls.map(([, init]) => JSON.parse(init.body));
    expect(bodies[0]).toEqual({ owner: "o", repo: "r", github_token: "gh-token-placeholder", env_name: "API_KEY", value: "placeholder-value" });
    expect(bodies[1].value).toBeNull();
    expect(agentFetch.mock.calls[0][0]).toBe("repo-test-config/secret");
  });
});
