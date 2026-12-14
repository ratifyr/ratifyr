import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  requireRepoAccess: async (o: string, r: string) => ((await hasRepoAccess(o, r)) ? null : Response.json({}, { status: 403 })),
}));

import { DELETE } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/repos/test-config/entry", { method: "DELETE", body: JSON.stringify(body) });
const full = { owner: "o", repo: "r", envName: "API_KEY", confirm: "API_KEY" };

describe("DELETE /api/repos/test-config/entry", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockResolvedValue(Response.json({ removed: true }));
  });

  it("400 unless owner, repo, envName and a string confirm are all there", async () => {
    for (const body of [{ ...full, envName: "" }, { ...full, confirm: undefined }, { ...full, confirm: 1 }, { ...full, repo: undefined }]) {
      const res = await DELETE(req(body));
      expect(res.status).toBe(400);
      expect((await res.json()).detail).toBe("owner, repo, envName and confirm are required");
    }
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("an empty confirm is still sent: the agent judges the match", async () => {
    await DELETE(req({ ...full, confirm: "" }));
    expect(JSON.parse(agentFetch.mock.calls[0][1].body).confirm).toBe("");
  });

  it("401 signed out, 403 without access", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await DELETE(req(full))).status).toBe(401);
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await DELETE(req(full))).status).toBe(403);
  });

  it("DELETEs with the agent's field names and the caller's token", async () => {
    expect(await (await DELETE(req(full))).json()).toEqual({ removed: true });
    const [path, init] = agentFetch.mock.calls[0];
    expect([path, init.method]).toEqual(["repo-test-config/entry", "DELETE"]);
    expect(JSON.parse(init.body)).toEqual({ owner: "o", repo: "r", github_token: "gh-token-placeholder", env_name: "API_KEY", confirm: "API_KEY" });
  });
});
