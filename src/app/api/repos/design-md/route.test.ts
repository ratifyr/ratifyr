import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  requireRepoAccess: async (o: string, r: string) => ((await hasRepoAccess(o, r)) ? null : Response.json({}, { status: 403 })),
}));

import { GET, PUT } from "./route";

const url = "http://localhost/api/repos/design-md";
const put = (body: unknown) => new Request(url, { method: "PUT", body: JSON.stringify(body) });

describe("/api/repos/design-md", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockImplementation(async () => Response.json({ design_md: "# Brand" }));
  });

  it("GET and PUT: 403 without repo access, 401 signed out", async () => {
    hasRepoAccess.mockResolvedValue(false);
    expect((await GET(new Request(`${url}?owner=o&repo=r`))).status).toBe(403);
    expect((await PUT(put({ owner: "o", repo: "r", design_md: "x" }))).status).toBe(403);
    getServerAuthToken.mockResolvedValue(null);
    expect((await GET(new Request(`${url}?owner=o&repo=r`))).status).toBe(401);
    expect((await PUT(put({ owner: "o", repo: "r" }))).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("GET forwards to repo-design-settings", async () => {
    expect(await (await GET(new Request(`${url}?owner=o&repo=r`))).json()).toEqual({ design_md: "# Brand" });
    expect(agentFetch).toHaveBeenCalledWith("repo-design-settings?owner=o&repo=r");
  });

  it("PUT sends the override; a blank one clears it (null)", async () => {
    await PUT(put({ owner: "o", repo: "r", design_md: "# Brand" }));
    await PUT(put({ owner: "o", repo: "r", design_md: "   " }));
    const bodies = agentFetch.mock.calls.map(([, init]) => JSON.parse(init.body));
    expect(bodies[0]).toEqual({ owner: "o", repo: "r", design_md: "# Brand", github_token: "gh-token-placeholder" });
    expect(bodies[1].design_md).toBeNull();
  });
});
