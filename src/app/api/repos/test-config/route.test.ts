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

const url = "http://localhost/api/repos/test-config";
const put = (body: unknown) => new Request(url, { method: "PUT", body: JSON.stringify(body) });

describe("/api/repos/test-config", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockImplementation(async () => Response.json({ entries: [] }));
  });

  it("GET: another team's config keys stay hidden (403), signed out is 401", async () => {
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await GET(new Request(`${url}?owner=o&repo=r`))).status).toBe(403);
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await GET(new Request(`${url}?owner=o&repo=r`))).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("GET forwards to repo-test-config", async () => {
    await GET(new Request(`${url}?owner=o&repo=r`));
    expect(agentFetch).toHaveBeenCalledWith("repo-test-config?owner=o&repo=r");
  });

  it("PUT: 403 without access, 400 without repo", async () => {
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await PUT(put({ owner: "o", repo: "r", entries: [] }))).status).toBe(403);
    expect((await PUT(put({ owner: "o" }))).status).toBe(400);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("PUT sends the entries (an empty list when none) with the caller's token", async () => {
    await PUT(put({ owner: "o", repo: "r", entries: [{ name: "PORT", value: "3000" }] }));
    await PUT(put({ owner: "o", repo: "r" }));
    const bodies = agentFetch.mock.calls.map(([, init]) => JSON.parse(init.body));
    expect(bodies[0]).toEqual({ owner: "o", repo: "r", github_token: "gh-token-placeholder", entries: [{ name: "PORT", value: "3000" }] });
    expect(bodies[1].entries).toEqual([]);
    expect(agentFetch.mock.calls[0][1].method).toBe("PUT");
  });
});
