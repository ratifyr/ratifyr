import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  hasRepoAccess: (o: string, r: string) => hasRepoAccess(o, r),
}));

import { GET } from "./route";

const call = (q = "", owner = "o", repo = "r") =>
  GET(new Request(`http://localhost/api/repos/${owner}/${repo}/verify-insights${q}`), { params: Promise.resolve({ owner, repo }) });

describe("GET /api/repos/[owner]/[repo]/verify-insights", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockImplementation(async () => Response.json({ checks: [] }));
  });

  it("401 signed out, 403 without repo access -- the agent never asked", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    hasRepoAccess.mockResolvedValueOnce(false);
    const res = await call();
    expect([res.status, res.headers.get("cache-control")]).toEqual([403, "no-store"]);
    expect(hasRepoAccess).toHaveBeenCalledWith("o", "r");
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("forwards only since and mode, with owner/repo encoded", async () => {
    await call("?since=2026-12-01&mode=yolo&other=1");
    await call("", "a b", "c/d");
    expect(agentFetch.mock.calls.map(([p]) => p)).toEqual([
      "repos/o/r/verify-insights?since=2026-12-01&mode=yolo",
      "repos/a%20b/c%2Fd/verify-insights",
    ]);
  });

  it("422 passes the agent's message through, other failures are 502, success is no-store", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ detail: "bad since" }, { status: 422 }));
    const bad = await call("?since=x");
    expect([bad.status, await bad.json()]).toEqual([422, { detail: "bad since" }]);
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 500 }));
    expect((await call()).status).toBe(502);
    const ok = await call();
    expect([ok.status, ok.headers.get("cache-control"), await ok.json()]).toEqual([200, "no-store", { checks: [] }]);
  });
});
