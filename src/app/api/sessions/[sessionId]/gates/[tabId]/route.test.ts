import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
const getAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  getAuthorizedSession: (id: string) => getAuthorizedSession(id),
}));

import { GET } from "./route";

const call = (query = "", tabId = "tab-a") =>
  GET(new Request(`http://localhost/api/sessions/s-1/gates/${tabId}${query}`), { params: Promise.resolve({ sessionId: "s-1", tabId }) });

describe("GET /api/sessions/[sessionId]/gates/[tabId]", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
    agentFetch.mockImplementation(async () => Response.json({ checks: [] }));
  });

  it("401 signed out, 404 for a session the caller cannot see", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    getAuthorizedSession.mockResolvedValueOnce(null);
    const res = await call();
    expect([res.status, res.headers.get("cache-control")]).toEqual([404, "no-store"]);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("forwards only the attempt param, encoded", async () => {
    await call("?attempt=2&x=1");
    await call("", "a/b");
    expect(agentFetch.mock.calls.map(([p]) => p)).toEqual(["sessions/s-1/gates/tab-a?attempt=2", "sessions/s-1/gates/a%2Fb"]);
  });

  it("agent 404 stays 404, other failures are 502, success is no-store JSON", async () => {
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 404 }));
    expect((await call()).status).toBe(404);
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 500 }));
    const bad = await call();
    expect([bad.status, await bad.json()]).toEqual([502, { detail: "gate unavailable" }]);
    const ok = await call();
    expect([ok.status, ok.headers.get("cache-control"), await ok.json()]).toEqual([200, "no-store", { checks: [] }]);
  });
});
