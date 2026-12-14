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

const call = () => GET(new Request("http://localhost/x"), { params: Promise.resolve({ sessionId: "s-1" }) });

describe("GET /api/sessions/[sessionId]/tabs", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
  });

  it("401 and 404 are no-store too", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    const unauth = await call();
    expect([unauth.status, unauth.headers.get("cache-control")]).toEqual([401, "no-store"]);
    getAuthorizedSession.mockResolvedValueOnce(null);
    const missing = await call();
    expect([missing.status, missing.headers.get("cache-control")]).toEqual([404, "no-store"]);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("the tab strip on success, 502 when the agent fails", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ tabs: [{ id: "tab-a" }] }));
    const ok = await call();
    expect(agentFetch).toHaveBeenCalledWith("sessions/s-1/tabs");
    expect([ok.status, ok.headers.get("cache-control"), await ok.json()]).toEqual([200, "no-store", { tabs: [{ id: "tab-a" }] }]);
    agentFetch.mockResolvedValueOnce(Response.json({}, { status: 500 }));
    const bad = await call();
    expect([bad.status, await bad.json()]).toEqual([502, { detail: "tabs unavailable" }]);
  });
});
