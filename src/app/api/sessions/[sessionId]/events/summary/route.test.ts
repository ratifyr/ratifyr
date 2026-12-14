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

describe("GET /api/sessions/[sessionId]/events/summary", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
  });

  it("401 / 404 gates", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    getAuthorizedSession.mockResolvedValueOnce(null);
    expect((await call()).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("the summary on success, a fixed error with the agent's status otherwise", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ stages: [] }));
    expect(await (await call()).json()).toEqual({ stages: [] });
    expect(agentFetch).toHaveBeenCalledWith("sessions/s-1/events/summary");
    agentFetch.mockResolvedValueOnce(Response.json({ detail: "db down" }, { status: 503 }));
    const res = await call();
    expect([res.status, await res.json()]).toEqual([503, { error: "failed to fetch summary" }]);
  });
});
