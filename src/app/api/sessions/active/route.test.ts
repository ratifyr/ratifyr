import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
vi.mock("@/lib/session-access", () => ({ isAuthenticated: () => isAuthenticated() }));

import { GET } from "./route";

describe("GET /api/sessions/active", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
  });

  it("401 signed out", async () => {
    isAuthenticated.mockResolvedValue(false);
    expect((await GET()).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("the live containers, or an empty list when the agent fails", async () => {
    const active = [{ owner: "o", repo: "r", session_id: "s-1" }];
    agentFetch.mockResolvedValueOnce(Response.json({ active }));
    const ok = await GET();
    expect(agentFetch).toHaveBeenCalledWith("sessions/active");
    expect([ok.headers.get("cache-control"), await ok.json()]).toEqual(["no-store", { active }]);
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 502 }));
    const down = await GET();
    expect([down.status, await down.json()]).toEqual([200, { active: [] }]);
  });
});
