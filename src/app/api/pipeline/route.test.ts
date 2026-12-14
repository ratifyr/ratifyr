import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
vi.mock("@/lib/session-access", () => ({ isAuthenticated: () => isAuthenticated() }));

import { GET } from "./route";

describe("GET /api/pipeline", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
  });

  it("401 signed out (no-store)", async () => {
    isAuthenticated.mockResolvedValue(false);
    const res = await GET();
    expect([res.status, res.headers.get("cache-control")]).toEqual([401, "no-store"]);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("the descriptor, or 502 when the agent fails", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ tabs: [], stages: [] }));
    const ok = await GET();
    expect(agentFetch).toHaveBeenCalledWith("pipeline");
    expect([ok.headers.get("cache-control"), await ok.json()]).toEqual(["no-store", { tabs: [], stages: [] }]);
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 500 }));
    const bad = await GET();
    expect([bad.status, await bad.json()]).toEqual([502, { detail: "pipeline unavailable" }]);
  });
});
