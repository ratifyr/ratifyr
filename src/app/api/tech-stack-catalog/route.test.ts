import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
vi.mock("@/lib/session-access", () => ({ isAuthenticated: () => isAuthenticated() }));

import { GET } from "./route";

describe("GET /api/tech-stack-catalog", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
  });

  it("401 with the typed empty payload when signed out", async () => {
    isAuthenticated.mockResolvedValue(false);
    const res = await GET();
    expect([res.status, await res.json()]).toEqual([401, { stacks: [] }]);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("the catalog, or an empty one when the agent fails", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ stacks: [{ id: "nextjs" }] }));
    const ok = await GET();
    expect(agentFetch).toHaveBeenCalledWith("tech-stack-catalog");
    expect([ok.headers.get("cache-control"), await ok.json()]).toEqual(["no-store", { stacks: [{ id: "nextjs" }] }]);
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 502 }));
    const down = await GET();
    expect([down.status, await down.json()]).toEqual([200, { stacks: [] }]);
  });
});
