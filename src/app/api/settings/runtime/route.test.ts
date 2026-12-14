import { beforeEach, describe, expect, it, vi } from "vitest";

const isAdminRequest = vi.fn();
vi.mock("@/auth", () => ({ isAdminRequest: () => isAdminRequest() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));

import { GET } from "./route";

describe("GET /api/settings/runtime", () => {
  beforeEach(() => vi.clearAllMocks());

  it("403 for a non-admin", async () => {
    isAdminRequest.mockResolvedValue(false);
    const res = await GET();
    expect([res.status, await res.json()]).toEqual([403, { detail: "Admin role required" }]);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("an admin gets the agent's list and status", async () => {
    isAdminRequest.mockResolvedValue(true);
    agentFetch.mockResolvedValue(Response.json({ settings: [{ name: "AIDW_X" }] }));
    const res = await GET();
    expect(agentFetch).toHaveBeenCalledWith("runtime-settings");
    expect([res.status, await res.json()]).toEqual([200, { settings: [{ name: "AIDW_X" }] }]);
  });
});
