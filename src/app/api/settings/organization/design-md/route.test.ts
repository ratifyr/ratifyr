import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
const isAdminRequest = vi.fn();
vi.mock("@/auth", () => ({
  getServerAuthToken: () => getServerAuthToken(),
  isAdminRequest: () => isAdminRequest(),
  auditIdentity: (token: { login?: string } | null) => token?.login,
}));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
vi.mock("@/lib/session-access", () => ({}));

import { PUT } from "./route";

const put = (body: unknown) => new Request("http://localhost/api/settings/organization/design-md", { method: "PUT", body: JSON.stringify(body) });

describe("PUT /api/settings/organization/design-md", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAdminRequest.mockResolvedValue(true);
    getServerAuthToken.mockResolvedValue({ login: "octo-user" });
    agentFetch.mockImplementation(async () => Response.json({ saved: true }));
  });

  it("403 for a non-admin, 401 without an identity", async () => {
    isAdminRequest.mockResolvedValueOnce(false);
    expect((await PUT(put({ design_md: "# x" }))).status).toBe(403);
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await PUT(put({ design_md: "# x" }))).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("saves the default with a server-derived updated_by; blank clears it", async () => {
    await PUT(put({ design_md: "# Brand", updated_by: "spoofed" }));
    await PUT(put({ design_md: " " }));
    expect(agentFetch.mock.calls[0][0]).toBe("org-settings/design-md");
    const bodies = agentFetch.mock.calls.map(([, init]) => JSON.parse(init.body));
    expect(bodies).toEqual([
      { design_md: "# Brand", updated_by: "octo-user" },
      { design_md: null, updated_by: "octo-user" },
    ]);
  });
});
