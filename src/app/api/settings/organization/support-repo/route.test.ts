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

const put = (body: unknown) => new Request("http://localhost/api/settings/organization/support-repo", { method: "PUT", body: JSON.stringify(body) });

describe("PUT /api/settings/organization/support-repo", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAdminRequest.mockResolvedValue(true);
    getServerAuthToken.mockResolvedValue({ login: "octo-user" });
    agentFetch.mockImplementation(async () => Response.json({ saved: true }));
  });

  it("403 for a non-admin: nothing saved", async () => {
    isAdminRequest.mockResolvedValue(false);
    expect((await PUT(put({ support_repo: "support-org/help" }))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("trims the repo, clears on blank, and stamps updated_by from the session", async () => {
    await PUT(put({ support_repo: "  support-org/help  " }));
    await PUT(put({ support_repo: "" }));
    expect(agentFetch.mock.calls[0][0]).toBe("org-settings/support-repo");
    const bodies = agentFetch.mock.calls.map(([, init]) => JSON.parse(init.body));
    expect(bodies).toEqual([
      { support_repo: "support-org/help", updated_by: "octo-user" },
      { support_repo: null, updated_by: "octo-user" },
    ]);
  });
});
