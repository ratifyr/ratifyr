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

const put = (body: unknown) =>
  new Request("http://localhost/api/settings/organization/gitleaks-allowlist", { method: "PUT", body: JSON.stringify(body) });

describe("PUT /api/settings/organization/gitleaks-allowlist", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAdminRequest.mockResolvedValue(true);
    getServerAuthToken.mockResolvedValue({ login: "octo-user" });
    agentFetch.mockImplementation(async () => Response.json({ saved: true }));
  });

  it("403 for a non-admin: a non-admin cannot silence secret findings", async () => {
    isAdminRequest.mockResolvedValue(false);
    expect((await PUT(put({ gitleaks_extra_stopwords: "fixture" }))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("saves both lists (blank -> null) with a server-derived updated_by", async () => {
    const res = await PUT(put({ gitleaks_extra_stopwords: "fixture", gitleaks_extra_allow_paths: "  ", updated_by: "spoofed" }));
    expect(await res.json()).toEqual({ saved: true });
    expect(agentFetch.mock.calls[0][0]).toBe("org-settings/gitleaks-allowlist");
    expect(JSON.parse(agentFetch.mock.calls[0][1].body)).toEqual({
      gitleaks_extra_stopwords: "fixture",
      gitleaks_extra_allow_paths: null,
      updated_by: "octo-user",
    });
  });
});
