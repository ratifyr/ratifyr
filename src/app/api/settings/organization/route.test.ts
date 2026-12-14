import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
const isAdminRequest = vi.fn();
vi.mock("@/auth", () => ({
  getServerAuthToken: () => getServerAuthToken(),
  isAdminRequest: () => isAdminRequest(),
  auditIdentity: (token: { login?: string; githubId?: string } | null) => token?.login ?? token?.githubId,
}));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const e2e = vi.hoisted(() => ({ on: false }));
vi.mock("@/lib/e2e", () => ({
  get E2E_MODE() {
    return e2e.on;
  },
}));

import { GET, PUT } from "./route";

const put = (body: unknown) => new Request("http://localhost/api/settings/organization", { method: "PUT", body: JSON.stringify(body) });
const sent = () => JSON.parse(agentFetch.mock.calls[0][1].body);

describe("/api/settings/organization", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    e2e.on = false;
    isAdminRequest.mockResolvedValue(true);
    getServerAuthToken.mockResolvedValue({ login: "octo-user", githubId: "1" });
    agentFetch.mockImplementation(async () => Response.json({ provider: "claude" }));
  });

  it("GET and PUT: 403 for a signed-in non-admin -- the agent never asked", async () => {
    isAdminRequest.mockResolvedValue(false);
    const res = await GET();
    expect([res.status, await res.json()]).toEqual([403, { detail: "Admin role required" }]);
    expect((await PUT(put({ provider: "claude" }))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("GET passes the agent's settings and status through", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ detail: "x" }, { status: 503 }));
    const res = await GET();
    expect([res.status, await res.json()]).toEqual([503, { detail: "x" }]);
    expect(agentFetch).toHaveBeenCalledWith("org-settings");
  });

  it("PUT: 401 when no identity can be derived", async () => {
    getServerAuthToken.mockResolvedValue(null);
    expect((await PUT(put({ provider: "claude" }))).status).toBe(401);
  });

  it("PUT: 400 for an unknown provider", async () => {
    const res = await PUT(put({ provider: "other" }));
    expect([res.status, await res.json()]).toEqual([400, { detail: 'provider must be "copilot" or "claude"' }]);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("PUT: updated_by comes from the session, never the body; the credential is trimmed", async () => {
    await PUT(put({ provider: "claude", credential: "  key-placeholder  ", updated_by: "spoofed" }));
    expect(agentFetch.mock.calls[0][1].method).toBe("PUT");
    expect(sent()).toEqual({ provider: "claude", credential: "key-placeholder", updated_by: "octo-user" });
  });

  it("PUT: a blank or missing credential keeps the saved one (null)", async () => {
    await PUT(put({ provider: "copilot", credential: "   " }));
    expect(sent().credential).toBeNull();
  });

  it("E2E mode skips the admin rule", async () => {
    e2e.on = true;
    isAdminRequest.mockResolvedValue(false);
    expect((await GET()).status).toBe(200);
    expect(isAdminRequest).not.toHaveBeenCalled();
  });
});
