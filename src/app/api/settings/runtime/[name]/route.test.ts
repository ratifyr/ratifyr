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
const clearAccessSettingsCache = vi.fn();
vi.mock("@/lib/access-settings", () => ({ clearAccessSettingsCache: () => clearAccessSettingsCache() }));
vi.mock("@/lib/session-access", () => ({}));

import { DELETE, PUT } from "./route";

const url = "http://localhost/api/settings/runtime/x";
const params = (name = "AIDW_X") => ({ params: Promise.resolve({ name }) });
const put = (body: unknown, name?: string) => PUT(new Request(url, { method: "PUT", body: JSON.stringify(body) }), params(name));

describe("/api/settings/runtime/[name]", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAdminRequest.mockResolvedValue(true);
    getServerAuthToken.mockResolvedValue({ login: "octo-user" });
    agentFetch.mockImplementation(async () => Response.json({ value: 5 }));
  });

  it("PUT and DELETE: 403 for a non-admin, 401 without an identity -- nothing changes", async () => {
    isAdminRequest.mockResolvedValue(false);
    expect((await put({ value: 1 })).status).toBe(403);
    expect((await DELETE(new Request(url, { method: "DELETE" }), params())).status).toBe(403);
    isAdminRequest.mockResolvedValue(true);
    getServerAuthToken.mockResolvedValue(null);
    expect((await put({ value: 1 })).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
    expect(clearAccessSettingsCache).not.toHaveBeenCalled();
  });

  it("PUT writes the value with a server-derived updated_by and clears the access cache", async () => {
    const res = await put({ value: 5, updated_by: "spoofed" }, "a/b");
    expect(await res.json()).toEqual({ value: 5 });
    const [path, init] = agentFetch.mock.calls[0];
    expect([path, init.method]).toEqual(["runtime-settings/a%2Fb", "PUT"]);
    expect(JSON.parse(init.body)).toEqual({ value: 5, updated_by: "octo-user" });
    expect(clearAccessSettingsCache).toHaveBeenCalledOnce();
  });

  it("DELETE resets with updated_by in the query and clears the access cache", async () => {
    await DELETE(new Request(url, { method: "DELETE" }), params("access"));
    expect(agentFetch).toHaveBeenCalledWith("runtime-settings/access?updated_by=octo-user", { method: "DELETE" });
    expect(clearAccessSettingsCache).toHaveBeenCalledOnce();
  });
});
