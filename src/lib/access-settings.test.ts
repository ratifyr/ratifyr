import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));

import { accessSettings, clearAccessSettingsCache } from "@/lib/access-settings";

const saved = (over: Record<string, string | null>) =>
  Response.json({ allowed_orgs: null, allowed_logins: null, admin_logins: null, admin_org: null, ...over });

describe("accessSettings", () => {
  beforeEach(() => {
    clearAccessSettingsCache();
    agentFetch.mockReset();
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.stubEnv("AIDW_ALLOWED_GITHUB_LOGINS", "id:1");
    vi.stubEnv("AIDW_ALLOWED_GITHUB_ORGS", "");
    vi.stubEnv("AIDW_ADMIN_GITHUB_LOGINS", "id:1");
    vi.stubEnv("AIDW_ADMIN_GITHUB_ORG", "env-org");
  });
  afterEach(() => vi.unstubAllEnvs());

  it("falls back to .env when nothing is saved", async () => {
    agentFetch.mockResolvedValue(saved({}));
    expect(await accessSettings()).toEqual({ allowedOrgs: "", allowedLogins: "id:1", adminLogins: "id:1", adminOrg: "env-org" });
  });

  it("a saved value replaces .env, but .env admins always stay admins", async () => {
    agentFetch.mockResolvedValue(saved({ allowed_logins: "id:2", admin_logins: "id:3", admin_org: "" }));
    const s = await accessSettings();
    expect(s.allowedLogins).toBe("id:2");
    expect(s.adminLogins).toBe("id:1,id:3");
    expect(s.adminOrg).toBe(""); // saved empty = cleared, not "use .env"
  });

  it("reuses the answer, and keeps the last one while the agent is down", async () => {
    agentFetch.mockResolvedValueOnce(saved({ allowed_logins: "id:2" }));
    await accessSettings();
    await accessSettings();
    expect(agentFetch).toHaveBeenCalledTimes(1);

    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 60_000);
    agentFetch.mockResolvedValue(Response.json({ detail: "agent unreachable" }, { status: 502 }));
    expect((await accessSettings()).allowedLogins).toBe("id:2");
    vi.restoreAllMocks();
  });

  it("uses .env alone when the agent never answered", async () => {
    agentFetch.mockResolvedValue(Response.json({ detail: "agent unreachable" }, { status: 502 }));
    expect((await accessSettings()).allowedLogins).toBe("id:1");
  });
});
