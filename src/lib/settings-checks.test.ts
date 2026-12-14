import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Session } from "next-auth";
import { runSettingsChecks } from "@/lib/settings-checks";

const fetchMock = vi.fn();
const session = (over: Partial<Session> = {}) => ({ githubConnected: true, isAdmin: false, expires: "", ...over }) as Session;
const ids = (list: { id: string }[]) => list.map((m) => m.id);

describe("runSettingsChecks", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("nothing to report when signed out (and no fetch)", async () => {
    expect(await runSettingsChecks({ session: null })).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("nothing when GitHub is connected and sessions are ready", async () => {
    fetchMock.mockResolvedValue(Response.json({ session_ready: true }));
    expect(await runSettingsChecks({ session: session() })).toEqual([]);
    expect(fetchMock).toHaveBeenCalledWith("/api/settings/personal");
  });

  it("an expired GitHub session asks to sign in again", async () => {
    fetchMock.mockResolvedValue(Response.json({ session_ready: true }));
    const [finding] = await runSettingsChecks({ session: session({ githubConnected: false }) });
    expect(finding).toMatchObject({ id: "github-connected", fix: { kind: "signin-github" } });
  });

  it("not ready: the agent's own reason is shown", async () => {
    fetchMock.mockResolvedValue(Response.json({ session_ready: false, readiness_detail: "Ask an admin." }));
    const [finding] = await runSettingsChecks({ session: session() });
    expect(finding).toMatchObject({ id: "org-credential", description: "Ask an admin.", fix: { href: "/settings/personal" } });
  });

  it("fails closed on a non-2xx and on a thrown fetch, keeping the other findings", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 500 }));
    const failed = await runSettingsChecks({ session: session({ githubConnected: false }) });
    expect(ids(failed)).toEqual(["github-connected", "org-credential"]);
    expect(failed[1].description).toMatch(/Could not check/);

    fetchMock.mockRejectedValue(new TypeError("network"));
    expect(ids(await runSettingsChecks({ session: session() }))).toEqual(["org-credential"]);
  });
});
