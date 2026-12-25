import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
const getAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  getAuthorizedSession: (id: string) => getAuthorizedSession(id),
}));

import { GET } from "./route";

const call = () => GET(new Request("http://localhost/x"), { params: Promise.resolve({ sessionId: "s-1" }) });

describe("GET /api/sessions/[sessionId]/metrics-report/page", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
    agentFetch.mockResolvedValue(Response.json({ html: "<p>r</p>", notice: null, legacy_href: null }));
  });

  it("401 / 404 gates before the agent", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    getAuthorizedSession.mockResolvedValueOnce(null);
    expect((await call()).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("the stored report as a sealed page that may open popups", async () => {
    const res = await call();
    expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(res.headers.get("content-security-policy")).toMatch(/^sandbox allow-popups allow-popups-to-escape-sandbox;/);
    expect(await res.text()).toBe("<p>r</p>");
    expect(agentFetch).toHaveBeenCalledWith("sessions/s-1/metrics-report", { cache: "no-store" });
  });

  it("404 with no stored report or an agent failure", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ html: null, notice: "pending" }));
    expect((await call()).status).toBe(404);
    agentFetch.mockResolvedValueOnce(new Response("boom", { status: 500 }));
    expect((await call()).status).toBe(404);
  });
});
