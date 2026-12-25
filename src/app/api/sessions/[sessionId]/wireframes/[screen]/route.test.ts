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

const call = (screen = "Notes list") =>
  GET(new Request("http://localhost/x"), { params: Promise.resolve({ sessionId: "s-1", screen }) });

describe("GET /api/sessions/[sessionId]/wireframes/[screen]", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
    agentFetch.mockResolvedValue(Response.json({ html: "<p style='color:red'>w</p>" }));
  });

  it("401 / 404 gates before the agent", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    getAuthorizedSession.mockResolvedValueOnce(null);
    expect((await call()).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("the wireframe as a sealed page with no popups, the screen encoded for the agent", async () => {
    const res = await call();
    expect(res.headers.get("content-security-policy")).toMatch(/^sandbox; default-src 'none';/);
    expect(await res.text()).toBe("<p style='color:red'>w</p>");
    expect(agentFetch).toHaveBeenCalledWith("sessions/s-1/plan-wireframes/Notes%20list", { cache: "no-store" });
  });

  it("404 for a screen the plan does not have", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ detail: "wireframe not found" }, { status: 404 }));
    expect((await call("nope")).status).toBe(404);
  });
});
