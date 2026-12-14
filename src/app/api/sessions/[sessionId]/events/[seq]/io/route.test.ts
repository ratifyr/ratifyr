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

const call = (seq = "7") => GET(new Request("http://localhost/x"), { params: Promise.resolve({ sessionId: "s-1", seq }) });

describe("GET /api/sessions/[sessionId]/events/[seq]/io", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
  });

  it("401 / 404 gates", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    getAuthorizedSession.mockResolvedValueOnce(null);
    expect((await call()).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("encodes seq and passes body, status and content type through", async () => {
    agentFetch.mockResolvedValueOnce(new Response("plain text", { status: 206, headers: { "content-type": "text/plain" } }));
    const res = await call("../7");
    expect(agentFetch).toHaveBeenCalledWith("sessions/s-1/events/..%2F7/io");
    expect([res.status, res.headers.get("content-type"), await res.text()]).toEqual([206, "text/plain", "plain text"]);
  });

  it("defaults the content type to JSON", async () => {
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 404 }));
    const res = await call();
    expect([res.status, res.headers.get("content-type")]).toEqual([404, "application/json"]);
  });
});
