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

describe("GET /api/sessions/[sessionId]/events/stream", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
  });

  it("401 / 404 before any stream opens", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    getAuthorizedSession.mockResolvedValueOnce(null);
    expect((await call()).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("streams run events; an agent error passes through with its status", async () => {
    agentFetch.mockResolvedValueOnce(new Response("event: x\n\n", { headers: { "content-type": "text/event-stream" } }));
    const res = await call();
    expect(agentFetch).toHaveBeenCalledWith("sessions/s-1/events/stream");
    expect(await res.text()).toBe("event: x\n\n");

    agentFetch.mockResolvedValueOnce(Response.json({ detail: "gone" }, { status: 404 }));
    const gone = await call();
    expect([gone.status, gone.headers.get("content-type")]).toEqual([404, "application/json"]);
  });
});
