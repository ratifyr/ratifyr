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

describe("GET /api/sessions/[sessionId]/stream", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
    agentFetch.mockResolvedValue(new Response("data: {}\n\n", { headers: { "content-type": "text/event-stream" } }));
  });

  it("401 / 404 before any stream opens", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    getAuthorizedSession.mockResolvedValueOnce(null);
    expect((await call()).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("streams the agent's session row feed", async () => {
    const res = await call();
    expect(agentFetch).toHaveBeenCalledWith("sessions/s-1/stream");
    expect(res.headers.get("content-type")).toBe("text/event-stream");
    expect(await res.text()).toBe("data: {}\n\n");
  });
});
