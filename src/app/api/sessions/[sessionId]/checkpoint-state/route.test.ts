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

// The agent's body: the state values, and the notice beside them (sessions_api.get_checkpoint_state).
const BODY = { stages: {}, notice: { tone: "info", text: "This session predates the database upgrade." } };
const call = (sessionId = "s-1") => GET(new Request("http://localhost/x"), { params: Promise.resolve({ sessionId }) });

describe("GET /api/sessions/[sessionId]/checkpoint-state", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
    agentFetch.mockResolvedValue(Response.json(BODY));
  });

  it("401 signed out, 404 for a session the caller cannot see -- the checkpoint is never read", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await call()).status).toBe(401);
    getAuthorizedSession.mockResolvedValueOnce(null);
    expect((await call()).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("passes the agent's checkpoint peek through", async () => {
    expect(await (await call("a b")).json()).toEqual(BODY);
    expect(agentFetch).toHaveBeenCalledWith("sessions/a%20b/checkpoint-state");
  });
});
