import { NextResponse } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/auth", () => ({}));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const requireAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({ requireAuthorizedSession: (id: string) => requireAuthorizedSession(id) }));

import { POST } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/sessions/terminate", { method: "POST", body: JSON.stringify(body) });

describe("POST /api/sessions/terminate", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    requireAuthorizedSession.mockResolvedValue({ session: { session_id: "s-1" } });
    agentFetch.mockResolvedValue(Response.json({ status: "terminated" }));
  });

  it("400 without a session id", async () => {
    expect((await POST(req({}))).status).toBe(400);
    expect(requireAuthorizedSession).not.toHaveBeenCalled();
  });

  it("404 when the caller may not act on the session: nothing is stopped", async () => {
    requireAuthorizedSession.mockResolvedValue(NextResponse.json({ detail: "session not found" }, { status: 404 }));
    expect((await POST(req({ sessionId: "someone-elses" }))).status).toBe(404);
    expect(requireAuthorizedSession).toHaveBeenCalledWith("someone-elses");
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("DELETEs the agent's session and forwards its answer", async () => {
    const res = await POST(req({ sessionId: "a/b" }));
    expect(agentFetch).toHaveBeenCalledWith("sessions/a%2Fb", { method: "DELETE" });
    expect(await res.json()).toEqual({ status: "terminated" });
  });
});
