import { NextResponse } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const requireAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({ requireAuthorizedSession: (id: string) => requireAuthorizedSession(id) }));

import { POST } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/sessions/delete", { method: "POST", body: JSON.stringify(body) });

describe("POST /api/sessions/delete", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ accessToken: "gh-token-placeholder" });
    requireAuthorizedSession.mockResolvedValue({ session: { session_id: "s-1" } });
    agentFetch.mockImplementation(async () => Response.json({ deleted: true }));
  });

  it("400 without a session id; 404 for a session the caller may not act on", async () => {
    expect((await POST(req({}))).status).toBe(400);
    requireAuthorizedSession.mockResolvedValue(NextResponse.json({ detail: "session not found" }, { status: 404 }));
    expect((await POST(req({ sessionId: "s-1" }))).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("purges with the caller's own GitHub token", async () => {
    expect(await (await POST(req({ sessionId: "s-1" }))).json()).toEqual({ deleted: true });
    const [path, init] = agentFetch.mock.calls[0];
    expect([path, init.method]).toEqual(["sessions/s-1/delete", "POST"]);
    expect(JSON.parse(init.body)).toEqual({ github_token: "gh-token-placeholder" });
  });

  it("no token: an empty one (the agent then keeps the branch)", async () => {
    getServerAuthToken.mockResolvedValue(null);
    await POST(req({ sessionId: "s-1" }));
    expect(JSON.parse(agentFetch.mock.calls[0][1].body)).toEqual({ github_token: "" });
  });
});
