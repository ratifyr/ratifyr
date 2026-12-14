import { NextResponse } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const requireAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({ requireAuthorizedSession: (id: string) => requireAuthorizedSession(id) }));

import { POST } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/sessions/actions", { method: "POST", body: JSON.stringify(body) });
const sent = (call = 0) => JSON.parse(agentFetch.mock.calls[call][1].body);

describe("POST /api/sessions/actions", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    requireAuthorizedSession.mockResolvedValue({ session: { session_id: "s-1" } });
    agentFetch.mockImplementation(async () => Response.json({ ok: true }, { status: 202 }));
  });

  it("400 for a missing session id or an action not on the whitelist", async () => {
    for (const body of [{ action: "targeted-fix" }, { sessionId: "s-1" }, { sessionId: "s-1", action: "rm -rf" }, { sessionId: "s-1", action: "toString" }]) {
      expect((await POST(req(body))).status).toBe(400);
    }
    expect(requireAuthorizedSession).not.toHaveBeenCalled();
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("404 for a session the caller may not act on", async () => {
    requireAuthorizedSession.mockResolvedValue(NextResponse.json({ detail: "session not found" }, { status: 404 }));
    expect((await POST(req({ sessionId: "s-1", action: "reset-e2e" }))).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("forwards every known action; stage_key only for rewind-to-stage", async () => {
    for (const action of ["confirm-reopen", "targeted-fix", "reset-e2e", "recheck-tech-stack-boot"]) {
      await POST(req({ sessionId: "s-1", action, stageKey: "stage-a" }));
    }
    const res = await POST(req({ sessionId: "s-1", action: "rewind-to-stage", stageKey: "stage-a" }));
    expect([res.status, await res.json()]).toEqual([202, { ok: true }]);
    expect(agentFetch.mock.calls.every(([path, init]) => path === "sessions/s-1/actions" && init.method === "POST")).toBe(true);
    expect([0, 1, 2, 3].map((i) => sent(i))).toEqual([
      { action: "confirm-reopen" },
      { action: "targeted-fix" },
      { action: "reset-e2e" },
      { action: "recheck-tech-stack-boot" },
    ]);
    expect(sent(4)).toEqual({ action: "rewind-to-stage", stage_key: "stage-a" });
  });
});
