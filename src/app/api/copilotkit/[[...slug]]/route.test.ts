import { beforeEach, describe, expect, it, vi } from "vitest";

// The CopilotKit runtime and the undici dispatcher are stubbed: what is tested is the gate in front of
// them (sign-in, then repo access to every thread the envelope names).
const handler = vi.hoisted(() => vi.fn());
vi.mock("@copilotkit/runtime/v2", () => ({
  CopilotRuntime: class {},
  createCopilotRuntimeHandler: () => handler,
}));
vi.mock("@copilotkit/runtime/langgraph", () => ({ LangGraphHttpAgent: class { use() {} } }));
vi.mock("@ag-ui/a2ui-middleware", () => ({ A2UIMiddleware: class {} }));
vi.mock("undici", () => ({ Agent: class {}, setGlobalDispatcher: () => {} }));
vi.mock("@/lib/agent-client", () => ({ agentAuthHeaders: () => ({}) }));
const auth = vi.fn();
vi.mock("@/auth", () => ({ auth: () => auth() }));
const getAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({ getAuthorizedSession: (id: string) => getAuthorizedSession(id) }));
const e2e = vi.hoisted(() => ({ on: false }));
vi.mock("@/lib/e2e", () => ({
  get E2E_MODE() {
    return e2e.on;
  },
}));

import { GET, POST } from "./route";

const url = "http://localhost/api/copilotkit";
const post = (envelope: unknown) =>
  POST(new Request(url, { method: "POST", body: typeof envelope === "string" ? envelope : JSON.stringify(envelope) }));
const visible = new Set(["mine", "also-mine"]);

describe("/api/copilotkit", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    e2e.on = false;
    auth.mockResolvedValue({ user: { name: "octo-user" } });
    getAuthorizedSession.mockImplementation(async (id: string) => (visible.has(id) ? { session_id: id } : null));
    handler.mockImplementation(async (req: Request) => Response.json({ handled: await req.text() }));
  });

  it("GET and POST: 401 without a signed-in user, the runtime never called", async () => {
    auth.mockResolvedValue(null);
    expect((await GET(new Request(url))).status).toBe(401);
    expect((await post({ method: "info" })).status).toBe(401);
    auth.mockResolvedValue({});
    expect((await post({ method: "info" })).status).toBe(401);
    expect(handler).not.toHaveBeenCalled();
  });

  it("GET goes to the runtime once signed in", async () => {
    await GET(new Request(url));
    expect(handler).toHaveBeenCalledOnce();
  });

  it("threadless methods need no session", async () => {
    for (const method of ["info", "transcribe"]) expect((await post({ method })).status).toBe(200);
    expect(getAuthorizedSession).not.toHaveBeenCalled();
  });

  it("400 for a thread-scoped method naming no thread", async () => {
    for (const envelope of [{ method: "agent/run", body: {} }, { method: "agent/stop", params: { threadId: "" } }, { method: "agent/run", body: "{bad" }]) {
      const res = await post(envelope);
      expect([res.status, await res.json()]).toEqual([400, { error: "threadId required" }]);
    }
    expect(handler).not.toHaveBeenCalled();
  });

  it("404 for a thread on a repo the caller cannot see -- run, connect and stop alike", async () => {
    for (const envelope of [
      { method: "agent/run", body: { threadId: "theirs" } },
      { method: "agent/connect", body: JSON.stringify({ threadId: "theirs" }) },
      { method: "agent/stop", params: { threadId: "theirs" } },
    ]) {
      const res = await post(envelope);
      expect([res.status, await res.json()]).toEqual([404, { error: "not found" }]);
    }
    expect(handler).not.toHaveBeenCalled();
  });

  it("checks both ids, so a visible params.threadId cannot smuggle a hidden body.threadId", async () => {
    const res = await post({ method: "agent/run", params: { threadId: "mine" }, body: { threadId: "theirs" } });
    expect(res.status).toBe(404);
    expect(getAuthorizedSession.mock.calls.map(([id]) => id)).toEqual(["mine", "theirs"]);
    expect(handler).not.toHaveBeenCalled();
  });

  it("a visible thread reaches the runtime with the body unread", async () => {
    const envelope = { method: "agent/run", params: { threadId: "mine" }, body: { threadId: "mine" } };
    const res = await post(envelope);
    expect(await res.json()).toEqual({ handled: JSON.stringify(envelope) });
    expect(getAuthorizedSession).toHaveBeenCalledOnce(); // the same id is checked once
  });

  it("a non-JSON body goes to the runtime, which rejects it itself", async () => {
    const res = await post("not json");
    expect(await res.json()).toEqual({ handled: "not json" });
    expect(getAuthorizedSession).not.toHaveBeenCalled();
  });

  it("E2E mode skips sign-in but never the thread check", async () => {
    e2e.on = true;
    auth.mockResolvedValue(null);
    expect((await post({ method: "agent/run", body: { threadId: "theirs" } })).status).toBe(404);
    expect((await post({ method: "agent/run", body: { threadId: "also-mine" } })).status).toBe(200);
    expect(auth).not.toHaveBeenCalled();
  });
});
