import { beforeEach, describe, expect, it, vi } from "vitest";

const isAuthenticated = vi.fn();
const getAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  getAuthorizedSession: (id: string) => getAuthorizedSession(id),
}));

import { jsonOrError, jsonPassthrough, sessionGet, sessionPath, streamPassthrough } from "@/lib/session-route";

const row = { session_id: "s-1", owner: "octo-org", repo: "demo" };
const call = (handler: ReturnType<typeof sessionGet>, sessionId = "s-1") =>
  handler(new Request(`http://localhost/api/sessions/${sessionId}`), { params: Promise.resolve({ sessionId }) });

describe("sessionGet", () => {
  const handle = vi.fn(async () => Response.json({ ok: true }));
  beforeEach(() => {
    handle.mockClear();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue(row);
  });

  it("401s a caller who is not signed in, before any session lookup", async () => {
    isAuthenticated.mockResolvedValue(false);
    const res = await call(sessionGet(handle, { "Cache-Control": "no-store" }));
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "Unauthorized" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(getAuthorizedSession).not.toHaveBeenCalled();
    expect(handle).not.toHaveBeenCalled();
  });

  it("404s an unknown or inaccessible session alike, with the headers", async () => {
    getAuthorizedSession.mockResolvedValue(null);
    const res = await call(sessionGet(handle, { "Cache-Control": "no-store" }), "other");
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not found" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(getAuthorizedSession).toHaveBeenCalledWith("other");
    expect(handle).not.toHaveBeenCalled();
  });

  it("runs the handler with the params and the authorized row", async () => {
    const res = await call(sessionGet(handle));
    expect(res.status).toBe(200);
    expect(handle).toHaveBeenCalledWith({ sessionId: "s-1" }, row);
  });
});

describe("response helpers", () => {
  it("sessionPath encodes the id", () => {
    expect(sessionPath("a/b c", "events")).toBe("sessions/a%2Fb%20c/events");
  });

  it("jsonPassthrough keeps the agent's status, and an unparseable body becomes {}", async () => {
    const ok = await jsonPassthrough(Response.json({ a: 1 }, { status: 202 }));
    expect([ok.status, await ok.json()]).toEqual([202, { a: 1 }]);
    const bad = await jsonPassthrough(new Response("not json", { status: 500 }));
    expect([bad.status, await bad.json()]).toEqual([500, {}]);
  });

  it("jsonPassthrough passes a no-content status through with no body, and the headers", async () => {
    for (const status of [204, 205, 304]) {
      const res = await jsonPassthrough(new Response(null, { status }), { "Cache-Control": "no-store" });
      expect([res.status, await res.text(), res.headers.get("cache-control")]).toEqual([status, "", "no-store"]);
    }
    const ok = await jsonPassthrough(Response.json({ a: 1 }), { "Cache-Control": "no-store" });
    expect(ok.headers.get("cache-control")).toBe("no-store");
  });

  it("jsonOrError hides the agent's error body behind the given message", async () => {
    const ok = await jsonOrError(Response.json({ rows: [] }), "failed");
    expect([ok.status, await ok.json()]).toEqual([200, { rows: [] }]);
    const bad = await jsonOrError(Response.json({ detail: "internal trace" }, { status: 503 }), "failed");
    expect([bad.status, await bad.json()]).toEqual([503, { error: "failed" }]);
  });

  it("streamPassthrough streams the body with the agent's status and content type", async () => {
    const sse = streamPassthrough(new Response("data: 1\n\n", { headers: { "content-type": "text/event-stream; charset=utf-8" } }));
    expect(sse.headers.get("content-type")).toBe("text/event-stream; charset=utf-8");
    expect(sse.headers.get("cache-control")).toBe("no-cache");
    expect(await sse.text()).toBe("data: 1\n\n");

    const notFound = streamPassthrough(new Response(null, { status: 404 }));
    expect(notFound.status).toBe(404);
    expect(notFound.headers.get("content-type")).toBe("text/event-stream");
  });
});
