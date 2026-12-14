import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
const getAuthorizedSession = vi.fn();
const sandboxCredentials = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  getAuthorizedSession: (id: string) => getAuthorizedSession(id),
  sandboxCredentials: () => sandboxCredentials(),
}));

import { GET, POST } from "./route";

const params = { params: Promise.resolve({ sessionId: "s-1" }) };
const url = "http://localhost/api/sessions/s-1/review";
const post = (body: unknown) => POST(new Request(url, { method: "POST", body: JSON.stringify(body) }), params);
const creds = { github_token: "gh-token-placeholder", user_login: "octo-user", github_id: "1" };

describe("/api/sessions/[sessionId]/review", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue({ session_id: "s-1" });
    sandboxCredentials.mockResolvedValue(creds);
  });

  it("GET and POST: 401 signed out, 404 for a session the caller cannot see", async () => {
    isAuthenticated.mockResolvedValue(false);
    expect((await GET(new Request(url), params)).status).toBe(401);
    expect((await post({})).status).toBe(401);
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue(null);
    expect((await GET(new Request(url), params)).status).toBe(404);
    expect((await post({})).status).toBe(404);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("GET: the review view model, or 502", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ stage: "stage-a", actions: [] }));
    const ok = await GET(new Request(url), params);
    expect([ok.headers.get("cache-control"), await ok.json()]).toEqual(["no-store", { stage: "stage-a", actions: [] }]);
    expect(agentFetch).toHaveBeenCalledWith("sessions/s-1/review");
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 500 }));
    expect((await GET(new Request(url), params)).status).toBe(502);
  });

  it("POST: 401 without sandbox credentials", async () => {
    sandboxCredentials.mockResolvedValue(null);
    expect((await post({ stage: "stage-a", action_id: "approve" })).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("POST forwards the listed fields plus the caller's credentials, and the agent's status", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ detail: "stale review" }, { status: 409 }));
    const res = await post({ stage: "stage-a", action_id: "approve", text: "ok", review_id: "rv-1", detected_fingerprint: "fp", github_token: "client-supplied" });
    expect([res.status, await res.json()]).toEqual([409, { detail: "stale review" }]);
    const [path, init] = agentFetch.mock.calls[0];
    expect([path, init.method]).toEqual(["sessions/s-1/review", "POST"]);
    expect(JSON.parse(init.body)).toEqual({
      stage: "stage-a",
      action_id: "approve",
      text: "ok",
      detected_fingerprint: "fp",
      review_id: "rv-1",
      ...creds,
    });
  });

  it("POST: an empty agent body becomes {}", async () => {
    agentFetch.mockResolvedValueOnce(new Response("", { status: 202 }));
    const res = await post({ stage: "stage-a", action_id: "approve" });
    expect([res.status, await res.json()]).toEqual([202, {}]);
  });
});
