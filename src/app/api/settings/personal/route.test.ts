import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({
  getServerAuthToken: () => getServerAuthToken(),
  auditIdentity: (token: { login?: string; githubId?: string } | null) => token?.login ?? token?.githubId,
}));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const e2e = vi.hoisted(() => ({ on: false }));
vi.mock("@/lib/e2e", () => ({
  E2E_GITHUB_ID: "e2e-user",
  get E2E_MODE() {
    return e2e.on;
  },
}));

import { DELETE, GET, PUT } from "./route";

const url = "http://localhost/api/settings/personal";
const put = (body: string) => PUT(new Request(url, { method: "PUT", body }));

describe("/api/settings/personal", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    e2e.on = false;
    getServerAuthToken.mockResolvedValue({ githubId: "1", login: "octo-user" });
    agentFetch.mockImplementation(async () => Response.json({ saved: true, session_ready: true }));
  });

  it("GET, PUT and DELETE: 401 without a signed-in GitHub id", async () => {
    getServerAuthToken.mockResolvedValue(null);
    expect((await GET()).status).toBe(401);
    expect((await put("{}")).status).toBe(401);
    expect((await DELETE()).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("GET reads the caller's own row -- the id comes from the JWT", async () => {
    expect(await (await GET()).json()).toEqual({ saved: true, session_ready: true });
    expect(agentFetch).toHaveBeenCalledWith("personal-settings/1");
  });

  it("PUT saves only for the caller, ignoring any id in the body", async () => {
    await put(JSON.stringify({ token: "sub-token-placeholder", github_id: "2" }));
    const [path, init] = agentFetch.mock.calls[0];
    expect([path, init.method]).toEqual(["personal-settings/1/claude-token", "PUT"]);
    expect(JSON.parse(init.body)).toEqual({ token: "sub-token-placeholder", updated_by: "octo-user" });
  });

  it("PUT: a non-string or unparsable token is sent as empty for the agent to refuse", async () => {
    await put(JSON.stringify({ token: 42 }));
    await put("not json");
    const bodies = agentFetch.mock.calls.map(([, init]) => JSON.parse(init.body));
    expect(bodies.map((b) => b.token)).toEqual(["", ""]);
  });

  it("DELETE removes the caller's token; an unparsable agent body becomes {}", async () => {
    agentFetch.mockResolvedValueOnce(new Response("", { status: 200 }));
    expect(await (await DELETE()).json()).toEqual({});
    expect(agentFetch).toHaveBeenCalledWith("personal-settings/1/claude-token", { method: "DELETE" });
  });

  it("E2E mode: the synthetic identity", async () => {
    e2e.on = true;
    getServerAuthToken.mockResolvedValue(null);
    await GET();
    expect(agentFetch).toHaveBeenCalledWith("personal-settings/e2e-user");
  });
});
