import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const sandboxCredentials = vi.fn();
vi.mock("@/lib/session-access", () => ({ sandboxCredentials: () => sandboxCredentials() }));

import { POST } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/sessions/provision", { method: "POST", body: JSON.stringify(body) });
const creds = { github_token: "gh-token-placeholder", user_login: "octo-user", github_id: "1" };

describe("POST /api/sessions/provision", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    sandboxCredentials.mockResolvedValue(creds);
    agentFetch.mockImplementation(async () => Response.json({ branch: "main" }, { status: 201 }));
  });

  it("401 without credentials", async () => {
    sandboxCredentials.mockResolvedValue(null);
    expect((await POST(req({ sessionId: "s-1", owner: "o", repo: "r" }))).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("400 without sessionId, owner or repo", async () => {
    for (const body of [{ owner: "o", repo: "r" }, { sessionId: "s-1", repo: "r" }, { sessionId: "s-1", owner: "o" }]) {
      expect((await POST(req(body))).status).toBe(400);
    }
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("forwards the server-side credentials (never the client's) and the agent's answer", async () => {
    const res = await POST(req({ sessionId: "s-1", owner: "o", repo: "r", branch: "dev", resume: 1, confirmReopen: "yes", codeGenMode: "yolo", github_token: "client-supplied" }));
    expect([res.status, await res.json()]).toEqual([201, { branch: "main" }]);
    const [path, init] = agentFetch.mock.calls[0];
    expect([path, init.method]).toEqual(["sessions/provision", "POST"]);
    expect(JSON.parse(init.body)).toEqual({
      thread_id: "s-1",
      owner: "o",
      repo: "r",
      branch: "dev",
      ...creds,
      resume: true,
      confirm_reopen: true,
      code_gen_mode: "yolo",
    });
  });

  it("resume and confirmReopen default to false", async () => {
    await POST(req({ sessionId: "s-1", owner: "o", repo: "r" }));
    expect(JSON.parse(agentFetch.mock.calls[0][1].body)).toMatchObject({ resume: false, confirm_reopen: false });
  });
});
