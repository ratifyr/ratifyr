import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));

import { POST } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/health-reports", { method: "POST", body: JSON.stringify(body) });

describe("POST /api/health-reports", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ accessToken: "gh-token-placeholder", login: "octo-user" });
    agentFetch.mockImplementation(async () => Response.json({ job_id: "job-1" }, { status: 202 }));
  });

  it("401 without a GitHub token", async () => {
    getServerAuthToken.mockResolvedValue({ login: "octo-user" });
    expect((await POST(req({ owner: "o", repo: "r", branch: "main" }))).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("400 without owner, repo or branch", async () => {
    for (const body of [{ repo: "r", branch: "main" }, { owner: "o", branch: "main" }, { owner: "o", repo: "r" }]) {
      expect((await POST(req(body))).status).toBe(400);
    }
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("starts the job with the caller's own token (the clone enforces repo access)", async () => {
    const res = await POST(req({ owner: "o", repo: "r", branch: "main", github_token: "client-supplied", user_login: "spoofed" }));
    expect([res.status, await res.json()]).toEqual([202, { job_id: "job-1" }]);
    const [path, init] = agentFetch.mock.calls[0];
    expect([path, init.method]).toEqual(["health-reports", "POST"]);
    expect(JSON.parse(init.body)).toEqual({ owner: "o", repo: "r", branch: "main", github_token: "gh-token-placeholder", user_login: "octo-user" });
  });

  it("a token without a login sends an empty login", async () => {
    getServerAuthToken.mockResolvedValue({ accessToken: "gh-token-placeholder" });
    await POST(req({ owner: "o", repo: "r", branch: "main" }));
    expect(JSON.parse(agentFetch.mock.calls[0][1].body).user_login).toBe("");
  });
});
