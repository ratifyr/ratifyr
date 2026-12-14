import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  requireRepoAccess: async (o: string, r: string) => ((await hasRepoAccess(o, r)) ? null : Response.json({}, { status: 403 })),
}));

import { PUT } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/repos/posture-decision", { method: "PUT", body: JSON.stringify(body) });
const full = { owner: "o", repo: "r", posture: "enforce", detectedFingerprint: "fp-1" };

describe("PUT /api/repos/posture-decision", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ login: "octo-user", accessToken: "gh-token-placeholder" });
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockImplementation(async () => Response.json({ detail: "detection changed" }, { status: 409 }));
  });

  it("400 without posture or fingerprint", async () => {
    for (const body of [{ ...full, posture: "" }, { ...full, detectedFingerprint: undefined }, { ...full, owner: undefined }]) {
      const res = await PUT(req(body));
      expect([res.status, (await res.json()).detail]).toEqual([400, "owner, repo, posture and detectedFingerprint are required"]);
    }
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("401 signed out, 403 without access", async () => {
    getServerAuthToken.mockResolvedValueOnce(null);
    expect((await PUT(req(full))).status).toBe(401);
    hasRepoAccess.mockResolvedValueOnce(false);
    expect((await PUT(req(full))).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("forwards the decision (reason defaults to empty) and passes the agent's 409 through", async () => {
    const res = await PUT(req({ ...full, decided_by: "spoofed" }));
    expect([res.status, await res.json()]).toEqual([409, { detail: "detection changed" }]);
    expect(agentFetch.mock.calls[0][0]).toBe("repo-posture-decision");
    expect(JSON.parse(agentFetch.mock.calls[0][1].body)).toEqual({
      owner: "o",
      repo: "r",
      github_token: "gh-token-placeholder",
      posture: "enforce",
      reason: "",
      detected_fingerprint: "fp-1",
    });
    await PUT(req({ ...full, reason: "legacy SSO" }));
    expect(JSON.parse(agentFetch.mock.calls[1][1].body).reason).toBe("legacy SSO");
  });
});
