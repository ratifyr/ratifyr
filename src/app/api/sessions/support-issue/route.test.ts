import { beforeEach, describe, expect, it, vi } from "vitest";
import { PRODUCT_NAME } from "@/lib/brand";

vi.mock("@/auth", () => ({}));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const lookupSessionWithAuthorization = vi.fn();
vi.mock("@/lib/session-access", () => ({ lookupSessionWithAuthorization: (id: string) => lookupSessionWithAuthorization(id) }));
const searchIssues = vi.fn();
const createIssue = vi.fn();
vi.mock("@/lib/github", () => ({
  getOctokit: async () => ({ rest: { search: { issuesAndPullRequests: searchIssues }, issues: { create: createIssue } } }),
}));

import { POST } from "./route";

const req = (body: unknown) => new Request("http://localhost/api/sessions/support-issue", { method: "POST", body: JSON.stringify(body) });
const failed = {
  session_id: "abcdef0123456789",
  owner: "o",
  repo: "r",
  source_branch: "main",
  work_branch: "work/abcdef01",
  run_id: null,
  status: "failed",
  failure_stage: "stage-a",
  failure_type: "gate",
  failure_message: "",
};

describe("POST /api/sessions/support-issue", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    lookupSessionWithAuthorization.mockResolvedValue({ kind: "authorized", session: failed });
    agentFetch.mockImplementation(async () => Response.json({ support_repo: "support-org/help" }));
    searchIssues.mockResolvedValue({ data: { items: [] } });
    createIssue.mockResolvedValue({ data: { html_url: "https://github.com/support-org/help/issues/1" } });
  });

  it("400 without a session id", async () => {
    expect((await POST(req({}))).status).toBe(400);
  });

  it("404 alike for an unknown session and one the caller cannot see", async () => {
    for (const kind of ["not_found", "denied"]) {
      lookupSessionWithAuthorization.mockResolvedValueOnce({ kind });
      const res = await POST(req({ sessionId: "s-1" }));
      expect([res.status, await res.json()]).toEqual([404, { detail: "Session not found" }]);
    }
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("400 for a session that did not fail", async () => {
    lookupSessionWithAuthorization.mockResolvedValue({ kind: "authorized", session: { ...failed, status: "completed" } });
    expect((await POST(req({ sessionId: "s-1" }))).status).toBe(400);
  });

  it("409 with no support repo configured, or when org settings cannot be read", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ support_repo: null }));
    expect((await POST(req({ sessionId: "s-1" }))).status).toBe(409);
    agentFetch.mockResolvedValueOnce(Response.json({ support_repo: "support-org/help" }, { status: 403 }));
    expect((await POST(req({ sessionId: "s-1" }))).status).toBe(409);
    expect(createIssue).not.toHaveBeenCalled();
  });

  it("an open issue for the same thread is reused, not duplicated", async () => {
    searchIssues.mockResolvedValue({ data: { items: [{ html_url: "https://github.com/support-org/help/issues/9" }] } });
    const res = await POST(req({ sessionId: "s-1" }));
    expect(await res.json()).toEqual({ url: "https://github.com/support-org/help/issues/9", existing: true });
    expect(searchIssues).toHaveBeenCalledWith({ q: "repo:support-org/help is:issue is:open in:title abcdef01" });
    expect(createIssue).not.toHaveBeenCalled();
  });

  it("files the issue in the support repo with the run's context", async () => {
    const res = await POST(req({ sessionId: "s-1" }));
    expect(await res.json()).toEqual({ url: "https://github.com/support-org/help/issues/1", existing: false });
    const issue = createIssue.mock.calls[0][0];
    expect([issue.owner, issue.repo]).toEqual(["support-org", "help"]);
    expect(issue.title).toBe(`${PRODUCT_NAME} run failed at stage-a (gate) — thread abcdef01`);
    expect(issue.body).toContain("- Customer repo: o/r (branch main)");
    expect(issue.body).toContain("- Run: unknown");
    expect(issue.body).toContain("- Message: (none recorded)");
    expect(issue.body).toContain("- Session page: /workflow/o/r/abcdef0123456789/main");
  });

  it("a support repo the caller cannot reach is a 404 naming it; other GitHub errors propagate", async () => {
    searchIssues.mockRejectedValueOnce(Object.assign(new Error("Not Found"), { status: 404 }));
    const res = await POST(req({ sessionId: "s-1" }));
    expect([res.status, (await res.json()).detail]).toEqual([404, "Support repo support-org/help not accessible with your GitHub account"]);
    searchIssues.mockRejectedValueOnce(Object.assign(new Error("boom"), { status: 500 }));
    await expect(POST(req({ sessionId: "s-1" }))).rejects.toThrow("boom");
  });
});
