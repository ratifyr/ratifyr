import { beforeEach, describe, expect, it, vi } from "vitest";

const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  hasRepoAccess: (o: string, r: string) => hasRepoAccess(o, r),
}));

import { GET } from "./route";

const job = { job_id: "job-1", owner: "o", repo: "r.x", status: "done", html: "<h1>Report</h1>", sarif: { runs: [] }, sbom: null };
const call = (q = "", jobId = "job-1") =>
  GET(new Request(`http://localhost/api/health-reports/${jobId}${q}`), { params: Promise.resolve({ jobId }) });

describe("GET /api/health-reports/[jobId]", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockImplementation(async () => Response.json(job));
  });

  it("401 signed out", async () => {
    isAuthenticated.mockResolvedValue(false);
    expect((await call()).status).toBe(401);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("an unknown format is 404 before the agent -- inherited keys included", async () => {
    for (const format of ["pdf", "constructor", "__proto__", "toString"]) {
      const res = await call(`?format=${format}`);
      expect([res.status, res.headers.get("x-content-type-options")]).toEqual([404, "nosniff"]);
    }
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("404 alike for an unknown job, an agent failure and a repo the caller cannot see", async () => {
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 404 }));
    expect((await call()).status).toBe(404);
    agentFetch.mockResolvedValueOnce(new Response(null, { status: 500 }));
    expect((await call()).status).toBe(404);
    hasRepoAccess.mockResolvedValueOnce(false);
    const hidden = await call();
    expect([hidden.status, await hidden.json()]).toEqual([404, { error: "not found" }]);
    expect(hasRepoAccess).toHaveBeenCalledWith("o", "r.x");
  });

  it("the job as JSON for a caller who can see the repo", async () => {
    expect(await (await call("", "a/b")).json()).toEqual(job);
    expect(agentFetch).toHaveBeenCalledWith("health-reports/a%2Fb");
  });

  it("a hidden repo never leaks a download either", async () => {
    hasRepoAccess.mockResolvedValue(false);
    expect((await call("?format=html")).status).toBe(404);
  });

  it("html download: attachment with a sanitised name and a sandbox CSP", async () => {
    const res = await call("?format=html", "job/1");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(res.headers.get("content-disposition")).toBe('attachment; filename="code-health-o-r.x-job_1-report.html"');
    expect(res.headers.get("content-security-policy")).toBe("default-src 'none'; sandbox");
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(await res.text()).toBe("<h1>Report</h1>");
  });

  it("page: the report inline as a sealed page; a hidden repo or a job with no report is 404", async () => {
    const res = await call("?format=page");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(res.headers.get("content-disposition")).toBeNull();
    expect(res.headers.get("content-security-policy")).toMatch(/^sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none';/);
    expect(await res.text()).toBe("<h1>Report</h1>");
    agentFetch.mockImplementationOnce(async () => Response.json({ ...job, html: null }));
    expect((await call("?format=page")).status).toBe(404);
    hasRepoAccess.mockResolvedValue(false);
    expect((await call("?format=page")).status).toBe(404);
  });

  it("an object field is pretty JSON; a missing one is 404", async () => {
    const sarif = await call("?format=sarif");
    expect(sarif.headers.get("content-type")).toBe("application/sarif+json");
    expect(await sarif.text()).toBe(JSON.stringify({ runs: [] }, null, 2));
    expect((await call("?format=sbom")).status).toBe(404);
  });
});
