import { beforeEach, describe, expect, it, vi } from "vitest";

const isAdminRequest = vi.fn();
vi.mock("@/auth", () => ({ isAdminRequest: () => isAdminRequest() }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));

import { GET } from "./route";

const req = (q = "") => new Request(`http://localhost/api/settings/organization/seat-export${q}`);

describe("GET /api/settings/organization/seat-export", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAdminRequest.mockResolvedValue(true);
  });

  it("403 for a non-admin", async () => {
    isAdminRequest.mockResolvedValue(false);
    expect((await GET(req())).status).toBe(403);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("CSV by default; the format is URL-encoded", async () => {
    agentFetch.mockImplementation(async () => new Response("month,seats\n"));
    await GET(req());
    await GET(req("?format=json%26x%3D1"));
    expect(agentFetch.mock.calls.map(([p]) => p)).toEqual(["org-settings/seat-export?format=csv", "org-settings/seat-export?format=json%26x%3D1"]);
  });

  it("serves the agent's file with its type and name", async () => {
    agentFetch.mockResolvedValue(
      new Response("month,seats\n2026-11,3\n", {
        headers: { "content-type": "text/csv", "content-disposition": 'attachment; filename="seats.csv"' },
      }),
    );
    const res = await GET(req());
    expect([res.headers.get("content-type"), res.headers.get("content-disposition"), await res.text()]).toEqual([
      "text/csv",
      'attachment; filename="seats.csv"',
      "month,seats\n2026-11,3\n",
    ]);
  });

  it("falls back to text/plain and a bare attachment", async () => {
    agentFetch.mockResolvedValue(new Response(new TextEncoder().encode("x")));
    const res = await GET(req());
    expect([res.headers.get("content-type"), res.headers.get("content-disposition")]).toEqual(["text/plain", "attachment"]);
  });

  it("an agent error keeps its status and detail (or a generic one)", async () => {
    agentFetch.mockResolvedValueOnce(Response.json({ detail: "bad format" }, { status: 422 }));
    const bad = await GET(req("?format=xml"));
    expect([bad.status, await bad.json()]).toEqual([422, { detail: "bad format" }]);
    agentFetch.mockResolvedValueOnce(new Response("oops", { status: 500 }));
    expect(await (await GET(req())).json()).toEqual({ detail: "export failed (500)" });
  });
});
