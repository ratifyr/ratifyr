import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/auth", () => ({}));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const isAuthenticated = vi.fn();
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  hasRepoAccess: (o: string, r: string) => hasRepoAccess(o, r),
}));

import { GET } from "./route";

const req = (q = "?owner=o&repo=r") => new Request(`http://localhost/api/sessions/list${q}`);

describe("GET /api/sessions/list", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    hasRepoAccess.mockResolvedValue(true);
    agentFetch.mockImplementation(async () => Response.json({ sessions: [{ session_id: "s-1" }] }));
  });

  it("401 signed out, 400 without owner/repo", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await GET(req())).status).toBe(401);
    expect((await GET(req("?owner=o"))).status).toBe(400);
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("another team's repo: an empty list, and the agent is never asked", async () => {
    hasRepoAccess.mockResolvedValue(false);
    const res = await GET(req());
    expect([res.status, await res.json()]).toEqual([200, { sessions: [] }]);
    expect(hasRepoAccess).toHaveBeenCalledWith("o", "r");
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("lists the repo's sessions, filtered by source_branch when given", async () => {
    const res = await GET(req("?owner=o&repo=r&source_branch=main"));
    expect([res.headers.get("cache-control"), await res.json()]).toEqual(["no-store", { sessions: [{ session_id: "s-1" }] }]);
    await GET(req());
    expect(agentFetch.mock.calls.map(([p]) => p)).toEqual(["sessions?owner=o&repo=r&source_branch=main", "sessions?owner=o&repo=r"]);
  });

  it("an agent outage is an error, not an empty list", async () => {
    agentFetch.mockImplementationOnce(async () => Response.json({ detail: "agent unreachable" }, { status: 502 }));
    const res = await GET(req());
    expect([res.status, await res.json()]).toEqual([502, { detail: "agent unreachable" }]);
    agentFetch.mockImplementationOnce(async () => new Response("oops", { status: 500 }));
    expect(await (await GET(req())).json()).toEqual({ detail: "agent request failed (500)" });
  });
});
