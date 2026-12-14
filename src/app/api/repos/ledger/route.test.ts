import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/auth", () => ({}));
vi.mock("@/lib/agent-client", () => ({}));
const isAuthenticated = vi.fn();
const hasRepoAccess = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  hasRepoAccess: (o: string, r: string) => hasRepoAccess(o, r),
}));
const getContent = vi.fn();
vi.mock("@/lib/github", () => ({ getOctokit: async () => ({ rest: { repos: { getContent } } }) }));

import { GET } from "./route";

const req = (q = "?owner=o&repo=r") => new Request(`http://localhost/api/repos/ledger${q}`);
const file = (text: string) => ({ data: { type: "file", content: Buffer.from(text).toString("base64") } });
const entries = [{ id: "US-1", kind: "user_story", status: "active" }];

describe("GET /api/repos/ledger", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    isAuthenticated.mockResolvedValue(true);
    hasRepoAccess.mockResolvedValue(true);
    getContent.mockResolvedValue(file(JSON.stringify({ entries })));
  });

  it("401 signed out, 400 without owner/repo", async () => {
    isAuthenticated.mockResolvedValueOnce(false);
    expect((await GET(req())).status).toBe(401);
    expect((await GET(req("?repo=r"))).status).toBe(400);
    expect(getContent).not.toHaveBeenCalled();
  });

  it("another team's repo: an empty ledger, GitHub never read", async () => {
    hasRepoAccess.mockResolvedValue(false);
    expect(await (await GET(req())).json()).toEqual({ entries: [] });
    expect(getContent).not.toHaveBeenCalled();
  });

  it("reads the committed ledger at the default branch", async () => {
    const res = await GET(req());
    expect(getContent).toHaveBeenCalledWith({ owner: "o", repo: "r", path: ".ai-dev-workflow/spec/ledger.json" });
    expect([res.headers.get("cache-control"), await res.json()]).toEqual(["no-store", { entries }]);
  });

  it("nothing to show for a missing file, a directory, no entries or broken JSON", async () => {
    getContent.mockRejectedValueOnce(Object.assign(new Error("Not Found"), { status: 404 }));
    getContent.mockResolvedValueOnce({ data: [] });
    getContent.mockResolvedValueOnce(file("{}"));
    getContent.mockResolvedValueOnce(file("{not json"));
    getContent.mockRejectedValueOnce(Object.assign(new Error("boom"), { status: 500 }));
    for (let i = 0; i < 5; i++) {
      expect(await (await GET(req())).json()).toEqual({ entries: [] });
    }
  });
});
