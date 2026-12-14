import { beforeEach, describe, expect, it, vi } from "vitest";

const githubConnected = vi.fn();
const paginate = vi.fn();
const listBranches = vi.fn();
vi.mock("@/lib/github", () => ({
  githubConnected: () => githubConnected(),
  getOctokit: async () => ({ paginate, rest: { repos: { listBranches } } }),
}));

import { GET } from "./route";

const req = (q: string) => new Request(`http://localhost/api/github/branches${q}`);

describe("GET /api/github/branches", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    githubConnected.mockResolvedValue(true);
    paginate.mockResolvedValue([{ name: "main", commit: { sha: "x" } }, { name: "dev" }]);
  });

  it("400 without owner or repo", async () => {
    expect((await GET(req("?owner=o"))).status).toBe(400);
    expect((await GET(req("?repo=r"))).status).toBe(400);
  });

  it("401 github_not_connected without a token", async () => {
    githubConnected.mockResolvedValue(false);
    const res = await GET(req("?owner=o&repo=r"));
    expect([res.status, await res.json()]).toEqual([401, { error: "github_not_connected" }]);
    expect(paginate).not.toHaveBeenCalled();
  });

  it("lists branch names with the caller's own token (GitHub enforces repo access)", async () => {
    const res = await GET(req("?owner=o&repo=r"));
    expect(paginate).toHaveBeenCalledWith(listBranches, { owner: "o", repo: "r", per_page: 100 });
    expect(await res.json()).toEqual({ branches: [{ name: "main" }, { name: "dev" }] });
  });
});
