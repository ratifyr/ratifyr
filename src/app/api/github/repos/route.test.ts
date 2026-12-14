import { beforeEach, describe, expect, it, vi } from "vitest";

const githubConnected = vi.fn();
const paginate = vi.fn();
const listForAuthenticatedUser = vi.fn();
vi.mock("@/lib/github", () => ({
  githubConnected: () => githubConnected(),
  getOctokit: async () => ({ paginate, rest: { repos: { listForAuthenticatedUser } } }),
}));

import { GET } from "./route";

describe("GET /api/github/repos", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    githubConnected.mockResolvedValue(true);
  });

  it("401 github_not_connected without a token", async () => {
    githubConnected.mockResolvedValue(false);
    const res = await GET();
    expect([res.status, await res.json()]).toEqual([401, { error: "github_not_connected" }]);
    expect(paginate).not.toHaveBeenCalled();
  });

  it("the caller's repos as summaries, with defaults for missing fields", async () => {
    paginate.mockResolvedValue([
      { owner: { login: "o" }, name: "r", full_name: "o/r", private: true, default_branch: "dev", updated_at: "2026-12-01T00:00:00Z" },
      { owner: { login: "o" }, name: "s", full_name: "o/s", private: false },
    ]);
    const res = await GET();
    expect(paginate).toHaveBeenCalledWith(listForAuthenticatedUser, {
      affiliation: "owner,collaborator,organization_member",
      sort: "updated",
      per_page: 100,
    });
    expect(await res.json()).toEqual({
      repos: [
        { owner: "o", repo: "r", fullName: "o/r", private: true, defaultBranch: "dev", updatedAt: "2026-12-01T00:00:00Z" },
        { owner: "o", repo: "s", fullName: "o/s", private: false, defaultBranch: "main", updatedAt: null },
      ],
    });
  });
});
