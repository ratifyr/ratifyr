import { beforeEach, describe, expect, it, vi } from "vitest";

const isAuthenticated = vi.fn();
const getAuthorizedSession = vi.fn();
vi.mock("@/lib/session-access", () => ({
  isAuthenticated: () => isAuthenticated(),
  getAuthorizedSession: (id: string) => getAuthorizedSession(id),
}));

import { GET } from "./route";

const row = { session_id: "s-1", owner: "o", repo: "r", work_branch: "work/s-1" };
const call = (sessionId = "s-1") => GET(new Request(`http://localhost/api/sessions/${sessionId}`), { params: Promise.resolve({ sessionId }) });

describe("GET /api/sessions/[sessionId]", () => {
  beforeEach(() => {
    isAuthenticated.mockResolvedValue(true);
    getAuthorizedSession.mockResolvedValue(row);
  });

  it("401 signed out", async () => {
    isAuthenticated.mockResolvedValue(false);
    expect((await call()).status).toBe(401);
  });

  it("404 -- not a distinguishable 403 -- for a session on a repo the caller cannot see", async () => {
    getAuthorizedSession.mockResolvedValue(null);
    const res = await call("someone-elses");
    expect([res.status, await res.json()]).toEqual([404, { error: "not found" }]);
    expect(getAuthorizedSession).toHaveBeenCalledWith("someone-elses");
  });

  it("the authorized row", async () => {
    expect(await (await call()).json()).toEqual(row);
  });
});
