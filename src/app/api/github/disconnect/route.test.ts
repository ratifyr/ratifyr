import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));

import { POST } from "./route";

const fetchMock = vi.fn();

describe("POST /api/github/disconnect", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal("fetch", fetchMock);
    vi.stubEnv("AUTH_GITHUB_ID", "client-id-placeholder");
    vi.stubEnv("AUTH_GITHUB_SECRET", "client-secret-placeholder");
    vi.stubEnv("AUTH_GITHUB_ENTERPRISE_URL", "");
    getServerAuthToken.mockResolvedValue({ githubId: "1", accessToken: "gh-token-placeholder" });
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  it("401 when not signed in", async () => {
    getServerAuthToken.mockResolvedValue(null);
    expect((await POST()).status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("409 with no token or no app credentials to revoke with", async () => {
    getServerAuthToken.mockResolvedValueOnce({ githubId: "1" });
    expect((await POST()).status).toBe(409);
    vi.stubEnv("AUTH_GITHUB_SECRET", "");
    expect((await POST()).status).toBe(409);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("revokes the caller's own grant with the app's basic auth", async () => {
    const res = await POST();
    expect(await res.json()).toEqual({ ok: true });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.github.com/applications/client-id-placeholder/grant");
    expect(init.method).toBe("DELETE");
    expect(init.headers.Authorization).toBe(`Basic ${Buffer.from("client-id-placeholder:client-secret-placeholder").toString("base64")}`);
    expect(JSON.parse(init.body)).toEqual({ access_token: "gh-token-placeholder" });
  });

  it("an already-gone grant (404) still counts as disconnected", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 404 }));
    expect((await POST()).status).toBe(200);
  });

  it("502 when GitHub refuses or cannot be reached", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 422 }));
    const refused = await POST();
    expect([refused.status, (await refused.json()).detail]).toEqual([502, "GitHub refused the revocation (422)"]);
    fetchMock.mockRejectedValueOnce(new TypeError("network"));
    expect((await POST()).status).toBe(502);
  });

  it("uses the GitHub Enterprise API base when configured", async () => {
    vi.stubEnv("AUTH_GITHUB_ENTERPRISE_URL", "https://ghe.example.com/");
    await POST();
    expect(fetchMock.mock.calls[0][0]).toBe("https://ghe.example.com/api/v3/applications/client-id-placeholder/grant");
  });
});
