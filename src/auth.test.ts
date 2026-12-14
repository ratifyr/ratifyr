import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { JWT } from "next-auth/jwt";

// NextAuth itself (the provider round trip, handlers, auth()) needs a live GitHub; it is stubbed so the
// config it receives can be tested: the sign-in gate, the jwt/session callbacks, and the server helpers.
type Callbacks = {
  signIn: (p: { account?: unknown; profile?: unknown }) => Promise<boolean>;
  jwt: (p: { token: JWT; account?: unknown; profile?: unknown }) => Promise<JWT | null>;
  session: (p: { session: Record<string, unknown>; token: JWT }) => Promise<Record<string, unknown>>;
};
const captured = vi.hoisted(() => ({ config: null as null | { providers: { opts: Record<string, unknown> }[]; callbacks: Callbacks } }));
vi.mock("next-auth", () => ({
  default: (config: typeof captured.config) => {
    captured.config = config;
    return { handlers: {}, auth: vi.fn(), signIn: vi.fn(), signOut: vi.fn() };
  },
}));
vi.mock("next-auth/providers/github", () => ({ default: (opts: Record<string, unknown>) => ({ id: "github", opts }) }));
const getToken = vi.fn();
vi.mock("next-auth/jwt", () => ({ getToken: (...args: unknown[]) => getToken(...args) }));
const cookieJar = vi.hoisted(() => ({ list: [] as { name: string; value: string }[] }));
vi.mock("next/headers", () => ({ cookies: async () => ({ getAll: () => cookieJar.list }) }));
const agentFetch = vi.fn();
vi.mock("@/lib/agent-client", () => ({ agentFetch: (...args: unknown[]) => agentFetch(...args) }));
const settings = vi.hoisted(() => ({ value: {} as Record<string, string | undefined> }));
vi.mock("@/lib/access-settings", () => ({ accessSettings: async () => settings.value }));

const fetchMock = vi.fn();
const now = () => Math.floor(Date.now() / 1000);
const github = { provider: "github", access_token: "gh-token-placeholder", providerAccountId: "1" };

async function load(env: Record<string, string> = {}) {
  vi.resetModules();
  vi.stubEnv("AUTH_GITHUB_ID", "client-id-placeholder");
  vi.stubEnv("AUTH_GITHUB_SECRET", "client-secret-placeholder");
  vi.stubEnv("AUTH_SECRET", "auth-secret-placeholder");
  for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
  const mod = await import("@/auth");
  return { mod, callbacks: captured.config!.callbacks, provider: captured.config!.providers[0].opts };
}

/** Routes the stubbed global fetch: the token refresh endpoint and the org-membership endpoint. */
function githubAnswers({ refresh, membership }: { refresh?: () => Response; membership?: () => Response }) {
  fetchMock.mockImplementation(async (url: string) => {
    if (url.includes("/login/oauth/access_token") && refresh) return refresh();
    if (url.includes("/user/memberships/orgs/") && membership) return membership();
    throw new Error(`unexpected fetch ${url}`);
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  cookieJar.list = [];
  settings.value = {};
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("getServerAuthToken", () => {
  it("null without cookies (getToken never runs)", async () => {
    const { mod } = await load();
    expect(await mod.getServerAuthToken()).toBeNull();
    expect(getToken).not.toHaveBeenCalled();
  });

  it("tries the __Secure- cookie first, then the plain one", async () => {
    const { mod } = await load();
    cookieJar.list = [{ name: "a", value: "1" }, { name: "b", value: "2" }];
    getToken.mockResolvedValueOnce(null).mockResolvedValueOnce({ login: "octo-user" });
    expect(await mod.getServerAuthToken()).toEqual({ login: "octo-user" });
    expect(getToken.mock.calls.map(([arg]) => arg.secureCookie)).toEqual([true, false]);
    expect(getToken.mock.calls[0][0]).toMatchObject({ req: { headers: { cookie: "a=1; b=2" } }, secret: "auth-secret-placeholder" });
  });

  it("null when neither cookie decrypts", async () => {
    const { mod } = await load();
    cookieJar.list = [{ name: "a", value: "1" }];
    getToken.mockResolvedValue(null);
    expect(await mod.getServerAuthToken()).toBeNull();
  });
});

describe("auditIdentity / isAdminRequest", () => {
  it("auditIdentity: login, then GitHub id, else undefined", async () => {
    const { mod } = await load();
    expect(mod.auditIdentity({ login: "octo-user", githubId: "1" })).toBe("octo-user");
    expect(mod.auditIdentity({ githubId: "1" })).toBe("1");
    expect(mod.auditIdentity(null)).toBeUndefined();
  });

  it("isAdminRequest: false signed out; true only for a listed admin", async () => {
    const { mod } = await load();
    expect(await mod.isAdminRequest()).toBe(false);
    cookieJar.list = [{ name: "a", value: "1" }];
    getToken.mockResolvedValue({ githubId: "2", login: "octo-user" });
    settings.value = { adminLogins: "id:1" };
    expect(await mod.isAdminRequest()).toBe(false);
    settings.value = { adminLogins: "id:2" };
    expect(await mod.isAdminRequest()).toBe(true);
  });
});

describe("signIn callback", () => {
  it("open when no allowlist is set", async () => {
    const { callbacks } = await load();
    expect(await callbacks.signIn({ account: github, profile: { login: "octo-user" } })).toBe(true);
  });

  it("with a login allowlist: only listed ids/logins", async () => {
    const { callbacks } = await load();
    settings.value = { allowedLogins: "id:1" };
    expect(await callbacks.signIn({ account: github, profile: { login: "octo-user" } })).toBe(true);
    expect(await callbacks.signIn({ account: { ...github, providerAccountId: "9" }, profile: { login: "other" } })).toBe(false);
  });

  it("with an org allowlist: an active member gets in; GitHub unreachable refuses", async () => {
    const { callbacks } = await load();
    settings.value = { allowedOrgs: "octo-org" };
    githubAnswers({ membership: () => Response.json({ state: "active", role: "member" }) });
    expect(await callbacks.signIn({ account: github, profile: { login: "octo-user" } })).toBe(true);
    githubAnswers({ membership: () => new Response(null, { status: 503 }) });
    expect(await callbacks.signIn({ account: github, profile: { login: "octo-user" } })).toBe(false);
  });
});

describe("jwt callback: sign-in event", () => {
  it("copies the GitHub account onto the JWT and stamps the org check", async () => {
    const { callbacks } = await load();
    settings.value = { adminOrg: "octo-org" };
    githubAnswers({ membership: () => Response.json({ state: "active", role: "admin" }) });
    const account = { ...github, refresh_token: "gh-refresh-placeholder", expires_at: 123, refresh_token_expires_at: 456 };
    const token = await callbacks.jwt({ token: {}, account, profile: { login: "octo-user" } });
    expect(token).toMatchObject({
      accessToken: "gh-token-placeholder",
      githubId: "1",
      login: "octo-user",
      githubRefreshToken: "gh-refresh-placeholder",
      githubExpiresAt: 123,
      githubRefreshTokenExpiresAt: 456,
      allowedByOrg: false,
      adminByOrg: true,
    });
    expect(token?.accessCheckedAt).toBeGreaterThan(0);
    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe("Bearer gh-token-placeholder");
  });

  it("GitHub down at sign-in: no org result and no stamp", async () => {
    const { callbacks } = await load();
    settings.value = { adminOrg: "octo-org" };
    fetchMock.mockRejectedValue(new TypeError("network"));
    const token = await callbacks.jwt({ token: {}, account: github, profile: { login: "octo-user" } });
    expect(token?.accessCheckedAt).toBeUndefined();
    expect(token?.adminByOrg).toBeUndefined();
  });
});

describe("jwt callback: routine read", () => {
  const live = (over: Partial<JWT> = {}): JWT => ({ accessToken: "gh-token-placeholder", githubId: "1", login: "octo-user", accessCheckedAt: now(), ...over });

  it("a non-expiring token passes through untouched while still allowed", async () => {
    const { callbacks } = await load();
    const token = live();
    expect(await callbacks.jwt({ token })).toBe(token);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("signs out (null) someone removed from the allowlist", async () => {
    const { callbacks } = await load();
    settings.value = { allowedLogins: "id:2" };
    expect(await callbacks.jwt({ token: live() })).toBeNull();
  });

  it("re-checks a stale org result and drops a revoked membership", async () => {
    const { callbacks } = await load();
    settings.value = { allowedOrgs: "octo-org" };
    githubAnswers({ membership: () => new Response(null, { status: 404 }) });
    const stale = live({ allowedByOrg: true, accessCheckedAt: now() - 3600 });
    expect(await callbacks.jwt({ token: stale })).toBeNull();
    expect(stale.allowedByOrg).toBe(false);
  });

  it("refreshes a token about to expire and hands the new pair to the agent", async () => {
    const { callbacks } = await load();
    agentFetch.mockResolvedValue(Response.json({}));
    githubAnswers({
      refresh: () => Response.json({ access_token: "gh-new-placeholder", refresh_token: "gh-refresh-new", expires_in: 100, refresh_token_expires_in: 200 }),
    });
    const token = live({ githubRefreshToken: "gh-refresh-old", githubExpiresAt: now() + 60 });
    const out = await callbacks.jwt({ token });
    expect(out).toMatchObject({ accessToken: "gh-new-placeholder", githubRefreshToken: "gh-refresh-new" });
    expect(out!.githubExpiresAt).toBeGreaterThanOrEqual(now() + 99);
    expect(out!.githubRefreshTokenExpiresAt).toBeGreaterThanOrEqual(now() + 199);

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://github.com/login/oauth/access_token");
    const form = new URLSearchParams(init.body as URLSearchParams);
    expect([form.get("grant_type"), form.get("refresh_token"), form.get("client_id")]).toEqual(["refresh_token", "gh-refresh-old", "client-id-placeholder"]);

    expect(agentFetch).toHaveBeenCalledWith("github-tokens", expect.objectContaining({ method: "POST" }));
    expect(JSON.parse(agentFetch.mock.calls[0][1].body)).toMatchObject({
      github_id: "1",
      access_token: "gh-new-placeholder",
      refresh_token: "gh-refresh-new",
      login: "octo-user",
    });
  });

  it("an agent that cannot take the new pair does not break the refresh", async () => {
    const { callbacks } = await load();
    agentFetch.mockRejectedValue(new Error("down"));
    githubAnswers({ refresh: () => Response.json({ access_token: "gh-new-placeholder" }) });
    const out = await callbacks.jwt({ token: live({ githubRefreshToken: "gh-refresh-old", githubExpiresAt: now() + 60 }) });
    expect(out).toMatchObject({ accessToken: "gh-new-placeholder", githubRefreshToken: "gh-refresh-old" });
  });

  it("a refused refresh (spent or revoked) signs the user out", async () => {
    const { callbacks } = await load();
    githubAnswers({ refresh: () => Response.json({ error: "bad_refresh_token" }) });
    expect(await callbacks.jwt({ token: live({ githubRefreshToken: "gh-refresh-old", githubExpiresAt: now() + 60 }) })).toBeNull();
    expect(agentFetch).not.toHaveBeenCalled();
  });

  it("a network error keeps the old token for the next request to retry", async () => {
    const { callbacks } = await load();
    fetchMock.mockRejectedValue(new TypeError("network"));
    const token = live({ githubRefreshToken: "gh-refresh-old", githubExpiresAt: now() + 60 });
    expect(await callbacks.jwt({ token })).toBe(token);
    expect(token.accessToken).toBe("gh-token-placeholder");
  });

  it("a token with plenty of life left is not refreshed", async () => {
    const { callbacks } = await load();
    await callbacks.jwt({ token: live({ githubRefreshToken: "gh-refresh-old", githubExpiresAt: now() + 3600 }) });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("session callback", () => {
  it("copies identity only -- never a token -- and the live admin flag", async () => {
    const { callbacks } = await load();
    settings.value = { adminLogins: "id:1" };
    const session = await callbacks.session({
      session: {},
      token: { githubId: "1", login: "octo-user", accessToken: "gh-token-placeholder", githubRefreshToken: "gh-refresh-placeholder" },
    });
    expect(session).toEqual({ githubId: "1", login: "octo-user", githubConnected: true, isAdmin: true });
    const lapsed = await callbacks.session({ session: {}, token: { githubId: "2" } });
    expect(lapsed).toMatchObject({ githubConnected: false, isAdmin: false });
  });
});

describe("GitHub Enterprise Server", () => {
  it("points the provider and the refresh at the enterprise URL", async () => {
    const { callbacks, provider } = await load({ AUTH_GITHUB_ENTERPRISE_URL: "https://ghe.example.com//" });
    expect(provider.enterprise).toEqual({ baseUrl: "https://ghe.example.com" });
    githubAnswers({ refresh: () => Response.json({ error: "bad_refresh_token" }) });
    await callbacks.jwt({ token: { accessToken: "gh-token-placeholder", githubRefreshToken: "r", githubExpiresAt: now() } });
    expect(fetchMock.mock.calls[0][0]).toBe("https://ghe.example.com/login/oauth/access_token");
  });

  it("github.com: no enterprise block", async () => {
    const { provider } = await load();
    expect(provider.enterprise).toBeUndefined();
  });
});
