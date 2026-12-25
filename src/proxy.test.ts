import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

// auth() is stubbed to hand back the handler, so the proxy's own routing is what is tested.
vi.mock("@/auth", () => ({ auth: (handler: unknown) => handler }));
import proxy from "./proxy";

type Handler = (req: NextRequest & { auth: unknown }) => Response | undefined;
const run = (path: string, session: unknown = null) =>
  (proxy as unknown as Handler)(Object.assign(new NextRequest(`http://localhost${path}`), { auth: session }));
const rewriteTarget = (res: Response | undefined) => res?.headers.get("x-middleware-rewrite") ?? null;

describe("AIDW_COMING_SOON", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("rewrites every route to /coming-soon, signed in or not", () => {
    vi.stubEnv("AIDW_COMING_SOON", "1");
    // A dot first or last in a top-level name is no extension: "/.env" and "/robots." are routes, not files.
    for (const path of ["/select", "/", "/api/sessions", "/tickets/a/b", "/tickets/org/my.repo", "/api/x.json", "/.env", "/robots."]) {
      expect(rewriteTarget(run(path, { user: {} }))).toBe("http://localhost/coming-soon");
    }
  });

  it("leaves /coming-soon, Next assets, public files and /api/health alone", () => {
    vi.stubEnv("AIDW_COMING_SOON", "1");
    // Several dots (the first one decides), and a name that starts with a dot but has another one later.
    for (const path of ["/coming-soon", "/_next/static/a.js", "/favicon.ico", "/third-party-notices.txt", "/fonts/OFL.txt", "/brand/logo.svg", "/api/health", "/site.v2.webmanifest", "/.well.known"]) {
      expect(rewriteTarget(run(path))).toBeNull();
    }
  });

  it("changes nothing without the flag", () => {
    expect(run("/select")?.status).toBe(307); // the normal signed-out redirect
    expect(rewriteTarget(run("/select", { user: {} }))).toBeNull();
  });
});

describe("Content-Security-Policy", () => {
  afterEach(() => vi.unstubAllEnvs());
  const csp = (res: Response | undefined) => res?.headers.get("content-security-policy") ?? null;
  // The copy Next reads the nonce from travels as an overridden request header.
  const requestCsp = (res: Response | undefined) => res?.headers.get("x-middleware-request-content-security-policy") ?? null;

  it("gives every page a fresh nonce, on the answer and on the request Next renders", () => {
    const [a, b] = [run("/", null), run("/select", { user: {} })];
    for (const res of [a, b]) {
      expect(csp(res)).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'(;|$)/);
      expect(requestCsp(res)).toBe(csp(res));
    }
    expect(csp(a)).not.toBe(csp(b));
    expect(csp(a)).toContain("frame-ancestors 'none'");
    expect(csp(a)).toContain("form-action 'self' https://github.com");
    expect(csp(a)).not.toContain("unsafe-eval");
  });

  it("covers the coming-soon rewrite, and leaves redirects to next.config's headers", () => {
    vi.stubEnv("AIDW_COMING_SOON", "1");
    const res = run("/select");
    expect(rewriteTarget(res)).toBe("http://localhost/coming-soon");
    expect(requestCsp(res)).toBe(csp(res));
    vi.unstubAllEnvs();
    expect(csp(run("/select"))).toBeNull(); // the signed-out 307
  });

  it("leaves an API answer's own headers alone", () => {
    // /api/github/raw and /api/health-reports/* answer with "default-src 'none'; sandbox"; the page policy must not replace it.
    for (const path of ["/api/github/raw", "/api/health-reports/j1", "/api/auth/session"]) {
      expect(run(path, { user: {} })).toBeUndefined();
    }
    expect(csp(run("/api/sessions"))).toBeNull(); // signed out: the 401
  });

  it("allows eval only in development, for React's dev tools", async () => {
    const { contentSecurityPolicy } = await import("./proxy");
    expect(contentSecurityPolicy("n", true)).toContain("'nonce-n' 'strict-dynamic' 'unsafe-eval'");
    expect(contentSecurityPolicy("n", false)).not.toContain("unsafe-eval");
  });

  it("allows inline styles only in development, for Next's dev overlay", async () => {
    const { contentSecurityPolicy } = await import("./proxy");
    expect(contentSecurityPolicy("n", false)).toContain("style-src 'self';");
    expect(contentSecurityPolicy("n", false)).not.toContain("unsafe-inline");
    expect(contentSecurityPolicy("n", true)).toContain("style-src 'self' 'unsafe-inline';");
  });
});
