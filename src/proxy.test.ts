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
