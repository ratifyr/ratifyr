import { NextResponse, type NextRequest } from "next/server";
import { auth } from "@/auth";

// The third-party notices are linked from the footer of every page, signed in or not.
const PUBLIC_PATHS = new Set(["/", "/third-party-notices.txt"]);

// Duplicated (not imported from lib/e2e.ts) on purpose: this runs in the edge middleware bundle,
// which should stay dependency-free. Same conjunctive guard -- E2E mode can never be production.
const E2E_MODE = process.env.AIDW_E2E_MODE === "1" && process.env.NODE_ENV !== "production";

// A file served from public/ or an app file-convention image: a top-level name with an extension, or
// under the two public/ folders. Dotted route segments (/tickets/org/my.repo, /api/x.json) are not files.
// "An extension" = a dot after the name's first character with something after it; matched as the first such dot
// ([^/.]* cannot overlap \.), so the match is linear in the path's length.
const STATIC_FILE = /^(?:\/[^/][^/.]*\.[^/]+|\/(?:brand|fonts)\/.+)$/;

// The frozen hosted site (set per deploy target): everything but the page itself, Next's assets, public
// files and the health probe shows /coming-soon. Read per request so a
// test can flip it; before the E2E bypass and the sign-in check, so a session changes nothing.
const comingSoonOnly = (pathname: string) =>
  process.env.AIDW_COMING_SOON === "1" &&
  pathname !== "/coming-soon" &&
  pathname !== "/api/health" &&
  !pathname.startsWith("/_next/") &&
  !STATIC_FILE.test(pathname);

// Where the sign-in form may send the browser: GitHub's sign-in page (or GitHub Enterprise's).
const SIGN_IN_ORIGIN = (() => {
  try {
    return new URL(process.env.AUTH_GITHUB_ENTERPRISE_URL || "https://github.com").origin;
  } catch {
    return "https://github.com";
  }
})();

/** The Content-Security-Policy for one request. Scripts run only with this request's nonce: Next reads it from
 * the request's copy of the header and puts it on its own scripts (the root layout renders every page per
 * request, so no page is prerendered without one), and 'strict-dynamic' lets those load the rest. Styles come
 * only from the app's stylesheets: no inline <style> and no style attribute (a component sets a computed style
 * through the CSSOM, src/lib/style-ref.ts; plan diagrams are images; wireframes and reports are sealed pages,
 * src/lib/sealed-page.ts). Development allows inline styles for Next's dev overlay. */
export function contentSecurityPolicy(nonce: string, dev = process.env.NODE_ENV === "development"): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self'${dev ? " 'unsafe-inline'" : ""}`,
    "img-src 'self' data: blob:",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    `form-action 'self' ${SIGN_IN_ORIGIN}`,
    "frame-ancestors 'none'",
  ].join("; ");
}

// Every answer carries the policy; a request that goes on to a page also hands Next the nonce.
function withCsp(req: NextRequest, answer?: (init: { request: { headers: Headers } }) => NextResponse): NextResponse {
  const csp = contentSecurityPolicy(btoa(crypto.randomUUID()));
  const headers = new Headers(req.headers);
  headers.set("Content-Security-Policy", csp);
  const res = answer ? answer({ request: { headers } }) : NextResponse.next({ request: { headers } });
  res.headers.set("Content-Security-Policy", csp);
  return res;
}

// A page gets the policy. An API answer keeps its own headers: the routes that serve repository files and reports
// set a stricter policy of their own (default-src 'none'; sandbox), which the page policy would replace.
const page = (req: NextRequest) => (req.nextUrl.pathname.startsWith("/api/") ? undefined : withCsp(req));

export default auth((req) => {
  const { pathname } = req.nextUrl;
  if (comingSoonOnly(pathname)) return withCsp(req, (init) => NextResponse.rewrite(new URL("/coming-soon", req.nextUrl), init));
  if (E2E_MODE) return page(req);
  if (PUBLIC_PATHS.has(pathname) || pathname.startsWith("/api/auth")) return page(req);

  if (!req.auth) {
    if (pathname.startsWith("/api/")) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }
    return NextResponse.redirect(new URL("/", req.nextUrl.origin));
  }
  return page(req);
});

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)"],
};
