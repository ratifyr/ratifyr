import { NextResponse } from "next/server";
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

export default auth((req) => {
  const { pathname } = req.nextUrl;
  if (comingSoonOnly(pathname)) return NextResponse.rewrite(new URL("/coming-soon", req.nextUrl));
  if (E2E_MODE) return;
  if (PUBLIC_PATHS.has(pathname) || pathname.startsWith("/api/auth")) return;

  if (!req.auth) {
    if (pathname.startsWith("/api/")) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }
    return NextResponse.redirect(new URL("/", req.nextUrl.origin));
  }
});

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)"],
};
