import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";
import { headers } from "next/headers";
import { Suspense } from "react";
import "./globals.css";
import { Providers } from "./providers";
import { auth } from "@/auth";
import { BrandFooter } from "@/components/BrandFooter";
import { LicenseBanner, LicenseFooterLine } from "@/components/LicenseBanner";
import { WorkspaceHeader } from "@/components/WorkspaceHeader";
import { COMPANY, PRODUCT_NAME, TAGLINE } from "@/lib/brand";

// DESIGN.md §3.3/§7: headings in Noto Sans (the variable font covers the 600–700 the brand uses),
// display=swap; body text stays on the system stack (globals.css --font-sans), so this is the only
// webfont the app loads. Self-hosted (no request to Google at build or run time): the Latin subset of
// the variable font from @fontsource-variable/noto-sans 5.3.0 (npm sha512 e3ZuxzY9...), sha256
// 51ca196f..., OFL-1.1 -- public/fonts/OFL.txt.
const notoSans = localFont({
  src: "../fonts/noto-sans-latin-wght-normal.woff2",
  variable: "--font-noto-sans",
  weight: "100 900",
  display: "swap",
});

// Icons and the social preview are file conventions next to this file (favicon.ico, icon.png =
// favicon-32, apple-icon.png = app-icon-180, opengraph-image.png / twitter-image.png from
// scripts/generate-og-image.mjs) -- Next emits the tags itself (DESIGN.md §7, §21). metadataBase makes
// their URLs absolute: AUTH_URL when the deployment sets it, else the request's own origin.
export async function generateMetadata(): Promise<Metadata> {
  const title = `${PRODUCT_NAME} — ${COMPANY}`;
  return {
    metadataBase: await publicOrigin(),
    // §21: a route that sets a title reads "<page> · <product> — <company>".
    title: { default: title, template: `%s · ${title}` },
    description: TAGLINE,
    openGraph: { type: "website", siteName: PRODUCT_NAME, title, description: TAGLINE },
    twitter: { card: "summary_large_image", title, description: TAGLINE },
  };
}

async function publicOrigin(): Promise<URL | null> {
  const configured = process.env.AUTH_URL?.trim();
  if (configured) {
    try {
      return new URL(configured);
    } catch {
      // instrumentation refuses to start on a malformed AUTH_URL; fall through to the request
    }
  }
  // Forwarded headers count only behind a proxy the deployment trusts (AUTH_TRUST_HOST, Auth.js's own rule).
  const h = await headers();
  const trusted = Boolean(process.env.AUTH_TRUST_HOST);
  const host = (trusted && h.get("x-forwarded-host")) || h.get("host");
  const proto = (trusted && h.get("x-forwarded-proto")) || "http";
  try {
    return host ? new URL(`${proto}://${host}`) : null;
  } catch {
    return null;
  }
}

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#F6F3EC" }, // design-ok: <meta name="theme-color"> cannot read a CSS variable (Fog)
    { media: "(prefers-color-scheme: dark)", color: "#1A2332" }, // design-ok: same (Ink)
  ],
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const session = await auth();
  return (
    <html lang="en" className={`${notoSans.variable} h-full antialiased`}>
      <body className="h-full flex flex-col">
        {/* THE single page shape, for every route with no exceptions: a frozen header (always
            this exact component, never re-rendered per-page), a full-bleed, independently
            scrolling body, and the brand footer pinned below it. One place to change any of them
            -- a second copy is exactly how pages drifted out of sync with each other before. */}
        <Providers session={session}>
          <div className="flex h-full w-full flex-col overflow-hidden">
            {/* §26: a keyboard user's first Tab reaches this and skips the header. */}
            <a href="#main" className="ui-button-primary sr-only px-3 py-2 text-sm focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50">
              Skip to content
            </a>
            <div className="shrink-0">
              {/* Evaluation mode's banner (agent copy); streams in without holding the page. */}
              <Suspense fallback={null}>
                <LicenseBanner />
              </Suspense>
              <WorkspaceHeader />
            </div>
            {/* A div, not <main>: the pages render their own <main> landmark inside it. */}
            <div id="main" tabIndex={-1} className="min-h-0 flex-1 overflow-y-auto">
              {children}
            </div>
            <BrandFooter
              license={
                <Suspense fallback={null}>
                  <LicenseFooterLine />
                </Suspense>
              }
            />
          </div>
        </Providers>
      </body>
    </html>
  );
}
