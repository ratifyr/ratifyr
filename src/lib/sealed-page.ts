import "server-only";
import { NextResponse } from "next/server";

/**
 * A page the app frames but must not trust: a wireframe the plan's model wrote, or a Metrics Report that carries
 * repo- and model-controlled text. Served from the app's origin with a policy of its own, because a srcdoc or blob:
 * frame takes the app page's policy, which allows no inline style. `sandbox` gives the page an opaque origin and no
 * script, form or navigation of the app; it may use only its inline styles and data: images, and only the app may
 * frame it. next.config's X-Frame-Options: DENY still goes on the answer (it wins over a route's own value), and a
 * browser ignores it when frame-ancestors is present (measured on a production build). A report's
 * `target="_blank"` links need `popups`.
 */
export function sealedPageCsp(popups: boolean): string {
  return [
    popups ? "sandbox allow-popups allow-popups-to-escape-sandbox" : "sandbox",
    "default-src 'none'",
    "img-src data:",
    "style-src 'unsafe-inline'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'self'",
  ].join("; ");
}

export function sealedPage(html: string, { popups = false }: { popups?: boolean } = {}): NextResponse {
  return new NextResponse(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": sealedPageCsp(popups),
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "private, no-store",
    },
  });
}
