import { NextResponse } from "next/server";
import { agentFetch } from "@/lib/agent-client";
import { sealedPage } from "@/lib/sealed-page";
import { sessionGet, sessionPath } from "@/lib/session-route";

/** The Report tab's frame: the stored Metrics Report as a sealed page (src/lib/sealed-page.ts), so its own stylesheet
 * applies. 404 while there is none; the tab asks `../` (JSON) first and frames this only when a report exists. */
export const GET = sessionGet(async ({ sessionId }) => {
  const response = await agentFetch(sessionPath(sessionId, "metrics-report"), { cache: "no-store" });
  const body = response.ok ? ((await response.json().catch(() => ({}))) as { html?: string | null }) : {};
  if (typeof body.html !== "string") return NextResponse.json({ error: "not found" }, { status: 404 });
  return sealedPage(body.html, { popups: true });
});
