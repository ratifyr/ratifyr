import { NextResponse } from "next/server";
import { agentFetch } from "@/lib/agent-client";
import { sealedPage } from "@/lib/sealed-page";
import { sessionGet, sessionPath } from "@/lib/session-route";

/** One Plan wireframe (the draft's, else the approved Plan's) as a sealed page (src/lib/sealed-page.ts): the Plan
 * tab's thumbnail frames it and its full-size link opens it. */
export const GET = sessionGet<{ sessionId: string; screen: string }>(async ({ sessionId, screen }) => {
  const response = await agentFetch(sessionPath(sessionId, `plan-wireframes/${encodeURIComponent(screen)}`), { cache: "no-store" });
  const body = response.ok ? ((await response.json().catch(() => ({}))) as { html?: unknown }) : {};
  if (typeof body.html !== "string") return NextResponse.json({ error: "not found" }, { status: 404 });
  return sealedPage(body.html);
});
