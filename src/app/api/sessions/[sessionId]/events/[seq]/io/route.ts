import { NextResponse } from "next/server";
import { agentFetch } from "@/lib/agent-client";
import { sessionGet, sessionPath } from "@/lib/session-route";

/**
 * Overview-tab redraft history (Workstream 3): on-demand fetch of one event's full input/output
 * text, proxying to the agent's `GET /sessions/{id}/events/{seq}/io` (sessions_api.py). Same
 * auth/ownership gate as `[sessionId]/events/stream/route.ts` right next to this file -- plain
 * JSON passthrough, not a stream, since this is a single request fired on hover, not a live feed.
 */
export const GET = sessionGet<{ sessionId: string; seq: string }>(async ({ sessionId, seq }) => {
  const response = await agentFetch(sessionPath(sessionId, `events/${encodeURIComponent(seq)}/io`));
  const body = await response.text();
  return new NextResponse(body, {
    status: response.status,
    headers: { "Content-Type": response.headers.get("content-type") ?? "application/json" },
  });
});
