import { NextResponse } from "next/server";
import { agentFetch } from "@/lib/agent-client";
import { sessionGet, sessionPath } from "@/lib/session-route";

const NO_STORE = { "Cache-Control": "no-store" };

/**
 * The stage tab strip (each tab's enabled flag, status tone and gate icon), built server-side
 * (agent/src/gate_view.py), proxying the agent's `GET /sessions/{session_id}/tabs`. Same auth
 * shape as the sibling events/summary route: 401 unauthenticated, 404 for both unknown and
 * inaccessible sessions -- every answer no-store.
 */
export const GET = sessionGet(async ({ sessionId }) => {
  const response = await agentFetch(sessionPath(sessionId, "tabs"));
  if (!response.ok) {
    return NextResponse.json({ detail: "tabs unavailable" }, { status: 502, headers: NO_STORE });
  }
  return NextResponse.json(await response.json(), { headers: NO_STORE });
}, NO_STORE);
