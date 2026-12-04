import { agentFetch } from "@/lib/agent-client";
import { jsonOrError, sessionGet, sessionPath } from "@/lib/session-route";

/**
 * Overview-tab fix (2026-09-22): server-computed per-stage/per-rebuild-placement duration+cost
 * summary, proxying the agent's `GET /sessions/{session_id}/events/summary`
 * (sessions_api.py's get_session_summary). Same auth/ownership gate as the sibling
 * `[sessionId]/events/route.ts` right next to this file (lib/session-route.ts).
 */
export const GET = sessionGet(async ({ sessionId }) =>
  jsonOrError(await agentFetch(sessionPath(sessionId, "events/summary")), "failed to fetch summary"),
);
