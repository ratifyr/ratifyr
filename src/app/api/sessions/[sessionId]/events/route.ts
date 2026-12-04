import { agentFetch } from "@/lib/agent-client";
import { jsonOrError, sessionGet, sessionPath } from "@/lib/session-route";

/**
 * This session's durable event history (Part 2 Task 8's EventLogView) -- the fetch-based fallback
 * for a finished run or a fresh page load/reconnect, since the live AG-UI custom-event channel
 * (Task 2) only delivers events while this browser tab is watching an actively-running turn.
 * Proxies to the agent's `GET /sessions/{session_id}/events` (sessions_api.py), which itself keys
 * off session_id rather than a stored run_id -- see that route's own docstring for why (a session
 * can accumulate more than one run_id across resumes). Same auth/ownership gate as
 * `[sessionId]/route.ts` right next to this file (lib/session-route.ts).
 */
export const GET = sessionGet(async ({ sessionId }) =>
  jsonOrError(await agentFetch(sessionPath(sessionId, "events")), "failed to fetch events"),
);
