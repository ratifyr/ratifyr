import { agentFetch } from "@/lib/agent-client";
import { sessionGet, sessionPath, streamPassthrough } from "@/lib/session-route";

/**
 * SSE passthrough for `[sessionId]/events/route.ts` right next to this file -- same auth/
 * ownership gate as that route (and the same "checked once at connect" caveat -- see
 * `[sessionId]/stream/route.ts`'s own comment), but streams durable dbo.run_events rows as they
 * land instead of the frontend polling this same data every 15s.
 */
export const GET = sessionGet(async ({ sessionId }) =>
  streamPassthrough(await agentFetch(sessionPath(sessionId, "events/stream"))),
);
