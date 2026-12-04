import { agentFetch } from "@/lib/agent-client";
import { sessionGet, sessionPath, streamPassthrough } from "@/lib/session-route";

/**
 * SSE passthrough for `[sessionId]/route.ts` right next to this file -- same auth/ownership gate
 * (checked once, here, at connect -- not re-checked for the life of the connection, which is why
 * the agent's own stream_session_row enforces a max connection duration), but streams instead of
 * buffering to JSON so the frontend gets pushed updates instead of polling every 10s.
 */
export const GET = sessionGet(async ({ sessionId }) =>
  streamPassthrough(await agentFetch(sessionPath(sessionId, "stream"))),
);
