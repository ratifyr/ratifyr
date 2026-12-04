import { agentFetch } from "@/lib/agent-client";
import { jsonPassthrough, sessionGet, sessionPath } from "@/lib/session-route";

/**
 * Passthrough for the agent's read-only checkpoint peek (sessions_api.get_checkpoint_state) --
 * same auth/ownership gate as `[sessionId]/route.ts` right next to this file. Lets the workflow
 * page hydrate `agent.state` (via `agent.setState`) for a session nothing is currently driving,
 * without ever calling `runAgent`.
 */
export const GET = sessionGet(async ({ sessionId }) =>
  jsonPassthrough(await agentFetch(sessionPath(sessionId, "checkpoint-state"))),
);
