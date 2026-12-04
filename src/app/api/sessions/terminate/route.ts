import { agentFetch } from "@/lib/agent-client";
import { proxySessionAction } from "@/lib/api-proxy";

/**
 * Manual "stop container" proxy (WorkspaceHeader's connection indicator). Forwards to the agent's
 * existing DELETE /sessions/{id} (terminate_session) -- same explicit-close path SessionHistory's
 * teardown already uses elsewhere, which discards the sandbox AND its persistent workspace
 * volume (idle reaps deliberately keep the workspace; an explicit stop does not). Authorization
 * mirrors the other session-scoped routes: same repo-access check as resuming a session.
 */
export async function POST(request: Request) {
  return proxySessionAction(request, (sessionId) =>
    agentFetch(`sessions/${encodeURIComponent(sessionId)}`, { method: "DELETE" }),
  );
}
