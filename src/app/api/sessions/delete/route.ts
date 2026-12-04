import { getServerAuthToken } from "@/auth";
import { agentFetch } from "@/lib/agent-client";
import { proxySessionAction } from "@/lib/api-proxy";
import { githubAccessToken } from "@/lib/e2e";

/**
 * Full purge (SessionHistory's "Delete" button): stops the container if one is running, deletes
 * the session's own GitHub work branch, and removes its history row entirely -- distinct from
 * "Stop container" (WorkspaceHeader), which only tears down the sandbox and keeps everything
 * else. Forwards the CALLER's live GitHub token so the agent can delete the branch even for a
 * long-idle session whose in-memory push-token cache is long gone.
 */
export async function POST(request: Request) {
  return proxySessionAction(request, async (sessionId) => {
    const githubToken = githubAccessToken(await getServerAuthToken());
    return agentFetch(`sessions/${encodeURIComponent(sessionId)}/delete`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ github_token: githubToken ?? "" }),
    });
  });
}
