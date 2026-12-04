import { proxyRepoWrite } from "@/lib/api-proxy";

/**
 * A repository admin's security alert filters (agent's PUT /repo-zap-filters): the whole list of
 * `{rule_id, path, reason}` rows. The agent validates every row, asks GitHub itself whether the caller
 * is an admin, and records who changed what from GitHub, never from this body.
 */
export async function PUT(request: Request) {
  return proxyRepoWrite<{ owner?: string; repo?: string; filters?: unknown[] }>(
    request,
    "PUT",
    "repo-zap-filters",
    ({ owner, repo, filters }, githubToken) => ({ owner, repo, github_token: githubToken, filters }),
  );
}
