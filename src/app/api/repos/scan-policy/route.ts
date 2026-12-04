import { proxyRepoWrite } from "@/lib/api-proxy";

/**
 * A repository admin's scan policy (agent's PUT /repo-scan-policy): the whole policy document
 * `{version, scopes}`. The agent validates it, asks GitHub itself whether the caller is an admin, and
 * records who changed it from GitHub, never from this body.
 */
export async function PUT(request: Request) {
  return proxyRepoWrite<{ owner?: string; repo?: string; policy?: unknown }>(
    request,
    "PUT",
    "repo-scan-policy",
    ({ owner, repo, policy }, githubToken) => ({ owner, repo, github_token: githubToken, policy }),
  );
}
