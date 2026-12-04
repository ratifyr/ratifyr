import { proxyRepoWrite } from "@/lib/api-proxy";

/**
 * Sets (a string) or clears (null) one secret in the repo's app configuration (agent's
 * PUT /repo-test-config/secret). Write-only: the agent answers `{set}` and never the value, and
 * this proxy never logs or echoes it.
 */
export async function PUT(request: Request) {
  return proxyRepoWrite<{ owner?: string; repo?: string; envName?: string; value?: unknown }>(
    request,
    "PUT",
    "repo-test-config/secret",
    ({ owner, repo, envName, value }, githubToken) => ({
      owner,
      repo,
      github_token: githubToken,
      env_name: envName,
      value,
    }),
    ({ owner, repo, envName, value }) =>
      owner && repo && envName && (typeof value === "string" || value === null)
        ? null
        : "owner, repo, envName and value (a string, or null to clear) are required",
  );
}
