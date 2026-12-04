import { proxyRepoWrite } from "@/lib/api-proxy";

/**
 * Removes one entry from the repo's app configuration (agent's DELETE /repo-test-config/entry).
 * `confirm` is what the person typed; the agent decides whether it matches.
 */
export async function DELETE(request: Request) {
  return proxyRepoWrite<{ owner?: string; repo?: string; envName?: string; confirm?: string }>(
    request,
    "DELETE",
    "repo-test-config/entry",
    ({ owner, repo, envName, confirm }, githubToken) => ({
      owner,
      repo,
      github_token: githubToken,
      env_name: envName,
      confirm,
    }),
    ({ owner, repo, envName, confirm }) =>
      owner && repo && envName && typeof confirm === "string" ? null : "owner, repo, envName and confirm are required",
  );
}
