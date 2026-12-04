import { proxyRepoGet } from "@/lib/api-proxy";

/**
 * The repository Settings page's view model (agent's GET /repo-settings-view): every section, its
 * rules and its words, built by the agent. Repo-scoped, so repo access gates it. The caller's GitHub
 * token goes in a header (never the URL) so the agent can ask GitHub whether they are an admin.
 */
export async function GET(request: Request) {
  return proxyRepoGet(request, "repo-settings-view", true);
}
