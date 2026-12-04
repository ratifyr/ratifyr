import { proxyRepoGet } from "@/lib/api-proxy";

/**
 * Per-repo application-auth posture proxy (agent's /repo-auth-settings). Repo-scoped, not
 * per-user: the generated app's auth requirement is a property of the codebase. Unlike the per-user
 * vault row, this table is (owner, repo)-keyed, so repo access gates the read -- otherwise any
 * signed-in user could read another team's auth posture and anonymous-route list.
 */
export async function GET(request: Request) {
  return proxyRepoGet(request, "repo-auth-settings");
}
