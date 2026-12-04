import { proxyRepoGet } from "@/lib/api-proxy";

/**
 * Per-repo test users proxy (agent's /repo-test-users). Repo-scoped, so hasRepoAccess gates it.
 * No passwords ever cross this boundary -- only name/email/roles.
 */
export async function GET(request: Request) {
  return proxyRepoGet(request, "repo-test-users");
}
