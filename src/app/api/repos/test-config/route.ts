import { proxyRepoGet, proxyRepoWrite } from "@/lib/api-proxy";

/**
 * Per-repo app configuration list proxy (agent's /repo-test-config). Repo-scoped, not per-user, so
 * hasRepoAccess gates GET as well as PUT -- otherwise any signed-in user could read another team's
 * config keys. Names, kinds and ordinary values only: a secret's value is written through
 * ./secret and never comes back; removing an entry is ./entry, with its typed confirmation.
 */
export async function GET(request: Request) {
  return proxyRepoGet(request, "repo-test-config");
}

export async function PUT(request: Request) {
  return proxyRepoWrite<{ owner?: string; repo?: string; entries?: unknown[] }>(
    request,
    "PUT",
    "repo-test-config",
    ({ owner, repo, entries }, githubToken) => ({ owner, repo, github_token: githubToken, entries: entries ?? [] }),
  );
}
