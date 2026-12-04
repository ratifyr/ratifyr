import { blankToNull, proxyRepoGet, proxyRepoWrite } from "@/lib/api-proxy";

/**
 * Per-repo DESIGN.md override proxy (agent's /repo-design-settings). Repo-scoped, not per-user, so
 * hasRepoAccess gates GET as well as PUT -- same reasoning as ../test-config/route.ts.
 */
export async function GET(request: Request) {
  return proxyRepoGet(request, "repo-design-settings");
}

export async function PUT(request: Request) {
  return proxyRepoWrite<{ owner?: string; repo?: string; design_md?: string | null }>(
    request,
    "PUT",
    "repo-design-settings",
    ({ owner, repo, design_md }, githubToken) => ({
      owner,
      repo,
      design_md: blankToNull(design_md),
      github_token: githubToken,
    }),
  );
}
