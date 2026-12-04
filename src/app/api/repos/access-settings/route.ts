import { proxyRepoWrite } from "@/lib/api-proxy";

/**
 * The one repository access-settings write (agent's PUT /repo-access-settings): sign-in mode,
 * anonymous-route allowlist, role catalog and test users. The agent validates everything and asks
 * GitHub itself what the caller may do. A section left out stays as stored.
 */
export async function PUT(request: Request) {
  return proxyRepoWrite<{
    owner?: string;
    repo?: string;
    authMode?: string;
    anonymousRoutes?: string[];
    roles?: unknown[];
    testUsers?: unknown[];
  }>(request, "PUT", "repo-access-settings", (body, githubToken) => ({
    owner: body.owner,
    repo: body.repo,
    github_token: githubToken,
    // JSON.stringify drops undefined sections, so the agent keeps them as stored.
    auth_mode: body.authMode,
    anonymous_routes: body.anonymousRoutes,
    roles: body.roles,
    test_users: body.testUsers,
  }));
}
