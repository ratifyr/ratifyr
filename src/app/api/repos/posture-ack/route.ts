import { proxyRepoWrite } from "@/lib/api-proxy";

/**
 * The one-time sign-in acknowledgment from Repository Settings (agent's PUT /repo-posture-ack,
 * push-level). The agent checks the caller's rights with their own GitHub token and records who
 * acknowledged from GitHub, never from this body.
 */
export async function PUT(request: Request) {
  return proxyRepoWrite(request, "PUT", "repo-posture-ack", ({ owner, repo }, githubToken) => ({
    owner,
    repo,
    github_token: githubToken,
  }));
}
