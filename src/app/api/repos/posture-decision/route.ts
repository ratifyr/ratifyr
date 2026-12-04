import { proxyRepoWrite } from "@/lib/api-proxy";

/**
 * A repository admin's enforce/preserve decision for the repo's detected sign-in (agent's
 * PUT /repo-posture-decision). The agent checks admin rights with the caller's own GitHub token
 * and records who decided from GitHub, never from this body. `detectedFingerprint` is the detection
 * the page showed; the agent answers 409 when it has changed since (R27, R115).
 */
interface PostureDecisionBody {
  owner?: string;
  repo?: string;
  posture?: string;
  reason?: string;
  detectedFingerprint?: string;
}

export async function PUT(request: Request) {
  return proxyRepoWrite<PostureDecisionBody>(
    request,
    "PUT",
    "repo-posture-decision",
    (body, githubToken) => ({
      owner: body.owner,
      repo: body.repo,
      github_token: githubToken,
      posture: body.posture,
      reason: body.reason ?? "",
      detected_fingerprint: body.detectedFingerprint,
    }),
    (body) =>
      body.owner && body.repo && body.posture && body.detectedFingerprint
        ? null
        : "owner, repo, posture and detectedFingerprint are required",
  );
}
