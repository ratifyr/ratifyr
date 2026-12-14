import "server-only";
import { NextResponse } from "next/server";
import { auth, getServerAuthToken } from "@/auth";
import { agentFetch } from "@/lib/agent-client";
import { E2E_GITHUB_ID, E2E_MODE, githubAccessToken } from "@/lib/e2e";

/** What the agent needs to (re)provision a session's sandbox, as its ProvisionRequest fields. */
export interface SandboxCredentials {
  /** Clones the repo and pushes the work branch. The browser never holds it -- read here, server-side. */
  github_token: string;
  /** Advisory only -- see session_store.py's module docstring. */
  user_login: string;
  /** The rest of an expiring token's pair (D14/R2): the agent keeps it and refreshes the token
   * itself during long runs. Empty for a non-expiring token (OAuth App, the E2E PAT). */
  github_id: string;
  github_refresh_token: string;
  github_expires_at: number | null;
  github_refresh_token_expires_at: number | null;
}

/** The caller's sandbox credentials, or null (-> 401) without a GitHub token and identity. Shared
 * by the provision route and the review route (which reconnects a sandbox an agent restart
 * dropped) so both forward exactly the same thing. E2E mode: the PAT fallback must have `repo`
 * read on the target repo. */
export async function sandboxCredentials(): Promise<SandboxCredentials | null> {
  const token = await getServerAuthToken();
  const accessToken = githubAccessToken(token);
  const githubId = token?.githubId ?? (E2E_MODE ? E2E_GITHUB_ID : undefined);
  if (!accessToken || !githubId) return null;
  return {
    github_token: accessToken,
    user_login: token?.login ?? (E2E_MODE ? E2E_GITHUB_ID : ""),
    github_id: githubId,
    github_refresh_token: token?.githubRefreshToken ?? "",
    github_expires_at: token?.githubExpiresAt ?? null,
    github_refresh_token_expires_at: token?.githubRefreshTokenExpiresAt ?? null,
  };
}
import { getOctokit, githubConnected } from "@/lib/github";
import type { Session } from "@/lib/session-types";

/**
 * True iff the caller's own GitHub token can read (owner, repo) -- GitHub returns 404 for both
 * "doesn't exist" and "no access", which is also the response shape wanted here (never confirm a
 * repo's existence to a caller who can't see it). This is the app's existing access model (every
 * repo the user acts on elsewhere is one their own token can list) applied to session data too --
 * gated by repo access, not by which user happens to have started a given session, since
 * teammates who can see a repo are meant to see/resume each other's sessions on it.
 *
 * With no GitHub token the caller can read no repo: false, never getOctokit's throw. A throw made an
 * existing session id answer 500 and an unknown one 404, which told the caller which ids exist.
 */
export async function hasRepoAccess(owner: string, repo: string): Promise<boolean> {
  if (!(await githubConnected())) return false;
  const octokit = await getOctokit();
  try {
    await octokit.rest.repos.get({ owner, repo });
    return true;
  } catch (error) {
    if ((error as { status?: number }).status === 404) return false;
    throw error;
  }
}

/**
 * Shared 403 gate for the repo-scoped settings routes (access-settings, posture-decision, posture-ack,
 * settings-view, auth-settings, test-config, test-users, vault, vault/selection) -- returns a ready
 * response when access fails, null when it passes.
 */
export async function requireRepoAccess(owner: string, repo: string): Promise<NextResponse | null> {
  if (await hasRepoAccess(owner, repo)) return null;
  return NextResponse.json({ detail: "You do not have access to this repository" }, { status: 403 });
}

/**
 * True iff the caller is signed in (or E2E_MODE's bypass applies). Deliberately returns a bare
 * boolean, not a response -- callers' 401 bodies differ (tech-stack-catalog's typed empty payload
 * vs. everyone else's `{ error: "Unauthorized" }`), so only the repeated condition is shared here.
 */
export async function isAuthenticated(): Promise<boolean> {
  const session = await auth();
  return session != null || E2E_MODE;
}

type SessionLookupResult =
  | { kind: "not_found" }
  | { kind: "denied" }
  | { kind: "authorized"; session: Session };

/**
 * Fetches a session by id, distinguishing "no such session" from "exists but you can't see it" --
 * the two must NOT collapse into one outcome for a caller (the workflow page) that treats
 * not-found as "proceed, this is a brand-new unprovisioned session." Collapsing them would let a
 * denied caller through anyway: this app's LangGraph checkpointer is keyed purely by thread_id
 * with no owner/repo check of its own, so rendering AppShell against a real-but-inaccessible
 * session's thread_id would stream back that session's actual agent state (specs, plans, code)
 * regardless of what this SQL-backed check says -- "proceed" must only ever mean "verified
 * nothing exists yet," never "couldn't confirm, so assume it's fine."
 *
 * A session id is a random UUID now, not a hash only its own owner could ever compute
 * (branch-per-session removed the deterministic (owner, repo, user) formula that used to double
 * as an implicit capability check) -- this is what actually stands between "I have a session id"
 * and "I can see that session's data" now.
 */
export async function lookupSessionWithAuthorization(sessionId: string): Promise<SessionLookupResult> {
  const response = await agentFetch(`sessions/${encodeURIComponent(sessionId)}`);
  if (response.status === 404) return { kind: "not_found" };
  if (!response.ok) return { kind: "denied" }; // fail closed on any other agent-side error too
  const sessionRow = (await response.json()) as Session;
  if (!(await hasRepoAccess(sessionRow.owner, sessionRow.repo))) return { kind: "denied" };
  return { kind: "authorized", session: sessionRow };
}

/**
 * Convenience wrapper for callers that only ever want to render on success and treat every other
 * outcome identically (the `/api/sessions/[sessionId]` route, the report page) -- both
 * "not_found" and "denied" collapse to null, which is correct there since neither caller has a
 * "proceed anyway" path the way the workflow page does.
 */
export async function getAuthorizedSession(sessionId: string): Promise<Session | null> {
  const result = await lookupSessionWithAuthorization(sessionId);
  return result.kind === "authorized" ? result.session : null;
}

/**
 * Same collapse as getAuthorizedSession, but returns a ready 404 instead of null -- for the
 * action-style routes (session actions/delete/terminate) that only ever act on success and
 * don't need the not_found/denied distinction lookupSessionWithAuthorization preserves.
 */
export async function requireAuthorizedSession(sessionId: string): Promise<{ session: Session } | NextResponse> {
  const session = await getAuthorizedSession(sessionId);
  if (!session) return NextResponse.json({ detail: "session not found" }, { status: 404 });
  return { session };
}
