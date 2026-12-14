import "server-only";
import { NextResponse } from "next/server";
import { auditIdentity, getServerAuthToken, isAdminRequest } from "@/auth";
import { agentFetch } from "@/lib/agent-client";
import { E2E_GITHUB_ID, E2E_MODE, githubAccessToken } from "@/lib/e2e";
import { hasRepoAccess, isAuthenticated, requireAuthorizedSession, requireRepoAccess } from "@/lib/session-access";
import { jsonPassthrough } from "@/lib/session-route";

/**
 * The gates and forwarding the API proxy routes share. Each route keeps its own doc comment (what it
 * proxies and why); the order of checks below is the order every route ran them in before.
 */

const JSON_HEADERS = { "Content-Type": "application/json" };
const RECONNECT = "Reconnect your GitHub account to change repository settings.";

/** The signed-in login, or E2E mode's synthetic identity; undefined when neither applies. */
function callerLogin(token: Awaited<ReturnType<typeof getServerAuthToken>>): string | undefined {
  return token?.login ?? (E2E_MODE ? E2E_GITHUB_ID : undefined);
}

/** Answers with the agent's JSON body and status, unchanged (see jsonPassthrough). */
export function forward(response: Response): Promise<NextResponse> {
  return jsonPassthrough(response);
}

/** The agent call for a JSON-bodied write (PUT, DELETE or POST) to `agentPath`. */
export function sendJson(agentPath: string, method: string, body: unknown): Promise<Response> {
  return agentFetch(agentPath, { method, headers: JSON_HEADERS, body: JSON.stringify(body) });
}

/** `value` when it is a string with something other than whitespace in it, else null. */
export function blankToNull(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

/** The request's `owner` and `repo` query params (both non-empty) and all its params, else null. */
function ownerRepoQuery(request: Request): { owner: string; repo: string; searchParams: URLSearchParams } | null {
  const { searchParams } = new URL(request.url);
  const owner = searchParams.get("owner");
  const repo = searchParams.get("repo");
  return owner && repo ? { owner, repo, searchParams } : null;
}

/** A repo-scoped read: signed in (or E2E mode), `owner` and `repo` query params, repo access, then
 * the agent's `agentPath?owner=&repo=`. `withGithubToken` passes the caller's GitHub token in the
 * `x-aidw-github-token` header (never the URL) so the agent can ask GitHub about the caller. */
export async function proxyRepoGet(request: Request, agentPath: string, withGithubToken = false): Promise<NextResponse> {
  const token = await getServerAuthToken();
  if (!callerLogin(token)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const query = ownerRepoQuery(request);
  if (!query) {
    return NextResponse.json({ error: "owner and repo are required" }, { status: 400 });
  }
  const { owner, repo } = query;
  // The rows behind these routes are (owner, repo)-keyed: without this, any signed-in user could
  // read another team's settings.
  const accessError = await requireRepoAccess(owner, repo);
  if (accessError) return accessError;
  const params = new URLSearchParams({ owner, repo });
  if (!withGithubToken) return forward(await agentFetch(`${agentPath}?${params}`));
  const githubToken = githubAccessToken(token);
  return forward(
    await agentFetch(`${agentPath}?${params}`, { headers: githubToken ? { "x-aidw-github-token": githubToken } : {} }),
  );
}

/** The body fields every repo write carries. */
export interface RepoWriteBody {
  owner?: string;
  repo?: string;
}

/** The default body check: owner and repo present. */
function missingOwnerRepo(body: RepoWriteBody): string | null {
  return body.owner && body.repo ? null : "owner and repo are required";
}

/** A repo-scoped write: signed in (or E2E mode) with a live GitHub token, the E2E PAT in E2E mode (the
 * agent checks the caller's rights with it), a body `invalid` accepts (its message is the 400 detail), repo access, then `method` to
 * `agentPath` with the JSON `agentBody` builds. */
export async function proxyRepoWrite<B extends RepoWriteBody>(
  request: Request,
  method: "PUT" | "DELETE",
  agentPath: string,
  agentBody: (body: B & { owner: string; repo: string }, githubToken: string) => Record<string, unknown>,
  invalid: (body: B) => string | null = missingOwnerRepo,
): Promise<NextResponse> {
  const token = await getServerAuthToken();
  if (!callerLogin(token)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const githubToken = githubAccessToken(token);
  if (!githubToken) {
    return NextResponse.json({ detail: RECONNECT }, { status: 401 });
  }
  const body = (await request.json()) as B;
  const problem = invalid(body);
  if (problem) {
    return NextResponse.json({ detail: problem }, { status: 400 });
  }
  const repoBody = body as B & { owner: string; repo: string };
  const accessError = await requireRepoAccess(repoBody.owner, repoBody.repo);
  if (accessError) return accessError;
  return forward(await sendJson(agentPath, method, agentBody(repoBody, githubToken)));
}

/** An org-wide admin write: the admin rule (or E2E mode), a server-derived `updated_by` (never the
 * client's), then the agent call `call` makes with it -- read the request body inside `call`. */
export async function proxyAdminWrite(call: (updatedBy: string) => Promise<Response>): Promise<NextResponse> {
  if (!E2E_MODE && !(await isAdminRequest())) {
    return NextResponse.json({ detail: "Admin role required" }, { status: 403 });
  }
  const updatedBy = auditIdentity(await getServerAuthToken());
  if (!updatedBy) {
    return NextResponse.json({ detail: "Unauthorized" }, { status: 401 });
  }
  return forward(await call(updatedBy));
}

/** The JSON body's `sessionId`, or the 400 answer when it is missing. */
export async function sessionIdFrom(request: Request): Promise<string | NextResponse> {
  const { sessionId } = (await request.json()) as { sessionId?: string };
  return sessionId || NextResponse.json({ detail: "sessionId is required" }, { status: 400 });
}

/** A session action: a `sessionId` the caller may act on (same check as resuming it), then the
 * agent call `call` makes; the agent's body (or `{}` when it has none) and status are forwarded. */
export async function proxySessionAction(
  request: Request,
  call: (sessionId: string) => Promise<Response>,
): Promise<NextResponse> {
  const sessionId = await sessionIdFrom(request);
  if (sessionId instanceof NextResponse) return sessionId;
  const lookup = await requireAuthorizedSession(sessionId);
  if (lookup instanceof NextResponse) return lookup;
  return jsonPassthrough(await call(sessionId));
}

/** For read-only repo listings that show "nothing" rather than an error without access: the 401/400
 * answer, or the query's owner, repo and params plus whether the caller may read that repo. */
export async function repoListingQuery(
  request: Request,
): Promise<NextResponse | { owner: string; repo: string; searchParams: URLSearchParams; allowed: boolean }> {
  if (!(await isAuthenticated())) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const query = ownerRepoQuery(request);
  if (!query) {
    return NextResponse.json({ error: "owner and repo query params are required" }, { status: 400 });
  }
  return { ...query, allowed: await hasRepoAccess(query.owner, query.repo) };
}
