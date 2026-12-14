import "server-only";
import { NextResponse } from "next/server";
import { getAuthorizedSession, isAuthenticated } from "@/lib/session-access";
import type { Session } from "@/lib/session-types";

/**
 * The gate every `/api/sessions/[sessionId]/...` read route opens with, written once: 401 with no
 * signed-in session (E2E bypass aside), 404 for both "no such session" and "exists but you lack
 * GitHub access to its repo" (getAuthorizedSession collapses those on purpose -- see
 * session-access.ts), else `handle` runs with the route params and the authorized session row.
 * `headers` go on the 401/404 answers too (the tabs route sends no-store on every answer).
 */
export function sessionGet<P extends { sessionId: string }>(
  handle: (params: P, session: Session) => Promise<Response>,
  headers?: HeadersInit,
) {
  return async (_request: Request, { params }: { params: Promise<P> }): Promise<Response> => {
    if (!(await isAuthenticated())) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401, headers });
    }
    const resolved = await params;
    const session = await getAuthorizedSession(resolved.sessionId);
    if (!session) {
      return NextResponse.json({ error: "not found" }, { status: 404, headers });
    }
    return handle(resolved, session);
  };
}

/** The agent path `sessions/<id>/<rest>` with the id URL-encoded. */
export function sessionPath(sessionId: string, rest: string): string {
  return `sessions/${encodeURIComponent(sessionId)}/${rest}`;
}

/** Statuses a response may not carry a body with; NextResponse.json throws on them. */
const NO_CONTENT_STATUSES = new Set([204, 205, 304]);

/** The agent's JSON answer passed through with its own status (and `headers`); an unparseable body
 * becomes `{}`, and a no-content status passes through with no body. */
export async function jsonPassthrough(response: Response, headers?: HeadersInit): Promise<NextResponse> {
  const init = { status: response.status, headers };
  if (NO_CONTENT_STATUSES.has(response.status)) return new NextResponse(null, init);
  return NextResponse.json(await response.json().catch(() => ({})), init);
}

/** The agent's JSON on success, else `{ error }` with the agent's status. */
export async function jsonOrError(response: Response, error: string): Promise<Response> {
  if (!response.ok) {
    return NextResponse.json({ error }, { status: response.status });
  }
  return NextResponse.json(await response.json());
}

/**
 * An SSE answer streamed straight through: `response.body` is passed as this Response's body (both
 * are Fetch API ReadableStreams, so nothing is buffered or re-encoded in this hop), status and
 * content-type forwarded as-is -- a 404 or 401 from the agent arrives as ordinary JSON, not a
 * stream, and passes through the same way.
 */
export function streamPassthrough(response: Response): Response {
  return new Response(response.body, {
    status: response.status,
    headers: {
      "Content-Type": response.headers.get("content-type") ?? "text/event-stream",
      "Cache-Control": "no-cache",
    },
  });
}
