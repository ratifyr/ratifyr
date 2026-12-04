/**
 * One place that knows how to reach the Python agent's HTTP API -- every server route that calls
 * it (provision, session list/lookup) goes through here instead of each re-deriving AGENT_URL and
 * the required shared-secret header on its own. Also holds the small client-side helpers shared
 * by pages/components that talk to the same session APIs via the BFF routes.
 */
const AGENT_URL = process.env.AGENT_URL ?? "http://localhost:8123/";
const AGENT_BASE_URL = AGENT_URL.endsWith("/") ? AGENT_URL : `${AGENT_URL}/`;

// Shared secret the agent's fail-closed guard (agent/src/agent_api_guard.py) requires on EVERY
// call, the AG-UI graph endpoint included. Unset HERE (the frontend) => every call goes out
// without the header, and the agent answers 401 naming both the header and this variable. Unset
// on the AGENT instead => the agent answers 503 (it refuses every caller, header or not) until
// its own secret is configured.
const AGENT_SHARED_SECRET = process.env.AIDW_AGENT_SHARED_SECRET;

/** The header set every server-side call to the agent must carry. */
export function agentAuthHeaders(): Record<string, string> {
  return AGENT_SHARED_SECRET ? { "x-aidw-secret": AGENT_SHARED_SECRET } : {};
}

/** Fetches a path relative to the agent's base URL, with the required shared-secret header
 * attached. `path` is joined the same way for every caller -- e.g. "sessions/provision",
 * "sessions?owner=x&repo=y", "sessions/<id>". */
export async function agentFetch(path: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(new URL(path, AGENT_BASE_URL), {
      ...init,
      headers: {
        ...agentAuthHeaders(),
        ...init?.headers,
      },
    });
  } catch (err) {
    // Agent down/unreachable: a JSON 502 every caller already handles via `.ok`/status, instead
    // of a rejection that Next turns into a 500 with an EMPTY body (which then blows up the
    // browser's `res.json()`). undici wraps the real ECONNREFUSED under `cause` (an AggregateError
    // whose message is empty but whose code is set).
    const cause = (err as { cause?: { code?: string; message?: string } }).cause;
    const message = cause?.code || cause?.message || (err instanceof Error ? err.message : String(err));
    return Response.json({ detail: `agent unreachable at ${AGENT_BASE_URL}: ${message}` }, { status: 502 });
  }
}

/** Client-side: confirm-then-stop for a session's dev-tool container (POST
 * /api/sessions/terminate). Returns true only when the user confirmed AND the call succeeded --
 * each caller does its own post-success UI update. */
export async function terminateSession(sessionId: string): Promise<boolean> {
  const confirmed = window.confirm(
    "Stop this session's dev-tool container? This discards its in-progress sandbox workspace. " +
      "Work already pushed to GitHub is unaffected, but the container can't be reconnected -- " +
      "resuming this session later provisions a fresh one.",
  );
  if (!confirmed) return false;
  const res = await fetch("/api/sessions/terminate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sessionId }),
  });
  return res.ok;
}
