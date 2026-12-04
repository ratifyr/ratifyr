import { A2UIMiddleware } from "@ag-ui/a2ui-middleware";
import { LangGraphHttpAgent } from "@copilotkit/runtime/langgraph";
import { CopilotRuntime, createCopilotRuntimeHandler } from "@copilotkit/runtime/v2";
import { Agent as UndiciAgent, setGlobalDispatcher } from "undici";
import { CATALOG_ID } from "@/lib/a2ui-surface-ids";
import { auth } from "@/auth";
import { E2E_MODE } from "@/lib/e2e";
import { agentAuthHeaders } from "@/lib/agent-client";
import { getAuthorizedSession } from "@/lib/session-access";

// The AG-UI stream from the agent goes silent for however long one LLM node runs -- a large
// adversarial audit is 5-10 minutes with zero bytes. undici's default bodyTimeout (300s)
// killed exactly those runs: BodyTimeoutError here -> client sees INCOMPLETE_STREAM ->
// uvicorn cancels the graph mid-node. Disable idle body/headers timeouts for server-side
// fetches; overall run length is still bounded by the agent's own per-node idle timeout.
setGlobalDispatcher(new UndiciAgent({ bodyTimeout: 0, headersTimeout: 0 }));

const AGENT_URL = process.env.AGENT_URL ?? "http://localhost:8123/";

const workflowAgent = new LangGraphHttpAgent({ url: AGENT_URL, headers: agentAuthHeaders() });
// Fixed-schema A2UI (Section 3.3): scans the agent's own event stream for
// backend tool results containing an `a2ui_operations` envelope and turns
// them into ACTIVITY_SNAPSHOT/"a2ui-surface" events, independent of
// CopilotRuntime's client transport mode. Applied per-agent (not also via
// runtime-level `a2ui` config) per the ag-ui-a2ui-integration skill's
// "don't double-apply A2UIMiddleware" rule. defaultCatalogId matches the
// catalogId our drafting nodes already stamp on every createSurface op.
workflowAgent.use(new A2UIMiddleware({ defaultCatalogId: CATALOG_ID }));

const runtime = new CopilotRuntime({
  agents: {
    workflow: workflowAgent,
  },
});

// The installed client (@copilotkit/core 1.66.4) calls fetchRuntimeInfoSingle
// (a single POST to the bare runtimeUrl with a { method, params, body }
// envelope) directly rather than auto-detecting REST, so the server must
// speak the same single-route protocol.
const handler = createCopilotRuntimeHandler({
  runtime,
  basePath: "/api/copilotkit",
  mode: "single-route",
});

// Explicit in-handler check: proxy.ts already gates this route optimistically,
// but Next's own auth guide warns proxy matcher coverage can be bypassed by
// misconfiguration or route refactors, so the one real inbound entry point
// into the app's AI functionality verifies the session itself too.
async function requireAuth(): Promise<Response | null> {
  if (E2E_MODE) return null;
  const session = await auth();
  if (!session?.user) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }
  return null;
}

// Single-route methods that act on no thread (runtime info, voice transcription). Every other
// method (agent/run, agent/connect, agent/suggest, agent/stop) names a thread, i.e. a session.
const THREADLESS_METHODS = new Set(["info", "transcribe"]);

/** Every thread id a single-route envelope `{ method, params, body }` names: `params.threadId`
 * (agent/stop) and the RunAgentInput `body.threadId` (agent/run, agent/connect, agent/suggest).
 * The runtime also accepts `body` as a JSON string and parses it itself, so a string body is
 * parsed here too -- otherwise it would carry a thread id this check never saw. Both are collected,
 * so a request can't name one thread for the check and another for the runtime. */
function envelopeThreadIds(envelope: { params?: { threadId?: unknown }; body?: unknown }): string[] {
  let body = envelope.body;
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch {
      body = null; // the runtime rejects an unparsable body itself (400)
    }
  }
  const fromBody = body && typeof body === "object" ? (body as { threadId?: unknown }).threadId : undefined;
  return [envelope.params?.threadId, fromBody].filter((id): id is string => typeof id === "string" && id !== "");
}

/** R101/R131: signing in is not enough to drive or watch a session's graph -- the caller needs the
 * same repo access every other session route requires (getAuthorizedSession: the session row by id,
 * then the caller's own GitHub token must see its repo). 404 for an unknown thread and for one the
 * caller can't see alike, as every sibling session route answers (sessions/[sessionId]/review), so
 * the status never says which session ids exist (nothing legitimate runs a thread with no session:
 * AppShell's first run waits for the durable row). 400 for a thread-scoped method naming no
 * thread. Reads a clone, so the runtime still gets an unread body. */
async function requireThreadAccess(request: Request): Promise<Response | null> {
  let envelope: { method?: unknown; params?: { threadId?: unknown }; body?: unknown };
  try {
    envelope = await request.clone().json();
  } catch {
    return null; // not a JSON envelope: the runtime answers 400/415 and calls nothing
  }
  if (typeof envelope.method === "string" && THREADLESS_METHODS.has(envelope.method)) return null;
  const threadIds = envelopeThreadIds(envelope);
  if (threadIds.length === 0) {
    return Response.json({ error: "threadId required" }, { status: 400 });
  }
  for (const threadId of new Set(threadIds)) {
    if (!(await getAuthorizedSession(threadId))) {
      return Response.json({ error: "not found" }, { status: 404 });
    }
  }
  return null;
}

export async function GET(request: Request) {
  const unauthorized = await requireAuth();
  if (unauthorized) return unauthorized;
  return handler(request); // single-route mode answers every GET 405 without calling the agent
}

export async function POST(request: Request) {
  const unauthorized = await requireAuth();
  if (unauthorized) return unauthorized;
  const forbidden = await requireThreadAccess(request);
  if (forbidden) return forbidden;
  return handler(request);
}
