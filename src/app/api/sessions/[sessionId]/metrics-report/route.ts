import { agentFetch } from "@/lib/agent-client";
import { jsonPassthrough, sessionGet, sessionPath } from "@/lib/session-route";

/**
 * The Report tab's source: the agent's GET /sessions/{id}/metrics-report, which renders
 * `standalone_html` from the authoritative DB copy (dbo.metrics_reports) -- never a repo file
 * (spec 2026-10-08 §4.2). Same auth/ownership gate as `checkpoint-state/route.ts` next to this
 * file. Returned as JSON (`{html, notice, legacy_href}`), never as text/html: a direct navigation to
 * this URL must not render the report unsandboxed on the app origin (audit D8d).
 */
export const GET = sessionGet(async ({ sessionId }) =>
  jsonPassthrough(await agentFetch(sessionPath(sessionId, "metrics-report"), { cache: "no-store" })),
);
