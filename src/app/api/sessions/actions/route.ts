import { NextResponse } from "next/server";
import { agentFetch } from "@/lib/agent-client";
import { requireAuthorizedSession } from "@/lib/session-access";
import { jsonPassthrough } from "@/lib/session-route";

/**
 * On-demand session actions ("confirm-reopen" from RequirementsView's post-completion confirm
 * prompt; "rewind-to-stage" from
 * SessionOverview's per-stage restart button; "targeted-fix" (root-caused 2026-09-12, "a way to
 * remedy without starting over") from SessionOverview's "Fix these findings" action -- seeds a
 * scoped agent fix pass from the prior run's own blocking_reasons, no stage_key needed). Named
 * actions only -- the agent's dispatch validates the action name; nothing here or there ever
 * forwards shell. Authorization is the app's standard repo-access check (session-access.ts):
 * anyone who can see the repo can act on its session, same as they could resume it.
 * "reset-e2e" (sessions_api.py's broader recovery lever -- resets metrics-exit AND
 * adversarial-compliance, valid on any finished-with-verdict session including a completed/
 * merge_ready one, unlike the narrower rewind-to-stage) was implemented backend-side but never
 * reached this whitelist -- no UI button ever called it either, so it was unreachable through the
 * app at all until now.
 * "recheck-tech-stack-boot" (tech-stack startability pivot, B2's caching-risk fix): TechStackView's
 * "Recheck" button on a repo the boot probe found non-startable -- re-runs just that probe and
 * rewrites tech-stack.approved.json in place, no confirm-reopen/stage_key needed (immediate work
 * against the live sandbox, not a flag for the graph to act on later -- see
 * preflight_nodes.recheck_tech_stack_startability's own docstring).
 */
const KNOWN_ACTIONS = [
  "confirm-reopen", "rewind-to-stage", "targeted-fix", "reset-e2e", "recheck-tech-stack-boot",
] as const;

export async function POST(request: Request) {
  const { sessionId, action, stageKey } = (await request.json()) as {
    sessionId?: string;
    action?: string;
    stageKey?: string;
  };
  if (!sessionId || !KNOWN_ACTIONS.includes(action as (typeof KNOWN_ACTIONS)[number])) {
    return NextResponse.json({ detail: "sessionId and a known action are required" }, { status: 400 });
  }

  const lookup = await requireAuthorizedSession(sessionId);
  if (lookup instanceof NextResponse) return lookup;

  const response = await agentFetch(`sessions/${encodeURIComponent(sessionId)}/actions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      action,
      ...(action === "rewind-to-stage" ? { stage_key: stageKey } : {}),
    }),
  });
  return jsonPassthrough(response);
}
