"use client";

import { memo } from "react";
import { parseImplementationPlan, PlanSurfaceRenderer } from "@/a2ui/catalog";
import { AuditedStageView } from "@/components/AuditedStageView";
import { PLAN_SURFACE_ID } from "@/lib/a2ui-surface-ids";

/** Plan's tab: the shared audited-document shell (AuditedStageView) with Plan's own copy, surface,
 * parser and renderer, plus the AC-8.4 stale banner -- once reachable, the last-known Plan stays
 * visible after a revision resets it, shown stale rather than hidden. */
function PlanViewImpl() {
  return (
    <AuditedStageView
      stageKey="plan" // stage-literal-ok: Plan's own bespoke view
      selectStage={(s) => s.stages?.plan}
      title="Plan"
      description="Ordered implementation steps, diagrams, and wireframes drafted from the approved specification and adversarially audited by a second model. Review here; approve in the card above — or revise the requirements document on the Requirements tab and resubmit to redraft from it."
      surfaceId={PLAN_SURFACE_ID}
      parse={parseImplementationPlan}
      renderDocument={(plan) => <PlanSurfaceRenderer plan={plan} />}
      noDraftLabel="No Plan draft yet."
      staleNotice="The requirements or Specification changed since this Plan was drafted. A new Plan will be generated once the Specification is re-approved."
    />
  );
}

// No props -- memoized so AppShell's unrelated local-state re-renders don't also force this
// while it's the hidden tab.
export const PlanView = memo(PlanViewImpl);
