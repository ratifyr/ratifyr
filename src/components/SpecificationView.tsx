"use client";

import { memo } from "react";
import { parseSpecification, SpecificationSurfaceRenderer } from "@/a2ui/catalog";
import { AuditedStageView } from "@/components/AuditedStageView";
import { SPECIFICATION_SURFACE_ID } from "@/lib/a2ui-surface-ids";

/** Specification's tab: the shared audited-document shell (AuditedStageView) with Specification's
 * own copy, surface, parser and renderer. */
function SpecificationViewImpl() {
  return (
    <AuditedStageView
      stageKey="specification" // stage-literal-ok: Specification's own bespoke view
      selectStage={(s) => s.stages?.specification}
      title="Specification"
      description="User stories and acceptance criteria drafted from your requirements, adversarially audited by a second model before reaching you. Review here; approve in the card above — or revise the requirements document on the Requirements tab and resubmit to redraft from it."
      surfaceId={SPECIFICATION_SURFACE_ID}
      parse={parseSpecification}
      renderDocument={(specification) => <SpecificationSurfaceRenderer specification={specification} />}
      noDraftLabel="No Specification draft yet."
    />
  );
}

// No props -- memoized so AppShell's unrelated local-state re-renders don't also force this
// while it's the hidden tab.
export const SpecificationView = memo(SpecificationViewImpl);
