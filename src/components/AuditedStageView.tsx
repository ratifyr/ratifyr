"use client";

import type { ReactNode } from "react";
import { A2UISurfaceView } from "@/components/A2UISurfaceView";
import { AuditFindingsDetails } from "@/components/AuditFindingsDetails";
import { ClarifyingQuestions } from "@/components/ClarifyingQuestions";
import { Spinner } from "@/components/Spinner";
import { ViewContainer } from "@/components/ViewContainer";
import { useReview } from "@/lib/review-context";
import { useRunActivity } from "@/lib/run-activity-context";
import { deriveStageReviewFlags } from "@/lib/stage-review-flags";
import { useWorkflowAgent } from "@/lib/use-workflow-agent";
import { usePipeline } from "@/lib/pipeline";
import { typo } from "@/lib/typography";
import type { StageState, WorkflowState } from "@/lib/workflow-types";

/** One audited document stage's own pieces; everything else is the shared shell below. */
export interface AuditedStageViewProps<T> {
  stageKey: string;
  /** Reads this stage out of the workflow state by its fixed name (the caller's own property access). */
  selectStage: (state: WorkflowState) => StageState | undefined;
  title: string;
  description: string;
  surfaceId: string;
  /** Parses a stage's `draft` / `approved_content` into the renderer's document, null when absent. */
  parse: (data: unknown) => T | null;
  renderDocument: (document: T) => ReactNode;
  noDraftLabel: string;
  /** Shown once the stage was reachable but a revision reset it (Plan: AC-8.4). */
  staleNotice?: string;
}

/**
 * The shell Specification and Plan share (user requirement 2026-08-31: same shell as Tech Stack /
 * Requirements): header block on top, audit findings and clarifying questions, then the document
 * in one bounded 75vh box that scrolls internally. Read-only -- approve/reject lives in the gate
 * card above the tabs.
 *
 * Pre-approval fallback: the A2UI surface message only exists after deterministic verify, and
 * vanishes on reload -- the streamed draft (current review target; approved_content is the
 * PREVIOUS run's content) renders instead, so the gate is never a blind approve. After a reload
 * with the gate open, AppShell hydrates the draft from the checkpoint (review-context.tsx). See
 * stage-review-flags.ts for the isFinal/isProvisional rationale -- the subtlety there has already
 * caused two live bugs from hand-duplicating this logic.
 */
export function AuditedStageView<T>({
  stageKey,
  selectStage,
  title,
  description,
  surfaceId,
  parse,
  renderDocument,
  noDraftLabel,
  staleNotice,
}: AuditedStageViewProps<T>) {
  const { agent, state } = useWorkflowAgent();
  const { review } = useReview();
  const [runActivity] = useRunActivity();
  const { stageOrderIndex } = usePipeline();
  const stage = selectStage(state);
  const draft = parse(stage?.draft) ?? parse(stage?.approved_content);
  const isStale = Boolean(staleNotice) && stage?.ever_ready_for_review && stage.status === "not_started";
  const { isProvisional } = deriveStageReviewFlags({
    stageKey,
    stageStatus: stage?.status,
    interruptOpen: review.open,
    interruptStage: review.stage ?? undefined,
    agentIsRunning: agent.isRunning,
    runActive: runActivity?.runActive,
  });
  const approved = stageOrderIndex(runActivity?.currentStage) > stageOrderIndex(stageKey);

  return (
    <ViewContainer>
      <div>
        <h1 className={typo.tabTitle}>{title}</h1>
        <p className={`${typo.tabDesc} text-muted-foreground`}>{description}</p>
      </div>

      <AuditFindingsDetails findings={stage?.audit_findings ?? []} />
      <ClarifyingQuestions
        stageKey={stageKey}
        questions={stage?.clarifying_questions ?? []}
        hint="Answer by editing the requirements text on the Requirements tab, then resubmit."
      />
      {isStale && <div className={`ui-inset px-4 py-2 ${typo.body} text-muted-foreground`}>{staleNotice}</div>}
      {isProvisional && (
        <div role="status" className={`flex items-center gap-1.5 ui-notice-warning px-3 py-1.5 ${typo.meta} text-foreground`}>
          <Spinner className="h-3.5 w-3.5" />
          This is a draft — still being audited. The final version for your review is coming; nothing below is approvable yet.
        </div>
      )}
      <div className="relative h-[75vh]">
        <div
          className={`h-full overflow-y-auto ui-panel p-3 transition-[filter,opacity] duration-300 ${isProvisional ? "pointer-events-none blur-[0.5px] opacity-90" : ""}`}
        >
          <A2UISurfaceView
            surfaceId={surfaceId}
            fallback={draft ? renderDocument(draft) : <NoDraft approved={approved} label={noDraftLabel} />}
          />
        </div>
      </div>
    </ViewContainer>
  );
}

/** The surface's fallback with no draft. Empty-tabs fix (root-caused 2026-09-12): durable
 * current_stage already proves the stage approved -- "No draft yet" is flatly false then, just
 * because the live snapshot hasn't (re)arrived. Nothing auto-fires one anymore, so this durable
 * fallback is the primary path, not a stopgap. */
function NoDraft({ approved, label }: { approved: boolean; label: string }) {
  return approved ? (
    <p className={`${typo.body} text-muted-foreground`}>Approved — waiting for full detail to sync…</p>
  ) : (
    <p className={`${typo.body} text-muted-foreground`}>{label}</p>
  );
}
