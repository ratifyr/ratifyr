"use client";

import { UseAgentUpdate, useAgent, useAttachments, useCopilotKit } from "@copilotkit/react-core/v2";
import type { InputContent } from "@ag-ui/core";
import { memo, useEffect, useRef, useState } from "react";
import { AttachmentEditor } from "@/components/AttachmentEditor";
import { ClarifyingQuestions } from "@/components/ClarifyingQuestions";
import { ViewContainer } from "@/components/ViewContainer";
import { takeHandoffAttachments } from "@/lib/new-ticket-attachment-handoff";
import { rawProxyUrl } from "@/lib/raw-proxy";
import { useReview } from "@/lib/review-context";
import { useRunActivity } from "@/lib/run-activity-context";
import { useSharedAttachments } from "@/lib/use-shared-attachments";
import { useWorkflowThread } from "@/lib/workflow-thread-context";
import { usePipeline } from "@/lib/pipeline";
import { anyStageDrafting, buildStarted, runEnded, type WorkflowState } from "@/lib/workflow-types";
import { typo } from "@/lib/typography";

interface RequirementsViewProps {
  owner: string;
  repo: string;
  workBranch: string;
}

function RequirementsViewImpl({ owner, repo, workBranch }: RequirementsViewProps) {
  // agentId only, not the full {agentId, runtimeAgentId, threadId} triple: AppShell (always
  // mounted above this) already registers the proxied agent once -- registerProxiedAgent throws
  // "already registered" if a second call site re-registers the same agentId (confirmed live),
  // so every other consumer just binds to the existing registration by id.
  const { localAgentId, threadId } = useWorkflowThread();
  const { agent } = useAgent({ agentId: localAgentId, updates: [UseAgentUpdate.OnStateChanged, UseAgentUpdate.OnRunStatusChanged] });
  const { copilotkit } = useCopilotKit();
  const [runActivity] = useRunActivity();
  const [text, setText] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const { attachmentsApi, uploadError } = useSharedAttachments();
  const { consumeAttachments, processFiles } = attachmentsApi;

  const state = (agent.state ?? {}) as WorkflowState;
  const rawRequirements = state.stages?.["raw-requirements"]; // stage-literal-ok: Requirements' own bespoke view
  // Requirements-delta pivot: at least one submission has ever been recorded for this thread, so
  // the maintained PRD (01-requirements-prd.md) exists to view/download -- see the panel below.
  const hasRequirementsPrd = rawRequirements?.status === "approved";
  // The latest submission's text exactly as typed. raw_requirements_text is the live value (also
  // carries a Specification/Plan-gate revision); the stage's approved copy covers a session whose
  // state was hydrated from the repo instead of a checkpoint.
  const submittedText = lastSubmittedText(state, rawRequirements?.approved_content);

  useSeedEditor(threadId, processFiles, setText);

  function updateText(value: string) {
    setText(value);
    try {
      sessionStorage.setItem(`aidw:req-draft:${threadId}`, value);
    } catch {
      // Storage blocked -- the reload safety net is lost, typing still works.
    }
  }

  // A run submitted while a review is open is silently dropped server-side (the endpoint
  // re-emits the stored interrupt and never starts the graph), so Submit must go down while a
  // review is open -- an enabled button there is a lie -- unless the server says this review
  // takes the revised document (review.requirements, agent/src/review_view.py).
  const { review, submitting: reviewSubmitting, error: reviewError, submit: submitReview } = useReview();
  // State-derived run lock: agent.isRunning is stream attachment, which resets to false on a
  // page reload while the run keeps going server-side -- observed live: Submit sat enabled all
  // through ac-to-tests. Locked from build-start until the run ends (failure recorded or exit
  // approved -- resubmitting after THAT is the supported requirements-delta flow), and while any
  // stage is actively drafting pre-build.
  const runLocked = useRunLocked(state);
  // Requirements-as-single-source-of-truth (user requirement 2026-08-31, extended to Plan
  // 2026-08-31): while the Specification or Plan gate is open, this tab stays live -- submitting
  // resolves that gate with the full revised document (the server builds the redraft feedback and
  // graph.py make_gate_node's revised_requirements resume value, incl. Plan's cascade through
  // Specification).
  const resubmitAction = resubmitActionOf(review);
  const sourceOfTruthGateOpen = resubmitAction != null;
  // Requirements-delta into an already-finished session is a supported flow (see runLocked's own
  // comment above) but must never fire silently from a stale tab that doesn't know the session
  // already finished elsewhere -- handleSubmit below confirms with the user first and tells the
  // agent via POST /api/sessions/actions {action: "confirm-reopen"} before submitting, which
  // graph.py's intake_node requires (GraphState.reopen_blocked) before it will let this thread
  // reopen. Deliberately does NOT feed into `disabled`: the action must stay available, just
  // confirmed.
  //
  // finishedWithVerdict, not `status === "completed"` (root-caused 2026-09-12): a run that reached
  // the whole pipeline's end and wrote a real report, but scored merge_ready=false, is durably
  // "failed" -- the SAME status value a genuine mid-pipeline crash gets. Gating only on
  // "completed" let a resubmit against a finished-but-not-merge-ready session skip this
  // confirmation and silently reopen it. See session_store.is_finished_with_verdict's own
  // docstring for the full reasoning.
  const needsReopenConfirm = runActivity?.finishedWithVerdict ?? false;
  const disabled = submitDisabled({
    empty: text.trim().length === 0,
    busy: agent.isRunning || submitting || reviewSubmitting,
    reviewBlocks: review.open && !sourceOfTruthGateOpen,
    runLocked,
  });

  async function handleSubmit() {
    const trimmed = text.trim();
    if (!trimmed) return;
    setSubmitting(true);
    if (resubmitAction != null) {
      try {
        await submitReview(resubmitAction, trimmed);
      } finally {
        setSubmitting(false);
      }
      return;
    }
    if (needsReopenConfirm && !(await confirmReopen(threadId))) {
      setSubmitting(false);
      return;
    }
    try {
      const content = messageContent(trimmed, consumeAttachments());
      agent.addMessage({ id: crypto.randomUUID(), role: "user", content });
      await copilotkit.runAgent({ agent });
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <ViewContainer>
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className={typo.tabTitle}>Requirements</h1>
          <p className={`${typo.tabDesc} text-muted-foreground`}>
            Describe what you want to add, change, or remove this session — just the delta, not
            the whole product. Paste screenshots directly into the text.
          </p>
        </div>
        {/* Requirements-delta pivot: the maintained PRD (every round's delta merged into one
            document, in a standard PRD structure) replaces the old "Start from PRD template"
            button -- this tab no longer asks the human to author or re-author the whole document
            themselves. */}
        {hasRequirementsPrd && <PrdLinks href={rawProxyUrl(owner, repo, ".ai-dev-workflow/01-requirements-prd.md", workBranch)} />}
      </div>

      <ClarifyingQuestions
        stageKey="raw-requirements" // stage-literal-ok: Requirements' own bespoke view
        questions={rawRequirements?.clarifying_questions ?? []}
        hint="Answer by editing the requirements text below, then resubmit."
      />

      {/* Read-only on purpose: the editor below stays a blank delta box (see the "no server-state
          rehydrate" note above), so the text this session was last submitted with would otherwise
          be invisible on a reopened run. Verbatim, not markdown-rendered -- it is what was typed. */}
      {submittedText && <SubmittedRequirements text={submittedText} />}

      <AttachmentEditor
        value={text}
        onChange={updateText}
        attachmentsApi={attachmentsApi}
        disabled={agent.isRunning || submitting}
        minHeightClassName="h-[63vh]"
        placeholder="Describe your software idea... (markdown supported; paste or drag screenshots in)"
        uploadError={uploadError}
      />

      <div className="flex items-center justify-end gap-3">
        {/* Workflow Liveness Fix: `runLocked` is pure persisted state (anyStageDrafting survives a
            reload on purpose) -- it stays a lock either way, but a genuinely dead run needs
            different copy and an actual way out, not an indefinite "in progress". */}
        {runLocked && !review.open && (
          <RunLockNotice
            interrupted={runActivity?.interrupted ?? false}
            resuming={agent.isRunning}
            onResume={() => void copilotkit.runAgent({ agent })}
          />
        )}
        <ReviewRequirementsNote reviewError={reviewError} />
        <button
          className="ui-button-primary px-4 py-2 text-sm"
          disabled={disabled}
          onClick={handleSubmit}
        >
          {/* "Submitting…" only during the actual submit POST -- it used to stay up for the
              whole multi-minute run (isRunning), which made the Requirements green dot (that
              stage IS done seconds in) look contradictory. The global spinner in the tab row
              now owns "the pipeline is working". */}
          {submitting ? "Submitting…" : "Submit"}
        </button>
      </div>
    </ViewContainer>
  );
}

/** Seeds the editor once on mount, never over text the human is editing (syncedRef):
 *
 * 1. One-shot handoff from the New Ticket form (src/app/(boxed)/tickets/new/page.tsx): title +
 *    description typed there before this session's sandbox even existed, stashed in sessionStorage
 *    (same-tab client navigation preserves it) since a brand-new session has no server-side draft
 *    yet for the rehydrate effect below to find. Runs first so its syncedRef write, if any, short-
 *    circuits that effect on this same mount; removed immediately so it can never reapply after the
 *    human clears the box. A session opened any other way (e.g. /select) never had this key set, so
 *    this is a no-op for every session that isn't ticket-created.
 * 2. Last-resort rehydrate from this tab's own draft copy (saved on every keystroke). Mid-run, agent
 *    state doesn't reach a reloaded client until the run next pauses (the reattach gap) -- so a
 *    reload right after Submit showed an EMPTY editor ("my requirements vanished", observed live
 *    2026-08-31). Same sessionStorage-degrades-silently rules as the handoff.
 *
 * Requirements-delta pivot: no server-state rehydrate on purpose. This tab is now a blank entry box
 * for "what do you want to do this session" -- pre-filling it with the prior approved/draft
 * raw-requirements content (the old "the document is the single source of truth, keep editing it in
 * place" contract) would force the human to delete stale text before typing a delta. The maintained
 * PRD is still one click away via the view/download panel. */
function useSeedEditor(
  threadId: string,
  processFiles: ReturnType<typeof useAttachments>["processFiles"],
  setText: (text: string) => void,
) {
  const syncedRef = useRef(false);

  useEffect(() => {
    if (syncedRef.current) return;
    // sessionStorage access itself (not just the payload's shape) can throw -- a browser/policy
    // that blocks Web Storage outright (private mode variants, some lockdown policies) throws on
    // .getItem itself, and this app has no error boundary anywhere to catch that for us. Degrade
    // exactly like "no handoff was ever set" on any such failure.
    let pending: string | null;
    try {
      const key = `aidw:new-ticket:${threadId}`;
      pending = sessionStorage.getItem(key);
      if (pending) sessionStorage.removeItem(key);
    } catch {
      return;
    }
    if (!pending) return;
    // Attachments queued on the New Ticket form travel via an in-memory handoff, not
    // sessionStorage (new-ticket-attachment-handoff.ts explains why) -- re-fed through the same
    // processFiles path a real file-picker/paste/drop selection uses, so they re-validate and land
    // in this session's attachment queue exactly as if selected here. Independent of whether the
    // text below parses: a malformed text payload shouldn't also drop attachments the user added.
    const handoffFiles = takeHandoffAttachments(threadId);
    if (handoffFiles.length > 0) void processFiles(handoffFiles);
    const combined = parseNewTicketHandoff(pending);
    if (combined) {
      // One-time seed from an external store (sessionStorage) into component state on mount --
      // there's no dependency this could "react" to instead (sessionStorage isn't observable), so
      // this doesn't fit the rule's "derive state from a changed dependency" shape it otherwise
      // checks for. Guarded by syncedRef the same way the draft rehydrate effect below is,
      // so this never re-fires or clobbers text the human is actively editing.
      setText(combined);
      syncedRef.current = true;
    }
  }, [threadId, processFiles, setText]);

  useEffect(() => {
    if (syncedRef.current) return;
    let saved: string | null = null;
    try {
      saved = sessionStorage.getItem(`aidw:req-draft:${threadId}`);
    } catch {
      return;
    }
    if (saved) {
      // One-time seed from an external store on mount, same shape as the handoff effect above.
      setText(saved);
      syncedRef.current = true;
    }
  }, [threadId, setText]);
}

/** The action that resolves the open review with the revised requirements, or null when no open
 * review takes them (the server decides, via review.requirements). */
function resubmitActionOf(review: ReturnType<typeof useReview>["review"]) {
  return review.open ? (review.requirements?.resubmit_action ?? null) : null;
}

/** Asks the human before resubmitting into a finished session, then tells the agent (intake_node
 * requires the confirmation before it reopens the thread). False when the human declines. */
async function confirmReopen(threadId: string): Promise<boolean> {
  if (!window.confirm("This session already finished. Continue working on it anyway?")) return false;
  try {
    await fetch("/api/sessions/actions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId: threadId, action: "confirm-reopen" }),
    });
  } catch {
    // Best-effort: if this fails, intake_node's own confirm_reopen check just refuses the
    // submission server-side (fails safe, never silently reopens) -- the run still fires,
    // it'll just no-op with a clear server-side log instead of a client error here.
  }
  return true;
}

/** State-derived run lock: locked from build-start until the run ends, and while any stage drafts. */
function useRunLocked(state: WorkflowState): boolean {
  const firstBuildStageKey = usePipeline().tabs.find((t) => t.view === "build")?.stages[0]?.key;
  return (buildStarted(state, firstBuildStageKey) && !runEnded(state)) || anyStageDrafting(state);
}

/** The message a submission sends: the text alone, or the text followed by every queued attachment. */
function messageContent(
  trimmed: string,
  ready: ReturnType<ReturnType<typeof useAttachments>["consumeAttachments"]>,
): string | InputContent[] {
  if (ready.length === 0) return trimmed;
  return [
    { type: "text", text: trimmed },
    ...ready.map(
      (att) =>
        ({
          type: att.type,
          source: att.source,
          metadata: { ...(att.filename ? { filename: att.filename } : {}), ...att.metadata },
        }) as InputContent,
    ),
  ];
}

/** View and Download links for the maintained PRD (every round's delta merged into one document). */
function PrdLinks({ href }: { href: string }) {
  return (
    <div className={`flex shrink-0 items-center gap-2 ${typo.meta}`}>
      <span className="text-muted-foreground">Current PRD:</span>
      <a href={href} target="_blank" rel="noreferrer" className="ui-button px-3 py-1.5">
        View
      </a>
      <a href={href} download="requirements-prd.md" className="ui-button px-3 py-1.5">
        Download
      </a>
    </div>
  );
}

/** While a review that takes the revised requirements is open: its error, block reason or note. */
function ReviewRequirementsNote({ reviewError }: { reviewError: string | null | undefined }) {
  const { review } = useReview();
  if (!review.open || !review.requirements) return null;
  return <span className={`${typo.meta} text-muted-foreground`}>{reviewError ?? review.blocked ?? review.requirements.note}</span>;
}

/** The latest submission's text as typed, trimmed: the live raw_requirements_text, else the stage's
 * approved copy (a session hydrated from the repo), else empty. */
function lastSubmittedText(state: WorkflowState, approvedContent: unknown): string {
  return (state.raw_requirements_text || (approvedContent as { content?: string } | null)?.content || "").trim();
}

/** Whether Submit is disabled: nothing typed, a submit or run in flight, a review open that does not
 * take the revised document, or the run lock (see `runLocked`). */
function submitDisabled(f: { empty: boolean; busy: boolean; reviewBlocks: boolean; runLocked: boolean }): boolean {
  return f.empty || f.busy || f.reviewBlocks || f.runLocked;
}

/** The text this session was last submitted with, verbatim and read-only. */
function SubmittedRequirements({ text }: { text: string }) {
  return (
    <details className="ui-panel">
      <summary className={`cursor-pointer px-3 py-2 ${typo.label} text-muted-foreground`}>
        Last submitted requirements (read-only)
      </summary>
      <pre className={`max-h-[40vh] overflow-y-auto whitespace-pre-wrap border-t border-border p-3 font-sans ${typo.body}`}>
        {text}
      </pre>
    </details>
  );
}

/** Why Submit is locked while a run holds the requirements: a stopped run offers Resume; a live one
 * just says it is in progress. */
function RunLockNotice({ interrupted, resuming, onResume }: { interrupted: boolean; resuming: boolean; onResume: () => void }) {
  if (interrupted) {
    return (
      <span className={`flex items-center gap-2 ${typo.meta} text-warning`}>
        This run appears to have stopped — Resume before submitting new requirements.
        <button type="button" className="ui-button-primary px-2 py-1 text-xs" disabled={resuming} onClick={onResume}>
          {resuming ? "Resuming…" : "Resume"}
        </button>
      </span>
    );
  }
  return (
    <span className={`${typo.meta} text-muted-foreground`}>
      A run is in progress — requirements are locked until it ends (resubmit afterwards for a delta).
    </span>
  );
}

// Memoized (shallow prop comparison) so AppShell's unrelated local-state re-renders don't also
// force this while it's the hidden tab -- owner/repo/workBranch are stable per session.
export const RequirementsView = memo(RequirementsViewImpl);

/** Parses the New Ticket form's sessionStorage handoff payload (see the rehydrate effect above)
 * into the combined requirements text, or null for a missing/malformed/empty payload -- kept
 * outside the effect body so that one stays a flat, single-branch setState-from-external-state
 * read. */
function parseNewTicketHandoff(raw: string): string | null {
  try {
    const { title, description } = JSON.parse(raw) as { title: string; description: string };
    const combined = description ? `${title}\n\n${description}` : title;
    return combined.trim() ? combined : null;
  } catch {
    // Malformed handoff payload -- ignore, fall through to the normal server-state rehydrate.
    return null;
  }
}
