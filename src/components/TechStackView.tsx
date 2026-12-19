"use client";

import { UseAgentUpdate, useAgent, useAttachments } from "@copilotkit/react-core/v2";
import { memo, useEffect, useRef, useState } from "react";
import { AttachmentEditor, SHARED_ATTACHMENTS_CONFIG } from "@/components/AttachmentEditor";
import { Spinner } from "@/components/Spinner";
import { ViewContainer } from "@/components/ViewContainer";
import { REVIEW_ACTION_CLASS, useReview, type ReviewPosture, type ReviewVerification } from "@/lib/review-context";
import { useRunActivity } from "@/lib/run-activity-context";
import { useSandboxStatus } from "@/lib/sandbox-status-context";
import { useWorkflowThread } from "@/lib/workflow-thread-context";
import { usePipeline } from "@/lib/pipeline";
import type { CannedTechStack, PresenceList, TechStackCatalogResponse, WorkflowState } from "@/lib/workflow-types";
import { typo } from "@/lib/typography";

/**
 * First tab in the workflow, before Requirements. Replaces the old chat-sidebar greenfield picker
 * and app-discovery's silent auto-approval -- every repository, empty or not, gets reviewed here
 * before the rest of the pipeline runs.
 *
 * Load/edit/submit shape mirrors RequirementsView, but the gate itself is real (tech-stack's
 * StageSpec is `requires_human_gate=True` now): Submit posts the edited markdown to the open review
 * (POST /api/sessions/{id}/review, action "submit") -- the agent resumes the gate with it, and
 * agent/src/graph.py's make_gate_node/resolve_tech_stack_submission save, extract into structured
 * JSON, and commit it. The review itself (markdown, picker, last verdict, copy) is the server's
 * view model (agent/src/review_view.py).
 */
function TechStackViewImpl() {
  // agentId only -- AppShell already registered this proxied agent (see RequirementsView.tsx).
  const { localAgentId, threadId } = useWorkflowThread();
  const { agent } = useAgent({ agentId: localAgentId, updates: [UseAgentUpdate.OnStateChanged, UseAgentUpdate.OnRunStatusChanged] });
  const { review, submit } = useReview();

  const techStack = review.open && review.kind === "tech_stack" ? review.tech_stack : null;
  const isOpen = techStack != null;
  const showDropdown = techStack?.show_catalog === true;

  const [text, setText] = useState("");
  const [catalog, setCatalog] = useState<CannedTechStack[]>([]);
  const [pickerCopy, setPickerCopy] = useState<{ label?: string; placeholder?: string }>({});
  const [selectedStackId, setSelectedStackId] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const syncedRef = useRef(false);

  // Same editor stack as RequirementsView (user requirement 2026-08-31: identical look & feel,
  // paste-inline-screenshots everywhere). Note: tech-stack Submit resolves with markdown only,
  // so pasted images preview here but are not carried into the committed tech-stack.md.
  const attachmentsApi = useAttachments({
    config: {
      enabled: true,
      ...SHARED_ATTACHMENTS_CONFIG,
      onUploadFailed: ({ file, message }) => setUploadError(`${file.name}: ${message}`),
    },
  });

  useEffect(() => {
    if (!showDropdown) return;
    fetch("/api/tech-stack-catalog")
      .then((res) => (res.ok ? (res.json() as Promise<TechStackCatalogResponse>) : { stacks: [] }))
      .then((body) => {
        setCatalog(body.stacks ?? []);
        setPickerCopy({ label: body.picker_label, placeholder: body.picker_placeholder });
      })
      .catch(() => setCatalog([]));
  }, [showDropdown]);

  // A rejected submission (Part 2 Task 10) reopens this SAME gate a second time once the redraft
  // is ready -- before Task 10, Submit's only outcome (implicit approval) always advanced the
  // pipeline past tech-stack, so this gate could never reopen within one mount and the one-shot
  // guard below never needed resetting. Without this, a reject would leave the just-rejected text
  // sitting in the editor forever instead of showing the fresh redraft. Keyed by the review's id:
  // each gate opening is a new one (a failed after-submit verify re-opens with a new id too).
  const openReviewId = isOpen ? review.id : null;
  useEffect(() => {
    if (openReviewId != null) syncedRef.current = false;
  }, [openReviewId]);

  // Prefill exactly once per gate occurrence from whatever the gate is showing -- never clobber
  // an active edit. A per-session draft copy (saved on every change below) takes precedence over
  // the gate's own markdown: any remount (tab switch, hot reload) resets this component's state,
  // and prefilling back to the gate's stub silently REPLACED a picked/edited stack -- observed
  // live 2026-08-31: the greenfield stub got submitted and approved instead of the user's
  // Angular+.NET pick. Same sessionStorage-degrades-silently rules as RequirementsView.
  useEffect(() => {
    if (syncedRef.current || techStack == null) return;
    let saved: string | null = null;
    try {
      saved = sessionStorage.getItem(`aidw:techstack-draft:${threadId}`);
    } catch {
      saved = null;
    }
    setText(saved || techStack.markdown);
    syncedRef.current = true;
  }, [techStack, threadId]);

  function updateText(value: string) {
    setText(value);
    try {
      sessionStorage.setItem(`aidw:techstack-draft:${threadId}`, value);
    } catch {
      // Storage blocked -- the remount safety net is lost, editing still works.
    }
  }

  function pickStack(id: string) {
    setSelectedStackId(id);
    const found = catalog.find((s) => s.id === id);
    if (found) updateText(found.markdown); // overwrites the editor; still hand-editable after
  }

  // Every action the server offers -- Submit, or an admin's posture choice / the one-time
  // acknowledgment, which submit this same text. Enabled and hint are the server's call. The
  // panel's detection fingerprint rides along so an admin decides what they saw (R27).
  async function handleAction(actionId: string) {
    setSubmitting(true);
    try {
      const fingerprint = techStack?.posture?.detected_fingerprint;
      // The submitted text is the stack of record now -- a stale draft copy must not resurrect
      // on the next session/gate against this thread. Kept when the agent refused the action.
      if (await submit(actionId, text, fingerprint ? { detected_fingerprint: fingerprint } : undefined)) {
        try {
          sessionStorage.removeItem(`aidw:techstack-draft:${threadId}`);
        } catch {
          // ignore
        }
      }
    } finally {
      setSubmitting(false);
    }
  }

  // Reject + feedback REMOVED (user decision 2026-08-31): unlike spec/plan, this stage's whole
  // artifact sits in the editable textarea below -- "reject with feedback so the LLM redrafts"
  // is strictly worse than the user just editing the text and submitting. The gate's server-side
  // {decision, feedback} contract (graph.py make_gate_node) is untouched; this tab simply never
  // sends it.

  const state = (agent.state ?? {}) as WorkflowState;
  const stage = state.stages?.["tech-stack"]; // stage-literal-ok: Tech Stack's own bespoke view

  return (
    <ViewContainer>
      <div>
        <h1 className={`${typo.tabTitle}`}>Tech Stack</h1>
        <p className={`${typo.tabDesc} text-muted-foreground`}>
          {techStack?.subtitle ?? "The technology stack this session builds against."}
        </p>
      </div>

      {!isOpen && <TechStackStatus stage={stage} threadId={threadId} />}

      {isOpen && (
        <>
          {showDropdown && <StackPicker catalog={catalog} copy={pickerCopy} selected={selectedStackId} onPick={pickStack} />}

          {techStack.posture && <PosturePanel posture={techStack.posture} />}

          {techStack.verification && <SubmissionVerification verification={techStack.verification} />}

          <AttachmentEditor
            value={text}
            onChange={updateText}
            attachmentsApi={attachmentsApi}
            disabled={submitting}
            minHeightClassName="h-[63vh]"
            uploadError={uploadError}
          />

          <ReviewActionBar text={text} submitting={submitting} onAction={(id) => void handleAction(id)} />
        </>
      )}
    </ViewContainer>
  );
}

type TechStackStage = NonNullable<WorkflowState["stages"]>[string] | undefined;

/** What the tab shows while its gate is not open: the confirmed stack once approved, else the wait.
 *
 * Two different waits share this slot: before the gate the pipeline is detecting; after Submit it is
 * saving (structured extraction + commit) -- calling the second one "Detecting" read as the app
 * having lost the submission (user, 2026-08-31). ready_for_review with no open interrupt can only be
 * the post-submit phase.
 *
 * sandboxStatus check: a spinner with no failure signal of its own spun forever on a provisioning
 * failure (SandboxSessionBoot's banner is the actual error surface), an idle-paused workspace, or a
 * stale reload of a terminated session -- none is "detecting". Empty-tabs fix (root-caused
 * 2026-09-12): none of this ever checked durable truth, so a session long past tech-stack showed
 * "Detecting…" forever whenever the live snapshot hadn't (re)arrived -- now the only way most
 * sessions show anything at all, since nothing auto-fires a live snapshot anymore. */
function TechStackStatus({ stage, threadId }: { stage: TechStackStage; threadId: string }) {
  const [sandboxStatus] = useSandboxStatus();
  const [runActivity] = useRunActivity();
  const { stageOrderIndex } = usePipeline();
  if (stage?.status === "approved") {
    return <ConfirmedTechStackSummary content={stage.approved_content} threadId={threadId} />;
  }
  if (sandboxStatus !== "provisioning" && sandboxStatus !== "ready") return null;
  return (
    <TechStackPending
      pastTechStack={stageOrderIndex(runActivity?.currentStage) > stageOrderIndex("tech-stack")} // stage-literal-ok: Tech Stack's own bespoke view
      saving={stage?.status === "ready_for_review"}
    />
  );
}

/** The open gate's actions (the server's), with its error, block reason or note beside them. */
function ReviewActionBar({ text, submitting, onAction }: { text: string; submitting: boolean; onAction: (id: string) => void }) {
  const { review, submitting: reviewSubmitting, error: reviewError } = useReview();
  const note = reviewError ?? review.blocked ?? review.note;
  const busy = submitting || reviewSubmitting;
  return (
    <div className="flex items-center justify-end gap-3">
      {note && <span className={`${typo.meta} text-muted-foreground`}>{note}</span>}
      {(review.actions ?? []).map((a) => (
        <button
          key={a.id}
          type="button"
          className={`px-4 py-2 text-sm ${REVIEW_ACTION_CLASS[a.style] ?? REVIEW_ACTION_CLASS.primary}`}
          disabled={!a.enabled || (a.needs_text && text.trim().length === 0) || busy}
          title={!a.enabled ? (a.hint ?? undefined) : undefined}
          onClick={() => onAction(a.id)}
        >
          {busy ? "Saving…" : a.label}
        </button>
      ))}
    </div>
  );
}

/** The wait before the tech-stack gate opens: "approved, syncing" once the run is past tech-stack,
 * "saving" after Submit (a ready_for_review stage with no open gate), else "detecting". */
function TechStackPending({ pastTechStack, saving }: { pastTechStack: boolean; saving: boolean }) {
  if (pastTechStack) {
    return <p className={`${typo.body} text-muted-foreground`}>Approved — waiting for full detail to sync…</p>;
  }
  return (
    <p className={`flex items-center gap-2 ${typo.body} text-muted-foreground`}>
      <Spinner />
      {saving
        ? "Saving your tech stack — extracting the structured details every later stage builds on…"
        : "Detecting your tech stack…"}
    </p>
  );
}

/** The catalog picker: choosing a stack overwrites the editor with its markdown (still editable).
 * Label and placeholder are the server's copy. */
function StackPicker({
  catalog,
  copy,
  selected,
  onPick,
}: {
  catalog: CannedTechStack[];
  copy: { label?: string; placeholder?: string };
  selected: string;
  onPick: (id: string) => void;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className={`${typo.itemTitle} text-foreground`}>{copy.label}</span>
      <select
        className={`ui-input px-3 py-2 ${typo.body}`}
        value={selected}
        onChange={(event) => onPick(event.target.value)}
        disabled={catalog.length === 0}
      >
        <option value="" disabled>
          {catalog.length === 0 ? "Loading stacks…" : copy.placeholder}
        </option>
        {catalog.map((stack) => (
          <option key={stack.id} value={stack.id}>
            {stack.title}
          </option>
        ))}
      </select>
    </label>
  );
}

// No props -- memoized so AppShell's unrelated local-state re-renders don't also force this
// while it's the hidden tab.
export const TechStackView = memo(TechStackViewImpl);

/** The after-submit gate sent the submission back: what failed (server-built rows), so the human
 * can fix the text. */
function SubmissionVerification({ verification }: { verification: ReviewVerification }) {
  return (
    <div role="alert" className={`flex flex-col gap-1.5 ui-notice-danger p-3 ${typo.body}`}>
      <p className="font-medium text-foreground">{verification.title}</p>
      {verification.items.length > 0 ? (
        <ul className={`flex flex-col gap-1 ${typo.meta}`}>
          {verification.items.map((c) => (
            <li key={c.key} className="text-foreground">
              <span className="font-medium">{c.label}</span>
              {c.detail && <> — {c.detail}</>}
            </li>
          ))}
        </ul>
      ) : (
        verification.feedback && <p className={`${typo.meta} whitespace-pre-wrap text-foreground`}>{verification.feedback}</p>
      )}
    </div>
  );
}

const POSTURE_TONE: Record<ReviewPosture["tone"], string> = {
  info: "ui-notice-info",
  warn: "ui-notice-warning",
  error: "ui-notice-danger",
};

/** The repository's sign-in posture for this stack (server-built panel). "Add to catalog" is a
 * settings write (PUT /api/repos/access-settings), not part of the review. */
function PosturePanel({ posture }: { posture: ReviewPosture }) {
  const [adding, setAdding] = useState(false);
  const [added, setAdded] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);

  async function addRoles() {
    if (!posture.add_roles) return;
    setAdding(true);
    setAddError(null);
    try {
      const res = await fetch("/api/repos/access-settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(posture.add_roles.request),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: unknown } | null;
        throw new Error(typeof body?.detail === "string" ? body.detail : `HTTP ${res.status}`);
      }
      setAdded(true);
    } catch (err) {
      setAddError(err instanceof Error ? err.message : String(err));
    } finally {
      setAdding(false);
    }
  }

  return (
    <div className={`flex flex-col gap-1.5 p-3 ${typo.body} ${POSTURE_TONE[posture.tone]}`}>
      <p className="font-medium">{posture.title}</p>
      {posture.reason && <p className={`${typo.meta}`}>{posture.reason}</p>}
      {posture.warn && <p className={`${typo.label}`}>{posture.warn}</p>}
      {posture.evidence.length > 0 && (
        <>
          <p className={`${typo.label}`}>{posture.evidence_heading}</p>
          <ul className={`flex flex-col gap-0.5 ${typo.meta}`}>
            {posture.evidence.map((e) => (
              <li key={e.key}>
                <code>{e.signature}</code> — <code>{e.file}</code>
              </li>
            ))}
          </ul>
        </>
      )}
      {posture.note && <p className={`${typo.meta}`}>{posture.note}</p>}
      {posture.add_roles && (
        <div className={`flex flex-wrap items-center gap-2 ${typo.meta}`}>
          <span>{posture.add_roles.heading}</span>
          {added ? (
            <span className="font-medium">{posture.add_roles.added_label}</span>
          ) : (
            <button
              type="button"
              className="ui-button px-2.5 py-1"
              disabled={adding}
              onClick={() => void addRoles()}
            >
              {posture.add_roles.label}
            </button>
          )}
          {addError && <span className="text-danger">{addError}</span>}
        </div>
      )}
    </div>
  );
}

function ConfirmedTechStackSummary({ content, threadId }: { content: unknown; threadId: string }) {
  const c = (content ?? {}) as {
    summary?: string;
    languages?: PresenceList | string[];
    frameworks?: PresenceList | string[];
    // B2 (tech-stack startability pivot): brownfield-only, set once by the boot probe
    // (preflight_nodes.probe_tech_stack_startability) that runs alongside tech-stack approval.
    // Absent (undefined) on a greenfield repo or one onboarded before this field existed -- treated
    // the same as `true` everywhere this is read (backend and frontend both default startable to
    // true), so this banner only ever renders when it's explicitly `false`.
    startable?: boolean;
    not_startable_reason?: string | null;
  };
  // Local override: the recheck button's own response is the freshest verdict there is (it just
  // rewrote tech-stack.approved.json), but nothing re-streams `agent.state` outside of an actual
  // graph run/resume -- see preflight_nodes.recheck_tech_stack_startability's own docstring for why
  // the file write alone is still correct for the NEXT resume. A successful recheck (startable:
  // true) self-resolves the banner below with no extra wiring, since `startable` reads the
  // override first. ponytail: does NOT reset if `content` itself later changes out from under a
  // still-mounted tab (a real background resync) -- that's a rare edge case this codebase's
  // stricter react-hooks/refs rules make annoying to guard against during render; add a
  // content-change reset if it's ever actually observed in practice.
  const [recheck, setRecheck] = useState<{ startable: boolean; reason: string | null } | null>(null);
  const [rechecking, setRechecking] = useState(false);
  const [recheckError, setRecheckError] = useState<string | null>(null);

  const startable = recheck ? recheck.startable : (c.startable ?? true);
  const notStartableReason = recheck ? recheck.reason : c.not_startable_reason;

  async function handleRecheck() {
    setRechecking(true);
    setRecheckError(null);
    try {
      const res = await fetch("/api/sessions/actions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sessionId: threadId, action: "recheck-tech-stack-boot" }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.detail || `recheck failed (${res.status})`);
      }
      const body = (await res.json()) as { startable?: boolean; not_startable_reason?: string | null };
      setRecheck({ startable: body.startable ?? false, reason: body.not_startable_reason ?? null });
    } catch (err) {
      setRecheckError(err instanceof Error ? err.message : "recheck failed");
    } finally {
      setRechecking(false);
    }
  }

  return (
    <div className="flex flex-col gap-2 ui-panel p-4">
      <div className="flex items-center gap-2">
        <span className={`rounded-full bg-success-tint px-2.5 py-0.5 ${typo.label} text-foreground`}>
          Confirmed
        </span>
      </div>
      {c.summary && <p className={`${typo.body} text-foreground`}>{c.summary}</p>}
      <StackTechnologies languages={c.languages} frameworks={c.frameworks} />
      {!startable && (
        <NotStartableNotice reason={notStartableReason} rechecking={rechecking} error={recheckError} onRecheck={handleRecheck} />
      )}
    </div>
  );
}

/** A TechStack list field's values: a PresenceList (agent/src/schemas.py, since 2026-09-02), or the
 * plain list an older approval stored -- the same two shapes tech_stack_signals.presence_values reads. */
function presenceValues(field: PresenceList | string[] | null | undefined): string[] {
  if (Array.isArray(field)) return field;
  return Array.isArray(field?.values) ? field.values : [];
}

/** The confirmed stack's languages and frameworks on one line; nothing when it lists neither. */
function StackTechnologies({ languages, frameworks }: { languages?: PresenceList | string[] | null; frameworks?: PresenceList | string[] | null }) {
  const all = [...presenceValues(languages), ...presenceValues(frameworks)];
  if (all.length === 0) return null;
  return <p className={`${typo.meta} text-muted-foreground`}>{all.join(" · ")}</p>;
}

/** The warning that the brownfield app did not start during setup, with a Recheck button. */
function NotStartableNotice({
  reason,
  rechecking,
  error,
  onRecheck,
}: {
  reason: string | null | undefined;
  rechecking: boolean;
  error: string | null;
  onRecheck: () => void;
}) {
  return (
    <div className="flex flex-col gap-1.5 ui-notice-warning p-3">
      <p className={`${typo.label} text-foreground`}>
        This application did not start during setup — e2e and App Health are unavailable.
      </p>
      {reason && <p className={`${typo.meta} text-muted-foreground`}>{reason}</p>}
      <div>
        <button type="button" className="ui-button px-3 py-1 text-xs" disabled={rechecking} onClick={onRecheck}>
          {rechecking ? "Rechecking…" : "Recheck"}
        </button>
      </div>
      {error && <p className={`${typo.meta} text-danger`}>{error}</p>}
    </div>
  );
}

