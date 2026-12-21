import { createCatalog } from "@copilotkit/a2ui-renderer";
import type { ReactElement, ReactNode } from "react";
import { z } from "zod";
import { CATALOG_ID } from "@/lib/a2ui-surface-ids";
import { MermaidDiagram } from "@/components/MermaidDiagram";
import { typo } from "@/lib/typography";


// Mirrors agent/src/schemas.py field-for-field (SPECIFICATION.md Section 4).
// Field names are snake_case to match the Pydantic JSON dump verbatim.
// Per-run scope lifecycle, stamped by the spec verify (graph.py) from the id ledger. Optional so
// pre-stamp envelopes still parse.
// "reopened": a bug ticket reopened this criterion (bug_affected_ac_ids) without rewording it.
const ChangeSchema = z.enum(["new", "modified", "deleted", "unchanged", "deferred", "activated", "reopened"]).optional();

const AcceptanceCriterionSchema = z.object({
  id: z.string(),
  description: z.string(),
  change: ChangeSchema,
  // Parked for a later phase (specified, reviewed, not built this ticket) -- optional so
  // envelopes from before deferred scope existed still parse.
  deferred: z.boolean().optional().default(false),
  // Whether this criterion has a visible user-facing surface (user requirement 2026-09-01) --
  // the Plan gate demands a wireframe cite every live one of these; optional for the same
  // before-this-field-existed reason as `deferred`.
  ui_related: z.boolean().optional().default(false),
});

const UserStorySchema = z.object({
  id: z.string(),
  title: z.string(),
  narrative: z.string(),
  acceptance_criteria: z.array(AcceptanceCriterionSchema),
  change: ChangeSchema,
  deferred: z.boolean().optional().default(false),
});

const RetiredStorySchema = z.object({ id: z.string(), title: z.string() });
const RetiredCriterionSchema = z.object({ id: z.string(), description: z.string(), parent_us_id: z.string() });

// One row per story of the last-approved specification: what this ticket decided for it. Built by
// the agent (spec_ledger.build_story_decision_rows) -- labels, tone and order are its call; this
// only maps tone to a class. `tone` stays a plain string so a new tone never fails the whole parse.
const StoryDecisionRowSchema = z.object({
  us_id: z.string(),
  title: z.string(),
  decision_label: z.string(),
  tone: z.string(),
  reason: z.string().optional().default(""),
  prd_change_ids: z.array(z.string()).optional().default([]),
});

// One row per requirement this round's PRD merge removed or changed (PC-n), and which story decision
// accounts for it. Built by the agent (spec_ledger.build_prd_change_rows), same contract as above.
const PrdChangeRowSchema = z.object({
  id: z.string(),
  label: z.string(),
  tone: z.string(),
  prior_text: z.string().optional().default(""),
  new_text: z.string().optional().default(""),
  delta_quote: z.string().optional().default(""),
  addressed_by: z.string(),
});

const SpecQuestionSchema = z.object({
  id: z.string(),
  question: z.string(),
  status: z.enum(["open", "answered", "assumed"]),
  answer: z.string().optional().default(""),
  suggested_choices: z.array(z.string()).optional().default([]),
});

// Mirrors agent/src/schemas.py's PresenceList (and the structurally-identical DiagramPresence/
// WireframePresence): a typed replacement for a bare array whenever empty is ambiguous between
// "looked, found nothing" and "never looked". Root-caused 2026-09-12: assumptions/out_of_scope/
// risk_notes/diagrams/wireframes were still declared as bare arrays here, so `safeParse` failed
// the WHOLE Specification/ImplementationPlan object the instant real content arrived (these
// fields are never actually empty arrays on the wire) -- silently blanking the pre-approval
// fallback path (the A2UI surface message masked this during a live run; nothing masks it once
// that surface never arrives, e.g. reading straight from a durable checkpoint).
function presenceListSchema<T extends z.ZodTypeAny>(valueSchema: T) {
  return z.object({
    status: z.enum(["present", "absent"]),
    values: z.array(valueSchema).optional().default([]),
    reason: z.string().optional().default(""),
  });
}

const SpecificationSchema = z.object({
  title: z.string(),
  summary: z.string(),
  user_stories: z.array(UserStorySchema),
  assumptions: presenceListSchema(z.string()),
  out_of_scope: presenceListSchema(z.string()),
  // Optional so envelopes from before the question ledger existed still parse.
  questions: z.array(SpecQuestionSchema).optional().default([]),
  retired_user_stories: z.array(RetiredStorySchema).optional().default([]),
  retired_acceptance_criteria: z.array(RetiredCriterionSchema).optional().default([]),
  // Optional: absent on a first ticket and on envelopes from before story decisions existed.
  story_decision_rows: z.array(StoryDecisionRowSchema).optional().default([]),
  prd_change_rows: z.array(PrdChangeRowSchema).optional().default([]),
});

const PlanStepSchema = z.object({
  id: z.string(),
  description: z.string(),
  // Optional so envelopes from before plan lifecycle badges existed still parse. `change` is
  // stamped deterministically by the plan verify (strongest change among the criteria the step
  // fulfils, from the approved spec's own per-AC stamps); `removes_ids` is the model's explicit
  // declaration of which retired scope's delivered artifacts this step deletes (gate-validated);
  // `ui_related` flags whether this step has a visible surface -- gate-enforced (a deterministic
  // Plan gate demands at least one wireframe cite one of a ui_related step's ac_ids).
  kind: z.enum(["feature", "infrastructure"]).optional().default("feature"),
  ac_ids: z.array(z.string()).optional().default([]),
  removes_ids: z.array(z.string()).optional().default([]),
  change: ChangeSchema.nullable().optional(),
  ui_related: z.boolean().optional().default(false),
  // Tests this step requires (file + scenario), shown as authored; absent on older plans.
  tests: z.array(z.object({ file: z.string(), covers: z.string() })).optional().default([]),
});

const WireframeSchema = z.object({
  screen: z.string(),
  html_source: z.string(),
  // Which Acceptance Criteria this screen is evidence for (user requirement 2026-08-31) --
  // optional so envelopes from before this field existed still parse.
  ac_ids: z.array(z.string()).optional().default([]),
});

// Rendered client-side from `mermaid_source` (mermaid.js, same engine the backend's mmdc CLI
// uses to validate syntax at verify time) -- self-contained like a wireframe's inline HTML, no
// fetch/proxy/push-state dependency: the diagram always reflects exactly the draft being
// reviewed, committed or not. An earlier version fetched the server-rendered SVG through the
// raw-content proxy instead; that meant a not-yet-pushed commit 404'd (found live 2026-09-01,
// right after this exact feature shipped) and the diagram simply never appeared.
const PlanDiagramSchema = z.object({
  name: z.string(),
  kind: z.string(),
  mermaid_source: z.string().optional().default(""),
});

const ImplementationPlanSchema = z.object({
  overview: z.string(),
  plan_steps: z.array(PlanStepSchema),
  risk_notes: presenceListSchema(z.string()),
  // Optional so envelopes from before wireframes/diagrams existed still parse.
  wireframes: presenceListSchema(WireframeSchema).optional().default({ status: "absent", values: [], reason: "" }),
  diagrams: presenceListSchema(PlanDiagramSchema).optional().default({ status: "absent", values: [], reason: "" }),
  // Criteria the plan says the scaffold delivers in full (agent/src/schemas.py
  // ScaffoldProvidedCriterion) -- optional so plans from before the field existed still parse.
  scaffold_provided_criteria: z
    .array(z.object({ ac_id: z.string(), reason: z.string().optional().default("") }))
    .optional()
    .default([]),
});

export type Specification = z.infer<typeof SpecificationSchema>;
export type ImplementationPlan = z.infer<typeof ImplementationPlanSchema>;

/** Safe parsers for rendering a stage's raw streamed `draft`/`approved_content` dict directly
 * (the pre-approval fallback when no A2UI surface message exists yet). Zod validation, not a
 * cast: a partial or clarifying-questions-only draft returns null instead of crashing `.map`. */
export function parseSpecification(data: unknown): Specification | null {
  const result = SpecificationSchema.safeParse(data);
  return result.success ? result.data : null;
}

export function parseImplementationPlan(data: unknown): ImplementationPlan | null {
  const result = ImplementationPlanSchema.safeParse(data);
  return result.success ? result.data : null;
}

// Audit findings are deliberately never rendered: the pipeline's design intent is that a human
// reviewer only ever sees final, gap-addressed content, never the intermediate list of what the
// audit pass found and fixed (see the plan's "Audit findings hidden from the user" requirement).
// Still accepted in props below (the backend still sends it in every envelope), just unused here.

/** Real ledger ids only (user, 2026-08-31): a draft mid-verify still carries the model's own
 * placeholder ids ("n-us7", "story-a") -- rendering those read as a labeling scheme. The ledger
 * overwrites them with US-#### ids at verify; until then the id chip is simply omitted. */
function realIdOrNull(id: string): string | null {
  return /^US-\d{4}(?:\.\d+|)$/.test(id) ? id : null;
}

/** Scope-lifecycle chip (user requirement 2026-08-31): 'new' and 'updated' get loud colors;
 * 'deleted' items render crossed-out via the retired lists instead of a chip. 'deferred'/
 * 'activated' (2026-08-31): parked scope shows a quiet slate chip whether or not it changed this
 * run (its parked-ness is the fact the reviewer needs); a promotion this run gets a loud
 * 'activated'.
 *
 * 'unchanged' USED to render nothing at all ("the common case must not add noise") -- flagged
 * live, twice, as a "critical, persistent bug": on a second-or-later revision, every genuinely
 * untouched story/AC went silent next to the few that changed, and blank space next to a real
 * badge on a sibling item reads as broken tracking, not as "nothing to report." Verified against
 * the raw draft JSON both times: the `change` field was correctly computed as "unchanged" in
 * every case -- this was a rendering choice, not a stamping bug. Every live item now always
 * carries a visible, low-contrast chip so the reviewer never has to wonder whether a blank space
 * means "unchanged" or "the tracking broke." */
export function ChangeBadge({
  change,
  deferred,
}: {
  // A plain string: the Tests tab's inventory (TestInventoryView) shares this chip and sends the
  // server's own vocabulary; anything unrecognised reads as "unchanged".
  change?: string;
  deferred?: boolean;
}) {
  if (deferred || change === "deferred") {
    return <span className="ml-1.5 rounded-full bg-mist/60 px-1.5 text-xs font-normal text-foreground">deferred</span>;
  }
  if (change === "activated") {
    return (
      <span className="ml-1.5 rounded-full bg-success-tint px-1.5 text-xs font-normal text-foreground">activated</span>
    );
  }
  if (change === "new") {
    return <span className="ml-1.5 rounded-full bg-success-tint px-1.5 text-xs font-normal text-foreground">new</span>;
  }
  if (change === "modified") {
    return <span className="ml-1.5 rounded-full bg-warning-tint px-1.5 text-xs font-normal text-foreground">updated</span>;
  }
  if (change === "reopened") {
    return <span className="ml-1.5 rounded-full bg-danger-tint px-1.5 text-xs font-normal text-foreground">reopened</span>;
  }
  // Spec/Plan never pass this (their removed items render crossed out instead); the Tests tab does,
  // next to a crossed-out test, so a deletion reads as deliberate rather than as a rendering glitch.
  if (change === "deleted") {
    return <span className="ml-1.5 rounded-full bg-danger-tint px-1.5 text-xs font-normal text-foreground">deleted</span>;
  }
  return <span className="ml-1.5 rounded-full bg-muted px-1.5 text-xs font-normal text-muted-foreground">unchanged</span>;
}

/** Shared "has a visible surface" marker (user requirement 2026-09-01) -- same chip on a
 * Specification AC and the Plan step(s) that fulfil it, so the tag reads as one continuous fact
 * as the reviewer moves between tabs, not two different indicators that happen to say "UI". */
function UiChip() {
  return <span className="ml-1.5 rounded-full bg-info-tint px-1.5 font-sans text-xs font-normal text-foreground">UI</span>;
}

/** One collapsed list of resolved clarifying questions -- each id, its question and the answer under it
 * -- below a `summary` line naming who resolved them. */
function ResolvedQuestions({ summary, questions }: { summary: ReactNode; questions: z.infer<typeof SpecQuestionSchema>[] }) {
  return (
    <details className="ui-panel px-3 py-2 text-sm">
      <summary className="cursor-pointer text-foreground">{summary}</summary>
      <ul className="mt-1 space-y-1">
        {questions.map((q) => (
          <li key={q.id} className="text-sm text-foreground">
            <span className="mr-1 font-mono text-xs text-muted-foreground">{q.id}</span>
            {q.question}
            {q.answer && <span className="block pl-4 text-xs text-muted-foreground">↳ {q.answer}</span>}
          </li>
        ))}
      </ul>
    </details>
  );
}

const DECISION_TONE_CLASS: Record<string, string> = {
  missing: "bg-danger-tint text-foreground",
  retired: "bg-mist/60 text-foreground",
  modified: "bg-warning-tint text-foreground",
  removed: "bg-mist/60 text-foreground",
  unchanged: "bg-muted text-muted-foreground",
};

export function SpecificationSurfaceRenderer({
  specification: spec,
}: {
  specification: Specification;
  auditFindings?: string[];
}) {
  const openQuestions = (spec.questions ?? []).filter((q) => q.status === "open");
  // Split by WHO resolved them (user, 2026-08-31): "Resolved questions" read as if a person had
  // answered -- 'answered' means the requirements document settled it, 'assumed' means the agent
  // picked a default itself (overridable by editing the requirements).
  const answeredQuestions = (spec.questions ?? []).filter((q) => q.status === "answered");
  const assumedQuestions = (spec.questions ?? []).filter((q) => q.status === "assumed");

  // Compact layout (user, 2026-08-31): id + title share one line, halved paddings/gaps -- the
  // airy original spent half the review box on whitespace.
  return (
    <div className="space-y-3">
      <div>
        <h2 className={typo.tabTitle}>{spec.title}</h2>
        <p className="text-muted-foreground">{spec.summary}</p>
      </div>

      {/* Question ledger (user requirement 2026-08-31): open questions on top in amber -- these
          pause the pipeline until answered in the requirements document; resolved history stays
          reviewable underneath, each answer tracing back to the doc or an explicit assumption. */}
      {openQuestions.length > 0 && (
        <div className="ui-notice-warning px-3 py-2">
          <p className="text-sm font-medium text-foreground">
            Open questions — answer these in the Requirements document, then resubmit:
          </p>
          <ul className="mt-1 space-y-1">
            {openQuestions.map((q) => (
              <li key={q.id} className="text-sm text-foreground">
                <span className="mr-1 font-mono text-xs text-muted-foreground">{q.id}</span>
                {q.question}
                {q.suggested_choices.length > 0 && (
                  <span className="text-xs text-muted-foreground"> (e.g. {q.suggested_choices.join(" / ")})</span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {answeredQuestions.length > 0 && (
        <ResolvedQuestions
          summary={<>Answered from your requirements ({answeredQuestions.length})</>}
          questions={answeredQuestions}
        />
      )}
      {assumedQuestions.length > 0 && (
        <ResolvedQuestions
          summary={
            <>
              Assumed by the agent ({assumedQuestions.length}) — override any by stating your choice in the
              Requirements document and resubmitting
            </>
          }
          questions={assumedQuestions}
        />
      )}

      {/* Requirements this round's PRD merge removed or changed -- each must be tied to the story
          decision it drives. "(implied)" means the new text never named it; that is the one to check. */}
      {(spec.prd_change_rows ?? []).length > 0 && (
        <details open className="ui-panel px-3 py-2 text-sm">
          <summary className="cursor-pointer font-medium text-foreground">
            Requirements this round changed ({spec.prd_change_rows.length})
          </summary>
          <table className="mt-1 w-full text-left text-sm">
            <tbody>
              {spec.prd_change_rows.map((row) => (
                <tr key={row.id} className="border-t border-border/50 align-top">
                  <td className="py-1 pr-2 font-mono text-xs text-muted-foreground">{row.id}</td>
                  <td className="py-1 pr-2">
                    <span className={`rounded-full px-1.5 text-xs ${DECISION_TONE_CLASS[row.tone] ?? "bg-muted text-muted-foreground"}`}>
                      {row.label}
                    </span>
                  </td>
                  <td className="py-1 pr-2 text-foreground">
                    {row.prior_text}
                    {row.new_text && <span className="text-muted-foreground"> → {row.new_text}</span>}
                    {row.delta_quote && <span className="block text-xs text-muted-foreground">“{row.delta_quote}”</span>}
                  </td>
                  <td className="py-1 text-xs text-muted-foreground">{row.addressed_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}

      {/* What this ticket decided for every existing story -- the place a reviewer spots an
          implied change left undone ("Delete a note: unchanged" next to a new "notes are permanent"
          criterion). Rows arrive sorted, the ones that need attention first. */}
      {(spec.story_decision_rows ?? []).length > 0 && (
        <details open className="ui-panel px-3 py-2 text-sm">
          <summary className="cursor-pointer font-medium text-foreground">
            Existing stories — what this ticket does to each ({spec.story_decision_rows.length})
          </summary>
          <table className="mt-1 w-full text-left text-sm">
            <tbody>
              {spec.story_decision_rows.map((row) => (
                <tr key={row.us_id} className="border-t border-border/50 align-top">
                  <td className="py-1 pr-2 font-mono text-xs text-muted-foreground">{row.us_id}</td>
                  <td className="py-1 pr-2 text-foreground">{row.title}</td>
                  <td className="py-1 pr-2">
                    <span className={`rounded-full px-1.5 text-xs ${DECISION_TONE_CLASS[row.tone] ?? "bg-muted text-muted-foreground"}`}>
                      {row.decision_label}
                    </span>
                  </td>
                  <td className="py-1 text-xs text-muted-foreground">
                    {row.reason}
                    {row.prd_change_ids.map((id) => (
                      <span key={id} className="ml-1 rounded bg-info-tint px-1 font-mono text-xs text-info">
                        {id}
                      </span>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}

      <div className="space-y-2">
        {spec.user_stories.map((story) => {
          const retiredAcsHere = (spec.retired_acceptance_criteria ?? []).filter(
            (ac) => ac.parent_us_id === story.id,
          );
          return (
            // Deferred stories (parked, NOT removed): muted but fully readable -- deliberately
            // distinct from the retired cards' dashed cross-out below (user, 2026-08-31: a
            // deferred feature rendering as deleted read as data loss).
            <div
              key={story.id}
              className={`${story.deferred ? "ui-inset" : "ui-panel"} px-3 py-2`}
            >
              <h3 className={`font-medium ${story.deferred ? "text-muted-foreground" : ""}`}>
                {realIdOrNull(story.id) && (
                  <span className="mr-2 font-mono text-xs font-normal text-muted-foreground">{story.id}</span>
                )}
                {story.title}
                <ChangeBadge change={story.change} deferred={story.deferred} />
              </h3>
              <p className={`text-sm ${story.deferred ? "text-muted-foreground" : "text-foreground"}`}>{story.narrative}</p>
              {story.deferred && (
                <p className="text-xs text-muted-foreground">
                  Deferred — specified now, built in a later phase. To build it, move it into the
                  build-now scope in the Requirements document and resubmit.
                </p>
              )}
              {(story.acceptance_criteria.length > 0 || retiredAcsHere.length > 0) && (
                <ul className="mt-1">
                  {story.acceptance_criteria.map((ac) => (
                    <li key={ac.id} className={`text-sm ${ac.deferred || story.deferred ? "text-muted-foreground" : ""}`}>
                      {realIdOrNull(ac.id) && (
                        <span className="mr-1 font-mono text-xs text-muted-foreground">{ac.id}</span>
                      )}
                      {ac.description}
                      <ChangeBadge change={ac.change} deferred={ac.deferred && !story.deferred} />
                      {ac.ui_related && <UiChip />}
                    </li>
                  ))}
                  {retiredAcsHere.map((ac) => (
                    <li key={ac.id} className="text-sm text-muted-foreground line-through">
                      <span className="mr-1 font-mono text-xs">{ac.id}</span>
                      {ac.description}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
        {(spec.retired_user_stories ?? []).map((story) => (
          <div key={story.id} className="ui-panel border-dashed px-3 py-2 opacity-70">
            <h3 className="font-medium text-muted-foreground line-through">
              <span className="mr-2 font-mono text-xs font-normal">{story.id}</span>
              {story.title}
            </h3>
            <p className="text-xs text-muted-foreground">Removed from scope — retired in the requirements revision.</p>
          </div>
        ))}
      </div>

      {spec.assumptions.status === "present" && (
        <div>
          <h4 className="text-sm font-medium">Assumptions</h4>
          <ul className="list-inside list-disc text-sm text-foreground">
            {spec.assumptions.values.map((assumption, index) => (
              <li key={index}>{assumption}</li>
            ))}
          </ul>
        </div>
      )}

      {spec.out_of_scope.status === "present" && (
        <div>
          <h4 className="text-sm font-medium">Out of Scope</h4>
          <ul className="list-inside list-disc text-sm text-foreground">
            {spec.out_of_scope.values.map((item, index) => (
              <li key={index}>{item}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

/** .ai-dev-workflow/plan/diagrams/<name>.svg -- the exact path agent/src/gates/diagram_gate.py's
 * DIAGRAMS_DIR writes to and commits -- but display renders `mermaid_source` directly via
 * MermaidDiagram (client-side, no fetch), so that file only ever matters for someone browsing
 * the repo/branch directly, not for this view. */

export function PlanSurfaceRenderer({
  plan,
}: {
  plan: ImplementationPlan;
  auditFindings?: string[];
}) {
  return (
    <div className="space-y-6">
      <div>
        <h2 className={typo.tabTitle}>Implementation Plan</h2>
        <p className="mt-1 text-muted-foreground">{plan.overview}</p>
      </div>

      <ol className="space-y-3">
        {plan.plan_steps.map((step) => {
          const removes = step.removes_ids ?? [];
          return (
            // Removal steps get a red-tinted card (user, 2026-08-31): deleting delivered scope is
            // the change a reviewer most needs to notice before approving.
            <li
              key={step.id}
              className={`${removes.length > 0 ? "ui-notice-danger" : "ui-panel"} p-4`}
            >
              <div className="flex items-center font-mono text-xs text-muted-foreground">
                {step.id}
                <ChangeBadge change={step.change ?? undefined} />
                {step.ui_related && <UiChip />}
                {removes.length > 0 && (
                  <span className="ml-1.5 rounded-full bg-danger-tint px-1.5 font-sans text-xs font-normal text-foreground">
                    removes {removes.join(", ")}
                  </span>
                )}
              </div>
              <p className="mt-1 text-sm text-foreground">{step.description}</p>
              {(step.ac_ids ?? []).length > 0 && (
                <p className="mt-1 font-mono text-xs text-muted-foreground">fulfils {(step.ac_ids ?? []).join(", ")}</p>
              )}
              {(step.tests ?? []).map((t, i) => (
                <p key={`${t.file}-${i}`} className="mt-1 font-mono text-xs text-muted-foreground">
                  test {t.file} -- {t.covers}
                </p>
              ))}
            </li>
          );
        })}
      </ol>

      {(plan.scaffold_provided_criteria ?? []).length > 0 && (
        <div>
          <h4 className="text-sm font-medium">Provided by the Scaffold</h4>
          <ul className="list-inside list-disc text-sm text-foreground">
            {(plan.scaffold_provided_criteria ?? []).map((c) => (
              <li key={c.ac_id}>
                <span className="font-mono text-xs text-muted-foreground">{c.ac_id}</span> {c.reason}
              </li>
            ))}
          </ul>
        </div>
      )}

      {plan.risk_notes.status === "present" && (
        <div>
          <h4 className="text-sm font-medium">Risk Notes</h4>
          <ul className="list-inside list-disc text-sm text-foreground">
            {plan.risk_notes.values.map((note, index) => (
              <li key={index}>{note}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Diagrams (user, 2026-08-31, found live: the audit confirmed a Mermaid diagram was
          syntactically valid, but nothing in this view ever rendered `plan.diagrams` at all --
          confirmed via the sandbox that the file genuinely exists, purely a missing surface).
          Rendered client-side from `mermaid_source` (user, 2026-09-01) -- an earlier version
          fetched the backend's rendered SVG through the raw-content proxy, which 404'd for any
          diagram not yet PUSHED to the branch (found live within minutes of shipping it) and
          could lag a commit behind the draft on screen either way. */}
      {plan.diagrams.status === "present" && (
        <div>
          <h4 className="text-sm font-medium">Diagrams</h4>
          <div className="mt-2 flex flex-wrap gap-4">
            {plan.diagrams.values.map((d) => (
              <div key={d.name} className="ui-panel p-2">
                <p className="mb-1 font-mono text-xs text-muted-foreground">
                  {d.name} <span className="text-muted-foreground">({d.kind})</span>
                </p>
                <MermaidDiagram source={d.mermaid_source} name={d.name} />
              </div>
            ))}
          </div>
        </div>
      )}

      {plan.wireframes.status === "present" && (
        <div>
          <h4 className="text-sm font-medium">Wireframes</h4>
          <p className="mt-1 text-xs text-muted-foreground">Click a thumbnail to open the full-size wireframe in a new tab.</p>
          <div className="mt-2 flex flex-wrap gap-3">
            {plan.wireframes.values.map((wf) => (
              <WireframeThumbnail key={wf.screen} screen={wf.screen} htmlSource={wf.html_source} acIds={wf.ac_ids} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/** Sandboxed thumbnail of a self-contained HTML wireframe. The empty `sandbox` attribute blocks
 * scripts and same-origin access; pointer-events are disabled on the iframe so the overlay
 * button gets the click. The gate's server-side denylist is hygiene only -- the sandbox
 * attribute here is the actual security boundary. Never rendered with dangerouslySetInnerHTML.
 *
 * Full-size view: a blob URL inherits the app's origin, so the wireframe HTML is NEVER the blob
 * document itself -- markup that slipped the gate would otherwise run app-origin script in the
 * new tab. Instead the blob is a trusted static shell whose only dynamic content is the
 * wireframe entity-escaped into a sandbox="" iframe srcdoc: same confinement as the thumbnail. */
function WireframeThumbnail({
  screen,
  htmlSource,
  acIds,
}: {
  screen: string;
  htmlSource: string;
  /** Acceptance Criteria this screen is evidence for (user requirement 2026-08-31) -- rendered
   * below the thumbnail, same "fulfils …" convention as a plan step's own ac_ids. */
  acIds?: string[];
}) {
  function openFullSize() {
    const escaped = htmlSource.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
    const shell =
      `<!doctype html><html><head><meta charset="utf-8"><title>${screen} wireframe</title>` +
      `<style>html,body{margin:0;height:100%}iframe{border:0;width:100%;height:100%}</style></head>` +
      `<body><iframe sandbox="" srcdoc="${escaped}"></iframe></body></html>`;
    const url = URL.createObjectURL(new Blob([shell], { type: "text/html" }));
    window.open(url, "_blank", "noopener");
  }
  return (
    // Fixed width: a long "fulfils" line wraps instead of stretching the card.
    <div className="flex w-72 flex-col gap-1">
      {/* design-ok: the whole wireframe thumbnail is the target (a ui-panel card, far above 24px) */}
      <button
        type="button"
        className="group relative block h-[11.25rem] w-72 overflow-hidden ui-panel text-left hover:border-foreground/40"
        onClick={openFullSize}
        title={`Open ${screen} wireframe full-size`}
      >
        {/* Laid out at a desktop viewport (80rem x 50rem) and scaled to the card (0.225 = 18rem /
            80rem), so the thumbnail shows the whole screen, not its top-left corner at full size. */}
        <iframe
          sandbox=""
          srcDoc={htmlSource}
          className="pointer-events-none absolute left-0 top-0 h-[50rem] w-[80rem] origin-top-left scale-[0.225]"
          tabIndex={-1}
          aria-hidden
        />
        <span className="absolute inset-x-0 bottom-0 bg-primary/70 px-2 py-1 font-mono text-xs text-primary-foreground">
          {screen}
        </span>
      </button>
      {(acIds ?? []).length > 0 && (
        <p className="font-mono text-xs text-muted-foreground">fulfils {(acIds ?? []).join(", ")}</p>
      )}
    </div>
  );
}

const definitions = {
  SpecificationSurface: {
    description: "Read-only rendering of the current Specification draft.",
    props: z.object({ specification: SpecificationSchema, audit_findings: z.array(z.string()) }),
  },
  PlanSurface: {
    description: "Read-only rendering of the current Implementation Plan draft.",
    props: z.object({ plan: ImplementationPlanSchema, audit_findings: z.array(z.string()) }),
  },
};

// Registered with CopilotKit's A2UI provider/catalog machinery for protocol
// compliance (Section 3.1/3.3). Live rendering currently goes through
// `SURFACE_COMPONENT_MAP` below — see src/components/A2UISurfaceView.tsx for
// why: the installed ag-ui-langgraph/CopilotRuntime version delivers this
// system's programmatically-appended tool result as a MESSAGES_SNAPSHOT
// rather than a live TOOL_CALL_RESULT stream event, which
// @ag-ui/a2ui-middleware's event-stream-only detection does not scan. Both
// paths render the exact same component functions.
export const catalog = createCatalog(
  definitions,
  {
    SpecificationSurface: ({ props }) => (
      <SpecificationSurfaceRenderer specification={props.specification} auditFindings={props.audit_findings} />
    ),
    PlanSurface: ({ props }) => <PlanSurfaceRenderer plan={props.plan} auditFindings={props.audit_findings} />,
  },
  { catalogId: CATALOG_ID, includeBasicCatalog: false },
);

interface SpecificationSurfaceData {
  specification: Specification;
  audit_findings: string[];
}
interface PlanSurfaceData {
  plan: ImplementationPlan;
  audit_findings: string[];
}

export const SURFACE_COMPONENT_MAP: Record<string, (data: unknown) => ReactElement> = {
  SpecificationSurface: (data) => {
    const { specification, audit_findings } = data as SpecificationSurfaceData;
    return <SpecificationSurfaceRenderer specification={specification} auditFindings={audit_findings} />;
  },
  PlanSurface: (data) => {
    const { plan, audit_findings } = data as PlanSurfaceData;
    return <PlanSurfaceRenderer plan={plan} auditFindings={audit_findings} />;
  },
};
