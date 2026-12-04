"use client";

import { HealthRing } from "@/components/HealthRing";
import { useReview } from "@/lib/review-context";
import { useRunActivity } from "@/lib/run-activity-context";
import { deriveStageReviewFlags } from "@/lib/stage-review-flags";
import { useWorkflowAgent } from "@/lib/use-workflow-agent";
import { usePipeline } from "@/lib/pipeline";
import type { CoverageState, E2EState, ScanMeasures, WorkflowState } from "@/lib/workflow-types";
import {
  GRADE_TONE,
  computeDelta,
  gradeHigherIsBetter,
  gradeLowerIsBetter,
  securityGrade,
  securityOpenCount,
  type Delta,
  type Grade,
  type Thresholds4,
  type Tone,
} from "@/lib/metric-grades";

/** Threshold bands read server-side from env (see page.tsx) so they're runtime-configurable --
 * NEXT_PUBLIC_* would be baked in at build time and unchangeable in a deployed image. Each is
 * [t0,t1,t2,t3]: A/B/C/D band edges (ascending for ccn/dup where lower is better, descending for
 * coverage where higher is better); band E is whatever's left past t3. */
export interface MetricThresholds {
  ccn: Thresholds4;
  coverage: Thresholds4;
  dup: Thresholds4;
  /** Lighthouse performance score bands (higher is better, 0-100). */
  lhPerf: Thresholds4;
  /** Lighthouse accessibility score bands (higher is better, 0-100). */
  a11y: Thresholds4;
}

const CHIP_CLASS: Record<Tone, string> = {
  green: "border-success/40 bg-success-tint text-foreground",
  amber: "border-warning/40 bg-warning-tint text-foreground",
  red: "border-danger/40 bg-danger-tint text-foreground",
  gray: "border-border bg-muted text-muted-foreground",
};

export function Chip({
  label,
  value,
  tone,
  title,
  onClick,
}: {
  label: string;
  value: string;
  tone: Tone;
  title?: string;
  /** When present, renders a real <button> (native focus/keyboard handling) instead of a <span>. */
  onClick?: () => void;
}) {
  const cls =
    `ui-chip gap-1.5 px-2.5 ${CHIP_CLASS[tone]}` +
    // Clickable: a hover ring; focus keeps the global :focus-visible outline (globals.css).
    (onClick ? " cursor-pointer transition hover:ring-1 hover:ring-ring" : "");
  const content = (
    <>
      <span className="font-medium">{label}</span>
      {value}
    </>
  );
  return onClick ? (
    <button type="button" title={title} className={cls} onClick={onClick}>
      {content}
    </button>
  ) : (
    <span title={title} className={cls}>
      {content}
    </span>
  );
}

const STATUS_LABEL: Record<string, string> = {
  drafting: "drafting",
  needs_clarification: "needs clarification",
  ready_for_review: "ready for review",
};

/** Appends the delta arrow + signed numeric change (when non-zero) to a chip's base value. */
function withDelta(base: string, delta: Delta | null): string {
  if (!delta) return base;
  return `${base} ${delta.arrow}${delta.text ? " " + delta.text : ""}`;
}

/** Shared shape for the three banded metrics (Maintainability/Coverage/Duplication): grade a
 * value against thresholds, diff it against the baseline, render "--" gray when the value itself
 * is missing (old data pre-dating Task 4's `measures` block, or an unmeasured metric). */
function bandedChip(opts: {
  metricKey: string;
  label: string;
  value: number | null | undefined;
  baseValue: number | null | undefined;
  thresholds: Thresholds4;
  higherIsBetter: boolean;
  decimals: number;
  unit: string;
  hasBaseline: boolean;
  title: (value: number, grade: Grade) => string;
  placeholderTitle: string;
  /** Omitted (not just falsy) on the placeholder branch below -- there's nothing to jump to yet. */
  onClick?: () => void;
}): React.ReactNode {
  const { metricKey, label, value, baseValue, thresholds, higherIsBetter, decimals, unit, hasBaseline, title, placeholderTitle, onClick } = opts;
  if (value == null) return <Chip key={metricKey} label={label} value="—" tone="gray" title={placeholderTitle} />;
  const g = higherIsBetter ? gradeHigherIsBetter(value, thresholds) : gradeLowerIsBetter(value, thresholds);
  const delta = hasBaseline ? computeDelta(baseValue, value, higherIsBetter, decimals) : null;
  return (
    <Chip
      key={metricKey}
      label={label}
      value={withDelta(`${g} · ${value.toFixed(decimals)}${unit}`, delta)}
      tone={GRADE_TONE[g]}
      title={title(value, g)}
      onClick={onClick}
    />
  );
}

/** Security is categorical (worst_open_severity), not banded against numeric thresholds like the
 * other three, so it gets its own small chip builder rather than fitting bandedChip's shape. */
function securityChip(
  measures: ScanMeasures | undefined,
  baseMeasures: ScanMeasures | undefined,
  hasBaseline: boolean,
  onClick?: () => void,
): React.ReactNode {
  if (!measures) return <Chip key="sec" label="Security" value="—" tone="gray" title="No scan data yet." />;
  const worst = measures.security.worst_open_severity;
  const openCount = securityOpenCount(measures.security.by_severity);
  const g = securityGrade(worst);
  const delta = hasBaseline ? computeDelta(baseMeasures && securityOpenCount(baseMeasures.security.by_severity), openCount, false) : null;
  return (
    <Chip
      key="sec"
      label="Security"
      value={withDelta(`${g} · ${openCount}`, delta)}
      tone={GRADE_TONE[g]}
      title={`Open security findings (vulnerabilities, leaked secrets, insecure code). Grade = worst open severity; fewer and less severe is better. ${openCount} open, worst: ${worst}.`}
      onClick={onClick}
    />
  );
}

/** e2e is a bespoke node cluster with no StageState of its own (see workflow-types.ts's E2EState
 * comment), so `activeStage` below never picks it up -- rendered as its own pill instead, styled
 * like the push-failing/run_failure pills. Silent once it settles into passed/skipped, the same
 * way a StageState pill goes quiet once approved. */
function e2ePill(e2e: E2EState | null | undefined): React.ReactNode {
  if (!e2e || e2e.status == null || e2e.status === "passed" || e2e.status === "skipped") return null;
  if (e2e.status === "running") {
    return (
      <span className={`rounded-full border px-2.5 py-0.5 text-xs ${CHIP_CLASS.gray}`}>
        e2e: running (attempt {e2e.attempt ?? 1})
      </span>
    );
  }
  const failed = e2e.failed_tests?.length ?? 0;
  const tone: Tone = (e2e.passed ?? 0) > 0 ? "amber" : "red";
  return (
    <span className={`rounded-full border px-2.5 py-0.5 text-xs ${CHIP_CLASS[tone]}`}>
      e2e: {failed}/{e2e.total ?? 0} failed
    </span>
  );
}

/** The scan chips for one summary: Security, Maintainability (mean CCN), Coverage, Duplication, the
 * Lighthouse pair when measured, and the Quality Gate. */
function scanChips({
  measures,
  baseMeasures,
  baselineCoverageRate,
  coverageState,
  hasBaseline,
  gatingCount,
  thresholds,
  onJumpToSection,
}: {
  measures: ScanMeasures | undefined;
  baseMeasures: ScanMeasures | undefined;
  baselineCoverageRate: number | null | undefined;
  coverageState: CoverageState | null | undefined;
  hasBaseline: boolean;
  gatingCount: number;
  thresholds: MetricThresholds;
  onJumpToSection?: (section: string) => void;
}): React.ReactNode {
  const security = securityChip(measures, baseMeasures, hasBaseline, onJumpToSection && (() => onJumpToSection("security")));

  const maintainability = bandedChip({
    metricKey: "maint",
    label: "Maintainability",
    value: measures?.mean_ccn,
    baseValue: baseMeasures?.mean_ccn,
    thresholds: thresholds.ccn,
    higherIsBetter: false,
    decimals: 1,
    unit: "",
    hasBaseline,
    placeholderTitle: "No scan data yet.",
    title: (ccn) => {
      const [a, b, c, d] = thresholds.ccn;
      return `Average cyclomatic complexity per function — how tangled the code's control flow is; lower is easier to change safely. Mean CCN ${ccn.toFixed(1)} (A≤${a}, B≤${b}, C≤${c}, D≤${d}).`;
    },
    // This pill's VALUE is mean CCN -- HealthBreakdown's "complexity" subscore row, not its
    // separate "maintainability" subscore. Jump there, not to a row that grades something else.
    onClick: onJumpToSection && (() => onJumpToSection("complexity")),
  });

  const coverage = bandedChip({
    metricKey: "cov",
    label: "Coverage",
    value: measures?.coverage_line_rate,
    baseValue: baselineCoverageRate ?? baseMeasures?.coverage_line_rate,
    thresholds: thresholds.coverage,
    higherIsBetter: true,
    decimals: 0,
    unit: "%",
    hasBaseline,
    placeholderTitle: `Percentage of code lines executed by the test suite; higher means changes are safer to make. Unavailable: ${coverageState?.reason ?? "not measured"}.`,
    title: (rate) => {
      const branch = coverageState?.branch_rate;
      return `Percentage of code lines executed by the test suite; higher means changes are safer to make. Line rate ${rate.toFixed(0)}%, branch ${branch != null ? branch.toFixed(0) + "%" : "—"}.`;
    },
    onClick: onJumpToSection && (() => onJumpToSection("coverage")),
  });

  const duplication = bandedChip({
    metricKey: "dup",
    label: "Duplication",
    value: measures?.duplication_percent,
    baseValue: baseMeasures?.duplication_percent,
    thresholds: thresholds.dup,
    higherIsBetter: false,
    decimals: 1,
    unit: "%",
    hasBaseline,
    placeholderTitle: "No scan data yet.",
    title: (dup) =>
      `Percentage of code duplicated across files; lower means fixes don't need repeating in copies. ${dup.toFixed(1)}% duplicated.`,
    onClick: onJumpToSection && (() => onJumpToSection("duplication")),
  });

  // Lighthouse chips HIDE entirely when unmeasured (non-UI repo, e2e skipped, pre-lighthouse
  // data) instead of showing a permanent "—" placeholder -- unlike coverage/dup, absence here
  // usually means "not applicable", not "not yet".
  const perfValue = measures?.lighthouse_performance;
  const performance = perfValue == null ? null : bandedChip({
    metricKey: "lhperf",
    label: "Performance",
    value: perfValue,
    baseValue: baseMeasures?.lighthouse_performance,
    thresholds: thresholds.lhPerf,
    higherIsBetter: true,
    decimals: 0,
    unit: "",
    hasBaseline,
    placeholderTitle: "Not measured.",
    title: (score) =>
      `Lighthouse performance score for the slowest measured route (0-100); higher means faster loads. Worst route: ${score.toFixed(0)}.`,
    onClick: onJumpToSection && (() => onJumpToSection("performance")),
  });

  const a11yValue = measures?.accessibility_score;
  const accessibility = a11yValue == null ? null : bandedChip({
    metricKey: "a11y",
    label: "A11y",
    value: a11yValue,
    baseValue: baseMeasures?.accessibility_score,
    thresholds: thresholds.a11y,
    higherIsBetter: true,
    decimals: 0,
    unit: "",
    hasBaseline,
    placeholderTitle: "Not measured.",
    title: (score) =>
      `Lighthouse accessibility score (axe-based) for the worst measured route (0-100); higher means more usable with assistive tech. Worst route: ${score.toFixed(0)}.`,
    onClick: onJumpToSection && (() => onJumpToSection("accessibility")),
  });

  const gate = (
    <Chip
      key="gate"
      // "Gate" alone reads ambiguous here -- this pipeline has many gates (spec/plan approval,
      // ac-to-tests verify, ...); this chip is specifically the scan-based merge-readiness gate
      // (user feedback 2026-09-01: "what is meant by Gate Pass?").
      label="Quality Gate"
      value={gatingCount === 0 ? "Pass" : `Fail · ${gatingCount}`}
      tone={gatingCount === 0 ? "green" : "red"}
      title={`Quality gate: fails when any finding at/above the severity floor (or newly introduced quality issue) is open. ${gatingCount} gating findings.`}
      onClick={onJumpToSection && (() => onJumpToSection("gate"))}
    />
  );

  return (
    <>
      {security}
      {maintainability}
      {coverage}
      {duplication}
      {performance}
      {accessibility}
      {gate}
    </>
  );
}

/** The first stage that has started but isn't approved, with the status label the bar shows for it;
 * undefined before any stage starts. */
function useActiveStage(state: WorkflowState, agentIsRunning: boolean): { label: string; statusLabel: string | undefined } | undefined {
  const { review } = useReview();
  const [runActivity] = useRunActivity();
  const pipeline = usePipeline();
  const activeStage = pipeline.order.map((key) => ({ key, label: pipeline.stageLabel(key) })).find((s) => {
    const status = state.stages?.[s.key]?.status;
    return status != null && status !== "not_started" && status !== "approved";
  });
  // stage.status flips to "ready_for_review" the moment the DRAFT node emits a ready draft --
  // BEFORE the audit and deterministic-verify passes run, and it never moves off that value while
  // a redraft loop (audit finding, verify rejection) keeps sending it back to draft. Raw status
  // alone, shown here previously, said "ready for review" for the entire redraft loop, directly
  // contradicting SpecificationView/PlanView's own "still being audited, nothing approvable yet"
  // banner on the exact same page (observed live 2026-09-15). deriveStageReviewFlags's `isFinal`
  // (this stage's own gate interrupt actually open) is the one signal those views already treat as
  // authoritative for "genuinely awaiting a human" -- reuse it here instead of a second, looser
  // read of the same status field.
  const activeStageStatus = activeStage ? state.stages?.[activeStage.key]?.status : undefined;
  const { isFinal: activeStageIsFinal } = deriveStageReviewFlags({
    stageKey: activeStage?.key ?? "",
    stageStatus: activeStageStatus,
    interruptOpen: review.open,
    interruptStage: review.stage ?? undefined,
    agentIsRunning,
    runActive: runActivity?.runActive,
  });
  if (!activeStage) return undefined;
  const statusLabel =
    activeStageStatus === "ready_for_review" && !activeStageIsFinal
      ? "auditing"
      : (STATUS_LABEL[activeStageStatus ?? ""] ?? activeStageStatus);
  return { label: activeStage.label, statusLabel };
}

/** The run-failure pill. */
function RunFailurePill({ failure }: { failure: NonNullable<WorkflowState["run_failure"]> }) {
  if (failure.type === "no_new_work") {
    // Not a failure -- the Specification stage's zero-net-delta gate. Gray, not red/amber, and
    // its own copy: the underlying session status is "rejected" for DB/UI-badge reuse reasons
    // (see git_ops.record_run_failure's docstring), but that word must never reach the user.
    return (
      <span className={`rounded-full border px-2.5 py-0.5 text-xs ${CHIP_CLASS.gray}`}>
        no new or changed requirements — nothing to build
      </span>
    );
  }
  // failure_type distinguishes a real gate-verified defect (red -- your code needs a fix)
  // from a quota/timeout/infra failure (amber -- resubmitting may just work, nothing about
  // the generated code was actually wrong). Older payloads predate this field and fall back
  // to the pre-existing red/"run ended" treatment.
  const isInfra = failure.failure_type === "infra_transient" || failure.failure_type === "quota_exhausted";
  const toneClass = isInfra ? CHIP_CLASS.amber : CHIP_CLASS.red;
  let reason: string | null = null;
  if (isInfra) {
    reason = failure.failure_type === "quota_exhausted"
      ? "quota/rate limit — resubmit once it resets"
      : "infrastructure failure — resubmit to retry";
  }
  return (
    <span className={`rounded-full border px-2.5 py-0.5 text-xs ${toneClass}`}>
      {failure.stage}: {failure.type} — run ended
      {reason ? ` (${reason})` : ""}
      {failure.type === "cannot_verify" ? " (sandbox lost — resubmit to restart)" : ""}
    </span>
  );
}

/** The summary the chips read (the latest scan, else the baseline) and the values beside it. */
function scanView(scan: WorkflowState["repo_scan"]) {
  const summary = scan?.latest_summary ?? scan?.baseline_summary ?? null;
  return {
    summary,
    measures: summary?.measures,
    baseMeasures: scan?.baseline_summary?.measures,
    hasBaseline: scan?.baseline_summary != null && scan?.latest_summary != null,
    // Coverage's failure `reason` lives on the coverage state key parallel to whichever summary is
    // in play (RepoScanState.coverage for latest, .baseline_coverage before a latest scan exists),
    // not on `measures` -- see repo_scan.py's `{line_rate: null, reason}` shape.
    coverageState: scan?.latest_summary ? scan?.coverage : scan?.baseline_coverage,
    baselineCoverageRate: scan?.baseline_coverage?.line_rate,
  };
}

type ScanSummaryView = ReturnType<typeof scanView>["summary"];

/** The three category rings (Code Health, App Health, Framework Effectiveness): the report model's own
 * `scores` rows, stamped on state by report_gate (agent/src/report_gate_nodes.py) -- the SAME numbers
 * the Metrics Report shows, never recomputed here. Before the run's first report_gate, only the
 * background scan's Code Health preview row shows (scored by the report's own function server-side,
 * labelled a preview -- spec 2026-10-08 §10). */
function healthRingRows(state: WorkflowState, summary: ScanSummaryView) {
  if (state.report_gate?.scores) return state.report_gate.scores;
  return summary?.code_health_preview ? [summary.code_health_preview] : [];
}

/** The rings themselves. Label and tooltip are server copy (row.basis). */
function HealthRings({ rows }: { rows: ReturnType<typeof healthRingRows> }) {
  return (
    <>
      {rows.map((row) => (
        <span key={row.key} className="flex items-center gap-1">
          <HealthRing
            score={row.score}
            ariaLabel={row.score == null ? `${row.label}: ${row.basis}` : `${row.label} score ${row.score} out of 100`}
            title={`${row.label}: ${row.basis}`}
          />
          <span className="text-xs text-muted-foreground">{row.label}</span>
        </span>
      ))}
    </>
  );
}

/** Whether a failing push or a run failure needs the bar shown even with nothing else in it. */
function hasPushOrRunFailure(state: WorkflowState): boolean {
  return state.last_push?.ok === false || state.run_failure != null;
}

/** TurboTax-style always-visible metrics strip: five fixed chips (Security, Maintainability,
 * Coverage, Duplication, Gate) once any scan summary exists, "--" gray placeholders for whatever
 * a given summary doesn't carry. The whole bar stays hidden until there's a summary, an active
 * stage, or a push/run failure to show. */
export function MetricsBar({
  thresholds,
  trailing,
  onJumpToSection,
}: {
  thresholds: MetricThresholds;
  // Composed in rather than computed here (LiveCostChip, AppShell.tsx) -- same row as this bar's
  // own chips, but a separate, independent component: it must keep showing even on the pre-build
  // stages this bar's own scan chips are deliberately suppressed on (user feedback 2026-09-01:
  // "same row as Metrics bar, but separate from the Metrics bar"). Counted in the early-return
  // guard below so the row doesn't hide itself out from under it.
  trailing?: React.ReactNode;
  /** Switches AppShell to the Quality tab and scrolls to/highlights the given section key
   * ("security" | "complexity" | "coverage" | "duplication" | "performance" | "accessibility" |
   * "gate"). Omitted entirely (not just a no-op) leaves every chip a plain, non-interactive span. */
  onJumpToSection?: (section: string) => void;
}) {
  const { agent, state } = useWorkflowAgent();
  const view = scanView(state.repo_scan);
  const summary = view.summary;

  const activeStage = useActiveStage(state, agent.isRunning);
  const e2ePillNode = e2ePill(state.e2e);
  const ringRows = healthRingRows(state, summary);

  const chips = summary
    ? scanChips({
        measures: view.measures,
        baseMeasures: view.baseMeasures,
        baselineCoverageRate: view.baselineCoverageRate,
        coverageState: view.coverageState,
        hasBaseline: view.hasBaseline,
        gatingCount: summary.gating_count,
        thresholds,
        onJumpToSection,
      })
    : null;

  // The status/push lines matter before any scan has streamed (a needs_clarification stage was
  // previously invisible exactly when no scan had streamed) -- only hide a truly empty strip.
  // Root-caused 2026-09-11: this row used to carry its own `costChip` (state.token_usage_running,
  // refreshed only when a background repo-scan lands) alongside `trailing`'s LiveCostChip (summed
  // live from every draft/audit/fix node_finished event) -- two "Cost" pills with no distinguishing
  // label, and the state-based one could show stale/reset numbers (observed live: $0.00 next to
  // LiveCostChip's correct $95.95 right after an agent-restart resume, before any new scan had
  // landed) that directly contradicted its own sibling. LiveCostChip already replays the full
  // event history on mount (stream_session_events seeds from seq 0 every time), so it alone
  // covers both a live run and a completed one -- costChip served no case it didn't.
  const hasContent = ringRows.length > 0 || summary || activeStage || e2ePillNode || trailing;
  if (!hasContent && !hasPushOrRunFailure(state)) return null;

  return (
    <div className="flex flex-wrap items-center gap-2 border-b border-border bg-secondary px-4 py-1.5">
      <HealthRings rows={ringRows} />
      {chips}
      {activeStage && (
        <span className="text-xs text-muted-foreground">
          {activeStage.label} — {activeStage.statusLabel}
        </span>
      )}
      {e2ePillNode}
      {state.last_push?.ok === false && (
        <span className="rounded-full border border-danger/40 bg-danger-tint px-2.5 py-0.5 text-xs text-foreground">
          push failing — GitHub persistence off
        </span>
      )}
      {state.run_failure && <RunFailurePill failure={state.run_failure} />}
      {trailing && <div className="ml-auto flex items-center gap-2">{trailing}</div>}
    </div>
  );
}
