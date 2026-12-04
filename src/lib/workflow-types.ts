// Mirrors agent/src/graph.py's GraphState/StageState shape (SPECIFICATION.md Section 4/5).

/** One reported check row, as the agent's CheckLog records it (agent/src/gates/checks.py). */
export interface ReportedCheck {
  id: string;
  status: "passed" | "failed" | "infra" | "skipped" | "advisory";
  detail: string | null;
  source: string;
  uncatalogued?: boolean;
}

export type StageStatus =
  | "not_started"
  | "drafting"
  | "needs_clarification"
  | "ready_for_review"
  | "approved";

export interface ClarifyingQuestion {
  id: string;
  question: string;
  suggested_choices: string[];
}

/** Mirrors graph.py's VerificationResult, as stored on StageState.last_verification. */
export interface StageVerification {
  passed: boolean;
  feedback: string;
  report: unknown;
  cannot_verify?: boolean;
  /** Per-check rows (agent/src/gates/checks.py CheckLog); absent on pre-feature verdicts. */
  checks?: ReportedCheck[];
  lap?: number;
}

export interface StageState {
  status: StageStatus;
  draft: unknown;
  clarifying_questions: ClarifyingQuestion[];
  readiness: boolean;
  cycle_count: number;
  approved_content: unknown;
  ever_ready_for_review: boolean;
  used_ids: string[];
  audit_findings: string[];
  verify_cycle_count: number;
  /** Laps burned on report["infra_error"] verdicts (platform failed to measure) -- separate
   * budget from verify_cycle_count, capped by the agent's VERIFY_INFRA_RETRY_CAP (default 2). */
  infra_retry_count?: number;
  /** The stage's verify-lap cap, mirrored from its StageSpec by the agent's verify node so the
   * UI can say "lap N of M" without hardcoding the constant. 0/absent = not yet verified. */
  max_verify_cycles?: number;
  last_verification: StageVerification | null;
  baseline_commit: string | null;
}

/** Build phase has begun (RequirementsView's submit lock) -- `firstBuildStageKey` is the first
 * stage of the pipeline's build view (usePipeline), so any status past not_started means
 * implementation work exists that a casual requirements resubmit would race. */
export function buildStarted(state: WorkflowState, firstBuildStageKey: string | undefined): boolean {
  const status = firstBuildStageKey ? state.stages?.[firstBuildStageKey]?.status : undefined;
  return status !== undefined && status !== "not_started";
}

/** The current run reached a terminal state: a recorded failure, or the exit stage approved.
 * Requirements resubmits are welcome again after either (the requirements-delta flow).
 * Both exit-stage spellings checked: the agent's live key is "metrics-exit" (stage-stable-id
 * rename), while this file's typed stages map still carries the older "exit". */
export function runEnded(state: WorkflowState): boolean {
  const stages = (state.stages ?? {}) as Record<string, StageState | undefined>;
  return state.run_failure != null || stages["metrics-exit"]?.status === "approved" || stages["exit"]?.status === "approved"; // stage-literal-ok: runEnded: exit stage approved
}

/** Some stage is actively drafting server-side. Unlike agent.isRunning this survives a reload
 * (it is state, not stream attachment), which is exactly when the submit lock needs it. */
export function anyStageDrafting(state: WorkflowState): boolean {
  return Object.values(state.stages ?? {}).some((stage) => stage.status === "drafting");
}

/** Mirrors agent/src/rebuild.py's RebuildState -- one placement's clean-build (+ TDD-red, for the
 * scaffold placement) loop between two real stages. Only the fields a client actually reads;
 * last_stdout_tail/last_stderr_tail/build_commands have no UI consumer. */
export interface RebuildState {
  status: "not_started" | "clean" | "failed" | "fixing";
  fix_cycle_count: number;
  last_exit_ok: boolean;
  cannot_verify: boolean;
}

export const REBUILD_STATUS_LABEL: Record<RebuildState["status"], string> = {
  not_started: "Not started",
  clean: "Passed",
  failed: "Failed",
  fixing: "Fixing",
};

/** One entry per agent/src/graph.py POST_STAGE_REBUILD placement: which real STAGES entry hands
 * off into it (row/connector goes right after that stage's own), state.rebuild's own key for it
 * (RebuildSpec.key), and the next real stage whose start means this placement is done. Covers all
 * four placements (2026-09-06 follow-up to the original ac-to-tests-only version) -- kept in one
 * list so SessionOverview.tsx/BuildView.tsx each loop over it once instead of hand-wiring four
 * near-identical call sites. */
export interface RebuildPlacement {
  afterStageKey: string;
  rebuildKey: string;
  nextStageKey: string;
  label: string;
  /** One line on what the placement does; absent from a descriptor served by an older agent. */
  description?: string;
}

/** User-reported gap (2026-09-06): a real stage approves, then Build/Overview go quiet for several
 * minutes with no row/card for it -- reads as stalled. That gap is real work: graph.py's
 * POST_STAGE_REBUILD wires a clean-build (+ TDD-red, ac-to-tests' placement only) check between
 * one stage's gate and the next one's draft (agent/src/rebuild.py's rebuild_node).
 *
 * Overview-tab fix (2026-09-22): every one of a placement's discovery/red-gate/fix turns used to
 * share bare, placement-blind event stage tags ("rebuild"/"red-gate") across all 4 placements --
 * SessionOverview.tsx's rebuildTimings worked around that by time-windowing each placement between
 * the two REAL stages either side of it instead of trusting the tag. rebuild.py now tags every one
 * of a placement's own events (span AND inner turns) with its own `spec.key` (or a
 * `rebuild-`/`red-gate-`-prefixed variant of it) -- run_event_summary.py's server-computed summary
 * groups on that directly, so rebuildTimings/the time-windowing above no longer exist; Overview
 * looks up a placement's duration/cost straight from that summary now.
 *
 * rebuild.py's own state (rb.status) only updates when the node FUNCTION RETURNS -- same lag every
 * other non-gated stage has (see BuildView.tsx's StageCard comment) -- so "running" here is
 * best-effort: this placement has been entered but the next real stage hasn't started, AND the run
 * isn't known to be idle. `runActive` is the same tri-state signal computeRunningStages/
 * isProvisional already trust: `undefined`/`null` (not loaded yet) must NOT read as "stopped",
 * only an explicit `false` does.
 *
 * `runningPhases` (root-caused 2026-09-11, "two stages active at once"): rebuild_node now emits
 * its own node_started/node_finished pair (stage=placement.rebuildKey, node="rebuild"), the SAME
 * fast run-events channel StageCard's own "Drafting"/"Auditing" label already trusts -- checked
 * here for BOTH halves of this function, each OR'd with the slower state-based signal rather than
 * replacing it (never worse than before if an event is ever dropped):
 * - "has this placement been entered at all": state.rebuild[key] only exists after rebuild_node's
 *   first RETURN, so a placement's very-first-ever attempt had NOTHING to show while genuinely
 *   running (silence read as stalled, same shape as the 2026-09-06 gap this function was built to
 *   close, just for lap zero instead of lap N).
 * - "has the NEXT stage genuinely started": state.stages[nextStageKey].status lags the run-events
 *   stream by however long a state snapshot takes to reach the client -- observed live, the
 *   connector kept showing "confirming tests fail" for several seconds after Minimal Code to
 *   Green's own StageCard had already flipped to "Drafting" from the same tab's run-events feed,
 *   i.e. two stages reading as simultaneously active from two signals that should agree.
 */
export function rebuildPhase(
  state: WorkflowState,
  placement: RebuildPlacement,
  runActive: boolean | null | undefined,
  runningPhases: Map<string, string>,
): { status: RebuildState["status"]; running: boolean } | null {
  const rb = state.rebuild?.[placement.rebuildKey];
  if (!rb && !runningPhases.has(placement.rebuildKey)) return null;
  // Same cast runEnded() above already uses: `stages` carries real backend keys (remediation,
  // adversarial-compliance, metrics-exit) this file's own typed StageState map hasn't caught up to.
  const stages = (state.stages ?? {}) as Record<string, StageState | undefined>;
  const nextStarted =
    (stages[placement.nextStageKey]?.status ?? "not_started") !== "not_started" ||
    runningPhases.has(placement.nextStageKey);
  // User-reported (2026-09-13, "FE must show true live state"): `!nextStarted` alone answers "has
  // this placement's OWN successor not started YET", which is true for every downstream placement
  // at once whenever an earlier stage in the chain is reset (e.g. a rewind-to-stage) -- three
  // "Rebuild" rows all spinning "Verifying" simultaneously, none of which could possibly be the
  // real one (rebuild_node for THIS placement cannot even run before its own `afterStageKey` stage
  // has approved). Bounded the other side too: only a placement whose prior stage has actually
  // reached "approved" (the slower state signal) or has a live event for this exact rebuildKey
  // (the fast runningPhases signal, same OR'd pattern this function already uses below) can
  // possibly be the one currently active.
  const priorReached = stages[placement.afterStageKey]?.status === "approved" || runningPhases.has(placement.rebuildKey);
  return { status: rb?.status ?? "not_started", running: priorReached && !nextStarted && runActive !== false };
}

/** A catalog stack the Tech Stack tab's dropdown offers: an entry of the templates checkout's
 * stacks.json (the ratifyr/stacks repo, or a fork) via GET /api/tech-stack-catalog
 * (agent/src/app_discovery.py's load_stack_catalog). `markdown` is the full stack file content --
 * picking one overwrites the tab's editor with it, still hand-editable before Submit. */
export interface CannedTechStack {
  id: string;
  title: string;
  markdown: string;
  ui: boolean;
}

export interface TechStackCatalogResponse {
  stacks: CannedTechStack[];
  /** The picker's label and placeholder, from the server (absent on an error answer). */
  picker_label?: string;
  picker_placeholder?: string;
}

/** repo_scan.py's per-metric "measures" block on ScanSummary -- the metrics-bar-ready subset
 * (security worst-severity + open count, duplication/ccn/coverage numbers). Optional on
 * ScanSummary because old baseline files predate this block (see repo_scan.py's comment above
 * its recompute path) -- absence must render "--" placeholders, never crash. */
export interface ScanMeasures {
  security: {
    /** Full SEVERITY_ORDER vocabulary plus "none" for zero open security findings. "info" is a
     * real, reachable value (Trivy NONE/NEGLIGIBLE) -- graded as a B, same bucket as "low". */
    worst_open_severity: "none" | "info" | "low" | "medium" | "high" | "critical" | string;
    by_severity: Record<string, number>;
  };
  duplication_percent: number | null;
  mean_ccn: number | null;
  coverage_line_rate: number | null;
  /** Lighthouse worst-of-routes scores (0-100), measured by e2e against the live app. Absent/null
   * for non-UI repos, runs whose e2e never produced a score, and pre-lighthouse baselines --
   * chips hide on absence, never render a zero. */
  lighthouse_performance?: number | null;
  accessibility_score?: number | null;
}

/** repo_scan.py's ScanReport.summary() shape -- streamed via the repo_scan state channel.
 * The health_* fields are v2 additions and OPTIONAL: pre-v2 baseline files (rehydrated via
 * _summary_from_stored) carry only health_score, and a scan where nothing was measurable can
 * even carry null there -- render nothing, never crash. */
export interface ScanSummary {
  health_score: number | null;
  /** v3: the weighted blend BEFORE the security-tool-coverage multiplier; health_score = round(raw * multiplier). */
  health_raw?: number | null;
  /** v3: sqrt(fraction) haircut applied to the whole score when security tools failed; 1.0 = full coverage. */
  health_coverage_multiplier?: number;
  /** v3: fraction of applicable security tools that completed (not_applicable excluded). */
  health_coverage_fraction?: number;
  /** v3: one-line derivation per measured subscore ("7 finding(s), 56.0 risk units / 50.9 kloc"). */
  health_basis?: Record<string, string>;
  /** v3: application security criticals -- display/banner only, never caps the score. */
  active_critical_count?: number;
  /** v3: authored-code kloc (scc, data/markup languages excluded) that normalizes the security leg. */
  kloc?: number | null;
  /** Per-subscore 0-100 values, null = unmeasured (its weight was redistributed). */
  health_subscores?: Record<string, number | null>;
  /** The renormalized weights the score ACTUALLY used -- ground truth for comparability. */
  health_weights_used?: Record<string, number>;
  health_score_version?: number;
  /** False when the baseline was scored under a different formula/measured set -- the UI greys
   * the baseline delta instead of presenting a meaningless comparison. */
  health_score_comparable?: boolean;
  /** Names of scan tools that failed/were missing this scan -- signals the summary is partial. */
  degraded?: string[];
  /** The repository's declared scan policy (repo_scan_policy): every scope with the number of
   * findings it removed from the score this scan. Server-built rows; the tab only paints them. */
  scan_policy?: { tool: string; rule_id: string; paths: string[]; reason: string; count: number }[];
  /** The vulnerability data's date (repo_scan.scan_data_status) and, once it is too old, the
   * server's notice -- tone and text decided there; the tab only paints it. */
  scan_data?: { as_of: string; age_days: number; stamp: string; notice: { tone: string; text: string } | null } | null;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  deduped_count: number;
  gating_count: number;
  severity_floor: string;
  measures?: ScanMeasures;

  /** repo_scan.with_code_health's mid-run Code Health preview: one server-built row (label and basis say it
   * is a preview), shown by MetricsBar until report_gate stamps the report's own rows. */
  code_health_preview?: ReportScoreRow | null;
}

/** repo_scan.py's `_assemble_metrics()` churn x complexity join -- computed whenever a scan
 * runs both `git-churn` and `lizard` (true for the `"full"` profile; the `"code_health"` profile has
 * no `git-churn`), one entry per file, sorted descending by `hotspot_score` (top 20).
 * Tornhill's standard heuristic: the file everyone keeps editing AND nobody can read. */
export interface HotspotEntry {
  path: string;
  commits: number;
  lines_changed: number;
  ccn: number;
  hotspot_score: number;
}

/** repo_scan.py's `metrics.churn` section (parse_git_churn + the hotspot join). Absent when
 * `git-churn` didn't run this scan; `hotspots`/`ownership` absent when `lizard` didn't run
 * alongside it (no complexity data to join against). */
export interface ChurnMetrics {
  window_days?: number;
  commits?: number;
  files_touched?: number;
  ownership?: { bus_factor_files: number; single_owner_files: string[] };
  hotspots?: HotspotEntry[];
}

/** repo_scan.py's per-metric delta entry (`_metric_deltas`), keyed by metric name (e.g.
 * "health_score", "coverage_line_rate") on DeltaSummary.metrics. */
export interface MetricDelta {
  from: number;
  to: number;
  delta: number;
  direction: "improved" | "regressed" | "neutral";
}

/** repo_scan.py's `delta_summary()` shape -- a small, frontend-ready rollup of `diff_scans`'
 * full findings+metrics diff. null when there is no baseline (never a fabricated zero-delta). */
export interface DeltaSummary {
  fixed_count: number;
  introduced_count: number;
  severity_changed: number;
  net_change: Record<string, number>;
  metrics: Record<string, MetricDelta>;
  baseline_commit: string | null;
}

/** repo_scan.py's coverage shape -- `reason` is set only when `line_rate` is null (never a
 * fabricated 0). */
export interface CoverageState {
  line_rate: number | null;
  branch_rate: number | null;
  reason?: string;
}

/** Curated scan snapshot streamed on GraphState.repo_scan for the metrics bar -- small keys only,
 * full findings stay in the committed .ai-dev-workflow/repo-scan-*.json files. */
export interface RepoScanState {
  baseline?: string | null;
  baseline_summary?: ScanSummary | null;
  baseline_coverage?: CoverageState | null;
  latest_summary?: ScanSummary | null;
  latest_duplication_percent?: number | null;
  coverage?: CoverageState;
  delta_summary?: DeltaSummary | null;
  reason?: string;
}

/** Finding rows as quality/security remediation stream them -- agent/src/repo_scan.py's
 * `_dashboard_finding()` is the actual producer of this shape (`id`/`title`/`description`/
 * `location.path`+`location.start_line`, NOT the flat `file`/`line`/`message` this interface
 * used to declare, which never matched any real backend output -- root-caused 2026-09-22 while
 * making QualityView's Remediation section show finding titles instead of bare ids: FindingsTable
 * had been silently reading fields that don't exist on the real payload). `rule`/`message`/`file`/
 * `line` kept as optional legacy aliases (loosely typed on purpose, `[key: string]: unknown`) in
 * case an older/alternate data path still produces them; every current call site should prefer
 * `rule_id`/`title`/`description`/`location`. */
export interface RemediationFinding {
  finding_key?: string;
  id?: string;
  severity?: string;
  /** repo_scan.py's own severity classification vs. the raw tool-reported value ("native", "cvss",
   * etc.) -- distinct from `severity_source` fields elsewhere; kept loosely typed since it's
   * display-only. */
  severity_source?: string;
  category?: string;
  rule_id?: string;
  title?: string;
  description?: string;
  location?: { path?: string | null; start_line?: number | null; end_line?: number | null };
  /** Whether this finding counts toward gating_count (is_gating() in repo_scan.py) -- distinct from
   * severity/category grading, which may include a finding this is false for (see SECURITY_GRADING_CATEGORIES). */
  gating?: boolean;
  /** Whether fix-everything remediation should act on this finding at all. */
  actionable?: boolean;
  /** Corroborating tool names (repo_scan.py's `sorted(finding.sources)`), e.g. ["osv-scanner", "trivy"]. */
  tools?: string[];
  cve?: string | null;
  cwe?: string | null;
  aliases?: string[];
  package?: { name?: string; ecosystem?: string; version?: string } | null;
  /** "corroborated" = 2+ tools agree on the same finding; "single" = one tool only. */
  confidence?: "corroborated" | "single" | string;
  occurrences?: number;
  /** @deprecated not a real repo_scan.py output field -- prefer `rule_id`. */
  rule?: string;
  /** @deprecated not a real repo_scan.py output field -- prefer `description`. */
  message?: string;
  /** @deprecated not a real repo_scan.py output field -- prefer `location.path`. */
  file?: string;
  /** @deprecated not a real repo_scan.py output field -- prefer `location.start_line`. */
  line?: number | null;
  [key: string]: unknown;
}

/** repo_scan.py's per-tool run record (`_run_one`'s `run` dict, surfaced via
 * ScanReport.to_dashboard_dict()'s top-level `tools` array) -- one entry per analyzer this scan
 * attempted, independent of what it found. `status: "missing"` means the binary wasn't on PATH;
 * `"failed"` means it ran but produced no readable output; `"not_applicable"` means the repo has
 * nothing for it to look at (never a degraded signal). */
export interface ScanTool {
  name: string;
  license?: string | null;
  permissive?: boolean | null;
  version?: string | null;
  db_version?: string | null;
  status: "ok" | "not_applicable" | "missing" | "failed" | string;
  exit_code?: number | null;
  duration_ms?: number;
  findings?: number;
  notes?: string;
}

/** agent/src/schemas.py's PresenceList -- a typed-absence list: `status: "absent"` with a real
 * `reason` is a valid, deliberate outcome (nothing to report), never conflated with an empty list
 * that could equally mean "never checked". Shared by RemediationContent and
 * AdversarialComplianceReport below. */
export interface PresenceList {
  status: "present" | "absent";
  values: string[];
  reason: string;
}

/** agent/src/schemas_remediation.py's RemediationDraftResponse -- the WHOLE response is the
 * remediation stage's report (StageSpec.content_field=None), so this is exactly
 * state.stages.remediation's draft/approved_content shape. Replaces the old
 * QualityRemediationState/SecurityRemediationState split: that shape was never actually produced
 * by the backend (root-caused 2026-09-11 -- the two stages it described were consolidated into
 * this single one, and nothing was ever updated to match, so QualityView's "Code
 * quality"/"Security" sections silently rendered nothing for every run). */
export interface RemediationContent {
  readiness: boolean;
  remediation_summary: string;
  findings_addressed: PresenceList;
  dependencies_upgraded: PresenceList;
  known_gaps: PresenceList;
}

/** agent/src/schemas_audit.py's DivergenceFinding -- one plan/code mismatch the
 * adversarial-compliance stage found. */
export interface DivergenceFinding {
  id: string;
  severity: "critical" | "major" | "minor" | "informational";
  plan_reference: string;
  description: string;
  evidence: string[];
  proposed_resolution: string;
}

/** agent/src/schemas_audit.py's AdversarialAuditReport -- state.stages["adversarial-compliance"]'s
 * draft/approved_content shape (StageSpec.content_field="report" unwraps it from the surrounding
 * AdversarialAuditDraftResponse envelope). */
export interface AdversarialComplianceReport {
  plan_conformance_summary: string;
  divergence_findings: { status: "present" | "absent"; values: DivergenceFinding[]; reason: string };
  unresolved_risk_notes: PresenceList;
  overall_verdict: "conforms" | "minor_gaps" | "major_gaps" | "fails_to_conform";
}

export interface TestHardeningState {
  stable_fail?: string[];
  flaky?: string[];
  last_exit_ok?: boolean;
  [key: string]: unknown;
}

export interface MetricsReportState {
  metrics?: {
    coverage?: { line_rate: number | null; branch_rate: number | null };
    // Was already flowing through the catch-all index signature below (repo_scan.py has
    // computed this since before this type existed) -- typed now so QualityView's Hotspots
    // section and the standalone health-report page can both read it without an `as` cast.
    churn?: ChurnMetrics;
    traceability_summary?: { total: number; covered: number; tests_only: number; untested: number };
    token_usage_summary?: { total_input_tokens: number; total_output_tokens: number; total_cost: number; by_stage?: Record<string, unknown> };
    // repo_scan.py's ScanReport.to_dashboard_dict() -- `.summary` (the ScanSummary, same shape
    // MetricsBar reads), `.tools` (per-analyzer run status, for the Tools & Results section) and
    // `.findings` (for FindingsTable) are all live on this SAME channel already; no report.json
    // plumbing needed for any of them to work on both an in-progress and a reloaded session.
    repo_scan?: { summary?: ScanSummary; tools?: ScanTool[]; findings?: RemediationFinding[]; [key: string]: unknown };
    [key: string]: unknown;
  };
}

/** One row of agent/src/metrics_report.py build_report's `scores` -- the MetricsBar rings' view model,
 * stamped on state by report_gate (state.report_gate.scores). Label and basis are server copy. */
export interface ReportScoreRow {
  key: string;
  label: string;
  score: number | null;
  status: "measured" | "not_measured" | "not_applicable";
  basis: string;
}

/** agent/src/e2e_nodes.py's E2EState -- the playwright execution stage's bespoke-cluster state.
 * Absent (undefined) until e2e_gate_check_node's first write of a given run, so every read of
 * this must be optional-chained and the screenshots section must render nothing when it's
 * undefined. */
export interface E2EState {
  status?: "running" | "passed" | "failed" | "skipped";
  attempt?: number;
  passed?: number;
  failed_tests?: { title: string; error: string }[];
  total?: number;
  cannot_verify?: boolean;
  screenshots?: string[];
  skipped_reason?: string | null;
  [key: string]: unknown;
}

/** Outcome of the last push to the single, repo-shared `ai-dev-workflow` work branch
 * (git_ops.push_head) -- every session/user on this repo pushes that same branch, via
 * --force-with-lease rather than a plain force (WS0's single-branch migration retired the old
 * per-branch `ai-dev-workflow/<branch>` naming and its "exactly one writer" invariant that made a
 * plain force safe). ok=false means GitHub persistence is currently failing (e.g. no push
 * permission) -- local commits continue regardless. */
export interface PushStatus {
  ok: boolean;
  error?: string | null;
  at?: string;
}


export interface WorkflowState {
  raw_requirements_text?: string;
  repo_scan?: RepoScanState;
  test_hardening?: TestHardeningState;
  metrics_report?: MetricsReportState;
  audit_cluster?: { last_outcome?: { passed?: boolean; [key: string]: unknown } | null; [key: string]: unknown };
  e2e?: E2EState | null;
  last_push?: PushStatus | null;
  // Live token spend, re-summed from the sandbox ledger whenever a background refresh scan lands
  // (agent's metrics_nodes.collect_live_refresh) -- feeds the metrics bar's Cost chip mid-run;
  // metrics_report.token_usage_summary is the final end-of-run word.
  token_usage_running?: { input_tokens: number; output_tokens: number; cost: number } | null;
  // Terminal failure: escalations no longer pause for a human -- the graph ENDs with this set.
  run_failure?: EscalationPayload | null;
  // Keyed by RebuildSpec.key (agent/src/rebuild.py) -- one entry per R placement this thread has
  // actually entered. See redGatePhase's own docstring for the one placement the UI reads today.
  rebuild?: Record<string, RebuildState>;
  /** Keyed by stage key -- the pipeline descriptor (usePipeline) owns which keys exist, their
   * order and labels; an old session's state may still carry pre-rename keys (legacy_labels). */
  stages?: Record<string, StageState>;
  /** "yolo" | "draft_verify" | "mission_critical" -- the mode this thread's gates run under. */
  code_gen_mode?: string | null;
  /** The final report gate (agent/src/report_gate_nodes.py). Only `scores` is read here. */
  report_gate?: { scores?: ReportScoreRow[]; [key: string]: unknown } | null;
  /** Whole-repo test inventory (agent/src/test_inventory.py), a ready-to-render view model --
   * parsed by parseTestInventory in a2ui/catalog.tsx. */
  test_inventory?: unknown;
  /** The Overview's provenance row (agent/src/provenance.py's begin_run, at intake): the server's
   * "ratifyr has run N times on this repository since <date>", painted as given. */
  provenance?: { runs_line?: string | null } | null;
}

/** Escalation interrupt payloads (graph.py make_escalate_node, security gate, audit exit gate).
 * Distinct from the plain approval gate interrupt, which has no `type`. */
export interface EscalationPayload {
  stage?: string;
  type?:
    | "cannot_verify"
    | "verification_cap_exceeded"
    | "security_cycle_cap_exceeded"
    | "exit_gate_failed_twice"
    | "e2e_cap_exceeded"
    | "draft_infra_exhausted"
    // Not a failure -- the Specification stage's zero-net-delta gate (graph.py
    // make_no_new_work_node): the draft passed its ledger sync, but classifies zero new/modified/
    // deleted US/AC versus the last approved baseline, so the run ends before the human gate.
    | "no_new_work"
    | string;
  // WHY the run died (a real gate-verified defect vs. a quota/timeout/infra failure) --
  // orthogonal to `type` above (WHICH ceiling was hit). See agent/src/failure_classification.py.
  failure_type?: "gate_exhausted" | "infra_transient" | "quota_exhausted" | string;
  feedback?: string;
  [key: string]: unknown;
}
