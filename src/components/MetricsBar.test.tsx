import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { Chip, MetricsBar, type MetricThresholds } from "./MetricsBar";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import { ReviewProvider, type ReviewState } from "@/lib/review-context";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";
import type { RunActivityInfo } from "@/lib/run-activity-context";
import type { ScanSummary, StageState, WorkflowState } from "@/lib/workflow-types";

const h = vi.hoisted(() => ({
  state: {} as Record<string, unknown>,
  isRunning: false,
  runActivity: null as Partial<RunActivityInfo> | null,
}));

vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnStateChanged: "OnStateChanged", OnRunStatusChanged: "OnRunStatusChanged" },
  useAgent: () => ({ agent: { state: h.state, isRunning: h.isRunning } }),
}));
vi.mock("@/lib/run-activity-context", () => ({ useRunActivity: () => [h.runActivity, vi.fn()] }));

const THRESHOLDS: MetricThresholds = {
  ccn: [5, 10, 20, 30],
  coverage: [80, 60, 40, 20],
  dup: [3, 5, 10, 20],
  lhPerf: [90, 75, 50, 25],
  a11y: [90, 75, 50, 25],
};

const DESCRIPTOR: PipelineDescriptor = {
  tabs: [
    {
      id: "t",
      view: "generic",
      label: "T",
      enable_after: [],
      focus_on: [],
      stages: [
        { key: "stage-a", label: "Specification", description: "", gate: null },
        { key: "stage-b", label: "Plan", description: "", gate: null },
      ],
    },
  ],
  order: ["stage-a", "stage-b"],
  modes: [],
  mode_picker: [],
  rebuild_placements: [],
  failure_stage_map: {},
  retry_in_place_failures: [],
  legacy_labels: {},
  wrapper_checks: [],
};

const CLOSED_REVIEW: ReviewState = {
  review: { open: false, id: null, stage: null, kind: null, requirements: null },
  submitting: false,
  error: null,
  submit: async () => false,
};

function summary(over: Partial<ScanSummary> = {}): ScanSummary {
  return { health_score: 80, by_severity: {}, by_category: {}, deduped_count: 0, gating_count: 0, severity_floor: "medium", ...over };
}

const LATEST = summary({
  gating_count: 2,
  measures: {
    security: { worst_open_severity: "medium", by_severity: { medium: 2, low: 1 } },
    mean_ccn: 3.2,
    coverage_line_rate: 72,
    duplication_percent: null,
    lighthouse_performance: 92,
  },
});
const BASELINE = summary({
  measures: {
    security: { worst_open_severity: "high", by_severity: { high: 1, medium: 3 } },
    mean_ccn: 4,
    coverage_line_rate: 50,
    duplication_percent: 1,
    lighthouse_performance: 80,
  },
});

function stageState(status: StageState["status"]): StageState {
  return {
    status,
    draft: null,
    clarifying_questions: [],
    readiness: false,
    cycle_count: 0,
    approved_content: null,
    ever_ready_for_review: false,
    used_ids: [],
    audit_findings: [],
    verify_cycle_count: 0,
    last_verification: null,
    baseline_commit: null,
  };
}

function renderBar(
  state: WorkflowState,
  props: { trailing?: ReactNode; onJumpToSection?: (s: string) => void } = {},
  review: ReviewState = CLOSED_REVIEW,
) {
  h.state = state as Record<string, unknown>;
  return render(
    <WorkflowThreadProvider threadId="t-1">
      <PipelineProvider descriptor={DESCRIPTOR}>
        <ReviewProvider value={review}>
          <MetricsBar thresholds={THRESHOLDS} {...props} />
        </ReviewProvider>
      </PipelineProvider>
    </WorkflowThreadProvider>,
  );
}

/** A chip's whole text ("<label><value>"), found by its label. */
function chip(label: string) {
  return screen.getByText(label).parentElement!;
}

beforeEach(() => {
  h.isRunning = false;
  h.runActivity = null;
});

describe("MetricsBar", () => {
  it("hides itself when there is nothing to show", () => {
    const { container } = renderBar({});
    expect(container.innerHTML).toBe("");
  });

  it("keeps the row for the trailing content alone", () => {
    renderBar({}, { trailing: <span>Cost $1.20</span> });
    expect(screen.getByText("Cost $1.20")).toBeTruthy();
  });

  it("grades each scan metric against its bands and the baseline", () => {
    renderBar({
      repo_scan: {
        latest_summary: LATEST,
        baseline_summary: BASELINE,
        baseline_coverage: { line_rate: 70, branch_rate: null },
        coverage: { line_rate: 72, branch_rate: 55 },
      },
    });
    expect(chip("Security").textContent).toBe("SecurityC · 3 ▲ -1");
    expect(chip("Security").getAttribute("title")).toContain("3 open, worst: medium.");
    expect(chip("Maintainability").textContent).toBe("MaintainabilityA · 3.2 ▲ -0.8");
    expect(chip("Maintainability").getAttribute("title")).toContain("(A≤5, B≤10, C≤20, D≤30)");
    // The baseline coverage state's rate wins over the baseline summary's measure.
    expect(chip("Coverage").textContent).toBe("CoverageB · 72% ▲ +2");
    expect(chip("Coverage").getAttribute("title")).toContain("Line rate 72%, branch 55%.");
    expect(chip("Duplication").textContent).toBe("Duplication—");
    expect(chip("Duplication").getAttribute("title")).toBe("No scan data yet.");
    expect(chip("Performance").textContent).toBe("PerformanceA · 92 ▲ +12");
    // Lighthouse accessibility unmeasured: the chip hides instead of showing a placeholder.
    expect(screen.queryByText("A11y")).toBeNull();
    expect(chip("Quality Gate").textContent).toBe("Quality GateFail · 2");
    // Without a jump handler every chip is plain text.
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });

  it("shows the baseline alone without deltas before a latest scan, and a passing gate", () => {
    renderBar({ repo_scan: { baseline_summary: BASELINE, baseline_coverage: { line_rate: null, branch_rate: null, reason: "no test runner" } } });
    expect(chip("Security").textContent).toBe("SecurityD · 4");
    expect(chip("Duplication").textContent).toBe("DuplicationA · 1.0%");
    expect(chip("Coverage").textContent).toBe("CoverageC · 50%");
    expect(chip("Performance").textContent).toBe("PerformanceB · 80");
    expect(chip("Coverage").getAttribute("title")).toContain("branch —.");
    expect(chip("Quality Gate").textContent).toBe("Quality GatePass");
  });

  it("puts gray placeholders up for a summary without measures, naming why coverage is missing", () => {
    renderBar({ repo_scan: { latest_summary: summary(), coverage: { line_rate: null, branch_rate: null, reason: "suite did not run" } } });
    expect(chip("Security").textContent).toBe("Security—");
    expect(chip("Maintainability").textContent).toBe("Maintainability—");
    expect(chip("Coverage").getAttribute("title")).toContain("Unavailable: suite did not run.");
    expect(screen.queryByText("Performance")).toBeNull();
  });

  it("makes every measured chip a button that jumps to its Quality section", () => {
    const onJump = vi.fn();
    renderBar(
      {
        repo_scan: {
          latest_summary: summary({
            measures: { ...LATEST.measures!, duplication_percent: 4, accessibility_score: 70 },
          }),
        },
      },
      { onJumpToSection: onJump },
    );
    const sections = ["Security", "Maintainability", "Coverage", "Duplication", "Performance", "A11y", "Quality Gate"].map((label) => {
      const el = chip(label);
      expect(el.tagName).toBe("BUTTON");
      fireEvent.click(el);
      return onJump.mock.calls.at(-1)?.[0];
    });
    expect(sections).toEqual(["security", "complexity", "coverage", "duplication", "performance", "accessibility", "gate"]);
    expect(chip("A11y").textContent).toBe("A11yC · 70");
  });

  it("draws the report's score rings, or the scan's Code Health preview before the report", () => {
    const { unmount } = renderBar({
      report_gate: {
        scores: [
          { key: "code", label: "Code Health", score: 81, status: "measured", basis: "lint + complexity" },
          { key: "app", label: "App Health", score: null, status: "not_measured", basis: "app did not start" },
        ],
      },
    });
    expect(screen.getByRole("img", { name: "Code Health score 81 out of 100" })).toBeTruthy();
    expect(screen.getByRole("img", { name: "App Health: app did not start" })).toBeTruthy();
    unmount();

    renderBar({
      repo_scan: {
        latest_summary: summary({ code_health_preview: { key: "code", label: "Code Health (preview)", score: 64, status: "measured", basis: "mid-run" } }),
      },
    });
    expect(screen.getByRole("img", { name: "Code Health (preview) score 64 out of 100" })).toBeTruthy();
  });

  it("names the first unapproved stage and calls a ready-but-ungated draft 'auditing'", () => {
    renderBar({ stages: { "stage-a": stageState("approved"), "stage-b": stageState("ready_for_review") } });
    expect(screen.getByText("Plan — auditing")).toBeTruthy();
  });

  it("calls a draft ready for review once its own gate is open", () => {
    const review: ReviewState = { ...CLOSED_REVIEW, review: { open: true, id: "r1", stage: "stage-a", kind: "approval", requirements: null } };
    renderBar({ stages: { "stage-a": stageState("ready_for_review") } }, {}, review);
    expect(screen.getByText("Specification — ready for review")).toBeTruthy();
  });

  it("uses the bar's own words for the other statuses", () => {
    renderBar({ stages: { "stage-a": stageState("needs_clarification") } });
    expect(screen.getByText("Specification — needs clarification")).toBeTruthy();
  });

  it("pills an e2e run in progress and its failures, and goes quiet once it passes", () => {
    const { unmount } = renderBar({ e2e: { status: "running", attempt: 2 } });
    expect(screen.getByText("e2e: running (attempt 2)")).toBeTruthy();
    unmount();
    const second = renderBar({ e2e: { status: "failed", passed: 4, total: 5, failed_tests: [{ title: "login", error: "timeout" }] } });
    expect(screen.getByText("e2e: 1/5 failed")).toBeTruthy();
    second.unmount();
    const { container } = renderBar({ e2e: { status: "passed" } });
    expect(container.innerHTML).toBe("");
  });

  it("warns that pushes are failing even with nothing else to show", () => {
    renderBar({ last_push: { ok: false, error: "403" } });
    expect(screen.getByText("push failing — GitHub persistence off")).toBeTruthy();
  });

  it("explains each kind of run failure", () => {
    const cases: [WorkflowState["run_failure"], string][] = [
      [{ stage: "stage-a", type: "no_new_work" }, "no new or changed requirements — nothing to build"],
      [{ stage: "stage-a", type: "draft_infra_exhausted", failure_type: "infra_transient" }, "stage-a: draft_infra_exhausted — run ended (infrastructure failure — resubmit to retry)"],
      [{ stage: "stage-b", type: "draft_infra_exhausted", failure_type: "quota_exhausted" }, "stage-b: draft_infra_exhausted — run ended (quota/rate limit — resubmit once it resets)"],
      [{ stage: "stage-b", type: "cannot_verify" }, "stage-b: cannot_verify — run ended (sandbox lost — resubmit to restart)"],
      [{ stage: "stage-b", type: "verification_cap_exceeded", failure_type: "gate_exhausted" }, "stage-b: verification_cap_exceeded — run ended"],
    ];
    for (const [failure, text] of cases) {
      const { unmount } = renderBar({ run_failure: failure });
      expect(screen.getByText(text)).toBeTruthy();
      unmount();
    }
  });
});

describe("Chip", () => {
  it("is a span without a click handler and a button with one", () => {
    const onClick = vi.fn();
    const { rerender } = render(<Chip label="Cost" value="$3" tone="gray" title="spend" />);
    expect(screen.getByTitle("spend").tagName).toBe("SPAN");
    rerender(<Chip label="Cost" value="$3" tone="gray" title="spend" onClick={onClick} />);
    fireEvent.click(screen.getByRole("button", { name: "Cost$3" }));
    expect(onClick).toHaveBeenCalled();
  });
});
