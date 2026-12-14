import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { Recovery } from "@/components/RecoveryPanel";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import type { RunActivityInfo } from "@/lib/run-activity-context";
import type { RunLogEvent, StageSummary } from "@/lib/use-run-events";
import type { StageState, WorkflowState } from "@/lib/workflow-types";
import { SessionOverview } from "./SessionOverview";

// use-run-events and RecoveryPanel import the CopilotKit runtime, whose CSS import jsdom can't load.
vi.mock("@copilotkit/react-core/v2", () => ({}));

const live = vi.hoisted(() => ({
  events: [] as unknown[],
  phases: new Map<string, string>(),
  recovery: null as unknown,
}));
vi.mock("@/lib/use-run-events", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/use-run-events")>()),
  useStructuralRunEvents: () => live.events,
  useRunningPhases: () => live.phases,
}));
// The recovery engine (its own hook + panel) is tested on its own; here it is the server-derived input.
vi.mock("@/components/RecoveryPanel", () => ({
  useRecovery: () => live.recovery,
  RecoveryPanel: () => createElement("div", { "data-testid": "recovery-panel" }),
}));

const EXIT = "metrics-exit"; // stage-literal-ok: test fixture
const REMEDIATION = "remediation"; // stage-literal-ok: test fixture
const COMPLIANCE = "adversarial-compliance"; // stage-literal-ok: test fixture

const DESCRIPTOR = {
  tabs: [
    {
      id: "tab-1", view: "build", label: "Build", enable_after: [], focus_on: [],
      stages: [
        { key: "stage-a", label: "Stage A", description: "Writes the first thing", gate: null },
        { key: "stage-b", label: "Stage B", description: "", gate: null },
        { key: EXIT, label: "Metrics & Exit", description: "", gate: null },
      ],
    },
  ],
  order: ["stage-a", "stage-b", EXIT],
  modes: [], mode_picker: [],
  rebuild_placements: [
    { after_stage_key: "stage-a", rebuild_key: "rb-a", next_stage_key: "stage-b", label: "Rebuild A", description: "Clean build" },
  ],
  failure_stage_map: {}, retry_in_place_failures: [], legacy_labels: {}, wrapper_checks: [],
} satisfies PipelineDescriptor;

const STAGE_ORDER = [
  { key: "stage-a", label: "Stage A" },
  { key: "stage-b", label: "Stage B" },
  { key: EXIT, label: "Metrics & Exit" },
];

function stage(status: StageState["status"], over: Partial<StageState> = {}): StageState {
  return {
    status, draft: null, clarifying_questions: [], readiness: false, cycle_count: 0, approved_content: null,
    ever_ready_for_review: false, used_ids: [], audit_findings: [], verify_cycle_count: 0,
    last_verification: null, baseline_commit: null, ...over,
  };
}

function activity(over: Partial<RunActivityInfo> = {}): RunActivityInfo {
  return {
    runActive: false, interrupted: false, awaitingGate: false, currentStage: null, status: "in_progress",
    finishedWithVerdict: false, containerAlive: true, failureStage: null, failureType: null, failureMessage: null,
    mergeReady: null, reviewId: null, failureGate: null, workspaceNotice: null, ...over,
  };
}

function ev(seq: number, stageKey: string, node: string, runId = "run-1", over: Partial<RunLogEvent> = {}): RunLogEvent {
  return {
    seq, run_id: runId, session_id: "thread-1", ts: "2026-12-13T10:00:00", stage: stageKey, node,
    type: "node_finished", summary: null, payload: null, token_usage: null, input_size: 100, output_size: 200, ...over,
  };
}

type RecoveryInput = {
  state?: WorkflowState;
  runActivity?: RunActivityInfo | null;
  boundaryKey?: string | null;
  boundaryIdx?: number;
  isFailedBoundary?: boolean;
  finishedWithVerdict?: boolean;
  restarting?: boolean;
  summary?: Map<string, StageSummary>;
};

let handleRestart: ReturnType<typeof vi.fn>;
let runRecoveryAction: ReturnType<typeof vi.fn>;

function renderOverview(input: RecoveryInput = {}) {
  const state = input.state ?? {};
  const order = new Map(STAGE_ORDER.map((s, i) => [s.key, i]));
  live.recovery = {
    threadId: "thread-1",
    state,
    rebuildPlacements: [
      { afterStageKey: "stage-a", rebuildKey: "rb-a", nextStageKey: "stage-b", label: "Rebuild A", description: "Clean build" },
    ],
    stageOrder: STAGE_ORDER,
    stages: Object.entries(state.stages ?? {}).sort(([a], [b]) => (order.get(a) ?? 99) - (order.get(b) ?? 99)),
    failure: state.run_failure,
    runActivity: input.runActivity === undefined ? activity() : input.runActivity,
    boundaryKey: input.boundaryKey ?? null,
    boundaryIdx: input.boundaryIdx ?? -1,
    isFailedBoundary: input.isFailedBoundary ?? false,
    finishedWithVerdict: input.finishedWithVerdict ?? false,
    restarting: input.restarting ?? false,
    runRecoveryAction,
    handleRestart,
    summary: input.summary ?? new Map(),
  } as unknown as Recovery;
  return render(
    <PipelineProvider descriptor={DESCRIPTOR}>
      <SessionOverview owner="acme" repo="shop" branch="ratifyr/t1" />
    </PipelineProvider>,
  );
}

const row = (label: string) => screen.getByText(label).closest("li") as HTMLElement;

beforeEach(() => {
  handleRestart = vi.fn(async () => {});
  runRecoveryAction = vi.fn(async () => {});
});

afterEach(() => {
  live.events = [];
  live.phases = new Map();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("SessionOverview header and empty states", () => {
  it("paints the server's provenance line and the recovery panel", () => {
    renderOverview({ state: { provenance: { runs_line: "ratifyr has run 3 times on this repository" } } });
    expect(screen.getByText("Session Overview")).toBeTruthy();
    expect(screen.getByTestId("provenance-runs").textContent).toBe("ratifyr has run 3 times on this repository");
    expect(screen.getByTestId("recovery-panel")).toBeTruthy();
  });

  it("leaves recovery to the failure gate when the server names one", () => {
    renderOverview({ runActivity: activity({ failureGate: { tab_id: "tab-1", button: "Open Build gate" } }) });
    expect(screen.queryByTestId("recovery-panel")).toBeNull();
    expect(screen.queryByTestId("provenance-runs")).toBeNull();
  });

  it("says no stages have run yet on a quiet session", () => {
    renderOverview();
    expect(screen.getByText("No stages have run yet.")).toBeTruthy();
  });

  it("says a run is underway while events arrive before any stage state", () => {
    live.events = [ev(1, "stage-a", "draft", "run-1", { type: "node_started" })];
    renderOverview({ runActivity: null });
    expect(screen.getByText("Run in progress — stages appear here as they start reporting.")).toBeTruthy();
  });

  it("says an interrupted run stopped before any stage reported", () => {
    renderOverview({ runActivity: activity({ interrupted: true }) });
    expect(screen.getByText(/stopped before any stage reported in/)).toBeTruthy();
  });
});

describe("SessionOverview durable fallback (no live stage state yet)", () => {
  it("lists stages up to the durable boundary and marks the boundary running", () => {
    renderOverview({ boundaryIdx: 1, runActivity: activity({ runActive: true }) });
    expect(within(row("Stage A")).getByText("Completed — waiting for full detail to sync…")).toBeTruthy();
    expect(within(row("Stage A")).getByText("Writes the first thing")).toBeTruthy();
    expect(within(row("Stage B")).getByText("Running")).toBeTruthy();
    expect(screen.queryByText("Metrics & Exit")).toBeNull();
    expect(screen.queryByText("Resume this run")).toBeNull();
  });

  it("offers Continue at the boundary of a stopped run", () => {
    renderOverview({ boundaryIdx: 1 });
    expect(within(row("Stage B")).getByText("Last reached — click Continue to pick up from here")).toBeTruthy();
    fireEvent.click(within(row("Stage B")).getByText("Resume this run"));
    expect(handleRestart).toHaveBeenCalledWith("stage-b");
  });

  it("marks a failed boundary and leaves recovery to the panel", () => {
    renderOverview({ boundaryIdx: 0, isFailedBoundary: true });
    expect(within(row("Stage A")).getByText("Failed")).toBeTruthy();
    expect(row("Stage A").className).toContain("ui-notice-danger");
    expect(screen.queryByText("Resume this run")).toBeNull();
  });

  it("points a finished run at its report", () => {
    renderOverview({ boundaryIdx: 2, finishedWithVerdict: true });
    expect(within(row("Metrics & Exit")).getByText("Approved — see the Report tab for the full verdict")).toBeTruthy();
    expect(screen.queryByText("Resume this run")).toBeNull();
  });
});

describe("SessionOverview live stage table", () => {
  it("shows each stage's server-computed duration and cost, approved summary and status", () => {
    renderOverview({
      state: {
        stages: {
          "stage-b": stage("needs_clarification"),
          "stage-a": stage("approved", { approved_content: { summary: "Picked Next.js and Postgres" } }),
        },
      },
      summary: new Map([["stage-a", { key: "stage-a", first: 0, last: 65_000, cost: 1.25, costKnown: true }]]),
    });
    const a = row("Stage A");
    expect(a.textContent).toContain("1m 5s");
    expect(a.textContent).toContain("$1.25");
    expect(within(a).getByText("Approved")).toBeTruthy();
    expect(within(a).getByText("Picked Next.js and Postgres")).toBeTruthy();
    expect(within(row("Stage B")).getByText("Needs clarification")).toBeTruthy();
    // Rows follow pipeline order, not insertion order.
    const labels = screen.getAllByRole("listitem").map((li) => li.textContent ?? "");
    expect(labels[0]).toContain("Stage A");
  });

  it("shows a failing stage's truncated feedback and a failed row", () => {
    const feedback = "x".repeat(200);
    renderOverview({
      state: {
        stages: { "stage-b": stage("ready_for_review", { last_verification: { passed: false, feedback, report: null } }) },
        run_failure: { stage: "stage-b", type: "verification_cap_exceeded" },
      },
    });
    const b = row("Stage B");
    expect(within(b).getByText("Failed")).toBeTruthy();
    expect(b.className).toContain("ui-notice-danger");
    expect(within(b).getByText(`${"x".repeat(139)}…`)).toBeTruthy();
  });

  it("labels a running stage by its live node", () => {
    live.events = [
      ev(41, "stage-a", "audit", "run-1", { type: "node_started" }),
      ev(42, "stage-b", "mystery", "run-1", { type: "node_started" }),
    ];
    live.phases = new Map([["stage-a", "audit"], ["stage-b", "mystery"]]);
    renderOverview({
      state: { stages: { "stage-a": stage("not_started"), "stage-b": stage("not_started"), [EXIT]: stage("drafting") } },
      runActivity: null,
    });
    expect(within(row("Stage A")).getByText("Auditing")).toBeTruthy();
    expect(within(row("Stage B")).getByText("Running")).toBeTruthy();
    expect(within(row("Metrics & Exit")).getByText("Drafting")).toBeTruthy();
  });

  it("shows a spinner for a running stage, but not for a stale drafting status once the run is known stopped", () => {
    live.events = [ev(51, "stage-a", "draft", "run-1", { type: "node_started" })];
    live.phases = new Map([["stage-a", "draft"]]);
    const view = renderOverview({ state: { stages: { "stage-a": stage("drafting") } }, runActivity: null });
    expect(row("Stage A").querySelector("svg")).not.toBeNull();
    view.unmount();

    renderOverview({ state: { stages: { "stage-a": stage("drafting") } }, runActivity: activity({ runActive: false }) });
    expect(within(row("Stage A")).getByText("Drafting")).toBeTruthy(); // the persisted status, not a live node
    expect(row("Stage A").querySelector("svg")).toBeNull();
  });

  it("counts redrafts and expands the latest run's lap history", async () => {
    live.events = [
      ev(1, "stage-a", "draft", "run-0"),
      ev(2, "stage-a", "draft"),
      ev(3, "stage-a", "audit"),
      ev(4, "stage-a", "verify"),
      ev(5, "stage-a", "draft", "run-1", { input_size: 512, output_size: 2048 }),
      ev(6, "stage-a", "fix", "run-1", { input_size: null, output_size: 3 * 1024 * 1024 }),
      ev(7, "stage-a", "draft", "run-1", { type: "node_started" }),
      ev(8, null as unknown as string, "draft"),
    ];
    renderOverview({ state: { stages: { "stage-a": stage("ready_for_review") } } });
    const a = row("Stage A");
    expect(a.textContent).toContain("1×");
    fireEvent.click(within(a).getByText("2 laps — click to expand"));

    const laps = within(a).getAllByText(/^Lap \d$/).map((el) => el.parentElement!.textContent);
    expect(laps).toEqual([
      "Lap 1draft100 B200 B",
      "Lap 1audit100 B200 B",
      "Lap 2draft512 B2.0 KB",
      "Lap 2fix—3.0 MB",
    ]);
    fireEvent.click(within(a).getByText("collapse"));
    expect(within(a).getByText("2 laps — click to expand")).toBeTruthy();
  });

  it("says 1 lap for a single draft with no redraft count", () => {
    live.events = [ev(11, "stage-a", "draft")];
    renderOverview({ state: { stages: { "stage-a": stage("approved") } } });
    expect(within(row("Stage A")).getByText("1 lap — click to expand")).toBeTruthy();
    expect(row("Stage A").textContent).not.toContain("×");
  });

  it("fetches a lap's full text on hover, once", async () => {
    const fetchMock = vi.fn(async () => Response.json({ input_text: "the prompt", output_text: "the answer" }));
    vi.stubGlobal("fetch", fetchMock);
    live.events = [ev(21, "stage-a", "draft", "run-1", { input_size: 10, output_size: 20 })];
    renderOverview({ state: { stages: { "stage-a": stage("approved") } } });
    fireEvent.click(screen.getByText("1 lap — click to expand"));

    const input = screen.getByText("10 B");
    fireEvent.mouseEnter(input);
    expect(screen.getByText("Loading…")).toBeTruthy();
    expect(await screen.findByText("the prompt")).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/thread-1/events/21/io");
    fireEvent.mouseLeave(input);
    expect(screen.queryByText("the prompt")).toBeNull();

    // The output cell reuses the cached row instead of fetching again.
    fireEvent.mouseEnter(screen.getByText("20 B"));
    expect(await screen.findByText("the answer")).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("says a lap's text is not available when the fetch fails", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 404 })));
    live.events = [ev(31, "stage-a", "draft", "run-1", { input_size: 10 })];
    renderOverview({ state: { stages: { "stage-a": stage("approved") } } });
    fireEvent.click(screen.getByText("1 lap — click to expand"));
    fireEvent.mouseEnter(screen.getByText("10 B"));
    expect(await screen.findByText("Not available")).toBeTruthy();
  });

  it("lists addressed audit findings on hover", () => {
    renderOverview({ state: { stages: { "stage-a": stage("approved", { audit_findings: ["AC-3 lacked a test", "Typo in route"] }) } } });
    const note = screen.getByText("2 audit finding(s) addressed");
    expect(screen.queryByText("AC-3 lacked a test")).toBeNull();
    fireEvent.mouseEnter(note);
    expect(screen.getByText("AC-3 lacked a test")).toBeTruthy();
    expect(screen.getByText("Typo in route")).toBeTruthy();
    fireEvent.mouseLeave(note);
    expect(screen.queryByText("Typo in route")).toBeNull();
  });
});

describe("SessionOverview rebuild rows", () => {
  const stages = { "stage-a": stage("approved"), "stage-b": stage("not_started") };

  it("shows a rebuild placement verifying between its two stages", () => {
    renderOverview({
      state: { stages, rebuild: { "rb-a": { status: "fixing", fix_cycle_count: 1, last_exit_ok: false, cannot_verify: false } } },
      runActivity: null,
      summary: new Map([["rb-a", { key: "rb-a", first: 1_000, last: 3_500, cost: 0.4, costKnown: true }]]),
    });
    const rb = row("Rebuild A");
    expect(within(rb).getByText("Clean build")).toBeTruthy();
    expect(within(rb).getByText("Verifying")).toBeTruthy();
    expect(rb.textContent).toContain("2.5s");
    expect(rb.textContent).toContain("$0.40");
    // Placed right after its stage.
    expect(row("Stage A").nextElementSibling).toBe(rb);
  });

  it("shows the placement's own status once the run is stopped, and Failed when it failed", () => {
    renderOverview({
      state: { stages, rebuild: { "rb-a": { status: "clean", fix_cycle_count: 0, last_exit_ok: true, cannot_verify: false } } },
    });
    expect(within(row("Rebuild A")).getByText("Passed")).toBeTruthy();
  });

  it("marks the placement failed when the run failed there", () => {
    renderOverview({
      state: {
        stages,
        rebuild: { "rb-a": { status: "failed", fix_cycle_count: 3, last_exit_ok: false, cannot_verify: false } },
        run_failure: { stage: "rb-a" },
      },
    });
    const rb = row("Rebuild A");
    expect(within(rb).getByText("Failed")).toBeTruthy();
    expect(rb.className).toContain("ui-notice-danger");
  });

  it("shows no row for a placement the run never entered", () => {
    renderOverview({ state: { stages } });
    expect(screen.queryByText("Rebuild A")).toBeNull();
  });
});

describe("SessionOverview actions", () => {
  const stages = { "stage-a": stage("approved"), "stage-b": stage("not_started") };

  it("offers Continue on the boundary row of a stopped run", () => {
    renderOverview({ state: { stages }, boundaryKey: "stage-b" });
    fireEvent.click(within(row("Stage B")).getByText("Resume this run"));
    expect(handleRestart).toHaveBeenCalledWith("stage-b");
  });

  it("disables Continue while an action is in flight", () => {
    renderOverview({ state: { stages }, boundaryKey: "stage-b", restarting: true });
    expect(within(row("Stage B")).getByText("Working…").hasAttribute("disabled")).toBe(true);
  });

  it("hides Continue while the run is confirmed active", () => {
    renderOverview({ state: { stages }, boundaryKey: "stage-b", runActivity: activity({ runActive: true }) });
    expect(screen.queryByText("Resume this run")).toBeNull();
  });

  it("offers re-verify, targeted fix and reset on a finished run that is not merge-ready", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    renderOverview({
      state: { stages: { ...stages, [EXIT]: stage("approved") } },
      finishedWithVerdict: true,
      runActivity: activity({ mergeReady: false, status: "failed" }),
    });
    const exit = row("Metrics & Exit");
    expect(within(exit).getByText(/not ready to merge/)).toBeTruthy();

    await act(async () => fireEvent.click(within(exit).getByText("Re-verify Metrics & Exit")));
    expect(runRecoveryAction).toHaveBeenLastCalledWith({
      body: { action: "rewind-to-stage", stageKey: EXIT },
      failureMessage: "Could not re-verify this session.",
    });
    await act(async () => fireEvent.click(within(exit).getByText("Fix these findings")));
    expect(runRecoveryAction).toHaveBeenLastCalledWith({
      body: { action: "targeted-fix" },
      failureMessage: "Could not start a targeted fix for this session.",
    });
    await act(async () => fireEvent.click(within(exit).getByText("Reset E2E / Recompute Metrics")));
    expect(runRecoveryAction).toHaveBeenLastCalledWith({
      body: { action: "reset-e2e" },
      failureMessage: "Could not reset E2E for this session.",
    });
    expect(confirm).toHaveBeenCalledTimes(3);
  });

  it("does nothing when an exit action is not confirmed", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(false);
    renderOverview({
      state: { stages: { ...stages, [EXIT]: stage("approved") } },
      finishedWithVerdict: true,
      runActivity: activity({ mergeReady: false }),
    });
    const exit = row("Metrics & Exit");
    for (const label of ["Re-verify Metrics & Exit", "Fix these findings", "Reset E2E / Recompute Metrics"]) {
      await act(async () => fireEvent.click(within(exit).getByText(label)));
    }
    expect(runRecoveryAction).not.toHaveBeenCalled();
  });

  it("offers only the reset on a merge-ready finished run", () => {
    renderOverview({
      state: { stages: { [EXIT]: stage("approved") } },
      finishedWithVerdict: true,
      runActivity: activity({ mergeReady: true, status: "completed" }),
    });
    expect(screen.queryByText("Fix these findings")).toBeNull();
    expect(screen.getByText("Reset E2E / Recompute Metrics")).toBeTruthy();
  });

  it("flags an e2e run that stalled with nothing processing it, and resumes on confirm", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    renderOverview({
      state: {
        stages: { [REMEDIATION]: stage("approved"), [COMPLIANCE]: stage("not_started") },
        e2e: { status: "running" },
      },
      runActivity: activity({ runActive: false }),
    });
    const banner = screen.getByText(/stalled during automated testing/).closest("[role=status]") as HTMLElement;
    await act(async () => fireEvent.click(within(banner).getByText("Resume this run")));
    expect(runRecoveryAction).not.toHaveBeenCalled();
    await act(async () => fireEvent.click(within(banner).getByText("Resume this run")));
    await waitFor(() => expect(runRecoveryAction).toHaveBeenCalledWith());
    expect(confirm).toHaveBeenCalledTimes(2);
  });

  it("does not flag e2e as stuck while the run is active", () => {
    renderOverview({
      state: { stages: { [REMEDIATION]: stage("approved") }, e2e: { status: "running" } },
      runActivity: activity({ runActive: true }),
    });
    expect(screen.queryByText(/stalled during automated testing/)).toBeNull();
  });
});
