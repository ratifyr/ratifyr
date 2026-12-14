import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { BuildView, RebuildConnector } from "./BuildView";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";
import type { RunActivityInfo } from "@/lib/run-activity-context";
import type { StageState, WorkflowState } from "@/lib/workflow-types";

const h = vi.hoisted(() => ({
  state: {} as Record<string, unknown>,
  runActivity: null as Partial<RunActivityInfo> | null,
  phases: new Map<string, string>(),
}));

vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnStateChanged: "OnStateChanged", OnRunStatusChanged: "OnRunStatusChanged" },
  useAgent: () => ({ agent: { state: h.state, isRunning: false } }),
}));
vi.mock("@/lib/run-activity-context", () => ({ useRunActivity: () => [h.runActivity, vi.fn()] }));
vi.mock("@/lib/use-run-events", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/use-run-events")>()),
  useRunningPhases: () => h.phases,
}));

const stage = (key: string, label: string, description: string) => ({ key, label, description, gate: null });

const DESCRIPTOR: PipelineDescriptor = {
  tabs: [
    { id: "t0", view: "generic", label: "Before", enable_after: [], focus_on: [], stages: [stage("stage-0", "Plan", "")] },
    {
      id: "t1",
      view: "build",
      label: "Build",
      enable_after: [],
      focus_on: [],
      stages: [stage("stage-a", "Tests first", "Writes failing tests."), stage("stage-b", "Code to green", "Makes them pass.")],
    },
    { id: "t2", view: "generic", label: "After", enable_after: [], focus_on: [], stages: [stage("stage-c", "Hardening", "")] },
  ],
  order: ["stage-0", "stage-a", "stage-b", "stage-c"],
  modes: [],
  mode_picker: [],
  rebuild_placements: [
    { after_stage_key: "stage-a", rebuild_key: "r_ac_to_tests", next_stage_key: "stage-b", label: "Red gate" },
    { after_stage_key: "stage-b", rebuild_key: "r_after_b", next_stage_key: "stage-c", label: "Rebuild" },
  ],
  failure_stage_map: {},
  retry_in_place_failures: [],
  legacy_labels: {},
  wrapper_checks: [],
};

function stageState(over: Partial<StageState> = {}): StageState {
  return {
    status: "drafting",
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
    ...over,
  };
}

function renderBuild(state: WorkflowState = {}) {
  h.state = state as Record<string, unknown>;
  return render(
    <WorkflowThreadProvider threadId="t-1">
      <PipelineProvider descriptor={DESCRIPTOR}>
        <BuildView title="Build" stageKeys={["stage-a", "stage-b"]} />
      </PipelineProvider>
    </WorkflowThreadProvider>,
  );
}

function card(label: string) {
  return screen.getByRole("heading", { name: label }).closest("section")!;
}

beforeEach(() => {
  h.runActivity = null;
  h.phases = new Map();
});

describe("BuildView", () => {
  it("renders one card per stage with the descriptor's label and blurb, not started", () => {
    renderBuild();
    expect(screen.getByRole("heading", { level: 1, name: "Build" })).toBeTruthy();
    expect(card("Tests first").textContent).toContain("Writes failing tests.");
    expect(card("Tests first").textContent).toContain("Not started");
    expect(card("Code to green").textContent).toContain("Makes them pass.");
    // No rebuild has been entered yet, so no connector rows.
    expect(screen.queryByText(/clean-build check/)).toBeNull();
  });

  it("shows the stage's status in this tab's words and its counters", () => {
    renderBuild({
      stages: {
        "stage-a": stageState({
          status: "ready_for_review",
          cycle_count: 1,
          verify_cycle_count: 2,
          max_verify_cycles: 5,
          infra_retry_count: 1,
          audit_findings: ["f1", "f2", "f3"],
        }),
        "stage-b": stageState({ status: "paused_for_quota" as StageState["status"] }),
      },
    });
    const a = card("Tests first");
    expect(a.textContent).toContain("Auto-verifying");
    expect(a.textContent).toContain("clarification cycles: 1");
    expect(a.textContent).toContain("verify retries: 2 of 5");
    expect(a.textContent).toContain("infra retries: 1");
    expect(a.textContent).toContain("audit findings: 3");
    const b = card("Code to green");
    expect(b.textContent).toContain("paused_for_quota");
    expect(b.textContent).toContain("verify retries: 0");
    expect(b.textContent).not.toContain(" of ");
    expect(b.textContent).not.toContain("infra retries");
  });

  it("shows a failed verification with the automatic-retry note", () => {
    renderBuild({
      stages: { "stage-a": stageState({ last_verification: { passed: false, feedback: "2 tests still pass", report: null } }) },
    });
    const notice = screen.getByRole("status");
    expect(notice.textContent).toContain("Last verification failed: 2 tests still pass");
    expect(notice.textContent).toContain("The pipeline retries this automatically");
  });

  it("points at recovery when the run ended at this stage without a sandbox", () => {
    renderBuild({
      stages: {
        "stage-a": stageState({ last_verification: { passed: false, cannot_verify: true, feedback: "container gone", report: null } }),
      },
      run_failure: { stage: "stage-a", type: "cannot_verify" },
    });
    const notice = screen.getByRole("status");
    expect(notice.textContent).toContain("Last verification failed (no sandbox): container gone");
    expect(notice.textContent).toContain("This run ended here");
  });

  it("hides a stale failed verification once the stage is approved", () => {
    renderBuild({
      stages: { "stage-a": stageState({ status: "approved", last_verification: { passed: false, feedback: "old", report: null } }) },
    });
    expect(screen.queryByRole("status")).toBeNull();
    expect(card("Tests first").textContent).toContain("Approved");
  });

  it("shows the live phase from the event stream over the stored status", () => {
    h.phases = new Map([
      ["stage-a", "audit"],
      ["stage-b", "lint"],
    ]);
    renderBuild({ stages: { "stage-a": stageState({ status: "not_started" }) } });
    expect(card("Tests first").textContent).toContain("Auditing");
    expect(card("Tests first").textContent).not.toContain("Not started");
    expect(card("Code to green").textContent).toContain("Running");
  });

  it("ignores stale phases once the run is known to be inactive", () => {
    h.phases = new Map([["stage-a", "draft"]]);
    h.runActivity = { runActive: false, currentStage: null };
    renderBuild();
    expect(card("Tests first").textContent).not.toContain("Drafting");
    expect(card("Tests first").textContent).toContain("Not started");
  });

  it("reads stages the durable current stage has passed as completed", () => {
    h.runActivity = { runActive: false, currentStage: "stage-c" };
    renderBuild();
    expect(card("Tests first").textContent).toContain("Completed");
    expect(card("Tests first").textContent).not.toContain("waiting");
  });

  it("says detail is still syncing while a run is active past the stage", () => {
    h.runActivity = { runActive: true, currentStage: "stage-b" };
    renderBuild();
    expect(card("Tests first").textContent).toContain("Completed — waiting for full detail to sync…");
    expect(card("Code to green").textContent).toContain("Not started");
  });

  it("names the red-gate check while it runs between the two stages", () => {
    renderBuild({
      stages: { "stage-a": stageState({ status: "approved" }) },
      rebuild: { r_ac_to_tests: { status: "not_started", fix_cycle_count: 0, last_exit_ok: false, cannot_verify: false } },
    });
    expect(screen.getByText("Confirming the new tests actually fail before implementation starts…")).toBeTruthy();
  });

  it("reports the red-gate pass once the next stage has started", () => {
    renderBuild({
      stages: { "stage-a": stageState({ status: "approved" }), "stage-b": stageState({ status: "drafting" }) },
      rebuild: { r_ac_to_tests: { status: "clean", fix_cycle_count: 0, last_exit_ok: true, cannot_verify: false } },
    });
    expect(screen.getByText("Red-gate check passed — tests confirmed red before implementation began.")).toBeTruthy();
  });

  it("names a failed rebuild placement as where the run ended", () => {
    renderBuild({
      stages: { "stage-a": stageState({ status: "approved" }), "stage-b": stageState({ status: "approved" }) },
      rebuild: { r_after_b: { status: "failed", fix_cycle_count: 2, last_exit_ok: false, cannot_verify: false } },
      run_failure: { stage: "r_after_b", type: "verification_cap_exceeded" },
    });
    expect(screen.getByText("Rebuild check failed — see the recovery options at the top of this page.")).toBeTruthy();
  });

  it("shows the test inventory only on the tab holding the stage it inventories", () => {
    const inventory = { stage_key: "stage-a", counts: { new: 1, modified: 0, deleted: 0, unchanged: 2 }, stories: [] };
    const { unmount } = renderBuild({ test_inventory: inventory });
    expect(screen.getByText("1 new · 0 updated · 0 deleted · 2 unchanged")).toBeTruthy();
    unmount();
    renderBuild({ test_inventory: { ...inventory, stage_key: "stage-c" } });
    expect(screen.queryByText(/1 new · 0 updated/)).toBeNull();
  });
});

describe("RebuildConnector", () => {
  it("words a running clean-build check, and falls back to the status label at rest", () => {
    const { rerender } = render(<RebuildConnector running status="not_started" failedHere={false} isRedGate={false} />);
    expect(screen.getByText("Running a clean-build check before the next stage starts…")).toBeTruthy();
    rerender(<RebuildConnector running={false} status="fixing" failedHere={false} isRedGate={false} />);
    expect(screen.getByText("Fixing")).toBeTruthy();
    rerender(<RebuildConnector running={false} status="clean" failedHere={false} isRedGate={false} />);
    expect(screen.getByText("Passed")).toBeTruthy();
    rerender(<RebuildConnector running={false} status="failed" failedHere isRedGate />);
    expect(screen.getByText("Red-gate check failed — see the recovery options at the top of this page.")).toBeTruthy();
  });
});
