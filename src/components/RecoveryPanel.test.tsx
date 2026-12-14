import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, renderHook, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { RecoveryPanel, ensureSandboxProvisioned, useRecovery } from "./RecoveryPanel";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import type { RunActivityInfo } from "@/lib/run-activity-context";
import type { StageSummary } from "@/lib/use-run-events";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";
import type { WorkflowState } from "@/lib/workflow-types";

const m = vi.hoisted(() => ({
  state: {} as unknown,
  agent: {} as { state: unknown },
  runAgent: vi.fn(async () => {}),
  activity: null as unknown,
  summary: new Map<string, unknown>(),
  summaryArgs: vi.fn(),
}));
vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnStateChanged: "state", OnRunStatusChanged: "status" },
  useAgent: () => {
    m.agent.state = m.state;
    return { agent: m.agent };
  },
  useCopilotKit: () => ({ copilotkit: { runAgent: m.runAgent } }),
}));
vi.mock("@/lib/run-activity-context", () => ({ useRunActivity: () => [m.activity, vi.fn()] }));
vi.mock("@/lib/use-run-events", () => ({
  useSessionSummary: (threadId: string, runActive: unknown) => {
    m.summaryArgs(threadId, runActive);
    return m.summary;
  },
}));

const stage = (key: string, label: string) => ({ key, label, description: "", gate: null });
const DESCRIPTOR: PipelineDescriptor = {
  tabs: [
    {
      id: "tab-1",
      view: "generic",
      label: "Work",
      enable_after: [],
      focus_on: [],
      stages: [stage("stage-a", "Stage A"), stage("stage-b", "Stage B"), stage("stage-c", "Stage C"), stage("stage-d", "Stage D")],
    },
  ],
  order: ["stage-a", "stage-b", "stage-c", "stage-d"],
  modes: [],
  mode_picker: [],
  rebuild_placements: [{ after_stage_key: "stage-b", rebuild_key: "rebuild-b", next_stage_key: "stage-c", label: "Red Gate" }],
  failure_stage_map: { "rebuild-b": "stage-b", e2e: "stage-d" },
  retry_in_place_failures: ["rebuild-b"],
  legacy_labels: { "old-exit": "Exit (old)" },
  wrapper_checks: [],
};

type Status = "not_started" | "drafting" | "ready_for_review" | "approved";
const stages = (statuses: Record<string, Status>) =>
  Object.fromEntries(Object.entries(statuses).map(([k, status]) => [k, { status }])) as WorkflowState["stages"];

const activity = (over: Partial<RunActivityInfo>): RunActivityInfo => ({
  runActive: false,
  interrupted: false,
  awaitingGate: null,
  currentStage: null,
  status: "in_progress",
  finishedWithVerdict: false,
  containerAlive: false,
  failureStage: null,
  failureType: null,
  failureMessage: null,
  mergeReady: null,
  reviewId: null,
  failureGate: null,
  workspaceNotice: null,
  ...over,
});

const summary = (costs: Record<string, number>) =>
  new Map(Object.entries(costs).map(([key, cost]) => [key, { key, first: 0, last: 0, cost, costKnown: true } satisfies StageSummary]));

const wrapper = ({ children }: { children: ReactNode }) => (
  <WorkflowThreadProvider threadId="t-1">
    <PipelineProvider descriptor={DESCRIPTOR}>{children}</PipelineProvider>
  </WorkflowThreadProvider>
);

function Harness() {
  return <RecoveryPanel recovery={useRecovery("acme", "notes", "main")} />;
}
const show = () => render(<Harness />, { wrapper });
const button = (name: string | RegExp) => screen.getByRole("button", { name }) as HTMLButtonElement;

const ok = (body: unknown = {}) => ({ ok: true, json: async () => body }) as Response;
const PROVISION = [
  "/api/sessions/provision",
  {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sessionId: "t-1", owner: "acme", repo: "notes", branch: "main", resume: true, confirmReopen: true }),
  },
];
const rewindCall = (stageKey: string) => [
  "/api/sessions/actions",
  {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sessionId: "t-1", action: "rewind-to-stage", stageKey }),
  },
];

let fetchMock: ReturnType<typeof vi.fn>;
let confirmSpy: ReturnType<typeof vi.spyOn>;
let alertSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  m.state = {};
  m.activity = null;
  m.summary = new Map();
  m.runAgent.mockClear();
  m.summaryArgs.mockClear();
  fetchMock = vi.fn(async () => ok());
  vi.stubGlobal("fetch", fetchMock);
  confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
  alertSpy = vi.spyOn(window, "alert").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("RecoveryPanel: a stage that failed its checks", () => {
  beforeEach(() => {
    m.state = {
      stages: stages({ "stage-d": "not_started", "stage-a": "approved", "stage-c": "ready_for_review", "stage-b": "approved" }),
      run_failure: { stage: "stage-c", type: "verification_cap_exceeded", feedback: "Tests failed" },
    };
    m.summary = summary({ "stage-a": 0.1, "stage-b": 0.2, "rebuild-b": 0.05, "stage-c": 1.5, "stage-d": 0.25 });
  });

  it("explains the failure and what a redo resets, with its cost so far", () => {
    show();
    const panel = screen.getByRole("status");
    expect(panel.querySelector("p")?.textContent).toBe("Stage C hit a problem: Tests failed");
    expect(screen.getByText("Show technical details").nextElementSibling?.textContent).toBe("verification_cap_exceeded — Tests failed");
    expect(
      screen.getByText(
        "This resets Stage C and everything after it — Stage C, Stage D — and redoes them from scratch " +
          "(≈$1.75 so far across those stages this run, based on the most recent attempt at each). Files already written are not reverted.",
      ),
    ).toBeTruthy();
    expect(button("Redo Stage C").disabled).toBe(false);
  });

  it("offers every other approved stage as a redo point, with what each resets", () => {
    show();
    expect(screen.getByText("Redo a different stage instead")).toBeTruthy();
    expect(screen.getByText("Stage A — resets 4 stages (≈$2.10 so far)")).toBeTruthy();
    expect(screen.getByText("Stage B — resets 3 stages (≈$2.00 so far)")).toBeTruthy();
    expect(screen.queryByText(/^Stage C — resets/)).toBeNull();
  });

  it("rewinds the failed stage after confirmation, provisioning a sandbox first", async () => {
    show();
    await act(async () => fireEvent.click(button("Redo Stage C")));
    expect(confirmSpy.mock.calls[0][0]).toContain("This resets Stage C and everything after it");
    expect(fetchMock.mock.calls).toEqual([PROVISION, rewindCall("stage-c")]);
    expect(m.runAgent).toHaveBeenCalledWith({ agent: m.agent });
  });

  it("rewinds to an earlier approved stage from its row", async () => {
    show();
    const [stageA] = screen.getAllByRole("button", { name: "Redo from here" });
    await act(async () => fireEvent.click(stageA));
    expect(fetchMock.mock.calls[1]).toEqual(rewindCall("stage-a"));
  });

  it("does nothing when the confirmation is declined", async () => {
    confirmSpy.mockReturnValue(false);
    show();
    await act(async () => fireEvent.click(button("Redo Stage C")));
    expect(fetchMock).not.toHaveBeenCalled();
    expect(m.runAgent).not.toHaveBeenCalled();
  });

  it("shows the server's refusal and resumes nothing when the rewind is rejected", async () => {
    fetchMock.mockImplementation(async (url: string) =>
      url === "/api/sessions/actions" ? ({ ok: false, json: async () => ({ detail: "Session is not failed." }) } as Response) : ok(),
    );
    show();
    await act(async () => fireEvent.click(button("Redo Stage C")));
    expect(alertSpy).toHaveBeenCalledWith("Session is not failed.");
    expect(m.runAgent).not.toHaveBeenCalled();

    fetchMock.mockImplementation(async (url: string) =>
      url === "/api/sessions/actions" ? ({ ok: false, json: async () => Promise.reject(new Error("html")) } as unknown as Response) : ok(),
    );
    await act(async () => fireEvent.click(button("Redo Stage C")));
    expect(alertSpy).toHaveBeenLastCalledWith("Could not restart this session.");
  });

  it("disables both actions and says Working… while a restart is in flight", async () => {
    let finish: (r: Response) => void = () => {};
    fetchMock.mockImplementation(() => new Promise<Response>((r) => (finish = r)));
    show();
    await act(async () => fireEvent.click(button("Redo Stage C")));
    const working = screen.getAllByRole("button", { name: "Working…" }) as HTMLButtonElement[];
    expect(working).toHaveLength(3);
    expect(working.every((b) => b.disabled)).toBe(true);
    await act(async () => finish(ok()));
    await act(async () => finish(ok()));
    expect(button("Redo Stage C").disabled).toBe(false);
  });

  it("still runs the action when provisioning the sandbox fails", async () => {
    fetchMock.mockImplementation(async (url: string) => (url === "/api/sessions/provision" ? Promise.reject(new Error("down")) : ok()));
    show();
    await act(async () => fireEvent.click(button("Redo Stage C")));
    expect(fetchMock.mock.calls[1]).toEqual(rewindCall("stage-c"));
    expect(m.runAgent).toHaveBeenCalled();
  });
});

describe("RecoveryPanel: a check that can be retried in place", () => {
  it("names the rebuild gate and retries only its check", async () => {
    m.state = {
      stages: stages({ "stage-a": "approved", "stage-b": "approved", "stage-c": "not_started", "stage-d": "not_started" }),
      run_failure: { stage: "rebuild-b", failure_type: "gate_exhausted", feedback: "Build broke" },
    };
    show();
    expect(screen.getByRole("status").querySelector("p")?.textContent).toBe("Red Gate hit a problem: Build broke");
    expect(screen.getByText(/This only retries the failed check/)).toBeTruthy();
    // The boundary stage itself is offered for a full redo too.
    expect(screen.getAllByRole("button", { name: "Redo from here" })).toHaveLength(2);

    await act(async () => fireEvent.click(button("Retry this check")));
    expect(confirmSpy.mock.calls[0][0]).toContain("re-runs only the check that failed");
    expect(confirmSpy.mock.calls[0][0]).toContain("Stage B and every other approved stage are reused");
    expect(fetchMock.mock.calls).toEqual([PROVISION]);
    expect(m.runAgent).toHaveBeenCalledTimes(1);
  });

  it("does a full rewind when the boundary stage is redone explicitly", async () => {
    m.state = {
      stages: stages({ "stage-a": "approved", "stage-b": "approved" }),
      run_failure: { stage: "rebuild-b", feedback: "Build broke" },
    };
    show();
    const [, stageB] = screen.getAllByRole("button", { name: "Redo from here" });
    await act(async () => fireEvent.click(stageB));
    expect(confirmSpy.mock.calls[0][0]).toContain("This resets Stage B");
    expect(fetchMock.mock.calls[1]).toEqual(rewindCall("stage-b"));
  });

  it("explains a no-sandbox failure as infrastructure and retries without a reset", async () => {
    m.state = {
      stages: stages({ "stage-a": "approved", "stage-b": "approved", "stage-c": "drafting" }),
      run_failure: { stage: "stage-c", type: "cannot_verify" },
    };
    show();
    expect(screen.getByRole("status").querySelector("p")?.textContent).toBe(
      "Stage C's last check couldn't run because no sandbox was available — this is an infrastructure hiccup, not a problem with your code.",
    );
    confirmSpy.mockReturnValue(false);
    await act(async () => fireEvent.click(button("Retry this check")));
    expect(confirmSpy.mock.calls[0][0]).toContain("no sandbox was available to run the check");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("RecoveryPanel: durable-only view and quiet cases", () => {
  it("falls back to the session row's failure when there is no live state", () => {
    m.activity = activity({ status: "failed", failureStage: "e2e", failureMessage: "boom", runActive: false });
    show();
    expect(m.summaryArgs).toHaveBeenCalledWith("t-1", false);
    expect(screen.getByRole("status").querySelector("p")?.textContent).toBe("Stage D hit a problem: boom");
    expect(screen.getByText("Show technical details").nextElementSibling?.textContent).toBe("boom");
    expect(
      screen.getByText("This resets Stage D and everything after it and redoes them from scratch. Files already written are not reverted."),
    ).toBeTruthy();
    expect(screen.queryByText("Redo a different stage instead")).toBeNull();
  });

  it("says only that the stage hit a problem when there is no detail", () => {
    m.state = { stages: stages({ "stage-a": "drafting" }), run_failure: { stage: "stage-a" } };
    show();
    expect(screen.getByRole("status").querySelector("p")?.textContent).toBe("Stage A hit a problem.");
    expect(screen.queryByText("Show technical details")).toBeNull();
  });

  it.each([
    ["nothing failed", {}, null],
    ["a finished run with a verdict", {}, activity({ status: "failed", finishedWithVerdict: true, failureStage: "old-exit" })],
    ["an unmapped failure stage", {}, activity({ status: "failed", failureStage: "provisioning" })],
    ["a live run with no failure", { stages: stages({ "stage-a": "approved" }) }, activity({ status: "failed", failureStage: "stage-a" })],
  ])("renders nothing for %s", (_why, state, row) => {
    m.state = state;
    m.activity = row;
    const { container } = show();
    expect(container.textContent).toBe("");
  });
});

describe("useRecovery without a failure", () => {
  const hook = () => renderHook(() => useRecovery("acme", "notes", "main"), { wrapper }).result;

  it("orders live stages by run order and finds the frontier after the last approved stage", () => {
    m.state = { stages: stages({ "stage-c": "not_started", "stage-b": "approved", "stage-a": "approved" }) };
    const result = hook();
    expect(result.current.stages.map(([k]) => k)).toEqual(["stage-a", "stage-b", "stage-c"]);
    expect(result.current.boundaryKey).toBe("stage-c");
    expect(result.current.boundaryLabel).toBe("Stage C");
    expect(result.current.isFailedBoundary).toBe(false);
    expect(result.current.otherApprovedStages).toEqual([]);
  });

  it("puts the frontier on a touched but unapproved stage, the first stage when untouched, none when all done", () => {
    m.state = { stages: stages({ "stage-a": "approved", "stage-b": "drafting", "stage-c": "not_started" }) };
    expect(hook().current.firstNonApprovedKey).toBe("stage-b");
    m.state = { stages: stages({ "stage-a": "not_started", "stage-b": "not_started" }) };
    expect(hook().current.firstNonApprovedKey).toBe("stage-a");
    m.state = { stages: stages({ "stage-a": "approved", "stage-b": "approved", "stage-c": "approved", "stage-d": "approved" }) };
    const done = hook();
    expect(done.current.firstNonApprovedKey).toBeNull();
    expect(done.current.boundaryLabel).toBe("This stage");
  });

  it("uses the durable current stage when there is no live state", () => {
    m.activity = activity({ currentStage: "old-exit", runActive: true });
    const result = hook();
    expect(result.current.boundaryKey).toBe("old-exit");
    expect(result.current.boundaryLabel).toBe("Exit (old)");
    expect(result.current.boundaryIdx).toBe(4);
    expect(m.summaryArgs).toHaveBeenCalledWith("t-1", true);
  });

  it("continues at a stage after a plain confirmation, with no rewind", async () => {
    m.state = { stages: stages({ "stage-a": "approved", "stage-b": "not_started" }) };
    const result = hook();
    await act(() => result.current.handleRestart("stage-b"));
    expect(confirmSpy).toHaveBeenCalledWith("Continue this workflow at Stage B?");
    expect(fetchMock.mock.calls).toEqual([PROVISION]);
    expect(m.runAgent).toHaveBeenCalledTimes(1);

    confirmSpy.mockReturnValue(false);
    await act(() => result.current.handleRestart("unknown-key"));
    expect(confirmSpy).toHaveBeenLastCalledWith("Continue this workflow at unknown-key?");
    expect(m.runAgent).toHaveBeenCalledTimes(1);
  });

  it("totals what a rewind resets, including the rebuild placement after a stage", () => {
    m.state = { stages: stages({ "stage-a": "approved", "stage-b": "approved", "stage-c": "drafting" }) };
    m.summary = summary({ "stage-b": 1, "rebuild-b": 0.5, "stage-c": 2 });
    expect(hook().current.stagesResetByRewind("stage-b")).toEqual({ labels: ["Stage B", "Stage C"], approxCost: 3.5 });
  });
});

describe("ensureSandboxProvisioned", () => {
  it("asks to provision and reopen the session's sandbox, swallowing failures", async () => {
    await ensureSandboxProvisioned("t-1", "acme", "notes", "main");
    expect(fetchMock.mock.calls).toEqual([PROVISION]);
    fetchMock.mockImplementation(async () => Promise.reject(new Error("down")));
    await expect(ensureSandboxProvisioned("t-1", "acme", "notes", "main")).resolves.toBeUndefined();
  });
});
