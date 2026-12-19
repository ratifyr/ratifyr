import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, useEffect, type ComponentProps } from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { StripTab } from "@/components/GateButton";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import type { ReviewState } from "@/lib/review-context";
import { RunActivityProvider } from "@/lib/run-activity-context";
import { SandboxStatusProvider, useSandboxStatus, type SandboxStatus } from "@/lib/sandbox-status-context";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";
import { AppShell } from "./AppShell";

const h = vi.hoisted(() => ({
  setState: vi.fn<(s: unknown) => void>(),
  runAgent: vi.fn<(arg: unknown) => Promise<void>>(),
  handleRestart: vi.fn<(k: string) => Promise<void>>(),
  submit: vi.fn<(actionId: string, text?: string, fields?: Record<string, string>) => Promise<boolean>>(),
  terminate: vi.fn<(id: string) => Promise<boolean>>(),
  router: { push: vi.fn<(u: string) => void>(), refresh: vi.fn<() => void>(), replace: vi.fn<(u: string, o: unknown) => void>() },
  agent: { state: {} as Record<string, unknown>, isRunning: false, setState: undefined as unknown as (s: unknown) => void },
  isReady: true,
  tabStrip: [] as unknown[],
  review: null as unknown,
  recovery: { boundaryKey: null as string | null, restarting: false, handleRestart: undefined as unknown as (k: string) => Promise<void> },
  runningStages: new Set<string>(),
  events: [] as unknown[],
}));
const { setState, runAgent, handleRestart, submit, terminate } = h;
const { push, refresh, replace } = h.router;

vi.mock("next/navigation", () => ({ usePathname: () => "/", useRouter: () => h.router }));
vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnStateChanged: "state", OnRunStatusChanged: "status" },
  useAgent: () => ({ agent: h.agent, isReady: h.isReady }),
  useCopilotKit: () => ({ copilotkit: { runAgent: (arg: unknown) => h.runAgent(arg) } }),
}));
vi.mock("@/lib/use-run-events", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/use-run-events")>()),
  useStructuralRunEvents: () => h.events,
  useRunningStages: () => h.runningStages,
}));
vi.mock("@/lib/review-context", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/review-context")>()),
  useReviewModel: () => h.review,
}));
vi.mock("@/components/GateButton", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/components/GateButton")>()),
  useTabStrip: () => h.tabStrip,
  GateView: ({ tabId }: { tabId: string }) => createElement("div", { "data-testid": "gate-view" }, tabId),
}));
vi.mock("@/components/RecoveryPanel", () => ({ useRecovery: () => h.recovery }));
vi.mock("@/lib/agent-client", () => ({ terminateSession: (id: string) => h.terminate(id) }));

// Each tab's own view is tested on its own; here they only show which props AppShell routes to them.
const { stub } = vi.hoisted(() => ({
  stub: (testId: string, text: (p: Record<string, unknown>) => string = () => "") =>
    (p: Record<string, unknown>) => createElement("div", { "data-testid": testId }, text(p)),
}));
vi.mock("@/components/TechStackView", () => ({ TechStackView: stub("view-tech") }));
vi.mock("@/components/RequirementsView", () => ({
  RequirementsView: stub("view-requirements", (p) => `${p.owner}/${p.repo}@${p.workBranch}`),
}));
vi.mock("@/components/SpecificationView", () => ({ SpecificationView: stub("view-spec") }));
vi.mock("@/components/PlanView", () => ({ PlanView: stub("view-plan") }));
vi.mock("@/components/BuildView", () => ({
  BuildView: stub("view-build", (p) => `${p.title}: ${(p.stageKeys as string[]).join(",")}`),
}));
vi.mock("@/components/QualityView", () => ({
  QualityView: stub("view-quality", (p) => (p.scrollRequest as { section: string } | null)?.section ?? "no-scroll"),
}));
vi.mock("@/components/ReportView", () => ({
  ReportView: stub("view-report", (p) => `${p.metricsExitStatus ?? "none"} ${(p.screenshotUrls as string[] | undefined)?.join(" ") ?? ""}`),
}));
vi.mock("@/components/SessionOverview", () => ({ SessionOverview: stub("view-overview") }));
vi.mock("@/components/LiveCostChip", () => ({ LiveCostChip: stub("live-cost") }));
vi.mock("@/components/MetricsBar", () => ({
  MetricsBar: (p: { trailing: unknown; onJumpToSection: (s: string) => void }) =>
    createElement("div", { "data-testid": "metrics-bar" }, p.trailing as never,
      createElement("button", { type: "button", onClick: () => p.onJumpToSection("coverage") }, "Jump to coverage")),
}));

const tab = (id: string, view: string, label: string, stages: string[], extra: { enable_after?: string[]; focus_on?: string[] } = {}) => ({
  id, view, label, enable_after: extra.enable_after ?? [], focus_on: extra.focus_on ?? [],
  stages: stages.map((key) => ({ key, label: `Stage ${key.slice(-1).toUpperCase()}`, description: "", gate: null })),
});

const DESCRIPTOR = {
  tabs: [
    tab("t-stack", "tech-stack", "Tech Stack", ["stage-a"]), // stage-literal-ok: test fixture
    tab("t-req", "requirements", "Requirements", ["stage-b"], { enable_after: ["stage-a"], focus_on: ["stage-a:approved"] }),
    tab("t-spec", "specification", "Specification", []), // stage-literal-ok: test fixture
    tab("t-plan", "plan", "Plan", []), // stage-literal-ok: test fixture
    tab("t-build", "build", "Build", ["stage-c", "stage-d"], { focus_on: ["stage-c:ready_for_review"] }),
    tab("t-quality", "quality", "Quality", []),
    tab("t-report", "report", "Report", ["stage-e"]),
    tab("t-overview", "overview", "Overview", []),
    tab("t-custom", "brand-new-view", "Custom", ["stage-f"]),
  ],
  order: ["stage-a", "stage-b", "stage-c", "stage-d", "stage-e", "stage-f"],
  modes: [], mode_picker: [], rebuild_placements: [], failure_stage_map: {}, retry_in_place_failures: [],
  legacy_labels: {}, wrapper_checks: [],
} satisfies PipelineDescriptor;

const THRESHOLDS = {
  ccn: [5, 10, 20, 30], coverage: [90, 80, 70, 60], dup: [3, 5, 10, 20], lhPerf: [90, 80, 70, 60], a11y: [90, 80, 70, 60],
} as const;

function strip(enabled: string[], over: Record<string, Partial<StripTab>> = {}): StripTab[] {
  return DESCRIPTOR.tabs.map((t) => ({
    tab_id: t.id, label: t.label, enabled: enabled.includes(t.id), tone: "none", gate: null, ...over[t.id],
  }));
}

const CLOSED_REVIEW = { open: false, id: null, stage: null, kind: null, requirements: null };

/** A minimal stand-in for the browser's EventSource, driven by the test. */
class FakeEventSource {
  static readonly CLOSED = 2;
  static readonly instances: FakeEventSource[] = [];
  readyState = 1;
  private listeners = new Map<string, Array<(ev: { data?: string }) => void>>();
  constructor(readonly url: string) {
    FakeEventSource.instances.push(this);
  }
  addEventListener(type: string, fn: (ev: { data?: string }) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {
    this.readyState = FakeEventSource.CLOSED;
  }
  emit(type: string, data?: string) {
    for (const fn of this.listeners.get(type) ?? []) fn({ data });
  }
}

const source = () => FakeEventSource.instances[FakeEventSource.instances.length - 1];
function emitRow(row: Record<string, unknown>) {
  act(() => source().emit("session", JSON.stringify({ current_stage: null, status: "in_progress", awaiting_gate: false, ...row })));
}

let setSandbox: (s: SandboxStatus) => void = () => {};
function SandboxControl() {
  const [status, set] = useSandboxStatus();
  useEffect(() => {
    setSandbox = set;
  }, [set]);
  return <span data-testid="sandbox">{status}</span>;
}

type ShellProps = Partial<ComponentProps<typeof AppShell>>;
function tree(props: ShellProps = {}) {
  return (
    <PipelineProvider descriptor={DESCRIPTOR}>
      <WorkflowThreadProvider threadId="thread-1">
        <SandboxStatusProvider>
          <RunActivityProvider>
            <SandboxControl />
            <AppShell owner="acme" repo="shop" workBranch="ratifyr/t-1" metricThresholds={THRESHOLDS} {...props} />
          </RunActivityProvider>
        </SandboxStatusProvider>
      </WorkflowThreadProvider>
    </PipelineProvider>
  );
}
const renderShell = (props: ShellProps = {}) => render(tree(props));

const tabButton = (label: string) => screen.getByRole("tab", { name: label });
const activePanel = () => screen.getAllByRole("tabpanel").find((p) => !p.hidden)!;

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  FakeEventSource.instances.length = 0;
  vi.stubGlobal("EventSource", FakeEventSource);
  fetchMock = vi.fn(async () => Response.json({}));
  vi.stubGlobal("fetch", fetchMock);
  for (const m of [setState, push, refresh, replace]) m.mockReset();
  runAgent.mockReset().mockResolvedValue(undefined);
  handleRestart.mockReset().mockResolvedValue(undefined);
  submit.mockReset().mockResolvedValue(true);
  terminate.mockReset().mockResolvedValue(true);
  h.agent = { state: {}, isRunning: false, setState };
  h.isReady = true;
  h.tabStrip = strip(["t-stack"]);
  h.review = { review: CLOSED_REVIEW, submitting: false, error: null, submit } satisfies ReviewState;
  h.recovery = { boundaryKey: null, restarting: false, handleRestart };
  h.runningStages = new Set();
  h.events = [];
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("AppShell tabs", () => {
  it("paints the server's tab strip and opens the first tab", () => {
    h.tabStrip = strip(["t-stack", "t-req"], { "t-req": { tone: "running" } });
    renderShell();
    expect(tabButton("Tech Stack").getAttribute("aria-selected")).toBe("true");
    expect(tabButton("Build").hasAttribute("disabled")).toBe(true);
    expect(tabButton("Requirements").querySelector("svg")).not.toBeNull(); // the running spinner
    expect(within(activePanel()).getByTestId("view-tech")).toBeTruthy();
  });

  it("switches views on a tab click, keeping every view mounted", () => {
    h.tabStrip = strip(["t-stack", "t-req", "t-custom"]);
    renderShell();
    fireEvent.click(tabButton("Requirements"));
    expect(tabButton("Requirements").getAttribute("aria-selected")).toBe("true");
    expect(within(activePanel()).getByTestId("view-requirements").textContent).toBe("acme/shop@ratifyr/t-1");
    expect(screen.getByTestId("view-tech")).toBeTruthy(); // hidden, not unmounted

    // A view key with no bespoke component falls back to the generic stage view.
    fireEvent.click(tabButton("Custom"));
    expect(within(activePanel()).getByTestId("view-build").textContent).toBe("Custom: stage-f");
  });

  it("opens a gate screen from the gate between two tabs", () => {
    h.tabStrip = strip(["t-stack", "t-req"], {
      "t-stack": { gate: { icon: { tone: "passed", badge: "", label: "Tech Stack gate" }, enabled: true } },
    });
    renderShell();
    expect(screen.queryByTestId("gate-view")).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Tech Stack gate" }));
    expect(screen.getByTestId("gate-view").textContent).toBe("t-stack");
    expect(screen.getByRole("tab", { name: "Tech Stack gate" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getAllByRole("tabpanel").filter((p) => !p.hidden)).toHaveLength(1);
  });

  it("hands the Report view its exit status and screenshot proxy URLs", () => {
    h.agent.state = { stages: { "stage-e": { status: "approved" } }, e2e: { screenshots: ["shots/home.png"] } };
    renderShell();
    expect(screen.getByTestId("view-report").textContent).toBe(
      "approved /api/github/raw?owner=acme&repo=shop&path=shots%2Fhome.png&ref=ratifyr%2Ft-1",
    );
  });

  it("falls back to a legacy exit stage for the Report view", () => {
    h.agent.state = { stages: { exit: { status: "ready_for_review" } } };
    renderShell();
    expect(screen.getByTestId("view-report").textContent).toBe("ready_for_review ");
  });
});

describe("AppShell metrics bar", () => {
  it("stays hidden before the build tab opens, with no failure and no spend", () => {
    renderShell();
    expect(screen.queryByTestId("metrics-bar")).toBeNull();
  });

  it("shows once there is live spend, with the live cost chip", () => {
    h.events = [{ seq: 1, token_usage: { cost: 0.1 } }];
    renderShell();
    expect(within(screen.getByTestId("metrics-bar")).getByTestId("live-cost")).toBeTruthy();
  });

  it("shows on a failed run", () => {
    h.agent.state = { run_failure: { stage: "stage-c" } };
    renderShell();
    expect(screen.getByTestId("metrics-bar")).toBeTruthy();
  });

  it("jumps to a Quality section from a metrics pill", () => {
    h.tabStrip = strip(["t-stack", "t-build", "t-quality"]);
    renderShell();
    fireEvent.click(screen.getByText("Jump to coverage"));
    expect(tabButton("Quality").getAttribute("aria-selected")).toBe("true");
    expect(within(activePanel()).getByTestId("view-quality").textContent).toBe("coverage");
  });
});

describe("AppShell durable session stream", () => {
  it("tails the session row and maps it to the sandbox status", () => {
    renderShell();
    expect(source().url).toBe("/api/sessions/thread-1/stream");
    // An in-flight provision is never overridden by the stream.
    emitRow({ container_alive: true });
    expect(screen.getByTestId("sandbox").textContent).toBe("provisioning");

    act(() => setSandbox("ready"));
    emitRow({ container_alive: false });
    expect(screen.getByTestId("sandbox").textContent).toBe("paused");
    emitRow({ container_alive: true });
    expect(screen.getByTestId("sandbox").textContent).toBe("ready");
    emitRow({ container_alive: false, status: "completed" });
    expect(screen.getByTestId("sandbox").textContent).toBe("terminated");
  });

  it("keeps a failed provision's error until a container is alive again", () => {
    renderShell();
    act(() => setSandbox("error"));
    emitRow({ container_alive: false });
    expect(screen.getByTestId("sandbox").textContent).toBe("error");
    emitRow({ container_alive: true });
    expect(screen.getByTestId("sandbox").textContent).toBe("ready");
  });

  it("ignores a malformed row and marks a deleted session terminated", () => {
    renderShell();
    act(() => setSandbox("ready"));
    act(() => source().emit("session", "{not json"));
    expect(screen.getByTestId("sandbox").textContent).toBe("ready");
    act(() => source().emit("not_found"));
    expect(screen.getByTestId("sandbox").textContent).toBe("terminated");
    expect(source().readyState).toBe(FakeEventSource.CLOSED);
  });

  it("reopens on the agent's reconnect, and on focus after a close", () => {
    const { unmount } = renderShell();
    const first = source();
    act(() => first.emit("reconnect"));
    expect(first.readyState).toBe(FakeEventSource.CLOSED);
    expect(FakeEventSource.instances).toHaveLength(2);

    act(() => window.dispatchEvent(new Event("focus")));
    expect(FakeEventSource.instances).toHaveLength(2); // still open: nothing to do

    act(() => source().emit("done"));
    act(() => window.dispatchEvent(new Event("focus")));
    expect(FakeEventSource.instances).toHaveLength(3);

    unmount();
    expect(source().readyState).toBe(FakeEventSource.CLOSED);
  });

  it("reopens a closed stream as soon as a run starts", () => {
    const view = renderShell();
    act(() => source().emit("done"));
    h.agent = { ...h.agent, isRunning: true };
    view.rerender(tree());
    expect(FakeEventSource.instances).toHaveLength(2);
  });

  it("shows the reattach banner while live state has not arrived for a run past its first stage", () => {
    renderShell();
    emitRow({ current_stage: "stage-c", run_active: true });
    expect(screen.getByText(/Reconnecting to your session — currently at/).textContent).toContain("Stage C");
  });

  it("shows no reattach banner for an interrupted run", () => {
    renderShell();
    emitRow({ current_stage: "stage-c", interrupted: true });
    expect(screen.queryByText(/Reconnecting to your session/)).toBeNull();
  });

  it("lands on the durable current stage's tab once", () => {
    h.tabStrip = strip(["t-stack", "t-report"]);
    renderShell();
    emitRow({ current_stage: "stage-e" });
    expect(tabButton("Report").getAttribute("aria-selected")).toBe("true");
    fireEvent.click(tabButton("Tech Stack"));
    emitRow({ current_stage: "stage-c" });
    expect(tabButton("Tech Stack").getAttribute("aria-selected")).toBe("true");
  });
});

describe("AppShell run notice", () => {
  it("opens the gate that carries the failed check's recovery", () => {
    h.tabStrip = strip(["t-stack", "t-build"], {
      "t-build": { gate: { icon: { tone: "failed", badge: "!", label: "Build gate" }, enabled: true } },
    });
    renderShell();
    emitRow({
      status: "failed",
      current_stage: "stage-c",
      notice: { tone: "error", text: "Build checks failed.", action: { id: "open_gate", label: "Open Build gate", tab_id: "t-build" } },
    });
    fireEvent.click(screen.getByText("Open Build gate"));
    expect(screen.getByTestId("gate-view").textContent).toBe("t-build");
    expect(screen.queryByText("Build checks failed.")).toBeNull(); // hidden where its action leads
  });

  it("opens Overview", () => {
    h.tabStrip = strip(["t-stack", "t-overview"]);
    renderShell();
    emitRow({ status: "failed", notice: { tone: "warn", text: "The run stopped.", action: { id: "open_overview", label: "Open Overview" } } });
    fireEvent.click(screen.getByText("Open Overview"));
    expect(tabButton("Overview").getAttribute("aria-selected")).toBe("true");
    expect(screen.queryByText("The run stopped.")).toBeNull();
  });

  it("resumes at the recovery boundary, else the durable current stage", () => {
    renderShell();
    const notice = { tone: "warn", text: "Nothing is running this session.", action: { id: "resume", label: "Resume" } };
    emitRow({ current_stage: "stage-c", interrupted: true, notice });
    fireEvent.click(screen.getByText("Resume"));
    expect(handleRestart).toHaveBeenLastCalledWith("stage-c");
  });

  it("prefers the recovery boundary and shows progress while restarting", () => {
    h.recovery = { boundaryKey: "stage-b", restarting: true, handleRestart };
    renderShell();
    emitRow({ current_stage: "stage-c", notice: { tone: "warn", text: "Stopped.", action: { id: "resume", label: "Resume" } } });
    expect(screen.getByText("Working…").hasAttribute("disabled")).toBe(true);
  });

  it("disables a resume with nowhere to resume", () => {
    renderShell();
    emitRow({ notice: { tone: "warn", text: "Stopped.", action: { id: "resume", label: "Resume" } } });
    expect(screen.getByText("Resume").hasAttribute("disabled")).toBe(true);
  });

  it("hides a resume notice while the session waits for its first requirements", () => {
    h.agent.state = { stages: { "stage-a": { status: "approved" }, "stage-b": { status: "not_started" } } };
    renderShell();
    emitRow({ current_stage: "stage-a", notice: { tone: "warn", text: "Stopped.", action: { id: "resume", label: "Resume" } } });
    expect(screen.queryByText("Stopped.")).toBeNull();
  });
});

describe("AppShell run start and hydration", () => {
  it("kicks off a brand-new session once the sandbox is ready", () => {
    renderShell();
    act(() => setSandbox("ready"));
    expect(runAgent).not.toHaveBeenCalled(); // waits for the durable row
    emitRow({ container_alive: true, current_stage: null });
    expect(runAgent).toHaveBeenCalledTimes(1);
    expect(runAgent).toHaveBeenCalledWith({ agent: h.agent });
    emitRow({ container_alive: true, current_stage: null, run_active: true });
    expect(runAgent).toHaveBeenCalledTimes(1);
  });

  it("never auto-runs a session that has already started", () => {
    renderShell();
    act(() => setSandbox("ready"));
    emitRow({ container_alive: true, current_stage: "stage-b" });
    expect(runAgent).not.toHaveBeenCalled();
  });

  it("strips ?resume=1 instead of running", () => {
    renderShell({ resume: true });
    act(() => setSandbox("ready"));
    expect(replace).toHaveBeenCalledWith(window.location.pathname, { scroll: false });
    expect(runAgent).not.toHaveBeenCalled();
  });

  it("refreshes server props once when a new session's branch appears", () => {
    renderShell({ workBranch: "" });
    expect(refresh).not.toHaveBeenCalled();
    act(() => setSandbox("ready"));
    act(() => setSandbox("paused"));
    act(() => setSandbox("ready"));
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("hydrates an idle session from the checkpoint", async () => {
    fetchMock.mockResolvedValue(Response.json({ stages: { "stage-a": { status: "approved" } }, notice: null }));
    renderShell();
    await waitFor(() => expect(setState).toHaveBeenCalledWith({ stages: { "stage-a": { status: "approved" } } }));
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/thread-1/checkpoint-state");
    expect(screen.queryByTestId("checkpoint-notice")).toBeNull();
  });

  it("shows the server's notice for a session whose checkpoint was not kept", async () => {
    fetchMock.mockResolvedValue(Response.json({ notice: { tone: "info", text: "Its run details weren't kept." } }));
    renderShell();
    const notice = await screen.findByTestId("checkpoint-notice");
    expect(notice.textContent).toBe("Its run details weren't kept.");
    expect(notice.className).toContain("ui-notice-info");
    expect(setState).not.toHaveBeenCalled();
  });

  it("does not hydrate before the agent is ready, or from an empty or failed read", async () => {
    h.isReady = false;
    const view = renderShell();
    expect(fetchMock).not.toHaveBeenCalled();
    view.unmount();

    h.isReady = true;
    renderShell();
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(setState).not.toHaveBeenCalled();
  });

  it("keeps live state that arrived while the checkpoint read was in flight", async () => {
    h.agent.state = { stages: { "stage-c": { status: "drafting" } } };
    fetchMock.mockResolvedValue(Response.json({ stages: { "stage-a": { status: "approved" } } }));
    renderShell();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await act(async () => {});
    expect(setState).not.toHaveBeenCalled();
  });

  it("survives a failed checkpoint read", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    renderShell();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(setState).not.toHaveBeenCalled();
  });

  it("pulls the draft under review from the checkpoint once per review", async () => {
    h.review = { review: { ...CLOSED_REVIEW, open: true, id: "rev-1", stage: "stage-b", kind: "approval", card: false }, submitting: false, error: null, submit };
    fetchMock.mockImplementation(async () => Response.json({ stages: { "stage-b": { status: "ready_for_review" } } }));
    renderShell();
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2)); // idle hydration + the review's own read
    await waitFor(() => expect(setState).toHaveBeenCalledTimes(2));
  });
});

describe("AppShell focus follows the pipeline", () => {
  it("lands on the next thing to do when the session first loads", () => {
    h.tabStrip = strip(["t-stack", "t-req"]);
    h.agent.state = { stages: { "stage-a": { status: "approved" }, "stage-b": { status: "not_started" } } };
    renderShell();
    expect(tabButton("Requirements").getAttribute("aria-selected")).toBe("true");
  });

  it("jumps to a stage's tab on a fresh transition only", () => {
    h.tabStrip = strip(["t-stack", "t-build"]);
    h.agent.state = { stages: { "stage-c": { status: "drafting" } } };
    const view = renderShell();
    expect(tabButton("Tech Stack").getAttribute("aria-selected")).toBe("true");
    h.agent = { ...h.agent, state: { stages: { "stage-c": { status: "ready_for_review" } } } };
    view.rerender(tree());
    expect(tabButton("Build").getAttribute("aria-selected")).toBe("true");
  });

  it("follows a stage that starts running, once its tab is open", () => {
    const view = renderShell();
    h.runningStages = new Set(["stage-c"]);
    view.rerender(tree());
    expect(tabButton("Tech Stack").getAttribute("aria-selected")).toBe("true"); // Build not open yet
    h.tabStrip = strip(["t-stack", "t-build"]);
    view.rerender(tree());
    expect(tabButton("Build").getAttribute("aria-selected")).toBe("true");
  });
});

describe("AppShell session chrome", () => {
  it("shows the drafting stage while a run works, and nothing while a review is open", () => {
    h.agent = { ...h.agent, isRunning: true, state: { stages: { "stage-c": { status: "drafting" } } } };
    const view = renderShell();
    expect(screen.getByText("Stage C running…")).toBeTruthy();

    h.agent = { ...h.agent, state: {} };
    view.rerender(tree());
    expect(screen.getByText("working…")).toBeTruthy();

    h.review = { review: { ...CLOSED_REVIEW, open: true, id: "r", stage: "stage-c", kind: "approval" }, submitting: false, error: null, submit };
    view.rerender(tree());
    expect(screen.queryByText("working…")).toBeNull();
  });

  it("links the work branch on GitHub once it has been pushed", () => {
    h.agent.state = { last_push: { ok: true } };
    const view = renderShell({ workBranch: "ratifyr/t 1" });
    expect(screen.getByTitle("Open ratifyr/t 1 on GitHub").getAttribute("href")).toBe("https://github.com/acme/shop/tree/ratifyr/t%201");
    h.agent = { ...h.agent, state: {} };
    view.rerender(tree({ workBranch: "ratifyr/t 1" }));
    expect(screen.queryByTitle("Open ratifyr/t 1 on GitHub")).toBeNull();
  });

  it("stops the container after confirmation and returns to /select", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    renderShell();
    act(() => setSandbox("ready"));
    await act(async () => fireEvent.click(screen.getByTitle("Click to stop this session's dev-tool container")));
    expect(terminate).toHaveBeenCalledWith("thread-1");
    expect(push).toHaveBeenCalledWith("/select");
    expect(screen.getByTestId("sandbox").textContent).toBe("terminated");
  });

  it("keeps the container when the stop is declined or fails", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    renderShell();
    act(() => setSandbox("ready"));
    const stop = screen.getByTitle("Click to stop this session's dev-tool container");
    await act(async () => fireEvent.click(stop));
    expect(terminate).not.toHaveBeenCalled();

    confirm.mockReturnValue(true);
    terminate.mockResolvedValue(false);
    await act(async () => fireEvent.click(stop));
    expect(push).not.toHaveBeenCalled();
    expect(screen.getByTestId("sandbox").textContent).toBe("ready");
  });
});

describe("AppShell review card", () => {
  const ACTIONS = [
    { id: "approve", label: "Approve", style: "primary", needs_text: false, hint: "Starts the next stage.", enabled: true },
    { id: "reject", label: "Request changes", style: "danger", needs_text: true, hint: "Say what to change first.", enabled: true },
    { id: "skip", label: "Skip", style: "secondary", needs_text: false, hint: "Hidden while disabled.", enabled: false },
  ] as const;

  function openReview(over: Record<string, unknown> = {}, state: Partial<ReviewState> = {}) {
    h.review = {
      review: {
        ...CLOSED_REVIEW, open: true, id: "rev-9", stage: "stage-b", kind: "approval", card: true, tone: "review",
        title: "Review the requirements", body: [{ text: "Check ", bold: false }, { text: "every AC", bold: true }],
        actions: [...ACTIONS], input: { placeholder: "What should change?" }, ...over,
      },
      submitting: false, error: null, submit, ...state,
    };
  }

  it("paints the server's card and posts the chosen action", async () => {
    openReview({ details: "3 stories, 11 ACs", note: "The workspace reconnects on continue." });
    renderShell();
    expect(screen.getByText("Review the requirements")).toBeTruthy();
    expect(screen.getByText("every AC").tagName).toBe("STRONG");
    expect(screen.getByText("3 stories, 11 ACs")).toBeTruthy();
    expect(screen.getByText("Starts the next stage.")).toBeTruthy();
    expect(screen.queryByText("Hidden while disabled.")).toBeNull();
    expect(screen.getByText("The workspace reconnects on continue.")).toBeTruthy();
    expect(screen.getByText("Skip").hasAttribute("disabled")).toBe(true);

    await act(async () => fireEvent.click(screen.getByText("Approve")));
    expect(submit).toHaveBeenLastCalledWith("approve", undefined);
  });

  it("needs feedback text before a text action can be sent", async () => {
    openReview();
    renderShell();
    const reject = screen.getByText("Request changes");
    expect(reject.hasAttribute("disabled")).toBe(true);
    expect(reject.getAttribute("title")).toBe("Say what to change first.");

    fireEvent.change(screen.getByPlaceholderText("What should change?"), { target: { value: "  Split AC-2  " } });
    expect(reject.hasAttribute("disabled")).toBe(false);
    expect(reject.getAttribute("title")).toBeNull();
    await act(async () => fireEvent.click(reject));
    expect(submit).toHaveBeenLastCalledWith("reject", "Split AC-2");
  });

  it("shows the server's refusal and locks the buttons while submitting", () => {
    openReview({ tone: "error", title: null, body: [{ text: "Escalated", bold: false }] }, { submitting: true, error: "Review moved on" });
    renderShell();
    expect(screen.getByText("Review moved on")).toBeTruthy();
    expect(screen.getByText("Escalated")).toBeTruthy();
    expect(screen.getByText("Approve").hasAttribute("disabled")).toBe(true);
  });

  it("paints the Specification review's policy conflicts", () => {
    openReview({
      policy_conflicts: {
        heading: "Policy conflicts",
        intro: "These stories conflict with org policy.",
        items: [{ key: "c1", title: "Public signup", details: [{ label: "Policy", text: "Invite only" }] }],
        notice: "An administrator must acknowledge these.",
      },
    });
    renderShell();
    expect(screen.getByText("Policy conflicts")).toBeTruthy();
    expect(screen.getByText("These stories conflict with org policy.")).toBeTruthy();
    expect(screen.getByText("Public signup")).toBeTruthy();
    expect(screen.getByText("Policy:").parentElement!.textContent).toBe("Policy: Invite only");
    expect(screen.getByText("An administrator must acknowledge these.")).toBeTruthy();
  });

  it("paints the Plan review's access rules", () => {
    openReview({
      access_rules: {
        heading: "Access rules",
        intro: "Who can reach each route.",
        columns: ["Route", "Who"],
        rows: [
          { key: "r1", tone: "warn", cells: ["/admin", "anyone"] },
          { key: "r2", tone: null, cells: ["/me", "signed in"] },
        ],
        notice: "A repository administrator must approve.",
        changes: ["/admin opened to anyone"],
        no_route: { label: "Stories with no route:", lines: ["US-4"] },
      },
    });
    renderShell();
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("columnheader").map((c) => c.textContent)).toEqual(["Route", "Who"]);
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(screen.getByText("A repository administrator must approve.")).toBeTruthy();
    expect(screen.getByText("/admin opened to anyone")).toBeTruthy();
    expect(screen.getByText("Stories with no route:")).toBeTruthy();
    expect(screen.getByText("US-4")).toBeTruthy();
  });

  it("renders no card when the stage's own tab shows the review", () => {
    openReview({ card: false });
    renderShell();
    expect(screen.queryByText("Review the requirements")).toBeNull();
  });
});
