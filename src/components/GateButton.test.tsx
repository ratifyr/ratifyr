import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, renderHook, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { GateButton, GateView, gateViewId, useGateFetch, useTabStrip, type StripTab } from "./GateButton";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";

const m = vi.hoisted(() => ({
  agent: { state: {} as unknown, isRunning: false },
  events: [] as unknown[],
  activity: null as unknown,
  recovery: { mappedFailureTarget: "stage-b" as string | null, restarting: false, handleRestart: vi.fn(async () => {}) },
}));
vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnStateChanged: "state", OnRunStatusChanged: "status" },
  useAgent: () => ({ agent: m.agent }),
}));
vi.mock("@/components/RecoveryPanel", () => ({ useRecovery: () => m.recovery }));
vi.mock("@/lib/use-run-events", () => ({ useStructuralRunEvents: () => m.events }));
vi.mock("@/lib/run-activity-context", () => ({ useRunActivity: () => [m.activity, vi.fn()] }));

const DESCRIPTOR = {
  tabs: [
    { id: "tab-1", view: "generic", label: "Draft", enable_after: [], focus_on: [], stages: [] },
    { id: "tab-2", view: "generic", label: "Build", enable_after: [], focus_on: [], stages: [] },
  ],
  order: [],
  modes: [],
  mode_picker: [],
  rebuild_placements: [],
  failure_stage_map: {},
  retry_in_place_failures: [],
  legacy_labels: {},
  wrapper_checks: [],
} satisfies PipelineDescriptor;

const wrapper = ({ children }: { children: ReactNode }) => (
  <WorkflowThreadProvider threadId="t 1">
    <PipelineProvider descriptor={DESCRIPTOR}>{children}</PipelineProvider>
  </WorkflowThreadProvider>
);

const cell = (text: string, over: object = {}) => ({ text, sub: null, badge: null, collapsible: false, tone: null, ...over });
const SCREEN = {
  title: "Build gate",
  subtitle: "Checks that ran after the build.",
  legend: [
    { text: "Rows in ", bold: false },
    { text: "red", bold: true },
    { text: " failed.", bold: false },
  ],
  columns: [
    { key: "check", label: "Check", style: "strong" },
    { key: "status", label: "Status", style: "nowrap" },
    { key: "detail", label: "Detail", style: "not-a-style" },
  ],
  sections: [
    {
      key: "sec-1",
      heading: "Attempt checks",
      facts: ["Lap 2 of 3", "12 checks"],
      feedback: "Fix the failing test.",
      attempts: {
        label: "Attempt",
        disabled: false,
        options: [
          { id: "a1", label: "Attempt 1", time: "2026-12-01T10:00:00Z", selected: false },
          { id: "a2", label: "Attempt 2", time: null, selected: true },
        ],
      },
      groups: [
        {
          heading: "Build",
          rows: [
            {
              key: "r1",
              cells: {
                check: cell("Compiles", { sub: "dotnet build", tone: "pass" }),
                status: cell("Failed", { badge: "new", tone: "fail" }),
                detail: cell("error CS1002\nline 2", { collapsible: true }),
              },
              actions: [
                { id: "retry", label: "Retry", style: "primary" },
                { id: "redo", label: "Redo stage", style: "link" },
              ],
            },
          ],
        },
        { heading: null, rows: [{ key: "r2", cells: { check: cell("Lint") }, actions: [] }] },
      ],
      actions: [{ id: "redo", label: "Redo this stage", style: "link" }],
    },
  ],
};

const ok = (body: unknown) => ({ ok: true, json: async () => body }) as Response;
const debounce = () => act(() => vi.advanceTimersByTimeAsync(300));

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  vi.useFakeTimers();
  m.agent = { state: {}, isRunning: false };
  m.events = [];
  m.activity = null;
  m.recovery = { mappedFailureTarget: "stage-b", restarting: false, handleRestart: vi.fn(async () => {}) };
  fetchMock = vi.fn(async () => ok(SCREEN));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("gateViewId", () => {
  it("namespaces a tab id as its gate's view id", () => {
    expect(gateViewId("tab-2")).toBe("gate:tab-2");
  });
});

describe("GateButton", () => {
  const icon = { tone: "failed" as const, badge: "!", label: "Build gate: 1 check failed" };

  it("is a labelled tab showing the server's badge, selecting on click", () => {
    const onSelect = vi.fn();
    render(<GateButton icon={icon} enabled active onSelect={onSelect} />);
    const tab = screen.getByRole("tab", { name: "Build gate: 1 check failed" }) as HTMLButtonElement;
    expect(tab.getAttribute("aria-selected")).toBe("true");
    expect(tab.getAttribute("title")).toBe(icon.label);
    expect(tab.textContent).toBe("!");
    fireEvent.click(tab);
    expect(onSelect).toHaveBeenCalledOnce();
  });

  it("cannot be selected while disabled and omits an empty badge", () => {
    const onSelect = vi.fn();
    render(<GateButton icon={{ ...icon, badge: "" }} enabled={false} active={false} onSelect={onSelect} />);
    const tab = screen.getByRole("tab") as HTMLButtonElement;
    expect(tab.disabled).toBe(true);
    expect(tab.getAttribute("aria-selected")).toBe("false");
    expect(tab.textContent).toBe("");
    fireEvent.click(tab);
    expect(onSelect).not.toHaveBeenCalled();
  });
});

describe("useGateFetch", () => {
  it("fetches uncached after a short debounce", async () => {
    const { result } = renderHook(() => useGateFetch<{ n: number }>("/api/x"), { wrapper });
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockImplementation(async () => ok({ n: 1 }));
    await debounce();
    expect(fetchMock).toHaveBeenCalledWith("/api/x", { cache: "no-store" });
    expect(result.current).toEqual({ n: 1 });
  });

  it("refetches once per burst of run changes and keeps the last good response", async () => {
    fetchMock.mockImplementation(async () => ok({ n: 1 }));
    const { result, rerender } = renderHook(() => useGateFetch<{ n: number }>("/api/x"), { wrapper });
    await debounce();

    fetchMock.mockImplementation(async () => ok({ n: 2 }));
    m.events = [{}];
    rerender();
    m.agent = { state: { changed: true }, isRunning: true };
    rerender();
    await debounce();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(result.current).toEqual({ n: 2 });

    fetchMock.mockImplementation(async () => ({ ok: false }) as Response);
    m.activity = { runActive: true, currentStage: "stage-b", reviewId: "r-1" };
    rerender();
    await debounce();
    fetchMock.mockImplementation(async () => Promise.reject(new Error("offline")));
    m.activity = { runActive: false, currentStage: "stage-b", reviewId: "r-1" };
    rerender();
    await debounce();
    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(result.current).toEqual({ n: 2 });
  });

  it("drops a response that lands after unmount", async () => {
    let finish: (r: Response) => void = () => {};
    fetchMock.mockImplementation(() => new Promise<Response>((r) => (finish = r)));
    const { result, unmount } = renderHook(() => useGateFetch("/api/x"), { wrapper });
    await debounce();
    unmount();
    await act(async () => finish(ok({ n: 9 })));
    expect(result.current).toBeNull();
  });
});

describe("useTabStrip", () => {
  it("shows the descriptor's tabs with only the first open until the server answers", async () => {
    const tabs: StripTab[] = [
      { tab_id: "tab-1", label: "Draft", enabled: true, tone: "done", gate: { icon: { tone: "passed", badge: "", label: "Passed" }, enabled: true } },
      { tab_id: "tab-2", label: "Build", enabled: true, tone: "running", gate: null },
    ];
    fetchMock.mockImplementation(async () => ok({ tabs }));
    const { result } = renderHook(() => useTabStrip(), { wrapper });
    expect(result.current).toEqual([
      { tab_id: "tab-1", label: "Draft", enabled: true, tone: "none", gate: null },
      { tab_id: "tab-2", label: "Build", enabled: false, tone: "none", gate: null },
    ]);
    await debounce();
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/t%201/tabs", { cache: "no-store" });
    expect(result.current).toEqual(tabs);
  });
});

describe("GateView", () => {
  const show = () => render(<GateView tabId="tab 2" owner="acme" repo="notes" branch="main" />, { wrapper });

  it("renders nothing until the gate screen arrives", () => {
    const { container } = show();
    expect(container.textContent).toBe("");
  });

  it("paints the server's screen: header, facts, legend, feedback and rows", async () => {
    show();
    await debounce();
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/t%201/gates/tab%202", { cache: "no-store" });
    expect(screen.getByRole("heading", { level: 2 }).textContent).toBe("Build gate");
    expect(screen.getByText("Checks that ran after the build.")).toBeTruthy();
    expect(screen.getByRole("heading", { level: 3 }).textContent).toBe("Attempt checks");
    expect(screen.getByText("Lap 2 of 3")).toBeTruthy();
    expect(screen.getByText("12 checks")).toBeTruthy();
    expect(screen.getByText("red").parentElement?.textContent).toBe("Rows in red failed.");
    expect(screen.getByText("Fix the failing test.")).toBeTruthy();

    expect(screen.getAllByRole("columnheader").map((th) => th.textContent)).toEqual(["Check", "Status", "Detail"]);
    const [groupHeading, failed, lint] = screen.getAllByRole("row").slice(1);
    expect(groupHeading.textContent).toBe("Build");
    expect(within(groupHeading).getByRole("cell").getAttribute("colspan")).toBe("3");
    const [check, status, detail] = within(failed).getAllByRole("cell");
    expect(check.textContent).toBe("Compilesdotnet build");
    expect(status.textContent).toBe("FailednewRetryRedo stage");
    expect(detail.querySelector("summary")?.textContent).toBe("error CS1002");
    expect(detail.querySelector("pre")?.textContent).toBe("error CS1002\nline 2");
    expect(within(lint).getAllByRole("cell").map((c) => c.textContent)).toEqual(["Lint", "", ""]);
  });

  it("lists attempts with their time and refetches the one picked", async () => {
    show();
    await debounce();
    const select = screen.getByRole("combobox") as HTMLSelectElement;
    expect(select.value).toBe("a2");
    expect(select.disabled).toBe(false);
    const options = within(select).getAllByRole("option");
    expect(options[0].textContent).toBe(`Attempt 1 · ${new Date("2026-12-01T10:00:00Z").toLocaleString()}`);
    expect(options[1].textContent).toBe("Attempt 2");

    fireEvent.change(select, { target: { value: "a1" } });
    await debounce();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/sessions/t%201/gates/tab%202?attempt=a1", { cache: "no-store" });
  });

  it("runs a row's retry in place and a redo as a full restart of the failed stage", async () => {
    show();
    await debounce();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(m.recovery.handleRestart).toHaveBeenLastCalledWith("stage-b", false);
    fireEvent.click(screen.getByRole("button", { name: "Redo stage" }));
    expect(m.recovery.handleRestart).toHaveBeenLastCalledWith("stage-b", true);
    fireEvent.click(screen.getByRole("button", { name: "Redo this stage" }));
    expect(m.recovery.handleRestart).toHaveBeenLastCalledWith("stage-b", true);
  });

  it("disables the actions while a restart runs", async () => {
    m.recovery.restarting = true;
    show();
    await debounce();
    const buttons = screen.getAllByRole("button") as HTMLButtonElement[];
    expect(buttons.map((b) => b.textContent)).toEqual(["Redo this stage", "Working…", "Redo stage"]);
    expect(buttons.every((b) => b.disabled)).toBe(true);
  });

  it("does nothing when the failure maps to no restartable stage", async () => {
    m.recovery.mappedFailureTarget = null;
    show();
    await debounce();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(m.recovery.handleRestart).not.toHaveBeenCalled();
  });

  it("omits feedback and actions the server did not send", async () => {
    const section = { ...SCREEN.sections[0], feedback: null, actions: [], groups: [{ heading: null, rows: [{ key: "r", cells: {}, actions: [] }] }] };
    fetchMock.mockImplementation(async () => ok({ ...SCREEN, sections: [{ ...section, attempts: { ...section.attempts, disabled: true } }] }));
    show();
    await debounce();
    expect(screen.queryByText("Fix the failing test.")).toBeNull();
    expect(screen.queryAllByRole("button")).toHaveLength(0);
    expect((screen.getByRole("combobox") as HTMLSelectElement).disabled).toBe(true);
  });
});
