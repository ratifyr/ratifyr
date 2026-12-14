import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import {
  formatDuration,
  useRunEvents,
  useRunningPhases,
  useRunningStages,
  useSessionSummary,
  useStructuralRunEvents,
  type RunLogEvent,
  type StageSummary,
} from "./use-run-events";
import { WorkflowThreadProvider } from "./workflow-thread-context";

type CustomHandler = (arg: { event: { name: string; value: unknown } }) => void;

const ag = vi.hoisted(() => {
  const handlers: CustomHandler[] = [];
  const unsubscribe = vi.fn();
  const agent = {
    subscribe: vi.fn(({ onCustomEvent }: { onCustomEvent: CustomHandler }) => {
      handlers.push(onCustomEvent);
      return { unsubscribe };
    }),
  };
  return { handlers, unsubscribe, agent, useAgent: vi.fn() };
});
vi.mock("@copilotkit/react-core/v2", () => ({
  useAgent: (opts: unknown) => {
    ag.useAgent(opts);
    return { agent: ag.agent };
  },
}));

class FakeEventSource {
  static readonly instances: FakeEventSource[] = [];
  closed = false;
  private listeners = new Map<string, ((ev: { data?: string }) => void)[]>();
  constructor(public url: string) {
    FakeEventSource.instances.push(this);
  }
  addEventListener(type: string, fn: (ev: { data?: string }) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {
    this.closed = true;
  }
  emit(type: string, data?: string) {
    act(() => this.listeners.get(type)?.forEach((fn) => fn({ data })));
  }
  send(event: RunLogEvent) {
    this.emit("run_event", JSON.stringify(event));
  }
}

let seqTs = 0;
function ev(seq: number, type: RunLogEvent["type"], stage: string | null = "stage-a", node: string | null = "draft", run_id = "run-1"): RunLogEvent {
  seqTs += 1;
  return {
    seq,
    run_id,
    session_id: "s",
    ts: `2026-12-01T10:00:${String(seqTs % 60).padStart(2, "0")}`,
    stage,
    node,
    type,
    summary: null,
    payload: null,
    token_usage: null,
    input_size: null,
    output_size: null,
  };
}

function wrapperFor(threadId: string) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return <WorkflowThreadProvider threadId={threadId}>{children}</WorkflowThreadProvider>;
  };
}

function useAll() {
  return { all: useRunEvents(), structural: useStructuralRunEvents(), phases: useRunningPhases(), stages: useRunningStages() };
}

describe("formatDuration", () => {
  it("formats milliseconds, seconds and minutes", () => {
    expect(formatDuration(450)).toBe("450ms");
    expect(formatDuration(1500)).toBe("1.5s");
    expect(formatDuration(59_940)).toBe("59.9s");
    expect(formatDuration(125_000)).toBe("2m 5s");
  });
});

describe("run event stream hooks", () => {
  beforeEach(() => {
    FakeEventSource.instances.length = 0;
    ag.handlers.length = 0;
    ag.unsubscribe.mockClear();
    ag.useAgent.mockClear();
    vi.stubGlobal("EventSource", FakeEventSource);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("opens one shared stream per thread and closes it when the last consumer leaves", () => {
    const { unmount } = renderHook(() => useAll(), { wrapper: wrapperFor("thread one") });
    const second = renderHook(() => useRunEvents(), { wrapper: wrapperFor("thread one") });
    expect(FakeEventSource.instances).toHaveLength(1);
    expect(FakeEventSource.instances[0].url).toBe("/api/sessions/thread%20one/events/stream");
    expect(ag.useAgent).toHaveBeenCalledWith({ agentId: "workflow-thread-thread one", updates: [] });

    unmount();
    expect(FakeEventSource.instances[0].closed).toBe(false);
    second.unmount();
    expect(FakeEventSource.instances[0].closed).toBe(true);
    expect(ag.unsubscribe).toHaveBeenCalled();
  });

  it("merges streamed events in seq order, de-duplicated, with a structural-only view", () => {
    const { result } = renderHook(() => useAll(), { wrapper: wrapperFor("t-merge") });
    const source = FakeEventSource.instances[0];
    expect(result.current.all).toEqual([]);

    source.send(ev(1, "node_started"));
    source.send(ev(2, "tool_call"));
    source.send(ev(3, "reasoning"));
    expect(result.current.all.map((e) => e.seq)).toEqual([1, 2, 3]);
    expect(result.current.structural.map((e) => e.seq)).toEqual([1]);

    const structuralBefore = result.current.structural;
    source.send(ev(4, "tool_call"));
    // A non-structural append leaves the structural view's identity alone (no needless re-render).
    expect(result.current.structural).toBe(structuralBefore);

    source.send(ev(2, "tool_call")); // redelivered: no-op
    source.send(ev(0, "gate_paused", "stage-a", null)); // late, out of order: full rebuild
    expect(result.current.all.map((e) => e.seq)).toEqual([0, 1, 2, 3, 4]);
    expect(result.current.structural.map((e) => e.type)).toEqual(["gate_paused", "node_started"]);
  });

  it("ignores a malformed streamed payload", () => {
    const { result } = renderHook(() => useRunEvents(), { wrapper: wrapperFor("t-bad") });
    FakeEventSource.instances[0].emit("run_event", "{not json");
    expect(result.current).toEqual([]);
  });

  it("tracks which stage has a node running, scoped to the latest run", () => {
    const { result } = renderHook(() => useAll(), { wrapper: wrapperFor("t-phases") });
    const source = FakeEventSource.instances[0];
    source.send(ev(1, "node_started", "stage-a", "draft"));
    source.send(ev(2, "node_started", "stage-b", "audit"));
    expect(Object.fromEntries(result.current.phases)).toEqual({ "stage-a": "draft", "stage-b": "audit" });
    expect([...result.current.stages]).toEqual(["stage-a", "stage-b"]);

    source.send(ev(3, "node_finished", "stage-a", "verify")); // stale finish for another node
    expect(result.current.phases.get("stage-a")).toBe("draft");
    source.send(ev(4, "node_finished", "stage-a", "draft"));
    expect(result.current.phases.has("stage-a")).toBe(false);

    // A new run: the old run's dangling node_started no longer reads as running.
    source.send(ev(5, "node_started", "stage-c", "fix", "run-2"));
    expect(Object.fromEntries(result.current.phases)).toEqual({ "stage-c": "fix" });
    source.send(ev(6, "gate_paused", null, null, "run-2"));
    expect(result.current.stages.has("stage-c")).toBe(true);
  });

  it("closes on done / not_found and reopens on reconnect", () => {
    renderHook(() => useRunEvents(), { wrapper: wrapperFor("t-life") });
    const first = FakeEventSource.instances[0];
    first.emit("reconnect");
    expect(first.closed).toBe(true);
    expect(FakeEventSource.instances).toHaveLength(2);
    const second = FakeEventSource.instances[1];
    expect(second.url).toBe(first.url);
    second.emit("done");
    expect(second.closed).toBe(true);

    renderHook(() => useRunEvents(), { wrapper: wrapperFor("t-gone") });
    const third = FakeEventSource.instances[2];
    third.emit("not_found");
    expect(third.closed).toBe(true);
  });

  it("merges run_event custom events from the live AG-UI channel into the same store", () => {
    const { result } = renderHook(() => useAll(), { wrapper: wrapperFor("t-agui") });
    const push = (name: string, value: unknown) => act(() => ag.handlers.forEach((h) => h({ event: { name, value } })));

    push("run_event", ev(1, "node_started", "stage-a", "verify"));
    push("run_event", JSON.stringify(ev(2, "tool_call")));
    push("something_else", ev(3, "node_started"));
    push("run_event", "{broken");
    expect(result.current.all.map((e) => e.seq)).toEqual([1, 2]);
    expect(result.current.phases.get("stage-a")).toBe("verify");

    // The same seq arriving over SSE afterwards is a harmless no-op.
    FakeEventSource.instances[0].send(ev(1, "node_started", "stage-a", "verify"));
    expect(result.current.all).toHaveLength(2);
  });
});

describe("useSessionSummary", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  const body = {
    stages: [
      { key: "stage-a", first_ts: "2026-12-01T10:00:00", last_ts: "2026-12-01T10:01:30", cost: 0.42, cost_known: true },
      { key: "rebuild-b", first_ts: "2026-12-01T10:02:00+00:00", last_ts: "2026-12-01T10:03:00Z", cost: 0, cost_known: false },
    ],
  };

  it("fetches per-stage duration and cost, reading naive timestamps as UTC", async () => {
    const fetchMock = vi.fn(async () => ({ ok: true, json: async () => body }) as Response);
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useSessionSummary("t 1", false));
    await waitFor(() => expect(result.current.size).toBe(2));
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/t%201/events/summary");
    expect(result.current.get("stage-a")).toEqual({
      key: "stage-a",
      first: Date.UTC(2026, 11, 1, 10, 0, 0),
      last: Date.UTC(2026, 11, 1, 10, 1, 30),
      cost: 0.42,
      costKnown: true,
    });
    const rebuild = result.current.get("rebuild-b") as StageSummary;
    expect(rebuild.last - rebuild.first).toBe(60_000);
    expect(rebuild.costKnown).toBe(false);
  });

  it("polls every 5 seconds only while the run is active, and stops on unmount", async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn(async () => ({ ok: true, json: async () => body }) as Response);
    vi.stubGlobal("fetch", fetchMock);
    const { result, rerender, unmount } = renderHook(({ active }) => useSessionSummary("t-poll", active), {
      initialProps: { active: true as boolean | null },
    });
    await act(async () => {});
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(result.current.size).toBe(2);
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(fetchMock).toHaveBeenCalledTimes(3);

    rerender({ active: null }); // unknown activity: fetch once, no polling
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(fetchMock).toHaveBeenCalledTimes(4);

    rerender({ active: true });
    await act(async () => {});
    unmount();
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(fetchMock).toHaveBeenCalledTimes(5);
  });

  it("keeps the last good summary when a later poll fails", async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn(async () => ({ ok: true, json: async () => body }) as Response);
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useSessionSummary("t-soft", true));
    await act(async () => {});
    expect(result.current.size).toBe(2);

    fetchMock.mockImplementationOnce(async () => ({ ok: false }) as Response);
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    fetchMock.mockImplementationOnce(async () => Promise.reject(new Error("offline")));
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(result.current.get("stage-a")?.cost).toBeCloseTo(0.42);
  });
});
