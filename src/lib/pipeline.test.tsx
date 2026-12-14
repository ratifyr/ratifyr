import { afterEach, describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { PipelineProvider, useFetchedPipeline, usePipeline, type PipelineDescriptor } from "./pipeline";

const stage = (key: string, label: string) => ({ key, label, description: `${label} stage`, gate: null });

const DESCRIPTOR: PipelineDescriptor = {
  tabs: [
    { id: "tab-1", view: "generic", label: "First", enable_after: [], focus_on: [], stages: [stage("stage-a", "Stage A"), stage("stage-b", "Stage B")] },
    { id: "tab-2", view: "generic", label: "Second", enable_after: ["stage-b"], focus_on: [], stages: [stage("stage-c", "Stage C")] },
  ],
  order: ["stage-a", "stage-b", "stage-c"],
  modes: [{ id: "fast", label: "Fast", default: true, blurb: "", speed_cost: "", best_for: "", badge: null }],
  mode_picker: [],
  rebuild_placements: [
    { after_stage_key: "stage-b", rebuild_key: "rebuild-b", next_stage_key: "stage-c", label: "Red Gate", description: "Builds and runs tests" },
  ],
  failure_stage_map: { "rebuild-b": "stage-b", e2e: "stage-c" },
  retry_in_place_failures: ["rebuild-b"],
  legacy_labels: { "old-exit": "Exit (old)", "old-review": "Review (old)" },
  wrapper_checks: [],
};

function withDescriptor(d: PipelineDescriptor) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return <PipelineProvider descriptor={d}>{children}</PipelineProvider>;
  };
}

describe("usePipeline", () => {
  const p = () => renderHook(() => usePipeline(), { wrapper: withDescriptor(DESCRIPTOR) }).result.current;

  it("throws outside a provider", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(() => renderHook(() => usePipeline())).toThrow("usePipeline must be used inside <PipelineProvider>");
    vi.restoreAllMocks();
  });

  it("exposes the descriptor's tabs, order, modes and camel-cased rebuild placements", () => {
    const pipeline = p();
    expect(pipeline.tabs.map((t) => t.id)).toEqual(["tab-1", "tab-2"]);
    expect(pipeline.order).toEqual(DESCRIPTOR.order);
    expect(pipeline.modes[0].id).toBe("fast");
    expect(pipeline.rebuildPlacements).toEqual([
      { afterStageKey: "stage-b", rebuildKey: "rebuild-b", nextStageKey: "stage-c", label: "Red Gate", description: "Builds and runs tests" },
    ]);
  });

  it("labels stages, falling back to legacy labels and then the raw key", () => {
    const pipeline = p();
    expect(pipeline.stageLabel("stage-b")).toBe("Stage B");
    expect(pipeline.stageLabel("old-exit")).toBe("Exit (old)");
    expect(pipeline.stageLabel("unknown-key")).toBe("unknown-key");
    expect(pipeline.stageLabel(null)).toBe("");
    expect(pipeline.stage("stage-c")?.description).toBe("Stage C stage");
    expect(pipeline.stage("nope")).toBeUndefined();
  });

  it("orders real stages first, legacy keys after them, unknown keys at -1", () => {
    const pipeline = p();
    expect(pipeline.stageOrderIndex("stage-a")).toBe(0);
    expect(pipeline.stageOrderIndex("stage-c")).toBe(2);
    expect(pipeline.stageOrderIndex("old-exit")).toBe(3);
    expect(pipeline.stageOrderIndex("old-review")).toBe(4);
    expect(pipeline.stageOrderIndex("unknown-key")).toBe(-1);
    expect(pipeline.stageOrderIndex(undefined)).toBe(-1);
  });

  it("finds a stage's tab and the stage after it in run order", () => {
    const pipeline = p();
    expect(pipeline.tabForStage("stage-c")?.id).toBe("tab-2");
    expect(pipeline.tabForStage(null)).toBeUndefined();
    expect(pipeline.nextStageAfter("stage-a")).toBe("stage-b");
    expect(pipeline.nextStageAfter("stage-c")).toBeUndefined();
    expect(pipeline.nextStageAfter("unknown-key")).toBeUndefined();
    expect(pipeline.nextStageAfter(null)).toBeUndefined();
  });

  it("resolves a failure stage to the real stage a restart targets", () => {
    const pipeline = p();
    expect(pipeline.realStageForFailure("stage-b")).toBe("stage-b");
    expect(pipeline.realStageForFailure("old-exit")).toBe("old-exit");
    expect(pipeline.realStageForFailure("rebuild-b")).toBe("stage-b");
    expect(pipeline.realStageForFailure("e2e")).toBe("stage-c");
    expect(pipeline.realStageForFailure("provisioning")).toBeNull();
    expect(pipeline.realStageForFailure(null)).toBeNull();
  });

  it("knows which failures a plain resume retries in place", () => {
    const pipeline = p();
    expect(pipeline.retriesInPlace("rebuild-b")).toBe(true);
    expect(pipeline.retriesInPlace("stage-b")).toBe(false);
    expect(pipeline.retriesInPlace(null)).toBe(false);
    const older = renderHook(() => usePipeline(), {
      wrapper: withDescriptor({ ...DESCRIPTOR, retry_in_place_failures: undefined as unknown as string[] }),
    }).result.current;
    expect(older.retriesInPlace("rebuild-b")).toBe(false);
  });
});

// One module-level fetch per page load: these run in order against that shared slot.
describe("useFetchedPipeline", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("stays null on a failed fetch and clears the slot so the next mount retries", async () => {
    const fetchMock = vi.fn(async () => ({ ok: false }) as Response);
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useFetchedPipeline());
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/pipeline"));
    await act(async () => {});
    expect(result.current).toBeNull();

    fetchMock.mockImplementation(async () => Promise.reject(new Error("offline")));
    const again = renderHook(() => useFetchedPipeline());
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    await act(async () => {});
    expect(again.result.current).toBeNull();
  });

  it("builds a pipeline from the fetched descriptor and reuses that one fetch", async () => {
    const fetchMock = vi.fn(async () => ({ ok: true, json: async () => DESCRIPTOR }) as Response);
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useFetchedPipeline());
    await waitFor(() => expect(result.current).not.toBeNull());
    expect(result.current?.stageLabel("stage-a")).toBe("Stage A");

    const second = renderHook(() => useFetchedPipeline());
    await waitFor(() => expect(second.result.current).not.toBeNull());
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
