import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { CodeGenModePicker } from "./CodeGenModePicker";
import type { PipelineDescriptor, PipelineMode } from "@/lib/pipeline";

const gate = (policy: Record<string, "off" | "advisory" | "blocking">) => ({ id: "g", policy, checks: [] });

const MODES: PipelineMode[] = [
  { id: "yolo", label: "YOLO", default: false, blurb: "Fast, unchecked.", speed_cost: "Fastest", best_for: "Spikes", badge: null },
  {
    id: "mission_critical",
    label: "Mission critical",
    default: true,
    blurb: "Every gate enforced.",
    speed_cost: "Slowest",
    best_for: "Production code",
    badge: { text: "Recommended", variant: "default" },
  },
];

const DESCRIPTOR: PipelineDescriptor = {
  tabs: [
    {
      id: "tab-a",
      view: "generic",
      label: "A",
      enable_after: [],
      focus_on: [],
      stages: [
        { key: "stage-a", label: "Specification", description: "", gate: gate({ yolo: "off", mission_critical: "blocking" }) },
        { key: "stage-b", label: "Plan", description: "", gate: gate({ yolo: "advisory", mission_critical: "blocking" }) },
        { key: "stage-c", label: "Notes", description: "", gate: null },
      ],
    },
  ],
  order: ["stage-a", "stage-b", "stage-c"],
  modes: MODES,
  mode_picker: [
    ...MODES.map((m) => ({ ...m, disabled: false, tone: null })),
    { id: "unsafe", label: "No checks at all", default: false, blurb: "Not offered.", speed_cost: "", best_for: "", badge: null, disabled: true, tone: "danger" as const },
  ],
  rebuild_placements: [],
  failure_stage_map: {},
  retry_in_place_failures: [],
  legacy_labels: {},
  wrapper_checks: [],
};

afterEach(() => {
  vi.unstubAllGlobals();
});

function startButton() {
  return screen.getByRole("button", { name: "Start session" }) as HTMLButtonElement;
}

// useFetchedPipeline caches the descriptor fetch per page load and clears it only on failure, so
// the failing case runs first; every later mount reuses the descriptor it eventually loaded.
describe("CodeGenModePicker", () => {
  it("waits on the modes, and a later mount retries after a failed descriptor fetch", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response("down", { status: 502 }))
      .mockResolvedValue(new Response(JSON.stringify(DESCRIPTOR)));
    vi.stubGlobal("fetch", fetchMock);

    const first = render(<CodeGenModePicker onSelect={vi.fn()} onCancel={vi.fn()} />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/pipeline"));
    expect(screen.getByText("Loading modes…")).toBeTruthy();
    expect(startButton().disabled).toBe(true);
    first.unmount();

    render(<CodeGenModePicker onSelect={vi.fn()} onCancel={vi.fn()} />);
    expect(await screen.findByText("Mission critical")).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("describes each mode with what its gates check, from the descriptor's policy table", async () => {
    render(<CodeGenModePicker onSelect={vi.fn()} onCancel={vi.fn()} />);
    await screen.findByText("Mission critical");
    expect(screen.getByText("Choose a code generation mode")).toBeTruthy();
    expect(screen.getByText("Recommended")).toBeTruthy();
    expect(screen.getByText("Every gate enforced.")).toBeTruthy();
    expect(screen.getByText("Production code")).toBeTruthy();
    expect(screen.getByText("Enforced: Specification, Plan")).toBeTruthy();
    expect(screen.getByText("Advisory: Plan · Not checked: Specification")).toBeTruthy();
  });

  it("starts with the default mode", async () => {
    const onSelect = vi.fn();
    render(<CodeGenModePicker onSelect={onSelect} onCancel={vi.fn()} />);
    await screen.findByText("Mission critical");
    fireEvent.click(startButton());
    expect(onSelect).toHaveBeenCalledWith("mission_critical");
  });

  it("starts with the mode the user picked", async () => {
    const onSelect = vi.fn();
    render(<CodeGenModePicker onSelect={onSelect} onCancel={vi.fn()} />);
    await screen.findByText("Mission critical");
    const radios = screen.getAllByRole("radio");
    expect(radios).toHaveLength(3);
    fireEvent.click(radios[0]);
    fireEvent.click(startButton());
    expect(onSelect).toHaveBeenCalledWith("yolo");
  });

  it("offers the warning card but never lets it be picked", async () => {
    const onSelect = vi.fn();
    render(<CodeGenModePicker onSelect={onSelect} onCancel={vi.fn()} />);
    await screen.findByText("No checks at all");
    const unsafe = screen.getAllByRole("radio")[2];
    expect(unsafe.hasAttribute("data-disabled")).toBe(true);
    fireEvent.click(unsafe);
    fireEvent.click(startButton());
    expect(onSelect).toHaveBeenCalledWith("mission_critical");
  });

  it("cancels when the dialog is dismissed", async () => {
    const onCancel = vi.fn();
    const onSelect = vi.fn();
    render(<CodeGenModePicker onSelect={onSelect} onCancel={onCancel} />);
    await screen.findByText("Mission critical");
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => expect(onCancel).toHaveBeenCalled());
    expect(onSelect).not.toHaveBeenCalled();
  });
});
