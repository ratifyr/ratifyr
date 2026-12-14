import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import type { RunLogEvent } from "@/lib/use-run-events";
import { LiveCostChip } from "./LiveCostChip";

const events = vi.hoisted(() => ({ list: [] as unknown[] }));
vi.mock("@/lib/use-run-events", () => ({ useStructuralRunEvents: () => events.list }));
// MetricsBar (which owns Chip) imports the CopilotKit runtime, whose CSS import jsdom can't load.
vi.mock("@copilotkit/react-core/v2", () => ({}));

function event(seq: number, node: string, tokenUsage: Record<string, unknown> | null): RunLogEvent {
  return {
    seq,
    run_id: "run-1",
    session_id: "s-1",
    ts: "2026-12-13T10:00:00",
    stage: "stage-a",
    node,
    type: "node_finished",
    summary: null,
    payload: null,
    token_usage: tokenUsage,
    input_size: null,
    output_size: null,
  };
}

afterEach(() => {
  events.list = [];
});

describe("LiveCostChip", () => {
  it("renders nothing until an event carries token usage", () => {
    events.list = [event(1, "verify", null)];
    const { container } = render(<LiveCostChip />);
    expect(container.textContent).toBe("");
  });

  it("sums cost and tokens across every usage-bearing event, counting a null cost as zero", () => {
    events.list = [
      event(1, "draft", { model: "m", input_tokens: 1200, output_tokens: 300, cost: 0.5 }),
      event(2, "verify", null),
      event(3, "audit", { model: "m", input_tokens: 800, output_tokens: 200, cost: null }),
      event(4, "fix", { model: "m", input_tokens: null, output_tokens: 500, cost: "0.25" }),
    ];
    render(<LiveCostChip />);
    const chip = screen.getByText("Cost").parentElement!;
    expect(chip.textContent).toBe("Cost$0.75");
    expect(chip.getAttribute("title")).toContain(`${(2000).toLocaleString()} tokens in / ${(1000).toLocaleString()} out`);
  });
});
