import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { A2UISurfaceView } from "./A2UISurfaceView";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";

const agentState = vi.hoisted(() => ({ messages: [] as unknown[], useAgent: vi.fn() }));
vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnMessagesChanged: "OnMessagesChanged" },
  useAgent: (opts: unknown) => {
    agentState.useAgent(opts);
    return { agent: { messages: agentState.messages } };
  },
}));
vi.mock("@copilotkit/a2ui-renderer", () => ({ createCatalog: () => ({}) }));

const SURFACE = "surface-x";

const SPEC_VALUE = {
  specification: {
    title: "Notes app",
    summary: "Keep short notes.",
    user_stories: [],
    assumptions: { status: "absent", values: [], reason: "" },
    out_of_scope: { status: "absent", values: [], reason: "" },
    questions: [],
    retired_user_stories: [],
    retired_acceptance_criteria: [],
    story_decision_rows: [],
    prd_change_rows: [],
  },
  audit_findings: [],
};

function toolMessage(surfaceId: string, component: string, value: unknown) {
  return {
    role: "tool",
    toolCallId: "call-1",
    content: JSON.stringify({
      a2ui_operations: [
        { createSurface: { surfaceId, catalogId: "c" } },
        { updateComponents: { surfaceId, components: [{ id: "root", component }] } },
        { updateDataModel: { surfaceId, path: "/", value } },
      ],
    }),
  };
}

function show() {
  return render(
    <WorkflowThreadProvider threadId="t-1">
      <A2UISurfaceView surfaceId={SURFACE} fallback={<p>fallback view</p>} />
    </WorkflowThreadProvider>,
  );
}

describe("A2UISurfaceView", () => {
  beforeEach(() => {
    agentState.messages = [];
    agentState.useAgent.mockClear();
  });

  it("reads this thread's agent and shows the fallback with no surface message", () => {
    show();
    expect(screen.getByText("fallback view")).toBeTruthy();
    expect(agentState.useAgent).toHaveBeenCalledWith({ agentId: "workflow-thread-t-1", updates: ["OnMessagesChanged"] });
  });

  it("renders the catalog component the backend stamped, with its data", () => {
    agentState.messages = [{ role: "user", content: "hi" }, toolMessage(SURFACE, "SpecificationSurface", SPEC_VALUE)];
    show();
    expect(screen.getByText("Notes app")).toBeTruthy();
    expect(screen.queryByText("fallback view")).toBeNull();
  });

  it("uses the newest message for the surface and skips unrelated or unusable ones", () => {
    agentState.messages = [
      toolMessage(SURFACE, "SpecificationSurface", { ...SPEC_VALUE, specification: { ...SPEC_VALUE.specification, title: "Old draft" } }),
      toolMessage(SURFACE, "SpecificationSurface", { ...SPEC_VALUE, specification: { ...SPEC_VALUE.specification, title: "New draft" } }),
      toolMessage("other-surface", "SpecificationSurface", SPEC_VALUE),
      { role: "tool", content: "not json" },
      { role: "tool", content: JSON.stringify({ result: "no operations" }) },
      { role: "tool", content: { not: "a string" } },
      { role: "assistant", content: JSON.stringify({ a2ui_operations: [] }) },
    ];
    show();
    expect(screen.getByText("New draft")).toBeTruthy();
    expect(screen.queryByText("Old draft")).toBeNull();
  });

  it("falls back past a surface message missing its component or data", () => {
    agentState.messages = [
      toolMessage(SURFACE, "SpecificationSurface", SPEC_VALUE),
      {
        role: "tool",
        content: JSON.stringify({ a2ui_operations: [{ createSurface: { surfaceId: SURFACE, catalogId: "c" } }] }),
      },
      toolMessage(SURFACE, "SpecificationSurface", undefined),
    ];
    show();
    expect(screen.getByText("Notes app")).toBeTruthy();
  });

  it("says so when the component name is not in the catalog", () => {
    agentState.messages = [toolMessage(SURFACE, "MysterySurface", {})];
    show();
    expect(screen.getByText('Unrecognized surface component "MysterySurface".')).toBeTruthy();
  });
});
