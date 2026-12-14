import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createRef } from "react";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { UseAttachmentsReturn } from "@copilotkit/react-core/v2";
import { RequirementsView } from "./RequirementsView";
import { stashHandoffAttachments } from "@/lib/new-ticket-attachment-handoff";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import { rawProxyUrl } from "@/lib/raw-proxy";
import { ReviewProvider, type ReviewState } from "@/lib/review-context";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";
import type { RunActivityInfo } from "@/lib/run-activity-context";
import type { StageState, WorkflowState } from "@/lib/workflow-types";

type Attachment = UseAttachmentsReturn["attachments"][number];

const h = vi.hoisted(() => ({
  agent: { state: {} as Record<string, unknown>, isRunning: false, addMessage: (() => {}) as (m: unknown) => void },
  runAgent: (async () => {}) as (args: unknown) => Promise<void>,
  attachments: null as unknown,
  runActivity: null as Partial<RunActivityInfo> | null,
}));

vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnStateChanged: "OnStateChanged", OnRunStatusChanged: "OnRunStatusChanged" },
  useAgent: () => ({ agent: h.agent }),
  useCopilotKit: () => ({ copilotkit: { runAgent: h.runAgent } }),
  useAttachments: () => h.attachments,
}));
vi.mock("@/lib/run-activity-context", () => ({ useRunActivity: () => [h.runActivity, vi.fn()] }));

const RAW = "raw-requirements"; // stage-literal-ok: test fixture
const THREAD = "t-42";

const DESCRIPTOR: PipelineDescriptor = {
  tabs: [
    { id: "req", view: "requirements", label: "Requirements", enable_after: [], focus_on: [], stages: [{ key: RAW, label: "Requirements", description: "", gate: null }] },
    { id: "spec", view: "generic", label: "Spec", enable_after: [], focus_on: [], stages: [{ key: "stage-s", label: "Specification", description: "", gate: null }] },
    { id: "build", view: "build", label: "Build", enable_after: [], focus_on: [], stages: [{ key: "stage-b", label: "Tests", description: "", gate: null }] },
  ],
  order: [RAW, "stage-s", "stage-b"],
  modes: [],
  mode_picker: [],
  rebuild_placements: [],
  failure_stage_map: {},
  retry_in_place_failures: [],
  legacy_labels: {},
  wrapper_checks: [],
};

const CLOSED_REVIEW: ReviewState = {
  review: { open: false, id: null, stage: null, kind: null, requirements: null },
  submitting: false,
  error: null,
  submit: async () => false,
};

function stageState(over: Partial<StageState> = {}): StageState {
  return {
    status: "approved",
    draft: null,
    clarifying_questions: [],
    readiness: true,
    cycle_count: 0,
    approved_content: null,
    ever_ready_for_review: true,
    used_ids: [],
    audit_findings: [],
    verify_cycle_count: 0,
    last_verification: null,
    baseline_commit: null,
    ...over,
  };
}

function attachmentsApi(): UseAttachmentsReturn {
  return {
    attachments: [],
    enabled: true,
    dragOver: false,
    fileInputRef: createRef<HTMLInputElement>(),
    containerRef: createRef<HTMLDivElement>(),
    processFiles: vi.fn(async () => {}),
    handleFileUpload: vi.fn(async () => {}),
    handleDragOver: vi.fn(),
    handleDragLeave: vi.fn(),
    handleDrop: vi.fn(async () => {}),
    removeAttachment: vi.fn(),
    consumeAttachments: vi.fn(() => []),
  };
}

let api: UseAttachmentsReturn;

function renderView(state: WorkflowState = {}, review: ReviewState = CLOSED_REVIEW) {
  h.agent.state = state as Record<string, unknown>;
  return render(
    <WorkflowThreadProvider threadId={THREAD}>
      <PipelineProvider descriptor={DESCRIPTOR}>
        <ReviewProvider value={review}>
          <RequirementsView owner="acme" repo="web" workBranch="ratifyr/t-42" />
        </ReviewProvider>
      </PipelineProvider>
    </WorkflowThreadProvider>,
  );
}

const editor = () => screen.getByPlaceholderText(/Describe your software idea/) as HTMLTextAreaElement;
const submitButton = () => screen.getByRole("button", { name: /^(Submit|Submitting…)$/ }) as HTMLButtonElement;

beforeEach(() => {
  api = attachmentsApi();
  h.attachments = api;
  h.agent.isRunning = false;
  h.agent.addMessage = vi.fn();
  h.runAgent = vi.fn(async () => {});
  h.runActivity = null;
  sessionStorage.clear();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("RequirementsView editing", () => {
  it("keeps Submit off until something is typed, and saves the draft for a reload", () => {
    renderView();
    expect(screen.getByRole("heading", { name: "Requirements" })).toBeTruthy();
    expect(submitButton().disabled).toBe(true);
    fireEvent.change(editor(), { target: { value: "Add a dark mode toggle" } });
    expect(submitButton().disabled).toBe(false);
    expect(sessionStorage.getItem(`aidw:req-draft:${THREAD}`)).toBe("Add a dark mode toggle");
  });

  it("restores this tab's saved draft on mount", () => {
    sessionStorage.setItem(`aidw:req-draft:${THREAD}`, "half-typed delta");
    renderView();
    expect(editor().value).toBe("half-typed delta");
  });

  it("seeds the editor once from the New Ticket handoff, attachments included", () => {
    sessionStorage.setItem(`aidw:new-ticket:${THREAD}`, JSON.stringify({ title: "Export CSV", description: "From the reports page" }));
    sessionStorage.setItem(`aidw:req-draft:${THREAD}`, "older draft");
    const shot: Attachment = { id: "a", type: "image", filename: "shot.png", status: "ready", source: { type: "data", value: btoa("png"), mimeType: "image/png" } };
    stashHandoffAttachments(THREAD, [shot]);
    renderView();
    expect(editor().value).toBe("Export CSV\n\nFrom the reports page");
    expect(sessionStorage.getItem(`aidw:new-ticket:${THREAD}`)).toBeNull();
    const files = vi.mocked(api.processFiles).mock.calls[0][0];
    expect(files.map((f) => [f.name, f.type])).toEqual([["shot.png", "image/png"]]);
  });

  it("seeds a title-only handoff, and ignores a malformed one in favour of the draft", () => {
    sessionStorage.setItem(`aidw:new-ticket:${THREAD}`, JSON.stringify({ title: "Just a title", description: "" }));
    const first = renderView();
    expect(editor().value).toBe("Just a title");
    first.unmount();

    sessionStorage.setItem(`aidw:new-ticket:${THREAD}`, "{not json");
    sessionStorage.setItem(`aidw:req-draft:${THREAD}`, "draft wins");
    renderView();
    expect(editor().value).toBe("draft wins");
  });

  it("still renders and types when Web Storage is blocked", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    renderView();
    fireEvent.change(editor(), { target: { value: "typed anyway" } });
    expect(editor().value).toBe("typed anyway");
  });

  it("shows the stage's clarifying questions", () => {
    renderView({
      stages: { [RAW]: stageState({ status: "needs_clarification", clarifying_questions: [{ id: "CQ-1", question: "Which browsers?", suggested_choices: ["Chrome", "All"] }] }) },
    });
    expect(screen.getByText("Which browsers?")).toBeTruthy();
    expect(screen.getByText("Suggestions: Chrome, All")).toBeTruthy();
  });

  it("links the maintained PRD and shows the last submission once requirements were recorded", () => {
    renderView({ stages: { [RAW]: stageState({ approved_content: { content: "  First round of requirements  " } }) } });
    const href = rawProxyUrl("acme", "web", ".ai-dev-workflow/01-requirements-prd.md", "ratifyr/t-42");
    expect(screen.getByRole("link", { name: "View" }).getAttribute("href")).toBe(href);
    expect(screen.getByRole("link", { name: "Download" }).getAttribute("download")).toBe("requirements-prd.md");
    expect(screen.getByText("Last submitted requirements (read-only)")).toBeTruthy();
    expect(screen.getByText("First round of requirements").tagName).toBe("PRE");
  });

  it("prefers the live submitted text and hides the PRD links before any submission", () => {
    renderView({ raw_requirements_text: "Latest delta" });
    expect(screen.getByText("Latest delta")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "View" })).toBeNull();
  });
});

describe("RequirementsView submitting", () => {
  it("sends the text to the agent and starts a run", async () => {
    renderView();
    fireEvent.change(editor(), { target: { value: "  Add login  " } });
    fireEvent.click(submitButton());
    await waitFor(() => expect(h.runAgent).toHaveBeenCalledWith({ agent: h.agent }));
    expect(h.agent.addMessage).toHaveBeenCalledWith(expect.objectContaining({ role: "user", content: "Add login" }));
    await waitFor(() => expect(submitButton().textContent).toBe("Submit"));
  });

  it("shows Submitting… while the run request is in flight", async () => {
    let finish!: () => void;
    h.runAgent = vi.fn(() => new Promise<void>((resolve) => (finish = resolve)));
    renderView();
    fireEvent.change(editor(), { target: { value: "Add login" } });
    fireEvent.click(submitButton());
    await waitFor(() => expect(submitButton().textContent).toBe("Submitting…"));
    expect(submitButton().disabled).toBe(true);
    await act(async () => finish());
    expect(submitButton().textContent).toBe("Submit");
  });

  it("sends queued attachments as content parts after the text", async () => {
    const ready: Attachment = {
      id: "a1",
      type: "image",
      filename: "mock.png",
      status: "ready",
      source: { type: "data", value: "QUJD", mimeType: "image/png" },
      metadata: { width: 10 },
    };
    vi.mocked(api.consumeAttachments).mockReturnValue([ready]);
    renderView();
    fireEvent.change(editor(), { target: { value: "See the mockup" } });
    fireEvent.click(submitButton());
    await waitFor(() => expect(h.runAgent).toHaveBeenCalled());
    const message = vi.mocked(h.agent.addMessage).mock.calls[0][0] as { content: unknown };
    expect(message.content).toEqual([
      { type: "text", text: "See the mockup" },
      { type: "image", source: ready.source, metadata: { filename: "mock.png", width: 10 } },
    ]);
  });

  it("asks before reopening a finished session and stops when the user declines", async () => {
    h.runActivity = { finishedWithVerdict: true };
    vi.spyOn(window, "confirm").mockReturnValue(false);
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    renderView();
    fireEvent.change(editor(), { target: { value: "One more change" } });
    fireEvent.click(submitButton());
    await waitFor(() => expect(submitButton().disabled).toBe(false));
    expect(window.confirm).toHaveBeenCalledWith("This session already finished. Continue working on it anyway?");
    expect(fetchMock).not.toHaveBeenCalled();
    expect(h.runAgent).not.toHaveBeenCalled();
  });

  it("tells the agent the reopen was confirmed, then runs, even if that call fails", async () => {
    h.runActivity = { finishedWithVerdict: true };
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const fetchMock = vi.fn().mockRejectedValue(new Error("offline"));
    vi.stubGlobal("fetch", fetchMock);
    renderView();
    fireEvent.change(editor(), { target: { value: "One more change" } });
    fireEvent.click(submitButton());
    await waitFor(() => expect(h.runAgent).toHaveBeenCalled());
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/actions", expect.objectContaining({ method: "POST" }));
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ sessionId: THREAD, action: "confirm-reopen" });
  });

  it("resolves an open review that takes the revised requirements instead of starting a run", async () => {
    const submit = vi.fn(async () => true);
    const review: ReviewState = {
      review: { open: true, id: "r1", stage: "stage-s", kind: "approval", requirements: { resubmit_action: "revise", note: "Submitting revises the specification." } },
      submitting: false,
      error: null,
      submit,
    };
    renderView({}, review);
    expect(screen.getByText("Submitting revises the specification.")).toBeTruthy();
    fireEvent.change(editor(), { target: { value: "Revised requirements" } });
    fireEvent.click(submitButton());
    await waitFor(() => expect(submit).toHaveBeenCalledWith("revise", "Revised requirements"));
    expect(h.runAgent).not.toHaveBeenCalled();
  });

  it("locks Submit while a review that does not take requirements is open, showing why", () => {
    const review: ReviewState = {
      review: { open: true, id: "r2", stage: "stage-s", kind: "approval", blocked: "Another resolve is running.", requirements: { resubmit_action: null, note: "unused" } },
      submitting: false,
      error: "Review changed underneath you.",
      submit: vi.fn(async () => false),
    };
    renderView({}, review);
    fireEvent.change(editor(), { target: { value: "Anything" } });
    expect(submitButton().disabled).toBe(true);
    expect(screen.getByText("Review changed underneath you.")).toBeTruthy();
  });

  it("locks Submit while a run is going and says so", () => {
    renderView({ stages: { "stage-b": stageState({ status: "drafting" }) } });
    fireEvent.change(editor(), { target: { value: "Anything" } });
    expect(submitButton().disabled).toBe(true);
    expect(screen.getByText("A run is in progress — requirements are locked until it ends (resubmit afterwards for a delta).")).toBeTruthy();
  });

  it("offers Resume when the locked run has stopped", () => {
    h.runActivity = { interrupted: true };
    renderView({ stages: { "stage-b": stageState({ status: "ready_for_review" }) } });
    expect(screen.getByText(/This run appears to have stopped/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Resume" }));
    expect(h.runAgent).toHaveBeenCalledWith({ agent: h.agent });
  });

  it("unlocks again once the run has ended", () => {
    renderView({ stages: { "stage-b": stageState({ status: "ready_for_review" }) }, run_failure: { stage: "stage-b", type: "cannot_verify" } });
    fireEvent.change(editor(), { target: { value: "Fix the failure" } });
    expect(submitButton().disabled).toBe(false);
    expect(screen.queryByText(/A run is in progress/)).toBeNull();
  });

  it("disables editing while the agent stream is running", () => {
    h.agent.isRunning = true;
    renderView();
    expect(editor().disabled).toBe(true);
    expect(submitButton().disabled).toBe(true);
  });
});
