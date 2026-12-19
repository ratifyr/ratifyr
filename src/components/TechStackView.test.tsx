import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createRef } from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { UseAttachmentsReturn } from "@copilotkit/react-core/v2";
import { TechStackView } from "./TechStackView";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import { ReviewProvider, type ReviewAction, type ReviewPosture, type ReviewState } from "@/lib/review-context";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";
import type { RunActivityInfo } from "@/lib/run-activity-context";
import type { SandboxStatus } from "@/lib/sandbox-status-context";
import type { StageState, WorkflowState } from "@/lib/workflow-types";

const h = vi.hoisted(() => ({
  state: {} as Record<string, unknown>,
  attachments: null as unknown,
  runActivity: null as Partial<RunActivityInfo> | null,
  sandbox: "ready" as string,
}));

vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnStateChanged: "OnStateChanged", OnRunStatusChanged: "OnRunStatusChanged" },
  useAgent: () => ({ agent: { state: h.state, isRunning: false } }),
  useAttachments: () => h.attachments,
}));
vi.mock("@/lib/run-activity-context", () => ({ useRunActivity: () => [h.runActivity, vi.fn()] }));
vi.mock("@/lib/sandbox-status-context", () => ({ useSandboxStatus: () => [h.sandbox, vi.fn()] }));

const TECH_STACK = "tech-stack"; // stage-literal-ok: test fixture
const THREAD = "t-7";
const DRAFT_KEY = `aidw:techstack-draft:${THREAD}`;

const DESCRIPTOR: PipelineDescriptor = {
  tabs: [
    { id: "ts", view: "tech_stack", label: "Tech Stack", enable_after: [], focus_on: [], stages: [{ key: TECH_STACK, label: "Tech Stack", description: "", gate: null }] },
    { id: "req", view: "generic", label: "Requirements", enable_after: [], focus_on: [], stages: [{ key: "stage-r", label: "Requirements", description: "", gate: null }] },
  ],
  order: [TECH_STACK, "stage-r"],
  modes: [],
  mode_picker: [],
  rebuild_placements: [],
  failure_stage_map: {},
  retry_in_place_failures: [],
  legacy_labels: {},
  wrapper_checks: [],
};

const SUBMIT: ReviewAction = { id: "submit", label: "Submit", style: "primary", needs_text: true, hint: null, enabled: true };

type TechStackReview = NonNullable<ReviewState["review"]["tech_stack"]>;

function openReview(
  techStack: Partial<TechStackReview> = {},
  over: Partial<ReviewState["review"]> = {},
  state: Partial<Omit<ReviewState, "review">> = {},
): ReviewState {
  return {
    review: {
      open: true,
      id: "rev-1",
      stage: TECH_STACK,
      kind: "tech_stack",
      requirements: null,
      actions: [SUBMIT],
      tech_stack: { subtitle: "Confirm what this repository is built with.", markdown: "# Detected\nNext.js", show_catalog: false, verification: null, posture: null, ...techStack },
      ...over,
    },
    submitting: false,
    error: null,
    submit: vi.fn(async () => true),
    ...state,
  };
}

const CLOSED: ReviewState = { review: { open: false, id: null, stage: null, kind: null, requirements: null }, submitting: false, error: null, submit: async () => false };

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

function tree(review: ReviewState) {
  return (
    <WorkflowThreadProvider threadId={THREAD}>
      <PipelineProvider descriptor={DESCRIPTOR}>
        <ReviewProvider value={review}>
          <TechStackView />
        </ReviewProvider>
      </PipelineProvider>
    </WorkflowThreadProvider>
  );
}

function renderView(review: ReviewState = CLOSED, state: WorkflowState = {}) {
  h.state = state as Record<string, unknown>;
  return render(tree(review));
}

const editor = () => screen.getByRole("textbox") as HTMLTextAreaElement;

beforeEach(() => {
  h.attachments = attachmentsApi();
  h.runActivity = null;
  h.sandbox = "ready" satisfies SandboxStatus;
  sessionStorage.clear();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("TechStackView before the gate opens", () => {
  it("shows detection in progress with the default subtitle", () => {
    renderView();
    expect(screen.getByText("The technology stack this session builds against.")).toBeTruthy();
    expect(screen.getByText("Detecting your tech stack…")).toBeTruthy();
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("says it is saving after a submission, while the stage awaits extraction", () => {
    h.sandbox = "provisioning";
    renderView(CLOSED, { stages: { [TECH_STACK]: stageState({ status: "ready_for_review" }) } });
    expect(screen.getByText(/Saving your tech stack/)).toBeTruthy();
  });

  it("says it is approved and syncing once the run has moved past the stage", () => {
    h.runActivity = { currentStage: "stage-r" };
    renderView();
    expect(screen.getByText("Approved — waiting for full detail to sync…")).toBeTruthy();
  });

  it("shows no endless spinner when the workspace is paused or gone", () => {
    h.sandbox = "paused";
    renderView();
    expect(screen.queryByText(/Detecting/)).toBeNull();
  });
});

describe("TechStackView confirmed stack", () => {
  const approved = (content: Record<string, unknown>): WorkflowState => ({
    stages: { [TECH_STACK]: stageState({ approved_content: content }) },
  });

  it("summarises the confirmed stack", () => {
    renderView(CLOSED, approved({ summary: "Next.js app with a .NET API", languages: ["TypeScript", "C#"], frameworks: ["Next.js"] }));
    expect(screen.getByText("Confirmed")).toBeTruthy();
    expect(screen.getByText("Next.js app with a .NET API")).toBeTruthy();
    expect(screen.getByText("TypeScript · C# · Next.js")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Recheck" })).toBeNull();
  });

  it("summarises a stack whose lists are PresenceLists, the shape the agent stores", () => {
    renderView(CLOSED, approved({
      languages: { status: "present", values: ["TypeScript", "C#"], reason: "" },
      frameworks: { status: "absent", values: [], reason: "none found" },
    }));
    expect(screen.getByText("TypeScript · C#")).toBeTruthy();
  });

  it("warns that the app did not start, and a passing recheck clears the warning", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ startable: true, not_startable_reason: null })));
    vi.stubGlobal("fetch", fetchMock);
    renderView(CLOSED, approved({ startable: false, not_startable_reason: "npm start exited 1" }));
    expect(screen.getByText(/This application did not start during setup/)).toBeTruthy();
    expect(screen.getByText("npm start exited 1")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Recheck" }));
    await waitFor(() => expect(screen.queryByText(/did not start during setup/)).toBeNull());
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/actions", expect.objectContaining({ method: "POST" }));
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ sessionId: THREAD, action: "recheck-tech-stack-boot" });
  });

  it("keeps the warning with the fresh reason when the recheck still fails", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ startable: false, not_startable_reason: "port 3000 never opened" }))));
    renderView(CLOSED, approved({ startable: false, not_startable_reason: "npm start exited 1" }));
    fireEvent.click(screen.getByRole("button", { name: "Recheck" }));
    expect(await screen.findByText("port 3000 never opened")).toBeTruthy();
    expect(screen.queryByText("npm start exited 1")).toBeNull();
  });

  it("shows the server's refusal or the network error of a recheck", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ detail: "workspace is paused" }), { status: 409 }))
      .mockResolvedValueOnce(new Response("not json", { status: 500 }))
      .mockRejectedValueOnce("offline");
    vi.stubGlobal("fetch", fetchMock);
    renderView(CLOSED, approved({ startable: false }));
    const recheck = () => fireEvent.click(screen.getByRole("button", { name: /Recheck/ }));
    recheck();
    expect(await screen.findByText("workspace is paused")).toBeTruthy();
    recheck();
    expect(await screen.findByText("recheck failed (500)")).toBeTruthy();
    recheck();
    expect(await screen.findByText("recheck failed")).toBeTruthy();
  });
});

describe("TechStackView open gate", () => {
  it("prefills the editor from the gate and submits the edited text", async () => {
    const review = openReview();
    renderView(review);
    expect(screen.getByText("Confirm what this repository is built with.")).toBeTruthy();
    expect(editor().value).toBe("# Detected\nNext.js");
    fireEvent.change(editor(), { target: { value: "# Angular + .NET" } });
    expect(sessionStorage.getItem(DRAFT_KEY)).toBe("# Angular + .NET");
    fireEvent.click(screen.getByRole("button", { name: "Submit" }));
    await waitFor(() => expect(review.submit).toHaveBeenCalledWith("submit", "# Angular + .NET", undefined));
    await waitFor(() => expect(sessionStorage.getItem(DRAFT_KEY)).toBeNull());
  });

  it("keeps the draft when the agent refuses the action", async () => {
    const review = openReview({}, {}, { submit: vi.fn(async () => false) });
    sessionStorage.setItem(DRAFT_KEY, "my picked stack");
    renderView(review);
    // The per-session draft wins over the gate's own markdown after a remount.
    expect(editor().value).toBe("my picked stack");
    fireEvent.click(screen.getByRole("button", { name: "Submit" }));
    await waitFor(() => expect(review.submit).toHaveBeenCalled());
    expect(sessionStorage.getItem(DRAFT_KEY)).toBe("my picked stack");
  });

  it("enables each action as the server says, with its hint and note", () => {
    const review = openReview(
      {},
      {
        note: "The workspace reconnects when you continue.",
        actions: [
          SUBMIT,
          { id: "ack", label: "Acknowledge", style: "secondary", needs_text: false, hint: "Only an administrator can acknowledge.", enabled: false },
        ],
      },
    );
    renderView(review);
    expect(screen.getByText("The workspace reconnects when you continue.")).toBeTruthy();
    const ack = screen.getByRole("button", { name: "Acknowledge" }) as HTMLButtonElement;
    expect(ack.disabled).toBe(true);
    expect(ack.title).toBe("Only an administrator can acknowledge.");
    fireEvent.change(editor(), { target: { value: "   " } });
    expect((screen.getByRole("button", { name: "Submit" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows Saving… on every action while a resolve is in flight, with the server's error", () => {
    renderView(openReview({}, {}, { submitting: true, error: "This review changed; reload." }));
    expect(screen.getByText("This review changed; reload.")).toBeTruthy();
    const saving = screen.getByRole("button", { name: "Saving…" }) as HTMLButtonElement;
    expect(saving.disabled).toBe(true);
  });

  it("prefills again from a fresh gate when the review reopens with a new id", () => {
    const { rerender } = renderView(openReview());
    fireEvent.change(editor(), { target: { value: "rejected text" } });
    sessionStorage.clear();
    rerender(tree(openReview({ markdown: "# Redraft" }, { id: "rev-2" })));
    expect(editor().value).toBe("# Redraft");
  });

  it("offers the catalog and overwrites the editor with a picked stack", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          stacks: [
            { id: "next", title: "Next.js + Postgres", markdown: "# Next.js stack", ui: true },
            { id: "api", title: ".NET API", markdown: "# .NET stack", ui: false },
          ],
          picker_label: "Start from a known stack",
          picker_placeholder: "Pick a stack…",
        }),
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    renderView(openReview({ show_catalog: true }));
    expect(fetchMock).toHaveBeenCalledWith("/api/tech-stack-catalog");
    expect(await screen.findByText("Start from a known stack")).toBeTruthy();
    const select = screen.getByRole("combobox") as HTMLSelectElement;
    expect(select.disabled).toBe(false);
    expect(screen.getByRole("option", { name: "Pick a stack…" })).toBeTruthy();
    fireEvent.change(select, { target: { value: "api" } });
    expect(editor().value).toBe("# .NET stack");
    expect(sessionStorage.getItem(DRAFT_KEY)).toBe("# .NET stack");
  });

  it("leaves the picker disabled when the catalog cannot be loaded", async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(new Response("", { status: 500 })).mockRejectedValueOnce(new Error("offline"));
    vi.stubGlobal("fetch", fetchMock);
    const first = renderView(openReview({ show_catalog: true }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(screen.getByRole("option", { name: "Loading stacks…" })).toBeTruthy();
    expect((screen.getByRole("combobox") as HTMLSelectElement).disabled).toBe(true);
    first.unmount();
    renderView(openReview({ show_catalog: true }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect((screen.getByRole("combobox") as HTMLSelectElement).disabled).toBe(true);
  });

  it("shows what the after-submit check sent back, as rows or as feedback", () => {
    const { unmount } = renderView(
      openReview({
        verification: {
          title: "Your submission needs changes",
          feedback: null,
          items: [
            { key: "k1", tone: "fail", label: "No test runner named", detail: "Add one under Testing" },
            { key: "k2", tone: "warn", label: "Unknown framework", detail: null },
          ],
        },
      }),
    );
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toContain("Your submission needs changes");
    expect(alert.textContent).toContain("No test runner named — Add one under Testing");
    expect(alert.textContent).toContain("Unknown framework");
    unmount();
    renderView(openReview({ verification: { title: "Rejected", feedback: "Name a database.", items: [] } }));
    expect(screen.getByRole("alert").textContent).toBe("RejectedName a database.");
  });
});

describe("TechStackView sign-in posture", () => {
  const POSTURE: ReviewPosture = {
    title: "Sign-in detected: Auth.js",
    tone: "warn",
    reason: "Routes check roles the catalog does not list.",
    warn: "Unlisted roles will be denied.",
    evidence_heading: "Where we saw it",
    evidence: [{ key: "e1", file: "src/auth.ts", signature: "NextAuth(" }],
    note: "Admins can change this later in Settings.",
    add_roles: { heading: "Roles found: editor", label: "Add to catalog", added_label: "Added", request: { owner: "acme", repo: "web", roles: ["editor"] } },
    detected_fingerprint: "fp-123",
  };

  it("paints the server's panel and sends its fingerprint with the chosen action", async () => {
    const review = openReview({ posture: POSTURE });
    renderView(review);
    const panel = screen.getByText("Sign-in detected: Auth.js").parentElement!;
    expect(panel.className).toContain("ui-notice-warning");
    expect(panel.textContent).toContain("Routes check roles the catalog does not list.");
    expect(panel.textContent).toContain("Unlisted roles will be denied.");
    expect(panel.textContent).toContain("Where we saw it");
    expect(panel.textContent).toContain("NextAuth( — src/auth.ts");
    expect(panel.textContent).toContain("Admins can change this later in Settings.");
    fireEvent.click(screen.getByRole("button", { name: "Submit" }));
    await waitFor(() => expect(review.submit).toHaveBeenCalledWith("submit", "# Detected\nNext.js", { detected_fingerprint: "fp-123" }));
  });

  it("adds the detected roles to the catalog through the access settings", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}"));
    vi.stubGlobal("fetch", fetchMock);
    renderView(openReview({ posture: POSTURE }));
    fireEvent.click(screen.getByRole("button", { name: "Add to catalog" }));
    expect(await screen.findByText("Added")).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledWith("/api/repos/access-settings", expect.objectContaining({ method: "PUT" }));
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ owner: "acme", repo: "web", roles: ["editor"] });
  });

  it("shows why adding the roles failed", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ detail: "Only admins can change roles." }), { status: 403 }))
      .mockResolvedValueOnce(new Response("oops", { status: 502 }))
      .mockRejectedValueOnce("offline");
    vi.stubGlobal("fetch", fetchMock);
    renderView(openReview({ posture: POSTURE }));
    const add = () => fireEvent.click(screen.getByRole("button", { name: "Add to catalog" }));
    add();
    expect(await screen.findByText("Only admins can change roles.")).toBeTruthy();
    add();
    expect(await screen.findByText("HTTP 502")).toBeTruthy();
    add();
    expect(await screen.findByText("offline")).toBeTruthy();
  });

  it("renders a quiet panel with only the parts the server sent", () => {
    renderView(openReview({ posture: { ...POSTURE, tone: "info", reason: null, warn: null, evidence: [], note: null, add_roles: null, detected_fingerprint: null } }));
    const panel = screen.getByText("Sign-in detected: Auth.js").parentElement!;
    expect(panel.className).toContain("ui-notice-info");
    expect(panel.textContent).toBe("Sign-in detected: Auth.js");
  });
});
