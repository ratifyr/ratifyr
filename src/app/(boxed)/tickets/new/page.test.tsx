import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import NewTicketPage from "./page";

const h = vi.hoisted(() => ({
  push: vi.fn(),
  query: new URLSearchParams("owner=octo-org&repo=octo-repo"),
  attachments: [] as unknown[],
  stash: vi.fn(),
}));
vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ push: h.push, refresh: vi.fn() }),
  useSearchParams: () => h.query,
}));
// CopilotKit's attachment machinery is out of scope: the page only consumes what is queued.
vi.mock("@/lib/use-shared-attachments", () => ({
  useSharedAttachments: () => ({ attachmentsApi: { consumeAttachments: () => h.attachments }, uploadError: null }),
}));
vi.mock("@/lib/new-ticket-attachment-handoff", () => ({ stashHandoffAttachments: h.stash }));
vi.mock("@/components/AttachmentEditor", () => ({
  AttachmentEditor: (p: { value: string; onChange: (v: string) => void; textareaId: string; disabled: boolean }) => (
    <textarea id={p.textareaId} value={p.value} disabled={p.disabled} onChange={(e) => p.onChange(e.target.value)} />
  ),
}));
// The banner reports whether an org credential is configured; the stub lets a test say "not ready".
vi.mock("@/components/SettingsBanner", () => ({
  SettingsBanner: ({ onReadyChange }: { onReadyChange?: (ready: boolean) => void }) => (
    <button type="button" onClick={() => onReadyChange?.(false)}>
      Banner: credential missing
    </button>
  ),
}));
vi.mock("@/components/CodeGenModePicker", () => ({
  CodeGenModePicker: ({ onSelect, onCancel }: { onSelect: (mode: string) => void; onCancel: () => void }) => (
    <div role="dialog">
      <button type="button" onClick={() => onSelect("mode-a")}>
        Pick mode-a
      </button>
      <button type="button" onClick={onCancel}>
        Cancel picker
      </button>
    </div>
  ),
}));

type Handler = (init?: RequestInit) => Response | Promise<Response>;

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status });
}

function stubFetch(provision: Handler) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "/api/settings/organization") return json({ provider: "claude" });
    if (url === "/api/sessions/provision" && init?.method === "POST") return provision(init);
    throw new Error(`unexpected fetch ${url}`);
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

function fillAndAssign(title: string, description = "") {
  fireEvent.change(screen.getByPlaceholderText("Short summary of what this ticket does"), { target: { value: title } });
  fireEvent.change(screen.getByLabelText("Description"), { target: { value: description } });
  fireEvent.click(screen.getByRole("button", { name: "Assign" }));
  fireEvent.click(screen.getByRole("button", { name: "Pick mode-a" }));
}

afterEach(() => {
  vi.unstubAllGlobals();
  h.push.mockReset();
  h.stash.mockReset();
  h.attachments = [];
  h.query = new URLSearchParams("owner=octo-org&repo=octo-repo");
  sessionStorage.clear();
});

describe("NewTicketPage", () => {
  it("asks for a repository first when the URL names none", () => {
    h.query = new URLSearchParams("owner=octo-org");
    render(<NewTicketPage />);
    expect(screen.getByText("Pick a repository first, then file the ticket from its Tickets page.")).toBeTruthy();
    expect(screen.getByText("Select a repository →").getAttribute("href")).toBe("/select");
    expect(screen.queryByRole("button", { name: "Assign" })).toBeNull();
  });

  it("names the repository and the org's provider, and enables Assign only with a title", async () => {
    stubFetch(() => json({}));
    render(<NewTicketPage />);
    expect(screen.getByText("File a ticket against octo-org/octo-repo. It runs on the repository's default branch.")).toBeTruthy();
    expect(screen.getByText("← Back to tickets").getAttribute("href")).toBe("/tickets/octo-org/octo-repo");
    expect(await screen.findByText(/Runs on Claude Code/)).toBeTruthy();

    const assign = screen.getByRole<HTMLButtonElement>("button", { name: "Assign" });
    expect(assign.disabled).toBe(true);
    fireEvent.change(screen.getByPlaceholderText("Short summary of what this ticket does"), { target: { value: "   " } });
    expect(assign.disabled).toBe(true);
    fireEvent.change(screen.getByPlaceholderText("Short summary of what this ticket does"), { target: { value: "Add search" } });
    expect(assign.disabled).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Banner: credential missing" }));
    expect(assign.disabled).toBe(true);
  });

  it("creates nothing when the mode dialog is dismissed", async () => {
    const fn = stubFetch(() => json({ branch: "main" }));
    render(<NewTicketPage />);
    fireEvent.change(screen.getByPlaceholderText("Short summary of what this ticket does"), { target: { value: "Add search" } });
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel picker" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(fn.mock.calls.some(([u]) => String(u) === "/api/sessions/provision")).toBe(false);
  });

  it("provisions on the chosen mode, hands the draft over and opens the session on the agent's branch", async () => {
    const fn = stubFetch(() => json({ branch: "main" }));
    h.attachments = [{ id: "att-1" }];
    render(<NewTicketPage />);
    fillAndAssign("  Add search  ", "  Search the catalog  ");

    await waitFor(() => expect(h.push).toHaveBeenCalled());
    const post = fn.mock.calls.find(([u]) => String(u) === "/api/sessions/provision");
    const body = JSON.parse(String(post?.[1]?.body));
    expect(body).toEqual({ sessionId: expect.any(String), owner: "octo-org", repo: "octo-repo", codeGenMode: "mode-a" });
    expect(h.push).toHaveBeenCalledWith(`/workflow/octo-org/octo-repo/${body.sessionId}/main`);
    expect(JSON.parse(sessionStorage.getItem(`aidw:new-ticket:${body.sessionId}`) ?? "null")).toEqual({
      title: "Add search",
      description: "Search the catalog",
    });
    expect(h.stash).toHaveBeenCalledWith(body.sessionId, [{ id: "att-1" }]);
  });

  it("skips the attachment handoff when nothing is queued", async () => {
    stubFetch(() => json({ branch: "feature/x" }));
    render(<NewTicketPage />);
    fillAndAssign("Add search");
    await waitFor(() => expect(h.push).toHaveBeenCalledWith(expect.stringMatching(/\/feature\/x$/)));
    expect(h.stash).not.toHaveBeenCalled();
  });

  it("shows the agent's refusal and leaves the form for another try", async () => {
    stubFetch(() => json({ error: "No coding-agent credential is configured" }, 409));
    render(<NewTicketPage />);
    fillAndAssign("Add search");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Couldn't create this ticket");
    expect(alert.textContent).toContain("No coding-agent credential is configured");
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Assign" }).disabled).toBe(false);
    expect(h.push).not.toHaveBeenCalled();
    expect(sessionStorage).toHaveLength(0);
  });

  it("uses the detail, then the status, when the refusal has no error field", async () => {
    let call = 0;
    stubFetch(() => (++call === 1 ? json({ detail: "Repository not found" }, 404) : new Response("down", { status: 503 })));
    render(<NewTicketPage />);
    fillAndAssign("Add search");
    expect((await screen.findByRole("alert")).textContent).toContain("Repository not found");
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    fireEvent.click(screen.getByRole("button", { name: "Pick mode-a" }));
    expect(await screen.findByText("couldn't provision session (503)")).toBeTruthy();
  });

  it("refuses to navigate when the agent does not say which branch the ticket runs on", async () => {
    stubFetch(() => json({}));
    render(<NewTicketPage />);
    fillAndAssign("Add search");
    expect(await screen.findByText("the agent didn't report which branch this ticket runs on")).toBeTruthy();
    expect(h.push).not.toHaveBeenCalled();
  });

  it("disables the form while assigning", async () => {
    const provision = Promise.withResolvers<Response>();
    stubFetch(() => provision.promise);
    render(<NewTicketPage />);
    fillAndAssign("Add search");
    const busy = await screen.findByRole<HTMLButtonElement>("button", { name: "Assigning…" });
    expect(busy.disabled).toBe(true);
    expect(screen.getByPlaceholderText<HTMLInputElement>("Short summary of what this ticket does").disabled).toBe(true);
    expect(screen.getByLabelText<HTMLTextAreaElement>("Description").disabled).toBe(true);
    provision.resolve(json({ branch: "main" }));
    await waitFor(() => expect(h.push).toHaveBeenCalled());
  });
});
