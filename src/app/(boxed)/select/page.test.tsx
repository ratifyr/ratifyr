import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import SelectPage from "./page";

const nav = vi.hoisted(() => ({ push: vi.fn() }));
vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ push: nav.push, refresh: vi.fn() }),
}));
// The banner and the session list fetch their own data; this page only places them.
vi.mock("@/components/SettingsBanner", () => ({ SettingsBanner: () => null }));
vi.mock("@/components/SessionHistory", () => ({
  SessionHistory: ({ owner, repo, sourceBranch }: { owner: string; repo: string; sourceBranch: string }) => (
    <p data-testid="session-history">{`${owner}/${repo}@${sourceBranch}`}</p>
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

function stubFetch(routes: [string, Handler][]) {
  const table = new Map(routes);
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${String(input).split("?")[0]}`;
    const handler = table.get(key);
    if (!handler) throw new Error(`unexpected fetch ${key}`);
    return handler(init);
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
const MIN = 60_000;
const REPOS = [
  { owner: "octo-org", repo: "octo-repo", fullName: "octo-org/octo-repo", private: true, defaultBranch: "main", updatedAt: ago(5 * MIN) },
  { owner: "octo-org", repo: "busy-repo", fullName: "octo-org/busy-repo", private: false, defaultBranch: "trunk", updatedAt: ago(3 * 60 * MIN) },
  { owner: "other-org", repo: "old-repo", fullName: "other-org/old-repo", private: false, defaultBranch: "main", updatedAt: ago(2 * 24 * 60 * MIN) },
  { owner: "other-org", repo: "ancient", fullName: "other-org/ancient", private: false, defaultBranch: "main", updatedAt: "2020-01-02T00:00:00Z" },
  { owner: "other-org", repo: "odd-date", fullName: "other-org/odd-date", private: false, defaultBranch: "main", updatedAt: "not-a-date" },
  { owner: "other-org", repo: "no-date", fullName: "other-org/no-date", private: false, defaultBranch: "main", updatedAt: null },
];

function routes(extra: [string, Handler][] = []) {
  return stubFetch([
    ["GET /api/github/repos", () => json({ repos: REPOS })],
    ["GET /api/sessions/active", () => json({ active: [{ owner: "Octo-Org", repo: "Busy-Repo" }] })],
    ["GET /api/github/branches", () => json({ branches: [{ name: "main" }, { name: "trunk" }, { name: "feature/x" }] })],
    ...extra,
  ]);
}

async function selectRepo(fullName: string) {
  fireEvent.click(await screen.findByText(fullName));
  await screen.findByRole("option", { name: "main" });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  nav.push.mockReset();
});

describe("SelectPage repository list", () => {
  it("lists repositories with visibility, age and a settings link, and filters them", async () => {
    routes();
    render(<SelectPage />);
    expect(screen.getByText("Loading repositories…")).toBeTruthy();
    expect(await screen.findByText("octo-org/octo-repo")).toBeTruthy();

    expect(screen.getByText("private · updated 5m ago")).toBeTruthy();
    expect(screen.getByText("public · updated 3h ago")).toBeTruthy();
    expect(screen.getByText("public · updated 2d ago")).toBeTruthy();
    expect(screen.getByText(`public · updated ${new Date("2020-01-02T00:00:00Z").toLocaleDateString()}`)).toBeTruthy();
    expect(screen.getByText("public · updated not-a-date")).toBeTruthy();
    expect(screen.getAllByText("public")).toHaveLength(1); // no date, no "updated"
    expect(screen.getByLabelText("Settings for octo-org/octo-repo").getAttribute("href")).toBe("/settings/octo-org/octo-repo");

    fireEvent.change(screen.getByPlaceholderText("Filter repositories…"), { target: { value: "  OTHER-org/OLD " } });
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(["other-org/old-repopublic · updated 2d ago"]);
    fireEvent.change(screen.getByPlaceholderText("Filter repositories…"), { target: { value: "nothing-like-this" } });
    expect(screen.getByText("No matches")).toBeTruthy();
  });

  it("marks a repository whose container is running (case-insensitive match)", async () => {
    routes();
    render(<SelectPage />);
    expect(await screen.findByText("● container running")).toBeTruthy();
    expect(screen.getByTitle(/already running for octo-org\/busy-repo/)).toBeTruthy();
  });

  it("asks to connect GitHub, quietly, when the account is not connected", async () => {
    routes([ ["GET /api/github/repos", () => json({ error: "github_not_connected" }, 401)] ]);
    render(<SelectPage />);
    expect(await screen.findByText("Connect your GitHub account above to browse repositories.")).toBeTruthy();
    expect(screen.queryByPlaceholderText("Filter repositories…")).toBeNull();
  });

  it("shows a load failure, including a 401 that is not about GitHub", async () => {
    routes([ ["GET /api/github/repos", () => json({ error: "expired" }, 401)] ]);
    render(<SelectPage />);
    expect(await screen.findByText("Failed to load repositories (401)")).toBeTruthy();
  });

  it("keeps working when the live-container poll fails", async () => {
    routes([ ["GET /api/sessions/active", () => json({}, 500)] ]);
    render(<SelectPage />);
    expect(await screen.findByText("octo-org/busy-repo")).toBeTruthy();
    expect(screen.queryByText("● container running")).toBeNull();
  });

  it("re-polls live containers when the window regains focus", async () => {
    const fn = routes();
    render(<SelectPage />);
    await screen.findByText("● container running");
    const polls = () => fn.mock.calls.filter(([u]) => String(u) === "/api/sessions/active").length;
    const before = polls();
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    expect(polls()).toBe(before + 1);
  });
});

describe("SelectPage branch section", () => {
  it("loads the selected repository's branches, picks its default branch and shows its sessions", async () => {
    const fn = routes();
    render(<SelectPage />);
    expect(screen.getByText("Select a repository to see its branches and sessions.")).toBeTruthy();
    await selectRepo("octo-org/octo-repo");

    expect(fn.mock.calls.map(([u]) => String(u))).toContain("/api/github/branches?owner=octo-org&repo=octo-repo");
    expect(screen.getByRole<HTMLSelectElement>("combobox").value).toBe("main");
    expect(screen.getByTestId("session-history").textContent).toBe("octo-org/octo-repo@main");
    expect(screen.getByText("Open Tickets").getAttribute("href")).toBe("/tickets/octo-org/octo-repo");
    expect(screen.getByText("octo-org/octo-repo").closest('[role="option"]')?.getAttribute("aria-selected")).toBe("true");

    fireEvent.change(screen.getByRole("combobox"), { target: { value: "feature/x" } });
    expect(screen.getByTestId("session-history").textContent).toBe("octo-org/octo-repo@feature/x");
  });

  it("selects a repository from the keyboard", async () => {
    routes();
    render(<SelectPage />);
    const row = (await screen.findByText("other-org/old-repo")).closest('[role="option"]')!;
    fireEvent.keyDown(row, { key: "Tab" });
    expect(row.getAttribute("aria-selected")).toBe("false");
    fireEvent.keyDown(row, { key: "Enter" });
    expect(row.getAttribute("aria-selected")).toBe("true");
  });

  it("starts a new session on the chosen branch and mode", async () => {
    routes();
    render(<SelectPage />);
    await selectRepo("octo-org/octo-repo");
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "feature/x" } });

    fireEvent.click(screen.getByRole("button", { name: "Start new session" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel picker" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(nav.push).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Start new session" }));
    fireEvent.click(screen.getByRole("button", { name: "Pick mode-a" }));
    expect(nav.push).toHaveBeenCalledWith(expect.stringMatching(/^\/workflow\/octo-org\/octo-repo\/[^/]+\/feature\/x\?mode=mode-a$/));
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Starting…" }).disabled).toBe(true);
  });

  it("blocks a new session while the repository's container runs, but not the report", async () => {
    routes();
    render(<SelectPage />);
    await selectRepo("octo-org/busy-repo");
    expect(screen.getByText("A sandbox container is already running for this repository.")).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Start new session" }).disabled).toBe(true);
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Generate Code Health Report" }).disabled).toBe(false);
  });

  it("shows a branch load failure", async () => {
    routes([ ["GET /api/github/branches", () => json({}, 404)] ]);
    render(<SelectPage />);
    fireEvent.click(await screen.findByText("octo-org/octo-repo"));
    expect(await screen.findByText("Failed to load branches (404)")).toBeTruthy();
    expect(screen.getByRole<HTMLSelectElement>("combobox").disabled).toBe(true);
    expect(screen.queryByRole("button", { name: "Start new session" })).toBeNull();
  });
});

describe("SelectPage Code Health Report", () => {
  it("opens a tab synchronously and points it at the new report job", async () => {
    const tab = { location: { href: "" }, close: vi.fn() };
    const open = vi.spyOn(window, "open").mockReturnValue(tab as unknown as Window);
    const fn = routes([ ["POST /api/health-reports", () => json({ job_id: "job-1" })] ]);
    render(<SelectPage />);
    await selectRepo("octo-org/octo-repo");

    fireEvent.click(screen.getByRole("button", { name: "Generate Code Health Report" }));
    expect(open).toHaveBeenCalledWith("", "_blank");
    expect(screen.getByRole("button", { name: "Starting scan…" })).toBeTruthy();
    await waitFor(() => expect(tab.location.href).toBe("/reports/octo-org/octo-repo/job-1"));

    const post = fn.mock.calls.find(([u]) => String(u) === "/api/health-reports");
    expect(JSON.parse(String(post?.[1]?.body))).toEqual({ owner: "octo-org", repo: "octo-repo", branch: "main" });
    expect(await screen.findByRole("button", { name: "Generate Code Health Report" })).toBeTruthy();
  });

  it("navigates this tab when the popup was blocked", async () => {
    vi.spyOn(window, "open").mockReturnValue(null);
    routes([ ["POST /api/health-reports", () => json({ job_id: "job-2" })] ]);
    render(<SelectPage />);
    await selectRepo("octo-org/octo-repo");
    fireEvent.click(screen.getByRole("button", { name: "Generate Code Health Report" }));
    await waitFor(() => expect(nav.push).toHaveBeenCalledWith("/reports/octo-org/octo-repo/job-2"));
  });

  it("closes the blank tab and shows the agent's reason when the job cannot start", async () => {
    const tab = { location: { href: "" }, close: vi.fn() };
    vi.spyOn(window, "open").mockReturnValue(tab as unknown as Window);
    routes([ ["POST /api/health-reports", () => json({ detail: "A report is already running for this repo" }, 409)] ]);
    render(<SelectPage />);
    await selectRepo("octo-org/octo-repo");
    fireEvent.click(screen.getByRole("button", { name: "Generate Code Health Report" }));
    expect(await screen.findByText("A report is already running for this repo")).toBeTruthy();
    expect(tab.close).toHaveBeenCalled();
    expect(tab.location.href).toBe("");
  });

  it("falls back to the status when the answer has no job id", async () => {
    vi.spyOn(window, "open").mockReturnValue(null);
    routes([ ["POST /api/health-reports", () => new Response("gateway error", { status: 502 })] ]);
    render(<SelectPage />);
    await selectRepo("octo-org/octo-repo");
    fireEvent.click(screen.getByRole("button", { name: "Generate Code Health Report" }));
    expect(await screen.findByText("couldn't start report (502)")).toBeTruthy();
    expect(nav.push).not.toHaveBeenCalled();
  });
});
