import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { PipelineDescriptor } from "@/lib/pipeline";
import type { Session } from "@/lib/session-types";
import { SessionHistory } from "./SessionHistory";

const router = vi.hoisted(() => ({ push: vi.fn(), refresh: vi.fn() }));
vi.mock("next/navigation", () => ({ usePathname: () => "/", useRouter: () => router }));

const DESCRIPTOR = {
  tabs: [
    {
      id: "tab-1", view: "build", label: "Build", enable_after: [], focus_on: [],
      stages: [
        { key: "stage-a", label: "Stage A", description: "", gate: null },
        { key: "stage-b", label: "Stage B", description: "", gate: null },
        { key: "stage-c", label: "Stage C", description: "", gate: null },
      ],
    },
  ],
  order: ["stage-a", "stage-b", "stage-c"],
  modes: [], mode_picker: [], rebuild_placements: [], failure_stage_map: {}, retry_in_place_failures: [],
  legacy_labels: {}, wrapper_checks: [],
} satisfies PipelineDescriptor;

function session(id: string, over: Partial<Session> = {}): Session {
  return {
    session_id: id, owner: "acme", repo: "shop", user_login: "dana", title: `Ticket ${id}`,
    source_branch: "main", work_branch: `ratifyr/${id}`, run_id: "run-1", current_stage: "stage-b",
    status: "in_progress", awaiting_gate: false, started_at: "2026-12-01 10:00", ended_at: null,
    merge_ready: null, pr_title: null, pr_url: null, failure_stage: null, failure_type: null, failure_message: null,
    container_alive: false, run_active: false, interrupted: false, finished_with_verdict: false,
    ...over,
  };
}

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;
let routes: Record<string, Handler>;
let fetchMock: ReturnType<typeof vi.fn>;

function serveList(sessions: Session[] | Handler) {
  routes["/api/sessions/list"] = typeof sessions === "function" ? sessions : () => Response.json({ sessions });
}

beforeEach(() => {
  routes = {};
  routes["/api/pipeline"] = () => Response.json(DESCRIPTOR);
  fetchMock = vi.fn(async (input: string, init?: RequestInit) => {
    const handler = routes[input.split("?")[0]];
    if (!handler) throw new Error(`unexpected fetch ${input}`);
    return handler(input, init);
  });
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  router.push.mockReset();
});

const row = (title: string) => screen.getByText(title).closest("li") as HTMLElement;
const listUrl = () => fetchMock.mock.calls.map(([u]) => u as string).find((u) => u.startsWith("/api/sessions/list"))!;

describe("SessionHistory on /select (one branch)", () => {
  it("loads the branch's sessions and reports whether any is in progress", async () => {
    serveList([session("a1"), session("c1", { status: "completed" })]);
    const onInProgressChange = vi.fn();
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" onInProgressChange={onInProgressChange} />);
    expect(screen.getByText("Sessions on this branch")).toBeTruthy();
    expect(screen.getByText("Loading tickets…")).toBeTruthy();

    expect(await screen.findByText("Ticket a1")).toBeTruthy();
    expect(screen.queryByText("Loading tickets…")).toBeNull();
    expect(onInProgressChange).toHaveBeenCalledWith(true);
    expect(new URLSearchParams(listUrl().split("?")[1]).get("source_branch")).toBe("main");
    // One flat list: no Active/Past split, and no per-row branch name.
    expect(screen.queryByText("Active")).toBeNull();
    expect(row("Ticket a1").textContent).toContain("dana · started 2026-12-01 10:00 · ended —");
    expect(row("Ticket a1").textContent).not.toContain("· main");
  });

  it("labels in-progress rows by what the run is actually doing", async () => {
    serveList([
      session("r", { run_active: true }),
      session("g", { awaiting_gate: true }),
      session("i", { interrupted: true }),
      session("p"),
      session("x", { status: "rejected", ended_at: "2026-12-02 09:00" }),
    ]);
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" />);
    await screen.findByText("Ticket r");
    expect(row("Ticket r").textContent).toContain("Active");
    expect(row("Ticket g").textContent).toContain("Awaiting review");
    expect(row("Ticket i").textContent).toContain("Interrupted");
    expect(row("Ticket p").textContent).toContain("In progress");
    expect(row("Ticket x").textContent).toContain("rejected");
    expect(row("Ticket x").textContent).toContain("ended 2026-12-02 09:00");
  });

  it("shows pipeline progress from the descriptor for in-progress rows", async () => {
    serveList([
      session("b"),
      session("n", { current_stage: null }),
      session("u", { current_stage: "stage-zz" }),
    ]);
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" />);
    await screen.findByText("Ticket b");
    expect(await within(row("Ticket b")).findByText("Stage 2 of 3: Stage B")).toBeTruthy();
    expect(within(row("Ticket n")).getByText("Starting…")).toBeTruthy();
    expect(within(row("Ticket u")).getByText("stage-zz")).toBeTruthy();
  });

  it("shows a failed or rejected run's recorded failure", async () => {
    serveList([
      session("f", { status: "failed", failure_stage: "stage-b", failure_type: "verify", failure_message: "tests red" }),
      session("q", { status: "failed" }),
    ]);
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" />);
    await screen.findByText("Ticket f");
    expect(screen.getByText("stage-b: verify — tests red")).toBeTruthy();
    expect(row("Ticket q").querySelector("p")).toBeNull();
  });

  it("routes each kind of row to the right action", async () => {
    serveList([
      session("dead", { status: "failed" }),
      session("verdict", { status: "failed", finished_with_verdict: true }),
      session("live", { container_alive: true, source_branch: "dev" }),
      session("gone"),
      session("done", { status: "completed", pr_url: "https://github.com/acme/shop/pull/7" }),
    ]);
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" />);
    await screen.findByText("Ticket dead");

    fireEvent.click(within(row("Ticket dead")).getByText("Open to resume"));
    expect(router.push).toHaveBeenLastCalledWith("/workflow/acme/shop/dead/main?resume=1");
    fireEvent.click(within(row("Ticket gone")).getByText("Open to resume"));
    expect(router.push).toHaveBeenLastCalledWith("/workflow/acme/shop/gone/main?resume=1");

    expect(within(row("Ticket verdict")).queryByText("Open to resume")).toBeNull();
    fireEvent.click(within(row("Ticket verdict")).getByText("View report"));
    expect(router.push).toHaveBeenLastCalledWith("/workflow/acme/shop/verdict/main");

    fireEvent.click(within(row("Ticket live")).getByText("Reattach"));
    expect(router.push).toHaveBeenLastCalledWith("/workflow/acme/shop/live/dev");

    fireEvent.click(within(row("Ticket done")).getByText("View report"));
    expect(router.push).toHaveBeenLastCalledWith("/workflow/acme/shop/done/main");
    expect(within(row("Ticket done")).getByText("View PR").getAttribute("href")).toBe("https://github.com/acme/shop/pull/7");
    expect(within(row("Ticket done")).queryByText("Open support issue")).toBeNull();
  });

  it("stops a live container after confirmation and shows it stopped", async () => {
    serveList([session("live", { container_alive: true })]);
    routes["/api/sessions/terminate"] = () => new Response(null, { status: 200 });
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" />);
    await screen.findByText("Ticket live");

    fireEvent.click(within(row("Ticket live")).getByTitle("Click to stop this session's dev-tool container"));
    await waitFor(() => expect(within(row("Ticket live")).getByText("Stopped")).toBeTruthy());
    expect(confirm).toHaveBeenCalled();
    const [, init] = fetchMock.mock.calls.find(([u]) => u === "/api/sessions/terminate")!;
    expect(JSON.parse(String((init as RequestInit).body))).toEqual({ sessionId: "live" });
    // A dead container offers Resume instead of Reattach.
    expect(within(row("Ticket live")).getByText("Open to resume")).toBeTruthy();
  });

  it("keeps the container when the stop is declined", async () => {
    serveList([session("live", { container_alive: true })]);
    vi.spyOn(window, "confirm").mockReturnValue(false);
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" />);
    await screen.findByText("Ticket live");
    fireEvent.click(within(row("Ticket live")).getByTitle("Click to stop this session's dev-tool container"));
    await act(async () => {});
    expect(within(row("Ticket live")).getByText("Connected")).toBeTruthy();
    expect(fetchMock.mock.calls.some(([u]) => u === "/api/sessions/terminate")).toBe(false);
  });
});

describe("SessionHistory support issues", () => {
  async function clickSupport(response: Handler) {
    serveList([session("f", { status: "failed" })]);
    routes["/api/sessions/support-issue"] = response;
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" />);
    await screen.findByText("Ticket f");
    fireEvent.click(screen.getByText("Open support issue"));
  }

  it("opens the filed issue in a new tab", async () => {
    const open = vi.spyOn(window, "open").mockReturnValue(null);
    await clickSupport(() => Response.json({ url: "https://github.com/acme/support/issues/3" }));
    await waitFor(() => expect(open).toHaveBeenCalledWith("https://github.com/acme/support/issues/3", "_blank", "noreferrer"));
    const [, init] = fetchMock.mock.calls.find(([u]) => u === "/api/sessions/support-issue")!;
    expect(JSON.parse(String((init as RequestInit).body))).toEqual({ sessionId: "f" });
    expect(screen.getByText("Open support issue")).toBeTruthy();
  });

  it("explains a missing support repo", async () => {
    await clickSupport(() => Response.json({ detail: "no repo" }, { status: 409 }));
    expect(await screen.findByText("No support repo configured — set one in organization settings.")).toBeTruthy();
  });

  it("shows the server's detail, else the status", async () => {
    await clickSupport(() => Response.json({ detail: "GitHub said no" }, { status: 502 }));
    expect(await screen.findByText("GitHub said no")).toBeTruthy();
  });

  it("falls back to the status code without a detail", async () => {
    await clickSupport(() => Response.json({}, { status: 500 }));
    expect(await screen.findByText("Could not open support issue (500)")).toBeTruthy();
  });

  it("names the status, not a network error, when the server's answer is not JSON", async () => {
    await clickSupport(() => new Response("<html>Bad gateway</html>", { status: 502 }));
    expect(await screen.findByText("Could not open support issue (502)")).toBeTruthy();
  });

  it("reports a network failure", async () => {
    await clickSupport(() => {
      throw new TypeError("Failed to fetch");
    });
    expect(await screen.findByText("Could not open support issue: network error")).toBeTruthy();
  });
});

describe("SessionHistory delete", () => {
  async function clickDelete(confirmed: boolean, response?: Handler) {
    serveList([session("d", { status: "completed", title: "Old ticket" })]);
    if (response) routes["/api/sessions/delete"] = response;
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(confirmed);
    render(<SessionHistory owner="acme" repo="shop" sourceBranch="main" />);
    await screen.findByText("Old ticket");
    fireEvent.click(screen.getByText("Delete"));
    return confirm;
  }

  it("does nothing when the confirmation is declined", async () => {
    const confirm = await clickDelete(false);
    expect(String(confirm.mock.calls[0][0])).toContain('Delete "Old ticket"?');
    expect(String(confirm.mock.calls[0][0])).toContain("(ratifyr/d)");
    expect(screen.getByText("Old ticket")).toBeTruthy();
    expect(fetchMock.mock.calls.some(([u]) => u === "/api/sessions/delete")).toBe(false);
  });

  it("removes the row once the server deletes it", async () => {
    await clickDelete(true, () => Response.json({}));
    await waitFor(() => expect(screen.queryByText("Old ticket")).toBeNull());
    expect(screen.getByText("No sessions yet for this repository/branch.")).toBeTruthy();
  });

  it("keeps the row and shows why a delete failed", async () => {
    await clickDelete(true, () => Response.json({ detail: "branch is protected" }, { status: 409 }));
    expect(await screen.findByText("branch is protected")).toBeTruthy();
    expect(screen.getByText("Old ticket")).toBeTruthy();
    expect(screen.getByText("Delete")).toBeTruthy();
  });

  it("names the status, not a network error, when the server's answer is not JSON", async () => {
    await clickDelete(true, () => new Response("<html>Bad gateway</html>", { status: 502 }));
    expect(await screen.findByText("Delete failed (502)")).toBeTruthy();
  });

  it("falls back to the status code, then to a network message", async () => {
    await clickDelete(true, () => Response.json({}, { status: 500 }));
    expect(await screen.findByText("Delete failed (500)")).toBeTruthy();
    routes["/api/sessions/delete"] = () => {
      throw new TypeError("Failed to fetch");
    };
    fireEvent.click(screen.getByText("Delete"));
    expect(await screen.findByText("Delete failed: network error")).toBeTruthy();
  });
});

describe("SessionHistory on the repo-scoped Tickets page", () => {
  it("splits tickets into Active and Past and names each row's branch", async () => {
    serveList([session("a1", { source_branch: "feature/x" }), session("c1", { status: "completed" })]);
    render(<SessionHistory owner="acme" repo="shop" />);
    await screen.findByText("Ticket a1");
    expect(screen.queryByText("Sessions on this branch")).toBeNull();
    expect(listUrl()).not.toContain("source_branch");

    const active = screen.getByText("Active").parentElement as HTMLElement;
    const past = screen.getByText("Past").parentElement as HTMLElement;
    expect(within(active).getByText("Ticket a1")).toBeTruthy();
    expect(within(past).getByText("Ticket c1")).toBeTruthy();
    expect(row("Ticket a1").textContent).toContain("· feature/x");
  });

  it("says when a section is empty", async () => {
    serveList([session("c1", { status: "completed" })]);
    render(<SessionHistory owner="acme" repo="shop" />);
    expect(await screen.findByText("No open ticket right now.")).toBeTruthy();
    repoll([session("a1")]);
    expect(await screen.findByText("No past tickets yet.")).toBeTruthy();
  });

  it("says when the repository has no tickets at all", async () => {
    const onInProgressChange = vi.fn();
    serveList([]);
    render(<SessionHistory owner="acme" repo="shop" onInProgressChange={onInProgressChange} />);
    expect(await screen.findByText("No tickets yet for this repository.")).toBeTruthy();
    expect(onInProgressChange).toHaveBeenCalledWith(false);
  });

  it("shows a failed load, and clears it on the next successful poll", async () => {
    serveList(() => new Response(null, { status: 503 }));
    render(<SessionHistory owner="acme" repo="shop" />);
    expect(await screen.findByText("Failed to load session history (503)")).toBeTruthy();
    expect(screen.queryByText("Loading tickets…")).toBeNull();

    serveList([session("a1")]);
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    expect(await screen.findByText("Ticket a1")).toBeTruthy();
    expect(screen.queryByText("Failed to load session history (503)")).toBeNull();
  });
});

/** Serves a new list and fires the window-focus repoll. */
function repoll(sessions: Session[]) {
  serveList(sessions);
  act(() => {
    window.dispatchEvent(new Event("focus"));
  });
}
