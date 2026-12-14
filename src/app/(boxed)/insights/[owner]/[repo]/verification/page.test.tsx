import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import VerificationInsightsPage from "./page";

vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }),
  useParams: () => ({ owner: "octo-org", repo: "octo-repo" }),
}));

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status });
}

const check = (id: string, label: string) => ({ id, label, description: "", mode: "blocking", condition: "", needs_audit: false });

/** A neutral two-stage descriptor; the labels are what the page must show instead of raw ids. */
const DESCRIPTOR = {
  tabs: [
    {
      id: "tab-1",
      view: "generic",
      label: "Tab one",
      enable_after: [],
      focus_on: [],
      stages: [
        { key: "stage-a", label: "Stage A", description: "", gate: { id: "gate-a", policy: {}, checks: [check("check-a", "Check A")] } },
        { key: "stage-b", label: "Stage B", description: "", gate: null },
      ],
    },
  ],
  order: ["stage-a", "stage-b"],
  modes: [{ id: "mode-a", label: "Mode A", default: true, blurb: "", speed_cost: "", best_for: "", badge: null }],
  mode_picker: [],
  rebuild_placements: [],
  failure_stage_map: {},
  retry_in_place_failures: [],
  legacy_labels: {},
  wrapper_checks: [check("wrap-1", "Wrapper check")],
};

const INSIGHTS = {
  checks: [
    { check_id: "check-a", stage: "stage-a", runs: 10, fails: 4, infra: 1, fail_rate: 0.4, last_failed: "2026-11-02T10:00:00Z" },
    { check_id: "wrap-1", stage: "stage-b", runs: 3, fails: 0, infra: 0, fail_rate: 0, last_failed: null },
    { check_id: "gone-1", stage: "stage-a", runs: 2, fails: 1, infra: 0, fail_rate: 0.5, last_failed: null },
  ],
  // Out of run order on purpose: the page sorts by the descriptor's order.
  stages: [
    { stage: "stage-b", avg_attempts_to_pass: null, sessions: 2 },
    { stage: "stage-a", avg_attempts_to_pass: 1.25, sessions: 5 },
  ],
};

function stubFetch(pipeline: () => Response, insights: (url: string) => Response) {
  const fn = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/api/pipeline") return pipeline();
    if (url.startsWith("/api/repos/octo-org/octo-repo/verify-insights?")) return insights(url);
    throw new Error(`unexpected fetch ${url}`);
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

const table = (heading: string) => {
  const el = screen.getByRole("heading", { name: heading }).parentElement?.querySelector("table");
  if (!el) throw new Error(`no table under ${heading}`);
  return [...el.querySelectorAll("tbody tr")].map((tr) => [...tr.querySelectorAll("td")].map((td) => td.textContent));
};

afterEach(() => {
  vi.unstubAllGlobals();
});

// The pipeline descriptor is cached module-wide once loaded, so the no-pipeline case runs first.
describe("VerificationInsightsPage", () => {
  it("shows raw ids while the pipeline descriptor is unavailable", async () => {
    stubFetch(() => json({}, 503), () => json(INSIGHTS));
    render(<VerificationInsightsPage />);
    expect(screen.getByText("Loading…")).toBeTruthy();
    await screen.findByText("Checks ranked by fail rate");
    const rows = table("Checks ranked by fail rate");
    expect(rows[0].slice(0, 2)).toEqual(["check-acheck-a", "stage-a"]);
    expect(rows[2][0]).toBe("gone-1gone-1"); // not "retired" without a descriptor to judge by
  });

  it("labels checks and stages from the descriptor and ranks the numbers as given", async () => {
    stubFetch(() => json(DESCRIPTOR), () => json(INSIGHTS));
    render(<VerificationInsightsPage />);
    expect(screen.getByRole("heading", { name: "Verification insights — octo-org/octo-repo" })).toBeTruthy();
    expect(screen.getByText("← Back to tickets").getAttribute("href")).toBe("/tickets/octo-org/octo-repo");

    await screen.findByText("Check A");
    expect(table("Checks ranked by fail rate")).toEqual([
      ["Check Acheck-a", "Stage A", "10", "4", "1", "40%", new Date("2026-11-02T10:00:00Z").toLocaleString()],
      ["Wrapper checkwrap-1", "Stage B", "3", "0", "0", "0%", "—"],
      ["retired check (gone-1)gone-1", "Stage A", "2", "1", "0", "50%", "—"],
    ]);
    expect(table("Average attempts to pass, per stage")).toEqual([
      ["Stage A", "1.3", "5"],
      ["Stage B", "never passed", "2"],
    ]);
  });

  it("re-queries with the chosen mode and start date", async () => {
    const fn = stubFetch(() => json(DESCRIPTOR), () => json(INSIGHTS));
    render(<VerificationInsightsPage />);
    const mode = await screen.findByRole<HTMLSelectElement>("combobox");
    await within(mode).findByRole("option", { name: "Mode A" });

    fireEvent.change(mode, { target: { value: "mode-a" } });
    fireEvent.change(screen.getByLabelText("Since"), { target: { value: "2026-11-01" } });

    const insightUrls = () => fn.mock.calls.map(([u]) => String(u)).filter((u) => u.includes("verify-insights"));
    await waitFor(() =>
      expect(insightUrls()).toContain("/api/repos/octo-org/octo-repo/verify-insights?mode=mode-a&since=2026-11-01"),
    );
    expect(insightUrls()[0]).toBe("/api/repos/octo-org/octo-repo/verify-insights?");
  });

  it("says when nothing is recorded for the filter", async () => {
    stubFetch(() => json(DESCRIPTOR), () => json({ checks: [], stages: [] }));
    render(<VerificationInsightsPage />);
    expect(await screen.findByText("No verify attempts recorded for this filter yet.")).toBeTruthy();
    expect(screen.getByText("Nothing recorded yet.")).toBeTruthy();
  });

  it("shows the agent's reason, or the status, when the insights cannot load", async () => {
    stubFetch(() => json(DESCRIPTOR), () => json({ detail: "No access to this repository" }, 403));
    render(<VerificationInsightsPage />);
    expect(await screen.findByText("No access to this repository")).toBeTruthy();
    expect(screen.queryByText("Loading…")).toBeNull();
  });

  it("falls back to the status when the failure has no JSON", async () => {
    stubFetch(() => json(DESCRIPTOR), () => new Response("bad gateway", { status: 502 }));
    render(<VerificationInsightsPage />);
    expect(await screen.findByText("failed to load (502)")).toBeTruthy();
  });

  it("names a network failure generically", async () => {
    stubFetch(
      () => json(DESCRIPTOR),
      () => {
        throw "offline";
      },
    );
    render(<VerificationInsightsPage />);
    expect(await screen.findByText("failed to load")).toBeTruthy();
  });
});
