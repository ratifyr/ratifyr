import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { ReportView, type ReportViewProps } from "./ReportView";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";
import type { DeltaSummary } from "@/lib/workflow-types";

function renderReport(props: ReportViewProps = {}, threadId = "thread/1") {
  return render(
    <WorkflowThreadProvider threadId={threadId}>
      <ReportView {...props} />
    </WorkflowThreadProvider>,
  );
}

let fetchMock: ReturnType<typeof vi.fn>;
function answer(body: unknown, status = 200) {
  fetchMock.mockResolvedValue(new Response(JSON.stringify(body), { status }));
}

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const DELTA: DeltaSummary = {
  fixed_count: 4,
  introduced_count: 1,
  severity_changed: 2,
  net_change: {},
  baseline_commit: "abc123",
  metrics: {
    health_score: { from: 60, to: 72, delta: 12, direction: "improved" },
    duplication_percent: { from: 2, to: 3, delta: 1, direction: "regressed" },
    mean_ccn: { from: 4, to: 4, delta: 0, direction: "neutral" },
  },
};

describe("ReportView", () => {
  it("fetches this session's report and frames its sealed page in the sandboxed frame", async () => {
    answer({ html: "<html><body>Report body</body></html>" });
    renderReport();
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/thread%2F1/metrics-report");
    expect(screen.getByText("Loading the report…")).toBeTruthy();
    const frame = await screen.findByTitle("Metrics report");
    expect(frame.getAttribute("src")).toBe("/api/sessions/thread%2F1/metrics-report/page");
    expect(frame.getAttribute("srcdoc")).toBeNull();
    expect(frame.getAttribute("sandbox")).toBe("allow-popups allow-popups-to-escape-sandbox");
  });

  it("shows the server's notice when no report is stored", async () => {
    answer({ html: null, notice: "The report is written when the run finishes." });
    renderReport();
    expect(await screen.findByText("The report is written when the run finishes.")).toBeTruthy();
    expect(screen.queryByTitle("Metrics report")).toBeNull();
  });

  it("links the notice to a legacy exit report when the server sends one", async () => {
    answer({ html: null, notice: "Open the old exit report", legacy_href: "/raw/EXIT-REPORT.md" });
    renderReport();
    const link = await screen.findByText("Open the old exit report");
    expect(link.tagName).toBe("A");
    expect(link.getAttribute("href")).toBe("/raw/EXIT-REPORT.md");
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("says the report could not be loaded on a failed or empty answer", async () => {
    answer({ detail: "boom" }, 500);
    renderReport();
    expect(await screen.findByText("The report could not be loaded.")).toBeTruthy();
  });

  it("treats an empty body as nothing to show", async () => {
    answer({});
    renderReport();
    expect(await screen.findByText("The report could not be loaded.")).toBeTruthy();
  });

  it("refetches when the report stage's status changes", async () => {
    answer({ notice: "pending" });
    const { rerender } = renderReport({ metricsExitStatus: "drafting" });
    await screen.findByText("pending");
    answer({ html: "<p>done</p>" });
    rerender(
      <WorkflowThreadProvider threadId="thread/1">
        <ReportView metricsExitStatus="approved" />
      </WorkflowThreadProvider>,
    );
    expect(await screen.findByTitle("Metrics report")).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("renders the delta table with each metric's direction and the findings rollup", async () => {
    answer({ notice: "n" });
    renderReport({ deltaSummary: DELTA });
    await screen.findByText("n");
    const row = screen.getByText("health_score").closest("tr")!;
    expect(Array.from(row.cells).map((c) => c.textContent)).toEqual(["health_score", "60", "72", "12 (improved)"]);
    expect(screen.getByText("duplication_percent").closest("tr")?.cells[3].textContent).toBe("1 (regressed)");
    expect(screen.getByText("mean_ccn").closest("tr")?.cells[3].textContent).toBe("0 (neutral)");
    expect(screen.getByText("Findings: 4 fixed, 1 introduced, 2 severity-changed.")).toBeTruthy();
  });

  it("explains a missing baseline and an unrecorded production", async () => {
    answer({ notice: "n" });
    renderReport({ deltaSummary: null, filesChanged: {} });
    await screen.findByText("n");
    expect(screen.getByText("No baseline recorded for this repository -- nothing to diff.")).toBeTruthy();
    expect(screen.getByText("Not recorded for this run.")).toBeTruthy();
    expect(screen.queryByText("E2E Screenshots")).toBeNull();
  });

  it("shows only the rollup when the delta carries no metric rows", async () => {
    answer({ notice: "n" });
    renderReport({ deltaSummary: { ...DELTA, metrics: {} } });
    await screen.findByText("n");
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByText(/Findings: 4 fixed/)).toBeTruthy();
  });

  it("shows the diff stat and commit log of what was produced", async () => {
    answer({ notice: "n" });
    renderReport({ filesChanged: { stat: " 3 files changed, 40 insertions(+)", commits: "abc123 feat: login" } });
    await screen.findByText("n");
    expect(screen.getByText("3 files changed, 40 insertions(+)", { exact: false }).tagName).toBe("PRE");
    expect(screen.getByText("abc123 feat: login").tagName).toBe("PRE");
  });

  it("opens a screenshot full size in a dialog and closes it on a backdrop click", async () => {
    // jsdom's <dialog> has no modal support; stand in for the two methods the grid calls.
    const showModal = vi.fn();
    const close = vi.fn();
    Object.assign(HTMLDialogElement.prototype, { showModal, close });
    answer({ notice: "n" });
    renderReport({ screenshotUrls: ["/raw/shot-1.png", "/raw/shot-2.png"] });
    await screen.findByText("n");
    expect(screen.getByText("E2E Screenshots")).toBeTruthy();
    const buttons = screen.getAllByRole("button", { name: "View screenshot full size" });
    expect(buttons).toHaveLength(2);
    expect(screen.queryByAltText("E2E screenshot, full size")).toBeNull();

    fireEvent.click(buttons[1]);
    expect(showModal).toHaveBeenCalledTimes(1);
    const full = screen.getByAltText("E2E screenshot, full size");
    expect(full.getAttribute("src")).toBe("/raw/shot-2.png");

    fireEvent.click(full); // a click inside the image is not the backdrop
    expect(close).not.toHaveBeenCalled();
    fireEvent.click(full.closest("dialog")!);
    expect(close).toHaveBeenCalledTimes(1);
  });
});
