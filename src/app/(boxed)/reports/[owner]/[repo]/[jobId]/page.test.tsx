import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
import HealthReportPage from "./page";

vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }),
  useParams: () => ({ owner: "octo-org", repo: "octo-repo", jobId: "job%201" }),
}));

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status });
}

const JOB = {
  job_id: "job 1",
  owner: "octo-org",
  repo: "octo-repo",
  branch: "main",
  status: "running",
  error: null,
  html: null,
  notice: null,
  sarif: null,
  sbom: null,
};

/** Answers each poll with the next job state (the last one repeats). */
function stubJobs(...answers: (Record<string, unknown> | Response)[]) {
  let i = 0;
  const fn = vi.fn(async () => {
    const next = answers[Math.min(i++, answers.length - 1)];
    return next instanceof Response ? next : json(next);
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

beforeEach(() => {
  // Only the page's own clocks are faked: testing-library's waits keep the real setTimeout.
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("HealthReportPage", () => {
  it("shows progress with the elapsed time while the job runs, polling every 15s until it settles", async () => {
    const fn = stubJobs(JOB, JOB, { ...JOB, status: "completed", html: "<p>report</p>", sarif: { runs: [] }, sbom: null });
    render(<HealthReportPage />);
    expect(screen.getByRole("heading", { name: "Generating Code Health Report…" })).toBeTruthy();
    expect(fn).toHaveBeenCalledWith("/api/health-reports/job%201");
    expect(await screen.findByText(/octo-org\/octo-repo@main/)).toBeTruthy();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    expect(screen.getByText(/Elapsed: 0m 5s\./)).toBeTruthy();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000); // 15s: second poll, still running
    });
    expect(fn).toHaveBeenCalledTimes(2);
    expect(screen.getByText(/Elapsed: 0m 15s\./)).toBeTruthy();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_000); // 30s: completed
    });
    expect(await screen.findByTitle("Metrics report")).toBeTruthy();
    expect(screen.getByTitle("Metrics report").getAttribute("src")).toBe("/api/health-reports/job%201?format=page");
    expect(screen.getByText("Download report").getAttribute("href")).toBe("/api/health-reports/job%201?format=html");
    expect(screen.getByText("Download SARIF").getAttribute("href")).toBe("/api/health-reports/job%201?format=sarif");
    expect(screen.queryByText("Download SBOM")).toBeNull(); // no SBOM in this job

    // A settled job is never polled again, neither on the interval nor on focus.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
      window.dispatchEvent(new Event("focus"));
    });
    expect(fn).toHaveBeenCalledTimes(3);
  });

  it("re-polls a running job when the window regains focus", async () => {
    const fn = stubJobs({ ...JOB, status: "queued", branch: "" });
    render(<HealthReportPage />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.getByText(/^octo-org\/octo-repo — every static analysis tool runs/)).toBeTruthy();
    await act(async () => {
      window.dispatchEvent(new Event("focus"));
    });
    expect(fn).toHaveBeenCalledTimes(2);
  });

  it("offers every download the job carries", async () => {
    stubJobs({ ...JOB, status: "completed", html: "<p>r</p>", sarif: { runs: [] }, sbom: { components: [] } });
    render(<HealthReportPage />);
    expect(await screen.findByText("Download SBOM")).toBeTruthy();
    expect(screen.getByText("Download SBOM").getAttribute("href")).toBe("/api/health-reports/job%201?format=sbom");
    expect(screen.getAllByRole("link").map((a) => a.hasAttribute("download"))).toEqual([true, true, true]);
  });

  it("shows the failure the agent reports", async () => {
    stubJobs({ ...JOB, status: "failed", error: "Sandbox could not start" });
    render(<HealthReportPage />);
    expect(await screen.findByRole("heading", { name: "Report generation failed" })).toBeTruthy();
    expect(screen.getByText("Sandbox could not start")).toBeTruthy();
  });

  it("shows the server's notice for a completed job stored before the report format", async () => {
    stubJobs({ ...JOB, status: "completed", notice: "This report predates the new format." });
    render(<HealthReportPage />);
    expect(await screen.findByText("This report predates the new format.")).toBeTruthy();
  });

  it("says a completed job produced nothing when there is neither report nor notice", async () => {
    stubJobs({ ...JOB, status: "completed" });
    render(<HealthReportPage />);
    expect(await screen.findByText("Report completed but produced no data.")).toBeTruthy();
  });

  it("shows a failed poll, and recovers on the next one", async () => {
    stubJobs(json({}, 404), { ...JOB, status: "failed", error: "gone" });
    render(<HealthReportPage />);
    expect(await screen.findByText("Failed to load report (404)")).toBeTruthy();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_000);
    });
    expect(await screen.findByText("gone")).toBeTruthy();
    expect(screen.queryByText("Failed to load report (404)")).toBeNull();
  });
});
