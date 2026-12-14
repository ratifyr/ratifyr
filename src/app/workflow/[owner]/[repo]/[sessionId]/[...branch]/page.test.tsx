import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";

// An async server component (Next 16: params and searchParams are Promises). The test awaits the
// function, then renders the element it returns with the client pieces stubbed, so the page's own
// decisions -- auth, ownership, the pipeline, the committed report -- are what is under test.
const h = vi.hoisted(() => ({
  e2e: false,
  redirect: vi.fn((url: string) => {
    throw new Error(`NEXT_REDIRECT ${url}`);
  }),
}));
vi.mock("next/navigation", () => ({ redirect: h.redirect }));
vi.mock("@/auth", () => ({ auth: vi.fn() }));
vi.mock("@/lib/e2e", () => ({
  E2E_GITHUB_ID: "e2e-user",
  get E2E_MODE() {
    return h.e2e;
  },
}));
vi.mock("@/lib/agent-client", () => ({ agentFetch: vi.fn() }));
vi.mock("@/lib/github", () => ({ getOctokit: vi.fn(async () => ({ id: "octokit" })), readRepoFile: vi.fn() }));
vi.mock("@/lib/session-access", () => ({ lookupSessionWithAuthorization: vi.fn() }));
vi.mock("@/components/AppShell", () => ({ AppShell: vi.fn(() => <div data-testid="app-shell" />) }));
vi.mock("@/components/SandboxSessionBoot", () => ({ SandboxSessionBoot: vi.fn(() => null) }));
const passthrough = ({ children }: { children: ReactNode }) => children;
vi.mock("@/lib/workflow-thread-context", () => ({
  WorkflowThreadProvider: vi.fn(({ children }: { children: ReactNode }) => children),
}));
vi.mock("@/lib/sandbox-status-context", () => ({ SandboxStatusProvider: passthrough }));
vi.mock("@/lib/run-activity-context", () => ({ RunActivityProvider: passthrough }));
vi.mock("@/lib/pipeline", () => ({ PipelineProvider: vi.fn(({ children }: { children: ReactNode }) => children) }));
vi.mock("../../../../providers", () => ({ WorkflowProviders: passthrough }));

const { auth } = await import("@/auth");
const { agentFetch } = await import("@/lib/agent-client");
const { readRepoFile } = await import("@/lib/github");
const { lookupSessionWithAuthorization } = await import("@/lib/session-access");
const { AppShell } = await import("@/components/AppShell");
const { SandboxSessionBoot } = await import("@/components/SandboxSessionBoot");
const { WorkflowThreadProvider } = await import("@/lib/workflow-thread-context");
const { PipelineProvider } = await import("@/lib/pipeline");
const { default: WorkflowPage, generateMetadata } = await import("./page");

const DESCRIPTOR = { tabs: [], order: ["stage-a"] };
const ROW = {
  session_id: "id:1",
  owner: "octo-org",
  repo: "octo-repo",
  status: "in_progress",
  run_id: null as string | null,
  work_branch: "ai-dev-workflow/id-1",
};

type Lookup = { kind: "not_found" } | { kind: "denied" } | { kind: "authorized"; session: Record<string, unknown> };

function arrange({
  session = { githubId: "gh-1" } as Record<string, unknown> | null,
  lookup = { kind: "not_found" } as Lookup,
  pipelineStatus = 200,
} = {}) {
  vi.mocked(auth).mockResolvedValue(session as never);
  vi.mocked(lookupSessionWithAuthorization).mockResolvedValue(lookup as never);
  vi.mocked(agentFetch).mockResolvedValue(Response.json(DESCRIPTOR, { status: pipelineStatus }));
}

function page(search: Record<string, string> = {}, branch = ["feature", "x"]) {
  return WorkflowPage({
    params: Promise.resolve({ owner: "octo-org", repo: "octo-repo", sessionId: "id:1", branch }),
    searchParams: Promise.resolve(search),
  });
}

const propsOf = (component: unknown) => vi.mocked(component as (p: Record<string, unknown>) => unknown).mock.calls[0][0];

afterEach(() => {
  vi.clearAllMocks();
  vi.unstubAllEnvs();
  h.e2e = false;
});

describe("WorkflowPage access", () => {
  it("sends a signed-out visitor home", async () => {
    arrange({ session: null });
    await expect(page()).rejects.toThrow("NEXT_REDIRECT /");
    expect(lookupSessionWithAuthorization).not.toHaveBeenCalled();
  });

  it("lets the E2E bypass through without a session", async () => {
    h.e2e = true;
    arrange({ session: null });
    render(await page());
    expect(screen.getByTestId("app-shell")).toBeTruthy();
  });

  it("sends a caller who may not see the session back to the repository list", async () => {
    arrange({ lookup: { kind: "denied" } });
    await expect(page()).rejects.toThrow("NEXT_REDIRECT /select");
  });

  it("refuses a session id opened under another repository's URL", async () => {
    arrange({ lookup: { kind: "authorized", session: { ...ROW, repo: "other-repo" } } });
    await expect(page()).rejects.toThrow("NEXT_REDIRECT /select");
  });
});

describe("WorkflowPage rendering", () => {
  it("says the pipeline could not load, with the agent's status", async () => {
    arrange({ pipelineStatus: 503 });
    render(await page());
    expect(screen.getByText(/Couldn't load the workflow pipeline from the agent \(HTTP 503\)/)).toBeTruthy();
    expect(AppShell).not.toHaveBeenCalled();
  });

  it("boots a brand-new session on the rejoined branch with the requested mode", async () => {
    arrange();
    render(await page({ mode: "mode-a" }));

    expect(agentFetch).toHaveBeenCalledWith("pipeline", { cache: "no-store" });
    expect(lookupSessionWithAuthorization).toHaveBeenCalledWith("id:1");
    expect(propsOf(WorkflowThreadProvider)).toMatchObject({ threadId: "id:1" });
    expect(propsOf(PipelineProvider)).toMatchObject({ descriptor: DESCRIPTOR });
    expect(propsOf(SandboxSessionBoot)).toEqual({
      sessionId: "id:1",
      owner: "octo-org",
      repo: "octo-repo",
      branch: "feature/x",
      resume: false,
      codeGenMode: "mode-a",
      skip: false,
    });
    expect(propsOf(AppShell)).toEqual({
      owner: "octo-org",
      repo: "octo-repo",
      workBranch: "",
      metricThresholds: {
        ccn: [5, 10, 15, 20],
        coverage: [80, 70, 50, 30],
        dup: [3, 5, 10, 20],
        lhPerf: [90, 75, 60, 40],
        a11y: [95, 90, 80, 60],
      },
      resume: false,
      filesChanged: null,
      reportExtras: null,
    });
    expect(readRepoFile).not.toHaveBeenCalled();
  });

  it("reads the grade bands from the server environment at request time", async () => {
    vi.stubEnv("METRIC_CCN_GRADES", "2,4,6,8");
    vi.stubEnv("METRIC_COVERAGE_GRADES", "90,80,70,60");
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubEnv("METRIC_DUP_GRADES", "not,numbers");
    arrange();
    render(await page());
    expect(propsOf(AppShell).metricThresholds).toMatchObject({
      ccn: [2, 4, 6, 8],
      coverage: [90, 80, 70, 60],
      dup: [3, 5, 10, 20], // invalid: the default stays
    });
  });

  it("keeps a running session live and boots it", async () => {
    arrange({ lookup: { kind: "authorized", session: ROW } });
    render(await page());
    expect(propsOf(SandboxSessionBoot)).toMatchObject({ skip: false, resume: false });
    expect(propsOf(AppShell)).toMatchObject({ workBranch: "ai-dev-workflow/id-1" });
  });

  it("shows a finished session without booting it, with its committed diff summary and findings", async () => {
    const findings = [{ title: "Hard-coded value" }];
    vi.mocked(readRepoFile).mockResolvedValue(
      JSON.stringify({ files_changed: "3 files changed", commits: "a1 first", metrics: { repo_scan: { findings } } }),
    );
    arrange({ lookup: { kind: "authorized", session: { ...ROW, status: "completed", run_id: "run-1" } } });
    render(await page());

    expect(readRepoFile).toHaveBeenCalledWith(
      { id: "octokit" },
      "octo-org",
      "octo-repo",
      ".ai-dev-workflow/history/run-1-report.json",
      "ai-dev-workflow/id-1",
    );
    expect(propsOf(SandboxSessionBoot)).toMatchObject({ skip: true });
    expect(propsOf(AppShell)).toMatchObject({
      filesChanged: { stat: "3 files changed", commits: "a1 first" },
      reportExtras: { findings },
    });
  });

  it("boots a finished session again when opened with ?resume=1", async () => {
    vi.mocked(readRepoFile).mockResolvedValue(null);
    arrange({ lookup: { kind: "authorized", session: { ...ROW, status: "failed", run_id: "run-1" } } });
    render(await page({ resume: "1" }));
    expect(readRepoFile).not.toHaveBeenCalled(); // only a completed run has a committed report
    expect(propsOf(SandboxSessionBoot)).toMatchObject({ skip: false, resume: true });
    expect(propsOf(AppShell)).toMatchObject({ resume: true, filesChanged: null });
  });

  it("drops an unreadable committed report rather than failing the page", async () => {
    vi.mocked(readRepoFile).mockResolvedValue("{not json");
    arrange({ lookup: { kind: "authorized", session: { ...ROW, status: "completed", run_id: "run-1" } } });
    render(await page({}, ["main"]));
    expect(propsOf(SandboxSessionBoot)).toMatchObject({ branch: "main" });
    expect(propsOf(AppShell)).toMatchObject({ filesChanged: null, reportExtras: null });
  });

  it("titles the page with the decoded repository", async () => {
    const meta = await generateMetadata({ params: Promise.resolve({ owner: "octo-org", repo: "octo%20repo" }) });
    expect(meta.title).toBe("Session · octo-org/octo repo");
  });
});
