import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { QualityView } from "./QualityView";
import { PipelineProvider, type PipelineDescriptor } from "@/lib/pipeline";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";
import type { RunActivityInfo } from "@/lib/run-activity-context";
import type {
  AdversarialComplianceReport,
  RemediationContent,
  RemediationFinding,
  ScanSummary,
  StageState,
  WorkflowState,
} from "@/lib/workflow-types";

const h = vi.hoisted(() => ({
  state: {} as Record<string, unknown>,
  runActivity: null as Partial<RunActivityInfo> | null,
  phases: new Map<string, string>(),
}));

vi.mock("@copilotkit/react-core/v2", () => ({
  UseAgentUpdate: { OnStateChanged: "OnStateChanged", OnRunStatusChanged: "OnRunStatusChanged" },
  useAgent: () => ({ agent: { state: h.state, isRunning: false } }),
}));
vi.mock("@/lib/run-activity-context", () => ({ useRunActivity: () => [h.runActivity, vi.fn()] }));
vi.mock("@/lib/use-run-events", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/use-run-events")>()),
  useRunningPhases: () => h.phases,
}));

// QualityView names its two bespoke stages itself, so the fixture pipeline must carry those keys.
const REMEDIATION = "remediation"; // stage-literal-ok: test fixture
const COMPLIANCE = "adversarial-compliance"; // stage-literal-ok: test fixture

const DESCRIPTOR: PipelineDescriptor = {
  tabs: [
    {
      id: "t",
      view: "quality",
      label: "Quality",
      enable_after: [],
      focus_on: [],
      stages: [
        { key: "stage-a", label: "Code", description: "", gate: null },
        { key: REMEDIATION, label: "Remediation", description: "", gate: null },
        { key: COMPLIANCE, label: "Compliance", description: "", gate: null },
        { key: "stage-z", label: "Report", description: "", gate: null },
      ],
    },
  ],
  order: ["stage-a", REMEDIATION, COMPLIANCE, "stage-z"],
  modes: [],
  mode_picker: [],
  rebuild_placements: [
    { after_stage_key: REMEDIATION, rebuild_key: "r_rem", next_stage_key: COMPLIANCE, label: "Rebuild" },
    { after_stage_key: COMPLIANCE, rebuild_key: "r_comp", next_stage_key: "stage-z", label: "Rebuild" },
  ],
  failure_stage_map: {},
  retry_in_place_failures: [],
  legacy_labels: {},
  wrapper_checks: [],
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

function summary(over: Partial<ScanSummary> = {}): ScanSummary {
  return { health_score: 80, by_severity: {}, by_category: {}, deduped_count: 0, gating_count: 0, severity_floor: "medium", ...over };
}

const XSS: RemediationFinding = {
  id: "a1b2c3d4e5f6",
  severity: "high",
  category: "security",
  rule_id: "javascript.xss",
  title: "Unescaped HTML output",
  location: { path: "src/render.ts", start_line: 12 },
  tools: ["semgrep", "eslint-security"],
  confidence: "corroborated",
  cwe: "CWE-79",
};
const LODASH: RemediationFinding = {
  finding_key: "c0ffeec0ffee",
  severity: "medium",
  category: "dependency",
  title: "Prototype pollution in lodash",
  tools: ["semgrep"],
  cve: "CVE-2021-23337",
  package: { name: "lodash" },
};
const LEGACY: RemediationFinding = { rule: "B101", message: "assert used", file: "app.py", line: 3, tools: ["bandit"] };

const REMEDIATION_CONTENT: RemediationContent = {
  readiness: true,
  remediation_summary: "Fixed the XSS; lodash needs a major upgrade.",
  findings_addressed: { status: "present", values: ["a1b2c3d4e5f6", "ffffffffffff stale id"], reason: "" },
  dependencies_upgraded: { status: "absent", values: [], reason: "No safe upgrade available." },
  known_gaps: { status: "present", values: ["Deferred c0ffeec0ffee (major version bump)"], reason: "" },
};

const COMPLIANCE_REPORT: AdversarialComplianceReport = {
  plan_conformance_summary: "Implementation follows the plan with one gap.",
  divergence_findings: {
    status: "present",
    reason: "",
    values: [{ id: "D1", severity: "major", plan_reference: "Step 3", description: "No rate limit", evidence: [], proposed_resolution: "" }],
  },
  unresolved_risk_notes: { status: "absent", values: [], reason: "" },
  overall_verdict: "minor_gaps",
};

function renderQuality(state: WorkflowState, props: Parameters<typeof QualityView>[0] = {}) {
  h.state = state as Record<string, unknown>;
  return render(
    <WorkflowThreadProvider threadId="t-1">
      <PipelineProvider descriptor={DESCRIPTOR}>
        <QualityView {...props} />
      </PipelineProvider>
    </WorkflowThreadProvider>,
  );
}

function section(title: string) {
  return screen.getByRole("heading", { name: title }).closest("section")!;
}

beforeEach(() => {
  h.runActivity = null;
  h.phases = new Map();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("QualityView empty state", () => {
  it("says Quality has not run before the run reaches it", () => {
    h.runActivity = { currentStage: "stage-a", status: "in_progress", interrupted: false };
    renderQuality({});
    expect(screen.getByText("Quality stages haven’t run yet — they start after the build stages complete.")).toBeTruthy();
  });

  it("says the stages are running once the run is in Quality", () => {
    h.runActivity = { currentStage: REMEDIATION, status: "in_progress", interrupted: false };
    renderQuality({});
    expect(screen.getByText("Quality stages are running — details will appear here as they sync.")).toBeTruthy();
  });

  it("points at recovery when the run failed or stopped in Quality", () => {
    h.runActivity = { currentStage: COMPLIANCE, status: "failed", interrupted: false };
    const { unmount } = renderQuality({});
    expect(
      screen.getByText("This run stopped before Quality's detail synced — see the recovery options at the top of this page."),
    ).toBeTruthy();
    unmount();
    h.runActivity = { currentStage: COMPLIANCE, status: "in_progress", interrupted: true };
    renderQuality({});
    expect(screen.getByText("This run appears to have stopped — see the notice at the top of this page.")).toBeTruthy();
  });
});

describe("QualityView sections", () => {
  it("shows the latest scan's health breakdown against the baseline", () => {
    renderQuality({
      repo_scan: {
        baseline_summary: summary({ health_score: 70 }),
        latest_summary: summary({ health_score: 82, health_subscores: { security: 90 }, health_weights_used: { security: 1 } }),
      },
    });
    expect(section("Health score").textContent).toContain("Health 82 / 100 (baseline 70)");
  });

  it("labels the baseline as such before a latest scan with subscores lands", () => {
    renderQuality({
      repo_scan: { baseline_summary: summary({ health_score: 60, health_subscores: { coverage: 40 }, health_weights_used: { coverage: 1 } }) },
    });
    expect(section("Health score").textContent).toContain("Baseline health 60 / 100");
  });

  it("falls back to baseline → latest numbers for scans without subscores", () => {
    renderQuality({ repo_scan: { baseline_summary: summary({ health_score: 60 }), latest_summary: summary({ health_score: 72 }) } });
    expect(section("Health score").textContent).toBe("Health scoreBaseline 60 → latest 72");
  });

  it("omits the health section when no scan carries a score", () => {
    renderQuality({ repo_scan: { latest_summary: summary({ health_score: null }) } });
    expect(screen.queryByRole("heading", { name: "Health score" })).toBeNull();
  });

  it("resolves finding ids in remediation lines to their titles, keeping unknown ids and the model's text", () => {
    renderQuality({ stages: { [REMEDIATION]: stageState({ status: "ready_for_review", draft: REMEDIATION_CONTENT }) } }, { scanFindings: [XSS, LODASH] });
    const rem = section("Remediation");
    expect(rem.textContent).toContain("Verifying");
    expect(rem.textContent).toContain("Fixed the XSS; lodash needs a major upgrade.");
    const items = Array.from(rem.querySelectorAll("li")).map((li) => li.textContent);
    expect(items).toEqual([
      "high: Unescaped HTML output",
      "ffffffffffff stale id",
      "Deferred medium: Prototype pollution in lodash (major version bump)",
    ]);
    expect(rem.textContent).toContain("No safe upgrade available.");
  });

  it("prefers approved remediation content over the draft and leaves ids raw without scan findings", () => {
    renderQuality({
      stages: {
        [REMEDIATION]: stageState({
          approved_content: { ...REMEDIATION_CONTENT, remediation_summary: "Approved summary", known_gaps: { status: "absent", values: [], reason: "" } },
          draft: { ...REMEDIATION_CONTENT, remediation_summary: "Old draft" },
        }),
      },
    });
    const rem = section("Remediation");
    expect(rem.textContent).toContain("Approved");
    expect(rem.textContent).toContain("Approved summary");
    expect(rem.textContent).not.toContain("Old draft");
    expect(rem.textContent).toContain("a1b2c3d4e5f6");
    expect(rem.textContent).toContain("None.");
  });

  it("shows the compliance verdict, divergences and the typed absence of risk notes", () => {
    renderQuality({ stages: { [COMPLIANCE]: stageState({ approved_content: COMPLIANCE_REPORT }) } });
    const comp = section("Adversarial Compliance");
    expect(comp.textContent).toContain("minor gaps");
    expect(comp.textContent).toContain("Implementation follows the plan with one gap.");
    expect(comp.textContent).toContain("major — Step 3: No rate limit");
    expect(comp.textContent).toContain("None.");
  });

  it("shows the compliance stage's absent divergences with the server's reason", () => {
    renderQuality({
      stages: {
        [COMPLIANCE]: stageState({
          draft: {
            ...COMPLIANCE_REPORT,
            divergence_findings: { status: "absent", values: [], reason: "Code matches every plan step." },
            unresolved_risk_notes: { status: "present", values: ["Rate limiting deferred"], reason: "" },
          },
        }),
      },
    });
    const comp = section("Adversarial Compliance");
    expect(comp.textContent).toContain("Code matches every plan step.");
    expect(comp.textContent).toContain("Rate limiting deferred");
  });

  it("lists test-hardening failures and flaky tests", () => {
    renderQuality({ test_hardening: { stable_fail: ["login.spec.ts", "cart.spec.ts"] } });
    const tests = section("Test hardening");
    expect(tests.textContent).toContain("Stable failures: login.spec.ts, cart.spec.ts");
    expect(tests.textContent).toContain("Flaky (quarantined): none");
  });

  it("paints the stale-data notice, scan policy, final metrics and hotspots from the final metrics", () => {
    renderQuality({
      metrics_report: {
        metrics: {
          coverage: { line_rate: 81.2, branch_rate: 60 },
          traceability_summary: { total: 10, covered: 7, tests_only: 1, untested: 3 },
          churn: { hotspots: [{ path: "src/cart.ts", commits: 14, lines_changed: 300, ccn: 22, hotspot_score: 308.04 }] },
          repo_scan: {
            summary: summary({
              scan_data: { as_of: "2026-12-01", age_days: 12, stamp: "x", notice: { tone: "warn", text: "Vulnerability data is 12 days old." } },
              scan_policy: [
                { tool: "semgrep", rule_id: "generic.secrets", paths: ["tests/fixtures"], reason: "Test fixtures", count: 4 },
                { tool: "trivy", rule_id: "CVE-2020-1", paths: [], reason: "Not shipped", count: 1 },
              ],
            }),
          },
        },
      },
    });
    expect(screen.getByText("Vulnerability data is 12 days old.").className).toContain("ui-notice-warning");
    const policyRows = Array.from(section("Scan policy").querySelectorAll("tbody tr")).map((r) => Array.from((r as HTMLTableRowElement).cells).map((c) => c.textContent));
    expect(policyRows).toEqual([
      ["semgrep", "generic.secrets", "tests/fixtures", "4", "Test fixtures"],
      ["trivy", "CVE-2020-1", "—", "1", "Not shipped"],
    ]);
    const final = section("Final metrics");
    expect(final.textContent).toContain("Line coverage: 81.2%");
    expect(final.textContent).toContain("Branch coverage: 60.0%");
    expect(final.textContent).toContain("Traceability: 7 of 10 acceptance criteria linked to specific tests, 3 not yet linked");
    expect(section("Hotspots").textContent).toContain("src/cart.ts");
    expect(section("Hotspots").textContent).toContain("308.0");
  });

  it("uses the info notice for a tone it does not know and omits empty final-metric lines", () => {
    renderQuality({
      metrics_report: {
        metrics: {
          traceability_summary: { total: 4, covered: 4, tests_only: 0, untested: 0 },
          repo_scan: { summary: summary({ scan_data: { as_of: "", age_days: 0, stamp: "", notice: { tone: "odd", text: "Heads up." } } }) },
        },
      },
    });
    expect(screen.getByText("Heads up.").className).toContain("ui-notice-info");
    const final = section("Final metrics");
    expect(final.textContent).not.toContain("Line coverage");
    expect(final.textContent).toContain("Traceability: 4 of 4 acceptance criteria linked to specific tests");
    expect(final.textContent).not.toContain("not yet linked");
  });
});

describe("QualityView tools", () => {
  const TOOLS = [
    { name: "semgrep", status: "ok", version: "1.90.0", duration_ms: 1500, findings: 3, notes: "" },
    { name: "trivy", status: "failed", findings: 0, notes: "DB download failed" },
    { name: "in-house-lint", status: "not_applicable" },
  ];

  it("lists each tool's run with its description, and says details come with the finished run", () => {
    renderQuality({ metrics_report: { metrics: { repo_scan: { tools: TOOLS } } } });
    const rows = Array.from(section("Tools & Results").querySelectorAll("tbody tr")) as HTMLTableRowElement[];
    expect(rows.map((r) => Array.from(r.cells).map((c) => c.textContent))).toEqual([
      ["semgrepStatic analysis for security and bug patterns.", "ok", "1.90.0", "1.5s", "3", "—"],
      ["trivyScans dependencies for known vulnerabilities (CVEs).", "failed", "—", "—", "0", "DB download failed"],
      ["in-house-lint", "not_applicable", "—", "—", "0", "—"],
    ]);
    expect(screen.queryAllByRole("button")).toHaveLength(0);
    expect(screen.getByText("Finding details appear once the run completes.")).toBeTruthy();
  });

  it("expands one tool's normalized findings at a time, noting the dedup difference", () => {
    renderQuality(
      { metrics_report: { metrics: { repo_scan: { tools: [...TOOLS, { name: "bandit", status: "ok", findings: 1 }] } } } },
      { scanFindings: [XSS, LODASH, LEGACY] },
    );
    const semgrep = screen.getByRole("button", { name: "3 ▸" });
    expect(semgrep.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(semgrep);
    expect(semgrep.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText("semgrep reported 3 raw results; 2 shown after dedup and normalization across tools.")).toBeTruthy();
    const xssRow = screen.getByText("Unescaped HTML output").closest("tr")!;
    expect(Array.from(xssRow.cells).map((c) => c.textContent)).toEqual([
      "high",
      "security",
      "javascript.xss",
      "src/render.ts:12",
      "Unescaped HTML output",
      "semgrep, eslint-securitycorroborated",
      "CWE-79",
      "open",
    ]);
    const lodashRow = screen.getByText("Prototype pollution in lodash").closest("tr")!;
    expect(lodashRow.cells[3].textContent).toBe("—");
    expect(lodashRow.cells[6].textContent).toBe("CVE-2021-23337 · lodash");

    // Opening another tool closes the first; its count matches, so no dedup note.
    fireEvent.click(screen.getByRole("button", { name: "1 ▸" }));
    expect(screen.queryByText("Unescaped HTML output")).toBeNull();
    const legacyRow = screen.getByText("assert used").closest("tr")!;
    expect(Array.from(legacyRow.cells).map((c) => c.textContent)).toEqual(["—", "—", "B101", "app.py:3", "assert used", "bandit", "—", "open"]);
    expect(screen.queryByText(/raw result/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "1 ▾" }));
    expect(screen.queryByText("assert used")).toBeNull();
    expect(screen.queryByText("Finding details appear once the run completes.")).toBeNull();
  });
});

describe("QualityView rebuild checks and scroll requests", () => {
  it("shows the rebuild check running after remediation, and a failed one after compliance", () => {
    renderQuality({
      stages: { [REMEDIATION]: stageState({ draft: REMEDIATION_CONTENT }), [COMPLIANCE]: stageState({ draft: COMPLIANCE_REPORT }) },
      rebuild: {
        r_rem: { status: "fixing", fix_cycle_count: 1, last_exit_ok: false, cannot_verify: false },
        r_comp: { status: "failed", fix_cycle_count: 2, last_exit_ok: false, cannot_verify: false },
      },
      run_failure: { stage: "r_comp", type: "verification_cap_exceeded" },
    });
    // The compliance stage has started, so the first rebuild is no longer running.
    expect(screen.getByText("Fixing")).toBeTruthy();
    expect(screen.getByText("Rebuild check failed — see the recovery options at the top of this page.")).toBeTruthy();
  });

  it("scrolls to the subscore row a metrics chip asked for, the remediation section for the gate, else the health section", () => {
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      cb(0);
      return 1;
    });
    const scrolled: string[] = [];
    Element.prototype.scrollIntoView = function (this: Element) {
      scrolled.push(this.id);
    };
    const state: WorkflowState = {
      repo_scan: { latest_summary: summary({ health_subscores: { coverage: 70 }, health_weights_used: { coverage: 1 } }) },
      stages: { [REMEDIATION]: stageState({ draft: REMEDIATION_CONTENT }) },
    };
    const { rerender } = renderQuality(state, { scrollRequest: { section: "coverage" } });
    const rerenderWith = (section: string) =>
      rerender(
        <WorkflowThreadProvider threadId="t-1">
          <PipelineProvider descriptor={DESCRIPTOR}>
            <QualityView scrollRequest={{ section }} />
          </PipelineProvider>
        </WorkflowThreadProvider>,
      );
    rerenderWith("gate");
    rerenderWith("performance");
    expect(scrolled).toEqual(["subscore-coverage", "section-remediation", "section-health"]);
  });
});
