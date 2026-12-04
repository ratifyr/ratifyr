"use client";

import { Fragment, memo, useEffect, useMemo, useState, type ReactNode } from "react";
import { RebuildConnector } from "@/components/BuildView";
import { HealthBreakdown } from "@/components/HealthRing";
import { HotspotsTable } from "@/components/HotspotsTable";
import { ViewContainer } from "@/components/ViewContainer";
import { useRunActivity } from "@/lib/run-activity-context";
import { EMPTY_PHASES, useRunningPhases } from "@/lib/use-run-events";
import { useWorkflowAgent } from "@/lib/use-workflow-agent";
import { usePipeline } from "@/lib/pipeline";
import { typo } from "@/lib/typography";
import {
  rebuildPhase,
  type AdversarialComplianceReport,
  type PresenceList,
  type RemediationContent,
  type MetricsReportState,
  type RemediationFinding,
  type ScanSummary,
  type ScanTool,
  type WorkflowState,
} from "@/lib/workflow-types";

const TOOL_STATUS_CLASS: Record<string, string> = {
  ok: "text-success",
  failed: "text-danger",
  missing: "text-danger",
  not_applicable: "text-muted-foreground/70",
};

// Terse, one-line reference for what each scanner does, keyed by the tool's `name` as repo_scan.py
// reports it. Presentation metadata about fixed third-party/platform tools (like the status/severity
// colour maps above) -- not pipeline policy, so it does not drift with the backend. Descriptions are
// drawn from each tool's parser docstring in agent/src/repo_scan.py. A tool with no entry just renders
// no sub-line.
const TOOL_DESCRIPTIONS: Record<string, string> = {
  scc: "Counts lines of code and estimates size.",
  lizard: "Measures cyclomatic complexity per function.",
  jscpd: "Detects copy-paste duplication across the code.",
  interrogate: "Measures Python docstring coverage.",
  "dotnet-docs": "Counts missing XML-doc comments on public .NET members.",
  semgrep: "Static analysis for security and bug patterns.",
  "semgrep-platform": "Semgrep with the platform's own curated rule packs.",
  trivy: "Scans dependencies for known vulnerabilities (CVEs).",
  "osv-scanner": "Checks dependencies against the OSV vulnerability database.",
  gitleaks: "Scans files and git history for leaked secrets.",
  checkov: "Scans infrastructure-as-code for misconfigurations.",
  bandit: "Finds common security issues in Python code.",
  "eslint-security": "Lints JS/TS for security anti-patterns.",
  syft: "Builds the dependency SBOM (software bill of materials).",
  "git-churn": "Measures file churn and ownership from git history.",
  "unhandled-subscribe": "Flags RxJS .subscribe() calls with no error handler.",
  "wcag-contrast": "Flags colour-contrast ratios below WCAG AA.",
};

// The server's notice tones (repo_scan.scan_data_status) -> notice roles.
const NOTICE_TONE_CLASS: Record<string, string> = { warn: "ui-notice-warning", error: "ui-notice-danger" };

const SEVERITY_CLASS: Record<string, string> = {
  critical: "text-danger font-semibold",
  high: "text-danger",
  error: "text-danger",
  medium: "text-warning",
  warning: "text-warning",
  low: "text-muted-foreground",
  info: "text-muted-foreground/70",
};

const VERDICT_CLASS: Record<string, string> = {
  conforms: "text-success",
  minor_gaps: "text-warning",
  major_gaps: "text-danger",
  fails_to_conform: "text-danger font-semibold",
};

// Same per-file-local convention as BuildView/SessionOverview/MetricsBar's own copies of this map
// (see BuildView's comment on why "ready_for_review" reads as "Auto-verifying" there but not
// everywhere) -- remediation/adversarial-compliance have no human gate, so "ready_for_review" here
// means the deterministic gate is actively checking the draft, not "awaiting a person".
const STATUS_LABEL: Record<string, string> = {
  not_started: "Not started",
  drafting: "Drafting",
  ready_for_review: "Verifying",
  approved: "Approved",
};

/** A PresenceList (agent/src/schemas.py) rendered as either a bullet list or its typed-absence
 * reason -- never a bare empty list, which would read as "nothing to show" instead of "nothing
 * found, here's why". */
function PresenceLines({ items }: { items: PresenceList }) {
  if (items.status === "absent") {
    return <p className={`${typo.meta} italic text-muted-foreground`}>{items.reason || "None."}</p>;
  }
  return (
    <ul className={`${typo.meta} list-disc space-y-0.5 pl-4 text-foreground`}>
      {items.values.map((v, i) => (
        <li key={i}>{v}</li>
      ))}
    </ul>
  );
}

// A bare repo_scan.py finding id, as `stable_id()` mints it: exactly 12 lowercase hex characters
// (sha256 digest, truncated). Matched with word boundaries so it never grabs a substring out of a
// longer hex-looking token.
const FINDING_ID_RE = /\b[0-9a-f]{12}\b/g;

/** `remediation.findings_addressed`/`known_gaps` are a DETERMINISTIC gate-enforced data contract
 * (agent/src/gates/remediation_gate.py's `accounted_for`/verbatim-id requirements) -- the drafting
 * model MUST write a real finding id, copied exactly, into these strings, or the gate rejects the
 * draft outright. That is correct and load-bearing for the BACKEND; it is meaningless to a human
 * reading the Quality tab, who has no reason to know what "7969cc7fc8b6b" refers to. This resolves
 * every such id embedded in the text (findings_addressed is usually the bare id alone; known_gaps
 * is typically `"<id> (reason...)"`, but the gate itself only requires the id to appear SOMEWHERE
 * in the string -- see `_mentions_id`'s own substring check -- so this doesn't assume a fixed
 * position) against the real scan's own findings, replacing it with the finding's own short,
 * human title (and its severity, colour-matched the same way FindingsTable already does) while
 * leaving every other character of the model's own text untouched. An id with no match in
 * `findingsById` (a stale/renamed finding, or this run has no scan data loaded yet) is left as the
 * raw text -- never hidden, never a broken reference. */
function FindingRefLines({
  items,
  findingsById,
}: {
  items: PresenceList;
  findingsById: Map<string, RemediationFinding>;
}) {
  if (items.status === "absent") {
    return <p className={`${typo.meta} italic text-muted-foreground`}>{items.reason || "None."}</p>;
  }
  return (
    <ul className={`${typo.meta} list-disc space-y-1 pl-4 text-foreground`}>
      {items.values.map((raw, i) => {
        const matches = [...raw.matchAll(FINDING_ID_RE)].filter((m) => findingsById.has(m[0]));
        if (matches.length === 0) return <li key={i}>{raw}</li>;
        const parts: ReactNode[] = [];
        let cursor = 0;
        matches.forEach((m, mi) => {
          const start = m.index ?? 0;
          if (start > cursor) parts.push(raw.slice(cursor, start));
          const finding = findingsById.get(m[0])!;
          parts.push(
            <span key={mi} className="font-medium text-foreground">
              <span className={SEVERITY_CLASS[finding.severity ?? ""] ?? "text-muted-foreground"}>
                {finding.severity ? `${finding.severity}: ` : ""}
              </span>
              {finding.title ?? finding.description ?? finding.rule_id ?? "finding"}
            </span>,
          );
          cursor = start + m[0].length;
        });
        if (cursor < raw.length) parts.push(raw.slice(cursor));
        return <li key={i}>{parts}</li>;
      })}
    </ul>
  );
}

type SourceUrl = (path: string, startLine?: number | null, endLine?: number | null) => string | null;

/** A finding's file:line, linked out through `sourceUrl` when the caller gives one; "—" without a path. */
function FindingLocation({ f, sourceUrl }: { f: RemediationFinding; sourceUrl?: SourceUrl }) {
  const located = Boolean(f.location?.path);
  const path = f.location?.path ?? f.file;
  const startLine = located ? f.location?.start_line : f.line;
  const endLine = located ? f.location?.end_line : null;
  if (!path) return <>—</>;
  const text = `${path}${startLine != null ? ":" + startLine : ""}`;
  const href = sourceUrl?.(path, startLine, endLine);
  if (!href) return <>{text}</>;
  return (
    <a href={href} target="_blank" rel="noreferrer" className="text-ember-deep underline decoration-ember-deep/40 hover:decoration-ember-deep">
      {text}
    </a>
  );
}

/** A finding's display text, "—" for whatever the finding doesn't carry (older shapes name the same
 * field differently: rule_id/rule, title/description/message). */
function findingText(f: RemediationFinding) {
  return {
    severity: f.severity ?? "—",
    category: f.category ?? "—",
    rule: f.rule_id ?? f.rule ?? f.category ?? "—",
    message: f.title ?? f.description ?? f.message ?? "—",
  };
}

/** One findings-table row; the decision column looks the finding up by finding_key, else id. */
function FindingRow({
  f,
  decisions,
  sourceUrl,
}: {
  f: RemediationFinding;
  decisions?: Record<string, { decision: string }>;
  sourceUrl?: SourceUrl;
}) {
  const refs = [f.cve, f.cwe, f.package?.name].filter(Boolean).join(" · ");
  const text = findingText(f);
  return (
    <tr className="border-b border-border/50 align-top">
      <td className={`py-1 pr-3 ${SEVERITY_CLASS[f.severity ?? ""] ?? "text-muted-foreground"}`}>{text.severity}</td>
      <td className="py-1 pr-3">{text.category}</td>
      <td className="py-1 pr-3 font-mono">{text.rule}</td>
      <td className="py-1 pr-3 font-mono">
        <FindingLocation f={f} sourceUrl={sourceUrl} />
      </td>
      <td className="py-1 pr-3 text-foreground">{text.message}</td>
      <td className="py-1 pr-3 text-muted-foreground">
        {f.tools?.length ? f.tools.join(", ") : "—"}
        {f.confidence === "corroborated" && <span className="ml-1 text-success">corroborated</span>}
      </td>
      <td className="py-1 pr-3 font-mono text-muted-foreground">{refs || "—"}</td>
      <td className="py-1 text-muted-foreground">{decisions?.[f.finding_key ?? f.id ?? ""]?.decision ?? "open"}</td>
    </tr>
  );
}

export function FindingsTable({
  findings,
  decisions,
  sourceUrl,
  textSize,
}: {
  findings: RemediationFinding[];
  decisions?: Record<string, { decision: string }>;
  /** Optional: when given, the Location cell links out to it instead of rendering plain text --
   * e.g. the standalone health-report page passes a GitHub blob-URL builder here so a finding's
   * file:line opens on GitHub with the line highlighted. Undefined for every other existing
   * caller (ReportView.tsx), which keeps their Location cell exactly as it was. */
  sourceUrl?: SourceUrl;
  /** "xs" (default) matches every existing caller's compact remediation-table density; the
   * standalone health-report page passes "sm" to match its own DuplicationTable/ComplexityTable
   * (both text-sm) rather than every other table on that page reading smaller than this one. */
  textSize?: "xs" | "sm";
}) {
  const textSizeClass = textSize === "sm" ? "text-sm" : "text-xs";
  if (findings.length === 0) return <p className={`${textSizeClass} text-muted-foreground`}>No findings.</p>;
  return (
    <DataTable
      className={`w-full text-left ${textSizeClass}`}
      headers={["Severity", "Category", "Rule", "Location", "Message", "Sources", "Refs", "Decision"]}
    >
          {findings.map((f, i) => (
            // `-${i}` breaks a real, not-just-hypothetical tie: repo_scan.py's own `stable_id()`
            // deliberately excludes the line number from a non-vulnerability finding_key (so a
            // finding that only drifted down the file during an unrelated edit keeps its trend
            // history) -- but that means genuinely DISTINCT findings of the SAME rule in the SAME
            // file (e.g. checkov flagging "Base64 High Entropy String" at 6 different lines in
            // one JSON file) collide on finding_key even though dedupe()'s own grouping key does
            // include the line and correctly never merged them. `f.finding_key` (or `f.id`) is
            // still the right key to decide/track a finding's remediation DECISION by, so the
            // index only breaks the render-identity tie -- it never touches the lookup below.
            <FindingRow key={`${f.finding_key ?? f.id ?? "finding"}-${i}`} f={f} decisions={decisions} sourceUrl={sourceUrl} />
          ))}
    </DataTable>
  );
}

/** A plain data table: the horizontally scrolling wrapper, one header row of `headers` (the last
 * column without right padding) and `children` as the body rows. */
function DataTable({ className, headers, children }: { className: string; headers: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className={className}>
        <thead>
          <tr className="border-b border-border text-muted-foreground">
            {headers.map((h, i) => (
              <th key={h} className={i < headers.length - 1 ? "py-1 pr-3 font-medium" : "py-1 font-medium"}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

function Section({ title, children, status, id }: { title: string; children: React.ReactNode; status?: React.ReactNode; id?: string }) {
  return (
    <section id={id} className="space-y-2 ui-panel p-4">
      <div className="flex items-center justify-between">
        <h2 className={`${typo.cardTitle}`}>{title}</h2>
        {status}
      </div>
      {children}
    </section>
  );
}

/** The empty-state line once Quality has started but nothing has synced yet. */
function qualityPendingCopy(runActivity: ReturnType<typeof useRunActivity>[0]): string {
  if (runActivity?.status === "failed") {
    return "This run stopped before Quality's detail synced — see the recovery options at the top of this page.";
  }
  if (runActivity?.interrupted) return "This run appears to have stopped — see the notice at the top of this page.";
  return "Quality stages are running — details will appear here as they sync.";
}

/** The Health score section, once a scan carries a score: the per-subscore breakdown when the scan
 * has one, else the baseline → latest numbers. */
function HealthScoreSection({ scan }: { scan: WorkflowState["repo_scan"] }) {
  const baselineHealth = scan?.baseline_summary?.health_score;
  const latestHealth = scan?.latest_summary?.health_score;
  if (latestHealth == null && baselineHealth == null) return null;
  return (
    <Section title="Health score" id="section-health">
      {scan?.latest_summary?.health_subscores || scan?.baseline_summary?.health_subscores ? (
        // v2: ring + the accessible per-subscore breakdown (this section, not a tooltip, is
        // the one place the weights and unmeasured legs are actually readable). Before the
        // first latest scan lands, what's on screen is the pre-build BASELINE -- say so.
        <HealthBreakdown
          summary={(scan.latest_summary?.health_subscores ? scan.latest_summary : scan.baseline_summary)!}
          baseline={scan.latest_summary?.health_subscores ? scan.baseline_summary : null}
          label={scan.latest_summary?.health_subscores ? "Health" : "Baseline health"}
        />
      ) : (
        <p className={`${typo.body} text-foreground`}>
          Baseline {baselineHealth}
          {latestHealth != null && baselineHealth != null && (
            <>
              {" → "}latest <span className={latestHealth >= baselineHealth ? "text-success" : "text-danger"}>{latestHealth}</span>
            </>
          )}
        </p>
      )}
    </Section>
  );
}

/** The Remediation section: the stage's summary and its addressed findings, upgrades and known gaps. */
function RemediationSection({
  remediation,
  status,
  findingsById,
}: {
  remediation: RemediationContent;
  status: string | undefined;
  findingsById: Map<string, RemediationFinding>;
}) {
  return (
    <Section
      title="Remediation"
      id="section-remediation"
      status={
        <span className={`${typo.meta} text-muted-foreground`}>
          {STATUS_LABEL[status ?? "not_started"] ?? status}
        </span>
      }
    >
      <p className={`${typo.meta} text-foreground`}>{remediation.remediation_summary}</p>
      <div className="grid gap-3 sm:grid-cols-3">
        <div>
          <h3 className={`${typo.cardSubtitle} mb-1 text-muted-foreground`}>Findings addressed</h3>
          <FindingRefLines items={remediation.findings_addressed} findingsById={findingsById} />
        </div>
        <div>
          <h3 className={`${typo.cardSubtitle} mb-1 text-muted-foreground`}>Dependencies upgraded</h3>
          <PresenceLines items={remediation.dependencies_upgraded} />
        </div>
        <div>
          <h3 className={`${typo.cardSubtitle} mb-1 text-muted-foreground`}>Known gaps</h3>
          <FindingRefLines items={remediation.known_gaps} findingsById={findingsById} />
        </div>
      </div>
    </Section>

  );
}

/** The Adversarial Compliance section: verdict, plan conformance, divergence findings and risk notes. */
function ComplianceSection({ compliance }: { compliance: AdversarialComplianceReport }) {
  return (
    <Section title="Adversarial Compliance" status={<span className={`${typo.label} ${VERDICT_CLASS[compliance.overall_verdict] ?? "text-muted-foreground"}`}>{compliance.overall_verdict.replace(/_/g, " ")}</span>}>
      <p className={`${typo.meta} text-foreground`}>{compliance.plan_conformance_summary}</p>
      <div>
        <h3 className={`${typo.cardSubtitle} mb-1 text-muted-foreground`}>Divergence findings</h3>
        {compliance.divergence_findings.status === "absent" ? (
          <p className={`${typo.meta} italic text-muted-foreground`}>{compliance.divergence_findings.reason || "None."}</p>
        ) : (
          <ul className={`${typo.meta} space-y-1 text-foreground`}>
            {compliance.divergence_findings.values.map((d) => (
              <li key={d.id}>
                <span className={SEVERITY_CLASS[d.severity] ?? ""}>{d.severity}</span> — {d.plan_reference}: {d.description}
              </li>
            ))}
          </ul>
        )}
      </div>
      <div>
        <h3 className={`${typo.cardSubtitle} mb-1 text-muted-foreground`}>Unresolved risk notes</h3>
        <PresenceLines items={compliance.unresolved_risk_notes} />
      </div>
    </Section>

  );
}

/** The Scan policy section: the server-built rows of declared scopes and what each removed. */
function ScanPolicySection({ scanPolicy }: { scanPolicy: NonNullable<ScanSummary["scan_policy"]> }) {
  return (
    <Section title="Scan policy" id="section-scan-policy">
      <p className={`${typo.meta} text-muted-foreground`}>
        Rule scopes this repository&apos;s admins declared out of scope, and how many findings each removed from the
        score this scan. Scoped findings stay in the report.
      </p>
      <DataTable className={`${typo.meta} w-full text-left`} headers={["Tool", "Rule", "Under", "Removed", "Reason"]}>
            {scanPolicy.map((s) => (
              <tr key={`${s.tool} ${s.rule_id} ${s.paths.join(",")}`} className="border-b border-border/50 align-top">
                <td className="py-1 pr-3 font-mono">{s.tool}</td>
                <td className="py-1 pr-3 font-mono">{s.rule_id}</td>
                <td className="py-1 pr-3 font-mono">{s.paths.length ? s.paths.join(", ") : "—"}</td>
                <td className="py-1 pr-3">{s.count}</td>
                <td className="py-1">{s.reason}</td>
              </tr>
            ))}
      </DataTable>
    </Section>

  );
}

/** The Tools & Results section: one row per scanner, with its normalized findings expandable (one at a time). */
function ToolsSection({
  tools,
  scanFindings,
}: {
  tools: ScanTool[];
  scanFindings?: RemediationFinding[] | null;
}) {
  const [openTool, setOpenTool] = useState<string | null>(null);
  return (
    <Section title="Tools & Results" id="section-tools">
      <DataTable className={`${typo.meta} w-full text-left`} headers={["Tool", "Status", "Version", "Duration", "Findings", "Notes"]}>
            {tools.map((t) => {
              // The normalized findings this tool contributed (report.json's deduped set, each
              // naming its source tools). May be fewer than the raw `findings` count (dedup across
              // tools, severity/category normalization) -- the expander notes the difference.
              const toolFindings = (scanFindings ?? []).filter((f) => f.tools?.includes(t.name));
              const count = t.findings ?? 0;
              const canExpand = toolFindings.length > 0;
              const isOpen = openTool === t.name;
              return (
                <Fragment key={t.name}>
                  <tr className="border-b border-border/50 align-top">
                    <td className="py-1 pr-3">
                      <div className="font-mono">{t.name}</div>
                      {TOOL_DESCRIPTIONS[t.name] && (
                        <div className={`${typo.meta} text-muted-foreground/70`}>{TOOL_DESCRIPTIONS[t.name]}</div>
                      )}
                    </td>
                    <td className={`py-1 pr-3 ${TOOL_STATUS_CLASS[t.status] ?? ""}`}>{t.status}</td>
                    <td className="py-1 pr-3 font-mono">{t.version ?? "—"}</td>
                    <td className="py-1 pr-3">{t.duration_ms != null ? `${(t.duration_ms / 1000).toFixed(1)}s` : "—"}</td>
                    <td className="py-1 pr-3">
                      {canExpand ? (
                        <button
                          type="button"
                          onClick={() => setOpenTool(isOpen ? null : t.name)}
                          aria-expanded={isOpen}
                          className="ui-button-link text-ember-deep decoration-ember-deep/40 hover:decoration-ember-deep"
                        >
                          {count} {isOpen ? "▾" : "▸"}
                        </button>
                      ) : (
                        count
                      )}
                    </td>
                    <td className="py-1 text-muted-foreground">{t.notes || "—"}</td>
                  </tr>
                  {isOpen && (
                    <tr className="border-b border-border/50 bg-secondary">
                      <td colSpan={6} className="p-3">
                        {toolFindings.length !== count && (
                          <p className={`${typo.meta} mb-2 text-muted-foreground`}>
                            {t.name} reported {count} raw result{count === 1 ? "" : "s"}; {toolFindings.length} shown
                            after dedup and normalization across tools.
                          </p>
                        )}
                        <FindingsTable findings={toolFindings} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
      </DataTable>
      <div className={`${typo.meta} mt-3 space-y-1 text-muted-foreground`}>
        <p>
          <span className="font-medium text-muted-foreground">Status</span> shows whether the tool ran —{" "}
          <span className="text-success">ok</span> (ran),{" "}
          <span className="text-muted-foreground/70">not_applicable</span> (nothing for it to scan), or{" "}
          <span className="text-danger">failed/missing</span> — not whether it found anything.
        </p>
        <p>
          <span className="font-medium text-muted-foreground">Findings</span> is the raw count each tool reported; click a
          count to see them. Findings feed the <span className="font-medium text-muted-foreground">Health score</span> above
          as a severity-weighted density, so a tool can report findings while the run still passes — the run passes when
          that score clears its floor, not when findings reach zero.
        </p>
        {!scanFindings && <p className="italic">Finding details appear once the run completes.</p>}
      </div>
    </Section>

  );
}

/** The Final metrics section: line and branch coverage and the acceptance-criteria traceability summary. */
function FinalMetricsSection({ metrics }: { metrics: NonNullable<MetricsReportState["metrics"]> }) {
  return (
    <Section title="Final metrics">
      <div className={`${typo.meta} space-y-1 text-foreground`}>
        {metrics.coverage?.line_rate != null && <p>Line coverage: {metrics.coverage.line_rate.toFixed(1)}%</p>}
        {metrics.coverage?.branch_rate != null && <p>Branch coverage: {metrics.coverage.branch_rate.toFixed(1)}%</p>}
        {metrics.traceability_summary && (
          <div className="space-y-0.5">
            <p>
              Traceability: {metrics.traceability_summary.covered} of {metrics.traceability_summary.total} acceptance
              criteria linked to specific tests
              {metrics.traceability_summary.untested > 0 ? `, ${metrics.traceability_summary.untested} not yet linked` : ""}
            </p>
            <p className={`${typo.meta} text-muted-foreground`}>
              Each acceptance criterion is matched to the individual tests that verify it (from the run&apos;s
              test-attribution ledger). This is separate from the code coverage above — a low number reflects missing
              criterion-to-test links, not missing tests.
            </p>
          </div>
        )}
      </div>
    </Section>

  );
}

/** The Test hardening section: the stable failures and the quarantined flaky tests, or "none". */
function TestHardeningSection({ tests }: { tests: NonNullable<WorkflowState["test_hardening"]> }) {
  const listOrNone = (items: string[] | undefined) => (items?.length ? items.join(", ") : "none");
  return (
    <Section title="Test hardening">
      <div className={`${typo.meta} space-y-1 text-foreground`}>
        <p>Stable failures: {listOrNone(tests.stable_fail)}</p>
        <p>Flaky (quarantined): {listOrNone(tests.flaky)}</p>
      </div>
    </Section>
  );
}

/** The rebuild check the pipeline runs after `afterStageKey`, as a RebuildConnector -- nothing when the
 * pipeline places none there or it has no phase yet. Same "time lag with nothing shown" gap Build tab
 * already surfaces via RebuildConnector (user feedback 2026-09-06) applies here too: a rebuild check runs
 * after remediation and again after adversarial-compliance, unattributed to either real stage either
 * side of it. */
function RebuildAfter({ state, afterStageKey }: { state: WorkflowState; afterStageKey: string }) {
  const [runActivity] = useRunActivity();
  const sharedRunningPhases = useRunningPhases();
  const { rebuildPlacements } = usePipeline();
  const runningPhases = runActivity?.runActive === false ? EMPTY_PHASES : sharedRunningPhases;
  const placement = rebuildPlacements.find((p) => p.afterStageKey === afterStageKey);
  const phase = placement && rebuildPhase(state, placement, runActivity?.runActive, runningPhases);
  if (!placement || !phase) return null;
  return (
    <RebuildConnector
      running={phase.running}
      status={phase.status}
      failedHere={state.run_failure?.stage === placement.rebuildKey}
      isRedGate={false}
    />
  );
}

/** The line Quality shows while none of its sections has content. Mid-run reattach gap (same fold-in
 * fix as SessionOverview/BuildView, 2026-09-11): state.stages is empty for the whole gap, which used to
 * leave this permanently on "haven't run yet" even once the durable current_stage confirmed Quality was
 * already running -- user-reported live, thread 8242ea6d (reattached at Remediation, tab still said not
 * run). Root-caused 2026-09-12: this ALSO used to claim "running" forever after, since it only ever
 * compared stage order and never checked whether the run had actually stopped/failed in the meantime --
 * same class of staleness qualityDot (AppShell.tsx) was already fixed for. */
function QualityEmptyState({ runActivity }: { runActivity: ReturnType<typeof useRunActivity>[0] }) {
  const { stageOrderIndex } = usePipeline();
  return (
    <p className={`${typo.body} text-muted-foreground`}>
      {stageOrderIndex(runActivity?.currentStage) < stageOrderIndex("remediation") // stage-literal-ok: bespoke empty-state copy
        ? "Quality stages haven’t run yet — they start after the build stages complete."
        : qualityPendingCopy(runActivity)}
    </p>
  );
}

function QualityViewImpl({
  scanFindings,
  scrollRequest,
}: {
  scanFindings?: RemediationFinding[] | null;
  /** Set by a MetricsBar pill click (via AppShell's onJumpToSection) -- see the effect below for
   * how a section key resolves to a scroll target. */
  scrollRequest?: { section: string } | null;
}) {
  const { state } = useWorkflowAgent();
  const tests = state.test_hardening;
  const metrics = state.metrics_report?.metrics;
  useScrollToSection(scrollRequest);
  const findingsById = useFindingsById(scanFindings);

  // remediation/adversarial-compliance are real StageState-shaped stages (graph.py's StageSpec),
  // not the phantom quality_remediation/security_remediation fields this view used to read (those
  // were never produced by the backend -- root-caused 2026-09-11, see workflow-types.ts's
  // RemediationContent docstring).
  const remediationStage = state.stages?.remediation;
  const remediation = liveStageContent<RemediationContent>(remediationStage);
  const compliance = liveStageContent<AdversarialComplianceReport>(state.stages?.["adversarial-compliance"]); // stage-literal-ok: bespoke compliance report section

  const [runActivity] = useRunActivity();

  return (
    <ViewContainer>
      <div>
        <h1 className={`${typo.tabTitle}`}>Quality</h1>
        <p className={`${typo.tabDesc} text-muted-foreground`}>
          Scan findings, remediation decisions, tests, and metrics as the pipeline hardens the repo.
        </p>
      </div>

      <ScanDataNotice metrics={metrics} />

      <HealthScoreSection scan={state.repo_scan} />

      {remediation && (
        <RemediationSection remediation={remediation} status={remediationStage?.status} findingsById={findingsById} />
      )}
      <RebuildAfter state={state} afterStageKey="remediation" /> {/* stage-literal-ok: bespoke rebuild-placement sections */}

      {compliance && <ComplianceSection compliance={compliance} />}
      <RebuildAfter state={state} afterStageKey="adversarial-compliance" /> {/* stage-literal-ok: bespoke rebuild-placement sections */}

      {tests && <TestHardeningSection tests={tests} />}

      <ScanSections metrics={metrics} scanFindings={scanFindings} />

      {!remediation && !compliance && !tests && !metrics && <QualityEmptyState runActivity={runActivity} />}
    </ViewContainer>
  );
}

/** Scroll-to-and-highlight the section a metrics pill was clicked for. "gate" has no dedicated
 * findings list today, so it lands on Remediation (the closest existing anchor); every other key
 * is a HealthBreakdown subscore row, falling back to the Health score section itself when that
 * row doesn't exist (old data with no health_subscores, or the row's metric was unmeasured this
 * scan). Wrapped in one requestAnimationFrame: AppShell flips `hidden` on this whole view and
 * sets `scrollRequest` in the same event handler, but a just-unhidden subtree isn't guaranteed to
 * have real layout the same synchronous tick in every browser -- the rAF is free insurance
 * against scrolling to a stale (zero-height) position rather than an assumption that it's fine. */
function useScrollToSection(scrollRequest: { section: string } | null | undefined) {
  useEffect(() => {
    if (!scrollRequest) return;
    const frame = requestAnimationFrame(() => {
      const target =
        (scrollRequest.section === "gate"
          ? document.getElementById("section-remediation")
          : document.getElementById(`subscore-${scrollRequest.section}`)) ??
        document.getElementById("section-health");
      if (!target) return;
      target.scrollIntoView({ behavior: "smooth", block: "start" });
      target.classList.add("ring-2", "ring-ember", "ring-offset-2", "rounded");
      setTimeout(() => target.classList.remove("ring-2", "ring-ember", "ring-offset-2", "rounded"), 1600);
    });
    return () => cancelAnimationFrame(frame);
  }, [scrollRequest]);
}

/** Keyed by BOTH `id` and `finding_key` (repo_scan.py's own dashboard shape uses `id`; some
 * older callers/fixtures use `finding_key` for the identical value) so a lookup by either name
 * resolves the same finding. `scanFindings` is only populated for a COMPLETED run's committed
 * report.json (see the page component's own comment on why) -- for an in-progress run this is
 * undefined and every findings_addressed/known_gaps line falls back to its raw id text, which is
 * the same "degrade to the old behavior, never crash" contract FindingRefLines already has. */
function useFindingsById(scanFindings: RemediationFinding[] | null | undefined) {
  return useMemo(() => {
    const map = new Map<string, RemediationFinding>();
    for (const f of scanFindings ?? []) {
      if (f.id) map.set(f.id, f);
      if (f.finding_key) map.set(f.finding_key, f);
    }
    return map;
  }, [scanFindings]);
}

/** A stage's approved content, falling back to the in-flight `draft` so the view reads live, same
 * as BuildView's StageCard, rather than staying blank until the stage's own (gateless) auto-approve. */
function liveStageContent<T>(stage: { approved_content?: unknown; draft?: unknown } | undefined): T | null | undefined {
  return (stage?.approved_content ?? stage?.draft) as T | null | undefined;
}

type QualityMetrics = NonNullable<WorkflowState["metrics_report"]>["metrics"];

/** The server's notice that the vulnerability data this scan used is old (null while it is fresh). */
function ScanDataNotice({ metrics }: { metrics: QualityMetrics | undefined }) {
  const notice = metrics?.repo_scan?.summary?.scan_data?.notice;
  if (!notice) return null;
  return <p className={`${NOTICE_TONE_CLASS[notice.tone] ?? "ui-notice-info"} ${typo.meta} p-3`}>{notice.text}</p>;
}

/** The sections built from the final metrics: the declared scan policy, the tools, the final
 * metrics and the hotspots, each only when it has rows. */
function ScanSections({ metrics, scanFindings }: { metrics: QualityMetrics | undefined; scanFindings?: RemediationFinding[] | null }) {
  // The repository's declared scan policy and what it removed this scan (server-built rows).
  const scanPolicy = metrics?.repo_scan?.summary?.scan_policy;
  const tools = metrics?.repo_scan?.tools;
  const hotspots = metrics?.churn?.hotspots;
  return (
    <>
      {scanPolicy && scanPolicy.length > 0 && <ScanPolicySection scanPolicy={scanPolicy} />}

      {tools && tools.length > 0 && <ToolsSection tools={tools} scanFindings={scanFindings} />}

      {metrics && <FinalMetricsSection metrics={metrics} />}

      {/* Computed by repo_scan.py on every `full`-profile scan (churn x complexity, joined via
          _assemble_metrics) but never rendered anywhere until now -- same data the standalone
          health-report page shows, via the same shared HotspotsTable. */}
      {hotspots && hotspots.length > 0 && (
        <Section title="Hotspots" id="section-hotspots">
          <HotspotsTable hotspots={hotspots} />
        </Section>
      )}
    </>
  );
}

// scanFindings/scrollRequest are stable/intentional-change-only props (see AppShell's own call
// site) -- memoized so AppShell's unrelated local-state re-renders don't also force this while
// it's the hidden tab.
export const QualityView = memo(QualityViewImpl);
