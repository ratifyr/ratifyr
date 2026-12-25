import { memo, useEffect, useRef, useState } from "react";
import { ReportFrame } from "@/components/ReportFrame";
import { ViewContainer } from "@/components/ViewContainer";
import { useWorkflowThread } from "@/lib/workflow-thread-context";
import type { DeltaSummary, RemediationFinding } from "@/lib/workflow-types";
import { typo } from "@/lib/typography";

export interface FilesChangedSummary {
  stat?: string;
  commits?: string;
}

/** The one slice of a completed run's committed report.json the app still reads outside the report
 * itself: the findings list QualityView's table shows (AppShell passes it through). */
export interface ReportExtras {
  findings?: RemediationFinding[];
}

/** The agent's GET /sessions/{id}/metrics-report (sessions_api.get_metrics_report), via the Next route: `html`
 * is standalone_html of the authoritative DB copy, or null when no report is stored (run still going, or a
 * session that finished before the Metrics Report). Then `notice` is the server's sentence for the tab, and
 * `legacy_href` -- only for a session that finished before the Metrics Report -- links its old EXIT-REPORT.md;
 * the notice itself is that link's text. Shown as given: the tab writes no report copy of its own. */
interface MetricsReportResponse {
  html?: string | null;
  notice?: string | null;
  legacy_href?: string | null;
}

export interface ReportViewProps {
  /** The report tab's own stage status. Only a refetch key: the report is written at finalize, so the
   * tab re-reads when this changes. */
  metricsExitStatus?: string;
  deltaSummary?: DeltaSummary | null;
  filesChanged?: FilesChangedSummary | null;
  /** Already-resolved <img> src URLs (through the raw-content proxy) -- never raw repo paths. */
  screenshotUrls?: string[];
}

/**
 * AppShell's Report tab. The report itself (verdict, blockers, summary, scores, criteria, risks,
 * links) is the agent's Metrics Report shown in ReportFrame's sandboxed iframe -- this component
 * renders none of its content. Below it stay the app panels that are not part of the report: delta
 * vs baseline, what was produced, and the e2e screenshot grid (spec 2026-10-08 §4.2, §10).
 */
function ReportViewImpl({ metricsExitStatus, deltaSummary, filesChanged, screenshotUrls }: ReportViewProps) {
  const { threadId } = useWorkflowThread();
  const [report, setReport] = useState<MetricsReportResponse | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/sessions/${encodeURIComponent(threadId)}/metrics-report`)
      .then((res) => (res.ok ? (res.json() as Promise<MetricsReportResponse>) : Promise.reject(new Error(String(res.status)))))
      .then((body) => {
        if (!cancelled) {
          setReport(body);
          setFailed(false);
        }
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [threadId, metricsExitStatus]);

  return (
    <ViewContainer>
      <div>
        <h1 className={typo.tabTitle}>Report</h1>
        <p className={`${typo.tabDesc} text-muted-foreground`}>Merge readiness, metrics, and what this run produced.</p>
      </div>

      {report?.html ? (
        <ReportFrame key={metricsExitStatus} src={`/api/sessions/${encodeURIComponent(threadId)}/metrics-report/page`} />
      ) : (
        <p className={`ui-inset px-4 py-3 ${typo.body} text-muted-foreground`}>
          {report?.notice ? (
            <ReportNotice notice={report.notice} href={report.legacy_href} />
          ) : (
            reportPendingCopy(failed || Boolean(report))
          )}
        </p>
      )}

      <div>
        <h2 className={`mb-2 ${typo.cardTitle} text-foreground`}>Delta vs baseline</h2>
        <DeltaTable deltaSummary={deltaSummary} />
      </div>

      <div>
        <h2 className={`mb-2 ${typo.cardTitle} text-foreground`}>What was produced</h2>
        {filesChanged?.stat || filesChanged?.commits ? (
          <div className="space-y-2">
            {filesChanged.stat && (
              <pre className={`max-h-64 font-mono overflow-auto ui-inset p-3 ${typo.meta}`}>{filesChanged.stat}</pre>
            )}
            {filesChanged.commits && (
              <pre className={`max-h-64 font-mono overflow-auto ui-inset p-3 ${typo.meta}`}>{filesChanged.commits}</pre>
            )}
          </div>
        ) : (
          <p className={`${typo.body} text-muted-foreground/70`}>Not recorded for this run.</p>
        )}
      </div>

      {screenshotUrls && screenshotUrls.length > 0 && (
        <div>
          <h2 className={`mb-2 ${typo.cardTitle} text-foreground`}>E2E Screenshots</h2>
          <ScreenshotGrid urls={screenshotUrls} />
        </div>
      )}
    </ViewContainer>
  );
}

// All props are stable property reads at AppShell's call site (screenshotUrls is now hoisted
// through its own useMemo there) -- memoized so AppShell's unrelated local-state re-renders don't
// also force this while it's the hidden tab.
export const ReportView = memo(ReportViewImpl);

/** Click-to-zoom screenshots: a native <dialog> (no lightbox library) gives Esc-to-close and, via
 * the backdrop-click check below, click-outside-to-close for free. */
/** The server's notice, linked to the legacy EXIT-REPORT.md when it sends one. */
function ReportNotice({ notice, href }: { notice: string; href?: string | null }) {
  return href ? (
    <a href={href} target="_blank" rel="noopener noreferrer" className="text-foreground underline">
      {notice}
    </a>
  ) : (
    notice
  );
}

/** No notice: a failed (or empty) fetch, else still loading. */
function reportPendingCopy(failedOrEmpty: boolean): string {
  return failedOrEmpty ? "The report could not be loaded." : "Loading the report…";
}

/** Delta direction (server vocabulary) → text tone; anything else stays muted. */
function directionTone(direction: string): string {
  if (direction === "improved") return "text-success";
  if (direction === "regressed") return "text-danger";
  return "text-muted-foreground";
}

function ScreenshotGrid({ urls }: { urls: string[] }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [active, setActive] = useState<string | null>(null);

  return (
    <>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        {urls.map((url) => (
          <button
            key={url}
            type="button"
            onClick={() => {
              setActive(url);
              dialogRef.current?.showModal();
            }}
            className="ui-button-ghost cursor-zoom-in"
            aria-label="View screenshot full size"
          >
            <img src={url} loading="lazy" className="max-w-full ui-panel" alt="E2E screenshot" />
          </button>
        ))}
      </div>
      <dialog
        ref={dialogRef}
        className="max-h-[90vh] max-w-[90vw] rounded-lg bg-transparent p-0 backdrop:bg-ink/70"
        onClick={(e) => {
          // Clicking the <dialog> element itself (not a descendant) means the click landed on the
          // backdrop area -- the standard native-<dialog> "click outside to close" pattern.
          if (e.target === dialogRef.current) dialogRef.current?.close();
        }}
      >
        {active && <img src={active} className="max-h-[90vh] max-w-[90vw] rounded-lg" alt="E2E screenshot, full size" />}
      </dialog>
    </>
  );
}

function DeltaTable({ deltaSummary }: { deltaSummary?: DeltaSummary | null }) {
  if (!deltaSummary) {
    return <p className={`${typo.body} text-muted-foreground/70`}>No baseline recorded for this repository -- nothing to diff.</p>;
  }
  const entries = Object.entries(deltaSummary.metrics || {});
  return (
    <div className="space-y-2">
      {entries.length > 0 && (
        <div className="overflow-x-auto ui-panel">
          <table className={`w-full text-left ${typo.tableCell}`}>
            <thead className={`bg-secondary ${typo.meta} uppercase text-muted-foreground`}>
              <tr>
                <th className="px-3 py-2">Metric</th>
                <th className="px-3 py-2">Before</th>
                <th className="px-3 py-2">After</th>
                <th className="px-3 py-2">Change</th>
              </tr>
            </thead>
            <tbody>
              {entries.map(([name, d]) => (
                <tr key={name} className="border-t border-border/50">
                  <td className="px-3 py-2 font-medium">{name}</td>
                  <td className="px-3 py-2">{d.from}</td>
                  <td className="px-3 py-2">{d.to}</td>
                  <td className={`px-3 py-2 ${directionTone(d.direction)}`}>
                    {d.delta} ({d.direction})
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className={`${typo.meta} text-muted-foreground`}>
        Findings: {deltaSummary.fixed_count} fixed, {deltaSummary.introduced_count} introduced, {deltaSummary.severity_changed} severity-changed.
      </p>
    </div>
  );
}
