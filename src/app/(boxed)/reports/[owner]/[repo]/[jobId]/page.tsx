"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { ReportFrame } from "@/components/ReportFrame";
import { typo } from "@/lib/typography";

/** The agent's health_report.job_view (GET /health-reports/{id}, through ../../api/health-reports/[jobId]):
 * a ready-to-render view model. `html` is the Metrics Report's Code Health scope as a standalone
 * document, or null with a server-written `notice` for a report stored before that format. This page
 * renders it and offers the downloads; it decides nothing. */
interface HealthReportJob {
  job_id: string;
  owner: string;
  repo: string;
  branch: string;
  status: "queued" | "running" | "completed" | "failed";
  error: string | null;
  html: string | null;
  notice: string | null;
  sarif: unknown;
  sbom: unknown;
}

const TERMINAL = new Set(["completed", "failed"]);

export default function HealthReportPage() {
  const params = useParams<{ owner: string; repo: string; jobId: string }>();
  const owner = decodeURIComponent(params.owner);
  const repo = decodeURIComponent(params.repo);
  const jobId = decodeURIComponent(params.jobId);

  const [job, setJob] = useState<HealthReportJob | null>(null);
  const [pollError, setPollError] = useState<string | null>(null);
  const [startedAt] = useState(() => Date.now());
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    let cancelled = false;
    // Polls until the job settles, then stops: a finished job's payload carries the whole report,
    // SARIF and SBOM, which must not be re-downloaded every 15 seconds.
    function stop() {
      clearInterval(interval);
      window.removeEventListener("focus", load);
    }
    function load() {
      fetch(`/api/health-reports/${encodeURIComponent(jobId)}`)
        .then((res) => {
          if (!res.ok) throw new Error(`Failed to load report (${res.status})`);
          return res.json();
        })
        .then((data: HealthReportJob) => {
          if (cancelled) return;
          setJob(data);
          setPollError(null);
          if (TERMINAL.has(data.status)) stop();
        })
        .catch((err: Error) => {
          if (!cancelled) setPollError(err.message);
        });
    }
    const interval = setInterval(load, 15_000);
    window.addEventListener("focus", load);
    load();
    return () => {
      cancelled = true;
      stop();
    };
  }, [jobId]);

  useEffect(() => {
    if (job?.status === "completed" || job?.status === "failed") return;
    const timer = setInterval(() => setElapsed(Math.floor((Date.now() - startedAt) / 1000)), 1000);
    return () => clearInterval(timer);
  }, [job?.status, startedAt]);

  if (pollError) {
    return <p className="p-6 text-sm text-danger">{pollError}</p>;
  }
  if (!job || job.status === "queued" || job.status === "running") {
    const mins = Math.floor(elapsed / 60);
    const secs = elapsed % 60;
    return (
      <div className="p-6">
        <h1 className={typo.tabTitle}>Generating Code Health Report…</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          {owner}/{repo}
          {job?.branch ? `@${job.branch}` : ""} — every static analysis tool runs, so this takes several minutes.
          Elapsed: {mins}m {secs}s.
        </p>
      </div>
    );
  }
  if (job.status === "failed") {
    return (
      <div className="p-6">
        <h1 className={`${typo.tabTitle} text-danger`}>Report generation failed</h1>
        <p className="mt-2 text-sm text-danger">{job.error}</p>
      </div>
    );
  }
  if (!job.html) {
    return <p className="p-6 text-sm text-muted-foreground">{job.notice ?? "Report completed but produced no data."}</p>;
  }

  // Each download is a plain link to a route that answers with Content-Disposition: attachment --
  // the browser saves a file; nothing here builds or opens a blob: URL (spec 2026-10-08 §4.2).
  const downloadHref = (kind: string) => `/api/health-reports/${encodeURIComponent(jobId)}?format=${kind}`;
  const downloads: [kind: string, label: string, available: boolean][] = [
    ["html", "Download report", true],
    ["sarif", "Download SARIF", job.sarif != null],
    ["sbom", "Download SBOM", job.sbom != null],
  ];

  return (
    <div className="mx-auto w-[96vw] space-y-4 py-6">
      <ReportFrame src={downloadHref("page")} />
      <div className="flex gap-2 border-t border-border pt-4">
        {downloads
          .filter(([, , available]) => available)
          .map(([kind, label]) => (
            <a
              key={kind}
              href={downloadHref(kind)}
              download
              className="ui-button px-4 py-2 text-sm"
            >
              {label}
            </a>
          ))}
      </div>
    </div>
  );
}
