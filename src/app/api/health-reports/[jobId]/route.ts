import { NextResponse } from "next/server";
import { agentFetch } from "@/lib/agent-client";
import { sealedPage } from "@/lib/sealed-page";
import { hasRepoAccess, isAuthenticated } from "@/lib/session-access";

/** ?format= -> [job field, content type, file suffix]. A closed list: nothing else is ever served as a file. */
const DOWNLOADS: Record<string, [field: "html" | "sarif" | "sbom", type: string, suffix: string]> = {
  html: ["html", "text/html; charset=utf-8", "report.html"],
  sarif: ["sarif", "application/sarif+json", "findings.sarif"],
  sbom: ["sbom", "application/vnd.cyclonedx+json", "sbom.cdx.json"],
};

// A downloaded report is attachment-only, but a browser that ignores Content-Disposition must still
// not run it on the app origin: nosniff + a sandbox CSP, same posture as api/github/raw/route.ts.
const DOWNLOAD_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; sandbox",
  "Cache-Control": "private, no-store",
};

/**
 * Single health-report-job lookup, polled by the report page. A finished report bundles real
 * scanner output (gitleaks hits, semgrep findings, file paths) behind a bare job_id -- a random
 * UUID with no owner/repo check of its own on the agent side (same posture as a session id, see
 * session-access.ts's own module comment). Mirrors sessions/[sessionId]/route.ts exactly: fetch
 * the job first (it carries owner/repo), then gate on the caller's OWN GitHub access to that
 * repo, and collapse "no such job" and "exists but you can't see it" into the same 404 -- never
 * confirm a job's existence to a caller who can't see its repo.
 *
 * `?format=html|sarif|sbom` answers the same job as a file download (Content-Disposition:
 * attachment) instead of JSON: the page's download links and the report's own Details links
 * (agent metrics_report._links, light scope) both point here. Nothing builds or opens a blob: URL
 * (spec 2026-10-08 §4.2). `?format=page` answers the report as a sealed page (src/lib/sealed-page.ts) for the
 * report page's frame.
 */
export async function GET(request: Request, { params }: { params: Promise<{ jobId: string }> }) {
  if (!(await isAuthenticated())) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const format = new URL(request.url).searchParams.get("format");
  // Own keys only: `?format=constructor` must 404, not reach an inherited Object.prototype value.
  const download = format != null && Object.hasOwn(DOWNLOADS, format) ? DOWNLOADS[format] : null;
  const page = format === "page";
  if (format != null && !download && !page) {
    return NextResponse.json({ error: "not found" }, { status: 404, headers: DOWNLOAD_HEADERS });
  }

  const { jobId } = await params;
  const response = await agentFetch(`health-reports/${encodeURIComponent(jobId)}`);
  if (response.status === 404) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  if (!response.ok) {
    return NextResponse.json({ error: "not found" }, { status: 404 }); // fail closed, same as getAuthorizedSession
  }
  const job = (await response.json()) as { owner: string; repo: string; [key: string]: unknown };
  if (!(await hasRepoAccess(job.owner, job.repo))) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  if (page) {
    return typeof job.html === "string"
      ? sealedPage(job.html, { popups: true })
      : NextResponse.json({ error: "not found" }, { status: 404, headers: DOWNLOAD_HEADERS });
  }
  if (!download) {
    return NextResponse.json(job);
  }

  const [field, type, suffix] = download;
  const value = job[field];
  if (value == null) {
    return NextResponse.json({ error: "not found" }, { status: 404, headers: DOWNLOAD_HEADERS });
  }
  const body = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  const safe = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, "_");
  const filename = `code-health-${safe(job.owner)}-${safe(job.repo)}-${safe(jobId)}-${suffix}`;
  return new NextResponse(body, {
    headers: { ...DOWNLOAD_HEADERS, "Content-Type": type, "Content-Disposition": `attachment; filename="${filename}"` },
  });
}
