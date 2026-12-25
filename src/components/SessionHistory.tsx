"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { ContainerStatusButton } from "@/components/ContainerStatus";
import { RunningSpinner } from "@/components/Spinner";
import { terminateSession } from "@/lib/agent-client";
import { useFetchedPipeline } from "@/lib/pipeline";
import { pollWithFocus } from "@/lib/poll";
import type { Session } from "@/lib/session-types";
import { styleRef } from "@/lib/style-ref";

const STATUS_BADGE: Record<Session["status"], string> = {
  completed: "bg-success-tint text-foreground",
  failed: "bg-danger-tint text-foreground",
  rejected: "bg-warning-tint text-foreground",
  in_progress: "bg-info-tint text-foreground",
};

/** Differentiated label for an `in_progress` row -- the DB status itself doesn't distinguish
 * genuinely-executing from paused-at-a-gate from crashed-and-abandoned (Workflow Liveness Fix);
 * `run_active`/`interrupted` are live/derived signals from the session API, not new DB values, so
 * STATUS_BADGE's own 4-key color map stays untouched -- only this label differentiates further. */
function inProgressLabel(s: Session): string {
  if (s.run_active) return "Active";
  if (s.awaiting_gate) return "Awaiting review";
  if (s.interrupted) return "Interrupted";
  return "In progress";
}

function ProgressIndicator({ currentStage }: { currentStage: string | null }) {
  // Stage order/labels from the backend pipeline descriptor; until it loads (or if the agent is
  // unreachable) this degrades to the raw key with no bar, same as an unknown key.
  const pipeline = useFetchedPipeline();
  if (!currentStage) return <span className="text-xs text-muted-foreground">Starting…</span>;
  const total = pipeline?.order.length ?? 0;
  const index = pipeline?.order.indexOf(currentStage) ?? -1;
  const label = index === -1 ? currentStage : `Stage ${index + 1} of ${total}: ${pipeline!.stageLabel(currentStage)}`;
  return (
    <div className="flex flex-col gap-1">
      <span className="text-xs text-muted-foreground">{label}</span>
      {index !== -1 && (
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
          <div
            className="h-full rounded-full bg-info transition-all"
            ref={styleRef({ width: `${((index + 1) / total) * 100}%` })}
          />
        </div>
      )}
    </div>
  );
}

type SessionActionsProps = {
  s: Session;
  supportIssueId: string | null;
  deletingId: string | null;
  resume: (session: Session) => void;
  openLive: (session: Session) => void;
  openSupportIssue: (session: Session) => void;
  deleteSession: (session: Session) => void;
};

/** One history row's action buttons (resume / reattach / report / support issue / delete). */
function SessionActions({ s, supportIssueId, deletingId, resume, openLive, openSupportIssue, deleteSession }: SessionActionsProps) {
  return (
    <div className="flex gap-2">
      {/* Reattach vs Resume is keyed on container_alive (verified Docker truth,
          sessions_api._verified_container_alive), not `interrupted` (run_activity's
          in-memory "is a stream attached in THIS process right now" refcount, which reads
          false after every agent restart regardless of the container). A live container
          can always be cheaply reattached to -- SandboxSessionBoot's plain-URL provision
          call reattaches for free (local_docker's own _try_reattach) whether or not this
          process currently sees a stream as active -- so `interrupted` alone used to route
          a perfectly reattachable session through the costly resume-from-intake path
          instead (root-caused 2026-09-11). A genuinely failed run has no run to reattach
          to regardless of container state, so it always gets Resume. */}
      {/* finished_with_verdict (root-caused 2026-09-12): a "failed" row can ALSO mean "this
          run finished the whole pipeline normally and wrote a real report, it just scored
          merge_ready=false" -- server-enforced now (sessions_api.py's provision guard), so
          Resume would just 409. Route to the report instead of offering a button that fails. */}
      {((s.status === "failed" && !s.finished_with_verdict) || (s.status === "in_progress" && !s.container_alive)) && (
        <button
          type="button"
          title="Opens this run. Retry the failed check or redo a stage from the recovery panel at the top of the page."
          className="self-start ui-button-primary px-3 py-1 text-xs"
          onClick={() => resume(s)}
        >
          Open to resume
        </button>
      )}
      {s.status === "failed" && s.finished_with_verdict && (
        <button
          type="button"
          title="This run finished normally but scored merge_ready=false -- view its report, or continue from Requirements."
          className="self-start ui-button px-3 py-1 text-xs"
          onClick={() => openLive(s)}
        >
          View report
        </button>
      )}
      {s.status === "in_progress" && s.container_alive && (
        <button
          type="button"
          title="Reattaches to the sandbox already running -- nothing restarts, nothing is lost."
          className="self-start ui-button-primary px-3 py-1 text-xs"
          onClick={() => openLive(s)}
        >
          Reattach
        </button>
      )}
      {s.status === "failed" && (
        <button
          type="button"
          title="Files an issue in the org-configured support repo with the thread id and failure details (or opens the existing one)."
          className="self-start ui-button px-3 py-1 text-xs"
          disabled={supportIssueId === s.session_id}
          onClick={() => openSupportIssue(s)}
        >
          {supportIssueId === s.session_id ? "Filing…" : "Open support issue"}
        </button>
      )}
      {s.status === "completed" && (
        <>
          <button
            type="button"
            className="self-start ui-button px-3 py-1 text-xs"
            onClick={() => openLive(s)}
          >
            View report
          </button>
          {s.pr_url && (
            <a
              href={s.pr_url}
              target="_blank"
              rel="noreferrer"
              className="self-start ui-button px-3 py-1 text-xs"
            >
              View PR
            </a>
          )}
        </>
      )}
      <button
        type="button"
        title="Stops its container if running, deletes its GitHub branch, and removes it from this list."
        className="self-start ui-button px-3 py-1 text-xs hover:border-danger/40 hover:bg-danger-tint hover:text-danger"
        disabled={deletingId === s.session_id}
        onClick={() => deleteSession(s)}
      >
        {deletingId === s.session_id ? "Deleting…" : "Delete"}
      </button>
    </div>
  );
}

/**
 * Session list for /select, rendered once a repo AND branch are both chosen (SelectPage keys this
 * by (repo, branch) so switching either always re-fetches from scratch), OR the repo-scoped
 * Tickets page (`sourceBranch` omitted) -- Task: Tickets View, Scope §1. `sessions_api.py`'s
 * per-repo container cap (`provision_session`, "at most ONE live container per (owner, repo)")
 * still applies at provision time regardless of which caller this is -- the comment this replaced
 * was describing an intermediate state, not the current one.
 *
 * When `sourceBranch` is omitted, lists every ticket for the repo across all branches, split into
 * an Active section (`status === "in_progress"`) and a Past section (everything else) -- the
 * repo-scoped Tickets view has no single branch to key its fetch by. When `sourceBranch` is given,
 * renders the original flat single-list layout unchanged (existing /select usage).
 */
export function SessionHistory({
  owner,
  repo,
  sourceBranch,
  onInProgressChange,
}: {
  owner: string;
  repo: string;
  sourceBranch?: string;
  onInProgressChange?: (inProgress: boolean) => void;
}) {
  const router = useRouter();
  const [sessions, setSessions] = useState<Session[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [stoppingId, setStoppingId] = useState<string | null>(null);
  const [supportIssueId, setSupportIssueId] = useState<string | null>(null);
  const [supportIssueError, setSupportIssueError] = useState<string | null>(null);

  async function openSupportIssue(session: Session) {
    setSupportIssueId(session.session_id);
    setSupportIssueError(null);
    try {
      const res = await fetch("/api/sessions/support-issue", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sessionId: session.session_id }),
      });
      const body = (await res.json().catch(() => ({}))) as { url?: string; detail?: string };
      if (res.ok && body.url) {
        window.open(body.url, "_blank", "noreferrer");
      } else if (res.status === 409) {
        setSupportIssueError("No support repo configured — set one in organization settings.");
      } else {
        setSupportIssueError(body.detail ?? `Could not open support issue (${res.status})`);
      }
    } catch {
      setSupportIssueError("Could not open support issue: network error");
    } finally {
      setSupportIssueId(null);
    }
  }

  useEffect(() => {
    let cancelled = false;
    const params = new URLSearchParams({ owner, repo });
    if (sourceBranch) params.set("source_branch", sourceBranch);
    function load() {
      fetch(`/api/sessions/list?${params}`)
        .then((res) => {
          if (!res.ok) throw new Error(`Failed to load session history (${res.status})`);
          return res.json();
        })
        .then((data: { sessions: Session[] }) => {
          if (cancelled) return;
          setSessions(data.sessions);
          // Root-caused 2026-09-11: a failed poll (one-off docker/agent hiccup, the 15s interval
          // below usually recovers on its own) used to set `error` and leave it stuck forever --
          // nothing ever cleared it on a subsequent successful poll, so a transient blip looked
          // like a permanent failure. Same class of bug as TransportErrorBanner's own fix.
          setError(null);
          onInProgressChange?.(data.sessions.some((s) => s.status === "in_progress"));
        })
        .catch((err: Error) => {
          if (!cancelled) setError(err.message);
        });
    }
    // Workflow Liveness Fix: this used to be mount-only, unlike AppShell's durable-row poll (10s+
    // focus) and the Board's session-list poll (15s+focus) -- without a repoll, a badge could
    // never transition from its initial "in progress" load into "Interrupted" once the run
    // actually died, since run_active/interrupted only ever update via a fresh GET. Same interval
    // and pattern as the Board (page.tsx, same directory tree) uses for the same list shape.
    const stopPolling = pollWithFocus(load, 15_000);
    return () => {
      cancelled = true;
      stopPolling();
    };
    // onInProgressChange intentionally excluded -- a parent-supplied setState function's identity
    // must not re-trigger this fetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [owner, repo, sourceBranch]);

  // Opens a run that has genuinely stopped (failed) with ?resume=1 -- which only tells
  // SandboxSessionBoot to reprovision a dead container. It does NOT start the graph: since the
  // 2026-09-12 pivot only the recovery panel's explicit Retry/Redo (RecoveryPanel.tsx, shown at
  // the top of every tab for a failed run) advances it. This used to promise a resume and just
  // opened the furthest tab, with nothing running (2026-10-01). An in_progress session's
  // agent process and container are typically still alive and streaming on their own -- opening
  // it needs no such call at all, just the plain URL, which reattaches for free (confirmed live
  // the same day: zero new graph activity, correct live state). Calling that "Resume" too read as
  // "something might restart / work could be lost" for a session that was never stopped -- these
  // are deliberately two different actions now, not one function with two labels.
  function resume(session: Session) {
    router.push(`/workflow/${owner}/${repo}/${session.session_id}/${session.source_branch}?resume=1`);
  }

  function openLive(session: Session) {
    router.push(`/workflow/${owner}/${repo}/${session.session_id}/${session.source_branch}`);
  }

  async function stopContainer(session: Session) {
    setStoppingId(session.session_id);
    try {
      if (await terminateSession(session.session_id)) {
        setSessions((prev) =>
          prev?.map((s) => (s.session_id === session.session_id ? { ...s, container_alive: false } : s)) ?? prev,
        );
      }
    } finally {
      setStoppingId(null);
    }
  }

  async function deleteSession(session: Session) {
    const confirmed = window.confirm(
      `Delete "${session.title}"? This stops its container if one is running, deletes its ` +
        `GitHub branch (${session.work_branch}), and removes it from this list. This cannot be undone.`,
    );
    if (!confirmed) return;
    setDeleteError(null);
    setDeletingId(session.session_id);
    try {
      const res = await fetch("/api/sessions/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sessionId: session.session_id }),
      });
      const body = (await res.json().catch(() => ({}))) as { detail?: string };
      if (res.ok) {
        setSessions((prev) => prev?.filter((s) => s.session_id !== session.session_id) ?? prev);
      } else {
        setDeleteError(body.detail ?? `Delete failed (${res.status})`);
      }
    } catch {
      setDeleteError("Delete failed: network error");
    } finally {
      setDeletingId(null);
    }
  }

  function renderList(list: Session[]) {
    return (
      <ul className="flex flex-col gap-2">
        {list.map((s) => (
          <li
            key={s.session_id}
            className="flex flex-col gap-1 ui-panel px-3 py-2 text-sm"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="truncate font-medium text-foreground">{s.title}</span>
              <div className="flex shrink-0 items-center gap-2">
                <ContainerStatusButton
                  status={s.container_alive ? "ready" : "terminated"}
                  onStop={() => stopContainer(s)}
                  stopping={stoppingId === s.session_id}
                />
                <span
                  className={`flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${STATUS_BADGE[s.status]}`}
                >
                  {s.status === "in_progress" && s.run_active && <RunningSpinner className="h-3 w-3" />}
                  {s.status === "in_progress" ? inProgressLabel(s) : s.status.replace("_", " ")}
                </span>
              </div>
            </div>
            <div className="text-xs text-muted-foreground">
              {s.user_login || "unknown"} · started {s.started_at} · ended {s.ended_at ?? "—"}
              {!sourceBranch && ` · ${s.source_branch}`}
            </div>
            {s.status === "in_progress" && <ProgressIndicator currentStage={s.current_stage} />}
            {(s.status === "failed" || s.status === "rejected") && s.failure_message && (
              <p className={`text-xs ${s.status === "rejected" ? "text-warning" : "text-danger"}`}>
                {s.failure_stage}: {s.failure_type} — {s.failure_message}
              </p>
            )}
            <SessionActions
              s={s}
              supportIssueId={supportIssueId}
              deletingId={deletingId}
              resume={resume}
              openLive={openLive}
              openSupportIssue={openSupportIssue}
              deleteSession={deleteSession}
            />
          </li>
        ))}
      </ul>
    );
  }

  return (
    <div className="flex flex-col gap-2">
      {sourceBranch && <h2 className="text-sm font-medium text-foreground">Sessions on this branch</h2>}
      {[error, deleteError, supportIssueError].map(
        (message, i) => message && <p key={i} className="text-sm text-danger">{message}</p>,
      )}
      {!error && sessions === null && <p className="text-sm text-muted-foreground">Loading tickets…</p>}
      {sessions && <SessionLists sessions={sessions} sourceBranch={sourceBranch} renderList={renderList} />}
    </div>
  );
}

/** The loaded list: one flat list on /select (a branch is chosen), else Active and Past sections. */
function SessionLists({
  sessions,
  sourceBranch,
  renderList,
}: {
  sessions: Session[];
  sourceBranch?: string;
  renderList: (list: Session[]) => React.ReactNode;
}) {
  if (sessions.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        {sourceBranch ? "No sessions yet for this repository/branch." : "No tickets yet for this repository."}
      </p>
    );
  }
  if (sourceBranch) return renderList(sessions);
  const active = sessions.filter((s) => s.status === "in_progress");
  const past = sessions.filter((s) => s.status !== "in_progress");
  return (
    <>
      <div className="flex flex-col gap-2">
        <h2 className="text-sm font-medium text-foreground">Active</h2>
        {active.length === 0 ? (
          <p className="text-sm text-muted-foreground">No open ticket right now.</p>
        ) : (
          renderList(active)
        )}
      </div>
      <div className="flex flex-col gap-2">
        <h2 className="text-sm font-medium text-foreground">Past</h2>
        {past.length === 0 ? <p className="text-sm text-muted-foreground">No past tickets yet.</p> : renderList(past)}
      </div>
    </>
  );
}
