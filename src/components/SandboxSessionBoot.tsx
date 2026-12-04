"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useRunActivity } from "@/lib/run-activity-context";
import { useSandboxStatus } from "@/lib/sandbox-status-context";

/**
 * Fires sandbox provisioning (architecture plan Section C) in the background when a workflow
 * session opens. Non-blocking: graph.py falls back to local-stdio Copilot execution when no
 * sandbox is registered yet for a thread, so the rest of the page is fully usable while this is
 * still in flight -- this only surfaces a small status banner, it never blocks rendering.
 *
 * The one place every workspace banner lives: preparing, idle-paused (the server's
 * workspace_notice + Reconnect) and a failed provision (its reason + Try again).
 *
 * Status lives in SandboxStatusProvider (not local state) so AppShell's auto-trigger effect can
 * gate on the same readiness signal without prop-drilling.
 */
export function SandboxSessionBoot({
  sessionId,
  owner,
  repo,
  branch,
  resume,
  codeGenMode,
  skip,
}: {
  /** This session's own id -- a UUID minted client-side for a new session, or the historical
   * session being resumed. Forwarded as-is to the provision route/agent; never derived here. */
  sessionId: string;
  owner: string;
  repo: string;
  branch: string;
  /** ?resume=1 from the workflow page's searchParams (set by SessionHistory's Resume button) --
   * forwarded to the provision route so the agent's registry meta carries it into intake_node. */
  resume?: boolean;
  /** ?mode= -- the New Session dialog's answer (CodeGenModePicker, shown by /select before it
   * navigates here). Undefined everywhere else; the agent only ever uses it to fill a session's
   * still-NULL code_gen_mode, never to overwrite a pinned one, so a reload resending it is harmless. */
  codeGenMode?: string;
  /** True for a terminal (completed/failed/rejected) session opened WITHOUT ?resume=1 -- there is
   * nothing to provision (the container/branch may not even exist anymore) and nothing here should
   * try. Still the one place that resolves sandboxStatus out of its "provisioning" default --
   * skipping the POST but leaving status unset would strand the header's pill on "Connecting…"
   * forever (observed live: reopening a completed session via its Report link). Set to
   * "terminated" instead: truthful (no live container), and every sandboxStatus-gated check
   * elsewhere (`!== "ready"`, `=== "provisioning"`) already treats it the same as never having
   * provisioned. */
  skip?: boolean;
}) {
  const [status, setStatus] = useSandboxStatus();
  // A failed provision's reason, shown verbatim with a Try again button (e.g. the agent's 404/409
  // resume guards, a docker failure) -- see `provision` below.
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  // One-shot latch (root-caused 2026-09-13, "container keeps dying" investigation): this
  // component's own name promises a boot-time decision, but `skip` sat in the effect's dependency
  // array below, so any LATER change to it re-ran this whole effect mid-session -- and a fetch
  // fired from it uses THIS component's own `branch` prop, which is the URL's source/PR-target
  // segment, not `sessionRow.work_branch`. `skip` flips true->false the instant a Session
  // Overview recovery action (rewind/retry/continue) succeeds and the durable row's status leaves
  // its terminal state -- exactly when this fired a SECOND, wrongly-branched provision call.
  // local_docker.py's provision() treats any branch mismatch against the running container as a
  // genuine "PR target changed", stops the container that action's own (correctly-branched)
  // ensureSandboxProvisioned call had just set up, and reprovisions against the wrong branch,
  // which then dies. Session Overview's own recovery handlers already provision correctly before
  // every action now, so this component's ENTIRE job -- skip or fetch -- only needs to happen
  // once per session, at genuine page-open; latched before either branch below, not just the
  // fetch one, so a session that started `skip`-true also never re-decides later.
  const decidedForRef = useRef<string | null>(null);
  const [runActivity] = useRunActivity();
  const workspaceNotice = runActivity?.workspaceNotice ?? null;

  /** POST /api/sessions/provision; resolves null on success, else the server's reason -- the
   * agent's own `detail` (every agent error, and agentFetch's "agent unreachable" 502) or the
   * proxy's `error`. Reading only `error` used to hide every agent-side reason behind generic copy. */
  const provision = useCallback(
    async (resumeFlag: boolean): Promise<string | null> => {
      try {
        const res = await fetch("/api/sessions/provision", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            sessionId,
            owner,
            repo,
            branch,
            resume: resumeFlag,
            // Omitted (JSON.stringify drops an `undefined` value) when the URL carries no ?mode=.
            codeGenMode,
          }),
        });
        if (res.ok) return null;
        const body = await res.json().catch(() => null);
        const reason = body?.detail ?? body?.error;
        return typeof reason === "string" && reason ? reason : `HTTP ${res.status}`;
      } catch (err) {
        return err instanceof Error ? err.message : String(err);
      }
    },
    [sessionId, owner, repo, branch, codeGenMode],
  );

  useEffect(() => {
    if (decidedForRef.current === sessionId) return;

    if (skip) {
      decidedForRef.current = sessionId;
      setStatus("terminated");
      return;
    }

    decidedForRef.current = sessionId;
    let cancelled = false;
    void provision(Boolean(resume)).then((error) => {
      if (cancelled) return;
      setErrorMessage(error);
      setStatus(error === null ? "ready" : "error");
    });
    return () => {
      cancelled = true;
    };
  }, [skip, sessionId, resume, provision, setStatus]);

  // Reconnect (an idle-paused workspace) and Retry (a failed provision) -- the same provision call
  // as page-open, minus `resume`: that one-shot flag belongs to the Resume button's own open.
  async function reconnect() {
    setErrorMessage(null);
    setStatus("provisioning");
    const error = await provision(false);
    setErrorMessage(error);
    setStatus(error === null ? "ready" : "error");
  }

  if (skip || status === "ready" || status === "terminated") return null;

  if (status === "paused") {
    // No server notice = a stopped run whose own notice (AppShell's run notice, Resume) covers it.
    if (workspaceNotice == null) return null;
    return (
      <div role="status" className="flex items-center gap-3 border-b border-info/40 bg-info-tint px-4 py-1.5 text-xs text-foreground">
        <span className="flex-1">{workspaceNotice.text}</span>
        <button
          type="button"
          onClick={() => void reconnect()}
          className="shrink-0 ui-button px-2 py-0.5"
        >
          {workspaceNotice.action.label}
        </button>
      </div>
    );
  }

  if (status === "error") {
    return (
      <div className="flex items-center gap-3 border-b border-warning/40 bg-warning-tint px-4 py-1.5 text-xs text-foreground">
        <span className="flex-1">The workspace couldn&apos;t start: {errorMessage ?? "no reason was given"}</span>
        <button
          type="button"
          onClick={() => void reconnect()}
          className="shrink-0 ui-button px-2 py-0.5"
        >
          Try again
        </button>
      </div>
    );
  }

  return (
    <div className="border-b border-border bg-secondary px-4 py-1.5 text-xs text-muted-foreground">
      Preparing dev-tool sandbox…
    </div>
  );
}
