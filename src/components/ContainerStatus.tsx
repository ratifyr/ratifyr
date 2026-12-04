"use client";

import type { SandboxStatus } from "@/lib/sandbox-status-context";

/**
 * The one dot+label+hover-to-stop look for "is this session's dev-tool container running" --
 * shared by WorkspaceHeader (the currently-open workflow page's live status) and SessionHistory
 * (a per-row snapshot from the session list). Same component, two different data sources: the
 * header reads live client state from SandboxStatusProvider; history rows read the agent's
 * `container_alive` flag from `GET /sessions` and only ever resolve to "ready" or "terminated".
 */
const CONTAINER_STATUS_META: Record<SandboxStatus, { label: string; dot: string; pulse: boolean }> = {
  provisioning: { label: "Connecting…", dot: "bg-warning", pulse: true },
  ready: { label: "Connected", dot: "bg-success", pulse: true },
  paused: { label: "Paused", dot: "bg-info", pulse: false },
  error: { label: "Disconnected", dot: "bg-danger", pulse: false },
  terminated: { label: "Stopped", dot: "bg-mist", pulse: false },
};

export function ContainerStatusButton({
  status,
  onStop,
  stopping,
}: {
  status: SandboxStatus;
  /** Omit to render a plain, non-interactive pill (nothing to stop). */
  onStop?: () => void;
  stopping?: boolean;
}) {
  const meta = CONTAINER_STATUS_META[status];
  const dot = <span className={`h-2 w-2 shrink-0 rounded-full ${meta.dot} ${meta.pulse ? "animate-pulse" : ""}`} />;

  // Identical footprint in every state (backlog item 2, 2026-08-31): the provisioning->ready
  // span->button swap (and the hover label swap) changed the pill's width and reflowed the whole
  // tab row -- a visible flicker on every session load. min-w fits the widest label
  // ("Stop container"); both variants share border width, padding and weight (ui-button is font-medium).
  const pillClass = "flex min-w-[7.5rem] items-center justify-center gap-1.5 px-2 py-1 text-xs font-medium text-muted-foreground";

  if (status !== "ready" || !onStop) {
    return (
      <span className={`ui-panel ${pillClass}`}>
        {dot}
        {meta.label}
      </span>
    );
  }

  return (
    <button
      type="button"
      onClick={onStop}
      disabled={stopping}
      title="Click to stop this session's dev-tool container"
      className={`ui-button ${pillClass} group hover:border-danger/40 hover:bg-danger-tint hover:text-danger`}
    >
      {dot}
      <span className="group-hover:hidden">{stopping ? "Stopping…" : "Connected"}</span>
      <span className="hidden group-hover:inline">{stopping ? "Stopping…" : "Stop container"}</span>
    </button>
  );
}
