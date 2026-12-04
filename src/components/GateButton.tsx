"use client";

import { UseAgentUpdate, useAgent } from "@copilotkit/react-core/v2";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useRecovery } from "@/components/RecoveryPanel";
import { usePipeline } from "@/lib/pipeline";
import { useRunActivity } from "@/lib/run-activity-context";
import { useOptionalSandboxStatus } from "@/lib/sandbox-status-context";
import { typo } from "@/lib/typography";
import { useStructuralRunEvents } from "@/lib/use-run-events";
import { useWorkflowThread } from "@/lib/workflow-thread-context";

// The tab strip and the verification gates are built server-side (agent/src/gate_view.py, GET
// /sessions/{id}/tabs and /gates/{tabId}). This file only renders what it receives: it knows no
// stage, check or status -- the one thing it maps is a tone/style name to CSS classes.

type IconTone = "passed" | "failed" | "warn" | "verifying" | "not_run" | "off" | "unknown";
type CellTone = "pass" | "fail" | "warn" | "muted";
export type TabTone = "done" | "error" | "awaiting" | "running" | "none";

interface GateIcon {
  tone: IconTone;
  badge: string;
  label: string;
}

/** One entry of GET /sessions/{id}/tabs, in the descriptor's tab order. */
export interface StripTab {
  tab_id: string;
  label: string;
  enabled: boolean;
  tone: TabTone;
  /** The gate after this tab; null when it gates nothing. `enabled`: whether its screen can be
   * opened (the server ties it to the tab's own). */
  gate: { icon: GateIcon; enabled: boolean } | null;
}

interface GateCell {
  text: string;
  sub: string | null;
  badge: string | null;
  collapsible: boolean;
  tone: CellTone | null;
}

/** A recovery action the server put on the failed check's row (or its section). The frontend only
 * dispatches on `id` (retry the failed check in place / redo its stage) -- what applies is decided
 * server-side (gate_view._attach_recovery). */
interface GateAction {
  id: "retry" | "redo";
  label: string;
  style: "primary" | "link";
}

/** GET /sessions/{id}/gates/{tabId}. */
interface GateScreen {
  title: string;
  subtitle: string;
  legend: { text: string; bold: boolean }[];
  columns: { key: string; label: string; style: string }[];
  sections: {
    key: string;
    heading: string;
    facts: string[];
    feedback: string | null;
    attempts: { label: string; disabled: boolean; options: { id: string; label: string; time: string | null; selected: boolean }[] };
    groups: { heading: string | null; rows: { key: string; cells: Record<string, GateCell>; actions: GateAction[] }[] }[];
    actions: GateAction[];
  }[];
}

/** View id of a tab's gate in AppShell's tab strip. */
export const gateViewId = (tabId: string) => `gate:${tabId}`;

// Status colours (green/amber/red/blue) are data semantics, not brand: DESIGN.md defines the palette
// only. Ember is never used as an error or warning colour; neutral tones come from the brand tokens.
const ICON_CLASS: Record<IconTone, string> = {
  // "Not enforced in this mode" is information, not "unavailable" -- no fade here; a gate that
  // can't be opened gets that look from `enabled` instead.
  off: "text-muted-foreground/70",
  unknown: "text-muted-foreground",
  not_run: "text-muted-foreground/70",
  verifying: "text-info animate-pulse",
  passed: "text-success",
  failed: "text-danger",
  warn: "text-warning",
};

const TONE_CLASS: Record<CellTone, string> = {
  pass: "text-success",
  fail: "text-danger font-medium",
  warn: "text-warning",
  muted: "text-muted-foreground",
};

const ACTION_CLASS: Record<GateAction["style"], string> = {
  primary: "ui-button-primary px-3 py-1 text-xs",
  link: "ui-button-link text-xs text-danger",
};

const COLUMN_CLASS: Record<string, string> = {
  dim: "text-muted-foreground/70",
  strong: "font-medium text-foreground",
  muted: "text-muted-foreground",
  nowrap: "whitespace-nowrap",
  wide: "max-w-xs text-foreground",
};

/** Coalesces a burst of state/event changes into one refetch. */
const REFETCH_DEBOUNCE_MS = 300;

/** Fetches `url` (JSON) and refetches, debounced, whenever the run changes: the AG-UI state
 * object, run status, run-event count, the durable row's run activity / current stage / open
 * review, or the sandbox status (a review's actions unblock once the sandbox is up). Only
 * identities/counts are used as change signals -- nothing here reads what the state contains.
 * Keeps the last good response. Also backs the review view model (review-context.tsx). */
export function useGateFetch<T>(url: string): T | null {
  const { localAgentId } = useWorkflowThread();
  const { agent } = useAgent({ agentId: localAgentId, updates: [UseAgentUpdate.OnStateChanged, UseAgentUpdate.OnRunStatusChanged] });
  const eventCount = useStructuralRunEvents().length;
  const [runActivity] = useRunActivity();
  const runActive = runActivity?.runActive;
  const currentStage = runActivity?.currentStage;
  const reviewId = runActivity?.reviewId;
  const sandboxStatus = useOptionalSandboxStatus()?.[0];
  const { state, isRunning } = agent;
  const [data, setData] = useState<T | null>(null);
  useEffect(() => {
    let cancelled = false;
    const timer = setTimeout(() => {
      fetch(url, { cache: "no-store" })
        .then((r) => (r.ok ? (r.json() as Promise<T>) : null))
        .catch(() => null)
        .then((body) => {
          if (!cancelled && body != null) setData(body);
        });
    }, REFETCH_DEBOUNCE_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [url, state, isRunning, eventCount, runActive, currentStage, reviewId, sandboxStatus]);
  return data;
}

/** The tab strip as the server built it. Until the first response arrives: the descriptor's tabs,
 * only the first one open, no tone and no gates -- never a guessed colour. */
export function useTabStrip(): StripTab[] {
  const { threadId } = useWorkflowThread();
  const { tabs } = usePipeline();
  const body = useGateFetch<{ tabs: StripTab[] }>(`/api/sessions/${encodeURIComponent(threadId)}/tabs`);
  return useMemo(
    () => body?.tabs ?? tabs.map((t, i): StripTab => ({ tab_id: t.id, label: t.label, enabled: i === 0, tone: "none", gate: null })),
    [body, tabs],
  );
}

/** An arrow passing through a slatted gate -- the work passing a stage's checks. Stroke uses
 * currentColor, so the tone classes above tint it. */
function GateArrowIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 -0.5 38 21.5" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinejoin="round" className={className} aria-hidden>
      {/* arrow: shaft into a head */}
      <path d="M1 8h23V4l13 6-13 6v-4H1z" />
      {/* gate: a solid slanted slab, drawn over (and hiding) the shaft where they cross */}
      <path d="M11 3.75 17 0.7V18.3L11 20.25z" fill="currentColor" />
    </svg>
  );
}

/** The gate between stage tabs: a tab in its own right -- selecting it shows GateView. */
export function GateButton({ icon, enabled, active, onSelect }: { icon: GateIcon; enabled: boolean; active: boolean; onSelect: () => void }) {
  const { tone, badge, label } = icon;
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      aria-label={label}
      title={label}
      disabled={!enabled}
      onClick={onSelect}
      className={`ui-tab relative shrink-0 p-1 ${ICON_CLASS[tone] ?? ""} ${
        enabled ? "hover:bg-muted" : "cursor-not-allowed opacity-40"
      } ${active ? "bg-muted ring-2 ring-primary" : ""}`}
    >
      <GateArrowIcon className="h-[1.2375rem] w-[2.1875rem]" />
      {badge && (
        // design-ok: a one-character glyph drawn on the gate icon itself, not readable text
        <span aria-hidden className="absolute -right-0.5 -bottom-0.5 text-[0.5625rem] leading-none font-bold">
          {badge}
        </span>
      )}
    </button>
  );
}

/** A gate's screen, exactly as the server built it. A failed run's recovery actions run through
 * the same useRecovery() as Overview's panel (same confirm dialogs, same restart calls). */
export function GateView({ tabId, owner, repo, branch }: { tabId: string; owner: string; repo: string; branch: string }) {
  const { threadId } = useWorkflowThread();
  const recovery = useRecovery(owner, repo, branch);
  const runAction = (id: GateAction["id"]) => {
    if (recovery.mappedFailureTarget) void recovery.handleRestart(recovery.mappedFailureTarget, id === "redo");
  };
  const actions = (list: GateAction[] | undefined) => (
    <Actions actions={list} busy={recovery.restarting} onRun={runAction} />
  );
  const [attempt, setAttempt] = useState<string | null>(null);
  const query = attempt ? `?attempt=${encodeURIComponent(attempt)}` : "";
  const screen = useGateFetch<GateScreen>(`/api/sessions/${encodeURIComponent(threadId)}/gates/${encodeURIComponent(tabId)}${query}`);
  if (!screen) return null;
  return (
    <div className="flex flex-col gap-6 p-6">
      <header>
        <h2 className={typo.tabTitle}>{screen.title}</h2>
        <p className={`${typo.tabDesc} text-muted-foreground`}>{screen.subtitle}</p>
      </header>
      {screen.sections.map((section) => (
        <section key={section.key} className="flex flex-col gap-2">
          <div className={`flex flex-wrap items-center gap-x-4 gap-y-1 ${typo.body}`}>
            <h3 className="font-semibold">{section.heading}</h3>
            {section.facts.map((fact, i) => (
              <span key={i} className="text-muted-foreground">
                {fact}
              </span>
            ))}
            <label className="ml-auto flex items-center gap-1.5 text-muted-foreground">
              {section.attempts.label}
              <select
                className="ui-input px-2 py-1 text-sm"
                value={section.attempts.options.find((o) => o.selected)?.id ?? ""}
                onChange={(e) => setAttempt(e.target.value || null)}
                disabled={section.attempts.disabled}
              >
                {section.attempts.options.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.time ? `${o.label} · ${new Date(o.time).toLocaleString()}` : o.label}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <p className={`${typo.meta} text-muted-foreground`}>
            {screen.legend.map((seg, i) =>
              seg.bold ? (
                <span key={i} className="font-medium">
                  {seg.text}
                </span>
              ) : (
                seg.text
              ),
            )}
          </p>
          {section.feedback && (
            <p className={`rounded-lg bg-secondary p-2 whitespace-pre-wrap text-foreground ${typo.meta}`}>{section.feedback}</p>
          )}
          {actions(section.actions)}
          <div className="overflow-x-auto">
            <table className={`w-full text-left ${typo.tableCell}`}>
              <thead className="border-b border-border text-muted-foreground">
                <tr>
                  {screen.columns.map((c) => (
                    <th key={c.key} className="px-2 py-1.5 font-medium">
                      {c.label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {section.groups.map((group, g) => [
                  group.heading && (
                    <tr key={`heading-${g}`}>
                      <td colSpan={screen.columns.length} className="px-2 pt-3 pb-1 font-medium text-muted-foreground">
                        {group.heading}
                      </td>
                    </tr>
                  ),
                  ...group.rows.map((row) => (
                    <tr key={`${g}-${row.key}`} className="border-b border-border/50 align-top">
                      {screen.columns.map((c) => (
                        <Cell key={c.key} cell={row.cells[c.key]} className={COLUMN_CLASS[c.style] ?? ""}>
                          {c.key === "status" && actions(row.actions)}
                        </Cell>
                      ))}
                    </tr>
                  )),
                ])}
              </tbody>
            </table>
          </div>
        </section>
      ))}
    </div>
  );
}

function Actions({ actions, busy, onRun }: { actions: GateAction[] | undefined; busy: boolean; onRun: (id: GateAction["id"]) => void }) {
  if (!actions?.length) return null;
  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
      {actions.map((a) => (
        <button key={a.id} type="button" disabled={busy} className={ACTION_CLASS[a.style] ?? ""} onClick={() => onRun(a.id)}>
          {busy && a.style === "primary" ? "Working…" : a.label}
        </button>
      ))}
    </div>
  );
}

function Cell({ cell, className, children }: { cell: GateCell | undefined; className: string; children?: ReactNode }) {
  return (
    <td className={`px-2 py-1.5 ${className} ${cell?.tone ? TONE_CLASS[cell.tone] : ""}`}>
      {cell?.text &&
        (cell.collapsible ? (
          <details>
            <summary className="cursor-pointer truncate">{cell.text.split("\n")[0]}</summary>
            <pre className="mt-1 whitespace-pre-wrap break-words font-sans">{cell.text}</pre>
          </details>
        ) : (
          <span className="break-words">{cell.text}</span>
        ))}
      {cell?.badge && <span className={`mt-0.5 block w-fit rounded bg-warning-tint px-1.5 text-foreground ${typo.meta}`}>{cell.badge}</span>}
      {cell?.sub && <div className={`${typo.meta} text-muted-foreground`}>{cell.sub}</div>}
      {children}
    </td>
  );
}
