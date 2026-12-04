"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import type { RepoSummary } from "@/app/api/github/repos/route";
import type { BranchSummary } from "@/app/api/github/branches/route";
import { CodeGenModePicker, type CodeGenMode } from "@/components/CodeGenModePicker";
import { SessionHistory } from "@/components/SessionHistory";
import { SettingsBanner } from "@/components/SettingsBanner";
import { pollWithFocus } from "@/lib/poll";

export default function SelectPage() {
  const [repos, setRepos] = useState<RepoSummary[] | null>(null);
  const [reposError, setReposError] = useState<string | null>(null);
  // Distinct from reposError: "not connected yet" is expected, quiet state (the settings banner
  // already prompts the fix) -- a red error box would just be a second, redundant alarm.
  const [githubNotConnected, setGithubNotConnected] = useState(false);
  const [selectedFullName, setSelectedFullName] = useState<string>("");
  const [filter, setFilter] = useState("");
  // Per-repo container cap: lowercase "owner/repo" set of repos with a live sandbox container
  // right now. Advisory only -- the agent's provision-time 409 is the enforcement; this just
  // explains it before the user hits it.
  const [activeRepos, setActiveRepos] = useState<Set<string>>(new Set());

  const selectedRepo = useMemo(
    () => repos?.find((r) => r.fullName === selectedFullName) ?? null,
    [repos, selectedFullName],
  );

  // Already sorted updated-desc by the API's own octokit query -- filter only, no re-sort needed.
  const filteredRepos = useMemo(() => {
    if (!repos) return repos;
    const q = filter.trim().toLowerCase();
    return q ? repos.filter((r) => r.fullName.toLowerCase().includes(q)) : repos;
  }, [repos, filter]);

  useEffect(() => {
    fetch("/api/github/repos")
      .then(async (res) => {
        if (res.status === 401) {
          const body = (await res.json().catch(() => null)) as { error?: string } | null;
          if (body?.error === "github_not_connected") {
            setGithubNotConnected(true);
            return null;
          }
        }
        if (!res.ok) throw new Error(`Failed to load repositories (${res.status})`);
        return res.json();
      })
      .then((data: { repos: RepoSummary[] } | null) => {
        if (data) setRepos(data.repos);
      })
      .catch((err: Error) => setReposError(err.message));
  }, []);

  useEffect(() => {
    // Live-container poll: same 15s interval + focus-refetch pattern the board page settled on
    // (board/page.tsx) -- plain polling, deliberately no push channel. Best-effort: a failed
    // fetch keeps the previous set (stale badge for one round beats a flickering one).
    let cancelled = false;
    const load = () =>
      fetch("/api/sessions/active")
        .then((res) => (res.ok ? (res.json() as Promise<{ active: { owner: string; repo: string }[] }>) : null))
        .then((data) => {
          if (data && !cancelled) {
            setActiveRepos(new Set(data.active.map((a) => `${a.owner}/${a.repo}`.toLowerCase())));
          }
        })
        .catch(() => {});
    const stopPolling = pollWithFocus(load, 15_000);
    return () => {
      cancelled = true;
      stopPolling();
    };
  }, []);

  return (
    <div data-testid="repo-select" className="flex h-full w-full flex-col gap-4 p-6">
      <div>
        <h1 className="text-lg font-semibold">Select a repository</h1>
        <p className="text-sm text-muted-foreground">
          Choose the GitHub repository and branch to work in.
        </p>
      </div>

      {/* Missing-settings banners (session- and org-scoped). */}
      <SettingsBanner />

      {reposError && <p className="text-sm text-danger">{reposError}</p>}

      {/* Two independently-scrolling panels -- the repo list and the branch/session list were
          fighting each other for a single shared scroll region before, cutting sessions off once
          the repo list grew past a fixed height. */}
      <div className="flex min-h-0 flex-1 gap-6">
        <div className="flex w-[23.75rem] shrink-0 flex-col gap-1">
          <span className="text-sm font-medium text-foreground">Repository</span>
          {githubNotConnected ? (
            <p className="text-sm text-muted-foreground">Connect your GitHub account above to browse repositories.</p>
          ) : (
            <>
              <input
                type="text"
                className="ui-input px-3 py-2 text-sm"
                placeholder="Filter repositories…"
                value={filter}
                onChange={(event) => setFilter(event.target.value)}
                disabled={!repos}
              />
              <div className="mt-1 min-h-0 flex-1 overflow-y-auto ui-panel">
                {!repos && <p className="px-3 py-2 text-sm text-muted-foreground">Loading repositories…</p>}
                {repos && filteredRepos?.length === 0 && (
                  <p className="px-3 py-2 text-sm text-muted-foreground">No matches</p>
                )}
                {filteredRepos?.map((r) => (
                  <RepoRow
                    key={r.fullName}
                    repo={r}
                    selected={r.fullName === selectedFullName}
                    containerRunning={activeRepos.has(r.fullName.toLowerCase())}
                    onSelect={() => setSelectedFullName(r.fullName)}
                  />
                ))}
              </div>
            </>
          )}
        </div>

        <div className="flex min-w-0 flex-1 flex-col gap-4 overflow-y-auto border-l border-border pl-6">
          {/* Keyed by repo so switching repositories always starts this section's state fresh,
              rather than manually resetting branch state via an effect. */}
          {selectedRepo ? (
            <RepoBranchSection
              key={selectedRepo.fullName}
              repo={selectedRepo}
              containerRunning={activeRepos.has(selectedRepo.fullName.toLowerCase())}
            />
          ) : (
            <p className="text-sm text-muted-foreground">Select a repository to see its branches and sessions.</p>
          )}
        </div>
      </div>
    </div>
  );
}

function RepoRow({
  repo,
  selected,
  containerRunning,
  onSelect,
}: {
  repo: RepoSummary;
  selected: boolean;
  containerRunning: boolean;
  onSelect: () => void;
}) {
  // Deliberately still clickable while a container runs: selecting shows the session history and
  // the explanatory warning -- only "Start new session" is disabled (RepoBranchSection). The
  // muted text + amber pill are the at-a-glance signal.
  return (
    <div
      className={`flex w-full cursor-pointer items-center gap-3 border-b border-border/50 px-3 py-2 text-left last:border-b-0 ${
        selected ? "bg-primary text-primary-foreground" : "hover:bg-secondary"
      }`}
      onClick={onSelect}
      role="option"
      aria-selected={selected}
      tabIndex={0}
      onKeyDown={(event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onSelect();
        }
      }}
    >
      <div className={`min-w-0 flex-1 ${containerRunning && !selected ? "opacity-60" : ""}`}>
        <span className="flex items-center gap-2 text-sm font-medium">
          <span className="truncate">{repo.fullName}</span>
          {containerRunning && (
            <span
              className="shrink-0 rounded-full border border-warning/40 bg-warning-tint px-2 py-0.5 text-xs font-medium text-foreground"
              title={`A sandbox container is already running for ${repo.fullName} -- only one per repository.`}
            >
              ● container running
            </span>
          )}
        </span>
        <span className={`text-xs ${selected ? "text-muted-foreground/70" : "text-muted-foreground"}`}>
          {repo.private ? "private" : "public"}
          {repo.updatedAt ? ` · updated ${timeAgo(repo.updatedAt)}` : ""}
        </span>
      </div>
      <Link
        href={`/settings/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`}
        onClick={(event) => event.stopPropagation()}
        className={`shrink-0 rounded p-1 ${
          selected ? "text-muted-foreground/70 hover:bg-primary/80" : "text-muted-foreground/70 hover:bg-mist/60"
        }`}
        title={`Settings for ${repo.fullName}`}
        aria-label={`Settings for ${repo.fullName}`}
      >
        <GearIcon className="h-4 w-4" />
      </Link>
    </div>
  );
}

function GearIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 20 20" className={className} fill="currentColor" aria-hidden="true">
      <path
        fillRule="evenodd"
        d="M7.84 1.804A1 1 0 0 1 8.82 1h2.36a1 1 0 0 1 .98.804l.331 1.652a6.993 6.993 0 0 1 1.929 1.115l1.598-.54a1 1 0 0 1 1.186.447l1.18 2.044a1 1 0 0 1-.205 1.251l-1.267 1.113a7.047 7.047 0 0 1 0 2.228l1.267 1.113a1 1 0 0 1 .206 1.25l-1.18 2.045a1 1 0 0 1-1.187.447l-1.598-.54a6.993 6.993 0 0 1-1.929 1.115l-.33 1.652a1 1 0 0 1-.98.804H8.82a1 1 0 0 1-.98-.804l-.331-1.652a6.993 6.993 0 0 1-1.929-1.115l-1.598.54a1 1 0 0 1-1.186-.447l-1.18-2.044a1 1 0 0 1 .205-1.251l1.267-1.114a7.05 7.05 0 0 1 0-2.227L1.821 7.773a1 1 0 0 1-.206-1.25l1.18-2.045a1 1 0 0 1 1.187-.447l1.598.54A6.992 6.992 0 0 1 7.51 3.456l.33-1.652ZM10 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z"
        clipRule="evenodd"
      />
    </svg>
  );
}

function timeAgo(iso: string): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return iso;
  const seconds = Math.max(0, Math.floor((Date.now() - then) / 1000));
  if (seconds < 3600) return `${Math.max(1, Math.floor(seconds / 60))}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  if (seconds < 86400 * 30) return `${Math.floor(seconds / 86400)}d ago`;
  return new Date(iso).toLocaleDateString();
}

function RepoBranchSection({
  repo,
  containerRunning,
}: {
  repo: RepoSummary;
  containerRunning: boolean;
}) {
  const router = useRouter();
  const [branches, setBranches] = useState<BranchSummary[] | null>(null);
  const [branchesError, setBranchesError] = useState<string | null>(null);
  const [selectedBranch, setSelectedBranch] = useState<string>("");
  // "Generate Code Health Report"'s failure detail.
  const [actionError, setActionError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [choosingMode, setChoosingMode] = useState(false);
  const [generatingReport, setGeneratingReport] = useState(false);

  useEffect(() => {
    fetch(`/api/github/branches?owner=${repo.owner}&repo=${repo.repo}`)
      .then((res) => {
        if (!res.ok) throw new Error(`Failed to load branches (${res.status})`);
        return res.json();
      })
      .then((data: { branches: BranchSummary[] }) => {
        setBranches(data.branches);
        setSelectedBranch(repo.defaultBranch);
      })
      .catch((err: Error) => setBranchesError(err.message));
  }, [repo]);

  /** Runs only once the New Session dialog's Start session is clicked -- nothing (session row,
   * branch, container) is created before then; SandboxSessionBoot provisions on the workflow page. */
  function startNewSession(mode: CodeGenMode) {
    setChoosingMode(false);
    if (!selectedBranch) return;
    setStarting(true);
    const sessionId = crypto.randomUUID();
    router.push(`/workflow/${repo.owner}/${repo.repo}/${sessionId}/${selectedBranch}?mode=${encodeURIComponent(mode)}`);
  }

  /** "Generate Code Health Report" -- an on-demand standalone scan (SAST/secrets/duplication/
   * complexity/maintainability/SBOM/hotspots only, no test execution or DAST), independent of
   * "Start new session": its own ephemeral sandbox, own container slot (not gated by
   * containerRunning), own 5-ish-minute background job. Both new 409s this can return (no
   * coding-agent credential configured; a report job already in flight for this repo) surface
   * through the actionError paragraph -- the backend's message text is descriptive enough on its
   * own.
   *
   * Opens in a NEW TAB, not the current one -- this page (and its selected branch/session list)
   * stays put while the report generates. `window.open` MUST fire synchronously, before the
   * `await` below -- every major browser's popup blocker only allows a tab opened directly inside
   * a click handler's own call stack; one opened after an awaited fetch resolves reads as an
   * unsolicited popup and gets silently blocked. Open a blank tab now, point it at the real URL
   * once the job exists. */
  async function generateReport() {
    if (!selectedBranch) return;
    setActionError(null);
    setGeneratingReport(true);
    const newTab = window.open("", "_blank");
    try {
      const res = await fetch("/api/health-reports", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ owner: repo.owner, repo: repo.repo, branch: selectedBranch }),
      });
      const body = (await res.json().catch(() => null)) as { job_id?: string; detail?: string } | null;
      if (!res.ok || !body?.job_id) {
        throw new Error(body?.detail ?? `couldn't start report (${res.status})`);
      }
      const url = `/reports/${repo.owner}/${repo.repo}/${body.job_id}`;
      if (newTab) {
        newTab.location.href = url;
      } else {
        // Popup blocked despite the synchronous open (a stricter blocker setting) -- fall back to
        // navigating the current tab rather than silently doing nothing.
        router.push(url);
      }
    } catch (err) {
      newTab?.close();
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setGeneratingReport(false);
    }
  }

  return (
    <>
      {/* Repo-level entry point (Task: Tickets View, Scope §2) -- deliberately its OWN enablement,
          not a copy of "Start new session"'s: this view lists tickets across every branch, so it
          needs a repo, not a resolved branch, and must stay enabled while containerRunning (that's
          a container-capacity signal, irrelevant to browsing/filing tickets) -- see this task's
          plan for why literally reusing Start Session's gate would have been wrong. */}
      <Link
        href={`/tickets/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`}
        className="self-start ui-button px-4 py-2 text-sm"
      >
        Open Tickets
      </Link>

      {actionError && <p className="text-sm text-danger">{actionError}</p>}

      <label className="flex flex-col gap-1">
        <span className="text-sm font-medium text-foreground">Branch</span>
        {branchesError && <p className="text-sm text-danger">{branchesError}</p>}
        <select
          className="ui-input px-3 py-2 text-sm"
          value={selectedBranch}
          onChange={(event) => setSelectedBranch(event.target.value)}
          disabled={!branches}
        >
          <option value="" disabled>
            {branches ? "Choose a branch…" : "Loading branches…"}
          </option>
          {branches?.map((b) => (
            <option key={b.name} value={b.name}>
              {b.name}
            </option>
          ))}
        </select>
      </label>

      {/* Per-repo container cap: the courtesy layer. The agent's provision-time 409 is the real
          enforcement (a resume attempt elsewhere renders that 409's message verbatim via
          SandboxSessionBoot) -- this warning + disabled button just explain it up front. */}
      {containerRunning && (
        <div className="ui-notice-warning px-4 py-3">
          <p className="text-sm font-medium text-foreground">A sandbox container is already running for this repository.</p>
          <p className="mt-1 text-sm text-foreground">
            Only one container per repository is allowed. Stop the running session below, or wait
            for it to finish, before starting a new one.
          </p>
        </div>
      )}

      {selectedBranch && (
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="self-start ui-button-primary px-4 py-2 text-sm"
            onClick={() => setChoosingMode(true)}
            disabled={starting || containerRunning}
            title={containerRunning ? "A container is already running for this repository -- one per repo." : undefined}
          >
            {starting ? "Starting…" : "Start new session"}
          </button>
          {choosingMode && (
            <CodeGenModePicker onSelect={startNewSession} onCancel={() => setChoosingMode(false)} />
          )}
          {/* Deliberately NOT gated by containerRunning -- this provisions its own short-lived,
              independent sandbox (health_report_api.py), not the per-repo session container the
              banner above warns about. */}
          <button
            type="button"
            className="self-start ui-button px-4 py-2 text-sm"
            onClick={generateReport}
            disabled={generatingReport}
          >
            {generatingReport ? "Starting scan…" : "Generate Code Health Report"}
          </button>
        </div>
      )}

      {/* Sessions are branch-scoped now (each gets its own ai-dev-workflow/<session_id> branch),
          so the list is too -- shown once both repo and branch are chosen, keyed by branch so
          switching branches re-fetches the list from scratch. */}
      {selectedBranch && (
        <SessionHistory key={`history-${selectedBranch}`} owner={repo.owner} repo={repo.repo} sourceBranch={selectedBranch} />
      )}
    </>
  );
}

