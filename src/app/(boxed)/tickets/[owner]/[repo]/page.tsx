"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { RequirementsLedger } from "@/components/RequirementsLedger";
import { SessionHistory } from "@/components/SessionHistory";

/**
 * Repo-scoped Tickets view (Task: Tickets View, Scope §1) -- every ticket (session) filed against
 * one repo. Reached by URL only: `/select`'s "Open Tickets" button was removed; its "+ New Ticket" is the
 * New Ticket form's entry point.
 */
export default function RepoTicketsPage() {
  const params = useParams<{ owner: string; repo: string }>();
  const owner = decodeURIComponent(params.owner);
  const repo = decodeURIComponent(params.repo);

  return (
    <div className="flex h-full w-full flex-col gap-6 p-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <Link href="/select" className="text-sm text-muted-foreground hover:text-foreground">
            ← Back to repositories
          </Link>
          <h1 className="mt-2 text-lg font-semibold">
            {owner}/{repo}
          </h1>
          <p className="text-sm text-muted-foreground">Tickets filed against this repository.</p>
        </div>
        <div className="flex shrink-0 items-center gap-3">
          <Link
            href={`/insights/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/verification`}
            className="text-sm text-muted-foreground hover:text-foreground"
          >
            Verification insights
          </Link>
          <Link
            href={`/tickets/new?owner=${encodeURIComponent(owner)}&repo=${encodeURIComponent(repo)}`}
            className="ui-button-primary px-4 py-2 text-sm"
          >
            + New Ticket
          </Link>
        </div>
      </div>

      <SessionHistory owner={owner} repo={repo} />

      <div className="flex flex-col gap-2 border-t border-border pt-4">
        <h2 className="text-sm font-medium text-foreground">Requirements</h2>
        <RequirementsLedger owner={owner} repo={repo} />
      </div>
    </div>
  );
}
