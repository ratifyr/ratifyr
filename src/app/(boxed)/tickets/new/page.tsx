"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { AttachmentEditor } from "@/components/AttachmentEditor";
import { CodeGenModePicker, type CodeGenMode } from "@/components/CodeGenModePicker";
import { SettingsBanner } from "@/components/SettingsBanner";
import { stashHandoffAttachments } from "@/lib/new-ticket-attachment-handoff";
import { useSharedAttachments } from "@/lib/use-shared-attachments";
import { providerLabel, useOrgProvider } from "@/lib/use-org-provider";

type SubmitState =
  | { kind: "idle" }
  | { kind: "submitting" }
  | { kind: "error"; detail: string };

/**
 * The New Ticket intake path: describe the work against one repo, then Assign. Entered from a
 * repo's Tickets page ("+ New Ticket"), which passes ?owner=&repo=. Submitting calls the same
 * provisioning flow SandboxSessionBoot.tsx uses for every other session, just invoked directly here
 * (awaited, not deferred to a mounted component) so the agent's resolved branch -- the repo's
 * GitHub default branch, since this form sends none -- is known before navigating.
 */
export default function NewTicketPage() {
  const searchParams = useSearchParams();
  const owner = searchParams.get("owner");
  const repo = searchParams.get("repo");

  if (!owner || !repo) {
    return (
      <div className="flex h-full w-full flex-col gap-2 p-6">
        <h1 className="text-lg font-semibold">New Ticket</h1>
        <p className="text-sm text-muted-foreground">
          Pick a repository first, then file the ticket from its Tickets page.
        </p>
        <Link href="/select" className="self-start text-sm text-foreground underline hover:text-foreground">
          Select a repository →
        </Link>
      </div>
    );
  }
  return <NewTicketForm owner={owner} repo={repo} />;
}

function NewTicketForm({ owner, repo }: { owner: string; repo: string }) {
  const router = useRouter();
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  // Same shared config RequirementsView.tsx uses -- the New Ticket -> workflow-page handoff
  // (new-ticket-attachment-handoff.ts) re-validates these attachments through that same hook on
  // the other end, which only stays correct if both sides agree on what's acceptable.
  const { attachmentsApi, uploadError } = useSharedAttachments();

  // I-2(b), whole-branch review: folded into canSubmit below so Assign disables when no
  // coding-agent credential is configured, not just decoratively bannered. Optimistic default
  // (true) until SettingsBanner's own check resolves -- matches the banner's own "show nothing
  // until proven otherwise" posture on first mount, and the provision-time 409 backstop
  // (sessions_api.py's provision_session) still enforces this for real regardless of what this
  // client-side flag says. Sourced from SettingsBanner's onReadyChange callback rather than a
  // second fetch of /api/settings/organization -- that banner already fetches this exact signal
  // for its own render below.
  const [orgCredentialReady, setOrgCredentialReady] = useState(true);

  const [submit, setSubmit] = useState<SubmitState>({ kind: "idle" });
  const [choosingMode, setChoosingMode] = useState(false);

  const provider = useOrgProvider();

  const busy = submit.kind === "submitting";
  const canSubmit = !busy && orgCredentialReady && title.trim().length > 0;

  /** Runs only once the New Session dialog's Start session is clicked -- nothing (session row,
   * branch, container) is created before then. */
  async function handleAssign(mode: CodeGenMode) {
    setChoosingMode(false);
    setSubmit({ kind: "submitting" });
    try {
      const sessionId = crypto.randomUUID();
      const provisionRes = await fetch("/api/sessions/provision", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        // No branch: the agent resolves the repo's default branch and returns it below.
        body: JSON.stringify({ sessionId, owner, repo, codeGenMode: mode }),
      });
      const provisionBody = (await provisionRes.json().catch(() => null)) as
        | { error?: string; detail?: string; branch?: string }
        | null;
      if (!provisionRes.ok) {
        throw new Error(
          provisionBody?.error ?? provisionBody?.detail ?? `couldn't provision session (${provisionRes.status})`,
        );
      }
      const branch = provisionBody?.branch;
      if (!branch) throw new Error("the agent didn't report which branch this ticket runs on");

      // One-shot handoff for RequirementsView.tsx: a brand-new session has no server-side draft
      // yet for its own server-state rehydrate effect to find, so title/description ride along in
      // sessionStorage (same-tab client navigation preserves it) and get consumed there once.
      // Attachments travel separately, in memory (new-ticket-attachment-handoff.ts) rather than
      // through sessionStorage's own much smaller size quota -- consumed last, right before the
      // navigation that's the only thing that can ever collect it on the other end, so an earlier
      // failure in this same try block (still retryable above) never drains the queue the user
      // sees on screen.
      const readyAttachments = attachmentsApi.consumeAttachments();
      if (readyAttachments.length > 0) {
        stashHandoffAttachments(sessionId, readyAttachments);
      }
      sessionStorage.setItem(
        `aidw:new-ticket:${sessionId}`,
        JSON.stringify({ title: title.trim(), description: description.trim() }),
      );
      // No ?mode= needed: the provision call above already pinned this session's code_gen_mode.
      router.push(`/workflow/${owner}/${repo}/${sessionId}/${branch}`);
    } catch (err) {
      setSubmit({ kind: "error", detail: err instanceof Error ? err.message : String(err) });
    }
  }

  const ticketsHref = `/tickets/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;

  return (
    <div className="flex h-full w-full flex-col gap-6 p-6">
      <div>
        <Link href={ticketsHref} className="text-sm text-muted-foreground hover:text-foreground">
          ← Back to tickets
        </Link>
        <h1 className="mt-2 text-lg font-semibold">New Ticket</h1>
        <p className="text-sm text-muted-foreground">
          File a ticket against {owner}/{repo}. It runs on the repository&apos;s default branch.
        </p>
        {/* Minor 10: the wireframe's positive provider affordance -- distinct from SettingsBanner
            below, which only ever renders the negative "nothing configured" case. */}
        {provider && (
          <p className="text-xs text-muted-foreground/70">
            <span aria-hidden>ⓘ</span> Runs on {providerLabel(provider)} — this org&apos;s configured provider
          </p>
        )}
      </div>

      <SettingsBanner onReadyChange={setOrgCredentialReady} />

      <section className="flex flex-col gap-4 ui-panel p-4">
        <label className="flex flex-col gap-1">
          <span className="text-sm font-medium text-foreground">Title</span>
          <input
            type="text"
            className="ui-input px-3 py-2 text-sm"
            placeholder="Short summary of what this ticket does"
            value={title}
            onChange={(event) => setTitle(event.target.value)}
            disabled={busy}
          />
        </label>

        <div className="flex flex-col gap-1">
          {/* A plain <div>, not a <label> wrapping the whole multi-control editor (Task 10 sweep
              item #16): AttachmentEditor nests its own buttons (mode toggle, attach, remove), and
              a <label> wrapping several unrelated interactive elements risks the browser's default
              click-forwards-to-labeled-control behavior firing on the wrong one. The explicit
              htmlFor/id pair below restores the programmatic association without that risk. */}
          <label htmlFor="new-ticket-description" className="text-sm font-medium text-foreground">
            Description
          </label>
          <AttachmentEditor
            value={description}
            onChange={setDescription}
            attachmentsApi={attachmentsApi}
            disabled={busy}
            placeholder="Describe what you want built. You can refine this further once the session opens. Paste or drag screenshots in."
            minHeightClassName="min-h-[10rem]"
            uploadError={uploadError}
            textareaId="new-ticket-description"
          />
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            className="self-start ui-button-primary px-4 py-2 text-sm"
            onClick={() => setChoosingMode(true)}
            disabled={!canSubmit}
          >
            {busy ? "Assigning…" : "Assign"}
          </button>
          {choosingMode && (
            <CodeGenModePicker onSelect={(mode) => void handleAssign(mode)} onCancel={() => setChoosingMode(false)} />
          )}
        </div>

        {submit.kind === "error" && (
          <div role="alert" className="ui-notice-danger p-3 text-sm">
            <p className="font-medium">Couldn&apos;t create this ticket</p>
            <p className="mt-1 break-words">{submit.detail}</p>
          </div>
        )}
      </section>
    </div>
  );
}
