"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useSession } from "next-auth/react";
import { typo } from "@/lib/typography";

/** The agent's view model (agent/src/personal_settings.py): the server decides readiness and notices. */
type PersonalSettings = {
  claude_token_configured: boolean;
  claude_token_saved_at: string | null;
  session_ready: boolean;
  readiness_detail: string | null;
  notice: { tone: "info" | "warning"; text: string } | null;
};

const NOTICE_ROLE: Record<"info" | "warning", string> = { info: "ui-notice-info", warning: "ui-notice-warning" };

type SaveState = { kind: "idle" } | { kind: "saving" } | { kind: "saved"; text: string } | { kind: "error"; detail: string };

/** Sends one change and returns the new view model, or the agent's own reason it refused. */
async function send(method: "PUT" | "DELETE", token?: string): Promise<{ data?: PersonalSettings; detail?: string }> {
  let res: Response;
  try {
    res = await fetch("/api/settings/personal", {
      method,
      headers: { "Content-Type": "application/json" },
      body: method === "PUT" ? JSON.stringify({ token }) : undefined,
    });
  } catch (e) {
    return { detail: errorText(e) };
  }
  const body = (await res.json().catch(() => ({}))) as PersonalSettings & { detail?: unknown };
  if (res.ok) return { data: body };
  return { detail: typeof body.detail === "string" ? body.detail : `save failed (${res.status})` };
}

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** The agent's reason sessions cannot start yet, with the organization-settings link for admins. */
function ReadinessNotice({ settings, isAdmin }: { settings: PersonalSettings | null; isAdmin: boolean }) {
  if (!settings || settings.session_ready || !settings.readiness_detail) return null;
  return (
    <div role="status" className="ui-notice-warning p-3 text-sm">
      <p>{settings.readiness_detail}</p>
      {isAdmin && (
        <Link href="/settings/organization" className="mt-1 inline-block underline">
          Open organization settings →
        </Link>
      )}
    </div>
  );
}

/** The outcome of the last save or remove. */
function SaveStatus({ save }: { save: SaveState }) {
  if (save.kind === "saved") return <p role="status" className="text-sm text-success">{save.text}</p>;
  if (save.kind !== "error") return null;
  return (
    <div role="alert" className="ui-notice-danger p-3 text-sm">
      <p className="font-medium">Could not save your token</p>
      <p className="mt-1 break-words">{save.detail}</p>
    </div>
  );
}

/**
 * My settings: the signed-in person's own Claude subscription token. Saved encrypted by the
 * agent and used only for Claude sessions this person starts; write-only once saved.
 */
export default function PersonalSettingsPage() {
  const { data: session } = useSession();
  const [settings, setSettings] = useState<PersonalSettings | null>(null);
  const [editing, setEditing] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const [save, setSave] = useState<SaveState>({ kind: "idle" });
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/settings/personal")
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return (await res.json()) as PersonalSettings;
      })
      .then((data) => {
        setSettings(data);
        setEditing(!data.claude_token_configured);
      })
      .catch((e: unknown) => {
        // The field stays disabled (nothing is known about the saved token); say why.
        setEditing(true);
        setLoadError(errorText(e));
      });
  }, []);

  async function apply(method: "PUT" | "DELETE") {
    setSave({ kind: "saving" });
    const { data, detail } = await send(method, tokenInput.trim());
    if (!data) {
      setSave({ kind: "error", detail: detail ?? "save failed" });
      return;
    }
    setSettings(data);
    setEditing(!data.claude_token_configured);
    setTokenInput("");
    setSave({ kind: "saved", text: method === "PUT" ? "✓ Saved" : "✓ Removed" });
  }

  const loaded = settings !== null;
  const savedOn = settings?.claude_token_saved_at ? new Date(settings.claude_token_saved_at).toLocaleDateString() : null;

  return (
    <div className="flex h-full w-full flex-col gap-6 p-6">
      <div>
        <Link href="/select" className="text-sm text-muted-foreground hover:text-foreground">
          ← Back to repositories
        </Link>
        <h1 className={`mt-2 ${typo.tabTitle}`}>My settings</h1>
        <p className={`${typo.tabDesc} text-muted-foreground`}>These apply only to you.</p>
      </div>

      {loadError && (
        <p role="alert" className="ui-notice-danger p-3 text-sm">
          Could not load your settings ({loadError}). Reload the page to try again.
        </p>
      )}

      <ReadinessNotice settings={settings} isAdmin={Boolean(session?.isAdmin)} />

      <section className="flex max-w-3xl flex-col gap-4 ui-panel p-4">
        <div>
          <h2 className={typo.cardTitle}>Your Claude subscription</h2>
          <p className={`mt-1 ${typo.body} text-muted-foreground`}>
            Run Claude sessions on your own Claude plan (Pro, Max, Team or Enterprise) instead of the
            organization&apos;s Anthropic API key. The token is stored encrypted and used only while you are
            the one working on a session.
          </p>
        </div>

        {settings?.notice && <p className={`${NOTICE_ROLE[settings.notice.tone]} p-3 text-sm`}>{settings.notice.text}</p>}

        <div className="flex flex-col gap-2">
          <h3 className={typo.itemTitle}>Get your token</h3>
          <ol className={`list-decimal space-y-1 pl-5 ${typo.body}`}>
            <li>
              On your own computer, install Claude Code if you don&apos;t have it (
              <a href="https://code.claude.com/docs/en/setup" target="_blank" rel="noreferrer" className="underline">
                setup guide
              </a>
              ).
            </li>
            <li>
              In a terminal, run <code className="font-mono">claude setup-token</code>.
            </li>
            <li>Sign in, in the browser window it opens, with the Claude account whose plan your sessions should use.</li>
            <li>
              Copy the token it prints (it starts with <code className="font-mono">sk-ant-oat</code>) and paste it below.
              The terminal shows it only once.
            </li>
          </ol>
        </div>

        <div className="flex flex-col gap-1">
          <label htmlFor="claude-token" className={typo.label}>
            Claude subscription token
          </label>
          {settings?.claude_token_configured && !editing ? (
            <div className="flex flex-wrap items-center gap-3">
              <span className="ui-inset px-3 py-2 text-sm text-muted-foreground">
                •••••••••••••••• saved{savedOn ? ` on ${savedOn}` : ""}
              </span>
              <button type="button" className="ui-button-link text-sm text-muted-foreground hover:text-foreground" onClick={() => setEditing(true)}>
                Replace
              </button>
              <button
                type="button"
                className="ui-button-link text-sm text-muted-foreground hover:text-foreground"
                disabled={save.kind === "saving"}
                onClick={() => apply("DELETE")}
              >
                Remove
              </button>
            </div>
          ) : (
            <input
              id="claude-token"
              type="password"
              autoComplete="off"
              spellCheck={false}
              className="ui-input px-3 py-2 font-mono text-sm"
              placeholder="sk-ant-oat01-…"
              value={tokenInput}
              onChange={(event) => setTokenInput(event.target.value)}
              disabled={!loaded}
            />
          )}
        </div>

        {(editing || !settings?.claude_token_configured) && (
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="ui-button-primary px-4 py-2 text-sm"
              disabled={!loaded || save.kind === "saving" || !tokenInput.trim()}
              onClick={() => apply("PUT")}
            >
              {save.kind === "saving" ? "Saving…" : "Save token"}
            </button>
            {settings?.claude_token_configured && (
              <button type="button" className="ui-button-link text-sm text-muted-foreground hover:text-foreground" onClick={() => setEditing(false)}>
                Cancel
              </button>
            )}
          </div>
        )}
        <SaveStatus save={save} />

        <ul className={`list-disc space-y-1 pl-5 ${typo.meta} text-muted-foreground`}>
          <li>
            Code that runs in your sessions (builds, tests, the agent&apos;s own commands) can read this token while
            the session runs, as it can the organization&apos;s key. Use it on repositories you trust.
          </li>
          <li>
            A session always runs on the plan of the person who opened it or acted on it last: when a teammate opens
            one of your sessions, its next steps run on their token (or the organization&apos;s key), not yours.
          </li>
          <li>
            If sessions stop authenticating, run <code className="font-mono">claude setup-token</code> again and replace
            the token here. A change reaches a session the next time you open it or act on it.
          </li>
        </ul>
      </section>
    </div>
  );
}
