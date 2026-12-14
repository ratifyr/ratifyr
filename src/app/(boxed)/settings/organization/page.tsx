"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { DesignMdUpload, DesignPreview, designMdSaveError, lintDetail, type DesignPreviewModel } from "@/components/DesignMdPreview";
import { LicenseSeatsSection, type LicenseSeatsView } from "@/components/LicenseSeatsSection";
import { PROVIDER_LABELS, invalidateOrgProvider } from "@/lib/use-org-provider";

type Provider = "copilot" | "claude";

type OrgSettings = {
  provider: Provider;
  // Whether a credential is SAVED (vault has a secret under the org's one fixed slot) -- NOT
  // whether one would actually work right now. This page keys its masked-dots-vs-input display
  // off this field; SettingsBanner/settings-checks.ts instead key off the response's
  // `session_ready` field (a different, deliberately narrower question: "would a session
  // provisioned right now get a usable credential", which also covers the env-var-fallback and
  // last-probe-failed cases this field says nothing about). Documented on both sides
  // (agent/src/sessions_api.py's `_org_settings_response()` docstring is the backend original) so
  // a reader who notices this page and the banner check two different fields doesn't mistake it
  // for drift -- it's deliberate.
  credential_configured: boolean;
  updated_at: string | null;
  updated_by: string | null;
  // "owner/repo" of the TOOL's own support repo, where failed-run issues are filed (never the
  // customer repo). null = not configured; the support-issue button explains and links here.
  support_repo: string | null;
  // Deployment-wide default DESIGN.md -- the fallback a repo uses when it has no override of its
  // own (../[owner]/[repo]/page.tsx). null = no default set.
  design_md: string | null;
  preview?: DesignPreviewModel | null;
  // Org-wide extra gitleaks allowlist entries (repo_scan.py's org_gitleaks_allowlist), one
  // pattern per line. null = no override, every scan's default behavior.
  gitleaks_extra_stopwords: string | null;
  gitleaks_extra_allow_paths: string | null;
  // The "License and seats" section, a server-built view model (agent/src/seats.py).
  license?: LicenseSeatsView | null;
};

/** The credential field's label word for the selected provider. Claude takes an API key only: a
 * subscription token is personal, saved on My settings (the backend's 422 says so). */
function credentialKindLabel(provider: Provider): string {
  return provider === "claude" ? "API key" : PROVIDER_LABELS[provider];
}

/** The empty credential field's placeholder. */
function newCredentialHint(provider: Provider): string {
  return `${PROVIDER_LABELS[provider]} API key or token`;
}

// Shown as placeholder text only (never submitted unless the operator types over it) -- the
// machine-readable shape the deterministic design-token gate needs, per impeccable's own
// DESIGN.md format spec (reference/document.md). A plain prose brand doc still works for the two
// LLM-level enforcement layers; only the automated color-token check needs this frontmatter.
const DESIGN_MD_PLACEHOLDER = `---
name: <project title>
description: <one-line tagline>
colors:
  primary: "#rrggbb"
  neutral-bg: "#rrggbb"
  # ...one entry per brand color; key = descriptive slug
typography:
  display:
    fontFamily: "Cormorant Garamond, Georgia, serif"
  body:
    fontFamily: "Inter, system-ui, sans-serif"
---

# Design System: <project title>

## Overview

...

## Colors

...

## Brand Assets

![logo](https://example.com/brand/logo.svg)
![favicon](https://example.com/brand/favicon.png)
[font: "Cormorant Garamond" 400 normal](https://example.com/brand/cormorant-400.woff2)`;

type SaveState =
  | { kind: "idle" }
  | { kind: "saving" }
  | { kind: "saved" }
  | { kind: "error"; detail: string };

/**
 * Org-wide active coding-agent provider + credential. Sibling of the per-repo settings page
 * (../[owner]/[repo]/page.tsx) -- same SaveState shape, raw Tailwind, loading/saved/error
 * rendering -- but there's no repo to scope this to: it changes what every NEW session across the
 * org runs (an in-flight session keeps whatever it was pinned to at intake). The credential is
 * write-only once saved (Part 4 Spec's own explicit resolution, matching the vault page's own
 * convention): GET never returns the value, only credential_configured.
 *
 * Authorization note: this codebase has no admin/role concept beyond "signed in" (checked
 * src/lib/session-access.ts -- its only gate, hasRepoAccess, is repo-scoped and doesn't apply to
 * an org-wide setting). So today, any signed-in user can reach and change this page -- see the BFF
 * route's own comment for the same note, flagged rather than silently assumed.
 */
/** A section's Save button with its "✓ Saved" status. */
/** PUTs `payload` as JSON to `url` and returns the response with its JSON body (`{}` when the body
 * is not JSON) -- the one request every save button on this page sends. */
async function putJson<T>(url: string, payload: unknown): Promise<{ res: Response; body: T }> {
  const res = await fetch(url, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return { res, body: (await res.json().catch(() => ({}))) as T };
}

function SaveButton({ save, loaded, onSave }: { save: SaveState; loaded: boolean; onSave: () => void }) {
  return (
    <div className="flex items-center gap-3">
      <button
        type="button"
        className="self-start ui-button-primary px-4 py-2 text-sm"
        onClick={onSave}
        disabled={!loaded || save.kind === "saving"}
      >
        {save.kind === "saving" ? "Saving…" : "Save"}
      </button>
      {save.kind === "saved" && <span role="status" className="text-sm text-success">✓ Saved</span>}
    </div>
  );
}

/** A section's error notice, shown only after its last save failed. */
function SaveError({ save, title }: { save: SaveState; title: string }) {
  if (save.kind !== "error") return null;
  return (
    <div role="alert" className="ui-notice-danger p-3 text-sm">
      <p className="font-medium">{title}</p>
      <p className="mt-1 break-words">{save.detail}</p>
    </div>
  );
}

export default function OrganizationSettingsPage() {
  const [provider, setProvider] = useState<Provider>("copilot");
  const [credentialConfigured, setCredentialConfigured] = useState(false);
  const [editingCredential, setEditingCredential] = useState(false);
  const [credentialInput, setCredentialInput] = useState("");
  const [updatedAt, setUpdatedAt] = useState<string | null>(null);
  const [updatedBy, setUpdatedBy] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [save, setSave] = useState<SaveState>({ kind: "idle" });
  const [supportRepo, setSupportRepo] = useState("");
  const [supportSave, setSupportSave] = useState<SaveState>({ kind: "idle" });
  const [designMd, setDesignMd] = useState("");
  const [designMdSave, setDesignMdSave] = useState<SaveState>({ kind: "idle" });
  const [designMdPreview, setDesignMdPreview] = useState<DesignPreviewModel | null>(null);
  const [designMdLint, setDesignMdLint] = useState<{ errors: string[]; warnings: string[] } | null>(null);
  const [gitleaksStopwords, setGitleaksStopwords] = useState("");
  const [gitleaksAllowPaths, setGitleaksAllowPaths] = useState("");
  const [gitleaksSave, setGitleaksSave] = useState<SaveState>({ kind: "idle" });
  const [license, setLicense] = useState<LicenseSeatsView | null>(null);

  useEffect(() => {
    fetch("/api/settings/organization")
      .then((res) => (res.ok ? res.json() : null))
      .then((data: OrgSettings | null) => {
        if (!data) return;
        setProvider(data.provider);
        setCredentialConfigured(data.credential_configured);
        setEditingCredential(!data.credential_configured);
        setUpdatedAt(data.updated_at);
        setUpdatedBy(data.updated_by);
        setSupportRepo(data.support_repo ?? "");
        setDesignMd(data.design_md ?? "");
        setDesignMdPreview(data.preview ?? null);
        setGitleaksStopwords(data.gitleaks_extra_stopwords ?? "");
        setGitleaksAllowPaths(data.gitleaks_extra_allow_paths ?? "");
        setLicense(data.license ?? null);
      })
      .finally(() => setLoaded(true));
  }, []);

  async function saveSettings() {
    setSave({ kind: "saving" });
    const { res, body } = await putJson<OrgSettings & { detail?: string }>("/api/settings/organization", {
      provider,
      credential: credentialInput.trim() || null,
    });
    if (res.ok) {
      setCredentialConfigured(body.credential_configured ?? false);
      setEditingCredential(!body.credential_configured);
      setCredentialInput("");
      setUpdatedAt(body.updated_at ?? null);
      setUpdatedBy(body.updated_by ?? null);
      invalidateOrgProvider();
      setSave({ kind: "saved" });
    } else {
      if (res.status === 422) {
        // The 422 cases (sessions_api.py's put_org_settings_endpoint): switching provider with no
        // new credential, or a refused Claude subscription token. The masked "configured" display
        // would otherwise hide the exact field the user needs to fill in to fix this -- reveal it.
        setEditingCredential(true);
      }
      setSave({ kind: "error", detail: body.detail ?? `save failed (${res.status})` });
    }
  }

  return (
    <div className="flex h-full w-full flex-col gap-6 p-6">
      <div>
        <Link href="/select" className="text-sm text-muted-foreground hover:text-foreground">
          ← Back to repositories
        </Link>
        <h1 className="mt-2 text-lg font-semibold">Organization Settings</h1>
        <p className="text-sm text-muted-foreground">
          Applies to every new session across the organization. A session already running keeps
          whatever provider it started with.
        </p>
        <Link href="/settings/organization/advanced" className="mt-2 inline-block text-sm text-muted-foreground underline hover:text-foreground">
          Advanced settings (lap/verify-cycle caps, timeouts, thresholds) →
        </Link>
      </div>

      {/* Full-width page: the four sections tile the viewport (two columns on wide screens). */}
      <div className="grid gap-6 xl:grid-cols-2">
      {license && <LicenseSeatsSection view={license} />}
      <section className="flex flex-col gap-4 ui-panel p-4">
        <div>
          <h2 className="font-medium">Coding agent provider</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Which coding agent new sessions run on. Takes effect for the next session provisioned
            -- no redeploy needed.
          </p>
        </div>

        <div className="flex flex-col gap-2">
          {(Object.keys(PROVIDER_LABELS) as Provider[]).map((value) => (
            <label key={value} className="flex items-center gap-2 text-sm">
              <input
                type="radio"
                name="provider"
                value={value}
                checked={provider === value}
                onChange={() => setProvider(value)}
                disabled={!loaded}
              />
              {PROVIDER_LABELS[value]}
            </label>
          ))}
        </div>

        <div className="flex flex-col gap-1">
          <label htmlFor="org-credential" className="text-sm font-medium text-foreground">
            {credentialKindLabel(provider)} credential
          </label>
          {credentialConfigured && !editingCredential ? (
            <div className="flex items-center gap-3">
              <span className="ui-inset px-3 py-2 text-sm text-muted-foreground">
                •••••••••••••••• configured
              </span>
              <button
                type="button"
                className="ui-button-link text-sm text-muted-foreground hover:text-foreground"
                onClick={() => setEditingCredential(true)}
              >
                Change
              </button>
            </div>
          ) : (
            <input
              id="org-credential"
              type="password"
              autoComplete="off"
              className="ui-input px-3 py-2 text-sm"
              placeholder={credentialConfigured ? "New credential" : newCredentialHint(provider)}
              value={credentialInput}
              onChange={(event) => setCredentialInput(event.target.value)}
              disabled={!loaded}
            />
          )}
        </div>

        <SaveButton save={save} loaded={loaded} onSave={saveSettings} />

        <SaveError save={save} title="Could not save organization settings" />

        {updatedAt && (
          <p className="text-xs text-muted-foreground/70">
            Last changed by {updatedBy ?? "unknown"} on {new Date(updatedAt).toLocaleString()}
          </p>
        )}
      </section>

      <section className="flex flex-col gap-4 ui-panel p-4">
        <div>
          <h2 className="font-medium">Support repo</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Failed-run issues are filed here (this tool&apos;s own support repository — never the
            repo a run worked on). Leave blank to disable the &quot;Open support issue&quot; action.
          </p>
        </div>

        <label className="flex flex-col gap-1">
          <span className="text-sm font-medium text-foreground">Repository (owner/repo)</span>
          <input
            type="text"
            autoComplete="off"
            className="ui-input px-3 py-2 text-sm"
            placeholder="my-org/ratifyr-support"
            value={supportRepo}
            onChange={(event) => setSupportRepo(event.target.value)}
            disabled={!loaded}
          />
        </label>

        <SaveButton
          save={supportSave}
          loaded={loaded}
          onSave={async () => {
              setSupportSave({ kind: "saving" });
              const { res, body } = await putJson<OrgSettings & { detail?: string }>("/api/settings/organization/support-repo", {
                support_repo: supportRepo.trim() || null,
              });
              if (res.ok) {
                setSupportRepo(body.support_repo ?? "");
                setSupportSave({ kind: "saved" });
              } else {
                setSupportSave({ kind: "error", detail: body.detail ?? `save failed (${res.status})` });
              }
            }}
        />

        <SaveError save={supportSave} title="Could not save support repo" />
      </section>

      <section className="flex flex-col gap-4 ui-panel p-4">
        <div>
          <h2 className="font-medium">Default design system (DESIGN.md)</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Seeded into every repo that has no design system of its own (per-repo overrides live on
            that repo&apos;s own settings page). Overwrites the repo&apos;s copy on every run — this
            is the deployment&apos;s canonical value, not a one-time suggestion. Leave blank to fall
            back to each repo&apos;s own reverse-engineered design system.
          </p>
        </div>

        <label className="flex flex-col gap-1">
          <span className="text-sm font-medium text-foreground">DESIGN.md content</span>
          <textarea
            rows={12}
            className="ui-input px-3 py-2 font-mono text-xs"
            placeholder={DESIGN_MD_PLACEHOLDER}
            value={designMd}
            onChange={(event) => setDesignMd(event.target.value)}
            disabled={!loaded}
          />
        </label>

        <DesignMdUpload onText={setDesignMd} />

        <SaveButton
          save={designMdSave}
          loaded={loaded}
          onSave={async () => {
              setDesignMdSave({ kind: "saving" });
              const { res, body } = await putJson<
                OrgSettings & {
                  preview?: DesignPreviewModel | null;
                  detail?: string | { errors?: string[]; warnings?: string[] };
                }
              >("/api/settings/organization/design-md", { design_md: designMd.trim() || null });
              if (res.ok) {
                setDesignMd(body.design_md ?? "");
                setDesignMdPreview(body.preview ?? null);
                setDesignMdLint(null);
                setDesignMdSave({ kind: "saved" });
              } else {
                const lint = lintDetail(body.detail);
                setDesignMdLint(lint);
                setDesignMdSave({ kind: "error", detail: designMdSaveError(lint, body.detail, res.status) });
              }
            }}
        />

        <DesignPreview preview={designMdLint ? null : designMdPreview} errors={designMdLint?.errors} warnings={designMdLint?.warnings} />

        <SaveError save={designMdSave} title="Could not save default design system" />
      </section>

      <section className="flex flex-col gap-4 ui-panel p-4">
        <div>
          <h2 className="font-medium">Gitleaks allowlist</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Suppresses known-false-positive secret findings across every scanned repo in this org
            (e.g. e2e/smoke-test fixture values that merely look like secrets). Applies on top of
            the platform&apos;s own built-in allowlist -- leave both blank to keep today&apos;s
            default behavior.
          </p>
        </div>

        <label className="flex flex-col gap-1">
          <span className="text-sm font-medium text-foreground">Extra stopwords (one per line)</span>
          <p className="text-xs text-muted-foreground">
            A literal substring matched against a flagged secret&apos;s VALUE (not the file or
            variable name) -- if the substring appears anywhere in what gitleaks flagged, that
            finding is allowed. Case-sensitive, no regex.
          </p>
          <ul className="list-disc space-y-0.5 pl-4 text-xs text-muted-foreground">
            <li>
              <code>e2e-smoke</code> — matches any value containing this, e.g.{" "}
              <code>e2e-smoke-internal-secret</code>
            </li>
            <li>
              <code>dummy</code>, <code>mock</code>, <code>fake</code> — common placeholder-value
              prefixes
            </li>
            <li>
              <code>sandbox-</code>, <code>staging-</code> — env-scoped test credentials that
              aren&apos;t real production secrets
            </li>
            <li>
              <code>fixture</code> — generic test-fixture marker some repos prefix every seeded
              value with
            </li>
          </ul>
          <textarea
            rows={4}
            className="ui-input px-3 py-2 font-mono text-xs"
            placeholder={"e2e-smoke\nfixture-only"}
            value={gitleaksStopwords}
            onChange={(event) => setGitleaksStopwords(event.target.value)}
            disabled={!loaded}
          />
        </label>

        <label className="flex flex-col gap-1">
          <span className="text-sm font-medium text-foreground">Extra allow-path patterns (one per line, regex)</span>
          <p className="text-xs text-muted-foreground">
            Excludes whole files/dirs from secret scanning entirely, by path. Coarser than a
            stopword: suppresses ALL findings in a matching file, not just one known-safe value --
            reach for this when a whole file/folder is test-only, not just one value in it.
          </p>
          <ul className="list-disc space-y-0.5 pl-4 text-xs text-muted-foreground">
            <li>
              <code>**/e2e/**</code> — any file under an <code>e2e/</code> directory, at any depth
            </li>
            <li>
              <code>**/*\.(spec|test)\.[jt]sx?$</code> — Jest/Vitest/Playwright test files by
              extension
            </li>
            <li>
              <code>**/fixtures/**</code>, <code>**/mocks/**</code> — fixture or mock data
              directories
            </li>
            <li>
              <code>playwright\.config\..*</code>, <code>cypress\.config\..*</code> — e2e-runner
              config files (where the value in your example lives)
            </li>
            <li>
              <code>docker-compose\.test\.yml</code> — a test-only compose file with seeded
              env vars
            </li>
          </ul>
          <textarea
            rows={4}
            className="ui-input px-3 py-2 font-mono text-xs"
            placeholder={"**/e2e/**\nplaywright\\.config\\..*"}
            value={gitleaksAllowPaths}
            onChange={(event) => setGitleaksAllowPaths(event.target.value)}
            disabled={!loaded}
          />
        </label>

        <SaveButton
          save={gitleaksSave}
          loaded={loaded}
          onSave={async () => {
              setGitleaksSave({ kind: "saving" });
              const { res, body } = await putJson<OrgSettings & { detail?: string }>("/api/settings/organization/gitleaks-allowlist", {
                gitleaks_extra_stopwords: gitleaksStopwords.trim() || null,
                gitleaks_extra_allow_paths: gitleaksAllowPaths.trim() || null,
              });
              if (res.ok) {
                setGitleaksStopwords(body.gitleaks_extra_stopwords ?? "");
                setGitleaksAllowPaths(body.gitleaks_extra_allow_paths ?? "");
                setGitleaksSave({ kind: "saved" });
              } else {
                setGitleaksSave({ kind: "error", detail: body.detail ?? `save failed (${res.status})` });
              }
            }}
        />

        <SaveError save={gitleaksSave} title="Could not save gitleaks allowlist" />
      </section>
      </div>
    </div>
  );
}
