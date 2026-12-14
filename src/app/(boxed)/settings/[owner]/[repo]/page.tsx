"use client";

import { useCallback, useEffect, useState, type Dispatch, type SetStateAction } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { DesignMdUpload, DesignPreview, designMdSaveError, lintDetail, type DesignPreviewModel } from "@/components/DesignMdPreview";

type SaveState =
  | { kind: "idle" }
  | { kind: "saving" }
  | { kind: "saved"; secretCount: number }
  | { kind: "error"; detail: string };

type Tone = "info" | "warn" | "error";
type Role = { value: string; display_name: string; description: string; locked?: boolean };
/** `problems` / `stray_roles` come from the agent (R44): this page never decides what's wrong. */
type TestUser = {
  slug?: string;
  name: string;
  email: string;
  roles: string[];
  problems?: string[];
  stray_roles?: string[];
};
type SecretState = "set" | "not set" | "managed";
type SecretTone = "ok" | "warn" | "muted";
/** One app-configuration row (settings_view._config_row). A secret row carries its state, never a value. */
type ConfigRow = {
  key: string;
  value: string;
  secret: boolean;
  source: string;
  env_name: string;
  managed: boolean;
  value_placeholder: string;
  note: string | null;
  purpose: string;
  required_at_startup: boolean;
  key_editable: boolean;
  kind_editable: boolean;
  secret_state: SecretState | null;
  /** The server's tone for secret_state; the page only maps it to a class. */
  secret_state_tone: SecretTone | null;
  /** The row offers Clear: a stored secret value exists. */
  can_clear: boolean;
  origin_label: string | null;
  edited_note: string | null;
  proposed_note: string | null;
  /** The row offers Confirm: its value is the AI's proposal, untouched by a person. */
  confirmable: boolean;
  unread_note: string | null;
  required_note: string | null;
  delete_confirm_hint: string | null;
};
/** One security alert filter as the agent stores it; `added` is the server's "who, when" line. */
type ZapFilter = { rule_id: string; path: string; reason: string };
type ZapFilterRow = ZapFilter & { added: string; remove_label: string };
/** A control's label, and whether the agent lets this caller use it (admin-only controls). */
type Control = { label: string; enabled: boolean };

/** agent/src/settings_view.py's build_settings_view. Every rule and every string on this page
 * comes from it; this file only lays it out and sends edits back. */
type SettingsView = {
  title: string;
  subtitle: string;
  back: string;
  posture: {
    heading: string;
    tone: Tone;
    label: string;
    text: string;
    warn: string | null;
    evidence_heading: string;
    evidence: string[];
    decision: string | null;
    actions: { posture: string; label: string }[];
    actions_hint: string;
    reason_placeholder: string;
    detected_fingerprint: string | null;
    ack: { label: string; hint: string } | null;
  };
  access: {
    heading: string;
    description: string;
    modes: { value: string; label: string; hint: string | null; takes_routes: boolean }[];
    auth_mode: string;
    anonymous_routes: string[];
    routes_placeholder: string;
    routes_hint: string;
    roles: {
      heading: string;
      description: string;
      rows: Role[];
      empty: string;
      add: string;
      description_max: number;
      placeholders: { value: string; display_name: string; description: string };
    };
    users: {
      heading: string;
      description: string;
      rows: TestUser[];
      empty: string;
      add: string;
      placeholders: { name: string; email: string };
    };
    personas: {
      heading: string;
      description: string;
      rows: { key: string; name: string; email: string; roles: string; tag: string; badge: string | null }[];
    };
  };
  test_config: {
    heading: string;
    description: string;
    /** Set when the stored list can't be read: the section says so and lists nothing. */
    notice: string | null;
    rows: ConfigRow[];
    new_row: ConfigRow;
    empty: string;
    add: string;
    key_placeholder: string;
    secret_states: Record<SecretState, string>;
    secret_label: string;
    secret_always: string;
    required_label: string;
    secret_set: string;
    secret_clear: string;
    confirm: string;
  };
  /** settings_view._zap_filters: the rows, and the add/remove controls' labels and enabled flags. */
  zap_filters: {
    heading: string;
    description: string;
    notice: string | null;
    columns: { rule_id: string; path: string; reason: string; added: string };
    rows: ZapFilterRow[];
    empty: string;
    placeholders: ZapFilter;
    /** The add row's inputs' accessible names. */
    input_labels: ZapFilter;
    reason_max: number;
    add: Control;
    remove: Control;
    hint: string;
  };
  /** settings_view._scan_policy: the stored scopes as rows, the JSON document for the editor, the save control. */
  scan_policy: {
    heading: string;
    description: string;
    notice: string | null;
    columns: { tool: string; rule_id: string; paths: string; reason: string };
    rows: { tool: string; rule_id: string; paths: string; reason: string }[];
    empty: string;
    document: string;
    editor_label: string;
    editor_hint: string;
    save: Control;
    hint: string;
  };
  last_change: string | null;
  /** The ✕ buttons' tooltip. */
  remove: string;
};

/* Named, not inline: lizard (the complexity scan) loses track of a component when an object type sits
 * inside a generic argument or a type assertion, and then reports the whole page as one function. */
type RepoParams = { owner: string; repo: string };
type DesignMdLint = { errors: string[]; warnings: string[] };
/** PUT /api/repos/design-md's answer. */
type DesignMdSaveResponse = {
  repo_design_md?: string | null;
  source?: "repo" | "org_default" | "none";
  preview?: DesignPreviewModel | null;
  detail?: string | { errors?: string[]; warnings?: string[] };
};

const TONE_CLASS: Record<Tone, string> = {
  info: "ui-inset",
  warn: "ui-notice-warning",
  error: "ui-notice-danger",
};
const SECTION = "flex flex-col gap-3 ui-panel p-4";
const INPUT =
  "ui-input px-2 py-1 text-sm disabled:bg-muted";
const PRIMARY =
  "self-start ui-button-primary px-4 py-2 text-sm";
const ADD = "ui-button-link self-start text-sm text-muted-foreground hover:text-foreground";
const REMOVE = "ui-button-ghost px-2 py-1 text-sm text-muted-foreground/70 hover:text-danger";
const SECRET_TONE_CLASS: Record<SecretTone, string> = {
  ok: "text-success",
  warn: "text-warning",
  muted: "text-muted-foreground/70",
};

/** The agent's `detail` when it is a sentence -- a pydantic 422 sends a list; never render that raw. */
function detailOf(body: unknown, status: number): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  return typeof detail === "string" ? detail : `request failed (${status})`;
}

/** JSON request to one of our API routes: the parsed body, or throws with the agent's `detail`. */
async function send<T>(url: string, method: string, payload: unknown): Promise<T> {
  const res = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const body: unknown = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(detailOf(body, res.status));
  return body as T;
}

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

function SaveStatus({ state }: { state: SaveState }) {
  if (state.kind === "saved") return <span role="status" className="text-sm text-success">✓ Saved</span>;
  if (state.kind === "error") return <span role="alert" className="text-sm text-danger">{state.detail}</span>;
  return null;
}

/**
 * Per-repo settings, painted from the agent's view model (GET /api/repos/settings-view). Sign-in
 * mode, roles and test users save together (PUT /api/repos/access-settings); posture decisions,
 * test config, security alert filters (PUT /api/repos/zap-filters) and DESIGN.md keep their own saves.
 */
export default function RepoSettingsPage() {
  const params = useParams<RepoParams>();
  const owner = decodeURIComponent(params.owner);
  const repo = decodeURIComponent(params.repo);

  const [view, setView] = useState<SettingsView | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Editable copies of the access section; one Save sends them all.
  const [authMode, setAuthMode] = useState("");
  const [routesText, setRoutesText] = useState("");
  const [roles, setRoles] = useState<Role[]>([]);
  const [users, setUsers] = useState<TestUser[]>([]);
  const [accessSave, setAccessSave] = useState<SaveState>({ kind: "idle" });

  const [postureReason, setPostureReason] = useState("");
  const [postureSave, setPostureSave] = useState<SaveState>({ kind: "idle" });

  const [configRows, setConfigRows] = useState<ConfigRow[]>([]);
  const [configSave, setConfigSave] = useState<SaveState>({ kind: "idle" });
  // A secret's typed value, by env name, until Set sends it -- never part of a row, so the list save
  // can't carry it.
  const [secretDrafts, setSecretDrafts] = useState<Record<string, string>>({});

  const emptyFilter: ZapFilter = { rule_id: "", path: "", reason: "" };
  const [filterDraft, setFilterDraft] = useState<ZapFilter>(emptyFilter);
  const [filterSave, setFilterSave] = useState<SaveState>({ kind: "idle" });

  // Scan policy editor: null = showing the stored document as the server sent it; a string = edited.
  const [policyDraft, setPolicyDraft] = useState<string | null>(null);
  const [policySave, setPolicySave] = useState<SaveState>({ kind: "idle" });

  // DESIGN.md override -- empty means "no override for this repo", falling back to the
  // organization default (../../organization/page.tsx).
  const [designMd, setDesignMd] = useState("");
  const [designMdSource, setDesignMdSource] = useState<"repo" | "org_default" | "none">("none");
  const [designMdPreview, setDesignMdPreview] = useState<DesignPreviewModel | null>(null);
  const [designMdLint, setDesignMdLint] = useState<DesignMdLint | null>(null);
  const [designMdSave, setDesignMdSave] = useState<SaveState>({ kind: "idle" });

  const fetchView = useCallback(async (): Promise<SettingsView> => {
    const res = await fetch(`/api/repos/settings-view?${new URLSearchParams({ owner, repo })}`);
    const body: unknown = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(detailOf(body, res.status));
    return body as SettingsView;
  }, [owner, repo]);

  /** The view plus the access section's editable copies. Test-config rows are NOT reset here: the
   * access save calls this too, and must keep unsaved test-config edits as typed (R95). */
  const applyAccess = useCallback((v: SettingsView) => {
    setView(v);
    setAuthMode(v.access.auth_mode);
    setRoutesText(v.access.anonymous_routes.join("\n"));
    setRoles(v.access.roles.rows);
    setUsers(v.access.users.rows);
  }, []);

  useEffect(() => {
    fetchView()
      .then((v) => {
        applyAccess(v);
        setConfigRows(v.test_config.rows);
      })
      .catch((e: unknown) => setLoadError(errorText(e)));
    fetch(`/api/repos/design-md?${new URLSearchParams({ owner, repo })}`)
      .then((res) => (res.ok ? res.json() : null))
      .then(
        (
          data: {
            repo_design_md?: string | null;
            effective_design_md?: string | null;
            source?: "repo" | "org_default" | "none";
            preview?: DesignPreviewModel | null;
          } | null,
        ) => {
          if (!data) return;
          setDesignMd(data.repo_design_md ?? "");
          setDesignMdSource(data.source ?? "none");
          setDesignMdPreview(data.preview ?? null);
        },
      )
      .catch(() => undefined);
  }, [owner, repo, fetchView, applyAccess]);

  async function saveAccess() {
    setAccessSave({ kind: "saving" });
    try {
      applyAccess(
        await send<SettingsView>("/api/repos/access-settings", "PUT", {
          owner,
          repo,
          authMode,
          anonymousRoutes: routesText.split("\n"),
          roles,
          testUsers: users,
        }),
      );
      setAccessSave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setAccessSave({ kind: "error", detail: errorText(e) });
    }
  }

  async function decidePosture(posture: string) {
    setPostureSave({ kind: "saving" });
    try {
      // The detection this banner shows (R27): the agent answers 409 if it changed since.
      await send("/api/repos/posture-decision", "PUT", {
        owner,
        repo,
        posture,
        reason: postureReason,
        detectedFingerprint: view?.posture.detected_fingerprint,
      });
      setView(await fetchView()); // the banner only -- unsaved access edits stay as typed
      setPostureReason("");
      setPostureSave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setPostureSave({ kind: "error", detail: errorText(e) });
    }
  }

  async function acknowledgePosture() {
    setPostureSave({ kind: "saving" });
    try {
      await send("/api/repos/posture-ack", "PUT", { owner, repo });
      setView(await fetchView());
      setPostureSave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setPostureSave({ kind: "error", detail: errorText(e) });
    }
  }

  async function saveConfig() {
    setConfigSave({ kind: "saving" });
    try {
      await send("/api/repos/test-config", "PUT", { owner, repo, entries: configRows.filter((e) => e.key.trim()) });
      const v = await fetchView(); // fresh managed flags; unsaved access edits stay as typed
      setView(v);
      setConfigRows(v.test_config.rows);
      setConfigSave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setConfigSave({ kind: "error", detail: errorText(e) });
    }
  }

  /** Set (a string) or clear (null) one saved secret. The agent answers only whether it is set. */
  async function writeSecret(envName: string, value: string | null) {
    setConfigSave({ kind: "saving" });
    try {
      await send("/api/repos/test-config/secret", "PUT", { owner, repo, envName, value });
      setSecretDrafts((prev) => ({ ...prev, [envName]: "" }));
      // The server's word on the secret's state and tone, and the last-change line; unsaved row edits stay as typed.
      const v = await fetchView();
      const fresh = v.test_config.rows.find((r) => r.env_name === envName);
      setView(v);
      setConfigRows((prev) =>
        prev.map((c) =>
          fresh && c.env_name === envName
            ? { ...c, secret_state: fresh.secret_state, secret_state_tone: fresh.secret_state_tone, can_clear: fresh.can_clear }
            : c,
        ),
      );
      setConfigSave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setConfigSave({ kind: "error", detail: errorText(e) });
    }
  }

  /** Confirms the AI-proposed value on this row as it stands: the list save with this row alone,
   * flagged `confirm_proposed` (the agent treats it as a person's edit). Other rows' unsaved edits
   * stay as typed. */
  async function confirmConfig(entry: ConfigRow) {
    setConfigSave({ kind: "saving" });
    try {
      await send("/api/repos/test-config", "PUT", { owner, repo, entries: [{ ...entry, confirm_proposed: true }] });
      const v = await fetchView();
      const fresh = v.test_config.rows.find((r) => r.env_name === entry.env_name);
      setView(v);
      setConfigRows((prev) => prev.map((c) => (fresh && c.env_name === entry.env_name ? fresh : c)));
      setConfigSave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setConfigSave({ kind: "error", detail: errorText(e) });
    }
  }

  /** A row not saved yet just goes; a saved one asks for the agent's confirmation text first. */
  async function removeConfig(i: number) {
    const entry = configRows[i];
    if (entry.key_editable) {
      setConfigRows((prev) => prev.filter((_, j) => j !== i));
      return;
    }
    const confirm = window.prompt(entry.delete_confirm_hint ?? "");
    if (confirm === null) return;
    setConfigSave({ kind: "saving" });
    try {
      await send("/api/repos/test-config/entry", "DELETE", { owner, repo, envName: entry.env_name, confirm });
      setConfigRows((prev) => prev.filter((c) => c.env_name !== entry.env_name));
      setView(await fetchView());
      setConfigSave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setConfigSave({ kind: "error", detail: errorText(e) });
    }
  }

  /** Sends the whole filter list -- the agent validates it, checks admin and stamps who and when --
   * and paints the view it answers. Unsaved access and config edits stay as typed. */
  async function saveFilters(filters: ZapFilter[], added: boolean) {
    setFilterSave({ kind: "saving" });
    try {
      setView(await send<SettingsView>("/api/repos/zap-filters", "PUT", { owner, repo, filters }));
      if (added) setFilterDraft(emptyFilter);
      setFilterSave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setFilterSave({ kind: "error", detail: errorText(e) });
    }
  }
  const savedFilters = (): ZapFilter[] =>
    (view?.zap_filters.rows ?? []).map(({ rule_id, path, reason }) => ({ rule_id, path, reason }));

  /** Sends the whole policy document -- the agent validates it in its own words (an unparseable
   * draft is reported here, never sent) -- and paints the view it answers. */
  async function savePolicy(document: string) {
    let policy: unknown;
    try {
      policy = JSON.parse(document);
    } catch {
      setPolicySave({ kind: "error", detail: "The policy must be valid JSON." });
      return;
    }
    setPolicySave({ kind: "saving" });
    try {
      setView(await send<SettingsView>("/api/repos/scan-policy", "PUT", { owner, repo, policy }));
      setPolicyDraft(null);
      setPolicySave({ kind: "saved", secretCount: 0 });
    } catch (e) {
      setPolicySave({ kind: "error", detail: errorText(e) });
    }
  }

  async function saveDesignMd() {
    setDesignMdSave({ kind: "saving" });
    let res: Response;
    try {
      res = await fetch("/api/repos/design-md", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ owner, repo, design_md: designMd.trim() || null }),
      });
    } catch (e) {
      setDesignMdSave({ kind: "error", detail: errorText(e) });
      return;
    }
    const body = (await res.json().catch(() => ({}))) as DesignMdSaveResponse;
    if (res.ok) {
      setDesignMd(body.repo_design_md ?? "");
      setDesignMdSource(body.source ?? "none");
      setDesignMdPreview(body.preview ?? null);
      setDesignMdLint(null);
      setDesignMdSave({ kind: "saved", secretCount: 0 });
    } else {
      const lint = lintDetail(body.detail);
      setDesignMdLint(lint);
      setDesignMdSave({ kind: "error", detail: designMdSaveError(lint, body.detail, res.status) });
    }
  }

  const updateRole = (i: number, patch: Partial<Role>) =>
    setRoles((prev) => prev.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const updateUser = (i: number, patch: Partial<TestUser>) =>
    setUsers((prev) => prev.map((u, j) => (j === i ? { ...u, ...patch } : u)));
  const toggleUserRole = (i: number, value: string) =>
    setUsers((prev) =>
      prev.map((u, j) =>
        j !== i
          ? u
          : { ...u, roles: u.roles.includes(value) ? u.roles.filter((r) => r !== value) : [...u.roles, value] },
      ),
    );
  const updateConfig = (i: number, patch: Partial<ConfigRow>) =>
    setConfigRows((prev) => prev.map((c, j) => (j === i ? { ...c, ...patch } : c)));

  if (!view) {
    return <div className="p-6 text-sm text-muted-foreground">{loadError ?? "Loading…"}</div>;
  }
  const { posture, access, test_config: config, zap_filters: zap, scan_policy: policy } = view;
  const catalogRoles = roles.filter((r) => r.value);

  return (
    <div className="flex h-full w-full flex-col gap-6 overflow-y-auto p-6">
      <div>
        <Link href="/select" className="text-sm text-muted-foreground hover:text-foreground">
          {view.back}
        </Link>
        <h1 className="mt-2 text-lg font-semibold">{view.title}</h1>
        <p className="text-sm text-muted-foreground">{view.subtitle}</p>
        {view.last_change && <p className="mt-1 text-xs text-muted-foreground/70">{view.last_change}</p>}
      </div>

      <PostureSection
        posture={posture}
        postureReason={postureReason}
        setPostureReason={setPostureReason}
        postureSave={postureSave}
        decidePosture={decidePosture}
        acknowledgePosture={acknowledgePosture}
      />

      <section className={SECTION}>
        <div>
          <h2 className="font-medium">{access.heading}</h2>
          <p className="mt-1 text-sm text-muted-foreground">{access.description}</p>
        </div>
        {access.modes.map((m) => (
          <label key={m.value} className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name="authMode"
              checked={authMode === m.value}
              onChange={() => setAuthMode(m.value)}
              className="mt-0.5"
            />
            <span className="flex-1">
              <span className="font-medium">{m.label}</span>
              {m.hint && <span className="text-muted-foreground"> {m.hint}</span>}
              {m.takes_routes && authMode === m.value && (
                <>
                  <textarea
                    className="mt-2 w-full ui-input px-3 py-2 font-mono text-xs"
                    rows={4}
                    placeholder={access.routes_placeholder}
                    value={routesText}
                    onChange={(e) => setRoutesText(e.target.value)}
                  />
                  <span className="mt-1 block text-xs text-muted-foreground/70">{access.routes_hint}</span>
                </>
              )}
            </span>
          </label>
        ))}

        <div className="mt-2 border-t border-border pt-3">
          <h3 className="text-sm font-medium text-foreground">{access.roles.heading}</h3>
          <p className="mt-0.5 text-xs text-muted-foreground">{access.roles.description}</p>
        </div>
        {roles.length === 0 && <p className="text-sm text-muted-foreground/70">{access.roles.empty}</p>}
        {roles.map((r, i) => (
          <div key={i} className="flex items-center gap-2">
            <input
              type="text"
              className={`w-1/4 font-mono ${INPUT}`}
              placeholder={access.roles.placeholders.value}
              value={r.value}
              disabled={r.locked}
              onChange={(e) => updateRole(i, { value: e.target.value })}
            />
            <input
              type="text"
              className={`w-1/4 ${INPUT}`}
              placeholder={access.roles.placeholders.display_name}
              value={r.display_name}
              onChange={(e) => updateRole(i, { display_name: e.target.value })}
            />
            <input
              type="text"
              className={`flex-1 ${INPUT}`}
              placeholder={access.roles.placeholders.description}
              maxLength={access.roles.description_max}
              value={r.description}
              onChange={(e) => updateRole(i, { description: e.target.value })}
            />
            <button
              type="button"
              className={REMOVE}
              title={view.remove}
              onClick={() => setRoles((prev) => prev.filter((_, j) => j !== i))}
            >
              ✕
            </button>
          </div>
        ))}
        <button
          type="button"
          className={ADD}
          onClick={() => setRoles((prev) => [...prev, { value: "", display_name: "", description: "" }])}
        >
          {access.roles.add}
        </button>

        <div className="mt-2 border-t border-border pt-3">
          <h3 className="text-sm font-medium text-foreground">{access.users.heading}</h3>
          <p className="mt-0.5 text-xs text-muted-foreground">{access.users.description}</p>
        </div>
        {users.length === 0 && <p className="text-sm text-muted-foreground/70">{access.users.empty}</p>}
        {users.map((u, i) => (
          <div key={i} className="flex flex-col gap-1 ui-panel p-2">
            <div className="flex items-center gap-2">
              <input
                type="text"
                className={`w-1/3 ${INPUT}`}
                placeholder={access.users.placeholders.name}
                value={u.name}
                onChange={(e) => updateUser(i, { name: e.target.value })}
              />
              <input
                type="email"
                className={`flex-1 ${INPUT}`}
                placeholder={access.users.placeholders.email}
                value={u.email}
                onChange={(e) => updateUser(i, { email: e.target.value })}
              />
              <button
                type="button"
                className={REMOVE}
                title={view.remove}
                onClick={() => setUsers((prev) => prev.filter((_, j) => j !== i))}
              >
                ✕
              </button>
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
              {catalogRoles.map((r) => (
                <label key={r.value} className="flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={u.roles.includes(r.value)}
                    onChange={() => toggleUserRole(i, r.value)}
                  />
                  {r.display_name || r.value}
                </label>
              ))}
              {/* A role the agent flagged as outside the catalog (R44) -- click to remove it. */}
              {(u.stray_roles ?? [])
                .filter((v) => u.roles.includes(v))
                .map((v) => (
                  <button
                    key={v}
                    type="button"
                    className="ui-chip border-danger/40 bg-danger-tint px-1.5 text-danger"
                    onClick={() => toggleUserRole(i, v)}
                  >
                    {v} ✕
                  </button>
                ))}
            </div>
            {(u.problems ?? []).map((problem) => (
              <p key={problem} className="text-xs text-danger">
                {problem}
              </p>
            ))}
          </div>
        ))}
        <button
          type="button"
          className={ADD}
          onClick={() => setUsers((prev) => [...prev, { name: "", email: "", roles: [] }])}
        >
          {access.users.add}
        </button>

        <div className="mt-2 border-t border-border pt-3">
          <h3 className="text-sm font-medium text-foreground">{access.personas.heading}</h3>
          <p className="mt-0.5 text-xs text-muted-foreground">{access.personas.description}</p>
        </div>
        <ul className="flex flex-col gap-1 text-sm">
          {access.personas.rows.map((p) => (
            <li key={p.key} className="flex flex-wrap items-baseline gap-2">
              <span className="font-medium">{p.name}</span>
              <span className="text-muted-foreground">{p.email}</span>
              <span className="text-muted-foreground">{p.roles}</span>
              <code className="rounded bg-muted px-1 text-xs">{p.tag}</code>
              {p.badge && (
                <span className="rounded-full bg-muted px-1.5 text-xs text-muted-foreground">{p.badge}</span>
              )}
            </li>
          ))}
        </ul>

        <div className="flex items-center gap-3">
          <button type="button" className={PRIMARY} onClick={saveAccess} disabled={accessSave.kind === "saving"}>
            {accessSave.kind === "saving" ? "Saving…" : "Save"}
          </button>
          <SaveStatus state={accessSave} />
        </div>
      </section>

      <section className={SECTION}>
        <div>
          <h2 className="font-medium">{config.heading}</h2>
          <p className="mt-1 text-sm text-muted-foreground">{config.description}</p>
        </div>
        {config.notice && <p className={`p-2 text-sm ${TONE_CLASS.error}`}>{config.notice}</p>}
        {configRows.length === 0 && !config.notice && <p className="text-sm text-muted-foreground/70">{config.empty}</p>}
        {configRows.map((entry, i) => (
          <ConfigEntryRow
            key={i}
            entry={entry}
            i={i}
            config={config}
            remove={view.remove}
            secretDrafts={secretDrafts}
            setSecretDrafts={setSecretDrafts}
            configSave={configSave}
            updateConfig={updateConfig}
            writeSecret={writeSecret}
            removeConfig={removeConfig}
            confirmConfig={confirmConfig}
          />
        ))}
        <button type="button" onClick={() => setConfigRows((prev) => [...prev, { ...config.new_row }])} className={ADD}>
          {config.add}
        </button>
        <div className="flex items-center gap-3">
          <button type="button" className={PRIMARY} onClick={saveConfig} disabled={configSave.kind === "saving"}>
            {configSave.kind === "saving" ? "Saving…" : "Save"}
          </button>
          <SaveStatus state={configSave} />
        </div>
      </section>

      <ZapFiltersSection
        zap={zap}
        filterDraft={filterDraft}
        setFilterDraft={setFilterDraft}
        filterSave={filterSave}
        saveFilters={saveFilters}
        savedFilters={savedFilters}
      />

      <ScanPolicySection
        policy={policy}
        policyDraft={policyDraft}
        setPolicyDraft={setPolicyDraft}
        policySave={policySave}
        savePolicy={savePolicy}
      />

      {/* Design system -- unchanged by this refactor (out of scope). */}
      <DesignMdSection
        designMd={designMd}
        setDesignMd={setDesignMd}
        designMdSource={designMdSource}
        designMdSave={designMdSave}
        saveDesignMd={saveDesignMd}
        designMdLint={designMdLint}
        designMdPreview={designMdPreview}
      />
    </div>
  );
}

type PostureSectionProps = {
  posture: SettingsView["posture"];
  postureReason: string;
  setPostureReason: (value: string) => void;
  postureSave: SaveState;
  decidePosture: (posture: string) => void;
  acknowledgePosture: () => void;
};

/** The detection banner and its decision controls (posture section of the view). */
function PostureSection({
  posture,
  postureReason,
  setPostureReason,
  postureSave,
  decidePosture,
  acknowledgePosture,
}: PostureSectionProps) {
  return (
    <section className={`flex flex-col gap-2 p-4 ${TONE_CLASS[posture.tone]}`}>
      <h2 className="font-medium">
        {posture.heading}: {posture.label}
      </h2>
      <p className="text-sm">{posture.text}</p>
      {posture.warn && <p className="text-sm font-medium">{posture.warn}</p>}
      {posture.evidence.length > 0 && (
        <div className="text-xs">
          <p className="font-medium">{posture.evidence_heading}</p>
          <ul className="mt-1 list-disc pl-5 font-mono">
            {posture.evidence.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </div>
      )}
      {posture.decision && <p className="text-sm">{posture.decision}</p>}
      {posture.actions.length > 0 && (
        <div className="flex flex-col gap-2 border-t border-border pt-2">
          <input
            type="text"
            className={INPUT}
            placeholder={posture.reason_placeholder}
            value={postureReason}
            onChange={(e) => setPostureReason(e.target.value)}
          />
          <div className="flex flex-wrap items-center gap-2">
            {posture.actions.map((a) => (
              <button
                key={a.posture}
                type="button"
                className={PRIMARY}
                disabled={postureSave.kind === "saving"}
                onClick={() => decidePosture(a.posture)}
              >
                {a.label}
              </button>
            ))}
            <span className="text-xs">{posture.actions_hint}</span>
          </div>
          <SaveStatus state={postureSave} />
        </div>
      )}
      {posture.ack && (
        <div className="flex flex-wrap items-center gap-2 border-t border-border pt-2">
          <button
            type="button"
            className={PRIMARY}
            disabled={postureSave.kind === "saving"}
            onClick={acknowledgePosture}
          >
            {posture.ack.label}
          </button>
          <span className="text-xs">{posture.ack.hint}</span>
          {posture.actions.length === 0 && <SaveStatus state={postureSave} />}
        </div>
      )}
    </section>
  );
}

type ConfigEntryRowProps = {
  entry: ConfigRow;
  i: number;
  config: SettingsView["test_config"];
  remove: string;
  secretDrafts: Record<string, string>;
  setSecretDrafts: Dispatch<SetStateAction<Record<string, string>>>;
  configSave: SaveState;
  updateConfig: (i: number, patch: Partial<ConfigRow>) => void;
  writeSecret: (envName: string, value: string | null) => void;
  removeConfig: (i: number) => void;
  confirmConfig: (entry: ConfigRow) => void;
};

/** One app-configuration row: its key, its value or secret controls, its flags and notes. */
function ConfigEntryRow({
  entry,
  i,
  config,
  remove,
  secretDrafts,
  setSecretDrafts,
  configSave,
  updateConfig,
  writeSecret,
  removeConfig,
  confirmConfig,
}: ConfigEntryRowProps) {
  const draft = secretDrafts[entry.env_name] ?? "";
  const details = [entry.origin_label, entry.edited_note, entry.purpose].filter(Boolean).join(" · ");
  return (
    <div className="flex flex-col gap-0.5">
      <div className="flex items-center gap-2">
        <input
          type="text"
          placeholder={config.key_placeholder}
          value={entry.key}
          disabled={!entry.key_editable}
          onChange={(e) => updateConfig(i, { key: e.target.value })}
          className={`w-2/5 font-mono ${INPUT}`}
        />
        {entry.secret ? (
          <>
            <input
              type="password"
              autoComplete="new-password"
              placeholder={entry.value_placeholder}
              value={draft}
              disabled={entry.key_editable}
              onChange={(e) => setSecretDrafts((prev) => ({ ...prev, [entry.env_name]: e.target.value }))}
              className={`min-w-0 flex-1 ${INPUT}`}
            />
            <button
              type="button"
              className={ADD}
              disabled={!draft || configSave.kind === "saving"}
              onClick={() => writeSecret(entry.env_name, draft)}
            >
              {config.secret_set}
            </button>
            {entry.can_clear && (
              <button
                type="button"
                className={ADD}
                disabled={configSave.kind === "saving"}
                onClick={() => writeSecret(entry.env_name, null)}
              >
                {config.secret_clear}
              </button>
            )}
            {entry.secret_state && entry.secret_state_tone && (
              <span className={`text-xs ${SECRET_TONE_CLASS[entry.secret_state_tone]}`}>
                {config.secret_states[entry.secret_state]}
              </span>
            )}
          </>
        ) : (
          <input
            type="text"
            placeholder={entry.value_placeholder}
            value={entry.value}
            disabled={entry.managed}
            onChange={(e) => updateConfig(i, { value: e.target.value })}
            className={`min-w-0 flex-1 ${INPUT}`}
          />
        )}
        {(entry.key_editable || entry.delete_confirm_hint) && (
          <button type="button" onClick={() => removeConfig(i)} className={REMOVE} title={remove}>
            ✕
          </button>
        )}
      </div>
      {!entry.managed && (
        <div className="flex flex-wrap gap-x-3 text-xs text-muted-foreground">
          <label className="flex items-center gap-1" title={entry.kind_editable ? undefined : config.secret_always}>
            <input
              type="checkbox"
              checked={entry.secret}
              disabled={!entry.kind_editable}
              onChange={() => updateConfig(i, { secret: !entry.secret, value: "" })}
            />
            {config.secret_label}
          </label>
          <label className="flex items-center gap-1">
            <input
              type="checkbox"
              checked={entry.required_at_startup}
              onChange={() => updateConfig(i, { required_at_startup: !entry.required_at_startup })}
            />
            {config.required_label}
          </label>
        </div>
      )}
      {details && <p className="text-xs text-muted-foreground">{details}</p>}
      {[entry.note, entry.required_note].map(
        (line) => line && <p key={line} className="text-xs text-muted-foreground/70">{line}</p>,
      )}
      {[entry.proposed_note, entry.unread_note].map(
        (line) => line && <p key={line} className="text-xs text-warning">{line}</p>,
      )}
      {entry.confirmable && (
        <button
          type="button"
          className={ADD}
          disabled={configSave.kind === "saving"}
          onClick={() => confirmConfig(entry)}
        >
          {config.confirm}
        </button>
      )}
    </div>
  );
}

type ZapFiltersSectionProps = {
  zap: SettingsView["zap_filters"];
  filterDraft: ZapFilter;
  setFilterDraft: Dispatch<SetStateAction<ZapFilter>>;
  filterSave: SaveState;
  saveFilters: (filters: ZapFilter[], added: boolean) => void;
  savedFilters: () => ZapFilter[];
};

/** The security alert filters: the stored rows and the add row. */
function ZapFiltersSection({
  zap,
  filterDraft,
  setFilterDraft,
  filterSave,
  saveFilters,
  savedFilters,
}: ZapFiltersSectionProps) {
  return (
    <section className={SECTION}>
      <div>
        <h2 className="font-medium">{zap.heading}</h2>
        <p className="mt-1 text-sm text-muted-foreground">{zap.description}</p>
      </div>
      {zap.notice && <p className={`p-2 text-sm ${TONE_CLASS.error}`}>{zap.notice}</p>}
      {zap.rows.length === 0 && !zap.notice && <p className="text-sm text-muted-foreground/70">{zap.empty}</p>}
      {zap.rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-muted-foreground">
              <tr>
                <th className="pr-3 font-medium">{zap.columns.rule_id}</th>
                <th className="pr-3 font-medium">{zap.columns.path}</th>
                <th className="pr-3 font-medium">{zap.columns.reason}</th>
                <th className="pr-3 font-medium">{zap.columns.added}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {zap.rows.map((f, i) => (
                <tr key={`${f.rule_id} ${f.path}`} className="align-top">
                  <td className="pr-3 font-mono">{f.rule_id}</td>
                  <td className="break-all pr-3 font-mono">{f.path}</td>
                  <td className="pr-3">{f.reason}</td>
                  <td className="pr-3 text-xs text-muted-foreground">{f.added}</td>
                  <td>
                    <button
                      type="button"
                      className={`${REMOVE} disabled:opacity-40`}
                      title={zap.remove.label}
                      aria-label={f.remove_label}
                      disabled={!zap.remove.enabled || filterSave.kind === "saving"}
                      onClick={() => saveFilters(savedFilters().filter((_, j) => j !== i), false)}
                    >
                      ✕
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <input
          type="text"
          inputMode="numeric"
          className={`w-28 font-mono ${INPUT}`}
          placeholder={zap.placeholders.rule_id}
          aria-label={zap.input_labels.rule_id}
          value={filterDraft.rule_id}
          disabled={!zap.add.enabled}
          onChange={(e) => setFilterDraft((prev) => ({ ...prev, rule_id: e.target.value }))}
        />
        <input
          type="text"
          className={`w-44 font-mono ${INPUT}`}
          placeholder={zap.placeholders.path}
          aria-label={zap.input_labels.path}
          value={filterDraft.path}
          disabled={!zap.add.enabled}
          onChange={(e) => setFilterDraft((prev) => ({ ...prev, path: e.target.value }))}
        />
        <input
          type="text"
          className={`min-w-0 flex-1 ${INPUT}`}
          placeholder={zap.placeholders.reason}
          aria-label={zap.input_labels.reason}
          maxLength={zap.reason_max}
          value={filterDraft.reason}
          disabled={!zap.add.enabled}
          onChange={(e) => setFilterDraft((prev) => ({ ...prev, reason: e.target.value }))}
        />
        <button
          type="button"
          className={`${ADD} disabled:opacity-40`}
          disabled={!zap.add.enabled || filterSave.kind === "saving"}
          onClick={() => saveFilters([...savedFilters(), filterDraft], true)}
        >
          {zap.add.label}
        </button>
      </div>
      <div className="flex items-center gap-3">
        <span className="text-xs text-muted-foreground">{zap.hint}</span>
        <SaveStatus state={filterSave} />
      </div>
    </section>
  );
}

type ScanPolicySectionProps = {
  policy: SettingsView["scan_policy"];
  policyDraft: string | null;
  setPolicyDraft: (value: string | null) => void;
  policySave: SaveState;
  savePolicy: (document: string) => void;
};

/** The scan policy: the stored scopes and the JSON editor that replaces them. */
function ScanPolicySection({
  policy,
  policyDraft,
  setPolicyDraft,
  policySave,
  savePolicy,
}: ScanPolicySectionProps) {
  return (
    <section className={SECTION}>
      <div>
        <h2 className="font-medium">{policy.heading}</h2>
        <p className="mt-1 text-sm text-muted-foreground">{policy.description}</p>
      </div>
      {policy.notice && <p className={`p-2 text-sm ${TONE_CLASS.error}`}>{policy.notice}</p>}
      {policy.rows.length === 0 && !policy.notice && <p className="text-sm text-muted-foreground/70">{policy.empty}</p>}
      {policy.rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-muted-foreground">
              <tr>
                <th className="pr-3 font-medium">{policy.columns.tool}</th>
                <th className="pr-3 font-medium">{policy.columns.rule_id}</th>
                <th className="pr-3 font-medium">{policy.columns.paths}</th>
                <th className="pr-3 font-medium">{policy.columns.reason}</th>
              </tr>
            </thead>
            <tbody>
              {policy.rows.map((s) => (
                <tr key={`${s.tool} ${s.rule_id} ${s.paths}`} className="align-top">
                  <td className="pr-3 font-mono">{s.tool}</td>
                  <td className="pr-3 font-mono">{s.rule_id}</td>
                  <td className="break-all pr-3 font-mono">{s.paths}</td>
                  <td className="pr-3">{s.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <label className="flex flex-col gap-1 text-sm">
        <span className="text-muted-foreground">{policy.editor_label}</span>
        <textarea
          className={`min-h-40 font-mono ${INPUT}`}
          value={policyDraft ?? policy.document}
          disabled={!policy.save.enabled}
          spellCheck={false}
          onChange={(e) => setPolicyDraft(e.target.value)}
        />
        <span className="text-xs text-muted-foreground">{policy.editor_hint}</span>
      </label>
      <div className="flex items-center gap-3">
        <button
          type="button"
          className={`${PRIMARY} disabled:opacity-40`}
          disabled={!policy.save.enabled || policySave.kind === "saving"}
          onClick={() => savePolicy(policyDraft ?? policy.document)}
        >
          {policy.save.label}
        </button>
        <span className="text-xs text-muted-foreground">{policy.hint}</span>
        <SaveStatus state={policySave} />
      </div>
    </section>
  );
}

type DesignMdSectionProps = {
  designMd: string;
  setDesignMd: (value: string) => void;
  designMdSource: "repo" | "org_default" | "none";
  designMdSave: SaveState;
  saveDesignMd: () => void;
  designMdLint: DesignMdLint | null;
  designMdPreview: DesignPreviewModel | null;
};

/** The repo's DESIGN.md override, its upload and its preview. */
function DesignMdSection({
  designMd,
  setDesignMd,
  designMdSource,
  designMdSave,
  saveDesignMd,
  designMdLint,
  designMdPreview,
}: DesignMdSectionProps) {
  return (
    <section className={SECTION}>
      <div>
        <h2 className="font-medium">Design system (DESIGN.md)</h2>
        <p className="mt-1 text-sm text-muted-foreground">
          Overwrites this repo&apos;s DESIGN.md on every run. Leave blank to use the organization
          default; if no organization default is set either, the repo falls back to its own
          reverse-engineered design system.
        </p>
        {!designMd.trim() && (
          <p className="mt-1 text-xs text-muted-foreground/70">
            {designMdSource === "org_default"
              ? "Currently using the organization default."
              : "No override and no organization default set — using this repo's own design system."}
          </p>
        )}
      </div>

      <label className="flex flex-col gap-1">
        <span className="text-sm font-medium text-foreground">DESIGN.md content</span>
        <textarea
          rows={12}
          className="ui-input px-3 py-2 font-mono text-xs"
          placeholder="Leave blank to use the organization default"
          value={designMd}
          onChange={(event) => setDesignMd(event.target.value)}
        />
      </label>

      <DesignMdUpload onText={setDesignMd} />

      <div className="flex items-center gap-3">
        <button type="button" className={PRIMARY} onClick={saveDesignMd} disabled={designMdSave.kind === "saving"}>
          {designMdSave.kind === "saving" ? "Saving…" : "Save"}
        </button>
        {designMdSave.kind === "saved" && <span role="status" className="text-sm text-success">✓ Saved</span>}
      </div>

      <DesignPreview preview={designMdLint ? null : designMdPreview} errors={designMdLint?.errors} warnings={designMdLint?.warnings} />

      {designMdSave.kind === "error" && <p className="text-sm text-danger">{designMdSave.detail}</p>}
    </section>
  );
}
