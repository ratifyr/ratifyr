import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import RepoSettingsPage from "./page";

// The per-repo settings page paints the agent's view model (GET /api/repos/settings-view) and sends
// each section's edits back to its own route. These tests drive it through a URL-routed fetch stub.
vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }),
  useParams: () => ({ owner: "octo-org", repo: "octo-repo" }),
}));

type Handler = (init?: RequestInit) => Response | Promise<Response>;

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status });
}

/** Routes "METHOD /path" (query string ignored) to a handler; anything unrouted fails the test. */
function stubFetch(routes: [string, Handler][]) {
  const table = new Map(routes);
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${String(input).split("?")[0]}`;
    const handler = table.get(key);
    if (!handler) throw new Error(`unexpected fetch ${key}`);
    return handler(init);
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

/** The parsed JSON body of every call to `key` ("METHOD /path"). */
function bodies(fn: ReturnType<typeof stubFetch>, key: string): Record<string, unknown>[] {
  return fn.mock.calls
    .filter(([input, init]) => `${init?.method ?? "GET"} ${String(input).split("?")[0]}` === key)
    .map(([, init]) => JSON.parse(String(init?.body)));
}

const CONFIG_BASE = {
  key: "",
  value: "",
  secret: false,
  source: "user",
  env_name: "",
  managed: false,
  value_placeholder: "value",
  note: null,
  purpose: "",
  required_at_startup: false,
  key_editable: false,
  kind_editable: true,
  secret_state: null,
  secret_state_tone: null,
  can_clear: false,
  origin_label: null,
  edited_note: null,
  proposed_note: null,
  confirmable: false,
  unread_note: null,
  required_note: null,
  delete_confirm_hint: null,
};

const PLAIN_ROW = {
  ...CONFIG_BASE,
  key: "API_BASE",
  env_name: "API_BASE",
  value: "https://api.local",
  purpose: "Where the API lives",
  origin_label: "From the AI",
  edited_note: "edited by octo-user",
  note: "Read at boot",
  required_note: "Needed before the app starts",
  delete_confirm_hint: "Type API_BASE to delete",
};
const SECRET_ROW = {
  ...CONFIG_BASE,
  key: "API_SECRET",
  env_name: "API_SECRET",
  secret: true,
  kind_editable: false,
  value_placeholder: "new secret value",
  secret_state: "not set",
  secret_state_tone: "warn",
};
const PROPOSED_ROW = {
  ...CONFIG_BASE,
  key: "FEATURE_FLAG",
  env_name: "FEATURE_FLAG",
  value: "on",
  confirmable: true,
  proposed_note: "Proposed by the AI",
  unread_note: "The app never reads this",
};
const MANAGED_ROW = { ...CONFIG_BASE, key: "PORT", env_name: "PORT", value: "3000", managed: true };

function makeView() {
  return {
    title: "Settings for octo-org/octo-repo",
    subtitle: "Per-repository settings",
    back: "Back to repositories",
    posture: {
      heading: "Sign-in posture",
      tone: "warn",
      label: "Detected sign-in",
      text: "We found sign-in code.",
      warn: "Confirm before the next run",
      evidence_heading: "Evidence",
      evidence: ["src/auth.ts:1"],
      decision: "No decision yet",
      actions: [
        { posture: "public", label: "Mark public" },
        { posture: "signed_in", label: "Mark signed-in" },
      ],
      actions_hint: "Pick one",
      reason_placeholder: "Why?",
      detected_fingerprint: "fp-1",
      ack: null as { label: string; hint: string } | null,
    },
    access: {
      heading: "Who can sign in",
      description: "Sign-in mode, roles and test users",
      modes: [
        { value: "public", label: "Public", hint: "Anyone", takes_routes: false },
        { value: "mixed", label: "Mixed", hint: null, takes_routes: true },
      ],
      auth_mode: "mixed",
      anonymous_routes: ["/", "/about"],
      routes_placeholder: "/path per line",
      routes_hint: "One route per line",
      roles: {
        heading: "Roles",
        description: "The app's roles",
        rows: [
          { value: "admin", display_name: "Admin", description: "Runs things", locked: true },
          { value: "viewer", display_name: "", description: "Looks" },
        ] as { value: string; display_name: string; description: string; locked?: boolean }[],
        empty: "No roles yet",
        add: "+ Add role",
        description_max: 80,
        placeholders: { value: "role-id", display_name: "Display name", description: "Role description" },
      },
      users: {
        heading: "Test users",
        description: "Accounts the tests sign in as",
        rows: [
          {
            name: "Tester",
            email: "tester@example.test",
            roles: ["admin", "ghost"],
            problems: ["ghost is not a role"],
            stray_roles: ["ghost"],
          },
        ] as { name: string; email: string; roles: string[]; problems?: string[]; stray_roles?: string[] }[],
        empty: "No test users yet",
        add: "+ Add test user",
        placeholders: { name: "Name", email: "Email" },
      },
      personas: {
        heading: "Personas",
        description: "Who the scans act as",
        rows: [{ key: "p1", name: "Anonymous", email: "none", roles: "no roles", tag: "[anon]", badge: "built-in" }],
      },
    },
    test_config: {
      heading: "App configuration",
      description: "Values the app reads",
      notice: null as string | null,
      rows: [PLAIN_ROW, SECRET_ROW, PROPOSED_ROW, MANAGED_ROW] as Record<string, unknown>[],
      new_row: { ...CONFIG_BASE, key_editable: true },
      empty: "No configuration yet",
      add: "+ Add value",
      key_placeholder: "KEY",
      // Built from pairs: the "not set" key is not an identifier.
      secret_states: Object.fromEntries([
        ["set", "Stored"],
        ["not set", "Missing"],
        ["managed", "Managed"],
      ]),
      secret_label: "Secret",
      secret_always: "Always secret",
      required_label: "Required",
      secret_set: "Set secret",
      secret_clear: "Clear secret",
      confirm: "Confirm value",
    },
    zap_filters: {
      heading: "Security alert filters",
      description: "Alerts the scan ignores",
      notice: null as string | null,
      columns: { rule_id: "Rule", path: "Path", reason: "Reason", added: "Added" },
      rows: [{ rule_id: "10001", path: "/health", reason: "Noise", added: "octo-user, today", remove_label: "Remove filter 10001" }],
      empty: "No filters yet",
      placeholders: { rule_id: "10020", path: "/path", reason: "why" },
      input_labels: { rule_id: "Rule id", path: "Filter path", reason: "Filter reason" },
      reason_max: 200,
      add: { label: "Add filter", enabled: true },
      remove: { label: "Remove filter", enabled: true },
      hint: "Admins only",
    },
    scan_policy: {
      heading: "Scan policy",
      description: "Scopes the scans skip",
      notice: null as string | null,
      columns: { tool: "Tool", rule_id: "Rule id", paths: "Paths", reason: "Why" },
      rows: [{ tool: "semgrep", rule_id: "r1", paths: "tests/**", reason: "fixtures" }],
      empty: "No scopes yet",
      document: '{"scopes": []}',
      editor_label: "Policy JSON",
      editor_hint: "Edit and save",
      save: { label: "Save policy", enabled: true },
      hint: "Owner approval needed",
    },
    last_change: "Last changed by octo-user" as string | null,
    remove: "Remove",
  };
}

type View = ReturnType<typeof makeView>;

const DESIGN_MD = {
  repo_design_md: "# Repo design",
  source: "repo",
  preview: { status: "ok", errors: [], warnings: [], colors: [{ name: "primary", value: "var(--fog)" }], fonts: [], assets: [] },
};

/** Default routes: the view (re-read after most saves) and the DESIGN.md override. */
function routes(view: View | (() => View), extra: [string, Handler][] = []) {
  return stubFetch([
    ["GET /api/repos/settings-view", () => json(typeof view === "function" ? view() : view)],
    ["GET /api/repos/design-md", () => json(DESIGN_MD)],
    ...extra,
  ]);
}

async function renderPage() {
  render(<RepoSettingsPage />);
  await screen.findByRole("heading", { name: "Settings for octo-org/octo-repo" });
}

const section = (heading: string) => {
  const el = screen.getByRole("heading", { name: heading }).closest("section");
  if (!el) throw new Error(`no section for ${heading}`);
  return within(el);
};

beforeEach(() => {
  vi.spyOn(window, "prompt");
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("RepoSettingsPage loading", () => {
  it("shows Loading until the view arrives, then the agent's error sentence if it fails", async () => {
    routes(makeView(), [ ["GET /api/repos/settings-view", () => json({ detail: "You cannot see this repository" }, 403)] ]);
    render(<RepoSettingsPage />);
    expect(screen.getByText("Loading…")).toBeTruthy();
    expect(await screen.findByText("You cannot see this repository")).toBeTruthy();
  });

  it("never paints a pydantic detail list raw: falls back to the status", async () => {
    routes(makeView(), [ ["GET /api/repos/settings-view", () => json({ detail: [{ msg: "field required" }] }, 422)] ]);
    render(<RepoSettingsPage />);
    expect(await screen.findByText("request failed (422)")).toBeTruthy();
  });

  it("asks for the view and the DESIGN.md override of the repo in the URL", async () => {
    const fn = routes(makeView());
    await renderPage();
    const urls = fn.mock.calls.map(([input]) => String(input));
    expect(urls).toContain("/api/repos/settings-view?owner=octo-org&repo=octo-repo");
    expect(urls).toContain("/api/repos/design-md?owner=octo-org&repo=octo-repo");
  });
});

describe("RepoSettingsPage view", () => {
  it("paints every section from the view model", async () => {
    routes(makeView());
    await renderPage();

    expect(screen.getByText("Back to repositories").getAttribute("href")).toBe("/select");
    expect(screen.getByText("Last changed by octo-user")).toBeTruthy();

    // Posture banner: heading, warning, evidence, decision and its two decision buttons.
    const posture = section("Sign-in posture: Detected sign-in");
    expect(posture.getByText("Confirm before the next run")).toBeTruthy();
    expect(posture.getByText("src/auth.ts:1")).toBeTruthy();
    expect(posture.getByText("No decision yet")).toBeTruthy();
    expect(posture.getByRole("button", { name: "Mark public" })).toBeTruthy();

    // Access: the selected mode takes routes, so its textarea shows the stored list.
    const access = section("Who can sign in");
    expect(access.getByRole<HTMLInputElement>("radio", { name: /Mixed/ }).checked).toBe(true);
    expect(access.getByPlaceholderText<HTMLTextAreaElement>("/path per line").value).toBe("/\n/about");
    const roleIds = access.getAllByPlaceholderText<HTMLInputElement>("role-id");
    expect(roleIds.map((i) => i.disabled)).toEqual([true, false]); // a locked role keeps its id
    // Catalog checkboxes fall back to the role id when it has no display name.
    expect(access.getByLabelText<HTMLInputElement>("Admin").checked).toBe(true);
    expect(access.getByLabelText<HTMLInputElement>("viewer").checked).toBe(false);
    expect(access.getByRole("button", { name: "ghost ✕" })).toBeTruthy();
    expect(access.getByText("ghost is not a role")).toBeTruthy();
    expect(access.getByText("[anon]")).toBeTruthy();
    expect(access.getByText("built-in")).toBeTruthy();

    // App configuration: details line, notes, proposed/unread notes, the managed row read-only.
    const config = section("App configuration");
    expect(config.getByText("From the AI · edited by octo-user · Where the API lives")).toBeTruthy();
    expect(config.getByText("Read at boot")).toBeTruthy();
    expect(config.getByText("Needed before the app starts")).toBeTruthy();
    expect(config.getByText("Proposed by the AI")).toBeTruthy();
    expect(config.getByText("The app never reads this")).toBeTruthy();
    expect(config.getByText("Missing")).toBeTruthy();
    expect(config.getByDisplayValue<HTMLInputElement>("3000").disabled).toBe(true);
    expect(config.getAllByLabelText("Secret")).toHaveLength(3); // the managed row has no flags
    expect(config.queryByRole("button", { name: "Clear secret" })).toBeNull();

    const zap = section("Security alert filters");
    expect(zap.getByText("/health")).toBeTruthy();
    expect(zap.getByText("octo-user, today")).toBeTruthy();

    const policy = section("Scan policy");
    expect(policy.getByText("tests/**")).toBeTruthy();
    expect(policy.getByDisplayValue('{"scopes": []}')).toBeTruthy();

    const design = section("Design system (DESIGN.md)");
    expect(design.getByDisplayValue("# Repo design")).toBeTruthy();
    expect(design.getByRole("heading", { name: "Colors" })).toBeTruthy();
  });

  it("shows each section's empty line, and a notice instead when the stored list can't be read", async () => {
    const view = makeView();
    view.last_change = null;
    view.access.roles.rows = [];
    view.access.users.rows = [];
    view.test_config.rows = [];
    view.zap_filters.rows = [];
    view.scan_policy.rows = [];
    view.test_config.notice = "The stored configuration could not be read";
    routes(view, [ ["GET /api/repos/design-md", () => json({ repo_design_md: null, source: "org_default", preview: null })] ]);
    await renderPage();

    expect(screen.queryByText("Last changed by octo-user")).toBeNull();
    expect(screen.getByText("No roles yet")).toBeTruthy();
    expect(screen.getByText("No test users yet")).toBeTruthy();
    expect(screen.getByText("The stored configuration could not be read")).toBeTruthy();
    expect(screen.queryByText("No configuration yet")).toBeNull();
    expect(screen.getByText("No filters yet")).toBeTruthy();
    expect(screen.getByText("No scopes yet")).toBeTruthy();
    expect(screen.getByText("Currently using the organization default.")).toBeTruthy();
  });

  it("says the repo uses its own design system when neither an override nor a default exists", async () => {
    routes(makeView(), [ ["GET /api/repos/design-md", () => json({}, 500)] ]);
    await renderPage();
    expect(screen.getByText(/No override and no organization default set/)).toBeTruthy();
  });
});

describe("RepoSettingsPage access section", () => {
  it("sends the mode, routes, roles and test users together and paints the answer", async () => {
    const fn = routes(makeView(), [ ["PUT /api/repos/access-settings", () => json(makeView())] ]);
    await renderPage();
    const access = section("Who can sign in");

    fireEvent.click(access.getByRole("button", { name: "+ Add role" }));
    const ids = access.getAllByPlaceholderText("role-id");
    fireEvent.change(ids[2], { target: { value: "editor" } });
    fireEvent.change(access.getAllByPlaceholderText("Display name")[2], { target: { value: "Editor" } });
    fireEvent.change(access.getAllByPlaceholderText("Role description")[2], { target: { value: "Edits" } });
    fireEvent.click(access.getAllByTitle("Remove")[1]); // drop "viewer"

    fireEvent.click(access.getByLabelText("Editor"));
    fireEvent.click(access.getByRole("button", { name: "ghost ✕" }));
    fireEvent.change(access.getByDisplayValue("Tester"), { target: { value: "Tester Two" } });
    fireEvent.change(access.getByDisplayValue("tester@example.test"), { target: { value: "two@example.test" } });
    fireEvent.click(access.getByRole("button", { name: "+ Add test user" }));

    fireEvent.click(access.getByRole("radio", { name: /Public/ }));
    expect(access.queryByPlaceholderText("/path per line")).toBeNull();

    fireEvent.click(access.getByRole("button", { name: "Save" }));
    expect(await access.findByRole("status")).toBeTruthy();

    expect(bodies(fn, "PUT /api/repos/access-settings")).toEqual([
      {
        owner: "octo-org",
        repo: "octo-repo",
        authMode: "public",
        anonymousRoutes: ["/", "/about"],
        roles: [
          { value: "admin", display_name: "Admin", description: "Runs things", locked: true },
          { value: "editor", display_name: "Editor", description: "Edits" },
        ],
        testUsers: [
          {
            name: "Tester Two",
            email: "two@example.test",
            roles: ["admin", "editor"],
            problems: ["ghost is not a role"],
            stray_roles: ["ghost"],
          },
          { name: "", email: "", roles: [] },
        ],
      },
    ]);
    // The answer replaces the edited copies.
    expect(access.getByRole<HTMLInputElement>("radio", { name: /Mixed/ }).checked).toBe(true);
  });

  it("edits the route list of a mode that takes routes", async () => {
    const fn = routes(makeView(), [ ["PUT /api/repos/access-settings", () => json(makeView())] ]);
    await renderPage();
    const access = section("Who can sign in");
    fireEvent.change(access.getByPlaceholderText("/path per line"), { target: { value: "/\n/pricing" } });
    fireEvent.click(access.getByRole("button", { name: "Save" }));
    await access.findByRole("status");
    expect(bodies(fn, "PUT /api/repos/access-settings")[0].anonymousRoutes).toEqual(["/", "/pricing"]);
  });

  it("shows the agent's refusal and keeps the edits", async () => {
    routes(makeView(), [ ["PUT /api/repos/access-settings", () => json({ detail: "A test user needs a role" }, 422)] ]);
    await renderPage();
    const access = section("Who can sign in");
    fireEvent.click(access.getByRole("button", { name: "+ Add test user" }));
    fireEvent.click(access.getByRole("button", { name: "Save" }));
    expect((await access.findByRole("alert")).textContent).toBe("A test user needs a role");
    expect(access.getAllByPlaceholderText("Name")).toHaveLength(2);
  });
});

describe("RepoSettingsPage posture", () => {
  it("sends the decision with its reason and the detection it answers, then re-reads the banner", async () => {
    let decided = false;
    const after = makeView();
    after.posture.label = "Signed in";
    after.posture.actions = [];
    const fn = routes(() => (decided ? after : makeView()), [
      ["PUT /api/repos/posture-decision", () => {
        decided = true;
        return json({ ok: true });
      }],
    ]);
    await renderPage();
    const posture = section("Sign-in posture: Detected sign-in");
    fireEvent.change(posture.getByPlaceholderText("Why?"), { target: { value: "Only staff use it" } });
    fireEvent.click(posture.getByRole("button", { name: "Mark signed-in" }));

    expect(await screen.findByRole("heading", { name: "Sign-in posture: Signed in" })).toBeTruthy();
    expect(bodies(fn, "PUT /api/repos/posture-decision")).toEqual([
      { owner: "octo-org", repo: "octo-repo", posture: "signed_in", reason: "Only staff use it", detectedFingerprint: "fp-1" },
    ]);
  });

  it("reports a stale detection (409) in the banner", async () => {
    routes(makeView(), [ ["PUT /api/repos/posture-decision", () => json({ detail: "The detection changed; reload" }, 409)] ]);
    await renderPage();
    const posture = section("Sign-in posture: Detected sign-in");
    fireEvent.click(posture.getByRole("button", { name: "Mark public" }));
    expect((await posture.findByRole("alert")).textContent).toBe("The detection changed; reload");
  });

  it("acknowledges a detection when the view offers only that", async () => {
    const view = makeView();
    view.posture.actions = [];
    view.posture.ack = { label: "Acknowledge", hint: "Nothing else to decide" };
    const fn = routes(view, [ ["PUT /api/repos/posture-ack", () => json({})] ]);
    await renderPage();
    const posture = section("Sign-in posture: Detected sign-in");
    expect(posture.queryByPlaceholderText("Why?")).toBeNull();
    fireEvent.click(posture.getByRole("button", { name: "Acknowledge" }));
    expect(await posture.findByRole("status")).toBeTruthy();
    expect(bodies(fn, "PUT /api/repos/posture-ack")).toEqual([{ owner: "octo-org", repo: "octo-repo" }]);
  });

  it("shows a failed acknowledgement", async () => {
    const view = makeView();
    view.posture.actions = [];
    view.posture.ack = { label: "Acknowledge", hint: "Nothing else to decide" };
    routes(view, [ ["PUT /api/repos/posture-ack", () => new Response("not json", { status: 502 })] ]);
    await renderPage();
    const posture = section("Sign-in posture: Detected sign-in");
    fireEvent.click(posture.getByRole("button", { name: "Acknowledge" }));
    expect((await posture.findByRole("alert")).textContent).toBe("request failed (502)");
  });
});

describe("RepoSettingsPage app configuration", () => {
  it("saves edited and new rows, dropping rows with no key", async () => {
    const fn = routes(makeView(), [ ["PUT /api/repos/test-config", () => json({})] ]);
    await renderPage();
    const config = section("App configuration");

    fireEvent.change(config.getByDisplayValue("https://api.local"), { target: { value: "https://api.changed" } });
    fireEvent.click(config.getAllByLabelText("Required")[0]);
    fireEvent.click(config.getByRole("button", { name: "+ Add value" }));
    fireEvent.click(config.getByRole("button", { name: "+ Add value" }));
    fireEvent.click(config.getByRole("button", { name: "+ Add value" }));
    const keys = config.getAllByPlaceholderText<HTMLInputElement>("KEY").filter((i) => !i.disabled);
    expect(keys).toHaveLength(3);
    fireEvent.change(keys[0], { target: { value: "NEW_KEY" } });
    fireEvent.change(keys[2], { target: { value: "DROPPED" } });
    fireEvent.click(config.getAllByLabelText("Secret")[3]); // the new row becomes a secret
    // An unsaved row just goes, no confirmation asked.
    fireEvent.click(config.getAllByTitle("Remove")[3]);
    expect(window.prompt).not.toHaveBeenCalled();
    // A typed but unset secret is held apart from the rows.
    fireEvent.change(config.getByPlaceholderText("new secret value"), { target: { value: "draft-value" } });

    fireEvent.click(config.getByRole("button", { name: "Save" }));
    expect(await config.findByRole("status")).toBeTruthy();

    const [body] = bodies(fn, "PUT /api/repos/test-config");
    const entries = body.entries as Record<string, unknown>[];
    expect(entries.map((e) => e.key)).toEqual(["API_BASE", "API_SECRET", "FEATURE_FLAG", "PORT", "NEW_KEY"]);
    expect(entries[0]).toMatchObject({ value: "https://api.changed", required_at_startup: true });
    expect(entries[4]).toMatchObject({ secret: true, value: "" });
    expect(entries[1].value).toBe("");
    expect(JSON.stringify(body)).not.toContain("draft-value");
  });

  it("shows the agent's refusal of the list", async () => {
    routes(makeView(), [ ["PUT /api/repos/test-config", () => json({ detail: "Duplicate key API_BASE" }, 422)] ]);
    await renderPage();
    const config = section("App configuration");
    fireEvent.click(config.getByRole("button", { name: "Save" }));
    expect((await config.findByRole("alert")).textContent).toBe("Duplicate key API_BASE");
  });

  it("sets and clears a secret by env name, painting the state the server reports", async () => {
    let stored = false;
    const view = () => {
      const v = makeView();
      v.test_config.rows = [
        PLAIN_ROW,
        stored ? { ...SECRET_ROW, secret_state: "set", secret_state_tone: "ok", can_clear: true } : SECRET_ROW,
        PROPOSED_ROW,
        MANAGED_ROW,
      ];
      return v;
    };
    const fn = routes(view, [
      ["PUT /api/repos/test-config/secret", (init) => {
        stored = JSON.parse(String(init?.body)).value !== null;
        return json({ set: stored });
      }],
    ]);
    await renderPage();
    const config = section("App configuration");
    const setButton = config.getByRole<HTMLButtonElement>("button", { name: "Set secret" });
    expect(setButton.disabled).toBe(true); // nothing typed yet

    fireEvent.change(config.getByPlaceholderText("new secret value"), { target: { value: "typed-value" } });
    fireEvent.click(setButton);
    expect(await config.findByText("Stored")).toBeTruthy();
    expect(config.getByPlaceholderText<HTMLInputElement>("new secret value").value).toBe("");

    fireEvent.click(config.getByRole("button", { name: "Clear secret" }));
    expect(await config.findByText("Missing")).toBeTruthy();
    expect(bodies(fn, "PUT /api/repos/test-config/secret")).toEqual([
      { owner: "octo-org", repo: "octo-repo", envName: "API_SECRET", value: "typed-value" },
      { owner: "octo-org", repo: "octo-repo", envName: "API_SECRET", value: null },
    ]);
  });

  it("reports a failed secret write", async () => {
    routes(makeView(), [ ["PUT /api/repos/test-config/secret", () => json({ detail: "Vault unavailable" }, 503)] ]);
    await renderPage();
    const config = section("App configuration");
    fireEvent.change(config.getByPlaceholderText("new secret value"), { target: { value: "typed-value" } });
    fireEvent.click(config.getByRole("button", { name: "Set secret" }));
    expect((await config.findByRole("alert")).textContent).toBe("Vault unavailable");
  });

  it("confirms an AI-proposed value alone, keeping other rows' unsaved edits", async () => {
    let confirmed = false;
    const view = () => {
      const v = makeView();
      v.test_config.rows = [PLAIN_ROW, SECRET_ROW, confirmed ? { ...PROPOSED_ROW, confirmable: false, proposed_note: null } : PROPOSED_ROW, MANAGED_ROW];
      return v;
    };
    const fn = routes(view, [
      ["PUT /api/repos/test-config", () => {
        confirmed = true;
        return json({});
      }],
    ]);
    await renderPage();
    const config = section("App configuration");
    fireEvent.change(config.getByDisplayValue("https://api.local"), { target: { value: "https://api.unsaved" } });
    fireEvent.click(config.getByRole("button", { name: "Confirm value" }));

    await waitFor(() => expect(config.queryByRole("button", { name: "Confirm value" })).toBeNull());
    const [body] = bodies(fn, "PUT /api/repos/test-config");
    expect(body.entries).toEqual([{ ...PROPOSED_ROW, confirm_proposed: true }]);
    expect(config.getByDisplayValue("https://api.unsaved")).toBeTruthy();
  });

  it("reports a failed confirmation", async () => {
    routes(makeView(), [ ["PUT /api/repos/test-config", () => json({ detail: "Changed meanwhile" }, 409)] ]);
    await renderPage();
    const config = section("App configuration");
    fireEvent.click(config.getByRole("button", { name: "Confirm value" }));
    expect((await config.findByRole("alert")).textContent).toBe("Changed meanwhile");
  });

  it("deletes a saved row only with the typed confirmation the agent asks for", async () => {
    const fn = routes(makeView(), [ ["DELETE /api/repos/test-config/entry", () => json({})] ]);
    await renderPage();
    const config = section("App configuration");

    vi.mocked(window.prompt).mockReturnValueOnce(null); // cancelled: nothing sent
    fireEvent.click(config.getByTitle("Remove"));
    expect(window.prompt).toHaveBeenCalledWith("Type API_BASE to delete");
    expect(bodies(fn, "DELETE /api/repos/test-config/entry")).toEqual([]);

    vi.mocked(window.prompt).mockReturnValueOnce("API_BASE");
    fireEvent.click(config.getByTitle("Remove"));
    await waitFor(() => expect(config.queryByDisplayValue("API_BASE")).toBeNull());
    expect(bodies(fn, "DELETE /api/repos/test-config/entry")).toEqual([
      { owner: "octo-org", repo: "octo-repo", envName: "API_BASE", confirm: "API_BASE" },
    ]);
  });

  it("keeps the row when the agent refuses the delete", async () => {
    routes(makeView(), [ ["DELETE /api/repos/test-config/entry", () => json({ detail: "Confirmation does not match" }, 422)] ]);
    await renderPage();
    const config = section("App configuration");
    vi.mocked(window.prompt).mockReturnValueOnce("wrong");
    fireEvent.click(config.getByTitle("Remove"));
    expect((await config.findByRole("alert")).textContent).toBe("Confirmation does not match");
    expect(config.getByDisplayValue("API_BASE")).toBeTruthy();
  });
});

describe("RepoSettingsPage security alert filters", () => {
  it("adds a filter by sending the whole list, then clears the draft", async () => {
    const answered = makeView();
    answered.zap_filters.rows = [
      ...answered.zap_filters.rows,
      { rule_id: "10020", path: "/x", reason: "noisy", added: "octo-user, now", remove_label: "Remove filter 10020" },
    ];
    const fn = routes(makeView(), [ ["PUT /api/repos/zap-filters", () => json(answered)] ]);
    await renderPage();
    const zap = section("Security alert filters");
    fireEvent.change(zap.getByLabelText("Rule id"), { target: { value: "10020" } });
    fireEvent.change(zap.getByLabelText("Filter path"), { target: { value: "/x" } });
    fireEvent.change(zap.getByLabelText("Filter reason"), { target: { value: "noisy" } });
    fireEvent.click(zap.getByRole("button", { name: "Add filter" }));

    expect(await zap.findByText("octo-user, now")).toBeTruthy();
    expect(zap.getByLabelText<HTMLInputElement>("Rule id").value).toBe("");
    expect(bodies(fn, "PUT /api/repos/zap-filters")).toEqual([
      {
        owner: "octo-org",
        repo: "octo-repo",
        filters: [
          { rule_id: "10001", path: "/health", reason: "Noise" },
          { rule_id: "10020", path: "/x", reason: "noisy" },
        ],
      },
    ]);
  });

  it("removes a filter by sending the list without it", async () => {
    const answered = makeView();
    answered.zap_filters.rows = [];
    const fn = routes(makeView(), [ ["PUT /api/repos/zap-filters", () => json(answered)] ]);
    await renderPage();
    const zap = section("Security alert filters");
    fireEvent.change(zap.getByLabelText("Rule id"), { target: { value: "draft" } });
    fireEvent.click(zap.getByRole("button", { name: "Remove filter 10001" }));
    expect(await zap.findByText("No filters yet")).toBeTruthy();
    expect(bodies(fn, "PUT /api/repos/zap-filters")[0].filters).toEqual([]);
    expect(zap.getByLabelText<HTMLInputElement>("Rule id").value).toBe("draft"); // a removal keeps the draft
  });

  it("shows the agent's refusal", async () => {
    routes(makeView(), [ ["PUT /api/repos/zap-filters", () => json({ detail: "Only admins can change filters" }, 403)] ]);
    await renderPage();
    const zap = section("Security alert filters");
    fireEvent.click(zap.getByRole("button", { name: "Add filter" }));
    expect((await zap.findByRole("alert")).textContent).toBe("Only admins can change filters");
  });

  it("disables the controls the agent does not let this caller use", async () => {
    const view = makeView();
    view.zap_filters.add.enabled = false;
    view.zap_filters.remove.enabled = false;
    view.zap_filters.notice = "Filters could not be read";
    view.zap_filters.rows = [];
    routes(view);
    await renderPage();
    const zap = section("Security alert filters");
    expect(zap.getByText("Filters could not be read")).toBeTruthy();
    expect(zap.queryByText("No filters yet")).toBeNull();
    expect(zap.getByRole<HTMLButtonElement>("button", { name: "Add filter" }).disabled).toBe(true);
    expect(zap.getByLabelText<HTMLInputElement>("Filter path").disabled).toBe(true);
  });
});

describe("RepoSettingsPage scan policy", () => {
  it("refuses to send a draft that is not JSON", async () => {
    const fn = routes(makeView());
    await renderPage();
    const policy = section("Scan policy");
    fireEvent.change(policy.getByDisplayValue('{"scopes": []}'), { target: { value: "{not json" } });
    fireEvent.click(policy.getByRole("button", { name: "Save policy" }));
    expect((await policy.findByRole("alert")).textContent).toBe("The policy must be valid JSON.");
    expect(bodies(fn, "PUT /api/repos/scan-policy")).toEqual([]);
  });

  it("sends the parsed document and shows the stored one the agent answers", async () => {
    const answered = makeView();
    answered.scan_policy.document = '{"scopes": [{"tool": "trivy"}]}';
    const fn = routes(makeView(), [ ["PUT /api/repos/scan-policy", () => json(answered)] ]);
    await renderPage();
    const policy = section("Scan policy");
    fireEvent.change(policy.getByDisplayValue('{"scopes": []}'), { target: { value: '{"scopes":[{"tool":"trivy"}]}' } });
    fireEvent.click(policy.getByRole("button", { name: "Save policy" }));
    expect(await policy.findByRole("status")).toBeTruthy();
    expect(policy.getByDisplayValue('{"scopes": [{"tool": "trivy"}]}')).toBeTruthy();
    expect(bodies(fn, "PUT /api/repos/scan-policy")).toEqual([
      { owner: "octo-org", repo: "octo-repo", policy: { scopes: [{ tool: "trivy" }] } },
    ]);
  });

  it("shows the agent's validation message", async () => {
    routes(makeView(), [ ["PUT /api/repos/scan-policy", () => json({ detail: "scopes[0] needs a reason" }, 422)] ]);
    await renderPage();
    const policy = section("Scan policy");
    fireEvent.click(policy.getByRole("button", { name: "Save policy" }));
    expect((await policy.findByRole("alert")).textContent).toBe("scopes[0] needs a reason");
  });

  it("is read-only when the caller cannot save, with the read failure noted", async () => {
    const view = makeView();
    view.scan_policy.save.enabled = false;
    view.scan_policy.notice = "The policy could not be read";
    view.scan_policy.rows = [];
    routes(view);
    await renderPage();
    const policy = section("Scan policy");
    expect(policy.getByText("The policy could not be read")).toBeTruthy();
    expect(policy.getByRole<HTMLButtonElement>("button", { name: "Save policy" }).disabled).toBe(true);
    expect(policy.getByDisplayValue<HTMLTextAreaElement>('{"scopes": []}').disabled).toBe(true);
  });
});

describe("RepoSettingsPage DESIGN.md override", () => {
  it("clearing the override sends null and shows the fallback the server reports", async () => {
    const fn = routes(makeView(), [
      ["PUT /api/repos/design-md", () => json({ repo_design_md: null, source: "org_default", preview: null })],
    ]);
    await renderPage();
    const design = section("Design system (DESIGN.md)");
    fireEvent.change(design.getByDisplayValue("# Repo design"), { target: { value: "   " } });
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    expect(await design.findByRole("status")).toBeTruthy();
    expect(design.getByText("Currently using the organization default.")).toBeTruthy();
    expect(bodies(fn, "PUT /api/repos/design-md")).toEqual([{ owner: "octo-org", repo: "octo-repo", design_md: null }]);
  });

  it("shows lint errors from a 422 instead of the old preview", async () => {
    routes(makeView(), [
      ["PUT /api/repos/design-md", () => json({ detail: { errors: ["colors: missing"], warnings: ["no fonts"] } }, 422)],
    ]);
    await renderPage();
    const design = section("Design system (DESIGN.md)");
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    expect(await design.findByText("DESIGN.md has errors; fix them and save again.")).toBeTruthy();
    expect(design.getByText("colors: missing")).toBeTruthy();
    expect(design.getByText("no fonts")).toBeTruthy();
    expect(design.queryByRole("heading", { name: "Colors" })).toBeNull();
  });

  it("shows the server's own sentence for any other failure", async () => {
    routes(makeView(), [ ["PUT /api/repos/design-md", () => json({ detail: "Repository is archived" }, 409)] ]);
    await renderPage();
    const design = section("Design system (DESIGN.md)");
    fireEvent.change(design.getByDisplayValue("# Repo design"), { target: { value: "# New" } });
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    expect(await design.findByText("Repository is archived")).toBeTruthy();
  });

  it("names the status when the answer is not JSON, and frees the button", async () => {
    routes(makeView(), [ ["PUT /api/repos/design-md", () => new Response("<html>Bad gateway</html>", { status: 502 })] ]);
    await renderPage();
    const design = section("Design system (DESIGN.md)");
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    expect(await design.findByText("save failed (502)")).toBeTruthy();
    expect(design.getByRole("button", { name: "Save" })).toHaveProperty("disabled", false);
  });

  it("reports a request that never reached the server, and frees the button", async () => {
    routes(makeView(), [
      ["PUT /api/repos/design-md", () => {
        throw new TypeError("Failed to fetch");
      }],
    ]);
    await renderPage();
    const design = section("Design system (DESIGN.md)");
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    expect(await design.findByText("Failed to fetch")).toBeTruthy();
    expect(design.getByRole("button", { name: "Save" })).toHaveProperty("disabled", false);
  });
});
