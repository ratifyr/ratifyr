import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import AdvancedSettingsPage from "./page";

type Handler = (init?: RequestInit) => Response | Promise<Response>;

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status });
}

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

const base = {
  value_range: null as string | null,
  is_overridden: false,
  updated_by: null as string | null,
  updated_at: null as string | null,
};
const MAX_LAPS = {
  ...base,
  name: "MAX_LAPS",
  category: "verify_cycles",
  purpose: "How many laps a stage gets",
  effect: "More laps cost more",
  value_range: "1-10",
  parser: "int",
  env_var: "AIDW_MAX_LAPS",
  default_value: 3,
  current_value: 5,
  is_overridden: true,
  updated_by: "octo-admin",
  updated_at: "2026-11-02T10:00:00Z",
};
const ADMINS = {
  ...base,
  name: "ADMIN_LOGINS",
  category: "access",
  purpose: "Who administers the org",
  effect: "Grants admin pages",
  parser: "csv",
  env_var: "AIDW_ADMIN_LOGINS",
  default_value: [],
  current_value: ["octo-admin", "octo-owner"],
};
const STRICT = {
  ...base,
  name: "STRICT_MODE",
  category: "access",
  purpose: "Refuse unknown users",
  effect: "Blocks sign-in",
  parser: "bool",
  env_var: "AIDW_STRICT_MODE",
  default_value: false,
  current_value: false,
};
const RATIO = {
  ...base,
  name: "SAMPLE_RATIO",
  category: "zz_custom",
  purpose: "Share of runs sampled",
  effect: "Higher samples more",
  parser: "float",
  env_var: "AIDW_SAMPLE_RATIO",
  default_value: 0.5,
  current_value: 0.5,
};
const LABEL = {
  ...base,
  name: "RUN_LABEL",
  category: "aa_custom",
  purpose: "Text on each run",
  effect: "Cosmetic",
  parser: "str",
  env_var: "AIDW_RUN_LABEL",
  default_value: "ratified",
  current_value: null,
};
const SETTINGS = [RATIO, MAX_LAPS, STRICT, LABEL, ADMINS];

function routes(extra: [string, Handler][] = []) {
  return stubFetch([ ["GET /api/settings/runtime", () => json({ settings: SETTINGS })], ...extra ]);
}

/** The row (one setting's block) that names `name`. */
function row(name: string) {
  const code = screen.getByText(name, { selector: "code" });
  const el = code.parentElement?.parentElement?.parentElement;
  if (!el) throw new Error(`no row for ${name}`);
  return within(el);
}

async function renderPage() {
  render(<AdvancedSettingsPage />);
  await screen.findByPlaceholderText("Filter by name or description…");
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("AdvancedSettingsPage load", () => {
  it("shows Loading, then the settings grouped in the page's category order, unnamed categories last", async () => {
    routes();
    render(<AdvancedSettingsPage />);
    expect(screen.getByText("Loading…")).toBeTruthy();
    await screen.findByPlaceholderText("Filter by name or description…");

    const summaries = [...document.querySelectorAll("summary")].map((s) => s.textContent);
    expect(summaries).toEqual(["Sign-in and admins (2)", "Verify-cycle budgets (1)", "aa_custom (1)", "zz_custom (1)"]);
    // Within a category, by name.
    const accessNames = [...document.querySelectorAll("details")][0].querySelectorAll("code");
    expect([...accessNames].map((c) => c.textContent)).toEqual(["ADMIN_LOGINS", "STRICT_MODE"]);
  });

  it("shows each value as an editable text in the shape its parser takes", async () => {
    routes();
    await renderPage();
    expect(row("ADMIN_LOGINS").getByDisplayValue("octo-admin, octo-owner")).toBeTruthy();
    expect(row("ADMIN_LOGINS").getByPlaceholderText("comma-separated")).toBeTruthy();
    expect(row("ADMIN_LOGINS").getByText("default: (empty)")).toBeTruthy();
    expect(row("STRICT_MODE").getByRole<HTMLSelectElement>("combobox").value).toBe("false");
    expect(row("STRICT_MODE").getByText("default: false")).toBeTruthy();
    expect(row("MAX_LAPS").getByDisplayValue("5")).toBeTruthy();
    expect(row("MAX_LAPS").getByText("overridden")).toBeTruthy();
    expect(row("RUN_LABEL").getByRole<HTMLInputElement>("textbox").value).toBe("");
    expect(row("RUN_LABEL").queryByText("Reset to default")).toBeNull();
  });

  it("shows the agent's reason when the settings cannot be loaded", async () => {
    stubFetch([ ["GET /api/settings/runtime", () => json({ detail: "Admins only" }, 403)] ]);
    render(<AdvancedSettingsPage />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load settings");
    expect(alert.textContent).toContain("Admins only");
    expect(screen.queryByText("Loading…")).toBeNull();
  });

  it("falls back to the status when the failure has no JSON body", async () => {
    stubFetch([ ["GET /api/settings/runtime", () => new Response("down", { status: 503 })] ]);
    render(<AdvancedSettingsPage />);
    expect((await screen.findByRole("alert")).textContent).toContain("load failed (503)");
  });
});

describe("AdvancedSettingsPage help and filter", () => {
  it("toggles a setting's purpose, effect, range, env var and last change", async () => {
    routes();
    await renderPage();
    const toggle = screen.getByRole("button", { name: "About MAX_LAPS" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const laps = row("MAX_LAPS");
    expect(laps.getByText("How many laps a stage gets")).toBeTruthy();
    expect(laps.getByText("More laps cost more")).toBeTruthy();
    expect(laps.getByText("1-10")).toBeTruthy();
    expect(laps.getByText("AIDW_MAX_LAPS")).toBeTruthy();
    expect(laps.getByText(`· last changed by octo-admin on ${new Date("2026-11-02T10:00:00Z").toLocaleString()}`, { exact: false })).toBeTruthy();
    fireEvent.click(toggle);
    expect(laps.queryByText("How many laps a stage gets")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "About STRICT_MODE" }));
    expect(row("STRICT_MODE").queryByText("Valid range:")).toBeNull();
    expect(row("STRICT_MODE").queryByText(/last changed by/)).toBeNull();
  });

  it("filters by name or purpose, opening the matching groups, and says when nothing matches", async () => {
    routes();
    await renderPage();
    const filter = screen.getByPlaceholderText("Filter by name or description…");
    expect([...document.querySelectorAll("details")].every((d) => !d.open)).toBe(true);

    fireEvent.change(filter, { target: { value: "laps" } });
    expect([...document.querySelectorAll("summary")].map((s) => s.textContent)).toEqual(["Verify-cycle budgets (1)"]);
    expect(document.querySelector("details")?.open).toBe(true);

    fireEvent.change(filter, { target: { value: "UNKNOWN USERS" } });
    expect(screen.getByText("STRICT_MODE")).toBeTruthy();
    expect(screen.queryByText("ADMIN_LOGINS")).toBeNull();

    fireEvent.change(filter, { target: { value: "no-such-setting" } });
    expect(screen.getByText('No settings match "no-such-setting".')).toBeTruthy();
  });
});

describe("AdvancedSettingsPage save and reset", () => {
  it("enables Save only once the value changes, sends it as an int, and shows the stored answer", async () => {
    const fn = routes([
      ["PUT /api/settings/runtime/MAX_LAPS", () => json({ ...MAX_LAPS, current_value: 7 })],
    ]);
    await renderPage();
    const laps = row("MAX_LAPS");
    const save = laps.getByRole<HTMLButtonElement>("button", { name: "Save" });
    expect(save.disabled).toBe(true);
    fireEvent.change(laps.getByDisplayValue("5"), { target: { value: "7" } });
    expect(save.disabled).toBe(false);
    fireEvent.click(save);

    await vi.waitFor(() => expect(save.disabled).toBe(true));
    expect(laps.getByDisplayValue("7")).toBeTruthy();
    const put = fn.mock.calls.find(([u]) => String(u) === "/api/settings/runtime/MAX_LAPS");
    expect(put?.[1]).toMatchObject({ method: "PUT", body: JSON.stringify({ value: 7 }) });
  });

  it("sends a comma list as an array without blanks", async () => {
    const fn = routes([
      ["PUT /api/settings/runtime/ADMIN_LOGINS", () => json({ ...ADMINS, current_value: ["a", "b"] })],
    ]);
    await renderPage();
    const admins = row("ADMIN_LOGINS");
    fireEvent.change(admins.getByDisplayValue("octo-admin, octo-owner"), { target: { value: " a, ,b ," } });
    fireEvent.click(admins.getByRole("button", { name: "Save" }));
    expect(await admins.findByDisplayValue("a, b")).toBeTruthy();
    const put = fn.mock.calls.find(([u]) => String(u) === "/api/settings/runtime/ADMIN_LOGINS");
    expect(JSON.parse(String(put?.[1]?.body))).toEqual({ value: ["a", "b"] });
  });

  it("sends a boolean from the select, a float and a string as typed", async () => {
    const fn = routes([
      ["PUT /api/settings/runtime/STRICT_MODE", () => json({ ...STRICT, current_value: true })],
      ["PUT /api/settings/runtime/SAMPLE_RATIO", () => json({ ...RATIO, current_value: 0.25 })],
      ["PUT /api/settings/runtime/RUN_LABEL", () => json({ ...LABEL, current_value: "nightly" })],
    ]);
    await renderPage();
    fireEvent.change(row("STRICT_MODE").getByRole("combobox"), { target: { value: "true" } });
    fireEvent.click(row("STRICT_MODE").getByRole("button", { name: "Save" }));
    fireEvent.change(row("SAMPLE_RATIO").getByDisplayValue("0.5"), { target: { value: "0.25" } });
    fireEvent.click(row("SAMPLE_RATIO").getByRole("button", { name: "Save" }));
    fireEvent.change(row("RUN_LABEL").getByRole("textbox"), { target: { value: "nightly" } });
    fireEvent.click(row("RUN_LABEL").getByRole("button", { name: "Save" }));

    expect(await row("RUN_LABEL").findByDisplayValue("nightly")).toBeTruthy();
    const sent = (name: string) =>
      JSON.parse(String(fn.mock.calls.find(([u]) => String(u) === `/api/settings/runtime/${name}`)?.[1]?.body));
    expect(sent("STRICT_MODE")).toEqual({ value: true });
    expect(sent("SAMPLE_RATIO")).toEqual({ value: 0.25 });
    expect(sent("RUN_LABEL")).toEqual({ value: "nightly" });
  });

  it("shows the agent's refusal on the field, cleared by the next edit", async () => {
    routes([ ["PUT /api/settings/runtime/MAX_LAPS", () => json({ detail: "must be between 1 and 10" }, 422)] ]);
    await renderPage();
    const laps = row("MAX_LAPS");
    fireEvent.change(laps.getByDisplayValue("5"), { target: { value: "99" } });
    fireEvent.click(laps.getByRole("button", { name: "Save" }));
    expect(await laps.findByText("must be between 1 and 10")).toBeTruthy();
    fireEvent.change(laps.getByDisplayValue("99"), { target: { value: "9" } });
    expect(laps.queryByText("must be between 1 and 10")).toBeNull();
  });

  it("falls back to '<verb> failed (<status>)' without a detail", async () => {
    routes([
      ["PUT /api/settings/runtime/MAX_LAPS", () => new Response("", { status: 500 })],
      ["DELETE /api/settings/runtime/MAX_LAPS", () => json({}, 502)],
    ]);
    await renderPage();
    const laps = row("MAX_LAPS");
    fireEvent.change(laps.getByDisplayValue("5"), { target: { value: "6" } });
    fireEvent.click(laps.getByRole("button", { name: "Save" }));
    expect(await laps.findByText("save failed (500)")).toBeTruthy();
    fireEvent.click(laps.getByRole("button", { name: "Reset to default" }));
    expect(await laps.findByText("reset failed (502)")).toBeTruthy();
  });

  it("resets an overridden setting with DELETE and shows the default back", async () => {
    const fn = routes([
      ["DELETE /api/settings/runtime/MAX_LAPS", () => json({ ...MAX_LAPS, current_value: 3, is_overridden: false })],
    ]);
    await renderPage();
    const laps = row("MAX_LAPS");
    fireEvent.click(laps.getByRole("button", { name: "Reset to default" }));
    expect(await laps.findByDisplayValue("3")).toBeTruthy();
    expect(laps.queryByText("overridden")).toBeNull();
    expect(laps.queryByRole("button", { name: "Reset to default" })).toBeNull();
    expect(fn.mock.calls.some(([u, init]) => String(u) === "/api/settings/runtime/MAX_LAPS" && init?.method === "DELETE")).toBe(true);
  });
});
