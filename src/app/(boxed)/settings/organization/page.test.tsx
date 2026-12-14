import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import OrganizationSettingsPage from "./page";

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

function bodies(fn: ReturnType<typeof stubFetch>, key: string): unknown[] {
  return fn.mock.calls
    .filter(([input, init]) => `${init?.method ?? "GET"} ${String(input).split("?")[0]}` === key)
    .map(([, init]) => JSON.parse(String(init?.body)));
}

const UPDATED_AT = "2026-11-02T10:00:00Z";
const SETTINGS = {
  provider: "copilot",
  credential_configured: true,
  updated_at: UPDATED_AT,
  updated_by: "octo-admin",
  support_repo: "octo-org/support",
  design_md: "# Org design",
  preview: null,
  gitleaks_extra_stopwords: "e2e-smoke",
  gitleaks_extra_allow_paths: "**/e2e/**",
  license: {
    title: "License and seats",
    rows: [{ label: "Seats", value: "3 of 10 seats used this month", tone: "neutral" }],
    notice: null,
    export: { label: "Download seat history", formats: [] },
  },
};

function routes(settings: unknown = SETTINGS, extra: [string, Handler][] = []) {
  return stubFetch([ ["GET /api/settings/organization", () => json(settings)], ...extra ]);
}

const section = (heading: string) => {
  const el = screen.getByRole("heading", { name: heading }).closest("section");
  if (!el) throw new Error(`no section for ${heading}`);
  return within(el);
};

async function loaded() {
  render(<OrganizationSettingsPage />);
  // Every control is disabled until the first load settles.
  const provider = await screen.findByRole<HTMLInputElement>("radio", { name: "GitHub Copilot" });
  await waitFor(() => expect(provider.disabled).toBe(false));
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("OrganizationSettingsPage load", () => {
  it("shows the saved settings, the credential masked, and who changed them", async () => {
    routes();
    await loaded();
    expect(screen.getByText("License and seats")).toBeTruthy();
    expect(screen.getByText("3 of 10 seats used this month")).toBeTruthy();
    expect(screen.getByRole<HTMLInputElement>("radio", { name: "GitHub Copilot" }).checked).toBe(true);
    expect(screen.getByText("GitHub Copilot credential")).toBeTruthy();
    expect(screen.getByText("•••••••••••••••• configured")).toBeTruthy();
    expect(screen.getByText(`Last changed by octo-admin on ${new Date(UPDATED_AT).toLocaleString()}`)).toBeTruthy();
    expect(screen.getByDisplayValue("octo-org/support")).toBeTruthy();
    expect(screen.getByDisplayValue("# Org design")).toBeTruthy();
    expect(screen.getByDisplayValue("e2e-smoke")).toBeTruthy();
    expect(screen.getByDisplayValue("**/e2e/**")).toBeTruthy();
    expect(screen.getByText(/Advanced settings/).getAttribute("href")).toBe("/settings/organization/advanced");
  });

  it("asks for a credential when none is saved, worded for the chosen provider", async () => {
    routes({ ...SETTINGS, credential_configured: false, updated_at: null, license: null, support_repo: null });
    await loaded();
    expect(screen.queryByText("License and seats")).toBeNull();
    expect(screen.queryByText(/Last changed by/)).toBeNull();
    expect(screen.getByPlaceholderText("GitHub Copilot API key or token")).toBeTruthy();

    fireEvent.click(screen.getByRole("radio", { name: "Claude Code" }));
    expect(screen.getByText("API key credential")).toBeTruthy();
    expect(screen.getByPlaceholderText("Claude Code API key or token")).toBeTruthy();
  });

  it("still enables the page with defaults when the settings cannot be read", async () => {
    stubFetch([ ["GET /api/settings/organization", () => json({ detail: "forbidden" }, 403)] ]);
    await loaded();
    expect(screen.getByRole<HTMLInputElement>("radio", { name: "GitHub Copilot" }).checked).toBe(true);
    expect(screen.getByPlaceholderText("GitHub Copilot API key or token")).toBeTruthy();
    expect(screen.getByPlaceholderText<HTMLInputElement>("my-org/ratifyr-support").value).toBe("");
  });

  it("names who changed the settings as unknown when the server does not say", async () => {
    routes({ ...SETTINGS, updated_by: null });
    await loaded();
    expect(screen.getByText(/^Last changed by unknown on /)).toBeTruthy();
  });
});

describe("OrganizationSettingsPage provider and credential", () => {
  it("sends the provider with the new credential and masks it once saved", async () => {
    const fn = routes(SETTINGS, [
      ["PUT /api/settings/organization", () =>
        json({ ...SETTINGS, provider: "claude", credential_configured: true, updated_by: "octo-owner" })],
    ]);
    await loaded();
    const provider = section("Coding agent provider");
    fireEvent.click(provider.getByRole("radio", { name: "Claude Code" }));
    fireEvent.click(provider.getByRole("button", { name: "Change" }));
    // The caption names the field (and only the field), so a screen reader announces it.
    fireEvent.change(provider.getByLabelText("API key credential"), { target: { value: "  placeholder-value  " } });
    fireEvent.click(provider.getByRole("button", { name: "Save" }));

    expect(await provider.findByRole("status")).toBeTruthy();
    expect(provider.getByText("•••••••••••••••• configured")).toBeTruthy();
    expect(provider.getByText(/Last changed by octo-owner/)).toBeTruthy();
    expect(bodies(fn, "PUT /api/settings/organization")).toEqual([{ provider: "claude", credential: "placeholder-value" }]);
  });

  it("sends a null credential when switching provider without typing one, and reveals the field on a 422", async () => {
    const fn = routes(SETTINGS, [
      ["PUT /api/settings/organization", () => json({ detail: "Switching provider needs a new credential" }, 422)],
    ]);
    await loaded();
    const provider = section("Coding agent provider");
    fireEvent.click(provider.getByRole("radio", { name: "Claude Code" }));
    fireEvent.click(provider.getByRole("button", { name: "Save" }));

    const alert = await provider.findByRole("alert");
    expect(alert.textContent).toContain("Could not save organization settings");
    expect(alert.textContent).toContain("Switching provider needs a new credential");
    expect(provider.getByPlaceholderText("New credential")).toBeTruthy();
    expect(bodies(fn, "PUT /api/settings/organization")).toEqual([{ provider: "claude", credential: null }]);
  });

  it("keeps the masked display on other failures and falls back to the status", async () => {
    routes(SETTINGS, [ ["PUT /api/settings/organization", () => new Response("upstream down", { status: 502 })] ]);
    await loaded();
    const provider = section("Coding agent provider");
    fireEvent.click(provider.getByRole("button", { name: "Save" }));
    expect((await provider.findByRole("alert")).textContent).toContain("save failed (502)");
    expect(provider.getByText("•••••••••••••••• configured")).toBeTruthy();
  });

  it("keeps the input open when the save leaves no credential configured", async () => {
    routes(SETTINGS, [ ["PUT /api/settings/organization", () => json({ provider: "copilot" })] ]);
    await loaded();
    const provider = section("Coding agent provider");
    fireEvent.click(provider.getByRole("button", { name: "Save" }));
    await provider.findByRole("status");
    expect(provider.getByPlaceholderText("GitHub Copilot API key or token")).toBeTruthy();
    expect(provider.queryByText(/Last changed by/)).toBeNull();
  });
});

describe("OrganizationSettingsPage support repo", () => {
  it("saves the trimmed repo and shows what the server stored", async () => {
    const fn = routes(SETTINGS, [
      ["PUT /api/settings/organization/support-repo", () => json({ support_repo: "octo-org/help" })],
    ]);
    await loaded();
    const support = section("Support repo");
    fireEvent.change(support.getByDisplayValue("octo-org/support"), { target: { value: " octo-org/help " } });
    fireEvent.click(support.getByRole("button", { name: "Save" }));
    expect(await support.findByRole("status")).toBeTruthy();
    expect(support.getByDisplayValue("octo-org/help")).toBeTruthy();
    expect(bodies(fn, "PUT /api/settings/organization/support-repo")).toEqual([{ support_repo: "octo-org/help" }]);
  });

  it("clears the repo with null and shows a refusal", async () => {
    const fn = routes(SETTINGS, [
      ["PUT /api/settings/organization/support-repo", () => json({ detail: "Not an owner/repo" }, 422)],
    ]);
    await loaded();
    const support = section("Support repo");
    fireEvent.change(support.getByDisplayValue("octo-org/support"), { target: { value: "   " } });
    fireEvent.click(support.getByRole("button", { name: "Save" }));
    const alert = await support.findByRole("alert");
    expect(alert.textContent).toContain("Could not save support repo");
    expect(alert.textContent).toContain("Not an owner/repo");
    expect(bodies(fn, "PUT /api/settings/organization/support-repo")).toEqual([{ support_repo: null }]);
  });

  it("empties the field when the server stores no repo, and shows a bare status on failure", async () => {
    let call = 0;
    routes(SETTINGS, [
      ["PUT /api/settings/organization/support-repo", () => (++call === 1 ? json({}) : json({}, 500))],
    ]);
    await loaded();
    const support = section("Support repo");
    fireEvent.click(support.getByRole("button", { name: "Save" }));
    await support.findByRole("status");
    expect(support.getByPlaceholderText<HTMLInputElement>("my-org/ratifyr-support").value).toBe("");
    fireEvent.click(support.getByRole("button", { name: "Save" }));
    expect((await support.findByRole("alert")).textContent).toContain("save failed (500)");
  });
});

describe("OrganizationSettingsPage default DESIGN.md", () => {
  it("saves the default and paints the server's preview", async () => {
    const preview = { status: "ok", errors: [], warnings: ["no fonts declared"], colors: [], fonts: [], assets: [] };
    const fn = routes(SETTINGS, [
      ["PUT /api/settings/organization/design-md", () => json({ design_md: "# New design", preview })],
    ]);
    await loaded();
    const design = section("Default design system (DESIGN.md)");
    fireEvent.change(design.getByDisplayValue("# Org design"), { target: { value: "# New design\n" } });
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    expect(await design.findByRole("status")).toBeTruthy();
    expect(design.getByText("no fonts declared")).toBeTruthy();
    expect(bodies(fn, "PUT /api/settings/organization/design-md")).toEqual([{ design_md: "# New design" }]);
  });

  it("clears the default with null", async () => {
    const fn = routes(SETTINGS, [ ["PUT /api/settings/organization/design-md", () => json({ design_md: null })] ]);
    await loaded();
    const design = section("Default design system (DESIGN.md)");
    fireEvent.change(design.getByDisplayValue("# Org design"), { target: { value: "" } });
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    await design.findByRole("status");
    expect(bodies(fn, "PUT /api/settings/organization/design-md")).toEqual([{ design_md: null }]);
  });

  it("lists lint errors from a 422", async () => {
    routes(SETTINGS, [
      ["PUT /api/settings/organization/design-md", () => json({ detail: { errors: ["colors: missing"] } }, 422)],
    ]);
    await loaded();
    const design = section("Default design system (DESIGN.md)");
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    const alert = await design.findByRole("alert");
    expect(alert.textContent).toContain("Could not save default design system");
    expect(alert.textContent).toContain("DESIGN.md has errors; fix them and save again.");
    expect(design.getByText("colors: missing")).toBeTruthy();
  });

  it("shows the server's own sentence for any other failure", async () => {
    routes(SETTINGS, [ ["PUT /api/settings/organization/design-md", () => json({ detail: "Vault unavailable" }, 503)] ]);
    await loaded();
    const design = section("Default design system (DESIGN.md)");
    fireEvent.click(design.getByRole("button", { name: "Save" }));
    expect((await design.findByRole("alert")).textContent).toContain("Vault unavailable");
  });
});

describe("OrganizationSettingsPage gitleaks allowlist", () => {
  it("saves both lists, trimmed, blank ones as null", async () => {
    const fn = routes(SETTINGS, [
      ["PUT /api/settings/organization/gitleaks-allowlist", () =>
        json({ gitleaks_extra_stopwords: "fixture", gitleaks_extra_allow_paths: null })],
    ]);
    await loaded();
    const gitleaks = section("Gitleaks allowlist");
    fireEvent.change(gitleaks.getByDisplayValue("e2e-smoke"), { target: { value: "\nfixture\n" } });
    fireEvent.change(gitleaks.getByDisplayValue("**/e2e/**"), { target: { value: "  " } });
    fireEvent.click(gitleaks.getByRole("button", { name: "Save" }));
    expect(await gitleaks.findByRole("status")).toBeTruthy();
    expect(gitleaks.getByDisplayValue("fixture")).toBeTruthy();
    expect(bodies(fn, "PUT /api/settings/organization/gitleaks-allowlist")).toEqual([
      { gitleaks_extra_stopwords: "fixture", gitleaks_extra_allow_paths: null },
    ]);
  });

  it("shows a refusal", async () => {
    routes(SETTINGS, [
      ["PUT /api/settings/organization/gitleaks-allowlist", () => json({ detail: "Invalid regex on line 1" }, 422)],
    ]);
    await loaded();
    const gitleaks = section("Gitleaks allowlist");
    fireEvent.click(gitleaks.getByRole("button", { name: "Save" }));
    const alert = await gitleaks.findByRole("alert");
    expect(alert.textContent).toContain("Could not save gitleaks allowlist");
    expect(alert.textContent).toContain("Invalid regex on line 1");
  });

  it("falls back to the status when the refusal has no detail", async () => {
    routes(SETTINGS, [ ["PUT /api/settings/organization/gitleaks-allowlist", () => json({}, 500)] ]);
    await loaded();
    const gitleaks = section("Gitleaks allowlist");
    fireEvent.click(gitleaks.getByRole("button", { name: "Save" }));
    expect((await gitleaks.findByRole("alert")).textContent).toContain("save failed (500)");
  });
});
