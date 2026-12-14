import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import PersonalSettingsPage from "./page";

const auth = vi.hoisted(() => ({ isAdmin: false }));
vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { isAdmin: auth.isAdmin }, status: "authenticated" }),
}));

type Handler = (init?: RequestInit) => Response | Promise<Response>;

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status });
}

function stubFetch(routes: [string, Handler][]) {
  const table = new Map(routes);
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${String(input)}`;
    const handler = table.get(key);
    if (!handler) throw new Error(`unexpected fetch ${key}`);
    return handler(init);
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

const SAVED_AT = "2026-11-20T09:00:00Z";
const NONE = {
  claude_token_configured: false,
  claude_token_saved_at: null,
  session_ready: true,
  readiness_detail: null,
  notice: null,
};
const SAVED = { ...NONE, claude_token_configured: true, claude_token_saved_at: SAVED_AT };
const TOKEN_FIELD = "sk-ant-oat01-…"; // the field's placeholder, not a token

afterEach(() => {
  vi.unstubAllGlobals();
  auth.isAdmin = false;
});

describe("PersonalSettingsPage", () => {
  it("saves a typed token, trimmed, and then shows it masked with its date", async () => {
    const fn = stubFetch([
      ["GET /api/settings/personal", () => json(NONE)],
      ["PUT /api/settings/personal", () => json(SAVED)],
    ]);
    render(<PersonalSettingsPage />);
    const input = await screen.findByPlaceholderText<HTMLInputElement>(TOKEN_FIELD);
    await waitFor(() => expect(input.disabled).toBe(false));
    const save = screen.getByRole<HTMLButtonElement>("button", { name: "Save token" });
    expect(save.disabled).toBe(true); // nothing typed
    expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();

    fireEvent.change(input, { target: { value: "  placeholder-token  " } });
    fireEvent.click(save);

    expect((await screen.findByRole("status")).textContent).toBe("✓ Saved");
    expect(screen.getByText(`•••••••••••••••• saved on ${new Date(SAVED_AT).toLocaleDateString()}`)).toBeTruthy();
    expect(screen.queryByPlaceholderText(TOKEN_FIELD)).toBeNull();
    const put = fn.mock.calls.find(([, init]) => init?.method === "PUT");
    expect(JSON.parse(String(put?.[1]?.body))).toEqual({ token: "placeholder-token" });
  });

  it("replaces a saved token, and Cancel goes back to the masked display", async () => {
    stubFetch([ ["GET /api/settings/personal", () => json({ ...SAVED, claude_token_saved_at: null })] ]);
    render(<PersonalSettingsPage />);
    expect(await screen.findByText("•••••••••••••••• saved")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Replace" }));
    // The caption names the field (and only the field), so a screen reader announces it.
    expect(screen.getByLabelText("Claude subscription token")).toBe(screen.getByPlaceholderText(TOKEN_FIELD));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByPlaceholderText(TOKEN_FIELD)).toBeNull();
  });

  it("removes a saved token with DELETE and offers the field again", async () => {
    const fn = stubFetch([
      ["GET /api/settings/personal", () => json(SAVED)],
      ["DELETE /api/settings/personal", () => json(NONE)],
    ]);
    render(<PersonalSettingsPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    expect((await screen.findByRole("status")).textContent).toBe("✓ Removed");
    expect(screen.getByPlaceholderText(TOKEN_FIELD)).toBeTruthy();
    const del = fn.mock.calls.find(([, init]) => init?.method === "DELETE");
    expect(del?.[1]?.body).toBeUndefined();
  });

  it("shows the agent's reason it refused the token", async () => {
    stubFetch([
      ["GET /api/settings/personal", () => json(NONE)],
      ["PUT /api/settings/personal", () => json({ detail: "That is not a subscription token" }, 422)],
    ]);
    render(<PersonalSettingsPage />);
    const input = await screen.findByPlaceholderText<HTMLInputElement>(TOKEN_FIELD);
    await waitFor(() => expect(input.disabled).toBe(false));
    fireEvent.change(input, { target: { value: "placeholder-token" } });
    fireEvent.click(screen.getByRole("button", { name: "Save token" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not save your token");
    expect(alert.textContent).toContain("That is not a subscription token");
    expect(input.value).toBe("placeholder-token"); // kept for another try
  });

  it("never paints a non-sentence detail: falls back to the status", async () => {
    stubFetch([
      ["GET /api/settings/personal", () => json(SAVED)],
      ["DELETE /api/settings/personal", () => json({ detail: [{ msg: "bad" }] }, 500)],
    ]);
    render(<PersonalSettingsPage />);
    fireEvent.click(await screen.findByText("Remove"));
    expect((await screen.findByRole("alert")).textContent).toContain("save failed (500)");
  });

  it("shows the server's notice and why sessions cannot start, with the settings link only for admins", async () => {
    const notReady = {
      ...NONE,
      session_ready: false,
      readiness_detail: "No organization credential is set",
      notice: { tone: "info", text: "Claude sessions use your token first" },
    };
    stubFetch([ ["GET /api/settings/personal", () => json(notReady)] ]);
    const { unmount } = render(<PersonalSettingsPage />);
    expect(await screen.findByText("No organization credential is set")).toBeTruthy();
    expect(screen.getByText("Claude sessions use your token first")).toBeTruthy();
    expect(screen.queryByText("Open organization settings →")).toBeNull();
    unmount();

    auth.isAdmin = true;
    render(<PersonalSettingsPage />);
    expect((await screen.findByText("Open organization settings →")).getAttribute("href")).toBe("/settings/organization");
  });

  it("shows no readiness notice when sessions can start", async () => {
    stubFetch([ ["GET /api/settings/personal", () => json({ ...SAVED, readiness_detail: "unused" })] ]);
    render(<PersonalSettingsPage />);
    await screen.findByText(/saved on/);
    expect(screen.queryByText("unused")).toBeNull();
  });

  it("says why, and keeps the field disabled, when the settings cannot be read", async () => {
    stubFetch([ ["GET /api/settings/personal", () => json({}, 500)] ]);
    render(<PersonalSettingsPage />);
    expect((await screen.findByRole("alert")).textContent).toContain("Could not load your settings (HTTP 500)");
    const input = screen.getByPlaceholderText<HTMLInputElement>(TOKEN_FIELD);
    fireEvent.change(input, { target: { value: "placeholder-token" } });
    expect(input.disabled).toBe(true);
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Save token" }).disabled).toBe(true);
  });

  it("says why when the settings request never reaches the server", async () => {
    stubFetch([
      ["GET /api/settings/personal", () => {
        throw new TypeError("Failed to fetch");
      }],
    ]);
    render(<PersonalSettingsPage />);
    expect((await screen.findByRole("alert")).textContent).toContain("Could not load your settings (Failed to fetch)");
  });

  it("reports a save that never reaches the server, and frees the button", async () => {
    stubFetch([
      ["GET /api/settings/personal", () => json(NONE)],
      ["PUT /api/settings/personal", () => {
        throw new TypeError("Failed to fetch");
      }],
    ]);
    render(<PersonalSettingsPage />);
    const input = await screen.findByPlaceholderText<HTMLInputElement>(TOKEN_FIELD);
    await waitFor(() => expect(input.disabled).toBe(false));
    fireEvent.change(input, { target: { value: "placeholder-token" } });
    fireEvent.click(screen.getByRole("button", { name: "Save token" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Failed to fetch");
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Save token" }).disabled).toBe(false);
  });
});
