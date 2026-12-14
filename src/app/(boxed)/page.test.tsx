import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { COMPANY, COMPANY_URL, PRODUCT_NAME } from "@/lib/brand";

// The landing page is an async server component: the test awaits it and renders what it returns.
const h = vi.hoisted(() => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`NEXT_REDIRECT ${url}`);
  }),
}));
vi.mock("next/navigation", () => ({ redirect: h.redirect }));
vi.mock("@/auth", () => ({ auth: vi.fn(), signIn: vi.fn() }));

const { auth, signIn } = await import("@/auth");
const { default: Home } = await import("./page");

afterEach(() => {
  vi.clearAllMocks();
});

describe("landing page", () => {
  it("sends a signed-in user straight to the workspace", async () => {
    vi.mocked(auth).mockResolvedValue({ user: { name: "octo-user" } } as never);
    await expect(Home()).rejects.toThrow("NEXT_REDIRECT /select");
  });

  it("shows the marketing page to a visitor, branded from brand.ts", async () => {
    vi.mocked(auth).mockResolvedValue(null as never);
    render(await Home());
    expect(h.redirect).not.toHaveBeenCalled();
    expect(screen.getByText(`${PRODUCT_NAME} · by ${COMPANY}`)).toBeTruthy();
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(
      "Ship AI-generated code you don't have to double-check.",
    );
    const about = screen.getByRole("link", { name: `About ${COMPANY}` });
    expect(about.getAttribute("href")).toBe(COMPANY_URL);
    expect(about.getAttribute("target")).toBe("_blank");
    expect(about.getAttribute("rel")).toBe("noreferrer");
    // Audiences, the three approval steps in order, and the feature cards.
    expect(screen.getByRole("heading", { name: "Enterprise" })).toBeTruthy();
    expect(screen.getAllByText(/^0[1-3]$/).map((s) => s.textContent)).toEqual(["01", "02", "03"]);
    expect(screen.getByRole("heading", { name: "Wireframes before code" })).toBeTruthy();
  });

  it("signs in with GitHub and lands on the workspace", async () => {
    vi.mocked(auth).mockResolvedValue(null as never);
    render(await Home());
    await act(async () => {
      fireEvent.click(screen.getByTestId("landing-sign-in"));
    });
    expect(signIn).toHaveBeenCalledWith("github", { redirectTo: "/select" });
  });
});
