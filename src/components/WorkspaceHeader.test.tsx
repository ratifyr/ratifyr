import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { WorkspaceHeader } from "./WorkspaceHeader";
import { COMPANY, PRODUCT_NAME } from "@/lib/brand";

describe("WorkspaceHeader", () => {
  it("leads with the company lockup and the product name from brand.ts", () => {
    render(<WorkspaceHeader />);
    const lockup = screen.getByTestId("brand-lockup");
    expect(lockup.getAttribute("href")).toBe("/select");
    expect(screen.getByAltText(COMPANY).getAttribute("src")).toBe("/brand/lockup-light.svg");
    expect(lockup.textContent).toContain(PRODUCT_NAME);
  });

  it("shows no account controls when signed out", () => {
    render(<WorkspaceHeader />);
    expect(screen.queryByText("Sign out")).toBeNull();
  });
});
