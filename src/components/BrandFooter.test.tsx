import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { BrandFooter } from "./BrandFooter";
import { COMPANY, PRODUCT_NAME } from "@/lib/brand";

// The attribution and the lockup must render: they are the product's brand marks (TRADEMARKS.md).
describe("BrandFooter", () => {
  it("shows the attribution from brand.ts", () => {
    render(<BrandFooter />);
    expect(screen.getByTestId("brand-footer").textContent).toContain(`${PRODUCT_NAME} · Built by ${COMPANY}`);
  });

  it("shows the company lockup", () => {
    render(<BrandFooter />);
    expect(screen.getByAltText(COMPANY).getAttribute("src")).toBe("/brand/lockup-dark.svg");
  });

  it("links the third-party notices", () => {
    render(<BrandFooter />);
    expect(screen.getByText("Third-party notices").getAttribute("href")).toBe("/third-party-notices.txt");
  });

  it("paints the layout's license line after the attribution", () => {
    render(<BrandFooter license={<span> · Licensed to Acme Corp</span>} />);
    expect(screen.getByTestId("brand-footer").textContent).toContain(`Built by ${COMPANY}`);
    expect(screen.getByTestId("brand-footer").textContent).toContain("Licensed to Acme Corp");
  });
});
