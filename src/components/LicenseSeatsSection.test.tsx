import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { LicenseSeatsSection, type LicenseSeatsView } from "./LicenseSeatsSection";

const OVER: LicenseSeatsView = {
  title: "License and seats",
  rows: [
    { label: "License", value: "Licensed to Acme Corp", tone: "neutral" },
    { label: "Seats", value: "12 of 10 seats used this month", tone: "warning" },
  ],
  notice: { tone: "warning", text: "12 of 10 seats used this month: more than your license covers." },
  export: { label: "Download seat history", formats: [{ format: "csv", label: "CSV" }, { format: "json", label: "JSON" }] },
};

describe("LicenseSeatsSection", () => {
  it("paints the server's rows, tones and notice as given", () => {
    render(<LicenseSeatsSection view={OVER} />);
    expect(screen.getByText("Licensed to Acme Corp").className).toBe("");
    expect(screen.getByText("12 of 10 seats used this month").className).toContain("ui-notice-warning");
    expect(screen.getByText(/more than your license covers/).className).toContain("ui-notice-warning");
  });

  it("links each export format to the admin route", () => {
    render(<LicenseSeatsSection view={{ ...OVER, notice: null }} />);
    expect(screen.getByText("CSV").getAttribute("href")).toBe("/api/settings/organization/seat-export?format=csv");
    expect(screen.getByText("JSON").getAttribute("href")).toBe("/api/settings/organization/seat-export?format=json");
  });
});
