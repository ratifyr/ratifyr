import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { HealthBreakdown, HealthRing } from "./HealthRing";
import type { ScanSummary } from "@/lib/workflow-types";

function summary(over: Partial<ScanSummary> = {}): ScanSummary {
  return {
    health_score: 82,
    by_severity: {},
    by_category: {},
    deduped_count: 0,
    gating_count: 0,
    severity_floor: "low",
    ...over,
  };
}

describe("HealthRing", () => {
  it("shows the score as text and a sweep proportional to it", () => {
    const { container } = render(<HealthRing score={73} />);
    const ring = screen.getByRole("img");
    expect(ring.getAttribute("aria-label")).toBe("Health score 73 out of 100");
    expect(ring.querySelector("text")?.textContent).toBe("73");
    const circles = container.querySelectorAll("circle");
    expect(circles).toHaveLength(2);
    expect(circles[1].getAttribute("stroke-dasharray")).toBe("73 27");
  });

  it("draws only the empty track and a dash when not measured", () => {
    const { container } = render(<HealthRing score={null} />);
    const ring = screen.getByRole("img");
    expect(ring.getAttribute("aria-label")).toBe("Health score not measured");
    expect(ring.querySelector("title")?.textContent).toBe("Not measured.");
    expect(ring.querySelector("text")?.textContent).toBe("—");
    expect(container.querySelectorAll("circle")).toHaveLength(1);
  });

  it("draws no sweep for a zero score", () => {
    const { container } = render(<HealthRing score={0} />);
    expect(container.querySelectorAll("circle")).toHaveLength(1);
    expect(screen.getByRole("img").querySelector("text")?.textContent).toBe("0");
  });

  it("names a differing baseline in the hover text, with the comparability caveat", () => {
    render(<HealthRing score={70} baseline={60} comparable={false} />);
    const title = screen.getByRole("img").querySelector("title")?.textContent ?? "";
    expect(title).toContain("Application health score 70/100");
    expect(title).toContain("(baseline 60, not directly comparable)");
  });

  it("omits the baseline when it equals the score", () => {
    render(<HealthRing score={70} baseline={70} />);
    expect(screen.getByRole("img").querySelector("title")?.textContent).not.toContain("baseline");
  });

  it("uses the caller's label, title and size over the defaults", () => {
    render(<HealthRing score={55} ariaLabel="Code Health score 55 out of 100" title="Code Health: preview" size={40} />);
    const ring = screen.getByRole("img");
    expect(ring.getAttribute("aria-label")).toBe("Code Health score 55 out of 100");
    expect(ring.querySelector("title")?.textContent).toBe("Code Health: preview");
    expect(ring.getAttribute("width")).toBe("40");
  });
});

describe("HealthBreakdown", () => {
  it("renders nothing without subscores or without a score", () => {
    const { container: a } = render(<HealthBreakdown summary={summary()} />);
    expect(a.innerHTML).toBe("");
    const { container: b } = render(<HealthBreakdown summary={summary({ health_score: null, health_subscores: { security: 90 } })} />);
    expect(b.innerHTML).toBe("");
  });

  it("lists measured subscores with weights that sum to 100 and names the unmeasured ones", () => {
    render(
      <HealthBreakdown
        summary={summary({
          health_subscores: { security: 90.4, coverage: 61.6, dependencies: 100, ac_verification: 80, complexity: null },
          // Independently rounded these give 74/11/7/7 = 99; largest-remainder must give 100.
          health_weights_used: { security: 0.7407, coverage: 0.1111, dependencies: 0.0741, ac_verification: 0.0741 },
        })}
      />,
    );
    expect(screen.getByText("Health 82 / 100")).toBeTruthy();
    const rows = ["security", "coverage", "dependencies", "ac_verification"].map((k) => document.getElementById(`subscore-${k}`)!);
    expect(rows[0].textContent).toBe("Security90 ×74%");
    expect(rows[1].textContent).toBe("Coverage62 ×11%");
    const weights = rows.map((r) => Number(/×(\d+)%/.exec(r.textContent ?? "")?.[1]));
    expect(weights.reduce((a, b) => a + b, 0)).toBe(100);
    expect(document.getElementById("subscore-complexity")).toBeNull();
    expect(screen.getByText(/Not measured this scan/).textContent).toBe(
      "Not measured this scan (weight redistributed): Accessibility, Complexity, Performance, Duplication, Maintainability",
    );
  });

  it("shows a subscore without a weight suffix when the scan used no weight for it", () => {
    render(
      <HealthBreakdown summary={summary({ health_subscores: { security: 50, coverage: 40 }, health_weights_used: { security: 1 } })} />,
    );
    expect(document.getElementById("subscore-security")?.textContent).toBe("Security50 ×100%");
    expect(document.getElementById("subscore-coverage")?.textContent).toBe("Coverage40");
  });

  it("lists the subscores without weights when the scan sent none", () => {
    // health_weights_used is optional: a scan without it must still render, not crash the Quality tab.
    render(<HealthBreakdown summary={summary({ health_subscores: { security: 50, coverage: 40 } })} />);
    expect(document.getElementById("subscore-security")?.textContent).toBe("Security50");
    expect(document.getElementById("subscore-coverage")?.textContent).toBe("Coverage40");
    render(<HealthBreakdown summary={summary({ health_subscores: { security: 70 }, health_weights_used: {} })} />);
    expect(screen.getAllByText("Security")).toHaveLength(2);
  });

  it("states the baseline and the coverage haircut, with the caller's label", () => {
    render(
      <HealthBreakdown
        label="Baseline health"
        summary={summary({
          health_score: 64,
          health_score_comparable: false,
          health_subscores: { security: 70 },
          health_weights_used: { security: 1 },
          health_coverage_multiplier: 0.8,
          health_coverage_fraction: 0.64,
          health_raw: 80,
        })}
        baseline={summary({ health_score: 50 })}
      />,
    );
    expect(screen.getByText(/Baseline health 64 \/ 100/).textContent).toBe(
      "Baseline health 64 / 100 (baseline 50, scored under a different measured set)",
    );
    expect(screen.getByText(/coverage ×0.8/).textContent).toBe("coverage ×0.8 (64% of security tools completed) — raw 80");
  });

  it("omits the haircut line at full coverage and the baseline note when it matches", () => {
    render(
      <HealthBreakdown
        summary={summary({ health_subscores: { security: 70 }, health_weights_used: { security: 1 }, health_coverage_multiplier: 1 })}
        baseline={summary({ health_score: 82 })}
      />,
    );
    expect(screen.queryByText(/coverage ×/)).toBeNull();
    expect(screen.queryByText(/baseline/)).toBeNull();
  });
});
