import { afterEach, describe, expect, it, vi } from "vitest";
import {
  GRADE_TONE,
  computeDelta,
  gradeHigherIsBetter,
  gradeLowerIsBetter,
  parseThresholds,
  securityGrade,
  securityOpenCount,
  type Thresholds4,
} from "./metric-grades";

const LOWER: Thresholds4 = [5, 10, 20, 30];
const HIGHER: Thresholds4 = [90, 80, 70, 60];

describe("securityGrade", () => {
  it("maps each known severity to its grade, info bucketing with low", () => {
    expect(["none", "info", "low", "medium", "high", "critical"].map(securityGrade)).toEqual(["A", "B", "B", "C", "D", "E"]);
  });

  it("grades a missing or unrecognised severity as E, never green", () => {
    expect(securityGrade(null)).toBe("E");
    expect(securityGrade(undefined)).toBe("E");
    expect(securityGrade("severe")).toBe("E");
    expect(GRADE_TONE[securityGrade("bogus")]).toBe("red");
  });
});

describe("parseThresholds", () => {
  afterEach(() => vi.restoreAllMocks());

  it("returns the defaults silently when the variable is unset", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    expect(parseThresholds(undefined, LOWER, "CCN", true)).toBe(LOWER);
    expect(parseThresholds("", LOWER, "CCN", true)).toBe(LOWER);
    expect(warn).not.toHaveBeenCalled();
  });

  it("parses four monotonic numbers in the requested direction, trimming spaces", () => {
    expect(parseThresholds(" 1, 2 ,3,4 ", LOWER, "CCN", true)).toEqual([1, 2, 3, 4]);
    expect(parseThresholds("95,85,75,65", HIGHER, "COV", false)).toEqual([95, 85, 75, 65]);
  });

  it.each([
    ["wrong length", "1,2,3", true],
    ["not a number", "1,2,x,4", true],
    ["not ascending", "1,3,2,4", true],
    ["equal neighbours", "1,1,2,3", true],
    ["not descending", "60,70,80,90", false],
  ])("falls back to defaults and warns on %s", (_why, raw, ascending) => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const defaults = ascending ? LOWER : HIGHER;
    expect(parseThresholds(raw, defaults, "MY_ENV", ascending)).toBe(defaults);
    expect(warn).toHaveBeenCalledOnce();
    expect(warn.mock.calls[0][0]).toContain(`MY_ENV="${raw}"`);
    expect(warn.mock.calls[0][0]).toContain(defaults.join(","));
  });
});

describe("grade bands", () => {
  it("bands lower-is-better values inclusively at each threshold", () => {
    expect([0, 5, 6, 10, 20, 30, 31].map((v) => gradeLowerIsBetter(v, LOWER))).toEqual(["A", "A", "B", "B", "C", "D", "E"]);
  });

  it("bands higher-is-better values inclusively at each threshold", () => {
    expect([100, 90, 89, 80, 70, 60, 59].map((v) => gradeHigherIsBetter(v, HIGHER))).toEqual(["A", "A", "B", "B", "C", "D", "E"]);
  });

  it("grades non-finite values E in both directions", () => {
    for (const v of [NaN, Infinity, -Infinity]) {
      expect(gradeLowerIsBetter(v, LOWER)).toBe("E");
      expect(gradeHigherIsBetter(v, HIGHER)).toBe("E");
    }
  });

  it("tones A/B green, C amber, D/E red", () => {
    expect(GRADE_TONE).toEqual({ A: "green", B: "green", C: "amber", D: "red", E: "red" });
  });
});

describe("computeDelta", () => {
  it("returns null when either side is missing or non-finite", () => {
    expect(computeDelta(null, 5, true)).toBeNull();
    expect(computeDelta(5, undefined, true)).toBeNull();
    expect(computeDelta(NaN, 5, true)).toBeNull();
    expect(computeDelta(5, Infinity, true)).toBeNull();
  });

  it("shows a flat dash with no text when the rounded change is zero", () => {
    expect(computeDelta(10, 10.4, true)).toEqual({ arrow: "—", text: "" });
  });

  it("points the arrow at improvement, not raw direction", () => {
    expect(computeDelta(70, 74, true)).toEqual({ arrow: "▲", text: "+4" });
    expect(computeDelta(74, 70, true)).toEqual({ arrow: "▼", text: "-4" });
    expect(computeDelta(12, 9, false)).toEqual({ arrow: "▲", text: "-3" });
    expect(computeDelta(9, 12, false)).toEqual({ arrow: "▼", text: "+3" });
  });

  it("rounds to the requested decimals", () => {
    expect(computeDelta(1, 3.456, true, 1)).toEqual({ arrow: "▲", text: "+2.5" });
    expect(computeDelta(1, 1.04, true, 1)).toEqual({ arrow: "—", text: "" });
  });
});

describe("securityOpenCount", () => {
  it("sums every severity and treats missing data as zero", () => {
    expect(securityOpenCount({ high: 2, low: 3, info: 1 })).toBe(6);
    expect(securityOpenCount({})).toBe(0);
    expect(securityOpenCount(null)).toBe(0);
    expect(securityOpenCount(undefined)).toBe(0);
  });
});
