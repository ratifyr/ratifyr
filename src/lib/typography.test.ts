import { describe, expect, it } from "vitest";
import { typo } from "./typography";

// AGENTS.md "type stays on the scale": a role is text-xs, text-sm or text-lg (the tab title), with
// font-medium/font-semibold only -- never text-base, text-xl+, an arbitrary size or font-bold.
describe("typography roles", () => {
  for (const [role, classes] of Object.entries(typo)) {
    it(`${role} stays on the scale`, () => {
      const sizes = classes.split(" ").filter((c) => c.startsWith("text-"));
      expect(sizes).toHaveLength(1);
      expect(["text-xs", "text-sm", "text-lg"]).toContain(sizes[0]);
      // design-ok: asserts these classes are absent from every typography role
      expect(classes).not.toMatch(/font-bold|text-\[/);
    });
  }
  // §26: numbers in a table line up.
  it("tableCell uses tabular figures", () => {
    expect(typo.tableCell.split(" ")).toContain("tabular-nums");
  });
});
