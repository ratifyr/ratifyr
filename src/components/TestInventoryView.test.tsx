import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { parseTestInventory, TestInventoryView } from "./TestInventoryView";

const RAW = {
  stage_key: "stage-a",
  as_of_label: "as of commit abc1234",
  counts: { new: 2, modified: 1, deleted: 1, unchanged: 3 },
  files_scanned: 4,
  files_without_recognised_tests: ["tests/helpers.ts", "tests/fixtures.ts"],
  stories: [
    {
      id: "US-1",
      title: "Sign in",
      change: "new",
      criteria: [
        {
          id: "AC-1.1",
          description: "Valid credentials sign in",
          change: "new",
          tests: [
            { path: "tests/auth.spec.ts", name: "signs in", change: "new" },
            { path: "tests/old.spec.ts", name: "legacy sign in", change: "deleted" },
          ],
        },
        { id: "AC-1.2", description: "Lockout after five tries", change: "modified" },
        { id: "AC-1.3", description: "Remember me", retired: true },
      ],
    },
    { id: "US-2", title: "Export data", deferred: true, collapsed: true, criteria: [{ id: "AC-2.1", description: "CSV export", deferred: true }] },
    { id: "US-3", title: "Legacy reports", retired: true, criteria: [] },
  ],
  unattributed: [{ path: "tests/smoke.spec.ts", name: "loads home", change: "unchanged" }],
  unattributed_collapsed: false,
};

describe("parseTestInventory", () => {
  it("fills the lenient defaults of an older agent's inventory", () => {
    const inv = parseTestInventory({ stage_key: "stage-a", counts: { new: 0, modified: 0, deleted: 0, unchanged: 0 }, stories: [{ id: "US-9" }] });
    expect(inv).not.toBeNull();
    expect(inv!.files_scanned).toBe(0);
    expect(inv!.unattributed_collapsed).toBe(true);
    expect(inv!.stories[0]).toMatchObject({ title: "", change: "unchanged", deferred: false, retired: false, collapsed: false, criteria: [] });
  });

  it("returns null for a malformed inventory instead of throwing", () => {
    expect(parseTestInventory(null)).toBeNull();
    expect(parseTestInventory({ stage_key: "stage-a" })).toBeNull();
    expect(parseTestInventory({ stage_key: 3, counts: { new: 0, modified: 0, deleted: 0, unchanged: 0 } })).toBeNull();
  });
});

describe("TestInventoryView", () => {
  it("summarises the change counts and the as-of label", () => {
    render(<TestInventoryView inventory={parseTestInventory(RAW)!} />);
    expect(screen.getByText(/2 new · 1 updated · 1 deleted · 3 unchanged/).textContent).toBe(
      "2 new · 1 updated · 1 deleted · 3 unchanged — as of commit abc1234",
    );
  });

  it("lays out a card per story, with tests under the criterion they name", () => {
    render(<TestInventoryView inventory={parseTestInventory(RAW)!} />);
    const signIn = screen.getByText("Sign in").closest("details")!;
    expect(signIn.open).toBe(true);
    expect(signIn.textContent).toContain("US-1");
    expect(signIn.textContent).toContain("Valid credentials sign in");
    // Each test row carries its path and the same change chip the Spec/Plan tabs use.
    expect(screen.getByText("signs in").closest("li")?.textContent).toBe("signs innewtests/auth.spec.ts");
    expect(screen.getByText("legacy sign in").closest("li")?.textContent).toBe("legacy sign indeletedtests/old.spec.ts");
    expect(screen.getByText("Lockout after five tries", { exact: false }).textContent).toBe("AC-1.2Lockout after five triesupdated");
  });

  it("flags a live criterion no test names, but not a retired or deferred one", () => {
    render(<TestInventoryView inventory={parseTestInventory(RAW)!} />);
    const notes = screen.getAllByText("No test names this criterion.");
    expect(notes).toHaveLength(1);
    expect(notes[0].closest("li")?.textContent).toContain("Lockout after five tries");
  });

  it("collapses the stories the server marks collapsed, chips deferred ones and gives retired ones no chip", () => {
    render(<TestInventoryView inventory={parseTestInventory(RAW)!} />);
    const deferred = screen.getByText("Export data").closest("details")!;
    expect(deferred.open).toBe(false);
    expect(deferred.querySelector("summary")?.textContent).toBe("US-2Export datadeferred");
    // The criterion of a deferred story does not repeat the story's chip.
    expect(screen.getByText("CSV export", { exact: false }).textContent).toBe("AC-2.1CSV exportunchanged");
    expect(screen.getByText("Legacy reports").closest("summary")?.textContent).toBe("US-3Legacy reports");
    expect(screen.getByText("Remember me", { exact: false }).textContent).toBe("AC-1.3Remember me");
  });

  it("lists unattributed tests and the files with no recognised tests", () => {
    render(<TestInventoryView inventory={parseTestInventory(RAW)!} />);
    const unattributed = screen.getByText("Tests that name no criterion (1)").closest("details")!;
    expect(unattributed.open).toBe(true);
    expect(unattributed.textContent).toContain("loads home");
    expect(screen.getByText(/4 test files scanned/)).toBeTruthy();
    expect(screen.getByText("2 with no recognised test declarations")).toBeTruthy();
    expect(screen.getByText("tests/helpers.ts, tests/fixtures.ts")).toBeTruthy();
  });

  it("drops the optional parts for a minimal inventory and uses the singular file count", () => {
    const inv = parseTestInventory({ stage_key: "stage-a", counts: { new: 0, modified: 0, deleted: 0, unchanged: 1 }, files_scanned: 1 })!;
    render(<TestInventoryView inventory={inv} />);
    expect(screen.queryByText(/Tests that name no criterion/)).toBeNull();
    expect(screen.queryByText(/no recognised test declarations/)).toBeNull();
    expect(screen.getByText("1 test file scanned")).toBeTruthy();
    expect(screen.getByText("0 new · 0 updated · 0 deleted · 1 unchanged").textContent).not.toContain("—");
  });
});
