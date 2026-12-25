import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import type { ReactElement } from "react";
import {
  ChangeBadge,
  PlanSurfaceRenderer,
  SURFACE_COMPONENT_MAP,
  SpecificationSurfaceRenderer,
  catalog,
  parseImplementationPlan,
  parseSpecification,
  type ImplementationPlan,
  type Specification,
} from "./catalog";
import { CATALOG_ID } from "@/lib/a2ui-surface-ids";
import { WorkflowThreadProvider } from "@/lib/workflow-thread-context";

// createCatalog is CopilotKit's registry; capture what the catalog registers instead of loading it.
vi.mock("@copilotkit/a2ui-renderer", () => ({
  createCatalog: (definitions: unknown, renderers: unknown, options: unknown) => ({ definitions, renderers, options }),
}));

const RAW_SPEC = {
  title: "Notes app",
  summary: "Keep short notes.",
  user_stories: [
    {
      id: "US-0001",
      title: "Write a note",
      narrative: "As a user I write a note.",
      change: "modified",
      acceptance_criteria: [
        { id: "US-0001.1", description: "A note saves", change: "new", ui_related: true },
        { id: "n-ac2", description: "Draft placeholder criterion", change: "unchanged" },
      ],
    },
    {
      id: "story-b",
      title: "Share a note",
      narrative: "As a user I share a note.",
      deferred: true,
      acceptance_criteria: [{ id: "US-0002.1", description: "A link is copied" }],
    },
  ],
  assumptions: { status: "present", values: ["Single user"] },
  out_of_scope: { status: "absent", reason: "none listed" },
  questions: [
    { id: "Q-1", question: "Which storage?", status: "open", suggested_choices: ["SQLite", "Postgres"] },
    { id: "Q-2", question: "Max length?", status: "answered", answer: "500 chars" },
    { id: "Q-3", question: "Dark mode?", status: "assumed", answer: "No" },
  ],
  retired_user_stories: [{ id: "US-0009", title: "Print a note" }],
  retired_acceptance_criteria: [{ id: "US-0001.3", description: "Notes auto-delete", parent_us_id: "US-0001" }],
  story_decision_rows: [
    { us_id: "US-0004", title: "Delete a note", decision_label: "Missing change", tone: "missing", prd_change_ids: ["PC-1"] },
  ],
  prd_change_rows: [
    {
      id: "PC-1",
      label: "Changed",
      tone: "modified",
      prior_text: "Notes can be deleted",
      new_text: "Notes are permanent",
      delta_quote: "notes are permanent",
      addressed_by: "US-0004",
    },
  ],
};

const RAW_PLAN = {
  overview: "Build the notes API then the page.",
  plan_steps: [
    {
      id: "S1",
      description: "Add the notes table",
      change: "new",
      ui_related: true,
      ac_ids: ["US-0001.1"],
      tests: [{ file: "notes.test.ts", covers: "saving a note" }],
    },
    { id: "S2", description: "Remove printing", removes_ids: ["US-0009", "US-0009.1"] },
  ],
  risk_notes: { status: "present", values: ["Migration on a live table"] },
  diagrams: {
    status: "present",
    values: [
      { name: "flow", kind: "flowchart", mermaid_source: "graph TD; A-->B", svg: '<svg xmlns="http://www.w3.org/2000/svg"><text>A & B</text></svg>' },
      { name: "draft", kind: "er", mermaid_source: "erDiagram\n  A ||--o{ B : has" },
    ],
  },
  wireframes: { status: "present", values: [{ screen: "Notes list", html_source: '<p class="x">A & B</p>', ac_ids: ["US-0001.1"] }] },
  scaffold_provided_criteria: [{ ac_id: "US-0003.1", reason: "Sign-in ships with the template" }],
};

const spec = parseSpecification(RAW_SPEC) as Specification;
const plan = parseImplementationPlan(RAW_PLAN) as ImplementationPlan;

describe("parseSpecification / parseImplementationPlan", () => {
  it("accept a full envelope and fill optional defaults", () => {
    expect(spec.user_stories[0].deferred).toBe(false);
    expect(spec.user_stories[0].acceptance_criteria[1].ui_related).toBe(false);
    expect(spec.out_of_scope.values).toEqual([]);
    expect(plan.plan_steps[1].kind).toBe("feature");
    expect(plan.plan_steps[1].ac_ids).toEqual([]);
  });

  it("default the optional lists on an older envelope", () => {
    const old = parseSpecification({ ...RAW_SPEC, questions: undefined, story_decision_rows: undefined });
    expect(old?.questions).toEqual([]);
    expect(old?.story_decision_rows).toEqual([]);
    const oldPlan = parseImplementationPlan({ overview: "o", plan_steps: [], risk_notes: { status: "absent" } });
    expect(oldPlan?.wireframes).toEqual({ status: "absent", values: [], reason: "" });
    expect(oldPlan?.diagrams.status).toBe("absent");
    expect(oldPlan?.scaffold_provided_criteria).toEqual([]);
  });

  it("return null for a partial or mis-shaped draft instead of throwing", () => {
    expect(parseSpecification({ title: "only a title" })).toBeNull();
    expect(parseSpecification({ ...RAW_SPEC, assumptions: ["bare array"] })).toBeNull();
    expect(parseSpecification(null)).toBeNull();
    expect(parseImplementationPlan({ overview: "o" })).toBeNull();
    expect(parseImplementationPlan({ ...RAW_PLAN, plan_steps: [{ id: "S1" }] })).toBeNull();
  });
});

describe("ChangeBadge", () => {
  it.each([
    ["new", "new"],
    ["modified", "updated"],
    ["activated", "activated"],
    ["reopened", "reopened"],
    ["deleted", "deleted"],
    ["deferred", "deferred"],
    ["unchanged", "unchanged"],
    ["something-new", "unchanged"],
    [undefined, "unchanged"],
  ])("labels change %s as %s", (change, label) => {
    const { container } = render(<ChangeBadge change={change} />);
    expect(container.textContent).toBe(label);
  });

  it("shows deferred whatever the change, when the item is parked", () => {
    const { container } = render(<ChangeBadge change="new" deferred />);
    expect(container.textContent).toBe("deferred");
  });
});

describe("SpecificationSurfaceRenderer", () => {
  it("paints the title, summary and question ledger split by who resolved them", () => {
    render(<SpecificationSurfaceRenderer specification={spec} />);
    expect(screen.getByRole("heading", { level: 2 }).textContent).toBe("Notes app");
    expect(screen.getByText("Keep short notes.")).toBeTruthy();
    const open = screen.getByText(/Open questions/).parentElement as HTMLElement;
    expect(open.textContent).toContain("Which storage?");
    expect(open.textContent).toContain("(e.g. SQLite / Postgres)");
    expect(open.textContent).not.toContain("Max length?");
    expect(screen.getByText("Answered from your requirements (1)")).toBeTruthy();
    expect(screen.getByText("↳ 500 chars")).toBeTruthy();
    expect(screen.getByText(/Assumed by the agent \(1\)/)).toBeTruthy();
    expect(screen.getByText("↳ No")).toBeTruthy();
  });

  it("lists the requirement changes and the story decisions they drive", () => {
    render(<SpecificationSurfaceRenderer specification={spec} />);
    const changes = screen.getByText("Requirements this round changed (1)").closest("details") as HTMLElement;
    expect(within(changes).getByText("PC-1")).toBeTruthy();
    expect(within(changes).getByText("Changed")).toBeTruthy();
    expect(within(changes).getByText("→ Notes are permanent")).toBeTruthy();
    expect(within(changes).getByText("“notes are permanent”")).toBeTruthy();
    const decisions = screen.getByText(/Existing stories — what this ticket does to each \(1\)/).closest("details") as HTMLElement;
    expect(within(decisions).getByText("Delete a note")).toBeTruthy();
    expect(within(decisions).getByText("Missing change")).toBeTruthy();
    expect(within(decisions).getByText("PC-1")).toBeTruthy();
  });

  it("shows real ledger ids only and marks deferred, UI and retired scope", () => {
    render(<SpecificationSurfaceRenderer specification={spec} />);
    const [written, shared] = screen.getAllByRole("heading", { level: 3 });
    expect(written.textContent).toBe("US-0001Write a noteupdated");
    // A placeholder id ("story-b") is omitted rather than shown as a label.
    expect(shared.textContent).toBe("Share a notedeferred");
    expect(screen.getByText(/Deferred — specified now, built in a later phase/)).toBeTruthy();

    const saved = screen.getByText("A note saves").closest("li") as HTMLElement;
    expect(saved.textContent).toBe("US-0001.1A note savesnewUI");
    expect(screen.getByText("Draft placeholder criterion").closest("li")?.textContent).toBe("Draft placeholder criterionunchanged");

    const retiredAc = screen.getByText("Notes auto-delete").closest("li") as HTMLElement;
    expect(retiredAc.textContent).toBe("US-0001.3Notes auto-delete");
    expect(written.parentElement?.contains(retiredAc)).toBe(true);
    expect(screen.getByText("Print a note").textContent).toBe("US-0009Print a note");
    expect(screen.getByText(/Removed from scope/)).toBeTruthy();
  });

  it("renders assumptions only when present and out of scope only when present", () => {
    const { rerender } = render(<SpecificationSurfaceRenderer specification={spec} />);
    expect(screen.getByText("Single user")).toBeTruthy();
    expect(screen.queryByText("Out of Scope")).toBeNull();

    rerender(
      <SpecificationSurfaceRenderer
        specification={{
          ...spec,
          assumptions: { status: "absent", values: [], reason: "" },
          out_of_scope: { status: "present", values: ["Mobile app"], reason: "" },
          questions: [],
          prd_change_rows: [],
          story_decision_rows: [],
        }}
      />,
    );
    expect(screen.queryByText("Assumptions")).toBeNull();
    expect(screen.getByText("Mobile app")).toBeTruthy();
    expect(screen.queryByText(/Open questions/)).toBeNull();
    expect(screen.queryByText(/Requirements this round changed/)).toBeNull();
  });
});

describe("PlanSurfaceRenderer", () => {
  afterEach(() => vi.restoreAllMocks());

  it("paints each step with its badges, criteria and tests", () => {
    render(<PlanSurfaceRenderer plan={plan} />);
    expect(screen.getByText("Build the notes API then the page.")).toBeTruthy();
    const [first, second] = screen.getAllByRole("listitem").slice(0, 2);
    expect(within(first).getByText("Add the notes table")).toBeTruthy();
    expect(first.textContent).toContain("S1newUI");
    expect(within(first).getByText("fulfils US-0001.1")).toBeTruthy();
    expect(within(first).getByText("test notes.test.ts -- saving a note")).toBeTruthy();
    expect(second.textContent).toContain("removes US-0009, US-0009.1");
    expect(second.textContent).toContain("unchanged");
    expect(within(second).queryByText(/fulfils/)).toBeNull();
  });

  it("lists scaffold criteria, risk notes and shows each drawn diagram as an image, else its source", () => {
    render(<PlanSurfaceRenderer plan={plan} />);
    expect(screen.getByText("Provided by the Scaffold")).toBeTruthy();
    expect(screen.getByText("US-0003.1").parentElement?.textContent).toBe("US-0003.1 Sign-in ships with the template");
    expect(screen.getByText("Migration on a live table")).toBeTruthy();
    expect(screen.getByText("(flowchart)")).toBeTruthy();
    const img = screen.getByAltText("flow diagram") as HTMLImageElement;
    expect(decodeURIComponent(img.getAttribute("src") ?? "")).toBe(
      'data:image/svg+xml;charset=utf-8,<svg xmlns="http://www.w3.org/2000/svg"><text>A & B</text></svg>',
    );
    expect(screen.queryByAltText("draft diagram")).toBeNull();
    expect(screen.getByText(/erDiagram/).textContent).toBe("erDiagram\n  A ||--o{ B : has");
  });

  it("omits absent sections", () => {
    render(
      <PlanSurfaceRenderer
        plan={{
          ...plan,
          risk_notes: { status: "absent", values: [], reason: "" },
          diagrams: { status: "absent", values: [], reason: "" },
          wireframes: { status: "absent", values: [], reason: "" },
          scaffold_provided_criteria: [],
        }}
      />,
    );
    for (const heading of ["Risk Notes", "Diagrams", "Wireframes", "Provided by the Scaffold"]) {
      expect(screen.queryByText(heading)).toBeNull();
    }
  });

  it("frames each wireframe from its sealed page and links the same page full-size", () => {
    render(
      <WorkflowThreadProvider threadId="thread/1">
        <PlanSurfaceRenderer plan={plan} />
      </WorkflowThreadProvider>,
    );
    const thumb = screen.getByTitle("Open Notes list wireframe full-size");
    const page = "/api/sessions/thread%2F1/wireframes/Notes%20list";
    expect(thumb.getAttribute("href")).toBe(page);
    expect(thumb.getAttribute("target")).toBe("_blank");
    expect(thumb.getAttribute("rel")).toBe("noopener noreferrer");
    const frame = thumb.querySelector("iframe") as HTMLIFrameElement;
    expect(frame.getAttribute("sandbox")).toBe("");
    expect(frame.getAttribute("src")).toBe(page);
    expect(frame.getAttribute("srcdoc")).toBeNull();
    expect(screen.getAllByText("fulfils US-0001.1")).toHaveLength(2);
  });

  it("outside a session a wireframe shows its name and no frame", () => {
    render(<PlanSurfaceRenderer plan={plan} />);
    const thumb = screen.getByTitle("Open Notes list wireframe full-size");
    expect(thumb.getAttribute("href")).toBeNull();
    expect(thumb.querySelector("iframe")).toBeNull();
  });
});

describe("surface registry", () => {
  it("dispatches each surface component name to its renderer", () => {
    render(SURFACE_COMPONENT_MAP.SpecificationSurface({ specification: spec, audit_findings: ["hidden finding"] }));
    expect(screen.getByText("Notes app")).toBeTruthy();
    render(SURFACE_COMPONENT_MAP.PlanSurface({ plan, audit_findings: [] }));
    expect(screen.getByText("Implementation Plan")).toBeTruthy();
    // Audit findings are deliberately never shown to the reviewer.
    expect(screen.queryByText("hidden finding")).toBeNull();
  });

  it("registers both surfaces with the A2UI catalog under the shared catalog id", () => {
    const registered = catalog as unknown as {
      renderers: Record<string, (p: { props: Record<string, unknown> }) => ReactElement>;
      options: { catalogId: string; includeBasicCatalog: boolean };
    };
    expect(registered.options).toEqual({ catalogId: CATALOG_ID, includeBasicCatalog: false });
    render(registered.renderers.SpecificationSurface({ props: { specification: spec, audit_findings: [] } }));
    expect(screen.getByText("Keep short notes.")).toBeTruthy();
    render(registered.renderers.PlanSurface({ props: { plan, audit_findings: [] } }));
    expect(screen.getByText("Add the notes table")).toBeTruthy();
  });
});
