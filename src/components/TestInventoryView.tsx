import { z } from "zod";
import { ChangeBadge } from "@/a2ui/catalog";
import { typo } from "@/lib/typography";

// Mirrors agent/src/test_inventory.py's build_test_inventory output. The server decides grouping,
// order, change stamps and which cards start collapsed; this file only paints. Lenient optional
// fields so an inventory from an older agent build still parses.
const InventoryTestSchema = z.object({ path: z.string(), name: z.string(), change: z.string() });

const InventoryCriterionSchema = z.object({
  id: z.string(),
  description: z.string().optional().default(""),
  change: z.string().optional().default("unchanged"),
  deferred: z.boolean().optional().default(false),
  retired: z.boolean().optional().default(false),
  tests: z.array(InventoryTestSchema).optional().default([]),
});

const InventoryStorySchema = z.object({
  id: z.string(),
  title: z.string().optional().default(""),
  change: z.string().optional().default("unchanged"),
  deferred: z.boolean().optional().default(false),
  retired: z.boolean().optional().default(false),
  collapsed: z.boolean().optional().default(false),
  criteria: z.array(InventoryCriterionSchema).optional().default([]),
});

const TestInventorySchema = z.object({
  stage_key: z.string(),
  as_of_label: z.string().optional().default(""),
  counts: z.object({ new: z.number(), modified: z.number(), deleted: z.number(), unchanged: z.number() }),
  files_scanned: z.number().optional().default(0),
  files_without_recognised_tests: z.array(z.string()).optional().default([]),
  stories: z.array(InventoryStorySchema).optional().default([]),
  unattributed: z.array(InventoryTestSchema).optional().default([]),
  unattributed_collapsed: z.boolean().optional().default(true),
});

export type TestInventory = z.infer<typeof TestInventorySchema>;

/** Zod-validated, not cast: anything malformed renders nothing instead of crashing the tab. */
export function parseTestInventory(data: unknown): TestInventory | null {
  const result = TestInventorySchema.safeParse(data);
  return result.success ? result.data : null;
}

function TestRow({ test }: { test: z.infer<typeof InventoryTestSchema> }) {
  const gone = test.change === "deleted";
  return (
    <li className={`${typo.body}`}>
      <span className={gone ? "text-muted-foreground/70 line-through" : "text-foreground"}>{test.name}</span>
      <ChangeBadge change={test.change} />
      <span className={`block font-mono text-xs ${gone ? "text-muted-foreground/70 line-through" : "text-muted-foreground/70"}`}>{test.path}</span>
    </li>
  );
}

/** The Tests tab's inventory, laid out like the Specification tab: a card per story, a row per
 * criterion, and the tests naming that criterion beneath it -- each with the same change chip the
 * Spec/Plan tabs use. Removed criteria and deleted tests are crossed out. */
type RetiredOrDeferred = { retired?: boolean; deferred?: boolean };

/** A story's surface: crossed-out panel when retired, quiet well when deferred. */
function storySurface(story: RetiredOrDeferred): string {
  if (story.retired) return "ui-panel border-dashed opacity-70";
  return story.deferred ? "ui-inset" : "ui-panel";
}

/** A story or criterion's text: struck through when retired, muted when deferred. */
function retiredOrDeferredText(item: RetiredOrDeferred): string {
  if (item.retired) return "text-muted-foreground/70 line-through";
  return item.deferred ? "text-muted-foreground" : "";
}

export function TestInventoryView({ inventory }: { inventory: TestInventory }) {
  const { counts } = inventory;
  return (
    <div className="space-y-3">
      <p className={`${typo.body} text-muted-foreground`}>
        {counts.new} new · {counts.modified} updated · {counts.deleted} deleted · {counts.unchanged} unchanged
        {inventory.as_of_label && <span className="text-muted-foreground/70"> — {inventory.as_of_label}</span>}
      </p>

      <div className="space-y-2">
        {inventory.stories.map((story) => (
          <details
            key={story.id}
            open={!story.collapsed}
            className={`px-3 py-2 ${storySurface(story)}`}
          >
            <summary className="cursor-pointer font-medium">
              <span className="mr-2 font-mono text-xs font-normal text-muted-foreground">{story.id}</span>
              <span className={retiredOrDeferredText(story)}>
                {story.title}
              </span>
              {!story.retired && <ChangeBadge change={story.change} deferred={story.deferred} />}
            </summary>
            <ul className="mt-1 space-y-1.5">
              {story.criteria.map((ac) => (
                <li key={ac.id} className={`${typo.body}`}>
                  <div className={retiredOrDeferredText(ac)}>
                    <span className="mr-1 font-mono text-xs text-muted-foreground">{ac.id}</span>
                    {ac.description}
                    {!ac.retired && <ChangeBadge change={ac.change} deferred={ac.deferred && !story.deferred} />}
                  </div>
                  {ac.tests.length > 0 ? (
                    <ul className="mt-0.5 space-y-0.5 border-l border-border/50 pl-3">
                      {ac.tests.map((test, i) => (
                        <TestRow key={`${test.path}:${test.name}:${i}`} test={test} />
                      ))}
                    </ul>
                  ) : (
                    !ac.retired && !ac.deferred && <p className={`border-l border-border/50 pl-3 ${typo.meta} text-muted-foreground/70`}>No test names this criterion.</p>
                  )}
                </li>
              ))}
            </ul>
          </details>
        ))}
      </div>

      {inventory.unattributed.length > 0 && (
        <details open={!inventory.unattributed_collapsed} className="ui-panel px-3 py-2">
          <summary className="cursor-pointer font-medium text-foreground">
            Tests that name no criterion ({inventory.unattributed.length})
          </summary>
          <ul className="mt-1 space-y-0.5">
            {inventory.unattributed.map((test, i) => (
              <TestRow key={`${test.path}:${test.name}:${i}`} test={test} />
            ))}
          </ul>
        </details>
      )}

      <div className={`${typo.meta} text-muted-foreground/70`}>
        {inventory.files_scanned} test file{inventory.files_scanned === 1 ? "" : "s"} scanned
        {inventory.files_without_recognised_tests.length > 0 && (
          <>
            {" "}·{" "}
            <details className="inline">
              <summary className="inline cursor-pointer">
                {inventory.files_without_recognised_tests.length} with no recognised test declarations
              </summary>
              <span className="block font-mono">{inventory.files_without_recognised_tests.join(", ")}</span>
            </details>
          </>
        )}
      </div>
    </div>
  );
}
