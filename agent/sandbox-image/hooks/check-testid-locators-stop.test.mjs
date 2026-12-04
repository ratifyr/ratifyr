// check-testid-locators-stop.mjs's re-nudge (ruling R3): the real hook, the mirrored
// test_quality_checks.py beside it, one session through the first Stop and three active ones.
// Needs bash, git and python3 (skipped elsewhere); run it in the sandbox image:
//   docker run --rm -v "$PWD/agent/sandbox-image/hooks:/h:ro" --entrypoint node <image> --test /h/check-testid-locators-stop.test.mjs
//
// Run: `node --test agent/sandbox-image/hooks/check-testid-locators-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { SKIP_UNLESS_HOOK_DEPS as SKIP, failOpens, harness, makeRepo, writeFiles } from "./fixtures/renudge-harness.mjs";

const HOOK_PATH = fileURLToPath(new URL("./check-testid-locators-stop.mjs", import.meta.url));
const ENV = { AIDW_STAGE: "e2e" };
const spec = (ac, call) => `test('[${ac}] saves', async ({ page }) => {\n  await ${call};\n  await expect(page.getByTestId('ok')).toBeVisible();\n});\n`;

test("first F1 blocks, active F1 allows, a new finding re-nudges once, the next one hits the cap", { skip: SKIP }, () => {
  const root = makeRepo({ "apps/web/tests/e2e/save.spec.ts": spec("US-0001.1", "page.getByRole('button', { name: 'Save' }).click()") });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    // The helper's own snippet of the offending call -- only test_quality_checks.py produces it.
    assert.match(r.stderr, /apps\/web\/tests\/e2e\/save\.spec\.ts: \.getByRole\('button', \{ name: 'Save' \}\)/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    writeFiles(root, { "apps/web/tests/e2e/toast.spec.ts": spec("US-0002.1", "page.getByText('Saved').click()") });
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /getByText\('Saved'\)/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    writeFiles(root, { "apps/web/tests/e2e/nav.spec.ts": spec("US-0003.1", "page.waitForNavigation()") });
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(root), 0, "every allow was a real allow, never a fail-open");
  } finally {
    h.cleanup();
  }
});

test("a stale state is reset by a first Stop that takes the earliest exit", { skip: SKIP }, () => {
  const root = makeRepo({ "README.md": "no tests yet\n" });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    h.seed({ seen: ["non-testid-locator:stale"], renudges: 1 });
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(h.state(), { seen: [], renudges: 0 });
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});
