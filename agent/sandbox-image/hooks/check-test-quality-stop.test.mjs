// check-test-quality-stop.mjs's re-nudge (ruling R3): the real hook, the mirrored
// test_quality_checks.py beside it, one session through the first Stop and three active ones.
// Needs bash, git and python3 (skipped elsewhere); run it in the sandbox image:
//   docker run --rm -v "$PWD/agent/sandbox-image/hooks:/h:ro" --entrypoint node <image> --test /h/check-test-quality-stop.test.mjs
//
// Run: `node --test agent/sandbox-image/hooks/check-test-quality-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { SKIP_UNLESS_HOOK_DEPS as SKIP, failOpens, harness, makeRepo, writeFiles } from "./fixtures/renudge-harness.mjs";

const HOOK_PATH = fileURLToPath(new URL("./check-test-quality-stop.mjs", import.meta.url));
const ENV = { AIDW_STAGE: "ac-to-tests" };
const ABSENCE_FIRST = {
  "apps/web/tests/e2e/banner.spec.ts":
    "test('[US-0001.1] hides the banner', async ({ page }) => {\n  await expect(page.getByTestId('banner')).toHaveCount(0);\n});\n",
};
const FIAT = { "apps/web/src/cart.test.ts": "test('[US-0002.1] totals the cart', () => {\n  expect(true).toBe(false);\n});\n" };
// Padding: asserting tests of one criterion with one assertion target, bodies too different to be
// near-duplicates. A 4th one raises the count in the message, never the finding.
const PADDED = [
  "test('[US-0009.2] adds two small numbers', () => {\n  expect(add(1, 1)).toBe(2);\n});\n",
  "test('[US-0009.2] adds after seeding the ledger', () => {\n  const ledger = seedLedger({ rows: 3, owner: 'ana' });\n  ledger.close();\n  audit.record('seeded');\n  expect(add(1, 2)).toBe(3);\n});\n",
  "test('[US-0009.2] adds inside a retried transaction', async () => {\n  await withRetry(async (tx) => { tx.begin(); tx.commit(); });\n  metrics.flush();\n  expect(add(2, 2)).toBe(4);\n});\n",
  "test('[US-0009.2] adds once the cache is warm', async () => {\n  cache.warm(['a', 'b']);\n  await scheduler.drain();\n  clock.tick(500);\n  expect(add(3, 3)).toBe(6);\n});\n",
];
const padded = (n) => ({ "apps/web/src/calc.test.ts": PADDED.slice(0, n).join("") });
const ANOTHER_ABSENCE_FIRST = {
  "apps/web/tests/e2e/toast.spec.ts":
    "test('[US-0003.1] hides the toast', async ({ page }) => {\n  await expect(page.getByTestId('toast')).not.toBeVisible();\n});\n",
};

test("first F1 blocks, active F1 allows, a new finding re-nudges once, the next one hits the cap", { skip: SKIP }, () => {
  const root = makeRepo({ ...ABSENCE_FIRST, ...padded(3) });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    // The helper's own test label -- only test_quality_checks.py produces it.
    assert.match(r.stderr, /apps\/web\/tests\/e2e\/banner\.spec\.ts :: test\('\[US-0001\.1\] hides the banner'/);
    assert.match(r.stderr, /US-0009\.2: 3 asserting test\(s\)/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    // Same kind, new count (3 -> 4 asserting tests): not a new finding.
    writeFiles(root, padded(4));
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    writeFiles(root, FIAT);
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /totals the cart/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    writeFiles(root, ANOTHER_ABSENCE_FIRST);
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(root), 0, "every allow was a real allow, never a fail-open");
  } finally {
    h.cleanup();
  }
});

test("a catch-all refusal assertion blocks, its fix allows, a new one in another test re-nudges", { skip: SKIP }, () => {
  const ACTIONS = "apps/web/src/app/actions.test.ts";
  const refuses = (assertion) => `test('[US-0006.2] refuses a stranger', async () => {\n  ${assertion}\n});\n`;
  const root = makeRepo({ [ACTIONS]: refuses("await expect(deleteNote('n1')).rejects.toThrow();") });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /actions\.test\.ts :: test\('\[US-0006\.2\] refuses a stranger'/);
    assert.match(r.stderr, /Assert WHICH error/);
    assert.deepEqual(h.state().seen, [`catch-all-throw:${ACTIONS} :: test('[US-0006.2] refuses a stranger', async () => {`]);

    writeFiles(root, { [ACTIONS]: refuses("await expect(deleteNote('n1')).rejects.toThrow('Unauthorized');") });
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    const another = "test('[US-0003.2] refuses a viewer', async () => {\n  await expect(renameNote('n1')).rejects.toThrow();\n});\n";
    writeFiles(root, { [ACTIONS]: refuses("await expect(deleteNote('n1')).rejects.toThrow('Unauthorized');") + another });
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /\[US-0003\.2\] refuses a viewer/);
    assert.doesNotMatch(r.stderr, /US-0006\.2/, "the fixed test is no longer a finding");
    assert.equal(failOpens(root), 0);
  } finally {
    h.cleanup();
  }
});

test("catch-all: a committed pre-existing test is not reported; a new one, or one changed since the baseline, is", { skip: SKIP }, () => {
  const LEGACY = "apps/web/src/legacy.test.ts";
  const ACTIONS = "apps/web/src/app/actions.test.ts";
  const refuses = (id) => `test('[${id}] refuses', async () => {\n  await expect(act()).rejects.toThrow();\n});\n`;
  const root = makeRepo({ [LEGACY]: refuses("US-0001.1") });
  const git = (...args) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...args], { cwd: root, encoding: "utf8" });
  git("add", "-A");
  git("commit", "-qm", "brownfield");
  const h = harness(HOOK_PATH, root, { ...ENV, AIDW_BASELINE_COMMIT: git("rev-parse", "HEAD").stdout.trim() });
  try {
    let r = h.stop("first");
    assert.equal(r.status, 0, `the repo's own committed test is not this run's: ${r.stderr}`);

    writeFiles(root, { [ACTIONS]: refuses("US-0006.2") });
    r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.deepEqual(h.state().seen, [`catch-all-throw:${ACTIONS} :: test('[US-0006.2] refuses', async () => {`]);

    // Committed during the run, then the legacy file edited too: both differ from the baseline.
    git("add", "-A");
    git("commit", "-qm", "draft");
    writeFiles(root, { [LEGACY]: refuses("US-0001.1") + "// touched\n" });
    r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.deepEqual(h.state().seen, [
      `catch-all-throw:${ACTIONS} :: test('[US-0006.2] refuses', async () => {`,
      `catch-all-throw:${LEGACY} :: test('[US-0001.1] refuses', async () => {`,
    ]);
    assert.equal(failOpens(root), 0);
  } finally {
    h.cleanup();
  }
});

test("past the 60th listed file: ac_depth counts it, the unscoped checks don't report it (C7)", { skip: SKIP }, () => {
  const fillers = Object.fromEntries(
    Array.from({ length: 60 }, (_, i) => [`apps/web/src/a${String(i).padStart(2, "0")}.test.ts`, "export const x = 1;\n"]),
  );
  // One file, listed 61st: a fiat stub naming US-0002.1 and US-0009.2's padding.
  const late = { "apps/web/src/cart.test.ts": FIAT["apps/web/src/cart.test.ts"] + padded(3)["apps/web/src/calc.test.ts"] };
  const root = makeRepo({ ...fillers, ...late });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /US-0009\.2: 3 asserting test\(s\)/);
    assert.doesNotMatch(r.stderr, /totals the cart|fail by fiat/);
    assert.deepEqual(h.state().seen, ["padding:US-0009.2"], "no fiat: key from past the 60th file");
  } finally {
    h.cleanup();
  }
});

test("a listing past its time limit fails open, without waiting on git", { skip: SKIP }, () => {
  const root = makeRepo(FIAT);
  writeFiles(root, { "fake-bin/git": "#!/bin/sh\nexec sleep 30\n" });
  chmodSync(join(root, "fake-bin/git"), 0o755);
  const h = harness(HOOK_PATH, root, { ...ENV, PATH: `${join(root, "fake-bin")}:${process.env.PATH}` });
  try {
    const started = Date.now();
    const r = h.stop("first");
    const took = Date.now() - started;
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(root), 1);
    assert.ok(took >= 7000 && took < 20000, `took ${took} ms: the listing's own limit, not git's 30 s`);
  } finally {
    h.cleanup();
  }
});

test("a stale state is reset by a first Stop that takes the earliest exit", { skip: SKIP }, () => {
  const root = makeRepo({ "README.md": "no tests yet\n" });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    h.seed({ seen: ["absence-first:stale"], renudges: 1 });
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(h.state(), { seen: [], renudges: 0 });
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});
