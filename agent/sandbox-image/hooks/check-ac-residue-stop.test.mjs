// Regression test for check-ac-residue-stop.mjs's run() fail-open fix (final-review Fix Round 2,
// Item 7): run() used to swallow ANY command failure into "" (execSync's own catch block), which
// is indistinguishable from "the command ran and genuinely produced no output" -- for the UNCAPPED
// residue listing specifically, an empty result feeds completed_ac_protection_violations (an
// ABSENCE-IMPLIES-VIOLATION check), so a swallowed failure read as "every completed AC's regression
// test was deleted," a mass false block. The fix makes run() return `null` (a distinct failure
// sentinel) and every call site skip its dependent check rather than proceed with an empty result.
//
// This sandbox has neither `python3` (so the two shelled-out check-hooks, ac_residue_checks.py/
// write_scope_checks.py, can never actually run here) nor, for this test, a git repository at the
// fixture root -- so EVERY run() call site (`git ls-files`/`git diff`) fails simultaneously. Before
// the fix, the capped/uncapped listings would have silently become `""` and the 5th call site
// (changedPaths' own diffOut, inside `if (baselineCommit)`) would have thrown
// (`null.split is not a function`) once run() started returning `null` at all -- a real crash risk
// this test catches directly: the hook must still exit cleanly, never crash, and must report every
// failed data source via reportFailOpen (lib/report-fail-open.mjs's own append-only log).
//
// Run: `node --test agent/sandbox-image/hooks/check-ac-residue-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { SKIP_UNLESS_HOOK_DEPS, failOpens, harness, makeRepo, writeFiles } from "./fixtures/renudge-harness.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const HOOK_PATH = join(HERE, "check-ac-residue-stop.mjs");
const FAIL_OPEN_LOG = ".ai-dev-workflow/hook-fail-opens.jsonl";

function writeFixture(root, relPath, content) {
  const full = join(root, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content);
}

test("check-ac-residue-stop.mjs never crashes when every git/python data source fails, and reports each one", () => {
  const root = mkdtempSync(join(tmpdir(), "aidw-ac-residue-"));
  try {
    // Deliberately NOT a git repo -- every `git ls-files`/`git diff` call site fails, exercising
    // all 5 run() call sites' failure path at once (including the 5th, changedPaths' own diffOut,
    // which the brief's own citation didn't enumerate but which this hook still has).
    writeFixture(root, ".ai-dev-workflow/spec/ledger.json", JSON.stringify({ entries: [] }));

    const env = { ...process.env, AIDW_STAGE: "ac-to-tests", AIDW_BASELINE_COMMIT: "a".repeat(40) };
    const result = spawnSync(process.execPath, [HOOK_PATH], {
      cwd: root,
      env,
      input: JSON.stringify({ cwd: root }),
      encoding: "utf8",
      timeout: 20000,
    });

    assert.equal(result.signal, null, `hook must not be killed/hang; stderr=${result.stderr}`);
    assert.equal(
      result.status, 0,
      `hook must exit cleanly (0 -- no problems found, since every check-hook subprocess also ` +
        `fails without python3) even when every git command fails; got status=${result.status} ` +
        `stderr=${result.stderr}`,
    );
    // The historical crash shape this regression guards against: `TypeError:
    // Cannot read properties of null` / `.split is not a function`, from treating a failed run()
    // result as if it were a genuine string.
    assert.ok(
      !/TypeError|is not a function|Cannot read propert/i.test(result.stderr || ""),
      `hook must not crash on a failed git command; stderr=${result.stderr}`,
    );

    const failOpenPath = join(root, FAIL_OPEN_LOG);
    assert.ok(existsSync(failOpenPath), "every failed data source must be recorded via reportFailOpen");
    const lines = readFileSync(failOpenPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const reasons = lines.map((l) => l.reason).join(" | ");
    // At minimum: the uncapped residue listing and the changed-paths diff both failed here (a
    // non-git cwd) -- the two call sites whose failure previously risked a false block / a crash.
    assert.ok(/uncapped test-file listing/i.test(reasons), reasons);
    assert.ok(/changed-paths diff/i.test(reasons), reasons);
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
});

test("check-ac-residue-stop.mjs exits 0 immediately on a stage it doesn't cover (unaffected by this fix)", () => {
  const root = mkdtempSync(join(tmpdir(), "aidw-ac-residue-"));
  try {
    const env = { ...process.env, AIDW_STAGE: "plan" };
    const result = spawnSync(process.execPath, [HOOK_PATH], {
      cwd: root,
      env,
      input: "",
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(result.status, 0);
    assert.equal(result.signal, null);
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
});

// --- Re-nudge (ruling R3): one session through the first Stop and three active ones, with the real
// ac_residue_checks.py beside the hook. Needs bash, git and python3 (skipped elsewhere).
const LEDGER = JSON.stringify({ entries: [
  { id: "US-0001.1", kind: "acceptance_criterion", status: "active" },
  { id: "US-0002.1", kind: "acceptance_criterion", status: "retired" },
  { id: "US-0003.1", kind: "acceptance_criterion", status: "retired" },
  { id: "US-0004.1", kind: "acceptance_criterion", status: "deferred" },
] });
const unitTest = (ac) => `test('[${ac}] works', () => {\n  expect(run()).toBe(1);\n});\n`;
const unattributed = (...names) => names.map((n) => `test('${n}', () => {\n  expect(fmt('x')).toBe('X');\n});\n`).join("");
const ENV = { AIDW_STAGE: "ac-to-tests" };

test("re-nudge: first F1 blocks, active F1 allows, a new finding re-nudges once, the next one hits the cap", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = makeRepo({
    ".ai-dev-workflow/spec/ledger.json": LEDGER,
    "apps/web/src/notes.test.ts": unitTest("US-0001.1") + unitTest("US-0002.1"),
    "apps/web/src/format.test.ts": unattributed("formats a label"),
  });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    // ac_residue_checks.py's own message -- the helper ran.
    assert.match(r.stderr, /test files still reference retired AC ids.*apps\/web\/src\/notes\.test\.ts: US-0002\.1/);
    assert.match(r.stderr, /1 test declaration\(s\)/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    // Same kind, new count (1 -> 2 unattributed declarations in that file): not a new finding.
    writeFiles(root, { "apps/web/src/format.test.ts": unattributed("formats a label", "parses a label") });
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    writeFiles(root, { "apps/web/src/old.test.ts": unitTest("US-0003.1") });
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /US-0003\.1/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    writeFiles(root, { "apps/web/src/parked.test.ts": unitTest("US-0004.1") });
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(root), 0, "every allow was a real allow, never a fail-open");
  } finally {
    h.cleanup();
  }
});

// --- Uncovered criteria (the gate's ac_tests.coverage): this ticket's eligible criteria, scoped by
// the approved Specification, that no test declaration names.
const SPEC_PATH = ".ai-dev-workflow/03-specification.approved.json";
const spec = (...acs) => JSON.stringify({ user_stories: [{ id: "US-0005", acceptance_criteria: acs.map((id) => ({ id })) }] });
const activeLedger = (...acs) => JSON.stringify({ entries: acs.map((id) => ({ id, kind: "acceptance_criterion", status: "active" })) });
// F3: unattributed tests are a must-fix item (not a "warning"), and a placeholder title is not an id.
test("unattributed: a placeholder it.each title blocks as must-fix and names the placeholder rule", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = makeRepo({
    ".ai-dev-workflow/spec/ledger.json": activeLedger("US-0001.1"),
    "apps/web/src/lib/dal.test.ts":
      "it.each([{ id: 'US-0001.1', status: 200 }])(\"[$id] authorize answers $status\", ({ status }) => {\n  expect(status).toBe(200);\n});\n",
  });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /1 test declaration\(s\) carry no recognisable AC id \(apps\/web\/src\/lib\/dal\.test\.ts\)/);
    assert.match(r.stderr, /the audit rejects a test whose own title has no literal AC id/);
    assert.match(r.stderr, /A placeholder in the title \(`\$id`, `%s`, `\$\{\.\.\.\}`, `\{0\}`\) is not a literal AC id -- write the id in the title string itself/);
    assert.doesNotMatch(r.stderr, /WARNING/);
  } finally {
    h.cleanup();
  }
});


test("uncovered: a criterion no test names blocks, its test allows, a newly uncovered one re-nudges", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = makeRepo({
    [SPEC_PATH]: spec("US-0005.1", "US-0005.2"),
    ".ai-dev-workflow/spec/ledger.json": activeLedger("US-0005.1", "US-0005.2"),
    // A comment naming US-0005.1 is not a test naming it.
    "apps/web/src/b.test.ts": "// US-0005.1 comes next\n" + unitTest("US-0005.2"),
  });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /no test's own name carries US-0005\.1 -- if a test already covers it, put the id in that test's name; otherwise write its tests/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);
    assert.deepEqual(h.state().seen, ["uncovered:US-0005.1"]);

    writeFiles(root, { "apps/web/src/a.test.ts": unitTest("US-0005.1") });
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    rmSync(join(root, "apps/web/src/b.test.ts"));
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /no test's own name carries US-0005\.2 --/);
    assert.ok(!r.stderr.includes("US-0005.1"), r.stderr);
    assert.deepEqual(h.state(), { seen: ["uncovered:US-0005.1", "uncovered:US-0005.2"], renudges: 1 });
    assert.equal(failOpens(root), 0);
  } finally {
    h.cleanup();
  }
});

test("uncovered: a criterion whose only test is past the 60th test file is covered", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const files = {
    [SPEC_PATH]: spec("US-0005.1", "US-0005.2"),
    ".ai-dev-workflow/spec/ledger.json": activeLedger("US-0005.1", "US-0005.2"),
    "apps/web/z/late.test.ts": unitTest("US-0005.2"),
  };
  for (let i = 0; i < 60; i++) files[`apps/web/a/f${String(i).padStart(2, "0")}.test.ts`] = unitTest("US-0005.1");
  const h = harness(HOOK_PATH, makeRepo(files), ENV);
  try {
    const listed = spawnSync("git", ["ls-files", "-co", "--exclude-standard"], { cwd: h.root, encoding: "utf8" }).stdout.split("\n");
    assert.ok(listed.indexOf("apps/web/z/late.test.ts") >= 60, "premise: the covering file is past the 60th");
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(h.state(), { seen: [], renudges: 0 });
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});

test("re-nudge: a stale state is reset by a first Stop that takes the earliest exit", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, makeRepo({ "README.md": "no tests yet\n" }), ENV);
  try {
    h.seed({ seen: ["retired-residue:STALE"], renudges: 1 });
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(h.state(), { seen: [], renudges: 0 });
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});

// --- Stale reworded tests (the gate's ac_tests.modified_tests_rewritten): a test file committed at
// AIDW_BASELINE_COMMIT that names a criterion reworded in AIDW_RUN_ID and that this run left untouched.
const rewordedLedger = (...acs) => JSON.stringify({ entries: [
  ...acs.map((id) => ({ id, kind: "acceptance_criterion", status: "revised", first_seen_run_id: "r0", last_revised_run_id: "r1" })),
  { id: "US-0006.9", kind: "acceptance_criterion", status: "active", first_seen_run_id: "r0", last_revised_run_id: "r0" },
] });
const staleLine = (ac, paths) =>
  `${ac} was reworded by this ticket, but these test files still test it unchanged: ${paths} -- every test of a ` +
  "reworded criterion asserts the NEW wording, or is deleted if it only proves the old behaviour (the gate rejects " +
  "one that still passes against today's code)";
const git = (root, ...args) =>
  spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", ...args], { cwd: root, encoding: "utf8" });
function commitBaseline(root) {
  git(root, "add", "-A");
  git(root, "commit", "-q", "-m", "baseline");
  return git(root, "rev-parse", "HEAD").stdout.trim();
}

test("stale reworded: an untouched test blocks, touching it allows, no AIDW_RUN_ID is no finding", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = makeRepo({
    ".ai-dev-workflow/spec/ledger.json": rewordedLedger("US-0006.1"),
    "apps/api/notes.test.ts": unitTest("US-0006.1"),
    "apps/api/other.test.ts": unitTest("US-0006.9"), // names only an unchanged criterion
  });
  const baseline = commitBaseline(root);
  writeFiles(root, { "apps/api/new.test.ts": unitTest("US-0006.1") }); // untracked: written this run
  const h = harness(HOOK_PATH, root, { ...ENV, AIDW_RUN_ID: "r1", AIDW_BASELINE_COMMIT: baseline });
  const noRunId = harness(HOOK_PATH, root, { ...ENV, AIDW_RUN_ID: "", AIDW_BASELINE_COMMIT: baseline });
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.ok(r.stderr.includes(`- ${staleLine("US-0006.1", "apps/api/notes.test.ts")}\n`), r.stderr);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);
    assert.deepEqual(h.state().seen, ["stale-reworded:US-0006.1:apps/api/notes.test.ts"]);

    writeFiles(root, { "apps/api/notes.test.ts": unitTest("US-0006.1") + "// asserts the new wording\n" });
    r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(h.state(), { seen: [], renudges: 0 });

    git(root, "checkout", "--", "apps/api/notes.test.ts"); // untouched again
    assert.equal(h.stop("first").status, 2, "premise: the file is stale again");
    r = noRunId.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(noRunId.state(), { seen: [], renudges: 0 });
    assert.equal(failOpens(root), 0);
  } finally {
    noRunId.cleanup();
    h.cleanup();
  }
});

test("stale reworded: a test file reverted to the baseline mid-turn re-nudges once", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = makeRepo({
    ".ai-dev-workflow/spec/ledger.json": rewordedLedger("US-0006.1"),
    "apps/api/a.test.ts": unitTest("US-0006.1"),
    "apps/api/b.test.ts": unitTest("US-0006.1"),
  });
  const baseline = commitBaseline(root);
  writeFiles(root, { "apps/api/b.test.ts": unitTest("US-0006.1") + "// rewritten\n" });
  const h = harness(HOOK_PATH, root, { ...ENV, AIDW_RUN_ID: "r1", AIDW_BASELINE_COMMIT: baseline });
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.ok(r.stderr.includes(staleLine("US-0006.1", "apps/api/a.test.ts")), r.stderr);
    assert.deepEqual(h.state().seen, ["stale-reworded:US-0006.1:apps/api/a.test.ts"]);

    writeFiles(root, { "apps/api/a.test.ts": unitTest("US-0006.1") + "// rewritten\n" });
    git(root, "checkout", "--", "apps/api/b.test.ts");
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.ok(r.stderr.includes(staleLine("US-0006.1", "apps/api/b.test.ts")), r.stderr);
    assert.ok(!r.stderr.includes("apps/api/a.test.ts"), r.stderr);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);
    assert.deepEqual(h.state(), {
      seen: ["stale-reworded:US-0006.1:apps/api/a.test.ts", "stale-reworded:US-0006.1:apps/api/b.test.ts"],
      renudges: 1,
    });
    assert.equal(failOpens(root), 0);
  } finally {
    h.cleanup();
  }
});

// --- plan-test: a test file a plan step lists in its `tests` (PlanStep.tests) must exist at Stop.
const PLAN_PATH = ".ai-dev-workflow/04-plan.approved.json";
const planWith = (...tests) =>
  JSON.stringify({ plan_steps: [{ id: "PS-3", description: "d", tests: tests.map(([file, covers]) => ({ file, covers })) }] });

test("plan-test: a listed test file that is missing blocks naming step/file/covers; present allows; unsafe paths ignored", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = makeRepo({
    ".ai-dev-workflow/spec/ledger.json": activeLedger("US-0001.1"),
    [PLAN_PATH]: planWith(
      ["apps/web/src/lib/api.test.ts", "api client sends the bearer token"],
      ["../outside.test.ts", "escapes the repo"],
      ["/abs/x.test.ts", "absolute"],
    ),
  });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /PS-3.*apps\/web\/src\/lib\/api\.test\.ts.*api client sends the bearer token/);
    assert.ok(!r.stderr.includes("outside.test.ts") && !r.stderr.includes("/abs/x"), r.stderr);
    assert.deepEqual(h.state().seen, ["plan-test:apps/web/src/lib/api.test.ts"]);

    writeFiles(root, { "apps/web/src/lib/api.test.ts": unitTest("US-0001.1") });
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
  } finally {
    h.cleanup();
  }
});

// AIDW_WRITE (tool_grant, from the same grant as --tools): the read-only AUDIT turn has no file-edit
// tool, so it is never asked to write a missing plan test; 1 and unset (an older caller) still are.
test("plan-test: AIDW_WRITE=0 (a read-only turn) raises no finding; 1 and unset do", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  delete process.env.AIDW_WRITE; // "unset" means unset, never the caller's own value
  for (const [write, status] of [["0", 0], ["1", 2], [undefined, 2]]) {
    const root = makeRepo({
      ".ai-dev-workflow/spec/ledger.json": activeLedger("US-0001.1"),
      [PLAN_PATH]: planWith(["apps/web/src/lib/api.test.ts", "api client sends the bearer token"]),
    });
    const h = harness(HOOK_PATH, root, write === undefined ? ENV : { ...ENV, AIDW_WRITE: write });
    try {
      const r = h.stop("first");
      assert.equal(r.status, status, `AIDW_WRITE=${write}: ${r.stderr}`);
      assert.equal(/plan step PS-3/.test(r.stderr), status === 2, r.stderr);
    } finally {
      h.cleanup();
    }
  }
});

// Unattributed tests are must-fix only in the files this run changed (since AIDW_BASELINE_COMMIT) or
// left untracked: a pre-existing brownfield test file is never nudged. No baseline: every test file.
test("unattributed: with a baseline, only this run's files are nudged; without one, every file", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const old = unattributed("formats a label");
  const root = makeRepo({ ".ai-dev-workflow/spec/ledger.json": activeLedger("US-0001.1"), "apps/web/src/old.test.ts": old });
  const baseline = commitBaseline(root);
  writeFiles(root, { "apps/web/src/notes.test.ts": unitTest("US-0001.1") }); // this run's own, attributed
  const h = harness(HOOK_PATH, root, { ...ENV, AIDW_BASELINE_COMMIT: baseline });
  const noBaseline = harness(HOOK_PATH, root, { ...ENV, AIDW_BASELINE_COMMIT: "" });
  const badBaseline = harness(HOOK_PATH, root, { ...ENV, AIDW_BASELINE_COMMIT: "not-a-sha" });
  try {
    let r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    for (const fallback of [noBaseline, badBaseline]) {
      r = fallback.stop("first");
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /carry no recognisable AC id \(apps\/web\/src\/old\.test\.ts\)/);
    }
    writeFiles(root, { "apps/web/src/old.test.ts": old + "// touched this run\n", "apps/web/src/new.test.ts": unattributed("parses") });
    r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /2 test declaration\(s\) carry no recognisable AC id \(apps\/web\/src\/new\.test\.ts, apps\/web\/src\/old\.test\.ts\)/);
    assert.equal(failOpens(root), 0);
  } finally {
    badBaseline.cleanup();
    noBaseline.cleanup();
    h.cleanup();
  }
});

test("plan-test: a plan with no tests lists raises no finding", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = makeRepo({ [PLAN_PATH]: JSON.stringify({ plan_steps: [{ id: "PS-1", description: "d" }] }) });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    assert.equal(h.stop("first").status, 0);
  } finally {
    h.cleanup();
  }
});

// changed_this_ticket (diagram_gate): ticket mode's plan carries every earlier ticket's steps, so only a
// step this ticket adds or revises is checked; a plan with no flag at all (approved before the flag)
// checks every step, as before.
test("plan-test: only a step flagged changed_this_ticket is checked; an unflagged plan checks every step", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const step = (id, file, flag) => ({
    id, description: "d", tests: [{ file, covers: `${id} scenario` }],
    ...(flag === undefined ? {} : { changed_this_ticket: flag }),
  });
  for (const [label, steps, expected] of [
    ["flagged missing blocks", [step("PS-1", "apps/a.test.ts", false), step("PS-2", "apps/b.test.ts", true)], ["plan-test:apps/b.test.ts"]],
    ["unflagged missing allows", [step("PS-1", "apps/a.test.ts", false), step("PS-2", "apps/b.test.ts", false)], []],
    ["no flags: every step", [step("PS-1", "apps/a.test.ts"), step("PS-2", "apps/b.test.ts")], ["plan-test:apps/a.test.ts", "plan-test:apps/b.test.ts"]],
  ]) {
    const root = makeRepo({
      ".ai-dev-workflow/spec/ledger.json": activeLedger("US-0001.1"),
      [PLAN_PATH]: JSON.stringify({ plan_steps: steps }),
    });
    const h = harness(HOOK_PATH, root, ENV);
    try {
      const r = h.stop("first");
      assert.equal(r.status, expected.length ? 2 : 0, `${label}: ${r.stderr}`);
      assert.deepEqual(h.state().seen, expected, label);
      assert.equal(/PS-1/.test(r.stderr), expected.includes("plan-test:apps/a.test.ts"), `${label}: ${r.stderr}`);
    } finally {
      h.cleanup();
    }
  }
});
