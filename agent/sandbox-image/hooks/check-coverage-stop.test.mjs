// check-coverage-stop.mjs: the per-AC depth check runs on every minimal-code-to-green turn, with or
// without a coverage contract (ruling P34c -- a greenfield first lap has no contract until verify),
// and a coverage shortfall and a depth shortfall go out in ONE nudge. The hook resolves its python
// helpers next to itself, so these run the mirrored test_quality_checks.py/coverage_parsing.py in
// this directory; they need `python3` and `git` (the combined case also `defusedxml`) and are
// skipped where those aren't runnable (a Windows dev box). Run them in the sandbox image instead:
//   docker run --rm -v "$PWD/agent/sandbox-image/hooks:/h:ro" --entrypoint node <image> --test /h/check-coverage-stop.test.mjs
//
// Run: `node --test agent/sandbox-image/hooks/check-coverage-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { SKIP_UNLESS_HOOK_DEPS, failOpens, harness, makeRepo, writeFiles } from "./fixtures/renudge-harness.mjs";

const HOOK_PATH = join(dirname(fileURLToPath(import.meta.url)), "check-coverage-stop.mjs");
const FAIL_OPEN_LOG = ".ai-dev-workflow/hook-fail-opens.jsonl";
const HAS_PYTHON = spawnSync("python3", ["-c", "pass"]).status === 0;
const HAS_GIT = spawnSync("git", ["--version"]).status === 0;
const HAS_DEFUSEDXML = spawnSync("python3", ["-c", "import defusedxml"]).status === 0;
// The replay runs under the image's flock (the sandbox tree-build lock).
const FLOCK = "/usr/bin/flock";
const TREE_BUILD_LOCK = "/tmp/aidw-tree-build.lock";
const HAS_FLOCK = existsSync(FLOCK);
const SKIP = !(HAS_PYTHON && HAS_GIT) && "needs python3 and git";

const E2E_ONLY = {
  "apps/web/tests/e2e/notes.spec.ts":
    "test('[US-0001.4] lists every note', async ({ page }) => {\n" +
    "  await expect(page.getByTestId('note-list')).toBeVisible();\n});\n",
};
const WITH_UNIT_TESTS = {
  ...E2E_ONLY,
  "apps/web/src/notes.test.ts":
    "test('[US-0001.4] returns every stored note', () => {\n  expect(listNotes(store).length).toBe(150);\n});\n" +
    "test('[US-0001.4] returns the newest note first', () => {\n  expect(listNotes(store)[0].id).toBe('n150');\n});\n",
};

function repo(files) {
  const root = mkdtempSync(join(tmpdir(), "aidw-coverage-stop-"));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  }
  if (HAS_GIT) spawnSync("git", ["init", "-q"], { cwd: root });
  return root;
}

function run(root, input = { cwd: root }) {
  return spawnSync(process.execPath, [HOOK_PATH], {
    cwd: root,
    env: { ...process.env, AIDW_STAGE: "minimal-code-to-green" },
    input: JSON.stringify(input),
    encoding: "utf8",
    timeout: 60000,
  });
}

function withRepo(files, fn) {
  const root = repo(files);
  try {
    fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
}

test("no contract + depth shortfall -> one nudge naming the criterion", { skip: SKIP }, () => {
  withRepo(E2E_ONLY, (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must nudge; stderr=${result.stderr}`);
    assert.match(result.stderr, /US-0001\.4: only 0 test\(s\) below the browser layer/);
    assert.doesNotMatch(result.stderr, /Coverage /);
    assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a real answer is never a fail-open");
  });
});

test("no contract + depth ok -> exit 0", { skip: SKIP }, () => {
  withRepo(WITH_UNIT_TESTS, (root) => {
    const result = run(root);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a real answer is never a fail-open");
  });
});

test("a test file past the 60th listed one still counts (R4's per-AC listing)", { skip: SKIP }, () => {
  const fillers = Object.fromEntries(
    Array.from({ length: 60 }, (_, i) => [`apps/web/src/f${String(i).padStart(2, "0")}.test.ts`, "export const x = 1;\n"]),
  );
  withRepo({ ...fillers, ...E2E_ONLY }, (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must nudge; stderr=${result.stderr}`);
    assert.match(result.stderr, /US-0001\.4: only 0 test\(s\) below the browser layer/);
  });
});

test("coverage AND depth shortfalls -> both in ONE nudge", { skip: SKIP || (!HAS_DEFUSEDXML && "needs defusedxml") || (!HAS_FLOCK && "needs flock") }, () => {
  const xml =
    '<coverage lines-covered="5" lines-valid="10" branches-covered="1" branches-valid="2"><packages><package><classes>' +
    '<class filename="src/notes.ts" line-rate="0.5" branch-rate="0.5"/></classes></package></packages></coverage>';
  const contract = { entries: [{ command: `printf '%s' '${xml}' > cov.xml`, artifact: "cov.xml", format: "cobertura" }] };
  withRepo({ ...E2E_ONLY, ".ai-dev-workflow/coverage-commands.json": JSON.stringify(contract) }, (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must nudge; stderr=${result.stderr}`);
    assert.match(result.stderr, /Coverage 50\.0%\/50\.0% \(line\/branch\) is below/);
    assert.match(result.stderr, /US-0001\.4: only 0 test\(s\) below the browser layer/);
  });
});

// A contract counts only if EVERY entry replays cleanly (coverage_parsing.judge_entry, the gate's
// own rule): one broken entry blocks naming it, and the rate is never taken from the others.
const FULL = JSON.stringify({ total: { lines: { total: 10, covered: 10 }, branches: { total: 2, covered: 2 } } });
const WEB_OK = { root: "apps/web", command: `printf '%s' '${FULL}' > web.json`, artifact: "apps/web/web.json", format: "istanbul-json-summary" };
const COV_SKIP = SKIP || (!HAS_DEFUSEDXML && "needs defusedxml") || (!HAS_FLOCK && "needs flock");

function withContract(entries, fn) {
  withRepo({ ...WITH_UNIT_TESTS, ".ai-dev-workflow/coverage-commands.json": JSON.stringify({ entries }) }, fn);
}

test("one fresh same-named file elsewhere -> judged on it, the contract replays deterministically", { skip: COV_SKIP }, () => {
  // dotnet's XPlat collector (and coverlet) write the report to a run-varying path, never the pinned
  // one; a single fresh same-named file is judged in the declared artifact's place, so the contract
  // replays without a model re-pinning a path that changes every run.
  const misplaced = { root: "", command: `mkdir -p out/sub && printf '%s' '${FULL}' > out/sub/cov.json`, artifact: "cov.json", format: "istanbul-json-summary" };
  withContract([misplaced, WEB_OK], (root) => {
    const result = run(root);
    assert.equal(result.status, 0, `must pass, judged on the fresh namesake; stderr=${result.stderr}`);
    assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a clean verdict is never a fail-open");
  });
});

test("two fresh same-named files elsewhere -> ambiguous, blocks naming where they went", { skip: COV_SKIP }, () => {
  // More than one candidate: the hook will not guess which is the report, so it stays a broken entry
  // the fixer resolves (its command, or its declared path).
  const twoPlaces = { root: "", command: `mkdir -p a b && printf '%s' '${FULL}' > a/cov.json && printf '%s' '${FULL}' > b/cov.json`, artifact: "cov.json", format: "istanbul-json-summary" };
  withContract([twoPlaces, WEB_OK], (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must block; stderr=${result.stderr}`);
    assert.match(result.stderr, /\(artifact cov\.json\): no artifact at its declared path; this run wrote a file with that name at /);
    assert.doesNotMatch(result.stderr, /Coverage \d/, "no rate from the clean half");
    assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a broken entry is a verdict, never a fail-open");
  });
});

test("one unparseable same-named file elsewhere -> blocks as unparseable", { skip: COV_SKIP }, () => {
  const badNamesake = { root: "", command: `mkdir -p out && printf 'not json' > out/cov.json`, artifact: "cov.json", format: "istanbul-json-summary" };
  withContract([badNamesake, WEB_OK], (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must block; stderr=${result.stderr}`);
    assert.match(result.stderr, /\(artifact cov\.json\): unparseable artifact: /);
  });
});

test("one artifact unparseable -> blocks naming it", { skip: COV_SKIP }, () => {
  const garbled = { root: "", command: "printf 'not json' > bad.json", artifact: "bad.json", format: "istanbul-json-summary" };
  withContract([WEB_OK, garbled], (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must block; stderr=${result.stderr}`);
    assert.match(result.stderr, /\(artifact bad\.json\): unparseable artifact: artifact failed to parse as istanbul json-summary/);
  });
});

test("one command exits non-zero -> blocks naming it, even with a fresh artifact", { skip: COV_SKIP }, () => {
  const failing = { root: "", command: `printf '%s' '${FULL}' > ok.json; exit 1`, artifact: "ok.json", format: "istanbul-json-summary" };
  withContract([WEB_OK, failing], (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must block; stderr=${result.stderr}`);
    assert.match(result.stderr, /\(artifact ok\.json\): exited 1/);
  });
});

// Spec 2026-10-21 Goal 8: a test tagged [config:NAME] for a setting a test run gets no value for (a
// secret, an unconfirmed AI-proposed value, a blank one -- the platform's names snapshot) is
// expected to fail. The nudge still names the broken entry, and adds the caveat: leave those failing.
const SNAPSHOT_PATH = "agent-work/config-names.json";
const SNAPSHOT = JSON.stringify([
  { name: "EMAIL_API_KEY", kind: "secret", purpose: "", required_at_startup: false, proposed: false },
  { name: "PAGE_SIZE", kind: "value", purpose: "", required_at_startup: false, proposed: false, value: "20" },
]);
const EXITS_1 = { root: "", command: `printf '%s' '${FULL}' > ok.json; exit 1`, artifact: "ok.json", format: "istanbul-json-summary" };
const CAVEAT = /Tests tagged \[config:NAME\] for a blank or unconfirmed setting \(EMAIL_API_KEY\) are expected to fail/;

function withTagged(files, fn) {
  withRepo({ ...WITH_UNIT_TESTS, [SNAPSHOT_PATH]: SNAPSHOT, ...files,
    ".ai-dev-workflow/coverage-commands.json": JSON.stringify({ entries: [WEB_OK, EXITS_1] }) }, fn);
}

test("a failing entry, a test tagged for a blank setting -> the nudge carries the leave-them-failing caveat", { skip: COV_SKIP }, () => {
  withTagged({ "apps/web/src/mail.test.ts": "test('[US-0001.4][config:EMAIL_API_KEY] sends the receipt', () => {\n  expect(send()).toBe(true);\n});\n" }, (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must block; stderr=${result.stderr}`);
    assert.match(result.stderr, /\(artifact ok\.json\): exited 1/, "the nudge itself stays");
    assert.match(result.stderr, CAVEAT);
    assert.match(result.stderr, /may fail or skip itself while the value is missing/);
    assert.match(result.stderr, /never weaken, stub or fake an assertion/);
    assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a verdict, never a fail-open");
  });
});

test("a failing entry, no tag for a blank setting -> the message is unchanged", { skip: COV_SKIP }, () => {
  for (const files of [{}, { "apps/web/src/page.test.ts": "test('[US-0001.4][config:PAGE_SIZE] pages', () => {});\n" }]) {
    withTagged(files, (root) => {
      const result = run(root);
      assert.equal(result.status, 2, `must block; stderr=${result.stderr}`);
      assert.match(result.stderr, /\(artifact ok\.json\): exited 1/);
      assert.doesNotMatch(result.stderr, /expected to fail/, "no caveat: nothing tagged waits on a blank setting");
    });
  }
});

test("an entry whose root does not exist -> blocks with its own non-zero exit, as at the gate", { skip: COV_SKIP }, () => {
  const rootless = { root: "apps/missing", command: `printf '%s' '${FULL}' > x.json`, artifact: "apps/missing/x.json", format: "istanbul-json-summary" };
  withContract([WEB_OK, rootless], (root) => {
    const result = run(root);
    assert.equal(result.status, 2, `must block; stderr=${result.stderr}`);
    assert.match(result.stderr, /coverage contract entry \[apps\/missing\] `printf .*` \(artifact apps\/missing\/x\.json\): exited 1/);
    assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a missing root is the entry's verdict, never a fail-open");
  });
});

test("every command exits 0 and leaves nothing anywhere -> fails open, as the gate re-discovers", { skip: COV_SKIP }, () => {
  const silent = (dir) => ({ root: dir, command: "true", artifact: `${dir}/none.json`, format: "istanbul-json-summary" });
  withContract([silent("apps/web"), silent("apps/web/src")], (root) => {
    const result = run(root);
    assert.equal(result.status, 0, result.stderr);
    assert.match(readFileSync(join(root, FAIL_OPEN_LOG), "utf8"), /the gate re-discovers this contract/);
  });
});

test("both entries clean and over threshold -> exit 0", { skip: COV_SKIP }, () => {
  const other = { root: "", command: `printf '%s' '${FULL}' > ok.json`, artifact: "ok.json", format: "istanbul-json-summary" };
  withContract([other, WEB_OK], (root) => {
    const result = run(root);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a real answer is never a fail-open");
  });
});

test("the replay takes the sandbox's tree-build lock: it waits for another holder, then runs", { skip: COV_SKIP }, () => {
  const holder = spawn(FLOCK, [TREE_BUILD_LOCK, "sleep", "4"], { stdio: "ignore" });
  try {
    // Until the holder has it: a non-blocking try fails only while the lock is held.
    const until = Date.now() + 5000;
    while (spawnSync(FLOCK, ["-n", TREE_BUILD_LOCK, "true"]).status === 0 && Date.now() < until);
    withContract([WEB_OK], (root) => {
      const started = Date.now();
      const result = run(root);
      assert.equal(result.status, 0, result.stderr);
      assert.ok(Date.now() - started >= 2500, `the replay waited for the holder (${Date.now() - started} ms)`);
      assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a wait that ends in time is a real answer");
    });
  } finally {
    holder.kill();
  }
});

test("exit 75 (the lock wait ran out: the command never ran) -> fails open, never blocks, no later entry run", { skip: COV_SKIP }, () => {
  // flock -E 75 is how a wait that ran out reads; a command exiting 75 itself reads the same way.
  const neverRan = { root: "", command: "exit 75", artifact: "none.json", format: "istanbul-json-summary" };
  const later = { root: "", command: "touch later-ran", artifact: "later.json", format: "istanbul-json-summary" };
  withContract([neverRan, later], (root) => {
    const result = run(root);
    assert.equal(result.status, 0, result.stderr);
    assert.match(readFileSync(join(root, FAIL_OPEN_LOG), "utf8"), /build lock for 60s, so this never ran: exit 75/);
    assert.ok(!existsSync(join(root, "later-ran")), "a later entry would wait as long: never run");
  });
});

test("active Stop without session_id -> exit 0", () => {
  withRepo(E2E_ONLY, (root) => {
    const result = run(root, { cwd: root, stop_hook_active: true });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, "");
  });
});

// --- Re-nudge (ruling R3): the first Stop blocks on coverage OR depth and records only the depth
// findings; an active Stop skips the replay (it has side effects) and re-checks depth only.
const HOOK_ENV = { AIDW_STAGE: "minimal-code-to-green" };
const ABSENCE_FIRST_UNIT = {
  "apps/web/src/empty.test.ts":
    "test('[US-0001.4] hides the empty state', () => {\n  expect(screen.queryByTestId('empty')).toBeNull();\n});\n",
};
const CLEAN_UNIT = {
  "apps/web/src/count.test.ts":
    "test('[US-0001.4] counts every note', () => {\n  expect(listNotes(store).length).toBe(150);\n});\n",
};
const ANOTHER_E2E_ONLY = {
  "apps/web/tests/e2e/tags.spec.ts":
    "test('[US-0002.1] lists every tag', async ({ page }) => {\n  await expect(page.getByTestId('tag-list')).toBeVisible();\n});\n",
};
const SHORT_XML =
  '<coverage lines-covered="5" lines-valid="10" branches-covered="1" branches-valid="2"><packages><package><classes>' +
  '<class filename="src/notes.ts" line-rate="0.5" branch-rate="0.5"/></classes></package></packages></coverage>';
const SHORT_CONTRACT = JSON.stringify({
  entries: [{ command: `echo ran >> replay-marker.txt; printf '%s' '${SHORT_XML}' > cov.xml`, artifact: "cov.xml", format: "cobertura" }],
});

test("re-nudge: first D blocks, a kept D uses the one re-nudge (the gate rejects it), then the cap holds", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, makeRepo(E2E_ONLY), HOOK_ENV);
  const root = h.root;
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /US-0001\.4: only 0 test\(s\) below the browser layer/, "the helper's own shortfall");
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /US-0001\.4: only 0 test\(s\) below the browser layer/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    // Same kind, new count (0 -> 1 test below the browser layer, still short), then a new kind: the cap holds.
    writeFiles(root, CLEAN_UNIT);
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    writeFiles(root, ABSENCE_FIRST_UNIT);
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(root), 0, "every allow was a real allow, never a fail-open");
  } finally {
    h.cleanup();
  }
});

test("re-nudge: coverage short + depth D blocks; the active Stop with the same D re-nudges on depth alone and never replays", { skip: COV_SKIP }, () => {
  const h = harness(HOOK_PATH, makeRepo({ ...E2E_ONLY, ".ai-dev-workflow/coverage-commands.json": SHORT_CONTRACT }), HOOK_ENV);
  const marker = join(h.root, "replay-marker.txt");
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /Coverage 50\.0%\/50\.0%/);
    assert.match(r.stderr, /US-0001\.4: only 0 test\(s\) below the browser layer/);
    assert.ok(existsSync(marker), "the first Stop replays the contract");
    assert.deepEqual(h.state().seen, ["below-browser:US-0001.4"], "only the depth findings are stored");

    rmSync(marker);
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /US-0001\.4: only 0 test\(s\) below the browser layer/);
    assert.doesNotMatch(r.stderr, /Coverage 50\.0%/, "an active Stop judges depth only");
    assert.ok(!existsSync(marker), "an active Stop never replays the contract");
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});

test("re-nudge: coverage-only first block, then a new depth finding at an active Stop blocks", { skip: COV_SKIP }, () => {
  const h = harness(HOOK_PATH, makeRepo({ ...WITH_UNIT_TESTS, ".ai-dev-workflow/coverage-commands.json": SHORT_CONTRACT }), HOOK_ENV);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /Coverage 50\.0%\/50\.0%/);
    assert.doesNotMatch(r.stderr, /acceptance criteria have test-depth shortfalls/);

    writeFiles(h.root, ANOTHER_E2E_ONLY);
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /US-0002\.1: only 0 test\(s\) below the browser layer/);
    assert.doesNotMatch(r.stderr, /Coverage \d/, "no replay at an active Stop");
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);
  } finally {
    h.cleanup();
  }
});

test("re-nudge: a stale state is reset by a first Stop that takes the earliest exit", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, makeRepo({ "README.md": "no tests yet\n" }), HOOK_ENV);
  try {
    h.seed({ seen: ["below-browser:STALE"], renudges: 1 });
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(h.state(), { seen: [], renudges: 0 });
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});
