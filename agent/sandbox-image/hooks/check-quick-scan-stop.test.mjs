// check-quick-scan-stop.mjs's stage scoping: it runs in ac-to-tests too (live 2026-10-22, Task 8 run a:
// a clear-text-protocol URL in a spec file ac-to-tests wrote was first seen in MCTG, whose prompt
// forbids editing tests), reporting ONLY findings in test files there; MCTG still reports every one.
// Needs bash, git, python3 and bandit (skipped elsewhere); run it in the sandbox image as `agent`.
//
// Run: `node --test agent/sandbox-image/hooks/check-quick-scan-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runHook, skipUnless } from "./fixtures/stop-hook-cases.mjs";

const HOOK = fileURLToPath(new URL("./check-quick-scan-stop.mjs", import.meta.url));

const SKIP = skipUnless(["quick_scan.py", "bash", "bandit"]);
const BAD = "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n";
delete process.env.AIDW_WRITE; // "unset" below means unset, never the caller's own value
const run = (stage, files, env = {}) =>
  runHook({ hook: "check-quick-scan-stop.mjs", env: { AIDW_STAGE: stage, ...env }, files: { "agent-work/.keep": "", ...files } });

// AIDW_WRITE (tool_grant, from the same grant as --tools): a turn with no file-edit tool -- the
// read-only ac-to-tests or MCTG AUDIT turn -- can fix nothing, so the hook allows without scanning or
// formatting; 1 and unset (an older caller) keep the scan.
test("AIDW_WRITE=0 (a read-only turn) allows; 1 and unset still block", { skip: SKIP }, () => {
  for (const stage of ["ac-to-tests", "minimal-code-to-green"]) {
    const files = { "tests/test_app.py": BAD };
    const ro = run(stage, files, { AIDW_WRITE: "0" });
    assert.equal(ro.status, 0, `${stage} AIDW_WRITE=0: ${ro.stderr}`);
    assert.equal(ro.stderr, "", "no fail-open, no nudge");
    for (const write of [{ AIDW_WRITE: "1" }, {}]) {
      const r = run(stage, files, write);
      assert.equal(r.status, 2, `${stage} ${JSON.stringify(write)}: ${r.stderr}`);
      assert.match(r.stderr, /test_app\.py/);
    }
  }
});

test("ac-to-tests: a finding in a test file blocks, naming it", { skip: SKIP }, () => {
  const r = run("ac-to-tests", { "tests/test_app.py": BAD });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /test_app\.py/);
});

test("ac-to-tests: a finding in a non-test file is not this stage's to fix", { skip: SKIP }, () => {
  const r = run("ac-to-tests", { "app.py": BAD });
  assert.equal(r.status, 0, r.stderr);
});

test("an unrelated stage allows even with a finding in a test file", { skip: SKIP }, () => {
  const r = run("plan", { "tests/test_app.py": BAD });
  assert.equal(r.status, 0, r.stderr);
});

test("minimal-code-to-green still reports a finding in a non-test file", { skip: SKIP }, () => {
  const r = run("minimal-code-to-green", { "app.py": BAD });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /app\.py/);
});

// ac-to-tests with AIDW_BASELINE_COMMIT: `old` is committed (then HEAD is the baseline), `fresh` is
// written afterwards, i.e. this run's own writes.
function runWithBaseline(old, fresh) {
  const root = mkdtempSync(join(tmpdir(), "aidw-quick-scan-"));
  const put = (files) => {
    for (const [rel, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true });
      writeFileSync(join(root, rel), content);
    }
  };
  const git = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...a], { cwd: root, encoding: "utf8" });
  try {
    put({ "agent-work/.keep": "", ...old });
    git("init", "-q");
    git("add", "-A");
    git("commit", "-q", "-m", "base");
    const baseline = git("rev-parse", "HEAD").stdout.trim();
    put(fresh);
    return spawnSync(process.execPath, [HOOK], {
      cwd: root, encoding: "utf8", timeout: 280000,
      env: { ...process.env, AIDW_STAGE: "ac-to-tests", AIDW_BASELINE_COMMIT: baseline },
      input: JSON.stringify({ cwd: root, stop_hook_active: false }),
    });
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
}

test("ac-to-tests with a baseline: a test file committed before it is not this run's to fix", { skip: SKIP }, () => {
  const r = runWithBaseline({ "tests/test_old.py": BAD }, {});
  assert.equal(r.status, 0, r.stderr);
});

test("ac-to-tests with a baseline: the same finding in a file written this run blocks", { skip: SKIP }, () => {
  const r = runWithBaseline({ "tests/test_old.py": BAD }, { "tests/test_new.py": BAD });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /test_new\.py/);
  assert.doesNotMatch(r.stderr, /test_old\.py/);
});

test("ac-to-tests: a .NET Tests/ or E2E/ folder is a test path whatever its case", { skip: SKIP }, () => {
  for (const f of ["Tests/helper.py", "E2E/helper.py", "Api.Tests/helper.py"]) {
    const r = run("ac-to-tests", { [f]: BAD });
    assert.equal(r.status, 2, `${f}: ${r.stderr}`);
  }
});

test("ac-to-tests: src/latest.py and attestation.py are application files, not test files", { skip: SKIP }, () => {
  const r = run("ac-to-tests", { "src/latest.py": BAD, "attestation.py": BAD });
  assert.equal(r.status, 0, r.stderr);
});
