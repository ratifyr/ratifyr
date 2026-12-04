// lib/stop-hook.mjs: a python helper that can't answer records the very fail-open reason each hook
// logged before the plumbing was shared (exit_nodes.py reads them into the run report), a helper that
// answers is handed the payload and the mode, and a platform-owned JSON file reads as undefined when
// absent or unparseable.
//
// Run: `node --test agent/sandbox-image/hooks/stop-hook.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readRepoJson, runPyCheck, runPyCheckOnFiles } from "./lib/stop-hook.mjs";
import { skipUnless } from "./fixtures/stop-hook-cases.mjs";

/** Runs `body(root, reasons)` in a fresh directory holding three helpers -- one that fails, one that
 * prints junk, one that echoes its mode and payload -- where `reasons()` reads the fail-opens logged so far. */
function withHelpers(body) {
  const root = mkdtempSync(join(tmpdir(), "aidw-stop-hook-"));
  try {
    writeFileSync(join(root, "fail_check.py"), "import sys\nsys.exit(1)\n");
    writeFileSync(join(root, "junk_check.py"), "print('not json')\n");
    writeFileSync(join(root, "echo_check.py"), "import sys, json\nprint(json.dumps({'flag': sys.argv[1], 'got': json.load(sys.stdin)}))\n");
    const reasons = () => {
      try {
        return readFileSync(join(root, ".ai-dev-workflow/hook-fail-opens.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l).reason);
      } catch {
        return [];
      }
    };
    body(root, reasons);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("a helper that can't answer logs the hooks' own wording for each failure style", { skip: skipUnless(["python3"]) }, () => {
  withHelpers((root, reasons) => {
    const cases = [
      ["fail_check.py", {}, "fail_check.py subprocess failed, timed out, or produced no output"],
      ["junk_check.py", {}, "unparsable junk_check.py output"],
      ["fail_check.py", { failure: "long" }, "fail_check.py subprocess failed, timed out, or produced no output"],
      ["junk_check.py", { failure: "long" }, "junk_check.py subprocess failed, timed out, or returned unparsable output"],
      ["fail_check.py", { failure: "usable" }, "fail_check.py subprocess failed, timed out, or produced no usable output"],
      ["junk_check.py", { failure: "usable" }, "junk_check.py subprocess failed, timed out, or produced no usable output"],
      ["fail_check.py", { note: " (AC depth check)" }, "fail_check.py subprocess failed, timed out, or produced no output (AC depth check)"],
      ["junk_check.py", { note: " (AC depth check)" }, "unparsable junk_check.py output (AC depth check)"],
    ];
    for (const [script, options, want] of cases) {
      assert.equal(runPyCheck("h", "s", root, join(root, script), {}, options), undefined);
      assert.equal(reasons().at(-1), want);
    }
  });
});

test("a helper that answers gets the payload on stdin and the mode flag; no readable file never calls it", { skip: skipUnless(["python3"]) }, () => {
  withHelpers((root, reasons) => {
    const echo = join(root, "echo_check.py");
    assert.deepEqual(runPyCheck("h", "s", root, echo, [1]), { flag: "--check-hook", got: [1] });
    assert.deepEqual(runPyCheck("h", "s", root, echo, { a: 1 }, { flag: "--render-hook", maxBuffer: 1024 }), { flag: "--render-hook", got: { a: 1 } });
    writeFileSync(join(root, "t.txt"), "hello");
    assert.deepEqual(runPyCheckOnFiles("h", "s", root, echo, ["t.txt", "missing.txt"]).got, { "t.txt": "hello" });
    assert.equal(runPyCheckOnFiles("h", "s", root, join(root, "fail_check.py"), ["missing.txt"]), undefined);
    assert.deepEqual(reasons(), [], "nothing failed open");
  });
});

test("a platform-owned JSON file: absent reads as undefined silently, unparseable as undefined with a fail-open", () => {
  withHelpers((root, reasons) => {
    assert.equal(readRepoJson("h", "s", root, "absent.json"), undefined);
    assert.deepEqual(reasons(), []);
    writeFileSync(join(root, "bad.json"), "{");
    assert.equal(readRepoJson("h", "s", root, "bad.json"), undefined);
    assert.deepEqual(reasons(), ["unreadable or invalid JSON: bad.json"]);
    writeFileSync(join(root, "good.json"), '{"a": [1]}');
    assert.deepEqual(readRepoJson("h", "s", root, "good.json"), { a: [1] });
  });
});
