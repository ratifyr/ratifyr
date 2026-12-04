// lib/test-listing.mjs (ruling R4): the JS copy of AC_MENTION_ERE equals the Python constant in
// test_quality_checks.py (resolved by pyHelper: next to the hook in the image, agent/src/gates/ in a
// checkout), and the union -- the real bash + git listing -- is the first 60 test files plus every one
// naming an AC, and nothing else. Needs bash and git (skipped elsewhere); run it in the sandbox image:
//   docker run --rm --user agent -v "$PWD/agent/sandbox-image/hooks:/h:ro" --entrypoint sh <image> -c 'node --test /h/*.test.mjs'
//
// Run: `node --test agent/sandbox-image/hooks/test-listing.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { execSync, spawnSync } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { AC_MENTION_ERE, TEST_FILE_LISTING, listPerAcTestFiles } from "./lib/test-listing.mjs";
import { makeRepo, writeFiles } from "./fixtures/renudge-harness.mjs";
import { pyHelper } from "./lib/py-helper.mjs";

const SKIP = !(existsSync("/bin/bash") && spawnSync("git", ["--version"]).status === 0) && "needs bash and git";
const AC_FILES = ["tests/t60.test.ts", "tests/t61.test.ts"];
const NAMED = "test('[US-0001.1] counts every note', () => { expect(count()).toBe(1); });\n";

test("AC_MENTION_ERE is test_quality_checks.py's constant", () => {
  const py = readFileSync(pyHelper("test_quality_checks.py", import.meta.url), "utf8");
  assert.equal(AC_MENTION_ERE, py.match(/^AC_MENTION_ERE = "(.*)"$/m)?.[1]);
});

test("the union is the first 60 plus every AC-naming test file, and nothing else", { skip: SKIP }, () => {
  const files = {};
  for (let i = 0; i < 62; i++) {
    const path = `tests/t${String(i).padStart(2, "0")}.test.ts`;
    files[path] = AC_FILES.includes(path) ? NAMED : "export const x = 1;\n";
  }
  for (const path of [".ai-dev-workflow/spec/ledger.json", "apps/api/Notes.cs", "agent-work/r.json"]) {
    files[path] = '{"id": "US-0001.1"}\n';
  }
  const root = makeRepo(files);
  try {
    // t61 stays untracked; ls-files -co lists it first, so t60 is past the 60th.
    execSync("git add -A && git rm -q --cached tests/t61.test.ts", { cwd: root, shell: "/bin/bash" });
    const listed = execSync(TEST_FILE_LISTING, { cwd: root, encoding: "utf8", shell: "/bin/bash" }).split("\n").filter(Boolean);
    assert.equal(listed.length, 62);
    assert.equal(listed[0], "tests/t61.test.ts");
    assert.ok(!listed.slice(0, 60).includes("tests/t60.test.ts"), listed.join(" "));
    assert.deepEqual(listPerAcTestFiles(root), [...listed.slice(0, 60), "tests/t60.test.ts"]);

    writeFiles(root, Object.fromEntries(AC_FILES.map((p) => [p, "export const x = 1;\n"])));
    assert.deepEqual(listPerAcTestFiles(root), listed.slice(0, 60), "no file names an AC: nothing added, no throw");
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
});
