// rtk-pretooluse.mjs: rewrites only when the server enabled RTK for the turn, never a command whose
// output is being captured, and always fails open (no output, exit 0).
//
// Run: `node --test agent/sandbox-image/hooks/rtk-pretooluse.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { shouldRewrite } from "./rtk-pretooluse.mjs";

const HOOK = join(dirname(fileURLToPath(import.meta.url)), "rtk-pretooluse.mjs");
const ON = { AIDW_RTK: "1" };

test("rewrites plain commands only when AIDW_RTK=1", () => {
  assert.equal(shouldRewrite("git status", ON), true);
  assert.equal(shouldRewrite("npm test", {}), false);
  assert.equal(shouldRewrite("npm test", { AIDW_RTK: "0" }), false);
  assert.equal(shouldRewrite("", ON), false);
  assert.equal(shouldRewrite(undefined, ON), false);
});

test("never rewrites captured output: pipes, file redirects, input redirects", () => {
  assert.equal(shouldRewrite("npx vitest run 2>&1 | tee -a agent-work/ac-run.log", ON), false);
  assert.equal(shouldRewrite("npx playwright test --reporter=json > ac-run-playwright.json", ON), false);
  assert.equal(shouldRewrite("dotnet test >> out.txt", ON), false);
  assert.equal(shouldRewrite("npm test || true", ON), false);
  assert.equal(shouldRewrite("sort < list.txt", ON), false);
});

test("fd duplication is not a capture", () => {
  assert.equal(shouldRewrite("npm test 2>&1", ON), true);
  assert.equal(shouldRewrite("cargo build 2>&1 && cargo test", ON), true);
});

function runHook(env, payload) {
  return spawnSync(process.execPath, [HOOK], {
    input: payload,
    encoding: "utf8",
    env: { ...process.env, AIDW_RTK: "", PATH: "", ...env },
  });
}

test("fails open: off, unparseable input, or rtk missing -> no output, exit 0", () => {
  const payload = JSON.stringify({ tool_name: "Bash", tool_input: { command: "git status" } });
  for (const [env, input] of [[{}, payload], [ON, "not json"], [ON, payload]]) {
    const result = runHook(env, input);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "");
  }
});
