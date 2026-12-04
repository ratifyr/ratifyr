// The image's aidw-config (bin/aidw-config, installed root-owned at /usr/local/bin): `declare` appends
// one JSON line to the repo root's agent-work/config-declarations.jsonl, refuses a reserved or sign-in
// name and any value for a secret (C4); `env` prints the snapshot's confirmed ordinary values as
// shell-quoted exports and nothing else. An image test: skipped where the tool isn't installed (a
// Windows dev box) -- run it in the sandbox image as `agent`.
//
// Run: `node --test agent/sandbox-image/hooks/aidw-config.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { makeRepo } from "./fixtures/renudge-harness.mjs";

const TOOL = "/usr/local/bin/aidw-config";
const SKIP = !existsSync(TOOL) && "needs the sandbox image's aidw-config";
const DECLARATIONS = "agent-work/config-declarations.jsonl";

/** Runs the tool from `cwd` (inside a temp repo), as the caller -- the agent in the image. */
function run(cwd, ...args) {
  const env = { ...process.env };
  delete env.CLAUDE_PROJECT_DIR;
  return spawnSync(TOOL, args, { cwd, env, encoding: "utf8", timeout: 30000 });
}
const lines = (root) => (existsSync(join(root, DECLARATIONS)) ? readFileSync(join(root, DECLARATIONS), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);

function withRepo(fn) {
  const root = makeRepo({ "apps/web/src/.keep": "" });
  try {
    fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
}

test("declare: a valid declaration lands as one JSON line at the repo root, from any subdirectory", { skip: SKIP }, () => {
  withRepo((root) => {
    let r = run(root, "declare", "MAIL_API_URL", "--value", "https://mail.test", "--required-at-startup", "--purpose", "Mail API  base\nURL");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, "declared MAIL_API_URL (ordinary)\n");
    // A credential-like name is always a secret (C4), with no value.
    r = run(join(root, "apps/web"), "declare", "STRIPE_API_KEY", "--purpose", "Stripe payments");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, "declared STRIPE_API_KEY (secret)\n");
    assert.ok(!existsSync(join(root, "apps/web", DECLARATIONS)), "never under the cwd");
    assert.deepEqual(lines(root), [
      { name: "MAIL_API_URL", secret: false, purpose: "Mail API base URL", required_at_startup: true, value: "https://mail.test" },
      { name: "STRIPE_API_KEY", secret: true, purpose: "Stripe payments", required_at_startup: false },
    ]);
  });
});

test("declare: a reserved or sign-in name, a value for a secret, or no purpose is refused, and nothing lands", { skip: SKIP }, () => {
  withRepo((root) => {
    const refusals = [
      [["NODE_OPTIONS", "--purpose", "x"], /reserved/],
      [["AzureAd__ClientId", "--purpose", "x"], /platform-managed identity setting/],
      [["bad name", "--purpose", "x"], /invalid name/],
      [["SMTP_PASSWORD", "--secret", "--value", "hunter2", "--purpose", "x"], /never gets a value from the AI \(C4\)/],
      [["STRIPE_API_KEY", "--value", "sk_test_fake", "--purpose", "x"], /looks like a credential, so it is always a secret/],
      [["PAGE_SIZE", "--purpose", "   "], /--purpose/],
      [["PAGE_SIZE"], /--purpose/],
    ];
    for (const [args, why] of refusals) {
      const r = run(root, "declare", ...args);
      assert.notEqual(r.status, 0, `${args}: ${r.stdout}`);
      assert.match(r.stderr, why, `${args}: ${r.stderr}`);
      assert.ok(!r.stdout.includes("declared"), r.stdout);
      assert.ok(!r.stderr.includes("hunter2") && !r.stderr.includes("sk_test_fake"), "a refused value is never echoed");
    }
    assert.deepEqual(lines(root), []);
  });
});

test("env: confirmed ordinary values only, shell-quoted; blanks, proposed values, secrets and bad names skipped", { skip: SKIP }, () => {
  withRepo((root) => {
    assert.equal(run(root, "env").stdout, "", "no snapshot yet: nothing to export");
    const tricky = `it's "x" $HOME \`id\` ;`;
    const row = (name, kind, extra) => ({ name, kind, purpose: "", required_at_startup: false, proposed: false, ...extra });
    mkdirSync(join(root, "agent-work"), { recursive: true });
    writeFileSync(join(root, "agent-work/config-names.json"), JSON.stringify([
      row("PAGE_SIZE", "value", { value: "20" }),
      row("TRICKY", "value", { value: tricky }),
      row("FEATURE_FLAG", "value", { value: "" }),
      row("SEARCH_URL", "value", { value: "http://search.test", proposed: true }),
      row("STRIPE_API_KEY", "secret", {}),
      row("AzureAd__ClientId", "managed", {}),
      row("BAD;NAME", "value", { value: "x" }),
      row("NODE_OPTIONS", "value", { value: "--require x" }),
    ]));
    const r = run(join(root, "apps/web"), "env");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.stdout.split("\n").filter(Boolean).map((l) => l.split("=")[0]), ["export PAGE_SIZE", "export TRICKY"]);
    // What the agent runs: eval "$(aidw-config env)" -- the value comes back byte for byte.
    const shell = spawnSync("bash", ["-c", `eval "$(${TOOL} env)"; printf '%s|%s' "$PAGE_SIZE" "$TRICKY"`], { cwd: root, encoding: "utf8" });
    assert.equal(shell.status, 0, shell.stderr);
    assert.equal(shell.stdout, `20|${tricky}`);
  });
});
