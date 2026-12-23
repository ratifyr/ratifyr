// check-design-static-stop.mjs: the real hook, codescan's design_static_checks.py beside it, one
// session through the first Stop and the active ones. Needs git, python3 and that module, which only the
// image has (skipped elsewhere); run it beside the image's hook:
//   docker run --rm -v "$PWD/agent/sandbox-image/hooks/check-design-static-stop.test.mjs:/opt/aidw-hooks/t.test.mjs:ro" \
//     -v "$PWD/agent/sandbox-image/hooks/fixtures:/opt/aidw-hooks/fixtures:ro" --entrypoint node <image> --test /opt/aidw-hooks/t.test.mjs
//
// Run: `node --test agent/sandbox-image/hooks/check-design-static-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { pyHelper } from "./lib/py-helper.mjs";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { failOpens, harness, makeRepo, writeFiles } from "./fixtures/renudge-harness.mjs";

const HOOK_PATH = fileURLToPath(new URL("./check-design-static-stop.mjs", import.meta.url));
const runs = (cmd, args) => spawnSync(cmd, args).status === 0;
const HAVE_HELPER = existsSync(pyHelper("codescan/design_static_checks.py", import.meta.url));
const SKIP = !(runs("git", ["--version"]) && runs("python3", ["-c", "pass"]) && HAVE_HELPER) &&
  "needs git, python3 and codescan's design_static_checks.py beside the hook (the sandbox image)";
const ENV = { AIDW_STAGE: "minimal-code-to-green", AIDW_BASELINE_COMMIT: "" };
const TOKENS = ":root {\n  --color-primary: #b8422e;\n}\n";
const git = (root, ...args) =>
  spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...args], { cwd: root, encoding: "utf8" }).stdout.trim();

test("first Stop blocks on a color and a width, active allows, a new finding re-nudges once, then the cap", { skip: SKIP }, () => {
  const root = makeRepo({ "design/tokens.css": TOKENS, "src/a.css": ".a {\n  color: #123456;\n  width: 600px;\n}\n" });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /src\/a\.css:2: color: #123456;/);
    assert.match(r.stderr, /src\/a\.css:3: width: 600px;/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    writeFiles(root, { "src/b.css": ".b { width: 700px; }\n" });
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /src\/b\.css:1/);

    writeFiles(root, { "src/c.css": ".c { width: 800px; }\n" });
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(root), 0, "every allow was a real allow, never a fail-open");
  } finally {
    h.cleanup();
  }
});

test("without design/tokens.css only the width rule runs", { skip: SKIP }, () => {
  const root = makeRepo({ "src/a.css": ".a { color: #123456; }\n" });
  const h = harness(HOOK_PATH, root, ENV);
  try {
    assert.equal(h.stop("first").status, 0, "a color literal alone has no token to become");
    writeFiles(root, { "src/a.css": ".a { color: #123456; width: 600px; }\n" });
    const r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /fixed width/);
    assert.doesNotMatch(r.stderr, /hardcode a color/);
  } finally {
    h.cleanup();
  }
});

test("with the stage's baseline only the lines this turn added are nudged", { skip: SKIP }, () => {
  const root = makeRepo({ "design/tokens.css": TOKENS, "src/old.css": ".o { color: red; }\n" });
  git(root, "add", "-A");
  git(root, "commit", "-qm", "base");
  const base = git(root, "rev-parse", "HEAD");
  writeFiles(root, { "src/old.css": ".o { color: red; }\n.n { color: blue; }\n" });
  const h = harness(HOOK_PATH, root, { ...ENV, AIDW_BASELINE_COMMIT: base });
  try {
    const r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /src\/old\.css:2: \.n \{ color: blue; \}/);
    assert.doesNotMatch(r.stderr, /src\/old\.css:1/);
  } finally {
    h.cleanup();
  }
});

test("a stage that does not write application code, and a clean change, exit 0", { skip: SKIP }, () => {
  const root = makeRepo({ "design/tokens.css": TOKENS, "src/a.css": ".a { color: red; width: 600px; }\n" });
  const other = harness(HOOK_PATH, root, { AIDW_STAGE: "ac-to-tests" });
  const clean = harness(HOOK_PATH, root, ENV);
  try {
    assert.equal(other.stop("first").status, 0);
    writeFiles(root, { "src/a.css": ".a { color: var(--color-primary); width: 100%; }\n" });
    const r = clean.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(root), 0);
  } finally {
    other.cleanup();
    clean.cleanup();
  }
});

